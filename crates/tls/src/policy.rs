use std::sync::{Arc, OnceLock};

use aws_lc_rs::digest::{SHA256, digest as sha256_digest};
use rustls::NamedGroup;
use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs as rustls_aws_lc};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage};

use crate::{TlsError, TlsOptions, TrustStore};

const BROWSER_NAMES: [&str; 10] = [
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
];

pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(prefer_chacha(prefer_hybrid(crate::sec_quic::prefer_sec(
                rustls_aws_lc::default_provider(),
            ))))
        })
        .clone()
}

/// `CONCORD_TLS13_CHACHA=1` puts TLS1.3 ChaCha20-Poly1305 ahead of the AES suites.
///
/// A Cortex-A53 has no AES instructions, so its software AES-GCM runs about six times
/// slower than ChaCha20; reordering the offer lets a server that supports both pick the
/// cheap one. The AES suites stay in the list, so a server that only does AES still gets a
/// working handshake instead of `NoCipherSuitesInCommon`.
pub(crate) fn chacha_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("CONCORD_TLS13_CHACHA")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false)
    })
}

/// `CONCORD_TLS13_HELLO=1` sends the browser fingerprint from this crate's own TLS 1.3
/// stack instead of BoringSSL.
///
/// The two hellos differ in exactly one place that matters on this SoC: the order of the
/// TLS 1.3 suites. A browser preset lists AES-128-GCM, AES-256-GCM, ChaCha20 in that
/// order, but BoringSSL reorders its own default list by `EVP_has_aes_hardware()`, and a
/// Cortex-A53 without the `aes` feature answers false - so the hello it sends leads with
/// ChaCha20, a server that follows the client's order picks ChaCha20, and the kernel
/// cannot take records it has no AEAD for. Our own hello writes the preset's list
/// verbatim, so the server picks AES-GCM and the socket can go to the kernel with SEC
/// behind it. Everything else about the hello (extension set, GREASE, permutation, key
/// shares, ALPS, certificate compression) is the same code REALITY already sends to real
/// servers.
pub fn own_hello() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("CONCORD_TLS13_HELLO")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false)
    })
}

const TLS13_AES_128: u16 = 0x1301;
const TLS13_AES_256: u16 = 0x1302;
const TLS13_CHACHA20: u16 = 0x1303;

/// What this device can do with AES-GCM. `auto` reads it, and nothing else does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceCipherSupport {
    /// The CPU has AES (and carry-less multiply) instructions, so software AES-GCM is cheap.
    pub cpu_aes: bool,
    /// `/proc/crypto` lists a `gcm(aes)` driver that is not the generic one: SoC hardware.
    pub hw_aes_gcm: bool,
    /// `CONCORD_KTLS=1` on a kernel with the TLS ULP, so AES-GCM records can be kernel
    /// records and reach the SoC's crypto engine through the crypto API.
    pub ktls: bool,
}

impl DeviceCipherSupport {
    /// True when AES-GCM can be finished by something other than portable C.
    fn aes_by_hardware(self) -> bool {
        self.cpu_aes || self.hw_aes_gcm
    }
}

/// Reads the device once: CPU features, the AEAD drivers this kernel registered, and whether
/// kTLS is on. Nothing here touches the network, so it is safe to call at any point.
pub fn device_cipher_support() -> DeviceCipherSupport {
    static SUPPORT: OnceLock<DeviceCipherSupport> = OnceLock::new();
    *SUPPORT.get_or_init(|| DeviceCipherSupport {
        cpu_aes: crate::ciphers::aes_gcm_hardware(),
        hw_aes_gcm: std::fs::read_to_string("/proc/crypto")
            .map(|text| has_hw_aes_gcm(&text))
            .unwrap_or(false),
        ktls: crate::ktls::enabled(),
    })
}

/// True when `/proc/crypto` registers a `gcm(aes)` implementation that is not the generic
/// `gcm_base(...)` one. On this SoC that is `gcm-aes-zx279133`, the driver that submitted the
/// record to the SEC block and waited for the completion.
fn has_hw_aes_gcm(text: &str) -> bool {
    let mut name_is_gcm = false;
    for line in text.lines() {
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        match field.trim() {
            "name" => name_is_gcm = value.trim() == "gcm(aes)",
            "driver" if name_is_gcm => {
                let driver = value.trim();
                if !driver.starts_with("gcm_base") && !driver.starts_with("generic") {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// The order this device wants: whatever can be done in hardware first, and when nothing can,
/// the suite that is cheapest in software.
fn auto_order() -> Vec<u16> {
    let device = device_cipher_support();
    if device.aes_by_hardware() {
        vec![TLS13_AES_128, TLS13_AES_256, TLS13_CHACHA20]
    } else {
        vec![TLS13_CHACHA20, TLS13_AES_128, TLS13_AES_256]
    }
}

const AUTO_WORDS: [&str; 5] = ["auto", "detect", "detected", "hardware", "hw"];

/// `CONCORD_TLS13_CIPHERS` orders the TLS 1.3 suites this crate's own hello offers.
///
/// Three shapes, comma/colon/space/plus separated:
///   * `auto` - read the device (CPU AES, `/proc/crypto`, kTLS) and put AES-GCM first when it
///     can be finished in hardware, ChaCha20 first when nothing can.
///   * `aes256,aes128,chacha20` - an explicit order, by name or by code point (`1302 1301`).
///   * `auto,aes256` - the detected order with the named suites pulled to the front.
///
/// Anything not named keeps its preset order after the named ones, so an override can never
/// drop a suite the browser preset had; a name this build does not know is warned about and
/// ignored rather than left to break a handshake. Unset is the preset order (AES-128,
/// AES-256, ChaCha20), which is what a browser sends and what this SoC wants: AES-GCM can
/// become kernel records, and ChaCha20 cannot.
///
/// This only affects the own hello (`CONCORD_TLS13_HELLO=1`). BoringSSL keeps its own order
/// whatever is set here, and the rustls hello has `CONCORD_TLS13_CHACHA` for the one
/// rearrangement that matters to it.
pub(crate) fn cipher_order() -> Option<&'static [u16]> {
    plan().map(|plan| plan.order.as_slice())
}

/// `"preset"`, `"auto"` or `"custom"`, for `/zxsec`.
pub fn cipher_source() -> &'static str {
    plan().map_or("preset", |plan| plan.source)
}

struct Plan {
    source: &'static str,
    order: Vec<u16>,
}

fn plan() -> Option<&'static Plan> {
    static PLAN: OnceLock<Option<Plan>> = OnceLock::new();
    PLAN.get_or_init(|| {
        let raw = std::env::var("CONCORD_TLS13_CIPHERS").ok()?;
        let (auto, mut order) = parse_tokens(&raw)?;
        if auto {
            for id in auto_order() {
                if !order.contains(&id) {
                    order.push(id);
                }
            }
        }
        if order.is_empty() {
            return None;
        }
        let source = if auto { "auto" } else { "custom" };
        if source == "auto" {
            tracing::info!(
                "CONCORD_TLS13_CIPHERS: auto -> {}",
                order
                    .iter()
                    .map(|id| suite_name(*id))
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        Some(Plan { source, order })
    })
    .as_ref()
}

/// `None` when the variable is unset or names nothing usable.
fn parse_tokens(raw: &str) -> Option<(bool, Vec<u16>)> {
    let mut auto = false;
    let mut order: Vec<u16> = Vec::new();
    for token in raw.split([',', ':', ' ', ';', '+']).filter(|t| !t.is_empty()) {
        if AUTO_WORDS.contains(&token.trim().to_ascii_lowercase().as_str()) {
            auto = true;
            continue;
        }
        match suite_named(token) {
            Some(id) if !order.contains(&id) => order.push(id),
            Some(_) => {}
            None => tracing::warn!(
                "CONCORD_TLS13_CIPHERS: {token:?} is not a TLS 1.3 suite this build knows, ignored"
            ),
        }
    }
    (auto || !order.is_empty()).then_some((auto, order))
}

/// `CONCORD_TLS13_CIPHER_MODE=force` (uci `tls13_cipher_mode`) offers AES-GCM and nothing else.
///
/// Reordering is a preference: a server that follows its own taste still picks ChaCha20 when
/// it is on the list, and then no record can reach the SEC block. Dropping the other suites
/// makes AES-GCM the only outcome a handshake can have - the server either picks it or fails
/// with `handshake_failure`, which is a clearer outcome than a connection that quietly stays
/// in user space. The price is fingerprint fidelity: a browser sends three suites, a forcing
/// hello sends two.
///
/// It needs the own hello to be on, because BoringSSL's TLS 1.3 list cannot be edited; with
/// `CONCORD_TLS13_HELLO=0` this is inert, and the first read says so in the log.
pub fn aes_only() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = std::env::var("CONCORD_TLS13_CIPHER_MODE")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "force" | "forced" | "aes" | "aes-gcm" | "aes_gcm" | "strict"
                )
            })
            .unwrap_or(false);
        if on && !own_hello() {
            tracing::warn!(
                "CONCORD_TLS13_CIPHER_MODE=force needs CONCORD_TLS13_HELLO=1: BoringSSL's TLS 1.3 suite list cannot be narrowed"
            );
        }
        on
    })
}

fn suite_named(token: &str) -> Option<u16> {
    let name: String = token
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match name.as_str() {
        "aes128" | "aes128gcm" | "tlsaes128gcmsha256" => Some(TLS13_AES_128),
        "aes256" | "aes256gcm" | "tlsaes256gcmsha384" => Some(TLS13_AES_256),
        "chacha" | "chacha20" | "chacha20poly1305" | "tlschacha20poly1305sha256" => {
            Some(TLS13_CHACHA20)
        }
        _ => name
            .parse::<u16>()
            .ok()
            .filter(|id| (TLS13_AES_128..=TLS13_CHACHA20).contains(id)),
    }
}

fn suite_name(id: u16) -> &'static str {
    match id {
        TLS13_AES_128 => "aes128",
        TLS13_AES_256 => "aes256",
        TLS13_CHACHA20 => "chacha20",
        _ => "other",
    }
}

/// The override as names, for `/zxsec`: empty when the preset order is in use.
pub fn cipher_order_names() -> Vec<&'static str> {
    cipher_order()
        .map(|ids| ids.iter().map(|id| suite_name(*id)).collect())
        .unwrap_or_default()
}

fn prefer_chacha(mut provider: rustls::crypto::CryptoProvider) -> rustls::crypto::CryptoProvider {
    if chacha_first() {
        // Stable sort: ChaCha20 to the front, every other suite keeps its order.
        provider.cipher_suites.sort_by_key(|suite| {
            u8::from(suite.suite() != rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        });
    }
    provider
}

/// mihomo's TLS servers pick X25519MLKEM768 whenever it is listed, so offering it without its
/// share costs a HelloRetryRequest; first in the list, rustls sends it and its X25519 half.
fn prefer_hybrid(mut provider: rustls::crypto::CryptoProvider) -> rustls::crypto::CryptoProvider {
    provider
        .kx_groups
        .sort_by_key(|group| group.name() != NamedGroup::X25519MLKEM768);
    provider
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PolicyKey {
    skip: bool,
    pin: Option<[u8; 32]>,
    name_verify: Option<ServerName<'static>>,
}

/// `skip-cert-verify`, the SHA-256 pin and `name-cert-verify` in the order
/// mihomo's `ca.GetTLSConfig` applies them: a pin or a verify name still runs
/// when `skip-cert-verify` is set, because Go calls `VerifyConnection` either way.
#[derive(Debug)]
pub struct CertPolicy {
    skip: bool,
    pin: Option<[u8; 32]>,
    name_verify: Option<ServerName<'static>>,
    trust: Arc<TrustStore>,
    algs: WebPkiSupportedAlgorithms,
}

impl CertPolicy {
    pub fn new(options: &TlsOptions, trust: Arc<TrustStore>) -> Result<Self, TlsError> {
        let pin = options
            .fingerprint
            .as_deref()
            .filter(|text| !text.is_empty())
            .map(parse_pin)
            .transpose()?;
        let name_verify = options
            .name_cert_verify
            .as_deref()
            .filter(|name| !name.is_empty())
            .map(|name| {
                ServerName::try_from(name.to_owned()).map_err(|_| {
                    TlsError::Config("invalid name-cert-verify: not a server name".to_string())
                })
            })
            .transpose()?;
        if pin.is_none() && (name_verify.is_some() || !options.skip_cert_verify) {
            trust.expect_anchors();
        }
        Ok(Self {
            skip: options.skip_cert_verify,
            pin,
            name_verify,
            trust,
            algs: provider().signature_verification_algorithms,
        })
    }

    pub(crate) fn key(&self) -> PolicyKey {
        PolicyKey {
            skip: self.skip,
            pin: self.pin,
            name_verify: self.name_verify.clone(),
        }
    }

    pub(crate) fn trust(&self) -> &TrustStore {
        &self.trust
    }

    pub fn now(&self) -> UnixTime {
        UnixTime::since_unix_epoch(
            self.trust
                .clock()
                .now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
        )
    }

    pub fn algorithms(&self) -> WebPkiSupportedAlgorithms {
        self.algs
    }

    pub fn verify(
        &self,
        chain: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        now: UnixTime,
    ) -> Result<(), TlsError> {
        if let Some(pin) = &self.pin {
            return self.verify_pin(pin, chain, server_name, now);
        }
        if let Some(name) = &self.name_verify {
            return self.verify_path(chain, self.trust.anchors(), name, now);
        }
        if self.skip {
            return Ok(());
        }
        self.verify_path(chain, self.trust.anchors(), server_name, now)
    }

    fn verify_pin(
        &self,
        pin: &[u8; 32],
        chain: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        now: UnixTime,
    ) -> Result<(), TlsError> {
        let index = chain
            .iter()
            .position(|cert| sha256_digest(&SHA256, cert.as_ref()).as_ref() == pin)
            .ok_or_else(|| TlsError::Certificate("certificate fingerprints do not match".into()))?;
        if index == 0 {
            return Ok(());
        }
        let pinned = chain
            .get(index)
            .ok_or_else(|| TlsError::Certificate("certificate fingerprints do not match".into()))?;
        let anchor = webpki::anchor_from_trusted_cert(pinned)
            .map_err(|err| TlsError::Certificate(format!("pinned certificate: {err}")))?;
        let name = self.name_verify.as_ref().unwrap_or(server_name);
        let upto = chain.get(..index).unwrap_or(chain);
        self.verify_path(upto, std::slice::from_ref(&anchor), name, now)
    }

    fn verify_path(
        &self,
        chain: &[CertificateDer<'_>],
        anchors: &[TrustAnchor<'_>],
        name: &ServerName<'_>,
        now: UnixTime,
    ) -> Result<(), TlsError> {
        let (leaf, intermediates) = chain
            .split_first()
            .ok_or_else(|| TlsError::Certificate("tls: no peer certificates".into()))?;
        let end_entity = EndEntityCert::try_from(leaf)
            .map_err(|err| TlsError::Certificate(format!("certificate: {err}")))?;
        end_entity
            .verify_for_usage(
                self.algs.all,
                anchors,
                intermediates,
                now,
                KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|err| TlsError::Certificate(format!("certificate verify failed: {err}")))?;
        end_entity
            .verify_is_valid_for_subject_name(name)
            .map_err(|err| TlsError::Certificate(format!("certificate verify failed: {err}")))
    }
}

fn parse_pin(text: &str) -> Result<[u8; 32], TlsError> {
    if BROWSER_NAMES.contains(&text) {
        return Err(TlsError::Config(
            "`fingerprint` is used for TLS certificate pinning. If you need to specify the \
             browser fingerprint, use `client-fingerprint`"
                .into(),
        ));
    }
    let cleaned = text.replace(':', "");
    let bytes = hex::decode(cleaned.trim())
        .map_err(|err| TlsError::Config(format!("fingerprint string decode error: {err}")))?;
    bytes.try_into().map_err(|_| {
        TlsError::Config("fingerprint string length error,need sha256 fingerprint".into())
    })
}

pub(crate) fn rustls_error(err: TlsError) -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
        Arc::new(std::io::Error::other(err.to_string())),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What this kernel looks like with everything in software: the generic `gcm(aes)` and
    /// the rfc4106 wrapper, which is a different AEAD and must not count.
    const PROC_CRYPTO_SOFT: &str = "\
name         : gcm(aes)
driver       : gcm_base(ctr-aes-neonbs,ghash-lib)
module       : kernel
priority     : 100

name         : rfc4106(gcm(aes))
driver       : rfc4106-gcm-aes-zx279133
module       : kernel

name         : cbc(aes)
driver       : cbc-aes-neonbs
";

    const PROC_CRYPTO_SEC: &str = "\
name         : gcm(aes)
driver       : gcm_base(ctr-aes-neonbs,ghash-lib)
module       : kernel

name         : gcm(aes)
driver       : gcm-aes-zx279133
module       : kernel
";

    #[test]
    fn a_generic_gcm_driver_is_not_hardware() {
        assert!(!has_hw_aes_gcm(PROC_CRYPTO_SOFT));
    }

    #[test]
    fn the_sec_driver_is_found_next_to_the_generic_one() {
        assert!(has_hw_aes_gcm(PROC_CRYPTO_SEC));
    }

    #[test]
    fn auto_is_a_word_not_a_suite() {
        assert_eq!(parse_tokens("auto"), Some((true, Vec::new())));
        assert_eq!(parse_tokens("AUTO"), Some((true, Vec::new())));
    }

    #[test]
    fn names_and_code_points_mix() {
        assert_eq!(
            parse_tokens("aes256, 1301:chacha20"),
            Some((false, vec![TLS13_AES_256, TLS13_AES_128, TLS13_CHACHA20]))
        );
    }

    #[test]
    fn auto_can_carry_front_loaded_suites() {
        assert_eq!(
            parse_tokens("auto,aes256"),
            Some((true, vec![TLS13_AES_256]))
        );
    }

    #[test]
    fn an_unknown_name_is_dropped_not_fatal() {
        assert_eq!(
            parse_tokens("aes128,rot13"),
            Some((false, vec![TLS13_AES_128]))
        );
        assert_eq!(parse_tokens("rot13"), None);
        assert_eq!(parse_tokens("   "), None);
    }

    #[test]
    fn duplicates_collapse() {
        assert_eq!(
            parse_tokens("aes128,1301"),
            Some((false, vec![TLS13_AES_128]))
        );
    }
}
