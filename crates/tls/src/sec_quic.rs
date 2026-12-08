//! ZX279133 SEC packet protection for QUIC.
//!
//! QUIC AEADs every ~1200-byte packet instead of every 16 KiB TLS record, so the record-layer
//! hook in [`crate::ciphers`] never sees hysteria2/TUIC traffic: those outbounds stream
//! through `quinn`, whose packet keys come from the rustls `CryptoProvider` cipher suite.
//! [`prefer_sec`] swaps the AES suites' `quic` algorithm for a SEC-backed one, which is the
//! only seam quinn offers. Header protection stays on aws-lc (one AES block per packet), and
//! anything SEC refuses (AAD over its 128-byte limit, a full session table) falls back to the
//! software key, so a hardware failure costs throughput and never correctness.

use std::sync::Mutex;

use aws_lc_rs::aead;
use concord_zxsec::{Algorithm as ZxAlgorithm, Session as ZxSession};
use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::quic::{Algorithm, HeaderProtectionKey, PacketKey, Tag};
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};

/// RFC 9001 B.1.1/B.1.2 for AES-GCM: the same values rustls's own QUIC key builder uses.
const CONFIDENTIALITY_LIMIT: u64 = 1 << 23;
const INTEGRITY_LIMIT: u64 = 1 << 52;
const TAG_LEN: usize = 16;

/// A key that reports failure instead of panicking. Only reachable if rustls hands over a key
/// whose length contradicts `aead_key_len()`, which its own contract rules out.
struct FailingKey;

impl PacketKey for FailingKey {
    fn encrypt_in_place(&self, _: u64, _: &[u8], _: &mut [u8]) -> Result<Tag, rustls::Error> {
        Err(rustls::Error::EncryptError)
    }

    fn decrypt_in_place<'a>(
        &self,
        _: u64,
        _: &[u8],
        _: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        Err(rustls::Error::DecryptError)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        CONFIDENTIALITY_LIMIT
    }

    fn integrity_limit(&self) -> u64 {
        INTEGRITY_LIMIT
    }
}

struct SecPacketKey {
    /// Software key: the fallback, and the only path when SEC refuses a packet.
    key: aead::LessSafeKey,
    /// Hardware context, reused by every packet of the connection in this direction.
    sec: Mutex<Option<ZxSession>>,
    iv: Iv,
}

impl SecPacketKey {
    fn new(key: aead::LessSafeKey, key_bytes: &[u8], iv: Iv, zx: ZxAlgorithm) -> Self {
        Self {
            key,
            sec: Mutex::new(zx_session(zx, key_bytes)),
            iv,
        }
    }

    fn nonce(&self, packet_number: u64) -> [u8; 12] {
        Nonce::new(&self.iv, packet_number).0
    }
}

impl PacketKey for SecPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, rustls::Error> {
        let nonce = self.nonce(packet_number);
        if below_device_cutoff(payload.len()) {
            concord_zxsec::note_short_tx(payload.len());
        } else if let Ok(mut guard) = self.sec.lock() {
            let mut failure = None;
            if let Some(sec) = guard.as_mut() {
                let mut tag = [0u8; TAG_LEN];
                match sec.seal(&nonce, header, payload, &mut tag) {
                    Ok(()) => return Ok(Tag::from(tag.as_slice())),
                    Err(error) => failure = Some(error),
                }
            }
            // Encryption has no packet-level excuse: the device was handed the exact bytes the
            // software AEAD takes, so a refusal means the accelerator (or the shim feeding it)
            // is wrong for this key.
            if let Some(error) = failure {
                let device_fault = faulted(&error);
                if device_fault {
                    *guard = None;
                }
                note_once(&format!(
                    "[zxsec] SEC refused to encrypt a QUIC packet, {}: {error}",
                    if device_fault {
                        "hardware disabled for this key"
                    } else {
                        "this packet only"
                    }
                ));
            }
        }
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(header),
                payload,
            )
            .map_err(|_| rustls::Error::EncryptError)?;
        Ok(Tag::from(tag.as_ref()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        let nonce = self.nonce(packet_number);
        let split = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(rustls::Error::DecryptError)?;
        let mut hardware_ok = false;
        let mut hardware_error = None;
        if below_device_cutoff(payload.len()) {
            concord_zxsec::note_short_rx(payload.len());
        } else if let Ok(mut guard) = self.sec.lock() {
            if let Some(sec) = guard.as_mut() {
                let (ciphertext, tag) = payload.split_at_mut(split);
                let mut tag_bytes = [0u8; TAG_LEN];
                tag_bytes.copy_from_slice(tag);
                match sec.open(&nonce, header, ciphertext, &tag_bytes) {
                    Ok(()) => hardware_ok = true,
                    Err(error) => hardware_error = Some(error),
                }
            }
        }
        if hardware_ok {
            return Ok(payload.get(..split).unwrap_or_default());
        }
        // The software AEAD is the reference: it decides whether the packet or the device was
        // at fault. A packet that fails both is ordinary on-wire corruption (a stray datagram,
        // a truncated retransmission) and is dropped exactly as it would be without SEC, so it
        // must not be reported as a hardware problem -- that is what made a single bad packet
        // look like a permanently broken accelerator.
        let plain = self.key.open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(header),
            payload,
        );
        match (hardware_error, plain) {
            (Some(error), Ok(plain)) => {
                let plain_len = plain.len();
                if let Ok(mut guard) = self.sec.lock() {
                    *guard = None;
                }
                note_once(&format!(
                    "[zxsec] SEC rejected a valid QUIC packet, hardware disabled for this key: {error}"
                ));
                Ok(payload.get(..plain_len).unwrap_or_default())
            }
            (Some(error), Err(_)) => {
                if faulted(&error) {
                    if let Ok(mut guard) = self.sec.lock() {
                        *guard = None;
                    }
                }
                Err(rustls::Error::DecryptError)
            }
            (None, Ok(plain)) => {
                let plain_len = plain.len();
                Ok(payload.get(..plain_len).unwrap_or_default())
            }
            (None, Err(_)) => Err(rustls::Error::DecryptError),
        }
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        CONFIDENTIALITY_LIMIT
    }

    fn integrity_limit(&self) -> u64 {
        INTEGRITY_LIMIT
    }
}

/// Builds the SEC context from the same key bytes rustls derived for the software AEAD.
fn zx_session(algorithm: ZxAlgorithm, key_bytes: &[u8]) -> Option<ZxSession> {
    if key_bytes.is_empty() {
        return None;
    }
    match ZxSession::new(algorithm, key_bytes) {
        Ok(session) => Some(session),
        Err(error) => {
            note_once(&format!("[zxsec] QUIC hardware session unavailable: {error}"));
            None
        }
    }
}

/// Packets shorter than this are cheaper in software than in a device round trip: the
/// ioctl alone is ~12 us on PD0, while aws-lc seals a 40-byte ACK in about one. The
/// bridge reports 512 B for the shared PD0 mux and 256 B for dedicated queues;
/// `CONCORD_ZXSEC_MIN_BYTES=0` sends every packet to SEC again.
fn below_device_cutoff(len: usize) -> bool {
    match concord_zxsec::min_hw_bytes() {
        0 => false,
        cutoff => len < cutoff,
    }
}

/// True when a failure means the hardware context itself is unusable, so every further packet
/// would pay for a doomed device round trip. Input-shape refusals (AAD past the device's
/// 128-byte limit, payload past 64 KiB) only cost the packet they were raised for, and an
/// authentication failure says nothing on its own: the packet may genuinely be corrupt.
fn faulted(error: &concord_zxsec::Error) -> bool {
    use concord_zxsec::Error;
    matches!(error, Error::Unavailable | Error::Hardware(_))
}

/// Logs once per process. The fallback path runs per packet, so an unfiltered message would
/// flood the log of a busy connection.
fn note_once(message: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static SAID: AtomicBool = AtomicBool::new(false);
    if !SAID.swap(true, Ordering::Relaxed) {
        eprintln!("{message}");
    }
}

/// Per-suite packet protection: SEC for the payload, aws-lc for header protection.
struct SecQuic {
    /// The suite's original algorithm, kept for header protection and its sample length.
    inner: &'static dyn Algorithm,
    algorithm: &'static aead::Algorithm,
    zx: ZxAlgorithm,
}

impl Algorithm for SecQuic {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        let bytes = key.as_ref();
        match aead::UnboundKey::new(self.algorithm, bytes) {
            Ok(unbound) => Box::new(SecPacketKey::new(
                aead::LessSafeKey::new(unbound),
                bytes,
                iv,
                self.zx,
            )),
            Err(_) => Box::new(FailingKey),
        }
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        self.inner.header_protection_key(key)
    }

    fn aead_key_len(&self) -> usize {
        self.algorithm.key_len()
    }
}

/// Rebuild every AES TLS1.3 suite so its QUIC packet keys go through SEC.
///
/// The suite's `aead_alg` is left alone: the record layer already has its own SEC hook in
/// [`crate::ciphers`], and the fingerprint backends build their ClientHello outside rustls.
pub(crate) fn prefer_sec(
    mut provider: rustls::crypto::CryptoProvider,
) -> rustls::crypto::CryptoProvider {
    if !concord_zxsec::available() {
        return provider;
    }

    let mut replaced = 0usize;
    for slot in provider.cipher_suites.iter_mut() {
        let SupportedCipherSuite::Tls13(suite) = *slot else {
            continue;
        };
        let (algorithm, zx) = match suite.common.suite {
            CipherSuite::TLS13_AES_128_GCM_SHA256 => (&aead::AES_128_GCM, ZxAlgorithm::Aes128Gcm),
            CipherSuite::TLS13_AES_256_GCM_SHA384 => (&aead::AES_256_GCM, ZxAlgorithm::Aes256Gcm),
            _ => continue,
        };
        let Some(inner) = suite.quic else {
            continue;
        };
        // Rustls keeps the negotiated suite for the life of a connection and both fields are
        // `&'static`, so these have to outlive the provider.
        let quic: &'static dyn Algorithm = &*Box::leak(Box::new(SecQuic {
            inner,
            algorithm,
            zx,
        }));
        let rebuilt: &'static Tls13CipherSuite = &*Box::leak(Box::new(Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: suite.common.suite,
                hash_provider: suite.common.hash_provider,
                confidentiality_limit: suite.common.confidentiality_limit,
            },
            hkdf_provider: suite.hkdf_provider,
            aead_alg: suite.aead_alg,
            quic: Some(quic),
        }));
        *slot = SupportedCipherSuite::Tls13(rebuilt);
        replaced += 1;
    }

    if replaced > 0 {
        eprintln!("[zxsec] QUIC packet protection on SEC for {replaced} AES suites");
    }
    provider
}
