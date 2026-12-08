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

    /// `Some` while the hardware context is usable; `None` after the device refused a packet,
    /// which also disables it for the rest of this key's life.
    fn hardware(&self) -> Option<std::sync::MutexGuard<'_, Option<ZxSession>>> {
        match self.sec.lock() {
            Ok(guard) if guard.is_some() => Some(guard),
            _ => None,
        }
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
        if let Some(mut guard) = self.hardware() {
            let mut failure = None;
            if let Some(sec) = guard.as_mut() {
                let mut tag = [0u8; TAG_LEN];
                match sec.seal(&nonce, header, payload, &mut tag) {
                    Ok(()) => return Ok(Tag::from(tag.as_slice())),
                    Err(error) => failure = Some(error),
                }
            }
            if let Some(error) = failure {
                if !reusable(&error) {
                    *guard = None;
                }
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
        let mut decrypted = false;
        if let Some(mut guard) = self.hardware() {
            let mut failure = None;
            if let Some(sec) = guard.as_mut() {
                let (ciphertext, tag) = payload.split_at_mut(split);
                let mut tag_bytes = [0u8; TAG_LEN];
                tag_bytes.copy_from_slice(tag);
                match sec.open(&nonce, header, ciphertext, &tag_bytes) {
                    Ok(()) => decrypted = true,
                    Err(error) => failure = Some(error),
                }
            }
            if let Some(error) = failure {
                if !reusable(&error) {
                    *guard = None;
                }
            }
        }
        if decrypted {
            return Ok(payload.get(..split).unwrap_or_default());
        }
        let plain = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(header),
                payload,
            )
            .map_err(|_| rustls::Error::DecryptError)?
            .len();
        Ok(payload.get(..plain).unwrap_or_default())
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

/// Device-level failures retire the hardware context; a packet the device rejects on input
/// (AAD past its 128-byte limit, payload past 64 KiB) is a per-packet fallback. QUIC's
/// long-header packets carry a variable-length header, so retiring on those would give up the
/// accelerator for the whole connection on the first handshake packet.
fn reusable(error: &concord_zxsec::Error) -> bool {
    use concord_zxsec::Error;
    note_once(&format!(
        "[zxsec] QUIC packet fell back to software AES-GCM: {error}"
    ));
    !matches!(error, Error::Unavailable | Error::Hardware(_))
}
