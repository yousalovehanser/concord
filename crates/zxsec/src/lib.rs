//! Safe wrapper around the small `/dev/zx279133-sec` C bridge.
//!
//! The C side owns the device, the WC mmap arena and the serialization mutex.
//! This crate exposes only algorithm IDs and session handles so the TLS record
//! layer can use the SEC AEAD without spreading FFI or raw pointers through
//! the rest of Concord.

use core::fmt;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn zxsec_global_init() -> i32;
    fn zxsec_sess_alloc(alg: u32, key: *const u8, key_len: u32, out: *mut u32) -> i32;
    fn zxsec_sess_free(sess: u32) -> i32;
    fn zxsec_aead_seal(
        sess: u32,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> i32;
    fn zxsec_aead_open(
        sess: u32,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        len: usize,
        tag: *const u8,
    ) -> i32;
}

const ZX_SEC_ALG_AES_128_GCM: u32 = 1;
const ZX_SEC_ALG_AES_256_GCM: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    Aes128Gcm,
    Aes256Gcm,
}

impl Algorithm {
    fn raw(self) -> u32 {
        match self {
            Self::Aes128Gcm => ZX_SEC_ALG_AES_128_GCM,
            Self::Aes256Gcm => ZX_SEC_ALG_AES_256_GCM,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unavailable,
    InvalidInput,
    TooLarge,
    AuthenticationFailed,
    Hardware(i32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("ZX279133 SEC is unavailable"),
            Self::InvalidInput => f.write_str("invalid SEC AEAD input"),
            Self::TooLarge => f.write_str("SEC AEAD input exceeds device limit"),
            Self::AuthenticationFailed => f.write_str("SEC AEAD authentication failed"),
            Self::Hardware(code) => write!(f, "SEC AEAD failed with errno {code}"),
        }
    }
}

impl std::error::Error for Error {}

fn decode(rc: i32) -> Result<(), Error> {
    match rc {
        0 => Ok(()),
        -22 => Err(Error::InvalidInput),
        -74 => Err(Error::AuthenticationFailed),
        -90 => Err(Error::TooLarge),
        other => Err(Error::Hardware(other)),
    }
}

/// True when the device is present, ABI-compatible and enabled.
pub fn available() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the C side is idempotent and has no Rust-visible pointers.
        unsafe { zxsec_global_init() == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// One hardware-resident AES-GCM context.
pub struct Session {
    id: u32,
}

impl Session {
    pub fn new(algorithm: Algorithm, key: &[u8]) -> Result<Self, Error> {
        if key.len() != algorithm.key_len() {
            return Err(Error::InvalidInput);
        }
        #[cfg(target_os = "linux")]
        {
            let mut id = u32::MAX;
            // SAFETY: `key` points to a slice with the exact expected length;
            // `id` is a valid out parameter.
            let rc = unsafe {
                zxsec_sess_alloc(algorithm.raw(), key.as_ptr(), key.len() as u32, &mut id)
            };
            decode(rc)?;
            Ok(Self { id })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (algorithm, key);
            Err(Error::Unavailable)
        }
    }

    pub fn seal(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            // The C bridge copies into its own WC arena and validates all lengths.
            let rc = unsafe {
                zxsec_aead_seal(
                    self.id,
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    tag.as_mut_ptr(),
                )
            };
            decode(rc)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (nonce, aad, buf, tag);
            Err(Error::Unavailable)
        }
    }

    pub fn open(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            let rc = unsafe {
                zxsec_aead_open(
                    self.id,
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    tag.as_ptr(),
                )
            };
            decode(rc)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (nonce, aad, buf, tag);
            Err(Error::Unavailable)
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `id` came from `zxsec_sess_alloc` and Drop runs once.
            let _ = unsafe { zxsec_sess_free(self.id) };
        }
    }
}
