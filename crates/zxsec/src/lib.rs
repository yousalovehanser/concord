//! Safe wrapper around the small `/dev/zx279133-sec` C bridge.
//!
//! The C side owns the device, the WC mmap arena and the serialization mutex.
//! This crate exposes only algorithm IDs and session handles so the TLS record
//! layer can use the SEC AEAD without spreading FFI or raw pointers through
//! the rest of Concord.

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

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
    fn zxsec_min_bytes() -> u32;
    fn zxsec_get_stats(out: *mut BatchStats) -> i32;
}

/// Device-side submission counters, mirrored from `struct zxsec_stats` in the C
/// bridge. `submits` counts ioctls, not operations: coalescing is what makes the
/// two diverge.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BatchStats {
    pub submit_one_ok: u64,
    pub submit_one_fallback: u64,
    pub batch_ioctls: u64,
    pub batch_ops: u64,
    pub coalesced_batches: u64,
    pub coalesced_ops: u64,
    pub max_batch: u64,
    pub lanes: u32,
    pub min_bytes: u32,
    pub batching: u32,
    pad: u32,
}

impl BatchStats {
    /// Total `ZX_SEC_IOC_*` submissions of AEAD work.
    pub fn submits(&self) -> u64 {
        self.submit_one_ok + self.batch_ioctls
    }

    /// Total operations those submissions carried.
    pub fn ops(&self) -> u64 {
        self.submit_one_ok + self.batch_ops
    }
}

/// One microbenchmark result, from `GET /zxsec/bench`.
#[derive(Clone, Copy, Debug, Default)]
pub struct BenchResult {
    /// Nanoseconds for the whole run.
    pub ns: u64,
    /// Operations completed in that run.
    pub ops: u64,
    /// Batch size actually used (the bridge may have shrunk it).
    pub batch: u32,
}

impl BenchResult {
    pub fn ns_per_op(&self) -> f64 {
        if self.ops == 0 {
            return 0.0;
        }
        self.ns as f64 / self.ops as f64
    }

    pub fn mb_per_s(&self, len: u32) -> f64 {
        if self.ns == 0 {
            return 0.0;
        }
        self.ops as f64 * len as f64 * 1e9 / self.ns as f64 / (1024.0 * 1024.0)
    }
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn zxsec_bench(
        len: u32,
        batch: u32,
        iters: u32,
        mode: u32,
        out_ns: *mut u64,
        out_ops: *mut u64,
        out_batch: *mut u32,
    ) -> i32;
}

/// Drives the device directly with synthetic records, bypassing the record
/// layer. `mode` is 0 for one ioctl per op, 1 for true `SUBMIT_BATCH`, 2 for
/// the arena copies alone.
pub fn bench(len: u32, batch: u32, iters: u32, mode: u32) -> Result<BenchResult, i32> {
    #[cfg(target_os = "linux")]
    {
        let mut out = BenchResult::default();
        // SAFETY: three valid out parameters, all written on success.
        let rc = unsafe {
            zxsec_bench(
                len,
                batch,
                iters,
                mode,
                &mut out.ns,
                &mut out.ops,
                &mut out.batch,
            )
        };
        if rc == 0 {
            Ok(out)
        } else {
            Err(rc)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (len, batch, iters, mode);
        Err(-38)
    }
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn zxsec_aead_batch(recs: *mut BatchRec, count: u32) -> i32;
}

/// One record of a multi-op submission; mirrors `struct zxsec_op_rec`.
#[repr(C)]
struct BatchRec {
    sess_id: u32,
    dir: u8,
    _pad: [u8; 3],
    len: u32,
    aad_len: u16,
    _pad2: u16,
    aad_ptr: u64,
    buf_ptr: u64,
    tag_ptr: u64,
    iv: [u8; 16],
    rc: i32,
    _pad3: u32,
}

/// One AEAD operation to be submitted together with its neighbours.
///
/// The slice is borrowed, not moved: the bridge copies each `buf` into the
/// arena, runs the device, then copies the result back into the same slice and
/// writes `tag`.
pub struct BatchItem<'a> {
    pub session: &'a Session,
    /// `true` seals, `false` opens.
    pub encrypt: bool,
    pub nonce: [u8; 12],
    pub aad: &'a [u8],
    pub buf: &'a mut [u8],
    pub tag: [u8; 16],
}

/// Largest set the bridge accepts in one `SUBMIT_BATCH`.
pub const MAX_BATCH: usize = 64;

/// Seals or opens every item in **one** `SUBMIT_BATCH` ioctl.
///
/// Batching only pays when one caller already owns several records -- the
/// per-lane lock means independent callers never meet inside the device
/// window, so a caller has to hand over the whole set at once. This is what
/// makes it usable from a single-threaded record layer.
pub fn seal_batch(items: &mut [BatchItem<'_>]) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        if items.is_empty() {
            return Ok(());
        }
        if items.len() > MAX_BATCH {
            return Err(Error::TooLarge);
        }
        let mut recs: Vec<BatchRec> = Vec::with_capacity(items.len());
        for item in items.iter_mut() {
            if item.aad.len() > 128 || item.buf.len() > 65_280 - 16 {
                return Err(Error::TooLarge);
            }
            recs.push(BatchRec {
                sess_id: item.session.id,
                dir: if item.encrypt { 0 } else { 1 },
                _pad: [0; 3],
                len: item.buf.len() as u32,
                aad_len: item.aad.len() as u16,
                _pad2: 0,
                aad_ptr: item.aad.as_ptr() as u64,
                buf_ptr: item.buf.as_mut_ptr() as u64,
                tag_ptr: item.tag.as_mut_ptr() as u64,
                iv: {
                    let mut iv = [0u8; 16];
                    iv[..12].copy_from_slice(&item.nonce);
                    iv
                },
                rc: 0,
                _pad3: 0,
            });
        }
        // SAFETY: `recs` is a valid array of `items.len()` records, and every
        // pointer in it refers to a live slice the borrow keeps alive. The
        // bridge writes the tag in place through `tag_ptr`, so no copy back is
        // needed here.
        let rc = unsafe { zxsec_aead_batch(recs.as_mut_ptr(), recs.len() as u32) };
        decode(rc)?;
        for (item, rec) in items.iter_mut().zip(recs.iter()) {
            let len = rec.len as u64;
            match (item.session.algorithm, item.encrypt) {
                (Algorithm::Aes128Gcm, true) => {
                    T.aes128_tx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes128_tx_bytes.fetch_add(len, Ordering::Relaxed);
                }
                (Algorithm::Aes128Gcm, false) => {
                    T.aes128_rx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes128_rx_bytes.fetch_add(len, Ordering::Relaxed);
                }
                (Algorithm::Aes256Gcm, true) => {
                    T.aes256_tx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes256_tx_bytes.fetch_add(len, Ordering::Relaxed);
                }
                (Algorithm::Aes256Gcm, false) => {
                    T.aes256_rx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes256_rx_bytes.fetch_add(len, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = items;
        Err(Error::Unavailable)
    }
}

/// Submission counters for the `/zxsec` batch block.
pub fn batch_stats() -> BatchStats {
    #[cfg(target_os = "linux")]
    {
        let mut out = BatchStats::default();
        // SAFETY: `out` is a valid, correctly sized out parameter.
        if unsafe { zxsec_get_stats(&mut out) } == 0 {
            return out;
        }
        BatchStats::default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        BatchStats::default()
    }
}

/// Smallest payload the device is worth for, in bytes. Zero means every packet
/// goes to SEC; the bridge picks 512 B on the PD0 mux and 256 B on dedicated
/// queues, and `CONCORD_ZXSEC_MIN_BYTES` overrides both.
pub fn min_hw_bytes() -> usize {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: no arguments, idempotent initialisation on the C side.
        usize::try_from(unsafe { zxsec_min_bytes() }).unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Counts a packet that stayed in software purely because it was below the
/// device cutoff, so the dashboard can tell it apart from a real fallback.
pub fn note_short_tx(bytes: usize) {
    T.short_tx_ops.fetch_add(1, Ordering::Relaxed);
    T.short_tx_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed);
}

/// RX counterpart of [`note_short_tx`].
pub fn note_short_rx(bytes: usize) {
    T.short_rx_ops.fetch_add(1, Ordering::Relaxed);
    T.short_rx_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed);
}

const ZX_SEC_ALG_AES_128_GCM: u32 = 1;
const ZX_SEC_ALG_AES_256_GCM: u32 = 2;

/// Cumulative counters exposed through the Clash-compatible `/zxsec` endpoint.
///
/// These are process-local counters for work Concord actually routed through SEC.
/// Kernel-wide counters remain available in `/sys/kernel/debug/zx279133-ipsec/stats`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Telemetry {
    pub sessions_active: u64,
    pub sessions_total_allocated: u64,
    pub sessions_total_released: u64,
    pub sessions_enospc_fallbacks: u64,
    pub sessions_alloc_aes_gcm: u64,
    pub aes128_tx_ops: u64,
    pub aes128_tx_bytes: u64,
    pub aes128_rx_ops: u64,
    pub aes128_rx_bytes: u64,
    pub aes256_tx_ops: u64,
    pub aes256_tx_bytes: u64,
    pub aes256_rx_ops: u64,
    pub aes256_rx_bytes: u64,
    pub open_ioctl_fallbacks: u64,
    pub short_tx_ops: u64,
    pub short_tx_bytes: u64,
    pub short_rx_ops: u64,
    pub short_rx_bytes: u64,
}

static T: TelemetryAtomics = TelemetryAtomics::new();

struct TelemetryAtomics {
    sessions_active: AtomicU64,
    sessions_total_allocated: AtomicU64,
    sessions_total_released: AtomicU64,
    sessions_enospc_fallbacks: AtomicU64,
    sessions_alloc_aes_gcm: AtomicU64,
    aes128_tx_ops: AtomicU64,
    aes128_tx_bytes: AtomicU64,
    aes128_rx_ops: AtomicU64,
    aes128_rx_bytes: AtomicU64,
    aes256_tx_ops: AtomicU64,
    aes256_tx_bytes: AtomicU64,
    aes256_rx_ops: AtomicU64,
    aes256_rx_bytes: AtomicU64,
    open_ioctl_fallbacks: AtomicU64,
    short_tx_ops: AtomicU64,
    short_tx_bytes: AtomicU64,
    short_rx_ops: AtomicU64,
    short_rx_bytes: AtomicU64,
}

impl TelemetryAtomics {
    const fn new() -> Self {
        Self {
            sessions_active: AtomicU64::new(0),
            sessions_total_allocated: AtomicU64::new(0),
            sessions_total_released: AtomicU64::new(0),
            sessions_enospc_fallbacks: AtomicU64::new(0),
            sessions_alloc_aes_gcm: AtomicU64::new(0),
            aes128_tx_ops: AtomicU64::new(0),
            aes128_tx_bytes: AtomicU64::new(0),
            aes128_rx_ops: AtomicU64::new(0),
            aes128_rx_bytes: AtomicU64::new(0),
            aes256_tx_ops: AtomicU64::new(0),
            aes256_tx_bytes: AtomicU64::new(0),
            aes256_rx_ops: AtomicU64::new(0),
            aes256_rx_bytes: AtomicU64::new(0),
            open_ioctl_fallbacks: AtomicU64::new(0),
            short_tx_ops: AtomicU64::new(0),
            short_tx_bytes: AtomicU64::new(0),
            short_rx_ops: AtomicU64::new(0),
            short_rx_bytes: AtomicU64::new(0),
        }
    }
}

fn snapshot() -> Telemetry {
    Telemetry {
        sessions_active: T.sessions_active.load(Ordering::Relaxed),
        sessions_total_allocated: T.sessions_total_allocated.load(Ordering::Relaxed),
        sessions_total_released: T.sessions_total_released.load(Ordering::Relaxed),
        sessions_enospc_fallbacks: T.sessions_enospc_fallbacks.load(Ordering::Relaxed),
        sessions_alloc_aes_gcm: T.sessions_alloc_aes_gcm.load(Ordering::Relaxed),
        aes128_tx_ops: T.aes128_tx_ops.load(Ordering::Relaxed),
        aes128_tx_bytes: T.aes128_tx_bytes.load(Ordering::Relaxed),
        aes128_rx_ops: T.aes128_rx_ops.load(Ordering::Relaxed),
        aes128_rx_bytes: T.aes128_rx_bytes.load(Ordering::Relaxed),
        aes256_tx_ops: T.aes256_tx_ops.load(Ordering::Relaxed),
        aes256_tx_bytes: T.aes256_tx_bytes.load(Ordering::Relaxed),
        aes256_rx_ops: T.aes256_rx_ops.load(Ordering::Relaxed),
        aes256_rx_bytes: T.aes256_rx_bytes.load(Ordering::Relaxed),
        open_ioctl_fallbacks: T.open_ioctl_fallbacks.load(Ordering::Relaxed),
        short_tx_ops: T.short_tx_ops.load(Ordering::Relaxed),
        short_tx_bytes: T.short_tx_bytes.load(Ordering::Relaxed),
        short_rx_ops: T.short_rx_ops.load(Ordering::Relaxed),
        short_rx_bytes: T.short_rx_bytes.load(Ordering::Relaxed),
    }
}

/// Return a point-in-time copy of the SEC counters.
pub fn telemetry() -> Telemetry {
    snapshot()
}

/// Reset cumulative counters. Active sessions are not touched.
pub fn reset_telemetry() {
    T.sessions_total_allocated.store(0, Ordering::Relaxed);
    T.sessions_total_released.store(0, Ordering::Relaxed);
    T.sessions_enospc_fallbacks.store(0, Ordering::Relaxed);
    T.sessions_alloc_aes_gcm.store(0, Ordering::Relaxed);
    T.aes128_tx_ops.store(0, Ordering::Relaxed);
    T.aes128_tx_bytes.store(0, Ordering::Relaxed);
    T.aes128_rx_ops.store(0, Ordering::Relaxed);
    T.aes128_rx_bytes.store(0, Ordering::Relaxed);
    T.aes256_tx_ops.store(0, Ordering::Relaxed);
    T.aes256_tx_bytes.store(0, Ordering::Relaxed);
    T.aes256_rx_ops.store(0, Ordering::Relaxed);
    T.aes256_rx_bytes.store(0, Ordering::Relaxed);
    T.open_ioctl_fallbacks.store(0, Ordering::Relaxed);
    T.short_tx_ops.store(0, Ordering::Relaxed);
    T.short_tx_bytes.store(0, Ordering::Relaxed);
    T.short_rx_ops.store(0, Ordering::Relaxed);
    T.short_rx_bytes.store(0, Ordering::Relaxed);
}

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
    algorithm: Algorithm,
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
            if rc == -28 {
                T.sessions_enospc_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
            decode(rc)?;
            T.sessions_total_allocated.fetch_add(1, Ordering::Relaxed);
            T.sessions_active.fetch_add(1, Ordering::Relaxed);
            T.sessions_alloc_aes_gcm.fetch_add(1, Ordering::Relaxed);
            Ok(Self { id, algorithm })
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
            decode(rc)?;
            match self.algorithm {
                Algorithm::Aes128Gcm => {
                    T.aes128_tx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes128_tx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                }
                Algorithm::Aes256Gcm => {
                    T.aes256_tx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes256_tx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                }
            }
            Ok(())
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
            let decoded = decode(rc);
            if decoded.is_err() {
                T.open_ioctl_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
            decoded?;
            match self.algorithm {
                Algorithm::Aes128Gcm => {
                    T.aes128_rx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes128_rx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                }
                Algorithm::Aes256Gcm => {
                    T.aes256_rx_ops.fetch_add(1, Ordering::Relaxed);
                    T.aes256_rx_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                }
            }
            Ok(())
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
            T.sessions_total_released.fetch_add(1, Ordering::Relaxed);
            T.sessions_active.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
