//! kTLS: the kernel keeps the record layer after the handshake.
//!
//! rustls finishes the handshake and, instead of installing its own record engine, this
//! hands the socket and the two traffic secrets to the kernel: `TCP_ULP = "tls"` and then
//! `TLS_TX` / `TLS_RX` with the AES-GCM key, IV and record sequence number. From then on
//! writes reach the socket as plaintext and leave encrypted, reads come back decrypted,
//! and no byte of a record is built, copied or authenticated in user space.
//!
//! On this SoC the kernel's AEAD is the SEC engine, which is what makes the path worth
//! taking: the same hardware the userspace bridge drives through `/dev/zx279133-sec`, but
//! reached through the crypto API, with scatter-gather on the socket buffers and no ioctl
//! per record.
//!
//! What the kernel does not do is the part of TLS that is not records: alerts and
//! `KeyUpdate` arrive through `recvmsg` control messages carrying their content type, and
//! the key schedule for a `KeyUpdate` still comes from rustls's `KernelConnection`. Both
//! are handled here. A `KeyUpdate` the peer asks us to answer goes out as a handshake
//! record through `TLS_SET_RECORD_TYPE`, and only then are our sending keys replaced, as
//! RFC 8446 4.6.3 orders.

use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use concord_common::sync::lock;
use concord_common::{BoxStream, Stream};
use concord_platform::ktls as kernel;
use rustls::client::ClientConnectionData;
use rustls::kernel::KernelConnection;
use rustls::{ConnectionTrafficSecrets, ExtractedSecrets, HandshakeType, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::TlsConn;
use crate::record::{Keys, RecordStream};
use crate::record_io::RecordIo;
use crate::tls13::schedule::Suite;

const TLS_1_2_VERSION: u16 = 0x0303;
const TLS_1_3_VERSION: u16 = 0x0304;

const RECORD_TYPE_ALERT: u8 = 21;
const RECORD_TYPE_HANDSHAKE: u8 = 22;
const RECORD_TYPE_DATA: u8 = 23;

const ALERT_CLOSE_NOTIFY: u8 = 0;
const KEY_UPDATE_NOT_REQUESTED: u8 = 0;
const KEY_UPDATE_REQUESTED: u8 = 1;
/// BoringSSL `kMaxKeyUpdates`: consecutive `KeyUpdate`s allowed without application data.
const MAX_KEY_UPDATES: u8 = 32;
/// Go's `maxUselessRecords`: records dropped in a row before the read fails.
const MAX_USELESS_RECORDS: u8 = 32;
const MAX_HANDSHAKE_MESSAGE: usize = 65_536;
/// One record's plaintext plus the room TLS 1.3 and 1.2 add: the largest body the kernel
/// can hand back in one `recvmsg`.
const MAX_RECORD: usize = 16 * 1024 + 2048;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn tls_error(err: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

fn wire_version(version: ProtocolVersion) -> io::Result<u16> {
    match version {
        ProtocolVersion::TLSv1_3 => Ok(TLS_1_3_VERSION),
        ProtocolVersion::TLSv1_2 => Ok(TLS_1_2_VERSION),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ktls: only TLS 1.2 and 1.3 have kernel records",
        )),
    }
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "ktls: cipher suite is not AES-GCM",
    )
}

/// Why the socket could not be taken over. `Unavailable` leaves the socket untouched and
/// the connection can continue on the userspace record engine; `Broken` means the kernel
/// already owns the socket's send or receive path and the connection cannot be salvaged.
enum EnableError {
    Unavailable(io::Error),
    Broken(io::Error),
}

/// Whether kTLS is asked for: `CONCORD_KTLS=1` (`on`, `true`, `yes` also accepted).
pub fn enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("CONCORD_KTLS")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "on" | "true" | "yes"
                )
            })
            .unwrap_or(false)
    })
}

static CONNECTIONS: AtomicU64 = AtomicU64::new(0);

/// Connections the kernel took over.
pub fn connections() -> u64 {
    CONNECTIONS.load(Ordering::Relaxed)
}

/// What the kernel reports for every socket it owns, plus our own connection count.
#[derive(Clone, Copy, Default, Debug)]
pub struct Counters {
    pub connections: u64,
    pub tx_sw: u64,
    pub rx_sw: u64,
    /// Records the TLS device offload encrypted or decrypted: hardware, not software.
    pub tx_device: u64,
    pub rx_device: u64,
    pub tx_sw_fail: u64,
    pub rx_sw_fail: u64,
    pub decrypt_error: u64,
}

pub fn counters() -> Counters {
    let stats = kernel::counters();
    Counters {
        connections: connections(),
        tx_sw: stats.tx_sw,
        rx_sw: stats.rx_sw,
        tx_device: stats.tx_device,
        rx_device: stats.rx_device,
        tx_sw_fail: stats.tx_sw_fail,
        rx_sw_fail: stats.rx_sw_fail,
        decrypt_error: stats.decrypt_error,
    }
}

/// The key material of one direction, before it becomes a socket option.
struct Material {
    key: Vec<u8>,
    iv: Vec<u8>,
    aes256: bool,
}

/// The key material rustls hands over for one direction.
fn material_of(secrets: &ConnectionTrafficSecrets) -> io::Result<Material> {
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => Ok(Material {
            key: key.as_ref().to_vec(),
            iv: iv.as_ref().to_vec(),
            aes256: false,
        }),
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => Ok(Material {
            key: key.as_ref().to_vec(),
            iv: iv.as_ref().to_vec(),
            aes256: true,
        }),
        // ChaCha20 is a kernel suite too, but no ZTE driver offloads it and the software
        // fallback is what we already have.
        _ => Err(unsupported()),
    }
}

/// The key material this crate's own TLS 1.3 stack derives for one direction.
fn material_owned(suite: Suite, secret: &[u8]) -> io::Result<Material> {
    match suite {
        Suite::Aes128Gcm | Suite::Aes256Gcm => {
            let (key, iv) = crate::ciphers::tls13_kernel_material(suite, secret)?;
            Ok(Material {
                key,
                iv,
                aes256: matches!(suite, Suite::Aes256Gcm),
            })
        }
        Suite::ChaCha20Poly1305 => Err(unsupported()),
    }
}

fn wire_of(_suite: Suite) -> u16 {
    TLS_1_3_VERSION
}

/// Installs the ULP and both directions' keys on a socket that is still whole. The keys are
/// read before anything is committed, so a cipher the kernel cannot take leaves the socket
/// usable: `TCP_ULP` either takes or does not, and only after it accepted does a refusal
/// become fatal.
fn enable(
    tcp: &TcpStream,
    version: u16,
    tx: &Material,
    tx_seq: u64,
    rx: &Material,
    rx_seq: u64,
) -> Result<(), EnableError> {
    let fd = tcp.as_raw_fd();
    kernel::install_ulp(fd).map_err(EnableError::Unavailable)?;
    // Past this point the kernel owns the socket's TLS state; a refusal here is fatal.
    kernel::set_keys(fd, true, version, &tx.key, &tx.iv, tx_seq, tx.aes256)
        .map_err(EnableError::Broken)?;
    kernel::set_keys(fd, false, version, &rx.key, &rx.iv, rx_seq, rx.aes256)
        .map_err(EnableError::Broken)
}

/// The key schedule, which the kernel cannot continue on its own across a `KeyUpdate`.
enum Schedule {
    /// rustls ran the handshake.
    Rustls {
        kernel: KernelConnection<ClientConnectionData>,
        version: ProtocolVersion,
    },
    /// This crate's own TLS 1.3 stack ran it, for a fingerprint or Reality handshake.
    Owned {
        suite: Suite,
        tx: Vec<u8>,
        rx: Vec<u8>,
    },
}

impl Schedule {
    fn next_rx(&mut self) -> io::Result<(Material, u64)> {
        match self {
            Schedule::Rustls { kernel, .. } => {
                let (seq, secrets) = kernel.update_rx_secret().map_err(tls_error)?;
                Ok((material_of(&secrets)?, seq))
            }
            Schedule::Owned { suite, rx, .. } => {
                let secret = crate::ciphers::tls13_next_secret(*suite, rx);
                let material = material_owned(*suite, &secret)?;
                *rx = secret;
                Ok((material, 0))
            }
        }
    }

    fn next_tx(&mut self) -> io::Result<(Material, u64)> {
        match self {
            Schedule::Rustls { kernel, .. } => {
                let (seq, secrets) = kernel.update_tx_secret().map_err(tls_error)?;
                Ok((material_of(&secrets)?, seq))
            }
            Schedule::Owned { suite, tx, .. } => {
                let secret = crate::ciphers::tls13_next_secret(*suite, tx);
                let material = material_owned(*suite, &secret)?;
                *tx = secret;
                Ok((material, 0))
            }
        }
    }

    fn wire_version(&self) -> u16 {
        match self {
            Schedule::Rustls { version, .. } => wire_version(*version).unwrap_or(TLS_1_3_VERSION),
            Schedule::Owned { .. } => TLS_1_3_VERSION,
        }
    }
}

/// A TLS connection whose records the kernel owns.
pub struct Ktls {
    tcp: TcpStream,
    /// Keeps a dialer's lifetime ticket alive for as long as the socket.
    _guard: Option<Arc<dyn Send + Sync>>,
    alpn: Option<Vec<u8>>,
    tls13: bool,
    keys: Mutex<Schedule>,
    /// Handshake messages from control records, which may arrive split across records.
    handshake: Vec<u8>,
    /// A record the caller's buffer had no room for, served on the next read.
    pending: Vec<u8>,
    /// One record per `recvmsg`, reused; `MAX_RECORD` bytes.
    scratch: Vec<u8>,
    key_updates: u8,
    useless: u8,
    closed: bool,
    shutdown_sent: bool,
}

impl Ktls {
    fn new(
        tcp: TcpStream,
        guard: Option<Arc<dyn Send + Sync>>,
        schedule: Schedule,
        alpn: Option<Vec<u8>>,
    ) -> Self {
        let tls13 = schedule.wire_version() == TLS_1_3_VERSION;
        CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        Ktls {
            tcp,
            _guard: guard,
            alpn,
            tls13,
            keys: Mutex::new(schedule),
            handshake: Vec::new(),
            pending: Vec::new(),
            scratch: vec![0u8; MAX_RECORD],
            key_updates: 0,
            useless: 0,
            closed: false,
            shutdown_sent: false,
        }
    }

    pub(crate) fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub(crate) fn is_tls13(&self) -> bool {
        self.tls13
    }

    /// Plaintext this side already holds, which `relay` must take before it splices: after a
    /// splice the socket is read directly and these bytes would never be seen again.
    pub(crate) fn has_pending_plaintext(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(crate) fn drain_plaintext(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.pending);
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(usize, Option<u8>)>> {
        let fd = self.tcp.as_raw_fd();
        loop {
            ready!(self.tcp.poll_read_ready(cx))?;
            let dst = self.scratch.as_mut_slice();
            let outcome = self.tcp.try_io(tokio::io::Interest::READABLE, || {
                kernel::recv_record(fd, dst)
            });
            match outcome {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }

    /// One control record. Only `KeyUpdate` and `close_notify` mean anything here: a
    /// ticket is of no use with resumption off, and an alert ends the connection.
    fn control(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        match kind {
            RECORD_TYPE_HANDSHAKE => {
                self.useless = 0;
                self.handshake.extend_from_slice(payload);
                self.handle_handshake()
            }
            RECORD_TYPE_ALERT => {
                self.useless = 0;
                match payload {
                    [_, ALERT_CLOSE_NOTIFY, ..] => {
                        self.closed = true;
                        Ok(())
                    }
                    [_, description, ..] => Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("ktls: peer sent alert {description}"),
                    )),
                    _ => Err(invalid("ktls: bad alert")),
                }
            }
            _ => {
                self.useless = self.useless.saturating_add(1);
                if self.useless > MAX_USELESS_RECORDS {
                    return Err(invalid("ktls: too many ignored records"));
                }
                Ok(())
            }
        }
    }

    fn handle_handshake(&mut self) -> io::Result<()> {
        loop {
            let Some(head) = self.handshake.get(..4) else {
                return Ok(());
            };
            let typ = head.first().copied().unwrap_or_default();
            let len = usize::try_from(u32::from_be_bytes([
                0,
                head.get(1).copied().unwrap_or_default(),
                head.get(2).copied().unwrap_or_default(),
                head.get(3).copied().unwrap_or_default(),
            ]))
            .unwrap_or(usize::MAX);
            if len > MAX_HANDSHAKE_MESSAGE {
                return Err(invalid("ktls: handshake message too long"));
            }
            // Copied out so the key schedule below can take `&mut self`.
            let Some(body) = self.handshake.get(4..4 + len).map(<[u8]>::to_vec) else {
                // The rest is in a later record; keep what arrived.
                return Ok(());
            };
            let whole = self.handshake.len() == 4 + len;
            match (HandshakeType::from(typ), body.as_slice()) {
                (HandshakeType::NewSessionTicket, _) => {}
                (HandshakeType::KeyUpdate, &[request]) if self.tls13 => {
                    if !whole {
                        return Err(invalid("ktls: KeyUpdate not at a record boundary"));
                    }
                    self.key_updates = self.key_updates.saturating_add(1);
                    if self.key_updates > MAX_KEY_UPDATES {
                        return Err(invalid("ktls: too many consecutive KeyUpdates"));
                    }
                    if request != KEY_UPDATE_REQUESTED && request != KEY_UPDATE_NOT_REQUESTED {
                        return Err(invalid("ktls: bad KeyUpdate"));
                    }
                    self.rotate_rx()?;
                    if request == KEY_UPDATE_REQUESTED {
                        self.answer_key_update()?;
                    }
                }
                _ => return Err(invalid("ktls: unexpected handshake message")),
            }
            self.handshake.drain(..4 + len);
        }
    }

    /// The peer's new keys start at sequence zero, so `TLS_RX` is installed again rather
    /// than adjusted in place.
    fn rotate_rx(&mut self) -> io::Result<()> {
        let fd = self.tcp.as_raw_fd();
        let (material, seq, version) = {
            let mut keys = lock(&self.keys);
            let version = keys.wire_version();
            let (material, seq) = keys.next_rx()?;
            (material, seq, version)
        };
        kernel::set_keys(fd, false, version, &material.key, &material.iv, seq, material.aes256)
    }

    /// RFC 8446 4.6.3: the `KeyUpdate` itself goes out under the keys the peer still has,
    /// and only then do our sending keys change.
    fn answer_key_update(&mut self) -> io::Result<()> {
        let fd = self.tcp.as_raw_fd();
        let message = [
            u8::from(HandshakeType::KeyUpdate),
            0,
            0,
            1,
            KEY_UPDATE_NOT_REQUESTED,
        ];
        kernel::send_control(fd, RECORD_TYPE_HANDSHAKE, &message)?;
        let (material, seq, version) = {
            let mut keys = lock(&self.keys);
            let version = keys.wire_version();
            let (material, seq) = keys.next_tx()?;
            (material, seq, version)
        };
        kernel::set_keys(fd, true, version, &material.key, &material.iv, seq, material.aes256)
    }
}

impl AsyncRead for Ktls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.pending.is_empty() {
                let take = this.pending.len().min(buf.remaining());
                let rest = this.pending.split_off(take);
                buf.put_slice(&this.pending);
                this.pending = rest;
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            let (n, kind) = ready!(this.poll_recv(cx))?;
            if n == 0 && kind.is_none() {
                this.closed = true;
                return Poll::Ready(Ok(()));
            }
            match kind.unwrap_or(RECORD_TYPE_DATA) {
                RECORD_TYPE_DATA => {
                    this.useless = 0;
                    this.key_updates = 0;
                    let len = n.min(this.scratch.len());
                    let payload = this.scratch.get(..len).unwrap_or_default();
                    if payload.is_empty() {
                        this.useless = this.useless.saturating_add(1);
                        if this.useless > MAX_USELESS_RECORDS {
                            return Poll::Ready(Err(invalid("ktls: too many empty records")));
                        }
                        continue;
                    }
                    let take = payload.len().min(buf.remaining());
                    buf.put_slice(payload.get(..take).unwrap_or_default());
                    if take < payload.len() {
                        this.pending = payload.get(take..).unwrap_or_default().to_vec();
                    }
                    return Poll::Ready(Ok(()));
                }
                other => {
                    // Control records are rare, so the copy costs nothing worth avoiding.
                    let payload = this
                        .scratch
                        .get(..n.min(this.scratch.len()))
                        .unwrap_or_default()
                        .to_vec();
                    if let Err(err) = this.control(other, &payload) {
                        return Poll::Ready(Err(err));
                    }
                    if this.closed {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for Ktls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut this.tcp).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            // Best effort: a full socket buffer must not hold the connection open; the
            // peer still sees the FIN and every proxy speaks that.
            if let Err(err) = kernel::send_control(
                this.tcp.as_raw_fd(),
                RECORD_TYPE_ALERT,
                &[1, ALERT_CLOSE_NOTIFY],
            ) {
                tracing::debug!("[ktls] close_notify not sent: {err}");
            }
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

/// Whether a kernel connection offers its socket to `relay` for splice. Splice skips this
/// module's read path, and a control record that arrives mid-stream would then be decrypted
/// by the kernel with no one to read its type, so `CONCORD_KTLS_SPLICE=0` keeps every record
/// on the recvmsg path.
fn splicable() -> bool {
    static SPLICABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SPLICABLE.get_or_init(|| {
        std::env::var("CONCORD_KTLS_SPLICE")
            .map(|value| {
                !matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "0" | "off" | "false" | "no"
                )
            })
            .unwrap_or(true)
    })
}

/// Whether a fingerprint hello leaves TLS_CHACHA20_POLY1305_SHA256 out.
///
/// A server picks the suite it prefers, and Go's TLS stack prefers ChaCha20 whenever its own
/// CPU has no AES acceleration — which is the common case on a cheap vps. This kernel has no
/// chacha20poly1305 AEAD (only the raw chacha20 the wireguard code uses), so such a connection
/// keeps its records in user space and gives up the SEC engine with them. Leaving the suite
/// out of the hello makes the server settle on AES-128-GCM, which the kernel does have, and
/// costs exactly one entry in the fingerprint. `CONCORD_KTLS_AES_ONLY=1` asks for that trade.
pub(crate) fn aes_only() -> bool {
    static AES_ONLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AES_ONLY.get_or_init(|| {
        std::env::var("CONCORD_KTLS_AES_ONLY")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "on" | "true" | "yes"
                )
            })
            .unwrap_or(false)
    })
}

impl Stream for Ktls {
    concord_common::stream_policy!(
        own: tcp;
        default: read_requirements, write_requirements, poll_read_buffer,
            poll_write_buffer, peer_addr, needs_handshake, direct, into_split, into_tcp);

    /// The socket is bare TCP with the kernel doing the records, which is exactly what
    /// `relay` splices between: plaintext in and out, ciphertext on the wire, no copy.
    fn tcp(&self) -> Option<&TcpStream> {
        splicable().then_some(&self.tcp)
    }
}

/// What a handshake that did not run under rustls hands to [`adopt`]: the suite, the two
/// application traffic secrets and where the records stand.
#[derive(Clone)]
pub(crate) struct Setup {
    pub(crate) suite: Suite,
    pub(crate) tx: Vec<u8>,
    pub(crate) rx: Vec<u8>,
    pub(crate) tx_seq: u64,
    pub(crate) rx_seq: u64,
    pub(crate) alpn: Option<Vec<u8>>,
}

/// What [`adopt`] did with the connection.
pub(crate) enum Takeover {
    Kernel(TlsConn),
    /// Nothing was installed: the transport and the material it was offered come back, so
    /// the caller can build the record stream it would have built anyway.
    Engine {
        io: RecordIo<BoxStream>,
        setup: Setup,
    },
}

/// Takes the socket away from a handshake this crate ran itself (a fingerprint or Reality
/// one) when the kernel will have it. `Engine` gives the transport back untouched, so the
/// caller can build its usual record stream.
pub(crate) fn adopt(io: RecordIo<BoxStream>, setup: Setup) -> io::Result<Takeover> {
    let give_back = |io: RecordIo<BoxStream>, setup: Setup| -> io::Result<Takeover> {
        Ok(Takeover::Engine { io, setup })
    };
    if !enabled() {
        return give_back(io, setup);
    }
    // Half a record read ahead is plaintext the kernel would never see.
    if !io.at_record_boundary() {
        return give_back(io, setup);
    }
    let (tx, rx) = match (
        material_owned(setup.suite, &setup.tx),
        material_owned(setup.suite, &setup.rx),
    ) {
        (Ok(tx), Ok(rx)) => (tx, rx),
        _ => return give_back(io, setup),
    };
    let version = wire_of(setup.suite);
    let Some(tcp) = io.get_ref().tcp() else {
        return give_back(io, setup);
    };
    match enable(tcp, version, &tx, setup.tx_seq, &rx, setup.rx_seq) {
        Ok(()) => {}
        Err(EnableError::Unavailable(err)) | Err(EnableError::Broken(err)) => {
            tracing::debug!("[ktls] keeping the userspace record engine: {err}");
            return give_back(io, setup);
        }
    }
    // The kernel now owns the records: from here a failure cannot fall back.
    let inner = io.into_inner();
    let owned = inner.into_tcp().map_err(|_| {
        io::Error::other("ktls: the transport stopped being a socket after its keys were installed")
    })?;
    let (std_tcp, guard) = owned.into_std()?;
    let tcp = TcpStream::from_std(std_tcp)?;
    let schedule = Schedule::Owned {
        suite: setup.suite,
        tx: setup.tx,
        rx: setup.rx,
    };
    tracing::debug!(
        tls13 = true,
        "ktls: the kernel owns this connection's records"
    );
    Ok(Takeover::Kernel(TlsConn::Kernel(Box::new(Ktls::new(
        tcp,
        guard,
        schedule,
        setup.alpn,
    )))))
}

/// Finishes a client handshake on whichever record layer this kernel allows. Every exit
/// other than a successful takeover rebuilds the userspace engine from the same pieces,
/// so asking for kTLS never costs a working connection.
pub(crate) fn finish(
    io: RecordIo<BoxStream>,
    secrets: ExtractedSecrets,
    kernel: KernelConnection<ClientConnectionData>,
    alpn: Option<Vec<u8>>,
    leftover: Vec<u8>,
    early: Vec<u8>,
) -> io::Result<TlsConn> {
    if enabled() && leftover.is_empty() && early.is_empty() {
        // Installed while `io` still owns the socket, so a refusal leaves a connection the
        // userspace engine can still take over.
        let version = wire_version(kernel.protocol_version()).unwrap_or(TLS_1_3_VERSION);
        let tx = material_of(&secrets.tx.1);
        let rx = material_of(&secrets.rx.1);
        let attempt = match (tx, rx) {
            (Ok(tx), Ok(rx)) => io
                .get_ref()
                .tcp()
                .map(|tcp| enable(tcp, version, &tx, secrets.tx.0, &rx, secrets.rx.0)),
            (Err(err), _) | (_, Err(err)) => {
                tracing::debug!("[ktls] keeping the userspace record engine: {err}");
                None
            }
        };
        if let Some(outcome) = attempt {
            match outcome {
                Ok(()) => {
                    let inner = io.into_inner();
                    let owned = match inner.into_tcp() {
                        Ok(owned) => owned,
                        // `tcp()` promised a bare socket; nothing else should take it.
                        Err(_) => {
                            return Err(io::Error::other(
                                "ktls: the transport stopped being a socket after its keys were installed",
                            ));
                        }
                    };
                    let (std_tcp, guard) = owned.into_std()?;
                    let tcp = TcpStream::from_std(std_tcp)?;
                    let schedule = Schedule::Rustls {
                        version: kernel.protocol_version(),
                        kernel,
                    };
                    let ktls = Ktls::new(tcp, guard, schedule, alpn);
                    tracing::debug!(
                        tls13 = ktls.is_tls13(),
                        "ktls: the kernel owns this connection's records"
                    );
                    return Ok(TlsConn::Kernel(Box::new(ktls)));
                }
                Err(EnableError::Unavailable(err)) => {
                    tracing::debug!("[ktls] keeping the userspace record engine: {err}");
                }
                Err(EnableError::Broken(err)) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!("ktls: the kernel refused the keys after taking the socket: {err}"),
                    ));
                }
            }
        }
    }
    let keys = Keys::from_rustls(secrets, kernel)?;
    Ok(TlsConn::Record(Box::new(RecordStream::new(
        io, keys, alpn, leftover, early,
    ))))
}
