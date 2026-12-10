//! ZX279133 NPU TUN hand-off: tell the ZTE NPU driver which interface carries the
//! tunnel, so ESP/RSS/PPU/RouteFIB acceleration attaches to it.
//!
//! Ported from `sing-box-zte` `common/zxsec/zxsec_linux.go` (`syncNPUTunDevice`):
//! write `dev=<name>` to `/sys/bus/platform/devices/*.ethernet/npu_tun`, and when no
//! such node accepts it fall back to `_IOWR('N', 0x0a, struct zte_npu_tun_op_req)`
//! (`0xc2604e0a`, 608-byte request) on `/dev/zx279133-ctl`.
//!
//! Best effort by design: a box without the NPU driver, or one where the driver
//! rejects the request, keeps forwarding in software. Failing the TUN build here
//! would mean "no core, no network", which is worse than losing an offload.
//!
//! `CONCORD_NPU_TUN=0` disables the hand-off (same shape as `CONCORD_ZXSEC=0`).

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod linux {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::{Path, PathBuf};

    /// `/dev/zx279133-ctl`, the ZTE NPU control node.
    const CTRL_DEVICE: &str = "/dev/zx279133-ctl";
    /// `_IOWR('N', 0x0a, struct zte_npu_tun_op_req[608])`, from `zte_npu_ctl.h`.
    // `libc::Ioctl` is `c_ulong` on glibc and `c_int` on musl, so the constant is declared
    // platform-agnostic and cast at the call site.
    const IOC_TUN_OP: u64 = 0xc260_4e0a;
    /// UAPI version the driver accepts for this op.
    const UAPI_VERSION: u32 = 2;
    /// `zteNPUTunOpSetCmd`: the command payload is `dev=<name>`.
    const OP_SET: u32 = 1;
    /// `zteNPUTunCmdMax`, the payload capacity of the request.
    const CMD_MAX: usize = 512;

    /// Mirrors `struct zte_npu_tun_op_req` (608 bytes) field for field. The counters are
    /// written by the driver on read-back; a set-op leaves them zero.
    #[repr(C)]
    struct NpuTunOpReq {
        version: u32,
        op: u32,
        flags: u32,
        reserved0: u32,
        enabled: u8,
        active: u8,
        auto_discover: u8,
        route_fib: u8,
        ppu_armed: u8,
        rss_isolated: u8,
        esp_rss_active: u8,
        dev_count: u8,
        rx_xmit_packets: u64,
        rx_xmit_bytes: u64,
        rx_csum_valid: u64,
        rx_route_hits: u64,
        rx_bypass_hits: u64,
        rx_ring_drops: u64,
        rx_fallbacks: u64,
        rx_esp_hash_packets: u64,
        cmd_len: u32,
        reserved: u32,
        cmd: [u8; CMD_MAX],
    }

    impl NpuTunOpReq {
        /// A zeroed request: the driver reads `version`, `op`, `cmd_len` and `cmd` for a set.
        fn zeroed() -> Self {
            NpuTunOpReq {
                version: 0,
                op: 0,
                flags: 0,
                reserved0: 0,
                enabled: 0,
                active: 0,
                auto_discover: 0,
                route_fib: 0,
                ppu_armed: 0,
                rss_isolated: 0,
                esp_rss_active: 0,
                dev_count: 0,
                rx_xmit_packets: 0,
                rx_xmit_bytes: 0,
                rx_csum_valid: 0,
                rx_route_hits: 0,
                rx_bypass_hits: 0,
                rx_ring_drops: 0,
                rx_fallbacks: 0,
                rx_esp_hash_packets: 0,
                cmd_len: 0,
                reserved: 0,
                cmd: [0; CMD_MAX],
            }
        }
    }

    // The ioctl passes the size of this struct on the wire; a padding change would silently
    // shift every field the driver reads.
    const _: () = assert!(std::mem::size_of::<NpuTunOpReq>() == 608);

    fn disabled() -> bool {
        std::env::var_os("CONCORD_NPU_TUN").is_some_and(|value| {
            matches!(
                value.to_string_lossy().trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
        })
    }

    /// Candidate `npu_tun` attribute nodes under `/sys/bus/platform/devices`.
    fn sysfs_nodes() -> io::Result<Vec<PathBuf>> {
        let mut nodes = Vec::new();
        for entry in std::fs::read_dir("/sys/bus/platform/devices")? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            if !name.to_string_lossy().ends_with(".ethernet") {
                continue;
            }
            let node = entry.path().join("npu_tun");
            if node.exists() {
                nodes.push(node);
            }
        }
        Ok(nodes)
    }

    fn via_sysfs(command: &str) -> io::Result<()> {
        let nodes = sysfs_nodes()?;
        if nodes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no npu_tun attribute node",
            ));
        }
        let mut last = None;
        for node in nodes {
            match std::fs::write(&node, format!("{command}\n").as_bytes()) {
                Ok(()) => return Ok(()),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("every npu_tun write failed")))
    }

    fn via_ioctl(command: &str) -> io::Result<()> {
        let path = CString::new(CTRL_DEVICE).expect("the control path holds no NUL");
        // SAFETY: `path` is a valid NUL-terminated string and `fd` is checked before use.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened above and is owned here until the closing brace.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut request = NpuTunOpReq {
            version: UAPI_VERSION,
            op: OP_SET,
            cmd_len: u32::try_from(command.len()).expect("checked against CMD_MAX"),
            ..NpuTunOpReq::zeroed()
        };
        request.cmd[..command.len()].copy_from_slice(command.as_bytes());

        // SAFETY: the request is a live `NpuTunOpReq` the driver only reads for this op, and
        // `IOC_TUN_OP` encodes exactly its size and direction.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), IOC_TUN_OP as _, &mut request) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Points the NPU driver at `name`, the TUN interface it should accelerate.
    ///
    /// Returns whether the hand-off was applied; every failure is already logged by the
    /// caller, which keeps forwarding when this does nothing.
    pub fn sync_device(name: &str) -> bool {
        if name.is_empty() || name.len() > CMD_MAX {
            tracing::debug!("npu tun: {name:?} is not a usable interface name");
            return false;
        }
        if disabled() {
            tracing::debug!("npu tun: disabled by CONCORD_NPU_TUN");
            return false;
        }
        let command = format!("dev={name}");
        match via_sysfs(&command) {
            Ok(()) => {
                tracing::info!("npu tun: {command} written to sysfs");
                true
            }
            Err(sysfs_error) => match via_ioctl(&command) {
                Ok(()) => {
                    tracing::info!("npu tun: {command} applied over {CTRL_DEVICE} ioctl");
                    true
                }
                Err(ioctl_error) => {
                    tracing::warn!(
                        "npu tun: {command} not applied (sysfs: {sysfs_error}; ioctl: {ioctl_error}); \
                         forwarding stays in software"
                    );
                    false
                }
            },
        }
    }

    /// Reads back `dev` / `enabled` from the sysfs node, for verification and tests.
    pub fn read_state() -> io::Result<String> {
        let nodes = sysfs_nodes()?;
        let node = nodes
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no npu_tun attribute node"))?;
        std::fs::read_to_string(node)
    }

    pub fn control_device_present() -> bool {
        Path::new(CTRL_DEVICE).exists()
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use linux::{control_device_present, read_state, sync_device};

/// Other targets have no ZTE NPU; the hand-off is a no-op so callers stay platform-agnostic.
#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
pub fn sync_device(_name: &str) -> bool {
    false
}
