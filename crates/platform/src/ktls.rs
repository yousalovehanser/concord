//! kTLS: the Linux `tls` upper layer protocol, in the two directions it is configured
//! per socket, plus the control messages that carry a TLS record type.
//!
//! `include/uapi/linux/tls.h` has no counterpart in `libc`, so the socket options, the
//! two crypto-info layouts and the `recvmsg`/`sendmsg` control plumbing live here and the
//! TLS crate keeps the protocol: which keys go where, when a `KeyUpdate` replaces them.
//!
//! Everything reports `Unsupported` where the kernel has no such ULP, which is the signal
//! the caller uses to keep its userspace record engine.

/// What `/proc/net/tls_stat` reports, zeroed where the kernel has no kTLS.
#[derive(Clone, Copy, Default, Debug)]
pub struct Counters {
    pub tx_sw: u64,
    pub rx_sw: u64,
    /// Records the TLS device offload encrypted or decrypted: hardware, not software.
    pub tx_device: u64,
    pub rx_device: u64,
    pub tx_sw_fail: u64,
    pub rx_sw_fail: u64,
    pub decrypt_error: u64,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use std::io;
    use std::mem;
    use std::os::fd::RawFd;

    pub const SOL_TLS: libc::c_int = 282;
    pub const TLS_TX: libc::c_int = 1;
    pub const TLS_RX: libc::c_int = 2;
    /// `SOL_TCP`: the level `TCP_ULP` lives at.
    pub const IPPROTO_TCP: libc::c_int = 6;
    /// `TCP_ULP`, from `include/uapi/linux/tcp.h`; the `libc` crate does not name it.
    pub const TCP_ULP: libc::c_int = 31;
    /// `TLS_SET_RECORD_TYPE` / `TLS_GET_RECORD_TYPE`: cmsg names in the `SOL_TLS` namespace
    /// carrying one byte of TLS content type. They share numbers with `TLS_TX` and `TLS_RX`,
    /// which are socket options rather than control messages.
    pub const TLS_SET_RECORD_TYPE: libc::c_int = 1;
    pub const TLS_GET_RECORD_TYPE: libc::c_int = 2;

    pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
    pub const TLS_CIPHER_AES_GCM_256: u16 = 52;

    #[derive(Debug)]
    #[repr(C)]
    pub struct CryptoInfo {
        pub version: u16,
        pub cipher_type: u16,
    }

    /// `struct tls12_crypto_info_aes_gcm_128` from `include/uapi/linux/tls.h`.
    #[repr(C)]
    pub struct AesGcm128 {
        pub info: CryptoInfo,
        pub iv: [u8; 8],
        pub key: [u8; 16],
        pub salt: [u8; 4],
        pub rec_seq: [u8; 8],
    }

    /// `struct tls12_crypto_info_aes_gcm_256`.
    #[repr(C)]
    pub struct AesGcm256 {
        pub info: CryptoInfo,
        pub iv: [u8; 8],
        pub key: [u8; 32],
        pub salt: [u8; 4],
        pub rec_seq: [u8; 8],
    }

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    fn setsockopt_bytes(
        fd: RawFd,
        level: libc::c_int,
        name: libc::c_int,
        bytes: &[u8],
    ) -> io::Result<()> {
        // SAFETY: `bytes` is a live slice and its length is passed alongside it, which is
        // exactly what `setsockopt` reads.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                bytes.as_ptr().cast(),
                libc::socklen_t::try_from(bytes.len()).unwrap_or(0),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// The record nonce TLS hands over is 12 bytes; the kernel wants the 4-byte salt it
    /// prepends and the 8-byte IV it advances, and continues the count from `rec_seq`.
    fn split_iv(iv: &[u8], out_iv: &mut [u8; 8], out_salt: &mut [u8; 4]) -> io::Result<()> {
        match (iv.get(..4), iv.get(4..12)) {
            (Some(salt), Some(rest)) => {
                out_salt.copy_from_slice(salt);
                out_iv.copy_from_slice(rest);
                Ok(())
            }
            _ => Err(invalid("ktls: traffic secret iv is not 12 bytes")),
        }
    }

    pub fn install_ulp(fd: RawFd) -> io::Result<()> {
        // `TCP_ULP` takes the upper layer's name, NUL included.
        setsockopt_bytes(fd, IPPROTO_TCP, TCP_ULP, b"tls\0")
    }

    /// Installs one direction's keys. `seq` is the record sequence number the next record
    /// on the wire carries; a `KeyUpdate` restarts it at zero.
    pub fn set_keys(
        fd: RawFd,
        tx: bool,
        version: u16,
        key: &[u8],
        iv: &[u8],
        seq: u64,
        aes256: bool,
    ) -> io::Result<()> {
        let name = if tx { TLS_TX } else { TLS_RX };
        if aes256 {
            let mut info = AesGcm256 {
                info: CryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq: seq.to_be_bytes(),
            };
            match key.get(..32) {
                Some(key) => info.key.copy_from_slice(key),
                None => return Err(invalid("ktls: aes-256 key is not 32 bytes")),
            }
            split_iv(iv, &mut info.iv, &mut info.salt)?;
            // SAFETY: `info` is `#[repr(C)]` and is exactly the struct the kernel copies.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!(info).cast::<u8>(),
                    mem::size_of::<AesGcm256>(),
                )
            };
            setsockopt_bytes(fd, SOL_TLS, name, bytes)
        } else {
            let mut info = AesGcm128 {
                info: CryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq: seq.to_be_bytes(),
            };
            match key.get(..16) {
                Some(key) => info.key.copy_from_slice(key),
                None => return Err(invalid("ktls: aes-128 key is not 16 bytes")),
            }
            split_iv(iv, &mut info.iv, &mut info.salt)?;
            // SAFETY: as above.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!(info).cast::<u8>(),
                    mem::size_of::<AesGcm128>(),
                )
            };
            setsockopt_bytes(fd, SOL_TLS, name, bytes)
        }
    }

    /// A control buffer the kernel writes a `cmsghdr` into; aligned as `cmsghdr` requires.
    #[repr(C, align(8))]
    struct Control([u8; 96]);

    /// One `recvmsg`: the record's plaintext and, for a control record, its content type.
    pub fn recv_record(fd: RawFd, dst: &mut [u8]) -> io::Result<(usize, Option<u8>)> {
        let mut control = Control([0; 96]);
        let mut iov = libc::iovec {
            iov_base: dst.as_mut_ptr().cast(),
            iov_len: dst.len(),
        };
        // SAFETY: `msghdr` is a plain C struct; all-zero is a valid, empty header that the
        // fields below then fill in.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        // `socklen_t` on musl, `size_t` on glibc: `as _` follows whichever this is.
        msg.msg_controllen = control.0.len() as _;
        // SAFETY: every pointer in `msg` refers to a live local of the right length.
        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(invalid("ktls: control message truncated"));
        }
        let n = usize::try_from(n).unwrap_or(0);
        let mut kind = None;
        // SAFETY: `CMSG_FIRSTHDR`/`CMSG_NXTHDR` walk the buffer the kernel just filled and
        // never step outside `msg_controllen`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let header = &*cmsg;
                if header.cmsg_level == SOL_TLS && header.cmsg_type == TLS_GET_RECORD_TYPE {
                    let data = libc::CMSG_DATA(cmsg);
                    if !data.is_null() {
                        kind = Some(*data);
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        Ok((n, kind))
    }

    /// One record out of band: a `KeyUpdate` answer or a `close_notify`. The kernel
    /// encrypts it with the keys installed for `TLS_TX` and stamps the content type the
    /// cmsg names, which is the only way to send a non-application record once kTLS owns
    /// the socket.
    pub fn send_control(fd: RawFd, kind: u8, payload: &[u8]) -> io::Result<()> {
        let mut control = Control([0; 96]);
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: as in `recv_record`.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        // SAFETY: the buffer holds one `cmsghdr` plus a byte with room to spare.
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(1) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(invalid("ktls: no room for a control message"));
            }
            (*cmsg).cmsg_level = SOL_TLS;
            (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
            (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
            std::ptr::write(libc::CMSG_DATA(cmsg), kind);
        }
        // SAFETY: the pointers above are live for the call.
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod sys {
    use std::io;
    use std::os::fd::RawFd;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "ktls: not a Linux kernel")
    }

    pub fn install_ulp(_fd: RawFd) -> io::Result<()> {
        Err(unsupported())
    }

    pub fn set_keys(
        _fd: RawFd,
        _tx: bool,
        _version: u16,
        _key: &[u8],
        _iv: &[u8],
        _seq: u64,
        _aes256: bool,
    ) -> io::Result<()> {
        Err(unsupported())
    }

    pub fn recv_record(_fd: RawFd, _dst: &mut [u8]) -> io::Result<(usize, Option<u8>)> {
        Err(unsupported())
    }

    pub fn send_control(_fd: RawFd, _kind: u8, _payload: &[u8]) -> io::Result<()> {
        Err(unsupported())
    }
}

pub use sys::{install_ulp, recv_record, send_control, set_keys};

/// What `/proc/net/tls_stat` reports. Fields the kernel does not print stay zero.
pub fn counters() -> Counters {
    let mut out = Counters::default();
    let Ok(text) = std::fs::read_to_string("/proc/net/tls_stat") else {
        return out;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let value = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        match name {
            "TlsTxSw" => out.tx_sw = value,
            "TlsRxSw" => out.rx_sw = value,
            "TlsTxDevice" => out.tx_device = value,
            "TlsRxDevice" => out.rx_device = value,
            "TlsTxSwFail" => out.tx_sw_fail = value,
            "TlsRxSwFail" => out.rx_sw_fail = value,
            "TlsDecryptError" => out.decrypt_error = value,
            _ => {}
        }
    }
    out
}
