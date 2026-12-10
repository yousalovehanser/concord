use std::io;
use std::ops::Range;

use aws_lc_rs::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use concord_zxsec::{Algorithm as SecAlgorithm, BatchItem, Session as SecSession};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use concord_common::stream_buffer::{BufferRequirements, StreamBuffer};
use md5::{Digest as _, Md5};
use rand::RngExt;
use shake::{ExtendableOutput, Shake128, Shake128Reader, XofReader};

use super::cfb::{CfbDecryptor, CfbEncryptor};
use super::header::Request;
#[cfg(test)]
pub(crate) use super::one_shot::one_shot_seal;
use crate::util::invalid_data;

pub(crate) const VERSION: u8 = 1;
pub(crate) const CHUNK: usize = 15_000;
pub(crate) const OVERHEAD: usize = 16;
const MAX_PADDING: usize = 64;

pub(super) const OPT_CHUNK_STREAM: u8 = 1;
pub(super) const OPT_CHUNK_MASKING: u8 = 4;
pub(super) const OPT_GLOBAL_PADDING: u8 = 8;
pub(super) const OPT_AUTH_LENGTH: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Security {
    Legacy = 1,
    Aes128Gcm = 3,
    Chacha20Poly1305 = 4,
    None = 5,
}

impl Security {
    pub(super) const fn wire_byte(self) -> u8 {
        self as u8
    }

    #[cfg(feature = "server")]
    pub(super) fn from_wire_byte(byte: u8) -> Option<Security> {
        [
            Security::Legacy,
            Security::Aes128Gcm,
            Security::Chacha20Poly1305,
            Security::None,
        ]
        .into_iter()
        .find(|&sec| sec.wire_byte() == byte)
    }

    pub(crate) fn parse(name: &str) -> Option<Security> {
        Some(match name {
            "auto" => {
                if cfg!(any(
                    target_arch = "x86_64",
                    target_arch = "aarch64",
                    target_arch = "s390x"
                )) {
                    Security::Aes128Gcm
                } else {
                    Security::Chacha20Poly1305
                }
            }
            "none" | "zero" => Security::None,
            "aes-128-cfb" => Security::Legacy,
            "aes-128-gcm" => Security::Aes128Gcm,
            "chacha20-poly1305" => Security::Chacha20Poly1305,
            _ => return None,
        })
    }

    fn is_aead(self) -> bool {
        matches!(self, Security::Aes128Gcm | Security::Chacha20Poly1305)
    }
}

pub(super) fn md5_parts(parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = Md5::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub(super) fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = DigestContext::new(&SHA256);
    for part in parts {
        hasher.update(part);
    }
    let mut output = [0; 32];
    output.copy_from_slice(hasher.finish().as_ref());
    output
}

/// VMess's KDF: HMAC-SHA256 nested once per path element, each level keyed by
/// the element and hashing with the level below.
pub(crate) fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = vec![b"VMess AEAD KDF", salt.as_bytes()];
    keys.extend_from_slice(path);
    nested(keys.len(), &keys, &[key])
}

fn nested(level: usize, keys: &[&[u8]], message: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    if level == 0 {
        return sha256_parts(message);
    }
    let key = keys.get(level - 1).copied().unwrap_or_default();
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = nested(level - 1, keys, &[key]);
        block
            .iter_mut()
            .zip(hashed)
            .for_each(|(slot, byte)| *slot = byte);
    } else {
        block
            .iter_mut()
            .zip(key)
            .for_each(|(slot, byte)| *slot = *byte);
    }
    let inner_pad = block.map(|byte| byte ^ 0x36);
    let outer_pad = block.map(|byte| byte ^ 0x5c);
    let mut inner_input: Vec<&[u8]> = vec![&inner_pad];
    inner_input.extend_from_slice(message);
    let inner = nested(level - 1, keys, &inner_input);
    nested(level - 1, keys, &[&outer_pad, &inner])
}

pub(crate) fn command_key(id: &[u8; 16]) -> [u8; 16] {
    md5_parts(&[id, b"c48619fe-8f02-49e0-b9e9-edf763e17e21"])
}

pub(crate) fn alter_key(id: &[u8; 16]) -> [u8; 16] {
    let mut out = md5_parts(&[id, b"16167dc8-16b6-4e6d-b8bb-65dd68113a81"]);
    while out == *id {
        out = md5_parts(&[&out, b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2"]);
    }
    out
}

pub(super) fn head16(derived: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.iter_mut()
        .zip(derived)
        .for_each(|(slot, byte)| *slot = *byte);
    out
}

fn aead(security: Security, key: &[u8]) -> io::Result<LessSafeKey> {
    let unbound = match security {
        Security::Chacha20Poly1305 => {
            let first = md5_parts(&[key]);
            let second = md5_parts(&[&first]);
            let mut wide = [0u8; 32];
            let (low, high) = wide.split_at_mut(16);
            low.copy_from_slice(&first);
            high.copy_from_slice(&second);
            UnboundKey::new(&CHACHA20_POLY1305, &wide)
        }
        _ => UnboundKey::new(&AES_128_GCM, key),
    };
    unbound
        .map(LessSafeKey::new)
        .map_err(|_| invalid_data("bad vmess key"))
}

pub(super) fn gcm(key: &[u8]) -> io::Result<LessSafeKey> {
    aead(Security::Aes128Gcm, key)
}

/// AES-128-GCM, either in software or on the ZX279133 SEC.
///
/// Only the body (and the length field of an AEAD chunked body) is upgraded here: those are the
/// per-chunk seals of a live TCP stream, which is where the megabytes are. The header one-shots in
/// [`super::one_shot`] stay in software on purpose -- they run once per connection on a few dozen
/// bytes, so a SEC session allocation would cost more than the cipher it replaces.
pub(super) enum Aead {
    Soft(LessSafeKey),
    Hw(SecSession),
}

impl Aead {
    fn new(security: Security, key: &[u8]) -> io::Result<Self> {
        let soft = |security: Security| aead(security, key).map(Self::Soft);
        if security != Security::Aes128Gcm || key.len() != 16 {
            return soft(security);
        }
        // A session allocation is one ioctl. The device is absent on every other host and is
        // disabled by `CONCORD_ZXSEC=0`; all 256 sessions can also be taken, which the shim reports
        // as ENOSPC. None of that may fail the connection, so each of those falls back to software
        // and the zxsec telemetry keeps the count of what happened.
        match SecSession::new(SecAlgorithm::Aes128Gcm, key) {
            Ok(session) => Ok(Self::Hw(session)),
            Err(_) => soft(security),
        }
    }

    /// Seals `buf` in place and returns the tag, matching
    /// `seal_in_place_separate_tag`'s shape so the call sites stay the same.
    fn seal(&mut self, nonce: [u8; 12], aad: &[u8], buf: &mut [u8]) -> io::Result<[u8; 16]> {
        match self {
            Self::Soft(cipher) => cipher
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad),
                    buf,
                )
                .map(|tag| {
                    let mut out = [0u8; 16];
                    out.copy_from_slice(tag.as_ref());
                    out
                })
                .map_err(|_| invalid_data("seal failed")),
            Self::Hw(session) => {
                let mut tag = [0u8; 16];
                session
                    .seal(&nonce, aad, buf, &mut tag)
                    .map_err(|_| invalid_data("seal failed"))?;
                Ok(tag)
            }
        }
    }

    /// Opens `sealed` (ciphertext followed by its 16-byte tag) in place and returns the plaintext
    /// length.
    fn open(&mut self, nonce: [u8; 12], aad: &[u8], sealed: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Soft(cipher) => cipher
                .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), sealed)
                .map(|plain| plain.len())
                .map_err(|_| invalid_data("vmess chunk authentication failed")),
            Self::Hw(session) => {
                let split = sealed
                    .len()
                    .checked_sub(16)
                    .ok_or_else(|| invalid_data("bad chunk"))?;
                let (body, tag) = sealed.split_at_mut(split);
                let mut tag_bytes = [0u8; 16];
                tag_bytes.copy_from_slice(tag);
                session
                    .open(&nonce, aad, body, &tag_bytes)
                    .map_err(|_| invalid_data("vmess chunk authentication failed"))?;
                Ok(split)
            }
        }
    }
}

/// Seals one VMess frame's body and its authenticated-length field.
///
/// Both are AES-GCM under different keys with independent counters, and the length field's plaintext
/// is known before the body is sealed (`payload + padding`), so there is nothing forcing them apart.
/// Handing them to the device as one `SUBMIT_BATCH` cuts one ioctl per record: the per-lane lock in
/// the shim means independent callers can never coalesce, so the batching has to be asked for here.
/// When either side is in software the call degrades to two ordinary seals.
fn seal_pair(
    data: &mut Aead,
    data_nonce: [u8; 12],
    body: &mut [u8],
    length: &mut Aead,
    len_nonce: [u8; 12],
    field: &mut [u8],
) -> io::Result<([u8; 16], [u8; 16])> {
    if let (Aead::Hw(data_session), Aead::Hw(length_session)) = (&*data, &*length) {
        let batched = {
            let mut items = [
                BatchItem {
                    session: data_session,
                    encrypt: true,
                    nonce: data_nonce,
                    aad: &[],
                    buf: body,
                    tag: [0u8; 16],
                },
                BatchItem {
                    session: length_session,
                    encrypt: true,
                    nonce: len_nonce,
                    aad: &[],
                    buf: field,
                    tag: [0u8; 16],
                },
            ];
            match concord_zxsec::seal_batch(&mut items) {
                Ok(()) => Some((items[0].tag, items[1].tag)),
                // A refused batch must not fail the connection: drop to the
                // one-op-per-record path below and let the telemetry show it.
                Err(_) => None,
            }
        };
        if let Some(tags) = batched {
            return Ok(tags);
        }
    }
    let body_tag = data.seal(data_nonce, &[], body)?;
    let len_tag = length.seal(len_nonce, &[], field)?;
    Ok((body_tag, len_tag))
}

fn base_nonce(iv: &[u8; 16]) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.iter_mut()
        .zip(iv)
        .for_each(|(slot, byte)| *slot = *byte);
    out
}

pub(super) fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// Masking and padding both draw from one SHAKE128 stream seeded with the
/// direction's nonce: padding first, then the length mask.
struct Shake {
    reader: Shake128Reader,
    padding: bool,
    masking: bool,
}

impl Shake {
    fn new(nonce: &[u8; 16], option: u8, authenticated: bool) -> Option<Shake> {
        let padding = option & OPT_GLOBAL_PADDING != 0;
        let masking = option & OPT_CHUNK_MASKING != 0 && !authenticated;
        if !padding && !masking {
            return None;
        }
        let mut shake = Shake128::default();
        shake::Update::update(&mut shake, nonce);
        Some(Shake {
            reader: shake.finalize_xof(),
            padding,
            masking,
        })
    }

    fn next(&mut self) -> u16 {
        let mut word = [0u8; 2];
        self.reader.read(&mut word);
        u16::from_be_bytes(word)
    }

    fn padding(&mut self) -> usize {
        if self.padding {
            usize::from(self.next()) % MAX_PADDING
        } else {
            0
        }
    }

    fn mask(&mut self) -> u16 {
        if self.masking { self.next() } else { 0 }
    }
}

struct LengthAead {
    key: Aead,
    nonce: [u8; 12],
    count: u16,
}

impl LengthAead {
    fn new(security: Security, request: &Request) -> io::Result<Self> {
        let derived = kdf(&request.key, "auth_len", &[]);
        let key = Aead::new(security, derived.get(..16).unwrap_or_default())?;
        Ok(LengthAead {
            key,
            nonce: base_nonce(&request.nonce),
            count: 0,
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.nonce;
        if let Some(head) = nonce.first_chunk_mut::<2>() {
            *head = self.count.to_be_bytes();
        }
        self.count = self.count.wrapping_add(1);
        nonce
    }

    fn open(&mut self, sealed: &mut [u8]) -> io::Result<usize> {
        let nonce = self.next_nonce();
        self.key.open(nonce, &[], sealed)
    }
}

struct DataAead {
    key: Aead,
    nonce: [u8; 12],
    count: u16,
}

impl DataAead {
    fn new(security: Security, key: &[u8; 16], iv: &[u8; 16]) -> io::Result<Self> {
        Ok(DataAead {
            key: Aead::new(security, key)?,
            nonce: base_nonce(iv),
            count: 0,
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.nonce;
        if let Some(head) = nonce.first_chunk_mut::<2>() {
            *head = self.count.to_be_bytes();
        }
        self.count = self.count.wrapping_add(1);
        nonce
    }

    fn open(&mut self, sealed: &mut [u8]) -> io::Result<usize> {
        let nonce = self.next_nonce();
        self.key.open(nonce, &[], sealed)
    }
}

/// Whether the body is chunked at all: a `none` TCP stream is not.
pub(crate) fn chunked(option: u8) -> bool {
    option & OPT_CHUNK_STREAM != 0
}

pub(crate) struct BodyEncoder {
    security: Security,
    option: u8,
    data: Option<DataAead>,
    length: Option<LengthAead>,
    shake: Option<Shake>,
    cfb: Option<CfbEncryptor>,
}

impl BodyEncoder {
    pub(crate) fn new(request: &Request, key: &[u8; 16], iv: &[u8; 16]) -> io::Result<Self> {
        let security = request.security;
        let authenticated = request.option & OPT_AUTH_LENGTH != 0;
        Ok(BodyEncoder {
            security,
            option: request.option,
            data: security
                .is_aead()
                .then(|| DataAead::new(security, key, iv))
                .transpose()?,
            length: (authenticated && chunked(request.option))
                .then(|| LengthAead::new(security, request))
                .transpose()?,
            shake: if chunked(request.option) {
                Shake::new(iv, request.option, authenticated)
            } else {
                None
            },
            cfb: (security == Security::Legacy)
                .then(|| CfbEncryptor::new(key, iv))
                .transpose()?,
        })
    }

    pub(crate) fn chunked(&self) -> bool {
        chunked(self.option)
    }

    pub(crate) fn owned_requirements(&self) -> Option<BufferRequirements> {
        self.data.as_ref()?;
        Some(BufferRequirements {
            mtu: CHUNK,
            front: 2 + if self.length.is_some() { OVERHEAD } else { 0 },
            rear: OVERHEAD
                + if self.option & OPT_GLOBAL_PADDING != 0 {
                    MAX_PADDING
                } else {
                    0
                },
        })
    }

    pub(crate) fn seal_owned(&mut self, buffer: &mut StreamBuffer) -> io::Result<()> {
        let (padding, mask) = match self.shake.as_mut() {
            Some(shake) => (shake.padding(), shake.mask()),
            None => (0, 0),
        };
        let data = self
            .data
            .as_mut()
            .ok_or_else(|| invalid_data("not an AEAD body"))?;

        if let Some(length) = self.length.as_mut() {
            // The authenticated length covers `payload + padding`: the only thing the device adds is
            // the body tag, so this value is known before the body is sealed, which is what lets both
            // AEADs travel in one submission.
            let payload_len = buffer.len();
            let field_len = 2 + OVERHEAD;
            let value = u16::try_from(payload_len + padding)
                .map_err(|_| invalid_data("chunk too long"))?;
            buffer.prepend(field_len)?[..2].copy_from_slice(&value.to_be_bytes());

            let data_nonce = data.next_nonce();
            let len_nonce = length.next_nonce();
            let (body_tag, len_tag) = {
                let slice = buffer.as_mut_slice();
                let (head, tail) = slice.split_at_mut(field_len);
                let plain = head.get_mut(..2).ok_or_else(|| invalid_data("buffer"))?;
                let body = tail
                    .get_mut(..payload_len)
                    .ok_or_else(|| invalid_data("buffer"))?;
                seal_pair(
                    &mut data.key,
                    data_nonce,
                    body,
                    &mut length.key,
                    len_nonce,
                    plain,
                )?
            };

            buffer.append(OVERHEAD)?.copy_from_slice(&body_tag);
            rand::rng().fill(buffer.append(padding)?);
            buffer
                .as_mut_slice()
                .get_mut(2..field_len)
                .ok_or_else(|| invalid_data("buffer"))?
                .copy_from_slice(&len_tag);
            return Ok(());
        }

        let data_nonce = data.next_nonce();
        let tag = data.key.seal(data_nonce, &[], buffer.as_mut_slice())?;
        buffer.append(OVERHEAD)?.copy_from_slice(&tag);
        rand::rng().fill(buffer.append(padding)?);
        let total = buffer.len();
        let value = u16::try_from(total).map_err(|_| invalid_data("chunk too long"))? ^ mask;
        buffer.prepend(2)?.copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    /// Appends the frame for one chunk to `out`.
    pub(crate) fn seal(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let Some(mut cfb) = self.cfb.take() else {
            return self.frame(payload, out);
        };
        let sealed = cfb.seal(out, |plain| self.frame(payload, plain));
        self.cfb = Some(cfb);
        sealed
    }

    fn frame(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if self.length.is_some() {
            return self.frame_authenticated(payload, out);
        }
        let start = out.len();
        let (padding, mask) = match self.shake.as_mut() {
            Some(shake) => (shake.padding(), shake.mask()),
            None => (0, 0),
        };
        out.resize(start + 2, 0);
        let body_start = out.len();
        if self.security == Security::Legacy {
            out.extend_from_slice(&fnv1a(payload).to_be_bytes());
        }
        let payload_start = out.len();
        out.extend_from_slice(payload);
        if let Some(data) = self.data.as_mut() {
            let region = out
                .get_mut(payload_start..)
                .ok_or_else(|| invalid_data("buffer"))?;
            let nonce = data.next_nonce();
            let tag = data.key.seal(nonce, &[], region)?;
            out.extend_from_slice(&tag);
        }
        let sealed = out.len() - body_start;
        let pad_at = out.len();
        out.resize(pad_at + padding, 0);
        if let Some(pad) = out.get_mut(pad_at..) {
            rand::rng().fill(pad);
        }
        let total = sealed + padding;
        let value = u16::try_from(total).map_err(|_| invalid_data("chunk too long"))? ^ mask;
        let field = out
            .get_mut(start..body_start)
            .ok_or_else(|| invalid_data("buffer"))?;
        field.copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    /// Authenticated-length frame. The length covers `payload + padding`, and the body tag is the
    /// only device-produced input to it, so the body and the length field are submitted together as
    /// one batch -- one ioctl per record instead of two.
    fn frame_authenticated(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let (padding, _mask) = match self.shake.as_mut() {
            Some(shake) => (shake.padding(), shake.mask()),
            None => (0, 0),
        };
        let start = out.len();
        let field_len = 2 + OVERHEAD;
        let value = u16::try_from(payload.len() + padding)
            .map_err(|_| invalid_data("chunk too long"))?;
        out.resize(start + field_len + payload.len(), 0);
        out[start..start + 2].copy_from_slice(&value.to_be_bytes());
        out[start + field_len..].copy_from_slice(payload);

        let data = self
            .data
            .as_mut()
            .ok_or_else(|| invalid_data("not an AEAD body"))?;
        let length = self
            .length
            .as_mut()
            .ok_or_else(|| invalid_data("no length AEAD"))?;
        let data_nonce = data.next_nonce();
        let len_nonce = length.next_nonce();
        let (body_tag, len_tag) = {
            let (head, tail) = out.split_at_mut(start + field_len);
            let plain = head
                .get_mut(start..start + 2)
                .ok_or_else(|| invalid_data("buffer"))?;
            let body = tail
                .get_mut(..payload.len())
                .ok_or_else(|| invalid_data("buffer"))?;
            seal_pair(&mut data.key, data_nonce, body, &mut length.key, len_nonce, plain)?
        };
        out.extend_from_slice(&body_tag);
        let pad_at = out.len();
        out.resize(pad_at + padding, 0);
        rand::rng().fill(&mut out[pad_at..]);
        out[start + 2..start + field_len].copy_from_slice(&len_tag);
        Ok(())
    }
}

pub(crate) struct Frame {
    pub(crate) sealed: usize,
    pub(crate) padding: usize,
}

pub(crate) enum Chunk {
    Data(Range<usize>),
    End,
}

pub(crate) struct BodyDecoder {
    security: Security,
    option: u8,
    data: Option<DataAead>,
    length: Option<LengthAead>,
    shake: Option<Shake>,
}

impl BodyDecoder {
    pub(crate) fn new(request: &Request, key: &[u8; 16], iv: &[u8; 16]) -> io::Result<Self> {
        let security = request.security;
        let authenticated = request.option & OPT_AUTH_LENGTH != 0;
        Ok(BodyDecoder {
            security,
            option: request.option,
            data: security
                .is_aead()
                .then(|| DataAead::new(security, key, iv))
                .transpose()?,
            length: (authenticated && chunked(request.option))
                .then(|| LengthAead::new(security, request))
                .transpose()?,
            shake: if chunked(request.option) {
                Shake::new(iv, request.option, authenticated)
            } else {
                None
            },
        })
    }

    pub(crate) fn chunked(&self) -> bool {
        chunked(self.option)
    }

    pub(crate) fn length_bytes(&self) -> usize {
        if self.length.is_some() {
            2 + OVERHEAD
        } else {
            2
        }
    }

    pub(crate) fn parse_length(&mut self, field: &mut [u8]) -> io::Result<Frame> {
        let (sealed_and_padding, padding) = if let Some(length) = self.length.as_mut() {
            length
                .open(field)
                .map_err(|_| invalid_data("bad length chunk"))?;
            let value = field
                .get(..2)
                .and_then(|head| head.first_chunk::<2>().copied())
                .ok_or_else(|| invalid_data("bad length chunk"))?;
            let padding = self.shake.as_mut().map_or(0, Shake::padding);
            (usize::from(u16::from_be_bytes(value)) + OVERHEAD, padding)
        } else {
            let value = field
                .first_chunk::<2>()
                .copied()
                .ok_or_else(|| invalid_data("bad length chunk"))?;
            let (padding, mask) = match self.shake.as_mut() {
                Some(shake) => (shake.padding(), shake.mask()),
                None => (0, 0),
            };
            (usize::from(u16::from_be_bytes(value) ^ mask), padding)
        };
        let sealed = sealed_and_padding
            .checked_sub(padding)
            .ok_or_else(|| invalid_data("bad length chunk"))?;
        Ok(Frame { sealed, padding })
    }

    /// Decrypts the sealed part of a frame in place.
    pub(crate) fn open(&mut self, sealed: &mut [u8]) -> io::Result<Chunk> {
        let len = sealed.len();
        if let Some(data) = self.data.as_mut() {
            let plain = data.open(sealed)?;
            return Ok(if plain == 0 {
                Chunk::End
            } else {
                Chunk::Data(0..plain)
            });
        }
        if self.security == Security::Legacy {
            let (check, rest) = sealed
                .split_first_chunk::<4>()
                .ok_or_else(|| invalid_data("bad chunk"))?;
            if fnv1a(rest) != u32::from_be_bytes(*check) {
                return Err(invalid_data("vmess: invalid chunk checksum"));
            }
            return Ok(if rest.is_empty() {
                Chunk::End
            } else {
                Chunk::Data(4..len)
            });
        }
        Ok(if len == 0 {
            Chunk::End
        } else {
            Chunk::Data(0..len)
        })
    }
}

pub(crate) fn legacy_response_decryptor(key: &[u8; 16], iv: &[u8; 16]) -> io::Result<CfbDecryptor> {
    CfbDecryptor::new(key, iv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_depends_on_every_path_element() {
        let a = kdf(b"key", "salt", &[b"one"]);
        assert_ne!(a, kdf(b"key", "salt", &[b"two"]));
        assert_ne!(a, kdf(b"key", "salt", &[]));
        assert_eq!(a, kdf(b"key", "salt", &[b"one"]));
    }

    #[test]
    fn sha256_parts_match_the_reference_across_block_boundaries() {
        for length in [0, 1, 55, 56, 63, 64, 65, 127, 128, 1024] {
            let input: Vec<_> = (0..length).map(|n| (n % 251) as u8).collect();
            let expected: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&input).into();
            for split in [0, length / 2, length] {
                assert_eq!(
                    sha256_parts(&[&input[..split], &[], &input[split..]]),
                    expected
                );
            }
        }
    }

    type Pair = (BodyEncoder, BodyDecoder, Option<CfbDecryptor>);

    fn pair(
        security: Security,
        target: &crate::vmess::header::RequestTarget,
        options: crate::vmess::header::RequestOptions,
    ) -> Pair {
        let request = Request::new(security, target, options);
        let encoder = BodyEncoder::new(&request, &request.key, &request.nonce).unwrap();
        let cfb = (security == Security::Legacy)
            .then(|| legacy_response_decryptor(&request.key, &request.nonce).unwrap());
        let decoder = BodyDecoder::new(&request, &request.key, &request.nonce).unwrap();
        (encoder, decoder, cfb)
    }

    fn read_back(
        decoder: &mut BodyDecoder,
        cfb: &mut Option<CfbDecryptor>,
        wire: &mut [u8],
    ) -> Option<Vec<u8>> {
        if let Some(cfb) = cfb.as_mut() {
            cfb.decrypt(wire).unwrap();
        }
        let head = decoder.length_bytes();
        let (field, rest) = wire.split_at_mut(head);
        let frame = decoder.parse_length(field).unwrap();
        let (sealed, _pad) = rest.split_at_mut(frame.sealed);
        match decoder.open(sealed).unwrap() {
            Chunk::Data(range) => Some(sealed[range].to_vec()),
            Chunk::End => None,
        }
    }

    #[test]
    fn every_security_round_trips_a_chunk() {
        use concord_common::Address;

        use crate::vmess::header::{RequestOptions, RequestTarget};

        let tcp = RequestTarget::Tcp(Address::new("example.com", 443));
        let udp = RequestTarget::Udp(Address::new("example.com", 443));
        for (security, target, global_padding, authenticated_length) in [
            (Security::Aes128Gcm, &tcp, false, false),
            (Security::Aes128Gcm, &tcp, true, false),
            (Security::Aes128Gcm, &tcp, true, true),
            (Security::Chacha20Poly1305, &tcp, false, true),
            (Security::Chacha20Poly1305, &tcp, true, false),
            (Security::None, &udp, false, false),
            (Security::Legacy, &tcp, false, false),
        ] {
            let options = RequestOptions {
                global_padding,
                authenticated_length,
            };
            let (mut encoder, mut decoder, mut cfb) = pair(security, target, options);
            for text in [&b"first"[..], b"second chunk", b""] {
                let mut wire = Vec::new();
                encoder.seal(text, &mut wire).unwrap();
                let got = read_back(&mut decoder, &mut cfb, &mut wire);
                if text.is_empty() {
                    assert!(got.is_none(), "{security:?} end marker");
                } else {
                    assert_eq!(got.as_deref(), Some(text), "{security:?}");
                }
            }
        }
    }

    #[test]
    fn owned_aead_chunks_preserve_wire_nonces_padding_and_payload_storage() {
        use concord_common::Address;
        use concord_common::stream_buffer::ReadBufferOptions;

        use crate::vmess::header::{RequestOptions, RequestTarget};

        let tcp = RequestTarget::Tcp(Address::new("example.com", 443));
        for security in [Security::Aes128Gcm, Security::Chacha20Poly1305] {
            for global_padding in [false, true] {
                for authenticated_length in [false, true] {
                    let request = Request::new(
                        security,
                        &tcp,
                        RequestOptions {
                            global_padding,
                            authenticated_length,
                        },
                    );
                    let mut scalar =
                        BodyEncoder::new(&request, &request.key, &request.nonce).unwrap();
                    let mut owned =
                        BodyEncoder::new(&request, &request.key, &request.nonce).unwrap();
                    let mut decoder =
                        BodyDecoder::new(&request, &request.key, &request.nonce).unwrap();
                    let requirements = owned.owned_requirements().unwrap();
                    for length in [1, 127, 128, CHUNK - 1, CHUNK] {
                        let payload: Vec<_> = (0..length).map(|n| (n % 251) as u8).collect();
                        let options =
                            ReadBufferOptions::for_copy(Default::default(), requirements).unwrap();
                        let mut buffer = options.take();
                        buffer.spare_mut()[..length].copy_from_slice(&payload);
                        buffer.advance(length).unwrap();
                        let payload_pointer = buffer.as_slice().as_ptr();
                        let mut expected = Vec::new();
                        scalar.seal(&payload, &mut expected).unwrap();
                        owned.seal_owned(&mut buffer).unwrap();
                        assert_eq!(
                            buffer.as_slice().as_ptr().wrapping_add(requirements.front),
                            payload_pointer
                        );
                        assert_eq!(buffer.len(), expected.len());
                        let sealed_end = requirements.front + length + OVERHEAD;
                        assert_eq!(&buffer.as_slice()[..sealed_end], &expected[..sealed_end]);
                        let mut wire = buffer.as_slice().to_vec();
                        assert_eq!(
                            read_back(&mut decoder, &mut None, &mut wire).unwrap(),
                            payload
                        );
                    }
                    let mut end = Vec::new();
                    owned.seal(&[], &mut end).unwrap();
                    assert!(read_back(&mut decoder, &mut None, &mut end).is_none());
                }
            }
        }
    }
}
