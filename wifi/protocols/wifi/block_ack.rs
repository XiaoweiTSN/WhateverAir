//! HT single-TID immediate Block Ack. Validate management frame ownership and sequence control without
//! mutating sessions.
#![forbid(unsafe_code)]
use crate::station::{self, Profile};

#[derive(Default)]
#[repr(C)]
pub struct Management {
    code: u16,
    timeout: u16,
    head: u16,
    width: u16,
    op: u8,
    tid: u8,
    dialog: u8,
    flags: u8,
}

pub fn read_addresses(
    local: &[u8; 6],
    remote: &[u8; 6],
    bssid: &[u8; 6],
    allow_remote_bssid: bool,
    bytes: &[u8],
) -> Option<Management> {
    let (h, rest) = bytes.split_first_chunk::<24>()?;
    if h[0] != 0xd0
        || h[1] & 0x47 != 0
        || h[22] & 15 != 0
        || h[4..10] != *local
        || h[10..16] != *remote
        || (h[16..22] != *bssid && !(allow_remote_bssid && h[16..22] == *remote))
    {
        return None;
    }
    // Accept four-byte HT Control (+HTC) in HT/HE AP and direct peer management Action frames.
    let body = if h[1] & 0x80 != 0 {
        rest.get(4..)?
    } else {
        rest
    };
    let mut result = Management::default();
    match body {
        [3, 2, lo, hi, r0, r1] if *lo == 0 && hi & 7 == 0 => {
            result.op = 2;
            result.tid = hi >> 4;
            result.flags = (hi >> 3) & 1;
            result.code = u16::from_le_bytes([*r0, *r1]);
        }
        [3, op @ 0..=1, dialog, a, b, c, d, e, f, extra @ ..] => {
            // Validate all optional TLV boundaries after fixed fields, including Wi-Fi 6 ADDBA Extension.
            let mut tail = extra;
            while !tail.is_empty() {
                let n = 2 + usize::from(*tail.get(1)?);
                tail = tail.get(n..)?;
            }
            let first = u16::from_le_bytes([*a, *b]);
            let second = u16::from_le_bytes([*c, *d]);
            let third = u16::from_le_bytes([*e, *f]);
            let params = if *op == 0 {
                if third & 15 != 0 {
                    return None;
                }
                result.head = third >> 4;
                result.timeout = second;
                first
            } else {
                result.timeout = third;
                result.code = first;
                second
            };
            result.op = *op;
            result.dialog = *dialog;
            result.tid = ((params >> 2) & 15) as u8;
            result.flags = (params & 3) as u8;
            result.width = params >> 6;
        }
        _ => return None,
    }
    (result.tid < 8).then_some(result)
}

pub fn read(ap: &Profile, local: &[u8; 6], bytes: &[u8]) -> Option<Management> {
    read_addresses(local, &ap.bssid, &ap.bssid, false, bytes)
}

#[inline(always)]
fn valid_mac(a: &[u8; 6]) -> bool {
    a[0] & 1 == 0 && *a != [0; 6]
}

pub fn write_addresses(
    local: &[u8; 6],
    remote: &[u8; 6],
    bssid: &[u8; 6],
    msg: &Management,
    seq: u16,
    dst: &mut [u8],
) -> Option<usize> {
    if msg.op > 2
        || msg.tid >= 8
        || msg.width > 64
        || msg.head >= 4096
        || !valid_mac(local)
        || !valid_mac(remote)
        || !valid_mac(bssid)
    {
        return None;
    }
    let h = dst.first_chunk_mut::<24>()?;
    h[0] = 0xd0;
    h[1] = 0;
    h[2] = 0;
    h[3] = 0;
    h[4..10].copy_from_slice(remote);
    h[10..16].copy_from_slice(local);
    h[16..22].copy_from_slice(bssid);
    h[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    let tail = dst.get_mut(24..)?;
    let [a, b] = msg.code.to_le_bytes();
    if msg.op == 2 {
        *tail.first_chunk_mut::<6>()? = [3, 2, 0, (msg.tid << 4) | ((msg.flags & 1) << 3), a, b];
        return Some(30);
    }
    // Disable A-MSDU and never echo the peer's A-MSDU bit.
    let [lo, hi] = (2 | (u16::from(msg.tid) << 2) | (msg.width << 6)).to_le_bytes();
    let [t0, t1] = msg.timeout.to_le_bytes();
    let [s0, s1] = (msg.head << 4).to_le_bytes();
    *tail.first_chunk_mut::<9>()? = if msg.op == 0 {
        [3, 0, msg.dialog, lo, hi, t0, t1, s0, s1]
    } else {
        [3, 1, msg.dialog, a, b, lo, hi, t0, t1]
    };
    Some(33)
}

pub fn write(
    ap: &Profile,
    local: &[u8; 6],
    msg: &Management,
    seq: u16,
    dst: &mut [u8],
) -> Option<usize> {
    if msg.op > 2 || msg.tid >= 8 || msg.width > 64 || msg.head >= 4096 {
        return None;
    }
    station::header(dst, ap, local, [0xd0, 0], &ap.bssid, seq)?;
    let tail = dst.get_mut(24..)?;
    let [a, b] = msg.code.to_le_bytes();
    if msg.op == 2 {
        *tail.first_chunk_mut::<6>()? = [3, 2, 0, (msg.tid << 4) | ((msg.flags & 1) << 3), a, b];
        return Some(30);
    }
    let [lo, hi] = (2 | (u16::from(msg.tid) << 2) | (msg.width << 6)).to_le_bytes();
    let [t0, t1] = msg.timeout.to_le_bytes();
    let [s0, s1] = (msg.head << 4).to_le_bytes();
    *tail.first_chunk_mut::<9>()? = if msg.op == 0 {
        [3, 0, msg.dialog, lo, hi, t0, t1, s0, s1]
    } else {
        [3, 1, msg.dialog, a, b, lo, hi, t0, t1]
    };
    Some(33)
}
