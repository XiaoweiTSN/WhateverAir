//! Single MSDU and LLC/SNAP without hardware header translation. Check integrity, key generation and port
//! authorization separately.
#![forbid(unsafe_code)]
use crate::station::{self, OPEN, PERSONAL, Profile, Reply};
use whateverair_core::management::unicast;

#[repr(C)]
pub struct Security {
    pn: u64,
    decrypted: u8,
    key: u8,
    valid_pn: u8,
    split: u8,
    pad: [u8; 4],
}

#[repr(C)]
pub struct Replay {
    pn: [[u64; 17]; 5],
    sequence: [u16; 17],
    enabled: u8,
    pad: [u8; 5],
}

impl Replay {
    /// Call only after confirmed key replacement. Retransmitted handshake messages cannot reset RX
    /// counters.
    pub fn install(&mut self, group: bool, id: u8, floor: u64) -> Option<()> {
        if floor >= (1 << 48) || id > 3 || (!group && id != 0) {
            return None;
        }
        let slot = if group { usize::from(id) } else { 4 };
        self.pn.get_mut(slot)?.fill(floor);
        if group {
            // Only one receive GTK is active at once. Reject old slots after rekey even with higher PN.
            self.enabled &= 1 << 4;
        }
        self.enabled |= 1 << slot;
        Some(())
    }
}

const SNAP: [u8; 6] = [170, 170, 3, 0, 0, 0];
const PAE: [u8; 2] = [136, 142];

pub fn send(
    ap: &Profile,
    local: &[u8; 6],
    bytes: &[u8],
    key: bool,
    encrypted: bool,
    seq: u16,
    tid: u8,
    out: &mut [u8],
) -> Option<usize> {
    if !matches!(ap.protection, OPEN | PERSONAL)
        || (encrypted && ap.protection != PERSONAL)
        || (!key && encrypted != (ap.protection == PERSONAL))
    {
        return None;
    }
    let (addr, t, payload) = if key {
        if !(4..=1500).contains(&bytes.len()) {
            return None;
        }
        (&ap.bssid, &PAE, bytes)
    } else {
        let hdr = bytes.first_chunk::<14>()?;
        if bytes.len() > 1518 || hdr[6..12] != *local || hdr[12..14] == PAE || hdr[12] < 6 {
            return None;
        }
        (
            hdr.first_chunk::<6>()?,
            hdr[12..14].first_chunk::<2>()?,
            bytes.get(14..)?,
        )
    };
    let qos = tid < 8;
    if (qos && (key || ap.wmm == 0)) || (!qos && tid != 16) {
        return None;
    }
    let n = (if qos { 34 } else { 32 }) + payload.len();
    let packet = out.get_mut(..n)?;
    station::header(
        packet,
        ap,
        local,
        [if qos { 0x88 } else { 8 }, if encrypted { 0x41 } else { 1 }],
        addr,
        seq,
    )?;
    let (_, mut tail) = packet.split_first_chunk_mut::<24>()?;
    if qos {
        let (control, rest) = tail.split_first_chunk_mut::<2>()?;
        *control = [tid, 0];
        tail = rest;
    }
    let (head, body) = tail.split_first_chunk_mut::<8>()?;
    head[..6].copy_from_slice(&SNAP);
    head[6..8].copy_from_slice(t);
    if body.len() != payload.len() {
        return None;
    }
    body.copy_from_slice(payload);
    Some(n)
}

pub fn read(
    ap: &Profile,
    local: &[u8; 6],
    frame: &[u8],
    sec: &Security,
    replay: &mut Replay,
    preview: bool,
    out: &mut [u8],
) -> Option<Reply> {
    let h = frame.first_chunk::<24>()?;
    if sec.split != 0 || !matches!(ap.protection, OPEN | PERSONAL) {
        return None;
    }
    if !matches!(h[0], 8 | 0x88) {
        if sec.decrypted != 0 {
            return None;
        }
        return station::management_reply(ap, local, frame);
    }
    // Require From DS. Exclude fragments, four-address frames, local echoes and A-MSDU. This path does not
    // negotiate A-MSDU.
    let group = h[4] & 1 != 0;
    let src = h[16..22].first_chunk::<6>()?;
    if h[1] & 7 != 2
        || h[22] & 15 != 0
        || h[10..16] != ap.bssid
        || (!group && h[4..10] != *local)
        || src == local
        || !unicast(src)
    {
        return None;
    }
    let (tid, start) = if h[0] == 0x88 {
        let q = *frame.get(24)?;
        if q & 128 != 0 {
            return None;
        }
        (q & 15, if h[1] & 128 != 0 { 30 } else { 26 })
    } else {
        if h[1] & 128 != 0 {
            return None;
        }
        (16, 24)
    };
    let (llc, body) = frame.get(start..)?.split_first_chunk::<8>()?;
    if llc[..6] != SNAP || llc[6] < 6 || body.len() > 1504 {
        return None;
    }
    let key = llc[6..8] == PAE;
    if key && (group || *src != ap.bssid || body.len() < 4) {
        return None;
    }
    let encrypted = h[1] & 0x40 != 0;
    if (sec.decrypted == 1) != encrypted
        || (encrypted && ap.protection != PERSONAL)
        || (!encrypted && ap.protection == PERSONAL && !key)
    {
        return None;
    }
    let n = if key { body.len() } else { 14 + body.len() };
    let dst = out.get_mut(..n)?;
    let seq = u16::from_le_bytes([h[22], h[23]]) >> 4;
    let last = replay.sequence.get_mut(usize::from(tid))?;
    if encrypted {
        if sec.valid_pn != 1 || sec.pn >= (1 << 48) || sec.key > 3 || (!group && sec.key != 0) {
            return None;
        }
        let slot = if group { usize::from(sec.key) } else { 4 };
        if replay.enabled & (1u8 << slot) == 0 {
            return None;
        }
        let pn = replay.pn.get_mut(slot)?.get_mut(usize::from(tid))?;
        if sec.pn <= *pn {
            return None;
        }
        // Check current key and delivered PN before buffering out-of-order frames. Revalidate fully at
        // delivery.
        if !preview {
            *pn = sec.pn;
        }
    } else if !group && h[1] & 8 != 0 && *last == seq + 1 {
        return None;
    }
    if !group && !preview {
        *last = seq + 1;
    }
    if key {
        dst.get_mut(..body.len())?.copy_from_slice(body);
    } else {
        let (head, payload) = dst.split_first_chunk_mut::<14>()?;
        head[..6].copy_from_slice(&h[4..10]);
        head[6..12].copy_from_slice(src);
        head[12..14].copy_from_slice(&llc[6..8]);
        payload.get_mut(..body.len())?.copy_from_slice(body);
    }
    Some(Reply {
        bytes: n as u16,
        sequence: seq,
        kind: if key { 4 } else { 5 },
        group: u8::from(group),
        tid,
        encrypted: u8::from(encrypted),
        ..Reply::default()
    })
}
