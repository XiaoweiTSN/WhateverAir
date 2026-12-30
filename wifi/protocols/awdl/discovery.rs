//! AWDL announcements and monotonic microseconds without system objects, peer selection, radio operations
//! or borrowed pointers. Layout cross-checked against public owly service announcements.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Timing {
    pub epoch: u64,
    pub number: u16,
    pub period: u16,
    pub presence: u8,
    pub step: u8,
    pub count: u8,
    pub reserved: u8,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Phase {
    pub start: u64,
    pub end: u64,
    pub number: u16,
    pub counter: u16,
    pub down: u16,
    pub index: u8,
    pub reserved: u8,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Reference {
    pub master: [u8; 6],
    pub counter: u16,
    pub period: u16,
    pub down: u16,
    pub presence: u8,
    pub kind: u8,
}

/// Extract 16 primary channels and operating classes from outer TLV 18 (global OpClass encoding 3).
/// Preserve empty slots. Set valid=0 on missing, malformed, duplicate or unsupported input without inner
/// fallback.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct PeerSequence {
    pub valid: u8,
    pub count: u8,
    pub step: u8,
    pub reserved: u8,
    pub channels: [u8; 16],
    pub classes: [u8; 16],
}

impl Timing {
    /// Compute only the current window. Empty slots consume time. Counters and clocks wrap independently.
    #[inline]
    pub fn phase(self, now: u64) -> Option<Phase> {
        let unit = u64::from(self.period) * 1024;
        let span = unit * u64::from(self.presence);
        let step = u16::from(self.step);
        let entries = u16::from(self.count);
        if !(8..=64).contains(&self.period)
            || !(1..=63).contains(&self.presence)
            || !(1..=32).contains(&entries)
            || step == 0
        {
            return None;
        }
        let elapsed = now.checked_sub(self.epoch)?;
        let within = elapsed.checked_rem(span)?;
        let start = now - within;
        let number = self
            .number
            .wrapping_add((elapsed - within).checked_div(unit)? as u16);
        // The 25G332 START consumer reads at most 16 entries.
        Some(Phase {
            start,
            end: start.checked_add(span)?,
            number,
            counter: number.wrapping_add(within.checked_div(unit)? as u16),
            index: number
                .checked_rem(entries * step)?
                .checked_div(step)?
                .min(15) as u8,
            down: ((span - within).div_ceil(1024)) as u16,
            reserved: 0,
        })
    }

    /// The caller matched the selected sync peer. Adjust phase without importing its channel plan.
    #[inline]
    pub fn follow(self, r: &Reference, received: u64) -> Option<Self> {
        if r.presence == 0 || r.presence != self.presence || r.period != self.period || r.down == 0
        {
            return None;
        }
        let span = u32::from(r.period) * u32::from(r.presence);
        let elapsed = span.checked_sub(u32::from(r.down))?;
        let epoch = received.checked_sub(u64::from(elapsed) * 1024)?;
        let number = r.counter - r.counter.checked_rem(u16::from(r.presence))?;
        let aligned = Self {
            epoch,
            number,
            ..self
        };
        aligned.phase(received)?;
        Some(aligned)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Slot {
    pub channel: u8,
    pub class: u8,
}

impl Slot {
    // TLV 4 encoding 1 covers primary 20/40 MHz via center and sideband. TLV 18 uses primary and operating
    // class. 25G332 parseAwdlChanSeqFromSyncParamsTLV subtracts or adds 2. Distinguish empty slots from
    // header padding.
    #[inline]
    fn inner(self) -> Option<[u8; 2]> {
        let ch = self.channel;
        if ch == 0 {
            return Some([0, 0]);
        }
        let band = if ch <= 14 { 0x20 } else { 0x10 };
        let lower = match self.class {
            83 | 116 | 119 | 122 | 126 => true,
            84 | 117 | 120 | 123 | 127 => false,
            128 if ch >= 149 => (ch - 149) % 8 == 0,
            128 if ch >= 36 => (ch - 36) % 8 == 0,
            _ => return Some([band | 0x0b, ch]),
        };
        if lower {
            Some([band | 0x0d, ch.checked_add(2)?])
        } else {
            Some([band | 0x0e, ch.checked_sub(2)?])
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct Announcement {
    pub timing: Timing,
    pub local: [u8; 6],
    pub master: [u8; 6],
    pub bssid: [u8; 6],
    pub master_channel: u8,
    pub kind: u8,
    pub interval: u16,
    pub extension: u16,
    pub sequence: u16,
    pub slots: [Slot; 16],
    pub common: u16,
    pub extensions: [u8; 4],
}

#[inline]
fn tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[id, lo, hi], tail) = bytes.split_first_chunk::<3>()?;
    let size = u16::from_le_bytes([lo, hi]) as usize;
    let (content, remaining) = tail.split_at_checked(size)?;
    Some((id, content, remaining))
}

#[inline]
pub fn template_valid(mut bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 2304 {
        return false;
    }
    while !bytes.is_empty() {
        let Some((id, _, rest)) = tlv(bytes) else {
            return false;
        };
        // Generate synchronization and both channel sequences from one committed plan.
        if matches!(id, 4 | 18) {
            return false;
        }
        bytes = rest;
    }
    true
}

/// Diagnostic shape checks only. Count each field once per announcement regardless of duplicates. Never
/// authorize entries here.
#[inline]
pub fn rate_elements(mut bytes: &[u8]) -> u8 {
    let mut bits = 0;
    while let Some((id, value, rest)) = tlv(bytes) {
        match id {
            7 if (3..=28).contains(&value.len()) => bits |= 1,
            17 if value.len() >= 14 && value.starts_with(&[191, 12]) => bits |= 2,
            _ => {}
        }
        bytes = rest;
    }
    bits
}

const SIGNATURE: [u8; 6] = [127, 0, 23, 242, 8, 16];
fn station(bytes: &[u8; 6]) -> bool {
    bytes[0] & 1 == 0 && *bytes != [0; 6]
}

/// Return sync parameters and unpadded frame length. The caller strips FCS and checks addresses and BSSID
/// separately.
#[inline]
pub fn inspect(frame: &[u8]) -> Option<(Reference, usize)> {
    let (h, mut bytes) = frame.split_first_chunk::<40>()?;
    if frame.len() > 2304
        || h[0] != 0xd0
        || h[1] & 0xc7 != 0
        || h[22] & 15 != 0
        || h[24..30] != SIGNATURE
        || !matches!(h[30], 0 | 3)
        || !station(h[10..16].try_into().ok()?)
    {
        return None;
    }
    let mut result = None;
    let mut channels = false;
    // Per archived MtkAwdlActionFrame.hpp, three zeros can encode an empty TLV. Trim only at complete
    // boundaries to preserve declared zeros and expose truncation.
    let mut end = h.len();
    while bytes.len() >= 3 {
        let (id, v, rest) = tlv(bytes)?;
        bytes = rest;
        if id == 0 && v.is_empty() {
            continue;
        }
        end = frame.len() - rest.len();
        if id == 18 {
            if channels || v.len() < 6 {
                return None;
            }
            channels = true;
        }
        if id != 4 {
            continue;
        }
        // On 25G332 actionFrameReport requires at least 42 bytes of sync data including TLV header. Window
        // numbers alone cannot establish a sequence or calibrate the device.
        let v = v.first_chunk::<39>()?;
        let r = Reference {
            master: v[21..27].try_into().ok()?,
            counter: u16::from_le_bytes([v[29], v[30]]),
            period: u16::from_le_bytes([v[5], v[6]]),
            down: u16::from_le_bytes([v[1], v[2]]),
            presence: v[27],
            kind: h[30],
        };
        if result.is_some()
            || !station(&r.master)
            || !(8..=64).contains(&r.period)
            || !(1..=63).contains(&r.presence)
            || r.down > r.period * u16::from(r.presence)
        {
            return None;
        }
        result = Some(r);
    }
    if frame.len() - end > 8 || bytes.iter().any(|&b| b != 0) {
        return None;
    }
    Some((result?, end))
}

/// Decode outer TLV 18 (global OpClass encoding 3) after inspect. Exclude unsupported bands like 6 GHz
/// despite overlapping primary numbers. Write in place and clear header fields on failure to avoid SIMD
/// stack clearing of 16 bytes on x86_64 kernels.
#[inline]
pub fn read_peer_sequence(frame: &[u8], out: &mut PeerSequence) -> bool {
    out.valid = 0;
    out.count = 0;
    out.step = 0;
    out.reserved = 0;
    let Some((_, mut bytes)) = frame.split_first_chunk::<40>() else {
        return false;
    };
    let mut found = None;
    while !bytes.is_empty() {
        let Some((id, value, rest)) = tlv(bytes) else {
            return false;
        };
        if id == 18 && found.replace(value).is_some() {
            return false;
        }
        bytes = rest;
    }
    let Some(seq) = found else {
        return false;
    };
    let Some((header, slots)) = seq.split_first_chunk::<6>() else {
        return false;
    };
    if header[0] >= 32
        || header[1] != 3
        || header[2] != 0
        || header[3] == 255
        || header[4] != 255
        || header[5] != 255
    {
        return false;
    }
    let count = usize::from(header[0]) + 1;
    let Some((body, pad)) = slots.split_at_checked(count * 2) else {
        return false;
    };
    if pad.len() > 3 || pad.iter().any(|&b| b != 0) {
        return false;
    }
    for slot in body.chunks_exact(2) {
        if !matches!(slot[0], 0 | 255) && slot[1] == 0 {
            return false;
        }
    }
    for index in 0..16 {
        let mut ch_out = 0u8;
        let mut op_out = 0u8;
        if index < count {
            let ch = body[index * 2];
            let op = body[index * 2 + 1];
            if !matches!(ch, 0 | 255)
                && (((81..=84).contains(&op) && (1..=14).contains(&ch))
                    || ((115..=130).contains(&op) && (36..=177).contains(&ch)))
            {
                ch_out = ch;
                op_out = op;
            }
        }
        out.channels[index] = ch_out;
        out.classes[index] = op_out;
    }
    out.valid = 1;
    out.count = count as u8;
    out.step = header[3] + 1;
    true
}

/// Extract standard HT (TLV 7) and VHT (TLV 17) capabilities in place after inspect.
#[inline]
pub fn read_peer_caps(frame: &[u8], out: &mut crate::phy::DirectPeerCaps) -> bool {
    out.vht_cap = 0;
    out.ht_cap = 0;
    out.vht_rx = u16::MAX;
    out.vht_tx = u16::MAX;
    out.ht_mcs = [0, 0];
    out.ht_ampdu = 0;
    out.ht_valid = 0;
    out.vht_valid = 0;
    out.pad = 0;
    let Some((_, mut bytes)) = frame.split_first_chunk::<40>() else {
        return false;
    };
    let mut ht_slice: &[u8] = &[];
    let mut vht_slice: &[u8] = &[];
    while !bytes.is_empty() {
        let Some((id, value, rest)) = tlv(bytes) else {
            return false;
        };
        match id {
            7 if (3..=28).contains(&value.len()) => {
                ht_slice = &value[2..];
            }
            17 if value.len() >= 14 && value[0] == 191 && value[1] == 12 => {
                vht_slice = &value[..14];
            }
            _ => {}
        }
        bytes = rest;
    }
    if !ht_slice.is_empty() {
        let lo = ht_slice[0];
        let hi = if ht_slice.len() > 1 { ht_slice[1] } else { 0 };
        let ampdu = if ht_slice.len() > 2 { ht_slice[2] } else { 0 };
        let mcs0 = if ht_slice.len() > 3 { ht_slice[3] } else { 0 };
        let mcs1 = if ht_slice.len() > 4 { ht_slice[4] } else { 0 };
        if mcs0 != 0 && (lo & 12) != 8 {
            out.ht_cap = u16::from_le_bytes([lo, hi]);
            out.ht_ampdu = ampdu & 31;
            out.ht_mcs = [mcs0, mcs1];
            out.ht_valid = 1;
        }
    }
    if out.ht_valid == 1 && vht_slice.len() == 14 && vht_slice[0] == 191 && vht_slice[1] == 12 {
        let cap = &vht_slice[2..14];
        let support = (cap[0] >> 2) & 3;
        if support != 3 && (cap[3] & 0xc0) == 0 {
            let rx = u16::from_le_bytes([cap[4], cap[5]]);
            let tx = u16::from_le_bytes([cap[8], cap[9]]);
            if rx & 3 != 3 && tx & 3 != 3 {
                out.vht_cap = u32::from_le_bytes([cap[0], cap[1], cap[2], cap[3]]);
                out.vht_rx = rx;
                out.vht_tx = tx;
                out.vht_valid = 1;
            }
        }
    }
    out.ht_valid != 0
}

#[inline]
pub fn peer_sequence(frame: &[u8]) -> PeerSequence {
    let mut out = PeerSequence::default();
    let _ = read_peer_sequence(frame, &mut out);
    out
}

/// Validate all input and capacity before replacing sync fields. Preserve Apple's service, election and
/// sync-tree bytes.
#[inline]
pub fn encode(a: &Announcement, now: u64, template: &[u8], out: &mut [u8]) -> Option<usize> {
    let t = a.timing;
    let f = t.phase(now)?;
    let slot = a.slots.get(usize::from(f.index))?;
    if t.count > 16
        || !matches!(a.kind, 0 | 3)
        || a.sequence > 4095
        || !station(&a.local)
        || !station(&a.master)
        || !station(&a.bssid)
        || slot.channel == 0
        || a.master_channel == 0
        || a.common == 0
        || a.common > t.period
        || a.interval == 0
        || !template_valid(template)
    {
        return None;
    }
    for entry in a.slots.get(..usize::from(t.count))? {
        if entry.channel != 0 && (entry.class == 0 || entry.inner().is_none()) {
            return None;
        }
    }
    // Sixteen slots match interoperable 73/41-byte layouts. Preserve shorter sequences without repetition.
    let count = usize::from(t.count);
    let sync = 41 + 2 * count;
    let seq = 9 + 2 * count;
    // Follow owly crates/owly-awdl/src/tlv.rs and iOS 26.x samples in 4, 5, 18 order. Move existing v1
    // intact after sync or derive it from v2 alone. Preserve system v2 and service bytes.
    let mut src = template;
    let mut existing = None;
    let mut v2 = None;
    while !src.is_empty() {
        let (id, value, rest) = tlv(src)?;
        match id {
            5 if value.len() == 21 && existing.is_none() => {
                existing = Some(template.len() - src.len());
            }
            5 => return None,
            24 if value.len() == 40 => v2 = Some(value),
            _ => {}
        }
        src = rest;
    }
    let has_v1 = existing.is_some() || v2.is_some();
    let size = 46 + sync + seq + template.len() + if existing.is_none() && has_v1 { 24 } else { 0 };
    // Add a 24-byte management header. Hardware appends FCS.
    if size > 24 + 2304 {
        return None;
    }
    let frame = out.get_mut(..size)?;
    let (h, rest) = frame.split_first_chunk_mut::<43>()?;
    let (sync_bytes, rest) = rest.split_at_mut_checked(sync)?;
    let (prefix, slots) = sync_bytes.split_first_chunk_mut::<39>()?;
    let (legacy, rest) = rest.split_at_mut_checked(if has_v1 { 24 } else { 0 })?;
    let (tlvs, tail) = rest.split_at_mut_checked(seq + 3)?;
    let (head, global) = tlvs.split_first_chunk_mut::<9>()?;
    if let Some(offset) = existing {
        legacy.first_chunk_mut::<24>()?.copy_from_slice(template.get(offset..)?.first_chunk::<24>()?);
        let (before, after) = tail.split_at_mut_checked(offset)?;
        let (prefix, full) = template.split_at_checked(offset)?;
        let suffix = full.get(24..)?;
        if before.len() != prefix.len() || after.len() != suffix.len() {
            return None;
        }
        before.copy_from_slice(prefix);
        after.copy_from_slice(suffix);
    } else {
        if let Some(e) = v2 {
            let e = e.first_chunk::<40>()?;
            let v = legacy.first_chunk_mut::<24>()?;
            v.fill(0);
            v[..3].copy_from_slice(&[5,21,0]);
            v[6] = u32::from_le_bytes(e[16..20].try_into().ok()?).min(255) as u8;
            v[8..14].copy_from_slice(&e[..6]);
            v[14..22].copy_from_slice(&e[20..28]);
        }
        if tail.len() != template.len() { return None; }
        tail.copy_from_slice(template);
    }
    h.fill(0);
    h[0] = 0xd0;
    h[4..10].fill(255);
    h[10..16].copy_from_slice(&a.local);
    h[16..22].copy_from_slice(&a.bssid);
    h[22..24].copy_from_slice(&(a.sequence << 4).to_le_bytes());
    h[24..30].copy_from_slice(&SIGNATURE);
    h[30] = a.kind;
    let clock = (now as u32).to_le_bytes();
    h[32..36].copy_from_slice(&clock);
    h[36..40].copy_from_slice(&clock);
    h[40] = 4;
    h[41] = sync as u8;
    prefix.fill(0);
    prefix[0] = slot.channel;
    prefix[1..3].copy_from_slice(&f.down.to_le_bytes());
    prefix[3] = a.master_channel;
    prefix[5..7].copy_from_slice(&t.period.to_le_bytes());
    prefix[7..9].copy_from_slice(&a.interval.to_le_bytes());
    // Three owly iOS 26.x capture sets show 0x1800 and AP alignment 0. The first field is the current TX
    // channel.
    prefix[10] = 0x18;
    prefix[11..13].copy_from_slice(&a.extension.to_le_bytes());
    prefix[13..15].copy_from_slice(&a.common.to_le_bytes());
    let common = a.common.saturating_sub(((now - f.start) / 1024) as u16);
    prefix[15..17].copy_from_slice(&common.to_le_bytes());
    prefix[17..21].copy_from_slice(&a.extensions);
    prefix[21..27].copy_from_slice(&a.master);
    prefix[27] = t.presence;
    prefix[29..31].copy_from_slice(&f.counter.to_le_bytes());
    let last = t.count - 1;
    prefix[33..39].copy_from_slice(&[last, 1, 0, t.step - 1, 255, 255]);
    head.copy_from_slice(&[18, seq as u8, 0, last, 3, 0, t.step - 1, 255, 255]);
    slots.fill(0);
    global.fill(0);
    for ((l, g), s) in slots
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(global.as_chunks_mut::<2>().0.iter_mut())
        .zip(&a.slots)
        .take(count)
    {
        l.copy_from_slice(&s.inner()?);
        if s.channel != 0 {
            g.copy_from_slice(&[s.channel, s.class]);
        }
    }
    Some(size)
}
