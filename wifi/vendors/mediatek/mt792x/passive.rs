//! System requests passive scans on demand. Host regression also covers four rounds. Domain, channel list
//! and filters share bounds. No BSS creation, active probing or retention of addresses, SSIDs or IEs.
#![forbid(unsafe_code)]

use crate::{
    management::{Bss, Reject},
    scan_wire,
};

pub const CHANNELS: u8 = 11;
pub const DOMAIN_SIZE: usize = 12 + 8 * CHANNELS as usize;

pub const fn domain() -> [u8; DOMAIN_SIZE] {
    let mut d = [0; DOMAIN_SIZE];
    d[0] = b'0';
    d[1] = b'0';
    d[4] = 1; // BW_20M
    d[8] = CHANNELS;
    let mut i = 0;
    while i < CHANNELS {
        let at = 12 + 8 * i as usize;
        d[at] = i + 1;
        d[at + 4] = 2; // IEEE80211_CHAN_NO_IR
        i += 1;
    }
    d
}

const fn request(token: u8, first: u8, last: u8) -> [u8; scan_wire::SIZE] {
    assert!(first > 0 && first <= last && last <= CHANNELS);
    let mut out = [0; scan_wire::SIZE];
    scan_wire::header(&mut out, token, 0, false, 0);
    let mut i = first;
    while i <= last {
        scan_wire::channel(&mut out, (i - first) as usize, i);
        i += 1;
    }
    let mut j = 1110;
    while j < 1116 {
        out[j] = 0xff;
        j += 1;
    }
    out
}

// Choose one of two sets in round three. Exclude overlapping broadcasts in the last round to establish
// fresh RX.
pub const fn requests() -> [[u8; scan_wire::SIZE]; 5] {
    [
        request(1, 1, CHANNELS),
        request(2, 1, CHANNELS),
        request(3, 1, 5),
        request(3, 7, CHANNELS),
        request(4, 1, CHANNELS),
    ]
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Invalid,
    Other,
    Beacon,
    NoSignal,
    BadHeader,
    Event,
    Ack,
    Rejected,
    Done,
    BadEvent,
    FirmwareFault,
    BadElements,
    BadSsid,
    ChannelMismatch,
}

/// Scalars and counters only. event/seq identify the MCU envelope. token belongs to the scan.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub size: u16,
    pub beacons: u16,
    pub probes: u16,
    pub kind: Kind,
    pub channel: u8,
    pub event: u8,
    pub seq: u8,
    pub ext: u8,
    pub command: u8,
    pub token: u8,
    pub completed: u8,
    pub state: u8,
    pub version: u8,
    pub offset: u16,
    pub length: u16,
    pub signal: i8,
    pub reserved: u8,
    // Little-endian status at payload bytes 4..7 in EXT and UNI replies. The waiting command verifies
    // ownership.
    pub status: u32,
}

const _: () = assert!(core::mem::size_of::<Summary>() == 28);
const _: () = assert!(core::mem::offset_of!(Summary, status) == 24);

#[inline(always)]
fn event(frame: &[u8]) -> Summary {
    let mut r = Summary {
        kind: Kind::BadEvent,
        ..Summary::default()
    };
    let Some((h, bytes)) = frame.split_first_chunk::<36>() else {
        return r;
    };
    let len = u16::from_le_bytes([h[24], h[25]]);
    r.event = h[28];
    r.seq = h[29];
    r.ext = h[32];
    r.size = len.saturating_sub(12);
    if len < 12 || usize::from(len) != frame.len() - 24 {
        return r;
    }
    match (r.event, r.ext) {
        (0xf0, _) | (0xed, 0x23) => r.kind = Kind::FirmwareFault,
        // Match gen4m event IDs. Hardware RX and MAC shutdown have yielded eight-byte results.
        (0xed, 0) => {
            if let Ok(ack) = <&[u8; 8]>::try_from(bytes) {
                r.command = ack[0];
                if ack[1..4] != [0; 3] {
                    return r;
                }
                r.status = u32::from_le_bytes([ack[4], ack[5], ack[6], ack[7]]);
                if r.status != 0 {
                    r.kind = Kind::Rejected;
                    return r;
                }
            } else if !bytes.is_empty() {
                return r;
            }
            r.kind = Kind::Ack;
        }
        // mt76_connac_mcu_uni_event cid and status. The waiter handles matching and optional fallback.
        (1, _) => {
            if let Some(ack) = bytes.first_chunk::<8>() {
                r.command = ack[0];
                r.status = u32::from_le_bytes([ack[4], ack[5], ack[6], ack[7]]);
                r.kind = Kind::Event;
            }
        }
        (scan_wire::DONE, _) => {
            if let Some(f) = bytes.first_chunk::<12>() {
                r.token = f[0];
                r.completed = f[4];
                r.state = f[5];
                r.version = f[6];
                r.beacons =
                    u32::from_le_bytes([f[8], f[9], f[10], f[11]]).min(u16::MAX.into()) as u16;
            }
            if scan_wire::valid_done(r.event, bytes) {
                let Some(counts) = bytes.get(212..276) else {
                    return r;
                };
                for &n in counts {
                    r.probes += u16::from(n);
                }
                r.kind = Kind::Done;
            }
        }
        _ => r.kind = Kind::Event,
    }
    r
}

#[inline(always)]
fn normal(frame: &[u8]) -> Option<Summary> {
    let (h, body) = frame.split_first_chunk::<24>()?;
    let g = h[5];
    // Exclude encryption, failed integrity, wrong band, hardware translation, malformed aggregation,
    // oversized and fragmented frames.
    if h[6] & 0x1f != 0
        || h[7] & 0x1e != 0
        || h[9] & 0x20 != 0
        || h[10] & 0x80 != 0
        || h[11] & 0x0b != 0
        || h[16] & 3 != 0
        || g & 0xa0 == 0x80
    {
        return None;
    }
    let channel = h[13];
    if !(1..=CHANNELS).contains(&channel) {
        return None;
    }
    // RXD groups occur in order 4, 1, 2, 3, 5. Group 5 requires 3.
    let prefix = 16 * usize::from(g & 0x40 != 0)
        + 16 * usize::from(g & 8 != 0)
        + 8 * usize::from(g & 0x10 != 0);
    let mut payload = body.get(prefix..)?;
    let mut rcpi = 0;
    if g & 0x20 != 0 {
        let (rxv, rest) = payload.split_first_chunk::<8>()?;
        let pair = if g & 0x80 != 0 {
            let (extended, tail) = rest.split_first_chunk::<72>()?;
            payload = tail;
            [extended[24], extended[25]]
        } else {
            payload = rest;
            [rxv[4], rxv[5]]
        };
        for raw in pair {
            if raw < 220 {
                rcpi = rcpi.max(raw);
            }
        }
    }
    let packet = payload.get(2 * usize::from(h[9] >> 6)..)?;
    let kind = if packet.first() != Some(&0x80) {
        Kind::Other
    } else if rcpi == 0 {
        Kind::NoSignal
    } else if packet.get(4..10) != Some(&[0xff; 6]) {
        Kind::BadHeader
    } else {
        match Bss::checked(packet, channel, (rcpi / 2) as i8 - 110) {
            Ok(bss) => {
                return Some(Summary {
                    kind: Kind::Beacon,
                    channel,
                    offset: (frame.len() - packet.len()) as u16,
                    length: packet.len() as u16,
                    signal: bss.signal_dbm,
                    ..Summary::default()
                });
            }
            Err(Reject::Header) => Kind::BadHeader,
            Err(Reject::Elements) => Kind::BadElements,
            Err(Reject::Ssid) => Kind::BadSsid,
            Err(Reject::Channel) => Kind::ChannelMismatch,
        }
    };
    Some(Summary {
        kind,
        channel,
        ..Summary::default()
    })
}

#[inline(always)]
pub fn inspect(data: &[u8]) -> Summary {
    let Some(h) = data.first_chunk::<4>() else {
        return Summary::default();
    };
    let total = usize::from(u16::from_le_bytes([h[0], h[1]]));
    // Accept only trailing hardware dword padding. Exclude page tails and stale packet bytes.
    if total < 24 || total > data.len() || data.len() - total > 3 || data.len() > 4096 {
        let kind = if h[3] >> 3 == 7 && h[2] & 15 != 1 {
            Kind::BadEvent
        } else {
            Kind::Invalid
        };
        return Summary {
            kind,
            ..Summary::default()
        };
    }
    let frame = &data[..total];
    match (h[3] >> 3, h[2] & 15) {
        (2 | 8, _) | (7, 1) => normal(frame).unwrap_or_default(),
        (7, _) => event(frame),
        _ => Summary {
            kind: Kind::Other,
            ..Summary::default()
        },
    }
}
