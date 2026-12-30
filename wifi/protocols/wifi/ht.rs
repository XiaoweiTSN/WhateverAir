//! HT capability parsing and association advertisement. Devices supply optional fields by bandwidth and
//! stream count.
#![forbid(unsafe_code)]

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Ht {
    flags: u16,
    ampdu: u8,
    pub mask: u8,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Detail {
    pub flags: u16,
    pub ampdu: u8,
    pub mcs: [u8; 2],
    pub basic_2ss: bool,
}

/// Use local declarations for width and streams selected at request time throughout negotiation.
#[inline(always)]
pub(crate) fn offer_flags(local: &crate::phy::LocalPhy, wide40: bool, streams: u8) -> Option<u16> {
    if local.ht_enabled != 1 || !(1..=2).contains(&streams) {
        return None;
    }
    let modes = if wide40 { local.ht40 } else { local.ht20 };
    let flags = if streams == 2 { modes[1] } else { modes[0] };
    let mut mask: u16 = 0x002d; // SMPS, SGI_20, LDPC
    // RX_STBC encodes a two-bit stream count. Narrow it numerically.
    let rx_stbc = ((flags >> 8) & 3).min(u16::from(streams));
    if wide40 && flags & 2 != 0 {
        mask |= 0x0042; // SUP_WIDTH_20_40, SGI_40
    }
    if streams >= 2 {
        mask |= 0x0080; // TX_STBC
    }
    Some((flags & mask) | (rx_stbc << 8))
}

/// MCS 0 through 7 per stream.
#[inline(always)]
pub fn offer(local: &crate::phy::LocalPhy, wide40: bool, streams: u8) -> Option<[u8; 28]> {
    let flags = offer_flags(local, wide40, streams)?;
    let mut ie = [0u8; 28];
    ie[0] = 45;
    ie[1] = 26;
    ie[2..4].copy_from_slice(&flags.to_le_bytes());
    ie[4] = local.ht_ampdu & 31;
    ie[5] = 0xff;
    if streams >= 2 {
        ie[6] = 0xff;
    }
    ie[17] = 1; // IEEE80211_HT_MCS_TX_DEFINED
    Some(ie)
}

// Probe and negotiation share validation. Zero means no sample yet. One permits HT20.
#[repr(u8)]
pub enum Rejection {
    NoCapability = 2,
    NoOperation,
    Truncated,
    ReservedSmps,
    NoCommonMcs,
    Primary,
    BasicMcs,
    Capability,
    Operation,
}

#[inline]
pub fn peer(ies: &[u8], primary: u8) -> Option<Ht> {
    inspect(ies, primary).ok()
}

#[inline]
pub fn inspect(ies: &[u8], primary: u8) -> Result<Ht, Rejection> {
    let d = inspect_detail(ies, primary, 1)?;
    Ok(Ht {
        flags: d.flags & 0x2c,
        ampdu: d.ampdu,
        mask: d.mcs[0],
    })
}

#[inline(always)]
pub fn inspect_detail(mut ies: &[u8], primary: u8, max_streams: u8) -> Result<Detail, Rejection> {
    use Rejection::*;
    let mut cap = None;
    let mut basic_2ss = None;
    while !ies.is_empty() {
        let (&[id, size], rest) = ies.split_first_chunk::<2>().ok_or(Truncated)?;
        let (body, tail) = rest.split_at_checked(usize::from(size)).ok_or(Truncated)?;
        ies = tail;
        match id {
            45 => {
                let &[lo, hi, factor, mask0, mask1, ..] = body else {
                    return Err(Capability);
                };
                if cap.is_some() || body.len() != 26 {
                    return Err(Capability);
                }
                if mask0 == 0 {
                    return Err(NoCommonMcs);
                }
                if (lo & 12) == 8 {
                    return Err(ReservedSmps);
                }
                cap = Some(Detail {
                    flags: u16::from_le_bytes([lo, hi]),
                    ampdu: factor & 31,
                    mcs: [mask0, if max_streams >= 2 { mask1 } else { 0 }],
                    basic_2ss: false,
                });
            }
            61 => {
                if basic_2ss.is_some() || body.len() != 22 {
                    return Err(Operation);
                }
                if body.first() != Some(&primary) {
                    return Err(Primary);
                }
                let basic = body.get(7..).ok_or(Operation)?;
                if max_streams < 2 {
                    if basic.iter().any(|&b| b != 0) {
                        return Err(BasicMcs);
                    }
                    basic_2ss = Some(false);
                } else {
                    if basic.get(1..).ok_or(Operation)?.iter().any(|&b| b != 0) {
                        return Err(BasicMcs);
                    }
                    basic_2ss = Some(basic[0] != 0);
                }
            }
            _ => {}
        }
    }
    let mut ht = cap.ok_or(NoCapability)?;
    let needs_2ss = basic_2ss.ok_or(NoOperation)?;
    if needs_2ss && ht.mcs[1] == 0 {
        return Err(BasicMcs);
    }
    ht.basic_2ss = needs_2ss;
    Ok(ht)
}
