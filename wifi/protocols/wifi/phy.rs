//! Candidate configuration shared by pre- and post-association IEs. Callers must verify hardware and region
//! limits, actual submission, completion and current channel before publication or TX.
use crate::{Band, Channel, Width, ht, qos};
use Width::*;
use core::num::NonZeroU8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ht,
    Vht,
    He,
}

/// Two bits per stream, with 3 unsupported. Compare only within VHT or HE encoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mcs {
    pub rx: u16,
    pub tx: u16,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub width: Width,
    pub streams: u8,
    pub vht: Option<Mcs>,
    pub he: Option<Mcs>,
    pub he160: Option<Mcs>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub channel: Channel,
    pub mode: Mode,
    /// Local RX and TX directions. HT retains a separate bitmap.
    pub mcs: Option<Mcs>,
}

#[inline(always)]
fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    let (v, _) = bytes.get(offset..)?.split_first_chunk::<2>()?;
    Some(u16::from_le_bytes(*v))
}

impl Mcs {
    #[inline(always)]
    fn read(bytes: &[u8]) -> Option<Self> {
        let m = Self {
            rx: word(bytes, 0)?,
            tx: word(bytes, 2)?,
        };
        (m.rx & 3 != 3 && m.tx & 3 != 3).then_some(m)
    }
    #[inline(always)]
    fn supports(self, required: u16) -> bool {
        (0..8).all(|i| {
            let want = (required >> (2 * i)) & 3;
            let good = |map: u16| {
                let have = (map >> (2 * i)) & 3;
                have != 3 && have >= want
            };
            want == 3 || (good(self.rx) && good(self.tx))
        })
    }
    #[inline(always)]
    fn common(self, a: Self, b: Self, streams: u8) -> Option<Self> {
        let meet = |local: u16, first: u16, next: u16| {
            let mut result = u16::MAX;
            for shift in (0..streams * 2).step_by(2) {
                let x = (local >> shift) & 3;
                let y = (first >> shift) & 3;
                let z = (next >> shift) & 3;
                if x == 3 || y == 3 || z == 3 {
                    break;
                }
                result = (result & !(3 << shift)) | (x.min(y).min(z) << shift);
            }
            result
        };
        let rx = meet(self.rx, a.tx, b.tx);
        let tx = meet(self.tx, a.rx, b.rx);
        (rx & 3 != 3 && tx & 3 != 3).then_some(Self { rx, tx })
    }
}

#[derive(Clone, Copy)]
struct Rates {
    maps: Mcs,
    basic: u16,
}

#[inline(always)]
fn compatible(local: Option<Mcs>, a: Rates, b: Rates, streams: u8) -> Option<Mcs> {
    let m = local?.common(a.maps, b.maps, streams)?;
    (m.supports(a.basic) && m.supports(b.basic)).then_some(m)
}

// Consume unique, complete elements only. Missing, duplicate or unknown extensions can only narrow options.
#[inline(always)]
fn element(mut bytes: &[u8], id: u8, extension: Option<u8>) -> Option<&[u8]> {
    let mut found = None;
    while !bytes.is_empty() {
        let (&[tag, size], rest) = bytes.split_first_chunk::<2>()?;
        let (body, tail) = rest.split_at_checked(usize::from(size))?;
        bytes = tail;
        if tag != id {
            continue;
        }
        let selected = match extension {
            Some(ext) if body.first() == Some(&ext) => body.get(1..)?,
            Some(_) => continue,
            None => body,
        };
        if found.replace(selected).is_some() {
            return None;
        }
    }
    found
}

#[inline(always)]
fn with_center(home: Channel, center: u8, width: Width) -> Option<Channel> {
    let c = Channel {
        width,
        center: NonZeroU8::new(center)?,
        ..home
    };
    c.valid().then_some(c)
}

fn ht_channel(home: Channel, ies: &[u8]) -> Option<Channel> {
    ht::peer(ies, home.primary.get())?;
    let info = word(element(ies, 45, None)?, 0)?;
    let params = *element(ies, 61, None)?.get(1)?;
    if info & 2 == 0 || params & 4 == 0 || (home.band == Band::Ghz2 && info & 0x4000 != 0) {
        return Some(home);
    }
    let p = home.primary.get();
    let center = match params & 3 {
        1 => p.checked_add(2)?,
        3 => p.checked_sub(2)?,
        _ => return Some(home),
    };
    with_center(home, center, Mhz40).or(Some(home))
}

#[inline(always)]
fn vht_channel(ht: Channel, op: &[u8], support: u8) -> Option<Channel> {
    let &[kind, a, b, ..] = op else { return None };
    if kind == 0 {
        return Some(ht);
    }
    if ht.width != Mhz40 {
        return None;
    }
    if kind == 2 && b == 0 && (1..=2).contains(&support) {
        let wide = with_center(ht, a, Mhz160)?;
        return (wide.narrower()?.narrower()? == ht).then_some(wide);
    }
    let half = with_center(ht, a, Mhz80)?;
    if half.narrower()? != ht {
        return None;
    }
    match (kind, a.abs_diff(b)) {
        (1, _) if b == 0 => Some(half),
        (1, 8) if (1..=2).contains(&support) => {
            let wide = with_center(ht, b, Mhz160)?;
            (wide.narrower()? == half).then_some(wide)
        }
        // For 80+80, use the contiguous block containing the primary. The second must neither touch nor
        // overlap it.
        (1 | 3, gap) if gap > 16 && support == 2 => {
            let second = Channel {
                primary: NonZeroU8::new(b.checked_sub(6)?)?,
                ..ht
            };
            with_center(second, b, Mhz80).map(|_| half)
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct Vht {
    channel: Channel,
    rates: Rates,
    op: [u8; 3],
    cap: u32,
}

#[inline(always)]
fn vht(ht: Channel, ies: &[u8], strict_basic: bool) -> Option<Vht> {
    if ht.band != Band::Ghz5 {
        return None;
    }
    let cap = element(ies, 191, None)?;
    let op = element(ies, 192, None)?;
    if cap.len() != 12 || op.len() != 5 {
        return None;
    }
    let support = (cap[0] >> 2) & 3;
    // Keep HT pending separate verification of extended NSS and bandwidth coupling.
    if support == 3 || cap[3] & 0xc0 != 0 {
        return None;
    }
    let maps = Mcs {
        rx: word(cap, 4)?,
        tx: word(cap, 8)?,
    };
    let rates = Rates {
        maps,
        basic: word(op, 3)?,
    };
    if maps.rx & 3 == 3 || maps.tx & 3 == 3 || (strict_basic && !maps.supports(rates.basic)) {
        return None;
    }
    let cap_bits = u32::from_le_bytes([cap[0], cap[1], cap[2], cap[3]]);
    Some(Vht {
        channel: vht_channel(ht, op, support)?,
        rates,
        op: [op[0], op[1], op[2]],
        cap: cap_bits,
    })
}

#[derive(Clone, Copy)]
struct He<'a> {
    width: Width,
    base: Rates,
    wide: Option<Rates>,
    header: &'a [u8; 17],
    rts_thres: u16,
    pe_duration: u8,
    bss_color: u8,
}

#[inline(always)]
fn he<'a>(ht: Channel, vht: Option<Vht>, ies: &'a [u8], strict: bool) -> Option<He<'a>> {
    if ht.band == Band::Ghz5 && vht.is_none() {
        return None;
    }
    let cap = element(ies, 255, Some(35))?;
    let op = element(ies, 255, Some(36))?;
    let (header, mut tail) = cap.split_first_chunk::<17>()?;
    let (oper, mut extra) = op.split_first_chunk::<6>()?;
    let basic = word(oper, 4)?;
    if oper[2] & 2 != 0 {
        return None;
    } // No regulatory or operational authorization for 6 GHz yet.
    if oper[1] & 0x40 != 0 {
        let (v, rest) = extra.split_first_chunk::<3>()?;
        if strict && *v != vht?.op {
            return None;
        }
        if ht.band != Band::Ghz5 {
            return None;
        }
        extra = rest;
    }
    let co_hosted = usize::from(oper[1] & 0x80 != 0);
    if strict {
        if extra.len() != co_hosted {
            return None;
        }
    } else if extra.len() < co_hosted {
        return None;
    }
    let flags = header[6];
    let base = Rates {
        maps: Mcs::read(tail)?,
        basic,
    };
    // Linux net/mac80211/mlme.c:696-740 exempts only all-zero basic_mcs_set in non-strict mode (e.g. some
    // hotspots). Check nonzero requirements against the AP's own capabilities.
    if (strict || basic != 0) && !base.maps.supports(basic) {
        return None;
    }
    tail = tail.get(4..)?;
    let mut wide = None;
    if flags & 8 != 0 {
        wide = Mcs::read(tail).map(|maps| Rates { maps, basic });
        tail = tail.get(4..)?;
    }
    if flags & 16 != 0 {
        tail = tail.get(4..)?;
    }
    let bytes = if header[12] & 0x80 != 0 {
        let h = *tail.first()?;
        let elements = ((h & 0x78).count_ones() as usize) * usize::from(1 + (h & 7));
        (7 + 6 * elements).div_ceil(8)
    } else {
        0
    };
    if strict {
        if tail.len() != bytes {
            return None;
        }
    } else if tail.len() < bytes {
        return None;
    }
    let width = match ht.band {
        Band::Ghz2 if flags & 2 != 0 => Mhz40,
        Band::Ghz5 if flags & 4 != 0 && wide.is_some() => Mhz160,
        Band::Ghz5 if flags & 4 != 0 => Mhz80,
        _ => Mhz20,
    };
    let op_word = u16::from_le_bytes([oper[0], oper[1]]);
    Some(He {
        width,
        base,
        wide,
        header,
        rts_thres: (op_word >> 4) & 0x3ff,
        pe_duration: oper[0] & 7,
        bss_color: oper[3],
    })
}

struct Offer<'a> {
    ht: Channel,
    vht: Option<Vht>,
    he: Option<He<'a>>,
}
impl<'a> Offer<'a> {
    fn parse(home: Channel, bytes: &'a [u8], response: bool) -> Option<Self> {
        let kind = qos::decode(bytes, None)?;
        if kind == 0 || (response && kind != 2) {
            return None;
        }
        let ht = ht_channel(home, bytes)?;
        let vht = vht(ht, bytes, true);
        Some(Self {
            ht,
            vht,
            he: he(ht, vht, bytes, true),
        })
    }
    fn maximum(&self) -> Channel {
        self.vht.map_or(self.ht, |v| v.channel)
    }
}

fn he_rates(a: He, b: He, width: Width, local: Limits) -> Option<Mcs> {
    if a.width < width || b.width < width {
        return None;
    }
    let base = compatible(local.he, a.base, b.base, local.streams)?;
    if width == Mhz160 {
        compatible(local.he160, a.wide?, b.wide?, local.streams)
    } else {
        Some(base)
    }
}

/// Select the widest common contiguous block with every subchannel authorized. Prefer HE at equal width.
/// The caller verifies address and session for discovery and successful association response from the same
/// BSS.
pub fn propose(
    home: Channel,
    beacon: &[u8],
    response: &[u8],
    local: Limits,
    allowed: impl Fn(Channel) -> bool,
) -> Option<Proposal> {
    if !home.valid()
        || home.width != Mhz20
        || home.band == Band::Ghz6
        || !(1..=8).contains(&local.streams)
    {
        return None;
    }
    let a = Offer::parse(home, beacon, false)?;
    let b = Offer::parse(home, response, true)?;
    let (mut x, mut y) = (a.maximum(), b.maximum());
    while x.width > y.width {
        x = x.narrower()?;
    }
    while y.width > x.width {
        y = y.narrower()?;
    }
    while x != y {
        x = x.narrower()?;
        y = y.narrower()?;
    }
    loop {
        if x.width <= local.width && x.covered(&allowed) {
            let vht = a
                .vht
                .zip(b.vht)
                .and_then(|(aa, bb)| compatible(local.vht, aa.rates, bb.rates, local.streams));
            if (x.band == Band::Ghz2 || vht.is_some())
                && let Some(mcs) =
                    a.he.zip(b.he)
                        .and_then(|(aa, bb)| he_rates(aa, bb, x.width, local))
            {
                return Some(Proposal {
                    channel: x,
                    mode: Mode::He,
                    mcs: Some(mcs),
                });
            }
            if let Some(mcs) = vht {
                return Some(Proposal {
                    channel: x,
                    mode: Mode::Vht,
                    mcs: Some(mcs),
                });
            }
            if x.width <= a.ht.width && x.width <= b.ht.width {
                return Some(Proposal {
                    channel: x,
                    mode: Mode::Ht,
                    mcs: None,
                });
            }
        }
        x = x.narrower()?;
    }
}

/// Compact HT/VHT/HE capabilities from beacons or association replies for shared caching and intersection
/// with local and regional limits.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PeerOffer {
    pub ht_channel: u32,
    pub vht_channel: u32,
    pub vht_cap: u32,
    pub ht_cap: u16,
    pub vht_rx: u16,
    pub vht_tx: u16,
    pub vht_basic: u16,
    pub he_rx: u16,
    pub he_tx: u16,
    pub he_basic: u16,
    pub he_rts_thres: u16,
    pub ht_mcs: [u8; 2],
    pub ht_ampdu: u8,
    pub ht_valid: u8,
    pub vht_op: [u8; 3],
    pub vht_valid: u8,
    pub he_mac: [u8; 6],
    pub he_phy: [u8; 11],
    pub he_pe_duration: u8,
    pub he_bss_color: u8,
    pub he_width: u8,
    pub he_valid: u8,
    pub he_pad: [u8; 3],
}

/// Vendor-neutral negotiated link PHY. Define `*_rx_mcs` and `*_tx_mcs` from the local perspective.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkPhy {
    pub channel: u32,
    pub vht_cap: u32,
    pub ht_cap: u16,
    pub vht_rx_mcs: u16,
    pub vht_tx_mcs: u16,
    pub he_rx_mcs: u16,
    pub he_tx_mcs: u16,
    pub he_rts_thres: u16,
    pub mode: u8,
    pub streams: u8,
    pub ht_ampdu: u8,
    pub ht_mcs: [u8; 2],
    pub peer_rx_nss: u8,
    pub he_mac: [u8; 6],
    pub he_phy: [u8; 11],
    pub he_pe_duration: u8,
    pub he_bss_color: u8,
    pub pad: [u8; 3],
}

impl Default for LinkPhy {
    fn default() -> Self {
        Self {
            channel: 0,
            vht_cap: 0,
            ht_cap: 0,
            vht_rx_mcs: u16::MAX,
            vht_tx_mcs: u16::MAX,
            he_rx_mcs: u16::MAX,
            he_tx_mcs: u16::MAX,
            he_rts_thres: 0,
            mode: 0,
            streams: 1,
            ht_ampdu: 0,
            ht_mcs: [0, 0],
            peer_rx_nss: 1,
            he_mac: [0; 6],
            he_phy: [0; 11],
            he_pe_duration: 0,
            he_bss_color: 0,
            pad: [0; 3],
        }
    }
}

impl LinkPhy {
    #[inline(always)]
    pub fn legacy(home: Channel) -> Self {
        Self {
            channel: home.encode(),
            ..Self::default()
        }
    }
}

/// Local HT, VHT and HE declarations. Width and streams only restrict declared capabilities.
#[repr(C)]
pub struct LocalPhy {
    pub vht_flags: u32,
    pub ht20: [u16; 2],
    pub ht40: [u16; 2],
    pub ht_enabled: u8,
    pub ht_ampdu: u8,
    pub he_mac: [u8; 6],
    pub he_phy: [u8; 11],
    pub reserved: u8,
    pub vht: Mcs,
    pub he: Mcs,
}

/// Local settings already advertised to the AP. Keep separate from candidate Limits to preserve
/// capabilities beyond rate maps.
#[derive(Clone, Copy)]
pub struct Association<'a> {
    pub device: &'a LocalPhy,
    pub width: Width,
    pub streams: u8,
    pub vht: bool,
    pub he: bool,
}

impl Mcs {
    #[inline(always)]
    pub fn limited(self, streams: u8) -> Option<Self> {
        let unused = match streams {
            1 => 0xfffc,
            2 => 0xfff0,
            _ => return None,
        };
        (self.rx & 3 != 3 && self.tx & 3 != 3).then_some(Self {
            rx: self.rx | unused,
            tx: self.tx | unused,
        })
    }
}

impl LocalPhy {
    /// The host stack supports up to 80 MHz and 3895-byte MPDUs.
    #[inline(always)]
    fn vht_flags(&self, wide80: bool, streams: u8) -> u32 {
        let mut mask: u32 = 0x3380_0010;
        let rx_stbc = ((self.vht_flags >> 8) & 7).min(u32::from(streams));
        if wide80 {
            mask |= 0x20;
        }
        if streams >= 2 {
            mask |= 0x80;
        }
        (self.vht_flags & mask) | (rx_stbc << 8)
    }

    #[inline(always)]
    pub fn vht_offer(&self, wide80: bool, streams: u8) -> Option<[u8; 14]> {
        let mcs = self.vht.limited(streams)?;
        let mut ie = [0u8; 14];
        ie[0] = 191;
        ie[1] = 12;
        ie[2..6].copy_from_slice(&self.vht_flags(wide80, streams).to_le_bytes());
        ie[6..8].copy_from_slice(&mcs.rx.to_le_bytes());
        ie[10..12].copy_from_slice(&mcs.tx.to_le_bytes());
        Some(ie)
    }

    /// Share supported field ranges with the parser and filter by band. Omit PPE and extended bandwidth
    /// blocks.
    #[inline(always)]
    pub fn he_offer(&self, band: Band, max_width: u8, streams: u8) -> Option<[u8; 24]> {
        let mcs = self.he.limited(streams)?;
        let width = match (band, max_width) {
            (Band::Ghz2 | Band::Ghz5, 20) => Mhz20,
            (Band::Ghz2 | Band::Ghz5, 40) => Mhz40,
            (Band::Ghz5, 80) => Mhz80,
            _ => return None,
        };
        let (mac, phy) = mask_he_caps(band, width, streams >= 2, self.he_mac, self.he_phy);
        let mut ie = [0u8; 24];
        ie[0] = 255;
        ie[1] = 22;
        ie[2] = 35;
        ie[3..9].copy_from_slice(&mac);
        ie[9..20].copy_from_slice(&phy);
        ie[20..22].copy_from_slice(&mcs.rx.to_le_bytes());
        ie[22..24].copy_from_slice(&mcs.tx.to_le_bytes());
        Some(ie)
    }
}

#[inline(always)]
fn ht_channel_detail(home: Channel, ies: &[u8], max_streams: u8) -> Option<(Channel, ht::Detail)> {
    let detail = ht::inspect_detail(ies, home.primary.get(), max_streams).ok()?;
    let info = detail.flags;
    let params = *element(ies, 61, None)?.get(1)?;
    if info & 2 == 0 || params & 4 == 0 || (home.band == Band::Ghz2 && info & 0x4000 != 0) {
        return Some((home, detail));
    }
    let p = home.primary.get();
    let center = match params & 3 {
        1 => p.checked_add(2)?,
        3 => p.checked_sub(2)?,
        _ => return Some((home, detail)),
    };
    Some((with_center(home, center, Mhz40).unwrap_or(home), detail))
}

impl PeerOffer {
    #[inline(always)]
    pub fn parse_into(home: Channel, ies: &[u8], response: bool, out: &mut Self) {
        *out = Self::default();
        if !home.valid() || home.width != Mhz20 || home.band == Band::Ghz6 {
            return;
        }
        let Some(kind) = qos::decode(ies, None) else {
            return;
        };
        if kind == 0 || (response && kind != 2) {
            return;
        }
        let Some((ht_ch, detail)) = ht_channel_detail(home, ies, 2) else {
            return;
        };
        out.ht_channel = ht_ch.encode();
        out.ht_cap = detail.flags;
        out.ht_mcs = detail.mcs;
        out.ht_ampdu = detail.ampdu;
        out.ht_valid = if detail.basic_2ss { 2 } else { 1 };
        // Linux net/mac80211/mlme.c relaxes unusual VHT basic_mcs_set in non-strict mode. HE permits only
        // the all-zero exception. Enforce nonzero HE limits in he() and negotiation.
        let parsed_vht = vht(ht_ch, ies, false);
        if let Some(v) = parsed_vht {
            out.vht_channel = v.channel.encode();
            out.vht_cap = v.cap;
            out.vht_rx = v.rates.maps.rx;
            out.vht_tx = v.rates.maps.tx;
            out.vht_basic = v.rates.basic;
            out.vht_op = v.op;
            out.vht_valid = 1;
        }
        if let Some(h) = he(ht_ch, parsed_vht, ies, false) {
            out.he_rx = h.base.maps.rx;
            out.he_tx = h.base.maps.tx;
            out.he_basic = h.base.basic;
            out.he_rts_thres = h.rts_thres;
            out.he_mac.copy_from_slice(&h.header[..6]);
            out.he_phy.copy_from_slice(&h.header[6..17]);
            out.he_pe_duration = h.pe_duration;
            out.he_bss_color = h.bss_color;
            out.he_width = match h.width {
                Mhz160 => 160,
                Mhz80 => 80,
                Mhz40 => 40,
                Mhz20 => 20,
            };
            out.he_valid = 1;
        }
    }

    #[inline(always)]
    pub fn parse(home: Channel, ies: &[u8], response: bool) -> Self {
        let mut out = Self::default();
        Self::parse_into(home, ies, response, &mut out);
        out
    }

    #[inline(always)]
    fn vht_rates(self) -> Option<(Channel, Rates)> {
        if self.vht_valid == 0 {
            return None;
        }
        Some((
            Channel::decode(self.vht_channel)?,
            Rates {
                maps: Mcs {
                    rx: self.vht_rx,
                    tx: self.vht_tx,
                },
                basic: self.vht_basic,
            },
        ))
    }

    #[inline(always)]
    fn he_rates(self) -> Option<(Width, Rates)> {
        if self.he_valid == 0 {
            return None;
        }
        let width = match self.he_width {
            160 => Mhz160,
            80 => Mhz80,
            40 => Mhz40,
            20 => Mhz20,
            _ => return None,
        };
        let maps = Mcs {
            rx: self.he_rx,
            tx: self.he_tx,
        };
        (maps.rx & 3 != 3 && maps.tx & 3 != 3).then_some((
            width,
            Rates {
                maps,
                basic: self.he_basic,
            },
        ))
    }

    #[inline(always)]
    pub fn he_compatible(self, streams: u8, local: Mcs) -> bool {
        let Some((_, rates)) = self.he_rates() else {
            return false;
        };
        let cap = streams.min(2);
        let Some(common) = local.common(rates.maps, rates.maps, cap) else {
            return false;
        };
        rates.basic == 0 || common.supports(rates.basic)
    }
}

#[inline(always)]
fn nss_from_map(map: u16, limit: u8) -> u8 {
    let mut n = 0u8;
    for i in 0..limit.min(8) {
        if (map >> (2 * i)) & 3 == 3 {
            break;
        }
        n += 1;
    }
    n.max(1)
}

#[inline(always)]
fn mask_he_caps(band: Band, width: Width, tx_stbc: bool, mac: [u8; 6], phy: [u8; 11]) -> ([u8; 6], [u8; 11]) {
    let m = [
        mac[0] & 0x01, // HTC_HE
        mac[1] & 0x0c, // TF_MAC_PAD_DUR_MASK
        mac[2] & 0x08, // BSR
        mac[3] & 0x1a, // OMI_CONTROL | MAX_AMPDU_LEN_EXP_MASK
        mac[4] & 0x04, // BQR with AMSDU_IN_AMPDU disabled.
        0,
    ];
    let p0_mask = match band {
        Band::Ghz2 => 0x20 | if width >= Mhz40 { 0x02 } else { 0 },
        // 5 GHz shares one bit for 40/80. When capped at 40, avoid advertising 80 and limit HE to 20.
        Band::Ghz5 => 0x40 | if width >= Mhz80 { 0x04 } else { 0 },
        Band::Ghz6 => 0,
    };
    let p = [
        phy[0] & p0_mask,
        phy[1] & 0x7f, // PREAMBLE_PUNC_RX | DEVICE_CLASS_A | LDPC | SU_1xLTF_0_8US_GI
        phy[2] & if tx_stbc { 0x0e } else { 0x0a }, // NDP_4xLTF_3_2US | STBC_RX_LE80 | [STBC_TX_LE80]
        phy[3] & 0x3f, // DCM TX/RX
        0,
        0,
        phy[6] & 0x20, // PARTIAL_BW_EXT_RANGE
        phy[7] & 0x06, // POWER_BOOST_FACTOR | SU_MU_4xLTF_0_8US_GI
        phy[8] & (0xd1 | if band == Band::Ghz2 && width >= Mhz40 { 0x02 } else { 0 }),
        phy[9] & if (phy[9] & 0xc0) == 0xc0 { 0x3f } else { 0xff }, // SIGB>16 | NON_TRIG_CQI | 1024QAM_LT242 | FULL_BW_SU_MU_SIGB | valid NOMINAL_PKT_PADDING
        0,
    ];
    (m, p)
}

// LinkPhy describes the peer. Keep peer TX STBC only if locally decodable. HT and VHT RX streams are
// numeric counts, not bitmasks to AND with local RX.
#[inline(always)]
fn stbc_mask(ours: u32, rx: u32) -> u32 {
    let tx = if ours & rx != 0 { 0x80 } else { 0 };
    tx | if ours & 0x80 != 0 { rx } else { 0 }
}

#[inline(always)]
fn peer_he(
    response: &PeerOffer,
    band: Band,
    local: Association<'_>,
    mac: [u8; 6],
    phy: [u8; 11],
) -> ([u8; 6], [u8; 11]) {
    // Preserve peer trigger padding, maximum aggregation exponent and nominal packet padding. Intersect
    // shared switches only. Keep both peer STBC directions until matching opposite capabilities. Peer TX
    // STBC is independent of local TX streams.
    let (m, p) = mask_he_caps(band, local.width, true, response.he_mac, response.he_phy);
    let result_mac = [m[0] & mac[0], m[1], m[2] & mac[2], m[3] & (mac[3] | 0x18), m[4] & mac[4], 0];
    let pair = |v: u8| ((v & 4) << 1) | ((v & 8) >> 1);
    // Match each DCM modulation limit and stream count to the opposite direction.
    let dcm = |a: u8, b: u8| {
        let max = (a & 3).min(b & 3);
        if max == 0 { 0 } else { max | (a & b & 4) }
    };
    let mut result = [
        p[0] & phy[0],
        p[1] & phy[1],
        p[2] & ((phy[2] & 2) | pair(phy[2])),
        dcm(p[3], phy[3] >> 3) | (dcm(p[3] >> 3, phy[3]) << 3),
        0, 0,
        p[6] & phy[6],
        p[7] & phy[7],
        (p[8] & phy[8] & 0x3f) | (p[8] & 0xc0).min(phy[8] & 0xc0),
        p[9] & (0xc0 | (phy[9] & 0x33) | pair(phy[9])),
        0,
    ];
    if result[3] == 0 {
        result[8] &= 0x3f;
    }
    (result_mac, result)
}

/// Write common beacon, response, local and regional capabilities into the caller's `LinkPhy`. Narrow width
/// or fall back to VHT, HT or legacy rates as needed.
#[inline(always)]
pub fn negotiate_into(
    home: Channel,
    beacon: &PeerOffer,
    response: &PeerOffer,
    local: Association<'_>,
    allowed: impl Fn(Channel) -> bool,
    out: &mut LinkPhy,
) {
    *out = LinkPhy::legacy(home);
    let device = local.device;
    let Some(ht) = ht::offer_flags(device, local.width >= Mhz40, local.streams) else {
        return;
    };
    if !home.valid()
        || home.width != Mhz20
        || home.band == Band::Ghz6
        || beacon.ht_valid == 0
        || response.ht_valid == 0
        || beacon.ht_valid > local.streams
        || response.ht_valid > local.streams
    {
        return;
    }
    let (Some(a_ht), Some(b_ht)) = (
        Channel::decode(beacon.ht_channel),
        Channel::decode(response.ht_channel),
    ) else {
        return;
    };
    if a_ht.band != home.band
        || a_ht.primary != home.primary
        || b_ht.band != home.band
        || b_ht.primary != home.primary
    {
        return;
    }
    let mcs0 = beacon.ht_mcs[0] & response.ht_mcs[0];
    if mcs0 == 0 {
        return;
    }
    let mcs1 = if local.streams >= 2 {
        beacon.ht_mcs[1] & response.ht_mcs[1]
    } else {
        0
    };
    let ht_streams = if mcs1 != 0 { 2 } else { 1 };
    let a_vht = beacon.vht_rates();
    let b_vht = response.vht_rates();
    let a_he = beacon.he_rates();
    let b_he = response.he_rates();
    let (mut x, mut y) = (a_vht.map_or(a_ht, |(c, _)| c), b_vht.map_or(b_ht, |(c, _)| c));
    while x.width > y.width {
        let Some(next) = x.narrower() else {
            return;
        };
        x = next;
    }
    while y.width > x.width {
        let Some(next) = y.narrower() else {
            return;
        };
        y = next;
    }
    while x != y {
        let (Some(nx), Some(ny)) = (x.narrower(), y.narrower()) else {
            return;
        };
        x = nx;
        y = ny;
    }
    let vht_mcs = a_vht.zip(b_vht).and_then(|((_, a), (_, b))| {
        local.vht.then_some(device.vht)?.common(a.maps, b.maps, local.streams)
    });
    let he_mcs = a_he.zip(b_he).and_then(|((aw, a), (bw, b))| {
        if !local.he || (home.band == Band::Ghz5 && vht_mcs.is_none()) {
            return None;
        }
        let m = device.he.common(a.maps, b.maps, local.streams)?;
        ((a.basic == 0 || m.supports(a.basic)) && (b.basic == 0 || m.supports(b.basic)))
            .then_some((m, aw.min(bw)))
    });
    let (mac, phy) = mask_he_caps(home.band, local.width, local.streams >= 2, device.he_mac, device.he_phy);
    // Advertise HE width up to the request limit. AP operation at 40 can still use common advertised 40/80
    // support.
    let he_wide = phy[0] & if home.band == Band::Ghz2 { 2 } else { 4 } != 0;
    loop {
        if x.width <= local.width
            && (x.width == Mhz20 || (ht & 2 != 0 && (he_mcs.is_none() || he_wide)))
            && x.covered(&allowed)
        {
            let symmetric = if x.width >= Mhz40 { 0x0063 } else { 0x0021 };
            let ht_mask = 0x000c | (ht & symmetric) | (stbc_mask(ht.into(), 0x0300) as u16);
            let ht_cap = response.ht_cap & ht_mask;
            let vht_cap = if vht_mcs.is_some() {
                let ours = device.vht_flags(x.width >= Mhz80, local.streams);
                response.vht_cap & (0x3380_0000 | (ours & 0x30) | stbc_mask(ours, 0x0700))
            } else {
                0
            };
            if x.width <= Mhz80 && let Some((he_mcs, width)) = he_mcs && width >= x.width {
                let (he_mac, he_phy) = peer_he(response, x.band, local, mac, phy);
                let he_peer_rx = nss_from_map(he_mcs.tx, local.streams);
                let he_our_rx = nss_from_map(he_mcs.rx, local.streams);
                let (vht_rx, vht_tx) = vht_mcs.map_or((u16::MAX, u16::MAX), |v| (v.rx, v.tx));
                out.channel = x.encode();
                out.vht_cap = vht_cap;
                out.ht_cap = ht_cap;
                out.vht_rx_mcs = vht_rx;
                out.vht_tx_mcs = vht_tx;
                out.he_rx_mcs = he_mcs.rx;
                out.he_tx_mcs = he_mcs.tx;
                out.he_rts_thres = response.he_rts_thres;
                out.mode = 3;
                out.streams = he_peer_rx.max(he_our_rx);
                out.ht_ampdu = response.ht_ampdu;
                out.ht_mcs = [mcs0, mcs1];
                out.peer_rx_nss = he_peer_rx;
                out.he_mac = he_mac;
                out.he_phy = he_phy;
                out.he_pe_duration = response.he_pe_duration;
                out.he_bss_color = response.he_bss_color;
                return;
            }
            if let Some(mcs) = vht_mcs {
                // Match local TX to peer RX and retain each side's receive stream count independently.
                let peer_rx_nss = nss_from_map(mcs.tx, local.streams);
                let our_rx_nss = nss_from_map(mcs.rx, local.streams);
                out.channel = x.encode();
                out.vht_cap = vht_cap;
                out.ht_cap = ht_cap;
                out.vht_rx_mcs = mcs.rx;
                out.vht_tx_mcs = mcs.tx;
                out.mode = 2;
                out.streams = peer_rx_nss.max(our_rx_nss);
                out.ht_ampdu = response.ht_ampdu;
                out.ht_mcs = [mcs0, mcs1];
                out.peer_rx_nss = peer_rx_nss;
                return;
            }
            if x.width <= a_ht.width && x.width <= b_ht.width {
                out.channel = x.encode();
                out.ht_cap = ht_cap;
                out.mode = 1;
                out.streams = ht_streams;
                out.ht_ampdu = response.ht_ampdu;
                out.ht_mcs = [mcs0, mcs1];
                out.peer_rx_nss = ht_streams;
                return;
            }
        }
        let Some(next) = x.narrower() else {
            return;
        };
        x = next;
    }
}

#[inline(always)]
pub fn negotiate(
    home: Channel,
    beacon: &PeerOffer,
    response: &PeerOffer,
    local: Association<'_>,
    allowed: impl Fn(Channel) -> bool,
) -> LinkPhy {
    let mut out = LinkPhy::default();
    negotiate_into(home, beacon, response, local, allowed, &mut out);
    out
}

/// Standard HT/VHT peer capabilities from system cache requests or announcements, excluding vendor fields.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct DirectPeerCaps {
    pub vht_cap: u32,
    pub ht_cap: u16,
    pub vht_rx: u16,
    pub vht_tx: u16,
    pub ht_mcs: [u8; 2],
    pub ht_ampdu: u8,
    pub ht_valid: u8,
    pub vht_valid: u8,
    pub pad: u8,
}

impl DirectPeerCaps {
    #[inline(always)]
    pub fn parse_ies_into(ht_ie: &[u8], vht_ie: &[u8], out: &mut Self) {
        out.vht_cap = 0;
        out.ht_cap = 0;
        out.vht_rx = u16::MAX;
        out.vht_tx = u16::MAX;
        out.ht_mcs = [0, 0];
        out.ht_ampdu = 0;
        out.ht_valid = 0;
        out.vht_valid = 0;
        out.pad = 0;
        if ht_ie.len() == 28 && ht_ie[0] == 45 && ht_ie[1] == 26 {
            let lo = ht_ie[2];
            let hi = ht_ie[3];
            let mcs0 = ht_ie[5];
            let mcs1 = ht_ie[6];
            if mcs0 != 0 && (lo & 12) != 8 {
                out.ht_cap = u16::from_le_bytes([lo, hi]);
                out.ht_ampdu = ht_ie[4] & 31;
                out.ht_mcs = [mcs0, mcs1];
                out.ht_valid = 1;
            }
        }
        if out.ht_valid == 1 && vht_ie.len() == 14 && vht_ie[0] == 191 && vht_ie[1] == 12 {
            let cap = &vht_ie[2..14];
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
    }
}

/// Combine peer capabilities with `LocalPhy` and actual window `target` in `LinkPhy`. Follow STA rate,
/// stream and directional STBC rules. Never use VHT at 2.4 GHz.
#[inline(always)]
pub fn negotiate_direct_into(
    target: Channel,
    peer: &DirectPeerCaps,
    local: &LocalPhy,
    max_streams: u8,
    allow_vht: bool,
    out: &mut LinkPhy,
) {
    *out = LinkPhy::legacy(target);
    if !target.valid()
        || target.band == Band::Ghz6
        || target.width > Mhz80
        || !(1..=2).contains(&max_streams)
        || peer.ht_valid == 0
        || peer.ht_mcs[0] == 0
    {
        return;
    }
    let streams = max_streams.min(2);
    let want_vht = target.band == Band::Ghz5 && allow_vht && peer.vht_valid != 0;
    let vht_mcs = if want_vht {
        let maps = Mcs {
            rx: peer.vht_rx,
            tx: peer.vht_tx,
        };
        local.vht.common(maps, maps, streams)
    } else {
        None
    };
    // At 5 GHz 80 MHz, if either side lacks VHT, narrow to HT 40/20 containing the primary as required by
    // LinkPhy::validFor.
    let mut ch = target;
    if vht_mcs.is_none() {
        while ch.width > Mhz40 {
            let Some(next) = ch.narrower() else {
                return;
            };
            ch = next;
        }
        if ch.width == Mhz40 && (peer.ht_cap & 2 == 0) {
            let Some(next) = ch.narrower() else {
                return;
            };
            ch = next;
        }
    }
    let wide40 = ch.width >= Mhz40 && (peer.ht_cap & 2 != 0);
    let Some(mut ht_ours) = ht::offer_flags(local, wide40, streams) else {
        return;
    };
    if ch.width >= Mhz40 && (ht_ours & 2 == 0) {
        if vht_mcs.is_some() {
            return;
        }
        while ch.width > Mhz20 {
            let Some(next) = ch.narrower() else {
                return;
            };
            ch = next;
        }
        let Some(narrow) = ht::offer_flags(local, false, streams) else {
            return;
        };
        ht_ours = narrow;
    }
    let mcs0 = peer.ht_mcs[0];
    let mcs1 = if streams >= 2 { peer.ht_mcs[1] } else { 0 };
    let ht_streams = if mcs1 != 0 { 2 } else { 1 };
    let symmetric = if ch.width >= Mhz40 { 0x0063 } else { 0x0021 };
    let ht_mask = 0x000c | (ht_ours & symmetric) | (stbc_mask(ht_ours.into(), 0x0300) as u16);
    let ht_cap = peer.ht_cap & ht_mask;
    if let Some(mcs) = vht_mcs {
        let ours = local.vht_flags(ch.width >= Mhz80, streams);
        let vht_cap = peer.vht_cap & (0x3380_0000 | (ours & 0x30) | stbc_mask(ours, 0x0700));
        let peer_rx_nss = nss_from_map(mcs.tx, streams);
        let our_rx_nss = nss_from_map(mcs.rx, streams);
        out.channel = ch.encode();
        out.vht_cap = vht_cap;
        out.ht_cap = ht_cap;
        out.vht_rx_mcs = mcs.rx;
        out.vht_tx_mcs = mcs.tx;
        out.mode = 2;
        out.streams = peer_rx_nss.max(our_rx_nss);
        out.ht_ampdu = peer.ht_ampdu;
        out.ht_mcs = [mcs0, mcs1];
        out.peer_rx_nss = peer_rx_nss;
        return;
    }
    out.channel = ch.encode();
    out.ht_cap = ht_cap;
    out.mode = 1;
    out.streams = ht_streams;
    out.ht_ampdu = peer.ht_ampdu;
    out.ht_mcs = [mcs0, mcs1];
    out.peer_rx_nss = ht_streams;
}
