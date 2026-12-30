//! Borrow validated, FCS-stripped beacons and probe responses during the callback only. Hardware metadata
//! identifies the RX channel. Do not count adjacent-channel advertisements on this scan channel.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Bss<'a> {
    pub bssid: [u8; 6],
    pub ssid: &'a [u8],
    pub channel: u8,
    /// Corroborate RX metadata with DS or HT primary. Missing declarations prove reception alone.
    pub on_channel: bool,
    pub signal_dbm: i8,
    pub interval: u16,
    pub capability: u16,
    pub ies: &'a [u8],
}

#[inline(always)]
pub fn unicast(addr: &[u8; 6]) -> bool {
    *addr != [0; 6] && addr[0] & 1 == 0
}

/// Omit input bytes from rejection categories. Report mismatched channels only after structural and
/// declaration consistency checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Header,
    Elements,
    Ssid,
    Channel,
}

impl<'a> Bss<'a> {
    #[inline(always)]
    pub fn parse(frame: &'a [u8], primary: u8, signal_dbm: i8) -> Option<Self> {
        Self::checked(frame, primary, signal_dbm).ok()
    }

    #[inline(always)]
    pub fn checked(frame: &'a [u8], primary: u8, signal_dbm: i8) -> Result<Self, Reject> {
        let hdr = frame.first_chunk::<36>().ok_or(Reject::Header)?;
        // Accept complete management frames only. Reject fragments, encryption, DS and extended headers.
        if !matches!(hdr[0], 0x80 | 0x50)
            || hdr[1] & 0xc7 != 0
            || hdr[22] & 0x0f != 0
            || primary == 0
            || signal_dbm >= 0
            || signal_dbm == i8::MIN
        {
            return Err(Reject::Header);
        }
        let bssid = hdr[16..22].try_into().map_err(|_| Reject::Header)?;
        let transmitter = hdr[10..16].try_into().map_err(|_| Reject::Header)?;
        let interval = u16::from_le_bytes([hdr[32], hdr[33]]);
        if !unicast(&bssid) || !unicast(&transmitter) || interval == 0 {
            return Err(Reject::Header);
        }
        let ies = &frame[36..];
        let mut rest = ies;
        let mut ssid = None;
        let (mut ds, mut ht) = (None, None);
        while !rest.is_empty() {
            let (ie, body) = rest.split_first_chunk::<2>().ok_or(Reject::Elements)?;
            let (elem, tail) = body
                .split_at_checked(usize::from(ie[1]))
                .ok_or(Reject::Elements)?;
            match ie[0] {
                0 if elem.len() <= 32 && ssid.is_none() => ssid = Some(elem),
                0 => return Err(Reject::Ssid),
                3 if elem.len() == 1 && ds.is_none() => ds = Some(elem[0]),
                61 if elem.len() == 22 && ht.is_none() => ht = Some(elem[0]),
                3 | 61 => return Err(Reject::Elements),
                _ => {}
            }
            rest = tail;
        }
        let ssid = ssid.ok_or(Reject::Ssid)?;
        // Hidden names may retain their length with zero bytes. Preserve mixed binary names verbatim.
        let ssid = if ssid.iter().all(|b| *b == 0) {
            &[]
        } else {
            ssid
        };
        if ds == Some(0) || ht == Some(0) || (ds.is_some() && ht.is_some() && ds != ht) {
            return Err(Reject::Elements);
        }
        if ds.or(ht).is_some_and(|declared| declared != primary) {
            return Err(Reject::Channel);
        }
        Ok(Self {
            bssid,
            ssid,
            channel: primary,
            on_channel: ds.is_some() || ht.is_some(),
            signal_dbm,
            interval,
            capability: u16::from_le_bytes([hdr[34], hdr[35]]),
            ies,
        })
    }
}
