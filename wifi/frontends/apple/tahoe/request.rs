//! Borrow requests only during synchronous calls. The host model and kernel share parsing and copy their
//! own fields.
#![forbid(unsafe_code)]

use whateverair_core::{Error, management::unicast};

pub const INPUT: usize = 0x1550;

pub trait Consumer {
    fn target(&mut self, name: &[u8]) -> Result<(), Error>;
    fn channel(&mut self, primary: u8, active: bool) -> Result<(), Error>;
}

pub struct Header {
    pub caller: u32,
    pub bssid: Option<[u8; 6]>,
    pub mode: u32,
    pub explicit: bool,
}

#[inline(always)]
pub(crate) fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let sub = bytes.get(offset..offset + 4).ok_or(Error::Invalid)?;
    Ok(u32::from_le_bytes(
        sub.try_into().map_err(|_| Error::Invalid)?,
    ))
}

#[inline(always)]
fn ssid(bytes: &[u8], offset: usize) -> Result<&[u8], Error> {
    let length = word(bytes, offset)? as usize;
    if length > 32 {
        return Err(Error::Invalid);
    }
    bytes
        .get(offset + 4..offset + 4 + length)
        .ok_or(Error::Invalid)
}

#[inline(always)]
pub fn parse<T: Consumer>(
    raw: &[u8],
    begin: impl FnOnce(&Header) -> Result<T, Error>,
) -> Result<(Header, T), Error> {
    if raw.len() != INPUT {
        return Err(Error::Invalid);
    }
    let mode = word(raw, 0x40)?;
    let count = word(raw, 0x54)? as usize;
    let names = word(raw, 0x1318)? as usize;
    if !(1..=4).contains(&mode) || count > 400 || names > 10 {
        return Err(Error::Invalid);
    }
    let address: [u8; 6] = raw[0x14..0x1a].try_into().map_err(|_| Error::Invalid)?;
    let specified = address != [0; 6] && address != [0xff; 6];
    if specified && !unicast(&address) {
        return Err(Error::Invalid);
    }
    let header = Header {
        caller: word(raw, 0)?,
        bssid: specified.then_some(address),
        mode,
        explicit: count != 0,
    };
    let mut out = begin(&header)?;
    let legacy = ssid(raw, 0x1c)?;
    if !legacy.is_empty() {
        out.target(legacy)?;
    }
    for entry in raw[0x131c..].as_chunks::<56>().0.iter().take(names) {
        let version = word(entry, 0)?;
        let name = ssid(entry, 4)?;
        if version != 1 && (version != 0 || !name.is_empty()) {
            return Err(Error::Invalid);
        }
        out.target(name)?;
    }
    for entry in raw[0x58..0x1318].as_chunks::<12>().0.iter().take(count) {
        let primary = word(entry, 4)?;
        let flags = word(entry, 8)?;
        // Require explicit 20 MHz primaries to distinguish overlapping 6 GHz and 2.4 GHz channel numbers.
        let band = if primary <= 14 { 0x8 } else { 0x10 };
        if word(entry, 0)? != 1
            || !(1..=196).contains(&primary)
            || flags & 0x2018 != band
            || flags & 0xc07 != 2
        {
            continue;
        }
        // On 25G332 active scans including AutoJoin mark band and 20 MHz without ACTIVE (0x80). Respect
        // request mode (2 passive), per-channel DFS (0x100) and regional restrictions.
        out.channel(primary as u8, flags & 0x100 == 0)?;
    }
    Ok((header, out))
}
