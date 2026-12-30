//! 25G332 scan result and completion payloads. The frontend supplies exclusive message slots.
#![forbid(unsafe_code)]

use whateverair_core::{Error, ScanResult, management::Bss};

pub const MAX_MESSAGE: usize = 0x844;

#[inline(always)]
pub fn message<'a>(bss: &Bss<'_>, slot: &'a mut [u8]) -> Result<&'a [u8], Error> {
    if bss.ies.len() > MAX_MESSAGE - 0x44
        || bss.ssid.len() > 32
        || !(1..=196).contains(&bss.channel)
    {
        return Err(Error::Invalid);
    }
    let out = slot.get_mut(..0x44 + bss.ies.len()).ok_or(Error::Invalid)?;
    out[..0x44].fill(0);
    let spec = u16::from(bss.channel) | if bss.channel <= 14 { 0x1000 } else { 0xd000 };
    out[..4].copy_from_slice(&(bss.ies.len() as u32).to_le_bytes());
    out[4..6].copy_from_slice(&spec.to_le_bytes());
    out[6..6 + bss.ssid.len()].copy_from_slice(bss.ssid);
    out[0x26] = bss.ssid.len() as u8;
    out[0x27] = bss.channel;
    out[0x29..0x2f].copy_from_slice(&bss.bssid);
    out[0x30..0x34].copy_from_slice(&i32::from(bss.signal_dbm).to_le_bytes());
    out[0x38..0x3a].copy_from_slice(&bss.interval.to_le_bytes());
    out[0x3a..0x3c].copy_from_slice(&bss.capability.to_le_bytes());
    let flags = 0x4002u32 | if bss.on_channel { 0x40 } else { 0 };
    out[0x40..0x44].copy_from_slice(&flags.to_le_bytes());
    out[0x44..].copy_from_slice(bss.ies);
    Ok(out)
}

/// Caller and generation correlate internally. Event 237 carries IOReturn alone.
#[inline(always)]
pub fn status(result: ScanResult) -> [u8; 4] {
    let value: u32 = match result {
        ScanResult::Complete => 0,
        ScanResult::Stopped | ScanResult::Cancelled => 0xe00002eb,
        ScanResult::TimedOut => 0xe00002d6,
        ScanResult::Failed => 0xe00002bc,
    };
    value.to_le_bytes()
}
