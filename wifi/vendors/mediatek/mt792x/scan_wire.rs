//! Shared Connac2 scan request and completion fields. The caller zeroes the entire request first.
#![forbid(unsafe_code)]

pub const SIZE: usize = 1186;
pub const DONE: u8 = 0x0d;

pub const fn header(out: &mut [u8; SIZE], wire: u8, bss: u8, active: bool, names: u8) {
    out[0] = wire;
    out[1] = bss;
    out[2] = active as u8;
    out[3] = if names != 0 { 4 } else { 1 };
    out[4] = names;
    out[5] = 2 * active as u8;
    out[6] = 0x20;
    out[7] = 1;
    // Require 1..64 valid channels. Never expand empty lists into full-band scans.
    out[158] = 4;
    out[1185] = (names != 0) as u8;
}

pub const fn channel(out: &mut [u8; SIZE], i: usize, primary: u8) {
    let at = if i < 32 {
        out[159] += 1;
        160 + 2 * i
    } else {
        out[826] += 1;
        830 + 2 * (i - 32)
    };
    out[at] = if primary <= 14 { 1 } else { 2 };
    out[at + 1] = primary;
}

/// Both formats share 348 leading bytes. RX descriptors and MCU headers bound actual length.
#[inline(always)]
pub fn valid_done(event: u8, data: &[u8]) -> bool {
    let Some(h) = data.first_chunk::<17>() else {
        return false;
    };
    event == DONE && matches!(data.len(), 348 | 476) && h[4] <= 64 && h[1] <= 64 && h[16] <= 64
}
