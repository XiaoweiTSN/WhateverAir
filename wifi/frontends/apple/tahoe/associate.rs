//! 25G332 WCL has a fixed header and ten candidate slots. Prefer system order. Ignore unreliable
//! wide-channel center hints and check the AP's advertised primary and regional rules.
#![forbid(unsafe_code)]
use super::rsn_ie::{le, personal};
use whateverair_core::management::unicast;

#[repr(C)]
pub struct Request {
    name: [u8; 32],
    length: u8,
    bssid: [u8; 6],
    channel: u8,
    protection: u8,
    form: u8,
    bytes: u8,
    secret: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<Request>() == 107);

pub enum Reject {
    Invalid,
    Unsupported,
}

pub fn decode(raw: &[u8; 0x2cc], out: &mut Request) -> Result<(), Reject> {
    use Reject::*;
    let word = |offset: usize| {
        let bytes = raw.get(offset..).ok_or(Invalid)?;
        Ok(u32::from_le_bytes(*bytes.first_chunk().ok_or(Invalid)?))
    };
    let lower = word(0x10)?;
    let upper = word(0x14)?;
    let length = word(0x1c)? as usize;
    let key = word(0x44)? as usize;
    let cipher = word(0x48)?;
    let rsn = usize::from(le(&raw[0xd4..]).ok_or(Invalid)?);
    let count = word(0x214)?;
    let bssid = *raw[0x21c..].first_chunk::<6>().ok_or(Invalid)?;
    let spec = le(&raw[0x228..]).ok_or(Invalid)?;
    if !(1..=10).contains(&count)
        || !(1..=32).contains(&length)
        || key > 64
        || rsn > 257
        || !unicast(&bssid)
    {
        return Err(Invalid);
    }
    if lower != 1 || (spec != 0 && !matches!(spec >> 14, 0 | 3)) {
        return Err(Unsupported);
    }
    let material = raw.get(0x50..0x50 + key).ok_or(Invalid)?;
    let (form, protection) = if upper == 0 && key == 0 && rsn == 0 {
        (0, 1)
    } else {
        // Require explicit WPA2-PSK. Never downgrade SAE, enterprise or mandatory PMF to PSK.
        if upper & 8 == 0 || upper & !(2 | 8 | 1024 | 4096) != 0 {
            return Err(Unsupported);
        }
        if rsn != 0 {
            let ie = raw.get(0xd6..0xd6 + rsn).ok_or(Invalid)?;
            let (h, body) = ie.split_first_chunk::<2>().ok_or(Invalid)?;
            if h[0] != 48 || usize::from(h[1]) != body.len() {
                return Err(Invalid);
            }
            personal(body).ok_or(Unsupported)?;
        }
        let kind = match cipher {
            6 | 7 if key == 32 => 2,
            0 | 10 if (8..=63).contains(&key) && material.iter().all(|&b| b != 0) => 1,
            _ => return Err(Unsupported),
        };
        (kind, 2)
    };
    for (to, from) in out.name.iter_mut().zip(raw[0x20..].iter().take(length)) {
        *to = *from
    }
    out.length = length as u8;
    out.bssid = bssid;
    out.channel = if (spec & 0x3800) == 0x1000 {
        spec as u8
    } else {
        0
    };
    out.protection = protection;
    out.form = form;
    out.bytes = key as u8;
    for (to, from) in out.secret.iter_mut().zip(material.iter()) {
        *to = *from
    }
    Ok(())
}
