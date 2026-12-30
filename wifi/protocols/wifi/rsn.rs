//! WPA2-Personal with CCMP-128 and descriptor version 2 on one device task. Commit handshake progress after
//! actual TX and key installation. Identical retransmissions never reinstall keys.
#![forbid(unsafe_code)]

use super::CLIENT_RSN;
use super::{Answer, crypto};

pub const SKIP: u8 = 0;
pub const SECOND: u8 = 1;
pub const FOURTH: u8 = 2;
pub const GROUP: u8 = 3;
pub const FAILURE: u8 = 4;

const FIRST: u16 = 0x008a;
const THIRD: u16 = 0x13ca;
const RENEW: u16 = 0x1382;

#[repr(C)]
pub struct Exchange {
    pub pmk: [u8; 32],
    pub local: [u8; 6],
    pub peer: [u8; 6],
    pub ie: [u8; 257],
    pub ie_len: u16,
    anonce: [u8; 32],
    snonce: [u8; 32],
    ptk: [u8; 48],
    newest: u64,
    last_mic: [u8; 16],
    gtk: [[u8; 16]; 4],
    installed: u8,
    current_gtk: u8,
    // 0 uninitialized, 1 waiting for message one, 2 waiting for message three, 3 authorized.
    pub step: u8,
    waiting: u8,
    hash: [u8; 16],
    buf: [u8; 1400],
}

struct Packet<'a> {
    raw: &'a [u8],
    h: &'a [u8; 99],
    flags: u16,
    replay: u64,
    nonce: &'a [u8; 32],
    mic: &'a [u8; 16],
    data: &'a [u8],
}

fn parse(p: &[u8]) -> Option<Packet<'_>> {
    let (h, data) = p.split_first_chunk::<99>()?;
    let length = usize::from(u16::from_be_bytes([h[2], h[3]]));
    let flags = u16::from_be_bytes([h[5], h[6]]);
    let key = u16::from_be_bytes([h[7], h[8]]);
    let replay = u64::from_be_bytes(*h[9..17].first_chunk()?);
    if !(1..=3).contains(&h[0])
        || h[1] != 3
        || h[4] != 2
        || length + 4 != p.len()
        || usize::from(u16::from_be_bytes([h[97], h[98]])) != data.len()
        || !matches!(flags, FIRST | THIRD | RENEW)
        || !(key == 16 || (flags == RENEW && key == 0))
        || (flags != FIRST && (data.len() < 24 || data.len() % 8 != 0 || data.len() > 1400))
    {
        return None;
    }
    Some(Packet {
        raw: p,
        h,
        flags,
        replay,
        nonce: h[17..49].first_chunk()?,
        mic: h[81..97].first_chunk()?,
        data,
    })
}

fn pair<const N: usize>(out: &mut [u8], a: &[u8; N], b: &[u8; N]) -> Option<()> {
    let (first, rest) = out.split_first_chunk_mut::<N>()?;
    let second = rest.first_chunk_mut::<N>()?;
    (*first, *second) = if a < b { (*a, *b) } else { (*b, *a) };
    Some(())
}

fn group<'a>(mut data: &'a [u8], expected: Option<&[u8]>) -> Option<(u8, &'a [u8; 16])> {
    let (mut gtk, mut matched) = (None, false);
    while !data.is_empty() {
        if data.first() == Some(&221) && data.get(1..)?.iter().all(|b| *b == 0) {
            break;
        }
        let size = 2 + usize::from(*data.get(1)?);
        let (ie, rest) = data.split_at_checked(size)?;
        data = rest;
        if ie.first() == Some(&48) {
            if matched || expected != Some(ie) {
                return None;
            }
            matched = true;
        } else if ie.starts_with(&[221]) && ie.get(2..6) == Some(&[0, 15, 172, 1]) {
            let k = ie.first_chunk::<24>()?;
            if gtk.is_some() || size != 24 || k[6] & 0xf8 != 0 || k[7] != 0 {
                return None;
            }
            gtk = Some((k[6] & 3, k[8..24].first_chunk()?));
        }
    }
    if matched != expected.is_some() {
        return None;
    }
    gtk
}

impl Exchange {
    fn first(&mut self, p: &Packet<'_>, enc: bool) -> Option<()> {
        if enc
            || self.step > 2
            || crypto::equal(p.nonce, &[0; 32])
            || (self.step == 2
                && (p.replay < self.newest
                    || (p.replay == self.newest && !crypto::equal(p.nonce, &self.anonce))))
        {
            return None;
        }
        if self.step == 1 || !crypto::equal(p.nonce, &self.anonce) {
            self.anonce = *p.nonce;
            crypto::random(&mut self.snonce);
            let mut context = [0; 76];
            pair(&mut context, &self.local, &self.peer)?;
            pair(&mut context[12..], &self.snonce, &self.anonce)?;
            let valid = crypto::ptk(&self.pmk, &context, &mut self.ptk);
            crypto::erase(&mut context);
            if !valid {
                return None;
            }
        }
        Some(())
    }

    fn verify(&mut self, p: &Packet<'_>, enc: bool) -> Option<()> {
        if self.step < 2
            || p.replay < self.newest
            || (p.flags == THIRD
                && (!crypto::equal(p.nonce, &self.anonce) || (self.step == 2 && enc)))
            || (p.flags == RENEW && (!enc || self.step != 3))
        {
            return None;
        }
        if p.replay == self.newest && (self.step != 3 || !crypto::equal(&self.last_mic, p.mic)) {
            return None;
        }
        let valid =
            crypto::mic(&self.ptk, p.raw, &mut self.hash) && crypto::equal(&self.hash, p.mic);
        crypto::erase(&mut self.hash);
        valid.then_some(())
    }

    fn unpack(&mut self, p: &Packet<'_>, out: &mut Answer) -> Option<()> {
        let n = crypto::unwrap(&self.ptk, p.data, &mut self.buf)?;
        let expected = if p.flags == THIRD {
            Some(self.ie.get(..usize::from(self.ie_len))?)
        } else {
            None
        };
        let (slot, key) = group(self.buf.get(..n)?, expected)?;
        if p.h[71] != 0 || p.h[72] != 0 || crypto::equal(key, &[0; 16]) {
            return None;
        }
        let previous = self.gtk.get(usize::from(slot))?;
        let known = self.installed & (1 << slot) != 0 && crypto::equal(previous, key);
        if !known {
            // Repeated message three may confirm only identical keys. Prevent old keys or slot changes from
            // resetting the same GTK.
            if (self.step == 3 && p.flags == THIRD)
                || self.gtk.iter().any(|k| crypto::equal(k, key))
            {
                return None;
            }
            out.gtk = *key;
            out.group = 1;
            out.slot = slot;
            out.floor = u64::from_le_bytes(*p.h[65..73].first_chunk()?);
        }
        if self.step == 2 {
            out.temporal.copy_from_slice(&self.ptk[32..48]);
            out.pair = 1;
        }
        Some(())
    }

    fn response(&mut self, p: &Packet<'_>, kind: u8, out: &mut Answer) -> Option<()> {
        let flags: u16 = match kind {
            SECOND => 0x010a,
            FOURTH => 0x030a,
            GROUP => 0x0302,
            _ => return None,
        };
        let h = &mut out.message;
        let size = if kind == SECOND {
            99 + CLIENT_RSN.len()
        } else {
            99
        };
        h.fill(0);
        h[0] = p.h[0];
        h[1] = 3;
        h[2..4].copy_from_slice(&((size - 4) as u16).to_be_bytes());
        h[4] = 2;
        h[5..7].copy_from_slice(&flags.to_be_bytes());
        h[9..17].copy_from_slice(&p.replay.to_be_bytes());
        if kind == SECOND {
            h[17..49].copy_from_slice(&self.snonce);
            h[98] = CLIENT_RSN.len() as u8;
            h[99..121].copy_from_slice(&CLIENT_RSN);
        }
        if !crypto::mic(&self.ptk, h.get(..size)?, &mut self.hash) {
            return None;
        }
        h[81..97].copy_from_slice(&self.hash);
        crypto::erase(&mut self.hash);
        out.length = size as u16;
        out.protect = u8::from(self.step == 3);
        self.waiting = kind;
        self.newest = p.replay;
        self.last_mic = *p.mic;
        if out.group != 0 {
            *self.gtk.get_mut(usize::from(out.slot))? = out.gtk;
            self.installed |= 1 << out.slot;
            self.current_gtk = out.slot;
        }
        Some(())
    }

    pub fn respond(&mut self, raw: &[u8], enc: bool, out: &mut Answer) -> u8 {
        if self.step == 0 || self.waiting != 0 {
            return FAILURE;
        }
        let Some(p) = parse(raw) else { return SKIP };
        let kind = if p.flags == FIRST {
            if self.first(&p, enc).is_none() {
                return SKIP;
            }
            SECOND
        } else {
            if self.verify(&p, enc).is_none() {
                return SKIP;
            }
            let result = self.unpack(&p, out);
            crypto::erase(&mut self.buf);
            if result.is_none() {
                return FAILURE;
            }
            if p.flags == THIRD { FOURTH } else { GROUP }
        };
        if self.response(&p, kind, out).is_some() {
            kind
        } else {
            FAILURE
        }
    }

    // Historical slots prevent reinstallation only. No software decryption before TX completion and
    // firmware key acceptance.
    pub fn group_key(&self, slot: u8) -> Option<&[u8; 16]> {
        if self.step != 3
            || self.waiting != 0
            || slot > 3
            || self.current_gtk != slot
            || self.installed & (1 << slot) == 0
        {
            return None;
        }
        self.gtk.get(usize::from(slot))
    }

    pub fn commit(&mut self) -> bool {
        match self.waiting {
            SECOND => self.step = 2,
            FOURTH => {
                self.step = 3;
                crypto::erase(&mut self.pmk);
                crypto::erase(&mut self.snonce);
                crypto::erase(&mut self.ptk[32..]);
            }
            GROUP if self.step == 3 => (),
            _ => return false,
        }
        self.waiting = 0;
        true
    }
}
