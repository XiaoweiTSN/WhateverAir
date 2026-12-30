//! Passive scanning only. Copy address and name filters. Give hardware only a channel bitmap without active
//! probes.
#![forbid(unsafe_code)]

use crate::request::{self, Consumer};
use whateverair_core::{Error, management::Bss};

#[repr(C)]
pub struct Filter {
    mask: u16,
    address: [u8; 6],
    targets: [[u8; 33]; 11],
    count: u8,
}

const _: () = assert!(core::mem::size_of::<Filter>() == 372);

impl Consumer for &mut Filter {
    #[inline(always)]
    fn target(&mut self, name: &[u8]) -> Result<(), Error> {
        let slot = self
            .targets
            .get_mut(usize::from(self.count))
            .ok_or(Error::Invalid)?;
        let (len, bytes) = slot.split_first_mut().ok_or(Error::Invalid)?;
        bytes
            .get_mut(..name.len())
            .ok_or(Error::Invalid)?
            .copy_from_slice(name);
        *len = name.len() as u8;
        self.count += 1;
        Ok(())
    }

    #[inline(always)]
    fn channel(&mut self, primary: u8, _: bool) -> Result<(), Error> {
        if (1..=11).contains(&primary) {
            self.mask |= 1 << (primary - 1);
        }
        Ok(())
    }
}

impl Filter {
    #[inline(always)]
    pub fn read(&mut self, raw: &[u8]) -> u8 {
        let Ok((header, filter)) = request::parse(raw, |header| {
            self.address = header.bssid.unwrap_or([0; 6]);
            self.mask = if header.explicit { 0 } else { 0x7ff };
            self.count = 0;
            Ok(self)
        }) else {
            return 0;
        };
        let _ = header.caller;
        // Only ordinary passive scans have been verified. High-accuracy and short scans are unavailable.
        if header.mode >= 3 {
            return 2;
        }
        if filter.mask == 0 {
            return 3;
        }
        1
    }

    #[inline(always)]
    pub fn matches(&self, bss: &Bss<'_>) -> bool {
        if !(1..=11).contains(&bss.channel)
            || self.mask & (1 << (bss.channel - 1)) == 0
            || (self.address != [0; 6] && self.address != bss.bssid)
            || self.count > 11
        {
            return false;
        }
        for slot in self.targets.iter().take(usize::from(self.count)) {
            if slot[0] == 0 || slot[1..].get(..usize::from(slot[0])) == Some(bss.ssid) {
                return true;
            }
        }
        self.count == 0
    }
}
