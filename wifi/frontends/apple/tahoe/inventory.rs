//! Deduplicate raw bytes per check. Count names and BSSIDs independently.
#![forbid(unsafe_code)]

use whateverair_core::management::Bss;

const LIMIT: usize = 64;

#[repr(C)]
pub struct Inventory {
    addresses: [[u8; 6]; LIMIT],
    names: [[u8; 33]; LIMIT],
    bss: u32,
    visible: u32,
    hidden_frames: u32,
    limited: u32,
}

impl Inventory {
    /// Accept only validated and encoded management results. Validation excludes all-zero BSSIDs.
    #[inline(always)]
    pub fn record(&mut self, result: &Bss<'_>) {
        let mut known = false;
        for address in &mut self.addresses {
            if address == &result.bssid {
                known = true;
                break;
            }
            if *address == [0; 6] {
                *address = result.bssid;
                self.bss = self.bss.saturating_add(1);
                known = true;
                break;
            }
        }
        if !known {
            self.limited |= 1;
        }
        let ssid = result.ssid;
        if ssid.iter().all(|b| *b == 0) {
            self.hidden_frames = self.hidden_frames.saturating_add(1);
            return;
        }
        for row in &mut self.names {
            let [len, bytes @ ..] = row;
            let Some(prefix) = bytes.get_mut(..ssid.len()) else {
                return;
            };
            if *len == 0 {
                *len = ssid.len() as u8;
                prefix.copy_from_slice(ssid);
                self.visible = self.visible.saturating_add(1);
                return;
            }
            if usize::from(*len) == ssid.len() && prefix == ssid {
                return;
            }
        }
        self.limited |= 2;
    }
}

const _: () = assert!(core::mem::size_of::<Inventory>() == 64 * 39 + 16);
