//! Accept 2.4/5 GHz primaries within verified device and regional limits. Default to no channels. Merge
//! duplicates using stricter limits.
use crate::{
    Error,
    management::{Bss, unicast},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permit {
    Disabled,
    Passive,
    Active,
}

#[derive(Debug)]
pub struct Channels([Permit; 197]);

impl Default for Channels {
    fn default() -> Self {
        Self([Permit::Disabled; 197])
    }
}

impl Channels {
    pub fn include(&mut self, primary: u8, active: bool) -> Result<(), Error> {
        if !(1..=196).contains(&primary) {
            return Err(Error::Invalid);
        }
        let slot = &mut self.0[usize::from(primary)];
        *slot = if active && *slot != Permit::Passive {
            Permit::Active
        } else {
            Permit::Passive
        };
        Ok(())
    }

    pub fn get(&self, primary: u8) -> Permit {
        self.0
            .get(usize::from(primary))
            .copied()
            .unwrap_or(Permit::Disabled)
    }

    pub fn list(&self, mode: Permit) -> impl Iterator<Item = u8> + '_ {
        (1..=196).filter(move |&p| mode != Permit::Disabled && self.get(p) == mode)
    }

    pub fn restrict(&mut self, allowed: &Self, explicit: bool, active: bool) -> Result<(), Error> {
        let mut found = false;
        for (slot, limit) in self.0.iter_mut().zip(allowed.0.iter()) {
            *slot = if *limit == Permit::Disabled || (explicit && *slot == Permit::Disabled) {
                Permit::Disabled
            } else if active && *limit == Permit::Active && (!explicit || *slot == Permit::Active) {
                Permit::Active
            } else {
                Permit::Passive
            };
            found |= *slot != Permit::Disabled;
        }
        if found { Ok(()) } else { Err(Error::Invalid) }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Ssid {
    bytes: [u8; 32],
    length: u8,
}

impl Ssid {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Source {
    Radio,
    Cache,
}

#[derive(Debug)]
pub struct Request {
    source: Source,
    bssid: Option<[u8; 6]>,
    pub channels: Channels,
    targets: [Ssid; 10],
    count: usize,
    wildcard: bool,
}

impl Request {
    pub fn new(source: Source, bssid: Option<[u8; 6]>) -> Result<Self, Error> {
        if bssid.as_ref().is_some_and(|a| !unicast(a)) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            source,
            channels: Channels::default(),
            bssid,
            targets: [Ssid::default(); 10],
            count: 0,
            wildcard: false,
        })
    }

    pub fn target(&mut self, name: &[u8]) -> Result<(), Error> {
        if name.is_empty() {
            self.wildcard = true;
        } else if !self.targets().iter().any(|s| s.bytes() == name) {
            let slot = self.targets.get_mut(self.count).ok_or(Error::Invalid)?;
            let dst = slot.bytes.get_mut(..name.len()).ok_or(Error::Invalid)?;
            dst.copy_from_slice(name);
            slot.length = name.len() as u8;
            self.count += 1;
        }
        Ok(())
    }

    pub fn source(&self) -> Source {
        self.source
    }
    pub fn wildcard(&self) -> bool {
        self.wildcard || self.count == 0
    }
    pub fn bssid(&self) -> Option<[u8; 6]> {
        self.bssid
    }
    pub fn targets(&self) -> &[Ssid] {
        &self.targets[..self.count]
    }

    pub fn matches(&self, bss: &Bss<'_>) -> bool {
        self.channels.get(bss.channel) != Permit::Disabled
            && self.bssid.is_none_or(|a| a == bss.bssid)
            && (self.wildcard() || self.targets().iter().any(|s| s.bytes() == bss.ssid))
    }
}
