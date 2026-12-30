//! One visit can serve multiple uses on the same interface. Callers verify region, width and hardware
//! support.
use core::num::{NonZeroU8, NonZeroU64};

use crate::{Error, Radio, Session, Ticket};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    Ghz2,
    Ghz5,
    Ghz6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Width {
    Mhz20,
    Mhz40,
    Mhz80,
    Mhz160,
}

impl Width {
    // Channel number distance from center to outermost 20 MHz primary.
    const fn span(self) -> u8 {
        match self {
            Self::Mhz20 => 0, Self::Mhz40 => 2, Self::Mhz80 => 6, Self::Mhz160 => 14,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    pub band: Band,
    pub primary: NonZeroU8,
    pub center: NonZeroU8,
    pub width: Width,
}

impl Channel {
    // Contiguous geometry only. Intersect regulatory, device and AP limits separately.
    #[inline(always)]
    pub fn valid(self) -> bool {
        let primary = self.primary.get();
        let center = self.center.get();
        let span = self.width.span();
        let Some(first) = center.checked_sub(span) else { return false };
        let Some(last) = center.checked_add(span) else { return false };
        if primary < first || primary > last || (primary - first) % 4 != 0 {
            return false;
        }
        match self.band {
            Band::Ghz2 => span <= 2 && first > 0 && (last <= 13 || (span == 0 && last == 14)),
            Band::Ghz5 => {
                let start = match (first, last) {
                    (36..=64, ..=64) => 36,
                    (100..=144, ..=144) => 100,
                    (149..=177, ..=177) => 149,
                    _ => return false,
                };
                (first - start) % (2 * span + 4) == 0
            }
            Band::Ghz6 => first >= 1 && last <= 233 && (first - 1) % (2 * span + 4) == 0,
        }
    }

    /// Narrow toward the half containing the primary and recompute center.
    #[inline(always)]
    pub fn narrower(self) -> Option<Self> {
        if !self.valid() {
            return None;
        }
        let (width, offset) = match self.width {
            Width::Mhz160 => (Width::Mhz80, 8),
            Width::Mhz80 => (Width::Mhz40, 4),
            Width::Mhz40 => (Width::Mhz20, 2),
            Width::Mhz20 => return None,
        };
        let center = if self.primary > self.center {
            self.center.get().checked_add(offset)?
        } else {
            self.center.get().checked_sub(offset)?
        };
        let channel = Self { center: NonZeroU8::new(center)?, width, ..self };
        channel.valid().then_some(channel)
    }

    /// Require explicit width permission and verify every occupied 20 MHz channel before widening.
    #[inline(always)]
    pub fn covered(self, mut allows: impl FnMut(Self) -> bool) -> bool {
        if !self.valid() || !allows(self) { return false; }
        if self.width == Width::Mhz20 { return true; }
        let span = self.width.span();
        let center = self.center.get();
        (center - span..=center + span).step_by(4).all(|n| {
            let Some(value) = NonZeroU8::new(n) else { return false };
            allows(Self { primary: value, center: value, width: Width::Mhz20, ..self })
        })
    }

    #[inline(always)]
    pub fn encode(self) -> u32 {
        let band = match self.band {
            Band::Ghz2 => 2,
            Band::Ghz5 => 5,
            Band::Ghz6 => 6,
        };
        let width = match self.width {
            Width::Mhz20 => 20,
            Width::Mhz40 => 40,
            Width::Mhz80 => 80,
            Width::Mhz160 => 160,
        };
        u32::from_le_bytes([self.primary.get(), self.center.get(), band, width])
    }

    #[inline(always)]
    pub fn decode(value: u32) -> Option<Self> {
        let [primary, center, band, width] = value.to_le_bytes();
        let ch = Self {
            primary: NonZeroU8::new(primary)?,
            center: NonZeroU8::new(center)?,
            band: match band {
                2 => Band::Ghz2,
                5 => Band::Ghz5,
                6 => Band::Ghz6,
                _ => return None,
            },
            width: match width {
                20 => Width::Mhz20,
                40 => Width::Mhz40,
                80 => Width::Mhz80,
                160 => Width::Mhz160,
                _ => return None,
            },
        };
        ch.valid().then_some(ch)
    }
}

/// Combine purposes as needed. Interface session IDs are independent of visits. Check unicast peer
/// authorization separately.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioUse {
    Announce = 1,
    Indication = 2,
    Group = 4,
    Data = 8,
}

#[derive(Clone, Copy, Debug, Eq)]
pub struct Owner {
    session: Ticket,
    identity: NonZeroU64,
    // A zero mask denotes only a legacy single-peer lease and cannot grant interface-wide use.
    uses: u8,
}

impl PartialEq for Owner {
    // The grant has 33 significant bytes. Inline scalar comparisons to avoid memcmp or vector registers in
    // the bridge. Builds still inspect final objects.
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.session == other.session && self.identity == other.identity && self.uses == other.uses
    }
}

impl Owner {
    pub fn peer(self) -> Option<NonZeroU64> {
        (self.uses == 0).then_some(self.identity)
    }
    pub fn interface(self) -> Option<NonZeroU64> {
        (self.uses != 0).then_some(self.identity)
    }
}

/// Half-open interval in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

impl Range {
    #[inline]
    fn intersection(self, other: Range, now: u64) -> Option<Range> {
        let start = self.start.max(other.start).max(now);
        let end = self.end.min(other.end);
        (start < end).then_some(Range { start, end })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub channel: Channel,
    pub time: Range,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisitPhase {
    Requested,
    Ready(Range),
    Returning,
}

pub(super) struct Visit {
    pub ticket: Ticket,
    pub phase: VisitPhase,
    owner: Owner,
    plan: Window,
}

impl Visit {
    pub fn expire(&mut self, now: u64) {
        let end = match self.phase {
            VisitPhase::Requested => self.plan.time.end,
            VisitPhase::Ready(window) => window.end,
            VisitPhase::Returning => return,
        };
        if now >= end {
            self.phase = VisitPhase::Returning;
        }
    }
}

impl Session {
    pub(super) fn clear_owner(&mut self) {
        self.owner = None;
        if let Radio::Visit(v) = &mut self.radio {
            v.phase = VisitPhase::Returning;
        }
    }

    #[inline]
    pub fn select_peer(&mut self, peer: NonZeroU64) -> Result<Owner, Error> {
        self.select(peer, 0)
    }

    #[inline]
    pub fn select_interface(&mut self, id: NonZeroU64, uses: u8) -> Result<Owner, Error> {
        if uses == 0 || uses & !15 != 0 {
            return Err(Error::Invalid);
        }
        self.select(id, uses)
    }

    #[inline]
    fn select(&mut self, identity: NonZeroU64, uses: u8) -> Result<Owner, Error> {
        let owner = Owner {
            session: self.next()?,
            identity,
            uses,
        };
        self.clear_owner();
        self.owner = Some(owner);
        Ok(owner)
    }

    /// Peer departure, regulatory change or AWDL shutdown. Stale events cannot clear new sessions.
    #[inline]
    pub fn revoke(&mut self, owner: Owner) -> Result<(), Error> {
        if self.owner != Some(owner) {
            return Err(Error::Stale);
        }
        self.clear_owner();
        Ok(())
    }

    #[inline]
    pub fn visit(&mut self, owner: Owner, mut plan: Window, return_by: u64) -> Result<Ticket, Error> {
        self.available()?;
        if self.owner != Some(owner) {
            return Err(Error::Stale);
        }
        // Shortening a grant preserves ownership until the backend confirms return with the original
        // ticket.
        plan.time.end = plan.time.end.min(return_by);
        if !plan.channel.valid() || plan.time.end <= plan.time.start.max(self.now) {
            return Err(Error::Invalid);
        }
        let ticket = self.next()?;
        self.reserved_home = false;
        self.tuned = None;
        self.radio = Radio::Visit(Visit {
            ticket,
            owner,
            plan,
            phase: VisitPhase::Requested,
        });
        Ok(ticket)
    }

    /// Latest requested use time. The actual TX interval may be shorter.
    #[inline]
    pub fn visit_end(&self, ticket: Ticket) -> Option<u64> {
        match &self.radio {
            Radio::Visit(v) if v.ticket == ticket => Some(v.plan.time.end),
            _ => None,
        }
    }

    /// Acceptance precedes readiness. Permit TX only within the intersection of request and grant.
    #[inline]
    pub fn ready(&mut self, ticket: Ticket, actual: Window) -> Result<Range, Error> {
        let Radio::Visit(v) = &mut self.radio else {
            return Err(Error::Stale);
        };
        if v.ticket != ticket || v.phase != VisitPhase::Requested {
            return Err(Error::Stale);
        }
        self.tuned = None;
        v.phase = VisitPhase::Returning;
        if actual.channel != v.plan.channel {
            return Err(Error::Invalid);
        }
        let time = v
            .plan
            .time
            .intersection(actual.time, self.now)
            .ok_or(Error::Invalid)?;
        self.tuned = Some(actual.channel);
        v.phase = VisitPhase::Ready(time);
        Ok(time)
    }

    /// Recheck this sample immediately before submission. The backend still checks queues, peer entries and
    /// radio state.
    #[inline]
    pub fn can_send(&self, ticket: Ticket, owner: Owner, observed: Channel, at: u64) -> bool {
        owner.peer().is_some() && self.permitted(ticket, owner, observed, at)
    }

    #[inline]
    pub fn can_announce(&self, ticket: Ticket, owner: Owner, observed: Channel, at: u64) -> bool {
        self.can_use(ticket, owner, RadioUse::Announce, observed, at)
    }

    /// Interface window rights only. Unicast also requires matching peer, current entry and destination.
    #[inline]
    pub fn can_direct(&self, ticket: Ticket, owner: Owner, observed: Channel, at: u64) -> bool {
        self.can_use(ticket, owner, RadioUse::Data, observed, at)
    }

    #[inline]
    pub fn can_use(&self, ticket: Ticket, owner: Owner, kind: RadioUse, observed: Channel, at: u64) -> bool {
        owner.uses & (kind as u8) != 0 && self.permitted(ticket, owner, observed, at)
    }

    #[inline]
    fn permitted(&self, ticket: Ticket, owner: Owner, observed: Channel, at: u64) -> bool {
        let Radio::Visit(v) = &self.radio else {
            return false;
        };
        let VisitPhase::Ready(time) = v.phase else {
            return false;
        };
        at == self.now
            && (time.start..time.end).contains(&at)
            && v.ticket == ticket
            && self.owner == Some(owner)
            && v.owner == owner
            && v.plan.channel == observed
    }
}
