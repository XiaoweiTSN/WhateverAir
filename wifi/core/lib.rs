//! Serial device model in monotonic microseconds. Callers deliver notifications after state commits. No
//! system clock reads, OS, firmware or frontend calls, packet contents or key material.
#![no_std]
#![forbid(unsafe_code)]

pub mod arbiter;
mod client;
#[path = "../protocols/awdl/data.rs"]
pub mod awdl_data;
#[path = "../protocols/awdl/discovery.rs"]
pub mod discovery;
mod excursion;
mod link;
#[path = "../protocols/wifi/ht.rs"]
pub mod ht;
#[path = "../protocols/wifi/management.rs"]
pub mod management;
#[path = "../protocols/wifi/phy.rs"]
pub mod phy;
#[path = "../protocols/wifi/qos.rs"]
pub mod qos;
mod radio;
pub mod scan;

pub use client::{ScanIntent, Traffic};
pub use excursion::AwayPhase;
pub use link::{Connection, Install, Key, LinkEvent, LinkState};
pub use radio::{Band, Channel, Owner, RadioUse, Range, VisitPhase, Width, Window};

use core::num::NonZeroU64;
use link::Link;
use radio::Visit;

/// The creator assigns device IDs. Delay reuse until stale callbacks are impossible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch {
    device: NonZeroU64,
    boot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    epoch: Epoch,
    number: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Offline,
    Stale,
    Invalid,
    Exhausted,
    ClockReversed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    Running,
    Stopping,
    Offline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanResult {
    Complete,
    Cancelled,
    TimedOut,
    Failed,
    Stopped,
}

/// Deliver once via the frontend. Pending cancellation may still hold resources.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub ticket: Ticket,
    pub result: ScanResult,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    Idle,
    Scanning(Ticket),
    Joining(Ticket),
    Draining(Ticket),
    Visiting(Ticket, VisitPhase),
}

enum Radio {
    Idle,
    Scan { ticket: Ticket, deadline: u64 },
    Joining(Ticket, Channel),
    Draining(Ticket),
    Visit(Visit),
}

pub struct Session {
    epoch: Epoch,
    sequence: u64,
    lifecycle: Lifecycle,
    now: u64,
    radio: Radio,
    owner: Option<Owner>,
    link: Option<Link>,
    home: Option<Channel>,
    tuned: Option<Channel>,
    home_until: u64,
    reserved_home: bool,
}

impl Session {
    /// Create after confirmed readiness. Reuse the instance across resets.
    pub fn new(device: NonZeroU64) -> Self {
        Self {
            epoch: Epoch { device, boot: 1 },
            sequence: 0,
            lifecycle: Lifecycle::Running,
            now: 0,
            radio: Radio::Idle,
            owner: None,
            link: None,
            home: None,
            tuned: None,
            home_until: 0,
            reserved_home: false,
        }
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn lifecycle(&self) -> Lifecycle {
        self.lifecycle
    }

    pub fn activity(&self) -> Activity {
        match &self.radio {
            Radio::Idle => Activity::Idle,
            Radio::Joining(t, _) => Activity::Joining(*t),
            Radio::Scan { ticket, .. } => Activity::Scanning(*ticket),
            Radio::Draining(ticket) => Activity::Draining(*ticket),
            Radio::Visit(v) => Activity::Visiting(v.ticket, v.phase),
        }
    }

    fn next(&mut self) -> Result<Ticket, Error> {
        if self.lifecycle != Lifecycle::Running {
            return Err(Error::Offline);
        }
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(Ticket {
            epoch: self.epoch,
            number: self.sequence,
        })
    }

    fn idle(&self) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Running {
            return Err(Error::Offline);
        }
        if !matches!(self.radio, Radio::Idle) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    #[inline(always)]
    fn available(&self) -> Result<(), Error> {
        self.idle()?;
        if self.home_until != 0 || self.link.as_ref().is_some_and(|link| {
            !link.authorized() || (self.home.is_some() && !link.has_beacon())
        }) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Call before each simultaneous batch. Expiry precedes results at boundaries.
    pub fn advance(&mut self, micros: u64) -> Result<Option<Completion>, Error> {
        if micros < self.now {
            return Err(Error::ClockReversed);
        }
        self.now = micros;
        if micros >= self.home_until {
            self.home_until = 0;
        }
        match &mut self.radio {
            Radio::Scan { deadline, .. } if micros >= *deadline => {
                return Ok(self.end_scan(ScanResult::TimedOut));
            }
            Radio::Visit(v) => v.expire(micros),
            _ => {}
        }
        Ok(None)
    }

    /// The caller reserves one final notification, required on success even if the backend refuses later.
    #[inline(always)]
    pub fn scan(&mut self, deadline: u64) -> Result<Ticket, Error> {
        self.available()?;
        if deadline <= self.now {
            return Err(Error::Invalid);
        }
        let ticket = self.next()?;
        self.reserved_home = false;
        self.tuned = None;
        self.radio = Radio::Scan { ticket, deadline };
        Ok(ticket)
    }

    pub fn owns_scan(&self, ticket: Ticket) -> bool {
        matches!(self.radio, Radio::Scan { ticket: current, .. } if current == ticket)
    }

    /// For deferred scan starts, only a matching start event ends home service.
    #[inline]
    pub fn scan_started(&mut self, ticket: Ticket) -> Result<(), Error> {
        if !self.owns_scan(ticket) || !self.serving_reservation() {
            return Err(Error::Stale);
        }
        self.tuned = None;
        Ok(())
    }

    #[inline]
    pub fn accepts_scan_result(&self, ticket: Ticket) -> bool {
        self.owns_scan(ticket) && !self.serving_reservation()
    }

    fn end_scan(&mut self, result: ScanResult) -> Option<Completion> {
        let Radio::Scan { ticket, .. } = self.radio else {
            return None;
        };
        self.radio = Radio::Draining(ticket);
        Some(Completion { ticket, result })
    }

    #[inline]
    pub fn finish_scan(&mut self, ticket: Ticket, result: ScanResult) -> Option<Completion> {
        if self.owns_scan(ticket) && (result != ScanResult::Complete || !self.serving_reservation()) {
            self.end_scan(result)
        } else {
            None
        }
    }

    #[inline(always)]
    fn check_occupant(&self, ticket: Ticket) -> Result<(), Error> {
        match &self.radio {
            Radio::Scan { ticket: t, .. } | Radio::Draining(t) | Radio::Joining(t, _)
                if *t == ticket => {}
            Radio::Visit(v) if v.ticket == ticket => {}
            _ => return Err(Error::Stale),
        }
        Ok(())
    }

    /// On channel restoration failure await full device quiescence. Stale callbacks cannot stop a new
    /// device.
    pub fn recovery_required(&mut self, ticket: Ticket) -> Result<Option<Completion>, Error> {
        self.check_occupant(ticket)?;
        Ok(self.stop())
    }

    /// Require confirmed non-ownership or confirmed stop and restoration. Fail any unfinished protocol if
    /// hardware stopped first. Timer expiry alone is insufficient.
    #[inline(always)]
    pub fn released(&mut self, ticket: Ticket) -> Result<Option<Completion>, Error> {
        self.check_occupant(ticket)?;
        if self.away() == AwayPhase::Away {
            return Err(Error::Busy);
        }
        let notice = self.end_scan(ScanResult::Failed);
        self.radio = Radio::Idle;
        Ok(notice)
    }

    /// Return failure, unconfirmed cancellation and sleep share one revocation path.
    pub fn stop(&mut self) -> Option<Completion> {
        if self.lifecycle != Lifecycle::Running {
            return None;
        }
        self.lifecycle = Lifecycle::Stopping;
        self.home_until = 0;
        self.reserved_home = false;
        self.link = None;
        self.home = None;
        self.tuned = None;
        self.clear_owner();
        self.end_scan(ScanResult::Stopped)
    }

    /// Backend only, after device stop and draining all queues, callbacks and borrowed packets.
    pub fn quiesced(&mut self, epoch: Epoch) -> Result<(), Error> {
        if self.epoch != epoch || self.lifecycle != Lifecycle::Stopping {
            return Err(Error::Stale);
        }
        self.radio = Radio::Idle;
        self.lifecycle = Lifecycle::Offline;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Offline {
            return Err(Error::Busy);
        }
        self.epoch.boot = self.epoch.boot.checked_add(1).ok_or(Error::Exhausted)?;
        self.sequence = 0;
        self.lifecycle = Lifecycle::Running;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_ids_never_wrap() {
        let mut s = Session::new(NonZeroU64::MIN);
        s.sequence = u64::MAX;
        assert_eq!(s.scan(1), Err(Error::Exhausted));
        assert_eq!(s.activity(), Activity::Idle);
        s.epoch.boot = u64::MAX;
        assert_eq!(s.stop(), None);
        s.quiesced(s.epoch()).unwrap();
        assert_eq!(s.resume(), Err(Error::Exhausted));
        assert_eq!(s.lifecycle(), Lifecycle::Offline);
    }
}
