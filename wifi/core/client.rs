//! Association, scanning and visits share one radio. Resume regular TX only on confirmed return.
use crate::{Activity, Channel, Connection, Error, LinkState, Radio, Session, Ticket, VisitPhase};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Traffic {
    Eapol,
    Address,
    Data,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScanIntent {
    Background,
    Directed,
}

// Background refresh cannot interrupt directed scans or user connections.
impl ScanIntent {
    pub fn supersedes(self, current: Self) -> bool {
        self > current
    }
}

impl Session {
    #[inline]
    pub fn begin_join(&mut self, channel: Channel) -> Result<Ticket, Error> {
        self.join_from(None, channel)
    }

    // Keep the host interface, but invalidate radio links, key completions and visit grants across APs.
    #[inline]
    pub fn join_from(&mut self, previous: Option<Connection>, channel: Channel) -> Result<Ticket, Error> {
        self.idle()?;
        if !channel.valid() {
            return Err(Error::Invalid);
        }
        if let Some(connection) = previous {
            self.link_state(connection)?;
            if self.home_until != 0 {
                return Err(Error::Busy);
            }
        } else if self.link.is_some() {
            return Err(Error::Busy);
        }
        let ticket = self.next()?;
        if let Some(connection) = previous {
            self.disconnect(connection)?;
        }
        self.radio = Radio::Joining(ticket, channel);
        self.tuned = None;
        Ok(ticket)
    }

    #[inline]
    pub fn tuned_for_join(&mut self, ticket: Ticket, actual: Channel) -> Result<(), Error> {
        if !matches!(self.radio, Radio::Joining(t, ch) if t == ticket && actual == ch) {
            return Err(Error::Stale);
        }
        self.tuned = Some(actual);
        Ok(())
    }

    /// Association validated. Open networks need no keys but still wait for this link's first beacon before
    /// notifying the frontend.
    #[inline]
    pub fn joined(&mut self, ticket: Ticket, secured: bool) -> Result<Connection, Error> {
        let Radio::Joining(_, channel) = self.radio else {
            return Err(Error::Stale);
        };
        self.joined_on(ticket, secured, channel)
    }

    /// Validated association and negotiated width must preserve the original band and primary.
    #[inline]
    pub fn joined_on(
        &mut self,
        ticket: Ticket,
        secured: bool,
        operating: Channel,
    ) -> Result<Connection, Error> {
        let Radio::Joining(t, channel) = self.radio else {
            return Err(Error::Stale);
        };
        if ticket != t || self.tuned != Some(channel) {
            return Err(Error::Stale);
        }
        if !operating.valid()
            || operating.band != channel.band
            || operating.primary != channel.primary
        {
            return Err(Error::Invalid);
        }
        self.radio = Radio::Idle;
        let connection = self.create_link(secured)?;
        self.home = Some(operating);
        self.tuned = Some(operating);
        Ok(connection)
    }

    pub fn home(&self) -> Option<Channel> {
        self.home
    }

    pub fn tuned(&self) -> Option<Channel> {
        self.tuned
    }

    /// Scan completion, cancellation acknowledgment and timeout cannot prove return.
    #[inline]
    pub fn returned_to(&mut self, ticket: Ticket, actual: Option<Channel>) -> Result<(), Error> {
        self.returned_to_until(ticket, actual, 0)
    }

    /// Device fully restored. until is the absolute next departure time. Preserve clocks for other events
    /// in this batch.
    #[inline]
    pub fn returned_to_until(
        &mut self, ticket: Ticket, actual: Option<Channel>, until: u64,
    ) -> Result<(), Error> {
        self.check_occupant(ticket)?;
        if matches!(self.radio, Radio::Scan { .. }) || self.home != actual {
            return Err(Error::Busy);
        }
        self.radio = Radio::Idle;
        self.reserved_home = false;
        self.home_until = if actual.is_some() && until > self.now { until } else { 0 };
        self.tuned = actual;
        Ok(())
    }

    /// Preserve ordinary TX only at home before a reservation starts and with guaranteed device isolation.
    #[inline]
    pub(super) fn serving_reservation(&self) -> bool {
        self.reserved_home && self.home.is_some() && self.tuned == self.home
            && matches!(self.activity(), Activity::Scanning(_) | Activity::Visiting(_, VisitPhase::Requested))
    }

    /// While awaiting a visit grant or scanning, accept home downlink after per-frame channel, source and
    /// key checks. RX never grants TX. Once ready or revoked, await confirmed return before resuming RX.
    #[inline]
    pub fn can_receive(&self, connection: Connection, observed: Channel) -> bool {
        self.home == Some(observed)
            && matches!(
                self.link_state(connection),
                Ok(LinkState::PortOpen { first_beacon: true })
            )
            && match self.radio {
                Radio::Idle => self.tuned == Some(observed),
                Radio::Scan { .. } | Radio::Draining(_) => true,
                Radio::Visit(ref v) => v.phase == VisitPhase::Requested,
                Radio::Joining(..) => false,
            }
    }

    #[inline]
    pub fn can_transmit(&self, connection: Connection, traffic: Traffic, actual: Channel) -> bool {
        if self.home != Some(actual)
            || self.tuned != Some(actual)
            || !(self.activity() == Activity::Idle || self.serving_reservation())
        {
            return false;
        }
        match self.link_state(connection) {
            Ok(LinkState::PortOpen { .. }) => true,
            Ok(LinkState::Waiting) => traffic == Traffic::Eapol,
            _ => false,
        }
    }
}
