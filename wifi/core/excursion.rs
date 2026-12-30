//! Radio ownership while associated and home service after scan return. The device handles switching
//! protection.
use crate::{Activity, Error, Session, Ticket, VisitPhase};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AwayPhase {
    Free = 1,
    Away = 6,
    Home = 9,
}

impl Session {
    // Keep historical probe numbering. Derive from the owner to avoid divergent excursion state.
    #[inline(always)]
    pub fn away(&self) -> AwayPhase {
        if self.home.is_some() && !matches!(self.radio, crate::Radio::Idle) {
            AwayPhase::Away
        } else if self.home_until != 0 {
            AwayPhase::Home
        } else {
            AwayPhase::Free
        }
    }

    /// Submission only. Reservation retains STA TX rights until start, revocation or expiry.
    #[inline]
    pub fn keep_home(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.check_occupant(ticket)?;
        if self.home.is_none() || self.reserved_home
            || !matches!(self.activity(), Activity::Scanning(_) | Activity::Visiting(_, VisitPhase::Requested))
        {
            return Err(Error::Busy);
        }
        self.reserved_home = true;
        self.tuned = self.home;
        Ok(())
    }
}
