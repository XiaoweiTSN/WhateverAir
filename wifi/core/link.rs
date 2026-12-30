//! Track WPA2 authorization outcomes and installation generations without retaining key material.
use crate::{Error, Session, Ticket};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connection(Ticket);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Pairwise,
    Group,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Install {
    connection: Connection,
    operation: Ticket,
    key: Key,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    FirstBeacon,
    HandshakeDone,
    Installed(Install),
    Rejected(Install),
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Waiting,
    PortOpen { first_beacon: bool },
    Failed,
}

#[derive(PartialEq, Eq)]
enum Slot {
    Empty,
    Pending(Install),
    Installed,
}

pub(super) struct Link {
    connection: Connection,
    pairwise: Slot,
    group: Slot,
    secured: bool,
    handshake: bool,
    first_beacon: bool,
    failed: bool,
}

impl Link {
    fn slot(&mut self, key: Key) -> &mut Slot {
        match key {
            Key::Pairwise => &mut self.pairwise,
            Key::Group => &mut self.group,
        }
    }

    #[inline(always)]
    pub fn authorized(&self) -> bool {
        !self.failed
            && (!self.secured
                || (self.handshake
                    && self.pairwise == Slot::Installed
                    && self.group == Slot::Installed))
    }

    #[inline]
    pub(super) fn has_beacon(&self) -> bool {
        self.first_beacon
    }

    #[inline]
    fn state(&self) -> LinkState {
        if self.failed {
            LinkState::Failed
        } else if self.authorized() {
            LinkState::PortOpen {
                first_beacon: self.first_beacon,
            }
        } else {
            LinkState::Waiting
        }
    }
}

impl Session {
    /// Previous resources released. Reassociation creates a new generation even for the same AP.
    pub fn associated(&mut self) -> Result<Connection, Error> {
        self.create_link(true)
    }

    #[inline]
    pub(super) fn create_link(&mut self, secured: bool) -> Result<Connection, Error> {
        self.idle()?;
        let connection = Connection(self.next()?);
        self.clear_owner();
        self.home = None;
        self.tuned = None;
        self.link = Some(Link {
            secured,
            connection,
            pairwise: Slot::Empty,
            group: Slot::Empty,
            handshake: false,
            first_beacon: false,
            failed: false,
        });
        Ok(connection)
    }

    #[inline]
    pub fn disconnect(&mut self, connection: Connection) -> Result<(), Error> {
        self.link_state(connection)?;
        if self.away() == crate::AwayPhase::Away {
            return Err(Error::Busy);
        }
        self.home_until = 0;
        self.link = None;
        self.home = None;
        self.tuned = None;
        self.clear_owner();
        Ok(())
    }

    #[inline]
    pub fn link_state(&self, connection: Connection) -> Result<LinkState, Error> {
        self.link
            .as_ref()
            .filter(|l| l.connection == connection)
            .map(Link::state)
            .ok_or(Error::Stale)
    }

    /// Actual installation only. Reinstallation invalidates previous confirmations for the same role.
    /// Isolate hardware slots and block data until confirmation. Revoke excursions when rotation starts.
    #[inline]
    pub fn install(&mut self, connection: Connection, key: Key) -> Result<Install, Error> {
        if self.away() == crate::AwayPhase::Away {
            return Err(Error::Busy);
        }
        if self.link_state(connection)? == LinkState::Failed
            || self.link.as_ref().is_none_or(|l| !l.secured)
        {
            return Err(Error::Stale);
        }
        let operation = self.next()?;
        self.clear_owner();
        let link = self.link.as_mut().ok_or(Error::Stale)?;
        let install = Install {
            connection,
            key,
            operation,
        };
        *link.slot(key) = Slot::Pending(install);
        Ok(install)
    }

    #[inline]
    pub fn link_event(
        &mut self,
        connection: Connection,
        event: LinkEvent,
    ) -> Result<LinkState, Error> {
        let link = self
            .link
            .as_mut()
            .filter(|l| l.connection == connection && !l.failed)
            .ok_or(Error::Stale)?;
        match event {
            LinkEvent::FirstBeacon => link.first_beacon = true,
            LinkEvent::HandshakeDone => link.handshake = true,
            LinkEvent::Installed(key) | LinkEvent::Rejected(key) => {
                if *link.slot(key.key) != Slot::Pending(key) {
                    return Err(Error::Stale);
                }
                if matches!(event, LinkEvent::Rejected(_)) {
                    link.failed = true;
                } else {
                    *link.slot(key.key) = Slot::Installed;
                }
            }
            LinkEvent::Failed => link.failed = true,
        }
        let state = link.state();
        if state == LinkState::Failed {
            self.clear_owner();
        }
        Ok(state)
    }
}
