//! MT7922 single-radio scans. Await confirmed return before the next command. See scan_wire.rs for
//! Linux wire formats. Handle payloads only without PCI access or DMA submission.
#![no_std]
#![forbid(unsafe_code)]

use whateverair_core::{
    Activity, Completion, Error, ScanResult, Session, Ticket,
    management::Bss,
    scan::{Permit, Request, Source, Ssid},
};

mod scan_wire;
pub use scan_wire::{DONE, SIZE};
pub const START: u32 = 0x40003;
pub const CANCEL: u32 = 0x4001b;

/// Carry full ownership from RX entry. Seven firmware bits cannot reconstruct Key from late replies.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Key {
    ticket: Ticket,
    batch: u8,
    wire: u8,
}

#[derive(Default)]
pub struct Scanner {
    last: u8,
}

pub struct Scan<'a> {
    scanner: &'a mut Scanner,
    request: &'a Request,
    ticket: Ticket,
    bss: u8,
    active: u8,
    total: u8,
    next: u8,
    flight: Option<Key>,
    cancelled: bool,
    done: bool,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Progress {
    More,
    Released(Option<Completion>),
}

impl Scanner {
    pub fn plan<'a>(
        &'a mut self,
        request: &'a Request,
        ticket: Ticket,
        bss: u8,
    ) -> Result<Scan<'a>, Error> {
        let probes = request.channels.list(Permit::Active).count();
        let silent = request.channels.list(Permit::Passive).count();
        if request.source() != Source::Radio || probes + silent == 0 || probes > 64 || silent > 64 {
            return Err(Error::Invalid);
        }
        // Upstream skips empty SSIDs. Separate wildcard scans from directed requests in mixed lists.
        let active = if probes == 0 {
            0
        } else {
            request.targets().len().div_ceil(4) as u8 + u8::from(request.wildcard())
        };
        Ok(Scan {
            scanner: self,
            request,
            ticket,
            bss,
            active,
            total: active + u8::from(silent != 0),
            next: 0,
            flight: None,
            cancelled: false,
            done: false,
        })
    }
}

impl Scan<'_> {
    fn mode(&self) -> Permit {
        if self.next < self.active {
            Permit::Active
        } else {
            Permit::Passive
        }
    }

    fn names(&self) -> &[Ssid] {
        if self.mode() == Permit::Passive || (self.request.wildcard() && self.next == 0) {
            return &[];
        }
        let offset = usize::from(self.next - u8::from(self.request.wildcard())) * 4;
        let names = self.request.targets();
        &names[offset..names.len().min(offset + 4)]
    }

    pub fn issue(&mut self, session: &Session, out: &mut [u8; SIZE]) -> Result<Key, Error> {
        if !session.accepts_scan_result(self.ticket) || self.next >= self.total {
            return Err(Error::Stale);
        }
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        self.scanner.last = (self.scanner.last + 1) & 0x7f;
        let key = Key {
            ticket: self.ticket,
            batch: self.next,
            wire: self.scanner.last,
        };
        self.flight = Some(key);
        self.done = false;
        self.cancelled = false;
        let names = self.names();
        out.fill(0);
        scan_wire::header(
            out,
            key.wire,
            self.bss,
            self.mode() == Permit::Active,
            names.len() as u8,
        );
        for (slot, name) in out[8..152].as_chunks_mut::<36>().0.iter_mut().zip(names) {
            let text = name.bytes();
            slot[..4].copy_from_slice(&(text.len() as u32).to_le_bytes());
            slot[4..4 + text.len()].copy_from_slice(text);
        }
        // Connac2 firmware chooses dwell. Never convert an empty filtered list into a full-band scan.
        for (i, c) in self.request.channels.list(self.mode()).enumerate() {
            scan_wire::channel(out, i, c);
        }
        out[1110..1116].copy_from_slice(&self.request.bssid().unwrap_or([0xff; 6]));
        Ok(key)
    }

    pub fn accepts(&self, session: &Session, key: Key, result: &Bss<'_>) -> bool {
        self.flight == Some(key)
            && !self.done
            && session.accepts_scan_result(self.ticket)
            && self.request.channels.get(result.channel) == self.mode()
            && self.request.matches(result)
    }

    pub fn cancel(&mut self, session: &Session) -> Option<[u8; 4]> {
        let key = self.flight?;
        if self.cancelled || self.done || session.activity() != Activity::Draining(self.ticket) {
            return None;
        }
        self.cancelled = true;
        Some([key.wire, 0, 0, 0])
    }

    /// Recognize only the common prefix of both known formats. Events alone cannot establish radio or queue
    /// recovery.
    pub fn event(&mut self, key: Key, event: u8, data: &[u8]) -> Result<(), Error> {
        if self.flight != Some(key) || self.done {
            return Err(Error::Stale);
        }
        if !scan_wire::valid_done(event, data) {
            return Err(Error::Invalid);
        }
        if data[0] != key.wire {
            return Err(Error::Stale);
        }
        // Firmware timeouts produce the same event. Require a full batch and FW_SCAN_STATE_SCAN_DONE.
        if data[5] != 7 || usize::from(data[4]) != self.request.channels.list(self.mode()).count() {
            return Err(Error::Invalid);
        }
        self.done = true;
        Ok(())
    }

    /// Require confirmed non-ownership or stop, queue drain and channel restoration. The core reports
    /// failure on rejection or shutdown without a completion event.
    pub fn returned(&mut self, session: &mut Session, key: Key) -> Result<Progress, Error> {
        if self.flight != Some(key) {
            return Err(Error::Stale);
        }
        self.flight = None;
        self.next += 1;
        let mut notification = None;
        if self.done && session.accepts_scan_result(self.ticket) {
            if self.next < self.total {
                return Ok(Progress::More);
            }
            notification = session.finish_scan(self.ticket, ScanResult::Complete);
        }
        let fallback = session.released(self.ticket)?;
        Ok(Progress::Released(notification.or(fallback)))
    }
}
