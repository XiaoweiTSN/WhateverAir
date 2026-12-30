//! C ABI for the sole device task. Assign full operation IDs at enqueue time independently of short
//! replies.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::{
    mem,
    num::NonZeroU64,
};
use whateverair_core::{
    Activity, AwayPhase, Channel, Connection, Install, Key, Lifecycle, LinkEvent, LinkState, ScanIntent, ScanResult,
    Owner, RadioUse, Range, Session, Ticket, Traffic, VisitPhase, Window,
};

#[unsafe(no_mangle)]
pub extern "C" fn wa_scan_supersedes(next: u8, current: u8) -> u8 {
    let intent = |directed| match directed {
        0 => Some(ScanIntent::Background),
        1 => Some(ScanIntent::Directed),
        _ => None,
    };
    match (intent(next), intent(current)) {
        (Some(n), Some(c)) => u8::from(n.supersedes(c)),
        _ => 0,
    }
}

struct Control {
    session: Session,
    scan: Option<(u64, Ticket)>,
    joining: Option<(u64, Ticket)>,
    link: Option<(u64, Connection)>,
    pending: Option<(u64, Install)>,
    visit: Option<(u64, (Ticket, Owner))>,
    last_visit: u64,
    last_scan: u64,
    last_join: u64,
    last_install: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_channel_valid(value: u32) -> bool {
    Channel::decode(value).is_some()
}

/// Each byte identifies one 20 MHz subchannel, up to eight. Zero marks invalid input or the end.
#[unsafe(no_mangle)]
pub extern "C" fn wa_channel_parts(value: u32) -> u64 {
    let Some(ch) = Channel::decode(value) else { return 0 };
    let mut parts = 0;
    ch.covered(|part| {
        if part.width == whateverair_core::Width::Mhz20 {
            parts = (parts << 8) | u64::from(part.primary.get());
        }
        true
    });
    parts
}

fn find<T: Copy>(slot: Option<(u64, T)>, id: u64) -> Option<T> {
    let (key, value) = slot?;
    (id == key).then_some(value)
}

impl Control {
    fn apply(&mut self, op: u32, id: u64, stamp: u64, spec: u32) -> Option<()> {
        let s = &mut self.session;
        match op {
            1 if id > self.last_scan => {
                // The caller supplies an absolute deadline. Expiry carries the same full operation ID.
                let ticket = s.scan(stamp).ok()?;
                self.last_scan = id;
                self.scan = Some((id, ticket));
            }
            2..=4 | 25 => {
                let ticket = find(self.scan, id)?;
                let outcome = match op {
                    2 => ScanResult::Complete,
                    3 => ScanResult::Cancelled,
                    25 => ScanResult::TimedOut,
                    _ => ScanResult::Failed,
                };
                let _ = s.finish_scan(ticket, outcome)?;
            }
            5 => {
                let ticket = find(self.scan, id)?;
                let actual = if spec == 0 { None } else { Some(Channel::decode(spec)?) };
                s.returned_to_until(ticket, actual, stamp).ok()?;
                self.scan = None;
            }
            // Keep the BSD connection ID. Release the previous AP or failed trial and request a fresh radio
            // ticket.
            43 => {
                let channel = Channel::decode(spec)?;
                let previous = find(self.link, id);
                if previous.is_none() {
                    s.returned_to(find(self.joining, id)?, None).ok()?;
                }
                self.joining = Some((id, s.join_from(previous, channel).ok()?));
                self.link = None;
                self.pending = None;
            }
            6 if id > self.last_join => {
                let ticket = s.begin_join(Channel::decode(spec)?).ok()?;
                self.joining = Some((id, ticket));
                self.last_join = id;
            }
            7 => s
                .tuned_for_join(find(self.joining, id)?, Channel::decode(spec)?)
                .ok()?,
            8 | 9 => {
                let ticket = find(self.joining, id)?;
                let link = if spec == 0 {
                    s.joined(ticket, op == 9)
                } else {
                    s.joined_on(ticket, op == 9, Channel::decode(spec)?)
                }
                .ok()?;
                self.joining = None;
                self.link = Some((id, link));
            }
            10 => {
                s.returned_to(find(self.joining, id)?, None).ok()?;
                self.joining = None;
            }
            11 | 12 => {
                let event = if op == 11 {
                    LinkEvent::FirstBeacon
                } else {
                    LinkEvent::HandshakeDone
                };
                s.link_event(find(self.link, id)?, event).ok()?;
            }
            13 | 14 if stamp > self.last_install && self.pending.is_none() => {
                let key = if op == 13 { Key::Pairwise } else { Key::Group };
                let install = s.install(find(self.link, id)?, key).ok()?;
                self.last_install = stamp;
                self.pending = Some((stamp, install));
            }
            15 | 16 => {
                let install = find(self.pending, stamp)?;
                let event = if op == 15 {
                    LinkEvent::Installed(install)
                } else {
                    LinkEvent::Rejected(install)
                };
                s.link_event(find(self.link, id)?, event).ok()?;
                self.pending = None;
            }
            17 => {
                s.disconnect(find(self.link, id)?).ok()?;
                self.link = None;
                self.pending = None;
            }
            18..=20 => {
                let kind = match op {
                    19 => Traffic::Eapol,
                    20 => Traffic::Address,
                    _ => Traffic::Data,
                };
                s.can_transmit(find(self.link, id)?, kind, Channel::decode(spec)?)
                    .then_some(())?;
            }
            21 => {
                let state = s.link_state(find(self.link, id)?).ok()?;
                (state == LinkState::PortOpen { first_beacon: true }).then_some(())?;
            }
            22 => {
                let _ = s.stop();
                self.visit = None;
                self.link = None;
                self.scan = None;
                self.joining = None;
                self.pending = None;
            }
            23 => s.quiesced(s.epoch()).ok()?,
            24 => s.resume().ok()?,
            26 => s
                .can_receive(find(self.link, id)?, Channel::decode(spec)?)
                .then_some(())?,
            27 => s.accepts_scan_result(find(self.scan, id)?).then_some(())?,
            28 => (s.lifecycle() == Lifecycle::Running && s.activity() == Activity::Idle
                   && s.away() == AwayPhase::Free).then_some(())?,
            39 => s.scan_started(find(self.scan, id)?).ok()?,
            40 => s.owns_scan(find(self.scan, id)?).then_some(())?,
            41 => s.keep_home(find(self.scan, id)?).ok()?,
            42 => s.keep_home(find(self.visit, id)?.0).ok()?,
            31 => s.revoke(find(self.visit, id)?.1).ok()?,
            32 => {
                let (ticket, _) = find(self.visit, id)?;
                (s.activity() == Activity::Visiting(ticket, VisitPhase::Returning)).then_some(())?;
            }
            33 | 35..=38 => {
                // Resample before submission. Unrelated late requests cannot advance this visit's time.
                let (ticket, owner) = find(self.visit, id)?;
                let _ = s.advance(stamp).ok()?;
                let observed = Channel::decode(spec)?;
                let allowed = match op {
                    35 => s.can_announce(ticket, owner, observed, stamp),
                    36 => s.can_direct(ticket, owner, observed, stamp),
                    37 => s.can_use(ticket, owner, RadioUse::Indication, observed, stamp),
                    38 => s.can_use(ticket, owner, RadioUse::Group, observed, stamp),
                    _ => s.can_send(ticket, owner, observed, stamp),
                };
                allowed.then_some(())?;
            }
            34 => {
                let (ticket, owner) = find(self.visit, id)?;
                let actual = if spec == 0 { None } else { Some(Channel::decode(spec)?) };
                s.returned_to(ticket, actual).ok()?;
                let _ = s.revoke(owner);
                self.visit = None;
            }
            _ => return None,
        }
        Some(())
    }
}

const _: () = assert!(mem::size_of::<Control>() <= 768 && mem::align_of::<Control>() <= 8);
const _: () = assert!(!mem::needs_drop::<Control>());

/// # Safety
/// C++ Control owns initialized, exclusive storage. No concurrent or reentrant calls. Keep variable-length
/// frames outside this interface.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_control(
    buf: *mut u8,
    size: usize,
    op: u32,
    id: u64,
    stamp: u64,
    spec: u32,
) -> u8 {
    let p = buf.cast::<Control>();
    if p.is_null() || !p.is_aligned() || size < mem::size_of::<Control>() {
        return 0;
    }
    if op == 0 {
        let Some(device) = NonZeroU64::new(id) else {
            return 0;
        };
        unsafe {
            p.write(Control {
                session: Session::new(device),
                scan: None,
                joining: None,
                link: None,
                pending: None,
                visit: None,
                last_visit: 0,
                last_join: 0,
                last_scan: 0,
                last_install: 0,
            });
        }
        return 1;
    }
    let state = unsafe { &mut *p };
    if op == 30 {
        return state.session.away() as u8;
    }
    if op == 29 {
        // Advance time before processing events. Expiry produces one final result but still requires the
        // matching return.
        if state.session.lifecycle() != Lifecycle::Running
            || state.scan.map_or(0, |(number, _)| number) != id
        {
            return 0;
        }
        return match state.session.advance(stamp) {
            Ok(None) => 1,
            Ok(Some(done))
                if done.result == ScanResult::TimedOut
                    && find(state.scan, id) == Some(done.ticket) =>
            {
                2
            }
            _ => 0,
        };
    }
    u8::from(state.apply(op, id, stamp, spec).is_some())
}

/// # Safety
/// Exclusive state shared with wa_control. op 0 grants, 1 names a peer and 0x80 carries the interface usage
/// mask.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_visit(
    buf: *mut u8, size: usize, id: u64, identity: u64, spec: u32,
    start: u64, end: u64, return_by: u64, op: u8,
) -> u64 {
    let p = buf.cast::<Control>();
    if id == 0 || p.is_null() || !p.is_aligned() || size < mem::size_of::<Control>() {
        return 0;
    }
    let state = unsafe { &mut *p };
    let s = &mut state.session;
    let Some(channel) = Channel::decode(spec) else {
        // Return immediately on an undecodable channel in the first ready event. Ignore stale or duplicate
        // events without canceling a valid grant.
        if op == 0 && identity == 0 && let Some((ticket, owner)) = find(state.visit, id)
            && s.activity() == Activity::Visiting(ticket, VisitPhase::Requested)
        {
            let _ = s.revoke(owner);
        }
        return 0;
    };
    let window = Window { channel, time: Range { start, end } };
    if op == 0 && identity == 0 {
        let Some((ticket, _)) = find(state.visit, id) else { return 0 };
        // Use the session intersection as the final deadline. Deduct backend reserves only once.
        return s.ready(ticket, window).map_or(0, |valid| valid.end);
    };
    if id <= state.last_visit || state.visit.is_some() || s.activity() != Activity::Idle {
        return 0;
    }
    let choice = match (op, NonZeroU64::new(identity)) {
        (1, Some(key)) => s.select_peer(key),
        (0x81..=0x8f, Some(key)) => s.select_interface(key, op & 15),
        _ => return 0,
    };
    let Ok(owner) = choice else { return 0 };
    let Ok(ticket) = s.visit(owner, window, return_by) else {
        let _ = s.revoke(owner);
        return 0;
    };
    state.visit = Some((id, (ticket, owner)));
    state.last_visit = id;
    s.visit_end(ticket).unwrap_or(0)
}
