use super::*;
use whateverair_core::arbiter::{
    Action, Admission, Batch, Opportunity as Slot, Reason, Request, admit, decide,
};

#[test]
fn admission_is_fresh_per_window_and_per_peer() {
    let mut b = Batch {
        now: 42,
        until: 43,
        granted: 1,
        published: 1,
        admitted: 0b10111,
        installed: 0b01111,
        scheduled: 0b11011,
        shared: 0b11001,
        heard: 0b11111,
        known: 0b11011,
        live: 0b11110,
    };
    // Bit 0: the bootstrap schedule allows TX but the live slot is empty. Count off_slot.
    // Bit 1: the live slot permits TX despite an empty bootstrap slot. Count projected.
    // Bit 2: with neither schedule available, hearing the peer in this window permits TX.
    // Bit 4: if the live slot matches but the device is not ready, block TX without counting off_slot.
    assert_eq!(
        admit(&b),
        Admission {
            allowed: 0b00110,
            projected: 0b00010,
            off_slot: 0b00001,
        }
    );
    b.installed |= 16;
    assert_eq!(
        admit(&b),
        Admission {
            allowed: 0b10110,
            projected: 0b10010,
            off_slot: 0b00001,
        }
    );
    // Count bit 0 as off_slot even if the device never prepared the absent peer.
    b.installed &= !1;
    assert_eq!(admit(&b).off_slot, 0b00001);
    assert_eq!(admit(&b).allowed, 0b10110);
    // Without live timing use the bootstrap schedule, or presence in this window if none exists.
    b.known = 0;
    assert_eq!(
        admit(&b),
        Admission {
            allowed: 0b10110 & !2,
            projected: 0,
            off_slot: 0b00010,
        }
    );
    // When live timing expires and scheduled=0, only presence in this window qualifies.
    b.scheduled = 0;
    b.heard = 0b00100;
    assert_eq!(
        admit(&b),
        Admission {
            allowed: 0b00100,
            projected: 0,
            off_slot: 0b10011,
        }
    );
    for (ready, posted, now) in [(0, 1, 42), (1, 0, 42), (1, 1, 43), (1, 1, 44)] {
        b.granted = ready;
        b.published = posted;
        b.now = now;
        assert_eq!(admit(&b), Admission::default());
    }
}

fn pending() -> Request {
    Request {
        now: 120,
        deadline: 600,
        flags: Request::SCAN | Request::BETWEEN,
        current: Slot {
            channel: 149,
            start: 100,
            end: 200,
            return_by: 200,
            need: Slot::LISTEN,
            ..Slot::default()
        },
        next: Slot {
            channel: 6,
            start: 200,
            end: 300,
            return_by: 300,
            need: Slot::DATA,
            ..Slot::default()
        },
        ..Request::default()
    }
}

#[test]
fn adjacent_grant_keeps_first_boundary_and_one_absolute_limit() {
    let mut r = pending();
    r.flags = 0;
    r.next.channel = r.current.channel;
    assert_eq!(decide(&r).end, 200);
    r.current.continuous = 1;
    r.current.need = Slot::ANNOUNCE;
    r.next.end = 700;
    r.next.return_by = 700;
    assert_eq!((decide(&r).action, decide(&r).start), (Action::Wait, 200));
    r.current.need = Slot::LISTEN;
    assert_eq!((decide(&r).end, decide(&r).return_by), (700, 700));
    r.next.end = 300;
    r.next.return_by = 300;
    assert_eq!((decide(&r).end, decide(&r).return_by), (300, 300));
    r.next.return_by = 215;
    assert_eq!((decide(&r).end, decide(&r).return_by), (300, 215));
    r.current.return_by = 199;
    assert_eq!((decide(&r).end, decide(&r).return_by), (200, 199));
    r.current.return_by = 200;
    let valid = r.next;
    for other in [
        Slot {
            channel: 6,
            ..valid
        },
        Slot {
            start: 201,
            ..valid
        },
        Slot { need: 0, ..valid },
        Slot { shared: 1, ..valid },
        Slot { return_by: 200, ..valid },
        Slot {
            reserved: 1,
            ..valid
        },
    ] {
        r.next = other;
        assert_eq!(decide(&r).return_by, 200);
    }
    r.next = valid;
    r.flags = Request::SCAN | Request::BETWEEN;
    assert_eq!(decide(&r).return_by, 200);
}

#[test]
fn absolute_deadlines_never_extend_the_requested_window() {
    let mut r = pending();
    r.flags = 0;
    r.current.end = u64::MAX;
    r.current.return_by = u64::MAX;
    r.now = u64::MAX - 1;
    let d = decide(&r);
    assert_eq!((d.action, d.start, d.end), (Action::Request, u64::MAX - 1, u64::MAX));
    r.now += 1;
    assert_eq!(decide(&r).reason, Reason::TooShort);
    r = pending();
    r.current.return_by = 140;
    let d = decide(&r);
    assert_eq!((d.start, d.end, d.return_by), (120, 200, 140));
    r.deadline = 135;
    assert_eq!(decide(&r).return_by, 135);
}

#[test]
fn preemption_and_real_occupancy_precede_new_work() {
    let mut r = pending();
    for (flags, action, reason) in [
        (
            Request::MANDATORY | Request::IN_USE,
            Action::Finish,
            Reason::Mandatory,
        ),
        (Request::IN_USE, Action::Finish, Reason::InUse),
        (Request::HOME_ONLY, Action::Home, Reason::Protected),
        (Request::DIRECTED, Action::Scan, Reason::Directed),
    ] {
        r.flags = pending().flags | flags;
        let d = decide(&r);
        assert_eq!((d.action, d.reason, d.return_by), (action, reason, 0));
    }
    r.flags = Request::SCAN;
    assert_eq!(decide(&r).reason, Reason::FirstSlice);
    r.deadline = r.now;
    assert_eq!(decide(&r).reason, Reason::Expired);
    assert_eq!(decide(&r).action, Action::Home);
    r.flags = Request::HOME_ONLY;
    r.current.shared = 1;
    assert_eq!(decide(&r).action, Action::Share);
    r.flags |= Request::SCAN | Request::BETWEEN;
    r.deadline = 600;
    assert_eq!(decide(&r).action, Action::Share);
    // After sharing the home channel once, wait out the guard interval without sharing again.
    r.flags |= Request::HOME_SHARED;
    assert_eq!((decide(&r).action, decide(&r).reason), (Action::Home, Reason::Protected));
    r.flags &= !Request::HOME_SHARED;
    r.flags |= Request::DIRECTED;
    assert_eq!(decide(&r).action, Action::Home);
    r.flags &= !Request::DIRECTED;
    r.current.return_by = 0;
    assert_eq!(decide(&r).action, Action::Home);
}

#[test]
fn home_shared_between_slices_allows_one_off_channel_without_starving_scan() {
    let mut r = pending();
    r.flags = Request::SCAN | Request::BETWEEN | Request::HOME_SHARED;
    // The second shared window on 161 precedes an off-channel window on 149. Wait for 149.
    r.current.channel = 161;
    r.current.shared = 1;
    r.next.channel = 149;
    r.next.shared = 0;
    let d = decide(&r);
    assert_eq!((d.action, d.reason, d.start, d.return_by), (Action::Wait, Reason::Next, 200, 300));
    // The current window is already on 149. Admit it immediately.
    r.current.channel = 149;
    r.current.shared = 0;
    assert_eq!((decide(&r).action, decide(&r).reason), (Action::Request, Reason::Current));
    // If both slots share the home channel, return to scanning immediately so it can progress.
    r.current.channel = 161;
    r.current.shared = 1;
    r.next.channel = 161;
    r.next.shared = 1;
    assert_eq!((decide(&r).action, decide(&r).reason), (Action::Scan, Reason::NoDemand));
    // Reject reserved bits and unknown flags.
    r.flags = 128;
    assert_eq!((decide(&r).action, decide(&r).reason), (Action::Home, Reason::Mandatory));
}

#[test]
fn only_adjacent_real_opportunities_can_defer_a_slice() {
    let mut r = pending();
    let first = decide(&r);
    assert_eq!(
        (first.action, first.start, first.return_by),
        (Action::Request, 120, 200)
    );
    r.current.need = Slot::ANNOUNCE;
    let later = decide(&r);
    assert_eq!(
        (later.action, later.reason, later.start, later.return_by),
        (Action::Wait, Reason::Next, 200, 300)
    );
    r.next.start += 1;
    assert_eq!(decide(&r).action, Action::Request);
    r.current.need = 0;
    assert_eq!(decide(&r).action, Action::Scan);
    r.next.start = 200;
    assert_eq!(decide(&r).action, Action::Wait);
    // A plan change during the wait invalidates the old suggestion as authorization to transmit.
    r.now = later.start;
    r.next = Slot::default();
    assert_eq!(decide(&r).action, Action::Scan);
}

#[test]
fn current_window_wins_if_waiting_would_expire_the_scan() {
    let mut r = pending();
    r.current.need = Slot::ANNOUNCE;
    // The next window starts at 200. A return deadline of 200 still allows this window.
    r.next.return_by = 200;
    let d = decide(&r);
    assert_eq!((d.action, d.reason, d.return_by), (Action::Request, Reason::Current, 200));
    r.next.return_by += 1;
    assert_eq!(decide(&r).action, Action::Wait);
}

#[test]
fn no_scan_slack_does_not_implicitly_grant_a_window() {
    let mut r = pending();
    r.current.return_by = r.now;
    r.next.return_by = 0;
    assert_eq!(decide(&r).reason, Reason::ScanDeadline);
    r.current.return_by += 1;
    let d = decide(&r);
    assert_eq!((d.action, d.end, d.return_by), (Action::Request, 200, 121));
    r.now += 1;
    assert_eq!(decide(&r).action, Action::Scan);
    r.current.return_by = 0;
    assert_eq!(decide(&r).action, Action::Scan);
}

#[test]
fn delayed_or_revoked_grant_never_authorizes_another_window() {
    for revoke in [false, true] {
        let mut s = device();
        let owner = s.select_interface(id(1), 15).unwrap();
        let r = pending();
        s.advance(r.now).unwrap();
        let d = decide(&r);
        let plan = window(d.start, d.end);
        let ticket = s.visit(owner, plan, d.return_by).unwrap();
        assert!(!s.can_direct(ticket, owner, plan.channel, r.now));
        if revoke {
            s.revoke(owner).unwrap();
        } else {
            s.advance(d.return_by).unwrap();
        }
        assert!(s.ready(ticket, plan).is_err());
        assert_eq!(s.scan(r.deadline), Err(Error::Busy));
        assert_eq!(s.released(ticket), Ok(None));
        let scan = s.scan(r.deadline).unwrap();
        assert!(s.ready(ticket, plan).is_err());
        assert_eq!(s.activity(), Activity::Scanning(scan));
    }
}
