use super::*;
use VisitPhase::{Ready, Requested, Returning};

/// Two replay-only backends pause the ordinary queue before tuning or wait for a shorter firmware grant.
enum MockRadio {
    Host {
        paused: bool,
        tuned: Channel,
    },
    Firmware {
        pending: Option<Ticket>,
        granted: Option<Window>,
    },
}

fn radios() -> [MockRadio; 2] {
    [
        MockRadio::Host {
            paused: false,
            tuned: channel(161, Width::Mhz80),
        },
        MockRadio::Firmware {
            pending: None,
            granted: None,
        },
    ]
}

impl MockRadio {
    fn request(&mut self, ticket: Ticket) {
        match self {
            Self::Host { paused, .. } => {
                assert!(!*paused);
                *paused = true;
            }
            Self::Firmware { pending, .. } => {
                assert!(pending.replace(ticket).is_none());
            }
        }
    }

    fn grant(&mut self, ticket: Ticket, plan: Window) -> Window {
        match self {
            Self::Host { paused, tuned } => {
                assert!(*paused);
                *tuned = plan.channel;
                plan
            }
            Self::Firmware { pending, granted } => {
                assert_eq!(pending.take(), Some(ticket));
                let actual = window(110, 170);
                assert!(granted.replace(actual).is_none());
                actual
            }
        }
    }

    fn observe(&self) -> Option<Channel> {
        match self {
            Self::Host { tuned, .. } => Some(*tuned),
            Self::Firmware { granted, .. } => granted.map(|g| g.channel),
        }
    }

    fn restored(&mut self) {
        match self {
            Self::Host { paused, tuned } => {
                assert!(*paused);
                *tuned = channel(161, Width::Mhz80);
                *paused = false;
            }
            Self::Firmware { pending, granted } => {
                *pending = None;
                *granted = None;
            }
        }
    }
}

#[test]
fn actual_channel_and_half_open_window_on_both_radios() {
    for mut radio in radios() {
        let mut s = device();
        let peer = s.select_peer(id(2)).unwrap();
        let plan = window(100, 200);
        let ticket = s.visit(peer, plan, plan.time.end).unwrap();
        assert_eq!(s.visit_end(ticket), Some(200));
        radio.request(ticket);
        assert_eq!(s.activity(), Activity::Visiting(ticket, Requested));
        assert!(!s.can_send(ticket, peer, plan.channel, 0));
        assert_eq!(s.scan(500), Err(Error::Busy));
        assert_eq!(s.advance(100), Ok(None));
        assert!(!s.can_send(ticket, peer, plan.channel, 100));
        let grant = radio.grant(ticket, plan);
        let permitted = s.ready(ticket, grant).unwrap();
        let expected = match radio {
            MockRadio::Host { .. } => Range {
                start: 100,
                end: 200,
            },
            MockRadio::Firmware { .. } => Range {
                start: 110,
                end: 170,
            },
        };
        assert_eq!(permitted, expected);
        assert_eq!(s.activity(), Activity::Visiting(ticket, Ready(expected)));
        assert_eq!(s.ready(ticket, plan), Err(Error::Stale));
        for now in 100..=200 {
            assert_eq!(s.advance(now), Ok(None));
            let at_radio = radio.observe().unwrap();
            assert_eq!(
                s.can_send(ticket, peer, at_radio, now),
                (expected.start..expected.end).contains(&now)
            );
            assert!(!s.can_send(ticket, peer, channel(149, Width::Mhz20), now));
            assert!(!s.can_send(ticket, peer, channel(161, Width::Mhz80), now));
            assert!(!s.can_send(ticket, peer, at_radio, now - 1));
        }
        assert_eq!(s.activity(), Activity::Visiting(ticket, Returning));
        assert_eq!(s.advance(120), Err(Error::ClockReversed));
        assert!(!s.can_send(ticket, peer, plan.channel, 120));
        assert_eq!(s.scan(500), Err(Error::Busy));
        radio.restored();
        assert_eq!(s.released(ticket), Ok(None));
        assert!(s.scan(500).is_ok());
    }
}

#[test]
fn switch_before_or_after_grant_then_reselect_same_peer() {
    for pre_ready in [false, true] {
        for mut radio in radios() {
            let mut s = device();
            let a = s.select_peer(id(2)).unwrap();
            let plan = window(100, 200);
            let old = s.visit(a, plan, plan.time.end).unwrap();
            radio.request(old);
            assert_eq!(s.advance(120), Ok(None));
            if pre_ready {
                s.ready(old, radio.grant(old, plan)).unwrap();
                assert!(s.can_send(old, a, plan.channel, 120));
            }
            let b = s.select_peer(id(3)).unwrap();
            if !pre_ready {
                assert_eq!(s.ready(old, radio.grant(old, plan)), Err(Error::Stale));
            }
            assert_eq!(s.activity(), Activity::Visiting(old, Returning));
            assert!(!s.can_send(old, a, plan.channel, 120));
            assert!(!s.can_send(old, b, plan.channel, 120));
            assert_eq!(s.visit(b, plan, plan.time.end), Err(Error::Busy));
            radio.restored();
            assert_eq!(s.released(old), Ok(None));
            let a2 = s.select_peer(a.peer().unwrap()).unwrap();
            assert_ne!(a, a2);
            assert_eq!(s.revoke(a), Err(Error::Stale));
            assert_eq!(s.visit(a, plan, plan.time.end), Err(Error::Stale));
            let new = s.visit(a2, plan, plan.time.end).unwrap();
            radio.request(new);
            assert_eq!(s.ready(old, plan), Err(Error::Stale));
            assert_eq!(s.released(old), Err(Error::Stale));
            s.ready(new, radio.grant(new, plan)).unwrap();
            assert!(!s.can_send(old, a2, plan.channel, 120));
            assert!(!s.can_send(new, a, plan.channel, 120));
            assert!(s.can_send(new, a2, plan.channel, 120));
            s.revoke(a2).unwrap();
            assert!(!s.can_send(new, a2, plan.channel, 120));
            radio.restored();
            assert_eq!(s.released(new), Ok(None));
            assert_eq!(s.visit(a2, plan, plan.time.end), Err(Error::Stale));
        }
    }
}

#[test]
fn denied_expired_and_late_grants_never_open_tx() {
    let mut s = device();
    let owner = s.select_peer(id(2)).unwrap();
    let plan = window(100, 200);
    let refused = s.visit(owner, plan, plan.time.end).unwrap();
    assert_eq!(s.released(refused), Ok(None));
    assert_eq!(s.ready(refused, plan), Err(Error::Stale));
    let ticket = s.visit(owner, plan, plan.time.end).unwrap();
    assert_eq!(s.advance(200), Ok(None));
    assert_eq!(s.ready(ticket, plan), Err(Error::Stale));
    assert!(!s.can_send(ticket, owner, plan.channel, 200));
    assert_eq!(s.activity(), Activity::Visiting(ticket, Returning));
    assert_eq!(s.released(ticket), Ok(None));
    assert_eq!(s.visit(owner, plan, plan.time.end), Err(Error::Invalid));
}

#[test]
fn missing_grant_expires_but_keeps_ownership_until_return() {
    for mut radio in radios() {
        let mut s = device();
        let owner = s.select_peer(id(1)).unwrap();
        let plan = window(100, 200);
        let ticket = s.visit(owner, plan, 195).unwrap();
        radio.request(ticket);
        assert_eq!(s.advance(194), Ok(None));
        assert_eq!(s.activity(), Activity::Visiting(ticket, Requested));
        assert_eq!(s.advance(195), Ok(None));
        assert_eq!(s.activity(), Activity::Visiting(ticket, Returning));
        assert_eq!(
            s.ready(ticket, radio.grant(ticket, plan)),
            Err(Error::Stale)
        );
        assert!(!s.can_send(ticket, owner, plan.channel, 195));
        assert_eq!(s.scan(300), Err(Error::Busy));
        radio.restored();
        assert_eq!(s.released(ticket), Ok(None));
        assert!(s.scan(300).is_ok());
    }
}

#[test]
fn empty_mismatched_and_overflowing_windows_are_rejected() {
    let mut s = device();
    let owner = s.select_peer(id(1)).unwrap();
    for (plan, return_by) in [
        (window(0, 0), 1),
        (window(10, 9), 20),
        (window(4, 10), 3),
        (window(20, u64::MAX), 20),
        (window(u64::MAX - 1, u64::MAX), 2),
    ] {
        assert_eq!(s.visit(owner, plan, return_by), Err(Error::Invalid));
        assert_eq!(s.activity(), Activity::Idle);
    }
    let plan = window(50, 100);
    for actual in [
        window(100, 150),
        window(40, 50),
        window(0, 1),
        window(90, 80),
        Window {
            channel: channel(44, Width::Mhz80),
            ..plan
        },
        Window {
            channel: channel(149, Width::Mhz40),
            ..plan
        },
        Window {
            channel: channel(6, Width::Mhz20),
            ..plan
        },
    ] {
        let ticket = s.visit(owner, plan, plan.time.end).unwrap();
        assert_eq!(s.ready(ticket, actual), Err(Error::Invalid));
        assert_eq!(s.ready(ticket, plan), Err(Error::Stale));
        assert_eq!(s.activity(), Activity::Visiting(ticket, Returning));
        assert_eq!(s.released(ticket), Ok(None));
    }
    let ticket = s.visit(owner, plan, 97).unwrap();
    assert_eq!(s.advance(73), Ok(None));
    assert_eq!(
        s.ready(ticket, window(0, 200)),
        Ok(Range { start: 73, end: 97 })
    );
}

#[test]
fn failed_return_never_implies_home_even_after_sleep() {
    for mut radio in radios() {
        let mut s = device();
        let peer = s.select_peer(id(1)).unwrap();
        let plan = window(100, 200);
        let ticket = s.visit(peer, plan, plan.time.end).unwrap();
        radio.request(ticket);
        s.ready(ticket, radio.grant(ticket, plan)).unwrap();
        assert_eq!(s.advance(120), Ok(None));
        assert!(s.can_send(ticket, peer, plan.channel, 120));
        assert_eq!(s.recovery_required(ticket), Ok(None));
        assert!(!s.can_send(ticket, peer, plan.channel, 120));
        assert_eq!(s.lifecycle(), Lifecycle::Stopping);
        assert_eq!(s.scan(400), Err(Error::Offline));
        assert_eq!(s.advance(400), Ok(None));
        assert_eq!(s.resume(), Err(Error::Busy));
        let old = s.epoch();
        s.quiesced(old).unwrap();
        s.resume().unwrap();
        assert_eq!(s.visit(peer, window(500, 600), 600), Err(Error::Stale));
        assert_eq!(s.released(ticket), Err(Error::Stale));
        let scan = s.scan(501).unwrap();
        assert_eq!(s.recovery_required(ticket), Err(Error::Stale));
        assert!(s.accepts_scan_result(scan));
        let fresh = s.select_peer(id(1)).unwrap();
        assert_eq!(s.visit(fresh, window(500, 600), 600), Err(Error::Busy));
    }
}

#[test]
fn all_small_ranges_match_direct_time_oracle() {
    // Enumerate times independently. The service window, return deadline or grant may end first.
    let mut count = 0;
    for first in 0..=7 {
        for last in 0..=7 {
            for return_by in 0..=7 {
                let mut s = device();
                let owner = s.select_peer(id(1)).unwrap();
                let plan = window(1, 6);
                let Ok(ticket) = s.visit(owner, plan, return_by) else {
                    assert!(return_by <= 1);
                    continue;
                };
                let _ = s.ready(ticket, window(first, last));
                for now in 0..=7 {
                    assert_eq!(s.advance(now), Ok(None));
                    let reference = (1..6).contains(&now) && (first..last).contains(&now) && now < return_by;
                    assert_eq!(s.can_send(ticket, owner, plan.channel, now), reference);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 3072);
}

#[test]
fn discovery_has_no_peer_and_never_grants_data() {
    for mut radio in radios() {
        let mut s = device();
        let discovery = s.select_interface(id(77), 1).unwrap();
        assert_eq!(discovery.peer(), None);
        let plan = window(100, 200);
        let t = s.visit(discovery, plan, plan.time.end).unwrap();
        radio.request(t);
        s.advance(100).unwrap();
        assert!(!s.can_announce(t, discovery, plan.channel, 100));
        let interval = s.ready(t, radio.grant(t, plan)).unwrap();
        s.advance(interval.start).unwrap();
        assert!(s.can_announce(t, discovery, plan.channel, interval.start));
        assert!(!s.can_direct(t, discovery, plan.channel, interval.start));
        assert!(!s.can_announce(t, discovery, channel(6, Width::Mhz20), interval.start));
        assert!(!s.can_send(t, discovery, plan.channel, interval.start));
        let new = s.select_interface(id(77), 1).unwrap();
        assert_ne!(new, discovery);
        assert!(!s.can_announce(t, discovery, plan.channel, interval.start));
        assert!(!s.can_announce(t, new, plan.channel, interval.start));
        radio.restored();
        s.released(t).unwrap();
        let owner = s.select_peer(id(1)).unwrap();
        let next = s.visit(owner, plan, plan.time.end).unwrap();
        radio.request(next);
        s.ready(next, radio.grant(next, plan)).unwrap();
        assert!(s.can_send(next, owner, plan.channel, interval.start));
        assert!(!s.can_direct(next, owner, plan.channel, interval.start));
        assert!(!s.can_announce(next, owner, plan.channel, interval.start));
    }
}

#[test]
fn direct_window_requires_a_real_grant_and_is_not_a_peer_grant() {
    for mut radio in radios() {
        let mut s=device();
        let interface=s.select_interface(id(77),15).unwrap();
        let plan=window(100,200);
        let ticket=s.visit(interface, plan, plan.time.end).unwrap();
        radio.request(ticket);
        s.advance(100).unwrap();
        assert!(!s.can_direct(ticket,interface,plan.channel,100));
        let actual=s.ready(ticket,radio.grant(ticket,plan)).unwrap();
        s.advance(actual.start).unwrap();
        assert!(s.can_announce(ticket,interface,plan.channel,actual.start));
        assert!(s.can_direct(ticket,interface,plan.channel,actual.start));
        assert!(!s.can_send(ticket,interface,plan.channel,actual.start));
        assert!(!s.can_direct(ticket,interface,channel(6,Width::Mhz20),actual.start));
        s.advance(actual.end).unwrap();
        assert!(!s.can_direct(ticket,interface,plan.channel,actual.end));
        radio.restored();
        s.released(ticket).unwrap();
        assert!(!s.can_direct(ticket,interface,plan.channel,actual.start));
    }
}

#[test]
fn matching_serial_alone_does_not_authorize_an_interface() {
    // Replay twice from the same start and sequence number, changing only identity or purpose.
    let mut s = device();
    let grant = s.select_interface(id(77), 1).unwrap();
    let same = device().select_interface(id(77), 1).unwrap();
    assert_eq!(grant, same);
    for other in [
        device().select_interface(id(77), 15).unwrap(),
        device().select_interface(id(78), 1).unwrap(),
        device().select_peer(id(77)).unwrap(),
    ] {
        assert_ne!(grant, other);
        assert_eq!(s.revoke(other), Err(Error::Stale));
    }
    s.revoke(grant).unwrap();
    assert_ne!(grant, s.select_interface(id(77), 1).unwrap());
}

#[test]
fn one_interface_window_carries_only_the_requested_uses() {
    use RadioUse::*;
    for mut radio in radios() {
        for mask in 1..=15 {
            let mut s=device();
            assert_eq!(s.select_interface(id(37),0),Err(Error::Invalid));
            assert_eq!(s.select_interface(id(37),17),Err(Error::Invalid));
            let owner=s.select_interface(id(37),mask).unwrap();
            assert_eq!(owner.interface(),Some(id(37)));
            let plan=window(100,200);
            let t=s.visit(owner, plan, plan.time.end).unwrap();
            radio.request(t);
            s.advance(100).unwrap();
            let actual=s.ready(t,radio.grant(t,plan)).unwrap();
            s.advance(actual.start).unwrap();
            for (flag,kind) in [(1,Announce),(2,Indication),(4,Group),(8,Data)] {
                assert_eq!(s.can_use(t,owner,kind,plan.channel,actual.start),mask&flag!=0);
                assert!(!s.can_use(t,owner,kind,plan.channel,actual.end));
            }
            // Radio availability cannot bypass peer installation or contact-window checks for unicast.
            assert!(!s.can_send(t,owner,plan.channel,actual.start));
            let next=s.select_interface(id(38),15).unwrap();
            for kind in [Announce,Indication,Group,Data] {
                assert!(!s.can_use(t,owner,kind,plan.channel,actual.start));
                assert!(!s.can_use(t,next,kind,plan.channel,actual.start));
            }
            radio.restored();
        }
    }
}
