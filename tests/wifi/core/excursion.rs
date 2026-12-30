use super::*;
use AwayPhase::*;

fn online() -> (Session, Connection, Channel) {
    let mut s = device();
    let home = channel(161, Width::Mhz80);
    let t = s.begin_join(home).unwrap();
    s.tuned_for_join(t, home).unwrap();
    let c = s.joined(t, false).unwrap();
    s.link_event(c, LinkEvent::FirstBeacon).unwrap();
    (s, c, home)
}

#[test]
fn elapsed_rest_allows_another_operation_in_the_same_tick() {
    let (mut s, c, home) = online();
    let peer = s.select_peer(id(17)).unwrap();
    s.advance(100).unwrap();
    for until in [100, 99, 0] {
        let scan = s.scan(200).unwrap();
        assert_eq!(s.finish_scan(scan, ScanResult::Failed).unwrap().result, ScanResult::Failed);
        s.returned_to_until(scan, Some(home), until).unwrap();
        assert_eq!(s.away(), Free);
        assert!(s.can_transmit(c, Traffic::Data, home));
        let visit = s.visit(peer, window(100, 200), 180).unwrap();
        assert!(s.returned_to_until(scan, Some(home), 190).is_err());
        assert_eq!(s.away(), Away);
        s.returned_to(visit, Some(home)).unwrap();
        assert_eq!(s.away(), Free);
    }
    let scan = s.scan(200).unwrap();
    assert_eq!(s.finish_scan(scan, ScanResult::Complete).unwrap().result, ScanResult::Complete);
    s.returned_to_until(scan, Some(home), 101).unwrap();
    assert_eq!(s.away(), Home);
    assert_eq!(s.scan(200), Err(Error::Busy));
    s.advance(101).unwrap();
    assert_eq!(s.away(), Free);
}

#[test]
fn every_scan_waits_for_an_actual_return_and_the_full_home_interval() {
    for result in [ScanResult::Complete, ScanResult::Cancelled, ScanResult::Failed, ScanResult::TimedOut] {
        let (mut s, c, home) = online();
        let peer = s.select_peer(id(17)).unwrap();
        for i in 0..100 {
            let base = i * 100;
            let t = s.scan(base + 40).unwrap();
            assert_eq!(s.away(), Away);
            assert_eq!(s.visit(peer, window(0, 20000), base + 80), Err(Error::Busy));
            assert!(s.returned_to(t, Some(home)).is_err());
            assert!(s.released(t).is_err());
            assert!(s.can_receive(c, home));
            assert!(!s.can_transmit(c, Traffic::Address, home));
            assert_eq!(s.advance(base + 39), Ok(None));
            let done = if result == ScanResult::TimedOut {
                s.advance(base + 40).unwrap()
            } else {
                s.finish_scan(t, result)
            };
            assert_eq!(done.unwrap().result, result);
            assert!(s.finish_scan(t, ScanResult::Complete).is_none());
            assert_eq!(s.advance(base + 60), Ok(None));
            assert!(s.returned_to(t, Some(channel(161, Width::Mhz20))).is_err());
            assert!(s.released(t).is_err());
            assert!(s.disconnect(c).is_err());
            assert!(s.can_receive(c, home));
            assert!(!s.can_transmit(c, Traffic::Data, home));
            s.returned_to_until(t, Some(home), base + 90).unwrap();
            assert!(s.returned_to_until(t, Some(home), u64::MAX).is_err());
            assert_eq!(s.advance(base + 60), Ok(None));
            assert!(s.can_transmit(c, Traffic::Data, home));
            s.advance(base + 89).unwrap();
            assert_eq!(s.away(), Home);
            assert_eq!(s.scan(base + 100), Err(Error::Busy));
            assert!(s.visit(peer, window(0, 20000), base + 100).is_err());
            s.advance(base + 90).unwrap();
            assert_eq!(s.away(), Free);
        }
    }
}

#[test]
fn reserved_home_never_grants_a_visit_or_survives_revocation() {
    for reserve in [false, true] {
        for mode in 0..4 {
            let (mut s, c, home) = online();
            let peer = s.select_peer(id(17)).unwrap();
            let plan = window(0, 1000);
            let t = s.visit(peer, plan, 60).unwrap();
            assert!(!s.can_transmit(c, Traffic::Data, home));
            if reserve {
                s.keep_home(t).unwrap();
                assert!(s.keep_home(t).is_err());
            }
            assert!(s.can_receive(c, home));
            assert!(!s.can_receive(c, plan.channel));
            assert!(!s.can_receive(c, channel(161, Width::Mhz20)));
            assert_eq!(s.tuned(), reserve.then_some(home));
            for traffic in [Traffic::Address, Traffic::Data, Traffic::Eapol] {
                assert_eq!(s.can_transmit(c, traffic, home), reserve);
            }
            assert!(!s.can_send(t, peer, plan.channel, 0));
            assert_eq!(s.scan(100), Err(Error::Busy));
            match mode {
                0 => {
                    assert_eq!(s.ready(t, plan).unwrap().end, 60);
                    assert!(s.can_send(t, peer, plan.channel, 0));
                }
                1 => assert!(s.ready(t, Window { channel: home, ..plan }).is_err()),
                2 => s.revoke(peer).unwrap(),
                _ => assert_eq!(s.advance(60), Ok(None)),
            }
            assert!(s.keep_home(t).is_err());
            assert!(!s.can_transmit(c, Traffic::Address, home));
            assert!(!s.can_receive(c, home));
            assert!(s.disconnect(c).is_err());
            s.advance(100).unwrap();
            assert!(s.released(t).is_err());
            assert!(s.ready(t, plan).is_err());
            assert!(s.returned_to(t, None).is_err());
            assert!(!s.can_receive(c, home));
            s.returned_to(t, Some(home)).unwrap();
            assert!(s.can_receive(c, home));
            assert!(s.can_transmit(c, Traffic::Data, home));
            assert_eq!(s.away(), Free);
            let next = s.scan(200).unwrap();
            assert!(s.keep_home(t).is_err());
            assert!(s.returned_to(t, Some(home)).is_err());
            assert!(!s.can_transmit(c, Traffic::Data, home));
            assert!(s.finish_scan(next, ScanResult::Cancelled).is_some());
            s.returned_to(next, Some(home)).unwrap();
        }
    }
}

#[test]
fn preparing_visit_keeps_only_the_current_authorized_downlink() {
    let (mut s, stale, home) = online();
    s.disconnect(stale).unwrap();
    let join = s.begin_join(home).unwrap();
    s.tuned_for_join(join, home).unwrap();
    let c = s.joined(join, false).unwrap();
    let peer = s.select_peer(id(17)).unwrap();
    assert_eq!(s.visit(peer, window(0, 100), 60), Err(Error::Busy));
    assert!(!s.can_receive(c, home));
    s.link_event(c, LinkEvent::FirstBeacon).unwrap();
    let t = s.visit(peer, window(0, 100), 60).unwrap();
    assert!(s.can_receive(c, home));
    assert!(!s.can_receive(stale, home));
    assert!(!s.can_transmit(c, Traffic::Data, home));
    assert_eq!(s.away(), Away);
    s.revoke(peer).unwrap();
    assert!(!s.can_receive(c, home));
    s.returned_to(t, Some(home)).unwrap();
    assert!(s.can_receive(c, home));
}

#[test]
fn reserved_scan_needs_its_own_start_and_real_return() {
    let (mut s, c, home) = online();
    let old = s.scan(200).unwrap();
    assert!(s.finish_scan(old, ScanResult::Cancelled).is_some());
    s.returned_to(old, Some(home)).unwrap();
    for mode in 0..3 {
        let t = s.scan(200).unwrap();
        assert!(s.keep_home(old).is_err());
        s.keep_home(t).unwrap();
        assert!(s.owns_scan(t) && !s.accepts_scan_result(t));
        assert!(s.scan_started(old).is_err());
        assert!(s.finish_scan(t, ScanResult::Complete).is_none());
        assert!(s.can_transmit(c, Traffic::Address, home));
        match mode {
            0 => {
                s.scan_started(t).unwrap();
                assert!(s.keep_home(t).is_err());
                assert!(s.scan_started(t).is_err());
                assert!(s.accepts_scan_result(t));
                assert!(!s.can_transmit(c, Traffic::Data, home));
                assert!(s.finish_scan(t, ScanResult::Complete).is_some());
            }
            1 => assert!(s.finish_scan(t, ScanResult::Cancelled).is_some()),
            _ => assert_eq!(s.advance(200).unwrap().unwrap().result, ScanResult::TimedOut),
        }
        assert!(!s.can_transmit(c, Traffic::Data, home));
        assert!(s.scan_started(t).is_err());
        assert!(s.keep_home(t).is_err());
        s.returned_to(t, Some(home)).unwrap();
        assert!(s.can_transmit(c, Traffic::Data, home));
    }
}
