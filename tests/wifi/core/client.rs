use super::*;

#[test]
fn changing_ap_invalidates_old_beacon_and_install() {
    let mut s = device();
    let a = channel(36, Width::Mhz20);
    let b = channel(161, Width::Mhz80);
    let first = s.begin_join(a).unwrap();
    s.tuned_for_join(first, a).unwrap();
    let old = s.joined(first, true).unwrap();
    let key = s.install(old, Key::Pairwise).unwrap();
    let next = s.join_from(Some(old), b).unwrap();
    assert_eq!(s.tuned_for_join(first, a), Err(Error::Stale));
    s.tuned_for_join(next, b).unwrap();
    let new = s.joined(next, true).unwrap();
    assert_eq!(s.link_event(old, LinkEvent::FirstBeacon), Err(Error::Stale));
    assert_eq!(s.link_event(new, LinkEvent::Installed(key)), Err(Error::Stale));
    assert_eq!(s.join_from(Some(old), a), Err(Error::Stale));
    assert!(!s.can_transmit(new, Traffic::Data, b));
    assert_eq!(s.home(), Some(b));
}

#[test]
fn returning_never_invents_a_home() {
    let mut s = device();
    let target = channel(6, Width::Mhz20);
    let join = s.begin_join(target).unwrap();
    assert_eq!(s.joined(join, false), Err(Error::Stale));
    assert_eq!(s.scan(40), Err(Error::Busy));
    let peer = s.select_peer(id(7)).unwrap();
    assert_eq!(s.visit(peer, window(1, 50), 50), Err(Error::Busy));
    assert_eq!(
        s.tuned_for_join(join, channel(11, Width::Mhz20)),
        Err(Error::Stale)
    );
    s.tuned_for_join(join, target).unwrap();
    let conn = s.joined(join, false).unwrap();
    assert_eq!(s.install(conn, Key::Pairwise), Err(Error::Stale));
    assert!(s.can_transmit(conn, Traffic::Address, target));
    let peer = s.select_peer(id(7)).unwrap();
    assert_eq!(s.visit(peer, window(1, 50), 50), Err(Error::Busy));
    s.link_event(conn, LinkEvent::FirstBeacon).unwrap();
    let visit = s.visit(peer, window(1, 50), 50).unwrap();
    assert_eq!(s.home(), Some(target));
    assert!(s.tuned().is_none());
    s.ready(visit, window(1, 48)).unwrap();
    assert_eq!(s.tuned(), Some(channel(149, Width::Mhz80)));
    assert!(!s.can_transmit(conn, Traffic::Data, target));
    s.advance(50).unwrap();
    assert_eq!(s.returned_to(visit, None), Err(Error::Busy));
    s.returned_to(visit, Some(target)).unwrap();
    assert!(s.can_transmit(conn, Traffic::Data, target));
    s.disconnect(conn).unwrap();
    assert!(s.home().is_none());
    let peer = s.select_peer(id(8)).unwrap();
    let standalone = s.visit(peer, window(51, 100), 100).unwrap();
    s.revoke(peer).unwrap();
    s.returned_to(standalone, None).unwrap();
    assert_eq!(s.activity(), Activity::Idle);
}

#[test]
fn reserved_home_until_keys_and_actual_return() {
    let mut s = device();
    let home = channel(161, Width::Mhz20);
    let j = s.begin_join(home).unwrap();
    s.tuned_for_join(j, home).unwrap();
    let conn = s.joined(j, true).unwrap();
    assert_eq!(s.scan(900), Err(Error::Busy));
    assert!(s.can_transmit(conn, Traffic::Eapol, home));
    assert!(!s.can_transmit(conn, Traffic::Address, home));
    s.link_event(conn, LinkEvent::HandshakeDone).unwrap();
    for key in [Key::Pairwise, Key::Group] {
        let op = s.install(conn, key).unwrap();
        assert!(!s.can_transmit(conn, Traffic::Data, home));
        s.link_event(conn, LinkEvent::Installed(op)).unwrap();
    }
    assert_eq!(s.scan(900), Err(Error::Busy));
    s.link_event(conn, LinkEvent::FirstBeacon).unwrap();
    for n in 1..=400 {
        assert!(s.can_transmit(conn, Traffic::Data, home));
        let scan = s.scan(n + 1).unwrap();
        assert!(!s.can_transmit(conn, Traffic::Data, home));
        assert_eq!(s.returned_to(scan, Some(home)), Err(Error::Busy));
        assert!(s.finish_scan(scan, ScanResult::Cancelled).is_some());
        assert!(s.finish_scan(scan, ScanResult::Complete).is_none());
        assert_eq!(s.returned_to(scan, None), Err(Error::Busy));
        assert_eq!(s.begin_join(home), Err(Error::Busy));
        s.returned_to(scan, Some(home)).unwrap();
        assert_eq!(s.returned_to(scan, Some(home)), Err(Error::Stale));
    }
    let prior = s.epoch();
    let _ = s.stop();
    s.quiesced(prior).unwrap();
    s.resume().unwrap();
    assert_eq!(s.link_state(conn), Err(Error::Stale));
    assert_eq!(s.tuned_for_join(j, home), Err(Error::Stale));
    assert!(!s.can_transmit(conn, Traffic::Eapol, home));
    assert!(ScanIntent::Directed.supersedes(ScanIntent::Background));
    assert!(!ScanIntent::Directed.supersedes(ScanIntent::Directed));
}

#[test]
fn full_channel_identity_and_geometry() {
    let wide = Channel::decode(0xa005_3224).unwrap(); // 36/50, 160 MHz
    assert_eq!(wide.width, Width::Mhz160);
    for (raw, valid) in [
        (0x1402_0101, true), (0x2802_0301, true),
        (0x2802_0c0a, false), (0x5002_0701, false), (0x1405_0606, false),
        (0x1405_2524, false), (0x5005_2a24, true), (0x5005_2c24, false),
        (0xa005_3a24, false), (0x5005_9b95, true), (0x5005_9ba1, true), (0x5005_9795, false),
        (0x1406_0101, true), (0x5006_0701, true), (0xa006_0f1d, true),
        (0x5006_0b05, false), (0x5006_efed, false),
        (0, false), (0x3c05_2a24, false), (0xff05_2a24, false),
    ] {
        assert_eq!(Channel::decode(raw).is_some(), valid, "{raw:x}");
    }
    let mut s = device();
    let mut bad = wide;
    bad.center = bad.primary;
    assert_eq!(s.begin_join(bad), Err(Error::Invalid));
    let peer = s.select_peer(id(2)).unwrap();
    let mut visit = window(10, 100);
    visit.channel = bad;
    assert_eq!(s.visit(peer, visit, visit.time.end), Err(Error::Invalid));
    let ticket = s.begin_join(wide).unwrap();
    let narrower = Channel::decode(0x5005_2a24).unwrap();
    assert_eq!(s.tuned_for_join(ticket, narrower), Err(Error::Stale));
    s.tuned_for_join(ticket, wide).unwrap();
    let conn = s.joined(ticket, false).unwrap();
    assert!(!s.can_transmit(conn, Traffic::Data, narrower));
    assert!(s.can_transmit(conn, Traffic::Data, wide));
    s.link_event(conn, LinkEvent::FirstBeacon).unwrap();
    let scan = s.scan(100).unwrap();
    let _ = s.finish_scan(scan, ScanResult::Complete).unwrap();
    assert_eq!(s.returned_to(scan, Some(narrower)), Err(Error::Busy));
    s.returned_to(scan, Some(wide)).unwrap();
    s.disconnect(conn).unwrap();

    // Associate on the primary 20 MHz, then move to 80 MHz on confirmation. Check all 80 MHz parameters on TX, RX and scan return.
    let narrow161 = Channel::decode(0x1405_a1a1).unwrap();
    let wide161 = Channel::decode(0x5005_9ba1).unwrap();
    assert_eq!(wide161.encode(), 0x5005_9ba1);
    let ticket = s.begin_join(narrow161).unwrap();
    s.tuned_for_join(ticket, narrow161).unwrap();
    assert_eq!(s.joined_on(ticket, false, narrower), Err(Error::Invalid));
    assert_eq!(s.joined_on(ticket, false, bad), Err(Error::Invalid));
    let conn = s.joined_on(ticket, false, wide161).unwrap();
    assert_eq!(s.home(), Some(wide161));
    assert_eq!(s.tuned(), Some(wide161));
    assert!(!s.can_transmit(conn, Traffic::Data, narrow161));
    assert!(s.can_transmit(conn, Traffic::Data, wide161));
    s.link_event(conn, LinkEvent::FirstBeacon).unwrap();
    assert!(!s.can_receive(conn, narrow161));
    assert!(s.can_receive(conn, wide161));
    let scan = s.scan(200).unwrap();
    let _ = s.finish_scan(scan, ScanResult::Complete).unwrap();
    assert_eq!(s.returned_to(scan, Some(narrow161)), Err(Error::Busy));
    s.returned_to(scan, Some(wide161)).unwrap();
}
