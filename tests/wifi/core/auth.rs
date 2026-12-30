use super::*;
use LinkEvent::*;
use LinkState::{PortOpen, Waiting};

use super::frontend::Frontend;

#[test]
fn every_order_of_protocol_keys_and_first_beacon() {
    let mut count = 0;
    permutations(&mut [0, 1, 2, 3], 0, &mut |order| {
        let mut s = device();
        let c = s.associated().unwrap();
        let ptk = s.install(c, Key::Pairwise).unwrap();
        let gtk = s.install(c, Key::Group).unwrap();
        let events = [Installed(ptk), Installed(gtk), HandshakeDone, FirstBeacon];
        let mut front = Frontend::default();
        let mut seen = 0;
        for &index in order {
            let state = s.link_event(c, events[index]).unwrap();
            seen |= 1 << index;
            assert_eq!(
                state,
                if seen & 7 == 7 {
                    PortOpen {
                        first_beacon: seen == 15,
                    }
                } else {
                    Waiting
                }
            );
            assert_eq!(front.report(&s, c), seen == 15);
        }
        assert_eq!(s.link_event(c, Installed(ptk)), Err(Error::Stale));
        assert_eq!(s.link_event(c, Rejected(gtk)), Err(Error::Stale));
        assert!(!front.report(&s, c));
        count += 1;
    });
    assert_eq!(count, 24);
}

fn connected(s: &mut Session) -> Connection {
    let c = s.associated().unwrap();
    let pair = s.install(c, Key::Pairwise).unwrap();
    let group = s.install(c, Key::Group).unwrap();
    for e in [
        FirstBeacon,
        HandshakeDone,
        Installed(group),
        Installed(pair),
    ] {
        s.link_event(c, e).unwrap();
    }
    assert_eq!(s.link_state(c), Ok(PortOpen { first_beacon: true }));
    c
}

#[test]
fn same_slot_replacement_late_failure_and_rekey() {
    let mut s = device();
    let mut front = Frontend::default();
    let c = connected(&mut s);
    assert!(front.report(&s, c));
    let old = s.install(c, Key::Group).unwrap();
    let new = s.install(c, Key::Group).unwrap();
    assert_eq!(s.link_state(c), Ok(Waiting));
    assert_eq!(s.link_event(c, Installed(old)), Err(Error::Stale));
    assert_eq!(s.link_event(c, Rejected(old)), Err(Error::Stale));
    assert_eq!(s.scan(500), Err(Error::Busy));
    assert_eq!(
        s.link_event(c, Installed(new)),
        Ok(PortOpen { first_beacon: true })
    );
    assert!(!front.report(&s, c));
    let failed = s.install(c, Key::Group).unwrap();
    assert_eq!(s.link_event(c, Rejected(failed)), Ok(LinkState::Failed));
    assert_eq!(s.link_event(c, Installed(failed)), Err(Error::Stale));
    assert_eq!(s.link_event(c, HandshakeDone), Err(Error::Stale));
    s.disconnect(c).unwrap();
    assert!(s.scan(400).is_ok());
}

#[test]
fn roam_and_resume_drop_old_results() {
    let mut s = device();
    let old = s.associated().unwrap();
    let key = s.install(old, Key::Pairwise).unwrap();
    s.disconnect(old).unwrap();
    let new = s.associated().unwrap();
    let current = s.install(new, Key::Pairwise).unwrap();
    for e in [HandshakeDone, FirstBeacon, Installed(key), Failed] {
        assert_eq!(s.link_event(old, e), Err(Error::Stale));
    }
    assert_eq!(s.link_event(new, Installed(key)), Err(Error::Stale));
    assert_eq!(s.disconnect(old), Err(Error::Stale));
    assert_eq!(s.link_state(new), Ok(Waiting));
    assert_eq!(s.stop(), None);
    s.quiesced(s.epoch()).unwrap();
    s.resume().unwrap();
    assert_eq!(s.link_event(new, Installed(current)), Err(Error::Stale));
    let fresh = connected(&mut s);
    assert_ne!(fresh, old);
}

#[test]
fn rekey_preempts_visit_and_handshake_blocks_new_ones() {
    let mut s = device();
    let c = connected(&mut s);
    let owner = s.select_peer(id(2)).unwrap();
    let plan = window(0, 100);
    let a = s.visit(owner, plan, plan.time.end).unwrap();
    s.ready(a, plan).unwrap();
    assert!(s.can_send(a, owner, plan.channel, 0));
    let key = s.install(c, Key::Group).unwrap();
    assert!(!s.can_send(a, owner, plan.channel, 0));
    assert_eq!(s.activity(), Activity::Visiting(a, VisitPhase::Returning));
    assert_eq!(s.released(a), Ok(None));
    let other = s.select_peer(id(3)).unwrap();
    assert_eq!(s.visit(other, plan, plan.time.end), Err(Error::Busy));
    s.link_event(c, Installed(key)).unwrap();
    assert!(s.visit(other, plan, plan.time.end).is_ok());
}
