//! Read event types from the C test and inject hardware timing independently.
use std::num::NonZeroU64;
use whateverair_core::*;
mod frontend;

fn scan(events: &[&str]) {
    let mut s = Session::new(NonZeroU64::MIN);
    let a = s.scan(40).unwrap();
    assert_eq!(events[0], "cancelled");
    let notice = s.finish_scan(a, ScanResult::Cancelled).unwrap();
    assert_eq!(notice.ticket, a);
    assert_eq!(notice.result, ScanResult::Cancelled);
    assert_eq!(s.scan(80), Err(Error::Busy));
    match &events[1..] {
        ["cancel-failed"] => {
            assert_eq!(s.recovery_required(a), Ok(None));
            assert_eq!(s.scan(80), Err(Error::Offline));
            s.quiesced(s.epoch()).unwrap();
            s.resume().unwrap();
        }
        ["cancel-sent"] => {
            assert_eq!(s.scan(80), Err(Error::Busy));
            assert_eq!(s.released(a), Ok(None));
        }
        _ => panic!("Unexpected scan event"),
    }
    let b = s.scan(80).unwrap();
    assert_eq!(s.finish_scan(a, ScanResult::Complete), None);
    assert_eq!(s.released(a), Err(Error::Stale));
    assert!(s.accepts_scan_result(b));
}

fn auth(events: &[&str], fail_after: Option<usize>) -> (usize, LinkState) {
    use LinkEvent::{FirstBeacon, HandshakeDone, Installed, Rejected};
    use LinkState::*;
    let mut s = Session::new(NonZeroU64::MIN);
    let c = s.associated().unwrap();
    s.link_event(c, FirstBeacon).unwrap();
    let mut pending = Vec::new();
    let mut completed = 0;
    let mut reports = frontend::Frontend::default();
    let mut announced = false;
    for &event in events {
        match event {
            "pairwise" | "group" => {
                let key = if event == "group" {
                    Key::Group
                } else {
                    Key::Pairwise
                };
                pending.push(s.install(c, key).unwrap());
                assert_eq!(s.link_state(c), Ok(Waiting));
            }
            "protocol-done" => {
                // Hold all firmware acknowledgments even after the library finishes.
                assert!(!pending.is_empty() && !announced);
                announced = true;
                assert_eq!(s.link_event(c, HandshakeDone), Ok(Waiting));
            }
            "pair-checked" => {
                assert_eq!(s.link_state(c), Ok(Waiting));
                assert!(announced);
                announced = false;
                // Compare both sides before returning confirmations in reverse order. The last one can fail.
                while let Some(request) = pending.pop() {
                    if pending.is_empty() && fail_after == Some(completed) {
                        assert_eq!(s.link_event(c, Rejected(request)), Ok(Failed));
                        assert_eq!(s.link_event(c, Installed(request)), Err(Error::Stale));
                        assert!(!reports.report(&s, c));
                        return (completed, Failed);
                    }
                    let state = s.link_event(c, Installed(request)).unwrap();
                    if !pending.is_empty() {
                        assert_eq!(state, Waiting);
                    }
                }
                assert_eq!(s.link_state(c), Ok(PortOpen { first_beacon: true }));
                assert_eq!(reports.report(&s, c), completed == 0);
                completed += 1;
            }
            "rejected" => {
                let rejected = pending.pop().unwrap();
                assert_eq!(s.link_event(c, Rejected(rejected)), Ok(Failed));
                for late in pending.drain(..) {
                    assert_eq!(s.link_event(c, Installed(late)), Err(Error::Stale));
                }
            }
            _ => panic!("Unexpected authentication event"),
        }
    }
    assert!(pending.is_empty() && !announced);
    (completed, s.link_state(c).unwrap())
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let events: Vec<_> = args.iter().map(String::as_str).collect();
    match events[0] {
        "scan" => {
            let mut scans = events[1..].split(|e| *e == "scan");
            for _ in 0..2 {
                scan(scans.next().unwrap());
            }
            assert!(scans.next().is_none());
            println!("Rust verified both upstream cancellation paths and isolated late messages from later scans");
        }
        "associated" => {
            use LinkState::*;
            let open = PortOpen { first_beacon: true };
            let expected = [
                (3, open),
                (1, open),
                (0, Failed),
                (0, Failed),
                (1, Failed),
                (0, Waiting),
            ];
            let mut cases = events.split_inclusive(|e| *e == "end");
            for outcome in expected {
                let ["associated", case @ .., "end"] = cases.next().unwrap() else {
                    panic!("Incomplete authentication events");
                };
                assert_eq!(auth(case, None), outcome);
                for round in 0..outcome.0 {
                    assert_eq!(auth(case, Some(round)), (round, Failed));
                }
            }
            assert!(cases.next().is_none());
            println!("Rust verified six authentication paths and injected a delayed key installation failure");
        }
        _ => panic!("Unknown event source"),
    }
}
