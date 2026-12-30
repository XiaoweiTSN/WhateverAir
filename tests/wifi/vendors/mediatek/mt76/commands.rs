//! Check payload boundaries at 32, 33 and 64 channels and sequence wrap. IDs serve only in-memory layout checks.
use mt_scan::{Progress, SIZE, Scanner};
use std::{
    io::{self, Read},
    num::NonZeroU64,
};
use whateverair_core::{
    Error, ScanResult, Session,
    scan::{Request, Source},
};

fn main() {
    let mut session = Session::new(NonZeroU64::MIN);
    let mut scanner = Scanner::default();
    let mut expected = [0u8; SIZE + 4];
    let mut out = [0u8; SIZE];
    let mut count = 0;
    let mut reference = io::stdin().lock();
    for pass in 0..5 {
        for mode in 0u8..=5 {
            for n in [1, 2, 32, 33, 64] {
                let address = (pass % 2 != 0).then_some([2, 0, 0, 0, 0, 1]);
                let mut req = Request::new(Source::Radio, address).unwrap();
                for i in 0..mode.saturating_sub(1) {
                    let len = if i == 3 { 32 } else { usize::from(i) + 1 };
                    req.target(&[0xf0 + i; 32][..len]).unwrap();
                }
                for c in 1..=n {
                    req.channels.include(c, mode != 0).unwrap();
                }
                let ticket = session.scan(1).unwrap();
                let mut scan = scanner.plan(&req, ticket, 3).unwrap();
                out.fill(0xcc);
                let key = scan.issue(&session, &mut out).unwrap();
                reference.read_exact(&mut expected).unwrap();
                assert_eq!(out, expected[..SIZE]);
                let notice = session.finish_scan(ticket, ScanResult::Cancelled).unwrap();
                assert_eq!(notice.ticket, ticket);
                assert_eq!(scan.cancel(&session).unwrap(), expected[SIZE..]);
                assert_eq!(scan.cancel(&session), None);
                assert_eq!(session.scan(2), Err(Error::Busy));
                assert_eq!(
                    scan.returned(&mut session, key),
                    Ok(Progress::Released(None))
                );
                count += 1;
            }
        }
    }
    let mut fixed = [[0u8; SIZE]; 5];
    for plan in &mut fixed {
        reference.read_exact(plan).unwrap();
    }
    for (variant, first) in [(2, 1), (3, 7)] {
        let mut fresh = Scanner::default();
        for (i, start, end) in [
            (0, 1, 11),
            (1, 1, 11),
            (variant, first, first + 4),
            (4, 1, 11),
        ] {
            let mut req = Request::new(Source::Radio, None).unwrap();
            for c in start..=end {
                req.channels.include(c, false).unwrap();
            }
            let ticket = session.scan(2).unwrap();
            let mut scan = fresh.plan(&req, ticket, 0).unwrap();
            let key = scan.issue(&session, &mut out).unwrap();
            assert_eq!(out, fixed[i]);
            if i == variant {
                let notice = session.finish_scan(ticket, ScanResult::Cancelled).unwrap();
                assert_eq!(notice.result, ScanResult::Cancelled);
                assert_eq!(scan.cancel(&session), Some([3, 0, 0, 0]));
                assert_eq!(session.scan(2), Err(Error::Busy));
                assert_eq!(
                    scan.returned(&mut session, key),
                    Ok(Progress::Released(None))
                );
            } else {
                let mut done = [0; 476];
                done[0] = out[0];
                done[4..7].copy_from_slice(&[11, 7, 4]);
                scan.event(key, mt_scan::DONE, &done).unwrap();
                let Ok(Progress::Released(Some(notice))) = scan.returned(&mut session, key) else {
                    panic!("Expected exactly one terminal event on normal completion");
                };
                assert_eq!(notice.result, ScanResult::Complete);
            }
        }
    }
    assert_eq!(reference.read(&mut [0]).unwrap(), 0);
    assert_eq!(count, 150);
    println!("MT7922 scan command bytes matched for {count} start/cancel pairs and two four-round passive scan paths");
}
