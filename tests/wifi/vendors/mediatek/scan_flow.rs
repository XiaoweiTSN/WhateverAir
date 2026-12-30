//! Synthetic inputs traverse Tahoe, the shared core and MT7922. Explicitly inject RX and return confirmations.
use mt_scan::{DONE, Progress, SIZE, Scanner};
use std::num::NonZeroU64;
#[path = "../../protocols/scan/fixtures.rs"]
mod fixtures;
use fixtures::{frame, input, policy, put};
use tahoe_scan::{MAX_MESSAGE, decode, message, status};
use whateverair_core::{Activity, Error, ScanResult, Session, management::Bss, scan::{Request, Source}};

fn session() -> Session {
    Session::new(NonZeroU64::MIN)
}
fn done(wire: u8, count: u8) -> [u8; 476] {
    let mut d = [0; 476];
    d[0] = wire;
    d[4] = count;
    d[5] = 7;
    d
}

#[test]
fn hardware_scan_plan() {
    assert_eq!((mt_scan::START, mt_scan::CANCEL), (0x40003, 0x4001b));
    let allowed = policy();
    let raw = input(3, &[(6, 0x8a)]);
    let accurate = decode(&raw, &allowed).unwrap();
    assert_eq!(accurate.request.source(), Source::Radio);
    let mut s = session();
    let ticket = s.scan(1).unwrap();
    let mut hw = Scanner::default();
    assert!(hw.plan(&accurate.request, ticket, 0).is_ok());
    let mut invalid = Request::new(Source::Radio, None).unwrap();
    assert!(hw.plan(&invalid, ticket, 0).is_err());
    for c in 1..=65 {
        invalid.channels.include(c, false).unwrap();
    }
    assert!(hw.plan(&invalid, ticket, 0).is_err());
}

#[test]
fn wildcard_directed_and_passive_share_one_completion() {
    let mut raw = input(1, &[]);
    put(&mut raw, 0x1c, 1);
    raw[0x20] = 1;
    put(&mut raw, 0x1318, 10);
    for i in 0..9 {
        let offset = 0x131c + 56 * i;
        put(&mut raw, offset, 1);
        put(&mut raw, offset + 4, 1);
        raw[offset + 8] = i as u8 + 2;
    }
    let scan = decode(&raw, &policy()).unwrap();
    assert!(scan.request.wildcard());
    assert_eq!(scan.request.targets().len(), 10);
    let mut s = session();
    let t = s.scan(400).unwrap();
    let mut hw = Scanner::default();
    let mut q = hw.plan(&scan.request, t, 1).unwrap();
    let mut out = [0u8; SIZE];
    let mut old = None;
    for (index, expected) in [0, 4, 4, 2, 0].into_iter().enumerate() {
        let k = q.issue(&s, &mut out).unwrap();
        assert_eq!(q.issue(&s, &mut out), Err(Error::Busy));
        assert_eq!(out[4], expected);
        assert_eq!(out[1185], u8::from(expected > 0));
        if expected > 0 {
            assert_eq!(out[12], 1 + (index as u8 - 1) * 4);
        }
        if index < 4 {
            assert_eq!(&out[158..164], &[4, 2, 1, 6, 2, 149]);
            assert_eq!((out[2], out[5]), (1, 2));
        } else {
            assert_eq!(&out[158..162], &[4, 1, 2, 52]);
            assert_eq!((out[2], out[5]), (0, 0));
        }
        let reply = done(out[0], out[159]);
        if let Some(prev) = old {
            assert_eq!(q.event(prev, DONE, &reply), Err(Error::Stale));
            assert_eq!(q.returned(&mut s, prev), Err(Error::Stale));
        }
        q.event(k, DONE, &reply).unwrap();
        assert_eq!(q.event(k, DONE, &reply), Err(Error::Stale));
        assert_eq!(s.scan(500), Err(Error::Busy));
        let p = q.returned(&mut s, k).unwrap();
        if index < 4 {
            assert_eq!(p, Progress::More);
        } else {
            let Progress::Released(Some(n)) = p else {
                panic!()
            };
            assert_eq!((n.ticket, n.result), (t, ScanResult::Complete));
            assert_eq!(status(n.result), [0; 4]);
        }
        old = Some(k);
    }
    assert_eq!(s.activity(), Activity::Idle);
    assert_eq!(q.issue(&s, &mut out), Err(Error::Stale));
}

#[test]
fn late_results_after_cancel_wrap_and_reboot() {
    let request = decode(&input(2, &[(6, 0x10a)]), &policy()).unwrap().request;
    let f = frame(6);
    let bss = Bss::parse(&f, 6, -68).unwrap();
    let mut slot = [0xcc; MAX_MESSAGE];
    let data = message(&bss, &mut slot).unwrap();
    assert_eq!(&data[0x44..], &f[36..]);
    assert_eq!(&data[0x30..0x34], &(-68i32).to_le_bytes());
    let mut s = session();
    let mut hw = Scanner::default();
    let mut stale = None;
    let mut out = [0u8; SIZE];
    for i in 0..=128 {
        let t = s.scan(100).unwrap();
        let mut q = hw.plan(&request, t, 0).unwrap();
        let k = q.issue(&s, &mut out).unwrap();
        let event = done(out[0], 1);
        assert!(q.accepts(&s, k, &bss));
        if i == 128 {
            let old = stale.unwrap();
            assert_eq!(out[0], 1);
            assert!(!q.accepts(&s, old, &bss));
            assert_eq!(q.event(old, DONE, &event), Err(Error::Stale));
            assert_eq!(q.returned(&mut s, old), Err(Error::Stale));
            q.event(k, DONE, &event).unwrap();
            assert!(!q.accepts(&s, k, &bss));
            let result = q.returned(&mut s, k).unwrap();
            assert!(matches!(result,Progress::Released(Some(n)) if n.result==ScanResult::Complete));
            break;
        }
        if i == 0 {
            stale = Some(k);
        }
        let n = s.finish_scan(t, ScanResult::Cancelled).unwrap();
        assert_eq!(status(n.result), [0xeb, 2, 0, 0xe0]);
        assert_eq!(s.finish_scan(t, ScanResult::Complete), None);
        assert!(!q.accepts(&s, k, &bss));
        assert_eq!(q.cancel(&s), Some([out[0], 0, 0, 0]));
        assert!(q.cancel(&s).is_none());
        assert_eq!(s.scan(500), Err(Error::Busy));
        if i == 0 {
            assert_eq!(s.recovery_required(t), Ok(None));
            assert_eq!(s.scan(500), Err(Error::Offline));
            s.quiesced(s.epoch()).unwrap();
            s.resume().unwrap();
            assert_eq!(q.returned(&mut s, k), Err(Error::Stale));
        } else {
            q.event(k, DONE, &event[..348]).unwrap();
            assert_eq!(q.returned(&mut s, k), Ok(Progress::Released(None)));
        }
    }
    assert_eq!(s.activity(), Activity::Idle);
}

#[test]
fn event_lengths_deadline_and_missing_confirmation() {
    let request = decode(&input(2, &[(6, 0x10a)]), &policy()).unwrap().request;
    let mut hw = Scanner::default();
    let mut s = session();
    let mut out = [0u8; SIZE];
    for i in 0..3 {
        let t = s.scan(200).unwrap();
        let mut q = hw.plan(&request, t, 0).unwrap();
        let k = q.issue(&s, &mut out).unwrap();
        let expected = done(out[0], 1);
        for n in 0..expected.len() {
            if n != 348 {
                assert_eq!(q.event(k, DONE, &expected[..n]), Err(Error::Invalid));
            }
        }
        assert_eq!(q.event(k, DONE + 1, &expected), Err(Error::Invalid));
        assert_eq!(q.event(k, DONE, &done(out[0] ^ 0x80, 1)), Err(Error::Stale));
        assert_eq!(q.event(k, DONE, &done(out[0], 0)), Err(Error::Invalid));
        assert_eq!(q.event(k, DONE, &done(out[0], 65)), Err(Error::Invalid));
        for state in [0, 1, 6, 8, 255] {
            let mut partial = expected;
            partial[5] = state;
            for size in [348, 476] {
                assert_eq!(q.event(k, DONE, &partial[..size]), Err(Error::Invalid));
            }
        }
        if i == 0 {
            let result = q.returned(&mut s, k).unwrap();
            assert!(matches!(result,Progress::Released(Some(n)) if n.result==ScanResult::Failed));
            assert_eq!(status(ScanResult::Failed), [0xbc, 2, 0, 0xe0]);
        } else if i == 1 {
            q.event(k, DONE, &expected[..348]).unwrap();
            let n = s.finish_scan(t, ScanResult::Cancelled).unwrap();
            assert_eq!(n.ticket, t);
            assert!(q.cancel(&s).is_none());
            assert_eq!(q.returned(&mut s, k), Ok(Progress::Released(None)));
        } else {
            let timeout = s.advance(200).unwrap().unwrap();
            assert_eq!(status(timeout.result), [0xd6, 2, 0, 0xe0]);
            assert_eq!(q.cancel(&s).unwrap()[0], out[0]);
            q.event(k, DONE, &expected).unwrap();
            assert_eq!(s.scan(300), Err(Error::Busy));
            assert_eq!(q.returned(&mut s, k), Ok(Progress::Released(None)));
        }
    }
    assert_eq!(s.activity(), Activity::Idle);
}
