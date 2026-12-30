use super::*;
use ScanResult::*;

fn notice(ticket: Ticket, result: ScanResult) -> Option<Completion> {
    Some(Completion { ticket, result })
}

#[test]
fn cancel_retry_late_result_and_duplicate_release() {
    let mut s = device();
    let a = s.scan(40).unwrap();
    assert!(s.accepts_scan_result(a));
    assert_eq!(s.finish_scan(a, Cancelled), notice(a, Cancelled));
    assert!(!s.accepts_scan_result(a));
    assert_eq!(s.finish_scan(a, Complete), None);
    assert_eq!(s.activity(), Activity::Draining(a));
    assert_eq!(s.scan(90), Err(Error::Busy));
    assert_eq!(s.released(a), Ok(None));
    let b = s.scan(90).unwrap();
    assert!(!s.accepts_scan_result(a));
    assert!(s.accepts_scan_result(b));
    assert_eq!(s.finish_scan(a, Failed), None);
    assert_eq!(s.released(a), Err(Error::Stale));
    assert_eq!(s.recovery_required(a), Err(Error::Stale));
    assert_eq!(s.activity(), Activity::Scanning(b));
    assert_eq!(s.finish_scan(b, Complete), notice(b, Complete));
    assert_eq!(s.released(b), Ok(None));
    assert_eq!(s.activity(), Activity::Idle);
}

#[test]
fn cancellation_without_hardware_confirmation_requires_recovery() {
    let mut s = device();
    let a = s.scan(50).unwrap();
    // The upstream layer may signal cancellation before the cancel command fails.
    assert_eq!(s.finish_scan(a, Cancelled), notice(a, Cancelled));
    assert_eq!(s.advance(500), Ok(None));
    assert_eq!(s.scan(600), Err(Error::Busy));
    assert_eq!(s.recovery_required(a), Ok(None));
    assert_eq!(s.lifecycle(), Lifecycle::Stopping);
    assert_eq!(s.scan(600), Err(Error::Offline));
    assert_eq!(s.resume(), Err(Error::Busy));
    assert_eq!(s.released(a), Ok(None));
    assert_eq!(s.scan(600), Err(Error::Offline));
    s.quiesced(s.epoch()).unwrap();
    s.resume().unwrap();
    assert!(s.scan(600).is_ok());
}

#[test]
fn timeout_at_deadline_does_not_release_radio() {
    let mut s = device();
    assert_eq!(s.scan(0), Err(Error::Invalid));
    let a = s.scan(50).unwrap();
    assert_eq!(s.advance(49), Ok(None));
    assert!(s.accepts_scan_result(a));
    assert_eq!(s.advance(50), Ok(notice(a, TimedOut)));
    assert_eq!(s.advance(50), Ok(None));
    assert_eq!(s.advance(49), Err(Error::ClockReversed));
    assert_eq!(s.finish_scan(a, Complete), None);
    assert_eq!(s.activity(), Activity::Draining(a));
    assert_eq!(s.released(a), Ok(None));
    // The request was accepted but the backend declined it. Confirm the device stayed free.
    let b = s.scan(51).unwrap();
    assert_eq!(s.released(b), Ok(notice(b, Failed)));
    assert_eq!(s.activity(), Activity::Idle);
}

#[test]
fn sleep_wake_and_another_device() {
    let mut s = device();
    let mut other = Session::new(id(2));
    let old = s.epoch();
    let a = s.scan(40).unwrap();
    let b = other.scan(40).unwrap();
    assert_ne!(a, b);
    assert_eq!(s.released(b), Err(Error::Stale));
    assert_eq!(s.stop(), notice(a, Stopped));
    assert_eq!(s.stop(), None);
    assert_eq!(s.finish_scan(a, Complete), None);
    assert_eq!(s.quiesced(other.epoch()), Err(Error::Stale));
    s.quiesced(old).unwrap();
    assert_eq!(s.quiesced(old), Err(Error::Stale));
    s.resume().unwrap();
    let c = s.scan(70).unwrap();
    assert_ne!(c, a);
    assert!(!s.accepts_scan_result(a));
    assert_eq!(s.finish_scan(a, Complete), None);
    assert_eq!(s.released(a), Err(Error::Stale));
    assert_eq!(s.stop(), notice(c, Stopped));
    assert_eq!(s.quiesced(old), Err(Error::Stale));
    assert_eq!(s.lifecycle(), Lifecycle::Stopping);
    assert!(other.accepts_scan_result(b));
}

#[test]
fn one_terminal_in_all_720_orders() {
    #[derive(Clone, Copy)]
    enum Input {
        Cancel,
        Done,
        Expire,
        Release,
        Stop,
        Data,
    }
    use Input::*;
    let mut count = 0;
    permutations(
        &mut [Cancel, Done, Expire, Release, Stop, Data],
        0,
        &mut |order| {
            let mut s = device();
            let a = s.scan(10).unwrap();
            let mut result = None;
            for event in order {
                let emitted = match event {
                    Cancel => s.finish_scan(a, Cancelled),
                    Done => s.finish_scan(a, Complete),
                    Expire => s.advance(10).unwrap(),
                    Release => s.released(a).unwrap(),
                    Stop => s.stop(),
                    Data => {
                        assert_eq!(s.accepts_scan_result(a), result.is_none());
                        continue;
                    }
                };
                if let Some(event) = emitted {
                    assert_eq!(event.ticket, a);
                    assert!(result.replace(event.result).is_none());
                }
                assert!(result.is_some());
                assert!(!s.accepts_scan_result(a));
            }
            s.quiesced(s.epoch()).unwrap();
            assert_eq!(s.activity(), Activity::Idle);
            count += 1;
        },
    );
    assert_eq!(count, 720);
}

/// Simulate a 7-bit scan sequence. Hardware also checks band, event type and RX queue drain.
struct Wire {
    entries: [Option<Ticket>; 128],
}

impl Wire {
    fn bind(&mut self, seq: u8, t: Ticket) -> Result<(), Error> {
        let slot = &mut self.entries[usize::from(seq & 0x7f)];
        if slot.is_some() {
            return Err(Error::Busy);
        }
        *slot = Some(t);
        Ok(())
    }

    fn resolve(&self, seq: u8) -> Option<Ticket> {
        self.entries[usize::from(seq & 0x7f)]
    }
}

#[test]
fn wrapped_sequence_stays_quarantined_until_drain() {
    let mut s = device();
    let mut wire = Wire {
        entries: [None; 128],
    };
    for seq in 0..128 {
        let a = s.scan(50).unwrap();
        wire.bind(seq, a).unwrap();
        assert_eq!(s.finish_scan(a, Complete), notice(a, Complete));
        assert_eq!(s.released(a), Ok(None));
    }
    let b = s.scan(70).unwrap();
    assert_eq!(wire.bind(128, b), Err(Error::Busy));
    let old = wire.resolve(0).unwrap();
    assert!(!s.accepts_scan_result(old));
    assert_eq!(s.released(old), Err(Error::Stale));
    // Only a confirmed drain ends isolation. Subsequent stale host callbacks carry the full ticket.
    wire.entries.fill(None);
    wire.bind(0, b).unwrap();
    assert!(s.accepts_scan_result(wire.resolve(0).unwrap()));
    assert_eq!(s.finish_scan(old, Cancelled), None);
}
