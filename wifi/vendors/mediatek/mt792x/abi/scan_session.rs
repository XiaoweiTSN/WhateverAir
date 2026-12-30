//! Pair cold-start short sequences with core request IDs within one exclusive transaction.
use core::{mem, num::NonZeroU64};
use whateverair_core::{Activity, Error, ScanResult, Session, Ticket};

struct State {
    session: Session,
    ticket: Option<Ticket>,
    tag: u8,
}

const _: () = assert!(mem::size_of::<State>() <= 512 && mem::align_of::<State>() <= 8);
const _: () = assert!(!mem::needs_drop::<State>());

const BEGIN: u8 = 1;
const ACCEPT: u8 = 2;
const COMPLETE: u8 = 3;
const CANCEL: u8 = 4;
const RELEASE: u8 = 5;
const STOP: u8 = 6;

impl State {
    #[inline(always)]
    fn step(&mut self, action: u8, tag: u8) -> u8 {
        if action == STOP {
            let _ = self.session.stop();
            return 1;
        }
        if action == BEGIN {
            // At most four requests without reuse. Hardware polling has a separate bounded wait.
            if tag == 0 || tag > 4 || self.tag.checked_add(1) != Some(tag) {
                return 0;
            }
            return match self.session.scan(u64::MAX) {
                Ok(ticket) => {
                    self.ticket = Some(ticket);
                    self.tag = tag;
                    1
                }
                Err(Error::Busy) => 2,
                _ => 0,
            };
        }
        let Some(ticket) = self.ticket else { return 0 };
        if tag != self.tag {
            return 0;
        }
        let ok = match action {
            ACCEPT => self.session.accepts_scan_result(ticket),
            COMPLETE | CANCEL => {
                let result = if action == COMPLETE {
                    ScanResult::Complete
                } else {
                    ScanResult::Cancelled
                };
                self.session
                    .finish_scan(ticket, result)
                    .is_some_and(|notice| notice.ticket == ticket && notice.result == result)
            }
            RELEASE => {
                if !matches!(self.session.activity(), Activity::Draining(t) if t == ticket)
                    || !matches!(self.session.released(ticket), Ok(None))
                {
                    return 0;
                }
                self.ticket = None;
                true
            }
            _ => false,
        };
        u8::from(ok)
    }
}

/// # Safety
/// Provide aligned, exclusive, writable storage of sufficient length. Initialize with action 0. Reuse
/// unchanged storage at the same address without concurrency or reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_scan_step(raw: *mut u8, len: usize, action: u8, tag: u8) -> u8 {
    let state = raw.cast::<State>();
    if state.is_null() || !state.is_aligned() || len < mem::size_of::<State>() {
        return 0;
    }
    if action == 0 {
        // No cross-device cache or external callbacks. Destroy device and requests after each trial.
        unsafe {
            state.write(State {
                session: Session::new(NonZeroU64::MIN),
                ticket: None,
                tag: 0,
            });
        }
        return 1;
    }
    unsafe { (&mut *state).step(action, tag) }
}
