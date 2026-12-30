//! The device task supplies monotonic time, current connection responses and authorization. Start TX timers
//! on successful submission only.
#![forbid(unsafe_code)]
use super::station::Reply;

#[repr(C)]
pub struct Mlme {
    due: u64,
    last_beacon: u64,
    phase: u8,
    attempts: u8,
    secure: u8,
    pad: [u8; 5],
}

const AUTH: u8 = 1;
const ASSOC: u8 = 2;
const WAIT: u8 = 3;
const ONLINE: u8 = 4;

#[repr(u8)]
pub enum Work {
    None,
    Auth,
    Associate,
    Bind,
    Publish,
    Reject,
    Left,
    NoReply,
    NoKey,
    NoBeacon,
    Invalid,
}

impl Mlme {
    pub fn next(&mut self, now: u64, reply: &Reply, can_report: bool) -> Work {
        if reply.kind == 3 {
            return Work::Left;
        }
        if self.phase == AUTH || self.phase == ASSOC {
            if self.attempts != 0 && reply.kind == self.phase {
                if reply.status != 0 {
                    return Work::Reject;
                }
                self.phase += 1;
                self.attempts = 0;
                if self.phase == WAIT {
                    self.due = now.saturating_add(if self.secure != 0 {
                        12_000_000
                    } else {
                        4_000_000
                    });
                    return Work::Bind;
                }
                self.due = 0;
            }
            if now < self.due {
                return Work::None;
            }
            if self.attempts >= 4 {
                return Work::NoReply;
            }
            return if self.phase == AUTH {
                Work::Auth
            } else {
                Work::Associate
            };
        }
        if self.phase == WAIT {
            if can_report && self.last_beacon != 0 {
                self.phase = ONLINE;
                return Work::Publish;
            }
            if now >= self.due {
                return if self.last_beacon == 0 {
                    Work::NoBeacon
                } else {
                    Work::NoKey
                };
            }
        } else if self.phase == ONLINE {
            if now.saturating_sub(self.last_beacon) >= 10_000_000 {
                return Work::NoBeacon;
            }
        } else {
            return Work::Invalid;
        }
        Work::None
    }

    pub fn sent(&mut self, now: u64) {
        self.attempts = self.attempts.saturating_add(1);
        self.due = now.saturating_add(if self.phase == AUTH { 500_000 } else { 750_000 });
    }
}
