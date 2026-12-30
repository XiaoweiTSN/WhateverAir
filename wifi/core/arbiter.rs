//! Select work on an idle radio from monotonic microseconds and one demand snapshot. Proposals reserve
//! nothing. The session verifies each grant, revocation, return and connection generation.

/// Requested service interval and return deadline. The backend decides admission.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Opportunity {
    pub start: u64,
    pub end: u64,
    pub return_by: u64,
    pub need: u8,
    pub shared: u8,
    pub channel: u8,
    pub continuous: u8,
    pub reserved: u32,
}

impl Opportunity {
    pub const ANNOUNCE: u8 = 1;
    pub const LISTEN: u8 = 2;
    pub const DATA: u8 = 3;
}

#[repr(C)]
#[derive(Default)]
pub struct Request {
    pub now: u64,
    pub deadline: u64,
    pub flags: u32,
    pub reserved: u32,
    pub current: Opportunity,
    pub next: Opportunity,
}

impl Request {
    pub const MANDATORY: u32 = 1;
    pub const IN_USE: u32 = 2;
    pub const HOME_ONLY: u32 = 4;
    pub const SCAN: u32 = 8;
    pub const DIRECTED: u32 = 16;
    pub const BETWEEN: u32 = 32;
    pub const HOME_SHARED: u32 = 64;

    #[inline]
    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Home,
    Finish,
    Scan,
    Share,
    Request,
    Wait,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Mandatory,
    InUse,
    Protected,
    Directed,
    FirstSlice,
    ScanDeadline,
    NoDemand,
    TooShort,
    Current,
    Next,
    Expired,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub reason: Reason,
    /// Waiting preserves the original schedule. Pass desired end and deadline separately.
    pub start: u64,
    pub end: u64,
    pub return_by: u64,
}

impl Decision {
    #[inline]
    fn stay(action: Action, reason: Reason) -> Self {
        Self {
            action,
            reason,
            start: 0,
            end: 0,
            return_by: 0,
        }
    }
}

#[inline]
fn window(r: &Request, w: Opportunity, next: bool) -> Result<Decision, Reason> {
    if !(Opportunity::ANNOUNCE..=Opportunity::DATA).contains(&w.need)
        || w.end <= w.start
        || w.shared > 1
        || w.continuous > 1
        || w.channel == 0
        || w.reserved != 0
    {
        return Err(Reason::NoDemand);
    }
    if r.has(Request::HOME_ONLY) && w.shared == 0 {
        return Err(Reason::Protected);
    }
    if r.has(Request::BETWEEN) && r.has(Request::HOME_SHARED) && w.shared == 1 {
        return Err(Reason::NoDemand);
    }
    let start = w.start.max(r.now);
    if start >= w.end {
        return Err(Reason::TooShort);
    }
    let return_by = if r.has(Request::SCAN) { w.return_by.min(r.deadline) } else { w.return_by };
    if start >= return_by {
        return Err(if r.has(Request::BETWEEN) { Reason::ScanDeadline } else { Reason::TooShort });
    }
    Ok(Decision {
        action: if start > r.now {
            Action::Wait
        } else if w.shared != 0 {
            Action::Share
        } else {
            Action::Request
        },
        reason: if next { Reason::Next } else { Reason::Current },
        start,
        end: w.end,
        return_by,
    })
}

/// Compare only first and adjacent demand, excluding the residence tail. Background scans take one slice
/// first and yield at most once per return. Serve current-only peers immediately. Announcements may yield
/// to adjacent traffic.
#[inline]
pub fn decide(r: &Request) -> Decision {
    use Action::{Finish, Home, Scan};
    use Request as R;
    if r.has(R::MANDATORY) || r.flags & !127 != 0 || r.reserved != 0 {
        return Decision::stay(
            if r.has(R::IN_USE) { Finish } else { Home },
            Reason::Mandatory,
        );
    }
    if r.has(R::IN_USE) {
        return Decision::stay(Finish, Reason::InUse);
    }
    if r.has(R::SCAN) {
        if r.deadline <= r.now {
            return Decision::stay(Home, Reason::Expired);
        }
        if r.has(R::HOME_ONLY) {
            // Share in place only during home service. Limit sharing to once per gap to preserve the next
            // off-channel opportunity and scan resumption.
            if r.has(R::BETWEEN)
                && !r.has(R::DIRECTED)
                && !r.has(R::HOME_SHARED)
                && r.current.shared == 1
                && let Ok(shared) = window(r, r.current, false)
                && shared.action == Action::Share
            {
                return shared;
            }
            return Decision::stay(Home, Reason::Protected);
        }
        if r.has(R::DIRECTED) {
            return Decision::stay(Scan, Reason::Directed);
        }
        if !r.has(R::BETWEEN) {
            return Decision::stay(Scan, Reason::FirstSlice);
        }
    }
    let current = window(r, r.current, false);
    if r.next.start == r.current.end
        && r.next.start > r.now
        && (current.is_err()
            || (r.current.shared == 0
                && r.current.need == Opportunity::ANNOUNCE
                && r.next.need > r.current.need))
    {
        if let Ok(later) = window(r, r.next, true) {
            return later;
        }
    }
    // Merge physical requests only. Recheck demand and delivery per window, respect shortened grants and
    // allow one planned opportunity per scan gap.
    if let Ok(mut first) = current
        && first.action == Action::Request
        && !r.has(R::SCAN)
        && r.current.continuous == 1
        && r.current.return_by >= r.current.end
        && r.next.return_by > r.next.start
        && r.next.start == r.current.end
        && r.next.end > r.next.start
        && r.next.channel == r.current.channel
        && r.next.shared == 0
        && r.next.reserved == 0
        && (Opportunity::ANNOUNCE..=Opportunity::DATA).contains(&r.next.need)
    {
        first.end = r.next.end;
        first.return_by = r.next.return_by;
        return first;
    }
    current
        .unwrap_or_else(|reason| Decision::stay(if r.has(R::SCAN) { Scan } else { Home }, reason))
}

/// One bit per peer. System cache, device binding and actual window notices constrain new submissions.
/// Outstanding frames require individual completions.
#[repr(C)]
#[derive(Default)]
pub struct Batch {
    pub now: u64,
    pub until: u64,
    pub granted: u32,
    pub published: u32,
    pub admitted: u32,
    pub installed: u32,
    pub scheduled: u32,
    pub shared: u32,
    pub heard: u32,
    pub known: u32,
    pub live: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Admission {
    pub allowed: u32,
    pub projected: u32,
    /// Admitted but no common TX slot. Distinguish from backend preparation still pending.
    pub off_slot: u32,
}

/// Use actual overlap once local or independent peer timing verifies the live schedule. Otherwise use the
/// caller's bootstrap 143 or current presence evidence.
#[inline]
pub fn admit(b: &Batch) -> Admission {
    if b.granted != 1 || b.published != 1 || b.now >= b.until {
        return Admission::default();
    }
    let ready = b.admitted & b.installed;
    let fallback = (b.scheduled & b.shared) | (!b.scheduled & b.heard);
    let overlap = (b.known & b.live) | (!b.known & fallback);
    Admission {
        allowed: ready & overlap,
        projected: ready & b.known & b.live,
        off_slot: b.admitted & !overlap,
    }
}
