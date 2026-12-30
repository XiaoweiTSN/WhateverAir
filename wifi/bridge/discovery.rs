//! Borrow pointers once. Never retain them in protocol state.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::mem::{offset_of, size_of};
use whateverair_core::arbiter::{Admission, Batch, Decision, Opportunity, Request, admit, decide};
use whateverair_core::awdl_data::{decapsulate, encapsulate, encapsulate_frame};
use whateverair_core::phy::DirectPeerCaps;

const _: () = {
    assert!(size_of::<Opportunity>() == 32 && size_of::<Request>() == 88);
    assert!(offset_of!(Request, current) == 24 && offset_of!(Request, next) == 56);
    assert!(offset_of!(Opportunity, return_by) == 16 && offset_of!(Opportunity, need) == 24);
    assert!(offset_of!(Opportunity, continuous) == 27);
    assert!(size_of::<Decision>() == 32 && offset_of!(Decision, return_by) == 24);
    assert!(size_of::<Batch>() == 56 && offset_of!(Batch, live) == 48);
    assert!(size_of::<Admission>() == 12 && offset_of!(Admission, off_slot) == 8);
};

#[unsafe(no_mangle)]
pub extern "C" fn wa_decide_radio(request: &Request, out: &mut Decision) {
    *out = decide(request);
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_admit_direct(batch: &Batch, out: &mut Admission) {
    *out = admit(batch);
}

#[cfg(wa_event_probe)]
#[path = "../protocols/awdl/sequence_probe.rs"]
mod sequence_probe;

/// # Safety
/// p is an unpadded announcement validated by inspect. out must be exclusive and disjoint.
#[cfg(wa_event_probe)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_observe_sequence(
    p: *const u8,
    n: usize,
    out: &mut sequence_probe::Sequence,
) {
    const _: () = assert!(size_of::<sequence_probe::Sequence>() == 72);
    if p.is_null() || !(40..=2304).contains(&n) {
        *out = sequence_probe::Sequence::default();
        out.state = 2;
        return;
    }
    let frame = unsafe { core::slice::from_raw_parts(p, n) };
    sequence_probe::observe(&frame[40..], out);
}
use whateverair_core::discovery::{
    Announcement, PeerSequence, Phase, Reference, Timing, encode, inspect, read_peer_caps,
    read_peer_sequence, template_valid,
};

const _: () = {
    assert!(size_of::<Announcement>() == 80 && offset_of!(Announcement, common) == 74);
    assert!(size_of::<Timing>() == 16 && size_of::<Phase>() == 24);
    assert!(size_of::<Reference>() == 14);
    assert!(
        size_of::<PeerSequence>() == 36
            && offset_of!(PeerSequence, channels) == 4
            && offset_of!(PeerSequence, classes) == 20
    );
};

/// # Safety
/// p is an unpadded announcement validated by wa_awdl_read. out must be exclusive and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_peer_caps(
    p: *const u8,
    n: usize,
    out: &mut DirectPeerCaps,
) -> bool {
    if p.is_null() || !(40..=2304).contains(&n) {
        DirectPeerCaps::parse_ies_into(&[], &[], out);
        return false;
    }
    read_peer_caps(unsafe { core::slice::from_raw_parts(p, n) }, out)
}

/// # Safety
/// p is an unpadded announcement validated by wa_awdl_read. out must be exclusive and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_peer_sequence(p: *const u8, n: usize, out: &mut PeerSequence) {
    if p.is_null() || !(40..=2304).contains(&n) {
        out.valid = 0;
        out.count = 0;
        out.step = 0;
        out.reserved = 0;
        return;
    }
    let _ = read_peer_sequence(unsafe { core::slice::from_raw_parts(p, n) }, out);
}

/// # Safety
/// Serialize on the device task or configuration lock. Inputs stay valid and immutable. Outputs are
/// exclusive and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_phase(t: &Timing, now: u64, out: &mut Phase) -> bool {
    let Some(f) = t.phase(now) else { return false };
    *out = f;
    true
}

/// # Safety
/// t is valid and exclusive. r has a verified source and does not overlap t.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_follow(t: &mut Timing, r: &Reference, now: u64) -> bool {
    let Some(next) = t.follow(r, now) else {
        return false;
    };
    *t = next;
    true
}

/// # Safety
/// Supply readable addresses and a 14-byte Ethernet header outside the exclusive frame slot. n includes
/// header space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_encap(
    local: &[u8; 6],
    bssid: &[u8; 6],
    ethernet: &[u8; 14],
    sequence: u16,
    wifi: u16,
    out: *mut u8,
    n: usize,
) -> usize {
    if out.is_null() || !(80..=1524).contains(&n) {
        return 0;
    }
    encapsulate(local, bssid, ethernet, sequence, wifi, unsafe {
        core::slice::from_raw_parts_mut(out, n)
    })
    .unwrap_or(0)
}

/// # Safety
/// Supply readable addresses and a 14-byte Ethernet header outside the exclusive frame slot. n includes 42
/// reserved QoS header bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_encap_qos(
    local: &[u8; 6],
    bssid: &[u8; 6],
    ethernet: &[u8; 14],
    sequence: u16,
    wifi: u16,
    out: *mut u8,
    n: usize,
) -> usize {
    if out.is_null() || !(82..=1526).contains(&n) {
        return 0;
    }
    encapsulate_frame(local, bssid, ethernet, sequence, wifi, true, unsafe {
        core::slice::from_raw_parts_mut(out, n)
    })
    .unwrap_or(0)
}

/// # Safety
/// Disjoint input and output contain at least n and cap bytes respectively. Strip FCS first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_decap(
    local: &[u8; 6],
    bssid: &[u8; 6],
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
) -> usize {
    if p.is_null() || out.is_null() || n > 2304 || cap > 2304 {
        return 0;
    }
    decapsulate(
        local,
        bssid,
        unsafe { core::slice::from_raw_parts(p, n) },
        unsafe { core::slice::from_raw_parts_mut(out, cap) },
    )
    .unwrap_or(0)
}

/// # Safety
/// A nonnull pointer names n read-only bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_template(p: *const u8, n: usize) -> bool {
    !p.is_null() && n <= 2304 && template_valid(unsafe { core::slice::from_raw_parts(p, n) })
}

/// # Safety
/// p borrows a validated or encoded n-byte announcement. Check only fields after the fixed header.
#[cfg(wa_event_probe)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_rate_elements(p: *const u8, n: usize) -> u8 {
    if p.is_null() || !(40..=2304).contains(&n) {
        return 0;
    }
    let frame = unsafe { core::slice::from_raw_parts(p, n) };
    whateverair_core::discovery::rate_elements(&frame[40..])
}

/// # Safety
/// Supply n input bytes and exclusive out storage throughout the call. Failure leaves output uncommitted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_read(p: *const u8, n: usize, out: &mut Reference) -> usize {
    if p.is_null() || n > 2304 {
        return 0;
    }
    let Some((r, end)) = inspect(unsafe { core::slice::from_raw_parts(p, n) }) else {
        return 0;
    };
    *out = r;
    end
}

/// # Safety
/// Keep announcement and n-byte template readable and stable. Supply a disjoint exclusive cap-byte output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_write(
    a: &Announcement,
    now: u64,
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
) -> usize {
    if p.is_null() || n > 2304 || out.is_null() || cap > 2328 {
        return 0;
    }
    encode(
        a,
        now,
        unsafe { core::slice::from_raw_parts(p, n) },
        unsafe { core::slice::from_raw_parts_mut(out, cap) },
    )
    .unwrap_or(0)
}
