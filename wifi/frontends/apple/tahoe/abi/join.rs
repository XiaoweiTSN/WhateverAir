//! Copy credentials from the pinned WCL layout into disjoint output. The caller erases them immediately
//! after use.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#[path = "../associate.rs"]
mod associate;
#[path = "../elements.rs"]
mod elements;
#[path = "../../../../protocols/wifi/rsn_ie.rs"]
mod rsn_ie;

// old and new are separate buffers on one control queue. Keep old on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_tahoe_elements(
    p: *const u8,
    n: usize,
    limit: u16,
    old: *const elements::Pair,
    new: *mut elements::Pair,
) -> u8 {
    if p.is_null() || n != 2068 || old.is_null() || new.is_null() || old == new.cast_const() {
        return 0;
    }
    match unsafe { elements::update(&*p.cast::<[u8; 2068]>(), limit, &*old, &mut *new) } {
        Ok(()) => 1,
        Err(e) => e as u8,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_tahoe_join(p: *const u8, n: usize, out: *mut associate::Request) -> u8 {
    if out.is_null() {
        return 0;
    }
    unsafe { out.write_bytes(0, 1) };
    if p.is_null() || n != 0x2cc {
        return 0;
    }
    match unsafe { associate::decode(&*p.cast::<[u8; 0x2cc]>(), &mut *out) } {
        Ok(()) => 1,
        Err(associate::Reject::Invalid) => 0,
        Err(associate::Reject::Unsupported) => 2,
    }
}
