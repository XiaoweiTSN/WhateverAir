//! Shared kernel and host 25G332 scan response. Borrow management frames without vendor descriptors.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../filter.rs"]
mod filter;
#[path = "../inventory.rs"]
mod inventory;
#[path = "../request.rs"]
mod request;
#[path = "../response.rs"]
mod response;
use filter::Filter;
use inventory::Inventory;
use whateverair_core::{ScanResult, management::Bss};

/// # Safety
/// Keep input, output, statistics and optional read-only filters valid and disjoint throughout. Supply
/// readable input and exclusive output. Zero statistics before first use, retain exclusive ownership and
/// erase after scanning. Return 0 on failure or 1 when filtered. Use only the returned length. No pointers
/// escape.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_tahoe_result(
    frame: *const u8,
    len: usize,
    channel: u8,
    signal: i8,
    dst: *mut u8,
    capacity: usize,
    inventory: *mut Inventory,
    filter: *const Filter,
) -> usize {
    if frame.is_null()
        || dst.is_null()
        || inventory.is_null()
        || !inventory.is_aligned()
        || !filter.is_aligned()
        || !(36..=4096).contains(&len)
        || !(0x44..=response::MAX_MESSAGE).contains(&capacity)
    {
        return 0;
    }
    let input = unsafe { core::slice::from_raw_parts(frame, len) };
    let Ok(bss) = Bss::checked(input, channel, signal) else {
        return 0;
    };
    if !filter.is_null() && !unsafe { (&*filter).matches(&bss) } {
        return 1;
    }
    let output = unsafe { core::slice::from_raw_parts_mut(dst, capacity) };
    let Ok(bytes) = response::message(&bss, output) else {
        return 0;
    };
    unsafe { (&mut *inventory).record(&bss) };
    bytes.len()
}

/// Event 237 distinguishes completion, cancellation and timeout. Map other errors to failure.
#[unsafe(no_mangle)]
pub extern "C" fn wa_tahoe_status(code: u8) -> u32 {
    u32::from_le_bytes(response::status(match code {
        0 => ScanResult::Complete,
        1 => ScanResult::Cancelled,
        3 => ScanResult::TimedOut,
        _ => ScanResult::Failed,
    }))
}

/// # Safety
/// Require this version's complete synchronous system request and disjoint, exclusive, zeroed out. Only 1
/// permits further use. 2 means cached, 3 no channels and 0 invalid. The caller erases storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_tahoe_request(raw: *const u8, length: usize, out: *mut Filter) -> u8 {
    if length != request::INPUT || raw.is_null() || out.is_null() || !out.is_aligned() {
        return 0;
    }
    unsafe { (&mut *out).read(core::slice::from_raw_parts(raw, length)) }
}
