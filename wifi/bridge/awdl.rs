//! Convert raw pointers only here. Protocol code cannot retain them.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_void;

#[path = "../protocols/awdl/record.rs"]
mod record;

#[repr(C)]
#[derive(Default)]
pub struct WaRecord {
    owner_len: u32,
    data_offset: u32,
    data_len: u32,
    kind: u8,
    valid: u8,
    reserved: [u8; 2],
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<WaRecord>() == 16 && align_of::<WaRecord>() == 4);
    assert!(offset_of!(WaRecord, owner_len) == 0);
    assert!(offset_of!(WaRecord, data_offset) == 4);
    assert!(offset_of!(WaRecord, data_len) == 8);
    assert!(offset_of!(WaRecord, kind) == 12);
    assert!(offset_of!(WaRecord, valid) == 13);
    assert!(offset_of!(WaRecord, reserved) == 14);
};

fn decode(len: usize, read: impl Fn(usize) -> Option<u8>) -> WaRecord {
    let Some(r) = record::parse(len, read) else {
        return WaRecord::default();
    };
    WaRecord {
        owner_len: r.owner_len.into(),
        data_offset: r.data_offset,
        data_len: r.data_len.into(),
        kind: r.kind,
        valid: 1,
        reserved: [0; 2],
    }
}

/// # Safety
/// Nonempty input must reference one initialized, readable, immutable range of len bytes throughout the
/// call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_record(bytes: *const u8, len: usize) -> WaRecord {
    if bytes.is_null() || len > record::MAX_LEN {
        return WaRecord::default();
    }
    // The protocol bounds length below isize::MAX. See the API contract for remaining requirements.
    let input = unsafe { core::slice::from_raw_parts(bytes, len) };
    decode(len, |i| input.get(i).copied())
}

type ReadByte = unsafe extern "C" fn(*const c_void, usize) -> u32;

/// # Safety
/// A nonnull callback must synchronously read any byte in [0, len) from the given context or report
/// failure. Keep input stable and never unwind across the ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_awdl_record_read(
    context: *const c_void,
    len: usize,
    read: Option<ReadByte>,
) -> WaRecord {
    let Some(read) = read else {
        return WaRecord::default();
    };
    if context.is_null() {
        return WaRecord::default();
    }
    decode(len, |i| {
        if i >= len {
            return None;
        }
        // The caller pairs context with read for the duration of this borrow.
        u8::try_from(unsafe { read(context, i) }).ok()
    })
}
