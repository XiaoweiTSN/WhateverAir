#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../receive.rs"]
mod receive;
use receive::Rx;
const _: () = {
    assert!(core::mem::size_of::<Rx>() == 24);
    assert!(core::mem::offset_of!(Rx, raw_group) == 20);
    assert!(core::mem::offset_of!(Rx, band) == 21);
    assert!(core::mem::offset_of!(Rx, aggregation) == 22);
    assert!(core::mem::offset_of!(Rx, phy) == 23);
};

/// # Safety
/// Borrow a returned RX page read-only during this call. Output is independent of the page.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_rx_frame(data: *const u8, size: usize) -> Rx {
    if data.is_null() || !(44..=4096).contains(&size) {
        return Rx::default();
    }
    receive::parse(unsafe { core::slice::from_raw_parts(data, size) }).unwrap_or_default()
}
