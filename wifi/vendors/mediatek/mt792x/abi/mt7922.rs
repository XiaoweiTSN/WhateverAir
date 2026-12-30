//! Synchronous read-only MT7922 capabilities and scan interface. Capabilities include local address. Scans
//! return scalars and frame ranges only.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../capability.rs"]
mod capability;
use whateverair_core::management;
#[path = "../passive.rs"]
mod passive;
mod scan_session;
#[path = "../scan_wire.rs"]
mod scan_wire;

// Use constant storage for the 1186-byte message off the kernel stack. Compare against dynamic core
// requests byte for byte.
#[unsafe(no_mangle)]
pub static wa_mt7922_listen: [[u8; scan_wire::SIZE]; 5] = passive::requests();
#[unsafe(no_mangle)]
pub static wa_mt7922_domain: [u8; passive::DOMAIN_SIZE] = passive::domain();

/// # Safety
/// Input is a contiguous readable range within one reclaimed RX page pending return. Retain no address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_mt7922_observe(data: *const u8, len: usize) -> passive::Summary {
    if data.is_null() || !(4..=4096).contains(&len) {
        return passive::Summary::default();
    }
    // The RX queue checks safety after DDONE. Return the page to hardware only after this call.
    passive::inspect(unsafe { core::slice::from_raw_parts(data, len) })
}

#[derive(Default)]
#[repr(C)]
pub struct WaMtkCaps {
    count: u16,
    bands: u8,
    streams: u8,
    he: u8,
    has_address: u8,
    address: [u8; 6],
    coex_len: u16,
    coex_count: u16,
}

const _: () = assert!(core::mem::size_of::<WaMtkCaps>() == 16);

/// # Safety
/// Nonempty input must be readable, initialized and within one reclaimed RX page. Retain the descriptor
/// through return. No borrows escape.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_mt7922_caps(data: *const u8, len: usize) -> WaMtkCaps {
    if data.is_null() || !(4..=4060).contains(&len) {
        return WaMtkCaps::default();
    }
    // The RX queue owner guarantees lifetime. One page bounds parsing work.
    let input = unsafe { core::slice::from_raw_parts(data, len) };
    match capability::parse(input) {
        Some(caps) => WaMtkCaps {
            count: caps.count,
            bands: caps.bands,
            streams: caps.streams,
            he: u8::from(caps.he),
            has_address: u8::from(caps.has_address),
            address: caps.address,
            coex_len: caps.coex_len,
            coex_count: caps.coex_count,
        },
        None => WaMtkCaps::default(),
    }
}
