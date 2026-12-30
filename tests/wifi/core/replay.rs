//! Advance the clock before delivering simultaneous events. No real delays or hardware access.
use std::num::{NonZeroU8, NonZeroU64};
use whateverair_core::*;

mod auth;
mod arbitration;
mod awdl_data;
mod client;
mod discovery;
mod frontend;
mod excursion;
mod queue;
mod spectrum;
mod scan;
mod visit;

fn id(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn device() -> Session {
    Session::new(id(1))
}

fn channel(primary: u8, width: Width) -> Channel {
    Channel {
        band: if primary < 15 { Band::Ghz2 } else { Band::Ghz5 },
        primary: NonZeroU8::new(primary).unwrap(),
        center: NonZeroU8::new(match (primary, width) {
            (149 | 161, Width::Mhz80) => 155,
            (44, Width::Mhz80) => 42,
            (149, Width::Mhz40) => 151,
            (_, Width::Mhz20) => primary,
            _ => panic!("Missing actual center channel in test"),
        }).unwrap(),
        width,
    }
}

fn window(start: u64, end: u64) -> Window {
    Window {
        channel: channel(149, Width::Mhz80),
        time: Range { start, end },
    }
}

fn permutations<T: Copy>(items: &mut [T], n: usize, f: &mut impl FnMut(&[T])) {
    if n == items.len() {
        f(items);
        return;
    }
    for i in n..items.len() {
        items.swap(i, n);
        permutations(items, n + 1, f);
        items.swap(i, n);
    }
}
