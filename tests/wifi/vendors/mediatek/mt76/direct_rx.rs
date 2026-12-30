//! Apply locally observed MT7922 descriptor features to public iOS frames.
//! Independent capture with synthetic RXD and padding. Preserve the exact payload length.
#![forbid(unsafe_code)]

#[path = "../../../../../wifi/vendors/mediatek/mt792x/receive.rs"]
mod receive;

use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut input = data.as_slice();
    let mut total = 0;
    let mut page = [0u8; 2048];
    while !input.is_empty() {
        let (n, rest) = input.split_first_chunk::<2>().unwrap();
        let (frame, rest) = rest.split_at(usize::from(u16::from_le_bytes(*n)));
        input = rest;
        for pad in 0..4 {
            let offset = 24 + 16 + 8 + 8 + 2 * pad;
            let end = offset + frame.len();
            let bytes = &mut page[..end.next_multiple_of(4)];
            bytes.fill(0);
            bytes[..2].copy_from_slice(&(end as u16).to_le_bytes());
            bytes[3] = 2 << 3;
            bytes[5] = 0x38;
            bytes[9] = (pad as u8) << 6;
            bytes[11] = 2;
            bytes[13] = 161;
            bytes[offset..end].copy_from_slice(frame);
            let rx = receive::parse(bytes).unwrap();
            assert_eq!(rx.channel, 161);
            assert_eq!((rx.cipher, rx.has_pn, rx.split, rx.raw_group), (0, 0, 0, 0));
            let start = usize::from(rx.start);
            assert_eq!(start, offset);
            assert_eq!(&bytes[start..start + usize::from(rx.size)], frame);
            // Exclude frames with FCS errors or hardware-converted Ethernet headers from the raw path.
            bytes[7] = 8;
            assert!(receive::parse(bytes).is_none());
            bytes[7] = 0;
            bytes[9] |= 0x20;
            assert!(receive::parse(bytes).is_none());
            total += 1;
        }
    }
    assert!(total > 0);
    println!("MT7922 direct RX passed {total} public frame and synthetic descriptor combinations including FCS and conversion checks");
}
