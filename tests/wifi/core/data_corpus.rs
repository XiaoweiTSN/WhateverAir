//! Public samples use substituted addresses and zeroed payloads. Compare other fields bytewise and verify the new checksum independently.
use std::io::{self, Read};
use whateverair_core::awdl_data::{decapsulate, encapsulate};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut input = data.as_slice();
    let mut kinds = [0; 4];
    while !input.is_empty() {
        let (header, rest) = input.split_first_chunk::<2>().unwrap();
        let (frame, rest) = rest.split_at(usize::from(u16::from_le_bytes(*header)));
        input = rest;
        let local = if frame[4] & 1 == 0 {
            frame[4..10].try_into().unwrap()
        } else {
            [2, 0, 0, 0, 0, 200]
        };
        let bss = frame[16..22].try_into().unwrap();
        let mut ethernet = [0; 1514];
        let n = decapsulate(&local, &bss, frame, &mut ethernet).unwrap();
        let h = if frame[0] == 0x88 {
            kinds[3] += 1;
            26
        } else {
            24
        };
        assert_eq!(&ethernet[..12], &frame[4..16]);
        assert_eq!(&ethernet[12..n], &frame[h + 14..]);
        let mut air = [0; 1540];
        air[40..n + 26].copy_from_slice(&ethernet[14..n]);
        let seq = u16::from_le_bytes(frame[h + 10..h + 12].try_into().unwrap());
        let m = encapsulate(
            ethernet[6..12].try_into().unwrap(),
            &bss,
            &ethernet[..14],
            seq,
            3,
            &mut air[..n + 26],
        )
        .unwrap();
        assert_eq!(&air[24..40], &frame[h..h + 16]);
        let ip = &air[40..m];
        let (kind, offset) = match ip[6] {
            6 => (0, 56),
            17 => (1, 46),
            58 => (2, 42),
            _ => unreachable!(),
        };
        kinds[kind] += 1;
        let old = &frame[h + 16..];
        assert_eq!(&ip[..offset], &old[..offset]);
        assert_eq!(&ip[offset + 2..], &old[offset + 2..]);
        let mut sum = u32::from(ip[6]) + u32::from(u16::from_be_bytes([ip[4], ip[5]]));
        for (i, &b) in ip[8..].iter().enumerate() {
            sum += u32::from(b) << (8 * (1 - i % 2));
        }
        assert_eq!(sum % 65535, 0);
    }
    assert_eq!(kinds, [4379, 44, 1, 2123]);
    println!("Verified encapsulation, decapsulation and transport checksums for 4424 public AWDL data frames");
}
