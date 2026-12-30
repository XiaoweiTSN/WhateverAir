//! Run only with records. Stream sanitized announcements from pinned sources with little-endian lengths, without saving them.
use std::io::{self, Read};
use whateverair_core::discovery::{inspect, rate_elements};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut input = data.as_slice();
    let mut kinds = [0; 2];
    let mut rates = [[0; 4]; 2];
    while !input.is_empty() {
        let (header, rest) = input.split_first_chunk::<2>().unwrap();
        let (frame, rest) = rest.split_at(usize::from(u16::from_le_bytes(*header)));
        input = rest;
        // All three captures lack padding. Derive padding from raw record lengths independently of the driver.
        let mut sample = frame.to_vec();
        for padding in 0..=8 {
            sample.resize(frame.len() + padding, 0);
            let (sync, end) = inspect(&sample).expect("Could not parse reference announcement");
            assert_eq!(end, frame.len());
            assert_eq!(sync.kind, frame[30]);
        }
        let kind = usize::from(frame[30] == 3);
        kinds[kind] += 1;
        rates[kind][usize::from(rate_elements(&frame[40..]))] += 1;
    }
    assert_eq!(kinds, [1968, 2925]);
    // Count raw public frames independently as neither, HT only, VHT only or both. Counts apply only to these samples.
    assert_eq!(rates, [[1263, 0, 0, 705], [0, 2168, 0, 757]]);
    let count = kinds[0] + kinds[1];
    println!(
        "Verified {count} public AWDL announcements and the effective lengths of {} padded variants",
        count * 8
    );
}
