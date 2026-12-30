#[path = "../../../../../wifi/vendors/mediatek/mt792x/capability.rs"]
mod capability;
use capability::{Capabilities, parse};

fn tlv(out: &mut Vec<u8>, kind: u32, bytes: &[u8]) {
    out[0] += 1;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

const PHY: &[u8] = &[1, 1, 1, 2, 2, 0, 0, 0, 0, 0, 3, 1];

fn sample() -> Vec<u8> {
    let mut data = vec![0; 4];
    tlv(&mut data, 0x18, &[1]);
    tlv(&mut data, 0x76543210, &[]);
    tlv(&mut data, 7, &[0xaa; 6]);
    tlv(&mut data, 8, PHY);
    data
}

#[test]
fn complete_or_truncated() {
    let mut input = sample();
    let expected = Some(Capabilities {
        count: 4,
        coex_len: 0,
        coex_count: 0,
        bands: 7,
        streams: 2,
        he: true,
        has_address: true,
        address: [0xaa; 6],
    });
    assert_eq!(parse(&input), expected);
    for end in 0..input.len() {
        assert_eq!(parse(&input[..end]), None);
    }
    input.extend_from_slice(&[0; 3]);
    assert_eq!(parse(&input), expected);
    input.push(0);
    assert_eq!(parse(&input), None);
}

#[test]
fn bounds_and_duplicates() {
    for (kind, value) in [(8, PHY), (0x18, &[0][..]), (7, &[0; 6][..])] {
        let mut input = sample();
        tlv(&mut input, kind, value);
        assert_eq!(parse(&input), None);
    }
    for (kind, n) in [(8, 12), (0x18, 1), (7, 6)] {
        for len in 0..n {
            let mut input = vec![0; 4];
            if kind != 8 {
                tlv(&mut input, 8, PHY);
            }
            tlv(&mut input, kind, &PHY[..len]);
            assert_eq!(parse(&input), None);
        }
    }
    let mut data = sample();
    data[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse(&data), None);
    let mut data = sample();
    data[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(parse(&data), None);
}

#[test]
fn hardware_flags_and_unknown_extensions() {
    for n in 0..=255 {
        let mut phy = PHY.to_vec();
        phy[4] = n;
        phy[10] = 2;
        phy[11] = 0;
        let mut input = vec![0; 4];
        tlv(&mut input, 8, &phy);
        tlv(&mut input, 0x18, &[0]);
        tlv(&mut input, 0x104, &[3; 31]);
        let parsed = parse(&input);
        if (1..=8).contains(&n) {
            let parsed = parsed.unwrap();
            assert_eq!((parsed.streams, parsed.bands), (n, 2));
            assert!(!parsed.he && !parsed.has_address);
        } else {
            assert_eq!(parsed, None);
        }
    }
    let mut input = sample();
    let end = input.len();
    input[end - 2] = 0;
    assert_eq!(parse(&input), None);
}

#[test]
fn one_byte_mutations_and_unaligned_payloads() {
    let mut data = vec![0; 1];
    data.extend(sample());
    for offset in 1..data.len() {
        let old = data[offset];
        for new in 0..=255 {
            data[offset] = new;
            if let Some(caps) = parse(&data[1..]) {
                assert!((1..=8).contains(&caps.streams) && (1..=7).contains(&caps.bands));
            }
        }
        data[offset] = old;
    }
}

#[test]
fn coex_metadata_has_no_policy_side_effect() {
    let mut input = sample();
    tlv(&mut input, 2, &[0xff; 12]);
    tlv(&mut input, 2, &[]);
    let c = parse(&input).unwrap();
    assert_eq!((c.coex_count, c.coex_len, c.bands), (2, 12, 7));
    input.pop();
    assert!(parse(&input).is_none());
}
