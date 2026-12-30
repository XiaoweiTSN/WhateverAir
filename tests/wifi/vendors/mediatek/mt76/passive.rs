#[path = "../../../../../wifi/protocols/wifi/management.rs"]
mod management;
#[path = "../../../../../wifi/vendors/mediatek/mt792x/passive.rs"]
mod passive;
#[path = "../../../../../wifi/vendors/mediatek/mt792x/scan_wire.rs"]
mod scan_wire;

use passive::{Kind, inspect};

#[test]
fn passive_only() {
    let domain = passive::domain();
    let plans = passive::requests();
    let scan = plans[0];
    for (plan, (token, start, count)) in
        plans
            .iter()
            .zip([(1, 1, 11), (2, 1, 11), (3, 1, 5), (3, 7, 5), (4, 1, 11)])
    {
        let mut expected = scan;
        expected[0] = token;
        expected[159] = count;
        expected[160..182].fill(0);
        for n in 0..count {
            let at = 160 + 2 * usize::from(n);
            expected[at..at + 2].copy_from_slice(&[1, start + n]);
        }
        assert_eq!(*plan, expected);
    }
    assert_eq!(&domain[..12], b"00\0\0\x01\0\0\0\x0b\0\0\0");
    assert_eq!(&scan[..8], &[1, 0, 0, 1, 0, 0, 0x20, 1]);
    assert_eq!(&scan[158..160], &[4, 11]);
    for n in 0..11 {
        let c = n as u8 + 1;
        assert_eq!(&domain[12 + 8 * n..20 + 8 * n], &[c, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(&scan[160 + 2 * n..162 + 2 * n], &[1, c]);
    }
    assert_eq!(&scan[1110..1116], &[255; 6]);
    for area in [&scan[8..158], &scan[182..1110], &scan[1116..]] {
        assert!(area.iter().all(|b| *b == 0));
    }
}

fn length(data: &mut [u8]) {
    let len = (data.len() as u16).to_le_bytes();
    data[..2].copy_from_slice(&len);
}

fn beacon(group: u8, padding: u8) -> Vec<u8> {
    let mut d = vec![0; 24];
    d[3] = 2 << 3;
    d[5] = group;
    d[9] = padding << 6;
    d[13] = 6;
    for (mask, size) in [(64, 16), (8, 16), (16, 8), (32, 8), (128, 72)] {
        if group & mask != 0 {
            let pos = d.len();
            d.resize(pos + size, 0);
            if mask == 32 && group & 128 == 0 {
                d[pos + 4] = 255;
                d[pos + 5] = 138;
            }
            if mask == 128 {
                d[pos + 24] = 92;
            }
        }
    }
    d.resize(d.len() + usize::from(padding) * 2, 0);
    let pos = d.len();
    d.resize(pos + 36, 0);
    d[pos] = 0x80;
    d[pos + 4..pos + 10].fill(255);
    d[pos + 10] = 2;
    d[pos + 16] = 2;
    d[pos + 32] = 100;
    d.extend_from_slice(&[0, 1, 0xaa, 3, 1, 6]);
    length(&mut d);
    d
}

#[test]
fn descriptor_groups_and_truncations() {
    for g in 0..32 {
        for pad in 0..4 {
            let mut d = beacon(g << 3, pad);
            for (ty, flag) in [(2, 0), (8, 0), (7, 1)] {
                d[2] = flag;
                d[3] = ty << 3;
                let kind = if g & 4 != 0 {
                    Kind::Beacon
                } else if g & 16 != 0 {
                    Kind::Invalid
                } else {
                    Kind::NoSignal
                };
                let summary = inspect(&d);
                assert_eq!(summary.kind, kind);
                if kind == Kind::Beacon {
                    assert_eq!(usize::from(summary.offset) + 42, d.len());
                    assert_eq!(summary.length, 42);
                    assert_eq!(summary.signal, if g & 16 != 0 { -64 } else { -41 });
                    assert_eq!(d[usize::from(summary.offset)], 0x80);
                } else {
                    assert_eq!((summary.offset, summary.length, summary.signal), (0, 0, 0));
                }
                let mut unaligned = vec![0];
                unaligned.extend_from_slice(&d);
                assert_eq!(inspect(&unaligned[1..]), inspect(&d));
                for end in 0..d.len() {
                    assert_ne!(inspect(&d[..end]).kind, Kind::Beacon);
                }
            }
        }
    }
}

#[test]
fn classify_beacon_rejections() {
    for (at, replacement, expected) in [
        (36, 0, Kind::BadHeader),
        (42, 1, Kind::BadHeader),
        (64, 0, Kind::BadHeader),
        (68, 2, Kind::BadSsid),
        (69, 255, Kind::BadElements),
        (72, 0, Kind::BadElements),
        (73, 1, Kind::ChannelMismatch),
        (73, 0, Kind::BadElements),
    ] {
        let mut d = beacon(32, 0);
        d[at] = replacement;
        assert_eq!(inspect(&d).kind, expected);
    }
    let mut d = beacon(32, 0);
    d.extend_from_slice(&[61, 22, 7]);
    d.resize(d.len() + 21, 0);
    length(&mut d);
    assert_eq!(inspect(&d).kind, Kind::BadElements);
    d[73] = 7;
    assert_eq!(inspect(&d).kind, Kind::ChannelMismatch);
    d.extend_from_slice(&[0, 0]);
    length(&mut d);
    assert_eq!(inspect(&d).kind, Kind::BadSsid);
    let mut d = beacon(32, 0);
    d.truncate(68);
    d.extend_from_slice(&[0, 0]);
    length(&mut d);
    assert_eq!(inspect(&d).kind, Kind::Beacon);
    assert!(
        management::Bss::parse(&d[32..], 6, -60)
            .unwrap()
            .ssid
            .is_empty()
    );
}

#[test]
fn reject_corrupt_advertisements() {
    let data = beacon(32, 0);
    for (at, bit) in [
        (6, 1),
        (7, 2),
        (7, 4),
        (7, 8),
        (7, 16),
        (9, 32),
        (10, 128),
        (11, 1),
        (11, 2),
        (11, 8),
        (16, 1),
        (32, 1),
        (33, 4),
        (36, 2),
        (42, 1),
        (48, 1),
    ] {
        let mut d = data.clone();
        d[at] ^= bit;
        assert_ne!(inspect(&d).kind, Kind::Beacon, "{at} {bit}");
    }
    for ch in [0, 1, 5, 7, 11, 12, 14, 36, 255] {
        let mut d = data.clone();
        d[13] = ch;
        assert_ne!(inspect(&d).kind, Kind::Beacon);
    }
    let mut d = data.clone();
    d[29] = 0;
    assert_eq!(inspect(&d).kind, Kind::NoSignal);
    let mut d = data.clone();
    d.truncate(d.len() - 1);
    length(&mut d);
    assert_eq!(inspect(&d).kind, Kind::BadElements);
    let mut d = data.clone();
    d.resize(d.len() + 3, 0xff);
    assert_eq!(inspect(&d).kind, Kind::Beacon);
    d.push(0);
    assert_eq!(inspect(&d).kind, Kind::Invalid);
    // A single flipped byte must never turn a normal frame into scan completion or an extended command ACK.
    for at in 0..data.len() {
        let mut d = data.clone();
        for byte in 0..=255 {
            d[at] = byte;
            assert!(!matches!(inspect(&d).kind, Kind::Ack | Kind::Done));
        }
    }
}

fn event(id: u8, n: usize) -> Vec<u8> {
    let mut v = vec![0; 36 + n];
    length(&mut v);
    v[3] = 7 << 3;
    v[24..26].copy_from_slice(&((n + 12) as u16).to_le_bytes());
    v[28] = id;
    v[29] = 13;
    v
}

#[test]
fn ext_result_is_not_scan_done() {
    let mut d = event(0xed, 8);
    d[36] = 0x21;
    assert_eq!(inspect(&d).kind, Kind::Ack);
    assert_eq!(inspect(&d).command, 0x21);
    for i in 37..40 {
        d[i] = 1;
        assert_eq!(inspect(&d).kind, Kind::BadEvent);
        d[i] = 0;
    }
    d[36] = 0x3e;
    for code in [0_u32, 1, 0x8004_0300, 0xffff_ffff] {
        d[40..44].copy_from_slice(&code.to_le_bytes());
        let r = inspect(&d);
        assert_eq!(r.kind, if code == 0 { Kind::Ack } else { Kind::Rejected });
        assert_eq!((r.command, r.status), (0x3e, code));
    }
    // UNI also places the command in the first payload byte. A truncated response cannot signal success.
    let mut uni = event(1, 8);
    uni[36] = 2;
    uni[40..44].copy_from_slice(&0x1234_5600_u32.to_le_bytes());
    let r = inspect(&uni);
    assert_eq!((r.kind, r.command, r.status), (Kind::Event, 2, 0x1234_5600));
    assert_eq!(inspect(&event(1, 7)).kind, Kind::BadEvent);
    d[32] = 0x23;
    assert_eq!(inspect(&d).kind, Kind::FirmwareFault);
    d[28] = 0xf0;
    assert_eq!(inspect(&d).kind, Kind::FirmwareFault);
    assert_eq!(inspect(&event(0xed, 0)).kind, Kind::Ack);
    assert_eq!(inspect(&event(0xed, 5)).kind, Kind::BadEvent);
    assert_eq!(inspect(&event(0xed, 9)).kind, Kind::BadEvent);
    assert_eq!(inspect(&event(1, 8)).kind, Kind::Event);
}

#[test]
fn actual_event_lengths_required() {
    for len in 0..=4096 {
        let mut d = event(0x0d, len);
        if len >= 12 {
            d[36] = 1;
            d[40] = 11;
            d[41] = 7;
            d[42] = 4;
            d[44] = 3;
        }
        let good = matches!(len, 348 | 476);
        assert_eq!(inspect(&d).kind == Kind::Done, good);
        if !good {
            continue;
        }
        d[36 + 212..36 + 276].fill(255);
        let r = inspect(&d);
        assert_eq!(
            (
                r.token,
                r.completed,
                r.state,
                r.version,
                r.beacons,
                r.probes
            ),
            (1, 11, 7, 4, 3, 16320)
        );
        for end in 0..d.len() {
            assert_ne!(inspect(&d[..end]).kind, Kind::Done);
        }
        for at in [1, 4, 16] {
            let mut wrong = d.clone();
            wrong[36 + at] = 65;
            assert_eq!(inspect(&wrong).kind, Kind::BadEvent);
        }
        d[28] = 0x23;
        assert_eq!(inspect(&d).kind, Kind::Event);
        d[28] = 0x0d;
        d[24] -= 1;
        assert_eq!(inspect(&d).kind, Kind::BadEvent);
    }
}
