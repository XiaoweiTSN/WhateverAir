use whateverair_core::awdl_data::{decapsulate, encapsulate, encapsulate_frame};

const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const PEER: [u8; 6] = [2, 9, 8, 7, 6, 5];
const GROUP: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0xfb];
const BSS: [u8; 6] = [0, 0x25, 0, 0xff, 0x94, 0x73];

// Build the expected frame independently. Sum the IPv6 pseudo-header and UDP datagram word by word for the checksum.
fn ethernet(group: bool, n: usize) -> Vec<u8> {
    let mut e = vec![0; 62];
    e[..6].copy_from_slice(if group { &GROUP } else { &PEER });
    e[6..12].copy_from_slice(&MAC);
    e[12..16].copy_from_slice(&[0x86, 0xdd, 0x60, 0x10]);
    e[18..20].copy_from_slice(&((8 + n) as u16).to_be_bytes());
    e[20..24].copy_from_slice(&[17, 255, 0xfe, 0x80]);
    e[37] = 1;
    e[38..40].copy_from_slice(if group { &[0xff, 2] } else { &[0xfe, 0x80] });
    e[53] = if group { 0xfb } else { 2 };
    e[54..58].copy_from_slice(&[0x14, 0xe9, 0x14, 0xe9]);
    e.copy_within(18..20, 58);
    e.resize(62 + n, 0xa3);
    e
}

fn air(e: &[u8], qos: bool, outer: bool) -> Vec<u8> {
    let mut f = vec![if qos { 0x88 } else { 8 }, 0, 0, 0];
    f.extend_from_slice(&e[..12]);
    f.extend_from_slice(&BSS);
    f.extend_from_slice(&[0xf0, 0xff]);
    if qos {
        f.extend_from_slice(&[5, 0]);
    }
    if outer {
        f.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
        f.extend_from_slice(&((e.len() + 2) as u16).to_be_bytes());
    }
    f.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 0xff, 0xff, 0, 0]);
    f.extend_from_slice(&e[12..]);
    f
}

#[test]
fn air_order_lengths_and_checksum_are_independent_of_wifi_sequence() {
    for (n, unicast, multicast) in [
        (0, 0xd907u16, 0xd78cu16),
        (3, 0x925d, 0x90e2),
        (1436, 0xd8da, 0xd75f),
    ] {
        for (group, sum) in [(false, unicast), (true, multicast)] {
            let mut e = ethernet(group, n);
            let mut buf = [0xcc; 1568];
            let size = 40 + e.len() - 14;
            buf[40..size].copy_from_slice(&e[14..]);
            let used = encapsulate(&MAC, &BSS, &e[..14], 0xffff, 0xfff, &mut buf[..size]).unwrap();
            e[60..62].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(buf[..used], air(&e, false, false));
            assert_eq!(buf[used], 0xcc);
            let mut back = [0u8; 1514];
            for qos in [false, true] {
                for outer in [false, true] {
                    let packet = air(&e, qos, outer);
                    let size = decapsulate(&PEER, &BSS, &packet, &mut back).unwrap();
                    assert_eq!(back[..size], e);
                    assert!(decapsulate(&MAC, &BSS, &packet, &mut back).is_none());
                }
            }
            // After simulated Busy, change only the sequence number. Do not shift, overwrite or borrow the original payload again.
            let n = encapsulate(&MAC, &BSS, &e[..14], 0x1234, 0, &mut buf[..size]).unwrap();
            assert_eq!(n, used);
            assert_eq!(buf[22..24], [0, 0]);
            assert_eq!(buf[34..36], [0x34, 0x12]);
            assert_eq!(&buf[40..n], &e[14..]);
            assert_eq!(buf[n], 0xcc);
        }
    }
}

#[test]
fn incomplete_or_foreign_direct_packets_never_touch_output() {
    let e = ethernet(false, 3);
    let f = air(&e, true, true);
    let mut out = [0xcc; 1600];
    for n in 0..f.len() {
        assert_eq!(decapsulate(&PEER, &BSS, &f[..n], &mut out), None);
    }
    for (i, mask) in [
        (0, 1),
        (1, 1),
        (1, 2),
        (1, 4),
        (1, 0x40),
        (1, 0x80),
        (4, 2),
        (10, 1),
        (16, 1),
        (22, 1),
        (24, 128),
        (29, 1),
        (33, 1),
        (38, 2),
        (42, 1),
        (46, 1),
        (48, 2),
        (50, 0x10),
        (55, 1),
        (58, 0x80),
    ] {
        let mut v = f.clone();
        v[i] ^= mask;
        assert_eq!(decapsulate(&PEER, &BSS, &v, &mut out), None, "{i}");
    }
    assert!(decapsulate(&PEER, &BSS, &f, &mut out[..e.len() - 1]).is_none());
    for n in 0..40 {
        assert!(encapsulate(&MAC, &BSS, &e[..14], 1, 2, &mut out[..n]).is_none());
    }
    let reject = |input: &[u8]| {
        let (head, payload) = input.split_at(input.len().min(14));
        let mut slot = vec![0xcc; 40];
        slot.extend_from_slice(payload);
        let before = slot.clone();
        assert!(encapsulate(&MAC, &BSS, head, 1, 2, &mut slot).is_none());
        assert_eq!(slot, before);
    };
    for n in 0..e.len() {
        reject(&e[..n]);
    }
    for (i, mask) in [
        (0, 1),
        (6, 4),
        (12, 8),
        (14, 0x80),
        (19, 1),
        (22, 1),
        (38, 1),
        (59, 2),
    ] {
        let mut v = e.clone();
        v[i] ^= mask;
        reject(&v);
    }
    reject(&ethernet(false, 1437));
    reject(&e[..e.len() - 1]);
    assert_eq!(out, [0xcc; 1600]);
}

#[test]
fn qos_encapsulation_round_trips_and_rejects_multicast() {
    for (n, sum) in [(0, 0xd907u16), (3, 0x925d), (1436, 0xd8da)] {
        let mut e = ethernet(false, n);
        let mut buf = [0xcc; 1568];
        let size = 42 + e.len() - 14;
        buf[42..size].copy_from_slice(&e[14..]);
        let used =
            encapsulate_frame(&MAC, &BSS, &e[..14], 0x4321, 0x2ab, true, &mut buf[..size]).unwrap();
        assert_eq!(used, size);
        assert_eq!(buf[0], 0x88);
        assert_eq!(buf[22..24], [0xb0, 0x2a]);
        assert_eq!(buf[24..26], [0, 0]); // TID 0, Normal Ack
        assert_eq!(buf[36..38], [0x21, 0x43]);
        assert_eq!(buf[used], 0xcc);
        e[60..62].copy_from_slice(&sum.to_be_bytes());
        let mut back = [0u8; 1514];
        let dec = decapsulate(&PEER, &BSS, &buf[..used], &mut back).unwrap();
        assert_eq!(back[..dec], e);
        // A short buffer must remain untouched.
        let mut short = [0xdd; 41];
        assert!(encapsulate_frame(&MAC, &BSS, &e[..14], 1, 2, true, &mut short).is_none());
        assert_eq!(short, [0xdd; 41]);
    }
    // Multicast cannot use QoS aggregation framing.
    let g = ethernet(true, 4);
    let mut gbuf = vec![0xee; 42 + g.len() - 14];
    gbuf[42..].copy_from_slice(&g[14..]);
    let snapshot = gbuf.clone();
    assert!(encapsulate_frame(&MAC, &BSS, &g[..14], 1, 2, true, &mut gbuf).is_none());
    assert_eq!(gbuf, snapshot);
}
