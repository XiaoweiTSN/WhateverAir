use whateverair_core::discovery::*;

#[path = "../../../wifi/protocols/awdl/sequence_probe.rs"]
mod sequence_probe;

#[test]
fn step_zero_preserves_holes_and_reports_ambiguous_encodings() {
    use sequence_probe::{Sequence, observe};
    // Build three slots independently. Keep the empty middle slot and three alignment bytes without truncating or repeating the schedule.
    let mut bytes = [4, 1, 0, 99, 18, 15, 0, 2, 3, 0, 3, 255, 255,
                     149, 124, 0, 0, 6, 81, 0, 0, 0];
    let mut s = Sequence::default();
    observe(&bytes, &mut s);
    assert_eq!((s.state, s.count, s.step, s.pad), (1, 3, 4, 3));
    assert_eq!(&s.channel[..3], &[149, 0, 6]);
    assert_eq!(&s.class[..3], &[124, 0, 81]);
    assert_eq!(s.channel[3], 0);
    let doubled = [bytes, bytes].concat();
    observe(&doubled, &mut s);
    assert_eq!(s.state, 2);
    for end in 5..bytes.len() {
        observe(&bytes[..end], &mut s);
        assert_eq!(s.state, 2);
    }
    bytes[8] = 2;
    observe(&bytes, &mut s);
    assert_eq!(s.state, 3);
    bytes[8] = 3;
    bytes[7] = 32;
    observe(&bytes, &mut s);
    assert_eq!(s.state, 2);
    observe(&bytes[..4], &mut s);
    assert_eq!(s.state, 0);
    assert_eq!(s.channel, [0; 32]);
}

#[test]
fn step_zero_keeps_other_encodings_separate_from_global_opclass() {
    use sequence_probe::{Sequence, observe};
    let mut s = Sequence::default();
    let mut simple = vec![18, 9, 0, 2, 0, 0, 3, 255, 255, 149, 0, 6];
    observe(&simple, &mut s);
    assert_eq!((s.state, s.encoding, s.count), (5, 0, 3));
    assert_eq!(&s.channel[..3], &[149, 0, 6]);
    let legacy = [1, 1, 0, 3, 255, 255, 0x40, 161, 255, 255];
    let mut sync = vec![4, 43, 0];
    sync.resize(36, 0);
    sync.extend(legacy);
    observe(&sync, &mut s);
    assert_eq!((s.state, s.count, s.class[0]), (4, 2, 0x40));
    assert_eq!(&s.channel[..2], &[161, 0]);
    sync.extend_from_slice(&simple);
    observe(&sync, &mut s);
    assert_eq!((s.state, s.channel[0]), (5, 149));
    simple.pop();
    observe(&simple, &mut s);
    assert_eq!(s.state, 2);
    sync.pop();
    observe(&sync, &mut s);
    assert_eq!(s.state, 2);
    let mut outer = vec![18, 10, 0];
    outer.extend(legacy);
    observe(&outer, &mut s);
    assert_eq!((s.state, s.channel[0], s.class[0]), (5, 161, 0x40));
}

fn timing() -> Timing {
    Timing {
        epoch: 1000,
        number: 40,
        period: 16,
        presence: 4,
        step: 4,
        count: 16,
        ..Timing::default()
    }
}

#[test]
fn apple_indexes_each_real_window_and_keeps_holes() {
    let t = timing();
    assert!(t.phase(999).is_none());
    for elapsed in [0, 1, 16383, 16384, 32767, 49153, 65535, 65536, 131072] {
        let f = t.phase(1000 + elapsed).unwrap();
        assert_eq!(f.start, 1000 + elapsed / 65536 * 65536);
        assert_eq!(f.end, f.start + 65536);
        assert_eq!(f.number, 40 + (elapsed / 65536) as u16 * 4);
        assert_eq!(f.index, 10 + (elapsed / 65536) as u8);
        assert_eq!(f.counter, 40 + (elapsed / 16384) as u16);
        assert_eq!(u64::from(f.down), 64 - (elapsed % 65536) / 1024);
    }
    let mut t = Timing {
        epoch: 0xffff_8000,
        number: 65532,
        ..t
    };
    let f = t.phase(t.epoch + 65536).unwrap();
    assert_eq!((f.number, f.start as u32, f.index), (0, 0x8000, 0));
    t.count = 32;
    t.number = 84;
    assert_eq!(t.phase(t.epoch).unwrap().index, 15);
    for bad in [
        Timing { step: 0, ..t },
        Timing { count: 33, ..t },
        Timing { presence: 0, ..t },
        Timing {
            epoch: u64::MAX,
            ..t
        },
        Timing { period: 0, ..t },
    ] {
        assert!(bad.phase(bad.epoch).is_none());
    }
}

fn plan() -> Announcement {
    let mut a = Announcement {
        timing: timing(),
        local: [2, 4, 6, 8, 10, 12],
        master: [2, 4, 6, 8, 10, 12],
        bssid: [0, 0x25, 0, 0xff, 0x94, 0x73],
        master_channel: 149,
        interval: 110,
        extension: 16,
        sequence: 4095,
        common: 14,
        extensions: [1, 2, 3, 1],
        ..Default::default()
    };
    a.slots[0] = Slot {
        channel: 6,
        class: 81,
    };
    a.slots[10] = Slot {
        channel: 149,
        class: 124,
    };
    a.slots[12] = Slot {
        channel: 44,
        class: 115,
    };
    a
}

const STATIC: &[u8] = &[
    16, 2, 0, 0x32, 2, 7, 3, 0, 8, 9, 10, 20, 6, 0, 2, 4, 6, 8, 10, 12,
];

#[test]
fn transmit_static_content_and_wire_clock_share_one_schedule() {
    let mut frame = [0xaa; 1600];
    let a = plan();
    let n = encode(&a, 1000 + 17000, STATIC, &mut frame).unwrap();
    assert_eq!(n, 160 + STATIC.len());
    assert_eq!(&frame[4..10], &[255; 6]);
    assert_eq!(&frame[10..16], &a.local);
    assert_eq!(&frame[16..22], &a.bssid);
    assert_eq!(&frame[22..32], &[240, 255, 127, 0, 23, 242, 8, 16, 0, 0]);
    assert_eq!(&frame[40..47], &[4, 73, 0, 149, 48, 0, 149]);
    assert_eq!(&frame[56..64], &[14, 0, 0, 0, 1, 2, 3, 1]);
    assert_eq!(&frame[72..74], &[41, 0]);
    assert_eq!(&frame[82..86], &[0x2b, 6, 0, 0]);
    assert_eq!(&frame[102..108], &[0x1b, 149, 0, 0, 0x1b, 44]);
    assert_eq!(&frame[116..127], &[18, 41, 0, 15, 3, 0, 3, 255, 255, 6, 81]);
    assert_eq!(&frame[145..151], &[149, 124, 0, 0, 44, 115]);
    assert_eq!(&frame[160..n], STATIC);
    assert_eq!(frame[n], 0xaa);
    let (s, end) = inspect(&frame[..n]).unwrap();
    assert_eq!(end, n);
    assert_eq!(
        (s.counter, s.down, s.period, s.presence, s.kind),
        (41, 48, 16, 4, 0)
    );
    assert_eq!(s.master, a.local);
    let t = timing().follow(&s, 18000).unwrap();
    assert_eq!(t.number, 40);
    assert_eq!(t.epoch, 1616);
    assert!(timing().follow(&s, 1000).is_none());
    assert!(
        Timing {
            period: 32,
            ..timing()
        }
        .follow(&s, 18000)
        .is_none()
    );
    assert!(
        Timing {
            presence: 2,
            ..timing()
        }
        .follow(&s, 18000)
        .is_none()
    );
    let prev = frame;
    assert_eq!(encode(&a, 66536, STATIC, &mut frame), None);
    assert_eq!(encode(&a, 1000, STATIC, &mut frame[..n - 1]), None);
    assert_eq!(encode(&a, 1000, &[7, 1, 0], &mut frame), None);
    assert_eq!(frame, prev);
}

#[test]
fn ios26_sync_prefix_and_legacy_primary_match_outer_schedule() {
    // The independent owly iOS 26.x sample encodes 44/80 as 1d 2e, 6/20 as 2b 06 and empty as 00 00.
    let mut a = plan();
    a.slots[10] = Slot { channel: 44, class: 128 };
    a.slots[12] = Slot { channel: 48, class: 117 };
    a.master_channel = 44;
    a.common = 16;
    a.extensions = [3; 4];
    a.kind = 3;
    let mut f = [0; 512];
    encode(&a, 1000 + 26 * 1024, STATIC, &mut f).unwrap();
    assert_eq!(&f[43..64], &[44, 38, 0, 44, 0, 16, 0, 110, 0, 0, 24, 16, 0, 16, 0, 0, 0, 3, 3, 3, 3]);
    assert_eq!(&f[70..76], &[4, 0, 41, 0, 0, 0]);
    assert_eq!(&f[82..86], &[0x2b, 6, 0, 0]);
    assert_eq!(&f[102..108], &[0x1d, 46, 0, 0, 0x1e, 46]);
    assert_eq!(&f[145..151], &[44, 128, 0, 0, 48, 117]);
    // An unrepresentable center channel must leave no partial inner schedule.
    let before = f;
    a.slots[12] = Slot { channel: 255, class: 126 };
    assert_eq!(encode(&a, 1000, STATIC, &mut f), None);
    assert_eq!(f, before);
}

#[test]
fn apple_rate_elements() {
    let ht = [7, 8, 0, 0, 0, 0xce, 0x11, 0x1b, 0xff, 0, 0];
    let vht = [17, 14, 0, 191, 12, 0x32, 0, 0x80, 3, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0];
    assert_eq!(rate_elements(&ht), 1);
    assert_eq!(rate_elements(&vht), 2);
    assert_eq!(rate_elements(&[&ht[..], &vht, &ht].concat()), 3);
    for bad in [&[7, 2, 0, 0, 0][..], &[17, 2, 0, 191, 12], &vht[..16]] {
        assert_eq!(rate_elements(bad), 0);
    }
    let mut wrong = vht;
    wrong[4] = 11;
    assert_eq!(rate_elements(&wrong), 0);
    let mut too_long = [0; 32];
    too_long[0] = 7;
    too_long[1] = 29;
    assert_eq!(rate_elements(&too_long), 0);
    too_long[1] = 28;
    assert_eq!(rate_elements(&too_long[..31]), 1);
}

fn peer_announcement() -> Vec<u8> {
    let mut frame = vec![
        0xd0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 2, 1, 2, 3, 4, 5, 0, 37, 0, 255, 148, 115, 0,
        0, 127, 0, 23, 242, 8, 16, 3, 0,
    ];
    frame.extend_from_slice(&[0; 8]);
    let sync = [
        4, 43, 0, 6, 12, 0, 6, 0, 16, 0, 110, 0, 0, 16, 16, 0, 16, 0, 0, 0, 3, 3, 3, 3, 2, 1, 2, 3,
        4, 5, 4, 0, 255, 255, 0, 0, 0, 3, 0, 3, 255, 255, 6, 81, 0, 0,
    ];
    frame.extend_from_slice(&sync);
    frame
}

#[test]
fn short_sync_cannot_supply_a_clock() {
    let full = peer_announcement();
    for len in 31..=38 {
        let mut short = full[..43 + len].to_vec();
        short[41] = len as u8;
        // The next field makes the frame long enough but cannot complete the sync field.
        short.extend_from_slice(&[7, 8, 0, 0, 0, 0xce, 0x11, 0x1b, 0xff, 0, 0]);
        assert!(inspect(&short).is_none(), "{len}");
    }
}

#[test]
fn peer_input_does_not_require_a_local_template() {
    // An unknown TLV in an independent capture must not block sync. Peers may use a different sequence length.
    let mut frame = peer_announcement();
    let sync = frame[40..].to_vec();
    for i in 0..frame.len() {
        assert!(inspect(&frame[..i]).is_none());
    }
    let (s, end) = inspect(&frame).unwrap();
    assert_eq!(end, frame.len());
    assert_eq!(s.kind, 3);
    let t = timing().follow(&s, 70000).unwrap();
    assert_eq!(t.number, 65532);
    assert_eq!(t.phase(82288).unwrap().number, 0);
    frame.extend_from_slice(&[199, 1, 0, 27]);
    assert!(inspect(&frame).is_some());
    for (offset, value) in [
        (0, 8),
        (1, 64),
        (10, 1),
        (27, 0),
        (30, 4),
        (41, 255),
        (70, 0),
    ] {
        let mut broken = frame.clone();
        broken[offset] = value;
        assert!(inspect(&broken).is_none(), "{offset}");
    }
    frame.extend_from_slice(&sync);
    assert!(inspect(&frame).is_none());
    for invalid in [&[1, 3, 0, 0][..], &[4, 0, 0], &[18, 0, 0], &[7, 0, 0, 1]] {
        assert!(!template_valid(invalid));
    }
}

#[test]
fn padding_starts_only_at_a_complete_tlv_boundary() {
    // The sync field ends with two zeros. Never strip all trailing zeros before parsing.
    for kind in [0, 3] {
        let mut base = peer_announcement();
        base[30] = kind;
        for next in [&[][..], &[199, 3, 0, 19, 0, 0], &[16, 0, 0]] {
            let mut frame = base.clone();
            frame.extend_from_slice(next);
            for padding in 0..=8 {
                let mut padded = frame.clone();
                padded.resize(frame.len() + padding, 0);
                let (sync, end) = inspect(&padded).unwrap();
                assert_eq!(sync.kind, kind);
                assert_eq!(end, frame.len(), "kind={kind} padding={padding}");
            }
            for junk in [
                &[1][..],
                &[0, 1],
                &[0, 0, 0, 1],
                &[0, 0, 0, 0, 1],
                &[7, 6, 0, 0, 0],
                &[0; 9],
            ] {
                let mut bad = frame.clone();
                bad.extend_from_slice(junk);
                assert!(inspect(&bad).is_none(), "{junk:?}");
            }
        }
        let mut no_sync = base[..40].to_vec();
        no_sync.extend_from_slice(&[0; 8]);
        assert!(inspect(&no_sync).is_none());
        let mut duplicate = base.clone();
        duplicate.extend_from_slice(&[0; 3]);
        duplicate.extend_from_slice(&base[40..]);
        duplicate.push(0);
        assert!(inspect(&duplicate).is_none());
        let mut max = base.clone();
        let payload = (2304 - max.len() - 3 - 8) as u16;
        max.push(199);
        max.extend_from_slice(&payload.to_le_bytes());
        max.resize(2304, 0);
        assert_eq!(inspect(&max).unwrap().1, 2296);
        max.push(0);
        assert!(inspect(&max).is_none());
    }
    // Permissive RX parsing must not relax local template validation.
    assert!(!template_valid(&[16, 1, 0, 2, 0]));
}

#[test]
fn peer_sequence_decodes_global_opclass_and_filters_unsupported_bands() {
    let mut frame = peer_announcement();
    assert_eq!(peer_sequence(&frame), PeerSequence::default());
    // 16-slot global OpClass encoding 3 mixes 2.4/5 GHz and empty slots. Map 6 GHz to zero to avoid band aliases.
    let mut body = vec![15, 3, 0, 3, 255, 255];
    let pairs: [(u8, u8); 16] = [
        (161, 128),
        (149, 124),
        (0, 0),
        (6, 81),
        (6, 131), // 6 GHz class 131 channel 6 must never alias 2.4 GHz channel 6.
        (149, 133), // 6 GHz class 133 channel 149 must never alias 5 GHz channel 149.
        (255, 255),
        (36, 115),
        (1, 81),
        (13, 81),
        (165, 125),
        (177, 130),
        (14, 82),
        (15, 81), // Invalid channel for a 2.4 GHz operating class.
        (35, 115), // Invalid channel for a 5 GHz operating class.
        (161, 128),
    ];
    for (ch, op) in pairs {
        body.push(ch);
        body.push(op);
    }
    body.extend_from_slice(&[0, 0, 0]);
    let mut with_seq = frame.clone();
    with_seq.push(18);
    with_seq.extend_from_slice(&(body.len() as u16).to_le_bytes());
    with_seq.extend_from_slice(&body);
    let (_, end) = inspect(&with_seq).unwrap();
    assert_eq!(end, with_seq.len());
    let seq = peer_sequence(&with_seq[..end]);
    assert_eq!((seq.valid, seq.count, seq.step), (1, 16, 4));
    assert_eq!(
        seq.channels,
        [161, 149, 0, 6, 0, 0, 0, 36, 1, 13, 165, 177, 14, 0, 0, 161]
    );
    // Expect valid=0 for duplicate TLV 18, nonzero padding, a channel with zero OpClass, encoding other than 3 or excess length.
    let mut dup = with_seq.clone();
    dup.push(18);
    dup.extend_from_slice(&(body.len() as u16).to_le_bytes());
    dup.extend_from_slice(&body);
    assert_eq!(peer_sequence(&dup).valid, 0);
    let mut bad_pad = with_seq.clone();
    *bad_pad.last_mut().unwrap() = 1;
    assert_eq!(peer_sequence(&bad_pad).valid, 0);
    let mut zero_op = with_seq.clone();
    zero_op[frame.len() + 3 + 6 + 1] = 0;
    assert_eq!(peer_sequence(&zero_op).valid, 0);
    let mut bad_enc = with_seq.clone();
    bad_enc[frame.len() + 3 + 1] = 1;
    assert_eq!(peer_sequence(&bad_enc).valid, 0);
    frame.truncate(39);
    assert_eq!(peer_sequence(&frame).valid, 0);
}

#[test]
fn peer_sequence_classes_and_rate_caps_are_extracted_without_stale_fields() {
    let mut frame = peer_announcement();
    let mut body = vec![15, 3, 0, 3, 255, 255];
    for i in 0..16u8 {
        let (ch, op) = match i {
            0..=5 => (149, 128),
            6..=7 => (161, 128),
            8 => (6, 81),
            _ => (149, 126),
        };
        body.push(ch);
        body.push(op);
    }
    frame.push(18);
    frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
    frame.extend_from_slice(&body);
    let seq = peer_sequence(&frame);
    assert_eq!(seq.valid, 1);
    assert_eq!(seq.classes[0], 128);
    assert_eq!(seq.classes[6], 128);
    assert_eq!(seq.classes[8], 81);
    assert_eq!(seq.classes[9], 126);

    // TLVs 4 and 18 alone supply no HT/VHT capabilities. Add short TLV 7 (8 bytes) and TLV 17 and check both.
    let mut caps = whateverair_core::phy::DirectPeerCaps::default();
    assert!(!whateverair_core::discovery::read_peer_caps(&frame, &mut caps));
    assert_eq!((caps.ht_valid, caps.vht_valid), (0, 0));

    let ht_tlv = [7, 8, 0, 0, 0, 0xef, 0x01, 0x17, 0xff, 0xff, 0];
    let vht_tlv = [
        17, 14, 0, 191, 12, 0xb2, 0x01, 0x80, 0x33, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0,
    ];
    frame.extend_from_slice(&ht_tlv);
    frame.extend_from_slice(&vht_tlv);
    assert!(whateverair_core::discovery::read_peer_caps(&frame, &mut caps));
    assert_eq!((caps.ht_valid, caps.vht_valid), (1, 1));
    assert_eq!(caps.ht_cap, 0x01ef);
    assert_eq!(caps.ht_ampdu, 0x17);
    assert_eq!(caps.ht_mcs, [0xff, 0xff]);
    assert_eq!(caps.vht_rx, 0xfffa);
    assert_eq!(caps.vht_tx, 0xfffa);

    // A truncated TLV invalidates the parse and clears previous capabilities.
    let mut bad = frame.clone();
    bad.extend_from_slice(&[17, 14, 0, 191, 12]);
    assert!(!whateverair_core::discovery::read_peer_caps(&bad, &mut caps));
    assert_eq!((caps.ht_valid, caps.vht_valid), (0, 0));
}

// owly tests/captures/receive-ios26.x-mt7925e-ch44-1.pcap #1752/1753.
// Keep the 4/5/18 order and corresponding election fields across both versions. Substitute synthetic addresses and services.
fn announcement_case(kind: u8, n: usize, hop: u8) {
    let mut a = plan();
    a.kind = kind;
    let mut t = vec![24,40,0,2,4,6,8,10,12];
    t.resize(43,0);
    t[19] = hop;
    t[23..31].copy_from_slice(&[23,2,0,0,60,0,0,0]);
    t.push(2);
    t.extend(((n-46) as u16).to_le_bytes());
    t.resize(n, 0xab);
    let mut out = [0; 2329];
    let size = encode(&a, 1000, &t, &mut out);
    if n > 2144 {
        assert_eq!(size, None);
        return;
    }
    assert_eq!(size, Some(n+184));
    assert_eq!(&out[116..140], &[5,21,0,0,0,0,hop,0,2,4,6,8,10,12,23,2,0,0,60,0,0,0,0,0]);
    assert_eq!(&out[140..143], &[18,41,0]);
    assert_eq!(&out[184..184+n], t);
    let mut short = vec![0x55;n+183];
    assert_eq!(encode(&a,1000,&t,&mut short),None);
    assert!(short.iter().all(|&v| v==0x55));
    t.extend(&out[116..140]);
    let mut second = [0;2328];
    assert_eq!(encode(&a,1000,&t,&mut second),size);
    assert_eq!(second,out[..2328]);
}
#[test]
fn announcement_psf() { announcement_case(0,156,0); }
#[test]
fn announcement_mi() { announcement_case(3,1197,1); }
#[test]
fn announcement_max_native() { announcement_case(3,1200,1); }
#[test]
fn announcement_body_limit() {
    announcement_case(3,2144,1);
    announcement_case(3,2145,1);
}
