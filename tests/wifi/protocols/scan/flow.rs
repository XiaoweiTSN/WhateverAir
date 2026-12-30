//! Tahoe and scan protocol checks independent of the radio.
mod fixtures;
use fixtures::{AP, frame, input, policy, put};
use tahoe_scan::{INPUT, MAX_MESSAGE, decode, message, status};
use whateverair_core::{
    Error, ScanResult,
    management::Bss,
    scan::{Channels, Permit, Request, Source},
};

#[test]
fn input_is_owned_and_restricted() {
    let allowed = policy();
    let mut raw = input(
        1,
        &[(6, 0x8a), (52, 0x92), (149, 0x92), (6, 0x10a), (6, 0x8a)],
    );
    put(&mut raw, 0x1c, 2);
    raw[0x20..0x22].copy_from_slice(&[b'A', 0xff]);
    raw[0x14..0x1a].copy_from_slice(&AP);
    let s = decode(&raw, &allowed).unwrap();
    raw.fill(0);
    assert_eq!(s.caller, 42);
    assert_eq!(s.request.bssid(), Some(AP));
    assert_eq!(s.request.targets()[0].bytes(), &[b'A', 0xff]);
    assert!(!s.request.wildcard());
    assert_eq!(
        s.request.channels.list(Permit::Passive).collect::<Vec<_>>(),
        [6, 52]
    );
    assert_eq!(
        s.request.channels.list(Permit::Active).collect::<Vec<_>>(),
        [149]
    );
    let mut f = frame(149);
    assert!(s.request.matches(&Bss::parse(&f, 149, -70).unwrap()));
    f[38] = 0;
    assert!(!s.request.matches(&Bss::parse(&f, 149, -70).unwrap()));
    f[38] = b'A';
    f[21] = 7;
    assert!(!s.request.matches(&Bss::parse(&f, 149, -70).unwrap()));
}

#[test]
fn autojoin_active_without_channel_active_bit_and_dfs_passive() {
    let allowed = policy();
    // 25G332 AutoJoin active scans set only band and 20 MHz channel flags, omitting ACTIVE (0x80).
    let autojoin = decode(&input(1, &[(6, 0x0a), (52, 0x12), (149, 0x12)]), &allowed).unwrap();
    assert_eq!(
        autojoin.request.channels.list(Permit::Active).collect::<Vec<_>>(),
        [6, 149]
    );
    assert_eq!(
        autojoin.request.channels.list(Permit::Passive).collect::<Vec<_>>(),
        [52]
    );
    // An explicit DFS bit (0x100) requires passive scanning even with 0x80 or a non-DFS channel.
    let dfs = decode(&input(1, &[(6, 0x10a), (149, 0x192)]), &allowed).unwrap();
    assert!(dfs.request.channels.list(Permit::Active).next().is_none());
    assert_eq!(
        dfs.request.channels.list(Permit::Passive).collect::<Vec<_>>(),
        [6, 149]
    );
    // Honor request-level passive mode 2 and fast/short active modes 3/4 even without 0x80.
    let passive = decode(&input(2, &[(6, 0x0a), (149, 0x12), (149, 0x92)]), &allowed).unwrap();
    assert!(passive.request.channels.list(Permit::Active).next().is_none());
    assert_eq!(
        passive.request.channels.list(Permit::Passive).collect::<Vec<_>>(),
        [6, 149]
    );
    for mode in [3, 4] {
        let special = decode(&input(mode, &[(149, 0x12)]), &allowed).unwrap();
        assert_eq!(
            special.request.channels.list(Permit::Active).collect::<Vec<_>>(),
            [149]
        );
    }
}

#[test]
fn restricted_never_expands_and_special_modes_reach_radio() {
    let allowed = policy();
    for entry in [
        (6, 0x200a),
        (6, 0x12),
        (36, 0x12),
        (149, 0x8a),
        (6, 0x8c),
        (0, 0x8a),
        (256, 0x92),
    ] {
        assert!(decode(&input(1, &[entry]), &allowed).is_err());
    }
    assert!(decode(&input(2, &[]), &Channels::default()).is_err());
    let mut raw = input(3, &[(6, 0x8a)]);
    let accurate = decode(&raw, &allowed).unwrap();
    assert_eq!(accurate.request.source(), Source::Radio);
    let short = decode(&input(4,&[(6,0x8a)]), &allowed).unwrap();
    assert_eq!(short.request.source(), Source::Radio);
    for end in 0..INPUT {
        assert!(decode(&raw[..end], &allowed).is_err());
    }
    for (offset, value) in [
        (0x1c, 33),
        (0x40, 0),
        (0x40, 5),
        (0x54, 401),
        (0x58, 2),
        (0x1318, 11),
    ] {
        let mut bad = raw;
        put(&mut bad, offset, value);
        assert!(decode(&bad, &allowed).is_err());
    }
    raw[0x14] = 1;
    assert!(decode(&raw, &allowed).is_err());
    raw[0x14..0x1a].fill(0);
    put(&mut raw, 0x1318, 1);
    put(&mut raw, 0x1320, 1);
    assert!(decode(&raw, &allowed).is_err());
    put(&mut raw, 0x131c, 1);
    put(&mut raw, 0x1320, 33);
    assert!(decode(&raw, &allowed).is_err());
    let mut invalid = Request::new(Source::Radio, None).unwrap();
    for c in 1..=65 {
        invalid.channels.include(c, false).unwrap();
    }
    assert_eq!(invalid.channels.include(0, false), Err(Error::Invalid));
    assert_eq!(invalid.channels.include(197, false), Err(Error::Invalid));
}

#[test]
fn reject_truncated_frames_and_mismatched_channels() {
    let f = frame(6);
    for n in 0..f.len() {
        // An IE list ending exactly after the SSID remains valid.
        assert_eq!(Bss::parse(&f[..n], 6, -55).is_some(), n == 40);
    }
    for (index, value) in [
        (0, 0x81),
        (0, 8),
        (1, 1),
        (1, 4),
        (1, 64),
        (1, 128),
        (16, 1),
        (22, 1),
        (32, 0),
        (37, 33),
        (42, 1),
    ] {
        let mut bad = f.clone();
        bad[index] = value;
        assert!(Bss::parse(&bad, 6, -40).is_none());
    }
    for tail in [&[0, 0][..], &[3, 1, 6], &[61, 0], &[1, 255], &[221]] {
        let mut bad = f.clone();
        bad.extend_from_slice(tail);
        assert!(Bss::parse(&bad, 6, -40).is_none());
    }
    assert!(Bss::parse(&f, 149, -55).is_none());
    for level in [i8::MIN, 0, 1] {
        assert!(Bss::parse(&f, 6, level).is_none());
    }
    let mut ht = f.clone();
    ht.extend_from_slice(&[61, 22, 6]);
    ht.extend_from_slice(&[0; 21]);
    assert!(Bss::parse(&ht, 6, -55).is_some());
    ht[f.len() + 2] = 11;
    assert!(Bss::parse(&ht, 6, -55).is_none());
    let mut hidden = f[..36].to_vec();
    hidden.extend_from_slice(&[0, 0]);
    assert!(Bss::parse(&hidden, 6, -55).unwrap().ssid.is_empty());
    hidden[37] = 3;
    hidden.extend_from_slice(&[0, 0, 0]);
    assert!(Bss::parse(&hidden, 6, -55).unwrap().ssid.is_empty());
    hidden[39] = 97;
    assert_eq!(Bss::parse(&hidden, 6, -55).unwrap().ssid, &[0, 97, 0]);
}

#[test]
fn result_201_exact_capacity_and_237_status() {
    assert_eq!((tahoe_scan::RESULT, tahoe_scan::COMPLETE), (201, 237));
    let mut f = frame(149);
    f[0] = 0x50;
    f.extend_from_slice(&[1, 1, 12]);
    while f.len() < 36 + 0x800 {
        f.extend_from_slice(&[221, 0]);
    }
    let bss = Bss::parse(&f, 149, -49).unwrap();
    let mut slot = [0xcc; MAX_MESSAGE + 1];
    assert!(message(&bss, &mut slot[..MAX_MESSAGE - 1]).is_err());
    assert!(slot.iter().all(|b| *b == 0xcc));
    let bytes = message(&bss, &mut slot).unwrap();
    assert_eq!(bytes.len(), MAX_MESSAGE);
    assert_eq!(&bytes[..8], &[0, 8, 0, 0, 149, 0xd0, b'A', 255]);
    assert_eq!(&bytes[0x26..0x29], &[2, 149, 0]);
    assert_eq!(&bytes[0x29..0x2f], &AP);
    assert_eq!(&bytes[0x38..0x3c], &[100, 0, 0x31, 0]);
    assert_eq!(&bytes[0x40..0x44], &[0x42, 0x40, 0, 0]);
    assert_eq!(&bytes[0x44..], &f[36..]);
    assert_eq!(slot[MAX_MESSAGE], 0xcc);
    let mut without_ds = frame(149);
    without_ds.truncate(40);
    let raw = Bss::parse(&without_ds, 149, -49).unwrap();
    assert_eq!(&message(&raw, &mut slot).unwrap()[0x40..0x44], &[2, 0x40, 0, 0]);
    without_ds.extend_from_slice(&[61, 22, 149]);
    without_ds.extend_from_slice(&[0; 21]);
    let ht = Bss::parse(&without_ds, 149, -49).unwrap();
    assert_eq!(message(&ht, &mut slot).unwrap()[0x40], 0x42);
    assert!(Bss::parse(&without_ds, 153, -49).is_none());
    f.extend_from_slice(&[221, 0]);
    assert!(message(&Bss::parse(&f, 149, -49).unwrap(), &mut slot).is_err());
    assert_eq!(status(ScanResult::Stopped), status(ScanResult::Cancelled));
}
