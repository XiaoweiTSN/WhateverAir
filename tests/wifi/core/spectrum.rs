//! Build the reference from raw IEs and public channel groups independently of the operating MAC bandwidth.
use super::*;
use Width::*;
use phy::{Limits, Mcs, Mode, Proposal, propose};

const TWO: Mcs = Mcs {
    rx: 0xfffa,
    tx: 0xfffa,
};
const BOTH: Limits = Limits {
    width: Mhz160,
    streams: 2,
    vht: Some(TWO),
    he: Some(TWO),
    he160: Some(TWO),
};

fn narrow(primary: u8) -> Channel {
    Channel::decode(u32::from_le_bytes([
        primary,
        primary,
        if primary <= 14 { 2 } else { 5 },
        20,
    ]))
    .unwrap()
}

fn element(out: &mut Vec<u8>, id: u8, value: &[u8]) {
    out.extend([id, value.len().try_into().unwrap()]);
    out.extend(value);
}

fn ht(primary: u8, above: bool) -> Vec<u8> {
    let mut v = Vec::new();
    element(
        &mut v,
        221,
        &[
            0, 80, 242, 2, 1, 1, 0, 0, 3, 0xa4, 0, 0, 39, 0xa4, 0, 0, 66, 0x43, 94, 0, 98, 0x32,
            47, 0,
        ],
    );
    let mut cap = [0; 26];
    cap[..5].copy_from_slice(&[0x6e, 0, 3, 255, 255]);
    cap[15] = 1;
    element(&mut v, 45, &cap);
    let mut op = [0; 22];
    op[0] = primary;
    op[1] = if above { 5 } else { 7 };
    op[6] = 255;
    element(&mut v, 61, &op);
    v
}

fn vht(v: &mut Vec<u8>, caps: u8, info: [u8; 3]) {
    let mut cap = [0; 12];
    cap[0] = caps;
    cap[4..6].copy_from_slice(&0xfffau16.to_le_bytes());
    cap[8..10].copy_from_slice(&0xfffau16.to_le_bytes());
    element(v, 191, &cap);
    element(v, 192, &[info[0], info[1], info[2], 0xfc, 0xff]);
}

fn he(v: &mut Vec<u8>, widths: u8, extra: &[u8], op: &[u8]) {
    let mut cap = vec![0; 18];
    cap[0] = 35;
    cap[7] = widths;
    cap.extend([0xfa, 0xff, 0xfa, 0xff]);
    if widths & 8 != 0 {
        cap.extend([0xfc, 0xff, 0xfc, 0xff]);
    }
    if widths & 16 != 0 {
        cap.extend([0xfa, 0xff, 0xfa, 0xff]);
    }
    if !extra.is_empty() {
        cap[13] = 0x80;
        cap.extend(extra);
    }
    element(v, 255, &cap);
    let mut oper = vec![36, 0, 0, 0, 0, 0xfc, 0xff];
    if !op.is_empty() {
        oper[2] = 0x40;
        oper.extend(op);
    }
    element(v, 255, &oper);
}

fn wide() -> Vec<u8> {
    let mut b = ht(36, true);
    vht(&mut b, 4, [1, 42, 50]);
    b
}
fn choose(p: u8, a: &[u8], b: &[u8], caps: Limits) -> Option<Proposal> {
    propose(narrow(p), a, b, caps, |_| true)
}

#[test]
fn one_bad_subchannel_reduces_the_entire_block() {
    let mut b = wide();
    he(&mut b, 12, &[], &[1, 42, 50]);
    // Select offline candidates only. Split 160 MHz independently of production code.
    for (missing, width, center) in [
        (0, Mhz160, 50),
        (64, Mhz80, 42),
        (52, Mhz80, 42),
        (48, Mhz40, 38),
        (44, Mhz40, 38),
        (40, Mhz20, 36),
    ] {
        let v = propose(narrow(36), &b, &b, BOTH, |c| c.primary.get() != missing).unwrap();
        assert_eq!(
            (v.channel.width, v.channel.center.get(), v.mode),
            (width, center, Mode::He)
        );
        assert_eq!(
            v.mcs.unwrap().rx,
            if missing == 0 { 0xfffc } else { 0xfffa }
        );
    }
    assert!(propose(narrow(36), &b, &b, BOTH, |c| c.primary.get() != 36).is_none());
    let v = propose(narrow(36), &b, &b, BOTH, |c| c.width == Mhz20).unwrap();
    assert_eq!(v.channel, narrow(36));
    assert!(choose(40, &b, &b, BOTH).is_none());
    assert!(choose(36, &b[26..], &b, BOTH).is_none());
    assert!(choose(36, &b, &b[26..], BOTH).is_none());
}

#[test]
fn vht_legacy_revised_and_noncontiguous_are_distinct() {
    let a = wide();
    for (flag, info, limit, center) in [
        (4, [2, 50, 0], Mhz160, 50),
        (4, [1, 42, 50], Mhz160, 50),
        (0, [1, 42, 0], Mhz80, 42),
        (8, [1, 42, 106], Mhz80, 42),
        (8, [3, 42, 106], Mhz80, 42),
        (0, [0, 0, 0], Mhz40, 38),
    ] {
        let mut b = ht(36, true);
        vht(&mut b, flag, info);
        let v = choose(36, &a, &b, BOTH).unwrap();
        assert_eq!(
            (v.channel.width, v.channel.center.get(), v.mode),
            (limit, center, Mode::Vht)
        );
    }
    for info in [
        [1, 58, 50],
        [1, 155, 0],
        [1, 42, 46],
        [2, 114, 0],
        [3, 42, 58],
        [4, 42, 0],
    ] {
        let mut b = ht(36, true);
        vht(&mut b, 8, info);
        let v = choose(36, &a, &b, BOTH).unwrap();
        assert_eq!((v.channel.width, v.mode), (Mhz40, Mode::Ht));
    }
    let mut lower = ht(161, false);
    vht(&mut lower, 0, [1, 155, 0]);
    let v = choose(
        161,
        &lower,
        &lower,
        Limits {
            width: Mhz40,
            ..BOTH
        },
    )
    .unwrap();
    assert_eq!((v.channel.center.get(), v.channel.width), (159, Mhz40));
    let mut b = ht(6, true);
    let c = ht(6, false);
    assert_eq!(choose(6, &b, &c, BOTH).unwrap().channel, narrow(6));
    he(&mut b, 2, &[], &[]);
    let v = choose(6, &b, &b, BOTH).unwrap();
    assert_eq!((v.channel.width, v.mode), (Mhz40, Mode::He));
}

#[test]
fn rates_are_directional_and_require_both_frames() {
    let a = wide();
    let mut b = a.clone();
    let mut caps = BOTH;
    caps.vht = Some(Mcs {
        rx: 0xfff6,
        tx: 0xfffa,
    });
    let offset = ht(36, true).len() + 2;
    b[offset + 4] = 0xfd;
    b[offset + 8] = 0xf8;
    let v = choose(36, &a, &b, caps).unwrap();
    assert_eq!(
        v.mcs,
        Some(Mcs {
            rx: 0xfff4,
            tx: 0xfffd
        })
    );
    let v = choose(36, &a, &b, Limits { streams: 1, ..caps }).unwrap();
    assert_eq!(
        v.mcs,
        Some(Mcs {
            rx: 0xfffc,
            tx: 0xfffd
        })
    );
    b[offset + 4] = 0xff;
    assert_eq!(choose(36, &a, &b, BOTH).unwrap().mode, Mode::Ht);
    let mut b = a.clone();
    b[offset + 3] = 0x40; // Extended NSS unsupported, leave link width unchanged.
    assert_eq!(choose(36, &a, &b, BOTH).unwrap().mode, Mode::Ht);
    let mut b = a.clone();
    *b.last_mut().unwrap() = 0xfc; // Require a fifth stream.
    assert_eq!(choose(36, &a, &b, BOTH).unwrap().mode, Mode::Ht);
    assert!(choose(36, &a, &a, Limits { streams: 0, ..caps }).is_none());
}

#[test]
fn he_optional_maps_ppe_and_truncated_elements() {
    let a = wide();
    let mut b = a.clone();
    // Two spatial streams and two RU indices. 7 + 2 × 2 × 6 bits occupy four bytes.
    he(&mut b, 28, &[0x19, 0, 0, 0], &[1, 42, 50]);
    assert_eq!(choose(36, &b, &b, BOTH).unwrap().mode, Mode::He);
    assert_eq!(choose(36, &b, &a, BOTH).unwrap().mode, Mode::Vht);
    for (extra, op) in [
        (&[0x19, 0, 0][..], &[][..]),
        (&[][..], &[1, 42][..]),
        (&[][..], &[1, 58, 0][..]),
    ] {
        let mut c = a.clone();
        he(&mut c, 28, extra, op);
        assert_eq!(choose(36, &b, &c, BOTH).unwrap().mode, Mode::Vht);
    }
    let mut bad = b.clone();
    bad[a.len() + 2 + 18] = 0xff; // Missing the basic single-stream set forces fallback even with a 160 MHz map.
    assert_eq!(choose(36, &b, &bad, BOTH).unwrap().mode, Mode::Vht);
    for n in 0..b.len() {
        if let Some(p) = choose(36, &b, &b[..n], BOTH) {
            assert_ne!(p.mode, Mode::He);
        }
    }
    let mut duplicate = b.clone();
    duplicate.extend_from_slice(&b[a.len()..]);
    assert_ne!(choose(36, &b, &duplicate, BOTH).unwrap().mode, Mode::He);
}

#[test]
fn all_subchannel_masks_match_primary_partition() {
    // Group by 20 MHz indices independently. Cover both extension directions and a prohibited primary.
    for first in [36u8, 100, 149] {
        for index in 0..8u8 {
            let p = first + 4 * index;
            let mut b = ht(p, index % 2 == 0);
            vht(&mut b, 4, [1, first + 6 + 16 * (index / 4), first + 14]);
            for mask in 0..=255u8 {
                let permitted = |i: u8| mask & (1 << i) != 0;
                for (limit, max) in [(Mhz20, 1), (Mhz40, 2), (Mhz80, 4), (Mhz160, 8)] {
                    let selection = propose(
                        narrow(p),
                        &b,
                        &b,
                        Limits {
                            width: limit,
                            ..BOTH
                        },
                        |c| {
                            if c.width != Mhz20 {
                                return true;
                            }
                            let n = c.primary.get();
                            (first..=first + 28).contains(&n)
                                && (n - first) % 4 == 0
                                && permitted((n - first) / 4)
                        },
                    );
                    let mut expected = None;
                    for (size, width) in [(8, Mhz160), (4, Mhz80), (2, Mhz40), (1, Mhz20)] {
                        let low = index / size * size;
                        if size <= max && (low..low + size).all(permitted) {
                            expected = Some((p, first + 4 * low + 2 * (size - 1), width));
                            break;
                        }
                    }
                    assert_eq!(
                        selection.map(|v| (
                            v.channel.primary.get(),
                            v.channel.center.get(),
                            v.channel.width
                        )),
                        expected
                    );
                }
            }
        }
    }
}

#[test]
fn altered_elements_cannot_create_unlicensed_width_or_streams() {
    let mut b = wide();
    he(&mut b, 28, &[0x19, 0, 0, 0], &[1, 42, 50]);
    for offset in 0..b.len() {
        let mut altered = b.clone();
        for byte in 0..=255u8 {
            altered[offset] = byte;
            let limited = Limits {
                width: Mhz80,
                streams: 1,
                ..BOTH
            };
            let permit = |c: Channel| [36, 40, 48].contains(&c.primary.get());
            if let Some(v) = propose(narrow(36), &b, &altered, limited, permit) {
                assert!(
                    v.channel.valid() && v.channel.primary.get() == 36 && v.channel.width <= Mhz40
                );
                assert!(v.mcs.is_none_or(|m| (m.rx & m.tx) & 0xfffc == 0xfffc));
            }
        }
    }
}

#[test]
fn peer_offer_negotiate_covers_vht80_fallback_asymmetric_and_ht20_ceiling() {
    let mut b161 = ht(161, false);
    vht(&mut b161, 0, [1, 155, 0]);
    // A 5 GHz VHT80 2SS peer negotiates both streams across 80 MHz where permitted.
    let home161 = narrow(161);
    let beacon = phy::PeerOffer::parse(home161, &b161, false);
    let resp = phy::PeerOffer::parse(home161, &b161, true);
    let device = phy::LocalPhy {
        ht_enabled: 1,
        ht20: [0x2c, 0x2c],
        ht40: [0x6e, 0x6e],
        ht_ampdu: 0,
        vht_flags: 0x20,
        he_mac: [0; 6],
        he_phy: [4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        reserved: 0,
        vht: TWO,
        he: TWO,
    };
    let vht80 = phy::Association {
        device: &device, width: Mhz80, streams: 2, vht: true, he: false,
    };
    let link = phy::negotiate(home161, &beacon, &resp, vht80, |_| true);
    assert_eq!(link.mode, 2);
    assert_eq!(link.streams, 2);
    assert_eq!(link.peer_rx_nss, 2);
    assert_eq!(link.ht_mcs, [0xff, 0xff]);
    assert_eq!(link.vht_rx_mcs, 0xfffa);
    assert_eq!(link.vht_tx_mcs, 0xfffa);
    assert_eq!(Channel::decode(link.channel).unwrap().width, Mhz80);
    assert_eq!(Channel::decode(link.channel).unwrap().center.get(), 155);

    // When 149/153 are prohibited, narrow to 40 MHz (157/161 centered on 159) and keep VHT 2SS.
    let narrowed = phy::negotiate(home161, &beacon, &resp, vht80, |c| {
        c.width <= Mhz40 && [157, 161].contains(&c.primary.get())
    });
    assert_eq!(narrowed.mode, 2);
    assert_eq!(Channel::decode(narrowed.channel).unwrap().width, Mhz40);
    assert_eq!(Channel::decode(narrowed.channel).unwrap().center.get(), 159);
    assert_eq!(narrowed.vht_cap & 0x20, 0); // Do not enable SHORT_GI_80 at 40 MHz.

    // With 20 MHz only (e.g. channel 165), narrow to VHT20 and clear the HT40 flag.
    let narrow_only = phy::negotiate(home161, &beacon, &resp, vht80, |c| c.width == Mhz20);
    assert_eq!(narrow_only.mode, 2);
    assert_eq!(Channel::decode(narrow_only.channel).unwrap().width, Mhz20);
    assert_eq!(narrow_only.ht_cap & 0x42, 0);

    // The HT20 limit forces HT20 1SS without LDPC or 40 MHz even for a VHT80 2SS AP.
    let ht20_only = phy::Association { width: Mhz20, streams: 1, vht: false, ..vht80 };
    let clamped = phy::negotiate(home161, &beacon, &resp, ht20_only, |_| true);
    assert_eq!(clamped.mode, 1);
    assert_eq!(clamped.streams, 1);
    assert_eq!(clamped.ht_mcs, [0xff, 0]);
    assert_eq!(clamped.vht_cap, 0);
    assert_eq!(clamped.ht_cap & !0x2c, 0);
    assert_eq!(Channel::decode(clamped.channel).unwrap().width, Mhz20);

    // Asymmetric VHT MCS maps advertise peer RX 1SS (0xfffe) and TX 2SS (0xfffa).
    // Local TX follows peer RX, so peer_rx_nss must be 1.
    let mut asym = b161.clone();
    let voff = ht(161, false).len() + 2;
    asym[voff + 4..voff + 6].copy_from_slice(&0xfffeu16.to_le_bytes()); // peer RX = 1SS
    let resp_asym = phy::PeerOffer::parse(home161, &asym, true);
    let link_asym = phy::negotiate(home161, &beacon, &resp_asym, vht80, |_| true);
    assert_eq!(link_asym.mode, 2);
    assert_eq!(link_asym.vht_tx_mcs, 0xfffe);
    assert_eq!(link_asym.vht_rx_mcs, 0xfffa);
    assert_eq!(link_asym.peer_rx_nss, 1);
    assert_eq!(link_asym.streams, 2);

    // A VHT80 beacon followed by an HT40-only association response selects HT40 2SS.
    let ht40_only = ht(161, false);
    let resp_ht = phy::PeerOffer::parse(home161, &ht40_only, true);
    let fallback_ht = phy::negotiate(home161, &beacon, &resp_ht, vht80, |_| true);
    assert_eq!(fallback_ht.mode, 1);
    assert_eq!(fallback_ht.streams, 2);
    assert_eq!(fallback_ht.vht_cap, 0);
    assert_eq!(Channel::decode(fallback_ht.channel).unwrap().width, Mhz40);

    // Some home APs incorrectly advertise a zero (0x0000) or three-stream (0xffc0) VHT basic_mcs_set.
    // Strict propose rejects it. Station negotiation (PeerOffer + negotiate) follows Linux non-strict mode and keeps VHT80.
    for quirk in [[0x00u8, 0x00], [0xc0, 0xff]] {
        let mut q = b161.clone();
        let len = q.len();
        q[len - 2..len].copy_from_slice(&quirk);
        assert_eq!(choose(161, &q, &q, BOTH).unwrap().mode, Mode::Ht);
        let qb = phy::PeerOffer::parse(home161, &q, false);
        let qr = phy::PeerOffer::parse(home161, &q, true);
        let ql = phy::negotiate(home161, &qb, &qr, vht80, |_| true);
        assert_eq!(ql.mode, 2);
        assert_eq!(ql.streams, 2);
        assert_eq!(Channel::decode(ql.channel).unwrap().width, Mhz80);
    }

    // Non-strict HE tolerates only an all-zero basic_mcs_set (0x0000). Unsupported nonzero requirements force VHT80.
    // For asymmetric HE TX1/RX2, peer_rx_nss must reflect HE peer RX (1) rather than VHT (2).
    let he80 = phy::Association { he: true, ..vht80 };
    let mut he_zero = b161.clone();
    he(&mut he_zero, 4, &[], &[]);
    let hlen = he_zero.len();
    he_zero[hlen - 2..hlen].copy_from_slice(&0x0000u16.to_le_bytes());
    let hz_b = phy::PeerOffer::parse(home161, &he_zero, false);
    let hz_r = phy::PeerOffer::parse(home161, &he_zero, true);
    assert!(hz_b.he_compatible(2, TWO));
    let hz_link = phy::negotiate(home161, &hz_b, &hz_r, he80, |_| true);
    assert_eq!(hz_link.mode, 3);
    assert_eq!(hz_link.peer_rx_nss, 2);

    // A 2SS AP contradicts itself with 3SS basic (0xffea). he() drops HE during parsing and falls back to VHT80.
    let mut he_bad_self = b161.clone();
    he(&mut he_bad_self, 4, &[], &[]);
    let blen = he_bad_self.len();
    he_bad_self[blen - 2..blen].copy_from_slice(&0xffeau16.to_le_bytes());
    let hb = phy::PeerOffer::parse(home161, &he_bad_self, false);
    assert_eq!(hb.he_valid, 0);
    assert!(!hb.he_compatible(2, TWO));

    // A 3SS AP can require 3SS basic (0xffea). Our 2SS station fails he_compatible(2, TWO) and selects VHT80.
    let mut he_3ss = b161.clone();
    he(&mut he_3ss, 4, &[], &[]);
    let cap_mcs_off = b161.len() + 20;
    he_3ss[cap_mcs_off..cap_mcs_off + 2].copy_from_slice(&0xffeau16.to_le_bytes());
    he_3ss[cap_mcs_off + 2..cap_mcs_off + 4].copy_from_slice(&0xffeau16.to_le_bytes());
    let h3len = he_3ss.len();
    he_3ss[h3len - 2..].copy_from_slice(&0xffeau16.to_le_bytes());
    let h3_b = phy::PeerOffer::parse(home161, &he_3ss, false);
    let h3_r = phy::PeerOffer::parse(home161, &he_3ss, true);
    assert_eq!(h3_b.he_valid, 1);
    assert!(!h3_b.he_compatible(2, TWO));
    let h3_link = phy::negotiate(home161, &h3_b, &h3_r, he80, |_| true);
    assert_eq!(h3_link.mode, 2);
    assert_eq!(Channel::decode(h3_link.channel).unwrap().width, Mhz80);

    // With VHT 2SS both ways but HE RX 1SS (0xfffe) and TX 2SS (0xfffa), expect HE peer_rx_nss=1.
    let mut he_asym = b161.clone();
    he(&mut he_asym, 4, &[], &[]);
    he_asym[cap_mcs_off..cap_mcs_off + 2].copy_from_slice(&0xfffeu16.to_le_bytes());
    let ha_b = phy::PeerOffer::parse(home161, &he_asym, false);
    let ha_r = phy::PeerOffer::parse(home161, &he_asym, true);
    let ha_link = phy::negotiate(home161, &ha_b, &ha_r, he80, |_| true);
    assert_eq!(ha_link.mode, 3);
    assert_eq!(ha_link.he_tx_mcs, 0xfffe);
    assert_eq!(ha_link.he_rx_mcs, 0xfffa);
    assert_eq!(ha_link.peer_rx_nss, 1);
    assert_eq!(ha_link.streams, 2);
}

#[test]
fn direct_peer_negotiation_enforces_band_width_vht_and_stbc_rules() {
    let mut ht_ie = [0u8; 28];
    ht_ie[0] = 45;
    ht_ie[1] = 26;
    ht_ie[2..4].copy_from_slice(&0x01efu16.to_le_bytes()); // 40 MHz + SGI20/40 + TX/RX STBC 1SS
    ht_ie[4] = 0x17;
    ht_ie[5] = 0xff;
    ht_ie[6] = 0xff;
    let vht_ie: [u8; 14] = [
        191, 12, 0xb2, 0x01, 0x80, 0x33, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0,
    ];
    let mut caps = phy::DirectPeerCaps::default();
    phy::DirectPeerCaps::parse_ies_into(&ht_ie, &vht_ie, &mut caps);
    assert_eq!((caps.ht_valid, caps.vht_valid), (1, 1));

    let dev = phy::LocalPhy {
        ht_enabled: 1,
        ht20: [0x2c, 0x2c],
        ht40: [0x6e, 0x6e],
        ht_ampdu: 0,
        vht_flags: 0x20,
        he_mac: [0; 6],
        he_phy: [4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        reserved: 0,
        vht: TWO,
        he: TWO,
    };
    let ch149_80 = Channel {
        band: Band::Ghz5,
        primary: core::num::NonZeroU8::new(149).unwrap(),
        center: core::num::NonZeroU8::new(155).unwrap(),
        width: Mhz80,
    };
    let mut out = phy::LinkPhy::default();
    // An HT/VHT peer on a 5 GHz 80 MHz window negotiates VHT80 2SS.
    phy::negotiate_direct_into(ch149_80, &caps, &dev, 2, true, &mut out);
    assert_eq!(out.mode, 2);
    assert_eq!(out.streams, 2);
    assert_eq!(out.peer_rx_nss, 2);
    assert_eq!(Channel::decode(out.channel).unwrap(), ch149_80);

    // Channel 6 uses HT20 even if the peer advertises VHT and allow_vht=true.
    let ch6_20 = narrow(6);
    phy::negotiate_direct_into(ch6_20, &caps, &dev, 2, true, &mut out);
    assert_eq!(out.mode, 1);
    assert_eq!(out.vht_cap, 0);
    assert_eq!(out.streams, 2);
    assert_eq!(Channel::decode(out.channel).unwrap(), ch6_20);

    // For HT40-only peers on 5 GHz 80 MHz, use the HT40 pair containing the primary.
    let mut ht_only = caps;
    ht_only.vht_valid = 0;
    phy::negotiate_direct_into(ch149_80, &ht_only, &dev, 2, true, &mut out);
    assert_eq!(out.mode, 1);
    assert_eq!(out.vht_cap, 0);
    assert_eq!(Channel::decode(out.channel).unwrap().width, Mhz40);
    assert_eq!(Channel::decode(out.channel).unwrap().primary.get(), 149);

    // For HT20-only peers (bit 1 clear) on 5 GHz 80 MHz, narrow to HT20.
    let mut ht20_only = ht_only;
    ht20_only.ht_cap &= !2u16;
    phy::negotiate_direct_into(ch149_80, &ht20_only, &dev, 2, true, &mut out);
    assert_eq!(out.mode, 1);
    assert_eq!(out.vht_cap, 0);
    assert_eq!(Channel::decode(out.channel).unwrap().width, Mhz20);

    // With VHT peer RX 1SS and TX 2SS, cap peer_rx_nss at 1 and keep streams at 2.
    let mut asym = caps;
    asym.vht_rx = 0xfffe;
    phy::negotiate_direct_into(ch149_80, &asym, &dev, 2, true, &mut out);
    assert_eq!(out.mode, 2);
    assert_eq!(out.peer_rx_nss, 1);
    assert_eq!(out.streams, 2);

    // Incomplete VHT without HT falls back to legacy rates.
    let mut bad = phy::DirectPeerCaps::default();
    phy::DirectPeerCaps::parse_ies_into(&[], &vht_ie, &mut bad);
    assert_eq!((bad.ht_valid, bad.vht_valid), (0, 0));
    phy::negotiate_direct_into(ch149_80, &bad, &dev, 2, true, &mut out);
    assert_eq!(out.mode, 0);
}
