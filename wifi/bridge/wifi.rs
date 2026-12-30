//! Borrow one frame. Supply aligned, nonnull, disjoint inputs and outputs of the declared lengths.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../protocols/wifi/block_ack.rs"]
mod block_ack;
#[path = "../protocols/wifi/data.rs"]
mod data;
use whateverair_core::{Band, Channel, Width, ht, phy, qos};
#[path = "../protocols/wifi/reorder.rs"]
mod reorder;
#[path = "../protocols/wifi/station.rs"]
mod station;
use core::slice::{from_raw_parts, from_raw_parts_mut};
use data::{Replay, Security};
use station::{Profile, Reply};

const _: () = {
    assert!(core::mem::size_of::<block_ack::Management>() == 12);
    assert!(core::mem::size_of::<reorder::Window>() == 592);
    assert!(core::mem::size_of::<reorder::Batch>() == 65);
    assert!(core::mem::size_of::<qos::Wmm>() == 34);
    assert!(core::mem::size_of::<ht::Ht>() == 4);
    assert!(core::mem::size_of::<phy::LocalPhy>() == 40);
    assert!(core::mem::offset_of!(phy::LocalPhy, ht20) == 4);
    assert!(core::mem::offset_of!(phy::LocalPhy, ht_enabled) == 12);
    assert!(core::mem::offset_of!(phy::LocalPhy, he_mac) == 14);
    assert!(core::mem::offset_of!(phy::LocalPhy, he_phy) == 20);
    assert!(core::mem::offset_of!(phy::LocalPhy, vht) == 32);
    assert!(core::mem::size_of::<phy::PeerOffer>() == 60);
    assert!(core::mem::size_of::<phy::DirectPeerCaps>() == 16);
    assert!(core::mem::size_of::<phy::LinkPhy>() == 48);
    assert!(core::mem::size_of::<Profile>() == 376);
    assert!(core::mem::offset_of!(Profile, ht) == 312);
    assert!(core::mem::offset_of!(Profile, offer) == 316);
    assert!(core::mem::size_of::<Reply>() == 12);
    assert!(core::mem::size_of::<Security>() == 16);
    assert!(core::mem::size_of::<Replay>() == 720);
};

/// # Safety
/// Provide exclusive writable dst space for length bytes. Rejection leaves dst unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_offer(
    local: &phy::LocalPhy, id: u8, band: u8, width: u8, streams: u8, dst: *mut u8, length: usize,
) -> u8 {
    if dst.is_null() || local.ht_enabled != 1 || !(1..=2).contains(&streams) {
        return 0;
    }
    let band = match (band, width) {
        (2, 20 | 40) => Band::Ghz2,
        (5, 20 | 40 | 80) => Band::Ghz5,
        _ => return 0,
    };
    match (id, length) {
        (45, 28) => {
            let Some(ie) = ht::offer(local, width >= 40, streams) else { return 0 };
            unsafe { dst.cast::<[u8; 28]>().write(ie) };
        }
        (191, 14) if band == Band::Ghz5 => {
            let Some(ie) = local.vht_offer(width >= 80, streams) else { return 0 };
            unsafe { dst.cast::<[u8; 14]>().write(ie) };
        }
        (255, 24) => {
            let Some(ie) = local.he_offer(band, width, streams) else { return 0 };
            unsafe { dst.cast::<[u8; 24]>().write(ie) };
        }
        _ => return 0,
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_ht(p: *const u8, n: usize, channel: u8) -> ht::Ht {
    if n > 4096 || p.is_null() || channel == 0 {
        return ht::Ht::default();
    }
    ht::peer(unsafe { from_raw_parts(p, n) }, channel).unwrap_or_default()
}

#[cfg(wa_ba_probe)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_ht_evidence(p: *const u8, n: usize, channel: u8) -> u32 {
    if n > 4096 || p.is_null() || channel == 0 {
        return 0;
    }
    match ht::inspect(unsafe { from_raw_parts(p, n) }, channel) {
        Ok(_) => 1,
        Err(reason) => reason as u32,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_wmm(p: *const u8, n: usize, out: &mut qos::Wmm) -> u8 {
    let result = if n > 4096 || p.is_null() {
        0
    } else {
        qos::decode(unsafe { from_raw_parts(p, n) }, Some(out)).unwrap_or(0)
    };
    if result != 2 {
        *out = qos::Wmm::default();
    }
    result
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_profile(
    p: *const u8,
    n: usize,
    ch: u8,
    rssi: i8,
    out: &mut Profile,
) -> u8 {
    if n > 4096 || p.is_null() {
        return 0;
    }
    station::profile(unsafe { from_raw_parts(p, n) }, ch, rssi, out).is_some() as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_manage_wide(
    ap: &Profile,
    mac: &[u8; 6],
    action: u8,
    seq: u16,
    local: &phy::LocalPhy,
    max_width: u8,
    max_streams: u8,
    allow_vht: bool,
    allow_he: bool,
    dst: *mut u8,
    cap: usize,
    previous: Option<&[u8; 6]>,
) -> usize {
    if cap > 4096 || dst.is_null() {
        return 0;
    }
    station::manage_wide(
        ap,
        mac,
        action,
        seq,
        local,
        max_width,
        max_streams,
        allow_vht,
        allow_he,
        unsafe { from_raw_parts_mut(dst, cap) },
        previous,
    )
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_negotiate(
    beacon: &phy::PeerOffer,
    resp_ies: *const u8,
    resp_len: usize,
    home_spec: u32,
    local: &phy::LocalPhy,
    max_width: u8,
    max_streams: u8,
    allow_vht: bool,
    allow_he: bool,
    permits: extern "C" fn(*const core::ffi::c_void, u32) -> bool,
    ctx: *const core::ffi::c_void,
    out: &mut phy::LinkPhy,
) {
    let Some(home) = Channel::decode(home_spec) else {
        *out = phy::LinkPhy::default();
        return;
    };
    if resp_ies.is_null() || resp_len > 4096 {
        *out = phy::LinkPhy::legacy(home);
        return;
    }
    let width = match max_width {
        160 => Width::Mhz160,
        80 => Width::Mhz80,
        40 => Width::Mhz40,
        _ => Width::Mhz20,
    };
    let limits = phy::Association {
        device: local,
        width,
        streams: max_streams.min(2),
        vht: allow_vht,
        he: allow_he,
    };
    let mut response = phy::PeerOffer::default();
    phy::PeerOffer::parse_into(
        home,
        unsafe { from_raw_parts(resp_ies, resp_len) },
        true,
        &mut response,
    );
    phy::negotiate_into(home, beacon, &response, limits, |ch| {
        permits(ctx, ch.encode())
    }, out);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_parse_direct_caps(
    ht_ie: *const u8,
    ht_len: usize,
    vht_ie: *const u8,
    vht_len: usize,
    out: &mut phy::DirectPeerCaps,
) -> bool {
    let ht = if !ht_ie.is_null() && ht_len <= 64 {
        unsafe { from_raw_parts(ht_ie, ht_len) }
    } else {
        &[]
    };
    let vht = if !vht_ie.is_null() && vht_len <= 64 {
        unsafe { from_raw_parts(vht_ie, vht_len) }
    } else {
        &[]
    };
    phy::DirectPeerCaps::parse_ies_into(ht, vht, out);
    out.ht_valid != 0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_negotiate_direct(
    target_spec: u32,
    peer: &phy::DirectPeerCaps,
    local: &phy::LocalPhy,
    max_streams: u8,
    allow_vht: bool,
    out: &mut phy::LinkPhy,
) {
    let Some(target) = Channel::decode(target_spec) else {
        *out = phy::LinkPhy::default();
        return;
    };
    phy::negotiate_direct_into(target, peer, local, max_streams, allow_vht, out);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_send(
    ap: &Profile,
    mac: &[u8; 6],
    p: *const u8,
    n: usize,
    key: bool,
    encrypt: bool,
    seq: u16,
    dst: *mut u8,
    cap: usize,
    tid: u8,
) -> usize {
    if cap > 4096 || n > 4096 || dst.is_null() || p.is_null() {
        return 0;
    }
    data::send(
        ap,
        mac,
        unsafe { from_raw_parts(p, n) },
        key,
        encrypt,
        seq,
        tid,
        unsafe { from_raw_parts_mut(dst, cap) },
    )
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_read(
    ap: &Profile,
    mac: &[u8; 6],
    p: *const u8,
    n: usize,
    sec: &Security,
    replay: &mut Replay,
    dst: *mut u8,
    cap: usize,
    preview: bool,
) -> Reply {
    if cap > 4096 || n > 4096 || dst.is_null() || p.is_null() {
        return Reply::default();
    }
    data::read(
        ap,
        mac,
        unsafe { from_raw_parts(p, n) },
        sec,
        replay,
        preview,
        unsafe { from_raw_parts_mut(dst, cap) },
    )
    .unwrap_or_default()
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_installed(replay: &mut Replay, group: bool, id: u8, floor: u64) -> u8 {
    replay.install(group, id, floor).is_some() as u8
}

#[path = "../protocols/wifi/mlme.rs"]
mod mlme;

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_next(state: &mut mlme::Mlme, now: u64, reply: &Reply, ready: bool) -> u8 {
    state.next(now, reply, ready) as u8
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_sent(state: &mut mlme::Mlme, now: u64) {
    state.sent(now)
}

#[path = "../protocols/wifi/traffic.rs"]
mod traffic;

/// # Safety
/// p is readable for n bytes throughout the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_traffic(p: *const u8, n: usize) -> traffic::Kind {
    if p.is_null() || n > 1518 {
        return traffic::Kind::Other;
    }
    traffic::classify(unsafe { from_raw_parts(p, n) })
}

const _: () = assert!(core::mem::size_of::<traffic::LeaseTracker>() == 11);

/// # Safety
/// p provides n readable bytes disjoint from the current connection's exclusive record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_lease(
    lease: &mut traffic::LeaseTracker,
    p: *const u8,
    n: usize,
    outbound: bool,
) -> u8 {
    if p.is_null() || n > 1518 {
        return 0;
    }
    lease
        .observe(unsafe { from_raw_parts(p, n) }, outbound)
        .unwrap_or(false) as u8
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_start_rx(w: &mut reorder::Window, head: u16, width: u8) -> bool {
    w.start(head, width)
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_arrive(
    w: &mut reorder::Window,
    seq: u16,
    now: u64,
    out: &mut reorder::Batch,
) -> u8 {
    w.arrive(seq, now, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_advance_rx(
    w: &mut reorder::Window,
    seq: u16,
    out: &mut reorder::Batch,
) -> bool {
    w.bar(seq, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_wifi_expire_rx(
    w: &mut reorder::Window,
    now: u64,
    us: u32,
    out: &mut reorder::Batch,
) {
    w.expire(now, us, out)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_read_ba(
    ap: &Profile,
    mac: &[u8; 6],
    p: *const u8,
    n: usize,
    out: &mut block_ack::Management,
) -> bool {
    if p.is_null() || !(30..=4096).contains(&n) {
        return false;
    }
    if let Some(m) = block_ack::read(ap, mac, unsafe { from_raw_parts(p, n) }) {
        *out = m;
        return true;
    }
    false
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_read_ba_peer(
    local: &[u8; 6],
    remote: &[u8; 6],
    bssid: &[u8; 6],
    p: *const u8,
    n: usize,
    out: &mut block_ack::Management,
) -> bool {
    if p.is_null() || !(30..=4096).contains(&n) {
        return false;
    }
    if let Some(m) =
        block_ack::read_addresses(local, remote, bssid, true, unsafe { from_raw_parts(p, n) })
    {
        *out = m;
        return true;
    }
    false
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_write_ba_peer(
    local: &[u8; 6],
    remote: &[u8; 6],
    bssid: &[u8; 6],
    m: &block_ack::Management,
    seq: u16,
    dst: *mut u8,
    n: usize,
) -> usize {
    if dst.is_null() || n > 4096 {
        return 0;
    }
    block_ack::write_addresses(local, remote, bssid, m, seq, unsafe {
        from_raw_parts_mut(dst, n)
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_wifi_write_ba(
    ap: &Profile,
    mac: &[u8; 6],
    m: &block_ack::Management,
    seq: u16,
    dst: *mut u8,
    n: usize,
) -> usize {
    if dst.is_null() || n > 4096 {
        return 0;
    }
    block_ack::write(ap, mac, m, seq, unsafe { from_raw_parts_mut(dst, n) }).unwrap_or(0)
}
