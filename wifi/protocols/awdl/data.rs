//! Direct IPv6 without FCS. Layout follows archived AWDLDataPayload.hpp and Tahoe formatOutputPacket. Byte
//! conversion confers no peer, channel or TX rights.
#![forbid(unsafe_code)]

const LLC: [u8; 10] = [0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4];

#[inline]
fn station(a: &[u8]) -> bool {
    a.first().is_some_and(|b| b & 1 == 0) && a != [0; 6]
}

#[inline]
fn local(a: &[u8]) -> bool {
    matches!(a, [0xfe, byte, ..] if byte & 0xc0 == 0x80)
}

#[inline]
fn direct(ip: &[u8; 40], n: usize, dest: &[u8]) -> bool {
    if ip[0] >> 4 != 6 || u16::from_be_bytes([ip[4], ip[5]]) as usize != n || !local(&ip[8..24]) {
        return false;
    }
    if ip[24] == 0xff {
        (1..=2).contains(&(ip[25] & 15)) && dest == [0x33, 0x33, ip[36], ip[37], ip[38], ip[39]]
    } else {
        local(&ip[24..]) && station(dest)
    }
}

// Skywalk may supply partial checksums. Compute from the final pseudo-header and payload. Preserve ECN and
// application data.
#[inline]
fn checksum(ip: &[u8; 40], body: &[u8]) -> Option<(usize, u16)> {
    let offset = match ip[6] {
        6 if body.len() >= 20
            && (20..=body.len()).contains(&((*body.get(12)? >> 4) as usize * 4)) =>
        {
            16
        }
        17 if body.len() >= 8
            && u16::from_be_bytes([*body.get(4)?, *body.get(5)?]) as usize == body.len() =>
        {
            6
        }
        58 if body.len() >= 4 => 2,
        _ => return None,
    };
    let mut sum = body.len() as u32 + u32::from(ip[6]);
    for v in ip[8..].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([v[0], v[1]]));
    }
    for (i, v) in body.chunks(2).enumerate() {
        if i * 2 != offset {
            sum += u32::from(u16::from_be_bytes([v[0], v.get(1).copied().unwrap_or(0)]));
        }
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    let c = !(sum as u16);
    Some((offset, if ip[6] == 17 && c == 0 { 0xffff } else { c }))
}

/// Tahoe role 6 MTU is 1484. Outer and 802.11 sequences wrap independently. Keep Ethernet headers separate.
/// Reserve 40 bytes for regular or 42 for QoS TID 0 before a full IPv6 packet. Modify in place only after
/// validation.
#[inline]
pub fn encapsulate_frame(
    local_mac: &[u8; 6],
    bssid: &[u8; 6],
    ethernet_header: &[u8],
    seq: u16,
    wifi_seq: u16,
    qos: bool,
    out: &mut [u8],
) -> Option<usize> {
    let e: &[u8; 14] = ethernet_header.try_into().ok()?;
    if qos && e[0] & 1 != 0 {
        return None;
    }
    let header_len = if qos { 42 } else { 40 };
    let (h, packet) = out.split_at_mut_checked(header_len)?;
    let (ip, body) = packet.split_first_chunk::<40>()?;
    if packet.len() > 1484
        || !station(local_mac)
        || !station(bssid)
        || e[6..12] != *local_mac
        || e[..6] == *local_mac
        || e[12..] != [0x86, 0xdd]
        || !direct(ip, body.len(), &e[..6])
    {
        return None;
    }
    let (field, value) = checksum(ip, body)?;
    let target = packet.get_mut(40 + field..42 + field)?;
    h.fill(0);
    h[0] = if qos { 0x88 } else { 8 };
    h[4..16].copy_from_slice(&e[..12]);
    h[16..22].copy_from_slice(bssid);
    h[22..24].copy_from_slice(&(wifi_seq << 4).to_le_bytes());
    let llc = if qos { 26 } else { 24 };
    h[llc..llc + 10].copy_from_slice(&LLC);
    h[llc + 10..llc + 12].copy_from_slice(&seq.to_le_bytes());
    h[llc + 14..llc + 16].copy_from_slice(&e[12..]);
    target.copy_from_slice(&value.to_be_bytes());
    Some(out.len())
}

#[inline]
pub fn encapsulate(
    local_mac: &[u8; 6],
    bssid: &[u8; 6],
    ethernet_header: &[u8],
    seq: u16,
    wifi_seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    encapsulate_frame(local_mac, bssid, ethernet_header, seq, wifi_seq, false, out)
}

/// Accept regular data, single QoS MSDUs and observed extra length headers. Leave TCP and UDP verification
/// to the system even after wireless integrity checks.
#[inline]
pub fn decapsulate(
    local_mac: &[u8; 6],
    bssid: &[u8; 6],
    frame: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let (h, mut bytes) = frame.split_first_chunk::<24>()?;
    if !station(local_mac)
        || !station(bssid)
        || h[16..22] != *bssid
        || !station(&h[10..16])
        || h[10..16] == *local_mac
        || (h[4] & 1 == 0 && h[4..10] != *local_mac)
        || h[1] & 0xc7 != 0
        || h[22] & 15 != 0
    {
        return None;
    }
    match h[0] {
        8 => {}
        0x88 => {
            let (qos, tail) = bytes.split_first_chunk::<2>()?;
            if qos[0] & 0x80 != 0 {
                return None;
            }
            bytes = tail;
        }
        _ => return None,
    }
    if bytes.starts_with(&[0xaa, 0xaa, 3, 0, 0, 0]) {
        let (outer, tail) = bytes.split_first_chunk::<8>()?;
        if u16::from_be_bytes([outer[6], outer[7]]) as usize != tail.len() {
            return None;
        }
        bytes = tail;
    }
    let (llc, packet) = bytes.split_first_chunk::<16>()?;
    let (ip, body) = packet.split_first_chunk::<40>()?;
    if llc[..10] != LLC
        || llc[12..] != [0, 0, 0x86, 0xdd]
        || packet.len() > 1500
        || !direct(ip, body.len(), &h[4..10])
    {
        return None;
    }
    let (e, data) = out.split_first_chunk_mut::<14>()?;
    let data = data.get_mut(..packet.len())?;
    e[..12].copy_from_slice(&h[4..16]);
    e[12..].copy_from_slice(&llc[14..]);
    data.copy_from_slice(packet);
    Some(14 + packet.len())
}
