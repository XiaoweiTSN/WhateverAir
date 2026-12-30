//! MT7922 raw RXD. Borrow the 802.11 frame after validating headers, groups and total length.
#![forbid(unsafe_code)]
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Rx {
    pub pn: u64,
    pub wcid: u16,
    pub start: u16,
    pub size: u16,
    pub channel: u8,
    pub signal: i8,
    pub cipher: u8,
    pub key: u8,
    pub has_pn: u8,
    pub split: u8,
    pub raw_group: u8,
    pub band: u8,
    pub aggregation: u8,
    // Bits 0..1 mode (1 HT, 2 VHT, 3 HE), 2..3 width (0/1/2/3 for 20/40/80/160 MHz), 4..5 stream count.
    pub phy: u8,
}

// Only RXD2 HDR_TRANS (bit 13) indicates Ethernet delivery. Real hardware can set HDR_TRANS_ERROR (bit 25)
// alone on raw 802.11. Follow mt7921_mac_fill_rx and read the original header without skipping bytes.
// Accept only single plaintext no-DS MSDUs here.
fn raw_direct_data(body: &[u8]) -> bool {
    let Some(h) = body.first_chunk::<24>() else {
        return false;
    };
    if h[1] & 0xc7 != 0 || h[22] & 15 != 0 {
        return false;
    }
    match h[0] {
        0x08 => body.len() > 24,
        0x88 => body.len() > 26 && body[24] & 0x80 == 0,
        _ => false,
    }
}

pub fn parse(data: &[u8]) -> Option<Rx> {
    let h = data.first_chunk::<24>()?;
    let total = usize::from(u16::from_le_bytes([h[0], h[1]]));
    let frame = data.get(..total)?;
    if data.len() - total > 3
        || !(matches!(h[3] >> 3, 2 | 8) || (h[3] >> 3 == 7 && h[2] & 15 == 1))
        || h[7] & 0x1e != 0
        || h[9] & 0x20 != 0
        || h[10] & 0x80 != 0
        || h[11] & 0x09 != 0 // Oversized or fragmented. Check bit 25 separately after locating the header.
        || h[5] & 0xa0 == 0x80
    {
        return None;
    }
    // mt792x_get_status_freq_info switches CH_FREQ to 6 GHz encoding above 180. Report primary and band
    // only, without inferring bandwidth.
    let (band, channel) = match h[13] {
        n @ 1..=14 => (2, n),
        n @ 15..=180 => (5, n),
        n @ 181..=239 => (6, (n - 181) * 4 + 1),
        _ => return None,
    };
    let sec_mode = h[6] & 31;
    let miss = h[6] & 0x80 != 0 || h[7] & 1 != 0;
    // Per Linux mt7921_mac_fill_rx, hardware decryption requires nonzero SEC_MODE and clear CM/CLM. Plain
    // management, control or handshake retries from PTK peers may carry SEC_MODE and CM.
    let decrypted = sec_mode != 0 && !miss;
    let mut out = Rx {
        channel,
        band,
        wcid: u16::from_le_bytes([h[4], h[5] & 3]),
        cipher: if decrypted { sec_mode } else { 0 },
        key: if decrypted { (h[6] >> 5) & 3 } else { 0 },
        split: h[16] & 3,
        ..Rx::default()
    };
    let mut offset = 24 + 16 * usize::from(h[5] & 0x40 != 0);
    if h[5] & 8 != 0 {
        let pn = frame.get(offset..)?.first_chunk::<16>()?;
        // Hardware often supplies Group 1 for plaintext management and control. Interpret PN only after
        // confirmed hardware decryption.
        if decrypted {
            out.pn = u64::from_le_bytes([pn[0], pn[1], pn[2], pn[3], pn[4], pn[5], 0, 0]);
            out.has_pn = 1;
        }
        offset += 16;
    }
    if h[5] & 16 != 0 {
        // mt7921 uses NON_AMPDU only with Group 2. Zero indicates missing evidence.
        out.aggregation = if h[11] & 0x40 != 0 { 1 } else { 2 };
        offset += 8;
    }
    if h[5] & 32 != 0 {
        let rxv = frame.get(offset..)?.first_chunk::<8>()?;
        let tx_mode = rxv[3] & 15;
        let bw = (rxv[1] >> 4) & 7;
        let rate = rxv[0] & 0x7f;
        let nsts = ((u16::from_le_bytes([rxv[0], rxv[1]]) >> 7) & 7) as u8 + 1;
        let stbc = (rxv[2] >> 6) & 3;
        let nss = if stbc != 0 && nsts > 1 { nsts >> 1 } else { nsts };
        out.phy = match tx_mode {
            2 | 3 if rate <= 31 && bw <= 1 => {
                let streams = ((rate / 8) + 1).min(3);
                1 | (bw << 2) | (streams << 4)
            }
            4 if rate <= 11 && bw <= 3 => 2 | (bw << 2) | (nss.min(3) << 4),
            8..=11 if bw <= 3 && (rate & 0x0f) <= 11 => {
                // RXV encodes HE ER-SU 106-tone RU as bw=1 with bit 5 set, below 20 MHz.
                let bw_out = if tx_mode == 9 && bw == 1 && (rate & 0x20) != 0 {
                    0
                } else {
                    bw
                };
                3 | (bw_out << 2) | (nss.min(3) << 4)
            }
            _ => 0,
        };
        offset += 8;
        let pair = if h[5] & 128 != 0 {
            let ext = frame.get(offset..)?.first_chunk::<72>()?;
            offset += 72;
            [ext[24], ext[25]]
        } else {
            [rxv[4], rxv[5]]
        };
        for raw in pair {
            if (1..220).contains(&raw) {
                let sig = (raw / 2) as i8 - 110;
                if out.signal == 0 || sig > out.signal {
                    out.signal = sig;
                }
            }
        }
    }
    offset += 2 * usize::from(h[9] >> 6);
    let body = frame.get(offset..)?;
    if h[11] & 2 != 0 && (decrypted || out.split != 0 || !raw_direct_data(body)) {
        return None;
    }
    // Single-TID BAR is a 20-byte control frame. Common code verifies addresses, type and session. Plain
    // BAR from an AP with PTK may carry SEC_MODE and CM/CLM. decrypted remains false.
    if body.len() == 20
        && body[0] == 0x84
        && body[1] & 0x40 == 0
        && !decrypted
        && out.split == 0
    {
        out.start = offset as u16;
        out.size = 20;
        return Some(out);
    }
    let mac = body.first_chunk::<24>()?;
    if !decrypted && mac[1] & 0x40 != 0 {
        // Route undecrypted protected frames only to group authentication without RXD key ID or PN.
        // Protected=0 stays plaintext even with WTBL SEC_MODE and CM/CLM.
        if !matches!(sec_mode, 0 | 4)
            || out.split != 0
            || !matches!(mac[0], 8 | 0x88)
            || mac[1] & 0x47 != 0x42
            || mac[4] & 1 == 0
            || mac[22] & 15 != 0
            || body.len() < 48
        {
            return None;
        }
        out.cipher = sec_mode;
        out.raw_group = 1;
    }
    out.start = offset as u16;
    out.size = body.len() as u16;
    Some(out)
}
