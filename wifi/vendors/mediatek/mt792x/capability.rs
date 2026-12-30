//! MT7922 GET_NIC_CAPAB reply after the 36-byte event header.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub count: u16,
    pub bands: u8,
    pub streams: u8,
    pub he: bool,
    pub has_address: bool,
    pub address: [u8; 6],
    pub coex_len: u16,
    pub coex_count: u16,
}

// Hardware capabilities grant no regulatory rights. Pass addresses only to the local interface and log
// field presence only.
#[inline(always)]
pub fn parse(data: &[u8]) -> Option<Capabilities> {
    let (hdr, mut rest) = data.split_first_chunk::<4>()?;
    let count = u16::from_le_bytes([hdr[0], hdr[1]]);
    if count == 0 || usize::from(count) > rest.len() / 8 {
        return None;
    }
    let mut out = Capabilities {
        count,
        ..Default::default()
    };
    let mut seen_6g = false;
    for _ in 0..count {
        let (header, body) = rest.split_first_chunk::<8>()?;
        let kind = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let (value, next) = body.split_at_checked(len)?;
        rest = next;
        match kind {
            // Observe NIC capability TLV 2 without interpreting its value as a coexistence toggle.
            2 => {
                if out.coex_count == 0 {
                    out.coex_len = len.min(u16::MAX.into()) as u16;
                }
                out.coex_count = out.coex_count.saturating_add(1);
            }
            7 => {
                if out.has_address || value.len() < 6 {
                    return None;
                }
                out.has_address = true;
                out.address.copy_from_slice(&value[..6]);
            }
            8 => {
                let phy = value.first_chunk::<12>()?;
                if out.streams != 0 || !(1..=8).contains(&phy[4]) || phy[10] & 3 == 0 {
                    return None;
                }
                out.streams = phy[4];
                out.bands |= phy[10] & 3;
                out.he = phy[11] != 0;
            }
            0x18 => {
                if seen_6g {
                    return None;
                }
                seen_6g = true;
                if *value.first()? != 0 {
                    out.bands |= 4;
                }
            }
            _ => {}
        }
    }
    if out.streams == 0 || rest.len() > 3 {
        return None;
    }
    Some(out)
}
