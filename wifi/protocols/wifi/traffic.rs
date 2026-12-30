//! Control classification affects priority and counters only. Port numbers alone cannot grant a peer TX
//! rights.
#![forbid(unsafe_code)]

#[repr(u8)]
pub enum Kind {
    Other,
    Arp,
    Configure,
    Lease,
    Neighbor,
    Ip4,
    Ip6,
}

pub fn classify(frame: &[u8]) -> Kind {
    use Kind::*;
    let Some((head, payload)) = frame.split_first_chunk::<14>() else {
        return Other;
    };
    match [head[12], head[13]] {
        [8, 6] => Arp,
        [8, 0] => {
            let Some(h) = payload.first_chunk::<20>() else {
                return Other;
            };
            let off = 4 * usize::from(h[0] & 15);
            let length = usize::from(u16::from_be_bytes([h[2], h[3]]));
            if h[0] >> 4 != 4 || off < 20 || length < off || length > payload.len() {
                return Other;
            }
            if h[9] != 17 || h[6] & 0x3f != 0 || h[7] != 0 || length < off + 8 {
                return Ip4;
            }
            match payload.get(off..off + 4) {
                Some([0, 68, 0, 67]) => Configure,
                Some([0, 67, 0, 68]) => Lease,
                _ => Ip4,
            }
        }
        [134, 221] => {
            let Some(h) = payload.first_chunk::<40>() else {
                return Other;
            };
            let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
            if h[0] >> 4 != 6 || len + 40 > payload.len() {
                return Other;
            }
            if h[6] == 58 && len >= 8 && matches!(payload.get(40), Some(133..=136)) {
                Neighbor
            } else {
                Ip6
            }
        }
        _ => Other,
    }
}

// RFC 2131 sections 2 and 4.4 and RFC 2132 section 9.6. Validate current observations only. The system
// manages leases and retries. Keep transaction IDs and client addresses within this device task.
#[repr(C)]
#[derive(Default)]
pub struct LeaseTracker {
    xid: [u8; 4],
    client: [u8; 6],
    pending: u8,
}

fn message_type(mut options: &[u8]) -> Option<u8> {
    let mut found = None;
    loop {
        match *options.first()? {
            0 => options = options.get(1..)?,
            255 => return found,
            tag => {
                let size = usize::from(*options.get(1)?);
                let field = options.get(2..2 + size)?;
                if tag == 53 {
                    if size != 1 || found.is_some() {
                        return None;
                    }
                    found = field.first().copied();
                }
                options = options.get(2 + size..)?;
            }
        }
    }
}

fn dhcp_body(ip: &[u8], outbound: bool) -> Option<(&[u8; 240], &[u8])> {
    let h = ip.first_chunk::<20>()?;
    let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
    let udp = ip.get(4 * usize::from(h[0] & 15)..len)?;
    let (u, body) = udp.split_first_chunk::<8>()?;
    if usize::from(u16::from_be_bytes([u[4], u[5]])) != udp.len() {
        return None;
    }
    let (pkt, opts) = body.split_first_chunk::<240>()?;
    if pkt[0] != (if outbound { 1 } else { 2 })
        || pkt[1] != 1
        || pkt[2] != 6
        || pkt[236..] != [99, 130, 83, 99]
    {
        return None;
    }
    Some((pkt, opts))
}

impl LeaseTracker {
    pub fn observe(&mut self, frame: &[u8], outbound: bool) -> Option<bool> {
        if !matches!(
            (classify(frame), outbound),
            (Kind::Configure, true) | (Kind::Lease, false)
        ) {
            return None;
        }
        let (eth, ip) = frame.split_first_chunk::<14>()?;
        let (pkt, opts) = dhcp_body(ip, outbound)?;
        let kind = message_type(opts)?;
        if outbound {
            if eth[6..12] != pkt[28..34] {
                return None;
            }
            match kind {
                3 => {
                    self.xid.copy_from_slice(&pkt[4..8]);
                    self.client.copy_from_slice(&pkt[28..34]);
                    self.pending = 1;
                }
                1 | 4 | 7 => *self = Self::default(),
                _ => (),
            }
        } else if self.pending != 0
            && self.xid == pkt[4..8]
            && self.client == pkt[28..34]
            && (eth[0] & 1 != 0 || eth[..6] == self.client)
        {
            if kind == 5 && pkt[16..20] != [0; 4] {
                *self = Self::default();
                return Some(true);
            }
            if kind == 6 {
                *self = Self::default();
            }
        }
        Some(false)
    }
}
