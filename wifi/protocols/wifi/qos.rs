//! WMM information and parameter elements only. AP U-APSD support does not imply client enablement.
#![forbid(unsafe_code)]

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Edca {
    cw_min: u16,
    cw_max: u16,
    txop: u16,
    aifs: u8,
    acm: u8,
}

#[repr(C)]
#[derive(Default)]
pub struct Wmm {
    ac: [Edca; 4],
    count: u8,
    active: u8,
}

#[inline]
fn parameters(body: &[u8], mut out: Option<&mut Wmm>) -> Option<()> {
    let [0, 80, 242, 2, 1, 1, info, _, rest @ ..] = body else {
        return None;
    };
    if rest.len() != 16 {
        return None;
    }
    let mut seen = 0u8;
    for &[flags, cw, lo, hi] in rest.as_chunks::<4>().0 {
        let index = usize::from((flags >> 5) & 3);
        let min = cw & 15;
        let max = cw >> 4;
        if seen & (1 << index) != 0 || min == 0 || min > max {
            return None;
        }
        seen |= 1 << index;
        let Some(table) = &mut out else { continue };
        *table.ac.get_mut(index)? = Edca {
            cw_min: (1u16 << min) - 1,
            cw_max: (1u16 << max) - 1,
            txop: u16::from_le_bytes([lo, hi]),
            aifs: (flags & 15).max(2),
            acm: (flags >> 4) & 1,
        };
    }
    if let Some(table) = out {
        table.count = info & 15;
        table.active = 1;
    }
    Some(())
}

/// Discard duplicate, contradictory or truncated parameters. Preserve legacy association without negotiated
/// WMM.
#[inline]
pub fn decode(mut bytes: &[u8], out: Option<&mut Wmm>) -> Option<u8> {
    let mut kind = 0;
    // Validate all boundaries and duplicates before decoding. Borrow bytes while iterating without copying
    // the parameter table.
    let mut selected = &[][..];
    while !bytes.is_empty() {
        let (&[id, n], data) = bytes.split_first_chunk::<2>()?;
        let (body, tail) = data.split_at_checked(usize::from(n))?;
        bytes = tail;
        if id != 221 || !body.starts_with(&[0, 80, 242, 2]) {
            continue;
        }
        match body {
            [_, _, _, _, 0, 1, _] if kind == 0 => kind = 1,
            [_, _, _, _, 1, ..] if kind == 0 => {
                selected = body;
                kind = 2;
            }
            [_, _, _, _, 2, ..] => {} // TSPEC is distinct from the parameter element.
            _ => return None,
        }
    }
    if kind == 2 {
        parameters(selected, out)?;
    }
    Some(kind)
}
