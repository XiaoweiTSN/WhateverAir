//! 25G332 SET 85 supplies element ID and payload. Insert their wire length byte between them. Prepare both
//! results before switching. Accepted tasks may retain previous versions.
#![forbid(unsafe_code)]

#[repr(C)]
pub struct Elements {
    used: u16,
    data: [u8; 1024],
}

#[repr(C)]
pub struct Pair {
    probe: Elements,
    association: Elements,
}

const _: () = assert!(core::mem::size_of::<Pair>() == 2052);

#[repr(u8)]
pub enum Reject {
    Invalid = 0,
    Unsupported = 2,
    Full = 3,
}
use Reject::*;

fn append(dst: &mut Elements, data: &[u8], limit: usize) -> Result<(), Reject> {
    let start = usize::from(dst.used);
    let end = start
        .checked_add(data.len())
        .filter(|&v| v <= limit)
        .ok_or(Full)?;
    let buf = dst.data.get_mut(start..end).ok_or(Full)?;
    for (d, s) in buf.iter_mut().zip(data) {
        *d = *s;
    }
    dst.used = end as u16;
    Ok(())
}

struct Edit<'a> {
    flags: u32,
    add: bool,
    signature: &'a [u8],
    body: &'a [u8],
}

impl Edit<'_> {
    fn replace(
        &self,
        flag: u32,
        src: &Elements,
        dst: &mut Elements,
        limit: usize,
    ) -> Result<(), Reject> {
        let mut old = src.data.get(..usize::from(src.used)).ok_or(Invalid)?;
        dst.used = 0;
        let selected = self.flags & flag != 0;
        while let [221, len, tail @ ..] = old {
            let (body, rest) = tail.split_at_checked(usize::from(*len)).ok_or(Invalid)?;
            if !selected || !body.starts_with(self.signature) {
                append(dst, &[221, *len], limit)?;
                append(dst, body, limit)?;
            }
            old = rest;
        }
        if !old.is_empty() {
            return Err(Invalid);
        }
        if selected && self.add {
            append(dst, &[221, self.body.len() as u8], limit)?;
            append(dst, self.body, limit)?;
        }
        Ok(())
    }
}

pub fn update(
    raw: &[u8; 2068],
    probe_limit: u16,
    old: &Pair,
    new: &mut Pair,
) -> Result<(), Reject> {
    let word = |i: usize| raw.get(i..)?.first_chunk().copied().map(u32::from_le_bytes);
    let flags = word(4).ok_or(Invalid)?;
    let add = word(8).ok_or(Invalid)?;
    let sig = word(12).ok_or(Invalid)? as usize;
    let size = word(16).ok_or(Invalid)? as usize;
    if !matches!(flags, 1 | 4 | 5) {
        return Err(Unsupported);
    }
    if add > 1 || !(1..=256).contains(&size) || !(1..=size).contains(&sig) {
        return Err(Invalid);
    }
    let Some((&id, body)) = raw.get(20..20 + size).and_then(|v| v.split_first()) else {
        return Err(Invalid);
    };
    // Common protocol code owns WPA, WMM and standard negotiation fields. WAPI has a dedicated path.
    if id != 221 || matches!(body, [0, 80, 242, 1 | 2, ..]) || (flags & 1 != 0 && probe_limit == 0)
    {
        return Err(Unsupported);
    }
    if add != 0 && body.len() < 3 {
        return Err(Invalid);
    }
    let edit = Edit {
        flags,
        add: add != 0,
        signature: body.get(..sig - 1).ok_or(Invalid)?,
        body,
    };
    edit.replace(1, &old.probe, &mut new.probe, usize::from(probe_limit))?;
    edit.replace(4, &old.association, &mut new.association, 1024)
}
