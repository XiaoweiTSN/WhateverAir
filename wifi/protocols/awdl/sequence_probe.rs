//! Read-only projection for probe builds and protocol tests. Preserve inspect admission rules.
#![forbid(unsafe_code)]

#[repr(C)]
#[derive(Default)]
pub struct Sequence {
    pub state: u8, // 0 absent, 1 outer OpClass, 2 malformed, 3 unsupported, 4 inner sync sequence, 5 other outer encoding.
    pub count: u8,
    pub encoding: u8,
    pub repeat: u8,
    pub step: u8,
    pub pad: u8,
    pub fill: [u8; 2],
    pub channel: [u8; 32],
    pub class: [u8; 32],
}

pub fn observe(mut bytes: &[u8], s: &mut Sequence) {
    *s = Sequence::default();
    let mut found = None;
    let mut inner = None;
    while !bytes.is_empty() {
        let Some((&[id, lo, hi], tail)) = bytes.split_first_chunk::<3>() else {
            s.state = 2;
            return;
        };
        let Some((value, rest)) = tail.split_at_checked(usize::from(u16::from_le_bytes([lo, hi])))
        else {
            s.state = 2;
            return;
        };
        if id == 18 && found.replace(value).is_some() {
            s.state = 2;
            return;
        }
        if id == 4 && inner.replace(value).is_some() {
            s.state = 2;
            return;
        }
        bytes = rest;
    }
    // The inner table describes sync fields only. It cannot repair malformed outer tables.
    let Some(seq) = found.or_else(|| inner.and_then(|v| v.get(33..))) else {
        return;
    };
    s.state = 2;
    let Some((header, slots)) = seq.split_first_chunk::<6>() else {
        return;
    };
    s.encoding = header[1];
    s.repeat = header[2];
    s.fill = [header[4], header[5]];
    if header[0] >= 32 || header[3] == 255 {
        return;
    }
    s.count = header[0] + 1;
    s.step = header[3] + 1;
    if !matches!(s.encoding, 0 | 1 | 3) || s.repeat != 0 || s.fill != [255; 2] {
        s.state = 3;
        return;
    }
    // Follow owl channel.h and channel.c. Encoding determines word size and channel byte position.
    let stride = if s.encoding == 0 { 1 } else { 2 };
    let Some((body, pad)) = slots.split_at_checked(usize::from(s.count) * stride) else {
        return;
    };
    if pad.len() > 3 || pad.iter().any(|&b| b != 0) {
        return;
    }
    s.pad = pad.len() as u8;
    for ((slot, channel), class) in body
        .chunks_exact(stride)
        .zip(&mut s.channel)
        .zip(&mut s.class)
    {
        let raw = match slot {
            [ch] => *ch,
            [flags, ch] if s.encoding == 1 => {
                *class = *flags;
                *ch
            }
            [ch, op] => {
                *class = *op;
                *ch
            }
            _ => return,
        };
        *channel = match raw {
            0 | 255 => 0,
            ch => ch,
        };
    }
    s.state = if found.is_none() {
        4
    } else if s.encoding == 3 {
        1
    } else {
        5
    };
}
