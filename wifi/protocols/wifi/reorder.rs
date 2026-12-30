//! Track one RX BA session's sequences and one-based buffer slots. Return slots before reuse and consume
//! all results before another event. Keep frame pointers and keys elsewhere.
#![forbid(unsafe_code)]

#[repr(C)]
pub struct Window {
    arrived: [u64; 64],
    used: u64,
    tags: [u8; 64],
    head: u16,
    width: u8,
    pad: [u8; 5],
}

impl Default for Window {
    fn default() -> Self {
        Self {
            arrived: [0; 64],
            used: 0,
            tags: [0; 64],
            head: 0,
            width: 0,
            pad: [0; 5],
        }
    }
}

#[repr(C)]
pub struct Batch {
    pub ids: [u8; 64],
    pub count: u8,
}

impl Default for Batch {
    fn default() -> Self {
        Self {
            ids: [0; 64],
            count: 0,
        }
    }
}

impl Window {
    pub fn start(&mut self, head: u16, width: u8) -> bool {
        if head > 4095 || !(1..=64).contains(&width) {
            return false;
        }
        self.head = head;
        self.width = width;
        self.used = 0;
        self.tags.fill(0);
        true
    }

    fn distance(&self, seq: u16) -> Option<u16> {
        let diff = seq.wrapping_sub(self.head) & 4095;
        // At exactly half the range, order is ambiguous. Keep the old window.
        (self.width != 0 && seq <= 4095 && diff < 2048).then_some(diff)
    }

    fn pop(&mut self, out: &mut Batch) {
        let tag = &mut self.tags[usize::from(self.head) & 63];
        if *tag != 0 {
            out.ids[usize::from(out.count) & 63] = *tag;
            out.count = out.count.wrapping_add(1);
            self.used &= !1u64.wrapping_shl(u32::from(*tag - 1));
            *tag = 0;
        }
        self.head = self.head.wrapping_add(1) & 4095;
    }

    fn step(&mut self, count: u16, out: &mut Batch) {
        // At most one window holds data regardless of sequence jump. Skip empty ranges after gaps.
        let end = self.head.wrapping_add(count) & 4095;
        for _ in 0..count.min(64) {
            self.pop(out);
        }
        self.head = end;
    }

    fn contiguous(&mut self, out: &mut Batch) {
        while self.tags[usize::from(self.head) & 63] != 0 {
            self.pop(out);
        }
    }

    pub fn arrive(&mut self, seq: u16, now: u64, out: &mut Batch) -> u8 {
        out.count = 0;
        let Some(diff) = self.distance(seq) else {
            return 0;
        };
        let width = u16::from(self.width);
        let index = usize::from(seq) & 63;
        if diff < width && self.tags[index] != 0 {
            return 0;
        }
        // A hole guarantees a free slot. Claim it before releasing old frames so large jumps cannot
        // overwrite pending delivery.
        let next = (!self.used).trailing_zeros();
        if next >= u32::from(self.width) {
            return 0;
        }
        if diff >= width {
            self.step(diff + 1 - width, out);
        }
        let id = next as u8 + 1;
        self.tags[index] = id;
        self.arrived[index] = now;
        self.used |= 1u64 << next;
        self.contiguous(out);
        id
    }

    pub fn bar(&mut self, seq: u16, out: &mut Batch) -> bool {
        out.count = 0;
        let Some(diff) = self.distance(seq) else {
            return false;
        };
        self.step(diff, out);
        self.contiguous(out);
        true
    }

    pub fn expire(&mut self, now: u64, delay: u32, out: &mut Batch) {
        out.count = 0;
        if self.used == 0 || delay == 0 {
            return;
        }
        let mut count = 0;
        for i in 0..u16::from(self.width) {
            let slot = usize::from(self.head.wrapping_add(i)) & 63;
            if self.tags[slot] != 0 && now.saturating_sub(self.arrived[slot]) >= u64::from(delay) {
                count = i + 1;
            }
        }
        self.step(count, out);
        self.contiguous(out);
    }
}
