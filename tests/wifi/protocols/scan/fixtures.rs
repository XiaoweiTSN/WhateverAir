use tahoe_scan::INPUT;
use whateverair_core::scan::Channels;

pub const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub fn put(raw: &mut [u8], at: usize, n: u32) {
    raw[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
pub fn input(mode: u32, entries: &[(u32, u32)]) -> [u8; INPUT] {
    let mut raw = [0; INPUT];
    put(&mut raw, 0, 42);
    raw[0x14..0x1a].fill(0xff);
    put(&mut raw, 0x40, mode);
    put(&mut raw, 0x54, entries.len() as u32);
    for (i, &(ch, flags)) in entries.iter().enumerate() {
        let base = 0x58 + i * 12;
        put(&mut raw, base, 1);
        put(&mut raw, base + 4, ch);
        put(&mut raw, base + 8, flags);
    }
    raw
}
pub fn policy() -> Channels {
    let mut allowed = Channels::default();
    for ch in [6, 52, 149] {
        allowed.include(ch, ch != 52).unwrap();
    }
    allowed
}
pub fn frame(ch: u8) -> Vec<u8> {
    let mut f = vec![0u8; 36];
    f[0] = 0x80;
    f[4..10].fill(0xff);
    f[10..16].copy_from_slice(&AP);
    f[16..22].copy_from_slice(&AP);
    f[32] = 100;
    f[34] = 0x31;
    f.extend_from_slice(&[0, 2, b'A', 0xff, 3, 1, ch]);
    f
}
