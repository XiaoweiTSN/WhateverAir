//! Tahoe 25G332 scan request values. Retain no caller pointers and expose no system objects to the core.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#[path = "../request.rs"]
mod request;
use whateverair_core::Error;

#[repr(C)]
pub struct Plan {
    caller: u32,
    channels: [u8; 197],
    bssid: [u8; 6],
    targets: [[u8; 33]; 11],
    count: u8,
    wildcard: u8,
    method: u8,
    specified: u8,
    away_ms: u32,
    active_ms: u32,
    passive_ms: u32,
    rest_ms: u32,
    empty: u8,
    deadline_us: u64,
}
const _: () = assert!(core::mem::size_of::<Plan>() == 608
    && core::mem::offset_of!(Plan, count) == 570
    && core::mem::offset_of!(Plan, method) == 572
    && core::mem::offset_of!(Plan, away_ms) == 576
    && core::mem::offset_of!(Plan, empty) == 592
    && core::mem::offset_of!(Plan, deadline_us) == 600);

// Raw modes and flags serve frontend validation, identity selection and counting only.
#[repr(C)]
pub struct Attributes {
    flags: u16,
    mode: u8,
    private_scan: u8,
}
const _: () = assert!(core::mem::size_of::<Attributes>() == 4
    && core::mem::offset_of!(Attributes, mode) == 2);

impl request::Consumer for &mut Plan {
    fn target(&mut self, name: &[u8]) -> Result<(), Error> {
        if name.is_empty() {
            self.wildcard = 1;
            return Ok(());
        }
        for target in self.targets.iter().take(usize::from(self.count)) {
            if usize::from(target[0]) == name.len() && target[1..].get(..name.len()) == Some(name) {
                return Ok(());
            }
        }
        let slot = self
            .targets
            .get_mut(usize::from(self.count))
            .ok_or(Error::Invalid)?;
        slot[0] = name.len() as u8;
        slot[1..]
            .get_mut(..name.len())
            .ok_or(Error::Invalid)?
            .copy_from_slice(name);
        self.count += 1;
        Ok(())
    }
    fn channel(&mut self, primary: u8, active: bool) -> Result<(), Error> {
        let slot = self
            .channels
            .get_mut(usize::from(primary))
            .ok_or(Error::Invalid)?;
        *slot = if active && *slot != 1 { 2 } else { 1 };
        Ok(())
    }
}

/// # Safety
/// raw references a complete WCL request. Both outputs are exclusive and aligned. All three buffers are
/// disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_scan_plan(
    raw: *const u8, len: usize, out: *mut Plan, attrs: *mut Attributes,
) -> u8 {
    if raw.is_null() || out.is_null() || !out.is_aligned() || len != request::INPUT
        || attrs.is_null() || !attrs.is_aligned() {
        return 0;
    }
    unsafe {
        out.write_bytes(0, 1);
        attrs.write_bytes(0, 1);
    }
    // Length checked on entry. Keep fixed arrays to avoid kernel-incompatible slice bounds panic
    // dependencies.
    let buf = unsafe { &*raw.cast::<[u8; request::INPUT]>() };
    let result = request::parse(buf, |h| {
        let p = unsafe { &mut *out };
        // Matches ScanMethod. In 25G332, 2 only listens. Modes 1/3/4 still require per-channel checks.
        p.method = match h.mode {
            2 => 1,
            1 | 3 | 4 => 2,
            _ => return Err(Error::Invalid),
        };
        let native = unsafe { &mut *attrs };
        native.mode = h.mode as u8;
        p.specified = u8::from(h.explicit);
        p.caller = h.caller;
        p.bssid = h.bssid.unwrap_or([0; 6]);
        native.private_scan = buf[4];
        p.away_ms = request::word(buf, 8)?;
        native.flags = u16::from_le_bytes([buf[0x44], buf[0x45]]);
        p.active_ms = request::word(buf, 0x48)?;
        p.passive_ms = request::word(buf, 0x4c)?;
        p.rest_ms = request::word(buf, 0x50)?;
        if p.rest_ms > u32::MAX / 1000 {
            return Err(Error::Invalid);
        }
        Ok(p)
    });
    u8::from(result.is_ok())
}
