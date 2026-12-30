//! Parse MT7922/Connac2 firmware and plan all commands before submission. The caller verifies complete
//! image hashes against the manifest. Borrow immutable chunks only.
#![no_std]
#![forbid(unsafe_code)]

const MAX_REGIONS: usize = 16;
const PAGE: usize = 4096;
const RESPONSE: u32 = 1 << 31;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Layout,
    Mode,
    Address,
    Semaphore,
    Command,
    Lost,
    Release,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Image {
    Patch,
    Ram,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Operation<'a> {
    Acquire,
    Begin {
        address: u32,
        length: u32,
        mode: u32,
    },
    Scatter {
        image: Image,
        offset: usize,
        bytes: &'a [u8],
    },
    Finish,
    Release,
    Start {
        entry: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Granted,
    AlreadyPatched,
    Released,
    Accepted,
    Rejected,
    Unreachable,
}

#[derive(Clone, Copy, Default)]
struct Region {
    offset: u32,
    len: u32,
    address: u32,
    mode: u32,
}

pub struct Plan<'a> {
    patch: &'a [u8],
    ram: &'a [u8],
    regions: [Region; MAX_REGIONS],
    patch_count: usize,
    count: usize,
    entry: u32,
    skipped: usize,
}

fn field(bytes: &[u8], start: usize) -> Result<[u8; 4], Error> {
    bytes
        .get(start..)
        .and_then(|s| s.first_chunk())
        .copied()
        .ok_or(Error::Size)
}

fn le(bytes: &[u8], start: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(field(bytes, start)?))
}

fn be(bytes: &[u8], start: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(field(bytes, start)?))
}

fn patch_mode(info: u32) -> Result<u32, Error> {
    let flags = match info >> 24 {
        0 => 0,
        1 => 9 | ((info & 3) << 1),
        2 => 9 | 64,
        _ if info == u32::MAX => 0,
        _ => return Err(Error::Mode),
    };
    Ok(RESPONSE | flags)
}

impl<'a> Plan<'a> {
    pub fn parse(patch: &'a [u8], ram: &'a [u8]) -> Result<Self, Error> {
        let n = be(patch, 44)? as usize;
        if patch.len() > u32::MAX as usize
            || ram.len() > u32::MAX as usize
            || !(1..MAX_REGIONS).contains(&n)
            || ram.len() < 36
        {
            return Err(Error::Size);
        }
        let trailer = &ram[ram.len() - 36..];
        let nr = usize::from(trailer[2]);
        if nr == 0
            || nr + n > MAX_REGIONS
            || trailer[0] != 0x10
            || trailer[3] != 2
            || be(patch, 20)? != 0x8a108a10
        {
            return Err(Error::Layout);
        }
        let mut plan = Self {
            patch,
            ram,
            regions: [Region::default(); MAX_REGIONS],
            patch_count: n,
            count: 0,
            entry: 0,
            skipped: 0,
        };
        let mut end = 96 + 64 * n;
        let table = patch.get(96..end).ok_or(Error::Size)?;
        for section in table.as_chunks::<64>().0 {
            if be(section, 0)? & 0xffff != 2 {
                return Err(Error::Layout);
            }
            let offset = be(section, 4)?;
            let stored = be(section, 8)?;
            let address = be(section, 12)?;
            let len = be(section, 16)?;
            let mode = patch_mode(be(section, 20)?)?;
            if (offset as usize) < end || stored < len {
                return Err(Error::Layout);
            }
            end = offset.checked_add(stored).ok_or(Error::Size)? as usize;
            if end > patch.len() {
                return Err(Error::Size);
            }
            plan.push(Region {
                offset,
                address,
                len,
                mode,
            })?;
        }
        if end != patch.len() {
            return Err(Error::Layout);
        }
        let payload = ram.len().checked_sub(36 + 40 * nr).ok_or(Error::Size)?;
        let mut cursor = 0u32;
        for section in ram[payload..ram.len() - 36].as_chunks::<40>().0 {
            let feature = u32::from(section[24]);
            if feature & !0x77 != 0 || section[..12].iter().any(|&b| b != 0) {
                return Err(Error::Mode);
            }
            let offset = cursor;
            let address = le(section, 16)?;
            let len = le(section, 20)?;
            cursor = cursor.checked_add(len).ok_or(Error::Size)?;
            if len == 0 || cursor as usize > payload {
                return Err(Error::Size);
            }
            if feature & 0x40 != 0 {
                if feature & 0x20 != 0 {
                    return Err(Error::Layout);
                }
                plan.skipped += len as usize;
                continue;
            }
            if feature & 0x20 != 0 {
                if plan.entry != 0 {
                    return Err(Error::Layout);
                }
                plan.entry = address;
            }
            let mode = RESPONSE
                | (feature & 6)
                | if feature & 1 != 0 { 9 } else { 0 }
                | if feature & 16 != 0 { 64 } else { 0 };
            plan.push(Region {
                offset,
                len,
                address,
                mode,
            })?;
        }
        // Pinned format only. Omit the 144-byte suffix, region table and trailer from transfer.
        if plan.entry == 0 || payload - cursor as usize != 144 {
            return Err(Error::Layout);
        }
        Ok(plan)
    }

    fn push(&mut self, r: Region) -> Result<(), Error> {
        if r.address == 0 || r.len == 0 || r.address.checked_add(r.len - 1).is_none() {
            return Err(Error::Address);
        }
        // Separate patch and RAM downloads may reuse addresses. Reject overlaps within one image.
        let start = if self.count < self.patch_count {
            0
        } else {
            self.patch_count
        };
        for prev in &self.regions[start..self.count] {
            if u64::from(prev.address) < u64::from(r.address) + u64::from(r.len)
                && u64::from(r.address) < u64::from(prev.address) + u64::from(prev.len)
            {
                return Err(Error::Address);
            }
        }
        self.regions[self.count] = r;
        self.count += 1;
        Ok(())
    }

    pub fn skipped(&self) -> usize {
        self.skipped
    }

    fn send(
        &self,
        image: Image,
        submit: &mut impl FnMut(Operation<'a>) -> Reply,
    ) -> Result<(), Error> {
        let (data, regions) = match image {
            Image::Patch => (self.patch, &self.regions[..self.patch_count]),
            Image::Ram => (self.ram, &self.regions[self.patch_count..self.count]),
        };
        for r in regions {
            accepted(submit(Operation::Begin {
                address: r.address,
                length: r.len,
                mode: r.mode,
            }))?;
            let start = r.offset as usize;
            let payload = data.get(start..start + r.len as usize).ok_or(Error::Size)?;
            for (i, bytes) in payload.chunks(PAGE).enumerate() {
                accepted(submit(Operation::Scatter {
                    image,
                    offset: start + i * PAGE,
                    bytes,
                }))?;
            }
        }
        Ok(())
    }

    /// Check command acknowledgment, chunk receipt and MCU readiness independently. On Unreachable stop
    /// submission and defer to device reset.
    pub fn execute(&self, mut submit: impl FnMut(Operation<'a>) -> Reply) -> Result<(), Error> {
        match submit(Operation::Acquire) {
            Reply::AlreadyPatched => {}
            Reply::Granted => {
                let result = self
                    .send(Image::Patch, &mut submit)
                    .and_then(|_| accepted(submit(Operation::Finish)));
                if result == Err(Error::Lost) {
                    return result;
                }
                match submit(Operation::Release) {
                    Reply::Released => result?,
                    Reply::Unreachable => return Err(Error::Lost),
                    _ => return Err(Error::Release),
                }
            }
            Reply::Unreachable => return Err(Error::Lost),
            _ => return Err(Error::Semaphore),
        }
        self.send(Image::Ram, &mut submit)?;
        accepted(submit(Operation::Start { entry: self.entry }))
    }
}

fn accepted(reply: Reply) -> Result<(), Error> {
    match reply {
        Reply::Accepted => Ok(()),
        Reply::Unreachable => Err(Error::Lost),
        _ => Err(Error::Command),
    }
}
