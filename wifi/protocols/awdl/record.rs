//! Outer AWDL Service Response record. Higher layers interpret names and service data.
#![forbid(unsafe_code)]

/// Two independent 16-bit lengths exclude their own fields and two reserved bytes.
pub const MAX_LEN: usize = 6 + 2 * u16::MAX as usize;

#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub owner_len: u16,
    pub kind: u8,
    pub data_offset: u32,
    pub data_len: u16,
}

/// Read at most five bytes. The caller verifies full length including all fragments.
pub fn parse(len: usize, byte: impl Fn(usize) -> Option<u8>) -> Option<Record> {
    if !(7..=MAX_LEN).contains(&len) {
        return None;
    }
    let le16 = |offset| Some(u16::from_le_bytes([byte(offset)?, byte(offset + 1)?]));
    let tagged = le16(0)?;
    let owner_len = tagged.checked_sub(1)?;
    let data_offset = 6 + u32::from(tagged);
    if data_offset as usize > len {
        return None;
    }
    let data_len = le16(2 + usize::from(tagged))?;
    if (data_offset as usize) + usize::from(data_len) != len {
        return None;
    }
    Some(Record {
        owner_len,
        kind: byte(1 + usize::from(tagged))?,
        data_offset,
        data_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_impossible_sizes_without_reading() {
        for n in [0, 1, 6, MAX_LEN + 1, usize::MAX] {
            assert_eq!(parse(n, |_| panic!("unexpected read")), None);
        }
    }

    #[test]
    fn unreadable_header_is_a_failure() {
        let bytes = [3, 0, 0xc0, 7, 12, 0, 0, 0, 0];
        for missing in [0, 1, 4, 5, 6] {
            assert_eq!(
                parse(bytes.len(), |i| (i != missing).then(|| bytes[i])),
                None
            );
        }
    }

    #[test]
    fn nonzero_reserved_and_empty_data() {
        let bytes = [1, 0, 42, 0, 0, 0xaa, 0xbb];
        assert_eq!(
            parse(bytes.len(), |i| bytes.get(i).copied()),
            Some(Record {
                owner_len: 0,
                kind: 42,
                data_offset: 7,
                data_len: 0,
            })
        );
    }
}
