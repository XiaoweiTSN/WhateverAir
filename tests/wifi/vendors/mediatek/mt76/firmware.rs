//! Compare each command against upstream PCIe using two verified read-only files. Standard input contains only numeric traces.
use firmware::{Error, Image, Operation, Plan, Reply};
use std::{
    env, fs,
    io::{self, BufRead},
};

fn encode(op: &Operation<'_>) -> [u32; 4] {
    match *op {
        Operation::Acquire => [0x10, 1, 0, 0],
        Operation::Release => [0x10, 0, 0, 0],
        Operation::Begin {
            address,
            length,
            mode,
        } => [
            if matches!(address, 0x200000 | 0x900000) {
                5
            } else {
                1
            },
            address,
            length,
            mode,
        ],
        Operation::Scatter {
            image,
            offset,
            bytes,
        } => [
            0xee,
            (image == Image::Ram) as u32,
            offset as u32,
            bytes.len() as u32,
        ],
        Operation::Finish => [7, 0, 0, 0],
        Operation::Start { entry } => [2, 1, entry, 0],
    }
}

fn expected(op: &Operation<'_>, skip: bool) -> Reply {
    match op {
        Operation::Acquire if skip => Reply::AlreadyPatched,
        Operation::Acquire => Reply::Granted,
        Operation::Release => Reply::Released,
        _ => Reply::Accepted,
    }
}

fn negative(patch: &[u8], ram: &[u8]) {
    let table = ram.len() - 36 - 40 * 6;
    for n in [0, 1, 44, 95, 96, 159, 160, patch.len() - 1] {
        assert!(Plan::parse(&patch[..n], ram).is_err());
    }
    for n in [0, 1, 35, 36, table, ram.len() - 1] {
        assert!(Plan::parse(patch, &ram[..n]).is_err());
    }
    for (offset, bytes) in [
        (20, 0),
        (44, 0),
        (44, u32::MAX),
        (96, 9),
        (100, 159),
        (104, 0),
        (108, 0xfffffff0),
        (112, 0),
        (112, u32::MAX),
        (116, 0xf0000000u32),
    ] {
        let mut p = patch.to_vec();
        p[offset..offset + 4].copy_from_slice(&bytes.to_be_bytes());
        assert!(Plan::parse(&p, ram).is_err());
    }
    for (offset, value) in [
        (table, 1),
        (table + 24, 0x80),
        (table + 24, 1),
        (table + 64, 0x21),
        (ram.len() - 36, 0),
        (ram.len() - 34, 0),
        (ram.len() - 34, 17),
        (ram.len() - 33, 1),
    ] {
        let mut r = ram.to_vec();
        r[offset] = value;
        assert!(Plan::parse(patch, &r).is_err());
    }
    for (offset, value) in [
        (table + 16, 0xfffffff0),
        (table + 20, 0),
        (table + 20, u32::MAX),
        (table + 56, 0x91b000),
        (table + 220, 247375u32),
    ] {
        let mut r = ram.to_vec();
        r[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(Plan::parse(patch, &r).is_err());
    }
}

fn main() {
    let args: Vec<_> = env::args().collect();
    let patch = fs::read(&args[1]).unwrap();
    let ram = fs::read(&args[2]).unwrap();
    let skip = args[3] == "skip";
    let plan = Plan::parse(&patch, &ram).unwrap();
    assert_eq!(plan.skipped(), 247376);
    let mut reference = io::stdin().lock().lines();
    let mut blocks = [0, 0];
    let mut totals = [0, 0];
    let mut trace = vec![];
    plan.execute(|op| {
        let actual = encode(&op);
        let line = reference.next().unwrap().unwrap();
        let wanted: Vec<u32> = line
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert_eq!(actual.as_slice(), wanted);
        if let Operation::Scatter {
            image,
            offset,
            bytes,
        } = op
        {
            let i = (image == Image::Ram) as usize;
            let src = if i == 0 { &patch } else { &ram };
            assert_eq!(bytes.as_ptr(), src[offset..].as_ptr());
            blocks[i] += 1;
            totals[i] += bytes.len();
        }
        trace.push(actual[0]);
        expected(&op, skip)
    })
    .unwrap();
    assert!(reference.next().is_none());
    assert_eq!(blocks, [if skip { 0 } else { 34 }, 190]);
    assert_eq!(totals, [if skip { 0 } else { 137472 }, 770896]);
    for (fail, cmd) in trace.iter().enumerate() {
        for lost in [false, true] {
            let mut index = 0;
            let result = plan.execute(|op| {
                let i = index;
                index += 1;
                if i == fail {
                    if lost {
                        Reply::Unreachable
                    } else {
                        Reply::Rejected
                    }
                } else {
                    if i > fail {
                        assert_eq!(op, Operation::Release)
                    }
                    expected(&op, skip)
                }
            });
            let release = trace[1..].iter().position(|x| *x == 0x10).map(|i| i + 1);
            let needs_release = !lost && fail != 0 && release.is_some_and(|r| fail < r);
            assert_eq!(index, fail + 1 + needs_release as usize);
            let error = if lost {
                Error::Lost
            } else if fail == 0 {
                Error::Semaphore
            } else if *cmd == 0x10 {
                Error::Release
            } else {
                Error::Command
            };
            assert_eq!(result, Err(error));
        }
    }
    if !skip {
        negative(&patch, &ram);
    }
    println!(
        "Firmware commands matched for {} patch blocks and {} RAM blocks with {} injected failures or disconnects",
        blocks[0],
        blocks[1],
        2 * trace.len()
    );
}
