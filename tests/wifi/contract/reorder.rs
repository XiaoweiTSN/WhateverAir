//! Use a sorted list without wrap or slot reuse. Compare deliveries without reading window internals.
#[path = "../../../wifi/protocols/wifi/reorder.rs"]
mod reorder;
use reorder::{Batch, Window};
use std::collections::BTreeMap;

#[test]
fn modulo_and_ownership_match_unwrapped_sequences() {
    for width in [1u8, 2, 3, 7, 16, 31, 63, 64] {
        let mut w = Window::default();
        let mut head = 4080i64;
        assert!(w.start(head as u16, width));
        let mut slots = [None; 64];
        let mut expect = BTreeMap::<i64, u64>::new();
        let mut rng = 0x5a192u32;
        for step in 1..=28000u64 {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            let diff = match rng % 10 {
                0 => -i64::from((rng >> 8) % 40 + 1),
                1 => 2047,
                2 => 2048,
                3 => 0,
                _ => i64::from((rng >> 10) % (u32::from(width) + 5)),
            };
            let target = head + diff;
            let sn = (target & 4095) as u16;
            let bar = rng % 7 == 0;
            let mut out = Batch::default();
            let valid = (0..2048).contains(&diff);
            if bar {
                assert_eq!(w.bar(sn, &mut out), valid);
            } else {
                let id = w.arrive(sn, step, &mut out);
                let accept = valid && !expect.contains_key(&target);
                assert_eq!(id > 0, accept);
                if accept {
                    assert!(id <= width);
                    assert!(slots[usize::from(id - 1)].replace(step).is_none());
                    expect.insert(target, step);
                }
            }
            if valid {
                head = if bar {
                    target
                } else {
                    head.max(target - i64::from(width) + 1)
                };
            }
            while expect.contains_key(&head) {
                head += 1;
            }
            let mut released = Vec::new();
            for &index in &out.ids[..usize::from(out.count)] {
                released.push(slots[usize::from(index - 1)].take().unwrap());
            }
            let still_waiting = expect.split_off(&head);
            assert_eq!(released, expect.into_values().collect::<Vec<_>>());
            expect = still_waiting;
        }
    }
}

#[test]
fn no_stale_holes_or_alias_on_restart() {
    let mut w = Window::default();
    let mut out = Batch::default();
    assert!(!w.start(0, 0) && !w.start(4096, 1) && !w.start(0, 65));
    assert_eq!(w.arrive(0, 1, &mut out), 0);
    assert!(w.start(0, 64));
    let last = w.arrive(6, 100, &mut out);
    let early = w.arrive(3, 200, &mut out);
    assert!(last != 0 && early != 0 && last != early && out.count == 0);
    assert_eq!(w.arrive(6, 999, &mut out), 0);
    w.expire(99, 1000, &mut out);
    assert_eq!(out.count, 0);
    w.expire(1099, 1000, &mut out);
    assert_eq!(out.count, 0);
    w.expire(1100, 1000, &mut out);
    assert_eq!(out.count, 2);
    assert_eq!(out.ids[..2], [early, last]);
    assert_eq!(w.arrive(6, 1101, &mut out), 0);
    assert_eq!(out.count, 0);
    assert!(w.arrive(10, 1101, &mut out) > 0);
    assert!(w.start(9, 2));
    assert!(!w.bar(4096, &mut out));
    assert!(w.bar(17, &mut out));
    assert_eq!(out.count, 0);
    assert!(w.arrive(4096, 1234, &mut out) == 0);
    assert!(w.arrive(17, 1235, &mut out) > 0);
    assert_eq!(out.count, 1);
}
