//! Simulate one descriptor. Release only the returned packet. TX reclamation alone cannot prove peer reception.
use super::*;

#[derive(Debug, PartialEq, Eq)]
struct Packet(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Loan {
    operation: Ticket,
    serial: u64,
}

#[derive(Default)]
struct Queue {
    serial: u64,
    active: Option<(Loan, Packet)>,
}

impl Queue {
    fn submit(
        &mut self,
        s: &Session,
        operation: Ticket,
        owner: Owner,
        at: u64,
        packet: Packet,
    ) -> Result<Loan, Packet> {
        if self.active.is_some() || !s.can_send(operation, owner, channel(149, Width::Mhz80), at) {
            return Err(packet);
        }
        self.serial += 1;
        let loan = Loan {
            operation,
            serial: self.serial,
        };
        self.active = Some((loan, packet));
        Ok(loan)
    }

    fn reclaim(&mut self, loan: Loan) -> Option<Packet> {
        if self.active.as_ref()?.0 != loan {
            return None;
        }
        self.active.take().map(|(_, p)| p)
    }

    fn confirm_stop(&self, s: &mut Session, epoch: Epoch) -> Result<(), Error> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        s.quiesced(epoch)
    }
}

#[test]
fn backpressure_late_completion_and_shutdown() {
    let mut s = device();
    let mut q = Queue::default();
    let p = s.select_peer(id(2)).unwrap();
    let w = window(0, 10);
    let t = s.visit(p, w, w.time.end).unwrap();
    let one = q.submit(&s, t, p, 0, Packet(1)).unwrap_err();
    s.ready(t, w).unwrap();
    let first = q.submit(&s, t, p, 0, one).unwrap();
    let second = q.submit(&s, t, p, 0, Packet(2)).unwrap_err();
    assert_eq!(q.reclaim(first), Some(Packet(1)));
    let second = q.submit(&s, t, p, 0, second).unwrap();
    assert_eq!(q.reclaim(first), None);
    assert_eq!(s.advance(10), Ok(None));
    assert_eq!(s.stop(), None);
    let epoch = s.epoch();
    assert_eq!(q.confirm_stop(&mut s, epoch), Err(Error::Busy));
    assert_eq!(s.resume(), Err(Error::Busy));
    assert_eq!(q.reclaim(second), Some(Packet(2)));
    assert_eq!(q.reclaim(second), None);
    assert_eq!(q.submit(&s, t, p, 10, Packet(3)), Err(Packet(3)));
    q.confirm_stop(&mut s, epoch).unwrap();
    s.resume().unwrap();
    let p2 = s.select_peer(id(2)).unwrap();
    let w = window(10, 20);
    let t2 = s.visit(p2, w, w.time.end).unwrap();
    s.ready(t2, w).unwrap();
    // Old completions cannot release descriptors reused by a new device generation.
    let mut q = Queue::default();
    let third = q.submit(&s, t2, p2, 10, Packet(3)).unwrap();
    assert_eq!(first.serial, third.serial);
    assert_eq!(q.reclaim(first), None);
    assert_eq!(q.reclaim(third), Some(Packet(3)));
}
