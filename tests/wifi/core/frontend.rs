use whateverair_core::{Connection, LinkState::PortOpen, Session};

// The frontend tracks the reported association separately so rekeying never repeats initial link-up.
#[derive(Default)]
pub struct Frontend {
    reported: Option<Connection>,
}
impl Frontend {
    pub fn report(&mut self, s: &Session, connection: Connection) -> bool {
        if self.reported == Some(connection)
            || s.link_state(connection) != Ok(PortOpen { first_beacon: true })
        {
            return false;
        }
        self.reported = Some(connection);
        true
    }
}
