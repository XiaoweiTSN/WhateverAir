//! Pinned 25G332 wire ABI. Copy fields only. The caller owns input and keeps the borrowed 201 slot and
//! payload alive through delivery.
#![no_std]
#![forbid(unsafe_code)]

use whateverair_core::{
    Error,
    scan::{Channels, Request, Source},
};

mod request;
pub use request::INPUT;
pub const RESULT: u32 = 201;
pub const COMPLETE: u32 = 237;
mod response;
pub use response::{MAX_MESSAGE, message, status};

#[derive(Debug)]
pub struct Scan {
    pub caller: u32,
    pub request: Request,
}

impl request::Consumer for Request {
    fn target(&mut self, name: &[u8]) -> Result<(), Error> {
        self.target(name)
    }
    fn channel(&mut self, primary: u8, active: bool) -> Result<(), Error> {
        self.channels.include(primary, active)
    }
}

pub fn decode(raw: &[u8], allowed: &Channels) -> Result<Scan, Error> {
    let (header, mut request) = request::parse(raw, |header| {
        // On 25G332 modes 3 and 4 still request radio work. Cache reads bypass 441.
        Request::new(Source::Radio, header.bssid)
    })?;
    request
        .channels
        .restrict(allowed, header.explicit, header.mode != 2)?;
    Ok(Scan {
        caller: header.caller,
        request,
    })
}
