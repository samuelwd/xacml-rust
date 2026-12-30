//! Hides credentials and the path of the URL from ureq, which writes every byte
//! that it sends to the `log` crate at the most detailed level.
//!
//! ureq gets a random placeholder for each hidden value. The placeholder is
//! replaced with the real value on the way to the connection.

use std::fmt;
use std::sync::{Arc, Mutex};

use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, NextTimeout, Transport};

use crate::event::Ids;
use crate::primitives::Unready;
use crate::status::hold;

/// The values that are hidden in the next request.
#[derive(Clone, Default)]
pub(super) struct Hidden(Arc<Mutex<Vec<StandIn>>>);

struct StandIn {
    name: String,
    /// The value that the placeholder stands for.
    real: Vec<u8>,
}

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hidden")
    }
}

impl Hidden {
    /// Removes the values that the last request didn't use.
    pub fn clear(&self) {
        hold(&self.0).clear();
    }

    /// Hides a value, and returns its placeholder. Returns an error if the FIPS module gives no
    /// random numbers.
    pub fn put(&self, bytes: &[u8]) -> Result<String, Unready> {
        let name = Ids::new()?.next().to_string();
        hold(&self.0).push(StandIn {
            name: name.clone(),
            real: bytes.to_owned(),
        });
        Ok(name)
    }

    /// Returns the bytes with the real values instead of the placeholders, or
    /// `None` if no value is hidden.
    fn reveal(&self, sent: &[u8]) -> Option<Vec<u8>> {
        let mut hidden = hold(&self.0);
        if hidden.is_empty() {
            return None;
        }
        let mut bytes = sent.to_owned();
        // Each placeholder occurs once, and ureq never splits a line of the request
        // head between two calls.
        hidden.retain(|StandIn { name, real }| {
            let at = bytes
                .windows(name.len())
                .position(|window| window == name.as_bytes());
            if let Some(at) = at {
                bytes.splice(at..at + name.len(), real.iter().copied());
            }
            at.is_none()
        });
        Some(bytes)
    }
}

impl<In: Transport> Connector<In> for Hidden {
    type Out = Reveals<In>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| Reveals {
            inner,
            hidden: self.clone(),
        }))
    }
}

/// A connection that replaces the placeholders in what it sends.
#[derive(Debug)]
pub(super) struct Reveals<In> {
    inner: In,
    hidden: Hidden,
}

impl<In: Transport> Transport for Reveals<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let Some(bytes) = self.hidden.reveal(&self.inner.buffers().output()[..amount]) else {
            return self.inner.transmit_output(amount, timeout);
        };
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let output = self.inner.buffers().output();
            let (part, more) = rest.split_at(rest.len().min(output.len()));
            output[..part.len()].copy_from_slice(part);
            self.inner.transmit_output(part.len(), timeout)?;
            rest = more;
        }
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stand_in_is_replaced_once() {
        let hidden = Hidden::default();
        let (path, token) = ["in?key=1", "Bearer t"]
            .map(|text| hidden.put(text.as_bytes()).unwrap())
            .into();
        let head = format!("POST /{path} HTTP/1.1\r\nauthorization: {token}\r\n\r\n");
        let sent = hidden.reveal(head.as_bytes()).unwrap();
        assert_eq!(
            sent,
            b"POST /in?key=1 HTTP/1.1\r\nauthorization: Bearer t\r\n\r\n"
        );
        assert_eq!(hidden.reveal(b"a body"), None);
        let _ = hidden.put(b"unused").unwrap();
        assert!(!format!("{hidden:?}").contains("unused"));
        hidden.clear();
        assert_eq!(hidden.reveal(b"a body"), None);
    }
}
