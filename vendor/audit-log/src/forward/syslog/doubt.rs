//! Finds the message that makes a receiver close its connections.
//!
//! A syslog receiver never replies, and everything that was sent over a connection counts as
//! taken. If a receiver closes several connections in a row right after data was sent, either
//! it can't process a message, or it's down behind a load balancer that accepts connections
//! in its place. A message is only given up in the first case, in which it fails alone while
//! others succeed.

use std::time::{Duration, Instant};

use super::{PROOF, Sender};
use crate::Trouble;
use crate::time::after;

/// How many times a message must fail alone, each time followed by another message after
/// which the receiver keeps the connection open.
const TRIES: u32 = 8;
/// The first and the longest wait before a message is sent again.
const WAITS: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(2));
/// The most messages that can fail alone in one attempt. After that, the receiver is probably
/// down.
const MOST_ALONE: u32 = 2;

/// A message that failed alone.
pub(super) struct Suspect {
    frame: Vec<u8>,
    /// Whether the last attempt failed and no other message has arrived since.
    failed: bool,
    tries: u32,
    next: Instant,
    wait: Duration,
}

impl Sender {
    /// Sends the messages of the last connections again, in smaller and smaller parts, and
    /// sets aside those that fail alone.
    pub(super) fn find_fault(&mut self, timeout: Duration, end: Instant) -> Result<(), Trouble> {
        let mut alone = 0;
        while let Some(index) = self.again {
            let left = end.saturating_duration_since(Instant::now());
            self.further = alone < MOST_ALONE;
            if left < PROOF || alone == MOST_ALONE {
                return Err(Trouble::Connect);
            }
            if self.connection.is_none() {
                self.connection = Some(self.connect(left.min(timeout))?);
            }
            let (Some(sent), Some(connection)) =
                (self.sent.get_mut(index), self.connection.as_mut())
            else {
                break;
            };
            (sent.at, sent.twice) = (Instant::now(), true);
            let written = connection.write(&sent.frames, end).is_ok();
            // If a connection already stayed open after these messages, there's no need
            // to wait.
            if written && (sent.stood || connection.stays_open(PROOF)) {
                self.again = Some(index + 1);
                if !std::mem::replace(&mut sent.stood, true) {
                    self.proved();
                }
                continue;
            }
            self.connection = None;
            sent.stood = false;
            if let Some(rest) = sent.split() {
                self.sent.insert(index + 1, rest);
                continue;
            }
            alone += 1;
            if let Some(sent) = self.sent.remove(index) {
                self.suspects.push(Suspect {
                    frame: sent.frames,
                    failed: true,
                    tries: 0,
                    next: after(WAITS.0),
                    wait: WAITS.0,
                });
            }
        }
        (self.again, self.ended, self.searching) = (None, 0, false);
        Ok(())
    }

    /// Returns whether a message that failed alone can be sent again now. This doesn't depend
    /// on the arrival of another message, because there may be none after an outage.
    pub(super) fn has_due(&self) -> bool {
        let now = Instant::now();
        self.suspects.iter().any(|one| one.next <= now)
    }

    /// Sends some of the messages that failed alone again, over a separate connection. The
    /// number doubles each time the receiver keeps the connection open, because after an
    /// outage none of these messages is at fault. It's halved if the connection ends.
    pub(super) fn try_suspects(&mut self, timeout: Duration, end: Instant) {
        let now = Instant::now();
        let left = end.saturating_duration_since(now);
        if left < PROOF * 2 || !self.has_due() {
            return;
        }
        // If the receiver can't be reached, that says nothing about the messages.
        let Ok(mut connection) = self.connect(left.min(timeout)) else {
            return;
        };
        let mut some = Vec::new();
        let most = self.at_once.max(1);
        let mut at = 0;
        while some.len() < most && at < self.suspects.len() {
            if self.suspects[at].next <= now {
                some.push(self.suspects.remove(at));
            } else {
                at += 1;
            }
        }
        let frames: Vec<u8> = some
            .iter()
            .flat_map(|one| one.frame.iter().copied())
            .collect();
        if connection.write(&frames, end).is_ok() && connection.stays_open(PROOF) {
            connection.close();
            self.at_once = some.len() * 2;
            self.proved();
            return;
        }
        self.at_once = some.len() / 2;
        if let [one] = &mut some[..] {
            one.failed = true;
            one.next = after(one.wait);
            one.wait = (one.wait * 2).min(WAITS.1);
        }
        self.suspects.append(&mut some);
    }

    /// Called when the receiver kept the connection open after a message. Messages that
    /// failed alone before that were at fault. Gives up those that have now failed [`TRIES`]
    /// times.
    pub(super) fn proved(&mut self) {
        self.ended = 0;
        for one in &mut self.suspects {
            one.tries += u32::from(std::mem::take(&mut one.failed));
        }
        let before = self.suspects.len();
        self.suspects.retain(|one| one.tries < TRIES);
        self.lost += (before - self.suspects.len()) as u64;
    }
}
