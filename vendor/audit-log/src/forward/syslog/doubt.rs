//! Finds the message over which a receiver ends its connections.
//!
//! A receiver of syslog never answers, and what went over a connection counts as taken. If it
//! ends one connection after another right after it was sent something, either it can't take
//! a message, or it's down behind a balancer that takes connections in its place. Only the
//! first is a reason to give a message up: it fails alone, and others don't.

use std::time::{Duration, Instant};

use super::{PROOF, Sender};
use crate::Trouble;
use crate::time::after;

/// How often a message has to fail alone, each time followed by another one that the
/// receiver keeps its connection open for.
const TRIES: u32 = 8;
/// How long until it's sent again: at first, and at most.
const WAITS: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(2));
/// How many messages may fail alone in one attempt. The receiver is probably down then.
const MOST_ALONE: u32 = 2;

/// A message that failed alone.
pub(super) struct Suspect {
    frame: Vec<u8>,
    /// It failed, and no other one arrived since.
    failed: bool,
    tries: u32,
    next: Instant,
    wait: Duration,
}

impl Sender {
    /// Sends again what went over the last connections, in ever smaller parts, and sets the
    /// messages apart that fail alone.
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
            // No connection ended over one that stood before.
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

    /// Whether one of those that failed alone can be sent again now. It doesn't wait for
    /// another one to arrive: after an outage none may come.
    pub(super) fn has_due(&self) -> bool {
        let now = Instant::now();
        self.suspects.iter().any(|one| one.next <= now)
    }

    /// Sends some of them again, over a connection of their own: twice as many each time that
    /// the receiver keeps it open, as after an outage none of them is at fault, and half as
    /// many if it doesn't.
    pub(super) fn try_suspects(&mut self, timeout: Duration, end: Instant) {
        let now = Instant::now();
        let left = end.saturating_duration_since(now);
        if left < PROOF * 2 || !self.has_due() {
            return;
        }
        // One that can't be reached says nothing about the messages.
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

    /// The receiver kept the connection open over a message: what failed alone before that
    /// was at fault.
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
