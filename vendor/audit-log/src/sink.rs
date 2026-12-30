//! Destinations on this machine, and the thread that writes to each.

use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::chain::Checkpoint;
use crate::destination::{Backoff, End, Item, Queue};
use crate::file::Recovery;
use crate::status::State;

/// How many of the given records a sink has written.
#[derive(Debug, Default)]
pub(crate) struct Done {
    /// The number of records at the start that were written and are as safe as the
    /// settings require.
    pub safe: usize,
    /// The number of records after those that were written, but that a power failure can
    /// lose.
    pub unsafe_: usize,
}

impl Done {
    pub fn all(&self) -> usize {
        self.safe + self.unsafe_
    }
}

/// A destination on this machine.
pub(crate) trait Sink: Send {
    /// Writes records, and adds the written ones to `done`, even if it returns an error.
    /// The caller calls it again with the remaining records.
    fn write(&mut self, items: &[Item], done: &mut Done) -> io::Result<()>;

    /// Does periodic work, such as syncing or rotating. It's called after each batch, and
    /// every 250 ms while no records arrive.
    fn idle(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Called once when the log shuts down, after the last record was written. It isn't
    /// called if the deadline passes before that.
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn take_recovery(&mut self) -> Recovery {
        Recovery::default()
    }

    /// Returns the state of the hash chain if it's time to report it to the other
    /// destinations.
    fn checkpoint(&mut self, _state: &State) -> Option<Checkpoint> {
        None
    }

    /// Stores the state of the hash chain, if there is one, in the destination's status.
    fn show_chain(&self, _state: &State) {}
}

/// Writes lines to the standard output or another writer.
pub(crate) struct WriterSink<W> {
    writer: W,
    buffer: Vec<u8>,
    /// The bytes of the buffer that were written before an error.
    written: usize,
    /// The end of each line in the buffer.
    ends: Vec<usize>,
    /// The lines in the buffer that were already added to `Done`.
    counted: usize,
}

impl<W: Write + Send> WriterSink<W> {
    pub fn new(writer: W) -> Self {
        WriterSink {
            writer,
            buffer: Vec::new(),
            written: 0,
            ends: Vec::new(),
            counted: 0,
        }
    }

    /// Adds the lines that were written completely to `done`.
    fn count(&mut self, done: &mut Done) {
        let whole = self.ends.partition_point(|end| *end <= self.written);
        done.safe += whole - self.counted;
        self.counted = whole;
    }
}

impl<W: Write + Send> Sink for WriterSink<W> {
    fn write(&mut self, items: &[Item], done: &mut Done) -> io::Result<()> {
        if self.ends.is_empty() {
            for item in items {
                self.buffer.extend_from_slice(&item.bytes);
                self.buffer.push(b'\n');
                self.ends.push(self.buffer.len());
            }
        }
        // After an error, the caller passes the records again that weren't counted as
        // written, and writing goes on at the byte where it stopped. No line is broken or
        // written twice.
        while self.written < self.buffer.len() {
            let error = match self.writer.write(&self.buffer[self.written..]) {
                Ok(0) => io::ErrorKind::WriteZero.into(),
                Ok(bytes) => {
                    self.written += bytes;
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => error,
            };
            // If the flush succeeds, the complete lines before the error count as
            // written, so callers who wait for them are told, and the caller's backoff
            // starts again with a short wait.
            if self.writer.flush().is_ok() {
                self.count(done);
            }
            return Err(error);
        }
        self.writer.flush()?;
        self.count(done);
        self.buffer.clear();
        self.ends.clear();
        (self.written, self.counted) = (0, 0);
        Ok(())
    }
}

/// The standard output without a buffer, because a buffer would hide write errors.
pub(crate) struct Stdout;

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Holds the lock that `println!` uses, so that the application's output can't end
        // up inside these bytes. If the system writes only a part of them, that output
        // can still come before the rest.
        let mut held = io::stdout().lock();
        held.flush()?;
        #[cfg(unix)]
        {
            use std::os::fd::AsFd as _;
            std::fs::File::from(held.as_fd().try_clone_to_owned()?).write(bytes)
        }
        #[cfg(not(unix))]
        {
            held.write(bytes)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

/// What a sink reports to the log.
pub(crate) enum Told {
    Recovered(Recovery),
    Checkpoint(Checkpoint),
}

/// Reports the state at the start: the checkpoint of the existing lines, and what was
/// found or repaired when the file was opened. Once other destinations have the
/// checkpoint, a change to those lines can be detected.
pub(crate) fn begin(sink: &mut dyn Sink, state: &State, tell: &dyn Fn(Told)) {
    if let Some(checkpoint) = sink.checkpoint(state) {
        tell(Told::Checkpoint(checkpoint));
    }
    tell_recovery(sink, tell);
}

fn tell_recovery(sink: &mut dyn Sink, tell: &dyn Fn(Told)) {
    let recovery = sink.take_recovery();
    if recovery != Recovery::default() {
        tell(Told::Recovered(recovery));
    }
}

/// Runs the thread of a destination on this machine.
pub(crate) fn run(mut sink: Box<dyn Sink>, queue: &Queue, state: &State, tell: &dyn Fn(Told)) {
    let mut backoff = Backoff::new(Duration::from_millis(50), Duration::from_secs(5));
    loop {
        tell_recovery(&mut *sink, tell);
        let mut items = queue.pop(1024, 1 << 20, Duration::from_millis(250));
        if items.is_empty() && queue.is_over() {
            break;
        }
        state.set_oldest(items.first().map(Item::time));
        while !items.is_empty() {
            let mut done = Done::default();
            let result = sink.write(&items, &mut done);
            let all = done.all();
            queue.done(all, || {
                state.sent.fetch_add(all as u64, Ordering::Relaxed);
            });
            for (at, item) in items.drain(..all).enumerate() {
                let end = if at < done.safe { End::Kept } else { End::Lost };
                item.settle(state, end);
            }
            state.set_oldest(items.first().map(Item::time));
            match result {
                Ok(()) => {
                    state.worked();
                    backoff.reset();
                }
                Err(error) => {
                    state.failed_by(&error);
                    if all > 0 {
                        backoff.reset();
                    }
                    if !queue.sleep(backoff.next()) {
                        return;
                    }
                }
            }
        }
        match sink.idle() {
            Ok(()) => {
                // A file whose disk was full can have room again, even if no record waits.
                if state.is_failing() {
                    state.worked();
                }
            }
            Err(error) => state.failed_by(&error),
        }
        if let Some(checkpoint) = sink.checkpoint(state) {
            tell(Told::Checkpoint(checkpoint));
        }
    }
    if let Err(error) = sink.finish() {
        state.failed_by(&error);
    }
    tell_recovery(&mut *sink, tell);
    sink.show_chain(state);
}
