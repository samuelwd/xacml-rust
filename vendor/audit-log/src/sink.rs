//! Destinations on this machine, and the thread that writes to one.

use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::Trouble;
use crate::chain::Checkpoint;
use crate::destination::{Backoff, End, Item, Queue};
use crate::file::Recovery;
use crate::status::State;

/// How far a sink got with the records that it was given.
#[derive(Debug, Default)]
pub(crate) struct Done {
    /// The first ones: written, as safe as the settings say.
    pub safe: usize,
    /// The ones after them: written, but a power failure may lose them.
    pub unsafe_: usize,
}

impl Done {
    pub fn all(&self) -> usize {
        self.safe + self.unsafe_
    }
}

/// A destination on this machine.
pub(crate) trait Sink: Send {
    /// Writes records, and counts those that are written, also if the rest fails. That
    /// comes again until it's done.
    fn write(&mut self, items: &[Item], done: &mut Done) -> io::Result<()>;

    /// Called at least once a second.
    fn idle(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Called at the end.
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn take_recovery(&mut self) -> Recovery {
        Recovery::default()
    }

    /// The state of the chain, if it's time to tell the other destinations.
    fn checkpoint(&mut self, _state: &State) -> Option<Checkpoint> {
        None
    }

    /// Shows the state of the chain, if there is one.
    fn show_chain(&self, _state: &State) {}

    fn trouble(&self) -> Trouble {
        Trouble::Write
    }
}

/// Lines to the standard output or another writer.
pub(crate) struct WriterSink<W> {
    writer: W,
    buffer: Vec<u8>,
    /// Bytes of the buffer that are written, after an error in the middle.
    written: usize,
    /// Where each line in the buffer ends.
    ends: Vec<usize>,
    /// Lines in the buffer that count as written already.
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

    /// Counts the lines that are written whole.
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
        // After an error it goes on at the byte where it stopped, so that no line is
        // broken or doubled. The same records come again until they're done.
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
            // The lines before it are written nevertheless: whoever waits for one is told,
            // and the wait before the next attempt begins small again.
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

/// The standard output, without a buffer of its own that would hide an error.
pub(crate) struct Stdout;

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Under the lock of `println!`, so that lines of the application don't get in.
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

/// What a sink has to tell the log.
pub(crate) enum Told {
    Recovered(Recovery),
    Checkpoint(Checkpoint),
}

/// Tells what was there before this run, and can't be changed unseen from here on.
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

/// The thread of a destination on this machine.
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
                Err(_) => {
                    state.failed(sink.trouble());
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
                // A file whose disk was full may have room again, with nothing waiting.
                if state.is_failing() {
                    state.worked();
                }
            }
            Err(_) => state.failed(sink.trouble()),
        }
        if let Some(checkpoint) = sink.checkpoint(state) {
            tell(Told::Checkpoint(checkpoint));
        }
    }
    if sink.finish().is_err() {
        state.failed(sink.trouble());
    }
    tell_recovery(&mut *sink, tell);
    sink.show_chain(state);
}
