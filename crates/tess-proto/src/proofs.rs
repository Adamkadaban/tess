//! Checked by Kani, see `verify/kani.sh`.

use std::io::{BufRead, ErrorKind, Read};

use super::read_line;

const LIMIT: usize = 2;
const SENT: usize = LIMIT + 2;

/// Sends any bytes, in pieces of any size, and may fail or stop at any point.
struct Sender {
    bytes: [u8; SENT],
    len: usize,
    taken: usize,
    failed: bool,
    interruptions: u8,
}

impl BufRead for Sender {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.interruptions > 0 && kani::any() {
            self.interruptions -= 1;
            return Err(ErrorKind::Interrupted.into());
        }
        if kani::any() {
            self.failed = true;
            return Err(ErrorKind::TimedOut.into());
        }
        let end: usize = kani::any();
        kani::assume(self.taken <= end && end <= self.len);
        kani::assume(end > self.taken || self.taken == self.len);
        Ok(&self.bytes[self.taken..end])
    }

    fn consume(&mut self, n: usize) {
        self.taken += n;
        assert!(self.taken <= self.len);
    }
}

impl Read for Sender {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        unreachable!("only the buffer is used")
    }
}

/// A line comes out exactly as it was sent, whatever the pieces, and never one that is too long or cut off.
/// What follows it stays for the next message.
#[kani::proof]
#[kani::unwind(6)]
fn only_whole_short_lines_are_read() {
    let mut sender = Sender {
        bytes: kani::any(),
        len: kani::any(),
        taken: 0,
        failed: false,
        interruptions: 1,
    };
    kani::assume(sender.len <= SENT);
    let end = (0..sender.len).find(|&i| sender.bytes[i] == b'\n');
    let mut line = Vec::with_capacity(LIMIT + 1);
    let read = read_line(&mut sender, LIMIT, &mut line);

    kani::cover!(read.is_ok() && sender.taken < sender.len, "more follows");
    kani::cover!(read.is_ok() && sender.taken == LIMIT, "as long as allowed");
    kani::cover!(read.is_err() && end == Some(LIMIT), "one byte too long");
    kani::cover!(
        read.is_err() && !sender.failed && sender.taken < LIMIT,
        "cut off"
    );
    kani::cover!(read.is_ok() && sender.interruptions == 0, "interrupted");

    assert!(sender.taken <= LIMIT + 1);
    match read {
        Ok(()) => {
            let end = end.unwrap();
            assert!(end < LIMIT && sender.taken == end + 1);
            assert!(line[..] == sender.bytes[..=end]);
        }
        Err(_) => assert!(sender.failed || end.is_none_or(|end| end >= LIMIT)),
    }
}
