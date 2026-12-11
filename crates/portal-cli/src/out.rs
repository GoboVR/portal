//! Lines on stdout, where a reader that goes away is normal.
//!
//! `println!` panics when the reader is gone (`portal ls … | head`). A closed
//! pipe means the reader left on purpose, so the print is dropped instead.

use std::fmt::Arguments;
use std::io::{self, Write};

/// Write one line to stdout. A closed pipe gives `Ok(())`; any other error
/// goes back to the caller.
pub fn line(args: Arguments<'_>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_fmt(args).and_then(|()| out.write_all(b"\n")) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}
