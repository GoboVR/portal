//! Lines on stdout and stderr, where a reader that goes away is normal.
//!
//! `println!` panics when the reader is gone (`portal ls … | head`), and
//! `eprintln!` panics the same way when stderr goes into a pipe that closes
//! (`portal get … 2>&1 | head`). A closed pipe means the reader left on
//! purpose, so the write is dropped instead.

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

/// Write one line to stderr. A closed pipe is not an error here either.
pub fn err_line(args: Arguments<'_>) -> io::Result<()> {
    err_write(args, true)
}

/// Write to stderr without a new line, for prompts and progress. A closed pipe
/// is not an error here either.
pub fn err_text(args: Arguments<'_>) -> io::Result<()> {
    err_write(args, false)
}

fn err_write(args: Arguments<'_>, newline: bool) -> io::Result<()> {
    let mut err = io::stderr().lock();
    let res = err
        .write_fmt(args)
        .and_then(|()| {
            if newline {
                err.write_all(b"\n")
            } else {
                Ok(())
            }
        })
        .and_then(|()| err.flush());
    match res {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}
