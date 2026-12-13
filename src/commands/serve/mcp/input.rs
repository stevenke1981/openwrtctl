//! Reading the input: one message per line, of limited length.
use std::io::BufRead;

pub(super) enum Line {
    Eof,
    Data(Vec<u8>),
    TooLong,
}

/// Reads up to the next newline; what is beyond `max` bytes is thrown away.
pub(super) fn read_line(r: &mut impl BufRead, max: usize) -> std::io::Result<Line> {
    let mut buf = Vec::new();
    let mut too_long = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            return Ok(match (too_long, buf.is_empty()) {
                (true, _) => Line::TooLong,
                (false, true) => Line::Eof,
                (false, false) => Line::Data(buf),
            });
        }
        let end = chunk.iter().position(|b| *b == b'\n');
        let take = end.unwrap_or(chunk.len());
        if !too_long {
            if buf.len() + take > max {
                too_long = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        r.consume(take + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Data(buf)
            });
        }
    }
}

/// Gives every line to `deliver` until the input ends or `deliver` says stop. It runs on a
/// thread of its own, so that `ping` and `notifications/cancelled` are read while a call runs.
pub(super) fn read_lines(
    mut input: impl BufRead,
    max: usize,
    mut deliver: impl FnMut(std::io::Result<Line>) -> bool,
) {
    loop {
        let line = read_line(&mut input, max);
        let last = !matches!(line, Ok(Line::Data(_) | Line::TooLong));
        if !deliver(line) || last {
            return;
        }
    }
}
