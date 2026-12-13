//! Runs a local program with limits on time and output.
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

pub const MAX_STDOUT: usize = 16 << 20;
pub const MAX_STDERR: usize = 1 << 20;
/// Kept after the limit, because markers come last.
const TAIL: usize = 4096;
/// How long to wait for the rest once the program is over but something still holds its pipes.
const DRAIN: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Exited,
    TimedOut,
    /// More than `MAX_STDOUT`.
    TooMuchOutput,
}

#[derive(Debug)]
pub struct Finished {
    pub end: End,
    /// `None` when it was killed.
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Lines on stderr that tell how far a remote command has come.
pub struct Markers {
    pub begin: String,
    pub end: String,
    /// Time from the start to `begin`; the normal time limit starts there.
    pub until_begin: Duration,
}

/// Runs `command` to its end or kills it. Its stdin gets `input`, its output is captured.
pub fn run(
    command: &mut Command,
    input: Vec<u8>,
    timeout: Duration,
    markers: Option<&Markers>,
) -> std::io::Result<Finished> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        // A program that does not read its input is not an error.
        std::thread::spawn(move || {
            let _ = pipe.write_all(&input);
        });
    }
    let (done, finished) = mpsc::channel();
    let stdout = collect(child.stdout.take(), MAX_STDOUT, done.clone());
    let stderr = collect(child.stderr.take(), MAX_STDERR, done);

    let started = Instant::now();
    let mut deadline = started + markers.map_or(timeout, |m| m.until_begin);
    let (mut begun, mut ended) = (markers.is_none(), None::<Instant>);
    let mut open = 2;
    let end = loop {
        if child.try_wait()?.is_some() {
            break End::Exited;
        }
        if lock(&stdout).overflow {
            break End::TooMuchOutput;
        }
        if let Some(m) = markers {
            let err = lock(&stderr);
            if !begun && contains(&err.bytes, &m.begin) {
                begun = true;
                deadline = Instant::now() + timeout;
            }
            if begun && ended.is_none() && contains(err.last(TAIL), &m.end) {
                ended = Some(Instant::now());
            }
        }
        // The command is over, but something it left behind keeps the connection open.
        if ended.is_some_and(|t| t.elapsed() > DRAIN) {
            break End::Exited;
        }
        if Instant::now() >= deadline && ended.is_none() {
            break End::TimedOut;
        }
        if open == 0 {
            std::thread::sleep(Duration::from_millis(5));
        } else if finished.recv_timeout(Duration::from_millis(15)).is_ok() {
            open -= 1;
        }
    };
    let status = match child.try_wait()? {
        Some(s) => s.code(),
        None => {
            stop(&mut child);
            None
        }
    };
    let drained = Instant::now() + DRAIN;
    while open > 0 {
        let left = drained.saturating_duration_since(Instant::now());
        if finished.recv_timeout(left).is_err() {
            break;
        }
        open -= 1;
    }
    let end = if lock(&stdout).overflow {
        End::TooMuchOutput
    } else {
        end
    };
    let take = |b: &Arc<Mutex<Buffer>>| std::mem::take(&mut lock(b).bytes);
    Ok(Finished {
        end,
        status,
        stdout: take(&stdout),
        stderr: take(&stderr),
    })
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[derive(Default)]
struct Buffer {
    bytes: Vec<u8>,
    overflow: bool,
}

impl Buffer {
    fn last(&self, n: usize) -> &[u8] {
        &self.bytes[self.bytes.len().saturating_sub(n)..]
    }
    /// Keeps the first `limit` bytes and the last `TAIL` ones.
    fn push(&mut self, chunk: &[u8], limit: usize) {
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() > limit + TAIL {
            self.overflow = true;
            self.bytes.drain(limit..self.bytes.len() - TAIL);
        }
    }
}

fn collect(
    pipe: Option<impl Read + Send + 'static>,
    limit: usize,
    done: mpsc::Sender<()>,
) -> Arc<Mutex<Buffer>> {
    let buffer = Arc::new(Mutex::new(Buffer::default()));
    let shared = buffer.clone();
    std::thread::spawn(move || {
        let mut chunk = [0; 16 * 1024];
        if let Some(mut pipe) = pipe {
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => lock(&shared).push(&chunk[..n], limit),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        let _ = done.send(());
    });
    buffer
}

fn lock(buffer: &Mutex<Buffer>) -> MutexGuard<'_, Buffer> {
    buffer.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    find(haystack, needle.as_bytes()).is_some()
}

/// A program of the user, without a console window when openwrtctl itself has none.
pub fn quiet(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_much_output_keeps_the_start_and_the_end() {
        let mut b = Buffer::default();
        b.push(b"start", 8);
        b.push(&[b'x'; 3 * TAIL], 8);
        b.push(b"end", 8);
        assert!(b.overflow);
        assert_eq!(b.bytes.len(), 8 + TAIL);
        assert!(b.bytes.starts_with(b"startxxx") && b.bytes.ends_with(b"xend"));
    }
}
