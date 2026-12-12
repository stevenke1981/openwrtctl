//! Moving files to and from the router in pieces, checked with SHA-256 on both sides.
use crate::error::{Error, Result};
use crate::firmware::{parse_sha256, sha256};
use crate::router::{Exec, Router};

/// A connection carries up to 16 MiB per answer; slow links should also not hit a timeout.
const CHUNK: usize = 4 << 20;
const DD_BLOCK: usize = 64 << 10;
const CHUNK_TIMEOUT: u64 = 300;

/// A folder in /tmp that only root can read. It is removed when this goes out of scope.
pub struct TempDir<'a> {
    router: &'a dyn Router,
    path: String,
    keep: bool,
}

impl<'a> TempDir<'a> {
    pub fn create(router: &'a dyn Router) -> Result<Self> {
        let exec = Exec::write(["mktemp", "-d", "/tmp/openwrtctl.XXXXXX"]);
        let out = router.exec(&exec)?.ok("mktemp")?.text();
        let path = out.trim().to_string();
        // It is given to `rm -rf` later.
        let suffix = path.strip_prefix("/tmp/openwrtctl.").unwrap_or_default();
        if suffix.len() < 6 || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::failed(format!(
                "mktemp on the router answered {path:?}"
            )));
        }
        Ok(TempDir {
            router,
            path,
            keep: false,
        })
    }
    pub fn file(&self, name: &str) -> String {
        format!("{}/{name}", self.path)
    }
    /// Leaves the folder there: the router is about to restart, which empties /tmp.
    pub fn keep(&mut self) {
        self.keep = true;
    }
    /// Copies `data` to a file in this folder and returns its path.
    pub fn upload(&self, name: &str, data: &[u8], progress: &dyn Fn(usize)) -> Result<String> {
        let path = self.file(name);
        let mut done = 0;
        for chunk in data.chunks(CHUNK) {
            let script = if done == 0 {
                r#"cat > "$1""#
            } else {
                r#"cat >> "$1""#
            };
            let exec = Exec::write(["sh", "-c", script, "sh", &path])
                .stdin(chunk)
                .timeout(CHUNK_TIMEOUT);
            self.router.exec(&exec)?.ok("writing to /tmp")?;
            done += chunk.len();
            progress(done);
        }
        let there = self.checksum(&path)?;
        if there != sha256(data) {
            return Err(Error::failed(
                "the file arrived damaged on the router: its checksum is different",
            ));
        }
        Ok(path)
    }
    /// Reads a file of this folder.
    pub fn download(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.file(name);
        let exec = Exec::read(["sh", "-c", r#"wc -c < "$1""#, "sh", &path]);
        let out = self.router.exec(&exec)?.ok("wc")?.text();
        let size: usize = out
            .trim()
            .parse()
            .map_err(|_| Error::failed("the router did not say how large the file is"))?;
        let mut data = Vec::with_capacity(size.min(CHUNK));
        while data.len() < size {
            let script = r#"dd if="$1" bs="$2" skip="$3" count="$4" 2>/dev/null"#;
            let blocks = [DD_BLOCK, data.len() / DD_BLOCK, CHUNK / DD_BLOCK].map(|n| n.to_string());
            let mut argv = vec!["sh", "-c", script, "sh", &path];
            argv.extend(blocks.iter().map(String::as_str));
            let exec = Exec::read(argv).timeout(CHUNK_TIMEOUT);
            let part = self.router.exec(&exec)?.ok("dd")?.stdout;
            let expected = (size - data.len()).min(CHUNK);
            if part.len() != expected {
                return Err(Error::failed(format!(
                    "the router sent {} of {expected} bytes",
                    part.len()
                )));
            }
            data.extend(part);
        }
        if self.checksum(&path)? != sha256(&data) {
            return Err(Error::failed(
                "the file arrived damaged: its checksum is different on the router",
            ));
        }
        Ok(data)
    }
    fn checksum(&self, path: &str) -> Result<String> {
        let exec = Exec::read(["sha256sum", path]).timeout(CHUNK_TIMEOUT);
        let out = self.router.exec(&exec)?.ok("sha256sum")?.text();
        parse_sha256(out.split_whitespace().next().unwrap_or_default())
            .map_err(|_| Error::failed("sha256sum on the router gave no checksum"))
    }
}

impl Drop for TempDir<'_> {
    fn drop(&mut self) {
        if !self.keep {
            // Nothing more can be done when this fails; a restart clears /tmp.
            let _ = self
                .router
                .exec(&Exec::write(["rm", "-rf", "--", &self.path]));
        }
    }
}

/// A fake /tmp with the programs used above.
#[cfg(test)]
pub mod fake {
    use super::*;
    use crate::router::ExecOutput;
    use crate::testing::FakeRouter;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    pub type Files = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

    /// `damage` flips a bit of everything that is uploaded.
    pub fn tmp(router: FakeRouter, damage: bool) -> (FakeRouter, Files) {
        let files = Files::default();
        let shared = files.clone();
        let router = router.handle_exec(move |e| {
            let mut files = shared.lock().unwrap();
            let args: Vec<&str> = e.argv.iter().map(String::as_str).collect();
            let stdout = match args[..] {
                ["mktemp", ..] => b"/tmp/openwrtctl.a1B2c3\n".to_vec(),
                ["sha256sum", path] => {
                    format!("{}  {path}\n", sha256(files.get(path)?)).into_bytes()
                }
                ["rm", "-rf", "--", path] => {
                    files.retain(|f, _| !f.starts_with(path));
                    vec![]
                }
                ["sh", "-c", script, "sh", path, ref rest @ ..] => {
                    if script.starts_with("cat") {
                        let mut data = e.stdin.clone();
                        if damage {
                            data[0] ^= 1;
                        }
                        let file = files.entry(path.to_string()).or_default();
                        if !script.contains(">>") {
                            file.clear();
                        }
                        file.extend(data);
                        vec![]
                    } else if script.starts_with("wc") {
                        files.get(path)?.len().to_string().into_bytes()
                    } else if script.starts_with("dd") {
                        let n: Vec<usize> = rest.iter().map(|n| n.parse().unwrap()).collect();
                        let file = files.get(path)?.iter().copied();
                        file.skip(n[0] * n[1]).take(n[0] * n[2]).collect()
                    } else {
                        return None;
                    }
                }
                _ => return None,
            };
            Some(Ok(ExecOutput {
                stdout,
                ..Default::default()
            }))
        });
        (router, files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeRouter, Sent};

    #[test]
    fn large_files_travel_in_pieces() {
        let (r, files) = fake::tmp(FakeRouter::new(), false);
        let data: Vec<u8> = (0..CHUNK * 2 + 12345).map(|i| (i % 251) as u8).collect();
        {
            let t = TempDir::create(&r).unwrap();
            let path = t.upload("x.bin", &data, &|_| ()).unwrap();
            assert_eq!(path, "/tmp/openwrtctl.a1B2c3/x.bin");
            assert!(t.download("x.bin").unwrap() == data);
            let sent = r.sent();
            let largest = sent.iter().map(|s| match s {
                Sent::Exec(e) => e.stdin.len(),
                Sent::Call(_) => 0,
            });
            assert_eq!(largest.max(), Some(CHUNK));
        }
        assert!(files.lock().unwrap().is_empty(), "cleaned up");
    }

    #[test]
    fn a_damaged_upload_is_noticed() {
        let (r, _) = fake::tmp(FakeRouter::new(), true);
        let t = TempDir::create(&r).unwrap();
        let e = t.upload("x", b"data", &|_| ()).unwrap_err();
        assert!(e.to_string().contains("damaged"), "{e}");
    }

    #[test]
    fn a_strange_folder_is_never_removed() {
        for answer in [
            "",
            "/tmp",
            "/tmp/openwrtctl.",
            "/tmp/openwrtctl.a/../..",
            "/",
        ] {
            let r = FakeRouter::new().handle_exec(move |e| {
                (e.argv[0] == "mktemp").then(|| {
                    Ok(crate::router::ExecOutput {
                        stdout: answer.into(),
                        ..Default::default()
                    })
                })
            });
            assert!(TempDir::create(&r).is_err(), "{answer:?}");
            assert_eq!(r.writes().len(), 1, "only mktemp");
        }
    }
}
