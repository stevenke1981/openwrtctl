//! Reading tar archives as OpenWrt's `sysupgrade -b` writes them (ustar and GNU long names).
use crate::error::{Error, Result};
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink(String),
    Hardlink(String),
    /// A device, a pipe or something unknown.
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub mode: u32,
    /// Where the content is in the archive.
    pub data: Range<usize>,
}

const BLOCK: usize = 512;

/// Lists a complete archive: every checksum fits, no entry is cut off and the end mark is there.
pub fn entries(tar: &[u8]) -> Result<Vec<Entry>> {
    let mut found = Vec::new();
    let (mut long_name, mut long_link) = (None, None);
    let mut at = 0;
    loop {
        let h = tar
            .get(at..at + BLOCK)
            .ok_or_else(|| Error::failed("the archive is not complete: its end mark is missing"))?;
        if h.iter().all(|b| *b == 0) {
            if found.is_empty() {
                return Err(Error::failed("the archive is empty"));
            }
            return Ok(found);
        }
        let sum: u32 = h
            .iter()
            .enumerate()
            .map(|(i, b)| u32::from(if (148..156).contains(&i) { b' ' } else { *b }))
            .sum();
        if octal(&h[148..156]) != Some(sum as usize) {
            return Err(Error::failed(
                "this is not a tar archive, or it is damaged: a checksum does not match",
            ));
        }
        let size = octal(&h[124..136])
            .ok_or_else(|| Error::failed("the archive is damaged: a size is invalid"))?;
        let start = at + BLOCK;
        let data = start..start.saturating_add(size);
        let content = tar
            .get(data.clone())
            .ok_or_else(|| Error::failed("the archive is not complete: a file is cut off"))?;
        at = start + size.div_ceil(BLOCK) * BLOCK;
        let link = |long: &mut Option<String>| match long.take() {
            Some(l) => Ok(l),
            None => text(&h[157..257]),
        };
        let kind = match h[156] {
            b'L' => {
                long_name = Some(text(content)?);
                continue;
            }
            b'K' => {
                long_link = Some(text(content)?);
                continue;
            }
            b'0' | 0 | b'7' => Kind::File,
            b'5' => Kind::Dir,
            b'1' => Kind::Hardlink(link(&mut long_link)?),
            b'2' => Kind::Symlink(link(&mut long_link)?),
            // The path in a `pax` header would replace the one that is checked here.
            b'x' | b'g' => {
                return Err(Error::failed(
                    "the archive uses pax headers, which sysupgrade does not write",
                ));
            }
            other => Kind::Other(other),
        };
        let path = match long_name.take() {
            Some(n) => n,
            None => {
                let name = text(&h[..100])?;
                // Only POSIX archives have a prefix; GNU ones use the space otherwise.
                let prefix = if &h[257..263] == b"ustar\0" {
                    text(&h[345..500])?
                } else {
                    String::new()
                };
                if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                }
            }
        };
        long_link = None;
        found.push(Entry {
            path,
            kind,
            mode: octal(&h[100..108]).unwrap_or(0) as u32,
            data,
        });
    }
}

fn text(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec())
        .map_err(|_| Error::failed("the archive contains a file name that is not UTF-8"))
}

fn octal(field: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(field).ok()?;
    let s = s.trim_matches(['\0', ' ']);
    if s.is_empty() {
        return Some(0);
    }
    if !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    usize::from_str_radix(s, 8).ok()
}

/// Why extracting this archive to `/` would be dangerous. Empty: it is safe.
pub fn dangers(entries: &[Entry]) -> Vec<String> {
    let mut links: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut bad = Vec::new();
    for e in entries {
        let name = &e.path;
        if name.starts_with('/') {
            bad.push(format!("{name}: absolute path"));
            continue;
        }
        if name.chars().any(char::is_control) {
            bad.push(format!("{name:?}: control characters in the name"));
            continue;
        }
        let Some(path) = resolve("", name) else {
            bad.push(format!("{name}: leads outside with '..'"));
            continue;
        };
        let through = |l: &String| *l == path || path.starts_with(&format!("{l}/"));
        if links.iter().any(through) {
            bad.push(format!("{name}: would be written through a link"));
        }
        match &e.kind {
            Kind::File => files.push(path),
            Kind::Dir => {}
            Kind::Symlink(to) => {
                let folder = path.rsplit_once('/').map_or("", |(f, _)| f);
                let inside = if let Some(absolute) = to.strip_prefix('/') {
                    resolve("", absolute)
                } else {
                    resolve(folder, to)
                };
                // `/` is the root of the extraction, so "outside" means outside of what a
                // backup holds. /tmp is the usual place of generated files.
                let fine = inside.is_some_and(|i| i.starts_with("etc/") || i.starts_with("tmp/"));
                if !fine {
                    bad.push(format!("{name}: link to {to}"));
                }
                links.push(path);
            }
            Kind::Hardlink(to) => {
                if !resolve("", to).is_some_and(|t| !to.starts_with('/') && files.contains(&t)) {
                    bad.push(format!("{name}: hard link to {to}"));
                }
            }
            Kind::Other(_) => bad.push(format!("{name}: device or special file")),
        }
    }
    bad
}

/// Joins and normalises. `None` when `path` climbs or uses `..` in a way that leaves the root.
fn resolve(folder: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = folder.split('/').filter(|p| !p.is_empty()).collect();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(parts.join("/"))
}

/// Builds archives for tests.
#[cfg(test)]
pub fn build(entries: &[(&str, u8, &str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, kind, link, data) in entries {
        let mut h = [0u8; BLOCK];
        h[..path.len()].copy_from_slice(path.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[156] = *kind;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..265].copy_from_slice(b"ustar  \0");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        out.extend(h);
        out.extend(*data);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
    }
    out.extend([0; 2 * BLOCK]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_files_links_and_long_names() {
        let long = format!("etc/{}", "a".repeat(150));
        let tar = build(&[
            ("etc/config/network", b'0', "", b"config x\n"),
            ("././@LongLink", b'L', "", long.as_bytes()),
            ("etc/aaa", b'0', "", b""),
            ("etc/localtime", b'2', "/tmp/localtime", b""),
        ]);
        let e = entries(&tar).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(&tar[e[0].data.clone()], b"config x\n");
        assert_eq!(e[0].mode, 0o644);
        assert_eq!(e[1].path, long);
        assert_eq!(e[2].kind, Kind::Symlink("/tmp/localtime".into()));
        assert_eq!(dangers(&e), Vec::<String>::new());
    }

    #[test]
    fn incomplete_archives_are_errors() {
        let tar = build(&[("etc/hosts", b'0', "", &[1; 600])]);
        for end in [0, 100, 512, 1000, 1536] {
            assert!(entries(&tar[..end]).is_err(), "{end}");
        }
        let mut bad = tar.clone();
        bad[3] ^= 1;
        assert!(entries(&bad).is_err());
        assert!(entries(&[0; 1024]).is_err());
        assert!(entries(&build(&[("x", b'x', "", b"9 path=/a\n")])).is_err());
    }

    #[test]
    fn dangerous_entries() {
        let check = |list: &[(&str, u8, &str, &[u8])]| dangers(&entries(&build(list)).unwrap());
        for one in [
            ("/etc/passwd", b'0', ""),
            ("../etc/passwd", b'0', ""),
            ("etc/../../x", b'0', ""),
            ("etc/a\nb", b'0', ""),
            ("etc/x", b'2', "../../.."),
            ("etc/x", b'2', "/usr/bin"),
            ("etc/x", b'2', "/etc/../lib"),
            ("etc/x", b'1', "etc/shadow"),
            ("dev/mtd0", b'3', ""),
            ("etc/pipe", b'6', ""),
        ] {
            let found = check(&[(one.0, one.1, one.2, b"")]);
            assert_eq!(found.len(), 1, "{one:?}: {found:?}");
        }
        // A harmless link turns dangerous when something is written through it.
        let found = check(&[
            ("etc/x", b'2', "/tmp/y", b""),
            ("etc/./x/passwd", b'0', "", b"root"),
        ]);
        assert_eq!(found, ["etc/./x/passwd: would be written through a link"]);
    }
}
