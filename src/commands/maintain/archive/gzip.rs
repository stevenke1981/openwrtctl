//! gzip decompression (RFC 1951 and 1952). Configuration backups are small, so this favours
//! strictness over speed: a cut-off or damaged file is always an error.
use crate::error::{Error, Result};
use crate::firmware::crc32;

/// Decompresses one complete gzip file. `limit` bounds the result.
pub fn gunzip(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    let start = header(data)?;
    let mut bits = Bits {
        data,
        at: start,
        hold: 0,
        held: 0,
    };
    let out = inflate(&mut bits, limit)?;
    let tail = data.get(bits.at..).unwrap_or_default();
    let (Some(crc), Some(size)) = (le32(tail, 0), le32(tail, 4)) else {
        return Err(cut_off());
    };
    if crc != !crc32::update(!0, &out) || size != out.len() as u32 {
        return Err(damaged("its checksum does not match"));
    }
    if tail.len() > 8 {
        return Err(damaged("there is other data after its end"));
    }
    Ok(out)
}

fn cut_off() -> Error {
    damaged("it ends too early")
}

fn damaged(why: &str) -> Error {
    Error::failed(format!("the gzip archive is damaged: {why}"))
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// Where the compressed data starts.
fn header(d: &[u8]) -> Result<usize> {
    if !d.starts_with(&[0x1f, 0x8b, 8]) {
        return Err(Error::failed("this is not a gzip archive"));
    }
    let flags = *d.get(3).ok_or_else(cut_off)?;
    let mut at = 10;
    if flags & 4 != 0 {
        let field = d.get(at..at + 2).ok_or_else(cut_off)?;
        at += 2 + usize::from(u16::from_le_bytes([field[0], field[1]]));
    }
    // File name, then comment.
    for flag in [8, 16] {
        if flags & flag != 0 {
            let rest = d.get(at..).ok_or_else(cut_off)?;
            at += 1 + rest.iter().position(|b| *b == 0).ok_or_else(cut_off)?;
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    Ok(at)
}

struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    hold: u32,
    held: u32,
}

impl Bits<'_> {
    fn take(&mut self, n: u32) -> Result<usize> {
        while self.held < n {
            let byte = *self.data.get(self.at).ok_or_else(cut_off)?;
            self.at += 1;
            self.hold |= u32::from(byte) << self.held;
            self.held += 8;
        }
        let value = self.hold & ((1 << n) - 1);
        self.hold >>= n;
        self.held -= n;
        Ok(value as usize)
    }
}

/// A canonical Huffman code: how many codes have each length, and the symbols in code order.
struct Code {
    count: [u16; 16],
    symbols: Vec<u16>,
}

impl Code {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; 16];
        for l in lengths {
            count[usize::from(*l)] += 1;
        }
        count[0] = 0;
        let mut free = 1i32;
        for n in &count[1..] {
            free = free * 2 - i32::from(*n);
            if free < 0 {
                return Err(damaged("a code table is invalid"));
            }
        }
        let mut symbols = Vec::with_capacity(lengths.len());
        for length in 1..16 {
            let of_length = lengths.iter().enumerate().filter(|(_, l)| **l == length);
            symbols.extend(of_length.map(|(s, _)| s as u16));
        }
        Ok(Code { count, symbols })
    }
    fn read(&self, bits: &mut Bits) -> Result<usize> {
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for count in &self.count[1..] {
            let count = usize::from(*count);
            code |= bits.take(1)?;
            if code < first + count {
                return Ok(usize::from(self.symbols[index + code - first]));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(damaged("it contains an unknown code"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// The order in which a block lists the lengths of its length codes.
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn inflate(bits: &mut Bits, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored(bits, &mut out)?,
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                compressed(
                    bits,
                    &mut out,
                    limit,
                    &Code::new(&lengths)?,
                    &Code::new(&[5; 30])?,
                )?;
            }
            2 => {
                let (literals, distances) = tables(bits)?;
                compressed(bits, &mut out, limit, &literals, &distances)?;
            }
            _ => return Err(damaged("it contains an unknown block")),
        }
        if out.len() > limit {
            return Err(Error::failed(format!(
                "the archive unpacks to more than {limit} bytes"
            )));
        }
        if last {
            return Ok(out);
        }
    }
}

fn stored(bits: &mut Bits, out: &mut Vec<u8>) -> Result<()> {
    // `take` never holds a whole unread byte, so dropping the held bits aligns to the next one.
    (bits.hold, bits.held) = (0, 0);
    let size = bits.take(16)?;
    if size != !bits.take(16)? & 0xffff {
        return Err(damaged("a block size is wrong"));
    }
    let block = bits.data.get(bits.at..bits.at + size).ok_or_else(cut_off)?;
    out.extend_from_slice(block);
    bits.at += size;
    Ok(())
}

fn tables(bits: &mut Bits) -> Result<(Code, Code)> {
    let literals = bits.take(5)? + 257;
    let distances = bits.take(5)? + 1;
    let codes = bits.take(4)? + 4;
    let mut lengths = [0u8; 19];
    for place in &ORDER[..codes] {
        lengths[*place] = bits.take(3)? as u8;
    }
    let code = Code::new(&lengths)?;
    let mut lengths: Vec<u8> = Vec::with_capacity(literals + distances);
    while lengths.len() < literals + distances {
        let (value, times) = match code.read(bits)? {
            16 => {
                let previous = lengths
                    .last()
                    .ok_or_else(|| damaged("a table is invalid"))?;
                (*previous, 3 + bits.take(2)?)
            }
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            length => (length as u8, 1),
        };
        lengths.extend(std::iter::repeat_n(value, times));
    }
    if lengths.len() != literals + distances || lengths[256] == 0 {
        return Err(damaged("a table is invalid"));
    }
    Ok((
        Code::new(&lengths[..literals])?,
        Code::new(&lengths[literals..])?,
    ))
}

fn compressed(
    bits: &mut Bits,
    out: &mut Vec<u8>,
    limit: usize,
    literals: &Code,
    distances: &Code,
) -> Result<()> {
    while out.len() <= limit {
        let symbol = literals.read(bits)?;
        match symbol {
            0..=255 => out.push(symbol as u8),
            256 => return Ok(()),
            _ => {
                let (base, extra) = entry(&LENGTH_BASE, &LENGTH_EXTRA, symbol - 257)?;
                let length = base + bits.take(extra)?;
                let symbol = distances.read(bits)?;
                let (base, extra) = entry(&DISTANCE_BASE, &DISTANCE_EXTRA, symbol)?;
                let distance = base + bits.take(extra)?;
                let from = out
                    .len()
                    .checked_sub(distance)
                    .ok_or_else(|| damaged("it refers to data before its start"))?;
                // The copy may overlap what it writes.
                for i in from..from + length {
                    out.push(out[i]);
                }
            }
        }
    }
    Ok(())
}

fn entry(base: &[u16], extra: &[u8], i: usize) -> Result<(usize, u32)> {
    match (base.get(i), extra.get(i)) {
        (Some(b), Some(e)) => Ok((usize::from(*b), u32::from(*e))),
        _ => Err(damaged("it contains an unknown code")),
    }
}

/// Wraps data in stored blocks, for test archives.
#[cfg(test)]
pub fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let blocks: Vec<&[u8]> = data.chunks(0xffff).collect();
    for (i, b) in blocks.iter().enumerate() {
        out.push(u8::from(i + 1 == blocks.len()));
        out.extend((b.len() as u16).to_le_bytes());
        out.extend((!(b.len() as u16)).to_le_bytes());
        out.extend(*b);
    }
    out.extend((!crc32::update(!0, data)).to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `gzip -9n` of `expected()`: a dynamic block.
    const DYNAMIC: &str = "1f8b080000000000020a55cebb6d03410c00d1dc555c09cb3f5990041810e4fe3363b5178cb299ecbd7edf8f6b5d7fcf6bfdbc768fcc3e39d7d6fbf45c45edb37359b9cfcfc5c4beb84f7c5f9e73b37d75ce42f7f5392dd937e7643e16b931b20ee6d6e80723b766bce0ee4cb8ab83eee574abd1ed0ab7a7c06dbde0d619baa5e9b6a23b92eca9a0bbc7e916a3db14ee0c813b6ac1ed3d74afa65b8b6e4fb82503ee76b2ed4badfaa57681ba72419d3550c734d552545b426d11506b39d43246b528d426544f2cba3b87eeeaa67b15dd9a747bc0ede9705b1bdd4be95639ee7f0f7a239c4c030000";
    /// `gzip -n` of `hello hello hello\n`: a fixed block.
    const FIXED: &str = "1f8b080000000000000acb48cdc9c957c840905c003b7c8adf12000000";

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }
    fn expected() -> Vec<u8> {
        (0..60)
            .flat_map(|i| format!("line {} of {}\n", i * 7919 % 1000, i % 13).into_bytes())
            .collect()
    }

    #[test]
    fn every_block_type() {
        assert_eq!(gunzip(&bytes(DYNAMIC), 1 << 20).unwrap(), expected());
        assert_eq!(
            gunzip(&bytes(FIXED), 1 << 20).unwrap(),
            b"hello hello hello\n"
        );
        let long = vec![7u8; 200_000];
        assert_eq!(gunzip(&gzip_stored(&long), 1 << 20).unwrap(), long);
    }

    #[test]
    fn a_damaged_file_is_never_accepted() {
        let good = bytes(DYNAMIC);
        for end in 0..good.len() {
            assert!(gunzip(&good[..end], 1 << 20).is_err(), "cut at {end}");
        }
        for at in 10..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 0x10;
            assert!(
                gunzip(&bad, 1 << 20).map_or(true, |d| d == expected()),
                "byte {at}"
            );
        }
        let mut more = good.clone();
        more.push(0);
        assert!(gunzip(&more, 1 << 20).is_err());
        assert!(gunzip(&good, 100).is_err(), "limit");
    }
}
