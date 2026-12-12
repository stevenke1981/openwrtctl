//! CRC-32 as gzip and OpenWrt's `fwtool` use it.

const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 == 1 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// The running value: start with `!0`. gzip stores its complement, `fwtool` the value itself.
pub fn update(crc: u32, data: &[u8]) -> u32 {
    data.iter().fold(crc, |c, b| {
        TABLE[((c ^ u32::from(*b)) & 0xff) as usize] ^ (c >> 8)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_value() {
        assert_eq!(!super::update(!0, b"123456789"), 0xcbf4_3926);
    }
}
