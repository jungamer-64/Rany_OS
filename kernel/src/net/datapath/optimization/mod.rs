//! RSS flow hashing and CPU affinity helpers.

const RSS_KEY: [u8; 40] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
];

const fn key_bit(key: &[u8; 40], bit: usize) -> u32 {
    if bit >= key.len() * 8 {
        0
    } else {
        ((key[bit / 8] >> (7 - bit % 8)) & 1) as u32
    }
}

const fn key_window(key: &[u8; 40], start: usize) -> u32 {
    let mut value = 0;
    let mut bit = 0;
    // LOOP_PROOF: mode=bounded; reason=Each iteration appends one bit to the 32-bit window.;
    while bit < 32 {
        value = (value << 1) | key_bit(key, start + bit);
        bit += 1;
    }
    value
}

const fn contribution_table() -> [[u32; 256]; 13] {
    let mut table = [[0; 256]; 13];
    let mut position = 0;
    // LOOP_PROOF: mode=bounded; reason=Each iteration fills one of the 13 input byte positions.;
    while position < 13 {
        let mut byte = 0;
        // LOOP_PROOF: mode=bounded; reason=Each iteration fills the entry for one of 256 byte values.;
        while byte < 256 {
            let mut hash = 0;
            let mut bit = 0;
            // LOOP_PROOF: mode=bounded; reason=Each iteration checks one of the eight bits in the byte.;
            while bit < 8 {
                if byte & (1 << (7 - bit)) != 0 {
                    hash ^= key_window(&RSS_KEY, position * 8 + bit);
                }
                bit += 1;
            }
            table[position][byte] = hash;
            byte += 1;
        }
        position += 1;
    }
    table
}

static RSS_CONTRIBUTIONS: [[u32; 256]; 13] = contribution_table();

pub struct FlowAffinity;

impl FlowAffinity {
    pub fn hash_5tuple(
        src_ip: u32,
        dst_ip: u32,
        src_port: u16,
        dst_port: u16,
        protocol: u8,
    ) -> u32 {
        let mut input = [0u8; 13];
        input[0..4].copy_from_slice(&src_ip.to_be_bytes());
        input[4..8].copy_from_slice(&dst_ip.to_be_bytes());
        input[8..10].copy_from_slice(&src_port.to_be_bytes());
        input[10..12].copy_from_slice(&dst_port.to_be_bytes());
        input[12] = protocol;
        toeplitz_hash(&input)
    }
}

#[inline]
fn toeplitz_hash(input: &[u8; 13]) -> u32 {
    input.iter().enumerate().fold(0, |hash, (index, byte)| {
        hash ^ RSS_CONTRIBUTIONS[index][usize::from(*byte)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_hash(input: &[u8; 13]) -> u32 {
        let mut result = 0;
        let mut key = u32::from_be_bytes(RSS_KEY[..4].try_into().unwrap());
        for (index, byte) in input.iter().enumerate() {
            let next = RSS_KEY.get(index + 4).copied().unwrap_or(0);
            for bit in (0..8).rev() {
                if byte & (1 << bit) != 0 {
                    result ^= key;
                }
                key = (key << 1) | (u32::from(next) >> bit & 1);
            }
        }
        result
    }

    #[test]
    fn table_lookup_matches_reference_hash() {
        let inputs = [
            [0; 13],
            [0xff; 13],
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 17],
        ];
        for input in inputs {
            assert_eq!(toeplitz_hash(&input), reference_hash(&input));
        }
    }
}
