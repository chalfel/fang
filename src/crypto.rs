//! SHA-256, HMAC, PBKDF2 and base64: what SCRAM-SHA-256 needs, and no more.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INITIAL: [u32; 8] =
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

fn rotr(value: u32, by: u32) -> u32 {
    (value >> by) | (value << (32 - by))
}

/// Mixes one 64-byte block, which starts at `at`, into the state.
fn compress(state: &mut [u32; 8], block: &[u8], at: usize) {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        let j = at + i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        i += 1;
    }
    while i < 64 {
        let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        i += 1;
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    let mut i = 0;
    while i < 64 {
        let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let choice = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(choice).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// The hash of `first` followed by `second`. HMAC always hashes two parts,
/// and taking both here spares it a copy.
pub fn sha256_pair(first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut state = INITIAL;
    let total = first.len() + second.len();
    let mut block = [0u8; 64];
    let mut used = 0;
    let mut part = 0;
    while part < 2 {
        let bytes = if part == 0 { first } else { second };
        let mut i = 0;
        while i < bytes.len() {
            block[used] = bytes[i];
            used += 1;
            i += 1;
            if used == 64 {
                compress(&mut state, &block, 0);
                used = 0;
            }
        }
        part += 1;
    }
    block[used] = 0x80;
    used += 1;
    if used > 56 {
        while used < 64 {
            block[used] = 0;
            used += 1;
        }
        compress(&mut state, &block, 0);
        used = 0;
    }
    while used < 56 {
        block[used] = 0;
        used += 1;
    }
    let bits = (total as u64).wrapping_mul(8).to_be_bytes();
    let mut i = 0;
    while i < 8 {
        block[56 + i] = bits[i];
        i += 1;
    }
    compress(&mut state, &block, 0);

    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let word = state[i].to_be_bytes();
        out[i * 4] = word[0];
        out[i * 4 + 1] = word[1];
        out[i * 4 + 2] = word[2];
        out[i * 4 + 3] = word[3];
        i += 1;
    }
    out
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha256_pair(bytes, &[])
}

pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    let hashed = sha256(key);
    let key = if key.len() > 64 { &hashed[..] } else { key };
    let mut i = 0;
    while i < key.len() {
        inner[i] ^= key[i];
        outer[i] ^= key[i];
        i += 1;
    }
    let digest = sha256_pair(&inner, message);
    sha256_pair(&outer, &digest)
}

/// PBKDF2-HMAC-SHA256, for one 32-byte block.
pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&[0, 0, 0, 1]);
    let mut block = hmac(password, &first);
    let mut out = block;
    let mut round = 1;
    while round < iterations {
        block = hmac(password, &block);
        let mut i = 0;
        while i < 32 {
            out[i] ^= block[i];
            i += 1;
        }
        round += 1;
    }
    out
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let group = (bytes[i] as u32) << 16 | (bytes[i + 1] as u32) << 8 | bytes[i + 2] as u32;
        out.push(ALPHABET[(group >> 18) as usize]);
        out.push(ALPHABET[(group >> 12 & 63) as usize]);
        out.push(ALPHABET[(group >> 6 & 63) as usize]);
        out.push(ALPHABET[(group & 63) as usize]);
        i += 3;
    }
    let left = bytes.len() - i;
    if left == 1 {
        let group = (bytes[i] as u32) << 16;
        out.push(ALPHABET[(group >> 18) as usize]);
        out.push(ALPHABET[(group >> 12 & 63) as usize]);
        out.extend_from_slice(b"==");
    } else if left == 2 {
        let group = (bytes[i] as u32) << 16 | (bytes[i + 1] as u32) << 8;
        out.push(ALPHABET[(group >> 18) as usize]);
        out.push(ALPHABET[(group >> 12 & 63) as usize]);
        out.push(ALPHABET[(group >> 6 & 63) as usize]);
        out.push(b'=');
    }
}

fn sextet(byte: u8) -> Option<u32> {
    if byte >= b'A' && byte <= b'Z' {
        Some((byte - b'A') as u32)
    } else if byte >= b'a' && byte <= b'z' {
        Some((byte - b'a') as u32 + 26)
    } else if byte >= b'0' && byte <= b'9' {
        Some((byte - b'0') as u32 + 52)
    } else if byte == b'+' {
        Some(62)
    } else if byte == b'/' {
        Some(63)
    } else {
        None
    }
}

/// Strict: padded, and with nothing but the alphabet.
pub fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut i = 0;
    while i < text.len() {
        let is_last = i + 4 == text.len();
        let padding = if is_last && text[i + 3] == b'=' { if text[i + 2] == b'=' { 2 } else { 1 } } else { 0 };
        let mut group = 0;
        let mut j = 0;
        while j < 4 - padding {
            group = group << 6 | sextet(text[i + j])?;
            j += 1;
        }
        group <<= 6 * padding as u32;
        out.push((group >> 16) as u8);
        if padding < 2 {
            out.push((group >> 8) as u8);
        }
        if padding < 1 {
            out.push(group as u8);
        }
        i += 4;
    }
    Some(out)
}
