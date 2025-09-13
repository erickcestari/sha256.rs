#![allow(non_snake_case)]

const H0: u32 = 0x6a09e667;
const H1: u32 = 0xbb67ae85;
const H2: u32 = 0x3c6ef372;
const H3: u32 = 0xa54ff53a;
const H4: u32 = 0x510e527f;
const H5: u32 = 0x9b05688c;
const H6: u32 = 0x1f83d9ab;
const H7: u32 = 0x5be0cd19;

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

#[inline(always)]
fn rotr(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

#[inline(always)]
fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline(always)]
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline(always)]
fn Σ0(x: u32) -> u32 {
    rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
}

#[inline(always)]
fn Σ1(x: u32) -> u32 {
    rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
}

#[inline(always)]
fn σ0(x: u32) -> u32 {
    rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
}

#[inline(always)]
fn σ1(x: u32) -> u32 {
    rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
}

#[inline]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, bytes) in block.chunks(4).take(16).enumerate() {
        w[i] = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for i in 16..64 {
        let s0 = σ0(w[i - 15]);
        let s1 = σ1(w[i - 2]);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    );

    for i in 0..64 {
        let t1 = h
            .wrapping_add(Σ1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let t2 = Σ0(a).wrapping_add(maj(a, b, c));

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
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

fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, v) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn bytes_to_state(digest: [u8; 32]) -> [u32; 8] {
    let mut s = [0u32; 8];
    for i in 0..8 {
        s[i] = u32::from_be_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]);
    }
    s
}

fn glue_padding(msg_len_bytes: usize) -> Vec<u8> {
    let bit_len = (msg_len_bytes as u64) * 8;
    let mut pad = Vec::with_capacity(1 + 64);
    pad.push(0x80);
    let rem = (msg_len_bytes + 1) % 64;
    let zero_len = if rem <= 56 { 56 - rem } else { 64 + 56 - rem };
    pad.extend(std::iter::repeat(0u8).take(zero_len));
    pad.extend_from_slice(&bit_len.to_be_bytes());
    pad
}

/// Standard SHA-256.
pub fn sha256(input: &[u8]) -> [u8; 32] {
    let mut state = [H0, H1, H2, H3, H4, H5, H6, H7];

    // padding
    let mut data = input.to_vec();
    let pad = &glue_padding(data.len());
    data.extend_from_slice(pad);

    for chunk in data.chunks(64) {
        let mut block = [0u8; 64];
        block.copy_from_slice(chunk);
        compress(&mut state, &block);
    }
    state_to_bytes(&state)
}

/// Continue SHA-256 from an existing internal state, given the total bytes already hashed.
/// `len_so_far_bytes` must include any prior message and its padding already fed to reach `state`.
pub fn sha256_continue(
    mut state: [u32; 8],
    len_so_far_bytes: usize,
    additional: &[u8],
) -> [u8; 32] {
    let mut buf = additional.to_vec();

    let total_len = len_so_far_bytes + buf.len();
    let pad = &glue_padding(total_len);
    buf.extend_from_slice(pad);

    for chunk in buf.chunks(64) {
        let mut block = [0u8; 64];
        block.copy_from_slice(chunk);
        compress(&mut state, &block);
    }
    state_to_bytes(&state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let input = b"abc";
        let expected: [u8; 32] =
            hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(sha256(input), expected);
    }

    #[test]
    fn sha256_empty() {
        let input: &[u8] = &[];
        let expected: [u8; 32] =
            hex::decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(sha256(input), expected);
    }

    #[test]
    fn double_sha256_first_bitcoin_block() {
        let input = hex::decode("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c").unwrap();
        let expected: [u8; 32] =
            hex::decode("6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(sha256(&sha256(&input)), expected);
    }

    #[test]
    fn length_extension_attack_demo() {
        // Server-secret prefix MAC: mac = SHA256(secret || msg)
        let secret_len = 16; // unknown to attacker, but attacker guesses correctly here
        let secret = vec![0x42u8; secret_len];
        let msg = b"comment=10&uid=23";
        let mac = sha256(&[secret.as_slice(), msg].concat());

        // Attacker wants to append:
        let suffix = b"&role=admin";

        // Attacker builds the glue padding the server would have added after (secret || msg)
        let gl = glue_padding(secret_len + msg.len());

        // Forge the extended message that the server will see:
        let forged_visible = [msg.as_ref(), gl.as_slice(), suffix.as_ref()].concat();

        // Convert observed mac into internal state, then continue hashing from that state.
        let iv_from_mac = bytes_to_state(mac);
        let new_len_so_far = secret_len + msg.len() + gl.len();
        let forged_mac = sha256_continue(iv_from_mac, new_len_so_far, suffix);

        // Server check (ground truth): SHA256(secret || forged_visible) must equal forged_mac
        let server_mac = sha256(&[secret.as_slice(), forged_visible.as_slice()].concat());

        assert_eq!(forged_mac, server_mac);
        assert_ne!(mac, forged_mac);
    }
}
