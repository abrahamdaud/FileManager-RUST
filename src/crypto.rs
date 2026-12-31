//! Kriptografi tanpa crate luar. Diverifikasi dengan test vector resmi di bawah.
//! - Format aplikasi: PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 (RFC 8439)
//! - Format OpenSSL: `openssl enc -aes-256-cbc -pbkdf2` (hanya dekripsi)

use std::io::Read;

pub const MAGIC: &[u8; 8] = b"RFMENC1\0";
const HEADER: usize = 8 + 4 + 16 + 12;
const ITERATIONS: u32 = 600_000;
const MAX_ITERATIONS: u32 = 5_000_000;

// ---------- SHA-256 / PBKDF2 ----------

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

#[derive(Clone)]
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            len: 0,
        }
    }

    fn compress(&mut self) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(self.buf[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, v) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *x = x.wrapping_add(v);
        }
    }

    fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.buf[(self.len % 64) as usize] = byte;
            self.len += 1;
            if self.len % 64 == 0 {
                self.compress();
            }
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.len * 8;
        self.update(&[0x80]);
        while self.len % 64 != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (chunk, v) in out.chunks_mut(4).zip(self.h) {
            chunk.copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}

pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut key = [0u8; 64];
    if password.len() > 64 {
        let mut s = Sha256::new();
        s.update(password);
        key[..32].copy_from_slice(&s.finish());
    } else {
        key[..password.len()].copy_from_slice(password);
    }
    let mut inner = Sha256::new();
    inner.update(&key.map(|b| b ^ 0x36));
    let mut outer = Sha256::new();
    outer.update(&key.map(|b| b ^ 0x5c));

    let hmac = |a: &[u8], b: &[u8]| {
        let mut i = inner.clone();
        i.update(a);
        i.update(b);
        let mut o = outer.clone();
        o.update(&i.finish());
        o.finish()
    };

    for (n, block) in out.chunks_mut(32).enumerate() {
        let mut u = hmac(salt, &(n as u32 + 1).to_be_bytes());
        let mut t = u;
        for _ in 1..iterations {
            u = hmac(&u, &[]);
            for (x, y) in t.iter_mut().zip(u) {
                *x ^= y;
            }
        }
        block.copy_from_slice(&t[..block.len()]);
    }
}

// ---------- ChaCha20-Poly1305 ----------

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        s[4 + i] = le32(&key[i * 4..]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = le32(&nonce[i * 4..]);
    }
    let mut w = s;
    for _ in 0..10 {
        quarter(&mut w, 0, 4, 8, 12);
        quarter(&mut w, 1, 5, 9, 13);
        quarter(&mut w, 2, 6, 10, 14);
        quarter(&mut w, 3, 7, 11, 15);
        quarter(&mut w, 0, 5, 10, 15);
        quarter(&mut w, 1, 6, 11, 12);
        quarter(&mut w, 2, 7, 8, 13);
        quarter(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&w[i].wrapping_add(s[i]).to_le_bytes());
    }
    out
}

fn chacha_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha_block(key, i as u32 + 1, nonce);
        for (d, k) in chunk.iter_mut().zip(ks) {
            *d ^= k;
        }
    }
}

/// Poly1305 atas pesan yang panjangnya kelipatan 16 (selalu benar untuk AEAD).
fn poly1305(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let r = [
        (le32(&key[0..]) & 0x3ffffff) as u64,
        ((le32(&key[3..]) >> 2) & 0x3ffff03) as u64,
        ((le32(&key[6..]) >> 4) & 0x3ffc0ff) as u64,
        ((le32(&key[9..]) >> 6) & 0x3f03fff) as u64,
        ((le32(&key[12..]) >> 8) & 0x00fffff) as u64,
    ];
    let mut h = [0u64; 5];
    for block in msg.chunks_exact(16) {
        h[0] += (le32(&block[0..]) & 0x3ffffff) as u64;
        h[1] += ((le32(&block[3..]) >> 2) & 0x3ffffff) as u64;
        h[2] += ((le32(&block[6..]) >> 4) & 0x3ffffff) as u64;
        h[3] += ((le32(&block[9..]) >> 6) & 0x3ffffff) as u64;
        h[4] += ((le32(&block[12..]) >> 8) | (1 << 24)) as u64;
        let mut d = [0u64; 5];
        for i in 0..5 {
            for j in 0..5 {
                let factor = if j <= i { r[i - j] } else { r[5 + i - j] * 5 };
                d[i] += h[j] * factor;
            }
        }
        let mut carry = 0;
        for i in 0..5 {
            d[i] += carry;
            carry = d[i] >> 26;
            h[i] = d[i] & 0x3ffffff;
        }
        h[0] += carry * 5;
        h[1] += h[0] >> 26;
        h[0] &= 0x3ffffff;
    }
    // reduksi penuh modulo 2^130 - 5
    let mut carry = 0;
    for i in 1..5 {
        h[i] += carry;
        carry = h[i] >> 26;
        h[i] &= 0x3ffffff;
    }
    h[0] += carry * 5;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffff;

    let mut g = [0u64; 5];
    let mut c = 5;
    for i in 0..5 {
        g[i] = h[i] + c;
        c = g[i] >> 26;
        g[i] &= 0x3ffffff;
    }
    let mask = 0u64.wrapping_sub(c); // c = 1 jika h >= p
    for i in 0..5 {
        h[i] = (h[i] & !mask) | (g[i] & mask);
    }

    let words = [
        (h[0] | (h[1] << 26)) as u32,
        ((h[1] >> 6) | (h[2] << 20)) as u32,
        ((h[2] >> 12) | (h[3] << 14)) as u32,
        ((h[3] >> 18) | (h[4] << 8)) as u32,
    ];
    let mut out = [0u8; 16];
    let mut f = 0u64;
    for i in 0..4 {
        f = words[i] as u64 + le32(&key[16 + i * 4..]) as u64 + (f >> 32);
        out[i * 4..i * 4 + 4].copy_from_slice(&(f as u32).to_le_bytes());
    }
    out
}

fn tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let otk = chacha_block(key, 0, nonce);
    let mut m = Vec::with_capacity(aad.len() + ct.len() + 48);
    for part in [aad, ct] {
        m.extend_from_slice(part);
        m.resize(m.len().div_ceil(16) * 16, 0);
    }
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    poly1305(&otk[..32], &m)
}

// ---------- Format file aplikasi ----------

fn random(buf: &mut [u8]) -> Result<(), String> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|e| format!("Gagal membuat angka acak: {e}"))
}

pub fn encrypt(password: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    random(&mut salt)?;
    random(&mut nonce)?;
    let mut out = Vec::with_capacity(HEADER + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&ITERATIONS.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let mut key = [0u8; 32];
    pbkdf2(password, &salt, ITERATIONS, &mut key);
    out.extend_from_slice(plain);
    chacha_xor(&key, &nonce, &mut out[HEADER..]);
    let t = tag(&key, &nonce, &out[..HEADER], &out[HEADER..]);
    out.extend_from_slice(&t);
    Ok(out)
}

fn decrypt_rfm(password: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < HEADER + 16 {
        return Err("File terenkripsi rusak (terlalu pendek)".into());
    }
    let iterations = le32(&data[8..]);
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err("Header file tidak valid".into());
    }
    let nonce: [u8; 12] = data[28..40].try_into().unwrap();
    let mut key = [0u8; 32];
    pbkdf2(password, &data[12..28], iterations, &mut key);
    let (body, found) = data.split_at(data.len() - 16);
    let expected = tag(&key, &nonce, &body[..HEADER], &body[HEADER..]);
    // perbandingan waktu-konstan
    if expected.iter().zip(found).fold(0, |acc, (a, b)| acc | (a ^ b)) != 0 {
        return Err("Password salah, atau file sudah diubah/rusak".into());
    }
    let mut plain = body[HEADER..].to_vec();
    chacha_xor(&key, &nonce, &mut plain);
    Ok(plain)
}

// ---------- AES-256-CBC (format OpenSSL) ----------

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
        i += 1;
    }
    p
}

const fn sbox_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        // invers di GF(2^8) = x^254
        let mut inv = 1u8;
        let mut n = 0;
        while n < 254 {
            inv = gmul(inv, x as u8);
            n += 1;
        }
        t[x] = inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63;
        x += 1;
    }
    t
}

const fn inverse_table(s: [u8; 256]) -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        t[s[x] as usize] = x as u8;
        x += 1;
    }
    t
}

const fn mul_table(k: u8) -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        t[x] = gmul(x as u8, k);
        x += 1;
    }
    t
}

static SBOX: [u8; 256] = sbox_table();
static INV_SBOX: [u8; 256] = inverse_table(sbox_table());
static M9: [u8; 256] = mul_table(9);
static M11: [u8; 256] = mul_table(11);
static M13: [u8; 256] = mul_table(13);
static M14: [u8; 256] = mul_table(14);

fn expand_key(key: &[u8]) -> [u8; 240] {
    let mut w = [0u8; 240];
    w[..32].copy_from_slice(&key[..32]);
    let mut rcon = 1u8;
    for i in 8..60 {
        let mut t: [u8; 4] = w[(i - 1) * 4..i * 4].try_into().unwrap();
        if i % 8 == 0 {
            t.rotate_left(1);
            t = t.map(|b| SBOX[b as usize]);
            t[0] ^= rcon;
            rcon = gmul(rcon, 2);
        } else if i % 8 == 4 {
            t = t.map(|b| SBOX[b as usize]);
        }
        for j in 0..4 {
            w[i * 4 + j] = w[(i - 8) * 4 + j] ^ t[j];
        }
    }
    w
}

fn add_round_key(s: &mut [u8; 16], w: &[u8; 240], round: usize) {
    for i in 0..16 {
        s[i] ^= w[round * 16 + i];
    }
}

fn aes_decrypt_block(block: &[u8], w: &[u8; 240]) -> [u8; 16] {
    let mut s: [u8; 16] = block.try_into().unwrap();
    add_round_key(&mut s, w, 14);
    for round in (0..14).rev() {
        let old = s;
        for r in 0..4 {
            for c in 0..4 {
                s[r + 4 * ((c + r) % 4)] = INV_SBOX[old[r + 4 * c] as usize];
            }
        }
        add_round_key(&mut s, w, round);
        if round > 0 {
            for col in s.chunks_mut(4) {
                let [a, b, c, d] = [col[0], col[1], col[2], col[3]].map(|x| x as usize);
                col[0] = M14[a] ^ M11[b] ^ M13[c] ^ M9[d];
                col[1] = M9[a] ^ M14[b] ^ M11[c] ^ M13[d];
                col[2] = M13[a] ^ M9[b] ^ M14[c] ^ M11[d];
                col[3] = M11[a] ^ M13[b] ^ M9[c] ^ M14[d];
            }
        }
    }
    s
}

fn decrypt_openssl(password: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 32 || (data.len() - 16) % 16 != 0 {
        return Err("File OpenSSL rusak, atau bukan AES-256-CBC".into());
    }
    let mut keyiv = [0u8; 48];
    pbkdf2(password, &data[8..16], 10_000, &mut keyiv);
    let w = expand_key(&keyiv[..32]);
    let mut prev: [u8; 16] = keyiv[32..].try_into().unwrap();
    let mut plain = Vec::with_capacity(data.len() - 16);
    for block in data[16..].chunks_exact(16) {
        let d = aes_decrypt_block(block, &w);
        plain.extend(d.iter().zip(prev).map(|(a, b)| a ^ b));
        prev = block.try_into().unwrap();
    }
    let pad = *plain.last().unwrap() as usize;
    let valid = (1..=16).contains(&pad) && plain[plain.len() - pad..].iter().all(|&b| b as usize == pad);
    if !valid {
        return Err("Password salah, atau cipher/opsinya berbeda (yang didukung: -aes-256-cbc -pbkdf2)".into());
    }
    plain.truncate(plain.len() - pad);
    Ok(plain)
}

pub fn decrypt(password: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.starts_with(MAGIC) {
        decrypt_rfm(password, data)
    } else if data.starts_with(b"Salted__") {
        decrypt_openssl(password, data)
    } else {
        Err("Jenis enkripsi ini belum bisa dibuka di aplikasi".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn pbkdf2_vectors() {
        let mut out = [0u8; 32];
        pbkdf2(b"password", b"salt", 1, &mut out);
        assert_eq!(hex(&out), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        pbkdf2(b"password", b"salt", 4096, &mut out);
        assert_eq!(hex(&out), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }

    #[test]
    fn rfc8439_aead_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha_xor(&key, &nonce, &mut data);
        assert_eq!(hex(&data[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        assert_eq!(hex(&tag(&key, &nonce, &aad, &data)), "1ae10b594f09e26a7e902ecbd0600691");
    }

    #[test]
    fn fips197_aes256_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let ct = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        assert_eq!(hex(&aes_decrypt_block(&ct, &expand_key(&key))), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn roundtrip_wrong_password_and_tamper() {
        for len in [0usize, 1, 63, 64, 65, 5000] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let enc = encrypt(b"rahasia-123", &plain).unwrap();
            assert_eq!(decrypt(b"rahasia-123", &enc).unwrap(), plain);
        }
        let mut enc = encrypt(b"rahasia-123", b"halo").unwrap();
        assert!(decrypt(b"salah", &enc).is_err());
        enc[HEADER] ^= 1;
        assert!(decrypt(b"rahasia-123", &enc).is_err());
    }
}
