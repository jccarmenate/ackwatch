//! What opens the first message of QUIC, sealed with a key that anyone can work out. It is not for
//! keeping secrets: how long it takes gives away what it does.

const SHA: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(mut message: Vec<u8>) -> [u8; 32] {
    let bits = message.len() as u64 * 8;
    message.push(0x80);
    message.resize(message.len().next_multiple_of(64), 0);
    if message.len() as u64 * 8 < bits + 72 {
        message.resize(message.len() + 64, 0);
    }
    let end = message.len() - 8;
    message[end..].copy_from_slice(&bits.to_be_bytes());

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    for block in message.as_chunks::<64>().0 {
        let mut words = [0; 64];
        for (word, bytes) in words.iter_mut().zip(block.as_chunks().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for n in 16..64 {
            let (a, b) = (words[n - 15], words[n - 2]);
            let a = a.rotate_right(7) ^ a.rotate_right(18) ^ a >> 3;
            let b = b.rotate_right(17) ^ b.rotate_right(19) ^ b >> 10;
            let more = a.wrapping_add(words[n - 7]).wrapping_add(b);
            words[n] = words[n - 16].wrapping_add(more);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (word, constant) in words.iter().zip(SHA) {
            let mixed = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let one = h.wrapping_add(mixed).wrapping_add(e & f ^ !e & g);
            let one = one.wrapping_add(constant).wrapping_add(*word);
            let mixed = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let two = mixed.wrapping_add(a & b ^ a & c ^ b & c);
            (h, g, f, e) = (g, f, e, d.wrapping_add(one));
            (d, c, b, a) = (c, b, a, one.wrapping_add(two));
        }
        for (old, new) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *old = old.wrapping_add(new);
        }
    }
    let mut hash = [0; 32];
    for (bytes, word) in hash.as_chunks_mut().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    hash
}

/// With a key of up to 64 bytes.
pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut pad = [0; 64];
    pad[..key.len()].copy_from_slice(key);
    let inside = sha256([&pad.map(|byte| byte ^ 0x36), message].concat());
    sha256([&pad.map(|byte| byte ^ 0x5c)[..], &inside].concat())
}

const BOX: [u8; 256] = {
    let mut table = [0x63; 256];
    // One is multiplied by 3 and the other divided, so each is the inverse of the other.
    let (mut p, mut q) = (1_u8, 1_u8);
    loop {
        p ^= double(p);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let turned = q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        table[p as usize] = 0x63 ^ q ^ turned;
        if p == 1 {
            break table;
        }
    }
};

/// What each byte of the first row gives its column, already through the box. Those of the other
/// rows are the same, turned.
const MIXED: [u32; 256] = {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let one = BOX[n];
        table[n] = u32::from_le_bytes([double(one), one, one, double(one) ^ one]);
        n += 1;
    }
    table
};

const fn double(byte: u8) -> u8 {
    (byte << 1) ^ ((byte >> 7) * 0x1b)
}

pub type Block = [u8; 16];

/// AES-128.
pub struct Aes([Block; 11]);

impl Aes {
    pub fn new(key: Block) -> Self {
        let mut keys = [key; 11];
        let mut extra = 1;
        for n in 1..11 {
            let last = keys[n - 1];
            let mut word = [13, 14, 15, 12].map(|at| BOX[usize::from(last[at])]);
            word[0] ^= extra;
            extra = double(extra);
            for at in 0..16 {
                word[at % 4] ^= last[at];
                keys[n][at] = word[at % 4];
            }
        }
        Self(keys)
    }

    pub fn encrypt(&self, block: Block) -> Block {
        let mut state = xor(block, self.0[0]);
        // Of each column, the byte of each row comes from another one.
        let from = |state: &Block, column, row| usize::from(state[(column + row) % 4 * 4 + row]);
        for key in &self.0[1..10] {
            let mut next = [0; 16];
            for (n, column) in next.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let rows =
                    (0..4).map(|row| MIXED[from(&state, n, row)].rotate_left(row as u32 * 8));
                *column = rows.fold(0, |all, row| all ^ row).to_le_bytes();
            }
            state = xor(next, *key);
        }
        let last = std::array::from_fn(|at| BOX[from(&state, at / 4, at % 4)]);
        xor(last, self.0[10])
    }

    /// What was sealed with GCM, if neither it nor what goes outside has been touched.
    pub fn open(&self, nonce: [u8; 12], outside: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (sealed, tag) = sealed.split_last_chunk::<16>()?;
        let key = Key::new(u128::from_be_bytes(self.encrypt([0; 16])));
        let mut sum = 0;
        for part in [outside, sealed] {
            for piece in part.chunks(16) {
                let mut block = [0; 16];
                block[..piece.len()].copy_from_slice(piece);
                sum = key.multiply(sum ^ u128::from_be_bytes(block));
            }
        }
        let lengths = ((outside.len() as u128 * 8) << 64) | (sealed.len() as u128 * 8);
        sum = key.multiply(sum ^ lengths);
        let stream = |n: u32| {
            let mut block = [0; 16];
            block[..12].copy_from_slice(&nonce);
            block[12..].copy_from_slice(&n.to_be_bytes());
            self.encrypt(block)
        };
        // Whoever sends it can seal anything, but what tries things at random (`fuzz/`) cannot.
        if xor(sum.to_be_bytes(), stream(1)) != *tag && !cfg!(fuzzing) {
            return None;
        }
        let pieces = sealed.chunks(16).zip(2..);
        let opened = pieces.flat_map(|(piece, n)| piece.iter().zip(stream(n)).map(|(a, b)| a ^ b));
        Some(opened.collect())
    }
}

fn xor(a: Block, b: Block) -> Block {
    (u128::from_ne_bytes(a) ^ u128::from_ne_bytes(b)).to_ne_bytes()
}

/// In the field of GCM, where the first bit is the smallest: the double of it.
const fn next(value: u128) -> u128 {
    (value >> 1) ^ ((value & 1) * (0xe1 << 120))
}

/// What multiplies by the key four bits at a time: the key by each of the sixteen.
struct Key([u128; 16]);

impl Key {
    fn new(key: u128) -> Self {
        let mut table = [0; 16];
        (table[8], table[4]) = (key, next(key));
        (table[2], table[1]) = (next(table[4]), next(next(table[4])));
        for n in 1..16_usize {
            let high = 1 << n.ilog2();
            table[n] = table[high] ^ table[n - high];
        }
        Self(table)
    }

    fn multiply(&self, value: u128) -> u128 {
        /// What comes back of the four bits that go out.
        const BACK: [u128; 16] = {
            let mut table = [0; 16];
            let mut n = 0;
            while n < 16 {
                table[n] = next(next(next(next(n as u128))));
                n += 1;
            }
            table
        };
        (0..32).fold(0, |product, n| {
            let four = (value >> (4 * n) & 15) as usize;
            product >> 4 ^ BACK[(product & 15) as usize] ^ self.0[four]
        })
    }
}
