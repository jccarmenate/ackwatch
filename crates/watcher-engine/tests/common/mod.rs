//! Synthetic in-memory captures, written by hand so as not to depend on the reader.
#![allow(dead_code)] // each test binary uses only a part

pub const THREE: &[(u64, usize)] = &[(1_000_000, 60), (1_000_500, 1514), (2_250_000, 42)];

fn put(out: &mut Vec<u8>, words: &[u32]) {
    for word in words {
        out.extend(word.to_le_bytes());
    }
}

/// Classic pcap, Ethernet, microseconds. Each packet is (ts_us, length).
pub fn pcap_bytes(packets: &[(u64, usize)]) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, &[0xa1b2_c3d4, 0x0004_0002, 0, 0, 65_535, 1]);
    for &(ts_us, len) in packets {
        let (sec, usec) = ((ts_us / 1_000_000) as u32, (ts_us % 1_000_000) as u32);
        put(&mut out, &[sec, usec, len as u32, len as u32]);
        out.extend(vec![0; len]);
    }
    out
}

/// pcapng with one Ethernet interface and the default resolution (microseconds).
pub fn pcapng_bytes(packets: &[(u64, usize)]) -> Vec<u8> {
    pcapng(packets, &[])
}

/// Same, but the interface declares `if_tsresol`; times are in those units.
pub fn pcapng_bytes_tsresol(packets: &[(u64, usize)], tsresol: u8) -> Vec<u8> {
    pcapng(packets, &[0x0001_0009, tsresol.into(), 0])
}

fn pcapng(packets: &[(u64, usize)], interface_options: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, &[0x0a0d_0d0a, 28, 0x1a2b_3c4d, 1, !0, !0, 28]);
    let idb_len = 20 + 4 * interface_options.len() as u32;
    put(&mut out, &[1, idb_len, 1, 65_535]);
    put(&mut out, interface_options);
    put(&mut out, &[idb_len]);
    for &(ts, len) in packets {
        let padded = len.next_multiple_of(4);
        let block_len = 32 + padded as u32;
        let (high, low) = ((ts >> 32) as u32, ts as u32);
        put(
            &mut out,
            &[6, block_len, 0, high, low, len as u32, len as u32],
        );
        out.extend(vec![0; padded]);
        put(&mut out, &[block_len]);
    }
    out
}
