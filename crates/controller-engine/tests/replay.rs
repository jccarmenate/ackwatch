mod common;

use common::{THREE, pcap_bytes, pcapng_bytes, pcapng_bytes_tsresol};
use controller_engine::{
    replay::{PcapFileSource, Saved},
    source::{RawPacket, SourceError},
};

fn read_all(bytes: &[u8]) -> Vec<RawPacket> {
    let mut source = PcapFileSource::from_reader(bytes).unwrap();
    let mut next = || source.next_saved().unwrap();
    let packet = |saved: Saved| {
        assert_eq!(saved.link, 1, "Ethernet");
        saved.raw
    };
    std::iter::from_fn(|| next().map(packet)).collect()
}

fn assert_is_three(packets: &[RawPacket]) {
    let seen: Vec<_> = packets.iter().map(|p| (p.ts_us, p.data.len())).collect();
    assert_eq!(seen, THREE);
}

#[test]
fn reads_all_packets_in_order() {
    assert_is_three(&read_all(&pcap_bytes(THREE)));
}

#[test]
fn reads_pcapng() {
    assert_is_three(&read_all(&pcapng_bytes(THREE)));
}

#[test]
fn pcapng_honours_the_declared_time_resolution() {
    let nanos = pcapng_bytes_tsresol(&[(1_700_000_000_123_456_789, 60)], 9);
    assert_eq!(read_all(&nanos)[0].ts_us, 1_700_000_000_123_456);

    let binary = pcapng_bytes_tsresol(&[(3 << 9, 60)], 0x80 | 10); // 1.5 s in 2^-10
    assert_eq!(read_all(&binary)[0].ts_us, 1_500_000);
}

#[test]
fn packet_longer_than_the_snap_length_is_kept() {
    let mut bytes = pcap_bytes(&[(1_000_000, 60)]);
    bytes[16..20].copy_from_slice(&96u32.to_le_bytes()); // snaplen
    bytes[36..40].copy_from_slice(&1514u32.to_le_bytes()); // orig_len
    let packets = read_all(&bytes);
    assert_eq!((packets[0].orig_len, packets[0].data.len()), (1514, 60));
}

#[test]
fn empty_capture_yields_none() {
    assert!(read_all(&pcap_bytes(&[])).is_empty());
}

#[test]
fn truncated_file_is_an_error_not_a_panic() {
    for mut bytes in [pcap_bytes(THREE), pcapng_bytes(THREE)] {
        bytes.truncate(bytes.len() - 10);
        let mut source = PcapFileSource::from_reader(&bytes[..]).unwrap();
        assert!(source.next_saved().unwrap().is_some());
        assert!(source.next_saved().unwrap().is_some());
        assert!(matches!(source.next_saved(), Err(SourceError::Truncated)));
    }
}

#[test]
fn non_capture_bytes_are_bad_format() {
    for bytes in [&b"hello world"[..], b""] {
        assert!(matches!(
            PcapFileSource::from_reader(bytes),
            Err(SourceError::BadFormat)
        ));
    }
}
