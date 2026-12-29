//! Packets written by hand.

use controller_dissect::{ETHERNET, Greeting, LOOPBACK, Packet, RAW_IP, answer, dissect};

fn ethernet(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xaa, 0xbb, 0xcc, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0, 0, 2];
    out.extend(kind.to_be_bytes());
    out.extend(payload);
    out
}

/// From 192.168.1.10 to 1.2.3.4.
fn ipv4(proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x45, 0];
    out.extend((20 + payload.len() as u16).to_be_bytes());
    out.extend([0, 7, 0x40, 0, 64, proto, 0, 0]);
    out.extend([192, 168, 1, 10, 1, 2, 3, 4]);
    out.extend(payload);
    out
}

/// From `fe80::1` to `ff02::1`.
fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0];
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend([next, 255]);
    out.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    out.extend([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    out.extend(payload);
    out
}

fn tcp(from: u16, to: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(from.to_be_bytes());
    out.extend(to.to_be_bytes());
    out.extend([0, 0, 0, 5, 0, 0, 0, 9, 0x50, flags, 0x10, 0, 0, 0, 0, 0]);
    out.extend(payload);
    out
}

fn udp(from: u16, to: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(from.to_be_bytes());
    out.extend(to.to_be_bytes());
    out.extend((8 + payload.len() as u16).to_be_bytes());
    out.extend([0, 0]);
    out.extend(payload);
    out
}

fn over_udp(from: u16, to: u16, payload: &[u8]) -> Packet {
    dissect(
        ETHERNET,
        &ethernet(0x0800, &ipv4(17, &udp(from, to, payload))),
    )
}

fn over_tcp(from: u16, to: u16, payload: &[u8]) -> Packet {
    dissect(
        ETHERNET,
        &ethernet(0x0800, &ipv4(6, &tcp(from, to, 0x18, payload))),
    )
}

fn value<'a>(packet: &'a Packet, layer: &str, field: &str) -> &'a str {
    let layer = packet.layers.iter().find(|found| found.name == layer);
    let layer = layer.unwrap_or_else(|| panic!("without the layer: {:?}", packet.layers));
    let field = layer.fields.iter().find(|found| found.name == field);
    &field
        .unwrap_or_else(|| panic!("without the field: {layer:?}"))
        .value
}

#[test]
fn a_connection_that_opens() {
    let data = ethernet(0x0800, &ipv4(6, &tcp(51000, 443, 0x02, &[])));
    let packet = dissect(ETHERNET, &data);
    assert_eq!(packet.protocol, "TCP");
    assert_eq!(packet.source, Some([192, 168, 1, 10].into()));
    assert_eq!(packet.destination, Some([1, 2, 3, 4].into()));
    let ports = packet.ports.unwrap();
    assert_eq!(
        (ports.tcp, ports.source, ports.destination),
        (true, 51000, 443)
    );
    assert!(packet.opens && !packet.cut);
    assert_eq!(packet.info, "SYN seq=5 win=4096 len=0");
    let names: Vec<_> = packet.layers.iter().map(|layer| layer.name).collect();
    assert_eq!(names, ["Ethernet", "IPv4", "TCP"]);
    assert_eq!(value(&packet, "Ethernet", "Source"), "aa:bb:cc:00:00:02");
    assert_eq!(value(&packet, "IPv4", "Time to live"), "64");
    // Where each thing is, to point at it in the bytes.
    let port = &packet.layers[2].fields[1];
    assert_eq!(data[port.at.clone()], 443_u16.to_be_bytes());
    assert_eq!(packet.layers[1].at, 14..34);

    let answer = dissect(RAW_IP, &ipv4(6, &tcp(443, 51000, 0x12, &[])));
    assert!(!answer.opens);
    assert_eq!(answer.info, "SYN ACK seq=5 ack=9 win=4096 len=0");
}

#[test]
fn the_ethernet_padding_is_not_data() {
    let mut data = ethernet(0x0800, &ipv4(6, &tcp(443, 51000, 0x10, &[])));
    data.resize(60, 0);
    let packet = dissect(ETHERNET, &data);
    assert_eq!(packet.info, "ACK seq=5 ack=9 win=4096 len=0");
}

#[test]
fn other_ways_of_carrying_ip() {
    let inside = ipv4(17, &udp(5000, 6000, b"hi"));
    for (link, data) in [
        (RAW_IP, inside.clone()),
        // Npcap's loopback: 4 bytes before.
        (LOOPBACK, [vec![2, 0, 0, 0], inside.clone()].concat()),
        // On a VLAN.
        (
            ETHERNET,
            ethernet(0x8100, &[vec![0, 5, 8, 0], inside.clone()].concat()),
        ),
    ] {
        let packet = dissect(link, &data);
        assert_eq!((packet.protocol, &*packet.info), ("UDP", "len=2"), "{link}");
        assert_eq!(packet.ports.unwrap().destination, 6000);
    }
}

#[test]
fn ipv6_with_an_extension() {
    let ping = [128, 0, 0, 0, 0, 1, 0, 7];
    let packet = dissect(RAW_IP, &ipv6(58, &ping));
    assert_eq!(packet.protocol, "ICMPv6");
    assert_eq!(packet.info, "Echo request id=1 seq=7");
    assert_eq!(packet.source.unwrap().to_string(), "fe80::1");
    // Hop by hop, of 8 bytes, before the message.
    let report = [
        vec![58, 0, 5, 2, 0, 0, 1, 0],
        vec![143, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    let packet = dissect(RAW_IP, &ipv6(0, &report));
    assert_eq!(packet.info, "Multicast listener report");
}

#[test]
fn a_later_fragment_has_no_ports() {
    let mut data = ipv4(17, &udp(5000, 6000, b"hi"));
    data[7] = 185; // x 8 bytes
    let packet = dissect(RAW_IP, &data);
    assert_eq!((packet.protocol, packet.ports.is_none()), ("IPv4", true));
    assert_eq!(packet.info, "UDP fragment offset=1480");
}

#[test]
fn who_has_an_address() {
    let mut body = vec![0, 1, 8, 0, 6, 4, 0, 1, 0xaa, 0xbb, 0xcc, 0, 0, 2];
    body.extend([192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1]);
    let packet = dissect(ETHERNET, &ethernet(0x0806, &body));
    assert_eq!(
        (packet.protocol, &*packet.info),
        ("ARP", "Who has 192.168.1.1?")
    );
    assert_eq!(packet.source.unwrap().to_string(), "192.168.1.10");
    body[7] = 2;
    let packet = dissect(ETHERNET, &ethernet(0x0806, &body));
    assert_eq!(packet.info, "192.168.1.10 is at aa:bb:cc:00:00:02");
}

const QUESTION: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01";

#[test]
fn names_are_read() {
    let query = [
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        QUESTION,
    ]
    .concat();
    let packet = over_udp(50000, 53, &query);
    assert_eq!((packet.protocol, &*packet.info), ("DNS", "A example.com"));
    assert_eq!(packet.ports.unwrap().destination, 53);

    let mut answer = [
        b"\x12\x34\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00",
        QUESTION,
    ]
    .concat();
    // `example.com` by reference, and an address each.
    answer.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x05\x06\x07\x08");
    answer.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x04\x01a\xc0\x0c");
    let packet = over_udp(53, 50000, &answer);
    assert_eq!(packet.info, "A example.com → 5.6.7.8, a.example.com");
    assert_eq!(value(&packet, "DNS", "Answer"), "example.com A 5.6.7.8");

    answer[3] = 0x83;
    answer.truncate(12 + QUESTION.len());
    answer[7] = 0;
    assert_eq!(
        over_udp(53, 50000, &answer).info,
        "A example.com → NXDOMAIN"
    );
    assert_eq!(over_udp(5353, 5353, &query).protocol, "mDNS");
}

#[test]
fn what_a_name_server_answers() {
    let question = [
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        QUESTION,
    ]
    .concat();
    let said = |flags: [u8; 2], records: &[&[u8]]| {
        let count = [0, records.len() as u8];
        let head = [&[0x12, 0x34], &flags[..], &[0, 1], &count, &[0; 4]].concat();
        [head, QUESTION.to_vec(), records.concat()].concat()
    };
    let alias = b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x04\x01a\xc0\x0c";
    let v4 = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x05\x06\x07\x08";
    let v6 = [
        &b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10"[..],
        &[1; 16],
    ]
    .concat();
    let whole = said([0x81, 0x80], &[alias, v4, &v6]);
    let (first, second) = (
        "5.6.7.8".parse().unwrap(),
        "101:101:101:101:101:101:101:101",
    );
    let both = vec![first, second.parse().unwrap()];
    assert_eq!(answer(&question, &whole), Some((0, both)));
    // Some change the capitals of what they are asked.
    let shouted = whole.to_ascii_uppercase();
    assert_eq!(answer(&question, &shouted).unwrap().0, 0);
    // Cut, the one that was whole.
    let cut = answer(&question, &whole[..whole.len() - 1]);
    assert_eq!(cut, Some((0, vec![first])));
    let missing = answer(&question, &said([0x81, 0x83], &[]));
    assert_eq!(missing, Some((3, vec![])));

    let mut other = whole.clone();
    other[1] = 0;
    assert_eq!(answer(&question, &other), None, "that of another question");
    other = whole.clone();
    other[13] = b'x';
    assert_eq!(answer(&question, &other), None, "that of another name");
    assert_eq!(answer(&question, &question), None, "a question");
    for length in 0..whole.len() {
        answer(&question, &whole[..length]);
    }
}

#[test]
fn a_name_that_points_to_itself_ends() {
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01";
    assert_eq!(over_udp(50000, 53, query).protocol, "DNS");
}

/// What a browser says first, with these extensions.
fn hello(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut out = vec![22, 3, 1];
    out.extend((4 + body.len() as u16).to_be_bytes());
    out.extend([1, 0]);
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

#[test]
fn who_an_encrypted_connection_is_for() {
    let mut extensions = b"\x00\x10\x00\x05\x00\x03\x02h2".to_vec();
    extensions.extend(b"\x00\x00\x00\x10\x00\x0e\x00\x00\x0bexample.com");
    extensions.extend(b"\x00\x2b\x00\x03\x02\x03\x04");
    let data = hello(&extensions);
    let packet = over_tcp(51000, 443, &data);
    assert_eq!(
        (packet.protocol, &*packet.info),
        ("TLS", "Client hello example.com")
    );
    assert_eq!(value(&packet, "TLS", "Application protocols"), "h2");
    assert_eq!(value(&packet, "TLS", "Versions"), "TLS 1.3");
    // It often comes in two packets: with the name in the first one, it is enough.
    let packet = over_tcp(51000, 443, &data[..data.len() - 5]);
    assert_eq!(packet.info, "Client hello example.com");
    let packet = over_tcp(443, 51000, &[23, 3, 3, 0, 4, 1, 2, 3, 4, 21, 3, 3, 0, 1, 1]);
    assert_eq!(packet.info, "Application data, Alert");
}

#[test]
fn web_pages_without_encryption() {
    let text = b"GET /a HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\nrest";
    let packet = over_tcp(51000, 80, text);
    assert_eq!(
        (packet.protocol, &*packet.info),
        ("HTTP", "GET /a HTTP/1.1 example.com")
    );
    assert_eq!(value(&packet, "HTTP", "Header"), "Host: example.com");
    let packet = over_tcp(80, 51000, b"HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(packet.info, "HTTP/1.1 200 OK");
    let packet = over_udp(50000, 1900, b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n");
    assert_eq!(
        (packet.protocol, &*packet.info),
        ("SSDP", "M-SEARCH * HTTP/1.1")
    );
    // Neither line breaks nor control characters reach the list.
    let packet = over_tcp(51000, 80, b"GET /\x07\x1b[31m HTTP/1.1\r\n\r\n");
    assert_eq!(packet.info, "GET /··[31m HTTP/1.1");
}

#[test]
fn other_well_known_ones() {
    let initial = [0xc3, 0, 0, 0, 1, 2, 0xab, 0xcd, 0, 0, 0];
    let packet = over_udp(50000, 443, &initial);
    assert_eq!((packet.protocol, &*packet.info), ("QUIC", "Initial"));
    assert_eq!(value(&packet, "QUIC", "Destination ID"), "abcd");
    assert_eq!(over_udp(443, 50000, &[0x41, 1, 2]).info, "Protected");

    let mut dhcp = vec![0; 236];
    dhcp[16..20].copy_from_slice(&[192, 168, 1, 50]);
    dhcp.extend([99, 130, 83, 99, 53, 1, 2, 255]);
    let packet = over_udp(67, 68, &dhcp);
    assert_eq!(
        (packet.protocol, &*packet.info),
        ("DHCP", "Offer 192.168.1.50")
    );
    assert_eq!(over_udp(50000, 123, &[0x23; 48]).protocol, "NTP");
}

/// The network says what it wants: nothing may stop the program.
#[test]
fn no_packet_breaks_it() {
    let mut extensions = b"\x00\x00\x00\x10\x00\x0e\x00\x00\x0bexample.com".to_vec();
    extensions.extend(b"\x00\x2b\x00\x03\x02\x03\x04");
    let dns = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x05\x06\x07\x08";
    let mut dhcp = vec![0; 236];
    dhcp.extend([99, 130, 83, 99, 53, 1, 2, 12, 2, b'p', b'c', 255]);
    let arp = [
        0, 1, 8, 0, 6, 4, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    ];
    let samples = [
        ethernet(
            0x0800,
            &ipv4(6, &tcp(51000, 443, 0x18, &hello(&extensions))),
        ),
        ethernet(
            0x0800,
            &ipv4(
                6,
                &tcp(51000, 80, 0x18, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
            ),
        ),
        ethernet(0x0800, &ipv4(17, &udp(53, 5000, dns))),
        ethernet(0x0800, &ipv4(17, &udp(67, 68, &dhcp))),
        ethernet(
            0x86dd,
            &ipv6(
                0,
                &[
                    17, 0, 0, 0, 0, 0, 0, 0, 1, 187, 0, 9, 0, 11, 0, 0, 0xc0, 0, 0,
                ],
            ),
        ),
        ethernet(0x0806, &arp),
    ];
    // An easy generator, always the same: what fails can be repeated.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for sample in samples {
        for length in 0..=sample.len() {
            check(&sample[..length]);
        }
        for _ in 0..20_000 {
            let mut broken = sample.clone();
            for _ in 0..1 + random() % 4 {
                let at = random() % broken.len();
                broken[at] = random() as u8;
            }
            check(&broken);
        }
    }
}

fn check(data: &[u8]) {
    for link in [ETHERNET, LOOPBACK, RAW_IP, 105] {
        let packet = dissect(link, data);
        for layer in &packet.layers {
            assert!(data.get(layer.at.clone()).is_some(), "{layer:?}");
            for field in &layer.fields {
                assert!(data.get(field.at.clone()).is_some(), "{field:?}");
            }
        }
    }
    let short = dissect(ETHERNET, &data[..data.len().min(20)]);
    assert!(short.cut || data.len() >= 14, "{short:?}");
}

fn initial(name: &str) -> Vec<u8> {
    let mut all = include_str!("fixtures/quic.txt").lines();
    let hex = all.find_map(|line| line.strip_prefix(name)).unwrap().trim();
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

#[test]
fn quic_says_which_site_it_asks_for() {
    for (name, version) in [("one", "1"), ("two", "2")] {
        let mut packet = over_udp(50000, 443, &initial(name));
        assert_eq!(packet.info, "Initial", "it may be in several");
        assert!(packet.greeting.clone().tell(&mut packet), "{name}");
        assert_eq!(packet.info, "Initial example.com");
        assert_eq!(value(&packet, "QUIC", "Version"), version);
        assert_eq!(value(&packet, "QUIC", "Server name"), "example.com");
        assert_eq!(value(&packet, "QUIC", "Versions"), "TLS 1.3");
        // What the server says is sealed with another key.
        assert!(over_udp(443, 50000, &initial(name)).greeting.is_empty());
    }
}

#[test]
fn what_quic_says_first_is_put_together() {
    let packets = ["ends", "middle"].map(|name| over_udp(50000, 443, &initial(name)));
    for order in [[0, 1], [1, 0]] {
        let mut greeting = Greeting::default();
        greeting.join(&packets[order[0]].greeting);
        assert_eq!(greeting.site(), None);
        // The same one again changes nothing.
        greeting.join(&packets[order[0]].greeting);
        greeting.join(&packets[order[1]].greeting);
        assert_eq!(greeting.site().as_deref(), Some("example.com"));
    }
}

#[test]
fn a_damaged_quic_packet_says_no_site() {
    let whole = initial("ends");
    for at in 0..whole.len() {
        let mut damaged = whole.clone();
        damaged[at] ^= 0x10;
        assert!(over_udp(50000, 443, &damaged).greeting.is_empty(), "{at}");
        assert!(
            over_udp(50000, 443, &whole[..at]).greeting.is_empty(),
            "{at}"
        );
    }
}

#[test]
fn the_options_of_tcp_are_part_of_it() {
    let mut segment = tcp(
        50000,
        443,
        0x18,
        &[[1, 1, 8, 10].as_slice(), &[7; 8], b"hi"].concat(),
    );
    segment[12] = 0x80; // eight words: twelve bytes of options
    let packet = dissect(ETHERNET, &ethernet(0x0800, &ipv4(6, &segment)));
    let tcp = &packet.layers[2];
    assert_eq!((tcp.name, &tcp.at), ("TCP", &(34..66)));
    assert_eq!(packet.payload, 66..68);
}
