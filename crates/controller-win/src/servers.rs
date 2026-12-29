//! What each name server answers, asked one by one. Windows waits 11 seconds for one that is not
//! there and does not say how long each one takes, so it is asked without it.

use std::{
    hash::{BuildHasher, RandomState},
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use windows::{Win32::Globalization::IdnToAscii, core::HSTRING};

const PATIENCE: Duration = Duration::from_secs(2);
const TIMES: usize = 3;
const V4: u16 = 1;
const V6: u16 = 28;

#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// Empty: the name is there, without any address.
    Found(Vec<IpAddr>),
    /// It says that there is no such name.
    Missing,
    /// It answers, but it cannot or does not want to say.
    Refused,
    Silent,
    /// Something in this machine does not let the question out.
    Blocked,
}

/// Its answer and how long it takes: the middle one of three.
pub fn ask(server: IpAddr, name: &str) -> (Answer, Option<Duration>) {
    ask_at(SocketAddr::new(server, 53), name)
}

fn ask_at(server: SocketAddr, name: &str) -> (Answer, Option<Duration>) {
    let Some(name) = ascii(name) else {
        return (Answer::Missing, None);
    };
    let mut best = Answer::Silent;
    let mut times = Vec::new();
    for _ in 0..TIMES {
        let start = Instant::now();
        match once(server, &name, V4) {
            Ok(answer) => {
                times.push(start.elapsed());
                best = answer;
            }
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                return (Answer::Blocked, None);
            }
            Err(_) => {}
        }
    }
    if best == Answer::Found(Vec::new())
        && let Ok(answer) = once(server, &name, V6)
    {
        best = answer;
    }
    times.sort_unstable();
    (best, times.get(times.len() / 2).copied())
}

/// shortcut: only over UDP, where a very long answer comes cut; ask again over TCP if one that
/// matters is lost.
fn once(server: SocketAddr, name: &str, kind: u16) -> io::Result<Answer> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0))?;
    // From then on, only what that server says arrives.
    socket.connect(server)?;
    let question = question(name, kind);
    let end = Instant::now() + PATIENCE;
    socket.send(&question)?;
    let mut said = [0_u8; 4096];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        socket.set_read_timeout(Some(left))?;
        let size = socket.recv(&mut said)?;
        let Some((code, found)) = controller_dissect::answer(&question, &said[..size]) else {
            continue;
        };
        return Ok(match code {
            0 => Answer::Found(found),
            3 => Answer::Missing,
            _ => Answer::Refused,
        });
    }
}

fn question(name: &str, kind: u16) -> Vec<u8> {
    // Its seed is random: nobody else can guess the number.
    let [a, b, ..] = RandomState::new().hash_one(0).to_ne_bytes();
    // It is to look it up wherever it is.
    let mut question = vec![a, b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        question.push(label.len() as u8);
        question.extend(label.as_bytes());
    }
    question.push(0);
    question.extend(kind.to_be_bytes());
    question.extend([0, 1]);
    question
}

/// As it travels: `españa.es` is `xn--espaa-rta.es`. `None`: it cannot be a name.
pub(crate) fn ascii(name: &str) -> Option<String> {
    let name = HSTRING::from(name.trim_end_matches('.'));
    if name.is_empty() {
        return None;
    }
    let mut out = [0_u16; 256];
    // SAFETY: both go with their length.
    let size = unsafe { IdnToAscii(0, &name, Some(&mut out)) };
    let name = String::from_utf16_lossy(out.get(..size as usize)?);
    let fits = |label: &str| (1..64).contains(&label.len());
    (!name.is_empty() && name.is_ascii() && name.split('.').all(fits)).then_some(name)
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    /// A server that says that to each question. Empty: nothing.
    fn server(answers: Vec<Vec<u8>>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let here = socket.local_addr().unwrap();
        thread::spawn(move || {
            for tail in answers {
                let mut asked = [0; 512];
                let (size, from) = socket.recv_from(&mut asked).unwrap();
                if tail.is_empty() {
                    continue;
                }
                let (code, records) = tail.split_first().unwrap();
                let mut said = asked[..size].to_vec();
                (said[2], said[3]) = (0x81, 0x80 | code);
                said[7] = u8::from(!records.is_empty());
                said.extend(records);
                // One that is not for this question is not taken as good.
                socket.send_to(b"something else", from).unwrap();
                socket.send_to(&said, from).unwrap();
            }
        });
        here
    }

    fn v4() -> Vec<u8> {
        b"\0\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x05\x06\x07\x08".to_vec()
    }

    #[test]
    fn each_server_says_its_own() {
        let found = Answer::Found(vec!["5.6.7.8".parse().unwrap()]);
        // One that is lost does not spoil it.
        let (answer, time) = ask_at(server(vec![v4(), vec![], v4()]), "example.com");
        assert_eq!(answer, found);
        assert!(time.unwrap() < PATIENCE);
        for (code, expected) in [(3, Answer::Missing), (2, Answer::Refused)] {
            let (answer, time) = ask_at(server(vec![vec![code]; 3]), "example.com");
            assert_eq!(answer, expected);
            assert!(time.is_some());
        }
        // Without IPv4, that of IPv6.
        let mut v6 = b"\0\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10".to_vec();
        v6.extend([1; 16]);
        let (answer, _) = ask_at(server(vec![vec![0], vec![0], vec![0], v6]), "example.com");
        let v6 = "101:101:101:101:101:101:101:101".parse().unwrap();
        assert_eq!(answer, Answer::Found(vec![v6]));
    }

    #[test]
    fn whoever_is_not_there_is_not_waited_for_long() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let start = Instant::now();
        let silent = ask_at(socket.local_addr().unwrap(), "example.com");
        assert_eq!(silent, (Answer::Silent, None));
        assert!(start.elapsed() < PATIENCE * 4);
    }

    #[test]
    fn names_are_asked_as_they_travel() {
        assert_eq!(ascii("españa.es").as_deref(), Some("xn--espaa-rta.es"));
        assert_eq!(ascii("example.com.").as_deref(), Some("example.com"));
        for wrong in ["", ".", "a..b", &"a".repeat(64), &"a.".repeat(200)] {
            assert_eq!(ascii(wrong), None, "{wrong}");
        }
        let question = question("a.bc", V6);
        assert_eq!(
            &question[2..],
            b"\x01\0\0\x01\0\0\0\0\0\0\x01a\x02bc\0\0\x1c\0\x01"
        );
    }
}
