//! The way to other machines: whether they are there and who is in between.

use std::{
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    time::{Duration, Instant},
};

use controller_engine::system::Echo;
use windows::{
    Win32::{
        Foundation::{GetLastError, NO_ERROR},
        NetworkManagement::IpHelper::{
            ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
            SendARP,
        },
        Networking::WinHttp::{
            WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
            WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WinHttpSetOption, WinHttpSetTimeouts,
        },
    },
    core::w,
};

use crate::{dns, web};

/// How long another machine is given to answer.
const PATIENCE: Duration = Duration::from_secs(2);
const PING_PATIENCE_MS: u32 = 1_000;

/// Its physical address is asked for: nobody can be in the network without answering that.
pub fn is_near(address: Ipv4Addr) -> bool {
    let to = u32::from_ne_bytes(address.octets());
    let mut found = [0_u8; 8];
    let mut size = found.len() as u32;
    // SAFETY: Windows writes at most `size` bytes.
    unsafe { SendARP(to, 0, found.as_mut_ptr().cast(), &mut size) == NO_ERROR.0 }
}

pub fn reach(address: SocketAddr) -> io::Result<()> {
    TcpStream::connect_timeout(&address, PATIENCE).map(drop)
}

pub fn resolve(name: &str, fresh: bool) -> io::Result<Vec<IpAddr>> {
    if fresh {
        return Ok(dns::ask(name));
    }
    let found = (name, 0).to_socket_addrs()?;
    Ok(found.map(|address| address.ip()).collect())
}

pub fn test_page(proxy: Option<&str>) -> io::Result<bool> {
    let session = match proxy {
        Some(proxy) => {
            let proxy = proxy.trim_end_matches('/');
            web::session(WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy)?
        }
        None => web::session(WINHTTP_ACCESS_TYPE_NO_PROXY, "")?,
    };
    let patience = PATIENCE.as_millis() as i32 * 2;
    // SAFETY: the session is alive.
    unsafe {
        WinHttpSetTimeouts(session.0, patience, patience, patience, patience)?;
        // Being sent somewhere else is already an answer, and there it may not be so easy to get.
        let never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_ne_bytes();
        WinHttpSetOption(
            Some(session.0),
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(&never),
        )?;
    }
    let plain = WINHTTP_OPEN_REQUEST_FLAGS(0);
    let host = w!("www.msftconnecttest.com");
    match web::get(&session, host, 80, plain, "/connecttest.txt") {
        Ok(page) => Ok(page.as_deref() == Some(b"Microsoft Connect Test")),
        // It is there, and it is the browser that knows the password.
        Err(error) if proxy.is_some() && error.to_string() == "HTTP 407" => Ok(true),
        // Somebody answered, and not what it had to be.
        Err(error) if error.raw_os_error().is_none() => Ok(false),
        Err(error) => Err(error),
    }
}

/// Windows sends it: neither administrator nor a socket of our own is needed.
pub fn echo(to: Ipv4Addr, ttl: u8) -> io::Result<Option<Echo>> {
    const TIMED_OUT: u32 = 11_010;
    let options = IP_OPTION_INFORMATION {
        Ttl: ttl,
        ..Default::default()
    };
    let data = [0_u8; 32];
    // It wants room for the data and for an error. As u64 so that it is aligned.
    let mut answer = [0_u64; (size_of::<ICMP_ECHO_REPLY>() + 32 + 8 + 16) / 8];
    let start = Instant::now();
    // SAFETY: the buffers live during the call, which waits for the answer, with their size.
    let (count, error) = unsafe {
        let handle = IcmpCreateFile()?;
        let count = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(to.octets()),
            data.as_ptr().cast(),
            data.len() as u16,
            Some(&options),
            answer.as_mut_ptr().cast(),
            size_of_val(&answer) as u32,
            PING_PATIENCE_MS,
        );
        let error = GetLastError();
        let _ = IcmpCloseHandle(handle);
        (count, error)
    };
    let took = start.elapsed();
    // SAFETY: with some answer, the first one is at the start.
    let reply = unsafe { answer.as_ptr().cast::<ICMP_ECHO_REPLY>().read() };
    let status = if count > 0 { reply.Status } else { error.0 };
    let last = match status {
        TIMED_OUT => return Ok(None),
        // It got tired on the way.
        11_013 | 11_014 => false,
        // It arrived, or somebody says that there is no way.
        0 | 11_002..=11_005 if count > 0 => true,
        other => return Err(io::Error::new(ErrorKind::Other, format!("ping: {other}"))),
    };
    Ok(Some(Echo {
        from: Ipv4Addr::from(reply.Address.to_ne_bytes()),
        took,
        last,
    }))
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use super::*;

    #[test]
    fn the_test_page_is_told_from_any_other() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}/", server.local_addr().unwrap());
        let answers = [
            ("200 OK", "", "Microsoft Connect Test"),
            ("200 OK", "", "<h1>Welcome to the hotel</h1>"),
            ("302 Found", "Location: https://127.0.0.1:1/\r\n", ""),
            ("511 Sign In", "", ""),
            ("407 Who Are You", "Proxy-Authenticate: Basic\r\n", ""),
        ];
        let serving = thread::spawn(move || {
            for (status, more, body) in answers {
                let (mut client, _) = server.accept().unwrap();
                let mut asked = [0; 1024];
                let size = client.read(&mut asked).unwrap();
                let page = b"GET http://www.msftconnecttest.com/connecttest.txt HTTP/1.1";
                assert!(asked[..size].starts_with(page));
                let length = body.len();
                let head = format!("HTTP/1.1 {status}\r\n{more}Content-Length: {length}");
                write!(client, "{head}\r\nConnection: close\r\n\r\n{body}").unwrap();
            }
        });
        let ask = || test_page(Some(&proxy));
        let answers = [(); 5].map(|()| ask().unwrap());
        assert_eq!(answers, [true, false, false, false, true]);
        serving.join().unwrap();
        assert!(ask().is_err(), "there is nobody now");
    }

    #[test]
    fn this_machine_answers_its_own_ping() {
        let echo = echo(Ipv4Addr::LOCALHOST, 1).unwrap().unwrap();
        assert!(echo.last && echo.from == Ipv4Addr::LOCALHOST);
    }

    #[test]
    #[ignore = "it needs the network, and shows it"]
    fn live_way_out() {
        let timed = |what: &str, done: &mut dyn FnMut() -> String| {
            let start = Instant::now();
            let said = done();
            println!("{what}: {said} in {:?}", start.elapsed());
        };
        let adapters = crate::adapters::adapters().unwrap();
        for adapter in &adapters {
            let (physical, out) = (adapter.physical, adapter.default_route);
            println!(
                "{}: physical {physical}, out {out}, {:?}",
                adapter.name, adapter.wifi
            );
        }
        timed("adapters", &mut || {
            crate::adapters::adapters().unwrap().len().to_string()
        });
        let gateways = adapters.iter().flat_map(|adapter| &adapter.gateways);
        for gateway in gateways {
            if let IpAddr::V4(gateway) = *gateway {
                timed("router", &mut || is_near(gateway).to_string());
            }
        }
        for address in [[1, 1, 1, 1], [8, 8, 8, 8]] {
            timed("reach", &mut || {
                format!("{:?}", reach((address, 443).into()))
            });
            timed("ping", &mut || format!("{:?}", echo(address.into(), 64)));
            timed("name", &mut || {
                format!("{:?}", dns::name_of(address.into()))
            });
        }
        timed("fresh", &mut || {
            format!("{:?}", resolve("www.msftconnecttest.com", true))
        });
        timed("nothing", &mut || {
            format!("{:?}", resolve("nothing.invalid", true))
        });
        timed("page", &mut || format!("{:?}", test_page(None)));
        timed("around", &mut || format!("{:?}", crate::wifi::nearby()));
    }
}
