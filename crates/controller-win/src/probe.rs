//! Questions that are only asked when the user wants to know.

use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    path::Path,
    time::Duration,
};

use controller_engine::{
    source::PacketSource,
    system::{Adapter, Echo, Probe, Socket},
};
use controller_protocol::{CaptureMeans, Proto, ProxyProtocol};
use windows::{
    Foundation::Uri,
    Networking::Connectivity::NetworkInformation,
    Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, NO_ERROR},
        Networking::HttpServer::{
            HTTP_INITIALIZE_CONFIG, HTTP_SERVICE_CONFIG_URLACL_QUERY,
            HTTP_SERVICE_CONFIG_URLACL_SET, HTTPAPI_VERSION, HttpInitialize,
            HttpQueryServiceConfiguration, HttpServiceConfigQueryNext, HttpServiceConfigUrlAclInfo,
            HttpTerminate,
        },
        Storage::FileSystem::GetDiskFreeSpaceExW,
    },
    core::HSTRING,
};

use crate::{adapters, dns, etw, npcap, pktmon, tables, tcp_stats, way, wifi};

/// How long a program of this same machine is given to answer.
const PATIENCE: Duration = Duration::from_millis(500);

pub struct WindowsProbe;

impl Probe for WindowsProbe {
    fn proxies_for(&self, url: &str) -> io::Result<Vec<String>> {
        let uri = Uri::CreateUri(&HSTRING::from(url))?;
        let found = NetworkInformation::GetProxyConfigurationAsync(&uri)?.join()?;
        let proxies = found.ProxyUris()?.into_iter();
        proxies
            .map(|proxy| Ok(proxy.AbsoluteUri()?.to_string_lossy()))
            .collect()
    }

    fn speaks(&self, port: u16) -> Vec<ProxyProtocol> {
        let mut speaks = Vec::new();
        if speaks_http(port).unwrap_or(false) {
            speaks.push(ProxyProtocol::Http);
        }
        if speaks_socks5(port).unwrap_or(false) {
            speaks.push(ProxyProtocol::Socks5);
        }
        speaks
    }

    /// Only on 127.0.0.1: this way the Windows firewall does not ask anything.
    fn listen(&self, proto: Proto, port: u16) -> io::Result<()> {
        let address = (Ipv4Addr::LOCALHOST, port);
        match proto {
            Proto::Tcp => TcpListener::bind(address).map(drop),
            Proto::Udp => UdpSocket::bind(address).map(drop),
        }
    }

    fn reserved_urls(&self) -> Vec<String> {
        reserved_urls()
    }

    fn sockets(&self) -> io::Result<Vec<Socket>> {
        tables::sockets()
    }

    fn free_space(&self, folder: &Path) -> io::Result<u64> {
        let mut free = 0;
        // SAFETY: the text ends in zero, and it only writes in `free`.
        unsafe { GetDiskFreeSpaceExW(&HSTRING::from(folder), Some(&mut free), None, None) }?;
        Ok(free)
    }

    fn close(&self, local: SocketAddrV4, remote: SocketAddrV4) -> io::Result<()> {
        tcp_stats::close(local, remote)
    }

    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        adapters::adapters()
    }

    fn is_near(&self, address: Ipv4Addr) -> bool {
        way::is_near(address)
    }

    fn reach(&self, address: SocketAddr) -> io::Result<()> {
        way::reach(address)
    }

    fn resolve(&self, name: &str, fresh: bool) -> io::Result<Vec<IpAddr>> {
        way::resolve(name, fresh)
    }

    fn test_page(&self, proxy: Option<&str>) -> io::Result<bool> {
        way::test_page(proxy)
    }

    fn echo(&self, to: Ipv4Addr, ttl: u8) -> io::Result<Option<Echo>> {
        way::echo(to, ttl)
    }

    fn name_of(&self, address: IpAddr) -> Option<String> {
        match address {
            IpAddr::V4(address) => dns::name_of(address),
            IpAddr::V6(_) => None,
        }
    }

    fn nearby(&self) -> io::Result<Vec<u32>> {
        wifi::nearby()
    }

    /// Npcap first: it does not need administrator, filters and sees this machine's own traffic.
    fn can_capture(&self) -> CaptureMeans {
        match (npcap::installed(), pktmon::installed()) {
            (true, _) => CaptureMeans::Npcap,
            (false, true) if etw::is_elevated() => CaptureMeans::Windows,
            (false, true) => CaptureMeans::Elevate,
            (false, false) => CaptureMeans::Nothing,
        }
    }

    fn capture(&self, adapter: &str, filter: &str) -> io::Result<Box<dyn PacketSource>> {
        Ok(match npcap::installed() {
            true => Box::new(npcap::Capture::open(adapter, filter)?),
            false => Box::new(pktmon::Capture::open(adapter, filter)?),
        })
    }
}

fn open(port: u16) -> io::Result<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let stream = TcpStream::connect_timeout(&address, PATIENCE)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    Ok(stream)
}

/// It is asked to connect back to us: nothing leaves the machine, and a web server that says yes
/// to everything does not pass for a proxy.
/// shortcut: a proxy that refuses to connect to its own machine without saying it is one goes
/// unnoticed, look at its other answers if one shows up.
fn speaks_http(port: u16) -> io::Result<bool> {
    let ours = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    ours.set_nonblocking(true)?;
    let back = ours.local_addr()?;
    let mut stream = open(port)?;
    // In one piece: some servers do not wait for the rest.
    let question = format!("CONNECT {back} HTTP/1.1\r\nHost: {back}\r\n\r\n");
    stream.write_all(question.as_bytes())?;
    let mut answer = Vec::new();
    let mut piece = [0; 1024];
    while answer.len() < 8 * 1024 && !answer.windows(4).any(|end| end == b"\r\n\r\n") {
        match stream.read(&mut piece) {
            Ok(0) | Err(_) => break,
            Ok(read) => answer.extend_from_slice(&piece[..read]),
        }
    }
    let answer = String::from_utf8_lossy(&answer).to_lowercase();
    let mut lines = answer.lines();
    let first = lines.next().unwrap_or_default();
    let mut headers = lines.take_while(|line| !line.is_empty());
    let named = headers.any(|line| line.starts_with("proxy-"));
    Ok(first.starts_with("http/1.") && (named || ours.accept().is_ok()))
}

fn speaks_socks5(port: u16) -> io::Result<bool> {
    let mut stream = open(port)?;
    stream.write_all(&[5, 1, 0])?; // version 5, one method: without a password
    let mut answer = [0; 2];
    stream.read_exact(&mut answer)?;
    Ok(matches!(answer, [5, 0 | 0xff]))
}

/// Without permissions they can be read, not changed.
fn reserved_urls() -> Vec<String> {
    let version = HTTPAPI_VERSION {
        HttpApiMajorVersion: 2,
        HttpApiMinorVersion: 0,
    };
    // SAFETY: each start has its end.
    if unsafe { HttpInitialize(version, HTTP_INITIALIZE_CONFIG, None) } != NO_ERROR.0 {
        return Vec::new();
    }
    let mut urls = Vec::new();
    let mut buffer = vec![0_u64; 512];
    let mut query = HTTP_SERVICE_CONFIG_URLACL_QUERY {
        QueryDesc: HttpServiceConfigQueryNext,
        ..Default::default()
    };
    loop {
        let mut needed = 0;
        // SAFETY: the sizes are those of the question and of the buffer, aligned like the answer.
        let code = unsafe {
            HttpQueryServiceConfiguration(
                None,
                HttpServiceConfigUrlAclInfo,
                Some((&raw const query).cast()),
                size_of_val(&query) as u32,
                Some(buffer.as_mut_ptr().cast()),
                (buffer.len() * 8) as u32,
                Some(&mut needed),
                None,
            )
        };
        let short = code == ERROR_INSUFFICIENT_BUFFER.0 || code == ERROR_MORE_DATA.0;
        if short && needed as usize > buffer.len() * 8 {
            buffer.resize(needed as usize / 8 + 1, 0);
            continue;
        }
        if code != NO_ERROR.0 {
            break; // there are no more, or it cannot be known
        }
        // SAFETY: Windows wrote the structure at the start of the buffer, and its text inside.
        let url = unsafe {
            let entry = buffer.as_ptr().cast::<HTTP_SERVICE_CONFIG_URLACL_SET>();
            (*entry).KeyDesc.pUrlPrefix.to_string()
        };
        urls.extend(url);
        query.dwToken += 1;
    }
    // SAFETY: the end of the start above.
    unsafe { HttpTerminate(HTTP_INITIALIZE_CONFIG, None) };
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that reads the question and answers with `reply`.
    fn server(reply: impl Fn(&str) -> Vec<u8> + Send + 'static) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut asked = [0; 1024];
                let read = stream.read(&mut asked).unwrap_or(0);
                let _ = stream.write_all(&reply(&String::from_utf8_lossy(&asked[..read])));
            }
        });
        port
    }

    #[test]
    fn says_how_much_is_free_in_a_folder() {
        assert!(WindowsProbe.free_space(&std::env::temp_dir()).unwrap() > 0);
        assert!(
            WindowsProbe
                .free_space(Path::new(r"C:\there is\none"))
                .is_err()
        );
    }

    #[test]
    fn tells_a_proxy_from_a_server() {
        let http = server(|asked| {
            let Some(rest) = asked.strip_prefix("CONNECT ") else {
                return Vec::new();
            };
            let _ = TcpStream::connect(rest.split(' ').next().unwrap());
            b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec()
        });
        assert_eq!(WindowsProbe.speaks(http), [ProxyProtocol::Http]);
        let locked = server(|_| b"HTTP/1.1 407 No\r\nProxy-Authenticate: Basic\r\n\r\n".to_vec());
        assert_eq!(WindowsProbe.speaks(locked), [ProxyProtocol::Http]);
        let socks = server(|asked| match asked.as_bytes() {
            [5, 1, 0] => vec![5, 0],
            _ => vec![],
        });
        assert_eq!(WindowsProbe.speaks(socks), [ProxyProtocol::Socks5]);

        let web = server(|_| b"HTTP/1.1 200 OK\r\nServer: a\r\n\r\nproxy-like".to_vec());
        assert_eq!(WindowsProbe.speaks(web), []);
        let echo = server(|asked| asked.as_bytes().to_vec());
        assert_eq!(WindowsProbe.speaks(echo), []);
    }
}
