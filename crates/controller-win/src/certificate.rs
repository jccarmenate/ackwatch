//! The port of another machine, and the certificate it shows.

use std::{
    ffi::c_void,
    io::ErrorKind,
    net::{IpAddr, SocketAddr, TcpStream},
    ptr,
    time::{Duration, Instant},
};

use windows::{
    Win32::{
        Foundation::CERT_E_CN_NO_MATCH,
        Networking::WinHttp::{
            SECURITY_FLAG_IGNORE_CERT_CN_INVALID, SECURITY_FLAG_IGNORE_CERT_DATE_INVALID,
            SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE, SECURITY_FLAG_IGNORE_UNKNOWN_CA,
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DISABLE_AUTHENTICATION,
            WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
            WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_SECURITY_FLAGS,
            WINHTTP_OPTION_SERVER_CERT_CONTEXT, WinHttpConnect, WinHttpOpenRequest,
            WinHttpQueryOption, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        },
        Security::Cryptography::{
            AUTHTYPE_SERVER, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_CONTEXT,
            CERT_CHAIN_PARA, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA,
            CERT_CHAIN_POLICY_SSL, CERT_CHAIN_POLICY_STATUS, CERT_CHAIN_POLICY_THIRD_PARTY_ROOT,
            CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
            CERT_TRUST_IS_NOT_TIME_VALID, CERT_TRUST_IS_PARTIAL_CHAIN,
            CERT_TRUST_IS_UNTRUSTED_ROOT, CertFreeCertificateChain, CertFreeCertificateContext,
            CertGetCertificateChain, CertGetNameStringW, CertVerifyCertificateChainPolicy,
            HCERTCHAINENGINE, HTTPSPolicyCallbackData, HTTPSPolicyCallbackData_0,
            MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
        },
    },
    core::{HSTRING, PCSTR, PCWSTR, PWSTR, w},
};

use crate::{servers::ascii, way, web};

/// Windows insists for two seconds before saying that a port is closed.
const PATIENCE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub address: IpAddr,
    pub port: Door,
    /// `None`: it has not shown any.
    pub certificate: Option<Certificate>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Door {
    /// And how long it takes to open.
    Open(Duration),
    /// There is a machine, and nobody at that port.
    Closed,
    Silent,
    /// Something in this machine does not let it out.
    Blocked,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Certificate {
    /// From that of the site to the one that everything hangs from.
    pub chain: Vec<String>,
    pub issuer: String,
    /// The day it ends, counted from 1601.
    pub until: u32,
    pub trust: Trust,
    /// It is for the name that was asked for.
    pub fits: bool,
    /// None of them has ended or is still to begin.
    pub in_date: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trust {
    /// By one of those that Windows brings.
    Public,
    /// By one that somebody has installed in this machine.
    Local,
    /// By nobody that this machine knows.
    Unknown,
    /// Windows takes it as bad for something else.
    Bad,
}

/// `None`: there is no such name.
pub fn look(host: &str, port: u16) -> Option<Seen> {
    let host = match host.parse::<IpAddr>() {
        Ok(address) => address.to_string(),
        Err(_) => ascii(host)?,
    };
    let all = way::resolve(&host, false).ok()?;
    let v4 = all.iter().find(|address| address.is_ipv4());
    let address = *v4.or(all.first())?;
    let start = Instant::now();
    let answer = TcpStream::connect_timeout(&SocketAddr::new(address, port), PATIENCE);
    let port_is = match answer.map_err(|error| error.kind()) {
        Ok(_) => Door::Open(start.elapsed()),
        Err(ErrorKind::ConnectionRefused) => Door::Closed,
        Err(ErrorKind::PermissionDenied) => Door::Blocked,
        Err(_) => Door::Silent,
    };
    // Silent, it may still be reached through the proxy.
    let certificate = match port_is {
        Door::Open(_) | Door::Silent => shown(&host, port),
        Door::Closed | Door::Blocked => None,
    };
    Some(Seen {
        address,
        port: port_is,
        certificate,
    })
}

/// Through the proxy Windows says, as a browser would.
fn shown(host: &str, port: u16) -> Option<Certificate> {
    // An IPv6 address goes between brackets there.
    let place = match host.contains(':') {
        true => HSTRING::from(format!("[{host}]")),
        false => HSTRING::from(host),
    };
    let session = web::session(WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, "").ok()?;
    // SAFETY: the texts and the handles live during the calls, and the handles are closed when
    // leaving, the last one first. The certificate is ours, and it is given back.
    unsafe {
        let each = PATIENCE.as_millis() as i32;
        WinHttpSetTimeouts(session.0, each, each, each, each).ok()?;
        let server = web::Handle::new(WinHttpConnect(session.0, &place, port, 0)).ok()?;
        let (none, accept) = (PCWSTR::null(), ptr::null());
        let secure = WINHTTP_FLAG_SECURE;
        let request = WinHttpOpenRequest(server.0, w!("HEAD"), w!("/"), none, none, accept, secure);
        let request = web::Handle::new(request).ok()?;
        // It is only looked at: neither who we are nor what we trust is told to it.
        let quiet =
            WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION;
        let any = SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
            | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
            | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        for (option, value) in [
            (WINHTTP_OPTION_DISABLE_FEATURE, quiet),
            (WINHTTP_OPTION_SECURITY_FLAGS, any),
        ] {
            WinHttpSetOption(Some(request.0), option, Some(&value.to_ne_bytes())).ok()?;
        }
        WinHttpSendRequest(request.0, None, None, 0, 0, 0).ok()?;
        let mut certificate: *const CERT_CONTEXT = ptr::null();
        let mut size = size_of_val(&certificate) as u32;
        WinHttpQueryOption(
            request.0,
            WINHTTP_OPTION_SERVER_CERT_CONTEXT,
            Some((&raw mut certificate).cast()),
            &mut size,
        )
        .ok()?;
        if certificate.is_null() {
            return None;
        }
        let read = read(certificate, host, None);
        let _ = CertFreeCertificateContext(Some(certificate));
        read
    }
}

/// SAFETY: `certificate` is a live one, and so is `engine`.
unsafe fn read(
    certificate: *const CERT_CONTEXT,
    host: &str,
    engine: Option<HCERTCHAINENGINE>,
) -> Option<Certificate> {
    let wanted = CERT_CHAIN_PARA {
        cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
        ..Default::default()
    };
    let mut chain: *mut CERT_CHAIN_CONTEXT = ptr::null_mut();
    // SAFETY: the chain is Windows', only read before it is freed, and its lists have as many as
    // they say.
    unsafe {
        let brought = Some((*certificate).hCertStore);
        // Whoever connected has already gone for those missing.
        let flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
        CertGetCertificateChain(
            engine,
            certificate,
            None,
            brought,
            &wanted,
            flags,
            None,
            &mut chain,
        )
        .ok()?;
        let simple = &**(*chain).rgpChain;
        let links =
            (0..simple.cElement as usize).map(|at| (**simple.rgpElement.add(at)).pCertContext);
        let names = links.map(|link| name(link, 0)).collect();
        let until = (*(*certificate).pCertInfo).NotAfter;
        let ticks = u64::from(until.dwHighDateTime) << 32 | u64::from(until.dwLowDateTime);
        let errors = (*chain).TrustStatus.dwErrorStatus;
        let nobody = CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN;
        let trust = match errors & !CERT_TRUST_IS_NOT_TIME_VALID {
            0 if is_public(chain) => Trust::Public,
            0 => Trust::Local,
            other if other & !nobody == 0 => Trust::Unknown,
            _ => Trust::Bad,
        };
        let read = Certificate {
            chain: names,
            issuer: name(certificate, CERT_NAME_ISSUER_FLAG),
            until: (ticks / (86_400 * 10_000_000)) as u32,
            trust,
            fits: fits(chain, host),
            in_date: errors & CERT_TRUST_IS_NOT_TIME_VALID == 0,
        };
        CertFreeCertificateChain(chain);
        Some(read)
    }
}

/// Whether it hangs from one that Microsoft sends to every Windows, or from one of its own.
///
/// SAFETY: `chain` is a live one.
unsafe fn is_public(chain: *const CERT_CHAIN_CONTEXT) -> bool {
    let of = |policy, flags| {
        let how = CERT_CHAIN_POLICY_PARA {
            cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: flags,
            ..Default::default()
        };
        // SAFETY: as here.
        unsafe { policy_says(policy, chain, &how) == 0 }
    };
    let newer = MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG;
    of(CERT_CHAIN_POLICY_THIRD_PARTY_ROOT, Default::default())
        || of(CERT_CHAIN_POLICY_MICROSOFT_ROOT, Default::default())
        || of(CERT_CHAIN_POLICY_MICROSOFT_ROOT, newer)
}

/// SAFETY: `chain` is a live one.
unsafe fn fits(chain: *const CERT_CHAIN_CONTEXT, host: &str) -> bool {
    let host = HSTRING::from(host);
    let mut site = HTTPSPolicyCallbackData {
        Anonymous: HTTPSPolicyCallbackData_0 {
            cbSize: size_of::<HTTPSPolicyCallbackData>() as u32,
        },
        dwAuthType: AUTHTYPE_SERVER,
        // Only the name is asked for here.
        fdwChecks: SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
            | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE,
        pwszServerName: PWSTR(host.as_ptr().cast_mut()),
    };
    let how = CERT_CHAIN_POLICY_PARA {
        cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
        pvExtraPolicyPara: (&raw mut site).cast::<c_void>(),
        ..Default::default()
    };
    // SAFETY: `site` and its text live during the call, which does not write in them.
    unsafe { policy_says(CERT_CHAIN_POLICY_SSL, chain, &how) != CERT_E_CN_NO_MATCH.0 as u32 }
}

/// SAFETY: `chain` is a live one, and `how` is what that policy wants.
unsafe fn policy_says(
    policy: PCSTR,
    chain: *const CERT_CHAIN_CONTEXT,
    how: &CERT_CHAIN_POLICY_PARA,
) -> u32 {
    let mut status = CERT_CHAIN_POLICY_STATUS {
        cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
        ..Default::default()
    };
    // SAFETY: as here.
    match unsafe { CertVerifyCertificateChainPolicy(policy, chain, how, &mut status) }.as_bool() {
        true => status.dwError,
        false => u32::MAX,
    }
}

/// SAFETY: `certificate` is a live one.
unsafe fn name(certificate: *const CERT_CONTEXT, whose: u32) -> String {
    let mut name = [0_u16; 256];
    let kind = CERT_NAME_SIMPLE_DISPLAY_TYPE;
    // SAFETY: Windows writes at most what fits. The length includes the final zero.
    let length =
        unsafe { CertGetNameStringW(certificate, kind, whose, None, Some(&mut name)) } as usize;
    // Whoever made it wrote it: nothing that breaks the line.
    let name = String::from_utf16_lossy(&name[..length.saturating_sub(1)]);
    name.replace(char::is_control, "·")
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use controller_protocol::date;
    use windows::Win32::Security::Cryptography::{
        CERT_CHAIN_ENGINE_CONFIG, CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE,
        CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CertAddCertificateContextToStore,
        CertCloseStore, CertCreateCertificateChainEngine, CertCreateCertificateContext,
        CertEnumCertificatesInStore, CertFreeCertificateChainEngine, CertOpenStore,
        CertOpenSystemStoreW, X509_ASN_ENCODING,
    };

    use super::*;

    const GOOD: &[u8] = include_bytes!("../tests/fixtures/certificate.der");
    const OLD: &[u8] = include_bytes!("../tests/fixtures/certificate-old.der");

    /// `installed`: as if this machine trusted it, without touching what it trusts.
    fn seen(bytes: &[u8], host: &str, installed: bool) -> Certificate {
        // SAFETY: everything is used while it is alive, and closed at the end.
        unsafe {
            let certificate = CertCreateCertificateContext(X509_ASN_ENCODING, bytes);
            assert!(!certificate.is_null());
            let (kind, flags) = (CERT_QUERY_ENCODING_TYPE(0), CERT_OPEN_STORE_FLAGS(0));
            let store = CertOpenStore(CERT_STORE_PROV_MEMORY, kind, None, flags, None).unwrap();
            let add = CERT_STORE_ADD_ALWAYS;
            CertAddCertificateContextToStore(Some(store), certificate, add, None).unwrap();
            let config = CERT_CHAIN_ENGINE_CONFIG {
                cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
                hExclusiveRoot: store,
                ..Default::default()
            };
            let mut engine = HCERTCHAINENGINE::default();
            CertCreateCertificateChainEngine(&config, &mut engine).unwrap();
            let read = read(certificate, host, installed.then_some(engine)).unwrap();
            CertFreeCertificateChainEngine(Some(engine));
            let _ = CertFreeCertificateContext(Some(certificate));
            let _ = CertCloseStore(Some(store), 0);
            read
        }
    }

    #[test]
    fn who_vouches_for_it_is_told() {
        let good = seen(GOOD, "example.com", false);
        let expected = Certificate {
            chain: vec!["Ackwatch test".into()],
            issuer: "Ackwatch test".into(),
            until: good.until,
            trust: Trust::Unknown,
            fits: true,
            in_date: true,
        };
        assert_eq!(good, expected);
        assert_eq!(date(good.until), (2220, 1, 1));
        assert!(!seen(GOOD, "other.example", false).fits);
        // One that somebody installed: it is trusted, and it is not Windows'.
        assert_eq!(seen(GOOD, "example.com", true).trust, Trust::Local);

        let old = seen(OLD, "example.com", true);
        assert_eq!((old.trust, old.in_date), (Trust::Local, false));
    }

    #[test]
    fn those_of_windows_are_not_taken_for_installed_ones() {
        let (mut public, mut others) = (0, 0);
        // SAFETY: each one is only used until the next one is asked for.
        unsafe {
            let store = CertOpenSystemStoreW(None, w!("ROOT")).unwrap();
            let mut at: *const CERT_CONTEXT = ptr::null();
            loop {
                at = CertEnumCertificatesInStore(store, (!at.is_null()).then_some(at));
                if at.is_null() {
                    break;
                }
                let read = read(at, "example.com", None).unwrap();
                match read.trust {
                    Trust::Public => public += 1,
                    // Only how many: what a machine trusts is its own business.
                    _ if read.chain[0].starts_with("Microsoft") => others += 1,
                    _ => {}
                }
            }
            let _ = CertCloseStore(Some(store), 0);
        }
        assert!(public > 0);
        println!("public {public}, of Microsoft and not known {others}");
    }

    #[test]
    fn a_port_without_a_certificate_is_only_a_port() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let hang_up = std::thread::spawn(move || {
            // Once to see that it opens, and once to ask for the certificate.
            for client in server.incoming().take(2) {
                drop(client);
            }
        });
        let seen = look("127.0.0.1", port).unwrap();
        assert!(matches!(seen.port, Door::Open(_)));
        assert_eq!(seen.certificate, None);
        hang_up.join().unwrap();
        assert_eq!(look("127.0.0.1", port).unwrap().port, Door::Closed);
        assert_eq!(look("a..b", 443), None);
    }
}
