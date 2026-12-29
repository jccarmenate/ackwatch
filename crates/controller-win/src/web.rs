//! What is asked of the web, with WinHTTP.

use std::{
    ffi::c_void,
    io::{self, ErrorKind},
    ptr,
};

use windows::{
    Win32::Networking::WinHttp::{
        INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest,
    },
    core::{HSTRING, PCWSTR, w},
};

const LARGEST: usize = 64 << 20;

/// The conversations to come, through a proxy or without any.
pub fn session(way: WINHTTP_ACCESS_TYPE, proxy: &str) -> io::Result<Handle> {
    let proxy = HSTRING::from(proxy);
    let (agent, none) = (w!("Net Controller"), PCWSTR::null());
    let named = match proxy.is_empty() {
        true => none,
        false => PCWSTR(proxy.as_ptr()),
    };
    // SAFETY: the texts live during the call.
    Handle::new(unsafe { WinHttpOpen(agent, way, named, none, 0) })
}

/// Over HTTPS, through the proxy Windows says. `None`: it is not there.
pub fn download(host: PCWSTR, path: &str) -> io::Result<Option<Vec<u8>>> {
    let port = INTERNET_DEFAULT_HTTPS_PORT;
    let session = session(WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, "")?;
    let got = get(&session, host, port, WINHTTP_FLAG_SECURE, path);
    // Windows has no words for them.
    got.map_err(
        |error| match error.raw_os_error().map(|code| code & 0xffff) {
            Some(code @ 12_001..=12_999) => io::Error::other(format!("WinHTTP {code}")),
            _ => error,
        },
    )
}

/// `None`: it is not there.
pub fn get(
    session: &Handle,
    host: PCWSTR,
    port: u16,
    flags: WINHTTP_OPEN_REQUEST_FLAGS,
    path: &str,
) -> io::Result<Option<Vec<u8>>> {
    let (path, none) = (HSTRING::from(path), PCWSTR::null());
    // SAFETY: the handles are closed when leaving, the last one first, and what is read never goes
    // past the buffers.
    unsafe {
        let server = Handle::new(WinHttpConnect(session.0, host, port, 0))?;
        let accept = ptr::null();
        let request = WinHttpOpenRequest(server.0, w!("GET"), &path, none, none, accept, flags);
        let request = Handle::new(request)?;
        WinHttpSendRequest(request.0, None, None, 0, 0, 0)?;
        WinHttpReceiveResponse(request.0, ptr::null_mut())?;
        let mut status = 0_u32;
        let mut size = size_of_val(&status) as u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            none,
            Some((&raw mut status).cast()),
            &mut size,
            ptr::null_mut(),
        )?;
        match status {
            200 => {}
            404 => return Ok(None),
            other => return Err(io::Error::other(format!("HTTP {other}"))),
        }
        let mut data = Vec::new();
        let mut part = vec![0_u8; 64 << 10];
        while data.len() <= LARGEST {
            let mut read = 0;
            let target = part.as_mut_ptr().cast();
            WinHttpReadData(request.0, target, part.len() as u32, &mut read)?;
            if read == 0 {
                return Ok(Some(data));
            }
            data.extend_from_slice(&part[..read as usize]);
        }
        Err(ErrorKind::FileTooLarge.into())
    }
}

pub struct Handle(pub *mut c_void);

impl Handle {
    fn new(handle: *mut c_void) -> io::Result<Self> {
        match handle.is_null() {
            true => Err(io::Error::last_os_error()),
            false => Ok(Self(handle)),
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: it is ours, and nobody else closes it.
        let _ = unsafe { WinHttpCloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use windows::Win32::Networking::WinHttp::WINHTTP_ACCESS_TYPE_NO_PROXY;

    use super::*;

    #[test]
    fn what_is_not_there_is_not_an_error() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let long = "a".repeat(200_000);
        let answers = [("200 OK", long.clone()), ("404 Not Found", "no".into())];
        let answers = answers.into_iter().chain([("503 Busy", String::new())]);
        let serving = thread::spawn(move || {
            for (status, body) in answers {
                let (mut client, _) = server.accept().unwrap();
                let mut asked = [0; 1024];
                let size = client.read(&mut asked).unwrap();
                assert!(asked[..size].starts_with(b"GET /free/a.csv.gz HTTP/1.1"));
                let length = body.len();
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: {length}");
                write!(client, "{head}\r\nConnection: close\r\n\r\n{body}").unwrap();
            }
        });
        let session = session(WINHTTP_ACCESS_TYPE_NO_PROXY, "").unwrap();
        let ask = || {
            let plain = WINHTTP_OPEN_REQUEST_FLAGS(0);
            get(&session, w!("127.0.0.1"), port, plain, "/free/a.csv.gz")
        };
        assert_eq!(ask().unwrap(), Some(long.into_bytes()));
        assert_eq!(ask().unwrap(), None);
        assert_eq!(ask().unwrap_err().to_string(), "HTTP 503");
        serving.join().unwrap();
        assert!(ask().is_err(), "there is nobody now");
    }
}
