//! The lists with the country and the owner of each address, from DB-IP.com (CC BY 4.0). They are
//! kept as they come: the month is in their name.

use std::{
    ffi::{CString, c_void},
    fs,
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    ptr,
};

use controller_engine::{
    disk::replace,
    places::{Atlas, Maps},
};
use controller_protocol::{Country, Month};
use flate2::bufread::GzDecoder;
use windows::{
    Win32::{
        Globalization::{U_ZERO_ERROR, uloc_getDisplayCountry},
        Networking::WinHttp::{
            INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
            WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
            WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
            WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        },
    },
    core::{HSTRING, PCSTR, PCWSTR, s, w},
};

use crate::{clock, folders, install};

/// The country and the owner.
const LISTS: [&str; 2] = ["dbip-country-lite", "dbip-asn-lite"];
const ENDING: &str = ".csv.gz";
/// Each takes some 7 MB, and 30 once open.
const LARGEST: usize = 64 << 20;
const LARGEST_OPEN: u64 = 256 << 20;

/// The folders where they may be. They are kept in the first one if it is allowed: no other program
/// can change them there.
pub struct Lists(Vec<PathBuf>);

impl Lists {
    pub fn new() -> Self {
        let own = folders::local().map(|folder| folder.join("Net Controller"));
        Self([install::folder(), own].into_iter().flatten().collect())
    }

    fn newest(&self) -> Option<(Month, &Path)> {
        // Of two that are the same, `max` takes the last one.
        let folders = self.0.iter().rev();
        let found = folders.filter_map(|folder| Some((latest(folder)?, folder.as_path())));
        found.max_by_key(|(month, _)| *month)
    }

    fn keep(&self, month: Month, lists: &[Vec<u8>; 2]) -> io::Result<()> {
        let mut done = Err(ErrorKind::NotFound.into());
        for folder in &self.0 {
            done = keep(folder, month, lists);
            let refused = |error: &io::Error| error.kind() == ErrorKind::PermissionDenied;
            if !done.as_ref().is_err_and(refused) {
                break;
            }
        }
        done?;
        let all = self.0.iter().flat_map(|folder| kept(folder));
        for (_, path) in all.filter(|(old, _)| *old < month) {
            let _ = fs::remove_file(path); // someone may be reading it: it will go next month
        }
        Ok(())
    }
}

impl Maps for Lists {
    fn latest(&self) -> Option<Month> {
        self.newest().map(|(month, _)| month)
    }

    fn load(&self, month: Month) -> io::Result<Atlas> {
        let (_, folder) = self.newest().ok_or(ErrorKind::NotFound)?;
        let open = |list| fs::File::open(folder.join(file(list, month))).map(BufReader::new);
        let [countries, owners] = LISTS.map(open);
        read(countries?, owners?)
    }

    fn update(&self, have: Option<Month>) -> io::Result<()> {
        let (year, month) = clock::month();
        let before = match month {
            1 => (year - 1, 12),
            _ => (year, month - 1),
        };
        // This month's may not be there yet.
        for month in [(year, month), before] {
            if have >= Some(month) {
                return Ok(());
            }
            let Some(countries) = download(&file(LISTS[0], month))? else {
                continue;
            };
            let Some(owners) = download(&file(LISTS[1], month))? else {
                continue;
            };
            read(&*countries, &*owners)?; // what cannot be understood is not kept
            return self.keep(month, &[countries, owners]);
        }
        Err(ErrorKind::NotFound.into())
    }
}

fn keep(folder: &Path, month: Month, lists: &[Vec<u8>; 2]) -> io::Result<()> {
    fs::create_dir_all(folder)?;
    for (list, data) in LISTS.into_iter().zip(lists) {
        replace(&folder.join(file(list, month)), |new| new.write_all(data))?;
    }
    Ok(())
}

fn file(list: &str, (year, month): Month) -> String {
    format!("{list}-{year:04}-{month:02}{ENDING}")
}

/// The lists in a folder, each with its month.
fn kept(folder: &Path) -> Vec<(Month, PathBuf)> {
    let month = |name: &str| {
        let rest = LISTS.iter().find_map(|list| name.strip_prefix(list))?;
        let month = rest.strip_prefix('-')?.strip_suffix(ENDING)?;
        let (year, month) = month.split_once('-')?;
        Some((year.parse().ok()?, month.parse().ok()?))
    };
    let files = fs::read_dir(folder).into_iter().flatten().flatten();
    files
        .filter_map(|file| Some((month(file.file_name().to_str()?)?, file.path())))
        .collect()
}

/// The newest month with both.
fn latest(folder: &Path) -> Option<Month> {
    let there = |month, list| folder.join(file(list, month)).is_file();
    let months = kept(folder).into_iter().map(|(month, _)| month);
    let whole = |month: &Month| LISTS.iter().all(|list| there(*month, list));
    months.filter(whole).max()
}

fn read(countries: impl BufRead, owners: impl BufRead) -> io::Result<Atlas> {
    Atlas::read(open(countries), open(owners), country)
}

fn open(list: impl BufRead) -> impl BufRead {
    BufReader::new(GzDecoder::new(list).take(LARGEST_OPEN))
}

/// The names that Windows gives to the country with these two letters.
fn country(code: &str) -> Option<Country> {
    // Windows also has a name for the one that is not known.
    if code == "ZZ" || code.len() != 2 || !code.bytes().all(|letter| letter.is_ascii_uppercase()) {
        return None;
    }
    let place = CString::new(format!("und_{code}")).ok()?;
    let name = |language: PCSTR| {
        let mut text = [0_u16; 128];
        let mut status = U_ZERO_ERROR;
        // SAFETY: both texts end in zero, and it writes at most the size of the buffer.
        let length = unsafe {
            uloc_getDisplayCountry(
                PCSTR(place.as_ptr().cast()),
                language,
                text.as_mut_ptr(),
                text.len() as i32,
                &mut status,
            )
        };
        let name = String::from_utf16_lossy(text.get(..length.try_into().ok()?)?);
        (status.0 <= 0 && !name.is_empty()).then_some(name) // above zero are the errors
    };
    let (es, en) = (name(s!("es"))?, name(s!("en"))?);
    Some(Country { es, en })
}

fn download(name: &str) -> io::Result<Option<Vec<u8>>> {
    let port = INTERNET_DEFAULT_HTTPS_PORT;
    let got = get(
        w!("download.db-ip.com"),
        port,
        WINHTTP_FLAG_SECURE,
        &format!("/free/{name}"),
    );
    // Windows has no words for them.
    got.map_err(
        |error| match error.raw_os_error().map(|code| code & 0xffff) {
            Some(code @ 12_001..=12_999) => io::Error::other(format!("WinHTTP {code}")),
            _ => error,
        },
    )
}

/// `None`: it is not there.
fn get(
    host: PCWSTR,
    port: u16,
    flags: WINHTTP_OPEN_REQUEST_FLAGS,
    path: &str,
) -> io::Result<Option<Vec<u8>>> {
    let (path, none) = (HSTRING::from(path), PCWSTR::null());
    // SAFETY: the handles are closed when leaving, the last one first, and what is read never goes
    // past the buffers.
    unsafe {
        let agent = w!("Net Controller");
        let proxy = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
        let session = Handle::new(WinHttpOpen(agent, proxy, none, none, 0))?;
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

struct Handle(*mut c_void);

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
    use std::{io::Write, net::TcpListener, thread};

    use flate2::{Compression, write::GzEncoder};

    use super::*;

    fn pressed(text: &str) -> Vec<u8> {
        let mut writer = GzEncoder::new(Vec::new(), Compression::fast());
        writer.write_all(text.as_bytes()).unwrap();
        writer.finish().unwrap()
    }

    fn lists() -> [Vec<u8>; 2] {
        [
            "1.0.0.0,1.0.0.255,DE\n",
            "1.0.0.0,1.0.0.255,7,\"Uno, S.A.\"\n",
        ]
        .map(pressed)
    }

    #[test]
    fn windows_names_the_countries() {
        let german = country("DE").unwrap();
        assert_eq!((&*german.es, &*german.en), ("Alemania", "Germany"));
        assert_eq!(country("XK").unwrap().en, "Kosovo");
        for nothing in ["ZZ", "", "de", "D\0", "Alemania"] {
            assert_eq!(country(nothing), None, "{nothing:?}");
        }
    }

    #[test]
    fn the_newest_ones_with_both_are_used() {
        let folder = tempfile::tempdir().unwrap();
        let [safe, own] = ["safe", "own"].map(|name| folder.path().join(name));
        let all = Lists(vec![safe.clone(), own.clone()]);
        assert_eq!(all.latest(), None);
        keep(&own, (2026, 11), &lists()).unwrap();
        assert_eq!(all.latest(), Some((2026, 11)));

        // The new ones take the place of the old ones, wherever they were.
        all.keep((2026, 12), &lists()).unwrap();
        assert_eq!(all.newest(), Some(((2026, 12), &*safe)));
        assert!(kept(&own).is_empty());
        let place = all.load((2026, 12)).unwrap().of([1, 0, 0, 1].into());
        let place = place.unwrap();
        assert_eq!(place.owner.as_deref(), Some("Uno, S.A."));
        assert_eq!(place.country.unwrap().en, "Germany");

        // One without the other is not used, nor one that was being written.
        fs::write(safe.join("dbip-asn-lite-2027-02.csv.gz"), "").unwrap();
        fs::write(safe.join("dbip-country-lite-2027-02.csv.nuevo"), "").unwrap();
        assert_eq!(all.latest(), Some((2026, 12)));
        // With the same month in both folders, those that nobody else can change.
        keep(&own, (2026, 12), &lists()).unwrap();
        assert_eq!(all.newest(), Some(((2026, 12), &*safe)));
    }

    /// With the real ones, that it downloads.
    #[test]
    #[ignore = "it needs the network, and brings 12 MB"]
    fn live_lists_are_downloaded_and_read() {
        let folder = tempfile::tempdir().unwrap();
        let lists = Lists(vec![folder.path().into()]);
        lists.update(None).unwrap();
        let start = std::time::Instant::now();
        let atlas = lists.load(lists.latest().unwrap()).unwrap();
        println!("read in {:?}", start.elapsed());
        let start = std::time::Instant::now();
        for n in 0..100_000_u32 {
            std::hint::black_box(atlas.of((n * 40_000).to_be_bytes().into()));
        }
        println!("100,000 looked up in {:?}", start.elapsed());
        let google = atlas.of([8, 8, 8, 8].into()).unwrap();
        assert_eq!(google.country.unwrap().es, "Estados Unidos");
        assert!(google.owner.unwrap().contains("Google"));
        let german = atlas.of("2a01:4f8::1".parse().unwrap()).unwrap();
        assert_eq!(german.country.unwrap().en, "Germany");
        assert!(german.owner.unwrap().contains("Hetzner"));
        assert_eq!(atlas.of([192, 168, 1, 1].into()), None);
    }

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
        let ask = || {
            let plain = WINHTTP_OPEN_REQUEST_FLAGS(0);
            get(w!("127.0.0.1"), port, plain, "/free/a.csv.gz")
        };
        assert_eq!(ask().unwrap(), Some(long.into_bytes()));
        assert_eq!(ask().unwrap(), None);
        assert_eq!(ask().unwrap_err().to_string(), "HTTP 503");
        serving.join().unwrap();
        assert!(ask().is_err(), "there is nobody now");
    }

    #[test]
    fn a_cut_list_is_not_taken() {
        let [countries, owners] = lists();
        assert!(read(&*countries, &*owners).is_ok());
        assert!(read(&countries[..countries.len() - 9], &*owners).is_err());
        assert!(read(&b"<html>"[..], &*owners).is_err());
    }
}
