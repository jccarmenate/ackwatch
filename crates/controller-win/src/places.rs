//! The lists with the country and the owner of each address, from DB-IP.com (CC BY 4.0), and that of
//! the networks with a bad name, from the Spamhaus Project (DROP). They are kept as they come: the
//! month of the first ones is in their name, and the other says inside whose it is and of when.

use std::{
    ffi::CString,
    fs,
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

use controller_engine::{
    disk::replace,
    places::{Atlas, Listed, Maps},
};
use controller_protocol::{Country, Month};
use flate2::bufread::GzDecoder;
use windows::{
    Win32::{
        Globalization::{U_ZERO_ERROR, uloc_getDisplayCountry},
        Networking::WinHttp::{
            INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
        },
    },
    core::{PCSTR, PCWSTR, s, w},
};

use crate::{
    clock, folders, install,
    web::{get, session},
};

/// The country and the owner.
const LISTS: [&str; 2] = ["dbip-country-lite", "dbip-asn-lite"];
const ENDING: &str = ".csv.gz";
const DB_IP: PCWSTR = w!("download.db-ip.com");
const SPAMHAUS: PCWSTR = w!("www.spamhaus.org");
/// Each takes some 7 MB, and 30 once open.
const LARGEST_OPEN: u64 = 256 << 20;

/// Both versions, one after the other.
const LISTED: &str = "spamhaus-drop.json";

/// The folders where they may be. They are kept in the first one if it is allowed: no other program
/// can change them there.
pub struct Lists {
    folders: Vec<PathBuf>,
    /// The service is who brings the networks again.
    only_looks: bool,
}

impl Lists {
    pub fn new(only_looks: bool) -> Self {
        let own = folders::local().map(|folder| folder.join("Net Controller"));
        Self {
            folders: [install::folder(), own].into_iter().flatten().collect(),
            only_looks,
        }
    }

    fn newest(&self) -> Option<(Month, &Path)> {
        // Of two that are the same, `max` takes the last one.
        let folders = self.folders.iter().rev();
        let found = folders.filter_map(|folder| Some((latest(folder)?, folder.as_path())));
        found.max_by_key(|(month, _)| *month)
    }

    /// In the first folder that is allowed.
    fn first(&self, keep: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
        let mut done = Err(ErrorKind::NotFound.into());
        for folder in &self.folders {
            done = keep(folder);
            let refused = |error: &io::Error| error.kind() == ErrorKind::PermissionDenied;
            if !done.as_ref().is_err_and(refused) {
                break;
            }
        }
        done
    }

    /// The newest one, and when it was brought.
    fn newest_listed(&self) -> Option<(SystemTime, PathBuf)> {
        let files = self.folders.iter().rev().map(|folder| folder.join(LISTED));
        let found = files.filter_map(|file| Some((file.metadata().ok()?.modified().ok()?, file)));
        found.max_by_key(|(at, _)| *at)
    }

    fn keep_listed(&self, parts: &[Vec<u8>]) -> io::Result<()> {
        for part in parts {
            Listed::read(&**part)?; // what cannot be understood is not kept
        }
        self.first(|folder| {
            fs::create_dir_all(folder)?;
            replace(&folder.join(LISTED), |new| {
                parts.iter().try_for_each(|part| new.write_all(part))
            })
        })
    }

    fn keep(&self, month: Month, lists: &[Vec<u8>; 2]) -> io::Result<()> {
        self.first(|folder| keep(folder, month, lists))?;
        let all = self.folders.iter().flat_map(|folder| kept(folder));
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
            let get = |list| download(DB_IP, &format!("/free/{}", file(list, month)));
            let Some(countries) = get(LISTS[0])? else {
                continue;
            };
            let Some(owners) = get(LISTS[1])? else {
                continue;
            };
            read(&*countries, &*owners)?; // what cannot be understood is not kept
            return self.keep(month, &[countries, owners]);
        }
        Err(ErrorKind::NotFound.into())
    }

    fn listed(&self) -> Option<SystemTime> {
        self.newest_listed().map(|(at, _)| at)
    }

    fn load_listed(&self) -> io::Result<Listed> {
        let (_, file) = self.newest_listed().ok_or(ErrorKind::NotFound)?;
        Listed::read(BufReader::new(fs::File::open(file)?))
    }

    fn update_listed(&self) -> io::Result<()> {
        if self.only_looks {
            return Ok(());
        }
        let get = |version| {
            let part = download(SPAMHAUS, &format!("/drop/drop_{version}.json"))?;
            part.ok_or(io::Error::from(ErrorKind::NotFound))
        };
        self.keep_listed(&[get("v4")?, get("v6")?])
    }

    fn remove_listed(&self) -> io::Result<()> {
        let remove = |folder: &PathBuf| match fs::remove_file(folder.join(LISTED)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            removed => removed,
        };
        // All of them, also if one is not allowed.
        self.folders.iter().map(remove).fold(Ok(()), Result::and)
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
    let code = code.into();
    Some(Country { code, es, en })
}

fn download(host: PCWSTR, path: &str) -> io::Result<Option<Vec<u8>>> {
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

#[cfg(test)]
mod tests {
    use std::io::Write;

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

    fn lists_in(folders: Vec<PathBuf>) -> Lists {
        Lists {
            folders,
            only_looks: false,
        }
    }

    #[test]
    fn the_networks_are_kept_as_they_come_until_they_are_not_wanted() {
        let folder = tempfile::tempdir().unwrap();
        let [safe, own] = ["safe", "own"].map(|name| folder.path().join(name));
        let all = lists_in(vec![safe.clone(), own.clone()]);
        assert_eq!(all.listed(), None);
        all.remove_listed().unwrap(); // there is nothing to remove
        let parts = [
            &b"{\"cidr\":\"203.0.113.0/24\"}\n{\"type\":\"metadata\",\"records\":1}\n"[..],
            &b"{\"cidr\":\"2001:db8::/32\"}\n{\"type\":\"metadata\",\"records\":1}\n"[..],
        ];
        let parts = parts.map(Vec::from);
        // Neither one cut short nor one that is missing takes the place of a good one.
        let cut = parts[1][..30].to_vec();
        for wrong in [cut, Vec::new(), b"<html>".into()] {
            assert!(all.keep_listed(&[parts[0].clone(), wrong]).is_err());
        }
        assert_eq!(all.listed(), None);
        all.keep_listed(&parts).unwrap();
        assert!(all.listed().unwrap().elapsed().unwrap().as_secs() < 60);
        assert_eq!(fs::read(safe.join(LISTED)).unwrap(), parts.concat());
        let atlas = Atlas::default().with(all.load_listed().unwrap());
        for bad in ["203.0.113.7", "2001:db8::1"] {
            assert!(atlas.listed(bad.parse().unwrap()).is_some(), "{bad}");
        }
        // Wherever it is.
        fs::create_dir(&own).unwrap();
        fs::copy(safe.join(LISTED), own.join(LISTED)).unwrap();
        // One that Windows does not let go does not save the others. A folder cannot be deleted so.
        fs::remove_file(safe.join(LISTED)).unwrap();
        fs::create_dir(safe.join(LISTED)).unwrap();
        let refused = all.remove_listed().unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
        assert!(!own.join(LISTED).exists());
        fs::remove_dir(safe.join(LISTED)).unwrap();
        all.remove_listed().unwrap();
        assert_eq!(all.listed(), None);

        // Who only looks does not bring anything.
        let looks = Lists {
            only_looks: true,
            ..lists_in(vec![safe])
        };
        looks.update_listed().unwrap();
        assert_eq!(looks.listed(), None);
    }

    /// With the real one. At most once a day: whoever makes it blocks those who ask for more.
    #[test]
    #[ignore = "it needs the network"]
    fn the_live_networks_are_downloaded_and_read() {
        let folder = tempfile::tempdir().unwrap();
        let lists = lists_in(vec![folder.path().into()]);
        lists.update_listed().unwrap();
        let text = fs::read_to_string(folder.path().join(LISTED)).unwrap();
        println!("{} lines, {} bytes", text.lines().count(), text.len());
        assert!(text.contains("The Spamhaus Project"));
        let start = std::time::Instant::now();
        let atlas = Atlas::default().with(lists.load_listed().unwrap());
        println!("read in {:?}", start.elapsed());
        for line in text.lines().filter(|line| line.contains("cidr")) {
            let network = line.split('"').nth(3).unwrap();
            let first = network.split('/').next().unwrap().parse().unwrap();
            assert!(atlas.listed(first).is_some(), "{network}");
        }
        assert_eq!(atlas.listed([8, 8, 8, 8].into()), None);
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
        let all = lists_in(vec![safe.clone(), own.clone()]);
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
        let lists = lists_in(vec![folder.path().into()]);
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
    fn a_cut_list_is_not_taken() {
        let [countries, owners] = lists();
        assert!(read(&*countries, &*owners).is_ok());
        assert!(read(&countries[..countries.len() - 9], &*owners).is_err());
        assert!(read(&b"<html>"[..], &*owners).is_err());
    }
}
