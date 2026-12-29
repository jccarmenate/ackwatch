//! New versions of Net Controller: whether there are, and putting one in the place of this one. They
//! come from GitHub, but it is the signature that says whether they are ours: whoever got into that
//! account would not have the key.

use std::{
    env,
    fs::{self, File},
    io::{self, ErrorKind, Read},
    mem,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use flate2::read::DeflateDecoder;
use serde_json::Value;
use windows::{
    Win32::{
        Security::Cryptography::{
            BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
            BCRYPT_FLAGS, BCRYPT_KEY_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptDestroyKey,
            BCryptHash, BCryptImportKeyPair, BCryptVerifySignature,
        },
        Storage::FileSystem::FILE_SHARE_READ,
    },
    core::w,
};

use crate::{folders, install, web::download};

/// How the new one is opened: it waits for the old one to end.
pub const ARGUMENT: &str = "--updated";
const RELEASES: &str = "/jccarmenate/net-controller/releases";
/// What `tools/sign.ps1` says: the two halves of the point, one after the other.
const KEY: [u128; 4] = [
    0xb0a76866dbee0f0bfba9033544a31db9,
    0xb52cb72913d297ab5d2292deb15d843e,
    0xaacfbc2256d2c7d489845c78c40e441a,
    0xde72d190f1ff0867937307e07e32b6eb,
];
const PROGRAM: &[u8] = b"net-controller.exe";

/// One that is newer than this.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub version: String,
    /// Also that of those in between.
    pub news: String,
}

/// `None`: this is the last one.
pub fn look() -> io::Result<Option<Release>> {
    let path = format!("/repos{RELEASES}?per_page=30");
    let page = download(w!("api.github.com"), &path)?.ok_or(ErrorKind::NotFound)?;
    newer(&page, env!("CARGO_PKG_VERSION"))
}

fn newer(page: &[u8], own: &str) -> io::Result<Option<Release>> {
    let all: Vec<Value> = serde_json::from_slice(page)?;
    let number = |text: &str| -> Option<[u32; 3]> {
        let parts: Option<Vec<_>> = text.split('.').map(|part| part.parse().ok()).collect();
        parts?.try_into().ok()
    };
    let own = number(own);
    let mut after: Vec<_> = all
        .iter()
        .filter_map(|one| {
            let version = number(one["tag_name"].as_str()?.strip_prefix('v')?)?;
            Some((version, one["body"].as_str().unwrap_or_default().trim()))
        })
        .filter(|(version, _)| Some(*version) > own)
        .collect();
    after.sort_by(|one, other| other.cmp(one));
    let news: Vec<_> = after.iter().map(|(_, news)| *news).collect();
    Ok(after.first().map(|([a, b, c], _)| Release {
        // Written again from its numbers: it goes in an address.
        version: format!("{a}.{b}.{c}"),
        news: news.join("\n\n"),
    }))
}

/// The new one, already in its place. Until it is opened nobody can change it: it may be opened as
/// administrator, and any program can write in most folders where this one may be.
pub struct Ready {
    program: PathBuf,
    _held: File,
}

/// Puts that version in the place of this program. If it fails, the one there was stays:
/// `InvalidData` if it is not signed by us and `PermissionDenied` if Windows does not let its folder
/// be changed.
pub fn bring(version: &str) -> io::Result<Ready> {
    let path = format!("{RELEASES}/download/v{version}/net-controller-{version}-windows-x64.zip");
    let zip = download(w!("github.com"), &path)?.ok_or(ErrorKind::NotFound)?;
    let signature = download(w!("github.com"), &format!("{path}.sig"))?;
    if !signed(version, &zip, &signature.unwrap_or_default())? {
        return Err(ErrorKind::InvalidData.into());
    }
    let new = unpack(&zip).ok_or(ErrorKind::InvalidData)?;
    let program = folders::real(&env::current_exe()?);
    let held = put(&new, &program)?;
    Ok(Ready {
        program,
        _held: held,
    })
}

impl Ready {
    /// With the same permissions as this one, which has to end for the other to go on.
    pub fn open(&self) -> io::Result<()> {
        let mut new = Command::new(&self.program);
        let new = new.arg(ARGUMENT).stdin(Stdio::piped()).spawn()?;
        // What tells it is that Windows closes this end along with the process.
        mem::forget(new);
        Ok(())
    }
}

/// What the new one does before anything else: it waits for the old one to end and deletes it.
pub fn take_over() {
    let _ = io::copy(&mut io::stdin(), &mut io::sink());
    let Ok(own) = env::current_exe() else { return };
    let old = install::aside(&folders::real(&own));
    for _ in 0..20 {
        match fs::remove_file(&old) {
            Err(error) if error.kind() != ErrorKind::NotFound => {}
            _ => return,
        }
        // Windows takes a moment to let go of a program that has just ended.
        thread::sleep(Duration::from_millis(100));
    }
}

/// With its number, so that an old one cannot be passed off as new.
fn signed(version: &str, zip: &[u8], signature: &[u8]) -> io::Result<bool> {
    let said = [format!("Net Controller {version}\n").as_bytes(), zip].concat();
    let mut key = Vec::new();
    for part in [BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32] {
        key.extend(part.to_le_bytes());
    }
    key.extend(KEY.iter().flat_map(|part| part.to_be_bytes()));
    let mut hash = [0; 32];
    let mut handle = BCRYPT_KEY_HANDLE::default();
    let kind = BCRYPT_ECCPUBLIC_BLOB;
    // SAFETY: Windows only touches what it is given, and the key is freed once used.
    unsafe {
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, &said, &mut hash).ok()?;
        let whose = BCRYPT_ECDSA_P256_ALG_HANDLE;
        BCryptImportKeyPair(whose, None, kind, &mut handle, &key, 0).ok()?;
        let valid = BCryptVerifySignature(handle, None, &hash, signature, BCRYPT_FLAGS(0));
        let _ = BCryptDestroyKey(handle);
        Ok(valid.is_ok())
    }
}

/// The program inside the `.zip`.
fn unpack(zip: &[u8]) -> Option<Vec<u8>> {
    let short = |at: usize| {
        Some(usize::from(u16::from_le_bytes(
            *zip.get(at..)?.first_chunk()?,
        )))
    };
    let long = |at: usize| Some(u32::from_le_bytes(*zip.get(at..)?.first_chunk()?) as usize);
    let end = zip.windows(4).rposition(|mark| mark == b"PK\x05\x06")?;
    let mut entry = long(end + 16)?;
    for _ in 0..short(end + 10)? {
        let [name, extra, comment] = [short(entry + 28)?, short(entry + 30)?, short(entry + 32)?];
        if zip.get(entry + 46..)?.get(..name)? == PROGRAM {
            let own = long(entry + 42)?;
            let data = own + 30 + short(own + 26)? + short(own + 28)?;
            let data = zip.get(data..)?.get(..long(entry + 20)?)?;
            let mut program = Vec::new();
            match short(entry + 10)? {
                0 => program.extend_from_slice(data),
                8 => drop(DeflateDecoder::new(data).read_to_end(&mut program).ok()?),
                _ => return None,
            }
            return (program.len() == long(entry + 24)?).then_some(program);
        }
        entry += 46 + name + extra + comment;
    }
    None
}

fn put(new: &[u8], program: &Path) -> io::Result<File> {
    install::put(&mut &*new, program)?;
    let mut open = File::options();
    let open = open.read(true).share_mode(FILE_SHARE_READ.0).open(program);
    let held = open.and_then(|mut file| {
        let mut there = Vec::new();
        file.read_to_end(&mut there)?;
        match there == new {
            true => Ok(file),
            false => Err(ErrorKind::InvalidData.into()),
        }
    });
    if held.is_err() {
        // An antivirus may have taken it away.
        let _ = fs::rename(install::aside(program), program);
    }
    held
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with `tools/sign.ps1`, as the real ones.
    const ZIP: &[u8] = include_bytes!("../tests/fixtures/net-controller-0.0.0-windows-x64.zip");
    const SIGNATURE: &[u8] =
        include_bytes!("../tests/fixtures/net-controller-0.0.0-windows-x64.zip.sig");

    #[test]
    fn only_what_the_key_signed_with_that_number_is_ours() {
        assert!(signed("0.0.0", ZIP, SIGNATURE).unwrap());
        assert!(!signed("0.0.1", ZIP, SIGNATURE).unwrap(), "an old one");
        let mut other = ZIP.to_vec();
        other[60] ^= 1;
        assert!(!signed("0.0.0", &other, SIGNATURE).unwrap());
        let mut false_one = SIGNATURE.to_vec();
        false_one[0] ^= 1;
        for wrong in [&false_one[..], &SIGNATURE[..63], &[0; 64], &[]] {
            assert!(!signed("0.0.0", ZIP, wrong).unwrap());
        }
    }

    #[test]
    fn the_program_comes_out_of_the_zip_whole() {
        let program = "not a program, only a sample. ".repeat(20);
        assert_eq!(unpack(ZIP).unwrap(), program.as_bytes());
        // The last two bytes only say how long the comment is.
        for cut in 0..ZIP.len() - 2 {
            assert_eq!(unpack(&ZIP[..cut]), None, "{cut}");
        }
        // Whatever is wrong with it, it does not end the program.
        for at in 0..ZIP.len() {
            let mut broken = ZIP.to_vec();
            broken[at] ^= 0xff;
            unpack(&broken);
        }
    }

    #[test]
    fn the_newest_is_told_with_all_the_news_since_this_one() {
        let page = br###"[
            {"tag_name": "v0.3.2", "body": "two"},
            {"tag_name": "v0.10.0", "body": "ten\r\n"},
            {"tag_name": "nightly", "body": "no"},
            {"tag_name": "v0.4.0/../x", "body": "no"},
            {"tag_name": "v0.3.10", "body": null},
            {"tag_name": "v0.3.9", "body": "nine"}
        ]"###;
        let found = newer(page, "0.3.5").unwrap().unwrap();
        assert_eq!(found.version, "0.10.0");
        assert_eq!(found.news, "ten\n\n\n\nnine");
        assert_eq!(newer(page, "0.10.0").unwrap(), None);
        assert_eq!(newer(b"[]", "0.3.5").unwrap(), None);
        assert!(newer(b"{\"message\": \"busy\"}", "0.3.5").is_err());
    }

    #[test]
    fn the_new_one_takes_the_place_of_the_old_and_nobody_changes_it() {
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("net-controller.exe");
        fs::write(&program, "old").unwrap();
        let held = put(b"new", &program).unwrap();
        assert_eq!(fs::read(&program).unwrap(), b"new");
        assert_eq!(fs::read(install::aside(&program)).unwrap(), b"old");
        assert!(fs::write(&program, "another").is_err());
        assert!(fs::remove_file(&program).is_err());
        assert!(fs::rename(folder.path(), folder.path().with_extension("x")).is_err());
        drop(held);
        fs::write(&program, "another").unwrap();
    }

    #[test]
    #[ignore = "it needs the network"]
    fn the_live_versions_are_read() {
        let path = format!("/repos{RELEASES}?per_page=30");
        let page = download(w!("api.github.com"), &path).unwrap().unwrap();
        let found = newer(&page, "0.3.0").unwrap().unwrap();
        println!("{} {}", found.version, found.news);
        // It is not signed: it was published before there was a key.
        let refused = bring("0.3.5").err().unwrap();
        assert_eq!(refused.kind(), ErrorKind::InvalidData);
    }
}
