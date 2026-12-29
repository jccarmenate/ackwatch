//! Who signs a program. It does not go to the Internet: neither revocations nor missing certificates.

use std::{
    collections::HashMap,
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::AsRawHandle,
    path::Path,
    sync::{LazyLock, Mutex, PoisonError},
    time::SystemTime,
};

use controller_protocol::{Signature, SignatureStatus};
use windows::{
    Win32::{
        Foundation::{
            CERT_E_CHAINING, CERT_E_UNTRUSTEDROOT, HANDLE, HWND, TRUST_E_NOSIGNATURE,
            TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
        },
        Security::{
            Cryptography::{
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                Catalog::{
                    CATALOG_INFO, CryptCATAdminAcquireContext2,
                    CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
                    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
                    CryptCATCatalogInfoFromContext,
                },
                CertGetNameStringW,
            },
            WinTrust::{
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
                WINTRUST_DATA_0, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO,
                WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
                WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
                WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust,
            },
        },
    },
    core::{HRESULT, HSTRING, PCWSTR, w},
};

use crate::service;

type Stamp = (SystemTime, u64);

/// Checks the file's signature, or remembers the result if it has not changed.
pub fn verify(path: &str) -> Signature {
    static KNOWN: LazyLock<Mutex<HashMap<String, (Stamp, Signature)>>> =
        LazyLock::new(Mutex::default);
    let known = || KNOWN.lock().unwrap_or_else(PoisonError::into_inner);

    // Opening it would tell its server who this machine is, and any program can be on any server.
    if service::is_this() && path.starts_with(r"\\") {
        return unsigned(SignatureStatus::Unknown);
    }
    let opened = File::open(path).and_then(|file| {
        let metadata = file.metadata()?;
        Ok((file, (metadata.modified()?, metadata.len())))
    });
    let Ok((file, stamp)) = opened else {
        return unsigned(SignatureStatus::Unknown);
    };
    if let Some((when, signature)) = known().get(path)
        && *when == stamp
    {
        return signature.clone();
    }
    let signature = check(&file, path);
    known().insert(path.into(), (stamp, signature.clone()));
    signature
}

fn unsigned(status: SignatureStatus) -> Signature {
    Signature {
        status,
        signer: None,
    }
}

fn check(file: &File, path: &str) -> Signature {
    let path = HSTRING::from(path);
    let handle = HANDLE(file.as_raw_handle());
    let mut embedded = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: handle,
        ..Default::default()
    };
    let subject = WINTRUST_DATA_0 {
        pFile: &mut embedded,
    };
    // SAFETY: `embedded`, the path and the file stay alive during the call.
    let signature = unsafe { trust(WTD_CHOICE_FILE, subject) };
    if signature.status != SignatureStatus::Unsigned {
        return signature;
    }
    // No signature of its own: many Windows programs have it in a separate catalog.
    match in_catalog(handle, &path) {
        Ok(found) => found.unwrap_or(signature),
        Err(_) => unsigned(SignatureStatus::Unknown),
    }
}

struct CatalogAdmin(isize);

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        // SAFETY: `in_catalog` opened it and nobody else closes it.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

// shortcut: only searches by SHA-256; catalogs from before Windows 8 use SHA-1. Add it if
// signed programs show up as unsigned.
fn in_catalog(file: HANDLE, path: &HSTRING) -> io::Result<Option<Signature>> {
    // SAFETY: each pointer points to a local variable that lives until the end, and both
    // contexts are given back.
    unsafe {
        let mut admin = 0;
        CryptCATAdminAcquireContext2(&mut admin, None, w!("SHA256"), None, None)?;
        let admin = CatalogAdmin(admin);

        let mut hash = [0_u8; 32];
        let mut len = hash.len() as u32;
        let target = Some(hash.as_mut_ptr());
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, target, None)?;
        let hash = &mut hash[..len as usize];

        let system = CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None);
        let catalog = if system != 0 {
            let mut info = CATALOG_INFO {
                cbStruct: size_of::<CATALOG_INFO>() as u32,
                ..Default::default()
            };
            let found = CryptCATCatalogInfoFromContext(system, &mut info, 0);
            let _ = CryptCATAdminReleaseCatalogContext(admin.0, system, 0);
            found?;
            HSTRING::from_wide(
                info.wszCatalogFile
                    .split(|unit| *unit == 0)
                    .next()
                    .unwrap_or(&[]),
            )
        } else if let Some(catalog) = package_catalog(path) {
            catalog
        } else {
            return Ok(None);
        };

        let tag: String = hash.iter().map(|byte| format!("{byte:02X}")).collect();
        let tag = HSTRING::from(tag);
        let mut member = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: PCWSTR(catalog.as_ptr()),
            pcwszMemberTag: PCWSTR(tag.as_ptr()),
            pcwszMemberFilePath: PCWSTR(path.as_ptr()),
            hMemberFile: file,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: len,
            hCatAdmin: admin.0,
            ..Default::default()
        };
        let subject = WINTRUST_DATA_0 {
            pCatalog: &mut member,
        };
        Ok(Some(trust(WTD_CHOICE_CATALOG, subject)))
    }
}

/// Store applications do not sign each program, but a catalog in their package.
fn package_catalog(path: &HSTRING) -> Option<HSTRING> {
    let path = path.to_string();
    let catalog = Path::new(&path)
        .ancestors()
        .skip(1)
        .map(|folder| folder.join(r"AppxMetadata\CodeIntegrity.cat"))
        .find(|catalog| catalog.is_file())?;
    Some(HSTRING::from(catalog.as_path()))
}

/// SAFETY: `subject` is of the type `choice` says and everything it points to is still alive.
unsafe fn trust(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> Signature {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut call = |data: &mut WINTRUST_DATA| {
        let data: *mut WINTRUST_DATA = data;
        unsafe { WinVerifyTrust(HWND::default(), &mut action, data.cast::<c_void>()) }
    };
    let result = HRESULT(call(&mut data));
    let signature = match result {
        HRESULT(0) => Signature {
            status: SignatureStatus::Valid,
            signer: unsafe { signer(data.hWVTStateData) },
        },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            unsigned(SignatureStatus::Unsigned)
        }
        // A certificate is missing and it does not go to the Internet for it: it cannot be called bad.
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => unsigned(SignatureStatus::Unknown),
        _ => unsigned(SignatureStatus::Invalid),
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    call(&mut data);
    signature
}

/// SAFETY: `state` comes from a `WinVerifyTrust` that succeeded and has not been closed yet.
unsafe fn signer(state: HANDLE) -> Option<String> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        let certificate = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
        let mut name = [0_u16; 256];
        let kind = CERT_NAME_SIMPLE_DISPLAY_TYPE;
        // The length includes the final zero.
        let len = CertGetNameStringW(certificate, kind, 0, None, Some(&mut name)) as usize;
        let name = String::from_utf16_lossy(name.get(..len.checked_sub(1)?)?);
        // The Store signs some with a GUID instead of a name.
        let is_guid = name.len() == 36 && name.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit());
        (!name.is_empty() && !is_guid).then_some(name)
    }
}
