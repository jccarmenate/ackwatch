//! Quién firma un programa. No consulta Internet: ni revocaciones ni certificados que falten.

use std::{
    collections::HashMap,
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::AsRawHandle,
    sync::{LazyLock, Mutex, PoisonError},
    time::SystemTime,
};

use vigia_protocol::{Signature, SignatureStatus};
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

type Stamp = (SystemTime, u64);

/// Comprueba la firma del fichero, o recuerda el resultado si no ha cambiado.
pub fn verify(path: &str) -> Signature {
    static KNOWN: LazyLock<Mutex<HashMap<String, (Stamp, Signature)>>> =
        LazyLock::new(Mutex::default);
    let known = || KNOWN.lock().unwrap_or_else(PoisonError::into_inner);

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
    // SAFETY: `embedded`, la ruta y el fichero siguen vivos durante la llamada.
    let signature = unsafe { trust(WTD_CHOICE_FILE, subject) };
    if signature.status != SignatureStatus::Unsigned {
        return signature;
    }
    // Sin firma propia: muchos programas de Windows la tienen en un catálogo aparte.
    match in_catalog(handle, &path) {
        Ok(found) => found.unwrap_or(signature),
        Err(_) => unsigned(SignatureStatus::Unknown),
    }
}

struct CatalogAdmin(isize);

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        // SAFETY: lo abrió `in_catalog` y nadie más lo cierra.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

// shortcut: solo busca por SHA-256; los catálogos anteriores a Windows 8 usan SHA-1. Añadirlo si
// salen sin firma programas que sí la tienen.
fn in_catalog(file: HANDLE, path: &HSTRING) -> io::Result<Option<Signature>> {
    // SAFETY: cada puntero apunta a una variable local que vive hasta el final, y los dos
    // contextos se devuelven.
    unsafe {
        let mut admin = 0;
        CryptCATAdminAcquireContext2(&mut admin, None, w!("SHA256"), None, None)?;
        let admin = CatalogAdmin(admin);

        let mut hash = [0_u8; 32];
        let mut len = hash.len() as u32;
        let target = Some(hash.as_mut_ptr());
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, target, None)?;
        let hash = &mut hash[..len as usize];

        let catalog = CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None);
        if catalog == 0 {
            return Ok(None);
        }
        let mut info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        let found = CryptCATCatalogInfoFromContext(catalog, &mut info, 0);
        let _ = CryptCATAdminReleaseCatalogContext(admin.0, catalog, 0);
        found?;

        let tag: String = hash.iter().map(|byte| format!("{byte:02X}")).collect();
        let tag = HSTRING::from(tag);
        let mut member = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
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

/// SAFETY: `subject` es del tipo que dice `choice` y todo lo que apunta sigue vivo.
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
        // Falta un certificado y no se sale a Internet a buscarlo: no se puede decir que sea mala.
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => unsigned(SignatureStatus::Unknown),
        _ => unsigned(SignatureStatus::Invalid),
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    call(&mut data);
    signature
}

/// SAFETY: `state` viene de un `WinVerifyTrust` que fue bien y aún no se ha cerrado.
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
        // La longitud incluye el cero final.
        let len = CertGetNameStringW(certificate, kind, 0, None, Some(&mut name)) as usize;
        (len > 1).then(|| String::from_utf16_lossy(&name[..len - 1]))
    }
}
