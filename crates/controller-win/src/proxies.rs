//! The proxies configured on this machine, wherever they are.

use controller_protocol::{ProxyKind, ProxyOrigin, ProxySetting};
use windows::{
    Win32::{
        Foundation::{GlobalFree, HGLOBAL, NO_ERROR},
        Networking::WinHttp::{
            WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO,
            WinHttpGetDefaultProxyConfiguration, WinHttpGetIEProxyConfigForCurrentUser,
        },
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW,
        },
    },
    core::{HSTRING, PWSTR},
};

pub fn settings() -> Vec<ProxySetting> {
    let mut all = Vec::new();
    let mut add = |origin, kind, value: Option<String>| {
        // Turned off, Windows leaves it empty.
        if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
            all.push(ProxySetting {
                origin,
                kind,
                value: without_password(&value),
            });
        }
    };

    let mut user = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    // SAFETY: it only fills in the structure. With nothing configured it fails and leaves it empty.
    let _ = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut user) };
    // SAFETY: the texts are null or belong to us, and each one is taken once.
    let [server, exceptions, script] =
        [user.lpszProxy, user.lpszProxyBypass, user.lpszAutoConfigUrl]
            .map(|text| unsafe { take(text) });
    add(ProxyOrigin::User, ProxyKind::Server, server);
    add(ProxyOrigin::User, ProxyKind::Exceptions, exceptions);
    add(ProxyOrigin::User, ProxyKind::Script, script);
    let detect = user.fAutoDetect.as_bool().then(|| "WPAD".to_string());
    add(ProxyOrigin::User, ProxyKind::Detect, detect);

    let mut machine = WINHTTP_PROXY_INFO::default();
    // SAFETY: same as above.
    let _ = unsafe { WinHttpGetDefaultProxyConfiguration(&mut machine) };
    // SAFETY: same as above.
    let [server, exceptions] =
        [machine.lpszProxy, machine.lpszProxyBypass].map(|text| unsafe { take(text) });
    add(ProxyOrigin::Machine, ProxyKind::Server, server);
    add(ProxyOrigin::Machine, ProxyKind::Exceptions, exceptions);

    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
        let kind = match name {
            "NO_PROXY" => ProxyKind::Exceptions,
            _ => ProxyKind::Server,
        };
        let value = std::env::var(name).ok();
        let value = value.filter(|value| !value.is_empty());
        let value = value.map(|value| format!("{name}={}", without_password(&value)));
        add(ProxyOrigin::Environment, kind, value);
    }

    for (origin, key) in [
        (
            ProxyOrigin::ChromePolicy,
            r"Software\Policies\Google\Chrome",
        ),
        (ProxyOrigin::EdgePolicy, r"Software\Policies\Microsoft\Edge"),
    ] {
        for (kind, name) in [
            (ProxyKind::Mode, "ProxyMode"),
            (ProxyKind::Mode, "ProxySettings"),
            (ProxyKind::Server, "ProxyServer"),
            (ProxyKind::Exceptions, "ProxyBypassList"),
            (ProxyKind::Script, "ProxyPacUrl"),
        ] {
            // The machine's wins over the user's.
            let value = text(HKEY_LOCAL_MACHINE, key, name);
            add(
                origin,
                kind,
                value.or_else(|| text(HKEY_CURRENT_USER, key, name)),
            );
        }
    }
    all
}

/// SAFETY: `text` is null or a text that WinHTTP handed over, and it is not used again.
unsafe fn take(text: PWSTR) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let copy = String::from_utf16_lossy(unsafe { text.as_wide() });
    let _ = unsafe { GlobalFree(Some(HGLOBAL(text.as_ptr().cast()))) };
    Some(copy)
}

fn text(root: HKEY, key: &str, name: &str) -> Option<String> {
    let mut buffer = [0_u16; 4 * 1024];
    let mut size = size_of_val(&buffer) as u32;
    let target = Some(buffer.as_mut_ptr().cast());
    let (key, name) = (HSTRING::from(key), HSTRING::from(name));
    // SAFETY: it writes at most `size` bytes and always ends the text with a zero.
    let code = unsafe {
        RegGetValueW(
            root,
            &key,
            &name,
            RRF_RT_REG_SZ,
            None,
            target,
            Some(&mut size),
        )
    };
    let units = (size as usize / 2).saturating_sub(1);
    (code == NO_ERROR).then(|| String::from_utf16_lossy(&buffer[..units]))
}

/// `http://user:password@proxy` keeps only the proxy. It is seen, copied and shared.
fn without_password(value: &str) -> String {
    let Some(at) = value.rfind('@') else {
        return value.into();
    };
    let start = value[..at].find("://").map_or(0, |scheme| scheme + 3);
    format!("{}•••{}", &value[..start], &value[at..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_never_shown() {
        for (value, shown) in [
            ("proxy:8080", "proxy:8080"),
            ("http://ana:s3cr@t@proxy:8080", "http://•••@proxy:8080"),
            ("ana:pa=ss@proxy:8080", "•••@proxy:8080"),
            ("http=a:b@one;https=c:d@two", "•••@two"),
        ] {
            assert_eq!(without_password(value), shown);
        }
    }

    #[test]
    fn a_missing_value_is_nothing() {
        assert_eq!(
            text(HKEY_CURRENT_USER, r"Software\Net-Controller-missing", "a"),
            None
        );
        let known = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        assert!(text(HKEY_LOCAL_MACHINE, known, "ProductName").is_some());
    }
}
