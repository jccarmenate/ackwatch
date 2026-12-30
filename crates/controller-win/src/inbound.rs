//! What the firewall of Windows says it lets in. It is only read, never changed.

use std::{env, io, ops::RangeInclusive};

use controller_engine::inbound::{Inbound, Profile, Rule};
use controller_protocol::Proto;
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS},
        NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, NET_FW_ACTION_ALLOW, NET_FW_MODIFY_STATE_GP_OVERRIDE,
            NET_FW_PROFILE_TYPE2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC, NetFwPolicy2,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegEnumValueW, RegOpenKeyExW,
                RegQueryInfoKeyW,
            },
            Services::{GetServiceDisplayNameW, OpenSCManagerW, SC_HANDLE, SC_MANAGER_CONNECT},
        },
    },
    core::{HSTRING, Owned, PCWSTR, PWSTR, Result, w},
};

/// One text for each. What COM tells of them leaves out what some are for: one for wireless
/// screens looks as if it opened every port. How they are written is in [MS-GPFAS] 2.2.2.
const RULES: PCWSTR =
    w!(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
/// Where an organization puts its own: they are not among those that are read.
const OF_OTHERS: [PCWSTR; 2] = [
    w!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall"),
    w!(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules"
    ),
];

/// While it lives, this thread can use COM.
pub(crate) struct Com;

impl Com {
    pub(crate) fn start() -> Result<Self> {
        // SAFETY: each one that succeeds is undone once, when dropped, in the same thread.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok()?;
        Ok(Self)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: the pair of the one in `start`.
        unsafe { CoUninitialize() };
    }
}

pub fn read() -> io::Result<Inbound> {
    let _com = Com::start()?;
    let names = Names::open()?;
    let shown = |mut rule: Rule| {
        let service = rule.service.take();
        rule.service = service.map(|name| names.shown(&name).unwrap_or(name));
        rule
    };
    let texts = texts()?;
    let rules = texts.iter().filter_map(|text| rule(text)).map(shown);
    // SAFETY: COM has started, and stays so until everything that is asked for here is dropped.
    let (profiles, managed) = unsafe { state_now() }?;
    Ok(Inbound {
        profiles,
        rules: rules.collect(),
        managed,
    })
}

/// The kinds of network there are now, and whether something else has a say.
///
/// SAFETY: COM has to have started in this thread.
unsafe fn state_now() -> Result<(Vec<Profile>, bool)> {
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }?;
    let now = unsafe { policy.CurrentProfileTypes() }?;
    let mut managed = unsafe { policy.LocalPolicyModifyState() }? == NET_FW_MODIFY_STATE_GP_OVERRIDE
        || OF_OTHERS.iter().any(|key| !matches!(open(*key), Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult()));
    let mut profiles = Vec::new();
    for profile in [
        NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC,
    ] {
        if now & profile.0 != 0 {
            profiles.push(unsafe { state(&policy, profile) }?);
            // The adapters it leaves alone.
            managed |= !unsafe { policy.get_ExcludedInterfaces(profile) }?.is_empty();
        }
    }
    Ok((profiles, managed))
}

unsafe fn state(policy: &INetFwPolicy2, profile: NET_FW_PROFILE_TYPE2) -> Result<Profile> {
    unsafe {
        Ok(Profile {
            id: profile.0 as u32,
            on: policy.get_FirewallEnabled(profile)?.as_bool(),
            allows: policy.get_DefaultInboundAction(profile)? == NET_FW_ACTION_ALLOW,
            shut: policy.get_BlockAllInboundTraffic(profile)?.as_bool(),
        })
    }
}

fn open(key: PCWSTR) -> Result<Owned<HKEY>> {
    let mut opened = HKEY::default();
    // SAFETY: the path is a constant, and the key is closed when dropped.
    unsafe {
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, None, KEY_READ, &mut opened).ok()?;
        Ok(Owned::new(opened))
    }
}

fn texts() -> Result<Vec<String>> {
    let key = open(RULES)?;
    let (mut longest_name, mut longest) = (0, 0);
    // SAFETY: it only fills in the two numbers.
    unsafe {
        let (name, value) = (Some(&raw mut longest_name), Some(&raw mut longest));
        RegQueryInfoKeyW(
            *key, None, None, None, None, None, None, None, name, value, None, None,
        )
    }
    .ok()?;
    let mut name = vec![0_u16; longest_name as usize + 1];
    let mut text = vec![0_u16; longest as usize / 2 + 1];
    let mut all = Vec::new();
    for index in 0.. {
        let (mut name_len, mut size) = (name.len() as u32, text.len() as u32 * 2);
        let mut kind = 0;
        // SAFETY: it writes at most what fits in each one, and says how much it was.
        let code = unsafe {
            RegEnumValueW(
                *key,
                index,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(text.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        if code == ERROR_NO_MORE_ITEMS {
            break;
        }
        // One that has just been added may not fit: they are read again soon.
        code.ok()?;
        if kind == REG_SZ.0 {
            let text = String::from_utf16_lossy(&text[..size as usize / 2]);
            all.push(text.trim_end_matches('\0').into());
        }
    }
    Ok(all)
}

/// `None`: it is off, for what goes out, for what has no ports, or left out on purpose.
fn rule(text: &str) -> Option<Rule> {
    let mut rule = Rule {
        profiles: 0,
        allows: true,
        proto: None,
        ports: Vec::new(),
        program: None,
        service: None,
        packaged: false,
        everywhere: true,
        vague: false,
    };
    let (mut on, mut comes_in, mut of_an_account) = (false, false, false);
    // The first one is the version.
    for field in text.split('|').skip(1).filter(|field| !field.is_empty()) {
        let (key, value) = field.split_once('=')?;
        match key {
            "Active" => on = value.eq_ignore_ascii_case("TRUE"),
            "Dir" => comes_in = value.eq_ignore_ascii_case("In"),
            "Action" => match value {
                "Allow" => {}
                "Block" => rule.allows = false,
                _ => rule.vague = true,
            },
            "Profile" => match value {
                "Domain" => rule.profiles |= NET_FW_PROFILE2_DOMAIN.0 as u32,
                "Private" => rule.profiles |= NET_FW_PROFILE2_PRIVATE.0 as u32,
                "Public" => rule.profiles |= NET_FW_PROFILE2_PUBLIC.0 as u32,
                _ => rule.vague = true,
            },
            "Protocol" => match value {
                "6" => rule.proto = Some(Proto::Tcp),
                "17" => rule.proto = Some(Proto::Udp),
                "256" => {}
                _ => return None,
            },
            "LPort" | "LPort2_10" | "LPort2_20" => match ports(value) {
                Some(ports) => rule.ports.push(ports),
                // Those of a system service, which hands them out: any.
                None => {
                    rule.vague = true;
                    rule.ports.push(0..=u16::MAX);
                }
            },
            "App" => rule.program = Some(expanded(value)),
            "Svc" => rule.service = Some(value.into()),
            "AppPkgId" => rule.packaged = true,
            "RA4" | "RA6" | "RA42" | "RA62" => rule.everywhere = false,
            "LUAuth" | "LUAuth2_24" => of_an_account = true,
            "Name" | "Desc" | "EmbedCtxt" | "Edge" | "Defer" => {}
            // shortcut: those for wireless screens, sharing with who is near and Teredo do not
            // count. A port that only those reach is told as blocked.
            _ if key.starts_with("TTK") => return None,
            _ => rule.vague = true,
        }
    }
    // shortcut: whose each program is, is not known, and a single one of these would put every port
    // in doubt. Without it, a port may look more open than it is, never less.
    if !on || !comes_in || (of_an_account && !rule.allows) {
        return None;
    }
    rule.vague |= of_an_account;
    if rule.profiles == 0 {
        rule.profiles = u32::MAX;
    }
    Some(rule)
}

/// `None`: a name that does not say which they are, such as `RPC` or `Teredo`.
fn ports(text: &str) -> Option<RangeInclusive<u16>> {
    match text.split_once('-') {
        _ if text == "RPC-EPMap" => Some(135..=135),
        _ if ["IPHTTPSIn", "IPTLSIn"].contains(&text) => Some(443..=443),
        Some((from, to)) => Some(from.parse().ok()?..=to.parse().ok()?),
        None => text.parse().ok().map(|port| port..=port),
    }
}

/// With its variables, such as `%SystemRoot%`, in their place.
fn expanded(path: &str) -> String {
    let mut parts = path.split('%');
    let mut whole: String = parts.next().unwrap_or_default().into();
    while let Some(name) = parts.next() {
        match (env::var(name), parts.next()) {
            (Ok(value), Some(rest)) => whole = whole + &value + rest,
            (_, Some(rest)) => whole = format!("{whole}%{name}%{rest}"),
            (_, None) => whole = whole + "%" + name,
        }
    }
    whole
}

/// The rules name the services in one way and their list in another.
struct Names(Owned<SC_HANDLE>);

impl Names {
    fn open() -> Result<Self> {
        // SAFETY: the handle is ours and is closed when dropped.
        unsafe {
            let manager = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;
            Ok(Self(Owned::new(manager)))
        }
    }

    fn shown(&self, name: &str) -> Option<String> {
        let mut shown = [0; 257]; // the longest that Windows accepts
        let mut len = shown.len() as u32;
        let (name, into) = (HSTRING::from(name), PWSTR(shown.as_mut_ptr()));
        // SAFETY: it writes at most `len` units, and then says how many.
        unsafe { GetServiceDisplayNameW(*self.0, &name, Some(into), &mut len) }.ok()?;
        Some(String::from_utf16_lossy(shown.get(..len as usize)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With what they all have.
    fn read(rest: &str) -> Option<Rule> {
        rule(&format!(
            "v2.31|Action=Allow|Active=TRUE|Dir=In|{rest}|Name=Test|"
        ))
    }

    #[test]
    fn a_rule_is_read_whole() {
        let root = env::var("SystemRoot").unwrap();
        let text = r"Protocol=6|Profile=Private|Profile=Public|LPort=80|LPort2_10=5000-5010|LPort=RPC-EPMap|RA4=LocalSubnet|App=%SystemRoot%\system32\svchost.exe|Svc=Rpcss|Edge=TRUE";
        let expected = Rule {
            profiles: 6,
            allows: true,
            proto: Some(Proto::Tcp),
            ports: vec![80..=80, 5000..=5010, 135..=135],
            program: Some(root + r"\system32\svchost.exe"),
            service: Some("Rpcss".into()),
            packaged: false,
            everywhere: false,
            vague: false,
        };
        assert_eq!(read(text), Some(expected));
        let all = read("Desc=Everything").unwrap();
        assert_eq!(
            (all.profiles, all.proto, all.everywhere),
            (u32::MAX, None, true)
        );
        assert!(all.ports.is_empty() && all.program.is_none() && !all.vague);
    }

    #[test]
    fn what_does_not_count_or_is_not_understood() {
        assert_eq!(rule("v2.31|Action=Allow|Active=FALSE|Dir=In|"), None);
        assert_eq!(rule("v2.31|Action=Allow|Active=TRUE|Dir=Out|"), None);
        assert_eq!(rule("nonsense|more"), None);
        assert_eq!(read("Protocol=1|ICMP4=8:*"), None);
        assert_eq!(read("App=System|TTK2_27=WFDKmDriver"), None);
        for vague in [
            "Protocol=6|LPort=RPC",
            "IFType=Wireless",
            "LUAuth=O:LSD:(A;;CC;;;S-1-5-84-0-0-0-0-0)",
            "Something=New",
        ] {
            assert!(read(vague).unwrap().vague, "{vague}");
        }
        assert!(read("AppPkgId=S-1-15-2-1").unwrap().packaged);
        let blocks = |rest| rule(&format!("v2.31|Action=Block|Active=TRUE|Dir=In|{rest}|"));
        assert!(!blocks("App=System").unwrap().allows);
        assert_eq!(blocks("LUAuth=O:LSD:(A;;CC;;;S-1-5-84-0-0-0-0-0)"), None);
    }

    #[test]
    fn variables_are_replaced() {
        assert_eq!(expanded(r"C:\100%\a.exe"), r"C:\100%\a.exe");
        assert_eq!(expanded(r"%not there%\a.exe"), r"%not there%\a.exe");
        assert_eq!(expanded("System"), "System");
    }

    #[test]
    fn the_rules_name_the_services_as_their_list_does() {
        let shown = Names::open().unwrap().shown("RpcSs").unwrap();
        let all = crate::services::by_pid().unwrap();
        assert!(all.values().flatten().any(|name| *name == shown), "{shown}");
        assert_eq!(Names::open().unwrap().shown("nothing of the sort"), None);
    }
}
