//! Qué filtros hacen falta. Solo la lista: aquí no se cambia nada del sistema.

use std::{io, net::IpAddr, path::Path};

use vigia_engine::firewall::Rules;
use vigia_protocol::Decision;
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        NetworkManagement::WindowsFilteringPlatform::{
            FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
            FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
        },
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            LookupAccountNameW, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
        },
    },
    core::{GUID, HSTRING, PWSTR},
};

use super::windows_rules::{Program, RULES, Rule, Way};
use crate::folders;

/// De más a menos fuerte. Entre los del mismo peso da igual: no se contradicen.
mod weight {
    pub const INTERNAL: u8 = 15;
    pub const SPY: u8 = 14;
    pub const WINDOWS: u8 = 12;
    pub const BLOCKED: u8 = 10;
    pub const ALLOWED: u8 = 8;
    pub const REST: u8 = 0;
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    Permit,
    Block,
    /// No contestar que el puerto está cerrado.
    Hush,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    App(Vec<u8>),
    Service(Vec<u8>),
    Loopback(bool),
    Protocol(u8),
    /// En ICMP, el tipo de mensaje.
    LocalPort(u16, u16),
    RemotePort(u16, u16),
    Remote(IpAddr),
}

/// Las condiciones del mismo tipo se suman; las de tipos distintos se exigen todas.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    pub name: &'static str,
    pub layer: GUID,
    pub weight: u8,
    pub action: Action,
    pub conditions: Vec<Condition>,
    /// Vale desde que arranca el equipo hasta que lo hace el servicio de filtros de Windows.
    pub boot: bool,
    /// Lo que bloquea se cuenta: permitir el programa lo arreglaría.
    pub tells: bool,
}

const CONNECT: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];
const ACCEPT: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];
const DISCARD: [GUID; 2] = [
    FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
    FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
];

fn filter(name: &'static str, weight: u8, action: Action, conditions: &[Condition]) -> Filter {
    Filter {
        name,
        layer: GUID::zeroed(),
        weight,
        action,
        conditions: conditions.to_vec(),
        boot: false,
        tells: false,
    }
}

/// Todos los filtros. Con `only` no afectan a ningún otro programa: es para las pruebas.
pub fn all(rules: &Rules, only: Option<&Path>) -> io::Result<Vec<Filter>> {
    let only = only.map(app_id).transpose()?.map(Condition::App);
    let mut filters = Vec::new();
    let mut add = |layers: &[GUID], filter: Filter| {
        for &layer in layers {
            let mut filter = Filter {
                layer,
                ..filter.clone()
            };
            let named = |condition: &Condition| matches!(condition, Condition::App(_));
            if let Some(only) = &only
                && !filter.conditions.iter().any(named)
            {
                filter.conditions.push(only.clone());
            }
            filters.push(filter);
        }
    };
    let every = [CONNECT, ACCEPT].concat();

    let internal = [Condition::Loopback(true)];
    let internal = filter(
        "Dentro del equipo",
        weight::INTERNAL,
        Action::Permit,
        &internal,
    );
    let mut rest = filter("Bloquear lo demás", weight::REST, Action::Block, &[]);
    rest.tells = true;
    for boot in [false, true] {
        let when = |filter: &Filter| Filter {
            boot,
            ..filter.clone()
        };
        add(&every, when(&internal));
        add(&every, when(&rest));
    }
    let neighbours = [Condition::Protocol(58), Condition::LocalPort(133, 137)];
    add(
        &[CONNECT[1], ACCEPT[1]],
        filter(
            "Vecinos de IPv6",
            weight::INTERNAL,
            Action::Permit,
            &neighbours,
        ),
    );

    let spies: Vec<_> = spies().map(Condition::Remote).collect();
    for (version, layer) in CONNECT.iter().enumerate() {
        let mut spies = spies.clone();
        spies.retain(|spy| matches!(spy, Condition::Remote(ip) if ip.is_ipv6() == (version == 1)));
        if !spies.is_empty() {
            add(
                &[*layer],
                filter("Telemetría de Windows", weight::SPY, Action::Block, &spies),
            );
        }
    }

    for app in &rules.apps {
        // Ya no existe, o no se deja mirar: los demás no pagan por él.
        let Ok(id) = app_id(Path::new(&app.path)) else {
            continue;
        };
        let app_filter = match app.decision {
            Decision::Allow => filter(
                "Permitido",
                weight::ALLOWED,
                Action::Permit,
                &[Condition::App(id)],
            ),
            Decision::Block => Filter {
                tells: true,
                ..filter(
                    "Bloqueado",
                    weight::BLOCKED,
                    Action::Block,
                    &[Condition::App(id)],
                )
            },
        };
        add(&every, app_filter);
    }

    // Lo que no tiene programa, o no es suyo, no se puede limitar a `only`.
    if only.is_none() {
        let hush = [Condition::Loopback(false)];
        add(
            &DISCARD,
            filter("Sigilo", weight::REST, Action::Hush, &hush),
        );
        for rule in &RULES {
            if rules.windows.get(rule.id).copied().unwrap_or(rule.on) {
                windows_rule(rule, &mut add);
            }
        }
    }
    Ok(filters)
}

fn windows_rule(rule: &Rule, add: &mut impl FnMut(&[GUID], Filter)) {
    for part in rule.parts {
        // Un Windows sin ese servicio o ese programa no necesita la regla.
        let Ok(mut who) = who(&part.program) else {
            continue;
        };
        who.extend(part.protocol.map(Condition::Protocol));
        let mut permit = |layers: &[GUID], ports: Vec<Condition>| {
            let conditions = [who.clone(), ports].concat();
            let permit = filter(rule.id, weight::WINDOWS, Action::Permit, &conditions);
            add(layers, permit);
        };
        let ports = part.ports.iter();
        let local: Vec<_> = ports
            .clone()
            .map(|&(low, high)| Condition::LocalPort(low, high))
            .collect();
        let remote: Vec<_> = ports
            .map(|&(low, high)| Condition::RemotePort(low, high))
            .collect();
        match part.way {
            Way::Out => permit(&CONNECT, remote),
            Way::In => permit(&ACCEPT, local),
            Way::Lan => {
                let every = [CONNECT, ACCEPT].concat();
                permit(&every, local);
                if !remote.is_empty() {
                    permit(&every, remote);
                }
            }
        }
    }
}

fn who(program: &Program) -> io::Result<Vec<Condition>> {
    let system = folders::system()?;
    Ok(match program {
        Program::System => vec![Condition::App(app_id(Path::new("System"))?)],
        Program::File(name) => vec![Condition::App(app_id(&system.join(name))?)],
        Program::Service(name) => vec![
            Condition::App(app_id(&system.join("svchost.exe"))?),
            Condition::Service(service(name)?),
        ],
    })
}

/// El nombre que le da Windows a un programa en los filtros. Da error si no existe.
pub fn app_id(path: &Path) -> io::Result<Vec<u8>> {
    if path == Path::new("System") {
        // El núcleo no es un fichero.
        let text = "System\0".encode_utf16();
        return Ok(text.flat_map(u16::to_le_bytes).collect());
    }
    let mut blob = std::ptr::null_mut();
    // SAFETY: si va bien, `blob` apunta a algo de Windows que se copia y se devuelve.
    unsafe {
        super::check(FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut blob))?;
        let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0((&raw mut blob).cast());
        Ok(id)
    }
}

/// Un permiso que solo cumple el proceso donde corre ese servicio.
fn service(name: &str) -> io::Result<Vec<u8>> {
    let account = HSTRING::from(format!(r"NT SERVICE\{name}"));
    let mut sid = [0_u8; 68];
    let mut domain = [0_u16; 256];
    let (mut sid_len, mut domain_len) = (sid.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: cada búfer va con su tamaño, y lo que reserva Windows se copia y se devuelve.
    unsafe {
        let sid = PSID(sid.as_mut_ptr().cast());
        let domain = Some(PWSTR(domain.as_mut_ptr()));
        LookupAccountNameW(
            None,
            &account,
            Some(sid),
            &mut sid_len,
            domain,
            &mut domain_len,
            &mut kind,
        )?;
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text)?;
        let rule = format!("O:SYG:SYD:(A;;CC;;;{})", text.display());
        LocalFree(Some(HLOCAL(text.0.cast())));

        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut len = 0;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(rule),
            SDDL_REVISION_1,
            &mut descriptor,
            Some(&mut len),
        )?;
        let bytes = std::slice::from_raw_parts(descriptor.0.cast::<u8>(), len as usize).to_vec();
        LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(bytes)
    }
}

/// Adonde manda Windows datos de uso, según WindowsSpyBlocker.
pub fn spies() -> impl Iterator<Item = IpAddr> {
    let lines = include_str!("spy.txt").lines().map(str::trim);
    let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
    lines.map(|line| line.parse().expect("una prueba lee la lista entera"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn names(rules: &Rules) -> BTreeSet<&'static str> {
        let filters = all(rules, None).unwrap();
        filters.iter().map(|filter| filter.name).collect()
    }

    #[test]
    fn the_whole_spy_list_is_read() {
        assert_eq!(spies().count(), 167);
        assert!(spies().all(|ip| !ip.is_loopback() && !ip.is_unspecified()));
    }

    #[test]
    fn windows_rules_come_as_in_simplewall() {
        let on: Vec<_> = RULES
            .iter()
            .filter(|rule| rule.on)
            .map(|rule| rule.id)
            .collect();
        let expected = "dns dhcp igmp llmnr mdns netbios ntp ssdp upnp ws_discovery ncsi \
                        certificates lsass kms";
        assert_eq!(on.join(" "), expected);
        let names = names(&Rules::default());
        assert!(on.iter().all(|id| names.contains(id)), "{names:?}");
        assert!(!names.contains("smb") && !names.contains("rdp"));
    }

    #[test]
    fn a_windows_rule_can_be_turned_on_or_off() {
        let mut rules = Rules::default();
        rules.windows.insert("dns".into(), false);
        rules.windows.insert("smb".into(), true);
        let names = names(&rules);
        assert!(!names.contains("dns") && names.contains("smb"));
    }

    #[test]
    fn a_program_that_is_gone_does_not_stop_the_others() {
        let mut rules = Rules::default();
        let own = std::env::current_exe().unwrap();
        rules.decide(r"C:\no\existe.exe", Decision::Allow, None);
        rules.decide(own.to_str().unwrap(), Decision::Allow, None);
        let filters = all(&rules, None).unwrap();
        let allowed = filters.iter().filter(|filter| filter.name == "Permitido");
        assert_eq!(allowed.count(), 4, "entrada y salida, IPv4 e IPv6");
    }

    #[test]
    fn a_test_run_only_touches_its_own_program() {
        let own = std::env::current_exe().unwrap();
        let id = Condition::App(app_id(&own).unwrap());
        let filters = all(&Rules::default(), Some(&own)).unwrap();
        assert!(filters.iter().all(|filter| filter.conditions.contains(&id)));
    }

    #[test]
    fn only_what_an_answer_would_fix_is_told() {
        let filters = all(&Rules::default(), None).unwrap();
        for filter in &filters {
            assert_eq!(filter.tells, filter.name == "Bloquear lo demás");
        }
        let spies = filters.iter().find(|filter| filter.weight == weight::SPY);
        assert_eq!(spies.unwrap().action, Action::Block);
    }
}
