//! Lo que necesita Windows para funcionar en una red. Puertos según la documentación de Microsoft:
//! "Service overview and network port requirements for Windows".

use Program::{File, Service, System};
use Way::{In, Lan, Out};

pub struct Rule {
    pub id: &'static str,
    /// Si viene activa.
    pub on: bool,
    pub parts: &'static [Part],
}

pub struct Part {
    pub program: Program,
    pub way: Way,
    pub protocol: Option<u8>,
    /// Vacío: todos.
    pub ports: &'static [(u16, u16)],
}

pub enum Program {
    System,
    /// Uno de los servicios que comparten `svchost.exe`.
    Service(&'static str),
    /// En la carpeta del sistema.
    File(&'static str),
}

#[derive(Clone, Copy, PartialEq)]
pub enum Way {
    /// Hacia ese puerto de otro equipo.
    Out,
    /// A ese puerto de este equipo.
    In,
    /// En los dos sentidos y con el puerto en cualquiera de los lados: anuncios en la red local.
    Lan,
}

const ICMP_V6: u8 = 58;
const IGMP: u8 = 2;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ESP: u8 = 50;
const AH: u8 = 51;

const fn part(program: Program, way: Way, protocol: u8, ports: &'static [(u16, u16)]) -> Part {
    Part {
        program,
        way,
        protocol: Some(protocol),
        ports,
    }
}

const fn rule(id: &'static str, on: bool, parts: &'static [Part]) -> Rule {
    Rule { id, on, parts }
}

const WEB: &[(u16, u16)] = &[(80, 80), (443, 443)];

pub static RULES: [Rule; 21] = [
    rule(
        "dns",
        true,
        &[
            part(Service("Dnscache"), Out, UDP, &[(53, 53)]),
            part(Service("Dnscache"), Out, TCP, &[(53, 53)]),
        ],
    ),
    rule(
        "dhcp",
        true,
        &[part(Service("Dhcp"), Lan, UDP, &[(67, 68), (546, 547)])],
    ),
    rule(
        "igmp",
        true,
        &[
            part(System, Lan, IGMP, &[]),
            // Lo mismo en IPv6; el "puerto" es el tipo de mensaje.
            part(System, Lan, ICMP_V6, &[(130, 132), (143, 143)]),
        ],
    ),
    rule(
        "llmnr",
        true,
        &[part(Service("Dnscache"), Lan, UDP, &[(5355, 5355)])],
    ),
    rule(
        "mdns",
        true,
        &[part(Service("Dnscache"), Lan, UDP, &[(5353, 5353)])],
    ),
    rule(
        "netbios",
        true,
        &[
            part(System, Lan, UDP, &[(137, 138)]),
            part(System, Lan, TCP, &[(139, 139)]),
        ],
    ),
    rule(
        "ntp",
        true,
        &[part(Service("W32Time"), Out, UDP, &[(123, 123)])],
    ),
    rule(
        "ssdp",
        true,
        &[part(Service("SSDPSRV"), Lan, UDP, &[(1900, 1900)])],
    ),
    rule(
        "upnp",
        true,
        &[
            part(System, In, TCP, &[(2869, 2869)]),
            part(Service("SSDPSRV"), Out, TCP, &[(2869, 2869), (5000, 5000)]),
            part(Service("upnphost"), Out, TCP, &[(2869, 2869), (5000, 5000)]),
        ],
    ),
    rule(
        "ws_discovery",
        true,
        &[
            part(Service("fdPHost"), Lan, UDP, &[(3702, 3702)]),
            part(Service("FDResPub"), Lan, UDP, &[(3702, 3702)]),
            part(File("dashost.exe"), Lan, UDP, &[(3702, 3702)]),
            part(System, Lan, TCP, &[(5357, 5358)]),
        ],
    ),
    rule(
        "ncsi",
        true,
        &[
            part(Service("NlaSvc"), Out, TCP, WEB),
            // Desde Windows 11 lo comprueba este otro.
            part(Service("netprofm"), Out, TCP, WEB),
        ],
    ),
    rule(
        "certificates",
        true,
        &[part(Service("CryptSvc"), Out, TCP, WEB)],
    ),
    rule(
        "lsass",
        true,
        &[Part {
            program: File("lsass.exe"),
            way: Out,
            protocol: None,
            ports: &[],
        }],
    ),
    rule(
        "kms",
        true,
        &[part(File("SppExtComObj.exe"), Out, TCP, &[(1688, 1688)])],
    ),
    rule(
        "windows_update",
        false,
        &[
            part(Service("wuauserv"), Out, TCP, WEB),
            part(Service("DoSvc"), Out, TCP, WEB),
            part(Service("UsoSvc"), Out, TCP, WEB),
        ],
    ),
    rule(
        "microsoft_account",
        false,
        &[part(Service("wlidsvc"), Out, TCP, WEB)],
    ),
    rule(
        "printers",
        false,
        &[part(
            File("spoolsv.exe"),
            Out,
            TCP,
            &[(515, 515), (631, 631), (9100, 9100)],
        )],
    ),
    rule(
        "rdp",
        false,
        &[
            part(Service("TermService"), In, TCP, &[(3389, 3389)]),
            part(Service("TermService"), In, UDP, &[(3389, 3389)]),
        ],
    ),
    rule("smb", false, &[part(System, Lan, TCP, &[(445, 445)])]),
    rule(
        "snmp",
        false,
        &[
            part(File("snmp.exe"), Lan, UDP, &[(161, 162)]),
            part(File("snmptrap.exe"), Lan, UDP, &[(161, 162)]),
        ],
    ),
    rule(
        "ipsec",
        false,
        &[
            part(Service("IKEEXT"), Lan, UDP, &[(500, 500), (4500, 4500)]),
            part(System, Lan, UDP, &[(1701, 1701)]),
            part(System, Lan, ESP, &[]),
            part(System, Lan, AH, &[]),
        ],
    ),
];

/// Con la forma que espera el motor.
pub static DEFAULTS: [(&str, bool); RULES.len()] = {
    let mut defaults = [("", false); RULES.len()];
    let mut n = 0;
    while n < RULES.len() {
        defaults[n] = (RULES[n].id, RULES[n].on);
        n += 1;
    }
    defaults
};
