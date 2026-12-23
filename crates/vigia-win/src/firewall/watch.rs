//! Qué se está bloqueando.

use std::{
    collections::HashMap,
    ffi::c_void,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{PoisonError, mpsc},
    thread::{self, JoinHandle},
};

use vigia_engine::{firewall::Attempt, system::AttemptSink};
use vigia_protocol::Proto;
use windows::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
        Storage::FileSystem::QueryDosDeviceW,
    },
    core::HSTRING,
};

use super::{Engine, Told, check};

/// Sin sitio se pierden: el programa volverá a intentarlo.
const QUEUE: usize = 1_000;
/// Rutas ya traducidas que se recuerdan.
const KNOWN: usize = 1_000;
const INBOUND: u32 = 0x3900;

pub struct Watch {
    /// Declarada antes que `context`: Windows deja de avisar antes de soltarlo.
    subscription: Subscription,
    context: Option<Box<Context>>,
    thread: Option<JoinHandle<()>>,
}

struct Subscription {
    engine: Engine,
    events: HANDLE,
}

// SAFETY: es un número que solo usa `Drop`.
unsafe impl Send for Subscription {}

struct Context {
    told: Told,
    raw: mpsc::SyncSender<Raw>,
}

/// Lo que se copia del aviso de Windows.
struct Raw {
    app: Vec<u16>,
    remote: SocketAddr,
    protocol: u8,
    inbound: bool,
}

impl Watch {
    pub fn start(told: Told, sink: AttemptSink) -> io::Result<Self> {
        let engine = Engine::open(false)?;
        let (raw, inbox) = mpsc::sync_channel(QUEUE);
        let context = Box::new(Context { told, raw });
        let yes = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: 1 },
        };
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let mut events = HANDLE::default();
        let to = Some((&raw const *context).cast::<c_void>());
        // SAFETY: `context` no se mueve y vive más que la suscripción.
        unsafe {
            check(FwpmEngineSetOption0(
                engine.0,
                FWPM_ENGINE_COLLECT_NET_EVENTS,
                &yes,
            ))?;
            let code = FwpmNetEventSubscribe4(
                engine.0,
                &subscription,
                Some(told_by_windows),
                to,
                &mut events,
            );
            check(code)?;
        }
        Ok(Self {
            subscription: Subscription { engine, events },
            context: Some(context),
            thread: Some(thread::spawn(move || translate(&inbox, &sink))),
        })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: es la suscripción que se hizo al empezar; al volver ya no hay avisos en curso.
        unsafe { FwpmNetEventUnsubscribe0(self.subscription.engine.0, self.subscription.events) };
        self.context = None; // sin quien mande, el hilo termina
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// La llama Windows en un hilo suyo: solo copia. Un `panic` aquí cerraría el programa.
unsafe extern "system" fn told_by_windows(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    // SAFETY: Windows da un aviso válido mientras dura la llamada, y el contexto es el de `start`.
    unsafe {
        let (Some(context), Some(event)) = (context.cast::<Context>().as_ref(), event.as_ref())
        else {
            return;
        };
        if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
            return;
        }
        let Some(drop) = event.Anonymous.classifyDrop.as_ref() else {
            return;
        };
        let told = context.told.lock().unwrap_or_else(PoisonError::into_inner);
        if !told.contains(&drop.filterId) {
            return;
        }
        if let Some(raw) = copy(&event.header, drop) {
            let _ = context.raw.try_send(raw);
        }
    }
}

/// SAFETY: los punteros de la cabecera tienen que ser válidos según sus marcas.
unsafe fn copy(
    header: &FWPM_NET_EVENT_HEADER3,
    drop: &FWPM_NET_EVENT_CLASSIFY_DROP2,
) -> Option<Raw> {
    let has = |flag| header.flags & flag != 0;
    let needed = FWPM_NET_EVENT_FLAG_APP_ID_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
    if header.flags & needed != needed || header.appId.data.is_null() {
        return None;
    }
    // SAFETY: lo garantiza quien llama, y cada unión se lee según la versión de IP.
    let (app, ip) = unsafe {
        let app = std::slice::from_raw_parts(header.appId.data, header.appId.size as usize);
        let ip = match header.ipVersion {
            FWP_IP_VERSION_V4 => IpAddr::V4(Ipv4Addr::from(header.Anonymous2.remoteAddrV4)),
            FWP_IP_VERSION_V6 => {
                IpAddr::V6(Ipv6Addr::from(header.Anonymous2.remoteAddrV6.byteArray16))
            }
            _ => return None,
        };
        (app, ip)
    };
    let units = app
        .as_chunks()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    let port = if has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) {
        header.remotePort
    } else {
        0
    };
    Some(Raw {
        app: units.take_while(|unit| *unit != 0).collect(),
        remote: SocketAddr::new(ip, port),
        protocol: header.ipProtocol,
        inbound: drop.msFwpDirection == INBOUND,
    })
}

fn translate(inbox: &mpsc::Receiver<Raw>, sink: &AttemptSink) {
    let mut known: HashMap<Vec<u16>, Option<String>> = HashMap::new();
    for raw in inbox {
        if known.len() >= KNOWN {
            known.clear();
        }
        let path = known
            .entry(raw.app)
            .or_insert_with_key(|app| real_path(&String::from_utf16_lossy(app)));
        // Una unidad que Windows ya no conoce: no hay fichero al que dar permiso.
        let Some(path) = path.clone() else {
            continue;
        };
        sink(Attempt {
            path,
            remote: raw.remote,
            proto: match raw.protocol {
                6 => Some(Proto::Tcp),
                17 => Some(Proto::Udp),
                _ => None,
            },
            inbound: raw.inbound,
        });
    }
}

/// De `\device\harddiskvolume3\…` a `C:\…`, con sus mayúsculas.
fn real_path(app: &str) -> Option<String> {
    let path = to_drive(app, &volumes())?;
    let real = std::fs::canonicalize(&path).ok();
    let real = real.and_then(|real| real.to_str().map(String::from));
    let real = real.and_then(|real| real.strip_prefix(r"\\?\").map(String::from));
    // Una ruta de red sale como `\\?\UNC\…`: esa ya estaba bien.
    Some(real.filter(|real| real.len() == path.len()).unwrap_or(path))
}

fn to_drive(app: &str, volumes: &[(String, String)]) -> Option<String> {
    if !app.starts_with('\\') {
        return Some(app.into()); // "System"
    }
    let under = |device: &str| {
        let (start, rest) = app.split_at_checked(device.len())?;
        (start.eq_ignore_ascii_case(device) && rest.starts_with('\\')).then_some(rest)
    };
    if let Some(shared) = under(r"\device\mup") {
        return Some(format!(r"\{shared}"));
    }
    let mut found = volumes
        .iter()
        .filter_map(|(device, drive)| Some(format!("{drive}{}", under(device)?)));
    found.next()
}

/// Cada unidad y el nombre que le da el sistema.
fn volumes() -> Vec<(String, String)> {
    let mut volumes = Vec::new();
    for letter in 'A'..='Z' {
        let drive = format!("{letter}:");
        let mut target = [0; 1024];
        // SAFETY: Windows escribe como mucho lo que mide el búfer.
        let len = unsafe { QueryDosDeviceW(&HSTRING::from(&*drive), Some(&mut target)) };
        let first = target[..len as usize].split(|unit| *unit == 0).next();
        if let Some(first) = first.filter(|first| !first.is_empty()) {
            volumes.push((String::from_utf16_lossy(first), drive));
        }
    }
    volumes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_become_drive_paths() {
        let volumes = [
            (r"\Device\HarddiskVolume3".into(), "C:".into()),
            (r"\Device\HarddiskVolume30".into(), "D:".into()),
        ];
        let path = |app| to_drive(app, &volumes);
        assert_eq!(
            path(r"\device\harddiskvolume3\a\b.exe").unwrap(),
            r"C:\a\b.exe"
        );
        assert_eq!(
            path(r"\device\harddiskvolume30\b.exe").unwrap(),
            r"D:\b.exe"
        );
        assert_eq!(path(r"\device\harddiskvolume9\b.exe"), None);
        assert_eq!(path(r"\device\mup\nas\x\b.exe").unwrap(), r"\\nas\x\b.exe");
        assert_eq!(path("System").unwrap(), "System");
    }

    #[test]
    fn this_program_gets_its_real_name_back() {
        let own = std::env::current_exe().unwrap();
        let id = super::super::filters::app_id(&own).unwrap();
        let units = id.as_chunks().0.iter();
        let units: Vec<_> = units.map(|pair| u16::from_le_bytes(*pair)).collect();
        let text = String::from_utf16_lossy(&units);
        let text = text.trim_end_matches('\0');
        assert!(text.starts_with(r"\device\"), "{text}");
        assert_eq!(real_path(text).unwrap(), own.to_str().unwrap());
    }
}
