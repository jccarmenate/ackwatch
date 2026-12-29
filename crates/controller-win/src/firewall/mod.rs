//! The firewall over the Windows filters (WFP). They are added and removed here.

use std::{
    collections::HashSet,
    io,
    net::IpAddr,
    path::{Component, Path, PathBuf, Prefix},
    ptr::null_mut,
    sync::{Arc, Mutex, PoisonError},
};

use controller_engine::{
    firewall::{Presence, Rules},
    system::{AttemptSink, Wall, WallTools},
};
use windows::{
    Win32::{
        Foundation::{
            FWP_E_ALREADY_EXISTS, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
        },
        NetworkManagement::WindowsFilteringPlatform::*,
        Storage::FileSystem::GetDriveTypeW,
        System::{Rpc::RPC_C_AUTHN_WINNT, WindowsProgramming::DRIVE_FIXED},
    },
    core::{GUID, HRESULT, HSTRING, PWSTR},
};

use crate::{clock, etw::is_elevated, folders, install, signature};
use filters::{Action, Condition, Filter};
use watch::Watch;

pub(crate) mod filters;
mod watch;
mod windows_rules;

const PROVIDER: GUID = GUID::from_u128(0x5e1f0c3a_7d42_4b0e_9a86_2f4c1b7d9e10);
const SUBLAYER: GUID = GUID::from_u128(0x5e1f0c3a_7d42_4b0e_9a86_2f4c1b7d9e11);
const NAME: &str = "Ackwatch";

/// Our own filters that must be reported when they block.
type Told = Arc<Mutex<HashSet<u64>>>;
/// Filters remembered. Windows does not repeat their numbers.
const KNOWN: usize = 100_000;

pub struct WindowsWall {
    keys: Keys,
    /// For testing: the filters go away by themselves when the program closes.
    trial: Option<Trial>,
    told: Told,
    watch: Option<Watch>,
}

#[derive(Clone, Copy)]
struct Keys {
    provider: GUID,
    sublayer: GUID,
}

struct Trial {
    engine: Engine,
    only: Option<PathBuf>,
}

impl WindowsWall {
    pub fn new() -> Self {
        Self {
            keys: Keys {
                provider: PROVIDER,
                sublayer: SUBLAYER,
            },
            trial: None,
            told: Told::default(),
            watch: None,
        }
    }

    fn with_engine<T>(&self, work: impl FnOnce(&Engine) -> io::Result<T>) -> io::Result<T> {
        match &self.trial {
            Some(trial) => work(&trial.engine),
            None => work(&Engine::open(false)?),
        }
    }
}

impl Default for WindowsWall {
    fn default() -> Self {
        Self::new()
    }
}

impl Wall for WindowsWall {
    fn available(&self) -> bool {
        is_elevated()
    }

    fn windows_rules(&self) -> &'static [(&'static str, bool)] {
        &windows_rules::DEFAULTS
    }

    fn apply(&mut self, rules: &Rules) -> io::Result<()> {
        let only = self.trial.as_ref().and_then(|trial| trial.only.as_deref());
        let filters = filters::all(rules, only)?;
        let lasting = self.trial.is_none();
        self.with_engine(|engine| {
            engine.transaction(|| engine.replace(self.keys, &filters, lasting, &self.told))
        })
    }

    fn remove(&mut self) -> io::Result<()> {
        self.with_engine(|engine| engine.transaction(|| engine.clear(self.keys)))
    }

    fn watch(&mut self, sink: AttemptSink) -> io::Result<()> {
        self.watch = None;
        self.watch = Some(Watch::start(self.told.clone(), sink)?);
        Ok(())
    }

    fn load(&self) -> io::Result<Rules> {
        install::load()
    }

    fn save(&self, rules: &Rules) -> io::Result<()> {
        install::save(rules)
    }

    fn moment(&self) -> (usize, u16) {
        clock::moment()
    }

    fn account(&self, name: &str) -> bool {
        filters::accounts(&[name.into()]).is_ok()
    }

    fn tools(&self) -> WallTools {
        WallTools {
            verifier: Arc::new(signature::verify),
            presence: Box::new(presence),
            autostart: Box::new(|on| match on {
                true => install::enable(install::TASK),
                false => install::disable(install::TASK),
            }),
            simplewall: Box::new(simplewall),
        }
    }
}

/// The emergency exit: it removes everything without opening any window.
pub fn turn_off() -> io::Result<()> {
    let mut wall = WindowsWall::new();
    wall.remove()?;
    for task in [install::TASK, folders::BEFORE] {
        install::disable(task)?;
    }
    let rules = install::load()?;
    match rules.on {
        true => install::save(&Rules { on: false, ..rules }),
        false => Ok(()), // it may not even be installed
    }
}

/// Whether the program is still in place. When in doubt, unknown.
pub fn presence(path: &str) -> Presence {
    let path = Path::new(path);
    let Err(error) = std::fs::metadata(path) else {
        return Presence::Exists;
    };
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Presence::Unknown;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return Presence::Unknown;
    };
    // A USB or network drive may be missing today, or be another one with the same letter.
    let root = format!(r"{}:\", char::from(letter));
    // SAFETY: the string lives during the call.
    let fixed = unsafe { GetDriveTypeW(&HSTRING::from(&*root)) } == DRIVE_FIXED;
    let gone = error.kind() == io::ErrorKind::NotFound;
    match gone && fixed && std::fs::metadata(root).is_ok() {
        true => Presence::Gone,
        false => Presence::Unknown,
    }
}

/// Whether simplewall has its filters in place. Without permission to look, no.
fn simplewall() -> bool {
    let providers = Engine::open(false).and_then(|engine| engine.providers());
    let mut names = providers.into_iter().flatten();
    names.any(|name| name.eq_ignore_ascii_case("simplewall"))
}

fn check(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        // Windows sometimes gives a code of its own and sometimes a COM one.
        _ => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn check_or(code: u32, fine: HRESULT) -> io::Result<()> {
    match code == fine.0 as u32 {
        true => Ok(()),
        false => check(code),
    }
}

struct Engine(HANDLE);

// SAFETY: Windows allows using the connection from any thread.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: `open` opened it and nobody else closes it.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    /// With `dynamic`, everything added disappears when it is dropped.
    fn open(dynamic: bool) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            // How long to wait if another program is changing its filters.
            txnWaitTimeoutInMSec: 10_000,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        // SAFETY: `session` lives during the call.
        let code =
            unsafe { FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, Some(&session), &mut engine) };
        check(code)?;
        Ok(Self(engine))
    }

    /// All or nothing.
    fn transaction<T>(&self, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        // SAFETY: the connection is open.
        unsafe {
            check(FwpmTransactionBegin0(self.0, 0))?;
            let done = work().and_then(|done| check(FwpmTransactionCommit0(self.0)).map(|()| done));
            if done.is_err() {
                FwpmTransactionAbort0(self.0);
            }
            done
        }
    }

    /// Removes our own filters and adds these. It must be called in a transaction.
    fn replace(
        &self,
        keys: Keys,
        filters: &[Filter],
        lasting: bool,
        told: &Told,
    ) -> io::Result<()> {
        self.clear(keys)?;
        self.introduce(keys, lasting)?;
        let mut ids = HashSet::new();
        for filter in filters {
            if filter.boot && !lasting {
                continue; // they do not fit in a test session
            }
            let id = self.add(keys, filter, lasting)?;
            if filter.tells {
                ids.insert(id);
            }
        }
        // Before they take effect, so as not to miss the first block.
        // And without forgetting the previous ones: Windows reports late, and if this is undone they remain.
        let mut told = told.lock().unwrap_or_else(PoisonError::into_inner);
        if told.len() > KNOWN {
            told.clear();
        }
        told.extend(ids);
        Ok(())
    }

    /// Tells Windows whose filters these are.
    fn introduce(&self, keys: Keys, lasting: bool) -> io::Result<()> {
        let name = HSTRING::from(NAME);
        let display = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_ptr().cast_mut()),
            description: PWSTR::null(),
        };
        let mut key = keys.provider;
        let provider = FWPM_PROVIDER0 {
            providerKey: key,
            displayData: display,
            flags: if lasting {
                FWPM_PROVIDER_FLAG_PERSISTENT
            } else {
                0
            },
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: keys.sublayer,
            displayData: display,
            flags: if lasting {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            },
            providerKey: &mut key,
            // Among the first to look, to be able to report what it blocks even with another firewall.
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: Windows copies both structures and what they point to.
        unsafe {
            check_or(
                FwpmProviderAdd0(self.0, &provider, None),
                FWP_E_ALREADY_EXISTS,
            )?;
            check_or(
                FwpmSubLayerAdd0(self.0, &sublayer, None),
                FWP_E_ALREADY_EXISTS,
            )
        }
    }

    fn clear(&self, keys: Keys) -> io::Result<()> {
        for filter in self.own(keys)? {
            // SAFETY: the key belongs to one of our own filters that was just read.
            check(unsafe { FwpmFilterDeleteByKey0(self.0, &filter) })?;
        }
        // SAFETY: they are our own keys.
        unsafe {
            let code = FwpmSubLayerDeleteByKey0(self.0, &keys.sublayer);
            check_or(code, FWP_E_SUBLAYER_NOT_FOUND)?;
            let code = FwpmProviderDeleteByKey0(self.0, &keys.provider);
            check_or(code, FWP_E_PROVIDER_NOT_FOUND)
        }
    }

    /// The keys of our own filters.
    fn own(&self, keys: Keys) -> io::Result<Vec<GUID>> {
        let mut own = Vec::new();
        let mut list = HANDLE::default();
        // SAFETY: each page is read before giving it back and the list is closed at the end.
        unsafe {
            check(FwpmFilterCreateEnumHandle0(self.0, None, &mut list))?;
            let read = pages(
                |page, count| FwpmFilterEnum0(self.0, list, PAGE, page, count),
                |filter: &FWPM_FILTER0| {
                    let provider = filter.providerKey.as_ref();
                    if provider == Some(&keys.provider) {
                        own.push(filter.filterKey);
                    }
                },
            );
            FwpmFilterDestroyEnumHandle0(self.0, list);
            read?;
        }
        Ok(own)
    }

    /// The names of those who add filters.
    fn providers(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        let mut list = HANDLE::default();
        // SAFETY: as in `own`.
        unsafe {
            check(FwpmProviderCreateEnumHandle0(self.0, None, &mut list))?;
            let read = pages(
                |page, count| FwpmProviderEnum0(self.0, list, PAGE, page, count),
                |provider: &FWPM_PROVIDER0| {
                    let name = provider.displayData.name;
                    if !name.is_null() {
                        names.push(name.display().to_string());
                    }
                },
            );
            FwpmProviderDestroyEnumHandle0(self.0, list);
            read?;
        }
        Ok(names)
    }

    fn add(&self, keys: Keys, filter: &Filter, lasting: bool) -> io::Result<u64> {
        let count = filter.conditions.len();
        // Windows gets pointers to what is inside: with the space reserved, nothing moves.
        let mut blobs = Vec::with_capacity(count);
        let mut ranges = Vec::with_capacity(count);
        let mut addresses = Vec::with_capacity(2 * count);
        let mut adapters = Vec::with_capacity(count);
        let mut conditions = Vec::with_capacity(count);
        for condition in &filter.conditions {
            conditions.push(match condition {
                Condition::App(id) => {
                    blobs.push(blob(id));
                    let blob = blobs.last_mut().map_or(null_mut(), |blob| blob);
                    let value = FWP_CONDITION_VALUE0_0 { byteBlob: blob };
                    equal(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, value)
                }
                Condition::User(descriptor) => {
                    blobs.push(blob(descriptor));
                    let blob = blobs.last_mut().map_or(null_mut(), |blob| blob);
                    let value = FWP_CONDITION_VALUE0_0 { sd: blob };
                    equal(
                        FWPM_CONDITION_ALE_USER_ID,
                        FWP_SECURITY_DESCRIPTOR_TYPE,
                        value,
                    )
                }
                Condition::Loopback(inside) => {
                    let value = FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    };
                    FWPM_FILTER_CONDITION0 {
                        matchType: match inside {
                            true => FWP_MATCH_FLAGS_ALL_SET,
                            false => FWP_MATCH_FLAGS_NONE_SET,
                        },
                        ..equal(FWPM_CONDITION_FLAGS, FWP_UINT32, value)
                    }
                }
                Condition::Protocol(number) => {
                    let value = FWP_CONDITION_VALUE0_0 { uint8: *number };
                    equal(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, value)
                }
                Condition::LocalPort(low, high) | Condition::RemotePort(low, high) => {
                    let end = |port| FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: port },
                    };
                    ranges.push(FWP_RANGE0 {
                        valueLow: end(*low),
                        valueHigh: end(*high),
                    });
                    let range = ranges.last_mut().map_or(null_mut(), |range| range);
                    let field = match condition {
                        Condition::LocalPort(..) => FWPM_CONDITION_IP_LOCAL_PORT,
                        _ => FWPM_CONDITION_IP_REMOTE_PORT,
                    };
                    let value = FWP_CONDITION_VALUE0_0 { rangeValue: range };
                    FWPM_FILTER_CONDITION0 {
                        matchType: FWP_MATCH_RANGE,
                        ..equal(field, FWP_RANGE_TYPE, value)
                    }
                }
                Condition::RemoteRange(low, high) | Condition::LocalRange(low, high) => {
                    let mut end = |ip: &IpAddr| match ip {
                        IpAddr::V4(ip) => FWP_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_VALUE0_0 {
                                uint32: (*ip).into(),
                            },
                        },
                        IpAddr::V6(ip) => {
                            addresses.push(FWP_BYTE_ARRAY16 {
                                byteArray16: ip.octets(),
                            });
                            let ip = addresses.last_mut().map_or(null_mut(), |ip| ip);
                            FWP_VALUE0 {
                                r#type: FWP_BYTE_ARRAY16_TYPE,
                                Anonymous: FWP_VALUE0_0 { byteArray16: ip },
                            }
                        }
                    };
                    ranges.push(FWP_RANGE0 {
                        valueLow: end(low),
                        valueHigh: end(high),
                    });
                    let range = ranges.last_mut().map_or(null_mut(), |range| range);
                    let field = match condition {
                        Condition::LocalRange(..) => FWPM_CONDITION_IP_LOCAL_ADDRESS,
                        _ => FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    };
                    let value = FWP_CONDITION_VALUE0_0 { rangeValue: range };
                    FWPM_FILTER_CONDITION0 {
                        matchType: FWP_MATCH_RANGE,
                        ..equal(field, FWP_RANGE_TYPE, value)
                    }
                }
                Condition::Adapter(number) => {
                    adapters.push(*number);
                    let number = adapters.last_mut().map_or(null_mut(), |number| number);
                    let value = FWP_CONDITION_VALUE0_0 { uint64: number };
                    equal(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, value)
                }
                Condition::Remote(IpAddr::V4(ip)) => {
                    let value = FWP_CONDITION_VALUE0_0 {
                        uint32: (*ip).into(),
                    };
                    equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, value)
                }
                Condition::Remote(IpAddr::V6(ip)) => {
                    addresses.push(FWP_BYTE_ARRAY16 {
                        byteArray16: ip.octets(),
                    });
                    let ip = addresses.last_mut().map_or(null_mut(), |ip| ip);
                    let value = FWP_CONDITION_VALUE0_0 { byteArray16: ip };
                    equal(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_BYTE_ARRAY16_TYPE,
                        value,
                    )
                }
            });
        }

        let name = HSTRING::from(format!("{NAME}: {}", filter.name));
        let mut provider = keys.provider;
        // With 64 bits the place is exact; with 8, Windows chooses it within the weight.
        let place = u64::from(u32::MAX - filter.rank.unwrap_or_default());
        let mut exact = (u64::from(filter.weight) << 60) | place;
        let weight = match filter.rank {
            Some(_) => FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 { uint64: &mut exact },
            },
            None => FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
        };
        let raw = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_ptr().cast_mut()),
                description: PWSTR::null(),
            },
            flags: match (filter.boot, lasting) {
                (true, _) => FWPM_FILTER_FLAG_BOOTTIME,
                (false, true) => FWPM_FILTER_FLAG_PERSISTENT,
                (false, false) => FWPM_FILTER_FLAG_NONE,
            },
            providerKey: &mut provider,
            layerKey: filter.layer,
            subLayerKey: keys.sublayer,
            weight,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: action(filter),
            ..Default::default()
        };
        let mut id = 0;
        // SAFETY: everything `raw` points to lives until the end of this function, and Windows copies it.
        check(unsafe { FwpmFilterAdd0(self.0, &raw, None, Some(&mut id)) })?;
        Ok(id)
    }
}

const PAGE: u32 = 512;

/// SAFETY: `next` must fill a page of valid pointers to `T` that has to be given back.
unsafe fn pages<T>(
    mut next: impl FnMut(*mut *mut *mut T, *mut u32) -> u32,
    mut each: impl FnMut(&T),
) -> io::Result<()> {
    loop {
        let mut page = null_mut();
        let mut count = 0;
        check(next(&mut page, &mut count))?;
        if page.is_null() {
            return Ok(());
        }
        // SAFETY: guaranteed by the caller.
        unsafe {
            for item in std::slice::from_raw_parts(page, count as usize) {
                each(&**item);
            }
            FwpmFreeMemory0((&raw mut page).cast());
        }
        if count < PAGE {
            return Ok(());
        }
    }
}

/// Windows does not write to what it is given this way.
fn blob(bytes: &[u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: bytes.len() as u32,
        data: bytes.as_ptr().cast_mut(),
    }
}

fn equal(
    field: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

fn action(filter: &Filter) -> FWPM_ACTION0 {
    let kind = match filter.action {
        Action::Permit => FWP_ACTION_PERMIT,
        Action::Block => FWP_ACTION_BLOCK,
        Action::Hush => FWP_ACTION_CALLOUT_TERMINATING,
    };
    // The one Windows ships for not answering.
    let silent = match filter.layer == FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD {
        true => FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP,
        false => FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
    };
    FWPM_ACTION0 {
        r#type: kind,
        Anonymous: FWPM_ACTION0_0 {
            calloutKey: match filter.action {
                Action::Hush => silent,
                _ => GUID::zeroed(),
            },
        },
    }
}

#[cfg(test)]
mod tests;
