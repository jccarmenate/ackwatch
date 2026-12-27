//! The Wi-Fi of each card, and what else is on the air. It is asked in ways that do not need
//! permission to use the location, but for the networks around, which Windows 11 24H2 asks for.

use std::{ffi::c_void, io, ptr, slice, sync::OnceLock, thread, time::Duration};

use controller_protocol::Wifi;
use windows::{
    Win32::{
        Foundation::{HANDLE, NO_ERROR},
        NetworkManagement::WiFi::{
            DOT11_PHY_TYPE, DOT11_SSID, WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES,
            WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_INTF_OPCODE, WLAN_RATE_SET,
            wlan_interface_state_connected, wlan_intf_opcode_channel_number,
            wlan_intf_opcode_current_connection,
        },
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    },
    core::{BOOL, GUID, s, w},
};

/// How long Windows says that looking around takes.
const SCAN: Duration = Duration::from_secs(4);

/// Since Windows 11. The library does not have it yet.
const QUALITY: WLAN_INTF_OPCODE = WLAN_INTF_OPCODE(19);

#[repr(C)]
struct Quality {
    kind: DOT11_PHY_TYPE,
    signal: u32,
    down_kbps: u32,
    up_kbps: u32,
    several: BOOL,
    links: u32,
    first: Link,
}

#[repr(C)]
struct Link {
    id: u8,
    center_mhz: u32,
    width: u32,
    strength: i32,
    rates: WLAN_RATE_SET,
}

type Open = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type Close = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
type Cards =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
type Query = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    WLAN_INTF_OPCODE,
    *const c_void,
    *mut u32,
    *mut *mut c_void,
    *mut i32,
) -> u32;
type Scan = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    *const DOT11_SSID,
    *const c_void,
    *const c_void,
) -> u32;
type Networks = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    *const DOT11_SSID,
    i32,
    BOOL,
    *const c_void,
    *mut *mut WLAN_BSS_LIST,
) -> u32;
type Free = unsafe extern "system" fn(*const c_void);

struct Library {
    open: Open,
    close: Close,
    cards: Cards,
    query: Query,
    scan: Scan,
    networks: Networks,
    free: Free,
}

/// Windows Server may come without it, and Net Controller has to open there too.
fn library() -> Option<&'static Library> {
    static LIBRARY: OnceLock<Option<Library>> = OnceLock::new();
    let load = || {
        // SAFETY: only from the system folder, and with the signatures of its documentation.
        unsafe {
            let from =
                LoadLibraryExW(w!("wlanapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
            macro_rules! function {
                ($name:literal, $kind:ty) => {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(
                        GetProcAddress(from, s!($name))?,
                    )
                };
            }
            Some(Library {
                open: function!("WlanOpenHandle", Open),
                close: function!("WlanCloseHandle", Close),
                cards: function!("WlanEnumInterfaces", Cards),
                query: function!("WlanQueryInterface", Query),
                scan: function!("WlanScan", Scan),
                networks: function!("WlanGetNetworkBssList", Networks),
                free: function!("WlanFreeMemory", Free),
            })
        }
    };
    LIBRARY.get_or_init(load).as_ref()
}

struct Session(&'static Library, HANDLE);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: it is ours, and nobody else closes it.
        unsafe { (self.0.close)(self.1, ptr::null()) };
    }
}

/// What Windows allocates and we have to free.
struct Given<T>(&'static Library, *mut T, u32);

impl<T> Drop for Given<T> {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it, and it is not used again.
        unsafe { (self.0.free)(self.1.cast()) };
    }
}

fn done(code: u32) -> io::Result<()> {
    match code == NO_ERROR.0 {
        true => Ok(()),
        false => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

impl Session {
    fn open() -> io::Result<Self> {
        let library = library().ok_or(io::ErrorKind::Unsupported)?;
        let (mut version, mut handle) = (0, HANDLE::default());
        // SAFETY: Windows writes both.
        done(unsafe { (library.open)(2, ptr::null(), &mut version, &mut handle) })?;
        Ok(Self(library, handle))
    }

    /// Those that are connected.
    fn cards(&self) -> io::Result<Vec<GUID>> {
        let mut list = ptr::null_mut();
        // SAFETY: Windows leaves the list, with as many as it says.
        unsafe {
            done((self.0.cards)(self.1, ptr::null(), &mut list))?;
            let list = Given(self.0, list, 0);
            let first = (&raw const (*list.1).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>();
            let all = slice::from_raw_parts(first, (*list.1).dwNumberOfItems as usize);
            let on = all
                .iter()
                .filter(|card| card.isState == wlan_interface_state_connected);
            Ok(on.map(|card| card.InterfaceGuid).collect())
        }
    }

    /// SAFETY: `T` is what Windows gives for that question.
    unsafe fn ask<T>(&self, card: &GUID, what: WLAN_INTF_OPCODE) -> io::Result<Given<T>> {
        let (mut size, mut answer) = (0, ptr::null_mut());
        let (none, kind) = (ptr::null(), ptr::null_mut());
        done(unsafe { (self.0.query)(self.1, card, what, none, &mut size, &mut answer, kind) })?;
        Ok(Given(self.0, answer.cast(), size))
    }

    fn wifi(&self, card: &GUID) -> io::Result<Wifi> {
        // SAFETY: each question with its answer, which is only read as far as it goes.
        unsafe {
            let channel = self.ask::<u32>(card, wlan_intf_opcode_channel_number)?;
            let channel = channel.1.read_unaligned();
            if let Ok(found) = self.ask::<Quality>(card, QUALITY) {
                let links = std::mem::offset_of!(Quality, first);
                let whole = links + std::mem::offset_of!(Link, rates);
                if found.2 as usize >= whole {
                    let quality = &*found.1;
                    let center = (quality.links > 0).then_some(quality.first.center_mhz);
                    return Ok(Wifi {
                        signal: quality.signal.min(100) as u8,
                        mhz: mhz(channel, center.unwrap_or_default()),
                        down_kbps: quality.down_kbps,
                        up_kbps: quality.up_kbps,
                    });
                }
            }
            // On Windows 10, where it needs no permission.
            let found =
                self.ask::<WLAN_CONNECTION_ATTRIBUTES>(card, wlan_intf_opcode_current_connection)?;
            let found = (*found.1).wlanAssociationAttributes;
            Ok(Wifi {
                signal: found.wlanSignalQuality.min(100) as u8,
                mhz: mhz(channel, 0),
                down_kbps: found.ulRxRate,
                up_kbps: found.ulTxRate,
            })
        }
    }
}

/// `near`: where it is, more or less, because the channels of 6 GHz repeat the numbers of others.
fn mhz(channel: u32, near: u32) -> u32 {
    match channel {
        _ if near >= 5_925 => 5_950 + 5 * channel,
        14 => 2_484,
        0..=13 => 2_407 + 5 * channel,
        _ => 5_000 + 5 * channel,
    }
}

/// The Wi-Fi of each card that is connected.
pub fn connections() -> Vec<(GUID, Wifi)> {
    let Ok(session) = Session::open() else {
        return Vec::new();
    };
    let cards = session.cards().unwrap_or_default().into_iter();
    cards
        .filter_map(|card| Some((card, session.wifi(&card).ok()?)))
        .collect()
}

/// The channel of each network around, in MHz. It takes some seconds.
pub fn nearby() -> io::Result<Vec<u32>> {
    let session = Session::open()?;
    let card = session.cards()?.into_iter().next();
    let card = card.ok_or(io::ErrorKind::NotFound)?;
    let (handle, library) = (session.1, session.0);
    let none = ptr::null();
    // SAFETY: the pointers live during each call, and the list has as many as it says.
    unsafe {
        done((library.scan)(handle, &card, ptr::null(), none, none))?;
        thread::sleep(SCAN);
        let mut list = ptr::null_mut();
        let (every, any) = (ptr::null(), 3);
        let secure = BOOL(0);
        done((library.networks)(
            handle, &card, every, any, secure, none, &mut list,
        ))?;
        let list = Given(library, list, 0);
        let first = (&raw const (*list.1).wlanBssEntries).cast::<WLAN_BSS_ENTRY>();
        let all = slice::from_raw_parts(first, (*list.1).dwNumberOfItems as usize);
        Ok(all
            .iter()
            .map(|bss| bss.ulChCenterFrequency / 1_000)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::mhz;

    #[test]
    fn the_same_number_is_another_channel_in_another_band() {
        for (channel, near, expected) in [
            (1, 2_412, 2_412),
            (6, 2_447, 2_437),
            (14, 0, 2_484),
            (36, 5_210, 5_180),
            (149, 0, 5_745),
            (37, 6_135, 6_135),
            (1, 5_985, 5_955),
        ] {
            assert_eq!(mhz(channel, near), expected);
        }
    }
}
