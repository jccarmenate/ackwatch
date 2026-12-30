//! The clock on the wall.

use controller_protocol::Month;
use windows::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    System::{
        SystemInformation::GetLocalTime,
        Time::{FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime},
    },
};

/// Between 1601, where Windows counts from, and 1970.
const TO_1970_MS: u64 = 11_644_473_600_000;

/// The month, the day, the hour and the minute here, given the milliseconds since 1970.
pub fn local(ms: u64) -> Option<(u16, u16, u16, u16)> {
    let ticks = ms.checked_add(TO_1970_MS)?.checked_mul(10_000)?;
    let time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let (mut there, mut here) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: they only touch the values they are given.
    unsafe {
        FileTimeToSystemTime(&time, &mut there).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &there, &mut here).ok()?;
    }
    Some((here.wMonth, here.wDay, here.wHour, here.wMinute))
}

/// Days since 1601. It changes at midnight here, not in Greenwich.
pub fn day() -> u32 {
    let mut time = FILETIME::default();
    // SAFETY: both only touch the values they are given.
    let _ = unsafe { SystemTimeToFileTime(&GetLocalTime(), &mut time) };
    let ticks = u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    (ticks / (86_400 * 10_000_000)) as u32
}

/// The day of the week, from Monday, and the minute of the day.
pub fn moment() -> (usize, u16) {
    // SAFETY: it asks for nothing.
    let time = unsafe { GetLocalTime() };
    // Windows counts from Sunday.
    let day = (usize::from(time.wDayOfWeek) + 6) % 7;
    (day, time.wHour * 60 + time.wMinute)
}

/// The date and the time, to name a file with.
pub fn stamp() -> String {
    // SAFETY: it asks for nothing.
    let now = unsafe { GetLocalTime() };
    format!(
        "{}-{:02}-{:02}-{:02}{:02}{:02}",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond
    )
}

/// The year and the month.
pub fn month() -> Month {
    // SAFETY: it asks for nothing.
    let time = unsafe { GetLocalTime() };
    (time.wYear.into(), time.wMonth.into())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn the_day_of_the_week_goes_with_the_day() {
        // Day 0, 1 January 1601, was a Monday.
        let (before, (day, minute), after) = (super::day(), super::moment(), super::day());
        assert!([before, after].contains(&(before - before % 7 + day as u32)) || before != after);
        assert!(minute < 24 * 60);
    }

    #[test]
    fn a_moment_is_told_as_the_clock_on_the_wall() {
        let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // Around the change of minute, the second try is right.
        let right = || {
            let (_, minute) = super::moment();
            let (month, _, hour, past) = super::local(now().as_millis() as u64).unwrap();
            (hour * 60 + past, u32::from(month)) == (minute, super::month().1)
        };
        assert!(right() || right());
        assert_eq!(super::local(u64::MAX), None);
    }

    #[test]
    fn today_is_at_most_a_day_away_from_greenwich() {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // From 1601 to 1970.
        let there = since.as_secs() / 86_400 + 134_774;
        assert!(there.abs_diff(super::day().into()) <= 1);
    }
}
