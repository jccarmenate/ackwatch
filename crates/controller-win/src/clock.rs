//! The clock on the wall.

use windows::Win32::{
    Foundation::FILETIME,
    System::{SystemInformation::GetLocalTime, Time::SystemTimeToFileTime},
};

/// Days since 1601. It changes at midnight here, not in Greenwich.
pub fn day() -> u32 {
    let mut time = FILETIME::default();
    // SAFETY: both only touch the values they are given.
    let _ = unsafe { SystemTimeToFileTime(&GetLocalTime(), &mut time) };
    let ticks = u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    (ticks / (86_400 * 10_000_000)) as u32
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn today_is_at_most_a_day_away_from_greenwich() {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // From 1601 to 1970.
        let there = since.as_secs() / 86_400 + 134_774;
        assert!(there.abs_diff(super::day().into()) <= 1);
    }
}
