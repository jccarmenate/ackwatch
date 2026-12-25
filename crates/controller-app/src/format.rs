//! Figures to read. What is not known is `—`, never 0.

use crate::texts::Lang;

pub const UNKNOWN: &str = "—";

pub fn number(value: f64, digits: usize, lang: Lang) -> String {
    let text = format!("{value:.digits$}");
    let text = match text.contains('.') {
        true => text.trim_end_matches('0').trim_end_matches('.'),
        false => &text,
    };
    match lang {
        Lang::Es => text.replace('.', ","),
        Lang::En => text.into(),
    }
}

pub fn bytes(value: Option<u64>, lang: Lang) -> String {
    let Some(value) = value else {
        return UNKNOWN.into();
    };
    if value == 0 {
        return "0".into();
    }
    let unit = (value.ilog2() / 10).min(4);
    let scaled = value as f64 / (1_u64 << (10 * unit)) as f64;
    let digits = if scaled < 100.0 { 1 } else { 0 };
    let unit = ["B", "KB", "MB", "GB", "TB"][unit as usize];
    format!("{} {unit}", number(scaled, digits, lang))
}

pub fn rate(value: Option<u64>, lang: Lang) -> String {
    let text = bytes(value, lang);
    match value {
        None | Some(0) => text,
        Some(_) => text + "/s",
    }
}

pub fn age(from_ms: u64, now_ms: u64) -> String {
    let seconds = now_ms.saturating_sub(from_ms) / 1_000;
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3_600 => format!("{} min", seconds / 60),
        3_600..86_400 => format!("{} h", seconds / 3_600),
        _ => format!("{} d", seconds / 86_400),
    }
}

pub fn duration(us: u64, lang: Lang) -> String {
    match us {
        0..10_000 => format!("{} ms", number(us as f64 / 1e3, 1, lang)),
        10_000..1_000_000 => format!("{} ms", us / 1_000),
        1_000_000..60_000_000 => format!("{} s", number(us as f64 / 1e6, 1, lang)),
        _ => age(0, us / 1_000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates() {
        let text = |value| rate(value, Lang::Es);
        assert_eq!(text(None), "—");
        assert_eq!(text(Some(0)), "0");
        assert_eq!(text(Some(512)), "512 B/s");
        assert_eq!(text(Some(1_536)), "1,5 KB/s");
        assert_eq!(text(Some(2_048)), "2 KB/s");
        assert_eq!(text(Some(12_900_000)), "12,3 MB/s");
        assert_eq!(text(Some(220_000_000)), "210 MB/s");
        assert_eq!(rate(Some(1_536), Lang::En), "1.5 KB/s");
    }

    #[test]
    fn volumes() {
        assert_eq!(bytes(None, Lang::Es), "—");
        assert_eq!(bytes(Some(0), Lang::Es), "0");
        assert_eq!(bytes(Some(1_536), Lang::Es), "1,5 KB");
        assert_eq!(bytes(Some(5 << 40), Lang::Es), "5 TB");
        assert_eq!(bytes(Some(u64::MAX), Lang::Es), "16777216 TB");
    }

    #[test]
    fn durations() {
        let text = |us| duration(us, Lang::Es);
        assert_eq!([text(0), text(1_260)], ["0 ms", "1,3 ms"]);
        assert_eq!(text(758_800), "758 ms");
        assert_eq!([text(12_340_000), text(61_000_000)], ["12,3 s", "1 min"]);
    }

    #[test]
    fn ages() {
        let after = |seconds: u64| age(1_000, 1_000 + seconds * 1_000);
        assert_eq!(after(0), "0 s");
        assert_eq!(after(59), "59 s");
        assert_eq!(after(60), "1 min");
        assert_eq!(after(3_600), "1 h");
        assert_eq!(after(86_400), "1 d");
        // The window's clock may run slightly behind the engine's.
        assert_eq!(age(2_000, 1_000), "0 s");
    }
}
