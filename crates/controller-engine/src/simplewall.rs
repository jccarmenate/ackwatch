//! What simplewall had decided, from its `profile.xml`.

use std::collections::HashSet;

use crate::firewall::Presence;

#[derive(Debug, Default, PartialEq)]
pub struct Profile {
    /// Paths.
    pub allow: Vec<String>,
    pub block: Vec<String>,
    /// How many are left out: they no longer exist,
    pub gone: u32,
    /// had no lasting answer,
    pub undecided: u32,
    /// or are services and Store apps, which are not known by a file.
    pub others: u32,
    /// The rules that the user wrote there.
    pub rules: u32,
}

/// `None`: it is not one of its profiles, or it is cut short, compressed or encrypted.
pub fn read(text: &str, presence: impl Fn(&str) -> Presence) -> Option<Profile> {
    let mut profile = Profile::default();
    let mut seen = HashSet::new();
    let (mut section, mut apps) = ("", false);
    let mut left = text;
    loop {
        left = &left[left.find('<')? + 1..];
        if left.starts_with("!--") {
            left = left.split_once("-->")?.1;
            continue;
        }
        let tag = &left[..end(left)?];
        left = &left[tag.len()..];
        match tag.split([' ', '\t', '\r', '\n', '/']).next()? {
            // One that ends.
            "" if tag == "/root" => return apps.then_some(profile),
            "" => section = "",
            "item" if section == "rules_custom" => profile.rules += 1,
            "item" if section == "apps" => {
                let path = value(tag, "path")?;
                if !seen.insert(path.to_lowercase()) {
                    continue;
                }
                let yes = |name| value(tag, name).is_some_and(|text| text == "true");
                // What was allowed for a while must not stay allowed.
                let allowed = yes("is_enabled") && value(tag, "timer").is_none();
                if !is_file(&path) {
                    profile.others += 1;
                } else if presence(&path) == Presence::Gone {
                    profile.gone += 1;
                } else if allowed {
                    profile.allow.push(path);
                } else if yes("is_silent") && !yes("is_enabled") {
                    profile.block.push(path);
                } else {
                    profile.undecided += 1;
                }
            }
            name => {
                apps |= name == "apps";
                if !tag.ends_with('/') {
                    section = name;
                }
            }
        }
    }
}

/// Where a tag ends: a value may have a `>` inside.
fn end(tag: &str) -> Option<usize> {
    let mut quote = None;
    tag.find(|letter| {
        match (quote, letter) {
            (None, '>') => return true,
            (None, '"' | '\'') => quote = Some(letter),
            (Some(open), _) if open == letter => quote = None,
            _ => {}
        }
        false
    })
}

fn value(tag: &str, name: &str) -> Option<String> {
    let mut left = tag;
    loop {
        let (before, after) = left.split_once('=')?;
        let quote = after.chars().next().filter(|open| "\"'".contains(*open))?;
        let (value, rest) = after[1..].split_once(quote)?;
        if before.split_whitespace().last() == Some(name) {
            let plain = value.replace("&lt;", "<").replace("&gt;", ">");
            let plain = plain.replace("&quot;", "\"").replace("&apos;", "'");
            // The last one, so as not to undo what was only written.
            return Some(plain.replace("&amp;", "&"));
        }
        left = rest;
    }
}

/// `C:\…`
fn is_file(path: &str) -> bool {
    let mut letters = path.chars();
    letters
        .next()
        .is_some_and(|drive| drive.is_ascii_alphabetic())
        && letters.as_str().starts_with(":\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<root timestamp="1766900000" type="3" version="5">
	<apps>
		<item path="C:\Games &amp; more\a&gt;b's.exe" timestamp="1" is_enabled="true"/>
		<item path="C:\rogue.exe" timestamp="1" is_silent="true"/>
		<item path="C:\quiet.exe" timestamp="1" is_silent="true" is_enabled="true"/>
		<item path="C:\new.exe" timestamp="1"/>
		<item path="C:\for-an-hour.exe" timestamp="1" timer="1766903600" is_enabled="true"/>
		<item path="C:\old.exe" timestamp="1" is_enabled="true"/>
		<item path="c:\ROGUE.exe" timestamp="1" is_enabled="true"/>
		<item path="System" timestamp="1" is_undeletable="true" is_enabled="true"/>
		<item path="S-1-15-2-1" timestamp="1" is_enabled="true"/>
		<!-- <item path="C:\taken-out.exe" is_enabled="true"/> -->
	</apps>
	<rules_custom>
		<item name="Mine" rule="1.2.3.4" is_enabled="true"/>
	</rules_custom>
	<rules_config/>
</root>
"#;

    fn presence(path: &str) -> Presence {
        match path == r"C:\old.exe" {
            true => Presence::Gone,
            // A USB drive that is not there does not leave its programs out.
            false => Presence::Unknown,
        }
    }

    #[test]
    fn what_was_decided_is_read_and_the_rest_is_counted() {
        let expected = Profile {
            allow: vec![r"C:\Games & more\a>b's.exe".into(), r"C:\quiet.exe".into()],
            block: vec![r"C:\rogue.exe".into()],
            gone: 1,
            undecided: 2,
            others: 2,
            rules: 1,
        };
        assert_eq!(read(PROFILE, presence), Some(expected));
    }

    #[test]
    fn half_a_profile_or_something_else_is_not_one() {
        for (at, _) in PROFILE.trim_end().char_indices() {
            assert_eq!(read(&PROFILE[..at], presence), None, "{at}");
        }
        for text in ["<root></root>", "<html><apps></apps></html>", "{}", "<"] {
            assert_eq!(read(text, presence), None, "{text}");
        }
        for empty in ["<root><apps></apps></root>", "<root><apps/></root>"] {
            assert_eq!(read(empty, presence), Some(Profile::default()));
        }
    }
}
