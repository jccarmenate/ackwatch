//! Search, sort, paginate and convert to CSV, the same for every view.

use std::{
    cmp::Ordering,
    net::{IpAddr, SocketAddr},
};

use controller_protocol::{Column, ErrorCode, Event, Place, Query};
use serde::Serialize;

use crate::rule::{Range, range, within};

pub const MAX_PAGE: usize = 500;
/// Each row is looked at once for every word: with a book in it the engine would answer nobody.
const MAX_FILTER: usize = 2_000;
/// What the cells say that only say something when it is so.
const YES: &str = "yes";

/// A cell's value, for sorting and for exporting.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cell {
    Number(u64),
    Text(String),
    Address(SocketAddr),
}

impl Cell {
    pub fn text(value: &str) -> Self {
        Self::Text(value.into())
    }

    /// The name it travels under in the protocol.
    pub fn label(value: impl Serialize) -> Self {
        let value = serde_json::to_value(value).unwrap_or_default();
        Self::text(value.as_str().unwrap_or_default())
    }
}

/// The country or the owner of an address, or whether it has a bad name.
pub fn place(place: Option<&Place>, column: Column, spanish: bool) -> Option<Cell> {
    let place = place?;
    match column {
        Column::Country => Some(Cell::text(place.country.as_ref()?.name(spanish))),
        Column::Listed => place.listed.as_ref().map(|_| Cell::text(YES)),
        _ => Some(Cell::text(place.owner.as_ref()?)),
    }
}

/// A view: its columns, its cells, its search texts and the tiebreak.
pub trait Table {
    type Item;
    const COLUMNS: &'static [Column];
    fn cell(&self, item: &Self::Item, column: Column) -> Option<Cell>;
    /// Everything that can be searched, separated by newlines.
    fn haystack(&self, item: &Self::Item) -> String;
    /// `word` comes in lowercase.
    fn says(&self, item: &Self::Item, word: &str) -> bool {
        self.haystack(item).to_lowercase().contains(word)
    }
    fn tie(&self, item: &Self::Item) -> u64;
}

enum Kind {
    Number,
    Address,
    Text,
    /// Yes or no.
    Whether,
}

/// What can be written before a colon, and the columns where it is looked for.
const FIELDS: [(&[&str], Kind, &[Column]); 9] = [
    (&["pid"], Kind::Number, &[Column::Pid]),
    (
        &["port", "puerto"],
        Kind::Number,
        &[
            Column::Port,
            Column::Local,
            Column::Remote,
            Column::Source,
            Column::Destination,
        ],
    ),
    (
        &["ip"],
        Kind::Address,
        &[
            Column::Address,
            Column::Local,
            Column::Remote,
            Column::Source,
            Column::Destination,
            Column::Host, // in the history, that of a site without a name
        ],
    ),
    (&["program", "programa"], Kind::Text, &[Column::Name]),
    (&["site", "sitio"], Kind::Text, &[Column::Host]),
    (&["country", "país", "pais"], Kind::Text, &[Column::Country]),
    (&["owner", "dueño"], Kind::Text, &[Column::Owner]),
    (&["issue", "aviso"], Kind::Text, &[Column::Issue]),
    (&["list", "lista"], Kind::Whether, &[Column::Listed]),
];

/// What is searched for: every term has to be met. Among them, `pid:80` looks only at the PID,
/// `"one two"` goes together and `-one` must not be there.
#[derive(Default)]
pub struct Search(Vec<(bool, Term)>);

enum Term {
    Anywhere(String),
    Text(&'static [Column], String),
    Number(&'static [Column], (u64, u64)),
    Address(&'static [Column], Range),
}

impl Search {
    /// It fails with a field that none of these columns has, or whose value makes no sense.
    pub fn new(filter: &str, columns: &[Column]) -> Result<Self, Event> {
        if filter.len() > MAX_FILTER {
            let start: String = filter.chars().take(20).collect();
            return Err(Event::Error {
                code: ErrorCode::BadValue,
                message: format!("{start}…"),
            });
        }
        let mut quoted = false;
        let terms = filter.split(|letter: char| {
            quoted ^= letter == '"';
            letter.is_whitespace() && !quoted
        });
        let mut search = Self::default();
        for term in terms {
            let (mut wanted, term) = match term.strip_prefix('-') {
                Some(rest) => (false, rest),
                None => (true, term),
            };
            let named = term.split_once(':').and_then(|(name, value)| {
                let known = name.to_lowercase();
                let field = FIELDS.iter().find(|(names, ..)| names.contains(&&*known));
                Some((name, value.replace('"', ""), field?))
            });
            let Some((name, value, (_, kind, places))) = named else {
                let word = term.replace('"', "").to_lowercase();
                if !word.is_empty() {
                    search.0.push((wanted, Term::Anywhere(word)));
                }
                continue;
            };
            if !places.iter().any(|place| columns.contains(place)) {
                return Err(Event::Error {
                    code: ErrorCode::NoField,
                    message: format!("{name}:"),
                });
            }
            if value.is_empty() {
                continue; // it is still being written
            }
            let term = match kind {
                Kind::Text => Some(Term::Text(places, value.to_lowercase())),
                Kind::Number => numbers(&value).map(|ends| Term::Number(places, ends)),
                Kind::Address => range(&value).map(|ends| Term::Address(places, ends)),
                Kind::Whether => {
                    let value = value.to_lowercase();
                    let no = "no".starts_with(&value);
                    wanted ^= no;
                    // Also while it is being written.
                    let known = no || [YES, "sí", "si"].iter().any(|yes| yes.starts_with(&value));
                    known.then(|| Term::Text(places, YES.into()))
                }
            };
            let term = term.ok_or_else(|| Event::Error {
                code: ErrorCode::BadValue,
                message: format!("{name}:{value}"),
            })?;
            search.0.push((wanted, term));
        }
        Ok(search)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn fits<T: Table>(&self, table: &T, item: &T::Item) -> bool {
        let any = |places: &[Column], is: &dyn Fn(Cell) -> bool| {
            places
                .iter()
                .any(|place| table.cell(item, *place).is_some_and(is))
        };
        self.0.iter().all(|(wanted, term)| {
            let found = match term {
                Term::Anywhere(word) => table.says(item, word),
                Term::Text(places, text) => any(places, &|cell| match cell {
                    Cell::Text(own) => own.to_lowercase().contains(text),
                    _ => false,
                }),
                Term::Number(places, (low, high)) => any(places, &|cell| match cell {
                    Cell::Number(own) => (*low..=*high).contains(&own),
                    Cell::Address(own) => (*low..=*high).contains(&own.port().into()),
                    Cell::Text(_) => false,
                }),
                Term::Address(places, ends) => {
                    let inside = |ip: IpAddr| within(&[*ends], ip);
                    any(places, &|cell| match cell {
                        Cell::Address(own) => inside(own.ip()),
                        Cell::Text(own) => own.split(", ").any(|ip| ip.parse().is_ok_and(inside)),
                        Cell::Number(_) => false,
                    })
                }
            };
            found == *wanted
        })
    }
}

/// `80` or `8000-9000`.
fn numbers(text: &str) -> Option<(u64, u64)> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    let (low, high) = (low.parse().ok()?, high.parse().ok()?);
    (low <= high).then_some((low, high))
}

/// What matches the query, in order. Without `sort` the input order is kept.
pub fn select<T: Table>(
    table: &T,
    items: Vec<T::Item>,
    query: &Query,
) -> Result<Vec<T::Item>, Event> {
    let search = Search::new(&query.filter, T::COLUMNS)?;
    let mut items = items;
    items.retain(|item| search.fits(table, item));
    let Some(sort) = query.sort else {
        return Ok(items);
    };
    if !T::COLUMNS.contains(&sort.column) {
        return Err(Event::Error {
            code: ErrorCode::BadRequest,
            message: format!("view {:?} has no column {:?}", query.view, sort.column),
        });
    }
    let mut keyed: Vec<_> = items
        .into_iter()
        .map(|item| {
            let cell = match table.cell(&item, sort.column) {
                Some(Cell::Text(text)) => Some(Cell::Text(text.to_lowercase())),
                other => other,
            };
            (cell, table.tie(&item), item)
        })
        .collect();
    keyed.sort_by(|(a, tie_a, _), (b, tie_b, _)| {
        let order = match (a, b) {
            (Some(a), Some(b)) if sort.desc => b.cmp(a),
            (Some(a), Some(b)) => a.cmp(b),
            // The unknown, last in both directions.
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        order.then_with(|| tie_a.cmp(tie_b))
    });
    Ok(keyed.into_iter().map(|(_, _, item)| item).collect())
}

pub fn page<'a, T>(items: &'a [T], query: &Query) -> &'a [T] {
    let from = (query.offset as usize).min(items.len());
    let to = from
        .saturating_add((query.limit as usize).min(MAX_PAGE))
        .min(items.len());
    &items[from..to]
}

/// With BOM and CRLF, so Excel reads accents correctly.
pub fn csv<T: Table>(table: &T, items: &[T::Item], separator: char) -> String {
    let mut out = String::from("\u{feff}");
    let header = T::COLUMNS.iter().map(|column| Some(Cell::label(column)));
    push_line(&mut out, header, separator);
    for item in items {
        push_line(
            &mut out,
            T::COLUMNS.iter().map(|column| table.cell(item, *column)),
            separator,
        );
    }
    out
}

fn push_line(out: &mut String, cells: impl Iterator<Item = Option<Cell>>, separator: char) {
    for (n, cell) in cells.enumerate() {
        if n > 0 {
            out.push(separator);
        }
        match cell {
            Some(Cell::Number(number)) => out.push_str(&number.to_string()),
            Some(Cell::Address(address)) => out.push_str(&address.to_string()),
            Some(Cell::Text(text)) => push_text(out, &text, separator),
            None => {}
        }
    }
    out.push_str("\r\n");
}

fn push_text(out: &mut String, text: &str, separator: char) {
    // A spreadsheet would run anything starting like this as a formula.
    let formula = text.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let guard = if formula { "'" } else { "" };
    if formula || text.contains([separator, '"', '\r', '\n']) {
        out.push_str(&format!("\"{guard}{}\"", text.replace('"', "\"\"")));
    } else {
        out.push_str(text);
    }
}
