//! Buscar, ordenar, paginar y pasar a CSV, igual para todas las vistas.

use std::{cmp::Ordering, net::SocketAddr};

use serde::Serialize;
use vigia_protocol::{Column, ErrorCode, Event, Query};

const MAX_PAGE: usize = 500;

/// El valor de una celda, para ordenar y para exportar.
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

    /// El nombre con el que viaja en el protocolo.
    pub fn label(value: impl Serialize) -> Self {
        let value = serde_json::to_value(value).unwrap_or_default();
        Self::text(value.as_str().unwrap_or_default())
    }
}

/// Una vista: sus columnas, sus celdas, sus textos de búsqueda y el desempate.
pub trait Table {
    type Item;
    const COLUMNS: &'static [Column];
    fn cell(&self, item: &Self::Item, column: Column) -> Option<Cell>;
    /// Todo lo que se puede buscar, separado por saltos de línea.
    fn haystack(&self, item: &Self::Item) -> String;
    fn tie(&self, item: &Self::Item) -> u64;
}

/// Lo que cumple la consulta, en orden. Sin `sort` se respeta el orden de entrada.
pub fn select<T: Table>(
    table: &T,
    items: Vec<T::Item>,
    query: &Query,
) -> Result<Vec<T::Item>, Event> {
    let words: Vec<_> = query
        .filter
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let mut items = items;
    if !words.is_empty() {
        items.retain(|item| {
            let haystack = table.haystack(item).to_lowercase();
            words.iter().all(|word| haystack.contains(word))
        });
    }
    let Some(sort) = query.sort else {
        return Ok(items);
    };
    if !T::COLUMNS.contains(&sort.column) {
        return Err(Event::Error {
            code: ErrorCode::BadRequest,
            message: format!(
                "la vista {:?} no tiene la columna {:?}",
                query.view, sort.column
            ),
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
    keyed.sort_unstable_by(|(a, tie_a, _), (b, tie_b, _)| {
        let order = match (a, b) {
            (Some(a), Some(b)) if sort.desc => b.cmp(a),
            (Some(a), Some(b)) => a.cmp(b),
            // Lo desconocido, al final en los dos sentidos.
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

/// Con BOM y CRLF, para que Excel lea bien los acentos.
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
    // Una hoja de cálculo ejecutaría como fórmula lo que empiece así.
    let formula = text.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let guard = if formula { "'" } else { "" };
    if formula || text.contains([separator, '"', '\r', '\n']) {
        out.push_str(&format!("\"{guard}{}\"", text.replace('"', "\"\"")));
    } else {
        out.push_str(text);
    }
}
