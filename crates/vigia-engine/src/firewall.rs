//! Qué programas pueden conectarse. Decide sin conocer Windows ni el reloj.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::SocketAddr,
};

use serde::{Deserialize, Serialize};
use vigia_protocol::{Decision, Notice, Proto, Signature, SignatureStatus};

use crate::monitor::endpoint;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct App {
    pub path: String,
    pub decision: Decision,
    /// Quién lo firmaba al decidir: cuando se actualice, este fichero ya no estará.
    pub signer: Option<String>,
}

/// Lo que se guarda.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    pub on: bool,
    pub apps: Vec<App>,
    /// Reglas de Windows cambiadas por el usuario; las demás, como vienen de fábrica.
    pub windows: BTreeMap<String, bool>,
}

/// Una conexión que se ha bloqueado.
#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    pub path: String,
    pub remote: SocketAddr,
    pub proto: Option<Proto>,
    pub inbound: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Presence {
    Exists,
    Gone,
    /// Falta la unidad o no se deja mirar.
    Unknown,
}

/// Más pendientes que estos no los mira nadie: se olvida el que lleva más tiempo sin intentarlo.
const MAX_WAITING: usize = 1_000;
/// Lo que calla "Más tarde".
const LATER_MS: u64 = 15 * 60_000;

/// Un programa que se ha intentado conectar.
struct Seen {
    last: Attempt,
    /// `None`: aún se está mirando.
    signature: Option<Signature>,
    attempts: u64,
    last_ms: u64,
    /// Por orden de llegada.
    order: u64,
    asks: bool,
    quiet_until_ms: u64,
}

#[derive(Default)]
pub struct Firewall {
    pub rules: Rules,
    /// Por ruta en minúsculas.
    seen: HashMap<String, Seen>,
    arrived: u64,
}

fn key(path: &str) -> String {
    path.to_lowercase()
}

pub fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// La ruta con cada número cambiado por `#`: igual en todas las versiones de un programa.
fn shape(path: &str) -> String {
    let mut shape = String::new();
    for letter in key(path).chars() {
        match letter.is_ascii_digit() {
            true if shape.ends_with('#') => {}
            true => shape.push('#'),
            false => shape.push(letter),
        }
    }
    shape
}

fn valid_signer(signature: &Signature) -> Option<&str> {
    let valid = signature.status == SignatureStatus::Valid;
    signature.signer.as_deref().filter(|_| valid)
}

impl Rules {
    pub fn find(&self, path: &str) -> Option<&App> {
        let path = key(path);
        self.apps.iter().find(|app| key(&app.path) == path)
    }

    /// Sin `signature` se conserva el firmante que ya se supiera.
    pub fn decide(&mut self, path: &str, decision: Decision, signature: Option<&Signature>) {
        let signer = match signature {
            Some(signature) => valid_signer(signature).map(String::from),
            None => self.find(path).and_then(|app| app.signer.clone()),
        };
        self.forget(path);
        self.apps.push(App {
            path: path.into(),
            decision,
            signer,
        });
    }

    pub fn forget(&mut self, path: &str) {
        let path = key(path);
        self.apps.retain(|app| key(&app.path) != path);
    }

    /// La decisión sobre otra versión del mismo programa, si no hay dudas.
    pub fn inherited(&self, path: &str, signature: &Signature) -> Option<Decision> {
        let signer = valid_signer(signature)?;
        let shape_of_new = shape(path);
        let same =
            |app: &&App| app.signer.as_deref() == Some(signer) && shape(&app.path) == shape_of_new;
        let mut decisions = self.apps.iter().filter(same).map(|app| app.decision);
        let first = decisions.next()?;
        decisions.all(|other| other == first).then_some(first)
    }
}

impl Firewall {
    pub fn new(rules: Rules) -> Self {
        Self {
            rules,
            ..Self::default()
        }
    }

    /// `true` la primera vez que se ve: hay que mirar su firma y contarlo con `verified`.
    pub fn attempt(&mut self, attempt: Attempt, now_ms: u64) -> bool {
        let key = key(&attempt.path);
        if let Some(seen) = self.seen.get_mut(&key) {
            seen.last = Attempt {
                path: std::mem::take(&mut seen.last.path),
                ..attempt
            };
            seen.attempts += 1;
            seen.last_ms = now_ms;
            seen.asks |= now_ms >= seen.quiet_until_ms;
            return false;
        }
        self.arrived += 1;
        let seen = Seen {
            last: attempt,
            signature: None,
            attempts: 1,
            last_ms: now_ms,
            order: self.arrived,
            asks: true,
            quiet_until_ms: 0,
        };
        self.seen.insert(key, seen);
        if self.pending().count() > MAX_WAITING {
            let oldest = self
                .pending()
                .min_by_key(|(_, seen)| (seen.last_ms, seen.order));
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                self.seen.remove(&oldest);
            }
        }
        true
    }

    /// Ya se sabe quién lo firma. `true` si hereda la decisión: hay que rehacer los filtros.
    pub fn verified(&mut self, path: &str, signature: Signature) -> bool {
        let inherited = match self.rules.find(path) {
            Some(_) => None,
            None => self.rules.inherited(path, &signature),
        };
        if let Some(decision) = inherited {
            self.rules.decide(path, decision, Some(&signature));
        }
        if let Some(seen) = self.seen.get_mut(&key(path)) {
            seen.signature = Some(signature);
        }
        inherited.is_some()
    }

    fn pending(&self) -> impl Iterator<Item = (&String, &Seen)> {
        let decided: HashSet<_> = self.rules.apps.iter().map(|app| key(&app.path)).collect();
        let pending = move |(key, _): &(&String, &Seen)| !decided.contains(*key);
        self.seen.iter().filter(pending)
    }

    /// El aviso que toca enseñar.
    pub fn notice(&self) -> Option<Notice> {
        let mut asking: Vec<_> = self.pending().map(|(_, seen)| seen).collect();
        asking.retain(|seen| seen.asks && seen.signature.is_some());
        let first = asking.iter().min_by_key(|seen| seen.order)?;
        Some(Notice {
            path: first.last.path.clone(),
            name: file_name(&first.last.path).into(),
            signature: first.signature.clone()?,
            remote: endpoint(first.last.remote),
            proto: first.last.proto,
            inbound: first.last.inbound,
            more: asking.len() as u32 - 1,
        })
    }

    /// Cuántos programas no tienen decisión, avisen o no.
    pub fn waiting(&self) -> u32 {
        self.pending().count() as u32
    }

    pub fn attempts(&self, path: &str) -> u64 {
        self.seen.get(&key(path)).map_or(0, |seen| seen.attempts)
    }

    /// No vuelve a avisar hasta que lo intente pasado un rato.
    pub fn later(&mut self, path: &str, now_ms: u64) {
        if let Some(seen) = self.seen.get_mut(&key(path)) {
            seen.asks = false;
            seen.quiet_until_ms = now_ms + LATER_MS;
        }
    }

    pub fn decide(&mut self, path: &str, decision: Decision) {
        let seen = self.seen.get(&key(path));
        let signature = seen.and_then(|seen| seen.signature.as_ref());
        self.rules.decide(path, decision, signature);
    }

    /// Todos los programas de los que se guarda algo.
    pub fn paths(&self) -> Vec<String> {
        let decided = self.rules.apps.iter().map(|app| app.path.clone());
        let pending = self.pending().map(|(_, seen)| seen.last.path.clone());
        decided.chain(pending).collect()
    }

    /// Olvida los programas que ya no existen. Devuelve cuáles.
    pub fn clean(&mut self, presence: impl Fn(&str) -> Presence) -> Vec<String> {
        let mut gone = self.paths();
        gone.retain(|path| presence(path) == Presence::Gone);
        for path in &gone {
            self.rules.forget(path);
            self.seen.remove(&key(path));
        }
        gone
    }
}
