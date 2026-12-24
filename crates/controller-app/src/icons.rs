//! The programs' icons. They are read from disk on another thread.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{Receiver, Sender, channel},
    },
    thread,
};

use controller_win::icons::{self, SIZE};
use eframe::egui::{ColorImage, Context, Id, TextureHandle, TextureId, TextureOptions};

struct Icons {
    /// Nothing while it is being read, or if it has none.
    known: HashMap<String, Option<TextureHandle>>,
    ask: Sender<String>,
    read: Receiver<(String, Option<Vec<u8>>)>,
}

impl Icons {
    fn new() -> Self {
        let (ask, paths) = channel::<String>();
        let (tell, read) = channel();
        // It ends on its own when nobody asks any more.
        thread::spawn(move || {
            for path in paths {
                let image = icons::of(&path);
                if tell.send((path, image)).is_err() {
                    break;
                }
            }
        });
        Self {
            known: HashMap::new(),
            ask,
            read,
        }
    }
}

pub fn of(ctx: &Context, path: &str) -> Option<TextureId> {
    if path.is_empty() {
        return None;
    }
    let new = || Arc::new(Mutex::new(Icons::new()));
    let icons = ctx.data_mut(|data| {
        data.get_temp_mut_or_insert_with(Id::unique("program icons"), new)
            .clone()
    });
    let mut icons = icons.lock().unwrap_or_else(PoisonError::into_inner);
    while let Ok((path, image)) = icons.read.try_recv() {
        let texture = image.map(|rgba| {
            let image = ColorImage::from_rgba_premultiplied([SIZE; 2], &rgba);
            ctx.load_texture(&path, image, TextureOptions::LINEAR)
        });
        icons.known.insert(path, texture);
    }
    if let Some(texture) = icons.known.get(path) {
        return texture.as_ref().map(TextureHandle::id);
    }
    icons.known.insert(path.into(), None);
    let _ = icons.ask.send(path.into());
    None
}
