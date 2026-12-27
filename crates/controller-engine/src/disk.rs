//! Writing files without losing the ones there were.

use std::{fs, io, path::Path};

/// It must never end up half done, not even if the power goes out.
pub fn replace(file: &Path, write: impl FnOnce(&mut fs::File) -> io::Result<()>) -> io::Result<()> {
    let new = file.with_extension("nuevo");
    let written = fs::File::create(&new).and_then(|mut open| {
        write(&mut open)?;
        // Windows may write the change of name before what is inside.
        open.sync_all()
    });
    let done = written.and_then(|()| fs::rename(&new, file));
    if done.is_err() {
        let _ = fs::remove_file(new);
    }
    done
}
