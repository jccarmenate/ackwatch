//! On its own, because it changes the whole process.

use std::{env, fs, path::Path};

use windows::{Win32::System::LibraryLoader::LoadLibraryW, core::HSTRING};

#[test]
fn what_is_next_to_the_program_is_not_loaded_by_its_name() {
    let name = "net-controller-decoy.dll";
    let decoy = env::current_exe().unwrap().with_file_name(name);
    fs::copy(r"C:\Windows\System32\version.dll", &decoy).unwrap();
    // SAFETY: it is a Windows library, which does nothing when it is loaded.
    let loads = |name: &Path| unsafe { LoadLibraryW(&HSTRING::from(name)) }.is_ok();
    controller_win::only_system_libraries();
    let by_name = loads(Path::new(name));
    let by_path = loads(&decoy);
    let _ = fs::remove_file(&decoy); // in use if it was loaded: the next run writes the same
    assert!(!by_name);
    assert!(by_path, "it could be loaded");
}
