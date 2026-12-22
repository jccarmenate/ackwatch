fn main() {
    let mut windows = tauri_build::WindowsAttributes::new();
    if std::env::var_os("CARGO_FEATURE_ELEVATED").is_some() {
        println!("cargo:rerun-if-changed=elevated.manifest");
        // Sustituye al manifiesto de Tauri: tiene que conservar Common Controls 6.
        windows = windows.app_manifest(include_str!("elevated.manifest"));
    }
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("tauri-build");
}
