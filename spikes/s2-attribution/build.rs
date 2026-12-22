fn main() {
    println!("cargo:rerun-if-env-changed=NPCAP_SDK_DIR");
    let sdk = std::env::var("NPCAP_SDK_DIR").expect("falta NPCAP_SDK_DIR (ver README)");
    println!("cargo:rustc-link-search=native={sdk}\\Lib\\x64");
    // Npcap deja wpcap.dll fuera de la ruta de búsqueda: se carga a mano en main.
    println!("cargo:rustc-link-arg=/DELAYLOAD:wpcap.dll");
    println!("cargo:rustc-link-lib=delayimp");
}
