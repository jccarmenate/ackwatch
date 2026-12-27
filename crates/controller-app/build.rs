use std::env;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    let inside = env::var("CARGO_CFG_TARGET_FEATURE").is_ok_and(|all| all.contains("crt-static"));
    assert!(
        inside || env::var("PROFILE").is_ok_and(|profile| profile != "release"),
        "it would not open on a Windows without Visual C++: build it from the folder of the \
         repository and without RUSTFLAGS, so that .cargo/config.toml counts"
    );
    // LOAD_LIBRARY_SEARCH_SYSTEM32: a library left next to the program would run with its
    // permissions.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    winresource::WindowsResource::new()
        .set_icon("assets/icon.ico")
        .set("ProductName", "Net Controller")
        .set("FileDescription", "Net Controller")
        .compile()
        .expect("the icon could not be embedded");
}
