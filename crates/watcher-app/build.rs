fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    winresource::WindowsResource::new()
        .set_icon("assets/icon.ico")
        .set("ProductName", "The Watcher")
        .set("FileDescription", "The Watcher")
        .compile()
        .expect("the icon could not be embedded");
}
