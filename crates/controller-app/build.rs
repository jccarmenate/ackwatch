fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    winresource::WindowsResource::new()
        .set_icon("assets/icon.ico")
        .set("ProductName", "Net Controller")
        .set("FileDescription", "Net Controller")
        .compile()
        .expect("the icon could not be embedded");
}
