fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    if std::path::Path::new("assets/app.ico").exists() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/app.ico");
        res.set("ProductName", "GitHub 一键发布");
        res.set("FileDescription", "GitHub 一键发布");
        res.set("CompanyName", "本地工具");
        res.set("FileVersion", env!("CARGO_PKG_VERSION"));
        res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
        let _ = res.compile();
    }
}
