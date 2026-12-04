fn main() {
    #[cfg(feature = "gui")]
    {
        println!("cargo:rerun-if-changed=ui/app.slint");
        println!("cargo:rerun-if-changed=assets/vibeguard.ico");
        println!("cargo:rerun-if-changed=assets/logo.png");

        slint_build::compile("ui/app.slint").expect("Slint UI compilation failed");

        #[cfg(target_os = "windows")]
        {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/vibeguard.ico");
            res.compile()
                .expect("Failed to compile Windows icon resource");
        }
    }
}
