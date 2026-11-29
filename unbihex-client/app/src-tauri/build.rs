fn main() {
    // Dev runs (`cargo tauri dev`, `cargo run`) get wintun.dll next to the exe from
    // bundle.resources (tauri.windows.conf.json): tauri-build 2.7.6+ finds the target
    // directory itself, also with the Cargo 1.100 layout, so no OUT_DIR guessing here.
    // tauri-build compiles icons/icon.ico into the exe resources but does not ask to be
    // rerun when it changes, so a new icon reached the window but not the exe (taskbar,
    // tray, shortcuts) until a clean build.
    println!("cargo:rerun-if-changed=icons");
    tauri_build::build()
}
