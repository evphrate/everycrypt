use std::path::Path;

fn main() {
    // Material Icons font is embedded in the crate as bytes.
    // Slint can only embed fonts via `import "./x.ttf"` at compile time,
    // so materialize it next to the .slint file before compiling.
    let font_path = Path::new("ui/MaterialIcons.ttf");
    std::fs::write(font_path, material_icons::FONT)
        .expect("failed to write MaterialIcons.ttf");

    println!("cargo:rerun-if-changed=ui/app.slint");
    println!("cargo:rerun-if-changed=build.rs");

    slint_build::compile("ui/app.slint").unwrap();
}
