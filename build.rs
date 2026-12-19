// Embeds the Windows manifest (administrator rights, DPI awareness, Windows 10+).
#[cfg(windows)]
fn main() {
    println!("cargo:rerun-if-changed=packaging/vifi.rc");
    println!("cargo:rerun-if-changed=packaging/vifi.manifest");
    embed_resource::compile("packaging/vifi.rc", embed_resource::NONE)
        .manifest_required()
        .expect("failed to embed the Windows manifest");
}

#[cfg(not(windows))]
fn main() {}
