use anyhow::{Context, Result};
use resvg::{tiny_skia, usvg};
use std::fs;
use std::path::{Path, PathBuf};

const SHIELD: &str = "M128 18C152 33 182 42 212 44.5Q223 45.5 223 56.5C222 133 192 194 133.5 233Q128 236.5 122.5 233C64 194 34 133 33 56.5Q33 45.5 44 44.5C74 42 104 33 128 18Z";

struct Palette {
    name: &'static str,
    top: &'static str,
    bottom: &'static str,
    finial: &'static str,
}

const PALETTES: &[Palette] = &[
    Palette { name: "dwarpal", top: "#2FB4E9", bottom: "#3A4FD8", finial: "#FFA62B" },
    Palette { name: "dwarpal-paused", top: "#A3ADBA", bottom: "#5F6878", finial: "#D7DCE3" },
    Palette { name: "dwarpal-alert", top: "#FF7A59", bottom: "#D6264F", finial: "#FFE08A" },
];

const GATE: &str = "M90 190V132C90 108 108 97 128 80C148 97 166 108 166 132V190";
const GATE_SMALL: &str = "M82 196V128C82 104 104 92 128 70C152 92 174 104 174 128V196";

fn svg(p: &Palette, detailed: bool) -> String {
    let mark = if detailed {
        format!(
            r##"<path d="{GATE}" fill="none" stroke="#fff" stroke-width="20" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M114 190V146Q114 136 128 128Q142 136 142 146V190Z" fill="#fff" fill-opacity=".28"/>
<circle cx="128" cy="60" r="10" fill="{finial}"/>"##,
            finial = p.finial
        )
    } else {
        format!(r##"<path d="{GATE_SMALL}" fill="none" stroke="#fff" stroke-width="30" stroke-linecap="round" stroke-linejoin="round"/>"##)
    };
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
<defs>
<linearGradient id="body" x1="60" y1="20" x2="196" y2="236" gradientUnits="userSpaceOnUse">
<stop offset="0" stop-color="{top}"/><stop offset="1" stop-color="{bottom}"/>
</linearGradient>
</defs>
<path d="{SHIELD}" fill="url(#body)"/>
{mark}
</svg>"##,
        top = p.top,
        bottom = p.bottom,
    )
}

fn render(svg: &str, size: u32) -> Result<tiny_skia::Pixmap> {
    let tree = usvg::Tree::from_str(svg, &usvg::Options::default(), &usvg::Resolvers::default())?;
    let mut pixmap = tiny_skia::Pixmap::new(size, size).context("pixmap")?;
    let scale = size as f32 / tree.size().width();
    resvg::render(&tree, tiny_skia::Transform::from_scale(scale, scale), &mut pixmap.as_mut());
    Ok(pixmap)
}

fn rgba(pixmap: &tiny_skia::Pixmap) -> Vec<u8> {
    pixmap
        .pixels()
        .iter()
        .flat_map(|p| {
            let c = p.demultiply();
            [c.red(), c.green(), c.blue(), c.alpha()]
        })
        .collect()
}

fn write_ico(p: &Palette, out: &Path) -> Result<()> {
    let mut dir = ico::IconDir::new(ico::ResourceType::Icon);
    for size in [16u32, 20, 24, 32, 40, 48, 64, 128, 256] {
        let source = svg(p, size >= 32);
        let pixmap = render(&source, size)?;
        let image = ico::IconImage::from_rgba_data(size, size, rgba(&pixmap));
        dir.add_entry(ico::IconDirEntry::encode(&image)?);
    }
    let file = fs::File::create(out.join(format!("{}.ico", p.name)))?;
    dir.write(file)?;
    Ok(())
}

fn main() -> Result<()> {
    let out: PathBuf = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("../../ui/assets"));
    fs::create_dir_all(&out)?;
    for p in PALETTES {
        write_ico(p, &out)?;
    }
    let brand = &PALETTES[0];
    fs::write(out.join("logo.svg"), svg(brand, true))?;
    render(&svg(brand, true), 512)?.save_png(out.join("logo.png"))?;
    render(&svg(brand, true), 64)?.save_png(out.join("logo-64.png"))?;
    println!("icons written to {}", out.display());
    Ok(())
}
