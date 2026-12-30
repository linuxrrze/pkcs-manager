//! Makes `assets/pkcs11-manager.ico`, the program's icon on Windows, from the SVG:
//!
//!     cargo run --example icon

use resvg::{tiny_skia, usvg};

/// The sizes Windows asks for at the usual scalings of the screen.
const SIZES: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];

/// The picture as Windows' older format wants it: from the bottom up, in the order blue,
/// green, red, alpha, with a mask that no longer matters.
fn bitmap(picture: &tiny_skia::Pixmap) -> Vec<u8> {
    let size = picture.width();
    let mut data = Vec::new();
    data.extend(40u32.to_le_bytes());
    data.extend(size.to_le_bytes());
    // The mask counts as a second picture above
    data.extend((size * 2).to_le_bytes());
    data.extend(1u16.to_le_bytes());
    data.extend(32u16.to_le_bytes());
    data.extend([0; 24]);
    for row in (0..size).rev() {
        for column in 0..size {
            let color = picture.pixel(column, row).expect("inside the picture").demultiply();
            data.extend([color.blue(), color.green(), color.red(), color.alpha()]);
        }
    }
    data.extend(vec![0; (size.div_ceil(32) * 4 * size) as usize]);
    data
}

fn main() {
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let svg = std::fs::read(assets.join("pkcs11-manager.svg")).unwrap();
    let tree = usvg::Tree::from_data(&svg, &usvg::Options::default()).unwrap();
    let pictures: Vec<Vec<u8>> = SIZES
        .iter()
        .map(|size| {
            let mut picture = tiny_skia::Pixmap::new(*size, *size).unwrap();
            let scale = *size as f32 / tree.size().width();
            resvg::render(&tree, tiny_skia::Transform::from_scale(scale, scale), &mut picture.as_mut());
            // The large one is always a PNG; the small ones are read by any program this way.
            if *size == 256 { picture.encode_png().unwrap() } else { bitmap(&picture) }
        })
        .collect();

    let mut file = Vec::new();
    for number in [0, 1, SIZES.len() as u16] {
        file.extend(number.to_le_bytes());
    }
    let mut place = 6 + 16 * SIZES.len();
    for (size, picture) in SIZES.iter().zip(&pictures) {
        // 0 stands for 256
        file.extend([*size as u8, *size as u8, 0, 0, 1, 0, 32, 0]);
        file.extend((picture.len() as u32).to_le_bytes());
        file.extend((place as u32).to_le_bytes());
        place += picture.len();
    }
    file.extend(pictures.concat());
    std::fs::write(assets.join("pkcs11-manager.ico"), file).unwrap();
}
