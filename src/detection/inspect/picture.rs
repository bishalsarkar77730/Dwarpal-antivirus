use super::{clean, u32_at, Facts, Kind};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

pub const MAX_FILE: u64 = 20 * 1024 * 1024;
const MAX_PIXELS: usize = 26_000_000;
const MAX_SIDE: usize = 20_000;
const MAX_PNG_MEMORY: usize = 128 * 1024 * 1024;
const MAX_CODES: usize = 8;
const MAX_TEXT: usize = 4096;
const MAX_PATTERNS: usize = 24;
const SIDES: [usize; 3] = [1000, 500, 1600];
const SMALL: usize = 420;
const MARGIN: usize = 8;
const SOFTEN: [usize; 3] = [0, 1, 3];
const TOO_LARGE: &str = "the picture is too large";
const DAMAGED: &str = "the picture is damaged or uses a format Dwarpal can't read";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Codes {
    pub width: u32,
    pub height: u32,
    pub codes: Vec<String>,
    pub damaged: bool,
    pub crowded: bool,
}

impl Facts for Codes {
    const KIND: Kind = Kind::Picture;

    fn read<R: Read + Seek>(mut input: R) -> Result<Self> {
        input.seek(SeekFrom::Start(0))?;
        let mut data = Vec::new();
        input.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE {
            bail!(TOO_LARGE);
        }
        let picture = Grey::read(&data)?;
        drop(data);
        let mut out = Self { width: picture.width as u32, height: picture.height as u32, ..Self::default() };
        search(&picture, &mut out);
        Ok(out)
    }

    fn tidy(&mut self) {
        self.codes.truncate(MAX_CODES);
        for c in &mut self.codes {
            *c = clean(c, MAX_TEXT);
        }
        self.codes.retain(|c| !c.is_empty());
    }
}

struct Grey {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

fn allowed(width: usize, height: usize) -> Result<usize> {
    if width == 0 || height == 0 {
        bail!(DAMAGED);
    }
    if width > MAX_SIDE || height > MAX_SIDE {
        bail!(TOO_LARGE);
    }
    width.checked_mul(height).filter(|n| *n <= MAX_PIXELS).ok_or_else(|| anyhow!(TOO_LARGE))
}

fn brightness(red: u8, green: u8, blue: u8) -> u8 {
    ((u32::from(red) * 77 + u32::from(green) * 150 + u32::from(blue) * 29) >> 8) as u8
}

fn on_white(value: u8, alpha: u8) -> u8 {
    let (value, alpha) = (u32::from(value), u32::from(alpha));
    ((value * alpha + 255 * (255 - alpha)) / 255) as u8
}

impl Grey {
    fn read(data: &[u8]) -> Result<Self> {
        if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            Self::png(data)
        } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
            Self::jpeg(data)
        } else {
            bail!("only PNG and JPEG pictures can be checked")
        }
    }

    fn png(data: &[u8]) -> Result<Self> {
        let word = |at| u32_at(data, at).map_or(0, |v| v.swap_bytes() as usize);
        allowed(word(16), word(20))?;
        let mut decoder = png::Decoder::new_with_limits(Cursor::new(data), png::Limits { bytes: MAX_PNG_MEMORY });
        decoder.set_ignore_text_chunk(true);
        decoder.set_ignore_iccp_chunk(true);
        decoder.set_transformations(png::Transformations::normalize_to_color8());
        let mut reader = decoder.read_info().map_err(|_| anyhow!(DAMAGED))?;
        let size = reader.output_buffer_size().filter(|n| *n <= MAX_PNG_MEMORY).ok_or_else(|| anyhow!(TOO_LARGE))?;
        let mut raw = vec![0; size];
        let frame = reader.next_frame(&mut raw).map_err(|_| anyhow!(DAMAGED))?;
        let (width, height) = (frame.width as usize, frame.height as usize);
        let count = allowed(width, height)?;
        let pixels: Vec<u8> = match frame.color_type {
            png::ColorType::Grayscale => raw,
            png::ColorType::GrayscaleAlpha => raw.as_chunks::<2>().0.iter().map(|p| on_white(p[0], p[1])).collect(),
            png::ColorType::Rgb => raw.as_chunks::<3>().0.iter().map(|p| brightness(p[0], p[1], p[2])).collect(),
            png::ColorType::Rgba => {
                raw.as_chunks::<4>().0.iter().map(|p| on_white(brightness(p[0], p[1], p[2]), p[3])).collect()
            }
            png::ColorType::Indexed => bail!(DAMAGED),
        };
        Self::sized(width, height, count, pixels)
    }

    fn jpeg(data: &[u8]) -> Result<Self> {
        let options = DecoderOptions::default()
            .set_max_width(MAX_SIDE)
            .set_max_height(MAX_SIDE)
            .jpeg_set_max_scans(64)
            .jpeg_set_out_colorspace(ColorSpace::Luma);
        let mut decoder = JpegDecoder::new_with_options(ZCursor::new(data), options);
        decoder.decode_headers().map_err(|_| anyhow!(DAMAGED))?;
        let (width, height) = decoder.dimensions().ok_or_else(|| anyhow!(DAMAGED))?;
        let count = allowed(width, height)?;
        let raw = decoder.decode().map_err(|_| anyhow!(DAMAGED))?;
        let pixels = match raw.len() / count {
            1 => raw,
            3 => raw.as_chunks::<3>().0.iter().map(|p| brightness(p[0], p[1], p[2])).collect(),
            _ => bail!(DAMAGED),
        };
        Self::sized(width, height, count, pixels)
    }

    fn sized(width: usize, height: usize, count: usize, mut pixels: Vec<u8>) -> Result<Self> {
        if pixels.len() < count {
            bail!(DAMAGED);
        }
        pixels.truncate(count);
        Ok(Self { width, height, pixels })
    }

    fn at(&self, x: usize, y: usize) -> u8 {
        self.pixels[y * self.width + x]
    }

    fn scaled(&self, side: usize, invert: bool) -> Grey {
        let longest = self.width.max(self.height);
        let (width, height) = if side >= longest {
            let times = (side / longest).max(1);
            (self.width * times, self.height * times)
        } else {
            let fit = |n: usize| (n * side / longest).max(1);
            (fit(self.width), fit(self.height))
        };
        let mut pixels = Vec::with_capacity(width * height);
        for y in 0..height {
            let top = y * self.height / height;
            let bottom = ((y + 1) * self.height).div_ceil(height).clamp(top + 1, self.height);
            for x in 0..width {
                let left = x * self.width / width;
                let right = ((x + 1) * self.width).div_ceil(width).clamp(left + 1, self.width);
                let sum: u64 = (top..bottom)
                    .map(|r| {
                        let row = &self.pixels[r * self.width + left..r * self.width + right];
                        row.iter().map(|p| u64::from(*p)).sum::<u64>()
                    })
                    .sum();
                let mean = (sum / ((bottom - top) * (right - left)) as u64) as u8;
                pixels.push(if invert { 255 - mean } else { mean });
            }
        }
        Grey { width, height, pixels }
    }

    fn softened(&self, reach: usize) -> Grey {
        let mut pixels = Vec::with_capacity(self.pixels.len());
        for y in 0..self.height {
            let rows = y.saturating_sub(reach)..(y + reach + 1).min(self.height);
            for x in 0..self.width {
                let (left, right) = (x.saturating_sub(reach), (x + reach + 1).min(self.width));
                let sum: u32 = rows
                    .clone()
                    .map(|r| {
                        let row = &self.pixels[r * self.width + left..r * self.width + right];
                        row.iter().map(|p| u32::from(*p)).sum::<u32>()
                    })
                    .sum();
                pixels.push((sum / (rows.len() * (right - left)) as u32) as u8);
            }
        }
        Grey { width: self.width, height: self.height, pixels }
    }
}

fn search(picture: &Grey, out: &mut Codes) {
    let longest = picture.width.max(picture.height);
    let mut plans: Vec<(usize, bool)> = Vec::new();
    if longest < SMALL {
        plans.extend([(longest, false), (longest * 3, false), (longest * 3, true)]);
    } else {
        for side in SIDES {
            let side = side.min(longest);
            if !plans.contains(&(side, false)) {
                plans.push((side, false));
            }
        }
        plans.push((SIDES[0].min(longest), true));
    }
    for (side, invert) in plans {
        let mut small = picture.scaled(side, invert);
        for reach in SOFTEN {
            small = if reach == 0 { small } else { small.softened(reach) };
            let mut grainy = false;
            match catch_unwind(AssertUnwindSafe(|| attempt(&small))) {
                Ok(Found { codes, damaged, crowded }) => {
                    out.damaged |= damaged;
                    out.crowded |= crowded;
                    out.codes = codes;
                    grainy = crowded;
                }
                Err(_) => out.damaged = true,
            }
            if !out.codes.is_empty() {
                return;
            }
            if !grainy {
                break;
            }
        }
    }
}

struct Found {
    codes: Vec<String>,
    damaged: bool,
    crowded: bool,
}

fn attempt(picture: &Grey) -> Found {
    let mut found = Found { codes: vec![], damaged: false, crowded: false };
    let (width, height) = (picture.width + MARGIN * 2, picture.height + MARGIN * 2);
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        let (x, y) = (x.wrapping_sub(MARGIN), y.wrapping_sub(MARGIN));
        if x < picture.width && y < picture.height {
            picture.at(x, y)
        } else {
            255
        }
    });
    let patterns = patterns(width, height, &|x, y| image.get_pixel_at(x, y) == 1u8);
    if patterns == 0 {
        return found;
    }
    if patterns > MAX_PATTERNS {
        found.crowded = true;
        return found;
    }
    for grid in image.detect_grids().iter().take(MAX_CODES * 2) {
        let mut text = Vec::new();
        match grid.decode_to(&mut text) {
            Ok(_) => {
                let text = String::from_utf8_lossy(&text).into_owned();
                if !text.trim().is_empty() && !found.codes.contains(&text) && found.codes.len() < MAX_CODES {
                    found.codes.push(text);
                }
            }
            Err(_) => found.damaged = true,
        }
    }
    found
}

fn finder(runs: &[usize; 5]) -> bool {
    let unit = (runs[0] + runs[1] + runs[3] + runs[4]) / 4;
    let slack = unit * 3 / 4 + 1;
    unit > 0 && runs.iter().zip([1, 1, 3, 1, 1]).all(|(r, times)| r.abs_diff(times * unit) <= slack)
}

fn patterns(width: usize, height: usize, black: &dyn Fn(usize, usize) -> bool) -> usize {
    let mut centers: Vec<(usize, usize, usize)> = Vec::new();
    for y in 0..height {
        let mut runs = [0usize; 5];
        let mut length = 0;
        let mut changes = 0;
        let mut last = false;
        for x in 0..=width {
            let now = x < width && black(x, y);
            if now == last && x < width {
                length += 1;
                continue;
            }
            runs.rotate_left(1);
            runs[4] = length;
            length = 1;
            changes += 1;
            let ended = last;
            last = now;
            if !ended || changes < 5 || !finder(&runs) {
                continue;
            }
            let center = x - runs[4] - runs[3] - runs[2].div_ceil(2);
            let size = runs.iter().sum::<usize>();
            let known = centers.iter().any(|(cx, cy, s)| cx.abs_diff(center) * 2 < *s && cy.abs_diff(y) * 2 < *s + 2);
            if !known && upright(center, y, size, height, black) {
                centers.push((center, y, size));
                if centers.len() > MAX_PATTERNS {
                    return centers.len();
                }
            }
        }
    }
    centers.len()
}

fn upright(x: usize, y: usize, size: usize, height: usize, black: &dyn Fn(usize, usize) -> bool) -> bool {
    let count = |from: usize, up: bool, want: bool| {
        let mut at = from;
        let mut n = 0;
        while at < height && n <= size && black(x, at) == want {
            n += 1;
            at = if up { at.wrapping_sub(1) } else { at + 1 };
        }
        (n, at)
    };
    let (a, at) = count(y, true, true);
    let (b, at) = count(at, true, false);
    let (c, _) = count(at, true, true);
    let (d, at) = count(y + 1, false, true);
    let (e, at) = count(at, false, false);
    let (f, _) = count(at, false, true);
    c > 0 && f > 0 && finder(&[c, b, a + d, e, f])
}

#[cfg(test)]
mod tests {
    use super::super::samples;
    use super::*;

    fn look(data: &[u8]) -> Result<Codes> {
        let mut codes = Codes::read(Cursor::new(data))?;
        codes.tidy();
        Ok(codes)
    }

    #[test]
    fn camera_grain_is_smoothed_away() {
        let text = "upi://pay?pa=shop@bank&pn=Shop&am=20";
        let mut picture = Grey::read(&samples::qr_png(text, 10)).unwrap();
        let mut seed = 7u32;
        for p in &mut picture.pixels {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let shift = (seed >> 24) as i32 - 128;
            *p = (70 + i32::from(*p) / 2 + shift / 3).clamp(0, 255) as u8;
        }
        assert!(attempt(&picture).crowded);
        let mut out = Codes::default();
        search(&picture, &mut out);
        assert_eq!(out.codes, [text]);
    }

    #[test]
    fn codes_in_pictures_are_read() {
        for (text, scale) in [("https://example.com/a", 4), ("upi://pay?pa=shop@bank&pn=Shop&am=20", 6)] {
            let png = samples::qr_png(text, scale);
            assert_eq!(look(&png).unwrap().codes, [text], "scale {scale}");
        }
        let large = samples::qr_png("HELLO", 60);
        assert_eq!(look(&large).unwrap().codes, ["HELLO"]);
    }

    #[test]
    fn pictures_without_a_code_give_nothing() {
        let blank = samples::png(120, 90, &[255; 120 * 90]);
        assert_eq!(look(&blank).unwrap(), Codes { width: 120, height: 90, ..Codes::default() });
        assert!(look(b"GIF89a").is_err());
        assert!(look(&blank[..40]).is_err());
    }

    #[test]
    fn huge_pictures_are_refused_before_decoding() {
        let mut png = samples::png(8, 8, &[0; 64]);
        png[16..20].copy_from_slice(&60_000u32.to_be_bytes());
        let e = look(&png).unwrap_err();
        assert_eq!(e.to_string(), TOO_LARGE);
        png[16..20].copy_from_slice(&0u32.to_be_bytes());
        assert!(look(&png).is_err());
    }

    #[test]
    fn a_picture_full_of_patterns_is_given_up_quickly() {
        let (width, height) = (900, 900);
        let mut pixels = vec![255u8; width * height];
        for y in 0..height {
            for x in 0..width {
                let (cx, cy) = (x % 9, y % 9);
                let ring = (cx.min(cy) == 0 && cx.max(cy) < 7) || (cx.max(cy) == 6);
                let stone = (2..5).contains(&cx) && (2..5).contains(&cy);
                if ring || stone {
                    pixels[y * width + x] = 0;
                }
            }
        }
        let started = std::time::Instant::now();
        let codes = look(&samples::png(width, height, &pixels)).unwrap();
        assert!(codes.crowded && codes.codes.is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn the_scale_keeps_the_shape() {
        let g = Grey { width: 4, height: 2, pixels: vec![0, 0, 255, 255, 0, 0, 255, 255] };
        let s = g.scaled(2, false);
        assert_eq!((s.width, s.height, s.pixels), (2, 1, vec![0, 255]));
        let s = g.scaled(8, true);
        assert_eq!((s.width, s.height), (8, 4));
        assert_eq!(&s.pixels[..8], [255, 255, 255, 255, 0, 0, 0, 0]);
    }
}
