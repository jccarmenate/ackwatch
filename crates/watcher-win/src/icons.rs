//! The icon each program carries in its file.

use std::{ffi::c_void, ptr::null_mut, slice};

use windows::Win32::{
    Graphics::Gdi::{
        BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
        DeleteDC, DeleteObject, GdiFlush, SelectObject,
    },
    UI::WindowsAndMessaging::{
        DI_FLAGS, DI_MASK, DI_NORMAL, DestroyIcon, DrawIconEx, HICON, PrivateExtractIconsW,
    },
};

/// Pixels per side.
pub const SIZE: usize = 32;

/// RGBA with the alpha already multiplied, by rows. `None`: it has no icon or cannot be read.
pub fn of(path: &str) -> Option<Vec<u8>> {
    let mut name = [0; 260];
    let wide: Vec<_> = path.encode_utf16().collect();
    // shortcut: paths of 260 or more go without an icon, until someone misses it.
    name.get_mut(..wide.len())?.copy_from_slice(&wide);
    if *name.last()? != 0 {
        return None;
    }
    let (mut icons, side) = ([HICON::default()], SIZE as i32);
    // SAFETY: `name` ends in zero and Windows writes at most one icon. It does not run the file.
    unsafe { PrivateExtractIconsW(&name, 0, side, side, Some(&mut icons), None, 0) };
    let [icon] = icons;
    if icon.is_invalid() {
        return None;
    }
    let pixels = pixels(icon);
    // SAFETY: it is ours and nobody uses it any more.
    let _ = unsafe { DestroyIcon(icon) };
    pixels
}

fn pixels(icon: HICON) -> Option<Vec<u8>> {
    let mut image = draw(icon, DI_NORMAL)?;
    // The old ones have no alpha: a separate mask says what can be seen, in black.
    if image.iter().all(|pixel| pixel[3] == 0) {
        for (pixel, mask) in image.iter_mut().zip(draw(icon, DI_MASK)?) {
            *pixel = match mask[0] {
                0 => [pixel[0], pixel[1], pixel[2], 255],
                _ => [0; 4],
            };
        }
    }
    let rgba = image.into_iter().flat_map(|[b, g, r, a]| [r, g, b, a]);
    Some(rgba.collect())
}

/// Blue, green, red and alpha of each pixel.
fn draw(icon: HICON, what: DI_FLAGS) -> Option<Vec<[u8; 4]>> {
    let side = SIZE as i32;
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: side,
            biHeight: -side, // from top to bottom
            biPlanes: 1,
            biBitCount: 32,
            ..BITMAPINFOHEADER::default()
        },
        ..BITMAPINFO::default()
    };
    let mut bits: *mut c_void = null_mut();
    // SAFETY: the bitmap holds SIZE x SIZE pixels of 4 bytes and is read before being deleted;
    // it leaves the canvas first, and everything created here is freed here.
    unsafe {
        let canvas = CreateCompatibleDC(None);
        let bitmap = CreateDIBSection(Some(canvas), &info, DIB_RGB_COLORS, &mut bits, None, 0);
        let image = bitmap.ok().and_then(|bitmap| {
            let before = SelectObject(canvas, bitmap.into());
            let drawn = DrawIconEx(canvas, 0, 0, icon, side, side, 0, None, what);
            let _ = GdiFlush();
            let image = slice::from_raw_parts(bits.cast::<[u8; 4]>(), SIZE * SIZE).to_vec();
            SelectObject(canvas, before);
            let _ = DeleteObject(bitmap.into());
            drawn.ok().map(|()| image)
        });
        let _ = DeleteDC(canvas);
        image
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_has_an_icon_and_a_missing_one_does_not() {
        let icon = of(r"C:\Windows\explorer.exe").unwrap();
        assert_eq!(icon.len(), SIZE * SIZE * 4);
        let alphas = || icon.chunks(4).map(|pixel| pixel[3]);
        assert!(alphas().any(|alpha| alpha == 255), "something is seen");
        assert!(alphas().any(|alpha| alpha == 0), "and not everything");
        let multiplied = |pixel: &[u8]| pixel[..3].iter().all(|color| *color <= pixel[3]);
        assert!(icon.chunks(4).all(multiplied));
        for path in [
            "",
            r"C:\not\here.exe",
            r"C:\Windows\win.ini",
            &"a".repeat(300),
        ] {
            assert!(of(path).is_none(), "{path}");
        }
    }
}
