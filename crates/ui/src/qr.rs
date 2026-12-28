//! A QR code: black on white whatever the theme, or phones wouldn't read it.

use gpui_kit::prelude::*;
use gpui_kit::*;
use qrcode::{Color, EcLevel, QrCode};

/// A dot's side, and how many of them stay white around the code.
const DOT: f32 = 4.;
const AROUND: f32 = 4.;

pub fn qr(text: &str) -> Option<impl IntoElement> {
    let code = QrCode::with_error_correction_level(text, EcLevel::M).ok()?;
    let (n, dots) = (code.width(), code.into_colors());
    let side = px((n as f32 + 2. * AROUND) * DOT);
    let paint = move |at: Bounds<Pixels>, _: (), window: &mut Window, _: &mut App| {
        for (y, row) in dots.chunks(n).enumerate() {
            // Each run of black dots in one piece, or there are lines between them on some screens.
            let mut x = 0;
            for run in row.chunk_by(|a, b| a == b) {
                if run[0] == Color::Dark {
                    let from = at.origin + point(px((x as f32 + AROUND) * DOT), px((y as f32 + AROUND) * DOT));
                    window.paint_quad(fill(Bounds::new(from, size(px(run.len() as f32 * DOT), px(DOT))), black()));
                }
                x += run.len();
            }
        }
    };
    Some(div().flex_none().size(side).rounded_md().bg(white()).child(canvas(|_, _, _| (), paint).size_full()))
}
