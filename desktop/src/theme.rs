//! Chute Desktop theme: warm dark/light slate paired with Chute's copper pipe accent.

use rune::Color;
use rune::tok::TextStyle;
use rune_kit::{Kit, PaletteSeed};

pub const FONT_SANS: &str = "Inter, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
pub const FONT_MONO: &str = "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace";

pub const TITLE_LG: TextStyle = TextStyle::new(18.0, 600.0);
pub const TITLE_MD: TextStyle = TextStyle::new(14.0, 600.0);
pub const BODY: TextStyle = TextStyle::new(13.0, 400.0);
pub const BODY_MED: TextStyle = TextStyle::new(13.0, 500.0);
pub const CAPTION: TextStyle = TextStyle::new(11.5, 500.0);
pub const BADGE: TextStyle = TextStyle::new(10.5, 600.0);

#[derive(Clone)]
pub struct Theme {
    pub bg: Color,
    pub surface: Color,
    pub surface2: Color,
    pub border: Color,
    pub ink: Color,
    pub mid: Color,
    pub soft: Color,
    pub copper: Color,
    pub copper_soft: Color,
    pub ok: Color,
    pub ok_soft: Color,
    pub warn: Color,
    pub warn_soft: Color,
    pub danger: Color,
    pub kit: Kit,
}

pub fn hex(rgb: u32) -> Color {
    rune::color::hex(&format!("#{rgb:06x}")).expect("valid 6-digit hex")
}

pub fn is_dark(system_dark: bool) -> bool {
    match std::env::var("CHUTE_DESKTOP_THEME").as_deref() {
        Ok("light") => false,
        Ok("dark") => true,
        _ => system_dark,
    }
}

impl Theme {
    pub fn of(dark: bool, opacity: f32) -> Self {
        let (bg_hex, surf_hex, surf2_hex, bdr_hex, ink_hex, mid_hex, soft_hex, copper_hex) = if dark
        {
            (
                0x0f1013, 0x16181d, 0x1e2128, 0x2b2f38, 0xf3f4f6, 0xb8bec9, 0x7e8694, 0xd4834f,
            )
        } else {
            (
                0xf7f6f4, 0xffffff, 0xf0eee9, 0xdedad2, 0x18181b, 0x4b4e57, 0x787c87, 0xb8622e,
            )
        };

        let kit = Kit::from_palette(PaletteSeed {
            bg: hex(bg_hex),
            fg: hex(ink_hex),
            accent: hex(copper_hex),
        });

        let ok = hex(if dark { 0x34d399 } else { 0x059669 });
        let warn = hex(if dark { 0xf59e0b } else { 0xd97706 });
        let danger = hex(if dark { 0xf87171 } else { 0xdc2626 });
        let copper = hex(copper_hex);

        Self {
            bg: hex(bg_hex).alpha(opacity),
            surface: hex(surf_hex).alpha(opacity + (1.0 - opacity) * 0.6),
            surface2: hex(surf2_hex),
            border: hex(bdr_hex),
            ink: hex(ink_hex),
            mid: hex(mid_hex),
            soft: hex(soft_hex),
            copper,
            copper_soft: copper.alpha(if dark { 0.16 } else { 0.12 }),
            ok,
            ok_soft: ok.alpha(if dark { 0.15 } else { 0.11 }),
            warn,
            warn_soft: warn.alpha(if dark { 0.16 } else { 0.12 }),
            danger,
            kit,
        }
    }
}
