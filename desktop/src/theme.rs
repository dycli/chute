//! Chute Desktop theme: Obsidian & Paper + Warm Copper (shared across Web, Extension, Desktop, Android).

use rune::Color;
use rune::tok::TextStyle;
use rune_kit::{Kit, PaletteSeed};

pub const FONT_SANS: &str =
    "Inter, -apple-system, BlinkMacSystemFont, SF Pro Text, Segoe UI, sans-serif";
pub const FONT_MONO: &str =
    "JetBrains Mono, SF Mono, ui-monospace, SFMono-Regular, Menlo, monospace";

pub const TITLE_XL: TextStyle = TextStyle::new(20.0, 650.0);
pub const TITLE_LG: TextStyle = TextStyle::new(16.0, 650.0);
pub const TITLE_MD: TextStyle = TextStyle::new(13.5, 600.0);
pub const BODY: TextStyle = TextStyle::new(13.0, 400.0);
pub const BODY_MED: TextStyle = TextStyle::new(13.0, 550.0);
pub const CAPTION: TextStyle = TextStyle::new(11.5, 450.0);
pub const BADGE: TextStyle = TextStyle::new(10.0, 650.0);

#[derive(Clone)]
pub struct Theme {
    pub dark: bool,
    pub bg: Color,
    pub sidebar: Color,
    pub surface: Color,
    pub surface2: Color,
    pub border: Color,
    pub border_strong: Color,
    pub scrim: Color,
    pub ink: Color,
    pub mid: Color,
    pub soft: Color,
    pub copper: Color,
    pub copper_soft: Color,
    pub copper_border: Color,
    pub ok: Color,
    pub warn: Color,
    pub warn_soft: Color,
    pub danger: Color,
    pub danger_soft: Color,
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
        let (
            bg_hex,
            sidebar_hex,
            surf_hex,
            surf2_hex,
            bdr_hex,
            bdr_strong_hex,
            ink_hex,
            mid_hex,
            soft_hex,
            copper_hex,
        ) = if dark {
            (
                0x0b0c0e, 0x0f1114, 0x131518, 0x1b1e23, 0x23262d, 0x323741, 0xf3f4f6, 0xa1a7b3,
                0x6e7582, 0xd6824b,
            )
        } else {
            (
                0xf6f6f4, 0xefefea, 0xffffff, 0xefefea, 0xe4e3dd, 0xd1d0c8, 0x141517, 0x525660,
                0x828792, 0xb8612c,
            )
        };

        let kit = Kit::from_palette(PaletteSeed {
            bg: hex(bg_hex),
            fg: hex(ink_hex),
            accent: hex(copper_hex),
        });

        let ok = hex(if dark { 0x34d399 } else { 0x0d9468 });
        let warn = hex(if dark { 0xf59e0b } else { 0xb45309 });
        let danger = hex(if dark { 0xf87171 } else { 0xdc2626 });
        let copper = hex(copper_hex);

        Self {
            dark,
            bg: hex(bg_hex).alpha(opacity),
            sidebar: hex(sidebar_hex).alpha((opacity + 0.03).min(1.0)),
            surface: hex(surf_hex).alpha(opacity + (1.0 - opacity) * 0.72),
            surface2: hex(surf2_hex),
            border: hex(bdr_hex),
            border_strong: hex(bdr_strong_hex),
            scrim: hex(0x050608).alpha(if dark { 0.78 } else { 0.56 }),
            ink: hex(ink_hex),
            mid: hex(mid_hex),
            soft: hex(soft_hex),
            copper,
            copper_soft: copper.alpha(if dark { 0.14 } else { 0.11 }),
            copper_border: copper.alpha(if dark { 0.36 } else { 0.30 }),
            ok,
            warn,
            warn_soft: warn.alpha(if dark { 0.14 } else { 0.10 }),
            danger,
            danger_soft: danger.alpha(if dark { 0.14 } else { 0.10 }),
            kit,
        }
    }
}
