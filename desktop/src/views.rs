//! Rune views for Chute Desktop: macOS-caliber sidebar rail, inline image previews + lightbox,
//! Drop, Sync, Crate, Zero-Knowledge Vault, JIT Approvals, and Spotlight Quick Access.

use crate::backend::{self, DecryptedVaultItem};
use crate::theme::{BADGE, BODY, BODY_MED, CAPTION, TITLE_LG, TITLE_MD, TITLE_XL, Theme};
use crate::{ImagePreview, Tab, Ui};
use chute::Space;
use rune::{Cursor, Cx, El, ScrollSpec, SurfaceFit, col, el, row, text};
use rune_kit::{Button, ButtonVariant, TextInput};

pub fn view(s: &Ui, cx: &mut Cx<Ui>) -> El {
    let dark = crate::theme::is_dark(cx.system_dark());
    let t = Theme::of(dark, if s.opaque { 1.0 } else { 0.96 });

    let mut shell = el().key("chute-root").w_full().h_full().fill(t.bg);

    if s.quick_mode {
        shell = shell.child(quick_shell(s, &t));
    } else {
        let layout = row()
            .w_full()
            .h_full()
            .child(sidebar(s, &t))
            .child(el().w(1.0).h_full().fill(t.border))
            .child(main_canvas(s, &t).grow(1.0));
        shell = shell.child(layout);
    }

    if let Some(prev) = &s.preview {
        shell = shell.child(image_lightbox(s, prev, &t));
    }

    shell
}

fn brand_mark(s: &Ui, t: &Theme, size: f32) -> El {
    if let Some(icon) = &s.brand_icon {
        el().w(size)
            .h(size)
            .radius(size * 0.28)
            .pixels_fit(icon.pixels(), SurfaceFit::Fill)
            .shadow(2.0, 6.0, crate::theme::hex(0x000000).alpha(0.22))
    } else {
        el().w(size)
            .h(size)
            .radius(size * 0.28)
            .fill(t.copper_soft)
            .border(1.0, t.copper_border)
            .center()
            .child(text("C").font(TITLE_MD).color(t.copper))
    }
}

fn sidebar(s: &Ui, t: &Theme) -> El {
    let mut rail = col()
        .key("sidebar")
        .w(212.0)
        .h_full()
        .fill(t.sidebar)
        .px(12.0)
        .py(14.0)
        .justify_between()
        .gap(12.0);

    // Top: Brand + Primary Navigation + Shared Spaces
    let mut top = col().w_full().gap(14.0);

    let brand = row()
        .w_full()
        .px(6.0)
        .py(4.0)
        .items_center()
        .justify_between()
        .window_drag()
        .child(
            row()
                .items_center()
                .gap(9.0)
                .child(brand_mark(s, t, 24.0))
                .child(text("Chute").font(TITLE_LG).color(t.ink)),
        )
        .child(el().w(7.0).h(7.0).radius(999.0).fill(if s.vault.is_some() {
            t.ok
        } else {
            t.soft
        }));
    top = top.child(brand);

    // Primary nav group
    let drop_cnt = (!s.drop_items.is_empty()).then(|| s.drop_items.len().to_string());
    let vault_cnt = s.vault.as_ref().map(|v| v.items.len().to_string());
    let mut nav = col().w_full().gap(3.0);
    for (tab, label, shortcut, count) in [
        (Tab::Drop, "Drop", "1", drop_cnt),
        (Tab::Sync, "Sync", "2", None),
        (Tab::Crate, "Crate", "3", None),
        (Tab::Vault, "Vault", "4", vault_cnt),
    ] {
        let active = s.tab == tab
            && (tab != Tab::Sync || s.active_drive_space == "sync")
            && (tab != Tab::Crate || s.active_drive_space == "vault");
        nav = nav.child(nav_item(
            format!("tab-{label}"),
            label,
            shortcut,
            count,
            active,
            t,
            move |u: &mut Ui| u.switch_tab(tab),
        ));
    }
    top = top.child(nav);

    // Shared spaces section when present
    if !s.shared_spaces.is_empty() {
        let mut shared_sec = col().w_full().gap(3.0).child(
            el().px(8.0)
                .py(2.0)
                .child(text("SHARED SPACES").font(BADGE).color(t.soft)),
        );
        for sp in &s.shared_spaces {
            let sp_id = sp.id.clone();
            let active =
                (s.tab == Tab::Sync || s.tab == Tab::Crate) && s.active_drive_space == sp.id;
            shared_sec = shared_sec.child(nav_item(
                format!("space-{}", sp.id),
                &sp.name,
                "",
                None,
                active,
                t,
                move |u: &mut Ui| {
                    u.tab = Tab::Sync;
                    u.select_drive_space(sp_id.clone());
                },
            ));
        }
        top = top.child(shared_sec);
    }

    // Bottom: Vault link status + Quiet tools
    let vault_unlocked = s.vault.is_some();
    let status_card = col()
        .w_full()
        .px(10.0)
        .py(9.0)
        .radius(10.0)
        .fill(t.surface)
        .border(1.0, t.border)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    row()
                        .items_center()
                        .gap(6.0)
                        .child(el().w(7.0).h(7.0).radius(999.0).fill(if vault_unlocked {
                            t.ok
                        } else {
                            t.soft
                        }))
                        .child(
                            text(if vault_unlocked {
                                "Vault Linked"
                            } else {
                                "Vault Locked"
                            })
                            .font(CAPTION)
                            .color(if vault_unlocked {
                                t.ink
                            } else {
                                t.mid
                            }),
                        ),
                )
                .child(if vault_unlocked {
                    Button::new("Lock")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|u: &mut Ui| u.lock_vault())
                        .build(&t.kit)
                        .key("lock-btn")
                } else {
                    Button::new("Unlock")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|u: &mut Ui| u.switch_tab(Tab::Vault))
                        .build(&t.kit)
                        .key("unlock-shortcut-btn")
                }),
        )
        .child(
            text(if vault_unlocked {
                "Browser extension connected"
            } else {
                "Unlock to sync with Brave"
            })
            .font(CAPTION)
            .color(t.soft),
        );

    let footer_btns = row()
        .w_full()
        .gap(6.0)
        .child(
            Button::new("Quick")
                .variant(ButtonVariant::Outline)
                .on_press(|u: &mut Ui| u.quick_mode = true)
                .build(&t.kit)
                .key("toggle-quick")
                .grow(1.0),
        )
        .child(
            Button::new("Sync")
                .variant(ButtonVariant::Outline)
                .on_press(|u: &mut Ui| u.refresh_active())
                .build(&t.kit)
                .key("refresh-btn")
                .grow(1.0),
        );

    let bottom = col()
        .w_full()
        .gap(8.0)
        .child(status_card)
        .child(footer_btns);

    rail = rail.child(top).child(bottom);
    rail
}

fn nav_item(
    key: String,
    label: &str,
    shortcut: &str,
    count: Option<String>,
    active: bool,
    t: &Theme,
    on_press: impl Fn(&mut Ui) + 'static,
) -> El {
    let mut r = row()
        .key(key)
        .w_full()
        .px(10.0)
        .py(7.0)
        .radius(8.0)
        .fill(if active {
            t.surface
        } else {
            rune::Color::TRANSPARENT
        })
        .border(
            1.0,
            if active {
                t.border_strong
            } else {
                rune::Color::TRANSPARENT
            },
        )
        .justify_between()
        .items_center()
        .cursor(Cursor::Pointer)
        .on_press(on_press);

    let mut left = row().items_center().gap(8.0);
    left = left.child(el().w(6.0).h(6.0).radius(999.0).fill(if active {
        t.copper
    } else {
        t.border_strong
    }));
    left = left.child(
        text(label.to_owned())
            .font(if active { BODY_MED } else { BODY })
            .color(if active { t.ink } else { t.mid }),
    );
    r = r.child(left);

    let mut right = row().items_center().gap(5.0);
    if let Some(c) = count {
        right = right.child(
            el().px(6.0)
                .py(1.0)
                .radius(999.0)
                .fill(if active { t.copper_soft } else { t.surface2 })
                .child(
                    text(c)
                        .font(BADGE)
                        .color(if active { t.copper } else { t.soft }),
                ),
        );
    } else if !shortcut.is_empty() {
        right = right.child(text(format!("⌘{shortcut}")).font(BADGE).color(t.soft));
    }

    r.child(right)
}

fn main_canvas(s: &Ui, t: &Theme) -> El {
    let mut canvas = col().w_full().h_full().px(22.0).py(16.0).gap(12.0);

    if !s.approvals.is_empty() {
        canvas = canvas.child(approvals_banner(s, t));
    }

    if let Some((msg, is_err)) = &s.banner {
        canvas = canvas.child(toast_banner(msg, *is_err, t));
    }

    let body = match s.tab {
        Tab::Drop => drop_view(s, t),
        Tab::Sync => drive_view(s, t, false),
        Tab::Crate => drive_view(s, t, true),
        Tab::Vault => vault_view(s, t),
    };

    canvas.child(body.grow(1.0))
}

fn toast_banner(msg: &str, is_err: bool, t: &Theme) -> El {
    row()
        .key("toast-banner")
        .w_full()
        .px(12.0)
        .py(8.0)
        .radius(9.0)
        .fill(if is_err { t.danger_soft } else { t.copper_soft })
        .border(1.0, if is_err { t.danger } else { t.copper_border })
        .justify_between()
        .items_center()
        .child(
            text(msg.to_owned())
                .font(BODY_MED)
                .color(if is_err { t.danger } else { t.ink })
                .wrap(),
        )
        .child(
            Button::new("Dismiss")
                .variant(ButtonVariant::Ghost)
                .on_press(|u: &mut Ui| u.banner = None)
                .build(&t.kit),
        )
}

fn quick_shell(s: &Ui, t: &Theme) -> El {
    let hdr = row()
        .key("header")
        .w_full()
        .justify_between()
        .items_center()
        .window_drag()
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(brand_mark(s, t, 22.0))
                .child(text("Chute Quick Access").font(TITLE_MD).color(t.ink)),
        )
        .child(
            row()
                .gap(6.0)
                .child(
                    Button::new("Full App")
                        .variant(ButtonVariant::Outline)
                        .on_press(|u: &mut Ui| u.quick_mode = false)
                        .build(&t.kit)
                        .key("toggle-quick"),
                )
                .child(
                    Button::new("Sync")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|u: &mut Ui| u.refresh_active())
                        .build(&t.kit)
                        .key("refresh-btn"),
                ),
        );

    let mut root = col().w_full().h_full().padding(16.0).gap(10.0).child(hdr);

    if !s.approvals.is_empty() {
        root = root.child(approvals_banner(s, t));
    }
    if let Some((msg, is_err)) = &s.banner {
        root = root.child(toast_banner(msg, *is_err, t));
    }

    root.child(quick_view(s, t).grow(1.0))
}

fn approvals_banner(s: &Ui, t: &Theme) -> El {
    let mut stack = col().key("approvals").w_full().gap(6.0);
    for apr in &s.approvals {
        let apr_yes = apr.clone();
        let apr_no = apr.clone();
        let unlocked = s.vault.is_some();
        let card = row()
            .w_full()
            .px(14.0)
            .py(11.0)
            .radius(11.0)
            .fill(t.warn_soft)
            .border(1.0, t.warn)
            .justify_between()
            .items_center()
            .gap(12.0)
            .child(
                col()
                    .gap(2.0)
                    .grow(1.0)
                    .child(
                        row()
                            .gap(6.0)
                            .items_center()
                            .child(accent_badge("AGENT JIT", t.warn, t.warn_soft))
                            .child(text(apr.item_label.clone()).font(TITLE_MD).color(t.ink)),
                    )
                    .child(
                        text(format!(
                            "{} ({}) · {} · \"{}\"",
                            apr.requester_agent, apr.requester_device, apr.mode, apr.reason
                        ))
                        .font(CAPTION)
                        .color(t.mid)
                        .wrap(),
                    ),
            )
            .child(
                row()
                    .gap(6.0)
                    .child(
                        Button::new(if unlocked {
                            "Approve (60s)"
                        } else {
                            "Unlock to Approve"
                        })
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |u: &mut Ui| u.resolve_approval(apr_yes.clone(), true))
                        .build(&t.kit),
                    )
                    .child(
                        Button::new("Deny")
                            .variant(ButtonVariant::Outline)
                            .on_press(move |u: &mut Ui| u.resolve_approval(apr_no.clone(), false))
                            .build(&t.kit),
                    ),
            );
        stack = stack.child(card);
    }
    stack
}

fn drop_view(s: &Ui, t: &Theme) -> El {
    let top_bar = row()
        .w_full()
        .justify_between()
        .items_center()
        .window_drag()
        .child(
            col()
                .gap(1.0)
                .child(text("Drop").font(TITLE_XL).color(t.ink))
                .child(
                    text("Instant cross-device scratchpad for links, text, images, and files")
                        .font(CAPTION)
                        .color(t.soft),
                ),
        )
        .child(
            Button::new("Upload File")
                .variant(ButtonVariant::Outline)
                .on_press(|u: &mut Ui| u.pick_and_upload_drop())
                .build(&t.kit)
                .key("drop-upload"),
        );

    let composer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            TextInput::new(&s.drop_input)
                .placeholder("Drop text, link, or command to all your devices…")
                .width(None)
                .on_edit(|u: &mut Ui| &mut u.drop_input)
                .on_submit(|u: &mut Ui, _| u.send_drop_input())
                .build(&t.kit)
                .key("drop-input")
                .grow(1.0),
        )
        .child(
            Button::new("Drop")
                .variant(ButtonVariant::Contrast)
                .on_press(|u: &mut Ui| u.send_drop_input())
                .build(&t.kit)
                .key("drop-send"),
        );

    let search_row = row().w_full().gap(8.0).items_center().child(
        TextInput::new(&s.drop_search)
            .placeholder("Filter Drop history…")
            .width(None)
            .on_edit(|u: &mut Ui| &mut u.drop_search)
            .on_submit(|u: &mut Ui, _| u.refresh_drop())
            .build(&t.kit)
            .key("drop-search")
            .grow(1.0),
    );

    let mut list = col().w_full().gap(9.0).grow(1.0).scroll(ScrollSpec {
        stick_bottom: false,
    });

    let q = s.drop_search.text.trim().to_lowercase();
    let shown: Vec<_> = s
        .drop_items
        .iter()
        .filter(|it| {
            q.is_empty()
                || it.preview.to_lowercase().contains(&q)
                || it
                    .filename
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&q)
                || it.source_device.to_lowercase().contains(&q)
        })
        .collect();

    if shown.is_empty() {
        list = list.child(empty_box(
            "Nothing in Drop yet. Paste above or upload a file from any device.",
            t,
        ));
    } else {
        for item in shown {
            let id = item.id;
            let is_img = backend::is_image_item(item);
            let is_url = item.kind == "url";
            let is_file = item.kind == "file" || is_img;
            let img_key = Ui::drop_image_key(id);
            let thumb = is_img.then(|| s.image_thumbs.get(&img_key)).flatten();
            let display_name = item
                .filename
                .clone()
                .unwrap_or_else(|| format!("drop-{id}.png"));
            let cached_text = item.text.clone();
            let dims = thumb
                .and_then(|im| im.size())
                .map(|[w, h]| format!(" · {w}×{h}"))
                .unwrap_or_default();
            let meta_line = format!(
                "{} · {}{}",
                item.source_device,
                backend::format_size(item.size),
                dims
            );

            let mut acts = row().gap(5.0).items_center();
            if is_img {
                let prev_obj = ImagePreview {
                    key: img_key.clone(),
                    title: display_name.clone(),
                    subtitle: meta_line.clone(),
                    drop_id: Some(id),
                    drive_target: None,
                };
                acts = acts.child(
                    Button::new("Preview")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |u: &mut Ui| u.open_preview(prev_obj.clone()))
                        .build(&t.kit),
                );
                let copy_key = img_key.clone();
                acts = acts.child(
                    Button::new("Copy Image")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| u.copy_image_by_key(&copy_key))
                        .build(&t.kit),
                );
                let save_name = display_name.clone();
                acts = acts.child(
                    Button::new("Save")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| {
                            u.backend.download_drop_file(id, save_name.clone())
                        })
                        .build(&t.kit),
                );
            } else if is_file {
                let save_name = display_name.clone();
                acts = acts.child(
                    Button::new("Save")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |u: &mut Ui| {
                            u.backend.download_drop_file(id, save_name.clone())
                        })
                        .build(&t.kit),
                );
            } else {
                let copy_cached = cached_text.clone();
                acts = acts.child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |u: &mut Ui| {
                            u.backend.copy_drop_text(id, copy_cached.clone())
                        })
                        .build(&t.kit),
                );
                if is_url {
                    let open_cached = cached_text.clone();
                    acts = acts.child(
                        Button::new("Open")
                            .variant(ButtonVariant::Ghost)
                            .on_press(move |u: &mut Ui| {
                                u.backend.open_drop_url(id, open_cached.clone())
                            })
                            .build(&t.kit),
                    );
                }
            }
            acts = acts
                .child(
                    Button::new("→ Sync")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| u.backend.promote_drop(id, Space::Sync))
                        .build(&t.kit),
                )
                .child(
                    Button::new("→ Crate")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| u.backend.promote_drop(id, Space::Vault))
                        .build(&t.kit),
                )
                .child(
                    Button::new("Delete")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| u.backend.delete_drop(id))
                        .build(&t.kit),
                );

            let mut card = col()
                .w_full()
                .px(14.0)
                .py(11.0)
                .radius(11.0)
                .fill(t.surface)
                .border(1.0, t.border)
                .gap(8.0)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .child(
                            row()
                                .gap(8.0)
                                .items_center()
                                .child(if is_img {
                                    accent_badge("IMAGE", t.copper, t.copper_soft)
                                } else {
                                    badge(&item.kind.to_uppercase(), t)
                                })
                                .child(text(meta_line.clone()).font(CAPTION).color(t.soft)),
                        )
                        .child(acts),
                );

            if is_img {
                let prev_click = ImagePreview {
                    key: img_key.clone(),
                    title: display_name.clone(),
                    subtitle: meta_line,
                    drop_id: Some(id),
                    drive_target: None,
                };
                let frame = if let Some(im) = thumb {
                    el().w(168.0)
                        .h(124.0)
                        .radius(9.0)
                        .fill(t.bg)
                        .border(1.0, t.border_strong)
                        .pixels_fit(im.pixels(), SurfaceFit::Fill)
                        .cursor(Cursor::Pointer)
                        .on_press(move |u: &mut Ui| u.open_preview(prev_click.clone()))
                } else {
                    el().w(168.0)
                        .h(112.0)
                        .radius(9.0)
                        .fill(t.surface2)
                        .border(1.0, t.border)
                        .center()
                        .child(text("Loading preview…").font(CAPTION).color(t.soft))
                };
                card = card.child(
                    row().w_full().gap(12.0).items_center().child(frame).child(
                        col()
                            .gap(3.0)
                            .grow(1.0)
                            .child(text(display_name).font(BODY_MED).color(t.ink).wrap())
                            .child(
                                text("Click image to inspect full size")
                                    .font(CAPTION)
                                    .color(t.soft),
                            ),
                    ),
                );
            } else {
                card = card.child(
                    text(item.preview.chars().take(280).collect::<String>())
                        .font(BODY)
                        .color(t.ink)
                        .wrap(),
                );
            }

            list = list.child(card);
        }
    }

    col()
        .w_full()
        .gap(10.0)
        .child(top_bar)
        .child(composer)
        .child(search_row)
        .child(list)
}

fn drive_view(s: &Ui, t: &Theme, is_crate: bool) -> El {
    let space_key = s.active_drive_space.clone();
    let sync_dir_str = s.sync_dir.display().to_string();
    let chute_dir_str = s.chute_dir.display().to_string();
    let crate_dir_str = s.crate_dir.display().to_string();
    let open_target = if is_crate {
        crate_dir_str.clone()
    } else {
        sync_dir_str.clone()
    };
    let local_count = backend::count_local_sync_files(&s.sync_dir);

    let title_str = if space_key == "sync" {
        "Sync".to_owned()
    } else if space_key == "vault" {
        "Crate".to_owned()
    } else {
        s.shared_spaces
            .iter()
            .find(|sp| sp.id == space_key)
            .map(|sp| sp.name.clone())
            .unwrap_or_else(|| "Shared Space".to_owned())
    };
    let subtitle_str = if space_key == "vault" {
        format!("On-demand encrypted archive · {crate_dir_str}")
    } else if space_key == "sync" {
        format!("{sync_dir_str} · {local_count} entries")
    } else {
        "Shared folder across invited members".to_owned()
    };

    let header_actions = row()
        .gap(6.0)
        .items_center()
        .child(
            Button::new("Rewind")
                .variant(if s.rewind_open {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .on_press(|u: &mut Ui| u.toggle_rewind())
                .build(&t.kit)
                .key("drive-rewind-btn"),
        )
        .child(
            Button::new("Open")
                .variant(ButtonVariant::Outline)
                .on_press(move |_: &mut Ui| backend::open_external(&open_target))
                .build(&t.kit),
        )
        .child(
            Button::new("Upload")
                .variant(ButtonVariant::Contrast)
                .on_press(|u: &mut Ui| u.pick_and_upload_drive())
                .build(&t.kit),
        );

    let top_bar = row()
        .w_full()
        .justify_between()
        .items_center()
        .gap(12.0)
        .window_drag()
        .child(
            col()
                .gap(1.0)
                .grow(1.0)
                .child(text(title_str).font(TITLE_XL).color(t.ink))
                .child(text(subtitle_str).font(CAPTION).color(t.soft)),
        )
        .child(header_actions);

    let folder_strip = (!is_crate && space_key == "sync").then(|| {
        row()
            .w_full()
            .px(11.0)
            .py(6.0)
            .radius(9.0)
            .fill(t.surface)
            .border(1.0, t.border)
            .justify_between()
            .items_center()
            .gap(8.0)
            .child(
                text(format!("Root: {chute_dir_str}"))
                    .font(CAPTION)
                    .color(t.soft),
            )
            .child(
                row()
                    .gap(4.0)
                    .items_center()
                    .child(
                        Button::new("Change Root")
                            .variant(ButtonVariant::Ghost)
                            .on_press(|u: &mut Ui| u.pick_chute_root())
                            .build(&t.kit)
                            .key("choose-chute-root"),
                    )
                    .child(
                        Button::new("+ Add Folder")
                            .variant(ButtonVariant::Ghost)
                            .on_press(|u: &mut Ui| u.pick_add_sync_folder())
                            .build(&t.kit)
                            .key("add-sync-folder"),
                    ),
            )
    });

    let mut nav = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .px(10.0)
        .py(7.0)
        .radius(10.0)
        .fill(t.surface)
        .border(1.0, t.border);
    if !s.drive_prefix.is_empty() {
        nav = nav.child(
            Button::new("← Up")
                .variant(ButtonVariant::Outline)
                .on_press(|u: &mut Ui| u.drive_navigate_up())
                .build(&t.kit),
        );
    }
    nav = nav
        .child(
            el().px(8.0).py(3.0).radius(6.0).fill(t.surface2).child(
                text(if s.drive_prefix.is_empty() {
                    "/".to_owned()
                } else {
                    format!("/{}", s.drive_prefix)
                })
                .font(CAPTION)
                .color(t.mid),
            ),
        )
        .child(
            TextInput::new(&s.drive_search)
                .placeholder("Filter files…")
                .width(None)
                .on_edit(|u: &mut Ui| &mut u.drive_search)
                .build(&t.kit)
                .grow(1.0),
        );

    let q = s.drive_search.text.trim().to_lowercase();
    let shown: Vec<_> = s
        .drive_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none() && (q.is_empty() || n.path.to_lowercase().contains(&q)))
        .collect();

    let mut list = col().w_full().gap(6.0).grow(1.0).scroll(ScrollSpec {
        stick_bottom: false,
    });

    if shown.is_empty() {
        list = list.child(empty_box(
            "Folder is empty. Click Upload or drop files into your local folder.",
            t,
        ));
    } else {
        for node in shown {
            let is_dir = node.kind == "dir";
            let is_img = !is_dir && backend::is_image_path(&node.path);
            let leaf = node
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&node.path)
                .to_owned();
            let path_full = node.path.clone();
            let sp_cur = space_key.clone();
            let pfx_cur = s.drive_prefix.clone();
            let img_key = Ui::drive_image_key(&sp_cur, &path_full, node.rev);
            let thumb = is_img.then(|| s.image_thumbs.get(&img_key)).flatten();
            let dims = thumb
                .and_then(|im| im.size())
                .map(|[w, h]| format!(" · {w}×{h}"))
                .unwrap_or_default();
            let sub_line = if is_dir {
                format!("folder · {}", node.updated_by)
            } else {
                format!(
                    "{} · {}{}",
                    backend::format_size(node.size),
                    node.updated_by,
                    dims
                )
            };

            let mut acts = row().gap(2.0).items_center();
            if is_dir {
                let open_p = path_full.clone();
                acts = acts.child(compact_action("Open", true, t, move |u: &mut Ui| {
                    u.drive_open_folder(open_p.clone())
                }));
            } else {
                if is_img {
                    let prev_obj = ImagePreview {
                        key: img_key.clone(),
                        title: leaf.clone(),
                        subtitle: sub_line.clone(),
                        drop_id: None,
                        drive_target: Some((sp_cur.clone(), path_full.clone())),
                    };
                    acts = acts.child(compact_action("View", true, t, move |u: &mut Ui| {
                        u.open_preview(prev_obj.clone())
                    }));
                }
                let hist_sp = sp_cur.clone();
                let hist_p = path_full.clone();
                acts = acts.child(compact_action("History", false, t, move |u: &mut Ui| {
                    u.open_history(hist_sp.clone(), hist_p.clone())
                }));
                let dl_sp = sp_cur.clone();
                let dl_p = path_full.clone();
                acts = acts.child(compact_action("Save", false, t, move |u: &mut Ui| {
                    u.backend.download_drive_file(dl_sp.clone(), dl_p.clone())
                }));
            }
            let sh_sp = sp_cur.clone();
            let sh_p = path_full.clone();
            acts = acts.child(compact_action("Share", false, t, move |u: &mut Ui| {
                u.backend.share_drive_file(sh_sp.clone(), sh_p.clone())
            }));
            if sp_cur == "sync" || sp_cur == "vault" {
                let to_sp = if sp_cur == "sync" { "vault" } else { "sync" }.to_owned();
                let mv_lbl = if to_sp == "sync" {
                    "→Sync"
                } else {
                    "→Crate"
                };
                let mv_from = sp_cur.clone();
                let mv_p = path_full.clone();
                let mv_pfx = pfx_cur.clone();
                acts = acts.child(compact_action(mv_lbl, false, t, move |u: &mut Ui| {
                    u.backend.move_drive_file(
                        mv_from.clone(),
                        mv_p.clone(),
                        to_sp.clone(),
                        mv_pfx.clone(),
                    )
                }));
            }
            let del_sp = sp_cur.clone();
            let del_p = path_full.clone();
            let del_pfx = pfx_cur.clone();
            acts = acts.child(compact_danger_action("Trash", t, move |u: &mut Ui| {
                u.backend
                    .delete_drive_file(del_sp.clone(), del_p.clone(), del_pfx.clone())
            }));

            let leading = if is_img {
                let prev_click = ImagePreview {
                    key: img_key.clone(),
                    title: leaf.clone(),
                    subtitle: sub_line.clone(),
                    drop_id: None,
                    drive_target: Some((sp_cur.clone(), path_full.clone())),
                };
                if let Some(im) = thumb {
                    el().w(42.0)
                        .h(42.0)
                        .radius(8.0)
                        .fill(t.bg)
                        .border(1.0, t.border_strong)
                        .pixels_fit(im.pixels(), SurfaceFit::Fill)
                        .cursor(Cursor::Pointer)
                        .on_press(move |u: &mut Ui| u.open_preview(prev_click.clone()))
                } else {
                    el().w(42.0)
                        .h(42.0)
                        .radius(8.0)
                        .fill(t.copper_soft)
                        .border(1.0, t.copper_border)
                        .center()
                        .child(text("IMG").font(BADGE).color(t.copper))
                }
            } else if is_dir {
                let open_dir = path_full.clone();
                el().w(36.0)
                    .h(36.0)
                    .radius(8.0)
                    .fill(t.copper_soft)
                    .border(1.0, t.copper_border)
                    .center()
                    .cursor(Cursor::Pointer)
                    .on_press(move |u: &mut Ui| u.drive_open_folder(open_dir.clone()))
                    .child(text("DIR").font(BADGE).color(t.copper))
            } else {
                let ext_lbl = leaf
                    .rsplit('.')
                    .next()
                    .filter(|e| e.len() <= 4 && *e != leaf)
                    .map(|e| e.to_ascii_uppercase())
                    .unwrap_or_else(|| "FILE".to_owned());
                el().w(36.0)
                    .h(36.0)
                    .radius(8.0)
                    .fill(t.surface2)
                    .border(1.0, t.border)
                    .center()
                    .child(text(ext_lbl).font(BADGE).color(t.mid))
            };

            let row_card = row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .radius(10.0)
                .fill(t.surface)
                .border(1.0, t.border)
                .justify_between()
                .items_center()
                .gap(10.0)
                .child(
                    row()
                        .gap(11.0)
                        .items_center()
                        .grow(1.0)
                        .child(leading)
                        .child(
                            col()
                                .gap(2.0)
                                .child(
                                    text(if is_dir { format!("{leaf}/") } else { leaf })
                                        .font(BODY_MED)
                                        .color(t.ink),
                                )
                                .child(text(sub_line).font(CAPTION).color(t.soft)),
                        ),
                )
                .child(acts);
            list = list.child(row_card);
        }
    }

    let mut view_col = col().w_full().gap(10.0).child(top_bar);
    if let Some(strip) = folder_strip {
        view_col = view_col.child(strip);
    }

    if !is_crate && space_key == "sync" && !s.sync_folders.is_empty() {
        let mut extra_card = col()
            .w_full()
            .px(13.0)
            .py(9.0)
            .radius(10.0)
            .fill(t.surface)
            .border(1.0, t.border)
            .gap(6.0)
            .child(
                text(format!("EXTRA SYNCED FOLDERS ({})", s.sync_folders.len()))
                    .font(BADGE)
                    .color(t.soft),
            );
        for folder in &s.sync_folders {
            let loc_str = folder.local.display().to_string();
            let loc_open = loc_str.clone();
            let loc_rm = folder.local.clone();
            let target_lbl = format!("{}:/{}", folder.space, folder.remote);
            extra_card = extra_card.child(
                row()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .gap(8.0)
                    .child(
                        text(format!("{loc_str}  →  {target_lbl}"))
                            .font(BODY)
                            .color(t.ink),
                    )
                    .child(
                        row()
                            .gap(4.0)
                            .child(
                                Button::new("Open")
                                    .variant(ButtonVariant::Ghost)
                                    .on_press(move |_: &mut Ui| backend::open_external(&loc_open))
                                    .build(&t.kit),
                            )
                            .child(
                                Button::new("Remove")
                                    .variant(ButtonVariant::Ghost)
                                    .on_press(move |u: &mut Ui| {
                                        u.remove_sync_folder(loc_rm.clone())
                                    })
                                    .build(&t.kit),
                            ),
                    ),
            );
        }
        view_col = view_col.child(extra_card);
    }

    if let Some((h_space, h_path)) = &s.history_target {
        view_col = view_col.child(history_panel(s, h_space, h_path, t));
    }

    if s.rewind_open {
        view_col = view_col.child(rewind_panel(s, &space_key, t));
    }

    view_col.child(nav).child(list)
}

fn history_panel(s: &Ui, h_space: &str, h_path: &str, t: &Theme) -> El {
    let mut hcard = col()
        .w_full()
        .px(14.0)
        .py(11.0)
        .radius(11.0)
        .fill(t.surface)
        .border(1.0, t.copper_border)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    col()
                        .gap(1.0)
                        .child(
                            text(format!("Version History · {h_path}"))
                                .font(TITLE_MD)
                                .color(t.ink),
                        )
                        .child(
                            text("30d full + 180d daily + named snapshots · restores are undoable")
                                .font(CAPTION)
                                .color(t.soft),
                        ),
                )
                .child(
                    Button::new("Close")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|u: &mut Ui| u.close_history())
                        .build(&t.kit),
                ),
        );
    if let Some(cur) = &s.history_current {
        hcard = hcard.child(
            text(format!(
                "CURRENT  rev {} · {} · {}",
                cur.rev,
                backend::format_size(cur.size),
                cur.updated_by
            ))
            .font(CAPTION)
            .color(t.copper),
        );
    }
    if s.history_versions.is_empty() {
        hcard = hcard.child(
            text("No prior versions saved yet.")
                .font(BODY)
                .color(t.soft),
        );
    } else {
        for ver in s.history_versions.iter().take(8) {
            let d_sp = h_space.to_owned();
            let d_p = h_path.to_owned();
            let d_rev = ver.rev;
            let r_sp = h_space.to_owned();
            let r_p = h_path.to_owned();
            let r_pfx = s.drive_prefix.clone();
            let r_rev = ver.rev;
            hcard = hcard.child(
                row()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .gap(8.0)
                    .child(
                        text(format!(
                            "rev {} · {} · {} · {}",
                            ver.rev,
                            backend::format_size(ver.size),
                            ver.updated_by,
                            &ver.sha256[..ver.sha256.len().min(10)]
                        ))
                        .font(BODY)
                        .color(t.ink),
                    )
                    .child(
                        row()
                            .gap(6.0)
                            .child(
                                Button::new("Diff")
                                    .variant(ButtonVariant::Outline)
                                    .on_press(move |u: &mut Ui| {
                                        u.backend.fetch_version_diff(
                                            d_sp.clone(),
                                            d_p.clone(),
                                            d_rev,
                                        )
                                    })
                                    .build(&t.kit),
                            )
                            .child(
                                Button::new("Restore")
                                    .variant(ButtonVariant::Contrast)
                                    .on_press(move |u: &mut Ui| {
                                        u.backend.restore_version(
                                            r_sp.clone(),
                                            r_p.clone(),
                                            r_rev,
                                            r_pfx.clone(),
                                        )
                                    })
                                    .build(&t.kit),
                            ),
                    ),
            );
        }
    }
    if let Some(diff) = &s.history_diff {
        let summary = if diff.is_text {
            format!(
                "Diff rev {} → rev {} (+{} -{})",
                diff.from_rev, diff.to_rev, diff.added, diff.removed
            )
        } else {
            format!(
                "Binary/large diff: rev {} ({}) → rev {} ({})",
                diff.from_rev,
                backend::format_size(diff.from_size),
                diff.to_rev,
                backend::format_size(diff.to_size)
            )
        };
        let body: String = if diff.is_text {
            diff.diff.lines().take(24).collect::<Vec<_>>().join("\n")
        } else {
            format!(
                "{} -> {}",
                &diff.from_sha256[..diff.from_sha256.len().min(16)],
                &diff.to_sha256[..diff.to_sha256.len().min(16)]
            )
        };
        hcard = hcard.child(
            col()
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(8.0)
                .fill(t.bg)
                .border(1.0, t.border)
                .gap(4.0)
                .child(text(summary).font(BODY_MED).color(t.copper))
                .child(
                    text(if body.is_empty() {
                        "Identical content.".to_owned()
                    } else {
                        body
                    })
                    .font(CAPTION)
                    .color(t.ink)
                    .wrap(),
                ),
        );
    }
    hcard
}

fn rewind_panel(s: &Ui, space_key: &str, t: &Theme) -> El {
    let mut rcard = col()
        .w_full()
        .px(14.0)
        .py(11.0)
        .radius(11.0)
        .fill(t.surface)
        .border(1.0, t.copper_border)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    text(format!(
                        "Snapshots & Folder Rewind · {}:/{}",
                        space_key, s.drive_prefix
                    ))
                    .font(TITLE_MD)
                    .color(t.ink),
                )
                .child(
                    Button::new("Close")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|u: &mut Ui| u.toggle_rewind())
                        .build(&t.kit),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    TextInput::new(&s.snapshot_name_input)
                        .placeholder("Checkpoint name (e.g. before-cleanup)…")
                        .width(None)
                        .on_edit(|u: &mut Ui| &mut u.snapshot_name_input)
                        .on_submit(|u: &mut Ui, _| u.submit_snapshot())
                        .build(&t.kit)
                        .grow(1.0),
                )
                .child(
                    Button::new("Save Snapshot")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|u: &mut Ui| u.submit_snapshot())
                        .build(&t.kit),
                ),
        );

    if let Some(prev) = &s.rewind_preview {
        let apply_sp = space_key.to_owned();
        let apply_pfx = s.drive_prefix.clone();
        let apply_rev = prev.target_rev;
        let mut pbox = col()
            .w_full()
            .px(10.0)
            .py(8.0)
            .radius(8.0)
            .fill(t.bg)
            .border(1.0, t.copper_border)
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .child(
                        text(format!(
                            "Preview rev {}: {} restore · {} recreate · {} soft-delete",
                            prev.target_rev, prev.restored, prev.recreated, prev.deleted
                        ))
                        .font(BODY_MED)
                        .color(t.ink),
                    )
                    .child(
                        Button::new("Confirm Rewind")
                            .variant(ButtonVariant::Contrast)
                            .on_press(move |u: &mut Ui| {
                                u.backend.run_rewind(
                                    apply_sp.clone(),
                                    apply_pfx.clone(),
                                    apply_rev,
                                    false,
                                )
                            })
                            .build(&t.kit),
                    ),
            );
        for a in prev.actions.iter().take(8) {
            pbox = pbox.child(
                text(format!("{:<9} {}", a.action.to_uppercase(), a.path))
                    .font(CAPTION)
                    .color(t.mid),
            );
        }
        rcard = rcard.child(pbox);
    }

    if !s.snapshots.is_empty() {
        rcard = rcard.child(text("NAMED SNAPSHOTS").font(BADGE).color(t.soft));
        for snap in s.snapshots.iter().take(6) {
            let p_sp = space_key.to_owned();
            let p_pfx = s.drive_prefix.clone();
            let p_rev = snap.rev;
            let d_sp = space_key.to_owned();
            let d_pfx = s.drive_prefix.clone();
            let d_id = snap.id;
            rcard = rcard.child(
                row()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .child(
                        text(format!(
                            "{} · rev {} · {}",
                            snap.name, snap.rev, snap.created_by
                        ))
                        .font(BODY)
                        .color(t.ink),
                    )
                    .child(
                        row()
                            .gap(6.0)
                            .child(
                                Button::new("Preview Rewind")
                                    .variant(ButtonVariant::Outline)
                                    .on_press(move |u: &mut Ui| {
                                        u.backend.run_rewind(
                                            p_sp.clone(),
                                            p_pfx.clone(),
                                            p_rev,
                                            true,
                                        )
                                    })
                                    .build(&t.kit),
                            )
                            .child(
                                Button::new("Delete")
                                    .variant(ButtonVariant::Ghost)
                                    .on_press(move |u: &mut Ui| {
                                        u.backend.delete_snapshot(d_sp.clone(), d_pfx.clone(), d_id)
                                    })
                                    .build(&t.kit),
                            ),
                    ),
            );
        }
    }
    if !s.timeline.is_empty() {
        rcard = rcard.child(text("RECENT TIMELINE").font(BADGE).color(t.soft));
        for pt in s.timeline.iter().take(6) {
            let p_sp = space_key.to_owned();
            let p_pfx = s.drive_prefix.clone();
            let p_rev = pt.rev;
            rcard = rcard.child(
                row()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .child(
                        text(format!(
                            "rev {} · {} change(s) · {} ({})",
                            pt.rev, pt.paths_changed, pt.updated_by, pt.sample_path
                        ))
                        .font(BODY)
                        .color(t.mid),
                    )
                    .child(
                        Button::new("Preview Rewind")
                            .variant(ButtonVariant::Outline)
                            .on_press(move |u: &mut Ui| {
                                u.backend
                                    .run_rewind(p_sp.clone(), p_pfx.clone(), p_rev, true)
                            })
                            .build(&t.kit),
                    ),
            );
        }
    }
    rcard
}

fn vault_view(s: &Ui, t: &Theme) -> El {
    let Some(vault) = &s.vault else {
        return vault_locked_card(s, t);
    };

    let top_bar = row()
        .w_full()
        .justify_between()
        .items_center()
        .window_drag()
        .child(
            col()
                .gap(1.0)
                .child(text("Vault").font(TITLE_XL).color(t.ink))
                .child(
                    text(format!(
                        "{} items decrypted locally · linked to Brave extension",
                        vault.items.len()
                    ))
                    .font(CAPTION)
                    .color(t.soft),
                ),
        )
        .child(
            Button::new("Lock Vault")
                .variant(ButtonVariant::Outline)
                .on_press(|u: &mut Ui| u.lock_vault())
                .build(&t.kit),
        );

    let search = TextInput::new(&s.vault_search)
        .placeholder("Search logins, 2FA, cards, API keys, passkeys…")
        .width(None)
        .on_edit(|u: &mut Ui| &mut u.vault_search)
        .build(&t.kit)
        .key("vault-search")
        .w_full();

    let mut kinds = row().w_full().gap(5.0).items_center();
    for (k, lbl) in [
        ("all", "All"),
        ("login", "Logins"),
        ("card", "Cards"),
        ("api_key", "API Keys"),
        ("passkey", "Passkeys"),
        ("note", "Notes"),
    ] {
        let active = s.vault_kind == k;
        let ks = k.to_owned();
        kinds = kinds.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Ghost
                })
                .on_press(move |u: &mut Ui| u.vault_kind = ks.clone())
                .build(&t.kit),
        );
    }

    let q = s.vault_search.text.trim().to_lowercase();
    let shown: Vec<&DecryptedVaultItem> = vault
        .items
        .iter()
        .filter(|it| {
            (s.vault_kind == "all" || it.kind() == s.vault_kind)
                && (q.is_empty()
                    || it.title().to_lowercase().contains(&q)
                    || it.subtitle().to_lowercase().contains(&q)
                    || it.data.to_string().to_lowercase().contains(&q))
        })
        .collect();

    let mut list = col().w_full().gap(7.0).grow(1.0).scroll(ScrollSpec {
        stick_bottom: false,
    });

    if shown.is_empty() {
        list = list.child(empty_box("No matching vault items.", t));
    } else {
        for item in shown.into_iter().take(60) {
            list = list.child(vault_item_card(item, t));
        }
    }

    col()
        .w_full()
        .gap(10.0)
        .child(top_bar)
        .child(search)
        .child(kinds)
        .child(list)
}

fn vault_locked_card(s: &Ui, t: &Theme) -> El {
    let mut card = col()
        .key("vault-lock-card")
        .w_full()
        .max_w(420.0)
        .padding(26.0)
        .radius(14.0)
        .fill(t.surface)
        .border(1.0, t.border_strong)
        .shadow(10.0, 28.0, crate::theme::hex(0x000000).alpha(if t.dark { 0.42 } else { 0.09 }))
        .gap(13.0)
        .child(
            row()
                .items_center()
                .gap(10.0)
                .child(brand_mark(s, t, 30.0))
                .child(
                    col()
                        .gap(1.0)
                        .child(text("Unlock Vault").font(TITLE_LG).color(t.ink))
                        .child(
                            text("Zero-knowledge · AES-256-GCM + ECDH P-256")
                                .font(CAPTION)
                                .color(t.soft),
                        ),
                ),
        )
        .child(
            text("Decrypted strictly in local RAM. Unlocking here links the Brave extension automatically.")
                .font(CAPTION)
                .color(t.mid)
                .wrap(),
        )
        .child(
            TextInput::new(&s.vault_master_input)
                .placeholder("Master password")
                .secure()
                .width(None)
                .on_edit(|u: &mut Ui| &mut u.vault_master_input)
                .on_submit(|u: &mut Ui, _| u.submit_unlock())
                .build(&t.kit)
                .key("vault-master-input")
                .autofocus()
                .w_full(),
        );

    if let Some(err) = &s.vault_error {
        card = card.child(text(err.clone()).font(CAPTION).color(t.danger).wrap());
    }

    card = card.child(
        Button::new(if s.vault_busy {
            "Deriving key…"
        } else {
            "Unlock Vault"
        })
        .variant(ButtonVariant::Contrast)
        .on_press(|u: &mut Ui| u.submit_unlock())
        .build(&t.kit)
        .key("vault-unlock-btn")
        .default_button()
        .w_full(),
    );

    el().w_full().grow(1.0).center().child(card)
}

fn vault_item_card(item: &DecryptedVaultItem, t: &Theme) -> El {
    let mut acts = row().gap(5.0).items_center();

    match item.kind() {
        "login" => {
            let user = item.str_field("username").to_owned();
            let pass = item.str_field("password").to_owned();
            if let Some((raw_code, fmt_code, rem)) = item.live_totp() {
                acts = acts.child(
                    el().px(8.0)
                        .py(5.0)
                        .radius(7.0)
                        .fill(t.copper_soft)
                        .border(1.0, t.copper_border)
                        .cursor(Cursor::Pointer)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&raw_code, "2FA code", 30))
                        .child(
                            text(format!("{fmt_code} · {rem}s"))
                                .font(CAPTION)
                                .color(t.copper),
                        ),
                );
            }
            if !user.is_empty() {
                let u_copy = user.clone();
                acts = acts.child(
                    Button::new("User")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&u_copy, "Username", 0))
                        .build(&t.kit),
                );
            }
            if !pass.is_empty() {
                let p_copy = pass.clone();
                acts = acts.child(
                    Button::new("Pass")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&p_copy, "Password", 30))
                        .build(&t.kit),
                );
            }
            if !user.is_empty() || !pass.is_empty() {
                let u_at = user.clone();
                let p_at = pass.clone();
                acts = acts.child(
                    Button::new("Auto-Type")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |ui: &mut Ui| {
                            backend::auto_type_login(u_at.clone(), p_at.clone());
                            ui.set_toast("Auto-typing into active app…");
                        })
                        .build(&t.kit),
                );
            }
        }
        "card" => {
            let num: String = item
                .str_field("number")
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let cvv = item.str_field("cvv").to_owned();
            if !num.is_empty() {
                acts = acts.child(
                    Button::new("Copy #")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&num, "Card number", 30))
                        .build(&t.kit),
                );
            }
            if !cvv.is_empty() {
                acts = acts.child(
                    Button::new("CVV")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&cvv, "CVV", 30))
                        .build(&t.kit),
                );
            }
        }
        "api_key" => {
            let sec = item.str_field("secret").to_owned();
            let r = format!("chute://{}/{}", item.vault_name, item.title());
            if !sec.is_empty() {
                acts = acts.child(
                    Button::new("Copy Secret")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&sec, "API secret", 30))
                        .build(&t.kit),
                );
            }
            acts = acts.child(
                Button::new("Copy Ref")
                    .variant(ButtonVariant::Ghost)
                    .on_press(move |ui: &mut Ui| ui.copy_secret(&r, "Secret ref", 0))
                    .build(&t.kit),
            );
        }
        "passkey" => {
            let cid = item.str_field("credential_id").to_owned();
            if !cid.is_empty() {
                acts = acts.child(
                    Button::new("Copy Cred ID")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&cid, "Credential ID", 0))
                        .build(&t.kit),
                );
            }
        }
        _ => {
            let notes = item.str_field("notes").to_owned();
            if !notes.is_empty() {
                acts = acts.child(
                    Button::new("Copy Note")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&notes, "Note", 0))
                        .build(&t.kit),
                );
            }
        }
    }

    row()
        .w_full()
        .px(13.0)
        .py(10.0)
        .radius(10.0)
        .fill(t.surface)
        .border(1.0, t.border)
        .justify_between()
        .items_center()
        .gap(10.0)
        .child(
            row()
                .gap(10.0)
                .items_center()
                .grow(1.0)
                .child(badge(&item.kind().to_uppercase(), t))
                .child(
                    col()
                        .gap(1.0)
                        .child(text(item.title().to_owned()).font(BODY_MED).color(t.ink))
                        .child(text(item.subtitle()).font(CAPTION).color(t.soft)),
                ),
        )
        .child(acts)
}

fn quick_view(s: &Ui, t: &Theme) -> El {
    let search = TextInput::new(&s.vault_search)
        .placeholder("Search Vault logins, 2FA, cards & Drop…")
        .width(None)
        .on_edit(|u: &mut Ui| &mut u.vault_search)
        .build(&t.kit)
        .key("quick-search")
        .autofocus()
        .w_full();

    let mut list = col().w_full().gap(7.0).grow(1.0).scroll(ScrollSpec {
        stick_bottom: false,
    });

    let q = s.vault_search.text.trim().to_lowercase();
    if let Some(vault) = &s.vault {
        for item in vault
            .items
            .iter()
            .filter(|it| {
                q.is_empty()
                    || it.title().to_lowercase().contains(&q)
                    || it.subtitle().to_lowercase().contains(&q)
            })
            .take(12)
        {
            list = list.child(vault_item_card(item, t));
        }
    } else {
        list = list.child(vault_locked_card(s, t));
    }

    for item in s
        .drop_items
        .iter()
        .filter(|it| q.is_empty() || it.preview.to_lowercase().contains(&q))
        .take(5)
    {
        let is_img = backend::is_image_item(item);
        let item_id = item.id;
        let img_key = Ui::drop_image_key(item_id);
        let thumb = is_img.then(|| s.image_thumbs.get(&img_key)).flatten();
        let copy_cached = item.text.clone();

        let mut left = row().gap(9.0).items_center().grow(1.0);
        if let Some(im) = thumb {
            left = left.child(
                el().w(34.0)
                    .h(34.0)
                    .radius(7.0)
                    .fill(t.bg)
                    .border(1.0, t.border_strong)
                    .pixels_fit(im.pixels(), SurfaceFit::Fill),
            );
        } else {
            left = left.child(badge("DROP", t));
        }
        left = left.child(
            text(item.preview.chars().take(72).collect::<String>())
                .font(BODY)
                .color(t.ink),
        );

        let right = if is_img {
            let ck = img_key.clone();
            Button::new("Copy Image")
                .variant(ButtonVariant::Outline)
                .on_press(move |u: &mut Ui| u.copy_image_by_key(&ck))
                .build(&t.kit)
        } else {
            Button::new("Copy")
                .variant(ButtonVariant::Outline)
                .on_press(move |u: &mut Ui| u.backend.copy_drop_text(item_id, copy_cached.clone()))
                .build(&t.kit)
        };

        list = list.child(
            row()
                .w_full()
                .px(12.0)
                .py(8.0)
                .radius(10.0)
                .fill(t.surface)
                .border(1.0, t.border)
                .justify_between()
                .items_center()
                .child(left)
                .child(right),
        );
    }

    col().w_full().gap(10.0).child(search).child(list)
}

fn image_lightbox(s: &Ui, prev: &ImagePreview, t: &Theme) -> El {
    let img = s.image_thumbs.get(&prev.key);
    let dims = img
        .and_then(|im| im.size())
        .map(|[w, h]| format!(" · {w}×{h} px"))
        .unwrap_or_default();

    let mut acts = row().gap(6.0).items_center();
    let copy_key = prev.key.clone();
    acts = acts.child(
        Button::new("Copy Image")
            .variant(ButtonVariant::Contrast)
            .on_press(move |u: &mut Ui| u.copy_image_by_key(&copy_key))
            .build(&t.kit),
    );
    if let Some(id) = prev.drop_id {
        let name = prev.title.clone();
        acts = acts.child(
            Button::new("Save")
                .variant(ButtonVariant::Outline)
                .on_press(move |u: &mut Ui| u.backend.download_drop_file(id, name.clone()))
                .build(&t.kit),
        );
    } else if let Some((sp, path)) = &prev.drive_target {
        let sp_c = sp.clone();
        let p_c = path.clone();
        acts = acts.child(
            Button::new("Download")
                .variant(ButtonVariant::Outline)
                .on_press(move |u: &mut Ui| {
                    u.backend.download_drive_file(sp_c.clone(), p_c.clone())
                })
                .build(&t.kit),
        );
    }
    acts = acts.child(
        Button::new("Close")
            .variant(ButtonVariant::Ghost)
            .on_press(|u: &mut Ui| u.close_preview())
            .build(&t.kit)
            .key("lightbox-close"),
    );

    let stage = if let Some(im) = img {
        el().w_full()
            .h(430.0)
            .radius(10.0)
            .fill(t.bg)
            .border(1.0, t.border)
            .pixels_fit(im.pixels(), SurfaceFit::Fit)
    } else {
        el().w_full()
            .h(320.0)
            .radius(10.0)
            .fill(t.bg)
            .border(1.0, t.border)
            .center()
            .child(text("Decoding image…").font(BODY).color(t.soft))
    };

    let modal = col()
        .key("image-lightbox")
        .w_full()
        .max_w(760.0)
        .padding(18.0)
        .radius(14.0)
        .fill(t.surface)
        .border(1.0, t.border_strong)
        .shadow(18.0, 48.0, crate::theme::hex(0x000000).alpha(0.55))
        .gap(12.0)
        .child(
            row()
                .w_full()
                .justify_between()
                .items_center()
                .gap(10.0)
                .child(
                    col()
                        .gap(1.0)
                        .child(text(prev.title.clone()).font(TITLE_MD).color(t.ink))
                        .child(
                            text(format!("{}{}", prev.subtitle, dims))
                                .font(CAPTION)
                                .color(t.soft),
                        ),
                )
                .child(acts),
        )
        .child(stage);

    el().pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(t.scrim)
        .padding(28.0)
        .center()
        .child(modal)
}

fn badge(label: &str, t: &Theme) -> El {
    el().px(6.0)
        .py(2.0)
        .radius(5.0)
        .fill(t.surface2)
        .border(1.0, t.border)
        .child(text(label.to_owned()).font(BADGE).color(t.mid))
}

fn compact_action(
    label: &str,
    outlined: bool,
    t: &Theme,
    on_press: impl Fn(&mut Ui) + 'static,
) -> El {
    el().px(8.0)
        .py(4.0)
        .radius(6.0)
        .fill(if outlined {
            t.surface2
        } else {
            rune::Color::TRANSPARENT
        })
        .border(
            1.0,
            if outlined {
                t.border_strong
            } else {
                rune::Color::TRANSPARENT
            },
        )
        .cursor(Cursor::Pointer)
        .on_press(on_press)
        .child(
            text(label.to_owned())
                .font(CAPTION)
                .color(if outlined { t.ink } else { t.mid }),
        )
}

fn compact_danger_action(label: &str, t: &Theme, on_press: impl Fn(&mut Ui) + 'static) -> El {
    el().px(7.0)
        .py(4.0)
        .radius(6.0)
        .cursor(Cursor::Pointer)
        .on_press(on_press)
        .child(text(label.to_owned()).font(CAPTION).color(t.danger))
}

fn accent_badge(label: &str, fg: rune::Color, bg: rune::Color) -> El {
    el().px(6.0)
        .py(2.0)
        .radius(5.0)
        .fill(bg)
        .child(text(label.to_owned()).font(BADGE).color(fg))
}

fn empty_box(msg: &str, t: &Theme) -> El {
    el().w_full()
        .padding(32.0)
        .radius(11.0)
        .fill(t.surface)
        .border(1.0, t.border)
        .center()
        .child(text(msg.to_owned()).font(BODY).color(t.soft))
}
