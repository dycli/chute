//! Rune views for Chute Desktop: Drop, Sync, Crate, Vault, JIT Approvals, and Quick Access.

use crate::backend::{self, DecryptedVaultItem};
use crate::theme::{BADGE, BODY, BODY_MED, CAPTION, TITLE_LG, TITLE_MD, Theme};
use crate::{Tab, Ui};
use chute::Space;
use rune::{Cx, El, ScrollSpec, col, el, row, text};
use rune_kit::{Button, ButtonVariant, TextInput};

pub fn view(s: &Ui, cx: &mut Cx<Ui>) -> El {
    let dark = crate::theme::is_dark(cx.system_dark());
    let t = Theme::of(dark, if s.opaque { 1.0 } else { 0.94 });

    let mut root = col()
        .key("chute-root")
        .w_full()
        .h_full()
        .fill(t.bg)
        .padding(14.0)
        .gap(10.0);

    root = root.child(header(s, &t));

    if !s.approvals.is_empty() {
        root = root.child(approvals_banner(s, &t));
    }

    if let Some((msg, is_err)) = &s.banner {
        root = root.child(
            row()
                .key("toast-banner")
                .w_full()
                .px(12.0)
                .py(8.0)
                .radius(8.0)
                .fill(if *is_err {
                    t.danger.alpha(0.14)
                } else {
                    t.copper_soft
                })
                .border(1.0, if *is_err { t.danger } else { t.copper })
                .justify_between()
                .items_center()
                .child(
                    text(msg.clone())
                        .font(BODY_MED)
                        .color(if *is_err { t.danger } else { t.ink })
                        .wrap(),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|u: &mut Ui| u.banner = None)
                        .build(&t.kit),
                ),
        );
    }

    let body = if s.quick_mode {
        quick_view(s, &t)
    } else {
        match s.tab {
            Tab::Drop => drop_view(s, &t),
            Tab::Sync => drive_view(s, &t, false),
            Tab::Crate => drive_view(s, &t, true),
            Tab::Vault => vault_view(s, &t),
        }
    };

    root.child(body.grow(1.0))
}

fn header(s: &Ui, t: &Theme) -> El {
    let mut bar = row()
        .key("header")
        .w_full()
        .justify_between()
        .items_center()
        .gap(10.0);

    // Brand + Status
    let brand = row()
        .items_center()
        .gap(8.0)
        .child(
            el().w(24.0)
                .h(24.0)
                .radius(7.0)
                .fill(t.copper_soft)
                .border(1.25, t.copper)
                .center()
                .child(text("C").font(TITLE_MD).color(t.copper)),
        )
        .child(text("Chute").font(TITLE_LG).color(t.ink))
        .child(
            el().px(7.0)
                .py(2.0)
                .radius(999.0)
                .fill(if s.vault.is_some() {
                    t.ok_soft
                } else {
                    t.surface2
                })
                .child(
                    text(if s.vault.is_some() {
                        "Vault Unlocked · Browser Linked"
                    } else {
                        "Vault Locked"
                    })
                    .font(BADGE)
                    .color(if s.vault.is_some() { t.ok } else { t.soft }),
                ),
        );
    bar = bar.child(brand);

    // Tab pills
    if !s.quick_mode {
        let mut tabs = row().gap(4.0).items_center();
        for (tab, label) in [
            (Tab::Drop, "Drop"),
            (Tab::Sync, "Sync"),
            (Tab::Crate, "Crate"),
            (Tab::Vault, "Vault"),
        ] {
            let active = s.tab == tab;
            let btn = Button::new(label)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Ghost
                })
                .on_press(move |u: &mut Ui| u.switch_tab(tab))
                .build(&t.kit)
                .key(format!("tab-{label}"));
            tabs = tabs.child(btn);
        }
        bar = bar.child(tabs);
    }

    // Actions
    let mut actions = row().gap(6.0).items_center();
    actions = actions.child(
        Button::new(if s.quick_mode { "Full App" } else { "Quick" })
            .variant(ButtonVariant::Outline)
            .on_press(|u: &mut Ui| {
                u.quick_mode = !u.quick_mode;
            })
            .build(&t.kit)
            .key("toggle-quick"),
    );
    actions = actions.child(
        Button::new("Sync Now")
            .variant(ButtonVariant::Outline)
            .on_press(|u: &mut Ui| u.refresh_active())
            .build(&t.kit)
            .key("refresh-btn"),
    );
    if s.vault.is_some() {
        actions = actions.child(
            Button::new("Lock")
                .variant(ButtonVariant::Ghost)
                .on_press(|u: &mut Ui| u.lock_vault())
                .build(&t.kit)
                .key("lock-btn"),
        );
    }
    bar.child(actions)
}

fn approvals_banner(s: &Ui, t: &Theme) -> El {
    let mut stack = col().key("approvals").w_full().gap(6.0);
    for apr in &s.approvals {
        let apr_yes = apr.clone();
        let apr_no = apr.clone();
        let unlocked = s.vault.is_some();
        let card = row()
            .w_full()
            .px(12.0)
            .py(10.0)
            .radius(10.0)
            .fill(t.warn_soft)
            .border(1.25, t.warn)
            .justify_between()
            .items_center()
            .gap(10.0)
            .child(
                col()
                    .gap(2.0)
                    .grow(1.0)
                    .child(
                        text(format!("Agent Request: {}", apr.item_label))
                            .font(TITLE_MD)
                            .color(t.ink),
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
    let composer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            TextInput::new(&s.drop_input)
                .placeholder("Drop text, link, or command to all your devices…")
                .width(None)
                .on_edit(|u: &mut Ui| &mut u.drop_input)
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
        )
        .child(
            Button::new("Upload File")
                .variant(ButtonVariant::Outline)
                .on_press(|u: &mut Ui| u.pick_and_upload_drop())
                .build(&t.kit)
                .key("drop-upload"),
        );

    let search_row = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            TextInput::new(&s.drop_search)
                .placeholder("Search Drop history…")
                .width(None)
                .on_edit(|u: &mut Ui| &mut u.drop_search)
                .build(&t.kit)
                .key("drop-search")
                .grow(1.0),
        )
        .child(
            Button::new("Search")
                .variant(ButtonVariant::Ghost)
                .on_press(|u: &mut Ui| u.refresh_drop())
                .build(&t.kit),
        );

    let mut list = col().w_full().gap(8.0).grow(1.0).scroll(ScrollSpec {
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
            "Nothing in Drop yet. Type above or upload a file.",
            t,
        ));
    } else {
        for item in shown {
            let id = item.id;
            let text_val = item.text.clone().unwrap_or_else(|| item.preview.clone());
            let is_url = item.kind == "url";
            let mut acts = row().gap(5.0);
            let copy_val = text_val.clone();
            acts = acts.child(
                Button::new("Copy")
                    .variant(ButtonVariant::Outline)
                    .on_press(move |u: &mut Ui| u.copy_secret(&copy_val, "Drop item", 0))
                    .build(&t.kit),
            );
            if is_url {
                let open_val = text_val.clone();
                acts = acts.child(
                    Button::new("Open")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |_: &mut Ui| backend::open_external(&open_val))
                        .build(&t.kit),
                );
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

            let card = col()
                .w_full()
                .px(12.0)
                .py(10.0)
                .radius(10.0)
                .fill(t.surface)
                .border(1.0, t.border)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .child(
                            row()
                                .gap(8.0)
                                .items_center()
                                .child(badge(&item.kind.to_uppercase(), t))
                                .child(
                                    text(format!(
                                        "{} · {}",
                                        item.source_device,
                                        backend::format_size(item.size)
                                    ))
                                    .font(CAPTION)
                                    .color(t.soft),
                                ),
                        )
                        .child(acts),
                )
                .child(
                    text(item.preview.chars().take(260).collect::<String>())
                        .font(BODY)
                        .color(t.ink)
                        .wrap(),
                );
            list = list.child(card);
        }
    }

    col()
        .w_full()
        .gap(10.0)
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

    let mut banner_actions = row().gap(6.0);
    if !is_crate {
        banner_actions = banner_actions
            .child(
                Button::new("Change Root")
                    .variant(ButtonVariant::Outline)
                    .on_press(|u: &mut Ui| u.pick_chute_root())
                    .build(&t.kit)
                    .key("choose-chute-root"),
            )
            .child(
                Button::new("+ Add Folder")
                    .variant(ButtonVariant::Outline)
                    .on_press(|u: &mut Ui| u.pick_add_sync_folder())
                    .build(&t.kit)
                    .key("add-sync-folder"),
            );
    }
    banner_actions = banner_actions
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
            Button::new("Open Folder")
                .variant(ButtonVariant::Outline)
                .on_press(move |_: &mut Ui| backend::open_external(&open_target))
                .build(&t.kit),
        )
        .child(
            Button::new("Upload File")
                .variant(ButtonVariant::Contrast)
                .on_press(|u: &mut Ui| u.pick_and_upload_drive())
                .build(&t.kit),
        );

    let top_banner = row()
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
            col()
                .gap(2.0)
                .child(
                    text(if is_crate {
                        "Cloud Crate (On-Demand)"
                    } else {
                        "Local Sync Folder"
                    })
                    .font(TITLE_MD)
                    .color(t.ink),
                )
                .child(
                    text(if is_crate {
                        format!("Stored encrypted on Water · downloads to {crate_dir_str}")
                    } else {
                        format!("{sync_dir_str} · {local_count} entries · root {chute_dir_str}")
                    })
                    .font(CAPTION)
                    .color(t.soft),
                ),
        )
        .child(banner_actions);

    let mut space_chips = row().w_full().gap(6.0).items_center();
    for (id, lbl) in [("sync", "My Sync"), ("vault", "My Crate")] {
        let id_s = id.to_owned();
        let active = space_key == id;
        space_chips = space_chips.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Ghost
                })
                .on_press(move |u: &mut Ui| u.select_drive_space(id_s.clone()))
                .build(&t.kit),
        );
    }
    for sp in &s.shared_spaces {
        let id_s = sp.id.clone();
        let active = space_key == sp.id;
        space_chips = space_chips.child(
            Button::new(format!("Shared: {}", sp.name))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Ghost
                })
                .on_press(move |u: &mut Ui| u.select_drive_space(id_s.clone()))
                .build(&t.kit),
        );
    }

    let mut nav = row().w_full().gap(8.0).items_center();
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
            text(if s.drive_prefix.is_empty() {
                "/".to_owned()
            } else {
                format!("/{}", s.drive_prefix)
            })
            .font(BODY_MED)
            .color(t.mid),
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
            "Folder is empty. Click Upload File to add files.",
            t,
        ));
    } else {
        for node in shown {
            let is_dir = node.kind == "dir";
            let leaf = node
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&node.path)
                .to_owned();
            let path_full = node.path.clone();
            let sp_cur = space_key.clone();
            let pfx_cur = s.drive_prefix.clone();

            let mut acts = row().gap(5.0);
            if is_dir {
                let open_p = path_full.clone();
                acts = acts.child(
                    Button::new("Open")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |u: &mut Ui| u.drive_open_folder(open_p.clone()))
                        .build(&t.kit),
                );
            } else {
                let hist_sp = sp_cur.clone();
                let hist_p = path_full.clone();
                acts = acts.child(
                    Button::new("History")
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| u.open_history(hist_sp.clone(), hist_p.clone()))
                        .build(&t.kit),
                );
                let dl_sp = sp_cur.clone();
                let dl_p = path_full.clone();
                acts = acts.child(
                    Button::new("Download")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |u: &mut Ui| {
                            u.backend.download_drive_file(dl_sp.clone(), dl_p.clone())
                        })
                        .build(&t.kit),
                );
            }
            let sh_sp = sp_cur.clone();
            let sh_p = path_full.clone();
            acts = acts.child(
                Button::new("Share")
                    .variant(ButtonVariant::Ghost)
                    .on_press(move |u: &mut Ui| {
                        u.backend.share_drive_file(sh_sp.clone(), sh_p.clone())
                    })
                    .build(&t.kit),
            );
            if sp_cur == "sync" || sp_cur == "vault" {
                let to_sp = if sp_cur == "sync" { "vault" } else { "sync" }.to_owned();
                let mv_lbl = if to_sp == "sync" {
                    "→ Sync"
                } else {
                    "→ Crate"
                };
                let mv_from = sp_cur.clone();
                let mv_p = path_full.clone();
                let mv_pfx = pfx_cur.clone();
                acts = acts.child(
                    Button::new(mv_lbl)
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |u: &mut Ui| {
                            u.backend.move_drive_file(
                                mv_from.clone(),
                                mv_p.clone(),
                                to_sp.clone(),
                                mv_pfx.clone(),
                            )
                        })
                        .build(&t.kit),
                );
            }
            let del_sp = sp_cur.clone();
            let del_p = path_full.clone();
            let del_pfx = pfx_cur.clone();
            acts = acts.child(
                Button::new("Trash")
                    .variant(ButtonVariant::Ghost)
                    .on_press(move |u: &mut Ui| {
                        u.backend
                            .delete_drive_file(del_sp.clone(), del_p.clone(), del_pfx.clone())
                    })
                    .build(&t.kit),
            );

            let row_card = row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .radius(9.0)
                .fill(t.surface)
                .border(1.0, t.border)
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(
                    row()
                        .gap(10.0)
                        .items_center()
                        .grow(1.0)
                        .child(badge(if is_dir { "DIR" } else { "FILE" }, t))
                        .child(
                            col()
                                .gap(1.0)
                                .child(
                                    text(if is_dir { format!("{leaf}/") } else { leaf })
                                        .font(BODY_MED)
                                        .color(t.ink),
                                )
                                .child(
                                    text(format!(
                                        "{} · {}",
                                        if is_dir {
                                            "folder".to_owned()
                                        } else {
                                            backend::format_size(node.size)
                                        },
                                        node.updated_by
                                    ))
                                    .font(CAPTION)
                                    .color(t.soft),
                                ),
                        ),
                )
                .child(acts);
            list = list.child(row_card);
        }
    }

    let mut view_col = col().w_full().gap(10.0).child(top_banner);
    if !is_crate && !s.sync_folders.is_empty() {
        let mut extra_card = col()
            .w_full()
            .px(12.0)
            .py(8.0)
            .radius(9.0)
            .fill(t.surface)
            .border(1.0, t.border)
            .gap(6.0)
            .child(
                text(format!("Extra Synced Folders ({})", s.sync_folders.len()))
                    .font(CAPTION)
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
                            .gap(6.0)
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
        let mut hcard = col()
            .w_full()
            .px(12.0)
            .py(10.0)
            .radius(10.0)
            .fill(t.surface)
            .border(1.0, t.copper)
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
                let d_sp = h_space.clone();
                let d_p = h_path.clone();
                let d_rev = ver.rev;
                let r_sp = h_space.clone();
                let r_p = h_path.clone();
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
        view_col = view_col.child(hcard);
    }

    if s.rewind_open {
        let mut rcard = col()
            .w_full()
            .px(12.0)
            .py(10.0)
            .radius(10.0)
            .fill(t.surface)
            .border(1.0, t.copper)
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
            let apply_sp = space_key.clone();
            let apply_pfx = s.drive_prefix.clone();
            let apply_rev = prev.target_rev;
            let mut pbox = col()
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(8.0)
                .fill(t.bg)
                .border(1.0, t.copper)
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
            rcard = rcard.child(text("Named Snapshots").font(CAPTION).color(t.soft));
            for snap in s.snapshots.iter().take(6) {
                let p_sp = space_key.clone();
                let p_pfx = s.drive_prefix.clone();
                let p_rev = snap.rev;
                let d_sp = space_key.clone();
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
                                            u.backend.delete_snapshot(
                                                d_sp.clone(),
                                                d_pfx.clone(),
                                                d_id,
                                            )
                                        })
                                        .build(&t.kit),
                                ),
                        ),
                );
            }
        }
        if !s.timeline.is_empty() {
            rcard = rcard.child(text("Recent Timeline").font(CAPTION).color(t.soft));
            for pt in s.timeline.iter().take(6) {
                let p_sp = space_key.clone();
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
        view_col = view_col.child(rcard);
    }

    view_col.child(space_chips).child(nav).child(list)
}

fn vault_view(s: &Ui, t: &Theme) -> El {
    let Some(vault) = &s.vault else {
        return vault_locked_card(s, t);
    };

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

    let mut list = col().w_full().gap(8.0).grow(1.0).scroll(ScrollSpec {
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
        .gap(9.0)
        .child(search)
        .child(kinds)
        .child(list)
}

fn vault_locked_card(s: &Ui, t: &Theme) -> El {
    let mut card = col()
        .key("vault-lock-card")
        .w_full()
        .max_w(420.0)
        .padding(22.0)
        .radius(14.0)
        .fill(t.surface)
        .border(1.25, t.border)
        .gap(12.0)
        .child(text("Unlock Zero-Knowledge Vault").font(TITLE_LG).color(t.ink))
        .child(
            text("Decrypted strictly in local RAM (PBKDF2-SHA256 600k + AES-256-GCM + ECDH P-256). Unlocking here also links the Brave extension automatically.")
                .font(CAPTION)
                .color(t.soft)
                .wrap(),
        )
        .child(
            TextInput::new(&s.vault_master_input)
                .placeholder("Master password")
                .secure()
                .width(None)
                .on_edit(|u: &mut Ui| &mut u.vault_master_input)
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
            if !user.is_empty() {
                let u_copy = user.clone();
                acts = acts.child(
                    Button::new("User")
                        .variant(ButtonVariant::Outline)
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
            if let Some((raw_code, fmt_code, rem)) = item.live_totp() {
                acts = acts.child(
                    Button::new(format!("2FA {fmt_code} ({rem}s)"))
                        .variant(ButtonVariant::Outline)
                        .on_press(move |ui: &mut Ui| ui.copy_secret(&raw_code, "2FA code", 30))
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
                        .variant(ButtonVariant::Outline)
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
        .px(12.0)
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
        .placeholder("Quick Access: search Vault logins, 2FA, cards & Drop…")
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
        let copy_val = item.text.clone().unwrap_or_else(|| item.preview.clone());
        list = list.child(
            row()
                .w_full()
                .px(12.0)
                .py(8.0)
                .radius(9.0)
                .fill(t.surface)
                .border(1.0, t.border)
                .justify_between()
                .items_center()
                .child(
                    row().gap(8.0).items_center().child(badge("DROP", t)).child(
                        text(item.preview.chars().take(70).collect::<String>())
                            .font(BODY)
                            .color(t.ink),
                    ),
                )
                .child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |u: &mut Ui| u.copy_secret(&copy_val, "Drop item", 0))
                        .build(&t.kit),
                ),
        );
    }

    col().w_full().gap(10.0).child(search).child(list)
}

fn badge(label: &str, t: &Theme) -> El {
    el().px(6.0)
        .py(2.0)
        .radius(6.0)
        .fill(t.surface2)
        .border(1.0, t.border)
        .child(text(label.to_owned()).font(BADGE).color(t.mid))
}

fn empty_box(msg: &str, t: &Theme) -> El {
    el().w_full()
        .padding(28.0)
        .radius(10.0)
        .fill(t.surface)
        .border(1.0, t.border)
        .center()
        .child(text(msg.to_owned()).font(BODY).color(t.soft))
}
