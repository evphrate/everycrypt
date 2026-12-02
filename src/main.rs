#![windows_subsystem = "windows"]

mod crypto;

slint::include_modules!();

use chrono::{TimeZone, Utc};
use material_icons::{icon_to_char, Icon};
use slint::{Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, VecModel};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{channel, Receiver};
use zeroize::Zeroizing;

const MAX_PREVIEW_DIM: u32 = 8192;
const MAX_PREVIEW_ALLOC: u64 = 256 * 1024 * 1024;
const MAX_THUMB_BYTES: u64 = 32 * 1024 * 1024;
const THUMB_PX: u32 = 192;
const THUMB_CACHE_CAP: usize = 256;
const UNDO_CAP: usize = 32;

const CONTAINER_EMOJI: &[&str] = &[
    "\u{1F436}","\u{1F431}","\u{1F42D}","\u{1F439}","\u{1F430}","\u{1F98A}","\u{1F43B}","\u{1F43C}","\u{1F428}","\u{1F42F}",
    "\u{1F981}","\u{1F42E}","\u{1F437}","\u{1F438}","\u{1F435}","\u{1F414}","\u{1F427}","\u{1F426}","\u{1F986}","\u{1F985}",
    "\u{1F989}","\u{1F43A}","\u{1F417}","\u{1F434}","\u{1F984}","\u{1F41D}","\u{1F98B}","\u{1F422}","\u{1F40D}","\u{1F419}",
    "\u{1F335}","\u{1F332}","\u{1F333}","\u{1F334}","\u{1F331}","\u{1F340}","\u{1F343}","\u{1F342}","\u{1F341}","\u{1F344}",
    "\u{1F337}","\u{1F339}","\u{1F33A}","\u{1F338}","\u{1F33C}","\u{1F33B}","\u{1F31E}","\u{1F308}","\u{2B50}","\u{1F525}",
    "\u{1F34E}","\u{1F34A}","\u{1F34B}","\u{1F34C}","\u{1F349}","\u{1F347}","\u{1F353}","\u{1F352}","\u{1F351}","\u{1F96D}",
    "\u{1F34D}","\u{1F95D}","\u{1F345}","\u{1F951}","\u{1F33D}","\u{1F955}","\u{1F354}","\u{1F355}","\u{1F363}","\u{1F369}",
    "\u{1F4F1}","\u{1F4BB}","\u{1F4F7}","\u{1F50D}","\u{1F4A1}","\u{1F526}","\u{1F511}","\u{1F4CE}","\u{270F}\u{FE0F}","\u{1F4DA}",
    "\u{1F392}","\u{1F48E}","\u{1F381}","\u{1F388}","\u{1F380}","\u{1F514}","\u{1F4EF}","\u{1F3F7}\u{FE0F}","\u{1F4E6}","\u{1F9F2}",
    "\u{23F0}","\u{1F570}\u{FE0F}","\u{1F4E1}","\u{1F52D}","\u{1F52C}","\u{26BD}","\u{1F3C0}","\u{1F3BE}","\u{1F3B1}","\u{1F3AF}",
    "\u{1F3AE}","\u{1F3B2}","\u{1F3B5}","\u{1F3B8}","\u{1F3BA}","\u{1F3A8}","\u{1F3AC}","\u{1F3C6}","\u{1F3AA}","\u{1F9E9}",
    "\u{1F697}","\u{2708}\u{FE0F}","\u{1F680}","\u{26F5}","\u{1F6B2}","\u{1F3E0}","\u{1F3F0}","\u{1F5FC}","\u{1F3D4}\u{FE0F}","\u{1F30D}",
];

fn emoji_for_container(name: &str) -> &'static str {
    let idx = (crypto::stable_name_hash(name) as usize) % CONTAINER_EMOJI.len();
    CONTAINER_EMOJI[idx]
}

fn containers_root() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("containers")
}

fn is_image_name(name: &str) -> bool {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp")
}

fn icon_kind_index(name: &str) -> i32 {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "svg" | "ico" | "tiff" | "avif" => 0,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "flv" | "wmv" | "m4v" | "mpg" => 1,
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" | "wma" => 2,
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" => 3,
        "pdf" => 4,
        "rs" | "py" | "js" | "ts" | "c" | "cpp" | "h" | "java" | "go" | "rb" | "php" | "html" | "css" | "json" | "xml" | "yaml" | "toml" | "sh" => 5,
        "txt" | "md" | "log" | "ini" | "cfg" | "conf" => 6,
        "exe" | "dll" | "so" | "bin" | "msi" | "app" | "deb" | "rpm" => 7,
        "xls" | "xlsx" | "csv" | "ods" => 8,
        _ => 9,
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_time(secs: u64) -> String {
    if secs == 0 { return String::new(); }
    match Utc.timestamp_opt(secs as i64, 0) {
        chrono::LocalResult::Single(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        _ => String::new(),
    }
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 { return format!("{bytes} B"); }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 { v /= 1024.0; i += 1; }
    if v >= 100.0 { format!("{:.0} {}", v, UNITS[i]) }
    else if v >= 10.0 { format!("{:.1} {}", v, UNITS[i]) }
    else { format!("{:.2} {}", v, UNITS[i]) }
}

fn decode_image(bytes: &[u8]) -> Option<image::DynamicImage> {
    let cursor = std::io::Cursor::new(bytes);
    let mut reader = image::ImageReader::new(cursor).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PREVIEW_DIM);
    limits.max_image_height = Some(MAX_PREVIEW_DIM);
    limits.max_alloc = Some(MAX_PREVIEW_ALLOC);
    reader.limits(limits);
    reader.decode().ok()
}

fn image_to_buffer(img: &image::DynamicImage) -> SharedPixelBuffer<Rgba8Pixel> {
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(rgba.as_raw(), w, h)
}

fn buffer_to_image(buf: SharedPixelBuffer<Rgba8Pixel>) -> Image {
    Image::from_rgba8(buf)
}

struct ThumbCache {
    map: HashMap<String, Image>,
    order: VecDeque<String>,
    cap: usize,
}

impl ThumbCache {
    fn new(cap: usize) -> Self { Self { map: HashMap::new(), order: VecDeque::new(), cap } }
    fn get(&mut self, key: &str) -> Option<Image> {
        let img = self.map.get(key).cloned()?;
        if let Some(pos) = self.order.iter().position(|k| k == key) { self.order.remove(pos); }
        self.order.push_back(key.to_string());
        Some(img)
    }
    fn insert(&mut self, key: String, img: Image) {
        if self.map.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) { self.order.remove(pos); }
        }
        self.map.insert(key.clone(), img);
        self.order.push_back(key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() { self.map.remove(&old); }
        }
    }
    fn clear(&mut self) { self.map.clear(); self.order.clear(); }
}

#[derive(Clone)]
struct Ctx {
    dir: PathBuf,
    password: Rc<Zeroizing<String>>,
    pepper_mode: u8,
    pepper_hint: String,
    folder: String,
}

#[derive(Clone, Debug, PartialEq)]
enum MenuKind { None, File(String), Folder(String), Container(usize) }

#[derive(Clone, Debug)]
enum PendingDelete { File(String), Folder(String), Container(usize) }

#[derive(Clone, Debug)]
enum ClipMode { Copy, Cut }

#[derive(Clone, Debug)]
struct Clipboard {
    names: Vec<String>,
    folder: String,
    mode: ClipMode,
}

#[derive(Clone, Debug)]
enum UndoOp {
    Move { name: String, from: String, to: String },
    Copy { name: String, folder: String },
}

struct ThumbBatch {
    generation: u64,
    folder: String,
    items: Vec<(String, Option<SharedPixelBuffer<Rgba8Pixel>>)>,
}

struct State {
    containers: Vec<(PathBuf, String)>,
    unlock_target: Option<PathBuf>,
    unlocked: Option<crypto::ContainerMeta>,
    ctx: Option<Ctx>,
    view_mode: i32,
    sort_mode: i32,
    preview_source: Option<String>,
    unlock_locked_until: Option<u64>,
    thumbs: ThumbCache,
    folder_modal_input: String,
    rename_modal_input: String,
    rename_original: Option<String>,
    rename_is_folder: bool,
    delete_original: bool,
    menu_kind: MenuKind,
    pending_delete: Option<PendingDelete>,
    thumb_rx: Option<Receiver<ThumbBatch>>,
    thumb_generation: u64,
    clipboard: Option<Clipboard>,
    undo: Vec<UndoOp>,
    selection: Vec<String>,
    picker_target: Option<String>,
}

impl State {
    fn ctx(&self) -> Option<Ctx> { self.ctx.clone() }
    fn lock(&mut self) {
        self.unlocked = None; self.ctx = None; self.preview_source = None;
        self.thumbs.clear(); self.rename_original = None; self.rename_is_folder = false;
        self.menu_kind = MenuKind::None; self.pending_delete = None;
        self.thumb_rx = None; self.thumb_generation = self.thumb_generation.wrapping_add(1);
        self.clipboard = None; self.undo.clear(); self.selection.clear();
        self.picker_target = None;
    }
    fn push_undo(&mut self, op: UndoOp) {
        self.undo.push(op);
        if self.undo.len() > UNDO_CAP { self.undo.remove(0); }
    }
}

fn show_menu(ui: &AppWindow, kind: &MenuKind, x: f32, y: f32, info1: String, info2: String) {
    ui.set_ctx_menu_is_file(matches!(kind, MenuKind::File(_)));
    ui.set_ctx_menu_is_folder(matches!(kind, MenuKind::Folder(_)));
    ui.set_ctx_menu_is_container(matches!(kind, MenuKind::Container(_)));
    ui.set_ctx_menu_info1(info1.into());
    ui.set_ctx_menu_info2(info2.into());
    let sf = ui.window().scale_factor();
    let w = ui.window().size().width as f32 / sf;
    let h = ui.window().size().height as f32 / sf;
    ui.set_ctx_menu_x(x.max(0.0).min((w - 210.0).max(0.0)));
    ui.set_ctx_menu_y(y.max(0.0).min((h - 280.0).max(0.0)));
}

fn hide_menu(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    state.borrow_mut().menu_kind = MenuKind::None;
    ui.set_ctx_menu_is_file(false);
    ui.set_ctx_menu_is_folder(false);
    ui.set_ctx_menu_is_container(false);
}

fn reload_meta(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let Some(ctx) = state.borrow().ctx() else { return };
    match crypto::load_container_meta(&ctx.dir, &ctx.password, ctx.pepper_mode, &ctx.pepper_hint) {
        Ok(meta) => { state.borrow_mut().unlocked = Some(meta); ui.set_status("".into()); }
        Err(e) => ui.set_status(format!("Reload failed: {e}").into()),
    }
}

fn install_ctx(ui: &AppWindow, state: &Rc<RefCell<State>>, dir: PathBuf,
    password: Rc<Zeroizing<String>>, mode: u8, hint: String, meta: crypto::ContainerMeta) {
    {
        let mut s = state.borrow_mut();
        s.unlocked = Some(meta);
        s.ctx = Some(Ctx { dir, password, pepper_mode: mode, pepper_hint: hint, folder: String::new() });
        s.thumbs.clear(); s.unlock_locked_until = None; s.menu_kind = MenuKind::None;
        s.clipboard = None; s.undo.clear(); s.selection.clear();
    }
    ui.set_unlock_password("".into()); ui.set_unlock_error("".into());
    ui.set_unlock_locked(false); ui.set_status("".into()); ui.set_screen(3);
    load_container_view(ui, state);
}

fn try_duress_unlock(ui: &AppWindow, state: &Rc<RefCell<State>>, real_dir: &std::path::Path, pw: &Zeroizing<String>) -> bool {
    let cfg = match crypto::read_duress_config(real_dir, pw) { Ok(Some(c)) if c.enabled => c, _ => return false };
    let Ok(fake_dir) = crypto::validate_duress_target(real_dir, &cfg.fake_path) else { return false };
    let pcfg = crypto::read_pepper_cfg_untrusted(&fake_dir).unwrap_or_default();
    let Ok(meta) = crypto::load_container_meta(&fake_dir, pw, pcfg.mode, &pcfg.hint) else { return false };
    let Ok(kdf) = crypto::read_meta_kdf_params(&fake_dir) else { return false };
    let Ok(v) = crypto::read_pepper_cfg(&fake_dir, pw, &kdf) else { return false };
    if v.mode != pcfg.mode || v.hint != pcfg.hint { return false; }
    let _ = crypto::reset_failed_attempts(real_dir);
    install_ctx(ui, state, fake_dir, Rc::new(pw.clone()), v.mode, v.hint, meta);
    true
}

fn breadcrumb_segments(folder: &str) -> Vec<(String, i32)> {
    let mut segs = vec![("".to_string(), 0i32)];
    if !folder.is_empty() {
        for (i, p) in folder.split('/').enumerate() { segs.push((p.to_string(), (i + 1) as i32)); }
    }
    segs
}

fn spawn_thumb_worker(ui: &AppWindow, state: &Rc<RefCell<State>>, ctx: &Ctx, names: Vec<String>) {
    let (tx, rx) = channel::<ThumbBatch>();
    let gen = { let mut s = state.borrow_mut(); s.thumb_generation = s.thumb_generation.wrapping_add(1); s.thumb_rx = Some(rx); s.thumb_generation };
    ui.set_thumbs_loading(true);
    let dir = ctx.dir.clone(); let folder = ctx.folder.clone();
    let password = Zeroizing::new(ctx.password.as_str().to_string());
    let mode = ctx.pepper_mode; let hint = ctx.pepper_hint.clone();
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut items: Vec<(String, Option<SharedPixelBuffer<Rgba8Pixel>>)> = Vec::new();
        match crypto::read_files_batch(&dir, &password, mode, &hint, &folder, &names, MAX_THUMB_BYTES) {
            Ok(rows) => { for (name, bytes) in rows { let buf = bytes.and_then(|b| decode_image(&b).map(|img| image_to_buffer(&img.thumbnail(THUMB_PX, THUMB_PX)))); items.push((name, buf)); } }
            Err(_) => { for n in names { items.push((n, None)); } }
        }
        let _ = tx.send(ThumbBatch { generation: gen, folder, items });
        let _ = weak.upgrade_in_event_loop(|ui| { ui.invoke_thumbs_ready(); });
    });
}

fn drain_thumbs(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let rx = state.borrow_mut().thumb_rx.take();
    let Some(rx) = rx else { return };
    let (gen, cur) = { let s = state.borrow(); (s.thumb_generation, s.ctx.as_ref().map(|c| c.folder.clone()).unwrap_or_default()) };
    let mut applied = false;
    while let Ok(batch) = rx.try_recv() {
        if batch.generation != gen || batch.folder != cur { continue; }
        let mut s = state.borrow_mut();
        for (name, buf) in batch.items {
            let key = format!("{}/{}", batch.folder, name);
            s.thumbs.insert(key, buf.map(buffer_to_image).unwrap_or_default());
        }
        applied = true;
    }
    ui.set_thumbs_loading(false);
    if applied { refresh_thumb_model(ui, state); }
}

fn refresh_thumb_model(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let folder = { let s = state.borrow(); let Some(c) = s.ctx() else { return }; c.folder.clone() };
    let order = ui.get_file_list();
    let mut imgs: Vec<Image> = Vec::new();
    let mut s = state.borrow_mut();
    for i in 0..order.row_count() {
        let Some(n) = order.row_data(i) else { continue };
        imgs.push(s.thumbs.get(&format!("{}/{}", folder, n)).unwrap_or_default());
    }
    ui.set_thumbnails(ModelRc::new(VecModel::from(imgs)));
}

fn ask_delete(ui: &AppWindow, state: &Rc<RefCell<State>>, target: PendingDelete) {
    let title: String;
    let message: String;
    match &target {
        PendingDelete::File(n) => { title = "Delete file?".to_string(); message = format!("\"{n}\" will be permanently removed."); }
        PendingDelete::Folder(n) => {
            title = "Delete folder?".to_string();
            let mut msg = format!("\"{n}\" and everything inside will be permanently removed.");
            if let Some(c) = state.borrow().ctx() {
                let full = if c.folder.is_empty() { n.clone() } else { format!("{}/{}", c.folder, n) };
                if let Ok((fo, fi, by)) = crypto::folder_subtree_stats(&c.dir, &full, &c.password, c.pepper_mode, &c.pepper_hint) {
                    msg = format!("\"{n}\"\n{fo} folder(s), {fi} file(s), {} total.", format_size(by));
                }
            }
            message = msg;
        }
        PendingDelete::Container(idx) => {
            title = "Delete container?".to_string();
            let nm = state.borrow().containers.get(*idx).map(|(_, n)| n.clone()).unwrap_or_default();
            message = format!("\"{nm}\" and ALL contents will be destroyed.");
        }
    }
    state.borrow_mut().pending_delete = Some(target);
    ui.set_confirm_title(title.into()); ui.set_confirm_message(message.into()); ui.set_confirm_open(true);
}

fn perform_delete(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let target = state.borrow_mut().pending_delete.take();
    ui.set_confirm_open(false);
    let Some(target) = target else { return };
    match target {
        PendingDelete::File(name) => {
            let Some(c) = state.borrow().ctx() else { return };
            match crypto::delete_file_from_container(&c.dir, &name, &c.folder, &c.password, c.pepper_mode, &c.pepper_hint) {
                Ok(()) => { state.borrow_mut().thumbs.clear(); reload_meta(ui, state); load_container_view(ui, state); }
                Err(e) => ui.set_status(format!("Delete failed: {e}").into()),
            }
        }
        PendingDelete::Folder(name) => {
            let Some(c) = state.borrow().ctx() else { return };
            let full = if c.folder.is_empty() { name.clone() } else { format!("{}/{}", c.folder, name) };
            match crypto::delete_folder_in_container(&c.dir, &full, &c.password, c.pepper_mode, &c.pepper_hint) {
                Ok(()) => { state.borrow_mut().thumbs.clear(); reload_meta(ui, state); load_container_view(ui, state); }
                Err(e) => ui.set_status(format!("Delete failed: {e}").into()),
            }
        }
        PendingDelete::Container(idx) => {
            let dir = { let s = state.borrow(); let Some((p, _)) = s.containers.get(idx) else { return }; p.clone() };
            let root = containers_root();
            match crypto::assert_direct_child(&root, &dir) {
                Ok(checked) => match crypto::destroy_container_tree(&checked) {
                    Ok(()) => { ui.set_status("Container destroyed.".into()); refresh_containers_ui(ui, state); }
                    Err(e) => ui.set_status(format!("Delete failed: {e}").into()),
                },
                Err(e) => ui.set_status(format!("Refusing to delete: {e}").into()),
            }
        }
    }
}

fn dismiss_pending(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    if state.borrow_mut().pending_delete.take().is_some() { ui.set_confirm_open(false); }
}

fn sync_selection(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let (sel, names) = {
        let s = state.borrow();
        let order = ui.get_file_list();
        let mut names: Vec<String> = Vec::new();
        for i in 0..order.row_count() {
            if let Some(n) = order.row_data(i) { names.push(n.to_string()); }
        }
        (s.selection.clone(), names)
    };
    let flags: Vec<bool> = names.iter().map(|n| sel.contains(n)).collect();
    ui.set_selected_flags(ModelRc::new(VecModel::from(flags)));
}
fn do_move(ui: &AppWindow, state: &Rc<RefCell<State>>, name: &str, to: &str) {
    let Some(c) = state.borrow().ctx() else { return };
    if c.folder == to { return; }
    match crypto::move_file_in_container(&c.dir, name, &c.folder, to, &c.password, c.pepper_mode, &c.pepper_hint) {
        Ok(()) => {
            state.borrow_mut().push_undo(UndoOp::Move { name: name.to_string(), from: c.folder.clone(), to: to.to_string() });
            state.borrow_mut().thumbs.clear();
            reload_meta(ui, state);
            load_container_view(ui, state);
            ui.set_status(format!("Moved to {}", if to.is_empty() { "root" } else { to }).into());
        }
        Err(e) => ui.set_status(format!("Move failed: {e}").into()),
    }
}

fn do_paste(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let (clip, c) = { let s = state.borrow(); (s.clipboard.clone(), s.ctx()) };
    let (Some(clip), Some(c)) = (clip, c) else { return };
    let mut ok = 0usize;
    let mut last_err = String::new();
    for name in &clip.names {
        let r = match clip.mode {
            ClipMode::Copy => crypto::copy_file_in_container(&c.dir, name, &clip.folder, &c.folder, &c.password, c.pepper_mode, &c.pepper_hint),
            ClipMode::Cut => crypto::move_file_in_container(&c.dir, name, &clip.folder, &c.folder, &c.password, c.pepper_mode, &c.pepper_hint),
        };
        match r {
            Ok(()) => {
                ok += 1;
                let op = match clip.mode {
                    ClipMode::Copy => UndoOp::Copy { name: name.clone(), folder: c.folder.clone() },
                    ClipMode::Cut => UndoOp::Move { name: name.clone(), from: clip.folder.clone(), to: c.folder.clone() },
                };
                state.borrow_mut().push_undo(op);
            }
            Err(e) => last_err = format!("{e}"),
        }
    }
    if matches!(clip.mode, ClipMode::Cut) && ok > 0 { state.borrow_mut().clipboard = None; }
    state.borrow_mut().thumbs.clear();
    reload_meta(ui, state);
    load_container_view(ui, state);
    if ok > 0 { ui.set_status(format!("Pasted {ok} item(s)").into()); }
    else if !last_err.is_empty() { ui.set_status(format!("Paste failed: {last_err}").into()); }
}

fn do_undo(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let op = state.borrow_mut().undo.pop();
    let Some(op) = op else { ui.set_status("Nothing to undo".into()); return };
    let Some(c) = state.borrow().ctx() else { return };
    let r = match &op {
        UndoOp::Move { name, from, to } => crypto::move_file_in_container(&c.dir, name, to, from, &c.password, c.pepper_mode, &c.pepper_hint),
        UndoOp::Copy { name, folder } => crypto::delete_file_from_container(&c.dir, name, folder, &c.password, c.pepper_mode, &c.pepper_hint),
    };
    match r {
        Ok(()) => { state.borrow_mut().thumbs.clear(); reload_meta(ui, state); load_container_view(ui, state); ui.set_status("Undone".into()); }
        Err(e) => ui.set_status(format!("Undo failed: {e}").into()),
    }
}

fn open_picker(ui: &AppWindow, state: &Rc<RefCell<State>>, name: String) {
    let folders: Vec<String> = {
        let s = state.borrow();
        let Some(meta) = &s.unlocked else { return };
        meta.folders.clone()
    };
    let mut labels: Vec<slint::SharedString> = vec!["/ (root)".into()];
    let mut paths: Vec<slint::SharedString> = vec!["".into()];
    for f in folders {
        labels.push(slint::SharedString::from(format!("/{f}")));
        paths.push(slint::SharedString::from(f.as_str()));
    }
    state.borrow_mut().picker_target = Some(name);
    ui.set_picker_labels(ModelRc::new(VecModel::from(labels)));
    ui.set_picker_paths(ModelRc::new(VecModel::from(paths)));
    ui.set_picker_open(true);
}

fn main() -> Result<(), slint::PlatformError> {
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("PANIC: {info}\n{:?}", std::backtrace::Backtrace::capture());
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let log = dir.join("everycrypt_panic.log");
                if std::fs::write(&log, &msg).is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            let wide: Vec<u16> = OsStr::new(&msg).encode_wide().chain(std::iter::once(0)).collect();
            let title: Vec<u16> = OsStr::new("EveryCrypt crashed").encode_wide().chain(std::iter::once(0)).collect();
            unsafe {
                extern "system" { fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32; }
                MessageBoxW(0, wide.as_ptr(), title.as_ptr(), 0x10);
            }
        }
    }));

    let ui = AppWindow::new()?;
    let state = Rc::new(RefCell::new(State {
        containers: Vec::new(), unlock_target: None, unlocked: None, ctx: None,
        view_mode: 0, sort_mode: 0, preview_source: None, unlock_locked_until: None,
        thumbs: ThumbCache::new(THUMB_CACHE_CAP),
        folder_modal_input: String::new(), rename_modal_input: String::new(),
        rename_original: None, rename_is_folder: false, delete_original: false,
        menu_kind: MenuKind::None, pending_delete: None,
        thumb_rx: None, thumb_generation: 0,
        clipboard: None, undo: Vec::new(), selection: Vec::new(), picker_target: None,
    }));

     ui.set_ic_folder(slint::SharedString::from(icon_to_char(Icon::Folder).to_string()));
    ui.set_ic_file(slint::SharedString::from(icon_to_char(Icon::InsertDriveFile).to_string()));
    ui.set_ic_home(slint::SharedString::from(icon_to_char(Icon::Home).to_string()));
    ui.set_ic_back(slint::SharedString::from(icon_to_char(Icon::ArrowBack).to_string()));
    ui.set_ic_save(slint::SharedString::from(icon_to_char(Icon::Save).to_string()));
    ui.set_ic_up(slint::SharedString::from(icon_to_char(Icon::ArrowUpward).to_string()));
    ui.set_ic_more(slint::SharedString::from(icon_to_char(Icon::MoreVert).to_string()));
    ui.set_ic_copy(slint::SharedString::from(icon_to_char(Icon::ContentCopy).to_string()));
    ui.set_ic_cut(slint::SharedString::from(icon_to_char(Icon::ContentCut).to_string()));
    ui.set_ic_paste(slint::SharedString::from(icon_to_char(Icon::ContentPaste).to_string()));
    ui.set_ic_move(slint::SharedString::from(icon_to_char(Icon::DriveFileMove).to_string()));
    ui.set_ic_preview(slint::SharedString::from(icon_to_char(Icon::Visibility).to_string()));
    ui.set_ic_rename(slint::SharedString::from(icon_to_char(Icon::Edit).to_string()));
    ui.set_ic_delete(slint::SharedString::from(icon_to_char(Icon::Delete).to_string()));
    ui.set_ic_image(slint::SharedString::from(icon_to_char(Icon::Image).to_string()));
    ui.set_ic_video(slint::SharedString::from(icon_to_char(Icon::VideoFile).to_string()));
    ui.set_ic_audio(slint::SharedString::from(icon_to_char(Icon::AudioFile).to_string()));
    ui.set_ic_archive(slint::SharedString::from(icon_to_char(Icon::FolderZip).to_string()));
    ui.set_ic_pdf(slint::SharedString::from(icon_to_char(Icon::PictureAsPdf).to_string()));
    ui.set_ic_code(slint::SharedString::from(icon_to_char(Icon::Code).to_string()));
    ui.set_ic_text(slint::SharedString::from(icon_to_char(Icon::Description).to_string()));
    ui.set_ic_exe(slint::SharedString::from(icon_to_char(Icon::Terminal).to_string()));
    ui.set_ic_table(slint::SharedString::from(icon_to_char(Icon::TableChart).to_string()));

    refresh_containers_ui(&ui, &state);

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_refresh_containers(move || { if let Some(u) = w.upgrade() { hide_menu(&u, &s); refresh_containers_ui(&u, &s); } }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_select_container(move |idx| {
        let Some(u) = w.upgrade() else { return };
        let entry = { let st = s.borrow(); st.containers.get(idx as usize).cloned() };
        let Some((path, name)) = entry else { return };
        hide_menu(&u, &s);
        s.borrow_mut().unlock_target = Some(path);
        u.set_unlock_name(name.as_str().into()); u.set_unlock_password("".into());
        u.set_unlock_error("".into()); u.set_unlock_locked(false); u.set_screen(1);
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_do_unlock(move |password| {
        let Some(u) = w.upgrade() else { return };
        let password = Rc::new(Zeroizing::new(password.to_string()));
        if let Some(until) = s.borrow().unlock_locked_until {
            let n = now_secs();
            if n < until { u.set_unlock_error(format!("Locked {} s", until - n).into()); return; }
            s.borrow_mut().unlock_locked_until = None;
        }
        let Some(dir) = s.borrow().unlock_target.clone() else { return };
        if let Err(crypto::Error::Throttled(wait)) = crypto::check_throttle(&dir) {
            s.borrow_mut().unlock_locked_until = Some(now_secs() + wait);
            u.set_unlock_locked(true); u.set_unlock_error(format!("Wait {wait} s").into()); return;
        }
        let pcfg = crypto::read_pepper_cfg_untrusted(&dir).unwrap_or_default();
        match crypto::load_container_meta(&dir, &password, pcfg.mode, &pcfg.hint) {
            Ok(meta) => {
                let kdf = match crypto::read_meta_kdf_params(&dir) { Ok(k) => k, Err(_) => { u.set_unlock_error("KDF error".into()); return; } };
                let v = match crypto::read_pepper_cfg(&dir, &password, &kdf) { Ok(v) => v, Err(e) => { u.set_unlock_error(format!("{e}").into()); return; } };
                if v.mode != pcfg.mode || v.hint != pcfg.hint { u.set_unlock_error("Pepper modified".into()); return; }
                let _ = crypto::reset_failed_attempts(&dir);
                install_ctx(&u, &s, dir, password, v.mode, v.hint, meta);
            }
            Err(e) => {
                if try_duress_unlock(&u, &s, &dir, &password) { return; }
                let _ = crypto::record_failed_attempt(&dir);
                if let Ok(st) = crypto::read_failed_counter_public(&dir) {
                    let free = crypto::free_attempts(st.security_level);
                    if st.attempts > free {
                        let d = crypto::base_delay_secs(st.attempts, st.security_level);
                        s.borrow_mut().unlock_locked_until = Some(now_secs() + d);
                        u.set_unlock_locked(true); u.set_unlock_error(format!("Locked {d} s").into());
                    } else {
                        u.set_unlock_error(format!("Wrong. Left: {}", free.saturating_sub(st.attempts)).into());
                    }
                } else { u.set_unlock_error(format!("{e}").into()); }
            }
        }
      }); }

    { let w = ui.as_weak();
      ui.on_go_create(move || { let Some(u) = w.upgrade() else { return }; u.set_new_name("".into()); u.set_new_password("".into()); u.set_new_password_confirm("".into()); u.set_create_error("".into()); u.set_security_level(1); u.set_duress_enabled(false); u.set_duress_target("".into()); u.set_duress_password("".into()); u.set_decoy_name("".into()); u.set_delete_original(false); u.set_screen(2); }); }

    { let w = ui.as_weak();
      ui.on_pick_decoy_folder(move || {
        let Some(u) = w.upgrade() else { return };
        if let Some(p) = rfd::FileDialog::new().pick_folder() {
            u.set_duress_target(slint::SharedString::from(p.to_string_lossy().as_ref()));
        }
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_do_create(move |name, pw, pw2, level, duress, dt, dp, dn, del| {
        let Some(u) = w.upgrade() else { return };
        let name = name.trim().to_string(); let pw = Zeroizing::new(pw.to_string()); let pw2 = Zeroizing::new(pw2.to_string());
        u.set_create_error("".into());
        if name.is_empty() || pw.is_empty() { u.set_create_error("Required".into()); return; }
        if pw.as_str() != pw2.as_str() { u.set_create_error("Mismatch".into()); return; }
        let base = containers_root(); let _ = std::fs::create_dir_all(&base);
        let (m, t, p) = crypto::argon2_params_for_level(level as u8);
        let cfg = crypto::Config { argon2_m_kib: m, argon2_t: t, argon2_p: p, ..Default::default() };
        match crypto::create_container_with_config(&base, &name, &pw, false, level as u8, crypto::PEPPER_NONE, "", None, &cfg) {
            Ok(dir) => {
                if duress && !dt.is_empty() && !dp.is_empty() {
                    let parent = std::path::Path::new(dt.trim());
                    let name = dn.trim().to_string();
                    if name.is_empty() {
                        u.set_status("Second bottom needs a folder name.".into());
                        s.borrow_mut().delete_original = del;
                        u.set_new_password("".into()); u.set_new_password_confirm("".into()); u.set_duress_password("".into());
                        u.set_screen(0); refresh_containers_ui(&u, &s);
                        return;
                    }
                    match crypto::create_second_bottom(&dir, parent, &name, dp.trim(), level as u8, &cfg) {
                        Ok(decoy) => { u.set_status(format!("Second bottom ready at {}", decoy.display()).into()); }
                        Err(e) => { u.set_status(format!("Second bottom failed: {e}").into()); }
                    }
                }
                s.borrow_mut().delete_original = del;
                u.set_new_password("".into()); u.set_new_password_confirm("".into()); u.set_duress_password("".into());
                u.set_screen(0); refresh_containers_ui(&u, &s);
            }
            Err(e) => u.set_create_error(format!("{e}").into()),
        }
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_back_to_menu(move || { let Some(u) = w.upgrade() else { return }; hide_menu(&u, &s); s.borrow_mut().lock(); u.set_preview_image(Image::default()); u.set_preview_name("".into()); u.set_preview_open(false); u.set_thumbs_loading(false); u.set_status("".into()); u.set_screen(0); refresh_containers_ui(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_set_view_mode(move |m| { let Some(u) = w.upgrade() else { return }; dismiss_pending(&u, &s); hide_menu(&u, &s); s.borrow_mut().view_mode = m; u.set_view_mode(m); load_container_view(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_set_sort_mode(move |m| { let Some(u) = w.upgrade() else { return }; dismiss_pending(&u, &s); hide_menu(&u, &s); s.borrow_mut().sort_mode = m; u.set_sort_mode(m); load_container_view(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_go_up(move || { let Some(u) = w.upgrade() else { return }; dismiss_pending(&u, &s); hide_menu(&u, &s); if let Some(c) = s.borrow_mut().ctx.as_mut() { match c.folder.rfind('/') { Some(p) => c.folder.truncate(p), None => c.folder.clear() } } s.borrow_mut().selection.clear(); sync_selection(&u, &s); load_container_view(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_enter_folder(move |f| { let Some(u) = w.upgrade() else { return }; dismiss_pending(&u, &s); hide_menu(&u, &s); { let mut st = s.borrow_mut(); let Some(c) = st.ctx.as_mut() else { return }; c.folder = if c.folder.is_empty() { f.to_string() } else { format!("{}/{}", c.folder, f) }; st.selection.clear(); } sync_selection(&u, &s); load_container_view(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_navigate_to_depth(move |d| { let Some(u) = w.upgrade() else { return }; dismiss_pending(&u, &s); hide_menu(&u, &s); { let mut st = s.borrow_mut(); let Some(c) = st.ctx.as_mut() else { return }; if d <= 0 { c.folder.clear(); } else { let parts: Vec<&str> = c.folder.split('/').collect(); let k = (d as usize).min(parts.len()); c.folder = parts[..k].join("/"); } st.selection.clear(); } sync_selection(&u, &s); load_container_view(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_preview_file(move |name| {
        let Some(u) = w.upgrade() else { return };
        hide_menu(&u, &s);
        let Some(c) = s.borrow().ctx() else { return };
        match crypto::read_file_bytes(&c.dir, name.as_str(), &c.folder, &c.password, c.pepper_mode, &c.pepper_hint) {
            Ok(b) => match decode_image(&b) {
                Some(img) => {
                    u.set_preview_image(buffer_to_image(image_to_buffer(&img)));
                    u.set_preview_name(name.clone());
                    s.borrow_mut().preview_source = Some(name.to_string());
                    u.set_preview_open(true); u.set_status("".into());
                }
                None => u.set_status("Not an image".into()),
            },
            Err(e) => u.set_status(format!("{e}").into()),
        }
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_close_preview(move || { let Some(u) = w.upgrade() else { return }; u.set_preview_image(Image::default()); u.set_preview_name("".into()); u.set_preview_open(false); s.borrow_mut().preview_source = None; }); }

    // Forced Escape: always locks, regardless of focus or open dialogs.
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_escape_pressed(move || {
        let Some(u) = w.upgrade() else { return };
        u.set_preview_image(Image::default());
        u.set_preview_name("".into());
        u.set_preview_open(false);
        u.set_confirm_open(false);
        u.set_rename_modal_open(false);
        u.set_folder_modal_open(false);
        u.set_picker_open(false);
        u.set_drag_active(false);
        hide_menu(&u, &s);
        s.borrow_mut().lock();
        u.set_thumbs_loading(false);
        u.set_status("".into());
        u.set_screen(0);
        refresh_containers_ui(&u, &s);
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_add_file(move || {
        let Some(u) = w.upgrade() else { return }; hide_menu(&u, &s);
        let Some(path) = rfd::FileDialog::new().pick_file() else { return };
        let (c, del) = { let st = s.borrow(); let Some(c) = st.ctx() else { return }; (c, st.delete_original) };
        match crypto::add_file_to_container(&c.dir, &path, &c.password, &c.folder, c.pepper_mode, &c.pepper_hint) {
            Ok(()) => { if del { let _ = crypto::shred_and_remove(&path); } s.borrow_mut().thumbs.clear(); reload_meta(&u, &s); load_container_view(&u, &s); }
            Err(e) => u.set_status(format!("{e}").into()),
        }
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_folder_modal(move || { let Some(u) = w.upgrade() else { return }; hide_menu(&u, &s); s.borrow_mut().folder_modal_input.clear(); u.set_folder_modal_input("".into()); u.set_folder_modal_open(true); }); }
    { let s = state.clone(); ui.on_folder_modal_input_changed(move |t| { s.borrow_mut().folder_modal_input = t.to_string(); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_cancel_folder_modal(move || { let Some(u) = w.upgrade() else { return }; u.set_folder_modal_open(false); s.borrow_mut().folder_modal_input.clear(); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_confirm_folder_modal(move || {
        let Some(u) = w.upgrade() else { return };
        let n = s.borrow().folder_modal_input.trim().to_string(); if n.is_empty() { return; }
        let Some(c) = s.borrow().ctx() else { return };
        match crypto::create_folder_in_container(&c.dir, &n, &c.password, &c.folder, c.pepper_mode, &c.pepper_hint) {
            Ok(()) => { s.borrow_mut().folder_modal_input.clear(); u.set_folder_modal_input("".into()); u.set_folder_modal_open(false); reload_meta(&u, &s); load_container_view(&u, &s); }
            Err(e) => u.set_status(format!("{e}").into()),
        }
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_rename_modal(move |name, is_folder| { let Some(u) = w.upgrade() else { return }; { let mut st = s.borrow_mut(); st.rename_original = Some(name.to_string()); st.rename_modal_input = name.to_string(); st.rename_is_folder = is_folder; } u.set_rename_modal_input(name); u.set_rename_is_folder(is_folder); u.set_rename_modal_open(true); }); }
    { let s = state.clone(); ui.on_rename_modal_input_changed(move |t| { s.borrow_mut().rename_modal_input = t.to_string(); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_cancel_rename_modal(move || { let Some(u) = w.upgrade() else { return }; u.set_rename_modal_open(false); s.borrow_mut().rename_original = None; }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_confirm_rename_modal(move || {
        let Some(u) = w.upgrade() else { return };
        let (old, new_name, is_f, c) = { let st = s.borrow(); let Some(old) = st.rename_original.clone() else { return }; let new_name = st.rename_modal_input.trim().to_string(); let Some(c) = st.ctx() else { return }; (old, new_name, st.rename_is_folder, c) };
        if new_name.is_empty() { return; }
        let result = if is_f { let full = if c.folder.is_empty() { old.clone() } else { format!("{}/{}", c.folder, old) }; crypto::rename_folder_in_container(&c.dir, &full, &new_name, &c.password, c.pepper_mode, &c.pepper_hint) }
        else { crypto::rename_file_in_container(&c.dir, &old, &new_name, &c.folder, &c.password, c.pepper_mode, &c.pepper_hint) };
        match result {
            Ok(()) => { { let mut st = s.borrow_mut(); st.rename_original = None; st.thumbs.clear(); } u.set_rename_modal_open(false); reload_meta(&u, &s); load_container_view(&u, &s); }
            Err(e) => u.set_status(format!("{e}").into()),
        }
      }); }

    // ---- context menu open ----
        { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_file_menu(move |x, y, name, size, created| {
        let Some(u) = w.upgrade() else { return };
        let k = MenuKind::File(name.to_string());
        s.borrow_mut().menu_kind = k.clone();
        u.set_ctx_target(name.clone());
        show_menu(&u, &k, x, y, format!("Created: {created}"), format!("Size: {size}"));
      }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_file_menu(move |x, y, name, size, created| { let Some(u) = w.upgrade() else { return }; let k = MenuKind::File(name.to_string()); s.borrow_mut().menu_kind = k.clone(); u.set_ctx_target(name.clone()); show_menu(&u, &k, x, y, format!("Created: {created}"), format!("Size: {size}")); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_folder_menu(move |x, y, name, created| { let Some(u) = w.upgrade() else { return }; let k = MenuKind::Folder(name.to_string()); s.borrow_mut().menu_kind = k.clone(); let info = if created.is_empty() { "Folder".to_string() } else { format!("Created: {created}") }; show_menu(&u, &k, x, y, info, String::new()); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_container_menu(move |x, y, idx| { let Some(u) = w.upgrade() else { return }; if s.borrow().containers.get(idx as usize).is_none() { return; } let k = MenuKind::Container(idx as usize); s.borrow_mut().menu_kind = k.clone(); show_menu(&u, &k, x, y, "Container".to_string(), String::new()); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_close_context_menu(move || { let Some(u) = w.upgrade() else { return }; hide_menu(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_menu_open(move || { let Some(u) = w.upgrade() else { return }; let k = s.borrow().menu_kind.clone(); hide_menu(&u, &s); match k { MenuKind::File(n) => u.invoke_preview_file(n.into()), MenuKind::Folder(n) => u.invoke_enter_folder(n.into()), MenuKind::Container(i) => u.invoke_select_container(i as i32), MenuKind::None => {} } }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_menu_save(move || { let Some(u) = w.upgrade() else { return }; let name = { let st = s.borrow(); let MenuKind::File(ref n) = st.menu_kind else { return }; n.clone() }; hide_menu(&u, &s); let Some(c) = s.borrow().ctx() else { return }; let Some(t) = rfd::FileDialog::new().set_file_name(&name).save_file() else { return }; match crypto::extract_file_to(&c.dir, &name, &c.folder, &t, &c.password, c.pepper_mode, &c.pepper_hint) { Ok(()) => u.set_status(format!("Saved: {}", t.display()).into()), Err(e) => u.set_status(format!("{e}").into()) } }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_menu_rename(move || { let Some(u) = w.upgrade() else { return }; let (name, is_f) = { let st = s.borrow(); match &st.menu_kind { MenuKind::File(n) => (n.clone(), false), MenuKind::Folder(n) => (n.clone(), true), _ => return } }; hide_menu(&u, &s); u.invoke_open_rename_modal(name.into(), is_f); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_menu_delete(move || { let Some(u) = w.upgrade() else { return }; let target = { let st = s.borrow(); match &st.menu_kind { MenuKind::File(n) => PendingDelete::File(n.clone()), MenuKind::Folder(n) => PendingDelete::Folder(n.clone()), MenuKind::Container(i) => PendingDelete::Container(*i), _ => return } }; hide_menu(&u, &s); ask_delete(&u, &s, target); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_confirm_delete(move || { let Some(u) = w.upgrade() else { return }; perform_delete(&u, &s); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_cancel_delete(move || { let Some(u) = w.upgrade() else { return }; s.borrow_mut().pending_delete = None; u.set_confirm_open(false); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_thumbs_ready(move || { let Some(u) = w.upgrade() else { return }; drain_thumbs(&u, &s); }); }
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_save_preview(move || { let Some(u) = w.upgrade() else { return }; let (src, c) = { let st = s.borrow(); let Some(src) = st.preview_source.clone() else { return }; let Some(c) = st.ctx() else { return }; (src, c) }; let Some(t) = rfd::FileDialog::new().set_file_name(&src).save_file() else { return }; match crypto::extract_file_to(&c.dir, &src, &c.folder, &t, &c.password, c.pepper_mode, &c.pepper_hint) { Ok(()) => u.set_status(format!("Saved: {}", t.display()).into()), Err(e) => u.set_status(format!("{e}").into()) } }); }

    // ---- clipboard / move / undo ----
    { let w = ui.as_weak(); let s = state.clone();
      ui.on_clip_copy(move || {
        let Some(u) = w.upgrade() else { return };
        let (names, folder) = { let st = s.borrow(); let Some(c) = st.ctx() else { return }; (st.selection.clone(), c.folder.clone()) };
        if names.is_empty() { return; }
        let n = names.len();
        s.borrow_mut().clipboard = Some(Clipboard { names, folder, mode: ClipMode::Copy });
        u.set_status(format!("Copied {n} item(s)").into());
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_clip_cut(move || {
        let Some(u) = w.upgrade() else { return };
        let (names, folder) = { let st = s.borrow(); let Some(c) = st.ctx() else { return }; (st.selection.clone(), c.folder.clone()) };
        if names.is_empty() { return; }
        let n = names.len();
        s.borrow_mut().clipboard = Some(Clipboard { names, folder, mode: ClipMode::Cut });
        u.set_status(format!("Cut {n} item(s)").into());
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_clip_paste(move || { let Some(u) = w.upgrade() else { return }; do_paste(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_undo_last(move || { let Some(u) = w.upgrade() else { return }; do_undo(&u, &s); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_select_all(move || {
        let Some(u) = w.upgrade() else { return };
        let names = { let st = s.borrow(); let Some(meta) = &st.unlocked else { return }; let Some(c) = st.ctx() else { return };
            meta.files.iter().filter(|f| f.parent_folder == c.folder).map(|f| f.original_name.clone()).collect::<Vec<_>>() };
        s.borrow_mut().selection = names;
        sync_selection(&u, &s);
      }); }

 

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_drop_commit(move |name, target, source| {
        let Some(u) = w.upgrade() else { return };
        if name.is_empty() || target.is_empty() { return; }
        let t = target.to_string();
        let src = source.to_string();
        let resolved = if t == "@root" {
            String::new()
        } else if let Some(d) = t.strip_prefix("@depth:") {
            let depth: usize = d.parse().unwrap_or(0);
            if depth == 0 { String::new() }
            else { let parts: Vec<&str> = src.split('/').collect(); let k = depth.min(parts.len()); parts[..k].join("/") }
        } else if let Some(f) = t.strip_prefix("@folder:") {
            if src.is_empty() { f.to_string() } else { format!("{}/{}", src, f) }
        } else { return };
        let Some(c) = s.borrow().ctx() else { return };
        if src == resolved { return; }
        match crypto::move_file_in_container(&c.dir, name.as_str(), &src, &resolved, &c.password, c.pepper_mode, &c.pepper_hint) {
            Ok(()) => {
                s.borrow_mut().push_undo(UndoOp::Move { name: name.to_string(), from: src, to: resolved.clone() });
                s.borrow_mut().thumbs.clear();
                reload_meta(&u, &s);
                load_container_view(&u, &s);
                u.set_status(format!("Moved to {}", if resolved.is_empty() { "root" } else { &resolved }).into());
            }
            Err(e) => u.set_status(format!("Move failed: {e}").into()),
        }
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_open_move_picker(move |name| { let Some(u) = w.upgrade() else { return }; hide_menu(&u, &s); open_picker(&u, &s, name.to_string()); }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_picker_choose(move |path| {
        let Some(u) = w.upgrade() else { return };
        let name = s.borrow_mut().picker_target.take();
        u.set_picker_open(false);
        let Some(name) = name else { return };
        do_move(&u, &s, &name, path.as_str());
      }); }

    { let w = ui.as_weak(); let s = state.clone();
      ui.on_picker_cancel(move || { let Some(u) = w.upgrade() else { return }; s.borrow_mut().picker_target = None; u.set_picker_open(false); }); }

    ui.run()
}

fn refresh_containers_ui(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let root = containers_root();
    let _ = std::fs::create_dir_all(&root);
    match crypto::list_containers(&root) {
        Ok(list) => {
            let disp: Vec<slint::SharedString> = list.iter().map(|(_, n)| format!("{} {n}", emoji_for_container(n)).into()).collect();
            state.borrow_mut().containers = list;
            ui.set_container_names(ModelRc::new(VecModel::from(disp)));
        }
        Err(e) => ui.set_status(format!("{e}").into()),
    }
}

fn load_container_view(ui: &AppWindow, state: &Rc<RefCell<State>>) {
    let (current, folders, entries, ctx, view_mode, sort_mode) = {
        let s = state.borrow();
        let Some(meta) = &s.unlocked else { return };
        let Some(ctx) = s.ctx() else { return };
        let current = ctx.folder.clone();
        let mut folders: Vec<(String, u64)> = Vec::new();
        for f in &meta.folders {
            let parent = f.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            if parent == current {
                let leaf = f.rsplit('/').next().unwrap_or(f).to_string();
                let created = meta.folder_info.iter().find(|fi| fi.path == *f).map(|fi| fi.created).unwrap_or(0);
                folders.push((leaf, created));
            }
        }
        let entries: Vec<(String, u64, u64)> = meta.files.iter().filter(|f| f.parent_folder == current).map(|f| (f.original_name.clone(), f.size, f.created)).collect();
        (current, folders, entries, ctx, s.view_mode, s.sort_mode)
    };
    let mut folders = folders; let mut entries = entries;
    folders.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    match sort_mode { 1 => entries.sort_by(|a, b| b.2.cmp(&a.2)), 2 => entries.sort_by(|a, b| b.1.cmp(&a.1)), _ => entries.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase())) }

    let crumbs = breadcrumb_segments(&current);
    ui.set_breadcrumb_labels(ModelRc::new(VecModel::from(crumbs.iter().map(|(l, _)| l.as_str().into()).collect::<Vec<slint::SharedString>>())));
    ui.set_breadcrumb_depths(ModelRc::new(VecModel::from(crumbs.iter().map(|(_, d)| *d).collect::<Vec<i32>>())));

    let mut fnames: Vec<slint::SharedString> = Vec::new();
    let mut fsizes: Vec<slint::SharedString> = Vec::new();
    let mut ftimes: Vec<slint::SharedString> = Vec::new();
    let mut thumbs: Vec<Image> = Vec::new();
    let mut is_img: Vec<bool> = Vec::new();
    let mut kinds: Vec<i32> = Vec::new();
    let mut need: Vec<String> = Vec::new();
    { let mut s = state.borrow_mut();
      for (name, size, created) in &entries {
          fnames.push(slint::SharedString::from(name.as_str()));
          fsizes.push(slint::SharedString::from(format_size(*size)));
          ftimes.push(slint::SharedString::from(format_time(*created)));
          kinds.push(icon_kind_index(name));
          let ok = is_image_name(name); is_img.push(ok);
          if !ok { thumbs.push(Image::default()); continue; }
          let key = format!("{}/{}", current, name);
          match s.thumbs.get(&key) { Some(h) => thumbs.push(h), None => { thumbs.push(Image::default()); need.push(name.clone()); } }
      }
    }
    ui.set_folder_list(ModelRc::new(VecModel::from(folders.iter().map(|(n, _)| n.as_str().into()).collect::<Vec<slint::SharedString>>())));
    ui.set_folder_times(ModelRc::new(VecModel::from(folders.iter().map(|(_, t)| slint::SharedString::from(format_time(*t))).collect::<Vec<slint::SharedString>>())));
    ui.set_file_list(ModelRc::new(VecModel::from(fnames)));
    ui.set_file_sizes(ModelRc::new(VecModel::from(fsizes)));
    ui.set_file_times(ModelRc::new(VecModel::from(ftimes)));
    ui.set_thumbnails(ModelRc::new(VecModel::from(thumbs)));
    ui.set_file_is_image(ModelRc::new(VecModel::from(is_img)));
    ui.set_file_kinds(ModelRc::new(VecModel::from(kinds)));
    ui.set_view_mode(view_mode); ui.set_sort_mode(sort_mode);
    ui.set_current_folder(slint::SharedString::from(current.as_str()));
    if !need.is_empty() { spawn_thumb_worker(ui, state, &ctx, need); } else { ui.set_thumbs_loading(false); }
    sync_selection(ui, state);
}
