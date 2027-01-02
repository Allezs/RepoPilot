//! GitHub 一键发布 —— 第 1 步：扫描文件夹 + 第 2 步：确认上传清单（必须上传 / 手动排除）
//! 界面用 egui（eframe）实现，和「PDF 原图提取」同一套观感。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod diag;
mod github;
mod scanner;
mod store;

use eframe::egui::{self, Color32, FontId, RichText, TextStyle};
use scanner::{
    format_size, generate_gitignore, FileEntry, Marks, ScanReport, SkipReason, WarnLevel,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::Store;

const ACCENT: Color32 = Color32::from_rgb(37, 99, 235);
const ACCENT_DARK: Color32 = Color32::from_rgb(29, 78, 216);
const ACCENT_SOFT: Color32 = Color32::from_rgb(239, 246, 255);
const ACCENT_BORDER: Color32 = Color32::from_rgb(191, 219, 254);
const BG: Color32 = Color32::from_rgb(243, 246, 251);
const CARD_BORDER: Color32 = Color32::from_rgb(226, 232, 240);
const SOFT_BG: Color32 = Color32::from_rgb(247, 249, 252);
const TEXT_MAIN: Color32 = Color32::from_rgb(15, 23, 42);
const TEXT_SUB: Color32 = Color32::from_rgb(92, 108, 132);
const TEXT_MUTED: Color32 = Color32::from_rgb(122, 137, 160);
const CARD_SHADOW: Color32 = Color32::from_rgba_premultiplied(15, 23, 42, 10);
const CARD_HOVER_BORDER: Color32 = Color32::from_rgb(203, 213, 225);
const GREEN: Color32 = Color32::from_rgb(22, 163, 74);
const GREEN_STRONG: Color32 = Color32::from_rgb(21, 128, 61);
const GREEN_SOFT: Color32 = Color32::from_rgb(240, 253, 244);
const GREEN_BORDER: Color32 = Color32::from_rgb(187, 247, 208);
const RED: Color32 = Color32::from_rgb(220, 38, 38);
const RED_SOFT: Color32 = Color32::from_rgb(254, 242, 242);
const RED_BORDER: Color32 = Color32::from_rgb(254, 202, 202);
const AMBER: Color32 = Color32::from_rgb(180, 83, 9);
const AMBER_SOFT: Color32 = Color32::from_rgb(255, 251, 235);
const AMBER_BORDER: Color32 = Color32::from_rgb(253, 230, 138);

/// 窗口标题（主窗口和单实例唤醒旧窗口都使用同一个标题）
const APP_WINDOW_TITLE: &str = "GitHub 一键发布";
/// 单实例互斥锁名称（只在当前 Windows 登录会话内生效）
const SINGLE_INSTANCE_MUTEX: &str = "Local\\RepoPilot_SingleInstance_v1";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *mut c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> *mut c_void;
    fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
    fn IsIconic(hwnd: *mut c_void) -> i32;
    fn SetWindowPos(
        hwnd: *mut c_void,
        hwnd_insert_after: *mut c_void,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    fn BringWindowToTop(hwnd: *mut c_void) -> i32;
    fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    fn FlashWindow(hwnd: *mut c_void, b_invert: i32) -> i32;
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 唤醒已经打开的旧窗口：还原最小化、置顶并切到前台。
/// 如果旧进程还在启动中，最多等 4 秒等它把窗口创建出来。
fn activate_existing_instance_window() {
    let title = wide_null(APP_WINDOW_TITLE);
    let mut hwnd = std::ptr::null_mut();
    for _ in 0..40 {
        hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !hwnd.is_null() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if hwnd.is_null() {
        return;
    }
    unsafe {
        if IsIconic(hwnd) != 0 {
            // SW_RESTORE = 9：从最小化还原
            ShowWindow(hwnd, 9);
        } else {
            // SW_SHOW = 5
            ShowWindow(hwnd, 5);
        }
        // SWP_NOSIZE | SWP_NOMOVE | SWP_SHOWWINDOW
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            0x0001 | 0x0002 | 0x0040,
        );
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        FlashWindow(hwnd, 1);
    }
}

/// 只允许一个软件实例运行。已有旧实例时唤醒它的窗口，然后当前进程直接退出。
fn ensure_single_instance() {
    let name = wide_null(SINGLE_INSTANCE_MUTEX);
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if handle.is_null() {
        return;
    }
    if unsafe { GetLastError() } == 183 {
        // ERROR_ALREADY_EXISTS：已有旧实例在运行
        activate_existing_instance_window();
        std::process::exit(0);
    }
    // 互斥锁句柄故意不关闭，进程退出时由 Windows 自动释放
    let _ = handle;
}

/// 用系统时间估算当前年份（用于 LICENSE 模板的版权年份）
fn current_year_approx() -> i32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    1970 + (secs / 31_556_952) as i32
}

/// 把字节数显示成人类可读的短文本（B / KB / MB / GB），用于上传进度
fn format_bytes_short(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

const DEFAULT_WINDOW_SIZE: [f32; 2] = [1040.0, 800.0];
const MIN_WINDOW_SIZE: [f32; 2] = [860.0, 720.0];
const MAX_RESTORED_WINDOW_SIZE: [f32; 2] = [10000.0, 10000.0];

/// 读取上次关闭时保存的窗口大小；没有记录或数值明显异常时回退到默认大小
fn saved_or_default_window_size() -> [f32; 2] {
    match store::load_window_size() {
        Some((w, h)) => {
            let size = [w as f32, h as f32];
            if size[0] >= MIN_WINDOW_SIZE[0]
                && size[1] >= MIN_WINDOW_SIZE[1]
                && size[0] <= MAX_RESTORED_WINDOW_SIZE[0]
                && size[1] <= MAX_RESTORED_WINDOW_SIZE[1]
            {
                size
            } else {
                DEFAULT_WINDOW_SIZE
            }
        }
        None => DEFAULT_WINDOW_SIZE,
    }
}

fn main() -> eframe::Result {
    // 命令行自检：github-publisher --scan <文件夹> （不打开窗口，直接打印扫描报告）
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--scan") {
        let target = args.get(pos + 1).cloned().unwrap_or_default();
        if target.is_empty() {
            eprintln!("用法：github-publisher --scan <文件夹路径>");
            std::process::exit(2);
        }
        // 命令行扫描会带上这个文件夹已保存的「必须上传 / 手动排除」标记
        let marks = Store::load().marks_for(Path::new(&target));
        match scanner::scan_with(Path::new(&target), &marks) {
            Ok(rep) => {
                print!("{}", rep.to_text());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("扫描失败：{}", e);
                std::process::exit(1);
            }
        }
    }

    // 单实例：已有旧实例在运行时，唤醒旧窗口并退出当前进程
    ensure_single_instance();

    // 可选：把文件夹路径作为启动参数，打开窗口后自动扫描
    let mut initial: Option<PathBuf> = None;
    if let Some(arg) = args.get(1) {
        let p = PathBuf::from(arg.trim().trim_matches('"'));
        if p.is_dir() {
            initial = Some(p);
        } else if p.is_file() {
            if let Some(parent) = p.parent() {
                initial = Some(parent.to_path_buf());
            }
        }
    }

    // 恢复上次关闭时的窗口大小；没有记录或记录异常时使用默认大小
    let window_size = saved_or_default_window_size();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(window_size)
        .with_min_inner_size(MIN_WINDOW_SIZE)
        .with_title(APP_WINDOW_TITLE);
    // 窗口左上角和任务栏图标：用与 exe 相同的黑白蓝猫猫上传图标，避免使用 egui 默认图标
    if let Ok(img) = image::load_from_memory(include_bytes!("../assets/icon_256.png")) {
        let rgba = img.to_rgba8();
        let (w, h) = (rgba.width(), rgba.height());
        viewport = viewport.with_icon(std::sync::Arc::new(egui::IconData {
            rgba: rgba.into_raw(),
            width: w,
            height: h,
        }));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        APP_WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            setup_fonts(&cc.egui_ctx);
            setup_style(&cc.egui_ctx);
            Ok(Box::new(App::new(initial, window_size)))
        }),
    )
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    // 界面主字体：资源圆体（Resource Han Rounded CN Medium，SIL OFL 1.1），内嵌在 exe 里。
    const UI_FONT: &[u8] = include_bytes!("../assets/ResourceHanRoundedCN-Medium.ttf");
    fonts.font_data.insert(
        "ui-rounded".to_owned(),
        std::sync::Arc::new(egui::FontData::from_static(UI_FONT)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        let list = fonts.families.entry(family).or_default();
        list.clear();
        list.push("ui-rounded".to_owned());
    }

    // 界面里用到的中文、英文和符号都已包含在资源圆体中，不再额外加载十几 MB 的系统字体，
    // 也不打包 egui 的默认字体，既减小 exe 体积，也降低启动后的内存占用。
    ctx.set_fonts(fonts);
}

fn setup_style(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Light);
    let mut style = (*ctx.style_of(egui::Theme::Light)).clone();
    style
        .text_styles
        .insert(TextStyle::Heading, FontId::proportional(24.0));
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(14.5));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(14.5));
    style
        .text_styles
        .insert(TextStyle::Small, FontId::proportional(12.5));
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::monospace(13.0));

    style.spacing.item_spacing = egui::vec2(10.0, 7.0);
    style.spacing.button_padding = egui::vec2(15.0, 7.0);
    style.spacing.interact_size = egui::vec2(42.0, 36.0);
    style.spacing.text_edit_width = 220.0;

    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG;
    visuals.window_fill = Color32::WHITE;
    visuals.window_stroke = egui::Stroke::new(1.0, CARD_BORDER);
    visuals.extreme_bg_color = Color32::from_rgb(250, 252, 255);
    visuals.faint_bg_color = SOFT_BG;
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = egui::Stroke::new(1.0, Color32::WHITE);
    visuals.hyperlink_color = ACCENT;
    let radius = egui::CornerRadius::same(10);
    visuals.widgets.inactive.corner_radius = radius;
    visuals.widgets.hovered.corner_radius = radius;
    visuals.widgets.active.corner_radius = radius;
    visuals.widgets.open.corner_radius = radius;
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(248, 250, 253);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(248, 250, 253);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(239, 246, 255);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(226, 238, 255);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(203, 213, 225);
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, Color32::from_rgb(226, 232, 240));
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, ACCENT_BORDER);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.5, ACCENT);
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0, ACCENT_BORDER);
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, CARD_BORDER);
    style.visuals = visuals;
    ctx.set_style_of(egui::Theme::Light, style.clone());
    ctx.set_global_style(style);
}

// ---------------------------------------------------------------------------
// 应用状态
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    /// 将上传：只有标了「必须上传」的文件（自动核心文件 + 从已跳过手动加进来的）
    Upload,
    /// 可上传：其余会一并上传的普通文件（不想传可以排除）
    Optional,
    Skipped,
    Notice,
}

/// 当前在第几步：确认清单（第 1、2 步）、登录 GitHub（第 3 步）、创建仓库并上传（第 4 步）
/// 或发布Release（第 5 步）
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Checklist,
    Login,
    Publish,
    Release,
    RepoEdit,
}

/// 顶部账号菜单里点选的操作
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderAction {
    Login,
    OpenProfile,
    OpenRepos,
    Logout,
}

/// 后台发布线程发回主界面的消息
enum PublishMsg {
    Progress(String),
    /// Done(结果)：Ok((地址1, 地址2, 发布后附件校验结果或第 4 步跳过未变化文件数量说明))
    Done(Result<(String, String, Vec<String>), String>),
    /// 第 4 步上传文件失败：记录失败文件、已完成数和总文件数，供显示失败清单和「只重试失败文件」
    UploadFailed {
        message: String,
        failed_file: Option<String>,
        remaining_files: Vec<String>,
        done: usize,
        total: usize,
    },
    /// 用户点了取消
    Cancelled(String),
}

/// 仓库设置（重命名 / 改简介 / 改公开私有 / 删除仓库）后台线程的结果
enum RepoManageOutcome {
    Saved {
        old_full: String,
        new_full: String,
        html_url: String,
        description: String,
        private: bool,
    },
    Deleted {
        full_name: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreflightLevel {
    Ok,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
struct PreflightItem {
    level: PreflightLevel,
    text: String,
}

/// 上传前的本地预检结果
#[derive(Clone, Debug, Default)]
struct UploadPreflight {
    total_files: usize,
    total_bytes: u64,
    errors: Vec<String>,
    warnings: Vec<String>,
    items: Vec<PreflightItem>,
}

impl UploadPreflight {
    fn ok(&mut self, text: impl Into<String>) {
        self.items.push(PreflightItem {
            level: PreflightLevel::Ok,
            text: text.into(),
        });
    }

    /// 仅作说明，不计入“提醒”数量（例如细粒度令牌不返回权限列表属于正常情况）
    fn info(&mut self, text: impl Into<String>) {
        self.items.push(PreflightItem {
            level: PreflightLevel::Info,
            text: text.into(),
        });
    }

    fn warn(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.warnings.push(text.clone());
        self.items.push(PreflightItem {
            level: PreflightLevel::Warn,
            text,
        });
    }

    fn error(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.errors.push(text.clone());
        self.items.push(PreflightItem {
            level: PreflightLevel::Error,
            text,
        });
    }
}

/// 自动更新检查 / 下载线程发回主界面的消息
enum UpdateMsg {
    CheckDone(Result<Option<github::AppUpdateInfo>, String>),
    Progress(u64),
    DownloadDone(Result<PathBuf, String>),
}

/// GitHub Device Flow 账号授权登录线程发回主界面的消息
enum DeviceFlowMsg {
    Code(Result<github::DeviceFlowStart, String>),
    Done(Result<(String, github::UserInfo), String>),
}

/// 编辑仓库文件时后台线程发回主界面的消息
enum EditMsg {
    Dir(Result<Vec<github::RepoEntry>, String>),
    /// 递归搜索用的仓库全部文件列表（key = 完整仓库名|分支，用来忽略旧仓库的迟到结果）
    Tree {
        key: String,
        result: Result<Vec<github::RepoTreeFile>, String>,
    },
    File(Result<(String, github::RepoFileContent), String>),
    Saved(Result<(), String>),
    Uploaded(Result<String, String>),
    Deleted(Result<String, String>),
    /// 删除前导出的操作记录文件路径
    DeleteLog(PathBuf),
    FolderCreated(Result<String, String>),
    /// 多文件上传/删除的当前进度文字
    Progress(String),
    /// 上传前检查仓库同名文件的结果
    OverwriteCheck(Result<OverwriteCheckResult, String>),
    /// 用户取消了上传
    UploadCancelled {
        done: usize,
        total: usize,
        folder_name: Option<String>,
    },
    /// 上传中途失败：保留失败文件及后面还没上传的文件，供「重试失败文件」继续
    UploadFailed {
        error: String,
        remaining: Vec<UploadTask>,
        folder_name: Option<String>,
        uploaded: usize,
        total: usize,
    },
    /// 用户取消了删除
    DeleteCancelled {
        done: usize,
        total: usize,
        folder: Option<String>,
        single_file: Option<String>,
    },
    /// 保存文件前发现远端文件已经变了（与打开时拿到的 sha 不一致）
    SaveConflict {
        path: String,
        remote_sha: Option<String>,
    },
    /// 读取到某个仓库文件的最后提交时间
    Mtime {
        key: String,
        secs: Option<i64>,
        generation: u64,
    },
}

#[derive(Clone)]
struct EditSaveConflict {
    path: String,
    remote_sha: Option<String>,
}

/// 后台真正把文件内容提交到 GitHub（保存前检查和冲突覆盖共用）。
fn self_put_edit_file_worker(
    tx: &Sender<EditMsg>,
    ctx2: &egui::Context,
    token: &str,
    full: &str,
    path: &str,
    branch: &str,
    content: &[u8],
    sha: Option<&str>,
    msg: &str,
) {
    let res = github::put_repo_file(token, full, path, branch, content, sha, msg);
    let _ = tx.send(EditMsg::Saved(res));
    ctx2.request_repaint();
}

/// 仓库文件列表的类型筛选分组：0 全部、1 代码、2 文档文本、3 图片、4 压缩包/程序、5 其他
fn repo_file_type_group(name: &str) -> usize {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "go" | "java" | "c" | "cpp" | "h"
        | "hpp" | "cs" | "json" | "toml" | "yaml" | "yml" | "xml" | "html" | "htm" | "css"
        | "scss" | "sql" | "sh" | "bat" | "cmd" | "ps1" | "lua" | "rb" | "php" | "kt"
        | "swift" | "vue" => 1,
        "md" | "markdown" | "txt" | "pdf" | "doc" | "docx" | "rtf" | "csv" | "log" | "ini"
        | "cfg" | "conf" => 2,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" | "tif" | "tiff"
        | "avif" => 3,
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "exe" | "msi" | "apk" | "deb"
        | "dmg" | "bin" | "iso" | "jar" => 4,
        _ => 5,
    }
}

fn repo_entry_matches_filter(name: &str, is_dir: bool, query: &str, type_filter: usize) -> bool {
    let q = query.trim().to_lowercase();
    if !q.is_empty() && !name.to_lowercase().contains(&q) {
        return false;
    }
    if type_filter == 0 {
        return true;
    }
    if is_dir {
        return false;
    }
    repo_file_type_group(name) == type_filter
}

/// 递归搜索时按完整路径（包含所在文件夹）匹配，类型筛选只看文件名后缀
fn repo_tree_file_matches_filter(path: &str, query: &str, type_filter: usize) -> bool {
    let q = query.trim().to_lowercase();
    if !q.is_empty() && !path.to_lowercase().contains(&q) {
        return false;
    }
    if type_filter == 0 {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    repo_file_type_group(name) == type_filter
}

/// 按行计算旧版本（仓库）到新版本（本地）的文本差异。
/// 返回 (差异行, 新增行数, 删除行数, 是否因为太大被截断)。
fn compute_line_diff(old: &str, new: &str) -> (Vec<DiffLine>, usize, usize, bool) {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let m = old_lines.len();
    let n = new_lines.len();
    // 行数太多时不做 O(m*n) 的 LCS，避免界面卡顿
    if m.saturating_mul(n) > 1_500_000 || m > 2500 || n > 2500 {
        let removed = m;
        let added = n;
        let mut lines = Vec::new();
        let mut truncated = false;
        for l in old_lines.iter().take(150) {
            lines.push(DiffLine {
                kind: DiffLineKind::Remove,
                text: format!("- {}", l),
            });
        }
        if m > 150 {
            truncated = true;
        }
        for l in new_lines.iter().take(150) {
            lines.push(DiffLine {
                kind: DiffLineKind::Add,
                text: format!("+ {}", l),
            });
        }
        if n > 150 {
            truncated = true;
        }
        return (lines, added, removed, truncated);
    }
    let width = n + 1;
    let mut dp = vec![0u32; (m + 1) * width];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * width + j] = if old_lines[i] == new_lines[j] {
                dp[(i + 1) * width + j + 1] + 1
            } else {
                dp[(i + 1) * width + j].max(dp[i * width + j + 1])
            };
        }
    }
    let mut lines: Vec<DiffLine> = Vec::new();
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut i = 0usize;
    let mut j = 0usize;
    let mut truncated = false;
    let limit = 1200usize;
    while i < m && j < n {
        if old_lines[i] == new_lines[j] {
            if lines.len() < limit {
                lines.push(DiffLine {
                    kind: DiffLineKind::Same,
                    text: format!("  {}", old_lines[i]),
                });
            } else {
                truncated = true;
            }
            i += 1;
            j += 1;
        } else if dp[(i + 1) * width + j] >= dp[i * width + j + 1] {
            removed += 1;
            if lines.len() < limit {
                lines.push(DiffLine {
                    kind: DiffLineKind::Remove,
                    text: format!("- {}", old_lines[i]),
                });
            } else {
                truncated = true;
            }
            i += 1;
        } else {
            added += 1;
            if lines.len() < limit {
                lines.push(DiffLine {
                    kind: DiffLineKind::Add,
                    text: format!("+ {}", new_lines[j]),
                });
            } else {
                truncated = true;
            }
            j += 1;
        }
    }
    while i < m {
        removed += 1;
        if lines.len() < limit {
            lines.push(DiffLine {
                kind: DiffLineKind::Remove,
                text: format!("- {}", old_lines[i]),
            });
        } else {
            truncated = true;
        }
        i += 1;
    }
    while j < n {
        added += 1;
        if lines.len() < limit {
            lines.push(DiffLine {
                kind: DiffLineKind::Add,
                text: format!("+ {}", new_lines[j]),
            });
        } else {
            truncated = true;
        }
        j += 1;
    }
    (lines, added, removed, truncated)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffLineKind {
    Same,
    Add,
    Remove,
}

#[derive(Clone)]
struct DiffLine {
    kind: DiffLineKind,
    text: String,
}

struct DiffResult {
    title: String,
    lines: Vec<DiffLine>,
    added: usize,
    removed: usize,
    note: Option<String>,
}

/// 一个待上传到 GitHub 的文件
#[derive(Clone)]
struct UploadTask {
    /// 仓库里的目标路径
    target: String,
    /// 本地文件路径
    local: PathBuf,
    /// 当前列表里已经知道的同名文件 sha
    sha: Option<String>,
    /// 用户是否已经确认可以覆盖同名文件
    overwrite_ok: bool,
}

/// 上传前检查同名文件的结果
struct OverwriteCheckResult {
    tasks: Vec<UploadTask>,
    folder_name: Option<String>,
    overwrites: Vec<String>,
    /// 内容与仓库完全一致、已经自动跳过上传的文件数量
    unchanged: usize,
}

/// 等待用户确认是否覆盖的同名文件清单
#[derive(Clone)]
struct PendingEditUpload {
    tasks: Vec<UploadTask>,
    folder_name: Option<String>,
    overwrites: Vec<String>,
    unchanged: usize,
}

/// 一个本地比仓库里更新的文件
#[derive(Clone, Debug)]
struct LocalUpdateInfo {
    /// GitHub 仓库上的原始路径（保留大小写）
    target: String,
    /// 仓库里旧文件的 blob sha
    repo_sha: String,
    local_path: PathBuf,
    local_mtime: u64,
    repo_mtime: u64,
}

/// 一个本地有、但 GitHub 仓库里还没有的可上传新文件
#[derive(Clone, Debug)]
struct LocalNewFileInfo {
    /// 本地相对路径（用 / 分隔，保留本地大小写）
    target: String,
    local_path: PathBuf,
    size: u64,
    local_mtime: u64,
}

/// 一个 GitHub 仓库里还有、但本地文件夹里已经没有了（被删除或改名）的文件
#[derive(Clone, Debug)]
struct LocalMissingRepoFile {
    /// GitHub 仓库上的原始路径（保留大小写）
    target: String,
    /// 仓库里这个文件的 blob sha（删除时用）
    repo_sha: String,
}

/// 仓库编辑页「本地文件夹 ↔ GitHub 仓库」同名文件对比结果（一次扫描覆盖整个仓库）
#[derive(Clone, Debug, Default)]
struct EditCompareResult {
    repo_full: String,
    local_root: PathBuf,
    /// key 是仓库相对路径的小写形式
    updated_files: HashMap<String, LocalUpdateInfo>,
    /// key 是仓库文件夹路径的小写形式；有值表示这个文件夹里有本地更新的同名文件
    updated_dirs: HashMap<String, u64>,
    /// 本地有、仓库里没有、而且符合软件可上传规则的新文件（自动跳过的文件不会出现在这里）
    new_files: Vec<LocalNewFileInfo>,
    /// key 是文件夹路径的小写形式；有值表示这个文件夹里有本地可添加的新文件
    new_dirs: HashMap<String, u64>,
    /// 仓库里还有、但本地文件夹里已经没有的文件（本地被删除或改名）
    missing_files: Vec<LocalMissingRepoFile>,
    /// key 是文件夹路径的小写形式；有值表示这个文件夹里有本地已删除、仓库还留着的文件
    missing_dirs: HashMap<String, u64>,
    /// 仓库里全部文件的原始路径（用于下次检查本地文件有没有变化，没变就复用对比结果）
    repo_paths: Vec<String>,
    /// 这次扫描判定为可上传的本地文件相对路径（用于检测本地新增/修改文件）
    local_upload_paths: Vec<String>,
    /// 对比完成时本地文件与文件夹的指纹
    local_fingerprint: u64,
    /// 没能成功对比的条目数（例如单个请求失败）
    errors: usize,
    /// 一条对比失败的原因，用于提示用户
    error_sample: Option<String>,
}

/// 编辑仓库页上传任务的类型（决定进度和成功提示的文案）
#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadMode {
    /// 普通上传文件 / 上传文件夹
    Normal,
    /// 用本地新文件替换仓库里的旧文件
    Replace,
    /// 把本地新文件添加到仓库
    AddNew,
}

/// 后台对比线程发回主界面的消息
enum CompareMsg {
    Progress {
        repo_full: String,
        done: usize,
        total: usize,
    },
    Done {
        repo_full: String,
        result: Result<EditCompareResult, String>,
    },
}

/// 上传中途失败后保留的待重试文件
#[derive(Clone)]
struct PendingEditRetry {
    remaining: Vec<UploadTask>,
    folder_name: Option<String>,
    uploaded: usize,
    total: usize,
}

/// 仓库编辑页当前后台操作的类型（决定取消按钮文字）
#[derive(Clone, Copy, PartialEq, Eq)]
enum EditWorkKind {
    Other,
    Upload,
    Delete,
    CheckOverwrite,
}

#[derive(Clone)]
struct EditFileState {
    path: String,
    sha: Option<String>,
    content: String,
    original: String,
    commit_msg: String,
}

/// 用户在列表里点了某个小按钮后要做的事（画完界面再统一处理，避免借用冲突）
enum Action {
    SetMust(String),
    ClearMust(String),
    SetExcluded(String),
    ClearExcluded(String),
    ClearAll,
    OpenImportPanel,
    CloseImportPanel,
    PickImportFile,
    ImportPaste,
    CopyAiPrompt,
    CloseImportNotice,
    OpenNoticeAiPrompt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NoticeKind {
    Good,
    Warn,
    Bad,
}

struct ImportNotice {
    kind: NoticeKind,
    title: String,
    detail: String,
}

/// 导入 AI 清单后的匹配结果（在应用标记前先算清楚，方便测试和给用户看反馈）
struct ImportPlan {
    /// 要写入「必须上传」的路径（文件或整个文件夹，使用扫描结果里的实际大小写）
    add_must: Vec<String>,
    /// 新增会进入「将上传」的文件数
    added_files: usize,
    /// 清单里本来就已经在「将上传」里的文件数
    already: usize,
    /// 当前文件夹里找不到的路径
    missing: Vec<String>,
    /// 不能上传或已跳过而忽略的项（带回原因）
    rejected: Vec<String>,
}

/// 设置窗口里需要二次确认的清空操作
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsClearKind {
    FolderHistory,
    Marks,
    UploadRecords,
}

struct App {
    path_input: String,
    /// 第 1 步文件夹历史下拉栏是否展开
    folder_history_open: bool,
    report: Option<ScanReport>,
    error: Option<String>,
    scanning: bool,
    scanning_name: String,
    tab: Tab,
    tx: Sender<Result<ScanReport, String>>,
    rx: Receiver<Result<ScanReport, String>>,
    /// 启动参数带了文件夹路径：第一次显示界面时自动扫描
    auto_scan: bool,
    /// 本机保存的「必须上传 / 手动排除」标记
    store: Store,
    /// 当前页面：确认清单 / 登录 GitHub
    page: Page,
    /// 模板生成提示（一键生成缺失的 README / LICENSE / .gitignore 后显示 5 秒自动消失）
    template_notice: Option<(String, Instant)>,
    /// 其它各类临时提示（提示 / 成功 / 错误）的 5 秒自动隐藏计时：key -> (当前内容, 到期时间)
    notice_deadlines: HashMap<&'static str, (String, Instant)>,
    /// 登录页输入框里的 GitHub 令牌
    token_input: String,
    /// 登录页是否显示令牌明文
    show_token: bool,
    /// 已登录的 GitHub 用户名
    github_user: Option<String>,
    /// 登录令牌的权限（GitHub 返回的 X-OAuth-Scopes）
    github_scopes: Option<String>,
    /// 当前令牌的过期时间（GitHub 返回的响应头，UTC Unix 秒数）
    token_expires_at: Option<i64>,
    /// 正在向 GitHub 验证令牌
    login_busy: bool,
    /// 是否是从顶部账号下拉栏「登录 GitHub…」进入登录页的；
    /// 这种入口登录成功后只提示已登录，不引导去创建仓库并上传
    login_from_header: bool,
    /// 登录页的错误提示
    login_error: Option<String>,
    /// 登录页的提示（例如“网址已复制”）
    login_note: Option<String>,
    /// 后台验证令牌的结果：(令牌, 结果)
    login_tx: Sender<(String, Result<github::UserInfo, String>)>,
    login_rx: Receiver<(String, Result<github::UserInfo, String>)>,
    /// 启动时若本机有保存的令牌，自动验证一次
    auto_verify_login: bool,
    /// GitHub Device Flow 账号授权登录（配置了 OAuth Client ID 时可用）
    device_busy: bool,
    device_start: Option<github::DeviceFlowStart>,
    device_error: Option<String>,
    device_cancel: Option<Arc<AtomicBool>>,
    device_tx: Sender<DeviceFlowMsg>,
    device_rx: Receiver<DeviceFlowMsg>,
    /// 导入 AI 清单：展开的输入面板、粘贴的文字和导入结果提示
    import_panel_open: bool,
    import_paste: String,
    import_notice: Option<ImportNotice>,
    /// 第 1 步「需注意」生成的 AI 处理提示词窗口
    notice_ai_open: bool,
    notice_ai_text: String,
    notice_ai_copied: bool,
    /// 「软件介绍」窗口是否打开，以及窗口里显示的软件图标纹理
    show_about: bool,
    about_icon: Option<egui::TextureHandle>,
    /// 「设置」窗口及各设置项
    show_settings: bool,
    settings: store::Settings,
    settings_branch_input: String,
    settings_notice: Option<(String, bool)>,
    settings_pending_clear: Option<SettingsClearKind>,
    /// 发布 Release 前的二次确认弹窗
    release_confirm_open: bool,
    /// 自动更新：启动时后台检查 Releases，有新版本时底部「软件介绍」按钮会变成「发现更新」
    update_check_started: bool,
    /// 是否正在检查更新（启动自动检查或手动点「检查更新」都算）
    update_checking: bool,
    /// 这次检查是不是用户在「软件介绍」里手动点的：完成后要显示结果，发现新版本直接弹更新弹窗
    manual_update_check: bool,
    /// 手动检查更新的结果说明：(文字, 是否失败)
    update_manual_note: Option<(String, bool)>,
    update_info: Option<github::AppUpdateInfo>,
    update_dialog_open: bool,
    update_downloading: bool,
    update_downloaded_bytes: u64,
    update_total_bytes: u64,
    update_speed_bps: f64,
    update_last_sample: Option<(Instant, u64)>,
    update_downloaded_path: Option<PathBuf>,
    update_verify_note: Option<String>,
    update_error: Option<String>,
    update_cancelled_note: bool,
    update_cancel_flag: Option<Arc<AtomicBool>>,
    update_tx: Sender<UpdateMsg>,
    update_rx: Receiver<UpdateMsg>,
    /// 第 4 步表单：仓库名 / 是否私有 / 仓库简介
    repo_name: String,
    repo_private: bool,
    repo_desc: String,
    /// 正在创建仓库并上传
    publish_busy: bool,
    /// 发布进度文字
    publish_status: String,
    /// 发布失败原因
    publish_error: Option<String>,
    /// 发布成功后的仓库地址和完整仓库名（用户名/仓库名）
    publish_url: Option<String>,
    publish_full_name: Option<String>,
    /// 后台发布线程的消息通道
    publish_tx: Sender<PublishMsg>,
    publish_rx: Receiver<PublishMsg>,
    /// 第 4 步上传的取消标记
    publish_cancel: Option<Arc<AtomicBool>>,
    /// 第 4 步上传前检查结果（进入页面或点击上传时重新计算）
    publish_preflight: Option<UploadPreflight>,
    /// 第 4 步「同名仓库检测」：正在检测的仓库全名（小写 owner/name）
    repo_check_requested_key: String,
    /// 名字改动后等待一小段时间再检测，避免每输入一个字符就发一次请求
    repo_check_pending_key: String,
    repo_check_pending_at: Option<Instant>,
    repo_check_busy: bool,
    /// 已经完成检测的仓库全名（小写）及结果：Ok(true)=已存在，Ok(false)=不存在
    repo_check_done_key: String,
    repo_check_exists: Option<bool>,
    repo_check_error: Option<String>,
    repo_check_tx: Sender<(String, Result<bool, String>)>,
    repo_check_rx: Receiver<(String, Result<bool, String>)>,
    /// 第 4 步：用户明确勾选「强制上传到同名仓库」
    force_upload_existing: bool,
    /// 这一次上传是不是强制的（用于成功提示文案）
    publish_was_force: bool,
    /// 第 4 步上传失败时记录的失败文件、已完成数量和总文件数
    publish_failed_file: Option<String>,
    publish_remaining_files: Vec<String>,
    publish_upload_done: usize,
    publish_upload_total: usize,
    release_cancel: Option<Arc<AtomicBool>>,
    /// 第 5 步（Release 发版）的表单与后台状态
    release_root: Option<PathBuf>,
    release_repo_name: String,
    /// 这个文件夹上次上传到的仓库（user/repo），用于提示
    release_saved_full: Option<String>,
    release_tag: String,
    release_title: String,
    /// 上一次自动填写（不是用户手动修改）的发布标题；用来判断自动结果回来时能不能覆盖输入框
    release_title_auto_value: String,
    release_notes: String,
    /// 已勾选要作为 Release 附件上传的安装包（相对路径）
    release_selected: HashSet<String>,
    /// 手动选择的本地安装包文件（不扫描文件夹时也能直接上传 Release）
    release_manual_files: Vec<PathBuf>,
    release_manual_selected: HashSet<String>,
    /// 表单默认值是否已经初始化（没扫描本地文件夹也能直接填）
    release_fields_ready: bool,
    /// 按仓库最近一次 Release 建议下一个版本号
    latest_busy: bool,
    latest_note: Option<String>,
    latest_error: Option<String>,
    latest_tx: Sender<(bool, Result<Option<github::LatestReleaseSummary>, String>)>,
    latest_rx: Receiver<(bool, Result<Option<github::LatestReleaseSummary>, String>)>,
    /// 进入第 5 步、换仓库或重新扫描后，用上次 Release 的标题自动填一次发布标题
    auto_title_fetch_wanted: bool,
    /// 第 5 步切换仓库后，如果从第 1 步历史记录里自动切换了本地文件夹，
    /// 记录目标仓库 full_name，等扫描完成后把发布表单刷新成这个文件夹的内容
    release_after_scan_for: Option<String>,
    release_busy: bool,
    release_status: String,
    release_error: Option<String>,
    release_url: Option<String>,
    release_full_name: Option<String>,
    release_tx: Sender<PublishMsg>,
    release_rx: Receiver<PublishMsg>,
    /// 第 5 步「检测附件是否和 Release 已上传文件相同」的状态
    release_dup_busy: bool,
    release_dup_note: Option<String>,
    release_dup_error: Option<String>,
    release_dup_matches: Vec<github::ReleaseDuplicateMatch>,
    /// 与上次 Release 逐个附件对比文件名/大小/SHA-256 的说明
    release_dup_latest_lines: Vec<String>,
    release_dup_sig: Option<String>,
    release_dup_tx: Sender<(String, Result<github::ReleaseDuplicateReport, String>)>,
    release_dup_rx: Receiver<(String, Result<github::ReleaseDuplicateReport, String>)>,
    /// 新发布 Release 时是否存为草稿 / 标记为预发布
    release_draft: bool,
    release_prerelease: bool,
    /// 发布 Release 时指定的目标分支（留空 = 仓库默认分支）和仓库已有分支/标签
    release_target_branch: String,
    release_branches: Vec<String>,
    release_tags: Vec<String>,
    release_refs_loading: bool,
    release_refs_error: Option<String>,
    release_refs_for: String,
    release_refs_tx: Sender<(String, Result<(Vec<String>, Vec<String>), String>)>,
    release_refs_rx: Receiver<(String, Result<(Vec<String>, Vec<String>), String>)>,
    /// 自动重复检测已经尝试过的附件指纹（避免每次刷新页面都重复请求）
    release_dup_auto_sig: Option<String>,
    /// 发布成功后逐个附件的校验结果（文件名、大小、SHA-256）
    release_verify: Vec<String>,
    /// 刚发布的 Release 是不是草稿（成功页用来显示正确提示）
    release_created_draft: bool,
    /// 第 5 步「已有 Release」管理列表
    release_list: Vec<github::ReleaseRecord>,
    release_list_loading: bool,
    release_list_error: Option<String>,
    release_list_tx: Sender<(String, Result<Vec<github::ReleaseRecord>, String>)>,
    release_list_rx: Receiver<(String, Result<Vec<github::ReleaseRecord>, String>)>,
    release_manage_busy: bool,
    release_manage_error: Option<String>,
    release_manage_notice: Option<String>,
    release_manage_tx: Sender<Result<String, String>>,
    release_manage_rx: Receiver<Result<String, String>>,
    release_edit_open: bool,
    release_edit_target: Option<github::ReleaseRecord>,
    release_edit_title: String,
    release_edit_notes: String,
    release_edit_prerelease: bool,
    release_edit_draft: bool,
    /// 编辑已有 Release 时新选择、等待上传的附件
    release_edit_new_assets: Vec<PathBuf>,
    release_delete_target: Option<github::ReleaseRecord>,
    release_delete_tag: bool,
    /// 第 5 步从 GitHub 账号读取到的已有仓库列表
    repos_loading: bool,
    repos_loaded: bool,
    repos_list: Vec<github::RepoSummary>,
    repos_error: Option<String>,
    repos_tx: Sender<Result<Vec<github::RepoSummary>, String>>,
    repos_rx: Receiver<Result<Vec<github::RepoSummary>, String>>,
    /// 仓库设置弹窗：重命名、修改简介、切换公开/私有、删除仓库
    repo_settings_open: bool,
    repo_settings_old_full: String,
    repo_settings_owner: String,
    repo_settings_name: String,
    repo_settings_desc: String,
    repo_settings_private: bool,
    repo_settings_show_delete: bool,
    repo_settings_delete_input: String,
    repo_settings_busy: bool,
    repo_settings_error: Option<String>,
    repo_settings_notice: Option<String>,
    repo_settings_tx: Sender<Result<RepoManageOutcome, String>>,
    repo_settings_rx: Receiver<Result<RepoManageOutcome, String>>,
    /// 编辑已有仓库里的文件（在软件里直接查看、修改、上传、删除文件，新建文件夹）
    edit_repo_name: String,
    edit_branch: String,
    edit_path: String,
    edit_entries: Vec<github::RepoEntry>,
    /// 递归搜索时用到的仓库全部文件（按仓库+分支缓存，搜索时按需读取）
    edit_tree_files: Vec<github::RepoTreeFile>,
    edit_tree_key: String,
    edit_tree_loading: bool,
    edit_tree_error: Option<String>,
    edit_dir_loaded: bool,
    edit_file: Option<EditFileState>,
    edit_working: bool,
    edit_status: String,
    edit_error: Option<String>,
    edit_notice: Option<String>,
    /// 需要自动消失的提示：(提示文字, 到期时间)，用于删除成功、上传成功等提示 5 秒后消失
    edit_notice_timer: Option<(String, Instant)>,
    #[allow(dead_code)]
    edit_delete_pending: Option<String>,
    /// 「编辑仓库文件」列表里勾选的文件/文件夹路径（按 path 保存）
    edit_checked: HashSet<String>,
    /// 批量删除前的确认提示是否展开
    edit_bulk_delete_confirm: bool,
    edit_new_name: String,
    edit_tx: Sender<EditMsg>,
    edit_rx: Receiver<EditMsg>,
    /// 仓库编辑页上传/删除的取消标记
    edit_cancel: Option<Arc<AtomicBool>>,
    edit_cancel_requested: bool,
    edit_work_kind: EditWorkKind,
    /// 上传前发现的同名文件，等用户确认后才开始覆盖
    edit_pending_upload: Option<PendingEditUpload>,
    /// 上传失败后保留的失败/未上传文件，等用户点重试
    edit_retry: Option<PendingEditRetry>,
    /// 用户取消上传/删除后的说明（黄色提示）
    edit_cancelled_note: Option<String>,
    /// 扫描文件夹 ↔ 当前仓库的同名文件对比结果
    edit_compare: Option<EditCompareResult>,
    /// 每个仓库最后一次完成的对比记录，切换仓库不会丢；本地文件夹没变时直接沿用
    edit_compare_cache: HashMap<String, EditCompareResult>,
    /// 关联的本地文件夹有变更、上次对比记录已过期时显示的提醒
    edit_compare_stale_note: Option<String>,
    /// 上次检查本地文件夹有没有变更的时间（限制检查频率）
    edit_compare_fingerprint_checked_at: Instant,
    edit_compare_loading: bool,
    edit_compare_status: String,
    /// 对比发现的可添加本地新文件里，用户勾选要添加到仓库的那些（小写路径）
    edit_new_selected: HashSet<String>,
    /// 对比发现的「仓库里还有、本地文件夹里已经没有」的文件里，用户勾选要删除的那些（小写路径）
    edit_missing_selected: HashSet<String>,
    /// 是否正在等待用户确认批量删除仓库多余文件
    edit_delete_missing_confirm: bool,
    /// 批量替换本地更新文件时勾选的文件（小写路径）
    edit_replace_selected: HashSet<String>,
    /// 是否展开批量替换的勾选清单
    edit_replace_panel_open: bool,
    /// 真正的文本 Diff 弹窗
    edit_diff_open: bool,
    edit_diff_loading: bool,
    edit_diff_error: Option<String>,
    edit_diff_result: Option<DiffResult>,
    edit_diff_title: String,
    edit_diff_tx: Sender<Result<DiffResult, String>>,
    edit_diff_rx: Receiver<Result<DiffResult, String>>,
    /// 保存前发现远端文件被改过时的冲突提示
    edit_save_conflict: Option<EditSaveConflict>,
    /// 仓库文件最后提交时间缓存（key = 仓库全名:路径）
    edit_mtime_cache: HashMap<String, u64>,
    edit_mtime_pending: HashSet<String>,
    /// 每个仓库各自的代数：修改过仓库文件后递增，用来忽略修改前发出、修改后才回来的旧时间结果
    edit_mtime_generations: HashMap<String, u64>,
    /// 当前正在进行的上传/删除操作会影响哪些文件路径、哪些文件夹下的文件（只清这些文件的时间缓存）
    edit_mtime_invalidate_paths: Vec<String>,
    edit_mtime_invalidate_folders: Vec<String>,
    /// 文件列表搜索与类型筛选
    edit_search: String,
    edit_type_filter: usize,
    /// 最近一次批量删除前导出的操作记录
    edit_delete_log: Option<PathBuf>,
    edit_compare_error: Option<String>,
    edit_compare_tx: Sender<CompareMsg>,
    edit_compare_rx: Receiver<CompareMsg>,
    /// 进入编辑仓库页后，等待账号仓库列表读取完成时，是否要自动选中第一步最后扫描目录对应的仓库
    edit_auto_select_pending: bool,
    /// 在编辑仓库页切换仓库后，如果自动切换到了第 1 步历史记录里的本地文件夹，
    /// 这里记下要等扫描完成后自动进行对比的仓库全名
    edit_compare_after_scan_for: Option<String>,
    /// 当前窗口内尺寸（宽, 高），每一帧更新，退出时兜底保存
    current_window_size: [f32; 2],
    /// 最近一次已经写入本机配置的窗口内尺寸（用来判断是否需要再次保存）
    saved_window_size: [f32; 2],
    /// 最后一次保存窗口大小的时间（调整大小时做短暂节流）
    window_size_saved_at: Instant,
}

impl App {
    fn new(initial: Option<PathBuf>, window_size: [f32; 2]) -> Self {
        let (tx, rx) = channel();
        let settings = store::Settings::load();
        // 启动时把设置里的代理和超时时间应用到所有 GitHub 请求
        github::set_network_config(&settings.proxy, settings.timeout_secs);
        // 启动参数带了文件夹就直接扫描它；没有带的话，按设置决定是否自动重新扫描上次的文件夹。
        let (path_input, auto_scan, startup_error) = match initial {
            Some(p) => (p.display().to_string(), true, None),
            None => match store::load_last_folder() {
                Some(p) if p.is_dir() => {
                    let auto = settings.auto_scan_last_folder;
                    (p.display().to_string(), auto, None)
                }
                Some(p) => (
                    p.display().to_string(),
                    false,
                    Some(format!(
                        "上次扫描的文件夹找不到了：{}。请重新选择文件夹。",
                        p.display()
                    )),
                ),
                None => (String::new(), false, None),
            },
        };
        let (login_tx, login_rx) = channel();
        let (saved_token, saved_user) = match github::load_auth() {
            Some((t, u)) => (t, Some(u)),
            None => (String::new(), None),
        };
        let auto_verify_login = !saved_token.is_empty();
        let (publish_tx, publish_rx) = channel();
        let (repo_check_tx, repo_check_rx) = channel();
        let (release_tx, release_rx) = channel();
        let (release_dup_tx, release_dup_rx) = channel();
        let (release_list_tx, release_list_rx) = channel();
        let (release_refs_tx, release_refs_rx) = channel();
        let (release_manage_tx, release_manage_rx) = channel();
        let (repos_tx, repos_rx) = channel();
        let (repo_settings_tx, repo_settings_rx) = channel();
        let (latest_tx, latest_rx) = channel();
        let (edit_tx, edit_rx) = channel();
        let (edit_compare_tx, edit_compare_rx) = channel();
        let (edit_diff_tx, edit_diff_rx) = channel();
        let (update_tx, update_rx) = channel();
        let (device_tx, device_rx) = channel();
        Self {
            path_input,
            folder_history_open: false,
            auto_scan,
            report: None,
            error: startup_error,
            scanning: false,
            scanning_name: String::new(),
            tab: Tab::Upload,
            tx,
            rx,
            store: Store::load(),
            page: Page::Checklist,
            template_notice: None,
            notice_deadlines: HashMap::new(),
            token_input: saved_token,
            show_token: false,
            github_user: saved_user,
            github_scopes: None,
            token_expires_at: None,
            login_busy: false,
            login_from_header: false,
            login_error: None,
            login_note: None,
            login_tx,
            login_rx,
            auto_verify_login,
            device_busy: false,
            device_start: None,
            device_error: None,
            device_cancel: None,
            device_tx,
            device_rx,
            import_panel_open: false,
            import_paste: String::new(),
            import_notice: None,
            notice_ai_open: false,
            notice_ai_text: String::new(),
            notice_ai_copied: false,
            show_about: false,
            about_icon: None,
            show_settings: false,
            settings: settings.clone(),
            settings_branch_input: settings.default_branch.clone(),
            settings_notice: None,
            settings_pending_clear: None,
            release_confirm_open: false,
            update_check_started: false,
            update_checking: false,
            manual_update_check: false,
            update_manual_note: None,
            update_info: None,
            update_dialog_open: false,
            update_downloading: false,
            update_downloaded_bytes: 0,
            update_total_bytes: 0,
            update_speed_bps: 0.0,
            update_last_sample: None,
            update_downloaded_path: None,
            update_verify_note: None,
            update_error: None,
            update_cancelled_note: false,
            update_cancel_flag: None,
            update_tx,
            update_rx,
            repo_name: String::new(),
            repo_private: settings.default_repo_private,
            repo_desc: String::new(),
            publish_busy: false,
            publish_status: String::new(),
            publish_error: None,
            publish_url: None,
            publish_full_name: None,
            publish_tx,
            publish_rx,
            publish_cancel: None,
            publish_preflight: None,
            repo_check_requested_key: String::new(),
            repo_check_pending_key: String::new(),
            repo_check_pending_at: None,
            repo_check_busy: false,
            repo_check_done_key: String::new(),
            repo_check_exists: None,
            repo_check_error: None,
            repo_check_tx,
            repo_check_rx,
            force_upload_existing: false,
            publish_was_force: false,
            publish_failed_file: None,
            publish_remaining_files: Vec::new(),
            publish_upload_done: 0,
            publish_upload_total: 0,
            release_cancel: None,
            release_root: None,
            release_repo_name: String::new(),
            release_saved_full: None,
            release_tag: String::new(),
            release_title: String::new(),
            release_title_auto_value: String::new(),
            release_notes: String::new(),
            release_selected: HashSet::new(),
            release_manual_files: Vec::new(),
            release_manual_selected: HashSet::new(),
            release_fields_ready: false,
            latest_busy: false,
            latest_note: None,
            latest_error: None,
            latest_tx,
            latest_rx,
            auto_title_fetch_wanted: false,
            release_after_scan_for: None,
            release_busy: false,
            release_status: String::new(),
            release_error: None,
            release_url: None,
            release_full_name: None,
            release_tx,
            release_rx,
            release_dup_busy: false,
            release_dup_note: None,
            release_dup_error: None,
            release_dup_matches: Vec::new(),
            release_dup_latest_lines: Vec::new(),
            release_dup_sig: None,
            release_dup_tx,
            release_dup_rx,
            release_draft: false,
            release_prerelease: false,
            release_target_branch: String::new(),
            release_branches: Vec::new(),
            release_tags: Vec::new(),
            release_refs_loading: false,
            release_refs_error: None,
            release_refs_for: String::new(),
            release_refs_tx,
            release_refs_rx,
            release_dup_auto_sig: None,
            release_verify: Vec::new(),
            release_created_draft: false,
            release_list: Vec::new(),
            release_list_loading: false,
            release_list_error: None,
            release_list_tx,
            release_list_rx,
            release_manage_busy: false,
            release_manage_error: None,
            release_manage_notice: None,
            release_manage_tx,
            release_manage_rx,
            release_edit_open: false,
            release_edit_target: None,
            release_edit_title: String::new(),
            release_edit_notes: String::new(),
            release_edit_prerelease: false,
            release_edit_draft: false,
            release_edit_new_assets: Vec::new(),
            release_delete_target: None,
            release_delete_tag: false,
            repos_loading: false,
            repos_loaded: false,
            repos_list: Vec::new(),
            repos_error: None,
            repos_tx,
            repos_rx,
            repo_settings_open: false,
            repo_settings_old_full: String::new(),
            repo_settings_owner: String::new(),
            repo_settings_name: String::new(),
            repo_settings_desc: String::new(),
            repo_settings_private: false,
            repo_settings_show_delete: false,
            repo_settings_delete_input: String::new(),
            repo_settings_busy: false,
            repo_settings_error: None,
            repo_settings_notice: None,
            repo_settings_tx,
            repo_settings_rx,
            edit_repo_name: String::new(),
            edit_branch: settings.default_branch.clone(),
            edit_path: String::new(),
            edit_entries: Vec::new(),
            edit_tree_files: Vec::new(),
            edit_tree_key: String::new(),
            edit_tree_loading: false,
            edit_tree_error: None,
            edit_dir_loaded: false,
            edit_file: None,
            edit_working: false,
            edit_status: String::new(),
            edit_error: None,
            edit_notice: None,
            edit_notice_timer: None,
            edit_delete_pending: None,
            edit_checked: HashSet::new(),
            edit_bulk_delete_confirm: false,
            edit_new_name: String::new(),
            edit_tx,
            edit_rx,
            edit_cancel: None,
            edit_cancel_requested: false,
            edit_work_kind: EditWorkKind::Other,
            edit_pending_upload: None,
            edit_retry: None,
            edit_cancelled_note: None,
            edit_compare: None,
            edit_compare_cache: HashMap::new(),
            edit_compare_stale_note: None,
            edit_compare_fingerprint_checked_at: Instant::now(),
            edit_compare_loading: false,
            edit_compare_status: String::new(),
            edit_new_selected: HashSet::new(),
            edit_missing_selected: HashSet::new(),
            edit_delete_missing_confirm: false,
            edit_replace_selected: HashSet::new(),
            edit_replace_panel_open: false,
            edit_diff_open: false,
            edit_diff_loading: false,
            edit_diff_error: None,
            edit_diff_result: None,
            edit_diff_title: String::new(),
            edit_diff_tx,
            edit_diff_rx,
            edit_save_conflict: None,
            edit_mtime_cache: HashMap::new(),
            edit_mtime_pending: HashSet::new(),
            edit_mtime_generations: HashMap::new(),
            edit_mtime_invalidate_paths: Vec::new(),
            edit_mtime_invalidate_folders: Vec::new(),
            edit_search: String::new(),
            edit_type_filter: 0,
            edit_delete_log: None,
            edit_compare_error: None,
            edit_compare_tx,
            edit_compare_rx,
            edit_auto_select_pending: false,
            edit_compare_after_scan_for: None,
            current_window_size: window_size,
            saved_window_size: window_size,
            window_size_saved_at: Instant::now(),
        }
    }

    fn handle_header_action(&mut self, act: HeaderAction) {
        match act {
            HeaderAction::Login => {
                self.login_error = None;
                self.login_note = None;
                self.login_from_header = true;
                self.page = Page::Login;
            }
            HeaderAction::OpenProfile => {
                if let Some(u) = &self.github_user {
                    github::open_in_browser(&format!("https://github.com/{}", u));
                }
            }
            HeaderAction::OpenRepos => {
                if let Some(u) = &self.github_user {
                    github::open_in_browser(&format!("https://github.com/{}?tab=repositories", u));
                }
            }
            HeaderAction::Logout => {
                // 正在上传/发布/编辑仓库时不允许直接退出，避免后台任务被中断
                if self.publish_busy || self.release_busy || self.edit_working || self.login_busy {
                    return;
                }
                github::clear_auth();
                self.github_user = None;
                self.github_scopes = None;
                self.token_expires_at = None;
                self.token_input.clear();
                self.show_token = false;
                self.login_error = None;
                self.login_note = None;
                self.repos_list.clear();
                self.repos_loaded = false;
                self.repos_loading = false;
                self.repos_error = None;
                self.reset_edit_state();
                self.page = Page::Checklist;
            }
        }
    }

    fn reset_edit_state(&mut self) {
        self.edit_repo_name.clear();
        self.edit_branch = self.settings.default_branch.clone();
        self.edit_path.clear();
        self.edit_entries.clear();
        self.edit_tree_files.clear();
        self.edit_tree_key.clear();
        self.edit_tree_loading = false;
        self.edit_tree_error = None;
        self.edit_dir_loaded = false;
        self.edit_file = None;
        self.edit_working = false;
        self.edit_status.clear();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_notice_timer = None;
        self.edit_delete_pending = None;
        self.edit_new_name.clear();
        self.edit_pending_upload = None;
        self.edit_retry = None;
        self.edit_cancelled_note = None;
        self.edit_work_kind = EditWorkKind::Other;
        self.edit_auto_select_pending = false;
        self.edit_compare_after_scan_for = None;
        self.edit_compare_cache.clear();
        self.edit_mtime_cache.clear();
        self.edit_mtime_pending.clear();
        self.edit_mtime_generations.clear();
        self.edit_mtime_invalidate_paths.clear();
        self.edit_mtime_invalidate_folders.clear();
        self.edit_search.clear();
        self.edit_type_filter = 0;
        self.edit_delete_log = None;
        self.clear_edit_compare();
    }

    fn clear_edit_compare(&mut self) {
        self.edit_compare = None;
        self.edit_compare_loading = false;
        self.edit_compare_status.clear();
        self.edit_compare_error = None;
        self.edit_compare_stale_note = None;
        self.edit_new_selected.clear();
        self.edit_missing_selected.clear();
        self.edit_replace_selected.clear();
        self.edit_replace_panel_open = false;
        self.edit_delete_missing_confirm = false;
        self.edit_diff_open = false;
        self.edit_diff_loading = false;
        self.edit_diff_error = None;
        self.edit_diff_result = None;
        self.edit_save_conflict = None;
    }

    /// 仓库里的文件被修改后，当前仓库的旧对比记录就不准了：删掉它的缓存并清空显示
    fn invalidate_current_edit_compare_cache(&mut self) {
        if let Some(full) = self.edit_repo_full_name() {
            let key = edit_compare_key(&full, &self.edit_branch);
            self.edit_compare_cache.remove(&key);
            let prefix = format!("{}:", full.to_lowercase());
            self.edit_mtime_cache.retain(|k, _| !k.starts_with(&prefix));
            self.edit_mtime_pending.retain(|k| !k.starts_with(&prefix));
        }
        self.clear_edit_compare();
    }

    /// 把一份对比结果设为当前显示，并按默认规则勾选「可添加的新文件」和「仓库多余文件」
    fn apply_edit_compare_result(&mut self, r: EditCompareResult) {
        self.edit_new_selected = r
            .new_files
            .iter()
            .map(|f| f.target.to_lowercase())
            .collect();
        self.edit_missing_selected = r
            .missing_files
            .iter()
            .map(|f| f.target.to_lowercase())
            .collect();
        self.edit_replace_selected = r
            .updated_files
            .keys()
            .cloned()
            .collect();
        self.edit_replace_panel_open = false;
        self.edit_delete_missing_confirm = false;
        self.edit_compare_stale_note = None;
        self.edit_compare = Some(r);
        self.edit_compare_error = None;
    }

    /// 尝试沿用当前仓库最后一次的对比记录。
    /// 返回 Some(true)：本地文件夹没变，已恢复显示；Some(false)：本地文件夹有变更，已显示重新扫描提醒；
    /// None：这个仓库还没有可用的对比记录，或者缓存的本地文件夹和现在关联的不是同一个。
    fn try_restore_cached_edit_compare(&mut self, expected_root: &Path) -> Option<bool> {
        let full = self.edit_repo_full_name()?;
        let key = edit_compare_key(&full, &self.edit_branch);
        let cached = self.edit_compare_cache.get(&key).cloned()?;
        if !cached.repo_full.eq_ignore_ascii_case(&full) || cached.local_root != expected_root {
            if cached.local_root != expected_root {
                self.edit_compare_cache.remove(&key);
            }
            return None;
        }
        if compare_result_is_fresh(&cached, expected_root) {
            self.apply_edit_compare_result(cached);
            Some(true)
        } else {
            // 本地文件夹变了：不沿用过期记录，清掉当前显示并提醒重新扫描
            self.edit_compare = None;
            self.edit_new_selected.clear();
            self.edit_missing_selected.clear();
            self.edit_delete_missing_confirm = false;
            self.edit_compare_stale_note = Some(format!(
                "检测到关联的本地文件夹有变更：{}。上次的对比记录已过期，请点击「主动扫描对比」重新扫描。",
                expected_root.display()
            ));
            Some(false)
        }
    }

    /// 正处在仓库编辑页面时，定期检查关联的本地文件夹有没有变更：
    /// 有变更就提醒重新扫描，没变更就继续沿用最后一次的对比记录。
    fn check_edit_compare_local_changes(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let check_every = Duration::from_millis(1500);
        if now.duration_since(self.edit_compare_fingerprint_checked_at) < check_every {
            ctx.request_repaint_after(Duration::from_millis(500));
            return;
        }
        ctx.request_repaint_after(check_every);
        if self.edit_compare_loading {
            return;
        }
        self.edit_compare_fingerprint_checked_at = now;
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let Some(local_root) = self.local_root_for_repo(&full) else {
            self.edit_compare_stale_note = None;
            return;
        };
        let key = edit_compare_key(&full, &self.edit_branch);
        let reference = self
            .edit_compare
            .as_ref()
            .filter(|cmp| cmp.repo_full.eq_ignore_ascii_case(&full) && cmp.local_root == local_root)
            .cloned()
            .or_else(|| self.edit_compare_cache.get(&key).cloned());
        let Some(cmp) = reference else {
            self.edit_compare_stale_note = None;
            return;
        };
        if compare_result_is_fresh(&cmp, &local_root) {
            let had_note = self.edit_compare_stale_note.is_some();
            self.edit_compare_stale_note = None;
            if self.edit_compare.is_none() && self.edit_compare_error.is_none() {
                // 本地文件夹恢复成上次对比时的状态，继续沿用最后一次的对比记录
                self.apply_edit_compare_result(cmp);
                ctx.request_repaint();
            } else if had_note {
                ctx.request_repaint();
            }
        } else {
            let note = format!(
                "检测到关联的本地文件夹有变更：{}。上次的对比记录已过期，请点击「主动扫描对比」重新扫描。",
                local_root.display()
            );
            let note_changed = self.edit_compare_stale_note.as_deref() != Some(note.as_str());
            let had_result = self.edit_compare.is_some();
            if had_result {
                self.edit_compare = None;
                self.edit_new_selected.clear();
                self.edit_missing_selected.clear();
                self.edit_delete_missing_confirm = false;
            }
            self.edit_compare_stale_note = Some(note);
            if note_changed || had_result {
                ctx.request_repaint();
            }
        }
    }

    /// 选中编辑页的某个仓库；仓库或分支变化（或还没读取目录）时清空旧状态并重新读取根目录文件。
    fn select_edit_repo(&mut self, full_name: &str, branch: String, ctx: &egui::Context) {
        let name = full_name
            .split_once('/')
            .map(|(_, n)| n)
            .unwrap_or(full_name)
            .trim();
        if name.is_empty() {
            return;
        }
        let branch = if branch.trim().is_empty() {
            self.settings.default_branch.clone()
        } else {
            branch.trim().to_string()
        };
        if self.edit_repo_name.eq_ignore_ascii_case(name)
            && self.edit_branch.eq_ignore_ascii_case(&branch)
            && (self.edit_dir_loaded || self.edit_working)
        {
            return;
        }
        self.edit_repo_name = name.to_string();
        self.edit_branch = branch;
        self.edit_path.clear();
        self.edit_entries.clear();
        self.edit_tree_files.clear();
        self.edit_tree_key.clear();
        self.edit_tree_loading = false;
        self.edit_tree_error = None;
        self.edit_dir_loaded = false;
        self.edit_file = None;
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_notice_timer = None;
        self.edit_delete_pending = None;
        self.edit_new_name.clear();
        self.edit_search.clear();
        self.edit_type_filter = 0;
        self.edit_pending_upload = None;
        self.edit_retry = None;
        self.edit_cancelled_note = None;
        self.clear_edit_compare();
        self.start_load_edit_dir(ctx);
        ctx.request_repaint();
    }

    /// 根据第一步最后一次扫描的本地文件夹，在账号仓库列表里找到对应仓库并自动选中。
    /// 识别顺序与扫描完成时写识别文件的逻辑一致：识别文件 → 上传记录 → 文件夹/项目名匹配。
    /// 返回是否成功找到并选中。
    fn auto_select_edit_repo_for_scan(&mut self, ctx: &egui::Context) -> bool {
        if !self.repos_loaded || self.repos_list.is_empty() {
            return false;
        }
        let matched = self
            .report
            .as_ref()
            .and_then(|rep| find_account_repo_for_report(rep, &self.repos_list));
        if let Some((full, _url, branch)) = matched {
            self.select_edit_repo(&full, branch, ctx);
            true
        } else {
            false
        }
    }

    /// 当前扫描的本地文件夹如果对应这个 GitHub 仓库，返回本地文件夹路径。
    /// 先看上传时保存的「文件夹 → 仓库」关系（忽略用户名变化），再按仓库名/推荐仓库名兜底。
    fn local_root_for_repo(&self, full: &str) -> Option<PathBuf> {
        let rep = self.report.as_ref()?;
        current_local_root_for_repo(
            &rep.root,
            full,
            rep.project.name.as_deref(),
            &rep.project.suggested_repo_name,
        )
    }

    /// 在后台对比整个本地扫描文件夹和仓库里的同名文件：先用仓库目录树 + 内容 sha 找不同的文件，
    /// 只对内容不同的文件查询最后提交时间，并并行请求提升速度。
    fn start_edit_compare(&mut self, ctx: &egui::Context) {
        if self.edit_compare_loading {
            return;
        }
        self.clear_edit_compare();
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let Some(local_root) = self.local_root_for_repo(&full) else {
            return;
        };
        // 已经认出本地文件夹对应这个仓库，就把仓库专属识别文件补到文件夹根目录
        let _ = store::write_repo_marker_if_needed(
            &local_root,
            &full,
            &format!("https://github.com/{}", full),
            &self.edit_branch,
        );
        let history_limit = self.settings.folder_history_max;
        store::record_folder_history_with_limit(&local_root, history_limit);
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            return;
        }
        let branch = self.edit_branch.clone();
        let tx = self.edit_compare_tx.clone();
        let ctx2 = ctx.clone();
        self.edit_compare_loading = true;
        self.edit_compare_status = "正在读取仓库文件并对比本地文件夹…".into();
        std::thread::spawn(move || {
            let repo_for_msg = full.clone();
            let result =
                compare_local_and_repo(&token, &full, &branch, &local_root, |done, total| {
                    let _ = tx.send(CompareMsg::Progress {
                        repo_full: repo_for_msg.clone(),
                        done,
                        total,
                    });
                    ctx2.request_repaint();
                });
            let _ = tx.send(CompareMsg::Done {
                repo_full: full,
                result,
            });
            ctx2.request_repaint();
        });
    }

    /// 读取完目录后调用：已有对比结果、仓库和本地文件夹没变、且本地文件没有变化时直接复用；
    /// 否则自动在后台重新对比。
    fn ensure_edit_compare(&mut self, ctx: &egui::Context) {
        if self.edit_compare_loading {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let Some(local_root) = self.local_root_for_repo(&full) else {
            self.clear_edit_compare();
            return;
        };
        let _ = store::write_repo_marker_if_needed(
            &local_root,
            &full,
            &format!("https://github.com/{}", full),
            &self.edit_branch,
        );
        let history_limit = self.settings.folder_history_max;
        store::record_folder_history_with_limit(&local_root, history_limit);
        if let Some(cmp) = &self.edit_compare {
            if cmp.repo_full.eq_ignore_ascii_case(&full)
                && cmp.local_root == local_root
                && compare_result_is_fresh(cmp, &local_root)
            {
                // 本地文件没有变化，保留上一次的对比记录，不重新扫描
                self.edit_compare_stale_note = None;
                return;
            }
        }
        // 切回之前对比过的仓库时，如果本地文件夹没变就沿用最后一次记录；
        // 如果本地文件夹变了，就显示提醒等用户重新扫描，不擅自自动对比。
        if self.try_restore_cached_edit_compare(&local_root).is_some() {
            return;
        }
        self.start_edit_compare(ctx);
    }

    /// 一键把所有「本地较新」的同名文件（包括所有子文件夹里的）替换到 GitHub 仓库
    /// 打开某个「本地有更新」文件的文本 Diff：后台读取仓库旧版本内容并与本地文件按行比较。
    fn start_edit_diff(&mut self, target: &str, ctx: &egui::Context) {
        if self.edit_diff_loading {
            return;
        }
        let Some(cmp) = self.edit_compare.clone() else {
            return;
        };
        let Some(up) = cmp.updated_files.get(&target.to_lowercase()).cloned() else {
            return;
        };
        let Some(full) = self.edit_repo_full_name() else {
            self.edit_diff_error = Some("请先选择要编辑的 GitHub 仓库。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_diff_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let path = up.target.clone();
        let local_path = up.local_path.clone();
        self.edit_diff_open = true;
        self.edit_diff_loading = true;
        self.edit_diff_error = None;
        self.edit_diff_result = None;
        self.edit_diff_title = path.clone();
        let tx = self.edit_diff_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = (|| -> Result<DiffResult, String> {
                let local_bytes = std::fs::read(&local_path)
                    .map_err(|e| format!("读取本地文件失败：{}", e))?;
                let local_text = match String::from_utf8(local_bytes) {
                    Ok(t) => t,
                    Err(_) => {
                        return Ok(DiffResult {
                            title: path.clone(),
                            lines: Vec::new(),
                            added: 0,
                            removed: 0,
                            note: Some(
                                "这是二进制文件（比如图片、exe、压缩包），不能按行比较文本；可以按文件大小和修改时间判断是否替换。"
                                    .to_string(),
                            ),
                        });
                    }
                };
                let remote = github::get_repo_file(&token, &full, &path, &branch)
                    .map_err(|e| format!("读取仓库旧版本失败：{}", e))?;
                let (lines, added, removed, truncated) =
                    compute_line_diff(&remote.content, &local_text);
                let note = if truncated {
                    Some("差异行数太多，这里只显示前一部分。".to_string())
                } else if added == 0 && removed == 0 {
                    Some("仓库旧版本和本地文件内容一模一样，没有文本差异。".to_string())
                } else {
                    None
                };
                Ok(DiffResult {
                    title: format!("{}（仓库旧版本 → 本地新版本）", path),
                    lines,
                    added,
                    removed,
                    note,
                })
            })();
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    fn start_replace_updates(&mut self, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(cmp) = self.edit_compare.clone() else {
            return;
        };
        let mut tasks: Vec<UploadTask> = Vec::new();
        let mut updates: Vec<&LocalUpdateInfo> = cmp
            .updated_files
            .iter()
            .filter(|(k, _)| self.edit_replace_selected.contains(*k))
            .map(|(_, v)| v)
            .collect();
        updates.sort_by(|a, b| a.target.cmp(&b.target));
        for up in updates {
            if up.local_path.is_file() {
                tasks.push(UploadTask {
                    target: up.target.clone(),
                    local: up.local_path.clone(),
                    sha: Some(up.repo_sha.clone()),
                    overwrite_ok: true,
                });
            }
        }
        if tasks.is_empty() {
            self.edit_compare_error =
                Some("请先在批量替换清单里勾选要替换的文件。".into());
            return;
        }
        self.edit_compare_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_retry = None;
        self.edit_pending_upload = None;
        self.start_upload_tasks(tasks, None, ctx, UploadMode::Replace);
    }

    /// 把用户勾选的本地可添加新文件上传到仓库（只上传选中的，不动没选的文件）
    fn start_add_new_files(&mut self, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(cmp) = self.edit_compare.clone() else {
            return;
        };
        let selected = self.edit_new_selected.clone();
        let mut picks: Vec<&LocalNewFileInfo> = cmp
            .new_files
            .iter()
            .filter(|f| selected.contains(&f.target.to_lowercase()))
            .collect();
        picks.sort_by(|a, b| a.target.to_lowercase().cmp(&b.target.to_lowercase()));
        let mut tasks: Vec<UploadTask> = Vec::new();
        for f in picks {
            if f.local_path.is_file() {
                tasks.push(UploadTask {
                    target: f.target.clone(),
                    local: f.local_path.clone(),
                    sha: None,
                    overwrite_ok: false,
                });
            }
        }
        if tasks.is_empty() {
            self.edit_compare_error =
                Some("请先在下面的本地新文件列表里勾选要添加到仓库的文件。".into());
            return;
        }
        self.edit_compare_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_retry = None;
        self.edit_pending_upload = None;
        self.start_upload_tasks(tasks, None, ctx, UploadMode::AddNew);
    }

    /// 一键删除用户勾选的「仓库里还有、但本地文件夹里已经没有」的文件
    fn start_delete_missing_files(&mut self, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(cmp) = self.edit_compare.clone() else {
            return;
        };
        let selected = self.edit_missing_selected.clone();
        let mut picks: Vec<&LocalMissingRepoFile> = cmp
            .missing_files
            .iter()
            .filter(|f| selected.contains(&f.target.to_lowercase()))
            .collect();
        picks.sort_by(|a, b| a.target.to_lowercase().cmp(&b.target.to_lowercase()));
        let paths: Vec<String> = picks.iter().map(|f| f.target.clone()).collect();
        let single_sha = picks
            .first()
            .map(|f| f.repo_sha.clone())
            .unwrap_or_default();
        if paths.is_empty() {
            self.edit_compare_error =
                Some("请先在下面的仓库多余文件列表里勾选要删除的文件。".into());
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let log_path = match store::write_delete_log(&full, &paths) {
            Ok(p) => p,
            Err(e) => {
                self.edit_error = Some(format!("{}，为安全起见没有执行删除。", e));
                return;
            }
        };
        self.edit_delete_log = Some(log_path);
        let total = paths.len();
        self.edit_mtime_invalidate_paths = paths.clone();
        self.edit_mtime_invalidate_folders.clear();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_delete_pending = None;
        self.edit_delete_missing_confirm = false;
        self.edit_status = format!("正在删除仓库里 {} 个本地文件夹已经没有的文件…", total);
        let cancel = Arc::new(AtomicBool::new(false));
        self.edit_cancel = Some(cancel.clone());
        self.edit_cancel_requested = false;
        self.edit_work_kind = EditWorkKind::Delete;
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            if cancel.load(Ordering::Relaxed) {
                let _ = tx.send(EditMsg::DeleteCancelled {
                    done: 0,
                    total,
                    folder: None,
                    single_file: None,
                });
                ctx2.request_repaint();
                return;
            }
            let res: Result<String, String> = if total == 1 {
                let path = &paths[0];
                if single_sha.trim().is_empty() {
                    Err(format!(
                        "读取仓库里「{}」的版本信息失败，请点「主动扫描对比」重试。",
                        path
                    ))
                } else {
                    let msg = format!("删除本地已不存在的文件 {}（GitHub 一键发布）", path);
                    github::delete_repo_file(&token, &full, path, &branch, &single_sha, &msg)
                        .map(|_| "已删除仓库里 1 个本地文件夹已经没有的文件。".to_string())
                }
            } else {
                let _ = tx.send(EditMsg::Progress(format!(
                    "正在删除仓库里 {} 个本地文件夹已经没有的文件（合并为一次提交）…",
                    total
                )));
                ctx2.request_repaint();
                let msg = format!(
                    "删除 {} 个本地文件夹已经不存在的文件（GitHub 一键发布）",
                    total
                );
                github::commit_deletions(&token, &full, &branch, &paths, &msg).map(|_| {
                    format!(
                        "已删除仓库里 {} 个本地文件夹已经没有的文件（已合并为一次提交）。",
                        total
                    )
                })
            };
            match res {
                Ok(msg) => {
                    let _ = tx.send(EditMsg::Deleted(Ok(msg)));
                }
                Err(e) if e == github::CANCELLED_ERROR => {
                    let _ = tx.send(EditMsg::DeleteCancelled {
                        done: 0,
                        total,
                        folder: None,
                        single_file: None,
                    });
                }
                Err(e) => {
                    let _ = tx.send(EditMsg::Deleted(Err(e)));
                }
            }
            ctx2.request_repaint();
        });
    }

    fn clear_edit_cancel(&mut self) {
        self.edit_cancel = None;
        self.edit_cancel_requested = false;
        self.edit_work_kind = EditWorkKind::Other;
    }

    fn edit_repo_full_name(&self) -> Option<String> {
        let user = self.github_user.as_ref()?;
        let repo = self.edit_repo_name.trim();
        if repo.is_empty() {
            return None;
        }
        Some(format!("{}/{}", user, repo))
    }

    fn start_load_edit_dir(&mut self, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            self.edit_error = Some("请先选择要编辑的 GitHub 仓库。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let path = self.edit_path.clone();
        let branch = self.edit_branch.clone();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_delete_pending = None;
        self.edit_status = "正在读取仓库文件列表…".into();
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::get_repo_dir(&token, &full, &path, &branch);
            let _ = tx.send(EditMsg::Dir(res));
            ctx2.request_repaint();
        });
    }

    /// 搜索时按需读取仓库全部文件（Git Trees 接口一次取回），支持查找子文件夹里的文件
    fn edit_tree_key_now(&self) -> String {
        let full = self.edit_repo_full_name().unwrap_or_default();
        format!("{}|{}", full, self.edit_branch.trim()).to_lowercase()
    }

    fn start_fetch_edit_tree(&mut self, ctx: &egui::Context) {
        if self.edit_tree_loading {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            return;
        }
        let branch = self.edit_branch.clone();
        let key = self.edit_tree_key_now();
        self.edit_tree_key = key.clone();
        self.edit_tree_loading = true;
        self.edit_tree_error = None;
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let result = github::get_repo_tree_files(&token, &full, &branch).map(|map| {
                let mut files: Vec<github::RepoTreeFile> = map.into_values().collect();
                files.sort_by(|a, b| a.path.to_lowercase().cmp(&b.path.to_lowercase()));
                files
            });
            let _ = tx.send(EditMsg::Tree { key, result });
            ctx2.request_repaint();
        });
    }

    /// 后台读取当前目录里每个文件的最后提交时间（有缓存，不重复请求）。
    fn start_fetch_edit_mtimes(&mut self, ctx: &egui::Context) {
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            return;
        }
        let branch = self.edit_branch.clone();
        let mut jobs: Vec<(String, String)> = Vec::new();
        for e in self.edit_entries.iter().filter(|e| !e.is_dir) {
            let key = format!("{}:{}", full.to_lowercase(), e.path.to_lowercase());
            if !self.edit_mtime_cache.contains_key(&key) && !self.edit_mtime_pending.contains(&key) {
                self.edit_mtime_pending.insert(key.clone());
                jobs.push((key, e.path.clone()));
            }
        }
        if jobs.is_empty() {
            return;
        }
        // 按设置里的上传并发数同时读取多个文件的最后提交时间（最多 6 路），
        // 不再一个文件一个文件排队等，文件多时能快很多。
        let workers = self.settings.upload_workers.clamp(2, 6).min(jobs.len());
        let generation = *self
            .edit_mtime_generations
            .get(&full.to_lowercase())
            .unwrap_or(&0);
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let token = token.as_str();
            let full = full.as_str();
            let branch = branch.as_str();
            std::thread::scope(|scope| {
                for w in 0..workers {
                    let chunk: Vec<(String, String)> = jobs
                        .iter()
                        .skip(w)
                        .step_by(workers)
                        .cloned()
                        .collect();
                    let tx = tx.clone();
                    let ctx = ctx2.clone();
                    scope.spawn(move || {
                        for (key, path) in chunk {
                            let secs =
                                github::get_path_last_commit_time(token, full, &path, branch)
                                    .ok()
                                    .flatten();
                            let _ = tx.send(EditMsg::Mtime {
                                key,
                                secs,
                                generation,
                            });
                            ctx.request_repaint();
                        }
                    });
                }
            });
        });
    }

    /// 只清掉本次被修改/上传/删除的文件（或整个被删除文件夹里）的时间缓存，
    /// 当前仓库里没动过的文件继续使用缓存，不重复请求。
    fn invalidate_edit_mtime_paths(&mut self, paths: &[String], folders: &[String]) {
        if paths.is_empty() && folders.is_empty() {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let prefix = format!("{}:", full.to_lowercase());
        for p in paths {
            let key = format!(
                "{}{}",
                prefix,
                p.trim().trim_matches('/').to_lowercase()
            );
            self.edit_mtime_cache.remove(&key);
            self.edit_mtime_pending.remove(&key);
        }
        for folder in folders {
            let f = folder.trim().trim_matches('/').to_lowercase();
            if f.is_empty() {
                continue;
            }
            let fp = format!("{}{}/", prefix, f);
            self.edit_mtime_cache.retain(|k, _| !k.starts_with(&fp));
            self.edit_mtime_pending.retain(|k| !k.starts_with(&fp));
        }
        // 受影响文件在修改前发出的旧请求结果直接丢弃；重新加载目录时再读取新时间
        self.edit_mtime_pending.retain(|k| !k.starts_with(&prefix));
        let repo_key = full.to_lowercase();
        let gen = self.edit_mtime_generations.entry(repo_key).or_insert(0);
        *gen = gen.wrapping_add(1);
    }

    /// 保存、上传或删除成功后，清掉当前仓库旧的时间缓存，让文件列表重新读取最新时间
    fn invalidate_edit_mtime_cache_for_current_repo(&mut self) {
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let prefix = format!("{}:", full.to_lowercase());
        self.edit_mtime_cache.retain(|k, _| !k.starts_with(&prefix));
        self.edit_mtime_pending.retain(|k| !k.starts_with(&prefix));
        let repo_key = full.to_lowercase();
        let gen = self.edit_mtime_generations.entry(repo_key).or_insert(0);
        *gen = gen.wrapping_add(1);
    }

    fn start_open_edit_file(&mut self, path: String, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            self.edit_error = Some("请先选择要编辑的 GitHub 仓库。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_delete_pending = None;
        self.edit_status = format!("正在读取文件「{}」…", path);
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::get_repo_file(&token, &full, &path, &branch).map(|fc| (path, fc));
            let _ = tx.send(EditMsg::File(res));
            ctx2.request_repaint();
        });
    }

    /// 保存前先向 GitHub 查一次远端文件当前的 sha：
    /// 没变就直接保存；被改过就弹出冲突提示，让用户选择覆盖、重新加载或取消。
    fn start_save_edit_file(&mut self, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(file) = self.edit_file.clone() else {
            return;
        };
        let Some(full) = self.edit_repo_full_name() else {
            self.edit_error = Some("请先选择要编辑的 GitHub 仓库。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let path = file.path.clone();
        let content = file.content.into_bytes();
        let opened_sha = file.sha.clone();
        let msg = if file.commit_msg.trim().is_empty() {
            format!("编辑 {}（GitHub 一键发布）", path)
        } else {
            file.commit_msg.trim().to_string()
        };
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_save_conflict = None;
        self.edit_status = "正在检查远端文件是否被改过…".into();
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let remote_sha = match github::get_file_sha(&token, &full, &path, &branch) {
                Ok(v) => v,
                Err(e) => {
                    let _ = tx.send(EditMsg::Saved(Err(format!(
                        "保存前检查远端文件失败：{}",
                        e
                    ))));
                    ctx2.request_repaint();
                    return;
                }
            };
            let opened = opened_sha.clone().unwrap_or_default();
            let remote_now = remote_sha.clone().unwrap_or_default();
            if remote_now != opened {
                let _ = tx.send(EditMsg::SaveConflict {
                    path,
                    remote_sha,
                });
                ctx2.request_repaint();
                return;
            }
            self_put_edit_file_worker(&tx, &ctx2, &token, &full, &path, &branch, &content, opened_sha.as_deref(), &msg);
        });
    }

    /// 用户在冲突提示里选择「用我的版本覆盖」：带着远端最新的 sha 再保存一次。
    fn start_save_edit_file_force(
        &mut self,
        ctx: &egui::Context,
        remote_sha: Option<String>,
    ) {
        if self.edit_working {
            return;
        }
        let Some(file) = self.edit_file.clone() else {
            return;
        };
        let Some(full) = self.edit_repo_full_name() else {
            self.edit_error = Some("请先选择要编辑的 GitHub 仓库。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let path = file.path.clone();
        let content = file.content.into_bytes();
        let msg = if file.commit_msg.trim().is_empty() {
            format!("编辑 {}（GitHub 一键发布）", path)
        } else {
            file.commit_msg.trim().to_string()
        };
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_save_conflict = None;
        self.edit_status = "正在覆盖保存到 GitHub…".into();
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            self_put_edit_file_worker(
                &tx,
                &ctx2,
                &token,
                &full,
                &path,
                &branch,
                &content,
                remote_sha.as_deref(),
                &msg,
            );
        });
    }

    /// 批量删除「编辑仓库文件」列表里勾选的文件和文件夹。
    /// targets 里每项是 (路径, 文件 sha, 是否文件夹)；选中的文件夹会递归收集里面的全部文件一起删除。
    fn start_delete_edit_selected(
        &mut self,
        targets: Vec<(String, String, bool)>,
        ctx: &egui::Context,
    ) {
        if self.edit_working || targets.is_empty() {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let mut dirs: Vec<String> = Vec::new();
        let mut direct_files: Vec<(String, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for (raw_path, sha, is_dir) in targets {
            let path = raw_path.trim().trim_matches('/').to_string();
            if path.is_empty() || !seen_keys.insert(path.to_lowercase()) {
                continue;
            }
            if is_dir {
                dirs.push(path);
            } else if !sha.trim().is_empty() {
                direct_files.push((path, sha));
            }
        }
        if dirs.is_empty() && direct_files.is_empty() {
            self.edit_error = Some("选中的项里没有可删除的文件。".into());
            return;
        }
        self.edit_mtime_invalidate_paths = direct_files.iter().map(|(p, _)| p.clone()).collect();
        self.edit_mtime_invalidate_folders = dirs.clone();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_delete_pending = None;
        self.edit_bulk_delete_confirm = false;
        self.edit_status = if dirs.is_empty() {
            "正在准备删除选中的文件…".to_string()
        } else {
            format!("正在读取选中的 {} 个文件夹里的文件…", dirs.len())
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.edit_cancel = Some(cancel.clone());
        self.edit_cancel_requested = false;
        self.edit_work_kind = EditWorkKind::Delete;
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let mut cancel_done = 0usize;
            let mut cancel_total = 0usize;
            let res = (|| -> Result<String, String> {
                // 一次请求读取整个仓库的文件树：选中的文件夹按路径前缀一次收集完里面的全部文件
                // （不再递归逐个目录、逐个文件发请求），再合并成一次提交删除，速度会快很多。
                let tree = github::get_repo_tree_files(&token, &full, &branch)
                    .map_err(|e| format!("读取仓库文件列表失败：{}", e))?;
                let folder_prefixes: Vec<String> = dirs
                    .iter()
                    .map(|d| format!("{}/", d.trim_end_matches('/').to_lowercase()))
                    .collect();
                let direct_keys: HashSet<String> =
                    direct_files.iter().map(|(p, _)| p.to_lowercase()).collect();
                let mut paths: Vec<String> = tree
                    .values()
                    .filter(|f| {
                        let key = f.path.to_lowercase();
                        direct_keys.contains(&key)
                            || folder_prefixes.iter().any(|pre| key.starts_with(pre.as_str()))
                    })
                    .map(|f| f.path.clone())
                    .collect();
                paths.sort();
                paths.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
                let total = paths.len();
                if total == 0 {
                    return Ok("选中的内容里没有可删除的文件（可能已经在 GitHub 上删掉了，Git 仓库也不保存空文件夹）。".to_string());
                }
                // 删除前先导出操作记录（清单 + 时间 + 仓库），导出失败就不删除
                let log_path = store::write_delete_log(&full, &paths)
                    .map_err(|e| format!("{}，为安全起见没有执行删除。", e))?;
                let _ = tx.send(EditMsg::DeleteLog(log_path));
                ctx2.request_repaint();
                cancel_total = total;
                if cancel.load(Ordering::Relaxed) {
                    return Err(github::CANCELLED_ERROR.into());
                }
                let _ = tx.send(EditMsg::Progress(format!(
                    "正在一次性删除选中的 {} 个文件…",
                    total
                )));
                ctx2.request_repaint();
                let msg = format!("删除选中的 {} 个文件（GitHub 一键发布）", total);
                github::commit_deletions(&token, &full, &branch, &paths, &msg)?;
                cancel_done = total;
                Ok(format!(
                    "已删除勾选的内容，共删除 {} 个文件（已合并为一次提交，速度更快）。",
                    total
                ))
            })();
            match res {
                Ok(msg) => {
                    let _ = tx.send(EditMsg::Deleted(Ok(msg)));
                }
                Err(e) if e == github::CANCELLED_ERROR => {
                    let _ = tx.send(EditMsg::DeleteCancelled {
                        done: cancel_done,
                        total: cancel_total,
                        folder: None,
                        single_file: None,
                    });
                }
                Err(e) => {
                    let _ = tx.send(EditMsg::Deleted(Err(e)));
                }
            }
            ctx2.request_repaint();
        });
    }

    #[allow(dead_code)]
    fn start_delete_edit_file(&mut self, path: String, sha: String, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let msg = format!("删除 {}（GitHub 一键发布）", path);
        let log_path = match store::write_delete_log(&full, std::slice::from_ref(&path)) {
            Ok(p) => p,
            Err(e) => {
                self.edit_error = Some(format!("{}，为安全起见没有执行删除。", e));
                return;
            }
        };
        self.edit_delete_log = Some(log_path);
        self.edit_mtime_invalidate_paths = vec![path.clone()];
        self.edit_mtime_invalidate_folders.clear();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_delete_pending = None;
        self.edit_status = format!("正在删除「{}」…", path);
        let cancel = Arc::new(AtomicBool::new(false));
        self.edit_cancel = Some(cancel.clone());
        self.edit_cancel_requested = false;
        self.edit_work_kind = EditWorkKind::Delete;
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            if cancel.load(Ordering::Relaxed) {
                let _ = tx.send(EditMsg::DeleteCancelled {
                    done: 0,
                    total: 1,
                    folder: None,
                    single_file: Some(path.clone()),
                });
                ctx2.request_repaint();
                return;
            }
            let res = github::delete_repo_file(&token, &full, &path, &branch, &sha, &msg)
                .map(|_| "已删除文件。".to_string());
            let _ = tx.send(EditMsg::Deleted(res));
            ctx2.request_repaint();
        });
    }

    /// 删除整个仓库文件夹：逐个删除里面的文件（Git 不保存空文件夹，文件删完文件夹就消失）
    #[allow(dead_code)]
    fn start_delete_edit_folder(&mut self, folder: String, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let folder = folder.trim().trim_matches('/').to_string();
        if folder.is_empty() {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        self.edit_mtime_invalidate_paths.clear();
        self.edit_mtime_invalidate_folders = vec![folder.clone()];
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_delete_pending = None;
        self.edit_status = format!("正在读取文件夹「{}」里的文件…", folder);
        let cancel = Arc::new(AtomicBool::new(false));
        self.edit_cancel = Some(cancel.clone());
        self.edit_cancel_requested = false;
        self.edit_work_kind = EditWorkKind::Delete;
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let mut cancel_done = 0usize;
            let mut cancel_total = 0usize;
            let res = (|| -> Result<String, String> {
                let mut dirs: Vec<String> = vec![folder.clone()];
                let mut files: Vec<(String, String)> = Vec::new();
                while let Some(dir) = dirs.pop() {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(github::CANCELLED_ERROR.into());
                    }
                    let entries = github::get_repo_dir(&token, &full, &dir, &branch)
                        .map_err(|e| format!("读取文件夹「{}」里的文件失败：{}", dir, e))?;
                    for entry in entries {
                        if entry.is_dir {
                            dirs.push(entry.path);
                        } else if !entry.sha.trim().is_empty() {
                            files.push((entry.path, entry.sha));
                        }
                    }
                }
                let total = files.len();
                let paths: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
                // 删除前先导出操作记录（清单 + 时间 + 仓库），导出失败就不删除
                let log_path = store::write_delete_log(&full, &paths).map_err(|e| {
                    format!("{}，为安全起见没有执行删除。", e)
                })?;
                let _ = tx.send(EditMsg::DeleteLog(log_path));
                ctx2.request_repaint();
                cancel_total = total;
                let mut deleted = 0usize;
                for (i, (path, sha)) in files.iter().enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(github::CANCELLED_ERROR.into());
                    }
                    let _ = tx.send(EditMsg::Progress(format!(
                        "正在删除 {}／{}：{}",
                        i + 1,
                        total,
                        path
                    )));
                    ctx2.request_repaint();
                    let msg = format!("删除文件夹 {} 里的 {}（GitHub 一键发布）", folder, path);
                    if let Err(e) =
                        github::delete_repo_file(&token, &full, path, &branch, sha, &msg)
                    {
                        let note = if deleted > 0 {
                            format!("（之前已删除 {} 个文件）", deleted)
                        } else {
                            String::new()
                        };
                        return Err(format!("删除「{}」失败{}：{}", path, note, e));
                    }
                    deleted += 1;
                    cancel_done = deleted;
                }
                Ok(format!(
                    "已删除文件夹「{}」，共删除 {} 个文件。",
                    folder, deleted
                ))
            })();
            match res {
                Ok(msg) => {
                    let _ = tx.send(EditMsg::Deleted(Ok(msg)));
                }
                Err(e) if e == github::CANCELLED_ERROR => {
                    let _ = tx.send(EditMsg::DeleteCancelled {
                        done: cancel_done,
                        total: cancel_total,
                        folder: Some(folder.clone()),
                        single_file: None,
                    });
                }
                Err(e) => {
                    let _ = tx.send(EditMsg::Deleted(Err(e)));
                }
            }
            ctx2.request_repaint();
        });
    }

    /// 新建文件夹：Git 仓库不能保存空文件夹，所以在里面放一个 .gitkeep 占位文件
    fn start_create_edit_folder(&mut self, folder: String, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let folder = folder.trim().trim_matches('/').to_string();
        if folder.is_empty()
            || folder
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            self.edit_error = Some("文件夹路径格式不对，应该像 docs/截图 这样。".into());
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            self.edit_error = Some("请先选择要编辑的 GitHub 仓库。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        let placeholder = format!("{}/.gitkeep", folder);
        let msg = format!("新建文件夹 {}（GitHub 一键发布）", folder);
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_delete_pending = None;
        self.edit_status = format!("正在新建文件夹「{}」…", folder);
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = match github::put_repo_file(
                &token,
                &full,
                &placeholder,
                &branch,
                b"\n",
                None,
                &msg,
            ) {
                Ok(()) => Ok(folder.clone()),
                Err(e) => {
                    if e.contains("同名文件") {
                        Err(format!("文件夹「{}」已经存在。", folder))
                    } else {
                        Err(format!("新建文件夹「{}」失败：{}", folder, e))
                    }
                }
            };
            let _ = tx.send(EditMsg::FolderCreated(res));
            ctx2.request_repaint();
        });
    }

    fn start_upload_edit_files(&mut self, files: Vec<PathBuf>, ctx: &egui::Context) {
        if self.edit_working || files.is_empty() {
            return;
        }
        if self.edit_repo_full_name().is_none() {
            return;
        }
        if self.token_input.trim().is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let dir = self.edit_path.trim().trim_matches('/').to_string();
        let entries = self.edit_entries.clone();
        let mut tasks: Vec<UploadTask> = Vec::new();
        for p in files {
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
                continue;
            };
            // 仓库识别文件只留在本地用于关联仓库，不手动上传到 GitHub
            if name.eq_ignore_ascii_case(store::REPO_MARKER_FILE) {
                continue;
            }
            let target = if dir.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", dir, name)
            };
            let existing = entries
                .iter()
                .find(|e| !e.is_dir && e.path.eq_ignore_ascii_case(&target))
                .map(|e| e.sha.clone())
                .filter(|s| !s.trim().is_empty());
            tasks.push(UploadTask {
                target,
                local: p,
                sha: existing,
                overwrite_ok: false,
            });
        }
        if tasks.is_empty() {
            return;
        }
        self.start_check_overwrite(tasks, None, ctx);
    }

    /// 上传本地整个文件夹：把里面的文件按原来的子文件夹结构传到当前仓库文件夹下
    fn start_upload_edit_folder(&mut self, folder: PathBuf, ctx: &egui::Context) {
        if self.edit_working {
            return;
        }
        let Some(folder_name) = folder
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.trim().is_empty())
        else {
            self.edit_error = Some("请选择一个本地文件夹再上传。".into());
            return;
        };
        let Some(_full) = self.edit_repo_full_name() else {
            return;
        };
        if self.token_input.trim().is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let files = match collect_local_folder_files(&folder) {
            Ok(f) => f,
            Err(e) => {
                self.edit_error = Some(e);
                return;
            }
        };
        if files.is_empty() {
            self.edit_error = Some(format!(
                "文件夹「{}」里没有可上传的文件（空文件夹不会上传）。",
                folder_name
            ));
            return;
        }
        let dir = self.edit_path.trim().trim_matches('/').to_string();
        let entries = self.edit_entries.clone();
        let mut tasks: Vec<UploadTask> = Vec::new();
        for p in files {
            let meta = match std::fs::metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    self.edit_error = Some(format!("读不到本地文件「{}」：{}", p.display(), e));
                    return;
                }
            };
            if meta.len() > 100 * 1024 * 1024 {
                self.edit_error = Some(format!(
                    "文件「{}」超过 100MB，文件夹没有上传（一个文件都没有传）。请把这个大文件移出文件夹后再试。",
                    p.display()
                ));
                return;
            }
            let rel = match p.strip_prefix(&folder) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            if rel_str.is_empty() {
                continue;
            }
            let target = if dir.is_empty() {
                format!("{}/{}", folder_name, rel_str)
            } else {
                format!("{}/{}/{}", dir, folder_name, rel_str)
            };
            let existing = entries
                .iter()
                .find(|e| !e.is_dir && e.path.eq_ignore_ascii_case(&target))
                .map(|e| e.sha.clone())
                .filter(|s| !s.trim().is_empty());
            tasks.push(UploadTask {
                target,
                local: p,
                sha: existing,
                overwrite_ok: false,
            });
        }
        if tasks.is_empty() {
            self.edit_error = Some("这个文件夹里没有可上传的文件。".into());
            return;
        }
        self.start_check_overwrite(tasks, Some(folder_name), ctx);
    }

    /// 上传前先查一次仓库里全部文件路径：有同名文件就停下来让用户确认覆盖，没有就直接上传
    fn start_check_overwrite(
        &mut self,
        tasks: Vec<UploadTask>,
        folder_name: Option<String>,
        ctx: &egui::Context,
    ) {
        if self.edit_working || tasks.is_empty() {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_work_kind = EditWorkKind::CheckOverwrite;
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_delete_pending = None;
        self.edit_pending_upload = None;
        self.edit_retry = None;
        self.edit_status = "正在检查仓库里已有文件（同名/内容是否相同）…".into();
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::get_repo_tree_files(&token, &full, &branch).map(|tree| {
                let mut overwrites = Vec::new();
                let mut unchanged = 0usize;
                let mut kept: Vec<UploadTask> = Vec::new();
                for mut t in tasks {
                    let rf = tree.get(&t.target.to_lowercase());
                    if let Some(rf) = rf {
                        // 本地计算 Git blob sha，和仓库已有文件完全一样就跳过，不重复上传
                        if let Ok(bytes) = std::fs::read(&t.local) {
                            if github::git_blob_sha(&bytes) == rf.sha {
                                unchanged += 1;
                                continue;
                            }
                        }
                        t.sha = Some(rf.sha.clone());
                        t.overwrite_ok = true;
                        overwrites.push(t.target.clone());
                    } else if t
                        .sha
                        .as_ref()
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)
                    {
                        t.overwrite_ok = true;
                        overwrites.push(t.target.clone());
                    }
                    kept.push(t);
                }
                OverwriteCheckResult {
                    tasks: kept,
                    folder_name,
                    overwrites,
                    unchanged,
                }
            });
            let _ = tx.send(EditMsg::OverwriteCheck(res));
            ctx2.request_repaint();
        });
    }

    fn start_upload_tasks(
        &mut self,
        tasks: Vec<UploadTask>,
        folder_name: Option<String>,
        ctx: &egui::Context,
        mode: UploadMode,
    ) {
        if self.edit_working || tasks.is_empty() {
            return;
        }
        let Some(full) = self.edit_repo_full_name() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.edit_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let branch = self.edit_branch.clone();
        self.edit_working = true;
        self.clear_edit_cancel();
        self.edit_error = None;
        self.edit_notice = None;
        self.edit_cancelled_note = None;
        self.edit_delete_pending = None;
        self.edit_pending_upload = None;
        self.edit_retry = None;
        let cancel = Arc::new(AtomicBool::new(false));
        self.edit_cancel = Some(cancel.clone());
        self.edit_cancel_requested = false;
        self.edit_work_kind = EditWorkKind::Upload;
        let total = tasks.len();
        // 记住这次上传涉及哪些文件，成功后只清这些文件的时间缓存
        self.edit_mtime_invalidate_paths =
            tasks.iter().map(|t| t.target.clone()).collect();
        self.edit_mtime_invalidate_folders.clear();
        let use_batch = total > 1;
        self.edit_status = match mode {
            UploadMode::Replace => {
                format!("正在用本地新文件替换仓库里的旧文件（0/{}）…", total)
            }
            UploadMode::AddNew => {
                format!("正在把本地新文件添加到仓库（0/{}）…", total)
            }
            UploadMode::Normal => match &folder_name {
                Some(name) => format!("正在上传文件夹「{}」（0/{}）…", name, total),
                None => format!("正在上传（0/{}）…", total),
            },
        };
        let tx = self.edit_tx.clone();
        let ctx2 = ctx.clone();
        let folder_for_msg = folder_name.clone();
        let mode_text = match mode {
            UploadMode::Replace => "替换",
            UploadMode::AddNew => "添加新文件",
            UploadMode::Normal => "普通上传",
        };
        diag::log(
            "上传",
            &format!(
                "编辑仓库上传开始：仓库 {}，分支 {}，模式 {}，共 {} 个文件",
                full, branch, mode_text, total
            ),
        );
        std::thread::spawn(move || {
            let mut queue: VecDeque<UploadTask> = tasks.into();
            let mut count = 0usize;
            let mut skipped_same = 0usize;

            if use_batch {
                // 多个文件：先把每个文件上传成 Git blob，最后一次性合并成一次提交，
                // 比逐个文件调用 Contents API 快，提交记录也更干净（只有一条提交）。
                let mut completed: Vec<UploadTask> = Vec::new();
                let mut blob_entries: Vec<(String, String)> = Vec::new();
                while let Some(task) = queue.pop_front() {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = tx.send(EditMsg::UploadCancelled {
                            done: 0,
                            total,
                            folder_name: folder_for_msg.clone(),
                        });
                        ctx2.request_repaint();
                        return;
                    }
                    let _ = tx.send(EditMsg::Progress(format!(
                        "正在上传 {}／{}：{}",
                        count + 1,
                        total,
                        task.target
                    )));
                    ctx2.request_repaint();
                    let bytes = match std::fs::read(&task.local) {
                        Ok(b) => b,
                        Err(e) => {
                            let mut remaining = vec![task.clone()];
                            remaining.extend(queue.into_iter());
                            let _ = tx.send(EditMsg::UploadFailed {
                                error: format!("读不到本地文件「{}」：{}", task.local.display(), e),
                                remaining,
                                folder_name: folder_for_msg.clone(),
                                uploaded: completed.len(),
                                total,
                            });
                            ctx2.request_repaint();
                            return;
                        }
                    };
                    if bytes.len() > 100 * 1024 * 1024 {
                        let mut remaining = vec![task.clone()];
                        remaining.extend(queue.into_iter());
                        let _ = tx.send(EditMsg::UploadFailed {
                            error: format!(
                                "文件「{}」超过 100MB，GitHub 不允许直接上传这么大的文件。",
                                task.local.display()
                            ),
                            remaining,
                            folder_name: folder_for_msg.clone(),
                            uploaded: completed.len(),
                            total,
                        });
                        ctx2.request_repaint();
                        return;
                    }
                    // 如果仓库里已有同名文件且内容哈希完全一样，直接跳过，不重复上传
                    if let Some(existing_sha) = task
                        .sha
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if github::git_blob_sha(&bytes).eq_ignore_ascii_case(existing_sha) {
                            skipped_same += 1;
                            count += 1;
                            continue;
                        }
                    }
                    match github::create_blob(&token, &full, &bytes) {
                        Ok(sha) => {
                            blob_entries.push((task.target.clone(), sha));
                            completed.push(task);
                            count += 1;
                        }
                        Err(e) => {
                            let mut remaining = vec![task.clone()];
                            remaining.extend(queue.into_iter());
                            // 失败前已经上传好的文件：尝试先合并提交一次，保留已完成进度，
                            // 这样重试时只需要重试失败的文件和后面的文件。
                            if !blob_entries.is_empty() {
                                let msg = format!(
                                    "上传 {} 个文件（GitHub 一键发布）",
                                    blob_entries.len()
                                );
                                match github::commit_blobs(
                                    &token,
                                    &full,
                                    &branch,
                                    &blob_entries,
                                    &msg,
                                ) {
                                    Ok(_) => {
                                        let _ = tx.send(EditMsg::UploadFailed {
                                            error: format!("上传「{}」失败：{}", task.target, e),
                                            remaining,
                                            folder_name: folder_for_msg.clone(),
                                            uploaded: completed.len(),
                                            total,
                                        });
                                        ctx2.request_repaint();
                                        return;
                                    }
                                    Err(ce) => {
                                        let mut all = completed;
                                        all.extend(remaining);
                                        let _ = tx.send(EditMsg::UploadFailed {
                                            error: format!(
                                                "上传「{}」失败：{}；另外保存已上传文件时也失败：{}",
                                                task.target, e, ce
                                            ),
                                            remaining: all,
                                            folder_name: folder_for_msg.clone(),
                                            uploaded: 0,
                                            total,
                                        });
                                        ctx2.request_repaint();
                                        return;
                                    }
                                }
                            } else {
                                let _ = tx.send(EditMsg::UploadFailed {
                                    error: format!("上传「{}」失败：{}", task.target, e),
                                    remaining,
                                    folder_name: folder_for_msg.clone(),
                                    uploaded: 0,
                                    total,
                                });
                                ctx2.request_repaint();
                                return;
                            }
                        }
                    }
                }
                let uploaded_count = blob_entries.len();
                let skipped_note = if skipped_same > 0 {
                    format!("，另外跳过 {} 个内容没有变化的文件", skipped_same)
                } else {
                    String::new()
                };
                if uploaded_count == 0 {
                    let ok_msg = if skipped_same > 0 {
                        format!(
                            "检查完成：有 {} 个文件内容和仓库里完全一样，已自动跳过上传。",
                            skipped_same
                        )
                    } else {
                        "没有需要上传的文件。".to_string()
                    };
                    let _ = tx.send(EditMsg::Uploaded(Ok(ok_msg)));
                    ctx2.request_repaint();
                    return;
                }
                if uploaded_count > 1 {
                    let _ = tx.send(EditMsg::Progress(format!(
                        "正在合并提交（共 {} 个文件）…",
                        uploaded_count
                    )));
                    ctx2.request_repaint();
                }
                let commit_msg = match mode {
                    UploadMode::Replace => {
                        format!("用本地新文件替换 {} 个文件（GitHub 一键发布）", uploaded_count)
                    }
                    UploadMode::AddNew => {
                        format!("添加 {} 个本地新文件（GitHub 一键发布）", uploaded_count)
                    }
                    UploadMode::Normal => match folder_for_msg {
                        Some(ref name) => {
                            format!("上传文件夹 {}（{} 个文件，GitHub 一键发布）", name, uploaded_count)
                        }
                        None => format!("上传 {} 个文件（GitHub 一键发布）", uploaded_count),
                    },
                };
                if let Err(e) =
                    github::commit_blobs(&token, &full, &branch, &blob_entries, &commit_msg)
                {
                    let _ = tx.send(EditMsg::UploadFailed {
                        error: format!("文件内容已上传，但合并提交失败：{}", e),
                        remaining: completed,
                        folder_name: folder_for_msg.clone(),
                        uploaded: 0,
                        total,
                    });
                    ctx2.request_repaint();
                    return;
                }
                let ok_msg = match mode {
                    UploadMode::Replace => format!(
                        "已用本地新文件替换仓库里的 {} 个旧文件（已合并为一次提交）{}。",
                        uploaded_count, skipped_note
                    ),
                    UploadMode::AddNew => format!(
                        "已把 {} 个本地新文件添加到仓库（已合并为一次提交）{}。",
                        uploaded_count, skipped_note
                    ),
                    UploadMode::Normal => match folder_for_msg {
                        Some(ref name) => format!(
                            "已上传文件夹「{}」，共 {} 个文件（已合并为一次提交）{}。",
                            name, uploaded_count, skipped_note
                        ),
                        None => format!(
                            "已上传 {} 个文件（已合并为一次提交）{}。",
                            uploaded_count, skipped_note
                        ),
                    },
                };
                let _ = tx.send(EditMsg::Uploaded(Ok(ok_msg)));
                ctx2.request_repaint();
                return;
            }

            // 单个文件：走 Contents API（保持和网页版一样，按路径直接新建或覆盖）
            while let Some(task) = queue.pop_front() {
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(EditMsg::UploadCancelled {
                        done: count,
                        total,
                        folder_name: folder_for_msg.clone(),
                    });
                    ctx2.request_repaint();
                    return;
                }
                let _ = tx.send(EditMsg::Progress(format!(
                    "正在上传 {}／{}：{}",
                    count + 1,
                    total,
                    task.target
                )));
                ctx2.request_repaint();
                let bytes = match std::fs::read(&task.local) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = tx.send(EditMsg::UploadFailed {
                            error: format!("读不到本地文件「{}」：{}", task.local.display(), e),
                            remaining: vec![task.clone()],
                            folder_name: folder_for_msg.clone(),
                            uploaded: count,
                            total,
                        });
                        ctx2.request_repaint();
                        return;
                    }
                };
                if bytes.len() > 100 * 1024 * 1024 {
                    let _ = tx.send(EditMsg::UploadFailed {
                        error: format!(
                            "文件「{}」超过 100MB，GitHub 不允许直接上传这么大的文件。",
                            task.local.display()
                        ),
                        remaining: vec![task.clone()],
                        folder_name: folder_for_msg.clone(),
                        uploaded: count,
                        total,
                    });
                    ctx2.request_repaint();
                    return;
                }
                if let Some(existing_sha) = task
                    .sha
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if github::git_blob_sha(&bytes).eq_ignore_ascii_case(existing_sha) {
                        skipped_same += 1;
                        count += 1;
                        continue;
                    }
                }
                let msg = match mode {
                    UploadMode::Replace => {
                        format!("用本地新文件替换 {}（GitHub 一键发布）", task.target)
                    }
                    UploadMode::AddNew => {
                        format!("添加本地新文件 {}（GitHub 一键发布）", task.target)
                    }
                    UploadMode::Normal => format!("上传 {}（GitHub 一键发布）", task.target),
                };
                let mut result = github::put_repo_file(
                    &token,
                    &full,
                    &task.target,
                    &branch,
                    &bytes,
                    task.sha.as_deref(),
                    &msg,
                );
                // 只有用户已经确认过要覆盖这个同名文件，才自动查询旧 sha 并覆盖；
                // 没确认过的同名文件（例如检查之后才出现的）一律停下来提示，不自动覆盖。
                if let Some(first_err) = result.as_ref().err().cloned() {
                    if first_err.contains("同名文件") {
                        if task.overwrite_ok {
                            match github::get_file_sha(&token, &full, &task.target, &branch) {
                                Ok(Some(existing)) => {
                                    result = github::put_repo_file(
                                        &token,
                                        &full,
                                        &task.target,
                                        &branch,
                                        &bytes,
                                        Some(&existing),
                                        &msg,
                                    );
                                }
                                Ok(None) => {}
                                Err(e2) => {
                                    result = Err(format!(
                                        "{}（自动检查同名文件时出错：{}）",
                                        first_err, e2
                                    ));
                                }
                            }
                        } else {
                            result = Err(format!(
                                "上传时发现仓库里已有同名文件「{}」，为避免自动覆盖已停止。请重新上传并确认覆盖。",
                                task.target
                            ));
                        }
                    }
                }
                if let Err(e) = result {
                    let _ = tx.send(EditMsg::UploadFailed {
                        error: format!("上传「{}」失败：{}", task.target, e),
                        remaining: vec![task.clone()],
                        folder_name: folder_for_msg.clone(),
                        uploaded: count,
                        total,
                    });
                    ctx2.request_repaint();
                    return;
                }
                count += 1;
            }
            let uploaded_now = count.saturating_sub(skipped_same);
            let skipped_note = if skipped_same > 0 {
                format!("，跳过 {} 个内容没有变化的文件", skipped_same)
            } else {
                String::new()
            };
            let ok_msg = if uploaded_now == 0 && skipped_same > 0 {
                format!(
                    "检查完成：有 {} 个文件内容和仓库里完全一样，已自动跳过上传。",
                    skipped_same
                )
            } else {
                match mode {
                    UploadMode::Replace => format!(
                        "已用本地新文件替换仓库里的 {} 个旧文件{}。",
                        uploaded_now, skipped_note
                    ),
                    UploadMode::AddNew => format!(
                        "已把 {} 个本地新文件添加到仓库{}。",
                        uploaded_now, skipped_note
                    ),
                    UploadMode::Normal => match folder_for_msg {
                        Some(ref name) => format!(
                            "已上传文件夹「{}」，共 {} 个文件{}。",
                            name, uploaded_now, skipped_note
                        ),
                        None => format!(
                            "已上传 {} 个文件{}。",
                            uploaded_now, skipped_note
                        ),
                    },
                }
            };
            let _ = tx.send(EditMsg::Uploaded(Ok(ok_msg)));
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：从 GitHub 读取当前账号里已有的仓库列表，供用户直接选择
    fn start_fetch_repos(&mut self, ctx: &egui::Context) {
        if self.repos_loading {
            return;
        }
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.repos_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        self.repos_loading = true;
        self.repos_error = None;
        let tx = self.repos_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::list_user_repos(&token);
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    // 后台线程读取仓库最近一次 Release 的版本号和发布标题：
    // manual=true 是点击「按最新 Release 建议」，会连同发布标题一起更新；
    // manual=false 是进入第 5 步时自动参考上次标题填写，不打扰用户也不覆盖手动修改。
    fn start_fetch_latest_tag(&mut self, ctx: &egui::Context, manual: bool) {
        if self.latest_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            if manual {
                self.latest_error = Some("请先登录 GitHub。".into());
            }
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            if manual {
                self.latest_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            }
            return;
        }
        let repo_name = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(e) => {
                if manual {
                    self.latest_error = Some(format!("先选好仓库：{}", e));
                }
                return;
            }
        };
        self.latest_busy = true;
        self.auto_title_fetch_wanted = false;
        self.latest_note = None;
        self.latest_error = None;
        let full_name = format!("{}/{}", user, repo_name);
        let tx = self.latest_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::latest_release_summary(&token, &full_name);
            let _ = tx.send((manual, res));
            ctx2.request_repaint();
        });
    }

    /// 进入第 5 步（或换了仓库）时，自动读一次上次 Release 标题来填写发布标题
    fn maybe_start_auto_title_fetch(&mut self, ctx: &egui::Context) {
        if !self.auto_title_fetch_wanted || self.latest_busy {
            return;
        }
        if self.release_repo_name.trim().is_empty() || self.token_input.trim().is_empty() {
            return;
        }
        if github::validate_repo_name(&self.release_repo_name).is_err() {
            return;
        }
        self.auto_title_fetch_wanted = false;
        self.start_fetch_latest_tag(ctx, false);
    }

    /// 点击「读取本地最新版本」：重新读取已扫描本地文件夹里的项目配置文件，
    /// 用最新版本号更新版本标签（标题还是自动生成的时候一起同步）。
    fn apply_local_project_version(&mut self) {
        let Some(root) = self.report.as_ref().map(|r| r.root.clone()) else {
            self.latest_note = None;
            self.latest_error = Some("还没有扫描本地文件夹，请先在第 1 步选择并扫描软件文件夹。".into());
            return;
        };
        let Some((version, source)) = scanner::read_local_project_version(&root) else {
            self.latest_note = None;
            self.latest_error = Some(format!(
                "没有在本地文件夹 {} 里找到版本号（支持 Cargo.toml、package.json、pyproject.toml 等配置文件）。",
                root.display()
            ));
            return;
        };
        let ver = version.trim().trim_start_matches(['v', 'V']);
        if ver.is_empty() {
            self.latest_note = None;
            self.latest_error = Some(format!("{} 里的版本号是空的，请先填写版本号。", source));
            return;
        }
        let tag = format!("v{}", ver);
        let old_tag = self.release_tag.trim().to_string();
        let title_is_auto = self.release_title.trim().is_empty()
            || self.release_title == self.release_title_auto_value;
        self.release_tag = tag.clone();
        if title_is_auto {
            let title = if old_tag.is_empty() {
                self.default_release_title_for_tag(&tag)
            } else {
                release_title_from_previous(&self.release_title, &old_tag, &tag)
                    .unwrap_or_else(|| self.default_release_title_for_tag(&tag))
            };
            self.release_title = title.clone();
            self.release_title_auto_value = title;
        }
        self.latest_error = None;
        self.latest_note = Some(format!(
            "已读取本地最新版本 {}（来自 {}）。",
            tag, source
        ));
    }

    /// 没有上次 Release 标题可参考时，用扫描到的软件名 + 当前版本号兜底
    fn default_release_title_for_tag(&self, tag: &str) -> String {
        let project_name = self
            .report
            .as_ref()
            .and_then(|rep| {
                rep.project
                    .name
                    .clone()
                    .filter(|n| !n.trim().is_empty())
                    .or_else(|| {
                        rep.root
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                    })
            })
            .unwrap_or_else(|| "我的软件".to_string());
        let tag = tag.trim();
        if tag.is_empty() {
            project_name.trim().to_string()
        } else {
            format!("{} {}", project_name.trim(), tag)
        }
    }

    /// 第 5 步：当前勾选要作为 Release 附件上传的本地文件（扫描出来的附件 + 手动选择的附件）。
    fn release_selected_assets(&self) -> Vec<(String, PathBuf)> {
        let mut assets: Vec<(String, PathBuf)> = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        if let Some(rep) = self.report.as_ref() {
            let root = rep.root.clone();
            for e in release_candidates(rep) {
                if !self.release_selected.contains(&e.rel) {
                    continue;
                }
                let path = root.join(&e.rel);
                if seen_paths.insert(path_key(&path)) {
                    assets.push((e.rel.clone(), path));
                }
            }
        }
        for path in &self.release_manual_files {
            if !self.release_manual_selected.contains(&path_key(path)) {
                continue;
            }
            if seen_paths.insert(path_key(path)) {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.display().to_string());
                assets.push((name, path.clone()));
            }
        }
        assets
    }

    /// 生成当前「仓库 + 版本标签 + 勾选附件」的指纹，用来判断检测结果是否已经过期。
    fn release_dup_signature(&self, user: &str, assets: &[(String, PathBuf)]) -> String {
        let mut parts: Vec<String> = assets
            .iter()
            .map(|(label, path)| {
                let meta = std::fs::metadata(path).ok();
                let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let modified = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                format!("{}:{}:{}:{}", label, path_key(path), len, modified)
            })
            .collect();
        parts.sort();
        // 只跟账号、仓库和附件文件本身有关；改版本标签不需要重新计算一遍大文件 SHA-256
        format!(
            "{}|{}|{}",
            user.to_lowercase(),
            self.release_repo_name.trim().to_lowercase(),
            parts.join("|")
        )
    }

    /// 第 5 步：检测勾选的附件和仓库里往期 Release 的附件是否内容相同（不比较同名）。
    fn start_check_release_duplicates(&mut self, ctx: &egui::Context) {
        if self.release_dup_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.release_dup_error = Some("请先登录 GitHub，再检测。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.release_dup_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let repo_name = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(e) => {
                self.release_dup_error = Some(format!("先选好仓库：{}", e));
                self.release_dup_note = None;
                self.release_dup_matches.clear();
                self.release_dup_latest_lines.clear();
                return;
            }
        };
        let assets = self.release_selected_assets();
        let sig = self.release_dup_signature(&user, &assets);
        self.release_dup_sig = Some(sig.clone());
        self.release_dup_note = None;
        self.release_dup_error = None;
        self.release_dup_matches.clear();
        self.release_dup_latest_lines.clear();
        if assets.is_empty() {
            self.release_dup_note =
                Some("当前没有勾选任何要上传的附件。请先勾选安装包，再点检测。".into());
            return;
        }
        let full_name = format!("{}/{}", user, repo_name);
        self.release_dup_busy = true;
        let tx = self.release_dup_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::check_release_duplicates(&token, &full_name, &assets);
            let _ = tx.send((sig, res));
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：读取当前仓库已有的 Release 列表，供「已有 Release」管理区显示。
    fn start_fetch_releases(&mut self, ctx: &egui::Context) {
        let Some(user) = self.github_user.clone() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            return;
        }
        let repo = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(_) => {
                self.release_list.clear();
                self.release_list_loading = false;
                self.release_list_error = None;
                return;
            }
        };
        let full = format!("{}/{}", user, repo);
        self.release_list_loading = true;
        self.release_list_error = None;
        let tx = self.release_list_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::list_releases(&token, &full);
            let _ = tx.send((full, res));
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：读取仓库的分支列表和已有标签列表（用于选择目标分支和已有标签）
    fn start_fetch_release_refs(&mut self, ctx: &egui::Context) {
        if self.release_refs_loading {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            return;
        }
        let repo = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(_) => {
                self.release_branches.clear();
                self.release_tags.clear();
                self.release_refs_for.clear();
                self.release_refs_error = None;
                return;
            }
        };
        let full = format!("{}/{}", user, repo);
        self.release_refs_loading = true;
        self.release_refs_error = None;
        self.release_refs_for = full.clone();
        let tx = self.release_refs_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = (|| -> Result<(Vec<String>, Vec<String>), String> {
                let branches = github::list_repo_branches(&token, &full)?;
                let tags = github::list_repo_tags(&token, &full)?;
                Ok((branches, tags))
            })();
            let _ = tx.send((full, res));
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：删除已有 Release 里的某个附件。
    fn start_delete_release_asset(
        &mut self,
        ctx: &egui::Context,
        target: &github::ReleaseRecord,
        asset: &github::ReleaseAssetInfo,
    ) {
        if self.release_manage_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.release_manage_error = Some("请先登录 GitHub，再修改 Release 附件。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.release_manage_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let repo = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(e) => {
                self.release_manage_error = Some(format!("仓库名不正确：{}", e));
                return;
            }
        };
        let full = format!("{}/{}", user, repo);
        let asset_id = asset.id;
        let asset_name = asset.display_name().to_string();
        let tag = target.tag_name.clone();
        self.release_manage_busy = true;
        self.release_manage_error = None;
        self.release_manage_notice = None;
        let tx = self.release_manage_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::delete_release_asset(&token, &full, asset_id).map(|_| {
                format!("已删除 Release「{}」的附件「{}」。", tag, asset_name)
            });
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：给已有 Release 上传新附件；同名附件会先删掉旧附件再上传（替换）。
    fn start_upload_release_assets(
        &mut self,
        ctx: &egui::Context,
        target: &github::ReleaseRecord,
        files: Vec<PathBuf>,
    ) {
        if self.release_manage_busy || files.is_empty() {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.release_manage_error = Some("请先登录 GitHub，再上传附件。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.release_manage_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let repo = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(e) => {
                self.release_manage_error = Some(format!("仓库名不正确：{}", e));
                return;
            }
        };
        let full = format!("{}/{}", user, repo);
        let upload_url = if target.upload_url.trim().is_empty() {
            format!(
                "https://uploads.github.com/repos/{}/releases/{}/assets{{?name,label}}",
                full, target.id
            )
        } else {
            target.upload_url.clone()
        };
        let target_id = target.id;
        let tag = target.tag_name.clone();
        let existing_assets = target.assets.clone();
        self.release_manage_busy = true;
        self.release_manage_error = None;
        self.release_manage_notice = None;
        let tx = self.release_manage_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = (|| -> Result<String, String> {
                if target_id == 0 {
                    return Err("这个 Release 缺少编号，请刷新 Release 列表后再上传附件。".into());
                }
                let mut uploaded_names: Vec<String> = Vec::new();
                let mut replaced_names: Vec<String> = Vec::new();
                for path in &files {
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if file_name.trim().is_empty() {
                        return Err(format!("找不到文件名：{}", path.display()));
                    }
                    // 同名附件（不区分大小写）先删除旧附件，再上传新附件，实现「替换同名附件」
                    let same_name: Vec<github::ReleaseAssetInfo> = existing_assets
                        .iter()
                        .filter(|a| a.matches_local_name(&file_name))
                        .cloned()
                        .collect();
                    for old in &same_name {
                        if old.id == 0 {
                            return Err(format!(
                                "同名旧附件「{}」缺少编号，无法自动替换；请刷新 Release 列表后再试。",
                                old.display_name()
                            ));
                        }
                        github::delete_release_asset(&token, &full, old.id)?;
                    }
                    github::upload_release_asset(&token, &upload_url, path, &file_name, |_| {}, None)?;
                    uploaded_names.push(file_name.clone());
                    if !same_name.is_empty() {
                        replaced_names.push(file_name);
                    }
                }
                // 上传完成后核对附件：文件名、大小、SHA-256
                let remote_assets = github::list_release_assets(&token, &full, target_id).unwrap_or_default();
                let mut verify_lines: Vec<String> = Vec::new();
                for path in &files {
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let local_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    let local_sha = github::release_local_file_sha256(path, &file_name).ok();
                    match remote_assets
                        .iter()
                        .find(|a| a.matches_local_name(&file_name))
                    {
                        Some(asset) => {
                            let size_ok = asset.size == local_size;
                            let remote_digest = asset
                                .digest
                                .as_deref()
                                .map(|d| {
                                    d.trim()
                                        .to_lowercase()
                                        .trim_start_matches("sha256:")
                                        .to_string()
                                })
                                .filter(|d| !d.is_empty());
                            let sha_note = match (remote_digest.as_deref(), local_sha.as_deref()) {
                                (Some(rd), Some(ls)) => {
                                    if rd.eq_ignore_ascii_case(ls) {
                                        "SHA-256 一致".to_string()
                                    } else {
                                        "SHA-256 不一致".to_string()
                                    }
                                }
                                _ => "GitHub 未返回 SHA-256，已核对文件名和大小".to_string(),
                            };
                            if size_ok {
                                verify_lines.push(format!(
                                    "✓ {}：大小一致（{}），{}",
                                    file_name,
                                    format_size(local_size),
                                    sha_note
                                ));
                            } else {
                                verify_lines.push(format!(
                                    "✗ {}：大小不一致（本地 {}，GitHub {}），{}",
                                    file_name,
                                    format_size(local_size),
                                    format_size(asset.size),
                                    sha_note
                                ));
                            }
                        }
                        None => verify_lines.push(format!(
                            "✗ {}：上传后没有在 Release 附件里找到它，请刷新列表确认",
                            file_name
                        )),
                    }
                }
                let mut summary = format!(
                    "附件上传完成（Release「{}」，共 {} 个）",
                    tag,
                    uploaded_names.len()
                );
                if !replaced_names.is_empty() {
                    summary.push_str(&format!(
                        "，其中替换同名旧附件 {} 个：{}",
                        replaced_names.len(),
                        replaced_names.join("、")
                    ));
                }
                if verify_lines.is_empty() {
                    summary.push_str("；附件已上传，但暂时没有读取到校验结果，请刷新列表确认");
                } else {
                    summary.push_str("；附件校验：");
                    summary.push_str(&verify_lines.join("；"));
                }
                Ok(summary)
            })();
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：保存对已有 Release 标题/说明/预发布/草稿状态的修改。
    fn start_update_release(
        &mut self,
        ctx: &egui::Context,
        target: &github::ReleaseRecord,
        title: &str,
        notes: &str,
        draft: bool,
        prerelease: bool,
    ) {
        if self.release_manage_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.release_manage_error = Some("请先登录 GitHub，再修改 Release。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.release_manage_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let repo = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(e) => {
                self.release_manage_error = Some(format!("仓库名不正确：{}", e));
                return;
            }
        };
        let full = format!("{}/{}", user, repo);
        let id = target.id;
        let tag = target.tag_name.clone();
        let title = title.trim().to_string();
        let notes = notes.to_string();
        self.release_manage_busy = true;
        self.release_manage_error = None;
        self.release_manage_notice = None;
        let tx = self.release_manage_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::update_release(&token, &full, id, &title, &notes, draft, prerelease)
                .map(|_| format!("已保存 Release「{}」的修改。", tag));
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    /// 第 5 步：删除已有 Release（可选择同时删除 Git 标签）。
    fn start_delete_release(
        &mut self,
        ctx: &egui::Context,
        target: &github::ReleaseRecord,
        delete_tag: bool,
    ) {
        if self.release_manage_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.release_manage_error = Some("请先登录 GitHub，再删除 Release。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.release_manage_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let repo = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => n,
            Err(e) => {
                self.release_manage_error = Some(format!("仓库名不正确：{}", e));
                return;
            }
        };
        let full = format!("{}/{}", user, repo);
        let id = target.id;
        let tag = target.tag_name.clone();
        self.release_manage_busy = true;
        self.release_manage_error = None;
        self.release_manage_notice = None;
        let tx = self.release_manage_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::delete_release(&token, &full, id, &tag, delete_tag).map(|_| {
                if delete_tag {
                    format!("已删除 Release「{}」和对应的 Git 标签。", tag)
                } else {
                    format!("已删除 Release「{}」（Git 标签已保留）。", tag)
                }
            });
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    /// 打开仓库设置弹窗：用当前编辑仓库的信息初始化表单。
    fn open_repo_settings(&mut self) {
        let Some(user) = self.github_user.clone() else {
            return;
        };
        let name = self.edit_repo_name.trim().to_string();
        if name.is_empty() {
            return;
        }
        let full = format!("{}/{}", user, name);
        let matched = self
            .repos_list
            .iter()
            .find(|r| {
                r.full_name
                    .split_once('/')
                    .map(|(_, n)| n.eq_ignore_ascii_case(&name))
                    .unwrap_or(false)
            })
            .cloned();
        self.repo_settings_old_full = matched
            .as_ref()
            .map(|r| r.full_name.clone())
            .unwrap_or(full);
        self.repo_settings_owner = user;
        self.repo_settings_name = matched
            .as_ref()
            .and_then(|r| r.full_name.split_once('/').map(|(_, n)| n.to_string()))
            .unwrap_or(name);
        self.repo_settings_desc = matched
            .as_ref()
            .map(|r| r.description.clone())
            .unwrap_or_default();
        self.repo_settings_private = matched.as_ref().map(|r| r.private).unwrap_or(false);
        self.repo_settings_show_delete = false;
        self.repo_settings_delete_input.clear();
        self.repo_settings_busy = false;
        self.repo_settings_error = None;
        self.repo_settings_notice = None;
        self.repo_settings_open = true;
    }

    fn start_save_repo_settings(&mut self, ctx: &egui::Context) {
        if self.repo_settings_busy {
            return;
        }
        if self.github_user.is_none() {
            self.repo_settings_error = Some("请先登录 GitHub，再修改仓库设置。".into());
            return;
        }
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.repo_settings_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let new_name = match github::validate_repo_name(&self.repo_settings_name) {
            Ok(n) => n,
            Err(e) => {
                self.repo_settings_error = Some(e);
                return;
            }
        };
        let old_full = self.repo_settings_old_full.clone();
        let description = self.repo_settings_desc.clone();
        let private = self.repo_settings_private;
        self.repo_settings_busy = true;
        self.repo_settings_error = None;
        self.repo_settings_notice = None;
        let tx = self.repo_settings_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::update_repo_settings(&token, &old_full, &new_name, &description, private)
                .map(|r| RepoManageOutcome::Saved {
                    old_full,
                    new_full: r.full_name,
                    html_url: r.html_url,
                    description: r.description,
                    private: r.private,
                });
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    fn start_delete_repo_settings(&mut self, ctx: &egui::Context) {
        if self.repo_settings_busy {
            return;
        }
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.repo_settings_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let full = self.repo_settings_old_full.clone();
        if full.trim().is_empty() {
            self.repo_settings_error = Some("当前没有选中要删除的仓库。".into());
            return;
        }
        self.repo_settings_busy = true;
        self.repo_settings_error = None;
        self.repo_settings_notice = None;
        let tx = self.repo_settings_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::delete_repo(&token, &full)
                .map(|_| RepoManageOutcome::Deleted { full_name: full });
            let _ = tx.send(res);
            ctx2.request_repaint();
        });
    }

    /// 仓库设置保存/删除成功后的本地状态同步。
    fn apply_repo_manage_outcome(&mut self, outcome: RepoManageOutcome, ctx: &egui::Context) {
        match outcome {
            RepoManageOutcome::Saved {
                old_full,
                new_full,
                html_url,
                description,
                private,
            } => {
                let old_name = old_full
                    .split_once('/')
                    .map(|(_, n)| n.to_string())
                    .unwrap_or_else(|| old_full.clone());
                let new_name = new_full
                    .split_once('/')
                    .map(|(_, n)| n.to_string())
                    .unwrap_or_else(|| new_full.clone());
                for r in &mut self.repos_list {
                    if r.full_name.eq_ignore_ascii_case(&old_full) {
                        r.full_name = new_full.clone();
                        r.description = description.clone();
                        r.private = private;
                    }
                }
                if self.edit_repo_name.eq_ignore_ascii_case(&old_name) {
                    self.edit_compare_cache.clear();
                    self.clear_edit_compare();
                    let branch = self.edit_branch.clone();
                    self.select_edit_repo(&new_full, branch.clone(), ctx);
                    if let Some(rep) = self.report.clone() {
                        let _ = store::write_repo_marker_if_needed(
                            &rep.root,
                            &new_full,
                            &html_url,
                            &branch,
                        );
                    }
                }
                if self.release_repo_name.eq_ignore_ascii_case(&old_name) {
                    self.release_repo_name = new_name;
                }
                if self
                    .release_saved_full
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(&old_full))
                    .unwrap_or(false)
                {
                    self.release_saved_full = Some(new_full.clone());
                }
                if self
                    .publish_full_name
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(&old_full))
                    .unwrap_or(false)
                {
                    self.publish_full_name = Some(new_full.clone());
                }
                self.repo_settings_open = false;
                self.repo_settings_notice = Some(format!(
                    "已保存仓库设置：{}（{}）",
                    new_full,
                    if private { "私有仓库" } else { "公开仓库" }
                ));
                self.start_fetch_repos(ctx);
            }
            RepoManageOutcome::Deleted { full_name } => {
                let name = full_name
                    .split_once('/')
                    .map(|(_, n)| n.to_string())
                    .unwrap_or_else(|| full_name.clone());
                self.repos_list
                    .retain(|r| !r.full_name.eq_ignore_ascii_case(&full_name));
                if self.edit_repo_name.eq_ignore_ascii_case(&name) {
                    self.edit_repo_name.clear();
                    self.edit_branch = self.settings.default_branch.clone();
                    self.edit_path.clear();
                    self.edit_entries.clear();
                    self.edit_tree_files.clear();
                    self.edit_tree_key.clear();
                    self.edit_tree_loading = false;
                    self.edit_tree_error = None;
                    self.edit_dir_loaded = false;
                    self.edit_file = None;
                    self.edit_working = false;
                    self.edit_status.clear();
                    self.edit_error = None;
                    self.edit_delete_pending = None;
                    self.edit_pending_upload = None;
                    self.edit_retry = None;
                    self.edit_compare_cache.clear();
                    self.clear_edit_compare();
                }
                if self.release_repo_name.eq_ignore_ascii_case(&name) {
                    self.release_repo_name.clear();
                    self.release_list.clear();
                    self.release_url = None;
                    self.release_full_name = None;
                }
                if self
                    .release_saved_full
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(&full_name))
                    .unwrap_or(false)
                {
                    self.release_saved_full = None;
                }
                self.repo_settings_open = false;
                self.repo_settings_notice =
                    Some(format!("已删除仓库：{}（不可恢复）", full_name));
                self.start_fetch_repos(ctx);
            }
        }
    }

    /// 第 5 步：给已有仓库发布Release，并把勾选的安装包作为附件上传。
    /// 不会重新上传源码，也不会新建仓库；不要求先扫描本地文件夹。
    fn start_release(&mut self, ctx: &egui::Context) {
        if self.release_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.release_error = Some("请先登录 GitHub，再发布Release。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.release_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let preflight = self.compute_release_preflight();
        if !preflight.errors.is_empty() {
            self.release_error = Some(format!(
                "发布前检查没通过：\n{}",
                preflight.errors.join("\n")
            ));
            return;
        }
        let repo_name = match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => {
                self.release_repo_name = n.clone();
                n
            }
            Err(e) => {
                self.release_error = Some(e);
                return;
            }
        };
        let tag = match github::validate_release_tag(&self.release_tag) {
            Ok(t) => {
                self.release_tag = t.clone();
                t
            }
            Err(e) => {
                self.release_error = Some(e);
                return;
            }
        };
        let title = self.release_title.trim().to_string();
        let title = if title.is_empty() { tag.clone() } else { title };
        let notes = self.release_notes.clone();
        let draft = self.release_draft;
        let prerelease = self.release_prerelease;
        let target_branch = self.release_target_branch.trim().to_string();

        // 安装包来源一：扫描过本地文件夹时，从「已跳过」里勾选的安装包
        // 安装包来源二：用户在「选择安装包文件…」里手动选的文件（不需要扫描文件夹）
        let assets = self.release_selected_assets();
        let full_name = format!("{}/{}", user, repo_name);

        self.release_confirm_open = false;
        self.release_busy = true;
        self.release_error = None;
        self.release_url = None;
        self.release_full_name = None;
        self.release_created_draft = draft;
        self.release_verify.clear();
        self.release_status = "正在准备发布Release…".into();
        let cancel = Arc::new(AtomicBool::new(false));
        self.release_cancel = Some(cancel.clone());

        let tx = self.release_tx.clone();
        let ctx2 = ctx.clone();
        diag::log(
            "发布",
            &format!(
                "开始发布 Release：仓库 {}，版本 {}，附件 {} 个，草稿={}，预发布={}",
                full_name,
                tag,
                assets.len(),
                draft,
                prerelease
            ),
        );
        std::thread::spawn(move || {
            let res = (|| -> Result<(String, String, Vec<String>), String> {
                let _ = tx.send(PublishMsg::Progress("正在创建 Release…".into()));
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(PublishMsg::Cancelled(
                        "已取消发布Release：还没有创建 Release，没有改动 GitHub 仓库。".into(),
                    ));
                    return Ok((String::new(), String::new(), Vec::new()));
                }
                let release = github::create_release_with_options(
                    &token,
                    &full_name,
                    &tag,
                    &title,
                    &notes,
                    draft,
                    prerelease,
                    &target_branch,
                )?;
                let total = assets.len();
                for (i, (rel, path)) in assets.iter().enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = tx.send(PublishMsg::Cancelled(format!(
                            "已取消发布Release。Release「{}」已经创建，但附件没有传完（已传 {}/{} 个）；已上传的附件会保留，可以点下方「已有 Release」里的「编辑」继续上传剩下的附件，或换一个版本号再发布。",
                            tag,
                            i,
                            total
                        )));
                        return Ok((String::new(), String::new(), Vec::new()));
                    }
                    let _ = tx.send(PublishMsg::Progress(format!(
                        "正在上传安装包 {}/{}：{}",
                        i + 1,
                        total,
                        rel
                    )));
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| rel.clone());
                    let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    let ptx = tx.clone();
                    let rel_for_progress = rel.clone();
                    let started = Instant::now();
                    let mut last_emit = started
                        .checked_sub(Duration::from_secs(1))
                        .unwrap_or(started);
                    match github::upload_release_asset(
                        &token,
                        &release.upload_url,
                        path,
                        &file_name,
                        move |sent| {
                            let now = Instant::now();
                            let finished = file_size > 0 && sent >= file_size;
                            if !finished
                                && now.duration_since(last_emit) < Duration::from_millis(200)
                            {
                                return;
                            }
                            last_emit = now;
                            let pct = if file_size > 0 {
                                ((sent as f64 / file_size as f64) * 100.0)
                                    .min(100.0)
                                    .round() as u32
                            } else {
                                100
                            };
                            let elapsed = now.duration_since(started).as_secs_f64();
                            let remaining = file_size.saturating_sub(sent);
                            let eta = if finished {
                                Some(0.0)
                            } else if sent > 0 {
                                Some(elapsed * remaining as f64 / sent as f64)
                            } else {
                                None
                            };
                            let eta_text = match eta {
                                Some(s) if s.is_finite() && s < 3600.0 * 24.0 => {
                                    format!("{} 秒", s.ceil().max(0.0) as u64)
                                }
                                _ => "计算中".to_string(),
                            };
                            let _ = ptx.send(PublishMsg::Progress(format!(
                                "正在上传安装包 {}/{}：{}  {}%（{} / {}）  预计剩余 {}",
                                i + 1,
                                total,
                                rel_for_progress,
                                pct,
                                format_bytes_short(sent),
                                format_bytes_short(file_size),
                                eta_text
                            )));
                        },
                        Some(cancel.clone()),
                    ) {
                        Ok(_) => {}
                        Err(e) if e == github::CANCELLED_ERROR => {
                            let _ = tx.send(PublishMsg::Cancelled(format!(
                                "已取消发布Release。Release「{}」已经创建，但附件没有传完（已传 {}/{} 个）；已上传的附件会保留，可以点下方「已有 Release」里的「编辑」继续上传剩下的附件，或换一个版本号再发布。",
                                tag,
                                i,
                                total
                            )));
                            return Ok((String::new(), String::new(), Vec::new()));
                        }
                        Err(e) => {
                            return Err(format!(
                                "上传附件「{}」失败：{e}。\nRelease「{}」已经创建，已成功上传 {}/{} 个附件；已上传的附件会保留，可以点下方「已有 Release」里的「编辑」继续上传剩下的附件（同名附件会自动替换），也可以到 GitHub 删除这一版后重新发布。",
                                file_name, tag, i, total
                            ));
                        }
                    }
                }
                // 上传完成后逐个核对 Release 里的附件：文件名、大小、SHA-256
                let _ = tx.send(PublishMsg::Progress("安装包已上传，正在核对附件校验结果…".into()));
                let mut verify_lines: Vec<String> = Vec::new();
                match github::list_release_assets(&token, &full_name, release.id) {
                    Ok(remote_assets) => {
                        for (rel, path) in &assets {
                            let file_name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| rel.clone());
                            let local_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                            let local_sha = github::release_local_file_sha256(path, &file_name).ok();
                            match remote_assets
                                .iter()
                                .find(|a| a.matches_local_name(&file_name))
                            {
                                Some(asset) => {
                                    let size_ok = asset.size == local_size;
                                    let remote_digest = asset
                                        .digest
                                        .as_deref()
                                        .map(|d| {
                                            d.trim()
                                                .to_lowercase()
                                                .trim_start_matches("sha256:")
                                                .to_string()
                                        })
                                        .filter(|d| !d.is_empty());
                                    let sha_note = match (remote_digest.as_deref(), local_sha.as_deref()) {
                                        (Some(rd), Some(ls)) => {
                                            if rd.eq_ignore_ascii_case(ls) {
                                                "SHA-256 一致".to_string()
                                            } else {
                                                "SHA-256 不一致".to_string()
                                            }
                                        }
                                        _ => "GitHub 未返回 SHA-256，已核对文件名和大小".to_string(),
                                    };
                                    if size_ok {
                                        verify_lines.push(format!(
                                            "✓ {}：已上传，大小一致（{}），{}",
                                            file_name,
                                            format_size(local_size),
                                            sha_note
                                        ));
                                    } else {
                                        verify_lines.push(format!(
                                            "✗ {}：大小不一致（本地 {}，GitHub {}），{}",
                                            file_name,
                                            format_size(local_size),
                                            format_size(asset.size),
                                            sha_note
                                        ));
                                    }
                                }
                                None => verify_lines.push(format!(
                                    "✗ {}：上传完成后没有在 Release 附件里找到它，请打开发布页面确认",
                                    file_name
                                )),
                            }
                        }
                    }
                    Err(e) => verify_lines.push(format!(
                        "附件已上传，但读取附件校验结果失败：{}。可以点「打开发布页面」在 GitHub 上确认",
                        e
                    )),
                }
                Ok((release.html_url, full_name.clone(), verify_lines))
            })();
            match res {
                Ok((url, full, verify)) if !url.is_empty() => {
                    let _ = tx.send(PublishMsg::Done(Ok((url, full, verify))));
                }
                Ok(_) => {
                    // 取消消息已经在上面发过
                }
                Err(e) => {
                    let _ = tx.send(PublishMsg::Done(Err(e)));
                }
            }
            ctx2.request_repaint();
        });
    }

    /// 扫描到文件夹后，为第 5 步准备默认值：
    /// 仓库名（上次上传过的 / 第 4 步刚上传的 / 项目建议名）、版本号、标题、更新说明、安装包勾选。
    /// force_refresh 为 true 表示刚刚重新扫描过本地文件夹（包括同一个文件夹再扫一次），
    /// 即使还是同一个文件夹也按最新扫描结果刷新版本号、标题、更新说明和自动找到的安装包勾选。
    /// 第 5 步切换到一个没有关联本地文件夹的仓库时，清空沿用上一个项目的内容，
    /// 避免把上一个仓库的版本号/说明/附件带到这个仓库。
    fn reset_release_fields_for_repo_switch(&mut self) {
        self.release_fields_ready = false;
        self.release_root = None;
        self.release_tag.clear();
        self.release_title.clear();
        self.release_title_auto_value.clear();
        self.release_notes.clear();
        self.release_selected.clear();
        self.release_manual_files.clear();
        self.release_manual_selected.clear();
        self.latest_note = None;
        self.latest_error = None;
        self.release_error = None;
        self.release_status.clear();
        self.release_url = None;
        self.release_full_name = None;
    }

    fn prepare_release_fields(&mut self, force_refresh: bool) {
        let Some(root) = self.report.as_ref().map(|r| r.root.clone()) else {
            // 没有扫描本地文件夹也可以直接发 Release：给一份空的默认表单
            if !self.release_fields_ready {
                self.release_tag = "v1.0.0".into();
                self.release_title.clear();
                self.release_title_auto_value.clear();
                self.release_notes = "## 更新内容\n\n- 发布 v1.0.0 版本".into();
                self.release_selected.clear();
                self.release_fields_ready = true;
            }
            return;
        };
        if !force_refresh
            && self.release_root.as_deref() == Some(root.as_path())
            && self.release_fields_ready
        {
            return;
        }
        let (suggested_repo, project_name, version, candidates, notes) = {
            let rep = self.report.as_ref().unwrap();
            let version = rep
                .project
                .version
                .clone()
                .unwrap_or_else(|| "1.0.0".to_string());
            let project_name = rep
                .project
                .name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| {
                    root.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "我的软件".to_string())
                });
            let candidates: Vec<String> = release_candidates(rep)
                .into_iter()
                .map(|e| e.rel.clone())
                .collect();
            let notes = default_release_notes(&root, &version);
            (
                rep.project.suggested_repo_name.clone(),
                project_name,
                version,
                candidates,
                notes,
            )
        };

        let saved = store::load_repo(&root);
        let repo_name = saved
            .as_ref()
            .and_then(|r| r.full_name.split_once('/').map(|(_, n)| n.to_string()))
            .or_else(|| {
                self.publish_full_name
                    .as_ref()
                    .and_then(|f| f.split_once('/').map(|(_, n)| n.to_string()))
            })
            .or_else(|| suggested_repo_from_folder(&root))
            .unwrap_or(suggested_repo);
        self.release_repo_name = repo_name;
        self.release_saved_full = saved.as_ref().map(|r| r.full_name.clone());
        let ver = version.trim().trim_start_matches(['v', 'V']);
        let ver = if ver.is_empty() { "1.0.0" } else { ver };
        self.release_tag = format!("v{}", ver);
        self.release_title = format!("{} v{}", project_name.trim(), ver);
        self.release_title_auto_value = self.release_title.clone();
        if force_refresh {
            self.latest_note = None;
            self.latest_error = None;
        }
        self.release_notes = notes;
        self.release_selected = candidates.into_iter().collect();
        self.release_root = Some(root);
        self.release_fields_ready = true;
        self.release_error = None;
        self.release_status.clear();
        self.release_url = None;
        self.release_full_name = None;
    }

    /// 第 4 步上传前检查：提前发现超大文件、读不到的文件、令牌过期/权限不足等问题，
    /// 避免上传到一半才失败。检查结果会逐项写进 items，方便在页面上详细展示。
    fn compute_upload_preflight(&self) -> UploadPreflight {
        let mut pf = UploadPreflight::default();
        match github::validate_repo_name(&self.repo_name) {
            Ok(n) => {
                pf.ok(format!(
                    "仓库名：{} 格式正确（{}/{}）",
                    n,
                    self.github_user.as_deref().unwrap_or("账号"),
                    n
                ));
                // 同名仓库检测：GitHub 上已有同名仓库时提前报错，不用等到点上传才失败
                if let Some(owner) = self.github_user.as_deref() {
                    let key = format!("{}/{}", owner, n).to_lowercase();
                    if self.repo_check_done_key == key && !self.repo_check_busy {
                        if let Some(err) = &self.repo_check_error {
                            pf.warn(format!(
                                "同名仓库检测：暂时没能确认账号里是否已有同名仓库（{}），上传时 GitHub 还会再检查一次",
                                err
                            ));
                        } else if self.repo_check_exists == Some(true) {
                            if self.force_upload_existing {
                                pf.warn(format!(
                                    "同名仓库检测：账号「{}」里已经有叫「{}」的仓库；已开启强制上传，将直接覆盖该仓库默认分支上的全部文件和提交历史",
                                    owner, n
                                ));
                            } else {
                                pf.error(format!(
                                    "同名仓库检测：账号「{}」里已经有叫「{}」的仓库了，请换一个仓库名（比如在后面加 -app 或 -v2）；如果确定要覆盖它，请在下方勾选「强制上传到同名仓库」",
                                    owner, n
                                ));
                            }
                        } else if self.repo_check_exists == Some(false) {
                            pf.ok(format!(
                                "同名仓库检测：账号「{}」里没有叫「{}」的仓库，这个名字可以使用",
                                owner, n
                            ));
                        } else {
                            pf.info("同名仓库检测：正在检查 GitHub 上是否已有同名仓库…");
                        }
                    } else {
                        pf.info("同名仓库检测：正在检查 GitHub 上是否已有同名仓库…");
                    }
                } else {
                    pf.info("同名仓库检测：登录 GitHub 后才能检查同名仓库");
                }
            }
            Err(e) => pf.error(format!("仓库名：{}", e)),
        }
        let Some(rep) = self.report.as_ref() else {
            pf.error("文件扫描：还没有扫描要发布的软件文件夹");
            return pf;
        };
        let must_files: Vec<&FileEntry> = rep.upload.iter().filter(|f| f.must).collect();
        if must_files.is_empty() {
            pf.error("文件数量：「将上传」里没有文件，请回到确认清单检查");
        }
        const MB: u64 = 1024 * 1024;
        let mut workflow_files = 0usize;
        let mut unreadable = 0usize;
        let mut too_large = 0usize;
        let mut large_warn = 0usize;
        let mut invalid_paths = 0usize;
        let mut long_path_warn = 0usize;
        let mut lfs_marker = false;
        for f in must_files {
            let path = rep.root.join(&f.rel);
            match std::fs::metadata(&path) {
                Ok(m) if m.is_file() => {
                    let size = m.len();
                    pf.total_files += 1;
                    pf.total_bytes += size;
                    let rel_norm = f.rel.replace('\\', "/");
                    if rel_norm.to_lowercase().starts_with(".github/workflows/") {
                        workflow_files += 1;
                    }
                    // 检查仓库路径是否合法：不能以 / 开头，不能有 . / .. / 空段或控制字符，不能有 Git 不允许的字符
                    let segments: Vec<&str> = rel_norm.split('/').collect();
                    let bad_segment = rel_norm.starts_with('/')
                        || segments.iter().any(|seg| {
                            seg.is_empty()
                                || *seg == "."
                                || *seg == ".."
                                || seg.chars().any(|c| {
                                    c.is_control()
                                        || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                                })
                        });
                    let seg_too_long = segments.iter().any(|s| s.as_bytes().len() > 255);
                    if bad_segment || seg_too_long || rel_norm.len() > 1024 {
                        invalid_paths += 1;
                        pf.error(format!(
                            "文件路径：「{}」不符合 GitHub 仓库路径要求（不能以 / 开头、不能包含 .. 或非法字符，单个文件名不能超过 255 字节，完整路径不能超过 1024 字节），请改名或把它排除后再上传",
                            f.rel
                        ));
                    } else if rel_norm.chars().count() > 200 {
                        long_path_warn += 1;
                        pf.warn(format!(
                            "文件路径：「{}」路径较长（{} 个字符），建议减少目录层级，避免部分工具处理失败",
                            f.rel,
                            rel_norm.chars().count()
                        ));
                    }
                    // 检测项目是否声明使用 Git LFS（.gitattributes 里的 filter=lfs 规则）
                    if rel_norm.eq_ignore_ascii_case(".gitattributes") {
                        if let Ok(text) = std::fs::read_to_string(&path) {
                            let lower = text.to_lowercase();
                            if lower.contains("filter=lfs")
                                || lower.contains("diff=lfs")
                                || lower.contains("merge=lfs")
                            {
                                lfs_marker = true;
                            }
                        }
                    }
                    if size > 100 * MB {
                        too_large += 1;
                        pf.error(format!(
                            "文件大小：「{}」有 {}，超过 GitHub 单文件 100 MB 限制，请把它移到 Release 或使用 Git LFS",
                            f.rel,
                            format_size(size)
                        ));
                    } else if size > 50 * MB {
                        large_warn += 1;
                        pf.warn(format!(
                            "文件大小：「{}」有 {}，超过 50 MB 后 GitHub 可能会提示大文件，建议放到 Release",
                            f.rel,
                            format_size(size)
                        ));
                    }
                }
                Ok(_) => {
                    unreadable += 1;
                    pf.error(format!("文件读取：「{}」不是普通文件，无法上传", f.rel));
                }
                Err(e) => {
                    unreadable += 1;
                    pf.error(format!(
                        "文件读取：找不到或无法读取「{}」：{}。请重新扫描文件夹后再试",
                        f.rel, e
                    ));
                }
            }
        }
        if pf.total_files > 0 {
            pf.ok(format!(
                "文件数量：可读取 {} 个文件，合计 {}",
                pf.total_files,
                format_size(pf.total_bytes)
            ));
        }
        if unreadable == 0 && pf.total_files > 0 {
            pf.ok(format!(
                "文件读取：{} 个文件都存在且可以读取",
                pf.total_files
            ));
        }
        if pf.total_files > 0 && too_large == 0 {
            if large_warn == 0 {
                pf.ok("文件大小：全部文件都没有超过 50 MB 提醒线，也没有超过 100 MB 限制");
            } else {
                pf.ok("文件大小：没有超过 100 MB 限制的文件（有文件超过 50 MB，见上方提醒）");
            }
        }
        if pf.total_files > 0 {
            if invalid_paths == 0 {
                if long_path_warn == 0 {
                    pf.ok("文件路径：全部文件路径合法，长度正常");
                } else {
                    pf.ok("文件路径：没有发现非法路径（有较长路径，见上方提醒）");
                }
            }
            if lfs_marker {
                pf.warn("LFS 文件：项目声明使用 Git LFS（.gitattributes 里有 lfs 规则），本软件走普通文件接口上传，不会自动走 LFS；大文件可能被 GitHub 拒绝，建议改用 Release 附件上传");
            } else {
                pf.ok("LFS 文件：没有检测到项目使用 Git LFS");
            }
        }
        if pf.total_bytes > 1024 * MB {
            pf.warn(format!(
                "仓库大小：本次上传合计 {}，超过 GitHub 建议的 1 GB，上传会明显变慢",
                format_size(pf.total_bytes)
            ));
        } else if pf.total_files > 0 {
            pf.ok(format!(
                "仓库大小：合计 {}，没有超过 GitHub 建议的 1 GB",
                format_size(pf.total_bytes)
            ));
        }
        if self.github_user.is_none() {
            pf.error("令牌状态：还没有登录 GitHub");
        } else if let Some(ts) = self.token_expires_at {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if ts <= now {
                pf.error("令牌状态：GitHub 令牌已经过期，请点右上角账号退出登录，重新生成令牌后再试");
            } else {
                pf.ok(format!(
                    "令牌状态：有效，过期时间 {}（北京时间）",
                    format_unix_time_beijing(ts.max(0) as u64)
                ));
            }
        } else {
            pf.ok("令牌状态：永不过期（未设置过期时间）");
        }
        if let Some(sc) = &self.github_scopes {
            if sc.trim().is_empty() {
                pf.warn("令牌权限：GitHub 没有返回权限范围，请确认令牌有 repo 权限");
            } else {
                let has_repo = sc
                    .split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("repo"));
                let has_public = sc
                    .split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("public_repo"));
                if self.repo_private && !has_repo {
                    pf.error(format!(
                        "令牌权限：当前仓库是私有仓库，但令牌没有 repo 权限（当前权限：{}）。请重新生成令牌并勾选 repo",
                        sc.trim()
                    ));
                } else if !self.repo_private && !has_repo && !has_public {
                    pf.error(format!(
                        "令牌权限：当前令牌没有创建公开仓库的权限（需要 public_repo 或 repo，当前权限：{}）。请重新生成令牌",
                        sc.trim()
                    ));
                } else {
                    pf.ok(format!(
                        "令牌权限：当前权限 {}，可以{}",
                        sc.trim(),
                        if self.repo_private {
                            "操作私有仓库"
                        } else {
                            "创建公开仓库"
                        }
                    ));
                }
            }
        } else if self.github_user.is_some() {
            pf.info("令牌权限：当前是细粒度令牌，权限按仓库单独设置（GitHub 不会返回权限列表，属于正常情况）；只要令牌已对目标仓库开启 Contents 和 Administration 读写，就能正常创建并上传");
        }
        if workflow_files > 0 {
            if let Some(sc) = &self.github_scopes {
                if !sc.trim().is_empty() {
                    if sc.split(',').any(|s| s.trim().eq_ignore_ascii_case("workflow")) {
                        pf.ok(format!(
                            "工作流权限：当前令牌包含 workflow 权限，可以上传 {} 个 .github/workflows 下的文件",
                            workflow_files
                        ));
                    } else {
                        pf.error(format!(
                            "工作流权限：包含 {} 个 .github/workflows 下的文件，经典令牌还需要勾选 workflow 权限（当前权限：{}）",
                            workflow_files,
                            sc.trim()
                        ));
                    }
                }
            } else {
                pf.warn(format!(
                    "工作流权限：包含 {} 个 .github/workflows 下的文件，请确认令牌具备 Workflows 读写权限，否则上传可能失败",
                    workflow_files
                ));
            }
        } else {
            pf.ok("工作流文件：没有包含 .github/workflows 下的文件，不需要额外 workflow 权限");
        }
        // 按页面展示顺序固定排列，避免逐项显示时顺序跳动
        let order = [
            "仓库名：",
            "同名仓库检测：",
            "仓库大小：",
            "令牌状态：",
            "令牌权限：",
            "工作流文件：",
            "工作流权限：",
            "文件数量：",
            "文件读取：",
            "文件大小：",
            "文件路径：",
            "LFS 文件：",
        ];
        pf.items.sort_by_key(|item| {
            order
                .iter()
                .position(|prefix| item.text.starts_with(prefix))
                .unwrap_or(order.len())
        });
        pf
    }

    /// 第 5 步发布 Release 前检查：版本标签、仓库名、令牌、安装包附件大小和重名等
    fn compute_release_preflight(&self) -> UploadPreflight {
        let mut pf = UploadPreflight::default();
        match github::validate_repo_name(&self.release_repo_name) {
            Ok(n) => pf.ok(format!(
                "仓库名：{} 格式正确（{}/{}）",
                n,
                self.github_user.as_deref().unwrap_or("账号"),
                n
            )),
            Err(e) => pf.error(format!("仓库名：{}", e)),
        }
        match github::validate_release_tag(&self.release_tag) {
            Ok(t) => pf.ok(format!("版本标签：{} 格式正确", t)),
            Err(e) => pf.error(format!("版本标签：{}", e)),
        }
        if let Some(existing) = self
            .release_list
            .iter()
            .find(|r| r.tag_name.eq_ignore_ascii_case(&self.release_tag.trim()))
        {
            pf.error(format!(
                "版本标签：仓库里已经有一个使用标签「{}」的 Release（{}），同一个标签不能重复发布；请直接编辑已有 Release，或者换一个新的版本标签",
                existing.tag_name, existing.title
            ));
        }
        let target_branch = self.release_target_branch.trim();
        if target_branch.is_empty() {
            pf.ok("目标分支：未指定，使用仓库默认分支");
        } else if store::normalize_branch_name(target_branch).is_none() {
            pf.error("目标分支：分支名不合法：不能有空格或 ~ ^ : ? * [ \\ 等符号");
        } else if !self.release_branches.is_empty()
            && !self
                .release_branches
                .iter()
                .any(|b| b.eq_ignore_ascii_case(target_branch))
        {
            pf.warn(format!(
                "目标分支：「{}」不在当前读取到的仓库分支列表里，请确认这个分支已经存在，否则发布可能失败",
                target_branch
            ));
        } else if !self.release_branches.is_empty() {
            pf.ok(format!("目标分支：{}（仓库里已存在）", target_branch));
        } else {
            pf.ok(format!(
                "目标分支：将使用「{}」（还没读到分支列表，无法确认是否存在）",
                target_branch
            ));
        }
        if !self.release_tag.trim().is_empty() && self.release_tags.iter().any(|t| t == self.release_tag.trim()) {
            pf.ok("已有标签：本次使用仓库里已经存在的标签，不会新建标签");
        }
        if self.github_user.is_none() {
            pf.error("令牌状态：还没有登录 GitHub");
        } else if let Some(ts) = self.token_expires_at {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if ts <= now {
                pf.error("令牌状态：GitHub 令牌已经过期，请点右上角账号退出登录，重新生成令牌后再试");
            } else {
                pf.ok(format!(
                    "令牌状态：有效，过期时间 {}（北京时间）",
                    format_unix_time_beijing(ts.max(0) as u64)
                ));
            }
        } else {
            pf.ok("令牌状态：永不过期（未设置过期时间）");
        }
        if let Some(sc) = &self.github_scopes {
            if sc.trim().is_empty() {
                pf.warn("令牌权限：GitHub 没有返回权限范围，请确认令牌有 repo 或 public_repo 权限");
            } else {
                let has_repo = sc
                    .split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("repo"));
                let has_public = sc
                    .split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("public_repo"));
                let cur_repo = self.release_repo_name.trim().to_lowercase();
                let is_private = self
                    .repos_list
                    .iter()
                    .find(|r| {
                        r.full_name
                            .split_once('/')
                            .map(|(_, n)| n.eq_ignore_ascii_case(&cur_repo))
                            .unwrap_or(false)
                    })
                    .map(|r| r.private);
                if is_private == Some(true) && !has_repo {
                    pf.error(format!(
                        "令牌权限：当前仓库是私有仓库，但令牌没有 repo 权限（当前权限：{}）。请重新生成令牌并勾选 repo",
                        sc.trim()
                    ));
                } else if !has_repo && !has_public {
                    pf.error(format!(
                        "令牌权限：当前令牌没有发布 Release 的权限（需要 repo 或 public_repo，当前权限：{}）。请重新生成令牌",
                        sc.trim()
                    ));
                } else {
                    let kind = if has_repo { "repo" } else { "public_repo" };
                    pf.ok(format!(
                        "令牌权限：当前权限 {}，包含发布 Release 需要的 {} 权限",
                        sc.trim(),
                        kind
                    ));
                }
            }
        } else if self.github_user.is_some() {
            pf.info("令牌权限：当前是细粒度令牌，权限按仓库单独设置（GitHub 不会返回权限列表，属于正常情况）；只要令牌已对目标仓库开启 Contents 读写，就能正常发布 Release");
        }
        const MB: u64 = 1024 * 1024;
        let assets = self.release_selected_assets();
        if assets.is_empty() {
            pf.warn("附件选择：没有勾选安装包附件，本次只会发布版本说明，不会上传安装包");
            return pf;
        }
        let selected_count = assets.len();
        let mut seen_names: HashMap<String, String> = HashMap::new();
        let mut duplicate_count = 0usize;
        let mut unreadable = 0usize;
        let mut too_large = 0usize;
        let mut large_warn = 0usize;
        let mut empty_warn = 0usize;
        for (label, path) in assets {
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !file_name.is_empty() {
                if let Some(prev) = seen_names.get(&file_name) {
                    duplicate_count += 1;
                    pf.error(format!(
                        "附件文件名：{} 和 {} 重名；同一个 Release 里的附件不能重名，请改名或取消勾选其中一个",
                        prev, label
                    ));
                } else {
                    seen_names.insert(file_name, label.clone());
                }
            }
            match std::fs::metadata(&path) {
                Ok(m) if m.is_file() => {
                    let size = m.len();
                    pf.total_files += 1;
                    pf.total_bytes += size;
                    if size > 2 * 1024 * MB {
                        too_large += 1;
                        pf.error(format!(
                            "附件大小：「{}」有 {}，超过 GitHub Release 单附件 2 GB 限制，请拆分或换一种分发方式",
                            label,
                            format_size(size)
                        ));
                    } else if size > 500 * MB {
                        large_warn += 1;
                        pf.warn(format!(
                            "附件大小：「{}」有 {}，文件较大，上传会比较慢，请保持网络稳定",
                            label,
                            format_size(size)
                        ));
                    }
                    if size == 0 {
                        empty_warn += 1;
                        pf.warn(format!("附件内容：「{}」是空文件（0 字节）", label));
                    }
                }
                Ok(_) => {
                    unreadable += 1;
                    pf.error(format!("附件读取：「{}」不是普通文件，无法上传", label));
                }
                Err(e) => {
                    unreadable += 1;
                    pf.error(format!(
                        "附件读取：找不到或无法读取「{}」：{}。请重新选择这个文件",
                        label, e
                    ));
                }
            }
        }
        if unreadable == 0 {
            pf.ok(format!(
                "附件数量：已选择 {} 个附件，合计 {}",
                pf.total_files,
                format_size(pf.total_bytes)
            ));
            pf.ok(format!(
                "附件读取：{} 个附件都存在且可以读取",
                pf.total_files
            ));
        }
        if duplicate_count == 0 {
            pf.ok(format!(
                "附件文件名：{} 个附件文件名互不重复",
                selected_count
            ));
        }
        if too_large == 0 {
            if large_warn == 0 {
                pf.ok("附件大小：全部附件都没有超过 500 MB 提醒线，也没有超过 GitHub 单附件 2 GB 限制");
            } else {
                pf.ok("附件大小：没有超过 2 GB 限制的附件（有附件超过 500 MB，见上方提醒）");
            }
        }
        if pf.total_bytes > 1024 * MB {
            pf.warn(format!(
                "附件总量：本次附件合计 {}，超过 1 GB，上传时间会比较长",
                format_size(pf.total_bytes)
            ));
        } else if empty_warn == 0 {
            pf.ok(format!(
                "附件总量：合计 {}，没有超过 1 GB",
                format_size(pf.total_bytes)
            ));
        }
        pf
    }

    /// 第 4 步：后台检查登录账号里是否已经有同名仓库
    fn start_repo_name_check(&mut self, owner: String, name: String, ctx: &egui::Context) {
        let token = self.token_input.trim().to_string();
        let key = format!("{}/{}", owner, name).to_lowercase();
        self.repo_check_requested_key = key.clone();
        self.repo_check_busy = true;
        self.repo_check_done_key.clear();
        self.repo_check_exists = None;
        self.repo_check_error = None;
        if token.is_empty() {
            self.repo_check_busy = false;
            self.repo_check_done_key = key;
            self.repo_check_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let tx = self.repo_check_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::repo_name_exists(&token, &owner, &name);
            let _ = tx.send((key, res));
            ctx2.request_repaint();
        });
    }

    /// 第 4 步：在后台创建仓库并把清单里的文件提交上去
    fn start_publish(&mut self, ctx: &egui::Context) {
        if self.publish_busy {
            return;
        }
        let Some(user) = self.github_user.clone() else {
            self.publish_error = Some("请先登录 GitHub。".into());
            return;
        };
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.publish_error = Some("登录信息没有了，请回到登录页重新登录。".into());
            return;
        }
        let name = match github::validate_repo_name(&self.repo_name) {
            Ok(n) => {
                self.repo_name = n.clone();
                n
            }
            Err(e) => {
                self.publish_error = Some(e);
                return;
            }
        };
        let current_check_key = format!("{}/{}", user, name).to_lowercase();
        let force_upload = self.force_upload_existing
            && self.repo_check_done_key == current_check_key
            && !self.repo_check_busy
            && self.repo_check_exists == Some(true);
        self.force_upload_existing = force_upload;
        let preflight = self.compute_upload_preflight();
        self.publish_preflight = Some(preflight.clone());
        if !preflight.errors.is_empty() {
            self.publish_error = Some(format!(
                "上传前检查没通过：\n{}",
                preflight.errors.join("\n")
            ));
            return;
        }
        let Some(rep) = self.report.as_ref() else {
            self.publish_error = Some("请先扫描要发布的软件文件夹。".into());
            return;
        };
        // 只上传「将上传」里标了「必须上传」的文件（自动核心文件 + 用户手动加进来的），
        // 「可上传」里的普通文件不会上传。
        let rels: Vec<String> = rep
            .upload
            .iter()
            .filter(|f| f.must)
            .map(|f| f.rel.clone())
            .collect();
        if rels.is_empty() {
            self.publish_error = Some("「将上传」里没有文件，请回到确认清单检查。".into());
            return;
        }
        let root = rep.root.clone();
        let extra_gi = if rep.project.has_gitignore {
            None
        } else {
            Some(generate_gitignore(rep))
        };
        let private = self.repo_private;
        let desc = self.repo_desc.trim().to_string();
        let upload_workers = self.settings.upload_workers;
        let desired_branch = self.settings.default_branch.clone();
        let history_limit = self.settings.folder_history_max;

        self.publish_busy = true;
        self.publish_was_force = force_upload;
        self.publish_error = None;
        self.publish_url = None;
        self.publish_full_name = None;
        self.publish_failed_file = None;
        self.publish_remaining_files.clear();
        self.publish_upload_done = 0;
        self.publish_upload_total = 0;
        self.publish_status = "正在准备发布…".into();
        let cancel = Arc::new(AtomicBool::new(false));
        self.publish_cancel = Some(cancel.clone());

        let tx = self.publish_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = (|| -> Result<(String, String, Vec<String>), String> {
                let _ = tx.send(PublishMsg::Progress("正在检查仓库名和上传进度…".into()));
                let target_full = format!("{}/{}", user, name);
                let mut resumed = false;
                let repo = if force_upload {
                    let _ = tx.send(PublishMsg::Progress(format!(
                        "已开启强制上传，正在确认同名仓库「{}」…",
                        target_full
                    )));
                    if cancel.load(Ordering::Relaxed) {
                        let _ = tx.send(PublishMsg::Cancelled(
                            "已取消上传：还没有改动已有仓库。".into(),
                        ));
                        return Ok((String::new(), String::new(), Vec::new()));
                    }
                    let Some(info) = github::get_repo_info(&token, &target_full)? else {
                        return Err(format!(
                            "账号里已经找不到同名仓库「{}」了（可能刚被删除）。请关闭强制上传后重新填写仓库名再试。",
                            target_full
                        ));
                    };
                    // 强制上传不复用旧上传断点，避免把之前残留的 blob 进度带进来
                    github::remove_upload_checkpoint();
                    let _ = tx.send(PublishMsg::Progress(format!(
                        "正在强制上传到已有仓库「{}」（分支 {}），会覆盖该分支原有文件…",
                        info.full_name, info.default_branch
                    )));
                    info
                } else if github::load_upload_checkpoint_repo(&root, &target_full).is_some() {
                    let _ = tx.send(PublishMsg::Progress(format!(
                        "发现上次未完成的上传，正在检查仓库「{}」…",
                        target_full
                    )));
                    if cancel.load(Ordering::Relaxed) {
                        let _ = tx.send(PublishMsg::Cancelled(
                            "已取消上传：还没有改动你的 GitHub 账号。".into(),
                        ));
                        return Ok((String::new(), String::new(), Vec::new()));
                    }
                    match github::get_repo_info(&token, &target_full)? {
                        Some(info) => {
                            resumed = true;
                            let _ = tx.send(PublishMsg::Progress(format!(
                                "将继续上次的上传：仓库「{}」已经创建，已上传的文件会自动跳过。",
                                info.full_name
                            )));
                            info
                        }
                        None => {
                            github::remove_upload_checkpoint();
                            let _ = tx.send(PublishMsg::Progress(
                                "上次的仓库已经不存在，将重新创建仓库…".into(),
                            ));
                            if cancel.load(Ordering::Relaxed) {
                                let _ = tx.send(PublishMsg::Cancelled(
                                    "已取消上传：还没有创建仓库，没有改动你的 GitHub 账号。".into(),
                                ));
                                return Ok((String::new(), String::new(), Vec::new()));
                            }
                            github::create_repo_with_branch(
                                &token,
                                &user,
                                &name,
                                private,
                                &desc,
                                Some(desired_branch.as_str()),
                            )?
                        }
                    }
                } else {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = tx.send(PublishMsg::Cancelled(
                            "已取消上传：还没有创建仓库，没有改动你的 GitHub 账号。".into(),
                        ));
                        return Ok((String::new(), String::new(), Vec::new()));
                    }
                    github::create_repo_with_branch(
                        &token,
                        &user,
                        &name,
                        private,
                        &desc,
                        Some(desired_branch.as_str()),
                    )?
                };
                let total_files = rels.len() + if extra_gi.is_some() { 1 } else { 0 };
                if force_upload {
                    github::init_upload_checkpoint(
                        &root,
                        &repo.full_name,
                        &repo.html_url,
                        &repo.default_branch,
                    );
                    let _ = tx.send(PublishMsg::Progress(format!(
                        "正在强制上传 {} 个文件到已有仓库「{}」…",
                        total_files, repo.full_name
                    )));
                } else if !resumed {
                    // 仓库一创建成功就写好断点记录，避免恰好在这里取消后下次无法接着传
                    github::init_upload_checkpoint(
                        &root,
                        &repo.full_name,
                        &repo.html_url,
                        &repo.default_branch,
                    );
                    let _ = tx.send(PublishMsg::Progress(format!(
                        "仓库「{}」已创建，开始上传 {} 个文件…",
                        repo.full_name, total_files
                    )));
                }
                let ptx = tx.clone();
                let upload_res = github::upload_project_files(
                    &token,
                    &repo.full_name,
                    &repo.default_branch,
                    &root,
                    &rels,
                    extra_gi.as_deref(),
                    Some(&cancel),
                    upload_workers,
                    |msg| {
                        let _ = ptx.send(PublishMsg::Progress(msg));
                    },
                );
                match upload_res {
                    Ok(()) => {}
                    Err(e) if e == github::CANCELLED_ERROR => {
                        let _ = tx.send(PublishMsg::Cancelled(format!(
                            "已取消上传。仓库「{}」已经创建，已上传的文件进度会保留；再次点击「创建仓库并上传」可以从断点继续。",
                            repo.full_name
                        )));
                        return Ok((String::new(), String::new(), Vec::new()));
                    }
                    Err(e) => {
                        let failed_file = rels
                            .iter()
                            .find(|r| e.contains(r.as_str()))
                            .cloned()
                            .or_else(|| {
                                if extra_gi.is_some() && e.contains(".gitignore") {
                                    Some(".gitignore".to_string())
                                } else {
                                    None
                                }
                            });
                        let uploaded_paths =
                            github::upload_checkpoint_paths(&root, &repo.full_name);
                        let mut remaining_files: Vec<String> = rels
                            .iter()
                            .filter(|r| !uploaded_paths.contains(*r))
                            .cloned()
                            .collect();
                        if extra_gi.is_some() && !uploaded_paths.contains(".gitignore") {
                            remaining_files.push(".gitignore".to_string());
                        }
                        let done = total_files.saturating_sub(remaining_files.len());
                        let failed_file = failed_file.or_else(|| remaining_files.first().cloned());
                        let tail = if e.contains("进度会保留") || e.contains("断点") {
                            e
                        } else {
                            format!(
                                "{}\n已上传的文件进度会保留，再次点击「创建仓库并上传」可以从断点继续。",
                                e
                            )
                        };
                        let _ = tx.send(PublishMsg::UploadFailed {
                            message: tail,
                            failed_file,
                            remaining_files,
                            done,
                            total: total_files,
                        });
                        return Ok((String::new(), String::new(), Vec::new()));
                    }
                }
                // 记住这个文件夹上传到了哪个仓库，下次打开软件可以直接去第 5 步发 Release
                store::save_repo(&root, &repo.full_name, &repo.html_url, &repo.default_branch);
                // 刚写入仓库识别文件的文件夹也记进第 1 步历史记录
                store::record_folder_history_with_limit(&root, history_limit);
                Ok((repo.full_name, repo.html_url, Vec::new()))
            })();
            match res {
                Ok((full, url, extra)) if !full.is_empty() => {
                    let _ = tx.send(PublishMsg::Done(Ok((full, url, extra))));
                }
                Ok(_) => {
                    // 取消/失败消息已经在上面发过
                }
                Err(e) => {
                    let _ = tx.send(PublishMsg::Done(Err(e)));
                }
            }
            ctx2.request_repaint();
        });
    }

    /// 在后台向 GitHub 验证令牌（不卡住界面）
    fn start_login_verify(&mut self, ctx: &egui::Context) {
        if self.login_busy {
            return;
        }
        let token = self.token_input.trim().to_string();
        if token.is_empty() {
            self.login_error = Some("请先把 GitHub 令牌粘贴到下面的输入框里。".into());
            self.login_note = None;
            return;
        }
        self.login_busy = true;
        self.login_error = None;
        self.login_note = None;
        let tx = self.login_tx.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let res = github::get_user(&token);
            let _ = tx.send((token, res));
            ctx2.request_repaint();
        });
    }

    /// GitHub Device Flow 可用的 Client ID：优先用设置里填写的，其次读环境变量。
    fn device_flow_client_id(&self) -> String {
        let from_settings = self.settings.oauth_client_id.trim();
        if !from_settings.is_empty() {
            return from_settings.to_string();
        }
        std::env::var("GHPUB_GITHUB_CLIENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    /// 开始 GitHub Device Flow 账号授权登录：后台申请设备码并轮询授权结果。
    fn start_device_login(&mut self, ctx: &egui::Context) {
        if self.device_busy {
            return;
        }
        let client_id = self.device_flow_client_id();
        if client_id.is_empty() {
            self.device_error = Some(
                "没有配置 GitHub OAuth Client ID，暂时不能使用账号授权登录，请用下面的令牌登录。"
                    .into(),
            );
            return;
        }
        self.device_busy = true;
        self.device_start = None;
        self.device_error = None;
        self.login_error = None;
        self.login_note = None;
        let cancel = Arc::new(AtomicBool::new(false));
        self.device_cancel = Some(cancel.clone());
        let tx = self.device_tx.clone();
        let ctx2 = ctx.clone();
        diag::log("授权", "开始 GitHub Device Flow 账号授权登录");
        std::thread::spawn(move || {
            let start = match github::start_device_flow(&client_id) {
                Ok(s) => s,
                Err(e) => {
                    diag::log("授权", &format!("申请设备码失败：{}", e));
                    let _ = tx.send(DeviceFlowMsg::Done(Err(e)));
                    ctx2.request_repaint();
                    return;
                }
            };
            let _ = tx.send(DeviceFlowMsg::Code(Ok(start.clone())));
            ctx2.request_repaint();
            let deadline = Instant::now() + Duration::from_secs(start.expires_in.max(30));
            let mut interval = start.interval.max(1).min(30);
            loop {
                // 分段等待，用户取消时不用等完整轮询间隔
                let pause_start = Instant::now();
                while pause_start.elapsed() < Duration::from_secs(interval) {
                    if cancel.load(Ordering::Relaxed) {
                        let _ = tx.send(DeviceFlowMsg::Done(Err("已取消 GitHub 账号授权登录。".into())));
                        ctx2.request_repaint();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                match github::poll_device_flow(&client_id, &start.device_code) {
                    Ok(github::DeviceFlowPoll::Pending) => {
                        if Instant::now() >= deadline {
                            let _ = tx.send(DeviceFlowMsg::Done(Err(
                                "设备验证码已过期，请重新点击账号授权登录。".into(),
                            )));
                            ctx2.request_repaint();
                            return;
                        }
                    }
                    Ok(github::DeviceFlowPoll::SlowDown) => {
                        interval = (interval + 5).min(30);
                    }
                    Ok(github::DeviceFlowPoll::Authorized(token)) => {
                        match github::get_user(&token) {
                            Ok(user) => {
                                let _ = tx.send(DeviceFlowMsg::Done(Ok((token, user))));
                            }
                            Err(e) => {
                                let _ = tx.send(DeviceFlowMsg::Done(Err(e)));
                            }
                        }
                        ctx2.request_repaint();
                        return;
                    }
                    Ok(github::DeviceFlowPoll::Expired) => {
                        let _ = tx.send(DeviceFlowMsg::Done(Err(
                            "设备验证码已过期，请重新点击账号授权登录。".into(),
                        )));
                        ctx2.request_repaint();
                        return;
                    }
                    Ok(github::DeviceFlowPoll::Denied) => {
                        let _ = tx.send(DeviceFlowMsg::Done(Err(
                            "你在 GitHub 授权页面上取消了授权。".into(),
                        )));
                        ctx2.request_repaint();
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(DeviceFlowMsg::Done(Err(e)));
                        ctx2.request_repaint();
                        return;
                    }
                }
            }
        });
    }

    fn cancel_device_login(&mut self) {
        if let Some(c) = &self.device_cancel {
            c.store(true, Ordering::Relaxed);
        }
    }

    /// 接收账号授权登录的结果
    fn poll_device_messages(&mut self, ctx: &egui::Context) {
        loop {
            match self.device_rx.try_recv() {
                Ok(DeviceFlowMsg::Code(Ok(start))) => {
                    self.device_start = Some(start);
                    ctx.request_repaint();
                }
                Ok(DeviceFlowMsg::Code(Err(e))) => {
                    self.device_busy = false;
                    self.device_cancel = None;
                    self.device_error = Some(e);
                    ctx.request_repaint();
                }
                Ok(DeviceFlowMsg::Done(Ok((token, user)))) => {
                    self.device_busy = false;
                    self.device_cancel = None;
                    self.device_start = None;
                    self.device_error = None;
                    if let Err(e) = github::save_auth(&token, &user.login) {
                        diag::log("授权", &format!("账号授权成功但保存登录信息失败：{}", e));
                        self.login_error = Some(format!("登录成功，但保存到本机失败：{}", e));
                    } else {
                        self.login_error = None;
                        self.login_note = Some(format!(
                            "✓ 已通过 GitHub 账号授权登录：{}。登录信息已加密保存在本机。",
                            user.login
                        ));
                        diag::log("授权", &format!("账号授权登录成功：{}", user.login));
                    }
                    self.token_input = token;
                    self.show_token = false;
                    self.github_user = Some(user.login);
                    self.github_scopes = user.scopes;
                    self.token_expires_at = user.token_expires_at;
                    ctx.request_repaint();
                }
                Ok(DeviceFlowMsg::Done(Err(e))) => {
                    self.device_busy = false;
                    self.device_cancel = None;
                    self.device_start = None;
                    self.device_error = Some(e);
                    ctx.request_repaint();
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    fn start_scan(&mut self, path: PathBuf, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.folder_history_open = false;
        // 选择过且根目录带仓库识别文件的文件夹，记进第 1 步历史下拉栏
        store::record_folder_history_with_limit(&path, self.settings.folder_history_max);
        self.scanning_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        self.scanning = true;
        self.error = None;
        self.template_notice = None;
        self.notice_ai_open = false;
        self.notice_ai_copied = false;
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let marks = self.store.marks_for(&path);
        std::thread::spawn(move || {
            let r = scanner::scan_with(&path, &marks);
            let _ = tx.send(r);
            ctx2.request_repaint();
        });
    }

    /// 处理列表里点的小按钮：更新标记 → 存盘 → 重新扫描一次
    fn apply_actions(&mut self, actions: Vec<Action>, ctx: &egui::Context) {
        let Some(root) = self.report.as_ref().map(|r| r.root.clone()) else {
            return;
        };
        let mut changed = false;
        for a in actions {
            match a {
                Action::SetMust(rel) => {
                    self.store.set_must(&root, &rel, true);
                    changed = true;
                }
                Action::ClearMust(rel) => {
                    self.store.set_must(&root, &rel, false);
                    changed = true;
                }
                Action::SetExcluded(rel) => {
                    self.store.set_excluded(&root, &rel, true);
                    changed = true;
                }
                Action::ClearExcluded(rel) => {
                    self.store.set_excluded(&root, &rel, false);
                    changed = true;
                }
                Action::ClearAll => {
                    self.store.clear(&root);
                    changed = true;
                }
                Action::OpenImportPanel => {
                    self.import_panel_open = true;
                    self.import_notice = None;
                }
                Action::CloseImportPanel => {
                    self.import_panel_open = false;
                }
                Action::CloseImportNotice => {
                    self.import_notice = None;
                }
                Action::OpenNoticeAiPrompt => {
                    if let Some(rep) = self.report.as_ref() {
                        self.notice_ai_text = notice_ai_prompt(rep);
                        self.notice_ai_open = true;
                        self.notice_ai_copied = false;
                    }
                }
                Action::CopyAiPrompt => {
                    ctx.copy_text(ai_prompt(&root));
                    self.import_notice = Some(ImportNotice {
                        kind: NoticeKind::Good,
                        title: "已复制询问 AI 的提示词".into(),
                        detail: "发给 AI 后，把它回复的清单粘贴到「导入 AI 上传清单」的输入框，或者保存成 .txt 文件后点「从文件选择…」导入。".into(),
                    });
                }
                Action::ImportPaste => {
                    let text = self.import_paste.clone();
                    self.handle_import_text(&root, &text, ctx);
                }
                Action::PickImportFile => {
                    let picked = rfd::FileDialog::new()
                        .set_title("选择 AI 生成的上传清单")
                        .add_filter("清单文件 (*.txt)", &["txt", "md", "json"])
                        .set_directory(&root)
                        .pick_file();
                    if let Some(path) = picked {
                        match read_text_file(&path) {
                            Ok(text) => self.handle_import_text(&root, &text, ctx),
                            Err(e) => {
                                self.import_notice = Some(ImportNotice {
                                    kind: NoticeKind::Bad,
                                    title: "读取清单文件失败".into(),
                                    detail: e,
                                });
                            }
                        }
                    }
                }
            }
        }
        if changed {
            self.store.save();
            self.start_scan(root, ctx);
        }
    }

    /// 一键生成缺失的 README.md / LICENSE（MIT）/ .gitignore 模板文件，已有文件不会被覆盖
    fn generate_missing_templates(&mut self, ctx: &egui::Context) {
        let Some(rep) = self.report.as_ref() else {
            return;
        };
        let root = rep.root.clone();
        let need_readme = !rep.project.has_readme;
        let need_license = !rep.project.has_license;
        let need_gitignore = !rep.project.has_gitignore;
        if !need_readme && !need_license && !need_gitignore {
            self.set_template_notice(
                "README、LICENSE、.gitignore 都已经存在，不需要生成模板。".into(),
            );
            return;
        }
        let name = rep
            .project
            .name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| {
                root.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "我的项目".to_string())
            });
        let kind_label = rep.project.kind.label().to_string();
        let gi_content = if need_gitignore {
            Some(generate_gitignore(rep))
        } else {
            None
        };
        let author = self
            .github_user
            .clone()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| "作者".to_string());
        let year = current_year_approx();

        let mut written: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();

        if need_readme {
            let path = root.join("README.md");
            if !path.exists() {
                let content = format!(
                    "# {name}\n\n{name} 是一个{kind}。\n\n## 功能简介\n\n- 在这里简要介绍这个软件能做什么\n- 可以列出主要功能、使用场景和特色\n\n## 运行 / 使用\n\n请在这里补充运行环境和启动方法（例如双击生成的 exe，或按项目构建工具的命令编译运行）。\n\n## 项目结构\n\n- `src/`：源代码目录（如果项目有）\n- `README.md`：项目说明（本文件）\n\n## 许可证\n\n本项目采用 MIT License，详见 `LICENSE` 文件。\n",
                    name = name,
                    kind = kind_label
                );
                match std::fs::write(&path, content) {
                    Ok(()) => written.push("README.md".to_string()),
                    Err(e) => failed.push(format!("README.md（{}）", e)),
                }
            }
        }
        if need_license {
            let path = root.join("LICENSE");
            if !path.exists() {
                let content = format!(
                    "MIT License\n\nCopyright (c) {year} {author}\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the \"Software\"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n",
                    year = year,
                    author = author
                );
                match std::fs::write(&path, content) {
                    Ok(()) => written.push("LICENSE（MIT）".to_string()),
                    Err(e) => failed.push(format!("LICENSE（{}）", e)),
                }
            }
        }
        if let Some(gi) = gi_content {
            let path = root.join(".gitignore");
            if !path.exists() {
                match std::fs::write(&path, gi) {
                    Ok(()) => written.push(".gitignore".to_string()),
                    Err(e) => failed.push(format!(".gitignore（{}）", e)),
                }
            }
        }

        if !written.is_empty() {
            self.start_scan(root, ctx);
            let mut msg = format!(
                "已在文件夹里生成模板：{}，正在重新扫描，生成的文件会自动加入上传清单。",
                written.join("、")
            );
            if !failed.is_empty() {
                msg.push_str(&format!("；失败：{}", failed.join("、")));
            }
            self.set_template_notice(msg);
        } else if !failed.is_empty() {
            self.set_template_notice(format!("模板生成失败：{}", failed.join("、")));
        } else {
            self.set_template_notice(
                "没有生成新的模板文件（可能文件已经存在），也没有覆盖任何现有文件。".into(),
            );
        }
    }

    /// 显示模板生成提示，5 秒后自动消失
    fn set_template_notice(&mut self, msg: String) {
        self.template_notice = Some((msg, Instant::now() + Duration::from_secs(5)));
    }

    /// 各类临时提示只显示 5 秒，到时间自动隐藏；重新出现或换成新内容时重新计时
    /// 启动后台检查 GitHub Releases 是否有新版本
    fn start_update_check(&mut self, ctx: &egui::Context) {
        self.start_update_check_inner(ctx, false);
    }

    /// 在「软件介绍」窗口手动点「检查更新」：重新检查一次，并把结果显示给用户
    fn start_manual_update_check(&mut self, ctx: &egui::Context) {
        self.update_manual_note = None;
        if self.update_checking {
            // 启动时的自动检查还没结束，直接复用这次结果，结束后按手动检查显示
            self.manual_update_check = true;
            ctx.request_repaint();
            return;
        }
        self.start_update_check_inner(ctx, true);
        ctx.request_repaint();
    }

    fn start_update_check_inner(&mut self, ctx: &egui::Context, manual: bool) {
        self.update_check_started = true;
        self.update_checking = true;
        self.manual_update_check = manual;
        let tx = self.update_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = github::check_app_update();
            let _ = tx.send(UpdateMsg::CheckDone(res));
            ctx.request_repaint();
        });
    }

    /// 点击「确认更新」后：后台下载 Releases 里的最新安装包
    fn start_update_download(&mut self, ctx: &egui::Context) {
        let Some(info) = self.update_info.clone() else {
            return;
        };
        let Some(asset) = info.asset.clone() else {
            self.update_error = Some(
                "这个 Release 没有附带可下载的 Windows 安装包，请打开 Release 页面手动下载。"
                    .into(),
            );
            return;
        };
        if let Err(e) = github::validate_update_source(&info) {
            diag::log("更新", &format!("更新来源校验失败：{}", e));
            self.update_error = Some(e);
            return;
        }
        diag::log(
            "更新",
            &format!("更新来源校验通过：{}（{}）", github::APP_UPDATE_REPO, info.html_url),
        );
        let dest = std::env::temp_dir()
            .join("RepoPilotUpdate")
            .join(format!("RepoPilot_v{}.exe", info.new_version));
        if let Some(parent) = dest.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                self.update_error = Some(format!("无法创建更新文件夹：{}", e));
                return;
            }
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.update_cancel_flag = Some(cancel.clone());
        self.update_downloading = true;
        self.update_downloaded_path = None;
        self.update_verify_note = None;
        self.update_error = None;
        self.update_cancelled_note = false;
        self.update_downloaded_bytes = 0;
        self.update_total_bytes = asset.size;
        self.update_speed_bps = 0.0;
        self.update_last_sample = Some((Instant::now(), 0));
        let tx = self.update_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let tx_progress = tx.clone();
            let ctx_progress = ctx.clone();
            let res = github::download_app_update(
                &asset.download_url,
                &dest,
                asset.size,
                asset.digest.as_deref(),
                move |bytes| {
                    let _ = tx_progress.send(UpdateMsg::Progress(bytes));
                    ctx_progress.request_repaint();
                },
                cancel,
            );
            let done = res.map(|_| dest);
            let _ = tx.send(UpdateMsg::DownloadDone(done));
            ctx.request_repaint();
        });
    }

    /// 接收后台检查更新 / 下载进度 / 下载完成的消息
    fn poll_update_messages(&mut self, ctx: &egui::Context) {
        loop {
            match self.update_rx.try_recv() {
                Ok(UpdateMsg::CheckDone(res)) => {
                    self.update_checking = false;
                    let manual = self.manual_update_check;
                    self.manual_update_check = false;
                    match res {
                        Ok(Some(info)) => {
                            self.update_info = Some(info);
                            if manual {
                                // 手动检查发现新版本：直接打开更新弹窗
                                self.update_manual_note = None;
                                self.show_about = false;
                                self.update_dialog_open = true;
                                self.update_error = None;
                                self.update_cancelled_note = false;
                            }
                        }
                        Ok(None) => {
                            if manual {
                                self.update_info = None;
                                self.update_manual_note = Some((
                                    format!(
                                        "当前已经是最新版本（v{}）。",
                                        env!("CARGO_PKG_VERSION")
                                    ),
                                    false,
                                ));
                            }
                        }
                        Err(e) => {
                            diag::log("更新", &format!("检查更新失败：{}", e));
                            if manual {
                                self.update_manual_note =
                                    Some((format!("检查更新失败：{}", e), true));
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                Ok(UpdateMsg::Progress(bytes)) => {
                    let now = Instant::now();
                    if let Some((last_t, last_b)) = self.update_last_sample {
                        let dt = now.duration_since(last_t).as_secs_f64();
                        if dt >= 0.12 && bytes >= last_b {
                            let instant = (bytes - last_b) as f64 / dt;
                            self.update_speed_bps = if self.update_speed_bps <= 0.0 {
                                instant
                            } else {
                                self.update_speed_bps * 0.65 + instant * 0.35
                            };
                            self.update_last_sample = Some((now, bytes));
                        }
                    } else {
                        self.update_last_sample = Some((now, bytes));
                    }
                    self.update_downloaded_bytes = bytes;
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Ok(UpdateMsg::DownloadDone(Ok(path))) => {
                    self.update_downloading = false;
                    self.update_cancel_flag = None;
                    self.update_speed_bps = 0.0;
                    self.update_error = None;
                    self.update_cancelled_note = false;
                    self.update_verify_note = Some(format!(
                        "发布来源已校验：GitHub 官方仓库 {}；文件大小和 SHA-256 已与 Release 附件摘要核对一致。",
                        github::APP_UPDATE_REPO
                    ));
                    diag::log("更新", "安装包下载完成，发布来源与 SHA-256 校验通过");
                    if let Ok(meta) = std::fs::metadata(&path) {
                        self.update_downloaded_bytes = meta.len();
                        if self.update_total_bytes == 0 {
                            self.update_total_bytes = meta.len();
                        }
                    }
                    self.update_downloaded_path = Some(path);
                    ctx.request_repaint();
                }
                Ok(UpdateMsg::DownloadDone(Err(e))) => {
                    self.update_downloading = false;
                    self.update_cancel_flag = None;
                    self.update_speed_bps = 0.0;
                    if e == github::CANCELLED_ERROR {
                        self.update_downloaded_bytes = 0;
                        self.update_cancelled_note = true;
                        self.update_error = None;
                    } else {
                        diag::log("更新", &format!("下载或校验更新安装包失败：{}", e));
                        self.update_error = Some(e);
                    }
                    ctx.request_repaint();
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    fn cancel_update_download(&mut self) {
        if let Some(flag) = &self.update_cancel_flag {
            flag.store(true, Ordering::Relaxed);
        }
    }

    /// 下载完成后：退出当前软件，让后台 PowerShell 把下载的新 exe 覆盖到当前位置并重新打开
    fn install_downloaded_update(&self) -> Result<(), String> {
        let downloaded = self
            .update_downloaded_path
            .clone()
            .ok_or_else(|| "还没有下载好新版本。".to_string())?;
        let current =
            std::env::current_exe().map_err(|e| format!("找不到当前软件的位置：{}", e))?;
        // 先确认软件所在文件夹可写；如果放在 Program Files 或只读目录，就不要贸然退出
        if let Some(parent) = current.parent() {
            let probe = parent.join(format!(".repopilot_update_probe_{}", std::process::id()));
            match std::fs::File::create(&probe) {
                Ok(_) => {
                    let _ = std::fs::remove_file(&probe);
                }
                Err(_) => {
                    return Err("当前软件所在的文件夹没有写入权限（可能放在了 Program Files 或只读目录）。可以点「打开所在文件夹」，把新版本安装包手动复制出来使用。".into());
                }
            }
        }
        let quote = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
        let src = quote(&downloaded);
        let dst = quote(&current);
        let backup_path = PathBuf::from(format!("{}.bak", current.display()));
        let bak = quote(&backup_path);
        diag::log(
            "更新",
            &format!(
                "准备安装更新：旧版本备份到 {}，失败时自动恢复旧版本",
                backup_path.display()
            ),
        );
        let script = format!(
            "Start-Sleep -Milliseconds 1200; $dst={dst}; $src={src}; $bak={bak}; $backed=$false; for($i=0;$i -lt 30;$i++){{ try{{ Copy-Item -LiteralPath $dst -Destination $bak -Force -ErrorAction Stop; if((Test-Path -LiteralPath $bak) -and ((Get-Item -LiteralPath $bak).Length -gt 0)){{ $backed=$true; break }} }} catch{{}}; Start-Sleep -Milliseconds 500 }}; if(-not $backed){{ Start-Process -FilePath $dst -WorkingDirectory (Split-Path -Parent $dst); exit 1 }}; $updated=$false; for($i=0;$i -lt 30 -and -not $updated;$i++){{ try{{ Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop; $updated=$true }} catch{{ Start-Sleep -Milliseconds 500 }} }}; $ok=$false; if($updated){{ $proc=$null; try{{ $proc=Start-Process -FilePath $dst -WorkingDirectory (Split-Path -Parent $dst) -PassThru -ErrorAction Stop }} catch{{ $proc=$null }}; if($proc -ne $null){{ Start-Sleep -Seconds 3; if(-not $proc.HasExited){{ $ok=$true }} }} }}; if(-not $ok){{ try{{ Copy-Item -LiteralPath $bak -Destination $dst -Force -ErrorAction Stop; Start-Process -FilePath $dst -WorkingDirectory (Split-Path -Parent $dst) }} catch{{}} }}"
        );
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.arg("-NoProfile")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-WindowStyle")
            .arg("Hidden")
            .arg("-Command")
            .arg(script);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .map_err(|e| format!("无法启动更新程序：{}", e))?;
        // 给 PowerShell 一点启动时间，然后退出旧版本，释放 exe 文件锁
        std::thread::sleep(Duration::from_millis(180));
        std::process::exit(0);
    }

    /// 记住当前窗口大小：拖动调整大小时每 250ms 最多保存一次，关闭窗口时立即保存最终大小
    fn remember_window_size(&mut self, ctx: &egui::Context) {
        let Some((w, h)) = ctx.input(|i| {
            i.viewport()
                .inner_rect
                .map(|rect| (rect.width(), rect.height()))
        }) else {
            return;
        };
        if !w.is_finite()
            || !h.is_finite()
            || w < MIN_WINDOW_SIZE[0]
            || h < MIN_WINDOW_SIZE[1]
            || w > MAX_RESTORED_WINDOW_SIZE[0]
            || h > MAX_RESTORED_WINDOW_SIZE[1]
        {
            return;
        }
        self.current_window_size = [w, h];
        let changed = (w - self.saved_window_size[0]).abs() >= 1.0
            || (h - self.saved_window_size[1]).abs() >= 1.0;
        if !changed {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.window_size_saved_at);
        let closing = ctx.input(|i| i.viewport().close_requested());
        if closing || elapsed >= Duration::from_millis(250) {
            self.save_window_size_now(now);
        } else {
            // 拖动结束后即使不再移动鼠标，也会再刷新一帧把最终尺寸写进去
            ctx.request_repaint_after(Duration::from_millis(250) - elapsed);
        }
    }

    fn save_window_size_now(&mut self, now: Instant) {
        let size = self.current_window_size;
        self.saved_window_size = size;
        self.window_size_saved_at = now;
        let _ = store::save_window_size(size[0].round() as u32, size[1].round() as u32);
    }

    fn auto_hide_notices(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let mut map = std::mem::take(&mut self.notice_deadlines);
        macro_rules! check_notice {
            ($key:literal => $field:ident) => {
                if notice_expired($key, self.$field.as_deref(), now, &mut map) {
                    self.$field = None;
                }
            };
        }
        check_notice!("login_note" => login_note);
        check_notice!("login_error" => login_error);
        check_notice!("publish_error" => publish_error);
        check_notice!("latest_note" => latest_note);
        check_notice!("latest_error" => latest_error);
        check_notice!("release_dup_note" => release_dup_note);
        check_notice!("release_dup_error" => release_dup_error);
        check_notice!("release_error" => release_error);
        check_notice!("repos_error" => repos_error);
        check_notice!("edit_error" => edit_error);
        check_notice!("edit_cancelled_note" => edit_cancelled_note);
        check_notice!("edit_compare_error" => edit_compare_error);
        // 导入 AI 清单的提示（可能是成功、警告或错误）同样 5 秒后自动隐藏
        let import_text = self
            .import_notice
            .as_ref()
            .map(|n| format!("{}|{}", n.title, n.detail));
        if notice_expired("import_notice", import_text.as_deref(), now, &mut map) {
            self.import_notice = None;
        }
        check_notice!("release_manage_notice" => release_manage_notice);
        check_notice!("release_manage_error" => release_manage_error);
        check_notice!("repo_settings_notice" => repo_settings_notice);
        check_notice!("repo_settings_error" => repo_settings_error);
        // 只要还有提示在显示，就在到期时自动刷新界面，不需要移动鼠标
        let next = map.values().map(|(_, until)| *until).min();
        self.notice_deadlines = map;
        if let Some(until) = next {
            ctx.request_repaint_after(until.saturating_duration_since(now));
        }
    }

    /// 把一段清单文字里的文件标成「必须上传」（加入「将上传」），并给出中文反馈
    fn handle_import_text(&mut self, root: &Path, text: &str, ctx: &egui::Context) {
        let Some(rep) = self.report.as_ref() else {
            return;
        };
        let plan = plan_import(rep, text);
        if plan.add_must.is_empty()
            && plan.already == 0
            && plan.missing.is_empty()
            && plan.rejected.is_empty()
        {
            self.import_notice = Some(ImportNotice {
                kind: NoticeKind::Bad,
                title: "清单是空的，或者内容里没有路径".into(),
                detail: "请让 AI 按格式重新输出：纯文本，每行一个相对软件文件夹的路径，例如 src/main.rs；不要编号、不要解释。".into(),
            });
            return;
        }
        for rel in &plan.add_must {
            self.store.set_must(root, rel, true);
        }
        let added = plan.add_must.len();
        let notice = notice_from_plan(&plan);
        self.import_notice = Some(notice);
        if added > 0 {
            self.store.save();
            self.import_panel_open = false;
            self.import_paste.clear();
            self.start_scan(root.to_path_buf(), ctx);
        } else if plan.already > 0 {
            self.import_panel_open = false;
        }
    }

    fn scan_from_input(&mut self, ctx: &egui::Context) {
        let raw = self.path_input.trim().trim_matches('"').trim().to_string();
        if raw.is_empty() {
            self.error = Some("请先选择文件夹，或者把文件夹路径粘贴到输入框里。".into());
            self.report = None;
            return;
        }
        let p = PathBuf::from(&raw);
        if p.is_file() {
            // 选到了文件夹里的某个文件：自动改为扫描它所在的文件夹
            if let Some(parent) = p.parent() {
                self.path_input = parent.display().to_string();
                self.tab = Tab::Upload;
                self.start_scan(parent.to_path_buf(), ctx);
                return;
            }
        }
        self.path_input = raw;
        self.tab = Tab::Upload;
        self.start_scan(p, ctx);
    }

    fn draw_pick_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut history_btn_rect: Option<egui::Rect> = None;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("第 1 步 · 选择软件文件夹")
                    .size(15.5)
                    .strong()
                    .color(TEXT_MAIN),
            );
            ui.label(
                RichText::new("选中软件根目录（里面有 Cargo.toml、package.json、src 等文件或文件夹）。扫描完成后会列出上传清单，由你确认后再上传。")
                    .size(12.8)
                    .color(TEXT_SUB),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                // 输入框右侧先留出历史下拉按钮（36 + 间距 10）的位置
                let buttons_w = 246.0 + 46.0;
                let edit_w = (ui.available_width() - buttons_w).max(200.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.path_input)
                        // 示例路径拆开拼接，避免扫描本软件源码时把这里识别成本机绝对路径
                        .hint_text(concat!("例如：", "E", ":\\ruanjian\\PDF原图提取"))
                        .desired_width(edit_w)
                        .align(egui::Align2::LEFT_CENTER),
                );
                let enter_pressed =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                // 历史文件夹下拉按钮：放在输入框和「选择文件夹…」之间
                let hist_enabled = !self.scanning;
                let (hrect, hresp) = ui.allocate_exact_size(
                    egui::vec2(36.0, 36.0),
                    if hist_enabled {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    },
                );
                let hovered = hist_enabled && hresp.hovered();
                let open = self.folder_history_open;
                let fill = if !hist_enabled {
                    SOFT_BG
                } else if hovered || open {
                    ACCENT_SOFT
                } else {
                    Color32::WHITE
                };
                let stroke_color = if open || hovered {
                    ACCENT_BORDER
                } else {
                    CARD_BORDER
                };
                ui.painter().rect(
                    hrect,
                    egui::CornerRadius::same(9),
                    fill,
                    egui::Stroke::new(1.0, stroke_color),
                    egui::StrokeKind::Inside,
                );
                let tri_color = if !hist_enabled {
                    TEXT_MUTED
                } else if open || hovered {
                    ACCENT_DARK
                } else {
                    TEXT_MAIN
                };
                let c = hrect.center();
                let tri = if open {
                    vec![
                        egui::pos2(c.x - 4.5, c.y + 2.5),
                        egui::pos2(c.x + 4.5, c.y + 2.5),
                        egui::pos2(c.x, c.y - 3.0),
                    ]
                } else {
                    vec![
                        egui::pos2(c.x - 4.5, c.y - 2.5),
                        egui::pos2(c.x + 4.5, c.y - 2.5),
                        egui::pos2(c.x, c.y + 3.0),
                    ]
                };
                ui.painter().add(egui::Shape::convex_polygon(
                    tri,
                    tri_color,
                    egui::Stroke::NONE,
                ));
                let hresp = if hist_enabled {
                    hresp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text("打开历史文件夹列表（只记录带仓库识别文件的文件夹）")
                } else {
                    hresp.on_hover_text("正在扫描，请稍等")
                };
                if hresp.clicked() && hist_enabled {
                    self.folder_history_open = !self.folder_history_open;
                }
                history_btn_rect = Some(hrect);

                let pick_clicked = ui
                    .add_enabled(
                        !self.scanning,
                        primary_button("选择文件夹…", 108.0),
                    )
                    .clicked();
                let rescan_clicked = ui
                    .add_enabled(!self.scanning, ghost_button("开始扫描", 84.0))
                    .clicked();

                if pick_clicked {
                    self.folder_history_open = false;
                    let mut dlg = rfd::FileDialog::new().set_title("选择软件所在的文件夹");
                    let cur = self.path_input.trim().to_string();
                    if !cur.is_empty() && Path::new(&cur).is_dir() {
                        dlg = dlg.set_directory(&cur);
                    }
                    if let Some(dir) = dlg.pick_folder() {
                        self.path_input = dir.display().to_string();
                        self.tab = Tab::Upload;
                        self.start_scan(dir, ctx);
                    }
                } else if rescan_clicked || enter_pressed {
                    self.folder_history_open = false;
                    self.scan_from_input(ctx);
                }
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new("也可以把文件夹直接拖进窗口 · 扫描只读不改；认出对应仓库后，会在文件夹里保存一个不会上传的识别文件。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
        });
        if self.folder_history_open {
            if let Some(rect) = history_btn_rect {
                self.draw_folder_history_popup(ctx, rect);
            }
        }
    }

    /// 画第 1 步的历史文件夹下拉栏：只列出根目录里带仓库识别文件、且当前存在的文件夹
    fn draw_folder_history_popup(&mut self, ctx: &egui::Context, anchor: egui::Rect) {
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.folder_history_open = false;
            return;
        }
        let history = store::load_folder_history_with_limit(self.settings.folder_history_max);
        let screen = ctx.content_rect();
        let popup_w = 480.0_f32.min((screen.width() - 24.0).max(260.0));
        let x = (anchor.right() - popup_w).max(screen.left() + 12.0);
        let y = anchor.bottom() + 6.0;
        let mut chosen: Option<PathBuf> = None;
        let area = egui::Area::new(egui::Id::unique("folder_history_popup"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(x, y))
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(12))
                    .inner_margin(egui::Margin::symmetric(12, 10))
                    .shadow(soft_shadow())
                    .show(ui, |ui| {
                        let inner_w = popup_w - 24.0;
                        ui.set_width(inner_w);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("历史文件夹")
                                    .size(13.5)
                                    .strong()
                                    .color(TEXT_MAIN),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("只记录带仓库识别文件的文件夹")
                                            .size(11.2)
                                            .color(TEXT_MUTED),
                                    );
                                },
                            );
                        });
                        ui.add_space(4.0);
                        ui.separator();
                        if history.is_empty() {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("还没有可用的历史记录")
                                    .size(12.8)
                                    .strong()
                                    .color(TEXT_MAIN),
                            );
                            ui.label(
                                RichText::new("选择并扫描过、而且文件夹根目录里带有仓库识别文件（.ghpublisher-repo.txt）的文件夹，会自动出现在这里。")
                                    .size(11.8)
                                    .color(TEXT_SUB),
                            );
                            ui.add_space(6.0);
                        } else {
                            // 提前给列表留出准确高度：1~5 条按实际条数撑开，超过 5 条滚动查看。
                            // 不能只依赖 ScrollArea 自己收缩，否则下拉栏会把后面的记录裁掉。
                            let list_h = (history.len() as f32 * 48.0).min(240.0);
                            ui.allocate_ui_with_layout(
                                egui::vec2(inner_w, list_h),
                                egui::Layout::top_down(egui::Align::LEFT),
                                |ui| {
                                    egui::ScrollArea::vertical()
                                        .id_salt("folder_history_scroll")
                                        .max_height(list_h)
                                        .min_scrolled_height(list_h)
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            for path in &history {
                                                let row_w = ui.available_width();
                                                if folder_history_row(ui, path, row_w).clicked() {
                                                    chosen = Some(path.clone());
                                                }
                                            }
                                        });
                                },
                            );
                        }
                    });
            });
        let clicked_outside = ctx.input(|i| {
            i.pointer.any_pressed()
                && i.pointer
                    .interact_pos()
                    .map(|p| !area.response.rect.contains(p) && !anchor.contains(p))
                    .unwrap_or(false)
        });
        if let Some(path) = chosen {
            self.folder_history_open = false;
            self.path_input = path.display().to_string();
            self.tab = Tab::Upload;
            self.start_scan(path, ctx);
        } else if clicked_outside {
            self.folder_history_open = false;
        }
    }

    /// 第 3 步：登录 GitHub（默认粘贴最小权限的 Fine-grained 令牌；配置了 OAuth Client ID 时可用 Device Flow 账号授权）
    fn draw_login_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        const TOKEN_URL: &str = "https://github.com/settings/personal-access-tokens/new";
        const CLASSIC_TOKEN_URL: &str =
            "https://github.com/settings/tokens/new?scopes=repo&description=RepoPilot";
        let can_device_flow = !self.device_flow_client_id().is_empty();
        let mut do_verify = false;
        let mut do_logout = false;
        let mut do_device_login = false;
        let mut do_device_cancel = false;
        let mut open_url: Option<String> = None;

        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if let Some(user) = self.github_user.clone() {
                notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    // 固定一行高度并垂直居中，避免状态文字偏上、按钮偏下
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 32.0),
                        egui::Layout::left_to_right(egui::Align::Center)
                            .with_cross_align(egui::Align::Center),
                        |ui| {
                            ui.label(
                                RichText::new(format!("✓ 已登录 GitHub：{}", user))
                                    .size(15.0)
                                    .strong()
                                    .color(GREEN_STRONG),
                            );
                            ui.add_space(8.0);
                            if ui.add(ghost_button("退出登录", 88.0)).clicked() {
                                do_logout = true;
                            }
                        },
                    );
                });
                if self.login_busy {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("正在向 GitHub 确认已保存的登录……").size(12.5).color(TEXT_SUB));
                    });
                }
                if let Some(sc) = &self.github_scopes {
                    let has_repo = sc.split(',').any(|s| s.trim() == "repo");
                    if !sc.trim().is_empty() && !has_repo {
                        ui.add_space(8.0);
                        notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new("这个令牌没有勾选 repo（仓库）权限，下一步创建仓库和上传文件时可能会失败。建议点「退出登录」，重新生成令牌并勾选 repo。")
                                    .size(13.0)
                                    .color(AMBER),
                            );
                        });
                    }
                }
                ui.add_space(10.0);
                let next_text = if self.login_from_header {
                    "已完成登录。可以从上方步骤继续操作，或点底部「← 返回确认清单」。"
                } else {
                    "下一步：点底部「下一步：创建仓库并上传」，填写仓库名即可创建仓库并上传文件。"
                };
                ui.label(RichText::new(next_text).size(13.5).color(TEXT_MAIN));
            } else {
                ui.label(
                    RichText::new("登录 GitHub（只需要做一次）")
                        .size(15.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("软件需要授权才能创建仓库和上传文件。令牌用 Windows 加密保存在本机，不会写进源码，也不会随项目上传。")
                        .size(13.0)
                        .color(TEXT_SUB),
                );
                // GitHub Device Flow 账号授权登录（配置了 OAuth Client ID 时条件允许）
                if can_device_flow {
                    ui.add_space(8.0);
                    notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("推荐：使用 GitHub 账号授权登录（Device Flow，不用复制令牌）")
                                .size(13.3)
                                .strong()
                                .color(GREEN_STRONG),
                        );
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("点下面的按钮后，在浏览器里输入一次性验证码并确认授权即可，软件会拿到最小权限的登录凭据。")
                                .size(12.2)
                                .color(TEXT_SUB),
                        );
                        if let Some(start) = &self.device_start {
                            ui.add_space(5.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("一次性验证码：").size(13.0).color(TEXT_MAIN));
                                ui.label(
                                    RichText::new(&start.user_code)
                                        .size(18.0)
                                        .strong()
                                        .color(ACCENT),
                                );
                                if ui.add(ghost_button("复制验证码", 96.0)).clicked() {
                                    ui.ctx().copy_text(start.user_code.clone());
                                }
                                if ui.add(ghost_button("打开 GitHub 授权页面", 166.0)).clicked() {
                                    open_url = Some(start.verification_uri.clone());
                                }
                            });
                            ui.label(
                                RichText::new(format!(
                                    "在打开的页面输入上面的验证码，有效期约 {} 分钟；完成后软件会自动登录。",
                                    (start.expires_in / 60).max(1)
                                ))
                                .size(11.8)
                                .color(TEXT_SUB),
                            );
                        }
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if self.device_busy {
                                ui.spinner();
                                ui.label(
                                    RichText::new("正在等待你在 GitHub 上完成授权…")
                                        .size(12.5)
                                        .color(TEXT_SUB),
                                );
                                if ui.add(ghost_button("取消授权登录", 124.0)).clicked() {
                                    do_device_cancel = true;
                                }
                            } else if ui.add(primary_button("使用 GitHub 账号授权登录", 210.0)).clicked() {
                                do_device_login = true;
                            }
                        });
                    });
                }
                ui.add_space(8.0);
                notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("第一次登录？建议用最小权限的 Fine-grained Token（按下面 5 步）")
                            .size(13.5)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                    ui.add_space(4.0);
                    numbered_step(ui, "1", None, "点下面的「打开 Fine-grained 令牌页面」，登录你的 GitHub 账号。");
                    numbered_step(ui, "2", None, "Token name 填 RepoPilot；Expiration（到期时间）选 90 days 或更短；Resource owner 选你自己。");
                    numbered_step(ui, "3", None, "「存储库访问（Repository access）」：只发布已有仓库就选「仅选择存储库（Only select repositories）」并选中对应仓库；需要软件帮你新建仓库时选「所有仓库（All repositories）」。");
                    numbered_step(ui, "4", None, "「权限（Repository permissions）」：点区域右上角的「+ 添加权限 → 存储库」，找到「内容（Contents）」选 Read and write；「元数据（Metadata）」保持 Read-only（必选）；需要新建/改名/删除仓库再加「管理（Administration）」Read and write；需要上传 .github/workflows 文件再加「工作流（Workflows）」Read and write。其他权限不要添加。");
                    numbered_step(ui, "5", None, "滑到页面底部点「Generate token」，复制生成的 github_pat_... 令牌，粘贴到下面。");
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new("不建议用 Classic Token：勾选 repo 会获得你所有仓库的完整读写权限；Fine-grained Token 可以只授权需要的仓库和最小权限。")
                            .size(11.8)
                            .color(AMBER),
                    );
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary_button("打开 Fine-grained 令牌页面", 196.0)).clicked() {
                        open_url = Some(TOKEN_URL.to_string());
                    }
                    if ui.add(ghost_button("打开 Tokens (classic) 页面", 204.0)).clicked() {
                        open_url = Some(CLASSIC_TOKEN_URL.to_string());
                    }
                    ui.label(
                        RichText::new("令牌只保存在本机，随时可以点「退出登录」清除。")
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                });
                ui.add_space(3.0);
                ui.label(
                    RichText::new("如果习惯使用 Classic Token：点上面的「打开 Tokens (classic) 页面」，登录 GitHub 后勾选 repo 权限，滑到底部点「Generate token」，把生成的 ghp_... 令牌粘贴到下面即可。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                if !can_device_flow {
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new("提示：当前未配置 GitHub OAuth App Client ID，所以使用下面的令牌登录方式；配置后可在设置页启用账号授权登录（Device Flow）。")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                }
                if let Some(err) = &self.device_error {
                    ui.add_space(4.0);
                    ui.label(RichText::new(format!("账号授权登录失败：{}", err)).size(12.0).color(RED));
                }
                if let Some(note) = &self.login_note {
                    ui.add_space(4.0);
                    ui.label(RichText::new(note).size(12.0).color(ACCENT));
                }
                ui.add_space(10.0);
                ui.label(
                    RichText::new("或者粘贴个人访问令牌")
                        .size(13.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.add_space(3.0);
                ui.horizontal(|ui| {
                    let edit_w = (ui.available_width() - 310.0).max(220.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.token_input)
                            .password(!self.show_token)
                            .hint_text("ghp_... 或 github_pat_...")
                            .desired_width(edit_w)
                            .align(egui::Align2::LEFT_CENTER),
                    );
                    if ui
                        .add(ghost_button(if self.show_token { "隐藏" } else { "显示" }, 56.0))
                        .clicked()
                    {
                        self.show_token = !self.show_token;
                    }
                    if self.login_busy {
                        ui.spinner();
                        ui.label(RichText::new("正在验证…").size(13.0).color(TEXT_SUB));
                    } else if ui
                        .add_enabled(
                            !self.token_input.trim().is_empty(),
                            primary_button("验证并登录", 112.0),
                        )
                        .clicked()
                    {
                        do_verify = true;
                    }
                });
                ui.add_space(6.0);
                if let Some(err) = &self.login_error {
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(13.0).color(RED));
                    });
                } else {
                    ui.label(
                        RichText::new("提示：令牌只显示一次；如果忘了复制，重新生成一个即可。")
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                }
            }
        });

        if let Some(u) = open_url {
            github::open_in_browser(&u);
            if self.login_error.is_none() {
                self.login_note = Some(
                    "已尝试打开浏览器；如果没弹出，请手动访问上面的 GitHub 页面。".into(),
                );
            }
        }
        if do_device_cancel {
            self.cancel_device_login();
            self.device_busy = false;
            self.device_cancel = None;
            self.device_start = None;
            self.device_error = Some("已取消 GitHub 账号授权登录。".into());
        }
        if do_device_login {
            self.start_device_login(ctx);
        }
        if do_logout {
            self.cancel_device_login();
            self.device_busy = false;
            self.device_cancel = None;
            self.device_start = None;
            self.device_error = None;
            github::clear_auth();
            self.github_user = None;
            self.github_scopes = None;
            self.token_expires_at = None;
            self.token_input.clear();
            self.show_token = false;
            self.login_error = None;
            self.login_note = None;
            self.repos_list.clear();
            self.repos_loaded = false;
            self.repos_loading = false;
            self.repos_error = None;
            self.reset_edit_state();
        }
        if do_verify {
            self.start_login_verify(ctx);
        }
    }

    /// 第 4 步：填写仓库信息，一键创建仓库并上传文件
    fn draw_publish_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut do_publish = false;
        let mut open_url: Option<String> = None;
        let mut cancel_publish = false;
        // 同名仓库检测：仓库名合法且已登录时自动检查（输入过程中等 450 毫秒再发请求）
        let check_target = match (
            self.github_user.clone(),
            github::validate_repo_name(&self.repo_name),
        ) {
            (Some(user), Ok(name)) => Some((user, name)),
            _ => None,
        };
        if let Some((user, name)) = check_target {
            let key = format!("{}/{}", user, name).to_lowercase();
            if self.repo_check_requested_key != key {
                if self.repo_check_pending_key != key {
                    self.repo_check_pending_key = key.clone();
                    self.repo_check_pending_at = Some(Instant::now() + Duration::from_millis(450));
                    self.publish_preflight = None;
                    self.force_upload_existing = false;
                }
                let due = self
                    .repo_check_pending_at
                    .map(|t| Instant::now() >= t)
                    .unwrap_or(false);
                if due && self.repo_check_pending_key == key {
                    self.repo_check_pending_key.clear();
                    self.repo_check_pending_at = None;
                    self.publish_preflight = None;
                    self.start_repo_name_check(user, name, ctx);
                } else {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
            } else if !self.repo_check_pending_key.is_empty() {
                self.repo_check_pending_key.clear();
                self.repo_check_pending_at = None;
            }
        } else if !self.repo_check_requested_key.is_empty()
            || !self.repo_check_pending_key.is_empty()
            || self.repo_check_exists.is_some()
            || self.repo_check_error.is_some()
        {
            self.repo_check_requested_key.clear();
            self.repo_check_pending_key.clear();
            self.repo_check_pending_at = None;
            self.repo_check_busy = false;
            self.repo_check_done_key.clear();
            self.repo_check_exists = None;
            self.repo_check_error = None;
            self.force_upload_existing = false;
            self.publish_preflight = None;
        }
        if self.publish_preflight.is_none() && self.publish_url.is_none() {
            let pf = self.compute_upload_preflight();
            self.publish_preflight = Some(pf);
        }

        let Some(user) = self.github_user.clone() else {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("还没有登录 GitHub").size(15.0).strong().color(TEXT_MAIN));
                ui.add_space(4.0);
                ui.label(
                    RichText::new("发布前需要先登录 GitHub。请点「← 返回登录」，登录成功后再点「下一步：创建仓库并上传」。")
                        .size(13.5)
                        .color(TEXT_SUB),
                );
            });
            return;
        };

        let info = {
            let Some(rep) = self.report.as_ref() else {
                card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("还没有扫描要发布的文件夹")
                            .size(15.0)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("请先返回确认清单，选好软件文件夹并确认上传清单。")
                            .size(13.5)
                            .color(TEXT_SUB),
                    );
                });
                return;
            };
            let must_files: Vec<&FileEntry> = rep.upload.iter().filter(|f| f.must).collect();
            let upload_n = must_files.len();
            let must_bytes: u64 = must_files.iter().map(|f| f.size).sum();
            let opt_n = rep.upload.len().saturating_sub(upload_n);
            (
                upload_n,
                opt_n,
                must_bytes,
                rep.root.display().to_string(),
                rep.project.has_gitignore,
            )
        };
        let (upload_n, opt_n, upload_bytes, root_display, has_gi) = info;
        let same_repo_exists_current = github::validate_repo_name(&self.repo_name)
            .map(|n| {
                let key = format!("{}/{}", user, n).to_lowercase();
                self.repo_check_done_key == key
                    && !self.repo_check_busy
                    && self.repo_check_exists == Some(true)
            })
            .unwrap_or(false);

        if let Some(url) = self.publish_url.clone() {
            let full_name = self.publish_full_name.clone().unwrap_or_default();
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(if self.publish_was_force {
                            "✓ 强制上传成功！已用「将上传」里的文件覆盖同名仓库的默认分支"
                        } else {
                            "✓ 发布成功！仓库已经创建，「将上传」里的文件都传上去了"
                        })
                        .size(16.0)
                        .strong()
                        .color(GREEN_STRONG),
                    );
                    ui.add_space(4.0);
                    if !full_name.is_empty() {
                        ui.label(
                            RichText::new(format!("仓库名：{}", full_name))
                                .size(13.5)
                                .strong()
                                .color(TEXT_MAIN),
                        );
                    }
                    ui.label(
                        RichText::new("仓库地址（复制到浏览器也能打开）：")
                            .size(12.5)
                            .color(TEXT_SUB),
                    );
                    ui.label(
                        RichText::new(&url)
                            .size(13.5)
                            .strong()
                            .color(ACCENT),
                    );
                    ui.add_space(6.0);
                    if ui.add(primary_button("在浏览器打开仓库", 160.0)).clicked() {
                        open_url = Some(url.clone());
                    }
                });
                ui.add_space(10.0);
                ui.label(
                    RichText::new(if has_gi {
                        "打开仓库地址就能看到你上传的文件和原有的 .gitignore。想改仓库信息或删掉重来，可以到 GitHub 仓库的 Settings 里操作。"
                    } else {
                        "打开仓库地址就能看到你上传的文件和自动生成的 .gitignore。想改仓库信息或删掉重来，可以到 GitHub 仓库的 Settings 里操作。"
                    })
                        .size(13.0)
                        .color(TEXT_SUB),
                );
            });
            if let Some(u) = open_url {
                github::open_in_browser(&u);
            }
            return;
        }

        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("填写仓库信息")
                    .size(15.5)
                    .strong()
                    .color(TEXT_MAIN),
            );
            ui.label(
                RichText::new(format!(
                    "会在账号「{}」下新建一个仓库，并上传「将上传」里的文件。上传只读取源码，不会改动本地文件；完成后会在文件夹里保存一个不会上传的仓库识别文件。",
                    user
                ))
                .size(13.0)
                .color(TEXT_SUB),
            );
            ui.add_space(8.0);
            notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "本次会上传：{} 个文件 · 共 {}",
                        upload_n,
                        format_size(upload_bytes)
                    ))
                    .size(13.5)
                    .strong()
                    .color(TEXT_MAIN),
                );
                if opt_n > 0 {
                    ui.label(
                        RichText::new(format!(
                            "「可上传」里的 {} 个文件不会上传；需要一起上传的话，请回确认清单把它们设为「必须上传」。",
                            opt_n
                        ))
                        .size(12.0)
                        .color(TEXT_SUB),
                    );
                }
                ui.label(
                    RichText::new(format!("来源文件夹：{}", root_display))
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.label(
                    RichText::new(if has_gi {
                        "会带上你文件夹里现有的 .gitignore。"
                    } else {
                        "文件夹里没有 .gitignore，软件会自动生成一份一起上传。"
                    })
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
            });

            if self.publish_busy {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在创建仓库并上传，请不要关闭软件……")
                            .size(14.5)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&self.publish_status)
                        .size(13.0)
                        .color(TEXT_SUB),
                );
                ui.add_space(8.0);
                if ui.add(ghost_button("取消上传", 120.0)).clicked() {
                    cancel_publish = true;
                }
                return;
            }

            if let Some(pf) = &self.publish_preflight {
                let (bg, border, color, title) = if !pf.errors.is_empty() {
                    (
                        RED_SOFT,
                        RED_BORDER,
                        RED,
                        format!("上传前检查：发现 {} 个问题，需要先处理", pf.errors.len()),
                    )
                } else if !pf.warnings.is_empty() {
                    (
                        AMBER_SOFT,
                        AMBER_BORDER,
                        AMBER,
                        format!("上传前检查：有 {} 条提醒", pf.warnings.len()),
                    )
                } else {
                    (
                        GREEN_SOFT,
                        GREEN_BORDER,
                        GREEN_STRONG,
                        "上传前检查通过".to_string(),
                    )
                };
                notice_frame(bg, border).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).size(13.5).strong().color(color));
                    ui.label(
                        RichText::new(format!(
                            "共 {} 个文件 · 合计 {}",
                            pf.total_files,
                            format_size(pf.total_bytes)
                        ))
                        .size(12.0)
                        .color(TEXT_SUB),
                    );
                    for item in &pf.items {
                        let (prefix, item_color) = match item.level {
                            PreflightLevel::Ok => ("✓ ", GREEN_STRONG),
                            PreflightLevel::Info => ("说明：", TEXT_SUB),
                            PreflightLevel::Warn => ("提醒：", AMBER),
                            PreflightLevel::Error => ("✗ ", RED),
                        };
                        ui.label(
                            RichText::new(format!("{}{}", prefix, item.text))
                                .size(12.0)
                                .color(item_color),
                        );
                    }
                });
                ui.add_space(8.0);
            }

            if same_repo_exists_current {
                ui.add_space(8.0);
                let mut force = self.force_upload_existing;
                let force_changed = ui
                    .checkbox(
                        &mut force,
                        RichText::new(
                            "强制上传到同名仓库（会用本次「将上传」里的文件替换该仓库默认分支上的全部文件和提交历史，原有内容会被覆盖）",
                        )
                        .size(13.0)
                        .strong()
                        .color(RED),
                    )
                    .changed();
                if force_changed {
                    self.force_upload_existing = force;
                    self.publish_preflight = None;
                    self.publish_error = None;
                }
            }

            ui.add_space(10.0);
            field_label(ui, "仓库名");
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                let edit_w = (ui.available_width() - 360.0).max(220.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.repo_name)
                        .hint_text("例如 my-first-app")
                        .desired_width(edit_w)
                        .align(egui::Align2::LEFT_CENTER),
                );
                let name_now = self.repo_name.trim();
                ui.label(
                    RichText::new(format!(
                        "→ https://github.com/{}/{}",
                        user,
                        if name_now.is_empty() { "（仓库名）" } else { name_now }
                    ))
                    .size(12.0)
                    .color(TEXT_SUB),
                );
            });
            ui.label(
                RichText::new("只能用英文、数字和 - _ .，不能有空格和中文；提示仓库已存在时，换一个名字即可。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            field_label(ui, "谁能看到");
            ui.add_space(3.0);
            ui.radio_value(&mut self.repo_private, false, "公开 · 别人能看到、下载（推荐，适合分享软件）");
            ui.radio_value(&mut self.repo_private, true, "私有 · 只有你自己能看到，别人打不开链接");

            ui.add_space(10.0);
            field_label(ui, "仓库简介（选填）");
            ui.add_space(3.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.repo_desc)
                    .hint_text("例如：我的第一个 Rust 软件")
                    .desired_width(f32::INFINITY)
                    .align(egui::Align2::LEFT_CENTER),
            );

            ui.add_space(10.0);
            if let Some(err) = &self.publish_error {
                notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(err).size(13.0).color(RED));
                    if self.publish_failed_file.is_some() || self.publish_upload_total > 0 {
                        ui.add_space(5.0);
                        if let Some(failed) = &self.publish_failed_file {
                            ui.label(
                                RichText::new(format!("失败的单个文件：{}", failed))
                                    .size(12.5)
                                    .strong()
                                    .color(RED),
                            );
                        }
                        if !self.publish_remaining_files.is_empty() {
                            ui.label(
                                RichText::new("失败/未上传文件清单：")
                                    .size(12.2)
                                    .strong()
                                    .color(TEXT_MAIN),
                            );
                            for p in self.publish_remaining_files.iter().take(8) {
                                ui.label(
                                    RichText::new(format!("  · {}", p))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                );
                            }
                            if self.publish_remaining_files.len() > 8 {
                                ui.label(
                                    RichText::new(format!(
                                        "  ……还有 {} 个未上传的文件没有全部列出",
                                        self.publish_remaining_files.len() - 8
                                    ))
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                                );
                            }
                        }
                        if self.publish_upload_total > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "已上传并保留：{}／{} 个文件；还有 {} 个没传成功（包含失败的那个和后面排队的）。",
                                    self.publish_upload_done,
                                    self.publish_upload_total,
                                    self.publish_upload_total.saturating_sub(self.publish_upload_done)
                                ))
                                .size(12.2)
                                .color(TEXT_SUB),
                            );
                        }
                        ui.add_space(4.0);
                        if ui
                            .add_enabled(
                                !self.publish_busy && !self.repo_name.trim().is_empty(),
                                primary_button(
                                    &format!(
                                        "只重试失败文件（跳过已上传的 {} 个）",
                                        self.publish_upload_done
                                    ),
                                    270.0,
                                ),
                            )
                            .clicked()
                        {
                            do_publish = true;
                        }
                    }
                });
                ui.add_space(8.0);
            }
            let upload_label = if same_repo_exists_current && self.force_upload_existing {
                format!("强制上传到同名仓库（{} 个文件）", upload_n)
            } else {
                format!("创建仓库并上传（{} 个文件）", upload_n)
            };
            if ui
                .add_enabled(
                    !self.repo_name.trim().is_empty(),
                    primary_button(&upload_label, 280.0),
                )
                .clicked()
            {
                do_publish = true;
            }
        });

        if let Some(u) = open_url {
            github::open_in_browser(&u);
        }
        if cancel_publish {
            if let Some(c) = &self.publish_cancel {
                c.store(true, Ordering::Relaxed);
            }
            self.publish_status = "正在取消…（正在上传的文件结束后停止）".into();
        }
        if do_publish {
            self.start_publish(ctx);
        }
    }

    /// 第 5 步：发布Release
    ///
    /// 可以从主界面直接进入，不会重新上传源码，也不会新建仓库；
    /// 只在已有仓库里创建 Release，并把勾选的 exe / msi / zip 等安装包作为附件上传。
    fn draw_release_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut do_release = false;
        let mut open_url: Option<String> = None;
        let mut refresh_repos = false;
        let mut read_local_version = false;
        let mut pick_assets = false;
        let mut cancel_release = false;
        let mut check_dups = false;
        let mut repo_edited = false;
        let mut refresh_releases = false;
        let mut edit_release_req: Option<github::ReleaseRecord> = None;
        let mut delete_release_req: Option<github::ReleaseRecord> = None;
        let mut refresh_refs = false;

        let Some(user) = self.github_user.clone() else {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("还没有登录 GitHub")
                        .size(15.0)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("发布Release前需要先登录 GitHub。请点左下角「← 返回登录」，登录成功后再直接进入第 5 步；不用重新上传源码。")
                        .size(13.5)
                        .color(TEXT_SUB),
                );
            });
            return;
        };

        let candidates: Vec<(String, u64)> = self
            .report
            .as_ref()
            .map(|rep| {
                release_candidates(rep)
                    .into_iter()
                    .map(|e| (e.rel.clone(), e.size))
                    .collect()
            })
            .unwrap_or_default();
        let dup_current_sig = {
            let assets = self.release_selected_assets();
            self.release_dup_signature(&user, &assets)
        };

        if let Some(url) = self.release_url.clone() {
            let full = self.release_full_name.clone().unwrap_or_default();
            let tag = self.release_tag.clone();
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(if self.release_created_draft {
                            "✓ Release 已创建并保存为草稿（别人暂时看不到，可在 GitHub 网页或下方列表里再发布）"
                        } else {
                            "✓ Release 发布成功！别人已经可以在 GitHub 下载了"
                        })
                            .size(16.0)
                            .strong()
                            .color(GREEN_STRONG),
                    );
                    ui.add_space(4.0);
                    if !full.is_empty() {
                        ui.label(
                            RichText::new(format!("仓库：{}   ·   版本：{}", full, tag))
                                .size(13.5)
                                .strong()
                                .color(TEXT_MAIN),
                        );
                    }
                    ui.label(
                        RichText::new("Release 页面地址（复制到浏览器也能打开）：")
                            .size(12.5)
                            .color(TEXT_SUB),
                    );
                    ui.label(
                        RichText::new(&url)
                            .size(13.5)
                            .strong()
                            .color(ACCENT),
                    );
                    ui.add_space(6.0);
                    if ui.add(primary_button("打开发布页面", 152.0)).clicked() {
                        open_url = Some(url.clone());
                    }
                    if !self.release_verify.is_empty() {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("附件校验结果（文件名、大小、SHA-256）：")
                                .size(12.5)
                                .strong()
                                .color(TEXT_MAIN),
                        );
                        for line in &self.release_verify {
                            let color = if line.starts_with("✗") { RED } else { GREEN_STRONG };
                            ui.label(RichText::new(line).size(12.2).color(color));
                        }
                    }
                });
                ui.add_space(10.0);
                ui.label(
                    RichText::new("以后软件更新时，再回到这一步填一个新的版本号，就能发布下一版 Release；第 4 步不需要重新上传源码。")
                        .size(13.0)
                        .color(TEXT_SUB),
                );
            });
            if let Some(u) = open_url {
                github::open_in_browser(&u);
            }
            return;
        }

        // 进入第 5 步（或换了仓库）后，自动读一次上次 Release 的标题来填发布标题
        self.maybe_start_auto_title_fetch(ctx);
        // 进入第 5 步后自动读取仓库的分支和已有标签（用于选择目标分支/已有标签），失败时只提示不阻塞发布
        if let Ok(repo_now) = github::validate_repo_name(&self.release_repo_name) {
            let full_now = format!("{}/{}", user, repo_now);
            if self.release_refs_for != full_now && !self.release_refs_loading {
                self.start_fetch_release_refs(ctx);
            }
        }
        let release_preflight = self.compute_release_preflight();

        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("填写发布信息")
                    .size(15.5)
                    .strong()
                    .color(TEXT_MAIN),
            );
            ui.label(
                RichText::new(format!(
                    "不会重新上传源码，也不会新建仓库。只在账号「{}」的已有仓库里创建 Release 并上传安装包，别人打开 Release 页面就能下载。",
                    user
                ))
                .size(13.0)
                .color(TEXT_SUB),
            );
            if self.report.is_none() {
                ui.add_space(3.0);
                ui.label(
                    RichText::new("没有扫描本地文件夹也可以：直接选择账号里的仓库，再手动挑选安装包文件。")
                        .size(12.8)
                        .color(ACCENT),
                );
            }
            if let Some(saved) = &self.release_saved_full {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "已识别上次上传到的仓库：{}（不对可在下面修改）",
                        saved
                    ))
                    .size(12.0)
                    .color(GREEN_STRONG),
                );
            }

            ui.add_space(10.0);
            field_label(ui, "仓库名（GitHub 上已有的仓库）");
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                let edit_w = (ui.available_width() - 360.0).max(200.0);
                let repo_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.release_repo_name)
                        .hint_text("例如 my-first-app")
                        .desired_width(edit_w)
                        .align(egui::Align2::LEFT_CENTER),
                );
                if repo_resp.lost_focus() && repo_resp.changed() {
                    repo_edited = true;
                }
                let name_now = self.release_repo_name.trim();
                ui.label(
                    RichText::new(format!(
                        "→ https://github.com/{}/{}",
                        user,
                        if name_now.is_empty() { "（仓库名）" } else { name_now }
                    ))
                    .size(12.0)
                    .color(TEXT_SUB),
                );
            });
            let repo_list = self.repos_list.clone();
            let cur_repo = self.release_repo_name.trim().to_lowercase();
            let matched_full = repo_list
                .iter()
                .find(|r| {
                    r.full_name
                        .split_once('/')
                        .map(|(_, n)| n.eq_ignore_ascii_case(&cur_repo))
                        .unwrap_or(false)
                })
                .map(|r| r.full_name.clone());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("我的 GitHub 仓库：")
                        .size(12.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                if self.repos_loading {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在读取你账号里的仓库…")
                            .size(12.5)
                            .color(TEXT_SUB),
                    );
                } else if repo_list.is_empty() {
                    let text = if self.repos_loaded {
                        "没有读取到仓库".to_string()
                    } else if self.repos_error.is_some() {
                        "读取失败".to_string()
                    } else {
                        "点「读取我的仓库」".to_string()
                    };
                    ui.label(RichText::new(text).size(12.5).color(TEXT_SUB));
                } else {
                    let selected_text = match &matched_full {
                        Some(full) => format!("{}（已选中）", full),
                        None if cur_repo.is_empty() => {
                            format!("点这里选择我的仓库（共 {} 个）", repo_list.len())
                        }
                        None => format!(
                            "当前填的仓库不在列表里，点这里选择（共 {} 个）",
                            repo_list.len()
                        ),
                    };
                    let mut chosen = matched_full.clone().unwrap_or_default();
                    let mut picked: Option<String> = None;
                    egui::ComboBox::from_id_salt("release_repo_pick")
                        .selected_text(selected_text)
                        .width(330.0)
                        .show_ui(ui, |ui| {
                            for r in &repo_list {
                                let label = if r.private {
                                    format!("{}（私有）", r.full_name)
                                } else {
                                    r.full_name.clone()
                                };
                                let mut resp = ui.selectable_value(&mut chosen, r.full_name.clone(), label);
                                if !r.description.trim().is_empty() {
                                    resp = resp.on_hover_text(r.description.trim());
                                }
                                if resp.changed() {
                                    if let Some((_, n)) = chosen.split_once('/') {
                                        picked = Some(n.to_string());
                                    }
                                }
                            }
                        });
                    if let Some(n) = picked {
                        if self
                            .release_saved_full
                            .as_ref()
                            .map(|s| {
                                s.split_once('/')
                                    .map(|(_, old)| !old.eq_ignore_ascii_case(&n))
                                    .unwrap_or(true)
                            })
                            .unwrap_or(false)
                        {
                            self.release_saved_full = None;
                        }
                        self.release_repo_name = n.clone();
                        self.release_manual_files.clear();
                        self.release_manual_selected.clear();
                        let full = format!("{}/{}", user, n);
                        // 和「编辑仓库文件」一样：优先看当前第 1 步文件夹是否就是这个仓库的，
                        // 否则到第 1 步历史记录里找有关联仓库识别文件的本地文件夹，找到就自动切换并扫描，
                        // 扫描完成后刷新版本标签、标题、更新说明、附件勾选等发布表单内容。
                        let linked_current = self.local_root_for_repo(&full).is_some();
                        let history_target = if linked_current {
                            None
                        } else {
                            store::find_history_folder_for_repo(
                                &full,
                                self.settings.folder_history_max,
                            )
                        };
                        if linked_current {
                            self.prepare_release_fields(true);
                            self.release_repo_name = n.clone();
                            self.release_saved_full = Some(full.clone());
                        } else if let Some(folder) = history_target {
                            if self
                                .report
                                .as_ref()
                                .map(|r| r.root == folder)
                                .unwrap_or(false)
                            {
                                self.prepare_release_fields(true);
                                self.release_repo_name = n.clone();
                                self.release_saved_full = Some(full.clone());
                            } else {
                                self.release_after_scan_for = Some(full.clone());
                                self.path_input = folder.display().to_string();
                                if !self.scanning {
                                    self.start_scan(folder, ctx);
                                }
                            }
                        } else {
                            self.reset_release_fields_for_repo_switch();
                        }
                        self.auto_title_fetch_wanted = true;
                        repo_edited = true;
                    }
                }
                if self.repos_loading {
                    // 读取时不再重复触发
                } else if ui
                    .add_enabled(
                        !self.repos_loading,
                        ghost_button(
                            if self.repos_loaded || self.repos_error.is_some() {
                                "刷新"
                            } else {
                                "读取我的仓库"
                            },
                            110.0,
                        ),
                    )
                    .clicked()
                {
                    refresh_repos = true;
                }
                if ui.add(ghost_button("在浏览器查看仓库", 142.0)).clicked() {
                    open_url = Some(format!(
                        "https://github.com/{}?tab=repositories",
                        user
                    ));
                }
            });
            if let Some(err) = &self.repos_error {
                ui.label(
                    RichText::new(format!("读取仓库列表失败：{}", err))
                        .size(12.0)
                        .color(RED),
                );
            } else if self.repos_loaded && repo_list.is_empty() {
                ui.label(
                    RichText::new("这个 GitHub 账号下还没有仓库。请先完成第 4 步创建仓库并上传源码，或者先到 GitHub 网页创建仓库，再把仓库名填到上面的输入框。")
                        .size(12.0)
                        .color(TEXT_SUB),
                );
            } else if self.repos_loaded && repo_list.len() >= 100 {
                ui.label(
                    RichText::new("只显示最近更新的 100 个仓库；如果需要更早的仓库，可以把仓库名直接填到上面的输入框里。")
                        .size(12.0)
                        .color(TEXT_SUB),
                );
            }
            ui.add_space(10.0);
            field_label(ui, "版本标签（必填）");
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.release_tag)
                        .hint_text("例如 v1.0.0")
                        .desired_width(170.0)
                        .align(egui::Align2::LEFT_CENTER),
                );
                if ui
                    .add(ghost_button("读取本地最新版本", 160.0))
                    .on_hover_text("重新读取本地项目配置文件（Cargo.toml、package.json 等）里的版本号，并填入上面的版本标签")
                    .clicked()
                {
                    read_local_version = true;
                }
                if self.latest_busy {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在参考上次发布标题…")
                            .size(12.0)
                            .color(TEXT_SUB),
                    );
                }
                ui.label(
                    RichText::new("同一个版本标签不能重复发布；下次更新时换一个更大的版本号即可。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
            if let Some(note) = &self.latest_note {
                ui.label(RichText::new(note).size(12.0).color(GREEN_STRONG));
            }
            if let Some(err) = &self.latest_error {
                ui.label(RichText::new(format!("读取最新版本失败：{}", err)).size(12.0).color(RED));
            }

            // 已有标签选择：可以直接用仓库里已有的标签发布 Release，也可以在上面填新版本号
            let existing_tags = self.release_tags.clone();
            let existing_branches = self.release_branches.clone();
            let mut picked_tag: Option<String> = None;
            let mut picked_branch: Option<String> = None;
            if !existing_tags.is_empty() {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("仓库已有标签：")
                            .size(12.5)
                            .color(TEXT_SUB),
                    );
                    let selected_tag_text = if self
                        .release_tag
                        .trim()
                        .len() > 0
                        && existing_tags.iter().any(|t| t == self.release_tag.trim())
                    {
                        format!("使用已有标签：{}", self.release_tag.trim())
                    } else {
                        format!("从 {} 个已有标签中选择（也可以直接输入新版本号）", existing_tags.len())
                    };
                    egui::ComboBox::from_id_salt("release_existing_tag_pick")
                        .selected_text(selected_tag_text)
                        .width(300.0)
                        .show_ui(ui, |ui| {
                            for t in &existing_tags {
                                if ui
                                    .selectable_label(self.release_tag.trim() == t.as_str(), t)
                                    .clicked()
                                {
                                    picked_tag = Some(t.clone());
                                }
                            }
                        });
                });
            }

            ui.add_space(10.0);
            field_label(ui, "目标分支（选填，留空使用仓库默认分支）");
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                let branch_text = if self.release_target_branch.trim().is_empty() {
                    "仓库默认分支（推荐）".to_string()
                } else {
                    self.release_target_branch.trim().to_string()
                };
                egui::ComboBox::from_id_salt("release_target_branch_pick")
                    .selected_text(branch_text)
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                self.release_target_branch.trim().is_empty(),
                                "仓库默认分支（推荐）",
                            )
                            .clicked()
                        {
                            picked_branch = Some(String::new());
                        }
                        for b in &existing_branches {
                            if ui
                                .selectable_label(
                                    self.release_target_branch.trim() == b.as_str(),
                                    b,
                                )
                                .clicked()
                            {
                                picked_branch = Some(b.clone());
                            }
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut self.release_target_branch)
                        .hint_text("留空 = 默认分支，也可手动填分支名")
                        .desired_width(230.0)
                        .align(egui::Align2::LEFT_CENTER),
                );
                if self.release_refs_loading {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在读取分支和标签…")
                            .size(12.0)
                            .color(TEXT_SUB),
                    );
                } else {
                    if ui.add(ghost_button("刷新分支/标签", 128.0)).clicked() {
                        refresh_refs = true;
                    }
                }
            });
            if let Some(t) = picked_tag {
                self.release_tag = t;
            }
            if let Some(b) = picked_branch {
                self.release_target_branch = b;
            }
            if let Some(err) = &self.release_refs_error {
                ui.label(
                    RichText::new(format!(
                        "读取分支/标签失败：{}（不影响发布：可以手动填分支名，或不填使用默认分支）",
                        err
                    ))
                    .size(12.0)
                    .color(AMBER),
                );
            } else {
                ui.label(
                    RichText::new("目标分支决定 Release 页「Source code」源码压缩包从哪个分支生成；如果使用已有标签，标签已经指向某个提交时以标签为准。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            }

            ui.add_space(10.0);
            field_label(ui, "发布标题（选填）");
            ui.add_space(3.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.release_title)
                    .hint_text("不填就用版本标签，例如：我的软件 v1.0.0")
                    .desired_width(f32::INFINITY)
                    .align(egui::Align2::LEFT_CENTER),
            );
            ui.label(
                RichText::new("会自动参考上次 Release 标题的格式并拼上当前版本号，也可以随时手动修改。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.release_prerelease, "标记为预发布（Beta）");
                ui.label(
                    RichText::new("GitHub 会显示 Pre-release 标记，普通用户不会把它当成正式版。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.release_draft, "先保存为草稿（暂不公开）");
                ui.label(
                    RichText::new("勾选后只有你自己能在 GitHub 看到，之后可以到下方「已有 Release」或网页里编辑并发布。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });

            ui.add_space(10.0);
            field_label(ui, "更新说明（选填，会显示在下载页面）");
            ui.add_space(3.0);
            egui::ScrollArea::vertical()
                .id_salt("release_notes_scroll")
                .min_scrolled_height(120.0)
                .max_height(160.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.release_notes)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .hint_text("写下这一版更新了什么；会自动从更新日志里带出来，也可以自己改。"),
                    );
                });
            ui.label(
                RichText::new("会自动读取扫描文件夹根目录的更新日志（支持 更新日志.txt / CHANGELOG.md / CHANGELOG.txt / 更新记录.txt），只截取当前版本号对应的一段（最多 3000 字）。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
            ui.label(
                RichText::new("没有扫描本地文件夹时默认填入「发布 v1.0.0 版本」；修改版本号后这段说明不会自动跟着变，需要时请手动调整。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                field_label(ui, "安装包附件（选填）");
                ui.label(
                    RichText::new("可以不上传附件，只发布版本说明")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                if ui.add(ghost_button("选择安装包文件…", 150.0)).clicked() {
                    pick_assets = true;
                }
                let dup_btn = ui.add_enabled(
                    !self.release_dup_busy,
                    ghost_button("检查附件是否重复", 164.0),
                );
                if dup_btn
                    .on_hover_text("检查当前勾选的附件和这个仓库里往期 Release 的附件是否内容相同（只比较 SHA-256，不比较文件名）；发现内容相同会提示")
                    .clicked()
                {
                    check_dups = true;
                }
                if self.report.is_some() {
                    ui.label(
                        RichText::new(format!(
                            "从「已跳过」中找到 {} 个安装包候选",
                            candidates.len()
                        ))
                        .size(12.0)
                        .color(TEXT_MUTED),
                    );
                }
            });
            ui.add_space(3.0);
            if candidates.is_empty() && self.release_manual_files.is_empty() {
                ui.label(
                    RichText::new("点上面的「选择安装包文件…」，可以直接选电脑里的 exe / msi / zip 等安装包；不选附件也可以发布。")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            } else {
                let manual_files = self.release_manual_files.clone();
                let mut remove_idx: Option<usize> = None;
                egui::ScrollArea::vertical()
                    .id_salt("release_assets_scroll")
                    .max_height(108.0)
                    .show(ui, |ui| {
                        for (rel, size) in &candidates {
                            let mut checked = self.release_selected.contains(rel);
                            let resp = ui.checkbox(
                                &mut checked,
                                format!("{}（{}）", rel, format_size(*size)),
                            );
                            if resp.changed() {
                                if checked {
                                    self.release_selected.insert(rel.clone());
                                } else {
                                    self.release_selected.remove(rel);
                                }
                            }
                        }
                        for (idx, path) in manual_files.iter().enumerate() {
                            let key = path_key(path);
                            let mut checked = self.release_manual_selected.contains(&key);
                            let name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| path.display().to_string());
                            let size = std::fs::metadata(path)
                                .map(|m| m.len())
                                .unwrap_or(0);
                            ui.horizontal(|ui| {
                                let resp = ui.checkbox(
                                    &mut checked,
                                    format!("{}（{}，手动选择）", name, format_size(size)),
                                );
                                if resp.changed() {
                                    if checked {
                                        self.release_manual_selected.insert(key.clone());
                                    } else {
                                        self.release_manual_selected.remove(&key);
                                    }
                                }
                                if ui.small_button("移除").clicked() {
                                    remove_idx = Some(idx);
                                }
                            });
                        }
                    });
                if let Some(idx) = remove_idx {
                    if idx < self.release_manual_files.len() {
                        let removed = self.release_manual_files.remove(idx);
                        self.release_manual_selected.remove(&path_key(&removed));
                    }
                }
            }

            ui.add_space(4.0);
            if self.release_dup_busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在检测选中的附件是否和 Release 里已上传的文件相同…")
                            .size(12.5)
                            .color(TEXT_SUB),
                    );
                });
            } else if self.release_dup_sig.as_deref() == Some(dup_current_sig.as_str()) {
                if let Some(err) = &self.release_dup_error {
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!("检测失败：{}", err))
                                .size(12.5)
                                .color(RED),
                        );
                    });
                }
                if let Some(note) = &self.release_dup_note {
                    ui.label(RichText::new(note).size(12.5).color(GREEN_STRONG));
                }
                if !self.release_dup_matches.is_empty() {
                    let matches = self.release_dup_matches.clone();
                    notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "提示：发现 {} 个要上传的附件和往期 Release 里已上传的文件内容完全相同！",
                                matches.len()
                            ))
                            .size(13.5)
                            .strong()
                            .color(AMBER),
                        );
                        ui.add_space(3.0);
                        let row_h =
                            ui.spacing().interact_size.y.max(18.0) + ui.spacing().item_spacing.y;
                        let max_h = row_h * matches.len().min(5) as f32;
                        egui::ScrollArea::vertical()
                            .id_salt("release_dup_warn_scroll")
                            .max_height(max_h)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                for m in &matches {
                                    let text = match m.kind {
                                        github::ReleaseDuplicateKind::SameFile => format!(
                                            "• 「{}」和 Release「{}」里已上传的「{}」内容完全相同（同名）",
                                            m.local_label, m.release_tag, m.asset_name
                                        ),
                                        github::ReleaseDuplicateKind::SameContent => format!(
                                            "• 「{}」和 Release「{}」里已上传的「{}」内容完全相同（文件名不同）",
                                            m.local_label, m.release_tag, m.asset_name
                                        ),
                                    };
                                    ui.label(RichText::new(text).size(12.5).color(TEXT_MAIN));
                                }
                            });
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new("说明：只校验文件内容是否相同（按 SHA-256 比较），文件名与往期 Release 相同但内容不同不会提示，可以正常上传；如果是有意重复发布同一个文件，忽略此提示即可。")
                                .size(12.0)
                                .color(AMBER),
                        );
                    });
                }
                if !self.release_dup_latest_lines.is_empty() {
                    ui.add_space(5.0);
                    notice_frame(SOFT_BG, CARD_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("与上次 Release 对比（文件名 / 大小 / SHA-256）：")
                                .size(12.5)
                                .strong()
                                .color(TEXT_MAIN),
                        );
                        for line in &self.release_dup_latest_lines {
                            ui.label(
                                RichText::new(line)
                                    .size(12.2)
                                    .color(TEXT_SUB),
                            );
                        }
                    });
                }
            }

            let (pf_bg, pf_border, pf_color, pf_title) = if !release_preflight.errors.is_empty() {
                (
                    RED_SOFT,
                    RED_BORDER,
                    RED,
                    format!(
                        "上传前检查：发现 {} 个问题，需要先处理",
                        release_preflight.errors.len()
                    ),
                )
            } else if !release_preflight.warnings.is_empty() {
                (
                    AMBER_SOFT,
                    AMBER_BORDER,
                    AMBER,
                    format!("上传前检查：有 {} 条提醒", release_preflight.warnings.len()),
                )
            } else {
                (
                    GREEN_SOFT,
                    GREEN_BORDER,
                    GREEN_STRONG,
                    "上传前检查通过".to_string(),
                )
            };
            ui.add_space(8.0);
            notice_frame(pf_bg, pf_border).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(pf_title)
                        .size(13.5)
                        .strong()
                        .color(pf_color),
                );
                ui.label(
                    RichText::new(format!(
                        "共 {} 个附件 · 合计 {}",
                        release_preflight.total_files,
                        format_size(release_preflight.total_bytes)
                    ))
                    .size(12.0)
                    .color(TEXT_SUB),
                );
                for item in &release_preflight.items {
                    let (prefix, item_color) = match item.level {
                        PreflightLevel::Ok => ("✓ ", GREEN_STRONG),
                        PreflightLevel::Info => ("说明：", TEXT_SUB),
                        PreflightLevel::Warn => ("提醒：", AMBER),
                        PreflightLevel::Error => ("✗ ", RED),
                    };
                    ui.label(
                        RichText::new(format!("{}{}", prefix, item.text))
                            .size(12.0)
                            .color(item_color),
                    );
                }
            });

            if self.release_busy {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在发布Release，请不要关闭软件……")
                            .size(14.5)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                });
                ui.add_space(4.0);
                ui.label(RichText::new(&self.release_status).size(13.0).color(TEXT_SUB));
                ui.add_space(8.0);
                if ui.add(ghost_button("取消发布", 120.0)).clicked() {
                    cancel_release = true;
                }
                return;
            }

            ui.add_space(8.0);
            if let Some(err) = &self.release_error {
                notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(err).size(13.5).color(RED));
                });
                ui.add_space(8.0);
            }
            let selected_n = candidates
                .iter()
                .filter(|(rel, _)| self.release_selected.contains(rel))
                .count()
                + self
                    .release_manual_files
                    .iter()
                    .filter(|p| self.release_manual_selected.contains(&path_key(p)))
                    .count();
            let can_click = !self.release_repo_name.trim().is_empty()
                && !self.release_tag.trim().is_empty();
            if ui
                .add_enabled(
                    can_click,
                    primary_button(
                        &format!("发布Release到 GitHub（{} 个附件）", selected_n),
                        340.0,
                    ),
                )
                .clicked()
            {
                if self.settings.confirm_release {
                    self.release_confirm_open = true;
                } else {
                    do_release = true;
                }
            }
        });

        // 「已有 Release」管理区：查看、编辑或删除当前仓库里已经发布过的版本
        ui.add_space(10.0);
        let manage_list = self.release_list.clone();
        let manage_loading = self.release_list_loading;
        let manage_busy = self.release_manage_busy;
        let manage_error = self.release_manage_error.clone();
        let manage_notice = self.release_manage_notice.clone();
        let manage_repo_ok = github::validate_repo_name(&self.release_repo_name).is_ok();
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("已有 Release（可编辑或删除）")
                        .size(15.0)
                        .strong()
                        .color(TEXT_MAIN),
                );
                if ui
                    .add_enabled(!manage_loading, ghost_button("刷新列表", 110.0))
                    .clicked()
                {
                    refresh_releases = true;
                }
                if manage_loading {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在读取 Release 列表…")
                            .size(12.0)
                            .color(TEXT_SUB),
                    );
                }
            });
            ui.label(
                RichText::new("这里列出当前仓库已经创建的 Release。可以修改标题和更新说明、切换预发布/草稿状态，也可以删除旧版本（删除后不能恢复）。")
                    .size(12.5)
                    .color(TEXT_SUB),
            );
            ui.add_space(6.0);
            if manage_busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在处理已有 Release 操作，请稍候……")
                            .size(12.5)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                });
            }
            if let Some(err) = &manage_error {
                notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(err).size(12.5).color(RED));
                });
            }
            if let Some(msg) = &manage_notice {
                notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(msg).size(12.5).color(GREEN_STRONG));
                });
            }
            if !manage_repo_ok {
                ui.label(
                    RichText::new("先在上面填写或选择一个正确的仓库名，这里会列出仓库里已有的 Release。")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            } else if manage_loading && manage_list.is_empty() {
                ui.label(
                    RichText::new("正在读取，请稍等……")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            } else if !manage_loading && manage_error.is_none() && manage_list.is_empty() {
                ui.label(
                    RichText::new("这个仓库还没有发布过 Release。填好上面的发布信息，点下面的按钮就可以发布第一版。")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            } else if !manage_list.is_empty() {
                egui::ScrollArea::vertical()
                    .id_salt("release_manage_list_scroll")
                    .min_scrolled_height(280.0)
                    .max_height(380.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for r in &manage_list {
                            egui::Frame::new()
                                .fill(SOFT_BG)
                                .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                                .corner_radius(egui::CornerRadius::same(10))
                                .inner_margin(egui::Margin::symmetric(14, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(format!("{}  ·  {}", r.title, r.tag_name))
                                                .size(13.5)
                                                .strong()
                                                .color(TEXT_MAIN),
                                        );
                                        if r.draft {
                                            ui.label(
                                                RichText::new("草稿")
                                                    .size(11.5)
                                                    .strong()
                                                    .color(AMBER),
                                            );
                                        }
                                        if r.prerelease {
                                            ui.label(
                                                RichText::new("预发布")
                                                    .size(11.5)
                                                    .strong()
                                                    .color(ACCENT),
                                            );
                                        }
                                    });
                                    let assets_size: u64 = r.assets.iter().map(|a| a.size).sum();
                                    let date = r
                                        .created_at
                                        .get(0..10)
                                        .unwrap_or(r.created_at.as_str());
                                    ui.label(
                                        RichText::new(format!(
                                            "附件 {} 个（{}）{}",
                                            r.assets.len(),
                                            format_size(assets_size),
                                            if date.is_empty() {
                                                String::new()
                                            } else {
                                                format!("  ·  {}", date)
                                            }
                                        ))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                !manage_busy && r.id != 0,
                                                ghost_button("编辑", 74.0),
                                            )
                                            .clicked()
                                        {
                                            edit_release_req = Some(r.clone());
                                        }
                                        if ui
                                            .add_enabled(
                                                !manage_busy && r.id != 0,
                                                ghost_button("删除", 74.0),
                                            )
                                            .clicked()
                                        {
                                            delete_release_req = Some(r.clone());
                                        }
                                        if !r.html_url.trim().is_empty()
                                            && ui
                                                .add(ghost_button("在浏览器打开", 132.0))
                                                .clicked()
                                        {
                                            github::open_in_browser(r.html_url.trim());
                                        }
                                    });
                                });
                            ui.add_space(6.0);
                        }
                    });
            }
        });

        if let Some(r) = edit_release_req {
            self.release_edit_target = Some(r.clone());
            self.release_edit_title = r.title.clone();
            self.release_edit_notes = r.body.clone();
            self.release_edit_prerelease = r.prerelease;
            self.release_edit_draft = r.draft;
            self.release_edit_new_assets.clear();
            self.release_manage_error = None;
            self.release_manage_notice = None;
            self.release_edit_open = true;
        }
        if let Some(r) = delete_release_req {
            self.release_delete_target = Some(r);
            self.release_delete_tag = false;
            self.release_manage_error = None;
        }
        if refresh_releases {
            self.start_fetch_releases(ctx);
        }

        if repo_edited {
            self.auto_title_fetch_wanted = true;
            self.release_list.clear();
            self.release_list_loading = false;
            self.release_manage_error = None;
            self.release_manage_notice = None;
            self.release_edit_open = false;
            self.release_delete_target = None;
            self.release_branches.clear();
            self.release_tags.clear();
            self.release_refs_for.clear();
            self.release_refs_error = None;
            self.release_target_branch.clear();
            self.release_verify.clear();
            self.release_dup_sig = None;
            self.release_dup_auto_sig = None;
            self.release_dup_note = None;
            self.release_dup_error = None;
            self.release_dup_matches.clear();
            self.release_dup_latest_lines.clear();
            self.start_fetch_releases(ctx);
        }
        if refresh_refs {
            self.release_refs_for.clear();
            self.start_fetch_release_refs(ctx);
        }
        if cancel_release {
            if let Some(c) = &self.release_cancel {
                c.store(true, Ordering::Relaxed);
            }
            self.release_status = "正在取消…（当前安装包上传结束后停止）".into();
        }
        if do_release {
            self.start_release(ctx);
        }
        if refresh_repos {
            self.start_fetch_repos(ctx);
        }
        if read_local_version {
            self.apply_local_project_version();
        }
        if pick_assets {
            if let Some(files) = rfd::FileDialog::new()
                .set_title("选择要上传的 Release 安装包")
                .add_filter(
                    "安装包",
                    &["exe", "msi", "zip", "7z", "rar", "apk", "gz", "tar"],
                )
                .add_filter("所有文件", &["*"])
                .pick_files()
            {
                for p in files {
                    let key = path_key(&p);
                    if !self.release_manual_files.iter().any(|x| path_key(x) == key) {
                        self.release_manual_files.push(p);
                    }
                    self.release_manual_selected.insert(key);
                }
            }
        }
        if check_dups {
            self.start_check_release_duplicates(ctx);
        }
        // 勾选附件后自动做一次「与上次 Release 对比」：文件名、大小、SHA-256 是否变化
        if !self.release_busy && !self.release_dup_busy {
            let assets_now = self.release_selected_assets();
            if !assets_now.is_empty() {
                let sig_now = self.release_dup_signature(&user, &assets_now);
                if self.release_dup_sig.as_deref() != Some(sig_now.as_str())
                    && self.release_dup_auto_sig.as_deref() != Some(sig_now.as_str())
                {
                    self.release_dup_auto_sig = Some(sig_now);
                    self.start_check_release_duplicates(ctx);
                }
            }
        }
        if let Some(u) = open_url {
            github::open_in_browser(&u);
        }
    }

    /// 仓库文件编辑页：直接查看、修改、上传、删除 GitHub 仓库里的文件，并支持新建文件夹
    fn draw_repo_edit_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut refresh_repos = false;
        let mut do_load_dir = false;
        let mut manual_refresh_dir = false;
        let mut open_file: Option<String> = None;
        let mut do_save = false;
        let mut do_bulk_delete: Option<Vec<(String, String, bool)>> = None;
        let mut pick_upload = false;
        let mut pick_upload_folder = false;
        let mut new_folder_path: Option<String> = None;
        let mut go_up = false;
        let mut cancel_edit_clicked = false;
        let mut confirm_overwrite = false;
        let mut cancel_overwrite = false;
        let mut retry_upload_clicked = false;
        let mut give_up_retry = false;
        let mut replace_updates_clicked = false;
        let mut add_new_clicked = false;
        let mut ask_delete_missing_clicked = false;
        let mut confirm_delete_missing_clicked = false;
        let mut cancel_delete_missing_clicked = false;
        let mut scan_compare_clicked = false;
        let mut open_repo_settings = false;
        let mut show_diff_req: Option<String> = None;

        let Some(user) = self.github_user.clone() else {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("还没有登录 GitHub")
                        .size(15.0)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("要查看和编辑自己 GitHub 仓库里的文件，需要先登录。请先点「← 返回登录」，登录成功后再回来点「编辑仓库文件…」；不需要重新扫描或上传整个软件。")
                        .size(13.5)
                        .color(TEXT_SUB),
                );
            });
            return;
        };

        // 正处在该仓库编辑界面时，定期检查关联的本地文件夹有没有变更：
        // 有变更提醒重新扫描，没有变更继续沿用最后一次的对比记录。
        if self.page == Page::RepoEdit {
            self.check_edit_compare_local_changes(ctx);
        }

        // ---------------- 文件编辑界面 ----------------
        if let Some(mut file) = self.edit_file.clone() {
            let mut back = false;
            let err = self.edit_error.clone();
            let working = self.edit_working;
            let status = self.edit_status.clone();

            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                let title = format!("编辑文件：{}", file.path);
                ui.label(
                    RichText::new(title)
                        .size(15.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("直接修改下面的内容，点「保存到 GitHub」后会产生一次提交；仓库里的文件会立刻更新，不用重新上传整个项目。")
                        .size(12.5)
                        .color(TEXT_SUB),
                );
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("repo_edit_text_scroll")
                    .max_height(350.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut file.content)
                                .desired_rows(16)
                                .desired_width(f32::INFINITY)
                                .hint_text("在这里输入文件内容…"),
                        );
                    });

                ui.add_space(8.0);
                ui.label(
                    RichText::new("提交说明（会显示在 GitHub 的提交记录里，可以不改）")
                        .size(13.0)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.add_space(3.0);
                ui.add(
                    egui::TextEdit::singleline(&mut file.commit_msg)
                        .desired_width(f32::INFINITY)
                        .align(egui::Align2::LEFT_CENTER),
                );

                if let Some(e) = &err {
                    ui.add_space(8.0);
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(e).size(13.0).color(RED));
                    });
                }

                ui.add_space(10.0);
                if working {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(&status).size(13.5).color(TEXT_SUB));
                    });
                } else {
                    ui.horizontal(|ui| {
                        let changed = file.content != file.original;
                        if ui
                            .add_enabled(changed, primary_button("保存到 GitHub", 172.0))
                            .clicked()
                        {
                            do_save = true;
                        }
                        if ui
                            .add(ghost_button("← 取消并返回文件列表", 190.0))
                            .clicked()
                        {
                            back = true;
                        }
                        if !changed {
                            ui.label(
                                RichText::new("内容还没有改动")
                                    .size(12.0)
                                    .color(TEXT_SUB),
                            );
                        }
                    });
                }
            });

            if back {
                self.edit_file = None;
                self.edit_error = None;
                self.edit_notice = None;
            } else {
                self.edit_file = Some(file);
                if do_save {
                    self.start_save_edit_file(ctx);
                }
            }
            return;
        }

        // ---------------- 仓库与文件列表界面 ----------------
        let repo_list = self.repos_list.clone();
        let repos_loading = self.repos_loading;
        let repos_loaded = self.repos_loaded;
        let repos_error = self.repos_error.clone();
        let working = self.edit_working;
        let status = self.edit_status.clone();
        let dir_loaded = self.edit_dir_loaded;
        let compare_view = self.edit_compare.clone();

        if let Some(msg) = self.repo_settings_notice.clone() {
            notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(msg).size(13.0).color(GREEN_STRONG));
            });
            ui.add_space(6.0);
        }

        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("① 选择要编辑的仓库")
                    .size(15.5)
                    .strong()
                    .color(TEXT_MAIN),
            );
            ui.label(
                RichText::new(format!(
                    "下面是你 GitHub 账号「{}」里的仓库。进入本页会自动选中第 1 步最后扫描文件夹对应的仓库，也可以手动切换；选中后即可查看和编辑里面的文件。",
                    user
                ))
                .size(13.0)
                .color(TEXT_SUB),
            );
            ui.add_space(6.0);

            let cur_repo = self.edit_repo_name.trim().to_lowercase();
            let matched_full = repo_list
                .iter()
                .find(|r| {
                    r.full_name
                        .split_once('/')
                        .map(|(_, n)| n.eq_ignore_ascii_case(&cur_repo))
                        .unwrap_or(false)
                })
                .map(|r| r.full_name.clone());

            ui.horizontal_wrapped(|ui| {
                if repos_loading {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在读取你账号里的仓库…")
                            .size(13.0)
                            .color(TEXT_SUB),
                    );
                } else if repo_list.is_empty() {
                    let text = if repos_loaded {
                        "没有读取到仓库。请先在 GitHub 上创建仓库（或完成第 4 步上传）。"
                    } else if repos_error.is_some() {
                        "读取仓库列表失败"
                    } else {
                        "点右边的按钮读取你的仓库"
                    };
                    ui.label(RichText::new(text).size(13.0).color(TEXT_SUB));
                } else {
                    let selected_text = match &matched_full {
                        Some(full) => format!("{}（已选中）", full),
                        None if cur_repo.is_empty() => {
                            format!("点这里选择我的仓库（共 {} 个）", repo_list.len())
                        }
                        None => format!(
                            "当前选择的仓库不在列表里，点这里重新选择（共 {} 个）",
                            repo_list.len()
                        ),
                    };
                    let mut chosen = matched_full.clone().unwrap_or_default();
                    let mut picked_full: Option<String> = None;
                    egui::ComboBox::from_id_salt("edit_repo_pick")
                        .selected_text(selected_text)
                        .width(360.0)
                        .show_ui(ui, |ui| {
                            for r in &repo_list {
                                let label = if r.private {
                                    format!("{}（私有）", r.full_name)
                                } else {
                                    r.full_name.clone()
                                };
                                let mut resp = ui.selectable_value(
                                    &mut chosen,
                                    r.full_name.clone(),
                                    label,
                                );
                                if !r.description.trim().is_empty() {
                                    resp = resp.on_hover_text(r.description.trim());
                                }
                                if resp.changed() {
                                    picked_full = Some(chosen.clone());
                                }
                            }
                        });
                    if let Some(full) = picked_full {
                        self.edit_auto_select_pending = false;
                        let branch = repo_list
                            .iter()
                            .find(|r| r.full_name == full)
                            .map(|r| {
                                if r.default_branch.trim().is_empty() {
                                    "main".to_string()
                                } else {
                                    r.default_branch.clone()
                                }
                            })
                            .unwrap_or_else(|| "main".to_string());
                        self.edit_compare_after_scan_for = None;
                        // 当前第 1 步文件夹没有关联到新选中的仓库时，到第 1 步历史记录里找
                        // 带有这个仓库识别文件的本地文件夹，找到就自动切换过去并开始扫描
                        let linked_root = if self.local_root_for_repo(&full).is_some() {
                            self.report.as_ref().map(|rep| rep.root.clone())
                        } else {
                            None
                        };
                        let history_target = if linked_root.is_some() {
                            None
                        } else {
                            store::find_history_folder_for_repo(
                                &full,
                                self.settings.folder_history_max,
                            )
                        };
                        let expected_root = linked_root.or_else(|| history_target.clone());
                        self.select_edit_repo(&full, branch, ctx);
                        // 切换仓库时先看这个仓库最后一次的对比记录：本地文件夹没变就直接显示；
                        // 本地文件夹变了就显示提醒，等用户重新扫描。
                        if let Some(root) = expected_root.as_deref() {
                            self.try_restore_cached_edit_compare(root);
                        }
                        if let Some(folder) = history_target {
                            if !self.scanning {
                                self.path_input = folder.display().to_string();
                                self.edit_compare_after_scan_for = Some(full.clone());
                                self.start_scan(folder, ctx);
                            }
                        }
                    }
                }
                if !repos_loading
                    && ui
                        .add(ghost_button(
                            if repos_loaded || repos_error.is_some() {
                                "刷新仓库列表"
                            } else {
                                "读取我的仓库"
                            },
                            136.0,
                        ))
                        .clicked()
                {
                    refresh_repos = true;
                }
            });
            if let Some(err) = &repos_error {
                ui.label(
                    RichText::new(format!("读取仓库列表失败：{}", err))
                        .size(12.0)
                        .color(RED),
                );
            }

            if self.edit_repo_name.trim().is_empty() {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("先在上面的下拉框里选一个仓库，选好后会自动读取仓库里的文件。")
                        .size(13.5)
                        .color(TEXT_SUB),
                );
                return;
            }

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            let full = format!("{}/{}", user, self.edit_repo_name.trim());
            let path_now = self.edit_path.clone();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("② 仓库里的文件")
                        .size(15.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                if ui
                    .add_enabled(!working, ghost_button("仓库设置…", 120.0))
                    .on_hover_text("修改这个仓库的名称、简介、公开/私有，或者删除整个仓库")
                    .clicked()
                {
                    open_repo_settings = true;
                }
                let shown_path = if path_now.trim().is_empty() {
                    "仓库根目录".to_string()
                } else {
                    path_now.clone()
                };
                ui.label(
                    RichText::new(format!("  当前文件夹：{} / {}", full, shown_path))
                        .size(12.5)
                        .color(TEXT_SUB),
                );
            });
            if let Some(local_root) = self.local_root_for_repo(&full) {
                ui.label(
                    RichText::new(format!(
                        "已关联本地文件夹：{}（自动对比同名文件，本地更新会标出「本地有更新」）",
                        local_root.display()
                    ))
                    .size(12.0)
                    .color(ACCENT),
                );
            }
            ui.horizontal_wrapped(|ui| {
                if !path_now.trim().is_empty()
                    && ui
                        .add_enabled(!working, ghost_button("← 返回上一级", 118.0))
                        .clicked()
                {
                    go_up = true;
                }
                if ui
                    .add_enabled(!working, ghost_button("刷新文件列表", 122.0))
                    .on_hover_text("重新读取当前文件夹，并清掉当前仓库的时间缓存、重新读取最后修改时间")
                    .clicked()
                {
                    manual_refresh_dir = true;
                    do_load_dir = true;
                }
                let can_compare = !working
                    && !self.edit_compare_loading
                    && self.local_root_for_repo(&full).is_some();
                if ui
                    .add_enabled(
                        can_compare,
                        primary_button("主动扫描对比", 132.0),
                    )
                    .on_hover_text(
                        "重新扫描本地文件夹并对比仓库里的同名文件：找出本地修改时间较新、仓库里还是旧版本的文件（包括子文件夹里的）",
                    )
                    .clicked()
                {
                    scan_compare_clicked = true;
                }
                ui.label(
                    RichText::new("分支按仓库默认分支自动处理")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });

            ui.add_space(6.0);
            let ready = dir_loaded && !working;
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled(
                    ready,
                    egui::TextEdit::singleline(&mut self.edit_new_name)
                        .hint_text("新文件夹路径，例如 docs/截图")
                        .desired_width(286.0)
                        .align(egui::Align2::LEFT_CENTER),
                );
                if ui
                    .add_enabled(ready, ghost_button("新建文件夹", 108.0))
                    .clicked()
                {
                    new_folder_path = Some(self.edit_new_name.trim().to_string());
                }
                if ui
                    .add_enabled(ready, ghost_button("上传文件…", 112.0))
                    .clicked()
                {
                    pick_upload = true;
                }
                if ui
                    .add_enabled(ready, ghost_button("上传文件夹…", 124.0))
                    .clicked()
                {
                    pick_upload_folder = true;
                }
                let upload_dir = if path_now.trim().is_empty() {
                    "上传到仓库根目录".to_string()
                } else {
                    format!("上传到当前文件夹：{}/", path_now.trim())
                };
                ui.label(RichText::new(upload_dir).size(12.0).color(TEXT_SUB));
            });
            ui.label(
                RichText::new("小提示：新建文件夹的路径从仓库根目录算起（GitHub 不能保存空文件夹，会自动放 .gitkeep）；上传/删除会显示进度且可取消；覆盖同名文件前会先确认；exe、图片等二进制文件请用「上传文件…」替换。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );

            if let Some(err) = &self.edit_error {
                ui.add_space(8.0);
                notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(err).size(13.0).color(RED));
                });
            }
            if let Some(retry) = self.edit_retry.clone() {
                ui.add_space(8.0);
                notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "上传还没全部完成：已完成 {}／{} 个，还有 {} 个没传上去（包含刚才失败的那个）。",
                            retry.uploaded,
                            retry.total,
                            retry.remaining.len()
                        ))
                        .size(13.0)
                        .strong()
                        .color(TEXT_MAIN),
                    );
                    ui.label(
                        RichText::new("已经上传成功的文件会保留，网络恢复后点下面按钮只重试剩下的文件。")
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                    let sample: Vec<String> = retry
                        .remaining
                        .iter()
                        .take(5)
                        .map(|t| t.target.clone())
                        .collect();
                    if !sample.is_empty() {
                        let more = retry.remaining.len().saturating_sub(sample.len());
                        ui.label(
                            RichText::new(format!(
                                "失败/未上传文件清单：{}{}",
                                sample.join("、"),
                                if more > 0 {
                                    format!(" 等 {} 个", retry.remaining.len())
                                } else {
                                    String::new()
                                }
                            ))
                            .size(12.0)
                            .color(TEXT_SUB),
                        );
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !working,
                                primary_button(
                                    &format!("重试失败文件（{} 个）", retry.remaining.len()),
                                    210.0,
                                ),
                            )
                            .clicked()
                        {
                            retry_upload_clicked = true;
                        }
                        if ui.add(ghost_button("放弃重试", 108.0)).clicked() {
                            give_up_retry = true;
                        }
                    });
                });
            }
            if let Some(note) = &self.edit_notice {
                ui.add_space(8.0);
                notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(note).size(13.0).strong().color(GREEN_STRONG),
                    );
                });
            }
            if let Some(log) = &self.edit_delete_log {
                ui.label(
                    RichText::new(format!(
                        "删除前已自动导出操作记录：{}",
                        log.display()
                    ))
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
            }
            if let Some(note) = &self.edit_cancelled_note {
                ui.add_space(8.0);
                notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(note).size(13.0).color(AMBER));
                });
            }

            // 本地文件夹 ↔ 仓库同名文件对比结果
            if self.edit_compare_loading {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(&self.edit_compare_status)
                            .size(13.0)
                            .color(TEXT_SUB),
                    );
                });
            }
            if let Some(err) = &self.edit_compare_error.clone() {
                ui.add_space(8.0);
                notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(err).size(12.5).color(AMBER));
                });
            }
            if let Some(note) = &self.edit_compare_stale_note.clone() {
                ui.add_space(8.0);
                notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(note).size(12.5).color(AMBER));
                    ui.add_space(4.0);
                    if ui.add(ghost_button("重新扫描对比", 132.0)).clicked() {
                        scan_compare_clicked = true;
                    }
                });
            }
            if let Some(cmp) = &self.edit_compare {
                let total_updates = cmp.updated_files.len();
                let total_new = cmp.new_files.len();
                let total_missing = cmp.missing_files.len();
                let mut replace_selected = self.edit_replace_selected.clone();
                let current_file_count = self
                    .edit_entries
                    .iter()
                    .filter(|e| {
                        !e.is_dir && cmp.updated_files.contains_key(&e.path.to_lowercase())
                    })
                    .count();
                let current_dir_count = self
                    .edit_entries
                    .iter()
                    .filter(|e| {
                        e.is_dir && cmp.updated_dirs.contains_key(&e.path.to_lowercase())
                    })
                    .count();
                // 批量同步概况：需上传（本地更新 + 本地新增）、已相同（内容没变，跳过上传）、本地已删除
                let same_count = cmp
                    .repo_paths
                    .len()
                    .saturating_sub(total_updates + total_missing);
                let need_upload = total_updates + total_new;
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "批量同步概况：需上传 {} 个（本地更新 {} + 本地新增 {}） · 已相同 {} 个（不会重复上传） · 已删除 {} 个（本地已删除，仓库里还有）",
                            need_upload, total_updates, total_new, same_count, total_missing
                        ))
                        .size(12.5)
                        .color(TEXT_SUB),
                    );
                });
                if total_updates > 0 {
                    ui.add_space(8.0);
                    notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "对比完成：整个仓库发现 {} 个本地已更新的同名文件，仓库里还是旧版本。",
                                total_updates
                            ))
                            .size(13.5)
                            .strong()
                            .color(AMBER),
                        );
                        ui.label(
                            RichText::new(format!(
                                "当前文件夹中有 {} 个文件、{} 个子文件夹含更新的文件；子文件夹里的更新也已经一起扫描出来，并包含在「一键替换全部本地新文件」里。",
                                current_file_count, current_dir_count
                            ))
                            .size(12.0)
                            .color(TEXT_SUB),
                        );
                        if cmp.errors > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "注意：有 {} 项没能对比成功（{}），可以点「主动扫描对比」重试。",
                                    cmp.errors,
                                    cmp.error_sample.as_deref().unwrap_or("网络或 GitHub 请求失败")
                                ))
                                .size(12.0)
                                .color(AMBER),
                            );
                        }
                        ui.add_space(4.0);
                        let selected_count = cmp
                            .updated_files
                            .keys()
                            .filter(|k| replace_selected.contains(*k))
                            .count();
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add_enabled(
                                    !working && !self.edit_working,
                                    primary_button(
                                        &format!(
                                            "批量替换本地新文件…（已选 {}／{} 个）",
                                            selected_count, total_updates
                                        ),
                                        310.0,
                                    ),
                                )
                                .on_hover_text(
                                    "先展开完整文件清单，逐个勾选要替换的文件、查看具体改了哪些行，再确认替换；会合并为一次提交",
                                )
                                .clicked()
                            {
                                self.edit_replace_panel_open = !self.edit_replace_panel_open;
                            }
                            ui.label(
                                RichText::new("批量替换前可以先看完整清单和每个文件的具体差异，不勾选的文件不会被替换。")
                                    .size(12.0)
                                    .color(TEXT_SUB),
                            );
                        });
                        if self.edit_replace_panel_open {
                            let mut updates: Vec<&LocalUpdateInfo> =
                                cmp.updated_files.values().collect();
                            updates.sort_by(|a, b| {
                                a.target.to_lowercase().cmp(&b.target.to_lowercase())
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui.small_button("全选").clicked() {
                                    for up in &updates {
                                        replace_selected.insert(up.target.to_lowercase());
                                    }
                                }
                                if ui.small_button("全不选").clicked() {
                                    replace_selected.clear();
                                }
                                if ui.small_button("反选").clicked() {
                                    for up in &updates {
                                        let k = up.target.to_lowercase();
                                        if replace_selected.contains(&k) {
                                            replace_selected.remove(&k);
                                        } else {
                                            replace_selected.insert(k);
                                        }
                                    }
                                }
                                let picked = updates
                                    .iter()
                                    .filter(|up| replace_selected.contains(&up.target.to_lowercase()))
                                    .count();
                                ui.label(
                                    RichText::new(format!("已勾选 {}／{} 个", picked, updates.len()))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                );
                            });
                            let row_h = ui.spacing().interact_size.y.max(18.0)
                                + ui.spacing().item_spacing.y;
                            let list_h = row_h * (updates.len().min(6) as f32);
                            egui::ScrollArea::vertical()
                                .id_salt("repo_edit_replace_files_scroll")
                                .max_height(list_h.max(40.0))
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    for up in &updates {
                                        let key = up.target.to_lowercase();
                                        let mut checked = replace_selected.contains(&key);
                                        ui.horizontal_wrapped(|ui| {
                                            if ui
                                                .checkbox(
                                                    &mut checked,
                                                    RichText::new(&up.target)
                                                        .size(12.5)
                                                        .color(TEXT_MAIN),
                                                )
                                                .on_hover_text(format!(
                                                    "本地修改时间：{}\n仓库里最后提交时间：{}",
                                                    format_unix_time_beijing(up.local_mtime),
                                                    format_unix_time_beijing(up.repo_mtime)
                                                ))
                                                .changed()
                                            {
                                                if checked {
                                                    replace_selected.insert(key);
                                                } else {
                                                    replace_selected.remove(&key);
                                                }
                                            }
                                            if mini_btn(ui, "看差异", ACCENT, ACCENT_BORDER).clicked() {
                                                show_diff_req = Some(up.target.clone());
                                            }
                                        });
                                    }
                                });
                            let picked = updates
                                .iter()
                                .filter(|up| replace_selected.contains(&up.target.to_lowercase()))
                                .count();
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !working && !self.edit_working && picked > 0,
                                        primary_button(
                                            &format!("确认替换选中的文件（{} 个）", picked),
                                            230.0,
                                        ),
                                    )
                                    .clicked()
                                {
                                    replace_updates_clicked = true;
                                }
                                if ui.add(ghost_button("收起清单", 104.0)).clicked() {
                                    self.edit_replace_panel_open = false;
                                }
                            });
                        }
                        if replace_selected != self.edit_replace_selected {
                            self.edit_replace_selected = replace_selected;
                        }
                    });
                } else if cmp.errors > 0 {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "本地文件夹对比：有 {} 项没能对比成功（{}）。可以点「主动扫描对比」重试。",
                            cmp.errors,
                            cmp.error_sample.as_deref().unwrap_or("网络或 GitHub 请求失败")
                        ))
                        .size(12.0)
                        .color(AMBER),
                    );
                } else if total_new == 0 && total_missing == 0 {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("已对比整个仓库：仓库里和本地文件夹里的同名文件都是最新版本，没有本地可添加的新文件，也没有本地已删除但仓库里还留着的文件。")
                            .size(12.0)
                            .color(GREEN_STRONG),
                    );
                }
                if total_new > 0 {
                    let mut new_selected = self.edit_new_selected.clone();
                    ui.add_space(8.0);
                    notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "发现 {} 个本地可添加的新文件（GitHub 仓库里还没有）：",
                                total_new
                            ))
                            .size(13.5)
                            .strong()
                            .color(ACCENT),
                        );
                        ui.label(
                            RichText::new("这些文件都符合软件的可上传规则；被软件自动跳过的构建产物、缓存、exe、压缩包、视频、日志、密钥等文件不会出现在这里。勾选要添加到仓库的文件：")
                                .size(12.0)
                                .color(TEXT_SUB),
                        );
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            if ui.small_button("全选").clicked() {
                                for nf in &cmp.new_files {
                                    new_selected.insert(nf.target.to_lowercase());
                                }
                            }
                            if ui.small_button("全不选").clicked() {
                                new_selected.clear();
                            }
                            if ui.small_button("反选").clicked() {
                                for nf in &cmp.new_files {
                                    let k = nf.target.to_lowercase();
                                    if new_selected.contains(&k) {
                                        new_selected.remove(&k);
                                    } else {
                                        new_selected.insert(k);
                                    }
                                }
                            }
                            let picked = cmp
                                .new_files
                                .iter()
                                .filter(|nf| new_selected.contains(&nf.target.to_lowercase()))
                                .count();
                            ui.label(
                                RichText::new(format!("已勾选 {}／{} 个", picked, total_new))
                                    .size(12.0)
                                    .color(TEXT_SUB),
                            );
                        });
                        ui.add_space(2.0);
                        // 列表高度跟着文件数量走，最多显示 5 个，超过 5 个才用滚轮滑动查看
                        let new_row_h = ui.spacing().interact_size.y.max(18.0) + ui.spacing().item_spacing.y;
                        let new_list_max_h = new_row_h * (total_new.min(5) as f32);
                        egui::ScrollArea::vertical()
                            .id_salt("repo_edit_new_files_scroll")
                            .max_height(new_list_max_h)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                for nf in &cmp.new_files {
                                    let key = nf.target.to_lowercase();
                                    let mut checked = new_selected.contains(&key);
                                    let label = format!(
                                        "{}（{}，本地修改时间 {}）",
                                        nf.target,
                                        format_size(nf.size),
                                        format_unix_time_beijing(nf.local_mtime)
                                    );
                                    if ui
                                        .checkbox(
                                            &mut checked,
                                            RichText::new(label).size(12.5).color(TEXT_MAIN),
                                        )
                                        .changed()
                                    {
                                        if checked {
                                            new_selected.insert(key);
                                        } else {
                                            new_selected.remove(&key);
                                        }
                                    }
                                }
                            });
                        let selected_count = cmp
                            .new_files
                            .iter()
                            .filter(|nf| new_selected.contains(&nf.target.to_lowercase()))
                            .count();
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add_enabled(
                                    !working && !self.edit_working && selected_count > 0,
                                    primary_button(
                                        &format!(
                                            "添加选中的本地新文件到仓库（{} 个）",
                                            selected_count
                                        ),
                                        320.0,
                                    ),
                                )
                                .on_hover_text(
                                    "只把勾选的本地新文件上传并添加到 GitHub 仓库；没有勾选的文件不会上传，也不会修改或删除仓库里已有的文件",
                                )
                                .clicked()
                            {
                                add_new_clicked = true;
                            }
                            ui.label(
                                RichText::new("只添加你勾选的文件；仓库里已有的同名文件不会自动覆盖。")
                                    .size(12.0)
                                    .color(TEXT_SUB),
                            );
                        });
                    });
                    if new_selected != self.edit_new_selected {
                        self.edit_new_selected = new_selected;
                    }
                }
                if total_missing > 0 {
                    let mut missing_selected = self.edit_missing_selected.clone();
                    ui.add_space(8.0);
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "发现 {} 个本地文件夹已经没有、但 GitHub 仓库里还留着的文件：",
                                total_missing
                            ))
                            .size(13.5)
                            .strong()
                            .color(RED),
                        );
                        ui.label(
                            RichText::new("这些文件在本地文件夹里已经被删除或改名了，但仓库里的旧文件还在。勾选要从仓库里删除的文件：")
                                .size(12.0)
                                .color(TEXT_SUB),
                        );
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            if ui.small_button("全选").clicked() {
                                for mf in &cmp.missing_files {
                                    missing_selected.insert(mf.target.to_lowercase());
                                }
                            }
                            if ui.small_button("全不选").clicked() {
                                missing_selected.clear();
                            }
                            if ui.small_button("反选").clicked() {
                                for mf in &cmp.missing_files {
                                    let k = mf.target.to_lowercase();
                                    if missing_selected.contains(&k) {
                                        missing_selected.remove(&k);
                                    } else {
                                        missing_selected.insert(k);
                                    }
                                }
                            }
                            let picked = cmp
                                .missing_files
                                .iter()
                                .filter(|mf| missing_selected.contains(&mf.target.to_lowercase()))
                                .count();
                            ui.label(
                                RichText::new(format!("已勾选 {}／{} 个", picked, total_missing))
                                    .size(12.0)
                                    .color(TEXT_SUB),
                            );
                        });
                        ui.add_space(2.0);
                        // 列表高度跟着文件数量走，最多显示 5 个，超过 5 个才用滚轮滑动查看
                        let missing_row_h = ui.spacing().interact_size.y.max(18.0) + ui.spacing().item_spacing.y;
                        let missing_list_max_h = missing_row_h * (total_missing.min(5) as f32);
                        egui::ScrollArea::vertical()
                            .id_salt("repo_edit_missing_files_scroll")
                            .max_height(missing_list_max_h)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                for mf in &cmp.missing_files {
                                    let key = mf.target.to_lowercase();
                                    let mut checked = missing_selected.contains(&key);
                                    if ui
                                        .checkbox(
                                            &mut checked,
                                            RichText::new(mf.target.clone())
                                                .size(12.5)
                                                .color(TEXT_MAIN),
                                        )
                                        .changed()
                                    {
                                        if checked {
                                            missing_selected.insert(key);
                                        } else {
                                            missing_selected.remove(&key);
                                        }
                                    }
                                }
                            });
                        let selected_count = cmp
                            .missing_files
                            .iter()
                            .filter(|mf| missing_selected.contains(&mf.target.to_lowercase()))
                            .count();
                        ui.add_space(4.0);
                        if !self.edit_delete_missing_confirm {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !working && !self.edit_working && selected_count > 0,
                                        primary_button(
                                            &format!(
                                                "一键删除选中的仓库多余文件（{} 个）",
                                                selected_count
                                            ),
                                            330.0,
                                        ),
                                    )
                                    .on_hover_text(
                                        "只删除勾选的、本地文件夹里已经没有的仓库文件；本地文件不受影响，删除前还会让你确认一次",
                                    )
                                    .clicked()
                                {
                                    ask_delete_missing_clicked = true;
                                }
                                ui.label(
                                    RichText::new("删除前会让你确认一次；只影响 GitHub 仓库，不会改动本地文件夹。")
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                );
                            });
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "确认删除？将永久删除 GitHub 仓库里的 {} 个文件，删除后一般无法恢复；本地文件夹不受影响。",
                                    selected_count
                                ))
                                .size(12.5)
                                .strong()
                                .color(RED),
                            );
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(
                                        !working && !self.edit_working && selected_count > 0,
                                        primary_button(
                                            &format!("确认删除（{} 个）", selected_count),
                                            180.0,
                                        ),
                                    )
                                    .clicked()
                                {
                                    confirm_delete_missing_clicked = true;
                                }
                                if ui.add(ghost_button("取消", 90.0)).clicked() {
                                    cancel_delete_missing_clicked = true;
                                }
                            });
                        }
                    });
                    if missing_selected != self.edit_missing_selected {
                        self.edit_missing_selected = missing_selected;
                    }
                }
            }
            if let Some(pending_up) = self.edit_pending_upload.clone() {
                ui.add_space(8.0);
                notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "覆盖确认：上传前发现 {} 个同名文件，继续上传会覆盖 GitHub 仓库里原来的内容：",
                            pending_up.overwrites.len()
                        ))
                        .size(13.5)
                        .strong()
                        .color(AMBER),
                    );
                    for path in pending_up.overwrites.iter().take(8) {
                        ui.label(
                            RichText::new(format!("  · {}", path))
                                .size(12.5)
                                .color(TEXT_MAIN),
                        );
                    }
                    if pending_up.overwrites.len() > 8 {
                        ui.label(
                            RichText::new(format!(
                                "  ……还有 {} 个同名文件没有全部列出",
                                pending_up.overwrites.len() - 8
                            ))
                            .size(12.0)
                            .color(TEXT_SUB),
                        );
                    }
                    if pending_up.unchanged > 0 {
                        ui.label(
                            RichText::new(format!(
                                "另外有 {} 个文件内容和仓库完全一样，已自动跳过，不会重复上传。",
                                pending_up.unchanged
                            ))
                            .size(12.0)
                            .color(TEXT_MUTED),
                        );
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!working, primary_button("确认覆盖并上传", 176.0))
                            .clicked()
                        {
                            confirm_overwrite = true;
                        }
                        if ui.add(ghost_button("取消上传", 110.0)).clicked() {
                            cancel_overwrite = true;
                        }
                    });
                });
            }

            ui.add_space(8.0);
            if working {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(&status).size(13.5).color(TEXT_SUB));
                    if self.edit_cancel.is_some() && !self.edit_cancel_requested {
                        let label = match self.edit_work_kind {
                            EditWorkKind::Upload => "取消上传",
                            EditWorkKind::Delete => "取消删除",
                            _ => "取消",
                        };
                        if ui.add(ghost_button(label, 104.0)).clicked() {
                            cancel_edit_clicked = true;
                        }
                    } else if self.edit_cancel_requested {
                        ui.label(
                            RichText::new("正在取消：当前操作完成后停止…")
                                .size(13.0)
                                .color(AMBER),
                        );
                    }
                });
            } else if !dir_loaded {
                ui.label(
                    RichText::new("还没有读取到这个仓库的文件列表，请点上面的「刷新文件列表」。")
                        .size(13.0)
                        .color(TEXT_SUB),
                );
            } else {
                let all_entries = self.edit_entries.clone();
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("查找文件：").size(12.5).color(TEXT_SUB));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.edit_search)
                            .desired_width(200.0)
                            .hint_text("按文件或文件夹搜索，例如 main.rs 或 src/"),
                    );
                    if !self.edit_search.is_empty() && ui.small_button("清空").clicked() {
                        self.edit_search.clear();
                    }
                    let type_names = ["全部类型", "代码", "文档/文本", "图片", "压缩包/程序", "其他"];
                    let idx = self.edit_type_filter.min(type_names.len() - 1);
                    egui::ComboBox::from_id_salt("repo_edit_type_filter")
                        .selected_text(type_names[idx])
                        .width(130.0)
                        .show_ui(ui, |ui| {
                            for (i, name) in type_names.iter().enumerate() {
                                ui.selectable_value(&mut self.edit_type_filter, i, *name);
                            }
                        });
                    let searching = !self.edit_search.trim().is_empty();
                    if searching
                        && self.edit_tree_key != self.edit_tree_key_now()
                        && !self.edit_tree_loading
                    {
                        self.start_fetch_edit_tree(ctx);
                    }
                    let shown_text = if searching {
                        if self.edit_tree_loading {
                            "正在读取仓库全部文件…".to_string()
                        } else if self.edit_tree_error.is_some() {
                            "读取全部文件失败".to_string()
                        } else {
                            let q = self.edit_search.clone();
                            let count = self
                                .edit_tree_files
                                .iter()
                                .filter(|f| {
                                    repo_tree_file_matches_filter(
                                        &f.path,
                                        &q,
                                        self.edit_type_filter,
                                    )
                                })
                                .count();
                            format!(
                                "在全部文件夹中找到 {} 个文件（共 {} 个）",
                                count,
                                self.edit_tree_files.len()
                            )
                        }
                    } else {
                        let shown = all_entries
                            .iter()
                            .filter(|e| {
                                repo_entry_matches_filter(
                                    &e.name,
                                    e.is_dir,
                                    &self.edit_search,
                                    self.edit_type_filter,
                                )
                            })
                            .count();
                        format!("显示 {}／{} 项", shown, all_entries.len())
                    };
                    ui.label(
                        RichText::new(shown_text)
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                });
                let query_now = self.edit_search.clone();
                let filter_now = self.edit_type_filter;
                let searching_now = !query_now.trim().is_empty();
                let entries: Vec<github::RepoEntry> = if searching_now {
                    if self.edit_tree_loading
                        || self.edit_tree_error.is_some()
                        || self.edit_tree_key != self.edit_tree_key_now()
                    {
                        Vec::new()
                    } else {
                        let q = query_now.clone();
                        self.edit_tree_files
                            .iter()
                            .filter(|f| repo_tree_file_matches_filter(&f.path, &q, filter_now))
                            .map(|f| github::RepoEntry {
                                // 搜索结果直接显示完整路径（文件名 + 所在文件夹），方便区分同名文件
                                name: f.path.clone(),
                                path: f.path.clone(),
                                is_dir: false,
                                size: f.size,
                                sha: f.sha.clone(),
                            })
                            .collect()
                    }
                } else {
                    all_entries
                        .iter()
                        .filter(|e| {
                            repo_entry_matches_filter(&e.name, e.is_dir, &query_now, filter_now)
                        })
                        .cloned()
                        .collect()
                };
                // 勾选状态只保留当前列表里看得到的项，切换搜索词/目录后不会误删看不见的内容
                let visible_paths: HashSet<String> =
                    entries.iter().map(|e| e.path.clone()).collect();
                self.edit_checked.retain(|p| visible_paths.contains(p));
                if self.edit_checked.is_empty() {
                    self.edit_bulk_delete_confirm = false;
                }
                let mut select_all_clicked = false;
                let mut clear_all_clicked = false;
                let mut ask_bulk_delete = false;
                let mut confirm_bulk_delete = false;
                let mut cancel_bulk_delete = false;
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let all_checked =
                        !entries.is_empty() && self.edit_checked.len() == entries.len();
                    let select_label = if all_checked { "取消全选" } else { "全选" };
                    if ui
                        .add_enabled(!entries.is_empty(), ghost_button(select_label, 88.0))
                        .clicked()
                    {
                        if all_checked {
                            clear_all_clicked = true;
                        } else {
                            select_all_clicked = true;
                        }
                    }
                    let checked_count = self.edit_checked.len();
                    let delete_enabled = checked_count > 0 && !self.edit_working;
                    if ui
                        .add_enabled(
                            delete_enabled,
                            ghost_button(&format!("删除所选（{}）", checked_count), 150.0),
                        )
                        .clicked()
                    {
                        ask_bulk_delete = true;
                    }
                    if checked_count > 0 {
                        ui.label(
                            RichText::new(format!("已勾选 {} 项", checked_count))
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    }
                });
                if select_all_clicked {
                    self.edit_checked = entries.iter().map(|e| e.path.clone()).collect();
                    self.edit_bulk_delete_confirm = false;
                }
                if clear_all_clicked {
                    self.edit_checked.clear();
                    self.edit_bulk_delete_confirm = false;
                }
                if ask_bulk_delete {
                    self.edit_bulk_delete_confirm = true;
                }
                if self.edit_bulk_delete_confirm && !self.edit_checked.is_empty() {
                    notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "确定删除勾选的 {} 项吗？选中的文件夹会连同里面的全部文件一起删除，删除后通常无法恢复（本地文件夹不受影响）。",
                                self.edit_checked.len()
                            ))
                            .size(12.5)
                            .color(TEXT_MAIN),
                        );
                        ui.horizontal(|ui| {
                            if mini_btn(ui, "确认删除", RED, RED_BORDER).clicked() {
                                confirm_bulk_delete = true;
                            }
                            if mini_btn(ui, "取消", TEXT_SUB, CARD_HOVER_BORDER).clicked() {
                                cancel_bulk_delete = true;
                            }
                        });
                    });
                }
                if cancel_bulk_delete {
                    self.edit_bulk_delete_confirm = false;
                }
                if confirm_bulk_delete {
                    self.edit_bulk_delete_confirm = false;
                    let targets: Vec<(String, String, bool)> = entries
                        .iter()
                        .filter(|e| self.edit_checked.contains(&e.path))
                        .map(|e| (e.path.clone(), e.sha.clone(), e.is_dir))
                        .collect();
                    if !targets.is_empty() {
                        do_bulk_delete = Some(targets);
                    }
                }
                let mtime_repo_prefix = self.edit_repo_full_name().unwrap_or_default().to_lowercase();
                let mtime_cache = self.edit_mtime_cache.clone();
                let mtime_pending = self.edit_mtime_pending.clone();
                let mut enter_dir: Option<String> = None;
                let mut open_here: Option<String> = None;
                let mut retry_tree = false;
                let mut checked_now = self.edit_checked.clone();
                let mut selection_changed = false;

                egui::ScrollArea::vertical()
                    .id_salt("repo_edit_files_scroll")
                    .min_scrolled_height(450.0)
                    .max_height(450.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if entries.is_empty() {
                            if searching_now && self.edit_tree_loading {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new("正在读取仓库全部文件列表，稍等一下…")
                                            .size(13.0)
                                            .color(TEXT_SUB),
                                    );
                                });
                            } else if searching_now {
                                if let Some(err) = &self.edit_tree_error {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "读取仓库全部文件列表失败：{}",
                                                err
                                            ))
                                            .size(13.0)
                                            .color(RED),
                                        );
                                        if ui.small_button("重试").clicked() {
                                            retry_tree = true;
                                        }
                                    });
                                } else {
                                    ui.label(
                                        RichText::new(format!(
                                            "在仓库所有文件夹里没有找到包含「{}」的文件。可以换一个关键词，或把类型筛选切回「全部类型」。",
                                            query_now.trim()
                                        ))
                                        .size(13.0)
                                        .color(TEXT_SUB),
                                    );
                                }
                            } else {
                                let msg = if all_entries.is_empty() {
                                    "这个文件夹里没有文件。可以在上面新建文件夹或上传文件。"
                                } else {
                                    "没有符合当前搜索或类型筛选条件的文件。可以改一下搜索词，或把类型筛选切回「全部类型」。"
                                };
                                ui.label(RichText::new(msg).size(13.0).color(TEXT_SUB));
                            }
                        }
                        for e in &entries {
                            ui.horizontal_wrapped(|ui| {
                                let mut is_checked = checked_now.contains(&e.path);
                                if ui.checkbox(&mut is_checked, "").changed() {
                                    if is_checked {
                                        checked_now.insert(e.path.clone());
                                    } else {
                                        checked_now.remove(&e.path);
                                    }
                                    selection_changed = true;
                                }
                                if e.is_dir {
                                    ui.label(
                                        RichText::new(format!("文件夹：{}", e.name))
                                            .size(13.5)
                                            .strong()
                                            .color(TEXT_MAIN),
                                    );
                                    if compare_view
                                        .as_ref()
                                        .map(|c| c.updated_dirs.contains_key(&e.path.to_lowercase()))
                                        .unwrap_or(false)
                                    {
                                        update_chip(ui, "本地有更新").on_hover_text(
                                            "这个文件夹里有本地更新的同名文件，可以点上方「一键替换全部本地新文件」一起替换",
                                        );
                                    }
                                    if compare_view
                                        .as_ref()
                                        .map(|c| c.new_dirs.contains_key(&e.path.to_lowercase()))
                                        .unwrap_or(false)
                                    {
                                        update_chip(ui, "本地有新文件").on_hover_text(
                                            "这个文件夹里有本地可以添加到仓库的新文件，可以在上面的新文件列表里勾选添加",
                                        );
                                    }
                                    if compare_view
                                        .as_ref()
                                        .map(|c| c.missing_dirs.contains_key(&e.path.to_lowercase()))
                                        .unwrap_or(false)
                                    {
                                        update_chip(ui, "本地已删除").on_hover_text(
                                            "这个文件夹里有仓库还留着、但本地文件夹里已经没有的文件，可以在上面的列表里勾选删除",
                                        );
                                    }
                                    if mini_btn(ui, "进入 →", ACCENT, ACCENT_BORDER).clicked() {
                                        enter_dir = Some(e.path.clone());
                                    }
                                } else {
                                    let mtime_key = format!(
                                        "{}:{}",
                                        mtime_repo_prefix,
                                        e.path.to_lowercase()
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "文件：{}（{}）",
                                            e.name,
                                            format_size(e.size)
                                        ))
                                        .size(13.5)
                                        .color(TEXT_MAIN),
                                    );
                                    if let Some(sec) = mtime_cache.get(&mtime_key) {
                                        ui.label(
                                            RichText::new(format!(
                                                "最后修改：{}",
                                                format_unix_time_beijing(*sec)
                                            ))
                                            .size(12.5)
                                            .strong()
                                            .color(ACCENT),
                                        );
                                    } else if mtime_pending.contains(&mtime_key) {
                                        ui.label(
                                            RichText::new("最后修改时间读取中…")
                                                .size(12.0)
                                                .color(TEXT_MUTED),
                                        );
                                    }
                                    if let Some(up) = compare_view
                                        .as_ref()
                                        .and_then(|c| c.updated_files.get(&e.path.to_lowercase()))
                                    {
                                        update_chip(ui, "本地有更新").on_hover_text(format!(
                                            "本地文件修改时间：{}\n仓库里这个文件的最后提交时间：{}\n本地文件更新，可以点上方「一键替换全部本地新文件」把仓库里的旧文件换成它",
                                            format_unix_time_beijing(up.local_mtime),
                                            format_unix_time_beijing(up.repo_mtime)
                                        ));
                                        if mini_btn(ui, "看差异", TEXT_SUB, CARD_HOVER_BORDER).clicked() {
                                            show_diff_req = Some(e.path.clone());
                                        }
                                    }
                                    if mini_btn(ui, "编辑", ACCENT, ACCENT_BORDER).clicked() {
                                        open_here = Some(e.path.clone());
                                    }
                                }
                            });
                        }
                    });

                if selection_changed {
                    self.edit_checked = checked_now;
                    self.edit_bulk_delete_confirm = false;
                }
                if retry_tree {
                    self.edit_tree_key.clear();
                    self.edit_tree_error = None;
                    self.start_fetch_edit_tree(ctx);
                }
                if let Some(p) = enter_dir {
                    self.edit_path = p;
                    self.edit_delete_pending = None;
                    self.edit_checked.clear();
                    self.edit_bulk_delete_confirm = false;
                    self.edit_error = None;
                    self.edit_notice = None;
                    do_load_dir = true;
                }
                if let Some(p) = open_here {
                    self.edit_delete_pending = None;
                    self.edit_error = None;
                    self.edit_notice = None;
                    open_file = Some(p);
                }
            }

            if let Some(p) = new_folder_path.clone() {
                let p = p.trim().trim_matches('/').to_string();
                if p.is_empty() {
                    self.edit_error = Some("请先填写新文件夹的路径，例如 docs/截图。".into());
                } else if p.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
                    self.edit_error =
                        Some("文件夹路径格式不对，应该像 docs/截图 这样。".into());
                } else if self
                    .edit_entries
                    .iter()
                    .any(|e| e.is_dir && e.path.eq_ignore_ascii_case(&p))
                {
                    self.edit_error = Some(format!("文件夹「{}」已经存在。", p));
                } else {
                    self.edit_new_name.clear();
                    self.edit_error = None;
                    self.edit_notice = None;
                    self.edit_delete_pending = None;
                    self.start_create_edit_folder(p, ctx);
                }
            }
            });

        if cancel_edit_clicked {
            if let Some(c) = &self.edit_cancel {
                c.store(true, Ordering::Relaxed);
                self.edit_cancel_requested = true;
            }
        }
        if confirm_overwrite && !self.edit_working {
            if let Some(pending_up) = self.edit_pending_upload.take() {
                self.start_upload_tasks(
                    pending_up.tasks,
                    pending_up.folder_name,
                    ctx,
                    UploadMode::Normal,
                );
            }
        }
        if cancel_overwrite {
            self.edit_pending_upload = None;
            self.edit_error = None;
            self.edit_notice = None;
            self.edit_cancelled_note = Some("已取消上传，没有覆盖任何文件。".into());
        }
        if retry_upload_clicked && !self.edit_working {
            if let Some(r) = self.edit_retry.take() {
                self.edit_error = None;
                self.start_check_overwrite(r.remaining, r.folder_name, ctx);
            }
        }
        if give_up_retry {
            self.edit_retry = None;
            self.edit_error = None;
            self.edit_cancelled_note =
                Some("已放弃重试；已经上传成功的文件会保留在仓库里。".into());
        }
        if replace_updates_clicked && !self.edit_working {
            self.start_replace_updates(ctx);
        }
        if add_new_clicked && !self.edit_working {
            self.start_add_new_files(ctx);
        }
        if cancel_delete_missing_clicked {
            self.edit_delete_missing_confirm = false;
        }
        if ask_delete_missing_clicked {
            self.edit_delete_missing_confirm = true;
        }
        if confirm_delete_missing_clicked && !self.edit_working {
            self.start_delete_missing_files(ctx);
        }
        if scan_compare_clicked && !self.edit_working {
            self.edit_compare_error = None;
            self.start_edit_compare(ctx);
        }
        if go_up {
            if let Some(idx) = self.edit_path.rfind('/') {
                self.edit_path.truncate(idx);
            } else {
                self.edit_path.clear();
            }
            self.edit_delete_pending = None;
            self.edit_error = None;
            self.edit_notice = None;
            do_load_dir = true;
        }
        if refresh_repos {
            self.start_fetch_repos(ctx);
        }
        if manual_refresh_dir {
            // 只有手动点「刷新文件列表」才清掉当前仓库的时间缓存并重新读取最后修改时间
            self.invalidate_edit_mtime_cache_for_current_repo();
        }
        if do_load_dir && !self.edit_working {
            self.start_load_edit_dir(ctx);
        }
        if let Some(p) = open_file {
            self.start_open_edit_file(p, ctx);
        }
        if let Some(targets) = do_bulk_delete {
            self.start_delete_edit_selected(targets, ctx);
        }
        if pick_upload {
            if let Some(files) = rfd::FileDialog::new()
                .set_title("选择要上传到 GitHub 仓库的文件")
                .pick_files()
            {
                self.start_upload_edit_files(files, ctx);
            }
        }
        if pick_upload_folder && !self.edit_working {
            if let Some(folder) = rfd::FileDialog::new()
                .set_title("选择要上传到 GitHub 仓库的文件夹")
                .pick_folder()
            {
                self.start_upload_edit_folder(folder, ctx);
            }
        }
        if let Some(p) = show_diff_req {
            self.start_edit_diff(&p, ctx);
        }
        if open_repo_settings {
            self.open_repo_settings();
        }
    }

    fn execute_settings_clear(&mut self, kind: SettingsClearKind) {
        let notice = match kind {
            SettingsClearKind::FolderHistory => match store::clear_folder_history() {
                Ok(()) => {
                    self.folder_history_open = false;
                    ("已清空文件夹历史记录".to_string(), false)
                }
                Err(e) => (e, true),
            },
            SettingsClearKind::Marks => {
                self.store.clear_all();
                self.store.save();
                (
                    "已清空记住的「必须上传 / 跳过上传」文件标记，重新扫描后按默认规则显示"
                        .to_string(),
                    false,
                )
            }
            SettingsClearKind::UploadRecords => match store::clear_repo_records() {
                Ok(()) => {
                    self.release_saved_full = None;
                    (
                        "已清空上传记录（不删除项目文件夹里的识别文件）".to_string(),
                        false,
                    )
                }
                Err(e) => (e, true),
            },
        };
        self.settings_notice = Some(notice);
    }

    /// 「设置」窗口：包含启动与更新、上传与发布、历史与本地数据三组设置
    fn draw_settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = true;
        let mut close_clicked = false;
        let mut settings_changed = false;
        let mut branch_changed = false;
        let mut limit_changed = false;
        let auto_check_before = self.settings.auto_check_update;
        let private_before = self.settings.default_repo_private;
        let pending_clear = self.settings_pending_clear;
        let mut request_clear: Option<SettingsClearKind> = None;
        let mut confirm_clear: Option<SettingsClearKind> = None;
        let mut cancel_clear = false;
        let mut open_config_dir = false;
        let mut reset_window_size = false;
        let mut export_diag = false;

        egui::Window::new("设置")
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(660.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                ui.set_width(616.0);
                // 固定高度的滚动区域，避免窗口在较小屏幕或窗口最小尺寸下超出屏幕
                let scroll_h = (ui.ctx().content_rect().height() - 180.0).clamp(260.0, 560.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(616.0, scroll_h),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("settings_scroll")
                            .max_height(scroll_h)
                            .min_scrolled_height(scroll_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.set_width(600.0);
                                ui.spacing_mut().item_spacing.y = 5.0;
                                ui.label(
                                    RichText::new("修改会自动保存到本机配置目录。")
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                );
                                ui.add_space(2.0);

                // 一、启动与更新
                ui.label(
                    RichText::new("启动与更新")
                        .size(14.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                if ui
                    .add(egui::Checkbox::new(
                        &mut self.settings.auto_check_update,
                        RichText::new("启动时自动检查更新").size(13.0).color(TEXT_MAIN),
                    ))
                    .changed()
                {
                    settings_changed = true;
                }
                ui.label(
                    RichText::new("关闭后仍可在「软件介绍」窗口里手动点「检查更新」。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                if ui
                    .add(egui::Checkbox::new(
                        &mut self.settings.auto_scan_last_folder,
                        RichText::new("启动时自动扫描上次文件夹").size(13.0).color(TEXT_MAIN),
                    ))
                    .changed()
                {
                    settings_changed = true;
                }
                ui.label(
                    RichText::new("关闭后启动时只保留上次路径，需要自己点「开始扫描」。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                ui.add_space(5.0);
                ui.separator();
                ui.add_space(3.0);

                // 二、上传与发布
                ui.label(
                    RichText::new("上传与发布")
                        .size(14.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("上传并发数（下次上传生效；文件不超过 3 个时仍逐个上传）")
                        .size(12.8)
                        .color(TEXT_MAIN),
                );
                ui.horizontal(|ui| {
                    for (val, label) in [
                        (2usize, "2 路（稳定）"),
                        (4usize, "4 路（均衡）"),
                        (6usize, "6 路（快速）"),
                    ] {
                        if ui
                            .radio_value(
                                &mut self.settings.upload_workers,
                                val,
                                RichText::new(label).size(12.8).color(TEXT_MAIN),
                            )
                            .changed()
                        {
                            settings_changed = true;
                        }
                    }
                });
                ui.label(
                    RichText::new("新仓库默认可见性（只决定第 4 步表单的初始选项，每次仍可单独切换）")
                        .size(12.8)
                        .color(TEXT_MAIN),
                );
                ui.horizontal(|ui| {
                    if ui
                        .radio_value(
                            &mut self.settings.default_repo_private,
                            false,
                            RichText::new("公开（推荐）").size(12.8).color(TEXT_MAIN),
                        )
                        .changed()
                    {
                        settings_changed = true;
                    }
                    if ui
                        .radio_value(
                            &mut self.settings.default_repo_private,
                            true,
                            RichText::new("私有").size(12.8).color(TEXT_MAIN),
                        )
                        .changed()
                    {
                        settings_changed = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("默认分支名")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.settings_branch_input)
                            .hint_text("main")
                            .desired_width(180.0)
                            .align(egui::Align2::LEFT_CENTER),
                    );
                    if resp.changed() {
                        branch_changed = true;
                    }
                    if store::normalize_branch_name(&self.settings_branch_input).is_some() {
                        ui.label(
                            RichText::new("新建仓库时会自动把默认分支改成这个名字")
                                .size(11.6)
                                .color(TEXT_SUB),
                        );
                    } else {
                        ui.label(
                            RichText::new("分支名不合法：不能有空格或 ~ ^ : ? * [ \\ 等符号")
                                .size(11.6)
                                .color(RED),
                        );
                    }
                });
                if ui
                    .add(egui::Checkbox::new(
                        &mut self.settings.confirm_release,
                        RichText::new("发布 Release 前再次确认")
                            .size(13.0)
                            .color(TEXT_MAIN),
                    ))
                    .changed()
                {
                    settings_changed = true;
                }
                ui.label(
                    RichText::new("关闭后点击「发布Release到 GitHub」会直接创建 Release 并开始上传附件。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                ui.add_space(5.0);
                ui.separator();
                ui.add_space(3.0);

                // 三、网络与连接
                ui.label(
                    RichText::new("网络与连接")
                        .size(14.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("代理地址（留空 = 使用系统/环境默认代理）")
                        .size(12.8)
                        .color(TEXT_MAIN),
                );
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.settings.proxy)
                            .hint_text("例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:1080")
                            .desired_width(420.0)
                            .align(egui::Align2::LEFT_CENTER),
                    )
                    .changed()
                {
                    settings_changed = true;
                }
                ui.label(
                    RichText::new("连不上 GitHub 或下载/上传缓慢时填写；支持 http、https、socks5 代理，修改后立即生效。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("API 请求超时时间")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    if ui
                        .add(
                            egui::Slider::new(&mut self.settings.timeout_secs, 5..=300)
                                .suffix(" 秒"),
                        )
                        .changed()
                    {
                        settings_changed = true;
                    }
                });
                ui.label(
                    RichText::new("普通 API 请求超过这个时间会提示超时；大文件上传、下载附件和检查更新不受这个短超时限制（最长 30 分钟）。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                ui.add_space(5.0);
                ui.separator();
                ui.add_space(3.0);

                // 安全与诊断
                ui.label(
                    RichText::new("安全与诊断")
                        .size(14.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("GitHub OAuth App Client ID（可选，用于登录页的 Device Flow 账号授权登录）")
                        .size(12.8)
                        .color(TEXT_MAIN),
                );
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.settings.oauth_client_id)
                            .hint_text("例如 Ov23li...（不填则继续使用令牌登录）")
                            .desired_width(420.0)
                            .align(egui::Align2::LEFT_CENTER),
                    )
                    .changed()
                {
                    settings_changed = true;
                }
                ui.label(
                    RichText::new("填写后需要能访问该 OAuth App 的 Client ID；普通用户不填也能用 Fine-grained Token 登录。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("导出排查问题用的诊断日志（不会记录令牌）")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(ghost_button("导出诊断日志", 136.0)).clicked() {
                            export_diag = true;
                        }
                    });
                });
                ui.label(
                    RichText::new("日志包含最近的请求失败原因、上传步骤和错误提示；GitHub 令牌、授权码和密码不会写入日志。")
                        .size(11.8)
                        .color(TEXT_SUB),
                );
                ui.add_space(5.0);
                ui.separator();
                ui.add_space(3.0);

                // 四、历史与本地数据
                ui.label(
                    RichText::new("历史与本地数据")
                        .size(14.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("历史文件夹最多保留")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    if ui
                        .add(
                            egui::Slider::new(&mut self.settings.folder_history_max, 1..=30)
                                .suffix(" 条"),
                        )
                        .changed()
                    {
                        settings_changed = true;
                        limit_changed = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("文件夹历史记录")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(ghost_button("清空历史记录", 128.0)).clicked() {
                            request_clear = Some(SettingsClearKind::FolderHistory);
                        }
                    });
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("记住的「必须上传 / 跳过上传」文件标记")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(ghost_button("清空文件标记", 128.0)).clicked() {
                            request_clear = Some(SettingsClearKind::Marks);
                        }
                    });
                });
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("上传记录（本地文件夹对应的仓库）")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(ghost_button("清空上传记录", 128.0)).clicked() {
                            request_clear = Some(SettingsClearKind::UploadRecords);
                        }
                    });
                });
                ui.horizontal(|ui| {
                    if ui.add(ghost_button("打开本机配置目录", 158.0)).clicked() {
                        open_config_dir = true;
                    }
                    if ui.add(ghost_button("重置窗口大小", 128.0)).clicked() {
                        reset_window_size = true;
                    }
                });

                if let Some((msg, is_err)) = &self.settings_notice {
                    ui.add_space(3.0);
                    let color = if *is_err { RED } else { GREEN_STRONG };
                    ui.label(RichText::new(msg).size(12.0).color(color));
                }
                            });
                    },
                );

                ui.add_space(8.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(primary_button("关闭", 96.0)).clicked() {
                        close_clicked = true;
                    }
                });
            });

        // 清空操作的二次确认用独立小弹窗，避免把设置窗口撑高
        if let Some(kind) = pending_clear {
            let (what, detail) = match kind {
                SettingsClearKind::FolderHistory => (
                    "确定清空文件夹历史记录吗？",
                    "只清空第 1 步下拉栏里的记录，不会删除项目文件夹里的识别文件。",
                ),
                SettingsClearKind::Marks => (
                    "确定清空所有文件标记吗？",
                    "会删除已记住的「必须上传 / 跳过上传」标记，重新扫描后恢复自动判断。",
                ),
                SettingsClearKind::UploadRecords => (
                    "确定清空上传记录吗？",
                    "只清空本机的文件夹→仓库对应记录，不会影响 GitHub 仓库，也不会删除项目里的识别文件。",
                ),
            };
            let mut confirm_open = true;
            egui::Window::new("确认清空")
                .open(&mut confirm_open)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .default_width(480.0)
                .frame(
                    egui::Frame::new()
                        .fill(Color32::WHITE)
                        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                        .corner_radius(egui::CornerRadius::same(14))
                        .inner_margin(egui::Margin::symmetric(20, 16)),
                )
                .show(ctx, |ui| {
                    ui.set_width(436.0);
                    ui.label(RichText::new(what).size(14.0).strong().color(TEXT_MAIN));
                    ui.add_space(4.0);
                    ui.label(RichText::new(detail).size(12.2).color(TEXT_SUB));
                    ui.add_space(10.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(436.0, 38.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if ui.add(primary_button("确认清空", 96.0)).clicked() {
                                confirm_clear = Some(kind);
                            }
                            if ui.add(ghost_button("取消", 76.0)).clicked() {
                                cancel_clear = true;
                            }
                        },
                    );
                });
            if !confirm_open {
                cancel_clear = true;
            }
        }

        if branch_changed {
            if let Some(branch) = store::normalize_branch_name(&self.settings_branch_input) {
                if branch != self.settings.default_branch {
                    self.settings.default_branch = branch;
                    settings_changed = true;
                }
            }
        }

        if settings_changed {
            if let Err(e) = self.settings.save() {
                self.settings_notice = Some((e, true));
            }
            github::set_network_config(&self.settings.proxy, self.settings.timeout_secs);
            if self.settings.default_repo_private != private_before {
                self.repo_private = self.settings.default_repo_private;
            }
            if limit_changed {
                store::trim_folder_history(self.settings.folder_history_max);
            }
            if !auto_check_before
                && self.settings.auto_check_update
                && !self.update_checking
                && self.update_info.is_none()
            {
                self.start_update_check(ctx);
            }
        }

        if let Some(kind) = request_clear {
            self.settings_pending_clear = Some(kind);
            self.settings_notice = None;
        }
        if cancel_clear {
            self.settings_pending_clear = None;
        }
        if let Some(kind) = confirm_clear {
            self.settings_pending_clear = None;
            self.execute_settings_clear(kind);
        }

        if export_diag {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let suggested = format!("RepoPilot诊断日志_{}.txt", stamp);
            if let Some(path) = rfd::FileDialog::new()
                .set_title("导出诊断日志")
                .set_file_name(&suggested)
                .add_filter("文本文件", &["txt"])
                .save_file()
            {
                let text = diag::export_text();
                match std::fs::write(&path, text) {
                    Ok(_) => {
                        diag::log("诊断", &format!("已导出诊断日志到 {}", path.display()));
                        self.settings_notice = Some((
                            format!("已导出诊断日志：{}（不包含令牌）", path.display()),
                            false,
                        ));
                    }
                    Err(e) => {
                        self.settings_notice =
                            Some((format!("导出诊断日志失败：{}", e), true));
                    }
                }
            }
        }
        if open_config_dir {
            let dir = store::config_dir();
            let _ = std::fs::create_dir_all(&dir);
            match std::process::Command::new("explorer.exe").arg(&dir).spawn() {
                Ok(_) => {
                    self.settings_notice = Some(("已打开本机配置目录".to_string(), false));
                }
                Err(e) => {
                    self.settings_notice = Some((format!("打不开配置目录：{}", e), true));
                }
            }
        }
        if reset_window_size {
            let size = egui::vec2(DEFAULT_WINDOW_SIZE[0], DEFAULT_WINDOW_SIZE[1]);
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
            self.current_window_size = DEFAULT_WINDOW_SIZE;
            self.saved_window_size = DEFAULT_WINDOW_SIZE;
            let _ = store::save_window_size(
                DEFAULT_WINDOW_SIZE[0] as u32,
                DEFAULT_WINDOW_SIZE[1] as u32,
            );
            self.settings_notice = Some(("已把窗口大小重置为默认尺寸".to_string(), false));
            ctx.request_repaint();
        }

        if !open || close_clicked {
            self.show_settings = false;
        }
    }

    /// 发布 Release 前的二次确认弹窗（可在设置里关闭）
    fn draw_release_confirm_dialog(&mut self, ctx: &egui::Context) {
        if !self.release_confirm_open {
            return;
        }
        let mut open = true;
        let mut cancel_clicked = false;
        let mut confirm_clicked = false;
        let repo_full = format!(
            "{}/{}",
            self.github_user.as_deref().unwrap_or(""),
            self.release_repo_name.trim()
        );
        let tag = self.release_tag.trim().to_string();
        let title = {
            let t = self.release_title.trim();
            if t.is_empty() {
                tag.clone()
            } else {
                t.to_string()
            }
        };
        let kind = if self.release_draft {
            "草稿（暂不公开，只有你自己能看到）"
        } else if self.release_prerelease {
            "预发布（Beta）"
        } else {
            "正式版"
        };
        let assets: Vec<String> = self
            .release_selected_assets()
            .into_iter()
            .map(|(label, _)| label)
            .collect();

        egui::Window::new("确认发布 Release")
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(540.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                ui.set_width(496.0);
                ui.label(
                    RichText::new("发布后会马上出现在 GitHub 上，请再确认一次：")
                        .size(13.5)
                        .color(TEXT_MAIN),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("仓库：{}", repo_full))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new(format!("版本标签：{}", tag))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new(format!("发布类型：{}", kind))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new(format!("发布标题：{}", title))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new(format!("上传附件：{} 个", assets.len()))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                if !assets.is_empty() {
                    let mut list = assets
                        .iter()
                        .take(4)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("、");
                    if assets.len() > 4 {
                        list.push_str(&format!(" 等 {} 个文件", assets.len()));
                    }
                    ui.label(
                        RichText::new(format!("附件列表：{}", list))
                            .size(12.2)
                            .color(TEXT_SUB),
                    );
                }
                ui.add_space(8.0);
                ui.label(
                    RichText::new("创建 Release 后无法重复上传同名附件；确认无误后再继续。")
                        .size(12.0)
                        .color(AMBER),
                );
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(primary_button("确认发布", 112.0)).clicked() {
                        confirm_clicked = true;
                    }
                    if ui.add(ghost_button("取消", 82.0)).clicked() {
                        cancel_clicked = true;
                    }
                });
            });

        if confirm_clicked {
            self.release_confirm_open = false;
            self.start_release(ctx);
        } else if cancel_clicked || !open {
            self.release_confirm_open = false;
        }
    }

    /// 编辑已有 Release 的弹窗：修改标题、更新说明、预发布/草稿状态，以及删除/替换/新增附件
    fn draw_release_edit_dialog(&mut self, ctx: &egui::Context) {
        if !self.release_edit_open {
            return;
        }
        let Some(target) = self.release_edit_target.clone() else {
            self.release_edit_open = false;
            return;
        };
        let busy = self.release_manage_busy;
        let error = self.release_manage_error.clone();
        let notice = self.release_manage_notice.clone();
        let new_assets = self.release_edit_new_assets.clone();
        let mut open = true;
        let mut save_clicked = false;
        let mut cancel_clicked = false;
        let mut pick_new_assets = false;
        let mut upload_assets_clicked = false;
        let mut delete_asset_req: Option<github::ReleaseAssetInfo> = None;
        let mut remove_asset_idx: Option<usize> = None;
        let repo_full = format!(
            "{}/{}",
            self.github_user.as_deref().unwrap_or(""),
            self.release_repo_name.trim()
        );
        egui::Window::new("编辑已有 Release")
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(680.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                ui.set_width(640.0);
                ui.label(
                    RichText::new(format!("仓库：{}   ·   版本标签：{}", repo_full, target.tag_name))
                        .size(13.0)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("版本标签不能在这里修改；如果标签写错了，可以删除这个 Release 后换版本号重新发布。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                field_label(ui, "发布标题");
                ui.add_space(3.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.release_edit_title)
                        .desired_width(f32::INFINITY)
                        .hint_text("不填就用版本标签"),
                );
                ui.add_space(6.0);
                field_label(ui, "更新说明");
                ui.add_space(3.0);
                egui::ScrollArea::vertical()
                    .id_salt("release_edit_notes_scroll")
                    .min_scrolled_height(140.0)
                    .max_height(170.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.release_edit_notes)
                                .desired_rows(7)
                                .desired_width(f32::INFINITY)
                                .hint_text("写下这一版更新了什么"),
                        );
                    });
                ui.add_space(6.0);
                ui.checkbox(&mut self.release_edit_prerelease, "标记为预发布（Beta）");
                if target.draft {
                    ui.checkbox(&mut self.release_edit_draft, "仍然是草稿（取消勾选后保存会正式公开）");
                } else {
                    ui.label(
                        RichText::new("这个 Release 已经公开，不能改回草稿。")
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                }

                // ---------------- 附件管理：删除某个附件 / 上传新附件 / 替换同名附件 ----------------
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);
                field_label(ui, &format!("已有附件（{} 个）", target.assets.len()));
                if target.assets.is_empty() {
                    ui.label(
                        RichText::new("这个 Release 还没有附件，可以在下面选择文件上传。")
                            .size(12.0)
                            .color(TEXT_SUB),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("release_edit_assets_scroll")
                        .max_height(88.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for asset in &target.assets {
                                ui.horizontal_wrapped(|ui| {
                                    let asset_label = RichText::new(format!(
                                        "{}（{}）",
                                        asset.display_name(),
                                        format_size(asset.size)
                                    ))
                                    .size(12.2)
                                    .color(TEXT_MAIN);
                                    if asset.browser_download_url.trim().is_empty() {
                                        ui.label(asset_label);
                                    } else {
                                        ui.label(asset_label).on_hover_text(format!(
                                            "下载地址：{}",
                                            asset.browser_download_url.trim()
                                        ));
                                    }
                                    if ui
                                        .add_enabled(!busy, ghost_button("删除附件", 88.0))
                                        .clicked()
                                    {
                                        delete_asset_req = Some(asset.clone());
                                    }
                                });
                            }
                        });
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!busy, ghost_button("选择要上传的附件…", 170.0))
                        .clicked()
                    {
                        pick_new_assets = true;
                    }
                    ui.label(
                        RichText::new("同名附件会先删除旧附件再上传（替换同名附件）")
                            .size(11.8)
                            .color(TEXT_SUB),
                    );
                });
                if !new_assets.is_empty() {
                    for (idx, path) in new_assets.iter().enumerate() {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| path.display().to_string());
                        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                        let same_name = target
                            .assets
                            .iter()
                            .any(|a| a.matches_local_name(&name));
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "待上传：{}（{}）{}",
                                    name,
                                    format_size(size),
                                    if same_name {
                                        " · 将替换同名旧附件"
                                    } else {
                                        ""
                                    }
                                ))
                                .size(12.0)
                                .color(if same_name { AMBER } else { TEXT_MAIN }),
                            );
                            if ui
                                .add_enabled(!busy, ghost_button("移除", 62.0))
                                .clicked()
                            {
                                remove_asset_idx = Some(idx);
                            }
                        });
                    }
                    ui.add_space(3.0);
                    if ui
                        .add_enabled(
                            !busy,
                            primary_button(
                                &format!("上传所选附件（{} 个）", new_assets.len()),
                                230.0,
                            ),
                        )
                        .clicked()
                    {
                        upload_assets_clicked = true;
                    }
                }
                if busy {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("正在处理附件，请稍候……")
                                .size(12.2)
                                .color(TEXT_SUB),
                        );
                    });
                }
                if let Some(msg) = &notice {
                    ui.add_space(4.0);
                    notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(msg).size(12.0).color(GREEN_STRONG));
                    });
                }
                if let Some(err) = &error {
                    ui.add_space(6.0);
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(12.5).color(RED));
                    });
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!busy, primary_button("保存修改", 112.0))
                            .clicked()
                        {
                            save_clicked = true;
                        }
                        if ui
                            .add_enabled(!busy, ghost_button("取消", 82.0))
                            .clicked()
                        {
                            cancel_clicked = true;
                        }
                    });
                });
            });
        if let Some(idx) = remove_asset_idx {
            if idx < self.release_edit_new_assets.len() {
                self.release_edit_new_assets.remove(idx);
            }
        }
        if pick_new_assets {
            if let Some(files) = rfd::FileDialog::new()
                .set_title("选择要上传到 Release 的附件")
                .pick_files()
            {
                for p in files {
                    if p.is_file() {
                        let key = path_key(&p);
                        if !self
                            .release_edit_new_assets
                            .iter()
                            .any(|x| path_key(x) == key)
                        {
                            self.release_edit_new_assets.push(p);
                        }
                    }
                }
            }
        }
        if let Some(asset) = delete_asset_req {
            self.start_delete_release_asset(ctx, &target, &asset);
        }
        if upload_assets_clicked && !busy {
            let files = self.release_edit_new_assets.clone();
            self.start_upload_release_assets(ctx, &target, files);
        }
        if save_clicked && !busy {
            let title = self.release_edit_title.clone();
            let notes = self.release_edit_notes.clone();
            let prerelease = self.release_edit_prerelease;
            let draft = target.draft && self.release_edit_draft;
            self.release_edit_open = false;
            self.release_edit_target = None;
            self.release_edit_new_assets.clear();
            self.start_update_release(ctx, &target, &title, &notes, draft, prerelease);
        } else if cancel_clicked || !open {
            self.release_edit_open = false;
            self.release_edit_target = None;
            self.release_edit_new_assets.clear();
        }
    }

    /// 删除已有 Release 的确认弹窗
    fn draw_release_delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(target) = self.release_delete_target.clone() else {
            return;
        };
        let busy = self.release_manage_busy;
        let error = self.release_manage_error.clone();
        let mut open = true;
        let mut confirm_clicked = false;
        let mut cancel_clicked = false;
        let repo_full = format!(
            "{}/{}",
            self.github_user.as_deref().unwrap_or(""),
            self.release_repo_name.trim()
        );
        let asset_count = target.assets.len();
        let asset_size: u64 = target.assets.iter().map(|a| a.size).sum();
        egui::Window::new(format!("删除 Release {}", target.tag_name))
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(540.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                ui.set_width(496.0);
                ui.label(
                    RichText::new("确定要删除下面这个 Release 吗？删除后不能恢复：")
                        .size(13.5)
                        .strong()
                        .color(RED),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!("仓库：{}", repo_full))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new(format!(
                        "版本：{}   ·   {}",
                        target.tag_name, target.title
                    ))
                    .size(13.0)
                    .color(TEXT_MAIN),
                );
                if asset_count > 0 {
                    ui.label(
                        RichText::new(format!(
                            "会同时删除 {} 个附件（共 {}），包括里面已经上传的安装包。",
                            asset_count,
                            format_size(asset_size)
                        ))
                        .size(12.5)
                        .color(AMBER),
                    );
                }
                ui.add_space(8.0);
                ui.checkbox(
                    &mut self.release_delete_tag,
                    "同时删除对应的 Git 标签（tag）",
                );
                ui.label(
                    RichText::new("不勾选时只删除 Release 页面和附件，Git 标签和源码提交都会保留。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                if let Some(err) = &error {
                    ui.add_space(6.0);
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(12.5).color(RED));
                    });
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!busy, ghost_button("确认删除", 104.0))
                            .clicked()
                        {
                            confirm_clicked = true;
                        }
                        if ui
                            .add_enabled(!busy, primary_button("取消", 82.0))
                            .clicked()
                        {
                            cancel_clicked = true;
                        }
                    });
                });
            });
        if confirm_clicked && !busy {
            let delete_tag = self.release_delete_tag;
            self.release_delete_target = None;
            self.start_delete_release(ctx, &target, delete_tag);
        } else if cancel_clicked || !open {
            self.release_delete_target = None;
        }
    }

    /// 仓库设置弹窗：重命名、简介、公开/私有、删除仓库
    fn draw_repo_settings_dialog(&mut self, ctx: &egui::Context) {
        if !self.repo_settings_open {
            return;
        }
        let busy = self.repo_settings_busy;
        let error = self.repo_settings_error.clone();
        let old_full = self.repo_settings_old_full.clone();
        let owner = self.repo_settings_owner.clone();
        let current_name = old_full
            .split_once('/')
            .map(|(_, n)| n.to_string())
            .unwrap_or_else(|| self.repo_settings_name.trim().to_string());
        let can_confirm_delete = !busy
            && !current_name.is_empty()
            && self
                .repo_settings_delete_input
                .trim()
                .eq_ignore_ascii_case(&current_name);
        let mut open = true;
        let mut save_clicked = false;
        let mut cancel_clicked = false;
        let mut delete_clicked = false;
        egui::Window::new("仓库设置")
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(560.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                ui.set_width(516.0);
                ui.label(
                    RichText::new(format!("当前仓库：{}", old_full))
                        .size(13.5)
                        .strong()
                        .color(TEXT_MAIN),
                );
                ui.label(
                    RichText::new("这里修改的是 GitHub 上的仓库本身，保存后立即生效。")
                        .size(12.0)
                        .color(TEXT_SUB),
                );
                ui.add_space(10.0);
                field_label(ui, "仓库名（重命名）");
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("{}/", owner))
                            .size(13.0)
                            .color(TEXT_SUB),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.repo_settings_name)
                            .desired_width(260.0)
                            .hint_text("仓库名，只能用英文、数字、- _ ."),
                    );
                });
                ui.label(
                    RichText::new("改名后 GitHub 会把旧地址自动跳转到新地址；软件里的仓库名和本地识别文件也会同步更新。")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                field_label(ui, "仓库简介（选填）");
                ui.add_space(3.0);
                ui.add(
                    egui::TextEdit::multiline(&mut self.repo_settings_desc)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("一句话介绍这个仓库是做什么的"),
                );
                ui.add_space(8.0);
                ui.checkbox(&mut self.repo_settings_private, "私有仓库（只有你自己能看到）");
                ui.label(
                    RichText::new("公开改为私有时，其他人的 star/watch 可能受影响；私有改为公开后，仓库里的所有源码和 Release 都会对所有人可见。")
                        .size(12.0)
                        .color(AMBER),
                );
                if let Some(err) = &error {
                    ui.add_space(6.0);
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(12.5).color(RED));
                    });
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!busy, primary_button("保存设置", 112.0))
                            .clicked()
                        {
                            save_clicked = true;
                        }
                        if ui
                            .add_enabled(!busy, ghost_button("取消", 82.0))
                            .clicked()
                        {
                            cancel_clicked = true;
                        }
                        if busy {
                            ui.spinner();
                            ui.label(RichText::new("正在处理…").size(12.5).color(TEXT_SUB));
                        }
                    });
                });
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(4.0);
                if !self.repo_settings_show_delete {
                    if ui
                        .add_enabled(!busy, ghost_button("删除这个仓库…", 160.0))
                        .clicked()
                    {
                        self.repo_settings_show_delete = true;
                        self.repo_settings_delete_input.clear();
                    }
                } else {
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("危险操作：删除仓库不可恢复！")
                                .size(13.5)
                                .strong()
                                .color(RED),
                        );
                        ui.label(
                            RichText::new("仓库里的所有源码、提交历史、Release、附件、Issues 和 PR 都会被删除，别人也无法再访问这个地址。")
                                .size(12.5)
                                .color(TEXT_MAIN),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "请输入仓库名「{}」以确认删除：",
                                current_name
                            ))
                            .size(12.5)
                            .color(TEXT_MAIN),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.repo_settings_delete_input)
                                .desired_width(280.0)
                                .hint_text("输入上面的仓库名"),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(can_confirm_delete, ghost_button("确认删除仓库", 164.0))
                                .clicked()
                            {
                                delete_clicked = true;
                            }
                            if ui
                                .add_enabled(!busy, ghost_button("取消删除", 110.0))
                                .clicked()
                            {
                                self.repo_settings_show_delete = false;
                                self.repo_settings_delete_input.clear();
                            }
                        });
                    });
                }
            });
        if save_clicked && !busy {
            self.start_save_repo_settings(ctx);
        } else if delete_clicked && can_confirm_delete {
            self.start_delete_repo_settings(ctx);
        } else if (cancel_clicked || !open) && !busy {
            self.repo_settings_open = false;
        }
    }

    /// 编辑冲突保护：保存前发现远端文件已被别人改过或删除时弹出
    fn draw_edit_conflict_dialog(&mut self, ctx: &egui::Context) {
        let Some(conflict) = self.edit_save_conflict.clone() else {
            return;
        };
        let mut open = true;
        let mut overwrite_clicked = false;
        let mut reload_clicked = false;
        let mut cancel_clicked = false;
        let busy = self.edit_working;
        let local_sha = self
            .edit_file
            .as_ref()
            .and_then(|f| f.sha.clone())
            .unwrap_or_default();
        let remote_changed_text = if conflict.remote_sha.is_some() {
            "你打开这个文件之后，GitHub 仓库里的同一个文件已经被别人改过了。"
        } else {
            "你打开这个文件之后，GitHub 仓库里的这个文件已经被别人删掉了。"
        };
        egui::Window::new("远端文件已变更")
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(520.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(22, 16)),
            )
            .show(ctx, |ui| {
                ui.set_width(476.0);
                ui.label(
                    RichText::new(remote_changed_text)
                        .size(13.5)
                        .strong()
                        .color(AMBER),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("文件：{}", conflict.path))
                        .size(13.0)
                        .color(TEXT_MAIN),
                );
                let short = |s: &str| {
                    if s.len() > 12 {
                        s[..12].to_string()
                    } else {
                        s.to_string()
                    }
                };
                if conflict.remote_sha.is_some() {
                    ui.label(
                        RichText::new(format!(
                            "你打开时的版本：{}    远端现在的版本：{}",
                            short(&local_sha),
                            short(conflict.remote_sha.as_deref().unwrap_or(""))
                        ))
                        .size(12.0)
                        .color(TEXT_SUB),
                    );
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new("如果直接用你的内容保存，会覆盖别人在 GitHub 上做的修改；也可以重新加载远端最新内容（会丢掉你当前还没保存的修改），或者取消回到编辑框继续保留你的版本。")
                        .size(12.2)
                        .color(TEXT_SUB),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!busy, primary_button("用我的版本覆盖", 152.0))
                            .clicked()
                        {
                            overwrite_clicked = true;
                        }
                        if ui
                            .add_enabled(!busy, ghost_button("重新加载远端文件", 152.0))
                            .clicked()
                        {
                            reload_clicked = true;
                        }
                        if ui
                            .add_enabled(!busy, ghost_button("取消", 82.0))
                            .clicked()
                        {
                            cancel_clicked = true;
                        }
                    });
                });
            });
        if overwrite_clicked && !busy {
            let remote_sha = conflict.remote_sha.clone();
            self.edit_save_conflict = None;
            self.start_save_edit_file_force(ctx, remote_sha);
        } else if reload_clicked && !busy {
            let path = conflict.path.clone();
            self.edit_save_conflict = None;
            self.start_open_edit_file(path, ctx);
        } else if cancel_clicked || !open {
            self.edit_save_conflict = None;
        }
    }

    /// 真正的文本 Diff 弹窗：显示仓库旧版本 → 本地新版本具体改了哪些行
    fn draw_edit_diff_dialog(&mut self, ctx: &egui::Context) {
        if !self.edit_diff_open {
            return;
        }
        let loading = self.edit_diff_loading;
        let error = self.edit_diff_error.clone();
        let result = self.edit_diff_result.as_ref();
        let title = self.edit_diff_title.clone();
        let mut open = true;
        let mut close_clicked = false;
        egui::Window::new(format!("文件差异对比：{}", title))
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .default_width(820.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::symmetric(20, 14)),
            )
            .show(ctx, |ui| {
                ui.set_width(780.0);
                if loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("正在读取仓库旧版本并计算差异…")
                                .size(13.0)
                                .color(TEXT_SUB),
                        );
                    });
                } else if let Some(err) = &error {
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(13.0).color(RED));
                    });
                } else if let Some(res) = result {
                    ui.label(
                        RichText::new(&res.title)
                            .size(13.5)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                    if let Some(note) = &res.note {
                        ui.label(RichText::new(note).size(12.5).color(AMBER));
                    }
                    if res.added > 0 || res.removed > 0 {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("+{} 行", res.added))
                                    .size(12.5)
                                    .strong()
                                    .color(GREEN_STRONG),
                            );
                            ui.label(
                                RichText::new(format!("-{} 行", res.removed))
                                    .size(12.5)
                                    .strong()
                                    .color(RED),
                            );
                            ui.label(
                                RichText::new("红色是仓库旧版本里的行，绿色是本地新增/修改后的行，灰色是没变的行。")
                                    .size(12.0)
                                    .color(TEXT_SUB),
                            );
                        });
                    }
                    if !res.lines.is_empty() {
                        ui.add_space(6.0);
                        egui::ScrollArea::vertical()
                            .id_salt("repo_edit_diff_scroll")
                            .max_height(420.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                for line in &res.lines {
                                    let color = match line.kind {
                                        DiffLineKind::Add => GREEN_STRONG,
                                        DiffLineKind::Remove => RED,
                                        DiffLineKind::Same => TEXT_SUB,
                                    };
                                    ui.label(
                                        RichText::new(&line.text)
                                            .size(12.5)
                                            .color(color)
                                            .monospace(),
                                    );
                                }
                            });
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(ghost_button("关闭", 82.0)).clicked() {
                            close_clicked = true;
                        }
                    });
                });
            });
        if !open || close_clicked {
            self.edit_diff_open = false;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // 记住窗口大小：尺寸变化后节流写入本机配置，关闭时保存最终大小
        self.remember_window_size(&ctx);
        // 启动时默认在后台检查 GitHub Releases 是否有新版本；可以在「设置」里关闭自动检查，
        // 关闭后仍可在「软件介绍」窗口里手动点「检查更新」。
        if !self.update_check_started {
            self.update_check_started = true;
            if self.settings.auto_check_update {
                self.start_update_check(&ctx);
            }
        }
        self.poll_update_messages(&ctx);
        self.poll_device_messages(&ctx);
        if self.update_info.is_some() {
            // 让底部「发现更新」按钮保持跳动动画
            ctx.request_repaint_after(Duration::from_millis(30));
        }
        // 登录、发布、Release、仓库编辑等各类临时提示只显示 5 秒，到时间自动隐藏
        self.auto_hide_notices(&ctx);
        // 模板生成提示只显示 5 秒，到时间自动消失（即使不移动鼠标也会刷新界面）
        if let Some((_, until)) = self.template_notice.clone() {
            if Instant::now() >= until {
                self.template_notice = None;
            } else {
                ctx.request_repaint_after(until.saturating_duration_since(Instant::now()));
            }
        }
        // 删除成功、上传成功等提示只显示 5 秒，到时间自动消失
        if let Some((msg, until)) = self.edit_notice_timer.clone() {
            if self.edit_notice.as_deref() != Some(msg.as_str()) {
                self.edit_notice_timer = None;
            } else if Instant::now() >= until {
                self.edit_notice = None;
                self.edit_notice_timer = None;
            } else {
                ctx.request_repaint_after(until.saturating_duration_since(Instant::now()));
            }
        }
        if self.auto_scan {
            self.auto_scan = false;
            self.scan_from_input(&ctx);
        }
        // 拖入文件夹就直接扫描
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        if let Some(p) = dropped.into_iter().next() {
            self.tab = Tab::Upload;
            self.page = Page::Checklist;
            if p.is_dir() {
                self.path_input = p.display().to_string();
                self.start_scan(p, &ctx);
            } else if let Some(parent) = p.parent() {
                self.path_input = parent.display().to_string();
                self.start_scan(parent.to_path_buf(), &ctx);
            }
        }

        // 启动时如果本机保存过令牌，自动向 GitHub 验证一次
        if self.auto_verify_login {
            self.auto_verify_login = false;
            if !self.token_input.trim().is_empty() {
                self.start_login_verify(&ctx);
            }
        }
        // 接收后台登录验证结果
        if self.login_busy {
            match self.login_rx.try_recv() {
                Ok((token, Ok(user))) => {
                    self.login_busy = false;
                    self.login_error = None;
                    self.login_note = None;
                    self.token_input = token.clone();
                    let same_user = self.github_user.as_deref() == Some(user.login.as_str());
                    self.github_user = Some(user.login.clone());
                    self.github_scopes = user.scopes.clone();
                    self.token_expires_at = user.token_expires_at;
                    if !same_user {
                        self.repos_list.clear();
                        self.repos_loaded = false;
                        self.repos_error = None;
                        self.reset_edit_state();
                    }
                    if let Err(e) = github::save_auth(&token, &user.login) {
                        self.login_error = Some(format!("登录成功，但{}", e));
                    }
                }
                Ok((_, Err(e))) => {
                    self.login_busy = false;
                    self.github_user = None;
                    self.github_scopes = None;
                    self.token_expires_at = None;
                    if e.contains("无效") || e.contains("过期") {
                        github::clear_auth();
                    }
                    diag::log("登录", &format!("令牌验证失败：{}", e));
                    self.login_error = Some(e);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.login_busy = false;
                    self.login_error = Some("验证线程意外结束，请重试。".into());
                }
            }
        }

        // 接收后台发布进度和结果
        if self.publish_busy {
            loop {
                match self.publish_rx.try_recv() {
                    Ok(PublishMsg::Progress(s)) => {
                        self.publish_status = s;
                    }
                    Ok(PublishMsg::Done(Ok((full, url, _)))) => {
                        self.publish_busy = false;
                        diag::log("发布", &format!("仓库创建并上传成功：{}（{}）", full, url));
                        self.publish_cancel = None;
                        self.publish_status = "上传完成".into();
                        self.publish_url = Some(url);
                        self.publish_full_name = Some(full.clone());
                        self.publish_error = None;
                        self.publish_failed_file = None;
                        self.publish_remaining_files.clear();
                        if let Some((_, name)) = full.split_once('/') {
                            self.release_repo_name = name.to_string();
                        }
                        self.release_saved_full = Some(full);
                        break;
                    }
                    Ok(PublishMsg::UploadFailed {
                        message,
                        failed_file,
                        remaining_files,
                        done,
                        total,
                    }) => {
                        self.publish_busy = false;
                        self.publish_cancel = None;
                        self.publish_status.clear();
                        self.publish_failed_file = failed_file;
                        self.publish_remaining_files = remaining_files;
                        self.publish_upload_done = done;
                        self.publish_upload_total = total;
                        diag::log("发布", &format!("上传失败：{}", message));
                        self.publish_error = Some(message);
                        break;
                    }
                    Ok(PublishMsg::Cancelled(msg)) => {
                        self.publish_busy = false;
                        self.publish_cancel = None;
                        self.publish_status.clear();
                        self.publish_error = Some(msg);
                        break;
                    }
                    Ok(PublishMsg::Done(Err(e))) => {
                        self.publish_busy = false;
                        self.publish_cancel = None;
                        self.publish_status.clear();
                        diag::log("发布", &format!("发布失败：{}", e));
                        self.publish_error = Some(e);
                        break;
                    }
                    Err(TryRecvError::Empty) => {
                        ctx.request_repaint_after(Duration::from_millis(80));
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.publish_busy = false;
                        self.publish_cancel = None;
                        self.publish_status.clear();
                        self.publish_error = Some("发布线程意外结束，请重试。".into());
                        break;
                    }
                }
            }
        }

        // 接收后台第 5 步（Release 发版）的进度和结果
        if self.release_busy {
            loop {
                match self.release_rx.try_recv() {
                    Ok(PublishMsg::Progress(s)) => {
                        self.release_status = s;
                    }
                    Ok(PublishMsg::Done(Ok((url, full, verify)))) => {
                        self.release_busy = false;
                        diag::log("发布", &format!("Release 发布成功：{}（{}）", full, url));
                        self.release_cancel = None;
                        self.release_status = "发布完成".into();
                        self.release_url = Some(url);
                        self.release_full_name = Some(full);
                        self.release_verify = verify;
                        self.release_error = None;
                        // 发布成功后旧的重复检测结果已经过期，下次进第 5 步重新检测
                        self.release_dup_sig = None;
                        self.release_dup_auto_sig = None;
                        self.release_dup_note = None;
                        self.release_dup_error = None;
                        self.release_dup_matches.clear();
                        self.release_dup_latest_lines.clear();
                        self.release_draft = false;
                        self.release_prerelease = false;
                        self.start_fetch_releases(&ctx);
                        break;
                    }
                    Ok(PublishMsg::Cancelled(msg)) => {
                        self.release_busy = false;
                        self.release_cancel = None;
                        self.release_status.clear();
                        self.release_error = Some(msg);
                        self.start_fetch_releases(&ctx);
                        break;
                    }
                    Ok(PublishMsg::Done(Err(e))) => {
                        self.release_busy = false;
                        self.release_cancel = None;
                        self.release_status.clear();
                        diag::log("发布", &format!("Release 发布失败：{}", e));
                        self.release_error = Some(e);
                        self.start_fetch_releases(&ctx);
                        break;
                    }
                    Ok(PublishMsg::UploadFailed { message, .. }) => {
                        self.release_busy = false;
                        self.release_cancel = None;
                        self.release_status.clear();
                        diag::log("发布", &format!("Release 附件上传失败：{}", message));
                        self.release_error = Some(message);
                        self.start_fetch_releases(&ctx);
                        break;
                    }
                    Err(TryRecvError::Empty) => {
                        ctx.request_repaint_after(Duration::from_millis(80));
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.release_busy = false;
                        self.release_cancel = None;
                        self.release_status.clear();
                        self.release_error = Some("发布线程意外结束，请重试。".into());
                        break;
                    }
                }
            }
        }

        // 接收第 5 步「检测附件是否和 Release 已上传文件相同」的结果
        if self.release_dup_busy {
            match self.release_dup_rx.try_recv() {
                Ok((sig, res)) => {
                    self.release_dup_busy = false;
                    let current_sig = self.github_user.clone().map(|user| {
                        let assets = self.release_selected_assets();
                        self.release_dup_signature(&user, &assets)
                    });
                    // 检测期间如果改了仓库、版本标签或勾选的附件，这次旧结果就直接丢掉
                    let still_current = self.release_dup_sig.as_deref() == Some(sig.as_str())
                        && current_sig.as_deref() == Some(sig.as_str());
                    if still_current {
                        match res {
                            Ok(report) => {
                                self.release_dup_error = None;
                                self.release_dup_latest_lines = report.latest_lines;
                                self.release_dup_matches = report.matches;
                                if self.release_dup_matches.is_empty() {
                                    self.release_dup_note = Some(if report.releases_checked == 0 {
                                        "检测完成：这个仓库里还没有发布过 Release，没有发现相同的已上传文件。".into()
                                    } else {
                                        format!(
                                            "检测完成：检查了这个仓库里的 {} 个 Release，没有发现与选中附件内容相同的已上传文件。",
                                            report.releases_checked
                                        )
                                    });
                                } else {
                                    self.release_dup_note = None;
                                }
                            }
                            Err(e) => {
                                self.release_dup_note = None;
                                self.release_dup_matches.clear();
                                self.release_dup_latest_lines.clear();
                                self.release_dup_error = Some(e);
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.release_dup_busy = false;
                    self.release_dup_error = Some("检测线程意外结束，请重试。".into());
                }
            }
        }

        // 接收「已有 Release」列表读取结果
        if self.release_list_loading {
            match self.release_list_rx.try_recv() {
                Ok((full, res)) => {
                    let current_full = self.github_user.clone().and_then(|user| {
                        github::validate_repo_name(&self.release_repo_name)
                            .ok()
                            .map(|repo| format!("{}/{}", user, repo))
                    });
                    if current_full
                        .as_deref()
                        .map(|cur| cur.eq_ignore_ascii_case(&full))
                        .unwrap_or(false)
                    {
                        self.release_list_loading = false;
                        match res {
                            Ok(list) => {
                                self.release_list = list;
                                self.release_list_error = None;
                                // 如果编辑已有 Release 的弹窗还开着，同步刷新里面的附件列表
                                if let Some(target) = self.release_edit_target.as_mut() {
                                    if let Some(updated) = self
                                        .release_list
                                        .iter()
                                        .find(|r| r.id == target.id)
                                        .cloned()
                                    {
                                        *target = updated;
                                    }
                                }
                            }
                            Err(e) => {
                                self.release_list_error = Some(e);
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.release_list_loading = false;
                    self.release_list_error =
                        Some("读取 Release 列表的线程意外结束，请重试。".into());
                }
            }
        }

        // 接收「已有 Release」编辑/删除操作的结果
        if self.release_manage_busy {
            match self.release_manage_rx.try_recv() {
                Ok(Ok(msg)) => {
                    self.release_manage_busy = false;
                    self.release_manage_error = None;
                    if msg.starts_with("附件上传完成") {
                        self.release_edit_new_assets.clear();
                    }
                    self.release_manage_notice = Some(msg);
                    self.start_fetch_releases(&ctx);
                }
                Ok(Err(e)) => {
                    self.release_manage_busy = false;
                    let refresh = e.contains("Release 已经删除了");
                    self.release_manage_error = Some(e);
                    if refresh {
                        self.start_fetch_releases(&ctx);
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.release_manage_busy = false;
                    self.release_manage_error =
                        Some("Release 管理操作的线程意外结束，请重试。".into());
                }
            }
        }

        // 接收第 5 步仓库分支/标签列表的读取结果
        if self.release_refs_loading {
            match self.release_refs_rx.try_recv() {
                Ok((full, res)) => {
                    let current_full = self.github_user.clone().and_then(|user| {
                        github::validate_repo_name(&self.release_repo_name)
                            .ok()
                            .map(|repo| format!("{}/{}", user, repo))
                    });
                    self.release_refs_loading = false;
                    if current_full
                        .as_deref()
                        .map(|cur| cur.eq_ignore_ascii_case(&full))
                        .unwrap_or(false)
                    {
                        match res {
                            Ok((branches, tags)) => {
                                self.release_branches = branches;
                                self.release_tags = tags;
                                self.release_refs_error = None;
                            }
                            Err(e) => {
                                self.release_branches.clear();
                                self.release_tags.clear();
                                self.release_refs_error = Some(e);
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.release_refs_loading = false;
                    self.release_refs_error =
                        Some("读取分支/标签列表的线程意外结束，请重试。".into());
                }
            }
        }

        // 接收仓库设置（重命名/改简介/改可见性/删除仓库）的结果
        if self.repo_settings_busy {
            match self.repo_settings_rx.try_recv() {
                Ok(Ok(outcome)) => {
                    self.repo_settings_busy = false;
                    self.repo_settings_error = None;
                    self.apply_repo_manage_outcome(outcome, &ctx);
                }
                Ok(Err(e)) => {
                    self.repo_settings_busy = false;
                    self.repo_settings_error = Some(e);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.repo_settings_busy = false;
                    self.repo_settings_error =
                        Some("仓库设置操作的线程意外结束，请重试。".into());
                }
            }
        }

        // 接收文本 Diff 结果
        if self.edit_diff_loading {
            match self.edit_diff_rx.try_recv() {
                Ok(Ok(res)) => {
                    self.edit_diff_loading = false;
                    self.edit_diff_error = None;
                    self.edit_diff_result = Some(res);
                }
                Ok(Err(e)) => {
                    self.edit_diff_loading = false;
                    self.edit_diff_error = Some(e);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.edit_diff_loading = false;
                    self.edit_diff_error = Some("读取差异的后台任务意外结束，请重试。".into());
                }
            }
        }

        // 接收最近一次 Release 的版本号和发布标题：
        // 手动点按钮时更新版本号和标题；进入第 5 步自动读取时只参考上次标题填写，不覆盖手动改过的标题
        if self.latest_busy {
            match self.latest_rx.try_recv() {
                Ok((manual, Ok(Some(summary)))) => {
                    self.latest_busy = false;
                    if manual {
                        let next = next_release_tag(&summary.tag_name);
                        let title =
                            release_title_from_previous(&summary.title, &summary.tag_name, &next)
                                .unwrap_or_else(|| self.default_release_title_for_tag(&next));
                        self.release_tag = next.clone();
                        self.release_title = title.clone();
                        self.release_title_auto_value = title;
                        self.latest_error = None;
                        self.latest_note = Some(format!(
                            "这个仓库最近发布的版本是 {}，已帮你把版本号改成 {}，并按上次发布标题填好了发布标题。",
                            summary.tag_name, next
                        ));
                    } else {
                        let tag_now = self.release_tag.trim().to_string();
                        let tag_for_title = if tag_now.is_empty() {
                            next_release_tag(&summary.tag_name)
                        } else {
                            tag_now.clone()
                        };
                        let title_is_auto = self.release_title.trim().is_empty()
                            || self.release_title == self.release_title_auto_value;
                        if title_is_auto {
                            if let Some(title) = release_title_from_previous(
                                &summary.title,
                                &summary.tag_name,
                                &tag_for_title,
                            ) {
                                self.release_title = title.clone();
                                self.release_title_auto_value = title;
                            }
                        }
                        if tag_now.is_empty() {
                            self.release_tag = tag_for_title;
                        }
                    }
                }
                Ok((manual, Ok(None))) => {
                    self.latest_busy = false;
                    if manual {
                        self.latest_error = None;
                        if self.release_tag.trim().is_empty() {
                            self.release_tag = "v1.0.0".into();
                        }
                        self.latest_note = Some(
                            "这个仓库还没有发布过 Release，可以先用 v1.0.0 发布第一版。".into(),
                        );
                    } else if self.release_tag.trim().is_empty() {
                        // 切换到没有关联本地文件夹的仓库时，给一份默认版本号和标题，用户可以直接改
                        self.release_tag = "v1.0.0".into();
                        if self.release_title.trim().is_empty() {
                            let title = self.default_release_title_for_tag("v1.0.0");
                            self.release_title = title.clone();
                            self.release_title_auto_value = title;
                        }
                    }
                }
                Ok((manual, Err(e))) => {
                    self.latest_busy = false;
                    if manual {
                        self.latest_note = None;
                        self.latest_error = Some(e);
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.latest_busy = false;
                    self.latest_error = Some("读取最新 Release 的线程意外结束，请重试。".into());
                }
            }
        }

        // 接收账号仓库列表读取结果
        if self.repos_loading {
            match self.repos_rx.try_recv() {
                Ok(Ok(list)) => {
                    self.repos_loading = false;
                    self.repos_loaded = true;
                    self.repos_list = list;
                    self.repos_error = None;
                    // 如果当前填的仓库名（不区分大小写）在列表里，自动改成 GitHub 上的实际大小写
                    let cur = self.release_repo_name.trim().to_lowercase();
                    if !cur.is_empty() {
                        if let Some(found) = self.repos_list.iter().find(|r| {
                            r.full_name
                                .split_once('/')
                                .map(|(_, n)| n.eq_ignore_ascii_case(&cur))
                                .unwrap_or(false)
                        }) {
                            if let Some((_, n)) = found.full_name.split_once('/') {
                                self.release_repo_name = n.to_string();
                            }
                        }
                    }
                    // 扫描的本地文件夹如果对应账号里的某个已有仓库，就写入仓库专属识别文件；
                    // 在仓库编辑页还没选仓库时，还会自动选中它并读取文件，立刻自动对比本地同名文件的更新时间。
                    let matched = self
                        .report
                        .as_ref()
                        .and_then(|rep| find_account_repo_for_report(rep, &self.repos_list));
                    if let Some((full, url, branch)) = &matched {
                        if let Some(rep) = &self.report {
                            let _ =
                                store::write_repo_marker_if_needed(&rep.root, full, url, branch);
                            store::record_folder_history_with_limit(
                                &rep.root,
                                self.settings.folder_history_max,
                            );
                        }
                    }
                    if self.page == Page::RepoEdit {
                        let should_select =
                            self.edit_auto_select_pending || self.edit_repo_name.trim().is_empty();
                        self.edit_auto_select_pending = false;
                        if should_select {
                            if let Some((full, _url, branch)) = matched {
                                self.select_edit_repo(&full, branch, &ctx);
                            }
                        }
                    }
                }
                Ok(Err(e)) => {
                    self.repos_loading = false;
                    self.repos_error = Some(e);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.repos_loading = false;
                    self.repos_error =
                        Some("读取仓库列表的线程意外结束，请点「刷新」重试。".into());
                }
            }
        }

        // 接收第 4 步「同名仓库检测」结果；只采用当前最新仓库名的结果，旧名字的结果直接丢掉
        loop {
            match self.repo_check_rx.try_recv() {
                Ok((key, res)) => {
                    if key == self.repo_check_requested_key {
                        self.repo_check_busy = false;
                        self.repo_check_done_key = key;
                        match res {
                            Ok(exists) => {
                                self.repo_check_exists = Some(exists);
                                self.repo_check_error = None;
                            }
                            Err(e) => {
                                self.repo_check_exists = None;
                                self.repo_check_error = Some(e);
                            }
                        }
                        self.publish_preflight = None;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.repo_check_busy {
                        self.repo_check_busy = false;
                        self.repo_check_error = Some("检测线程意外结束，请重新填写仓库名再试。".into());
                        self.publish_preflight = None;
                    }
                    break;
                }
            }
        }

        // 接收「编辑仓库文件」后台操作结果
        // 需要一直取消息：文件最后修改时间是在目录列表读完后由后台线程陆续发回的，
        // 这时 edit_working 已经是 false，如果只在 edit_working 时才接收，界面就会一直停在「读取中」。
        loop {
            match self.edit_rx.try_recv() {
                Ok(EditMsg::Dir(Ok(entries))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_dir_loaded = true;
                    self.edit_entries = entries;
                    // 目录内容变了（进入文件夹、保存/删除/上传之后），递归搜索用的旧文件列表失效
                    self.edit_tree_files.clear();
                    self.edit_tree_key.clear();
                    self.edit_tree_error = None;
                    self.edit_error = None;
                    self.edit_delete_pending = None;
                    self.edit_checked.clear();
                    self.edit_bulk_delete_confirm = false;
                    self.edit_status.clear();
                    // 后台读取当前目录文件的最后提交时间（显示在文件列表里）
                    self.start_fetch_edit_mtimes(&ctx);
                    // 文件列表读完后：如果本地文件没变就复用上一次对比记录，变了才重新自动对比
                    self.ensure_edit_compare(&ctx);
                }
                Ok(EditMsg::Dir(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.clear_edit_compare();
                    self.edit_error = Some(e);
                    self.edit_status.clear();
                }
                Ok(EditMsg::Tree { key, result }) => {
                    self.edit_tree_loading = false;
                    if key == self.edit_tree_key_now() {
                        match result {
                            Ok(files) => {
                                self.edit_tree_files = files;
                                self.edit_tree_error = None;
                            }
                            Err(e) => {
                                self.edit_tree_files.clear();
                                self.edit_tree_error = Some(e);
                            }
                        }
                    }
                }
                Ok(EditMsg::File(Ok((path, fc)))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_error = None;
                    self.edit_notice = None;
                    self.edit_cancelled_note = None;
                    self.edit_file = Some(EditFileState {
                        commit_msg: format!("编辑 {}（GitHub 一键发布）", path),
                        path,
                        sha: Some(fc.sha),
                        content: fc.content.clone(),
                        original: fc.content,
                    });
                    self.edit_status.clear();
                }
                Ok(EditMsg::File(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_error = Some(e);
                    self.edit_status.clear();
                }
                Ok(EditMsg::SaveConflict { path, remote_sha }) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_save_conflict = Some(EditSaveConflict { path, remote_sha });
                }
                Ok(EditMsg::Mtime {
                    key,
                    secs,
                    generation,
                }) => {
                    // 文件修改后旧请求的结果直接丢弃，避免把修改前的时间写回缓存
                    let repo_key = key.split_once(':').map(|(r, _)| r).unwrap_or("");
                    let cur_gen = *self
                        .edit_mtime_generations
                        .get(repo_key)
                        .unwrap_or(&0);
                    if generation == cur_gen {
                        self.edit_mtime_pending.remove(&key);
                        if let Some(sec) = secs {
                            if sec >= 0 {
                                self.edit_mtime_cache.insert(key, sec as u64);
                            }
                        }
                    }
                }
                Ok(EditMsg::Saved(Ok(()))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    let edited_paths: Vec<String> = self
                        .edit_file
                        .as_ref()
                        .map(|f| vec![f.path.clone()])
                        .unwrap_or_default();
                    self.edit_file = None;
                    self.invalidate_current_edit_compare_cache();
                    self.invalidate_edit_mtime_paths(&edited_paths, &[]);
                    self.start_load_edit_dir(&ctx);
                    let msg = "已保存并提交到 GitHub。".to_string();
                    self.edit_notice = Some(msg.clone());
                    self.edit_notice_timer = Some((msg, Instant::now() + Duration::from_secs(5)));
                }
                Ok(EditMsg::Saved(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_error = Some(e);
                }
                Ok(EditMsg::Uploaded(Ok(msg))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_pending_upload = None;
                    self.edit_retry = None;
                    self.edit_error = None;
                    self.edit_cancelled_note = None;
                    self.invalidate_current_edit_compare_cache();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    self.start_load_edit_dir(&ctx);
                    self.edit_notice = Some(msg.clone());
                    self.edit_notice_timer = Some((msg, Instant::now() + Duration::from_secs(5)));
                }
                Ok(EditMsg::UploadFailed {
                    error,
                    remaining,
                    folder_name,
                    uploaded,
                    total,
                }) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_notice = None;
                    self.edit_cancelled_note = None;
                    self.invalidate_current_edit_compare_cache();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    let n_left = remaining.len();
                    self.edit_error = Some(format!(
                        "{}（已完成 {}／{} 个，还有 {} 个没上传成功，可以点下面的「重试失败文件」继续）",
                        error, uploaded, total, n_left
                    ));
                    self.edit_retry = Some(PendingEditRetry {
                        remaining,
                        folder_name,
                        uploaded,
                        total,
                    });
                }
                Ok(EditMsg::Uploaded(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    self.edit_error = Some(e);
                }
                Ok(EditMsg::DeleteLog(p)) => {
                    self.edit_delete_log = Some(p);
                }
                Ok(EditMsg::Deleted(Ok(msg))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_delete_pending = None;
                    self.edit_checked.clear();
                    self.edit_bulk_delete_confirm = false;
                    self.invalidate_current_edit_compare_cache();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    self.start_load_edit_dir(&ctx);
                    self.edit_notice = Some(msg.clone());
                    self.edit_notice_timer = Some((msg, Instant::now() + Duration::from_secs(5)));
                }
                Ok(EditMsg::Deleted(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    self.edit_error = Some(e);
                }
                Ok(EditMsg::FolderCreated(Ok(folder))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_path = folder.clone();
                    self.edit_delete_pending = None;
                    self.edit_error = None;
                    self.invalidate_current_edit_compare_cache();
                    self.start_load_edit_dir(&ctx);
                    let msg = format!(
                        "已新建文件夹「{}」，并在里面自动放了一个 .gitkeep 占位文件。",
                        folder
                    );
                    self.edit_notice = Some(msg.clone());
                    self.edit_notice_timer = Some((msg, Instant::now() + Duration::from_secs(5)));
                }
                Ok(EditMsg::FolderCreated(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_error = Some(e);
                }
                Ok(EditMsg::Progress(s)) => {
                    self.edit_status = s;
                }
                Ok(EditMsg::OverwriteCheck(Ok(res))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    if res.tasks.is_empty() {
                        if res.unchanged > 0 {
                            self.edit_notice = Some(format!(
                                "检查完成：有 {} 个文件内容和仓库里完全一样，已自动跳过，不需要重新上传。",
                                res.unchanged
                            ));
                        } else {
                            self.edit_error = Some("没有需要上传的文件。".into());
                        }
                    } else if res.overwrites.is_empty() {
                        // 没有同名文件：直接开始上传（内容相同的文件已在检查时跳过）
                        self.start_upload_tasks(
                            res.tasks,
                            res.folder_name,
                            &ctx,
                            UploadMode::Normal,
                        );
                    } else {
                        // 有同名文件：先停下来让用户确认是否覆盖
                        self.edit_pending_upload = Some(PendingEditUpload {
                            tasks: res.tasks,
                            folder_name: res.folder_name,
                            overwrites: res.overwrites,
                            unchanged: res.unchanged,
                        });
                    }
                }
                Ok(EditMsg::OverwriteCheck(Err(e))) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_error = Some(format!(
                        "上传前检查仓库里已有文件失败，没有上传任何文件：{}",
                        e
                    ));
                }
                Ok(EditMsg::UploadCancelled {
                    done,
                    total,
                    folder_name,
                }) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_pending_upload = None;
                    self.edit_error = None;
                    self.edit_notice = None;
                    self.invalidate_current_edit_compare_cache();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    self.edit_cancelled_note = Some(match folder_name {
                        Some(name) => format!(
                            "已取消上传文件夹「{}」：停止前已上传 {}／{} 个文件，已经上传的文件会保留在仓库里。",
                            name, done, total
                        ),
                        None => format!(
                            "已取消上传：停止前已上传 {}／{} 个文件，已经上传的文件会保留在仓库里。",
                            done, total
                        ),
                    });
                }
                Ok(EditMsg::DeleteCancelled {
                    done,
                    total,
                    folder,
                    single_file,
                }) => {
                    self.edit_working = false;
                    self.clear_edit_cancel();
                    self.edit_status.clear();
                    self.edit_delete_pending = None;
                    self.edit_error = None;
                    self.edit_notice = None;
                    self.invalidate_current_edit_compare_cache();
                    let paths = std::mem::take(&mut self.edit_mtime_invalidate_paths);
                    let folders = std::mem::take(&mut self.edit_mtime_invalidate_folders);
                    self.invalidate_edit_mtime_paths(&paths, &folders);
                    self.edit_cancelled_note = Some(match (single_file, folder) {
                        (Some(path), _) => format!("已取消删除「{}」，没有删除任何文件。", path),
                        (None, Some(folder)) => format!(
                            "已取消删除文件夹「{}」：共 {} 个文件，停止前已删除 {} 个。",
                            folder, total, done
                        ),
                        (None, None) => format!(
                            "已取消删除：共 {} 个文件，停止前已删除 {} 个。",
                            total, done
                        ),
                    });
                }
                Err(TryRecvError::Empty) => {
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    if self.edit_working {
                        self.edit_working = false;
                        self.clear_edit_cancel();
                        self.edit_status.clear();
                        self.edit_error = Some("操作线程意外结束，请重试。".into());
                    }
                    self.edit_tree_loading = false;
                    break;
                }
            }
        }

        // 接收「本地文件夹 ↔ 当前仓库」同名文件对比的进度和结果
        loop {
            match self.edit_compare_rx.try_recv() {
                Ok(CompareMsg::Progress {
                    repo_full,
                    done,
                    total,
                }) => {
                    let cur_full = self.edit_repo_full_name().unwrap_or_default();
                    if self.edit_compare_loading && repo_full.eq_ignore_ascii_case(&cur_full) {
                        self.edit_compare_status = if total == 0 {
                            "正在对比本地文件夹和仓库里的同名文件…".to_string()
                        } else {
                            format!(
                                "正在对比本地文件夹和仓库里的同名文件（{}／{}）…",
                                done, total
                            )
                        };
                        ctx.request_repaint();
                    }
                }
                Ok(CompareMsg::Done { repo_full, result }) => {
                    let cur_full = self.edit_repo_full_name().unwrap_or_default();
                    if repo_full.eq_ignore_ascii_case(&cur_full) {
                        self.edit_compare_loading = false;
                        self.edit_compare_status.clear();
                        match result {
                            Ok(r) => {
                                // 每个仓库保留最后一次完成的对比记录，切换仓库后只要本地文件夹没变就能直接沿用
                                let key = edit_compare_key(&r.repo_full, &self.edit_branch);
                                self.edit_compare_cache.insert(key, r.clone());
                                self.apply_edit_compare_result(r);
                            }
                            Err(e) => {
                                self.edit_compare = None;
                                self.edit_new_selected.clear();
                                self.edit_missing_selected.clear();
                                self.edit_delete_missing_confirm = false;
                                self.edit_compare_stale_note = None;
                                self.edit_compare_error =
                                    Some(format!("本地文件夹对比失败：{}", e));
                            }
                        }
                        ctx.request_repaint();
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.edit_compare_loading {
                        self.edit_compare_loading = false;
                        self.edit_compare_status.clear();
                    }
                    break;
                }
            }
        }

        // 接收后台扫描结果
        if self.scanning {
            match self.rx.try_recv() {
                Ok(Ok(rep)) => {
                    self.scanning = false;
                    // 记住这次扫描成功的文件夹，下次启动软件自动再扫描一次
                    store::save_last_folder(&rep.root);
                    self.report = Some(rep);
                    self.error = None;
                    // 重新扫描后，旧的 AI 注意事项提示词已过时，关闭窗口等下次重新生成
                    self.notice_ai_open = false;
                    self.notice_ai_copied = false;
                    // 扫描过的本地文件夹：如果已经知道它对应哪个 GitHub 仓库，
                    // 就在根目录补一份仓库专属识别文件（上传记录 + 当前账号仓库列表）
                    if let Some(rep) = &self.report {
                        if let Some(saved) = store::load_repo(&rep.root) {
                            let _ = store::write_repo_marker_if_needed(
                                &rep.root,
                                &saved.full_name,
                                &saved.html_url,
                                &saved.default_branch,
                            );
                        }
                        if let Some((full, url, branch)) =
                            find_account_repo_for_report(rep, &self.repos_list)
                        {
                            let _ =
                                store::write_repo_marker_if_needed(&rep.root, &full, &url, &branch);
                        }
                        store::record_folder_history_with_limit(
                            &rep.root,
                            self.settings.folder_history_max,
                        );
                    }
                    // 如果用户正在编辑仓库页，重新扫描了第一步的文件夹，也立即自动切换到新扫描目录对应的仓库
                    if self.page == Page::RepoEdit {
                        self.edit_auto_select_pending = true;
                        if self.repos_loaded {
                            self.auto_select_edit_repo_for_scan(&ctx);
                            self.edit_auto_select_pending = false;
                        } else if self.github_user.is_some()
                            && !self.token_input.trim().is_empty()
                            && !self.repos_loading
                        {
                            self.start_fetch_repos(&ctx);
                        }
                    }
                    // 在编辑仓库页切换仓库时，如果自动切换到了第 1 步历史记录里的本地文件夹，
                    // 等这个文件夹扫描完成后：有有效旧记录就沿用，本地有变更就提醒重新扫描，
                    // 第一次对比这个仓库时才自动发起扫描对比。
                    if self.page == Page::RepoEdit {
                        if let Some(full) = self.edit_compare_after_scan_for.take() {
                            let cur_full = self.edit_repo_full_name().unwrap_or_default();
                            if full.eq_ignore_ascii_case(&cur_full)
                                && self.local_root_for_repo(&cur_full).is_some()
                            {
                                self.edit_compare_error = None;
                                self.ensure_edit_compare(&ctx);
                            }
                        }
                    } else {
                        self.edit_compare_after_scan_for = None;
                    }
                    // 重新扫描后停留在当前标签页；不自动跳转，让用户自己点标签
                    // 同一个本地文件夹重新扫描后，第 5 步的版本号、更新说明和安装包列表也要跟着刷新
                    self.prepare_release_fields(true);
                    self.auto_title_fetch_wanted = true;
                    if let Some(full) = self.release_after_scan_for.take() {
                        let marker_matches = self
                            .report
                            .as_ref()
                            .and_then(|r| store::load_repo_marker(&r.root))
                            .map(|m| store::repo_marker_matches(&m, &full))
                            .unwrap_or(false);
                        if marker_matches {
                            if let Some((_, n)) = full.split_once('/') {
                                self.release_repo_name = n.to_string();
                            }
                            self.release_saved_full = Some(full);
                            self.auto_title_fetch_wanted = true;
                        }
                    }
                }
                Ok(Err(e)) => {
                    self.scanning = false;
                    self.report = None;
                    if self.edit_compare_after_scan_for.take().is_some() {
                        self.edit_compare_error =
                            Some(format!("自动切换本地文件夹后扫描失败：{}", e));
                    }
                    self.error = Some(e);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(TryRecvError::Disconnected) => {
                    self.scanning = false;
                    if self.edit_compare_after_scan_for.take().is_some() {
                        self.edit_compare_error =
                            Some("自动切换本地文件夹后扫描失败：扫描线程意外结束，请重试。".into());
                    }
                    self.error = Some("扫描线程意外结束，请重试。".into());
                }
            }
        }

        // 底部状态栏
        let mut nav: Option<Page> = None;
        egui::Panel::bottom("footer")
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .inner_margin(egui::Margin::symmetric(24, 10))
                    .shadow(egui::epaint::Shadow {
                        offset: [0, -2],
                        blur: 12,
                        spread: 0,
                        color: CARD_SHADOW,
                    }),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let text = match self.page {
                        Page::Checklist => match &self.report {
                            Some(r) => format!(
                                "已扫描 {} 个文件 · 下一步：登录 GitHub（第 3 步）",
                                r.total_files()
                            ),
                            None => "下一步：先选择并扫描要发布的软件文件夹".to_string(),
                        },
                        Page::Login => match &self.github_user {
                            Some(u) => {
                                if self.login_from_header {
                                    format!("已登录 GitHub：{}", u)
                                } else if self.report.is_some() {
                                    format!(
                                        "已登录 GitHub：{}   ·   下一步：创建仓库并上传（第 4 步）",
                                        u
                                    )
                                } else {
                                    format!("已登录 GitHub：{}   ·   请先返回确认清单扫描文件夹", u)
                                }
                            }
                            None => {
                                if self.login_from_header {
                                    "登录 GitHub（令牌用 Windows 加密保存在本机）".to_string()
                                } else {
                                    "第 3 步：登录 GitHub（令牌用 Windows 加密保存在本机）".to_string()
                                }
                            }
                        },
                        Page::Publish => {
                            if self.publish_busy {
                                format!("正在发布：{}", self.publish_status)
                            } else if self.publish_url.is_some() {
                                "源码上传成功   ·   下一步：发布Release（第 5 步）".to_string()
                            } else if self.publish_error.is_some() {
                                "发布没成功，请按页面上的提示修改后重试".to_string()
                            } else {
                                "第 4 步：填写仓库信息，一键创建仓库并上传".to_string()
                            }
                        }
                        Page::Release => {
                            if self.release_busy {
                                format!("正在发布Release：{}", self.release_status)
                            } else if self.release_url.is_some() {
                                "Release 发布成功 · 别人可以在 Release 页面下载安装包".to_string()
                            } else if self.release_error.is_some() {
                                "发布没成功，请按页面提示修改后重试".to_string()
                            } else {
                                "第 5 步：给已有仓库发布Release".to_string()
                            }
                        }
                        Page::RepoEdit => {
                            if self.edit_working {
                                format!("正在处理：{}", self.edit_status)
                            } else if let Some(f) = &self.edit_file {
                                format!("正在编辑仓库文件：{}", f.path)
                            } else if let Some(full) = self.edit_repo_full_name() {
                                if self.edit_path.trim().is_empty() {
                                    format!("当前仓库：{}", full)
                                } else {
                                    format!("当前仓库：{}   ·   文件夹：{}", full, self.edit_path)
                                }
                            } else {
                                "选择一个账号里的仓库，就可以查看和编辑里面的文件".to_string()
                            }
                        }
                    };
                    ui.label(RichText::new(text).size(12.5).color(TEXT_SUB));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match self.page {
                            Page::Checklist => {
                                if self.report.is_some()
                                    && !self.scanning
                                    && ui
                                        .add(primary_button("下一步：登录 GitHub →", 176.0))
                                        .clicked()
                                {
                                    nav = Some(Page::Login);
                                }
                                // 已经上传过源码的用户不用再走一遍第 4 步，直接去第 5 步发 Release
                                if ui
                                    .add(ghost_button("直接去第 5 步：发布Release →", 216.0))
                                    .clicked()
                                {
                                    nav = Some(Page::Release);
                                }
                                if ui.add(ghost_button("编辑仓库文件…", 126.0)).clicked() {
                                    nav = Some(Page::RepoEdit);
                                }
                                if self.update_info.is_some() {
                                    if update_button(ui, &ctx).clicked() {
                                        self.update_dialog_open = true;
                                        self.update_error = None;
                                        self.update_cancelled_note = false;
                                    }
                                } else if ui.add(ghost_button("软件介绍", 96.0)).clicked() {
                                    self.show_about = true;
                                    self.update_manual_note = None;
                                }
                            }
                            Page::Login => {
                                if self.github_user.is_some()
                                    && self.report.is_some()
                                    && !self.login_busy
                                    && !self.login_from_header
                                    && ui
                                        .add(primary_button("下一步：创建仓库并上传 →", 196.0))
                                        .clicked()
                                {
                                    nav = Some(Page::Publish);
                                }
                                if ui.add(ghost_button("← 返回确认清单", 140.0)).clicked() {
                                    nav = Some(Page::Checklist);
                                }
                            }
                            Page::Publish => {
                                if !self.publish_busy {
                                    if ui.add(ghost_button("← 返回确认清单", 140.0)).clicked()
                                    {
                                        nav = Some(Page::Checklist);
                                    }
                                    if ui.add(ghost_button("← 返回登录", 124.0)).clicked() {
                                        nav = Some(Page::Login);
                                    }
                                    if self.publish_url.is_some()
                                        && ui
                                            .add(primary_button(
                                                "下一步：发布Release（第 5 步）→",
                                                246.0,
                                            ))
                                            .clicked()
                                    {
                                        nav = Some(Page::Release);
                                    }
                                }
                            }
                            Page::Release => {
                                if !self.release_busy {
                                    if ui.add(ghost_button("← 返回确认清单", 140.0)).clicked()
                                    {
                                        nav = Some(Page::Checklist);
                                    }
                                    if self.github_user.is_none()
                                        && ui.add(ghost_button("← 返回登录", 124.0)).clicked()
                                    {
                                        nav = Some(Page::Login);
                                    }
                                    if ui.add(ghost_button("编辑仓库文件…", 126.0)).clicked()
                                    {
                                        nav = Some(Page::RepoEdit);
                                    }
                                }
                            }
                            Page::RepoEdit => {
                                if !self.edit_working {
                                    if ui.add(ghost_button("← 返回确认清单", 140.0)).clicked()
                                    {
                                        nav = Some(Page::Checklist);
                                    }
                                    if self.github_user.is_none()
                                        && ui.add(ghost_button("← 返回登录", 124.0)).clicked()
                                    {
                                        nav = Some(Page::Login);
                                    }
                                    if ui
                                        .add(primary_button("去第 5 步：发布Release →", 196.0))
                                        .clicked()
                                    {
                                        nav = Some(Page::Release);
                                    }
                                }
                            }
                        }
                        if ui.add(ghost_button("设置", 72.0)).clicked() {
                            self.show_settings = true;
                            self.settings_branch_input = self.settings.default_branch.clone();
                            self.settings_notice = None;
                            self.settings_pending_clear = None;
                        }
                    });
                });
            });
        let from_repo_edit = self.page == Page::RepoEdit;
        if let Some(p) = nav {
            if p == Page::Login {
                // 从底部按钮切换到登录页时按正常流程处理（不是顶部账号下拉栏入口）
                self.login_from_header = false;
            }
            self.release_confirm_open = false;
            if p == Page::Publish {
                if self.repo_name.trim().is_empty() {
                    if let Some(r) = &self.report {
                        self.repo_name = r.project.suggested_repo_name.clone();
                    }
                }
                self.publish_error = None;
                self.publish_url = None;
                self.publish_full_name = None;
                self.publish_status.clear();
                self.publish_preflight = None;
                self.repo_check_requested_key.clear();
                self.repo_check_pending_key.clear();
                self.repo_check_pending_at = None;
                self.repo_check_busy = false;
                self.repo_check_done_key.clear();
                self.repo_check_exists = None;
                self.repo_check_error = None;
                self.force_upload_existing = false;
                self.publish_was_force = false;
            }
            if p == Page::Login {
                self.login_error = None;
            }
            if p == Page::Release {
                self.release_error = None;
                self.release_status.clear();
                self.release_url = None;
                self.release_full_name = None;
                self.latest_note = None;
                self.latest_error = None;
                self.prepare_release_fields(false);
                // 从编辑仓库文件页跳过来时，默认发布当前正在编辑的那个仓库
                if from_repo_edit && !self.edit_repo_name.trim().is_empty() {
                    self.release_repo_name = self.edit_repo_name.trim().to_string();
                }
                self.auto_title_fetch_wanted = true;
                // 进入第 5 步时读取当前仓库已有的 Release，显示到「已有 Release」管理区
                self.release_list.clear();
                self.release_list_error = None;
                self.release_manage_error = None;
                self.release_manage_notice = None;
                self.release_edit_open = false;
                self.release_delete_target = None;
                if !self.release_repo_name.trim().is_empty() {
                    self.start_fetch_releases(&ctx);
                }
                // 进入第 5 步时自动读取一次账号里已有的仓库，列表出来就能直接选
                if self.github_user.is_some()
                    && !self.token_input.trim().is_empty()
                    && !self.repos_loaded
                    && !self.repos_loading
                {
                    self.start_fetch_repos(&ctx);
                }
            }
            if p == Page::RepoEdit {
                self.edit_error = None;
                self.edit_delete_pending = None;
                // 进入编辑仓库页时，自动选中第一步最后一次扫描的目录对应的仓库：
                // 1）仓库列表已经加载过（例如去过第 5 步）时，直接用当前扫描的本地文件夹匹配并选中；
                // 2）仓库列表还没加载时，先保留上传记录兜底并后台读取列表，列表回来后自动选中扫描目录对应的仓库。
                self.edit_auto_select_pending = true;
                let mut auto_load_edit = false;
                if self.repos_loaded {
                    if self.auto_select_edit_repo_for_scan(&ctx) {
                        self.edit_auto_select_pending = false;
                    } else {
                        self.edit_auto_select_pending = false;
                        if self.edit_repo_name.trim().is_empty() {
                            let saved = self
                                .report
                                .as_ref()
                                .and_then(|rep| store::load_repo(&rep.root));
                            if let Some(saved) = saved {
                                if let Some((_, name)) = saved.full_name.split_once('/') {
                                    if !name.trim().is_empty() {
                                        self.edit_repo_name = name.trim().to_string();
                                        self.edit_branch = if saved.default_branch.trim().is_empty()
                                        {
                                            "main".to_string()
                                        } else {
                                            saved.default_branch.clone()
                                        };
                                        self.edit_path.clear();
                                        self.edit_entries.clear();
                                        self.edit_dir_loaded = false;
                                        self.edit_file = None;
                                        self.edit_notice = None;
                                        self.edit_retry = None;
                                        self.edit_pending_upload = None;
                                        self.edit_cancelled_note = None;
                                        self.clear_edit_compare();
                                        auto_load_edit = true;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    if self.edit_repo_name.trim().is_empty() {
                        let saved = self
                            .report
                            .as_ref()
                            .and_then(|rep| store::load_repo(&rep.root));
                        if let Some(saved) = saved {
                            if let Some((_, name)) = saved.full_name.split_once('/') {
                                if !name.trim().is_empty() {
                                    self.edit_repo_name = name.trim().to_string();
                                    self.edit_branch = if saved.default_branch.trim().is_empty() {
                                        "main".to_string()
                                    } else {
                                        saved.default_branch.clone()
                                    };
                                    self.edit_path.clear();
                                    self.edit_entries.clear();
                                    self.edit_dir_loaded = false;
                                    self.edit_file = None;
                                    self.edit_notice = None;
                                    self.edit_retry = None;
                                    self.edit_pending_upload = None;
                                    self.edit_cancelled_note = None;
                                    self.clear_edit_compare();
                                    auto_load_edit = true;
                                }
                            }
                        }
                    }
                    // 进入编辑页时自动读取一次账号仓库；不会要求先扫描本地文件夹
                    if self.github_user.is_some()
                        && !self.token_input.trim().is_empty()
                        && !self.repos_loading
                    {
                        self.start_fetch_repos(&ctx);
                    }
                }
                self.page = Page::RepoEdit;
                if auto_load_edit {
                    self.start_load_edit_dir(&ctx);
                    ctx.request_repaint();
                }
            } else {
                self.page = p;
            }
        }

        let mut actions: Vec<Action> = Vec::new();
        let mut header_action: Option<HeaderAction> = None;
        let mut generate_templates = false;

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG)
                    .inner_margin(egui::Margin::symmetric(24, 10)),
            )
            .show(ui, |ui| {
                header_action = draw_header(
                    ui,
                    self.page,
                    self.github_user.as_deref(),
                    self.report.is_some() && !self.scanning,
                    self.token_expires_at,
                    self.login_busy,
                    self.login_from_header,
                );
                ui.add_space(8.0);
                if self.page == Page::Login {
                    egui::ScrollArea::vertical()
                        .id_salt("login_page_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.draw_login_page(ui, &ctx);
                        });
                    return;
                }
                if self.page == Page::Publish {
                    egui::ScrollArea::vertical()
                        .id_salt("publish_page_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.draw_publish_page(ui, &ctx);
                        });
                    return;
                }
                if self.page == Page::Release {
                    egui::ScrollArea::vertical()
                        .id_salt("release_page_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.draw_release_page(ui, &ctx);
                        });
                    return;
                }
                if self.page == Page::RepoEdit {
                    egui::ScrollArea::vertical()
                        .id_salt("repo_edit_page_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.draw_repo_edit_page(ui, &ctx);
                        });
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("checklist_page_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                // 整页滚动条会浮在内容右侧；这里给整页内容留出右侧空隙，
                // 避免下面文件列表自己的滚动条和整页滚动条叠在一起。
                let checklist_w = (ui.available_width() - 18.0).max(300.0);
                ui.set_width(checklist_w);
                self.draw_pick_card(ui, &ctx);
                ui.add_space(6.0);

                if self.scanning {
                    card().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("正在扫描「{}」……", self.scanning_name))
                                    .size(14.5)
                                    .color(TEXT_MAIN),
                            );
                            ui.label(
                                RichText::new("（文件夹很大时要等几秒）")
                                    .size(12.5)
                                    .color(TEXT_SUB),
                            );
                        });
                    });
                    return;
                }

                if let Some(err) = self.error.clone() {
                    notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new("扫描失败").size(14.5).strong().color(RED));
                        ui.label(RichText::new(err).size(13.5).color(TEXT_MAIN));
                    });
                    return;
                }

                let Some(rep) = &self.report else {
                    draw_intro_card(ui);
                    return;
                };

                draw_summary(ui, rep);
                ui.add_space(6.0);
                draw_project_card(ui, rep, &mut generate_templates);
                if let Some((note, _)) = &self.template_notice {
                    ui.add_space(6.0);
                    notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(note).size(12.5).color(GREEN_STRONG));
                    });
                }
                ui.add_space(8.0);
                draw_tabs(
                    ui,
                    &mut self.tab,
                    rep,
                    self.store.has_any(&rep.root),
                    &mut actions,
                );
                if !self.import_panel_open {
                    if let Some(note) = &self.import_notice {
                        ui.add_space(8.0);
                        draw_import_notice(ui, note, &mut actions);
                    }
                }
                ui.add_space(6.0);
                draw_lists(ui, self.tab, rep, &mut actions);
                    });
            });

        // 处理顶部账号菜单的点击
        if generate_templates {
            self.generate_missing_templates(&ctx);
            ctx.request_repaint();
        }
        if let Some(act) = header_action {
            self.handle_header_action(act);
            ctx.request_repaint();
        }

        // 「软件介绍」窗口：主界面底部工具条的按钮打开
        if self.show_about {
            if self.about_icon.is_none() {
                if let Ok(img) = image::load_from_memory(include_bytes!("../assets/icon_256.png")) {
                    let rgba = img.to_rgba8();
                    let (w, h) = (rgba.width() as usize, rgba.height() as usize);
                    let color_image =
                        egui::ColorImage::from_rgba_unmultiplied([w, h], rgba.as_raw());
                    self.about_icon = Some(ctx.load_texture(
                        "about_icon",
                        color_image,
                        egui::TextureOptions::LINEAR,
                    ));
                }
            }
            let mut open = true;
            let mut close_clicked = false;
            let mut check_update_clicked = false;
            egui::Window::new("软件介绍")
                .open(&mut open)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .default_width(580.0)
                .frame(
                    egui::Frame::new()
                        .fill(Color32::WHITE)
                        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                        .corner_radius(egui::CornerRadius::same(14))
                        .inner_margin(egui::Margin::symmetric(22, 16)),
                )
                .show(&ctx, |ui| {
                    let about_scroll_h = (ui.ctx().content_rect().height() - 220.0).clamp(260.0, 640.0);
                    egui::ScrollArea::vertical()
                        .id_salt("about_scroll")
                        .max_height(about_scroll_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                    ui.set_width(540.0);
                    ui.horizontal(|ui| {
                        if let Some(tex) = &self.about_icon {
                            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                                tex.id(),
                                egui::vec2(78.0, 78.0),
                            )));
                            ui.add_space(10.0);
                        }
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("GitHub 一键发布")
                                    .size(22.0)
                                    .strong()
                                    .color(TEXT_MAIN),
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(format!("版本 {} · RepoPilot", env!("CARGO_PKG_VERSION")))
                                    .size(12.5)
                                    .strong()
                                    .color(ACCENT),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("给不懂 Git 的人用的中文 GitHub 发布向导")
                                    .size(13.5)
                                    .color(TEXT_MAIN),
                            );
                            ui.label(
                                RichText::new("扫描 → 确认清单 → 登录 → 上传源码 → 发布Release")
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                        });
                    });
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("主要功能")
                            .size(15.0)
                            .strong()
                            .color(TEXT_MAIN),
                    );
                    ui.add_space(8.0);
                    for (feature, desc) in [
                        (
                            "上传前把关",
                            "自动分类「将上传 / 可上传 / 已跳过 / 需注意」，排除密钥、缓存和编译产物",
                        ),
                        (
                            "中文 5 步向导",
                            "确认上传清单 → 登录 GitHub → 创建仓库并上传源码 → 发布Release",
                        ),
                        (
                            "清单与模板",
                            "支持导入 AI 上传清单，一键补齐缺失的 README / LICENSE / .gitignore",
                        ),
                        (
                            "在线编辑仓库",
                            "查看、修改、上传、删除文件，也可以新建文件夹",
                        ),
                        (
                            "本地与仓库对比",
                            "一键替换本地更新的文件、添加本地新文件、清理仓库里多余的旧文件",
                        ),
                        (
                            "自动检查更新",
                            "启动时检查 GitHub Releases（可在设置里关闭）；发现新版本可在线下载并一键安装重启",
                        ),
                        (
                            "设置页",
                            "可关闭启动自动检查更新或自动扫描上次文件夹，调整上传并发数、新仓库默认可见性和默认分支名，管理发布前确认、历史记录与本地数据",
                        ),
                        (
                            "历史文件夹",
                            "第 1 步输入框右侧的下拉按钮可快速切回用过的文件夹，只记录带仓库识别文件的文件夹",
                        ),
                        (
                            "单实例与窗口记忆",
                            "重复打开会唤醒已有窗口；关闭时记住窗口大小，下次恢复",
                        ),
                        (
                            "安全与可控",
                            "令牌用 Windows 加密保存；上传、替换、删除前会确认，支持进度与取消",
                        ),
                    ] {
                        ui.label(
                            RichText::new(format!("· {}：{}", feature, desc))
                                .size(12.6)
                                .color(TEXT_MAIN),
                        );
                        ui.add_space(2.0);
                    }
                    ui.add_space(6.0);
                    notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("扫描只读取文件列表和文本内容，不会改动或删除你的源码；认出对应仓库后会在文件夹根目录保存一个不会上传的识别文件。上传、替换和删除前都会先提示，确认后才会执行。")
                                .size(12.0)
                                .color(TEXT_SUB),
                        );
                    });
                    ui.add_space(10.0);
                    let about_status: Option<(String, Color32)> = if self.update_checking {
                        Some((
                            "正在检查 GitHub Releases 上的最新版本…".to_string(),
                            TEXT_SUB,
                        ))
                    } else if let Some((text, is_error)) = &self.update_manual_note {
                        Some((text.clone(), if *is_error { RED } else { GREEN_STRONG }))
                    } else if let Some(info) = &self.update_info {
                        Some((
                            format!(
                                "发现新版本 {}，关闭本窗口后点主界面底部的「发现更新」即可更新。",
                                info.new_version
                            ),
                            ACCENT,
                        ))
                    } else {
                        None
                    };
                    if let Some((text, color)) = about_status {
                        ui.label(RichText::new(text).size(12.2).color(color));
                        ui.add_space(4.0);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(primary_button("关闭", 96.0)).clicked() {
                            close_clicked = true;
                        }
                        let check_label = if self.update_checking {
                            "正在检查…"
                        } else {
                            "检查更新"
                        };
                        if ui
                            .add_enabled(
                                !self.update_checking,
                                ghost_button(check_label, 116.0),
                            )
                            .on_hover_text("立即重新检查 GitHub Releases 上的最新版本，不会下载或安装")
                            .clicked()
                        {
                            check_update_clicked = true;
                        }
                    });
                        });
                });
            if check_update_clicked {
                self.start_manual_update_check(&ctx);
            }
            if !open || close_clicked {
                self.show_about = false;
            }
        }

        // 「设置」窗口：主界面底部工具条的「设置」按钮打开
        self.draw_settings_window(&ctx);
        // 发布 Release 前的二次确认弹窗（可在设置里关闭）
        self.draw_release_confirm_dialog(&ctx);
        // 已有 Release 的编辑 / 删除弹窗
        self.draw_release_edit_dialog(&ctx);
        self.draw_release_delete_dialog(&ctx);
        // 仓库设置弹窗（重命名、简介、公开/私有、删除仓库）
        self.draw_repo_settings_dialog(&ctx);
        // 编辑冲突保护弹窗
        self.draw_edit_conflict_dialog(&ctx);
        // 文件文本差异弹窗
        self.draw_edit_diff_dialog(&ctx);

        // 自动更新弹窗：显示本地旧版本号、Releases 新版本号、更新说明和下载进度
        if self.update_dialog_open {
            if let Some(info) = self.update_info.clone() {
                if self.about_icon.is_none() {
                    if let Ok(img) =
                        image::load_from_memory(include_bytes!("../assets/icon_256.png"))
                    {
                        let rgba = img.to_rgba8();
                        let (w, h) = (rgba.width() as usize, rgba.height() as usize);
                        let color_image =
                            egui::ColorImage::from_rgba_unmultiplied([w, h], rgba.as_raw());
                        self.about_icon = Some(ctx.load_texture(
                            "about_icon",
                            color_image,
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                }
                let mut open = true;
                let mut close_clicked = false;
                let mut confirm_clicked = false;
                let mut cancel_download_clicked = false;
                let mut open_release_clicked = false;
                let mut open_folder_clicked = false;
                let mut install_clicked = false;
                let downloading = self.update_downloading;
                let downloaded_path = self.update_downloaded_path.clone();
                let has_downloaded = downloaded_path.is_some();
                let verify_note = self.update_verify_note.clone();
                let downloaded_bytes = self.update_downloaded_bytes;
                let total_bytes = self.update_total_bytes;
                let speed_bps = self.update_speed_bps;
                let error = self.update_error.clone();
                let cancelled_note = self.update_cancelled_note;
                let has_asset = info.asset.is_some();
                let progress = if total_bytes > 0 {
                    (downloaded_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                egui::Window::new("软件更新")
                    .open(&mut open)
                    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                    .collapsible(false)
                    .resizable(false)
                    .default_width(620.0)
                    .frame(
                        egui::Frame::new()
                            .fill(Color32::WHITE)
                            .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                            .corner_radius(egui::CornerRadius::same(14))
                            .inner_margin(egui::Margin::symmetric(22, 16)),
                    )
                    .show(&ctx, |ui| {
                        let update_scroll_h = (ui.ctx().content_rect().height() - 220.0).clamp(260.0, 680.0);
                        egui::ScrollArea::vertical()
                            .id_salt("update_dialog_scroll")
                            .max_height(update_scroll_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                        ui.set_width(580.0);
                        // 顶部：图标 + 标题
                        ui.horizontal(|ui| {
                            if let Some(tex) = &self.about_icon {
                                ui.add(egui::Image::new(egui::load::SizedTexture::new(
                                    tex.id(),
                                    egui::vec2(72.0, 72.0),
                                )));
                                ui.add_space(10.0);
                            }
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("发现新版本")
                                        .size(22.0)
                                        .strong()
                                        .color(TEXT_MAIN),
                                );
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(format!(
                                        "GitHub 一键发布（RepoPilot）有新版本可以更新（{}）",
                                        info.tag_name
                                    ))
                                    .size(12.8)
                                    .color(TEXT_SUB),
                                );
                                if !info.title.trim().is_empty()
                                    && info.title.trim() != info.tag_name.trim()
                                {
                                    ui.label(
                                        RichText::new(format!("发布标题：{}", info.title.trim()))
                                            .size(12.3)
                                            .color(TEXT_SUB),
                                    );
                                }
                            });
                        });
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(10.0);

                        // 版本对比卡片
                        notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("本地旧版本")
                                            .size(11.5)
                                            .color(TEXT_SUB),
                                    );
                                    ui.label(
                                        RichText::new(format!("v{}", info.current_version))
                                            .size(19.0)
                                            .strong()
                                            .color(TEXT_MAIN),
                                    );
                                });
                                ui.add_space(18.0);
                                ui.label(
                                    RichText::new("→")
                                        .size(20.0)
                                        .strong()
                                        .color(ACCENT),
                                );
                                ui.add_space(18.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("Releases 新版本")
                                            .size(11.5)
                                            .color(TEXT_SUB),
                                    );
                                    ui.label(
                                        RichText::new(format!("v{}", info.new_version))
                                            .size(19.0)
                                            .strong()
                                            .color(ACCENT),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let (badge, _) = ui.allocate_exact_size(
                                            egui::vec2(68.0, 24.0),
                                            egui::Sense::hover(),
                                        );
                                        let p = ui.painter();
                                        p.rect_filled(
                                            badge,
                                            egui::CornerRadius::same(12),
                                            GREEN_SOFT,
                                        );
                                        p.text(
                                            badge.center(),
                                            egui::Align2::CENTER_CENTER,
                                            "可更新",
                                            FontId::new(
                                                12.0,
                                                egui::FontFamily::Proportional,
                                            ),
                                            GREEN_STRONG,
                                        );
                                    },
                                );
                            });
                        });
                        ui.add_space(8.0);

                        // 安装包和发布时间
                        ui.horizontal_wrapped(|ui| {
                            if let Some(asset) = &info.asset {
                                ui.label(
                                    RichText::new(format!(
                                        "安装包：{} · {}",
                                        asset.name,
                                        format_bytes_short(asset.size)
                                    ))
                                    .size(12.2)
                                    .color(TEXT_SUB),
                                );
                                ui.add_space(12.0);
                            }
                            if !info.published_at.trim().is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "发布时间：{}",
                                        format_iso_date_short(&info.published_at)
                                    ))
                                    .size(12.2)
                                    .color(TEXT_SUB),
                                );
                            }
                        });
                        ui.add_space(8.0);

                        // 更新说明（固定最大高度，内容多时在框内滚动）
                        ui.label(
                            RichText::new("更新内容")
                                .size(14.5)
                                .strong()
                                .color(TEXT_MAIN),
                        );
                        ui.add_space(3.0);
                        notice_frame(SOFT_BG, CARD_BORDER).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("update_release_notes")
                                .max_height(150.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    let notes = if info.notes.trim().is_empty() {
                                        "这个版本没有填写更新说明。".to_string()
                                    } else {
                                        info.notes.trim().to_string()
                                    };
                                    ui.label(
                                        RichText::new(notes).size(12.5).color(TEXT_MAIN),
                                    );
                                });
                        });
                        ui.add_space(8.0);

                        // 下载进度 / 结果提示
                        if downloading {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("正在从 GitHub 下载新版本…")
                                        .size(13.2)
                                        .strong()
                                        .color(ACCENT),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format!("{:.0}%", progress * 100.0))
                                                .size(13.2)
                                                .strong()
                                                .color(ACCENT),
                                        );
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            update_progress_bar(ui, progress, ui.available_width());
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if total_bytes > 0 {
                                    ui.label(
                                        RichText::new(format!(
                                            "已下载 {} / {}",
                                            format_bytes_short(downloaded_bytes),
                                            format_bytes_short(total_bytes)
                                        ))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(format!(
                                            "已下载 {}",
                                            format_bytes_short(downloaded_bytes)
                                        ))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                    );
                                }
                                if speed_bps > 1024.0 {
                                    ui.add_space(10.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "速度 {}/s",
                                            format_bytes_short(speed_bps as u64)
                                        ))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                    );
                                }
                                if total_bytes > downloaded_bytes && speed_bps > 1024.0 {
                                    let secs = ((total_bytes - downloaded_bytes) as f64
                                        / speed_bps)
                                        .ceil() as u64;
                                    ui.add_space(10.0);
                                    ui.label(
                                        RichText::new(format!("预计剩余 {}", format_eta(secs)))
                                            .size(12.0)
                                            .color(TEXT_SUB),
                                    );
                                }
                            });
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new("下载期间请保持网络连接；可以点「取消下载」中止，不会改动当前软件。")
                                    .size(11.8)
                                    .color(TEXT_SUB),
                            );
                        } else if let Some(path) = &downloaded_path {
                            notice_frame(GREEN_SOFT, GREEN_BORDER).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("下载完成，新版本安装包已经准备好")
                                        .size(13.3)
                                        .strong()
                                        .color(GREEN_STRONG),
                                );
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(format!("保存位置：{}", path.display()))
                                        .size(12.0)
                                        .color(TEXT_SUB),
                                );
                                if let Some(note) = &verify_note {
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(note)
                                            .size(12.0)
                                            .strong()
                                            .color(GREEN_STRONG),
                                    );
                                }
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new("点击「立即安装并重启」，软件会先把当前旧版本备份为 RepoPilot.exe.bak，再替换成新版本并重新打开；如果替换或启动失败会自动恢复旧版本。")
                                        .size(12.2)
                                        .color(TEXT_MAIN),
                                );
                            });
                        } else if let Some(err) = &error {
                            notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(err)
                                        .size(12.5)
                                        .color(RED),
                                );
                            });
                        } else if cancelled_note {
                            notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("已取消下载，还没有改动当前软件。需要时可以重新点「确认更新」。")
                                        .size(12.5)
                                        .color(AMBER),
                                );
                            });
                        } else if !has_asset {
                            notice_frame(AMBER_SOFT, AMBER_BORDER).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("这个 Release 没有附带可下载的 Windows 安装包。可以点「在浏览器打开发布页面」手动下载。")
                                        .size(12.5)
                                        .color(AMBER),
                                );
                            });
                        }

                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "下载来源：GitHub Releases（{}） · 下载后校验发布来源、文件大小和 SHA-256；安装前保留旧版本备份（RepoPilot.exe.bak），替换或启动失败会自动回退旧版本",
                                github::APP_UPDATE_REPO
                            ))
                            .size(11.5)
                            .color(TEXT_SUB),
                        );
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(8.0);

                        // 底部固定操作按钮
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if has_downloaded {
                                    if ui.add(primary_button("立即安装并重启", 150.0)).clicked() {
                                        install_clicked = true;
                                    }
                                    if ui.add(ghost_button("打开所在文件夹", 140.0)).clicked() {
                                        open_folder_clicked = true;
                                    }
                                    if ui.add(ghost_button("关闭", 76.0)).clicked() {
                                        close_clicked = true;
                                    }
                                } else if downloading {
                                    if ui.add(ghost_button("取消下载", 104.0)).clicked() {
                                        cancel_download_clicked = true;
                                    }
                                    ui.add_enabled(false, primary_button("正在下载…", 124.0));
                                } else {
                                    if ui
                                        .add_enabled(has_asset, primary_button("确认更新", 112.0))
                                        .clicked()
                                    {
                                        confirm_clicked = true;
                                    }
                                    if ui
                                        .add(ghost_button("在浏览器打开发布页面", 176.0))
                                        .clicked()
                                    {
                                        open_release_clicked = true;
                                    }
                                    if ui.add(ghost_button("稍后再说", 88.0)).clicked() {
                                        close_clicked = true;
                                    }
                                }
                            },
                        );
                            });
                    });
                if !open || close_clicked {
                    if self.update_downloading {
                        self.cancel_update_download();
                    }
                    self.update_dialog_open = false;
                }
                if confirm_clicked {
                    self.start_update_download(&ctx);
                }
                if cancel_download_clicked {
                    self.cancel_update_download();
                }
                if open_release_clicked && !info.html_url.trim().is_empty() {
                    github::open_in_browser(&info.html_url);
                }
                if open_folder_clicked {
                    if let Some(path) = &self.update_downloaded_path {
                        reveal_in_explorer(path);
                    }
                }
                if install_clicked {
                    if let Err(e) = self.install_downloaded_update() {
                        self.update_error = Some(e);
                    }
                }
            } else {
                self.update_dialog_open = false;
            }
        }

        // 第 1 步「需注意」的 AI 处理提示词窗口
        if self.page != Page::Checklist {
            self.notice_ai_open = false;
        }
        if self.page == Page::Checklist && self.notice_ai_open {
            let mut open = true;
            let mut close_clicked = false;
            egui::Window::new("AI 处理提示词")
                .open(&mut open)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .collapsible(false)
                .resizable(false)
                .default_width(760.0)
                .frame(
                    egui::Frame::new()
                        .fill(Color32::WHITE)
                        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                        .corner_radius(egui::CornerRadius::same(14))
                        .inner_margin(egui::Margin::symmetric(20, 14)),
                )
                .show(&ctx, |ui| {
                    ui.set_width(720.0);
                    ui.label(
                        RichText::new("把下面这段提示词发给能读写本地文件的 AI 智能体，它就能根据当前「需注意」的事项帮你添加或修改相关文件。")
                            .size(12.8)
                            .color(TEXT_MAIN),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("提示词里的内容可以直接修改；改完后点「复制提示词」，再去粘贴给 AI。")
                            .size(12.0)
                            .color(TEXT_SUB),
                    );
                    ui.add_space(6.0);
                    // 输入框高度固定，提示词再长也只在框里滚动；按钮固定在下面，始终可见
                    egui::Frame::new()
                        .fill(Color32::WHITE)
                        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(6, 4))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("notice-ai-prompt-scroll")
                                .max_height(330.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    let resp = ui.add(
                                        egui::TextEdit::multiline(&mut self.notice_ai_text)
                                            .desired_rows(13)
                                            .desired_width(f32::INFINITY)
                                            .font(TextStyle::Monospace)
                                            .frame(egui::Frame::NONE),
                                    );
                                    if resp.changed() {
                                        self.notice_ai_copied = false;
                                    }
                                });
                        });
                    ui.add_space(4.0);
                    if self.notice_ai_copied {
                        ui.label(
                            RichText::new("✓ 已复制到剪贴板，可以粘贴给 AI 智能体了。")
                                .size(12.5)
                                .strong()
                                .color(GREEN_STRONG),
                        );
                    } else {
                        ui.label(
                            RichText::new("提示词较长时可以在框内用鼠标滚轮上下查看。")
                                .size(11.8)
                                .color(TEXT_SUB),
                        );
                    }
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add(primary_button("复制提示词", 132.0)).clicked() {
                            ui.ctx().copy_text(self.notice_ai_text.clone());
                            self.notice_ai_copied = true;
                        }
                        if ui.add(ghost_button("关闭", 84.0)).clicked() {
                            close_clicked = true;
                        }
                    });
                });
            if !open || close_clicked {
                self.notice_ai_open = false;
            }
        }

        // 导入 AI 清单用独立弹出窗口，固定在窗口中央，不占用页面高度；
        // 这样不管清单多长、软件窗口多大，下方的导入按钮都能看到、点得到。
        if self.page == Page::Checklist && self.import_panel_open {
            if let Some(rep) = self.report.as_ref() {
                egui::Window::new("导入 AI 上传清单")
                    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                    .collapsible(false)
                    .resizable(false)
                    .default_width(740.0)
                    .frame(
                        egui::Frame::new()
                            .fill(Color32::WHITE)
                            .stroke(egui::Stroke::new(1.0, CARD_BORDER))
                            .corner_radius(egui::CornerRadius::same(12))
                            .inner_margin(egui::Margin::symmetric(18, 12)),
                    )
                    .show(&ctx, |ui| {
                        draw_import_dialog(
                            ui,
                            &mut self.import_paste,
                            rep,
                            self.import_notice.as_ref(),
                            &mut actions,
                        );
                    });
            }
        }

        if !actions.is_empty() {
            self.apply_actions(actions, &ctx);
        }
    }

    /// 关闭窗口时兜底保存最终大小，确保下次打开和上次关闭时一致
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let cur = self.current_window_size;
        if (cur[0] - self.saved_window_size[0]).abs() >= 1.0
            || (cur[1] - self.saved_window_size[1]).abs() >= 1.0
        {
            let _ = store::save_window_size(cur[0].round() as u32, cur[1].round() as u32);
        }
    }
}

/// 检查一条临时提示是否已显示满 5 秒；内容变化时重新开始计时
fn notice_expired(
    key: &'static str,
    text: Option<&str>,
    now: Instant,
    map: &mut HashMap<&'static str, (String, Instant)>,
) -> bool {
    let Some(t) = text else {
        map.remove(key);
        return false;
    };
    let need_reset = match map.get(key) {
        Some((cur, _)) => cur != t,
        None => true,
    };
    if need_reset {
        map.insert(key, (t.to_string(), now + Duration::from_secs(5)));
        false
    } else {
        map.get(key)
            .map(|(_, until)| now >= *until)
            .unwrap_or(false)
    }
}

// ---------------------------------------------------------------------------
// 绘制辅助
// ---------------------------------------------------------------------------

fn soft_shadow() -> egui::epaint::Shadow {
    egui::epaint::Shadow {
        offset: [0, 3],
        blur: 14,
        spread: 0,
        color: CARD_SHADOW,
    }
}

fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(Color32::WHITE)
        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
        .corner_radius(egui::CornerRadius::same(16))
        .inner_margin(egui::Margin::symmetric(22, 13))
        .shadow(soft_shadow())
}

fn notice_frame(fill: Color32, border: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 11))
}

/// 底部「发现更新」按钮：比普通按钮更醒目，会定时轻轻向上跳一下并带呼吸光圈。
fn update_button(ui: &mut egui::Ui, ctx: &egui::Context) -> egui::Response {
    let size = egui::vec2(112.0, 36.0);
    let (slot, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let t = ctx.input(|i| i.time) as f32;
    // 每 1.7 秒跳一次，每次在空中停留约 0.35 秒
    let cycle = 1.7_f32;
    let phase = (t / cycle) % 1.0;
    let jump = if phase < 0.34 {
        -(std::f32::consts::PI * phase / 0.34).sin() * 4.5
    } else {
        0.0
    };
    let rect = slot.translate(egui::vec2(0.0, jump));
    let resp = ui
        .interact(
            rect,
            ui.make_persistent_id("discover_update_btn"),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let hovered = resp.hovered();
    let pressed = resp.is_pointer_button_down_on();
    let pulse = 0.5 + 0.5 * (t * 3.6).sin();
    let painter = ui.painter();
    // 呼吸光圈
    painter.rect_filled(
        rect.expand(3.5 + pulse * 1.5),
        egui::CornerRadius::same(14),
        Color32::from_rgba_unmultiplied(37, 99, 235, 18),
    );
    painter.rect_filled(
        rect.expand(1.5),
        egui::CornerRadius::same(12),
        Color32::from_rgba_unmultiplied(37, 99, 235, 50 + (pulse * 55.0) as u8),
    );
    let fill = if pressed {
        ACCENT_DARK
    } else if hovered {
        Color32::from_rgb(29, 78, 216)
    } else {
        ACCENT
    };
    painter.rect_filled(rect, egui::CornerRadius::same(10), fill);
    // 右上角的小亮点跟着呼吸，提醒有新版本
    let dot = egui::pos2(rect.right() - 11.0, rect.top() + 9.0);
    painter.circle_filled(
        dot,
        2.6 + pulse * 0.9,
        Color32::from_rgba_unmultiplied(255, 255, 255, (180.0 + pulse * 75.0) as u8),
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "发现更新",
        FontId::new(14.0, egui::FontFamily::Proportional),
        Color32::WHITE,
    );
    resp
}

fn update_progress_bar(ui: &mut egui::Ui, fraction: f32, width: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width.max(40.0), 16.0), egui::Sense::hover());
    let corner = egui::CornerRadius::same(8);
    let painter = ui.painter();
    painter.rect_filled(rect, corner, Color32::from_rgb(226, 232, 240));
    let f = fraction.clamp(0.0, 1.0);
    if f > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * f).max(2.0));
        painter.rect_filled(fill, corner, ACCENT);
    }
}

fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{} 小时 {} 分", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{} 分 {} 秒", secs / 60, secs % 60)
    } else {
        format!("{} 秒", secs.max(1))
    }
}

fn format_iso_date_short(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return "未知".to_string();
    }
    let prefix: String = s.chars().take(10).collect();
    if prefix.len() == 10 && prefix.as_bytes()[4] == b'-' && prefix.as_bytes()[7] == b'-' {
        prefix
    } else {
        s.to_string()
    }
}

fn reveal_in_explorer(path: &Path) {
    let arg = format!("/select,\"{}\"", path.display());
    let _ = std::process::Command::new("explorer.exe").arg(arg).spawn();
}

fn primary_button(text: &str, min_w: f32) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_string())
            .size(14.0)
            .strong()
            .color(Color32::WHITE),
    )
    .fill(ACCENT)
    .stroke(egui::Stroke::new(1.0, ACCENT_DARK))
    .corner_radius(egui::CornerRadius::same(10))
    .min_size(egui::vec2(min_w, 38.0))
}

fn ghost_button(text: &str, min_w: f32) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_string())
            .size(14.0)
            .strong()
            .color(TEXT_MAIN),
    )
    .fill(Color32::WHITE)
    .stroke(egui::Stroke::new(1.0, CARD_HOVER_BORDER))
    .corner_radius(egui::CornerRadius::same(10))
    .min_size(egui::vec2(min_w, 38.0))
}

/// 带圆形序号的小步骤行：用于登录说明和首次使用引导
fn numbered_step(ui: &mut egui::Ui, number: &str, title: Option<&str>, text: &str) {
    ui.horizontal(|ui| {
        let (badge, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
        ui.painter()
            .circle_filled(badge.center(), 12.0, ACCENT_SOFT);
        ui.painter()
            .circle_stroke(badge.center(), 12.0, egui::Stroke::new(1.0, ACCENT_BORDER));
        ui.painter().text(
            badge.center(),
            egui::Align2::CENTER_CENTER,
            number,
            FontId::new(12.0, egui::FontFamily::Proportional),
            ACCENT_DARK,
        );
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            if let Some(t) = title {
                ui.label(RichText::new(t).size(13.5).strong().color(TEXT_MAIN));
            }
            ui.label(RichText::new(text).size(13.0).color(TEXT_MAIN));
        });
    });
}

/// 字段标签：必填项用深色，选填项带浅色「选填」说明
fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(13.5).strong().color(TEXT_MAIN));
}

fn chip_plain(ui: &mut egui::Ui, fill: Color32, fg: Color32, text: &str) -> egui::Response {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(egui::CornerRadius::same(11))
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| ui.label(RichText::new(text).size(12.0).color(fg)))
        .inner
}

/// 醒目的实心绿色徽章：专门给「自动标记的必须上传」用，和手动标记区分开
fn chip_green(ui: &mut egui::Ui, text: &str) -> egui::Response {
    egui::Frame::new()
        .fill(GREEN_STRONG)
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .size(12.0)
                    .strong()
                    .color(Color32::WHITE),
            )
        })
        .inner
}

fn step_chip(ui: &mut egui::Ui, text: &str, active: bool) {
    let (fill, fg, stroke) = if active {
        (ACCENT, Color32::WHITE, egui::Stroke::new(1.0, ACCENT_DARK))
    } else {
        (
            Color32::from_rgb(241, 245, 250),
            TEXT_SUB,
            egui::Stroke::new(1.0, Color32::from_rgb(226, 232, 240)),
        )
    };
    let rich = if active {
        RichText::new(text).size(12.5).strong().color(fg)
    } else {
        RichText::new(text).size(12.5).color(fg)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(egui::CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(11, 5))
        .show(ui, |ui| {
            ui.label(rich);
        });
}

fn draw_header(
    ui: &mut egui::Ui,
    page: Page,
    account: Option<&str>,
    scan_done: bool,
    token_expires_at: Option<i64>,
    login_busy: bool,
    login_from_header: bool,
) -> Option<HeaderAction> {
    let mut action: Option<HeaderAction> = None;
    let (title, subtitle) = match page {
        Page::Checklist => (
            "第 1、2 步 · 选择文件夹、确认上传清单",
            "全程中文引导：扫描 → 确认清单 → 登录 → 上传源码 → 发布Release",
        ),
        Page::Login => (
            if login_from_header {
                "登录 GitHub"
            } else {
                "第 3 步 · 登录 GitHub"
            },
            "令牌用 Windows 加密保存在本机，不会写进软件文件夹",
        ),
        Page::Publish => (
            "第 4 步 · 创建仓库并上传",
            "在账号下新建仓库，把确认好的文件一次上传上去",
        ),
        Page::Release => (
            "第 5 步 · 发布Release",
            "给已有仓库发布Release并上传安装包，不用重新上传源码",
        ),
        Page::RepoEdit => (
            "编辑已有仓库",
            "像 GitHub 网页一样管理仓库：查看、修改、上传、删除文件或新建文件夹",
        ),
    };
    egui::Frame::new()
        .fill(Color32::WHITE)
        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
        .corner_radius(egui::CornerRadius::same(18))
        .inner_margin(egui::Margin::symmetric(22, 13))
        .shadow(soft_shadow())
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let full_w = ui.available_width();
            let header_h = 54.0;
            let (header_rect, _) =
                ui.allocate_exact_size(egui::vec2(full_w, header_h), egui::Sense::hover());
            let account_w = 166.0;
            let chips_w = 358.0;
            let gap = 10.0;
            let right_w = chips_w + gap + account_w;
            let left_w = (full_w - right_w - 16.0).max(240.0);
            let left_rect =
                egui::Rect::from_min_size(header_rect.min, egui::vec2(left_w, header_h));
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(left_rect)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
                |ui| {
                    let (bar, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 46.0), egui::Sense::hover());
                    ui.painter().rect_filled(bar, 3.0, ACCENT);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(title).size(19.0).strong().color(TEXT_MAIN),
                            )
                            .truncate(),
                        );
                        ui.add(
                            egui::Label::new(RichText::new(subtitle).size(11.5).color(TEXT_MUTED))
                                .truncate(),
                        );
                    });
                },
            );
            let chips_rect = egui::Rect::from_min_size(
                egui::pos2(header_rect.right() - right_w, header_rect.top()),
                egui::vec2(chips_w, header_h),
            );
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(chips_rect)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
                |ui| match page {
                    Page::Checklist => {
                        step_chip(ui, "① 扫描", true);
                        // 只有扫描完成（启动自动扫描或点击开始扫描拿到结果）后才点亮第 ② 步
                        step_chip(ui, "② 确认清单", scan_done);
                        step_chip(ui, "③ 登录", false);
                        step_chip(ui, "④ 上传", false);
                        step_chip(ui, "⑤ 发版", false);
                    }
                    Page::Login => {
                        step_chip(ui, "① 扫描", false);
                        step_chip(ui, "② 确认清单", false);
                        step_chip(ui, "③ 登录", true);
                        step_chip(ui, "④ 上传", false);
                        step_chip(ui, "⑤ 发版", false);
                    }
                    Page::Publish => {
                        step_chip(ui, "① 扫描", false);
                        step_chip(ui, "② 确认清单", false);
                        step_chip(ui, "③ 登录", false);
                        step_chip(ui, "④ 上传", true);
                        step_chip(ui, "⑤ 发版", false);
                    }
                    Page::Release => {
                        step_chip(ui, "① 扫描", false);
                        step_chip(ui, "② 确认清单", false);
                        step_chip(ui, "③ 登录", false);
                        step_chip(ui, "④ 上传", false);
                        step_chip(ui, "⑤ 发版", true);
                    }
                    Page::RepoEdit => {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            step_chip(ui, "仓库文件管理", true);
                        });
                    }
                },
            );
            let account_rect = egui::Rect::from_min_size(
                egui::pos2(header_rect.right() - account_w, header_rect.top()),
                egui::vec2(account_w, header_h),
            );
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(account_rect)
                    .layout(egui::Layout::right_to_left(egui::Align::Center)),
                |ui| {
                    let account_label = match account {
                        Some(u) => format!("账号：{}", shorten_account_name(u, 6)),
                        None => "账号：未登录".to_string(),
                    };
                    // 账号按钮使用实心主题色胶囊样式，比普通文字按钮更醒目，一眼能看到；
                    // 右侧小三角用画笔画出来，避免字体里没有「▾」符号显示成方块。
                    ui.scope(|ui| {
                        ui.spacing_mut().button_padding = egui::vec2(22.0, 7.0);
                        let account_button = egui::Button::new(
                            RichText::new(account_label)
                                .size(14.5)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT)
                        .stroke(egui::Stroke::new(1.0, ACCENT_DARK))
                        .corner_radius(egui::CornerRadius::same(18))
                        .min_size(egui::vec2(0.0, 36.0));
                        let (response, _) = egui::containers::menu::MenuButton::from_button(
                            account_button,
                        )
                        .ui(ui, |ui| {
                            ui.set_min_width(280.0);
                            match account {
                                Some(u) => {
                                    ui.label(
                                        RichText::new(format!("当前账号：{}", u))
                                            .size(12.5)
                                            .color(TEXT_SUB),
                                    );
                                    if let Some(ts) = token_expires_at {
                                        let when = format_unix_time_beijing(ts.max(0) as u64);
                                        ui.label(
                                            RichText::new(format!(
                                                "令牌过期时间：{}（北京时间）",
                                                when
                                            ))
                                            .size(12.5)
                                            .color(TEXT_SUB),
                                        );
                                        let now = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_secs() as i64)
                                            .unwrap_or(0);
                                        let (remain, color) = if ts <= now {
                                            ("已过期，请重新生成令牌".to_string(), RED)
                                        } else {
                                            let secs = ts - now;
                                            let color = if secs <= 7 * 86400 {
                                                AMBER
                                            } else {
                                                TEXT_MUTED
                                            };
                                            let text = if secs >= 86400 {
                                                format!("还剩 {} 天", secs / 86400)
                                            } else if secs >= 3600 {
                                                format!("还剩 {} 小时", secs / 3600)
                                            } else {
                                                format!("还剩 {} 分钟", (secs / 60).max(1))
                                            };
                                            (text, color)
                                        };
                                        ui.label(
                                            RichText::new(remain).size(12.0).color(color),
                                        );
                                    } else if login_busy {
                                        ui.label(
                                            RichText::new("令牌过期时间：正在读取…")
                                                .size(12.5)
                                                .color(TEXT_SUB),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("令牌过期时间：永不过期（未设置过期时间）")
                                                .size(12.5)
                                                .color(GREEN_STRONG),
                                        );
                                    }
                                    ui.separator();
                                    if ui.button("打开我的 GitHub 主页").clicked() {
                                        action = Some(HeaderAction::OpenProfile);
                                        ui.close();
                                    }
                                    if ui.button("打开我的仓库列表").clicked() {
                                        action = Some(HeaderAction::OpenRepos);
                                        ui.close();
                                    }
                                    ui.separator();
                                    if ui.button("退出登录").clicked() {
                                        action = Some(HeaderAction::Logout);
                                        ui.close();
                                    }
                                }
                                None => {
                                    ui.label(
                                        RichText::new("还没有登录 GitHub")
                                            .size(12.5)
                                            .color(TEXT_SUB),
                                    );
                                    ui.separator();
                                    if ui.button("登录 GitHub…").clicked() {
                                        action = Some(HeaderAction::Login);
                                        ui.close();
                                    }
                                }
                            }
                        });
                        let rect = response.rect;
                        let cx = rect.right() - 13.0;
                        let cy = rect.center().y + 0.5;
                        ui.painter().add(egui::Shape::convex_polygon(
                            vec![
                                egui::pos2(cx - 4.0, cy - 2.0),
                                egui::pos2(cx + 4.0, cy - 2.0),
                                egui::pos2(cx, cy + 3.0),
                            ],
                            Color32::WHITE,
                            egui::Stroke::NONE,
                        ));
                    });
                },
            );
        });
    action
}

/// 顶部账号按钮显示名：最多显示 6 个字符，超过的部分用「...」表示
fn shorten_account_name(name: &str, max_chars: usize) -> String {
    let mut chars = name.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", head)
    } else {
        head
    }
}

/// 路径在历史下拉栏里显示时的宽度估算：英文/数字算 1，中文等宽字符算 2
fn path_char_units(c: char) -> usize {
    if c.is_ascii() {
        1
    } else {
        2
    }
}

/// 路径太长时保留开头一小段和结尾一大段，中间用省略号代替，方便区分不同目录
fn shorten_middle_path(path: &str, max_units: usize) -> String {
    let total: usize = path.chars().map(path_char_units).sum();
    if total <= max_units {
        return path.to_string();
    }
    let head_budget = max_units / 4;
    let tail_budget = max_units.saturating_sub(head_budget + 2);
    let mut head = String::new();
    let mut used = 0;
    for c in path.chars() {
        let w = path_char_units(c);
        if used + w > head_budget {
            break;
        }
        used += w;
        head.push(c);
    }
    let mut tail_rev: Vec<char> = Vec::new();
    let mut used = 0;
    for c in path.chars().rev() {
        let w = path_char_units(c);
        if used + w > tail_budget {
            break;
        }
        used += w;
        tail_rev.push(c);
    }
    let tail: String = tail_rev.into_iter().rev().collect();
    format!("{}…{}", head, tail)
}

/// 历史文件夹下拉栏里的一行：第一行是文件夹名，第二行是路径，整行可点击
fn folder_history_row(ui: &mut egui::Ui, path: &Path, width: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 48.0), egui::Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::same(8), ACCENT_SOFT);
    }
    let full = path.display().to_string();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| full.clone());
    let short = shorten_middle_path(&full, 64);
    ui.painter().text(
        egui::pos2(rect.left() + 10.0, rect.top() + 6.0),
        egui::Align2::LEFT_TOP,
        name.as_str(),
        egui::FontId::proportional(13.0),
        if hovered { ACCENT_DARK } else { TEXT_MAIN },
    );
    ui.painter().text(
        egui::pos2(rect.left() + 10.0, rect.top() + 25.0),
        egui::Align2::LEFT_TOP,
        short.as_str(),
        egui::FontId::proportional(11.5),
        TEXT_SUB,
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(full)
}

fn draw_intro_card(ui: &mut egui::Ui) {
    card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new("第一次用？跟着这 5 步走")
                .size(16.0)
                .strong()
                .color(TEXT_MAIN),
        );
        ui.label(
            RichText::new("先在上方选择软件文件夹；如果在确认清单里改了上传范围，后面的步骤会自动使用最新清单。")
                .size(12.8)
                .color(TEXT_SUB),
        );
        ui.add_space(8.0);
        let steps = [
            (
                "1",
                "扫描文件夹",
                "选中软件根目录后，程序会把里面的文件分成「将上传 / 可上传 / 已跳过 / 需注意」四类。",
            ),
            (
                "2",
                "确认上传清单",
                "软件会自动把核心文件标成「必须上传」；其余可上传文件只是候选。也可以点「导入 AI 清单…」导入整理好的清单。",
            ),
            (
                "3",
                "登录 GitHub",
                "点「下一步：登录 GitHub」，粘贴一次个人访问令牌；令牌用 Windows 加密保存在本机。",
            ),
            (
                "4",
                "创建仓库并上传",
                "填好仓库名，就能把「将上传」里的文件传到 GitHub。",
            ),
            (
                "5",
                "发布Release",
                "填好版本号、勾选安装包，就能生成 Release 给用户下载。已经上传过源码的，可以直接点底部「直接去第 5 步：发布Release」。",
            ),
        ];
        for (n, title, text) in steps {
            numbered_step(ui, n, Some(title), text);
            ui.add_space(3.0);
        }
        ui.add_space(2.0);
        notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("扫描只读取文件名、大小和文本内容，不会修改或删除源码；认出对应仓库后，会在文件夹根目录保存一个不会上传的识别文件。上传清单的标记保存在本机，下次扫描同一个文件夹还会记得。")
                    .size(12.0)
                    .color(TEXT_SUB),
            );
        });
    });
}

fn is_release_asset(rel: &str) -> bool {
    let lower = rel.to_lowercase();
    [
        ".exe", ".msi", ".zip", ".7z", ".rar", ".apk", ".tar.gz", ".tgz",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// 递归收集本地文件夹里的所有文件（自动跳过 .git 目录，不跟随后快捷方式/符号链接）
fn collect_local_folder_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir)
            .map_err(|e| format!("读不到本地文件夹「{}」：{}", dir.display(), e))?;
        let mut items: Vec<std::fs::DirEntry> = rd.filter_map(|x| x.ok()).collect();
        items.sort_by_key(|e| e.file_name());
        for ent in items {
            let name = ent.file_name();
            if name == ".git" {
                continue;
            }
            // 根目录里的仓库专属识别文件不上传到 GitHub
            if dir == root
                && name
                    .to_string_lossy()
                    .eq_ignore_ascii_case(store::REPO_MARKER_FILE)
            {
                continue;
            }
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                stack.push(ent.path());
            } else if ft.is_file() {
                files.push(ent.path());
            }
        }
    }
    Ok(files)
}

/// 用来去重和勾选本地文件的键（Windows 路径不区分大小写、统一用 /）
fn path_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// 根据最近一次发布的版本号建议下一个版本号：v1.0.0 → v1.0.1，v2 → v3
fn next_release_tag(tag: &str) -> String {
    let t = tag.trim();
    if t.is_empty() {
        return "v1.0.0".into();
    }
    let bytes = t.as_bytes();
    let mut start = bytes.len();
    while start > 0 && bytes[start - 1].is_ascii_digit() {
        start -= 1;
    }
    if start == bytes.len() {
        return format!("{}.1", t);
    }
    let prefix = &t[..start];
    let digits = &t[start..];
    if let Ok(n) = digits.parse::<u64>() {
        return format!("{}{}", prefix, n + 1);
    }
    format!("{}{}.1", prefix, digits)
}

/// 参考上次 Release 的标题自动生成新标题：
/// 去掉上次标题里的版本号，保留名称部分，再拼上这次的新版本号。
/// 例如上次标题「GitHub一键发布 v0.29.5」、新版本「v0.30.0」
/// → 「GitHub一键发布 v0.30.0」。
/// 上次标题里没有可用的名称（比如标题本身就是「v0.29.5」）时返回 None，交给调用方用软件名兜底。
fn release_title_from_previous(prev_title: &str, prev_tag: &str, new_tag: &str) -> Option<String> {
    let base = previous_release_title_name(prev_title, prev_tag);
    if base.is_empty() {
        return None;
    }
    let tag = new_tag.trim();
    if tag.is_empty() {
        Some(base)
    } else {
        Some(format!("{} {}", base, tag))
    }
}

fn previous_release_title_name(prev_title: &str, prev_tag: &str) -> String {
    let mut base = prev_title.trim().to_string();
    if base.is_empty() {
        return String::new();
    }
    let tag = prev_tag.trim();
    if !tag.is_empty() {
        base = remove_text_ascii_ci(&base, tag);
        let bare = tag.trim_start_matches(['v', 'V']).trim();
        if !bare.is_empty() && !bare.eq_ignore_ascii_case(tag) {
            base = remove_text_ascii_ci(&base, bare);
        }
    }
    let base = strip_trailing_version_tokens(&base);
    let mut out = String::new();
    for ch in base.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out.trim_matches(|c: char| {
        c.is_whitespace() || matches!(c, '-' | '—' | '–' | ':' | '：' | '·' | '/' | ',' | '，')
    })
    .to_string()
}

fn remove_text_ascii_ci(haystack: &str, needle: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let mut out = haystack.to_string();
    loop {
        let Some(pos) = find_ascii_ci(&out, needle) else {
            break;
        };
        out.replace_range(pos..pos + needle.len(), "");
    }
    out
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=hb.len() - nb.len() {
        if !haystack.is_char_boundary(i) {
            continue;
        }
        if hb[i..i + nb.len()]
            .iter()
            .zip(nb)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
    }
    None
}

fn strip_trailing_version_tokens(input: &str) -> String {
    let mut s = input.trim().to_string();
    loop {
        let trimmed = s.trim_end_matches(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '-' | '—' | '–' | ':' | '：' | '·' | '/' | '(' | ')' | '（' | '）' | ',' | '，'
                )
        });
        if trimmed.is_empty() {
            return String::new();
        }
        let start = trimmed
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace() || matches!(c, '·' | '/' | ':' | '：' | '(' | '（'))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let last = &trimmed[start..];
        if version_like_token(last) {
            s = trimmed[..start].trim_end().to_string();
        } else {
            return trimmed.to_string();
        }
    }
}

fn version_like_token(token: &str) -> bool {
    let t = token.trim_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '（' | '）' | '[' | ']' | '【' | '】' | ',' | '，' | '.' | '。'
            )
    });
    let t = t.trim_start_matches(['v', 'V']);
    let mut chars = t.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_digit() {
        return false;
    }
    let mut has_dot = false;
    for c in chars {
        if c == '.' {
            has_dot = true;
        } else if !(c.is_ascii_digit() || c.is_ascii_alphabetic() || matches!(c, '-' | '+' | '_')) {
            return false;
        }
    }
    has_dot
}

/// 旧版还没保存过仓库记录时，用文件夹名推测仓库名（例如 OneClick App Switch → oneclick-app-switch）
fn suggested_repo_from_folder(root: &Path) -> Option<String> {
    let raw = root.file_name()?.to_string_lossy();
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else if ch == ' ' || ch == '　' {
            out.push('-');
        }
    }
    let out = out.trim_matches(|c| c == '-' || c == '.').to_string();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// 从「已跳过」里找出适合作为 Release 附件的安装包（exe / msi / zip 等文件）
fn release_candidates(rep: &ScanReport) -> Vec<&scanner::SkipEntry> {
    rep.skipped
        .iter()
        .filter(|e| !e.is_dir && is_release_asset(&e.rel))
        .collect()
}

/// 判断一行里是否包含独立的 `v{version}` 版本号（避免 1.27.1 误匹配 1.27.18）
fn changelog_line_has_version(line: &str, version: &str) -> bool {
    let low = line.to_ascii_lowercase();
    let needle = format!("v{}", version.to_ascii_lowercase());
    let bytes = low.as_bytes();
    let mut from = 0;
    while let Some(i) = low[from..].find(&needle) {
        let p = from + i;
        let end = p + needle.len();
        let prev_ok = p == 0 || !bytes[p - 1].is_ascii_alphanumeric();
        let next_ok = end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.');
        if prev_ok && next_ok {
            return true;
        }
        from = p + 1;
    }
    false
}

/// 行里是否出现了类似 v1.2.3 的版本号
fn changelog_line_has_any_version(line: &str) -> bool {
    let b = line.as_bytes();
    (0..b.len()).any(|i| {
        (b[i] == b'v' || b[i] == b'V') && i + 1 < b.len() && b[i + 1].is_ascii_digit()
    })
}

/// 是否像更新日志里一条版本记录的标题行：
/// 支持 `[1.0.0]`、`## [1.0.0]`、`## v1.0.0` 和 `=电脑端 v1.27.18 / 安卓端 v1.31.22（日期）`
fn changelog_is_version_heading(line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with('=') {
        return changelog_line_has_any_version(t);
    }
    if let Some(rest) = t.strip_prefix('[') {
        return rest
            .trim_start()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit);
    }
    if let Some(rest) = t.strip_prefix('#') {
        let rest = rest.trim_start_matches('#').trim_start();
        return rest.starts_with('[')
            || rest.starts_with('v')
            || rest.starts_with('V')
            || rest.starts_with('=')
            || rest
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_digit);
    }
    false
}

/// 从 start 所在行开始截取内容，直到下一条版本记录标题行为止
fn changelog_slice_section(text: &str, start: usize) -> &str {
    let mut offset = start;
    let mut first = true;
    for line in text[start..].split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        if first {
            first = false;
            continue;
        }
        if changelog_is_version_heading(line) {
            return text[start..line_start].trim();
        }
    }
    text[start..].trim()
}

/// 从更新日志里提取 version 对应的那一段：
/// 先按原来的 `[版本号]` 标记查找，再兼容 `=电脑端 v1.27.18 / 安卓端 v1.31.22（日期）` 这类标题。
fn extract_changelog_section(text: &str, version: &str) -> Option<String> {
    let marker = format!("[{}]", version);
    if let Some(pos) = text.find(&marker) {
        let section = changelog_slice_section(text, pos);
        if !section.is_empty() {
            return Some(section.to_string());
        }
    }
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        if changelog_is_version_heading(line) && changelog_line_has_version(line, version) {
            let section = changelog_slice_section(text, line_start);
            if !section.is_empty() {
                return Some(section.to_string());
            }
        }
    }
    None
}

/// 从项目根目录的更新日志里带出当前版本的说明；找不到就生成一段简短说明
fn default_release_notes(root: &Path, version: &str) -> String {
    let ver = version.trim().trim_start_matches(['v', 'V']);
    let ver = if ver.is_empty() { "1.0.0" } else { ver };
    for name in [
        "更新日志.txt",
        "CHANGELOG.md",
        "CHANGELOG.txt",
        "更新记录.txt",
    ] {
        let path = root.join(name);
        if let Ok(text) = read_text_file(&path) {
            let text = text.replace("\r\n", "\n");
            if let Some(section) = extract_changelog_section(&text, ver) {
                let mut out = section;
                if out.chars().count() > 3000 {
                    out = out.chars().take(3000).collect::<String>();
                    out.push_str("\n…（内容较长，已截断）");
                }
                return out;
            }
        }
    }
    format!("## 更新内容\n\n- 发布 v{} 版本", ver)
}

fn draw_summary(ui: &mut egui::Ui, rep: &ScanReport) {
    card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.columns(3, |cols| {
            let must_n = rep.upload.iter().filter(|f| f.must).count();
            let opt_n = rep.upload.len() - must_n;
            let must_bytes: u64 = rep.upload.iter().filter(|f| f.must).map(|f| f.size).sum();
            stat(
                &mut cols[0],
                &format!("{} 个文件", must_n),
                &format!(
                    "实际会上传 · 共 {} · 可上传候选 {} 个",
                    format_size(must_bytes),
                    opt_n
                ),
                GREEN,
            );
            stat(
                &mut cols[1],
                &format!("{} 个文件", rep.skipped_files),
                &format!("已跳过 · 共 {}", format_size(rep.skipped_bytes)),
                TEXT_SUB,
            );
            let has_danger = !rep.blocked.is_empty()
                || rep.warnings.iter().any(|w| w.level == WarnLevel::Danger);
            let notice_color = if rep.notice_count() == 0 {
                GREEN
            } else if has_danger {
                RED
            } else {
                AMBER
            };
            let notice_hint = if rep.notice_count() == 0 {
                "没有风险提醒".to_string()
            } else if has_danger {
                "包含高风险项，上传前请检查".to_string()
            } else {
                "上传前请先查看".to_string()
            };
            stat(
                &mut cols[2],
                &format!("{} 条", rep.notice_count()),
                &notice_hint,
                notice_color,
            );
        });
    });
}

fn stat(ui: &mut egui::Ui, big: &str, small: &str, color: Color32) {
    let soft = if color == RED {
        RED_SOFT
    } else if color == AMBER {
        AMBER_SOFT
    } else if color == GREEN {
        GREEN_SOFT
    } else {
        SOFT_BG
    };
    let w = ui.available_width();
    egui::Frame::new()
        .fill(soft)
        .stroke(egui::Stroke::new(
            1.0,
            Color32::from_rgba_premultiplied(15, 23, 42, 8),
        ))
        .corner_radius(egui::CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 7))
        .show(ui, |ui| {
            ui.set_min_width((w - 30.0).max(40.0));
            ui.horizontal(|ui| {
                let (bar, _) = ui.allocate_exact_size(egui::vec2(4.0, 36.0), egui::Sense::hover());
                ui.painter().rect_filled(bar, 2.0, color);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(big).size(21.0).strong().color(color));
                    ui.label(RichText::new(small).size(12.5).color(TEXT_SUB));
                });
            });
        });
}

/// 比较本地文件夹名和仓库名时用的宽松 key：只保留字母和数字并转小写，
/// 忽略空格、连字符、下划线和标点（OneClick App Switch == OneClick-App-Switch）
fn repo_name_key(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// 判断本地文件夹的某个名称提示是否就是这个仓库名（精确比较，避免 PalmDeck 这类
/// 公共前缀把 PalmDeck-Windows 误认成 PalmDeck-Android）。
fn repo_name_hint_matches(hint: &str, repo_name: &str) -> bool {
    let hint_key = repo_name_key(hint.trim());
    let repo_key = repo_name_key(repo_name.trim());
    !hint_key.is_empty() && hint_key == repo_key
}

/// 判断当前扫描根目录是否对应指定仓库。
/// 根目录有仓库识别文件时只认识别文件里的仓库，不参与名称模糊匹配；
/// 没有识别文件时才看上传记录、文件夹名、推荐仓库名/项目名，而且必须精确匹配仓库名。
fn current_local_root_for_repo(
    root: &Path,
    full: &str,
    project_name: Option<&str>,
    suggested_repo_name: &str,
) -> Option<PathBuf> {
    // 1）优先看本地文件夹里的仓库专属识别文件：读到就直接认定对应关系，最快也最准
    if let Some(marker) = store::load_repo_marker(root) {
        return if store::repo_marker_matches(&marker, full) {
            Some(root.to_path_buf())
        } else {
            None
        };
    }
    // 2）再看上传时保存的「文件夹 → 仓库」关系（忽略用户名变化）
    let repo_name = full.split_once('/').map(|(_, n)| n).unwrap_or(full).trim();
    if repo_name_key(repo_name).is_empty() {
        return None;
    }
    if let Some(saved) = store::load_repo(root) {
        let saved_name = saved
            .full_name
            .split_once('/')
            .map(|(_, n)| n)
            .unwrap_or(saved.full_name.as_str());
        if saved_name.trim().eq_ignore_ascii_case(repo_name)
            || repo_name_hint_matches(saved_name, repo_name)
        {
            return Some(root.to_path_buf());
        }
    }
    let folder_name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if repo_name_hint_matches(&folder_name, repo_name)
        || repo_name_hint_matches(suggested_repo_name, repo_name)
        || project_name
            .map(|name| repo_name_hint_matches(name, repo_name))
            .unwrap_or(false)
    {
        return Some(root.to_path_buf());
    }
    None
}

/// 在账号仓库列表里找扫描过的本地文件夹对应的仓库。
/// 优先用本地文件夹里的仓库识别文件，其次用上传记录，最后才按文件夹名/建议仓库名/项目名宽松匹配。
/// 返回（完整仓库名, 仓库地址, 默认分支）。
fn find_account_repo_for_report(
    rep: &ScanReport,
    repos: &[github::RepoSummary],
) -> Option<(String, String, String)> {
    let marker = store::load_repo_marker(&rep.root);
    let saved = store::load_repo(&rep.root);
    let make = |r: &github::RepoSummary| -> Option<(String, String, String)> {
        let full = r.full_name.trim().to_string();
        if full.is_empty() {
            return None;
        }
        let branch = {
            let b = r.default_branch.trim();
            if !b.is_empty() {
                b.to_string()
            } else {
                saved
                    .as_ref()
                    .map(|s| s.default_branch.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .unwrap_or_else(|| "main".to_string())
            }
        };
        Some((full.clone(), format!("https://github.com/{}", full), branch))
    };
    // 1）识别文件里的完整仓库名在账号仓库列表里直接找到
    if let Some(m) = &marker {
        if let Some(r) = repos
            .iter()
            .find(|r| r.full_name.trim().eq_ignore_ascii_case(m.full_name.trim()))
        {
            return make(r);
        }
    }
    // 2）上传时保存过的记录
    if let Some(s) = &saved {
        if let Some(r) = repos
            .iter()
            .find(|r| r.full_name.trim().eq_ignore_ascii_case(s.full_name.trim()))
        {
            return make(r);
        }
    }
    let folder_name = rep
        .root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let marker_name = marker.as_ref().and_then(|m| {
        m.full_name
            .split_once('/')
            .map(|(_, n)| n.to_string())
            .or_else(|| Some(m.full_name.clone()))
    });
    let saved_name = saved.as_ref().map(|s| {
        s.full_name
            .split_once('/')
            .map(|(_, n)| n.to_string())
            .unwrap_or_else(|| s.full_name.clone())
    });
    let hints: Vec<String> = [
        saved_name,
        marker_name,
        Some(folder_name),
        Some(rep.project.suggested_repo_name.clone()),
        rep.project.name.clone(),
    ]
    .into_iter()
    .flatten()
    .collect();
    for hint in &hints {
        if repo_name_key(hint.trim()).is_empty() {
            continue;
        }
        if let Some(found) = repos.iter().find(|r| {
            r.full_name
                .split_once('/')
                .map(|(_, n)| repo_name_hint_matches(hint, n))
                .unwrap_or(false)
        }) {
            if let Some(made) = make(found) {
                return Some(made);
            }
        }
    }
    None
}

/// 把仓库里的相对路径（a/b/c）拼到本地根目录上
fn local_path_for_repo(local_root: &Path, repo_path: &str) -> PathBuf {
    let mut p = local_root.to_path_buf();
    for seg in repo_path.trim_matches('/').split('/') {
        if !seg.is_empty() {
            p.push(seg);
        }
    }
    p
}

/// 把 Unix 秒数格式化成北京时间「YYYY-MM-DD HH:MM」
fn format_unix_time_beijing(secs: u64) -> String {
    let local = secs as i64 + 8 * 3600;
    let days = local.div_euclid(86400);
    let rem = local.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 读取本地文件的修改时间（Unix 秒）
fn file_mtime_secs(path: &Path) -> Option<u64> {
    let m = std::fs::metadata(path).ok()?;
    if !m.is_file() {
        return None;
    }
    m.modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn fp_feed(h: &mut u64, bytes: &[u8]) {
    for b in bytes {
        *h ^= *b as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

fn fp_feed_file(h: &mut u64, p: &Path) {
    match std::fs::metadata(p).ok().filter(|m| m.is_file()) {
        Some(m) => {
            fp_feed(h, &[1]);
            fp_feed(h, &m.len().to_le_bytes());
            let nanos = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            fp_feed(h, &nanos.to_le_bytes());
        }
        None => fp_feed(h, &[0]),
    }
}

/// 检查本地是否变化时直接跳过的构建/缓存/版本控制目录（避免去遍历很大的 target、node_modules）
const FINGERPRINT_SKIP_DIRS: &[&str] = &[
    ".git",
    ".svn",
    ".hg",
    ".idea",
    ".vs",
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".gradle",
    ".mypy_cache",
    ".pytest_cache",
    ".parcel-cache",
    ".turbo",
    ".angular",
    ".dart_tool",
    "coverage",
];

/// 仓库对比缓存的键：仓库全名（忽略大小写）+ 分支，分支不同不能共用同一份对比记录
fn edit_compare_key(full: &str, branch: &str) -> String {
    format!(
        "{}|{}",
        full.trim().to_lowercase(),
        branch.trim().to_lowercase()
    )
}

/// 判断对比记录是否仍然对应这个本地文件夹、且本地文件夹自上次对比后没有变化
fn compare_result_is_fresh(cmp: &EditCompareResult, local_root: &Path) -> bool {
    cmp.local_root == local_root
        && local_state_fingerprint(&cmp.repo_paths, local_root, &cmp.local_upload_paths)
            == cmp.local_fingerprint
}

/// 计算本地文件状态指纹：仓库里已有的同名文件、这次扫描判定为可上传的本地文件，
/// 以及本地非缓存目录的修改时间都会算进去。这样新增、删除、修改本地文件（包括
/// 新加的可上传文件）都会让指纹变化，从而触发重新扫描对比；缓存目录里的变化不会白扫。
fn local_state_fingerprint(
    repo_paths: &[String],
    local_root: &Path,
    local_upload_paths: &[String],
) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for path in repo_paths {
        fp_feed(&mut h, b"R");
        fp_feed(&mut h, path.to_lowercase().as_bytes());
        let p = local_path_for_repo(local_root, path);
        fp_feed_file(&mut h, &p);
    }
    for path in local_upload_paths {
        fp_feed(&mut h, b"U");
        fp_feed(&mut h, path.to_lowercase().as_bytes());
        let p = local_path_for_repo(local_root, path);
        fp_feed_file(&mut h, &p);
    }
    let mut stack: Vec<(PathBuf, String)> = vec![(local_root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        fp_feed(&mut h, b"D");
        fp_feed(&mut h, rel.as_bytes());
        match std::fs::metadata(&dir).ok().filter(|m| m.is_dir()) {
            Some(m) => {
                let nanos = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                fp_feed(&mut h, &nanos.to_le_bytes());
            }
            None => fp_feed(&mut h, &[0]),
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            entries.push((ent.file_name().to_string_lossy().to_string(), ent.path()));
        }
        for (name, path) in entries {
            let lower = name.to_lowercase();
            if FINGERPRINT_SKIP_DIRS.contains(&lower.as_str()) {
                continue;
            }
            let child_rel = if rel.is_empty() {
                lower
            } else {
                format!("{}/{}", rel, lower)
            };
            stack.push((path, child_rel));
        }
    }
    h
}

/// 在后台线程里对比整个本地扫描文件夹和仓库里的同名文件：
/// 先用 Git Trees 一次拿到仓库全部文件的 blob sha，本地计算文件 sha 找出内容不同的文件；
/// 只对这些内容不同的文件并行查询最后提交时间，再和本地修改时间比较。
/// 这样即使仓库和本地都有很多文件，也只需要一次仓库请求 + 少量更新时间请求，速度很快。
fn compare_local_and_repo(
    token: &str,
    full: &str,
    branch: &str,
    local_root: &Path,
    mut progress: impl FnMut(usize, usize),
) -> Result<EditCompareResult, String> {
    if !local_root.is_dir() {
        return Ok(EditCompareResult {
            repo_full: full.to_string(),
            local_root: local_root.to_path_buf(),
            ..Default::default()
        });
    }
    let mut tree = github::get_repo_tree_files(token, full, branch)?;
    // 本软件放在本地的仓库识别文件永远不参与对比和替换
    tree.remove(&store::REPO_MARKER_FILE.to_lowercase());
    let mut result = EditCompareResult {
        repo_full: full.to_string(),
        local_root: local_root.to_path_buf(),
        ..Default::default()
    };

    // 仓库里出现过的所有文件夹（小写，不含文件本身），扫描本地时只进入这些文件夹
    let mut repo_dirs: HashSet<String> = HashSet::new();
    repo_dirs.insert(String::new());
    for key in tree.keys() {
        let parts: Vec<&str> = key.split('/').collect();
        let mut acc = String::new();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            repo_dirs.insert(acc.clone());
        }
    }

    // 1）本地快速扫描：只读取仓库里也有的同名文件，并用内容 sha 判断是否真的改过
    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(local_root.to_path_buf(), String::new())];
    while let Some((dir, rel_dir)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            let name = ent.file_name().to_string_lossy().to_string();
            let name_lower = name.to_lowercase();
            if ft.is_dir() {
                if name == ".git" {
                    continue;
                }
                let child_rel = if rel_dir.is_empty() {
                    name_lower
                } else {
                    format!("{}/{}", rel_dir, name_lower)
                };
                if repo_dirs.contains(&child_rel) {
                    stack.push((ent.path(), child_rel));
                }
            } else if ft.is_file() {
                let child_rel = if rel_dir.is_empty() {
                    name_lower
                } else {
                    format!("{}/{}", rel_dir, name_lower)
                };
                let Some(rf) = tree.get(&child_rel) else {
                    continue;
                };
                let p = ent.path();
                let Some(local_secs) = file_mtime_secs(&p) else {
                    continue;
                };
                let Ok(bytes) = std::fs::read(&p) else {
                    continue;
                };
                if github::git_blob_sha(&bytes) != rf.sha {
                    candidates.push((rf.path.clone(), p, local_secs));
                }
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    // 1.5）找出本地有、仓库里还没有的「可上传新文件」：
    // 直接用软件已有的扫描规则判断，被自动跳过/手动排除/有风险的敏感文件都不会进来
    let marks = store::Store::load().marks_for(local_root);
    let mut local_upload_paths: Vec<String> = Vec::new();
    let mut new_files: Vec<LocalNewFileInfo> = Vec::new();
    if let Ok(scan_rep) = crate::scanner::scan_with(local_root, &marks) {
        for f in scan_rep.upload {
            let key = f.rel.to_lowercase();
            if key == store::REPO_MARKER_FILE.to_lowercase() {
                continue;
            }
            local_upload_paths.push(f.rel.clone());
            if tree.contains_key(&key) {
                continue;
            }
            let p = local_path_for_repo(local_root, &f.rel);
            let Some(meta) = std::fs::metadata(&p).ok().filter(|m| m.is_file()) else {
                continue;
            };
            let Some(local_mtime) = file_mtime_secs(&p) else {
                continue;
            };
            new_files.push(LocalNewFileInfo {
                target: f.rel,
                local_path: p,
                size: meta.len(),
                local_mtime,
            });
        }
    }
    local_upload_paths.sort_by_key(|s| s.to_lowercase());
    new_files.sort_by(|a, b| a.target.to_lowercase().cmp(&b.target.to_lowercase()));
    for nf in &new_files {
        let key = nf.target.to_lowercase();
        let parts: Vec<&str> = key.split('/').collect();
        let mut acc = String::new();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            *result.new_dirs.entry(acc.clone()).or_insert(0) += 1;
        }
    }
    result.new_files = new_files;

    // 1.6）找出仓库里还有、但本地文件夹里已经没有的文件（本地被删除或改名）
    let mut missing_files: Vec<LocalMissingRepoFile> = Vec::new();
    for rf in tree.values() {
        let p = local_path_for_repo(local_root, &rf.path);
        if !p.is_file() {
            missing_files.push(LocalMissingRepoFile {
                target: rf.path.clone(),
                repo_sha: rf.sha.clone(),
            });
        }
    }
    missing_files.sort_by(|a, b| a.target.to_lowercase().cmp(&b.target.to_lowercase()));
    for mf in &missing_files {
        let key = mf.target.to_lowercase();
        let parts: Vec<&str> = key.split('/').collect();
        let mut acc = String::new();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            *result.missing_dirs.entry(acc.clone()).or_insert(0) += 1;
        }
    }
    result.missing_files = missing_files;

    let total = candidates.len();
    progress(0, total);

    // 2）只对内容确实不同的文件查询仓库最后提交时间；8 个一批并行请求更快
    for (chunk_idx, chunk) in candidates.chunks(8).enumerate() {
        let outcomes: Vec<Result<Option<i64>, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(target, _, _)| {
                    let token = token;
                    let full = full;
                    let branch = branch;
                    let path = target.clone();
                    scope.spawn(move || {
                        github::get_path_last_commit_time(token, full, &path, branch)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("对比线程意外结束。".into()))
                })
                .collect()
        });
        for ((target, local_path, local_secs), outcome) in chunk.iter().zip(outcomes) {
            match outcome {
                Ok(Some(repo_secs)) => {
                    let repo_secs = repo_secs.max(0) as u64;
                    if *local_secs > repo_secs.saturating_add(2) {
                        let key = target.to_lowercase();
                        let repo_sha = tree.get(&key).map(|f| f.sha.clone()).unwrap_or_default();
                        result.updated_files.insert(
                            key.clone(),
                            LocalUpdateInfo {
                                target: target.clone(),
                                repo_sha,
                                local_path: local_path.clone(),
                                local_mtime: *local_secs,
                                repo_mtime: repo_secs,
                            },
                        );
                        // 同时把这个文件的所有上级文件夹标为「本地有更新」
                        let parts: Vec<&str> = key.split('/').collect();
                        let mut acc = String::new();
                        for seg in &parts[..parts.len().saturating_sub(1)] {
                            if !acc.is_empty() {
                                acc.push('/');
                            }
                            acc.push_str(seg);
                            result.updated_dirs.insert(acc.clone(), *local_secs);
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    result.errors += 1;
                    if result.error_sample.is_none() {
                        result.error_sample = Some(err);
                    }
                }
            }
        }
        progress(chunk_idx * 8 + chunk.len(), total);
    }

    let mut repo_paths: Vec<String> = tree.values().map(|f| f.path.clone()).collect();
    repo_paths.sort();
    result.local_fingerprint =
        local_state_fingerprint(&repo_paths, local_root, &local_upload_paths);
    result.repo_paths = repo_paths;
    result.local_upload_paths = local_upload_paths;
    Ok(result)
}
/// 「本地有更新」橙色小徽章（文件行和文件夹行都用它）
fn update_chip(ui: &mut egui::Ui, text: &str) -> egui::Response {
    egui::Frame::new()
        .fill(Color32::from_rgb(254, 243, 199))
        .stroke(egui::Stroke::new(1.0, Color32::from_rgb(245, 158, 11)))
        .corner_radius(egui::CornerRadius::same(9))
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(AMBER))
        })
        .inner
}

fn draw_project_card(ui: &mut egui::Ui, rep: &ScanReport, template_clicked: &mut bool) {
    let p = &rep.project;
    card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("识别结果：").size(13.5).color(TEXT_SUB));
            ui.label(RichText::new(p.kind.label()).size(13.5).strong().color(TEXT_MAIN));
            if let Some(v) = &p.version {
                ui.label(
                    RichText::new(format!(
                        "·  版本号 {}（来自 {}）",
                        v,
                        p.version_source.as_deref().unwrap_or("配置文件")
                    ))
                    .size(13.5)
                    .color(TEXT_MAIN),
                );
            } else {
                ui.label(
                    RichText::new("·  没有读到版本号")
                        .size(13.5)
                        .color(TEXT_SUB),
                );
            }
            ui.label(
                RichText::new(format!("·  建议仓库名 {}", p.suggested_repo_name))
                    .size(13.5)
                    .color(TEXT_MAIN),
            );
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if p.has_readme {
                chip_plain(ui, GREEN_SOFT, GREEN, "✓ 已有 README");
            } else {
                chip_plain(ui, AMBER_SOFT, AMBER, "○ 没有 README");
            }
            if p.has_license {
                chip_plain(ui, GREEN_SOFT, GREEN, "✓ 已有 LICENSE");
            } else {
                chip_plain(ui, AMBER_SOFT, AMBER, "○ 没有 LICENSE");
            }
            if p.has_gitignore {
                chip_plain(ui, GREEN_SOFT, GREEN, "✓ 已有 .gitignore");
            } else {
                chip_plain(ui, AMBER_SOFT, AMBER, "○ 没有 .gitignore（发布时自动生成）");
            }
            if p.has_git {
                chip_plain(ui, ACCENT_SOFT, ACCENT, "已是 Git 仓库");
            }
        });
        if !p.has_readme || !p.has_license || !p.has_gitignore {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(ghost_button("一键生成缺失的模板文件", 200.0))
                    .on_hover_text("在当前软件文件夹里补齐缺失的 README.md、LICENSE（MIT）和 .gitignore；已经存在的文件不会被覆盖，生成后会自动重新扫描")
                    .clicked()
                {
                    *template_clicked = true;
                }
                ui.label(
                    RichText::new("自动补齐 README.md / LICENSE（MIT）/ .gitignore；已有文件不会覆盖，生成后自动重新扫描")
                        .size(12.0)
                        .color(TEXT_SUB),
                );
            });
        }
    });
}

fn draw_tabs(
    ui: &mut egui::Ui,
    tab: &mut Tab,
    rep: &ScanReport,
    has_marks: bool,
    actions: &mut Vec<Action>,
) {
    ui.horizontal(|ui| {
        let must_n = rep.upload.iter().filter(|f| f.must).count();
        let opt_n = rep.upload.len() - must_n;
        tab_button(
            ui,
            tab,
            Tab::Upload,
            &format!("将上传  {}", must_n),
        );
        tab_button(
            ui,
            tab,
            Tab::Optional,
            &format!("可上传  {}", opt_n),
        );
        tab_button(
            ui,
            tab,
            Tab::Skipped,
            &format!("已跳过  {}", rep.skipped_files),
        );
        tab_button(
            ui,
            tab,
            Tab::Notice,
            &format!("需注意  {}", rep.notice_count()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if mini_btn(ui, "导入 AI 清单…", ACCENT, ACCENT_BORDER)
                .on_hover_text("把 AI 帮你整理的上传清单导进来：清单里列出的文件会自动标成「必须上传」，进入「将上传」")
                .clicked()
            {
                actions.push(Action::OpenImportPanel);
            }
            if has_marks {
                if mini_btn(ui, "清除全部标记", TEXT_SUB, CARD_HOVER_BORDER)
                    .on_hover_text("取消所有的「必须上传」和「手动排除」，恢复默认的自动标记")
                    .clicked()
                {
                    actions.push(Action::ClearAll);
                }
            } else {
                ui.label(
                    RichText::new("带 ★ 的是自动标记的必须上传")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            }
        });
    });
}

fn tab_button(ui: &mut egui::Ui, tab: &mut Tab, this: Tab, label: &str) {
    let selected = *tab == this;
    let text = if selected {
        RichText::new(label)
            .size(14.0)
            .strong()
            .color(Color32::WHITE)
    } else {
        RichText::new(label).size(14.0).color(TEXT_MAIN)
    };
    let fill = if selected { ACCENT } else { Color32::WHITE };
    let stroke = if selected {
        egui::Stroke::new(1.0, ACCENT_DARK)
    } else {
        egui::Stroke::new(1.0, CARD_BORDER)
    };
    let btn = egui::Button::new(text)
        .fill(fill)
        .stroke(stroke)
        .corner_radius(egui::CornerRadius::same(19))
        .min_size(egui::vec2(118.0, 36.0));
    if ui.add(btn).clicked() {
        *tab = this;
    }
}

/// 列表行里的小按钮（必须上传 / 排除 / 恢复上传……）
fn mini_btn(ui: &mut egui::Ui, text: &str, fg: Color32, border: Color32) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(12.0).strong().color(fg))
            .fill(Color32::WHITE)
            .stroke(egui::Stroke::new(1.0, border))
            .corner_radius(egui::CornerRadius::same(8))
            .min_size(egui::vec2(0.0, 27.0)),
    )
}

fn draw_lists(ui: &mut egui::Ui, tab: Tab, rep: &ScanReport, actions: &mut Vec<Action>) {
    let h = (ui.available_height() - 4.0).max(160.0);
    egui::ScrollArea::vertical()
        .id_salt("scan-list")
        .max_height(h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            match tab {
                Tab::Upload => draw_must_list(ui, rep, actions),
                Tab::Optional => draw_optional_list(ui, rep, actions),
                Tab::Skipped => draw_skipped_list(ui, rep, actions),
                Tab::Notice => draw_notice_list(ui, rep, actions),
            }
        });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListKind {
    Must,
    Optional,
}

/// 把文件按所在文件夹分组显示；文件夹标题行右侧带「上传 / 排除」按钮（对整个文件夹操作）
fn draw_grouped_files(
    ui: &mut egui::Ui,
    files: &[&FileEntry],
    salt: &str,
    kind: ListKind,
    actions: &mut Vec<Action>,
    mut row: impl FnMut(&mut egui::Ui, &FileEntry, &mut Vec<Action>),
) {
    let mut groups: BTreeMap<&str, Vec<&FileEntry>> = BTreeMap::new();
    for f in files {
        let dir = match f.rel.rsplit_once('/') {
            Some((d, _)) => d,
            None => "",
        };
        groups.entry(dir).or_default().push(f);
    }
    for (dir, group) in &groups {
        let bytes: u64 = group.iter().map(|f| f.size).sum();
        let title = if dir.is_empty() {
            "直接放在文件夹里".to_string()
        } else {
            format!("{}/", dir)
        };
        let id = ui.make_persistent_id(("ghpub-group", salt, *dir));
        let state =
            egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, true);
        let header = state.show_header(ui, |ui| {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{}   （{} 个文件 · {}）",
                    title,
                    group.len(),
                    format_size(bytes)
                ))
                .size(14.0)
                .color(TEXT_MAIN),
            );
            if !dir.is_empty() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if mini_btn(ui, "排除", TEXT_SUB, CARD_BORDER)
                        .on_hover_text(format!(
                            "整个「{}/」文件夹都不上传（里面的文件移到「已跳过」）",
                            dir
                        ))
                        .clicked()
                    {
                        actions.push(Action::SetExcluded(dir.to_string()));
                    }
                    if kind == ListKind::Must {
                        if mini_btn(ui, "取消必须上传", ACCENT, ACCENT_BORDER)
                            .on_hover_text(format!(
                                "取消整个「{}/」文件夹的必须上传，里面的文件会回到「可上传」",
                                dir
                            ))
                            .clicked()
                        {
                            actions.push(Action::ClearMust(dir.to_string()));
                        }
                    } else if kind == ListKind::Optional
                        && mini_btn(ui, "上传", ACCENT, ACCENT_BORDER)
                            .on_hover_text(format!(
                                "把整个「{}/」文件夹标成必须上传，归到「将上传」页（不会自动跳转）",
                                dir
                            ))
                            .clicked()
                    {
                        actions.push(Action::SetMust(dir.to_string()));
                    }
                });
            }
        });
        header.body(|ui| {
            for f in group {
                row(ui, f, actions);
            }
        });
    }
}

/// 「将上传」页：只放标了「必须上传」的文件（软件自动标记的核心文件 + 从已跳过里手动加进来的）
fn draw_must_list(ui: &mut egui::Ui, rep: &ScanReport, actions: &mut Vec<Action>) {
    let must_files: Vec<&FileEntry> = rep.upload.iter().filter(|f| f.must).collect();
    ui.add_space(4.0);
    ui.label(
        RichText::new("这里只有「必须上传」的文件：带「★ 必须上传（自动）」的是软件自动认定的项目核心文件（README、LICENSE、Cargo.toml / package.json 等清单）；带「★ 必须上传」的是你手动加进来的（在「可上传」里点「上传」，或在「已跳过」里点「必须上传」）。它们一定会进仓库。")
            .size(12.0)
            .color(TEXT_SUB),
    );
    ui.add_space(4.0);
    if must_files.is_empty() {
        ui.add_space(8.0);
        ui.label(
            RichText::new("暂时没有必须上传的文件。其他要上传的源码都在「可上传」里；想让某个被跳过的文件也必传，去「已跳过」里点「必须上传」。")
                .size(13.5)
                .color(TEXT_SUB),
        );
    } else {
        draw_grouped_files(
            ui,
            &must_files,
            "must-dir",
            ListKind::Must,
            actions,
            |ui, f, actions| {
                let name = f.rel.rsplit_once('/').map(|(_, n)| n).unwrap_or(&f.rel);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(name).size(13.5).color(TEXT_MAIN));
                    let (badge, tip) = if f.auto {
                        (
                            "★ 必须上传（自动）",
                            "软件自动把它认定为项目核心文件，标成必须上传；不需要你手动点",
                        )
                    } else {
                        (
                            "★ 必须上传",
                            "你手动标记为必须上传的文件（来自「可上传」或「已跳过」）",
                        )
                    };
                    if f.auto {
                        chip_green(ui, badge).on_hover_text(tip);
                    } else {
                        chip_plain(ui, ACCENT_SOFT, ACCENT, badge).on_hover_text(tip);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format_size(f.size))
                                .size(12.5)
                                .color(TEXT_SUB),
                        );
                        if mini_btn(ui, "排除", TEXT_SUB, CARD_BORDER)
                            .on_hover_text("不上传这个文件（以后扫描也会记住）")
                            .clicked()
                        {
                            actions.push(Action::SetExcluded(f.rel.clone()));
                        }
                        let tip = if f.auto {
                            "取消软件自动加的标记：它会降回「可上传」，重新扫描也会记住"
                        } else {
                            "取消标记：它会退回「可上传」（重新扫描也会记住）"
                        };
                        if mini_btn(ui, "取消必须上传", ACCENT, ACCENT_BORDER)
                            .on_hover_text(tip)
                            .clicked()
                        {
                            actions.push(Action::ClearMust(f.rel.clone()));
                        }
                    });
                });
            },
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new("以上文件会原样上传到 GitHub 仓库。点「取消必须上传」会让它退回「可上传」；文件夹标题右边也有「取消必须上传」（整个文件夹退回「可上传」）和「排除」（整个文件夹都不上传）。")
                .size(12.0)
                .color(TEXT_SUB),
        );
    }

    // .gitignore 预览（放在「将上传」页底部：这页文件少，不用滚很久就能看到）
    ui.add_space(8.0);
    draw_gitignore_preview(ui, rep);
}

/// 「可上传」页：候选文件（不会自动上传，点「上传」或导入 AI 清单才会进「将上传」）
fn draw_optional_list(ui: &mut egui::Ui, rep: &ScanReport, actions: &mut Vec<Action>) {
    let opt_files: Vec<&FileEntry> = rep.upload.iter().filter(|f| !f.must).collect();
    ui.add_space(4.0);
    ui.label(
        RichText::new("这里只是「可上传」的候选文件，默认不会上传。点「上传」才会把它（或整个文件夹）标成必须上传、归到「将上传」页（不会自动跳转）；点「排除」就不上传它。不确定选哪些？点上方「导入 AI 清单…」，让 AI 给你一份清单。")
            .size(12.0)
            .color(TEXT_SUB),
    );
    ui.add_space(4.0);
    if opt_files.is_empty() {
        ui.add_space(8.0);
        ui.label(
            RichText::new("没有可上传的文件，将上传的文件都是「必须上传」。")
                .size(13.5)
                .color(TEXT_SUB),
        );
        return;
    }
    draw_grouped_files(
        ui,
        &opt_files,
        "opt-dir",
        ListKind::Optional,
        actions,
        |ui, f, actions| {
            let name = f.rel.rsplit_once('/').map(|(_, n)| n).unwrap_or(&f.rel);
            ui.horizontal(|ui| {
                ui.label(RichText::new(name).size(13.5).color(TEXT_MAIN));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format_size(f.size))
                            .size(12.5)
                            .color(TEXT_SUB),
                    );
                    if mini_btn(ui, "排除", TEXT_SUB, CARD_BORDER)
                        .on_hover_text("不上传这个文件（以后扫描也会记住）")
                        .clicked()
                    {
                        actions.push(Action::SetExcluded(f.rel.clone()));
                    }
                    if mini_btn(ui, "上传", ACCENT, ACCENT_BORDER)
                        .on_hover_text(
                            "把它标成必须上传，归到「将上传」页（不会自动跳转，以后扫描也会记住）",
                        )
                        .clicked()
                    {
                        actions.push(Action::SetMust(f.rel.clone()));
                    }
                });
            });
        },
    );
    ui.add_space(4.0);
    ui.label(
        RichText::new(
            "以上候选文件目前不会上传；只有点「上传」加入「将上传」后才会进 GitHub 仓库。",
        )
        .size(12.0)
        .color(TEXT_SUB),
    );
}

fn draw_gitignore_preview(ui: &mut egui::Ui, rep: &ScanReport) {
    let gi = generate_gitignore(rep);
    let has_gi = rep.project.has_gitignore;
    let title = if has_gi {
        "软件默认生成的 .gitignore（预览，仅供参考）"
    } else {
        "将自动生成的 .gitignore（预览）"
    };
    egui::CollapsingHeader::new(
        RichText::new(title)
            .size(14.0)
            .color(TEXT_MAIN),
    )
    .id_salt("gitignore-preview")
    .default_open(false)
    .show(ui, |ui| {
        ui.label(
            RichText::new(if has_gi {
                "你的文件夹里已经有 .gitignore，发布时会使用你现有的文件，不会用下面这份内容覆盖它。"
            } else {
                "发布时会把下面这份内容作为 .gitignore 放进仓库；你的文件夹里现在没有它，软件会自动生成一份一起上传。"
            })
                .size(12.0)
                .color(TEXT_SUB),
        );
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(SOFT_BG)
            .stroke(egui::Stroke::new(1.0, CARD_BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                for line in gi.lines() {
                    let color = if line.trim_start().starts_with('#') {
                        TEXT_SUB
                    } else {
                        TEXT_MAIN
                    };
                    ui.label(RichText::new(line).size(12.0).color(color).monospace());
                }
            });
    });
}

fn draw_skipped_list(ui: &mut egui::Ui, rep: &ScanReport, actions: &mut Vec<Action>) {
    ui.add_space(2.0);
    ui.label(
        RichText::new("下面这些是「已跳过」、不会上传的内容：可能是软件自动排除的（编译产物可以重新生成，exe / msi 这类发布成品留到 Release 单独上传），也可能是你手动排除的。想让某个被跳过的文件进仓库，可以点右边的「必须上传」，它会归到「将上传」页（不会自动跳转）；过大的文件、版本控制目录和快捷方式不能强制上传。")
            .size(12.5)
            .color(TEXT_SUB),
    );
    ui.add_space(4.0);
    if rep.skipped.is_empty() {
        ui.label(
            RichText::new("没有跳过任何内容。")
                .size(13.5)
                .color(TEXT_SUB),
        );
        return;
    }
    for s in &rep.skipped {
        let manual = s.reason == SkipReason::UserExcluded;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(if s.is_dir {
                    format!("{}/", s.rel)
                } else {
                    s.rel.clone()
                })
                .size(13.5)
                .color(TEXT_MAIN),
            );
            if manual {
                chip_plain(ui, SOFT_BG, TEXT_SUB, "你手动排除了它");
            } else {
                chip_plain(ui, SOFT_BG, TEXT_SUB, "自动标记为已跳过");
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let detail = if manual {
                    if s.is_dir {
                        format!("{} 个文件 · {}", s.files, format_size(s.size))
                    } else {
                        format_size(s.size)
                    }
                } else if s.is_dir {
                    format!(
                        "{} · {} 个文件 · {}",
                        s.reason.label(),
                        s.files,
                        format_size(s.size)
                    )
                } else {
                    format!("{} · {}", s.reason.label(), format_size(s.size))
                };
                ui.label(RichText::new(detail).size(12.5).color(TEXT_SUB));
                match s.reason {
                    SkipReason::UserExcluded => {
                        if mini_btn(ui, "恢复上传", ACCENT, ACCENT_BORDER)
                            .on_hover_text("取消排除，恢复软件原来的自动分类")
                            .clicked()
                        {
                            actions.push(Action::ClearExcluded(s.rel.clone()));
                        }
                    }
                    SkipReason::TooLarge | SkipReason::VersionControl | SkipReason::Link => {}
                    _ => {
                        let label = if s.is_dir {
                            "必须上传整个文件夹"
                        } else {
                            "必须上传"
                        };
                        if mini_btn(ui, label, ACCENT, ACCENT_BORDER)
                            .on_hover_text("强制把它放进「将上传」，以后扫描也会记住")
                            .clicked()
                        {
                            actions.push(Action::SetMust(s.rel.clone()));
                        }
                    }
                }
            });
        });
    }
}

fn draw_notice_list(ui: &mut egui::Ui, rep: &ScanReport, actions: &mut Vec<Action>) {
    if rep.notice_count() == 0 {
        ui.add_space(14.0);
        ui.label(
            RichText::new("没有需要注意的问题，可以放心继续。")
                .size(14.0)
                .color(GREEN),
        );
        return;
    }
    ui.add_space(2.0);
    // 把当前这些注意事项整理成一份提示词，交给 AI 智能体帮忙添加或修改相关文件
    notice_frame(ACCENT_SOFT, ACCENT_BORDER).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("让 AI 帮你处理")
                    .size(13.5)
                    .strong()
                    .color(ACCENT),
            );
            ui.label(
                RichText::new("根据下面列出的注意事项生成一份提示词，发给 AI 智能体后，它可以帮你补全缺失文件，或修改出现问题的文件。")
                    .size(12.5)
                    .color(TEXT_MAIN),
            );
        });
        ui.add_space(5.0);
        if ui
            .add(primary_button("生成 AI 处理提示词", 176.0))
            .on_hover_text("打开提示词窗口，可以先查看或修改，再一键复制发给 AI 智能体")
            .clicked()
        {
            actions.push(Action::OpenNoticeAiPrompt);
        }
    });
    ui.add_space(8.0);
    if !rep.blocked.is_empty() {
        ui.label(
            RichText::new("已自动排除的敏感文件（不会上传）")
                .size(13.5)
                .strong()
                .color(RED),
        );
        ui.add_space(2.0);
        for b in &rep.blocked {
            notice_frame(RED_SOFT, RED_BORDER).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&b.rel).size(13.5).strong().color(TEXT_MAIN));
                    ui.label(
                        RichText::new(format!("· {} · {}", b.why, format_size(b.size)))
                            .size(12.5)
                            .color(RED),
                    );
                });
            });
            ui.add_space(5.0);
        }
        ui.label(
            RichText::new("密钥 / 凭据类文件出于安全考虑不会上传，也不能设为必须上传。")
                .size(12.0)
                .color(TEXT_SUB),
        );
        ui.add_space(6.0);
    }
    if !rep.warnings.is_empty() {
        ui.add_space(2.0);
        ui.label(RichText::new("提醒").size(13.5).strong().color(TEXT_MAIN));
        ui.add_space(2.0);
        for w in &rep.warnings {
            let (fg, fill, border, tag) = match w.level {
                WarnLevel::Danger => (RED, RED_SOFT, RED_BORDER, "危险"),
                WarnLevel::Warn => (AMBER, AMBER_SOFT, AMBER_BORDER, "提醒"),
                WarnLevel::Info => (ACCENT, ACCENT_SOFT, ACCENT_BORDER, "提示"),
            };
            // 这条提醒如果是针对某个「将上传」的文件，可以一键把它排除掉
            let is_uploaded_file = !w.path.is_empty() && rep.upload.iter().any(|f| f.rel == w.path);
            notice_frame(fill, border).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("【{}】", tag))
                            .size(13.0)
                            .strong()
                            .color(fg),
                    );
                    ui.label(RichText::new(&w.title).size(13.8).strong().color(TEXT_MAIN));
                    if !w.path.is_empty() {
                        ui.label(
                            RichText::new(format!("· {}", w.path))
                                .size(12.5)
                                .color(TEXT_SUB),
                        );
                    }
                });
                ui.label(RichText::new(&w.detail).size(13.0).color(TEXT_MAIN));
                if is_uploaded_file {
                    ui.add_space(4.0);
                    if mini_btn(ui, "把这个文件排除（不上传）", RED, RED_BORDER)
                        .on_hover_text("把它移到「已跳过」，以后扫描也会记住")
                        .clicked()
                    {
                        actions.push(Action::SetExcluded(w.path.clone()));
                    }
                }
            });
            ui.add_space(5.0);
        }
    }
    let _ = GREEN_BORDER;
}

// ---------------------------------------------------------------------------
// 导入 AI 清单
// ---------------------------------------------------------------------------

/// 第二步的「导入 AI 上传清单」弹出窗口内容：可以粘贴 AI 的回复，也可以选择 .txt 文件
fn draw_import_dialog(
    ui: &mut egui::Ui,
    paste: &mut String,
    rep: &ScanReport,
    notice: Option<&ImportNotice>,
    actions: &mut Vec<Action>,
) {
    ui.set_width(700.0);
    ui.label(
        RichText::new(format!(
            "清单里的路径要相对于这个软件文件夹：{}",
            rep.root.display()
        ))
        .size(12.5)
        .color(TEXT_SUB),
    );
    ui.label(
        RichText::new("格式：纯文本，每行一个文件路径（例如 src/main.rs），用 / 分隔；# 开头的行是备注。导入后，清单里的文件会标成「必须上传」进入「将上传」，别的文件不受影响。")
            .size(12.5)
            .color(TEXT_SUB),
    );
    ui.add_space(6.0);
    // 输入框高度固定，内容再长也只在框里滚动；按钮固定在下面，始终可见
    egui::Frame::new()
        .fill(Color32::WHITE)
        .stroke(egui::Stroke::new(1.0, CARD_BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(6, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical()
                .id_salt("import-paste-scroll")
                .max_height(150.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(paste)
                            .hint_text("把 AI 回复的清单粘贴到这里，或者点下面「从文件选择…」")
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .font(TextStyle::Monospace)
                            .frame(egui::Frame::NONE),
                    );
                });
        });
    ui.add_space(3.0);
    let line_count = paste.lines().count();
    ui.label(
        RichText::new(if line_count > 0 {
            format!(
                "当前共 {} 行；在输入框里用鼠标滚轮上下滚动查看，下面按钮固定不动。",
                line_count
            )
        } else {
            "可以直接按 Ctrl+V 粘贴；内容多时在输入框里用鼠标滚轮上下滚动查看，下面按钮固定不动。"
                .to_string()
        })
        .size(12.0)
        .color(TEXT_SUB),
    );

    if let Some(n) = notice {
        ui.add_space(6.0);
        draw_import_notice(ui, n, actions);
    }

    ui.add_space(8.0);
    ui.separator();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.add(primary_button("导入粘贴的清单", 150.0)).clicked() {
            actions.push(Action::ImportPaste);
        }
        if ui.add(ghost_button("从文件选择…", 118.0)).clicked() {
            actions.push(Action::PickImportFile);
        }
        if ui
            .add(ghost_button("复制询问 AI 的提示词", 188.0))
            .on_hover_text("复制一段可以直接发给 AI 的话，让 AI 按本软件能识别的格式输出清单")
            .clicked()
        {
            actions.push(Action::CopyAiPrompt);
        }
        if ui.add(ghost_button("关闭", 72.0)).clicked() {
            actions.push(Action::CloseImportPanel);
        }
    });
}

fn draw_import_notice(ui: &mut egui::Ui, note: &ImportNotice, actions: &mut Vec<Action>) {
    let (fill, border, fg) = match note.kind {
        NoticeKind::Good => (GREEN_SOFT, GREEN_BORDER, GREEN_STRONG),
        NoticeKind::Warn => (AMBER_SOFT, AMBER_BORDER, AMBER),
        NoticeKind::Bad => (RED_SOFT, RED_BORDER, RED),
    };
    notice_frame(fill, border).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&note.title).size(13.5).strong().color(fg));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if mini_btn(ui, "关闭提示", TEXT_SUB, CARD_BORDER).clicked() {
                    actions.push(Action::CloseImportNotice);
                }
            });
        });
        if !note.detail.is_empty() {
            ui.label(RichText::new(&note.detail).size(12.5).color(TEXT_MAIN));
        }
    });
}

/// 生成「需注意」事项的 AI 处理提示词：把当前扫描到的提醒和已自动排除的敏感文件
/// 整理成一段可以直接发给 AI 智能体的话，让它帮忙补全或修改相关文件。
fn notice_ai_prompt(rep: &ScanReport) -> String {
    use std::fmt::Write as _;
    let p = &rep.project;
    let mut s = String::new();
    s.push_str(
        "我在整理一个准备发布到 GitHub 的软件项目，软件扫描时发现了下面这些「需要注意」的事项。请你作为我的编程助手，根据项目的实际文件帮我添加或修改相关文件，解决这些注意事项。\n\n",
    );
    let _ = writeln!(s, "项目文件夹：{}", rep.root.display());
    let _ = writeln!(s, "项目类型：{}", p.kind.label());
    if let Some(v) = &p.version {
        let _ = writeln!(
            s,
            "当前版本：{}（来自 {}）",
            v,
            p.version_source.as_deref().unwrap_or("项目配置文件")
        );
    }
    let _ = writeln!(s, "建议仓库名：{}", p.suggested_repo_name);
    let yn = |b: bool| if b { "有" } else { "没有" };
    let _ = writeln!(
        s,
        "当前文件情况：README {}，LICENSE {}，.gitignore {}\n",
        yn(p.has_readme),
        yn(p.has_license),
        yn(p.has_gitignore)
    );

    if !rep.warnings.is_empty() {
        s.push_str("【提醒事项】\n");
        for (i, w) in rep.warnings.iter().enumerate() {
            let level = match w.level {
                WarnLevel::Danger => "危险",
                WarnLevel::Warn => "提醒",
                WarnLevel::Info => "提示",
            };
            let target = if w.path.is_empty() {
                "项目级提醒，没有具体文件".to_string()
            } else {
                format!("文件：{}", w.path)
            };
            let _ = writeln!(s, "{}. 【{}】{}（{}）", i + 1, level, w.title, target);
            let _ = writeln!(s, "   说明：{}", w.detail);
        }
        s.push('\n');
    }

    if !rep.blocked.is_empty() {
        s.push_str("【已自动排除的敏感文件（不会上传，也不能设为必须上传）】\n");
        for (i, b) in rep.blocked.iter().enumerate() {
            let _ = writeln!(
                s,
                "{}. {}（{}，{}）",
                i + 1,
                b.rel,
                b.why,
                format_size(b.size)
            );
        }
        s.push('\n');
    }

    s.push_str(
        "请你按下面要求处理：\n\
1. 先查看项目里实际存在的文件和目录结构；如果你看不到这些文件，请先让我把相关文件或目录列表发给你，不要凭空猜测。\n\
2. 对于缺少 README、LICENSE、.gitignore 之类的提示：根据项目的实际技术栈和内容补全对应文件，内容要真实、简洁，不要编造项目里不存在的功能。\n\
3. 对于包含疑似私钥、GitHub 令牌、本机绝对路径之类的提示：先检查对应文件，说明风险，再帮我改成安全、可以公开的写法；清理后不要在里面保留真实密钥、令牌或本机绝对路径，需要的话改成读取环境变量或配置示例（例如 .env.example）。\n\
4. 对于已自动排除的敏感文件：不要把它们改成会上传的文件，也不要建议把密钥、令牌或凭据提交到仓库；可以帮我清理本地敏感文件里不再需要的密钥，或确认 .gitignore 已经忽略这些文件。\n\
5. 对于不需要改文件就能处理的提示（例如「这个文件夹已经是 Git 仓库」），只需把需要注意的地方解释清楚，不要修改 .git 目录里的内容。\n\
6. 只修改或新增与这些注意事项相关的文件，不要改动无关的代码和配置；动手前先列出准备修改/新增哪些文件以及原因，完成后汇总实际改动。\n\
7. 不要执行 git push、创建 GitHub 仓库、上传或发布 Release，只帮我处理本地文件。",
    );
    s
}

/// 生成可以直接发给 AI 的提示词（自动带上当前软件文件夹路径）
fn ai_prompt(root: &Path) -> String {
    format!(
        "我在准备把一个软件上传到 GitHub，但我不熟悉哪些文件应该上传。请你帮我整理一份「GitHub 上传清单」。\n\n\
软件文件夹路径：{}\n\n\
请你按下面要求做：\n\
1. 先查看这个文件夹里实际存在的文件；如果你看不到这个文件夹，请先让我把文件夹或文件列表发给你，不要猜。\n\
2. 列出应该放进源码仓库的文件：源代码、项目配置/依赖清单（如 Cargo.toml、package.json）、构建脚本、说明文档、许可证、必要的小图标/截图/资源、GitHub Actions 配置等。\n\
3. 不要列出：target、node_modules、dist、build、__pycache__、.venv、.git、.idea、.vs 等构建/缓存/版本控制目录；不要列出 .log/.tmp/.bak 等临时文件；不要列出 .env、密钥、令牌、证书等敏感文件；不要列出 exe、dll、msi、zip、7z、视频等安装包/大文件（这些以后放 Release）。请遵守项目里的 .gitignore。\n\
4. 只写真实存在的文件；不确定的不要写。\n\n\
输出格式（必须严格遵守）：\n\
- 只输出纯文本，每行一个相对于软件文件夹根目录的文件路径，用 / 分隔，例如 src/main.rs\n\
- 不要写编号、不要用 Markdown 列表、不要加代码块、不要写解释或标题\n\
- 可以把所有应该上传的文件都列出来（包括核心文件），不用考虑去重",
        root.display()
    )
}

/// 读取用户选择的清单文件：支持 UTF-8（带/不带 BOM）和 Windows 记事本常见的 UTF-16
fn read_text_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("打开文件失败：{}", e))?;
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|_| "清单文件不是有效的 UTF-16 文本，请另存为 UTF-8 后重试。".into());
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|_| "清单文件不是有效的 UTF-16 文本，请另存为 UTF-8 后重试。".into());
    }
    let body = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        &bytes[..]
    };
    String::from_utf8(body.to_vec()).map_err(|_| {
        "清单文件不是 UTF-8 编码，请用记事本另存为 UTF-8，或者直接复制文字粘贴导入。".into()
    })
}

/// 去掉 Markdown 数字编号，例如 "1. src/main.rs" / "2) src/main.rs"
fn strip_number_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let rest = &s[i..];
    for sep in [". ", ") ", "、", "．"] {
        if let Some(r) = rest.strip_prefix(sep) {
            return Some(r);
        }
    }
    None
}

/// 解析清单文本：容忍注释、编号、Markdown 列表/代码块、反引号、引号、Windows 反斜杠和表格
fn parse_import_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in text.trim_start_matches('\u{feff}').lines() {
        let mut s = raw.trim();
        if s.is_empty() || s.starts_with("```") {
            continue;
        }
        // 行内注释（空白后的 #）
        if let Some(i) = s.find(" #").or_else(|| s.find("\t#")) {
            s = s[..i].trim();
        }
        if s.is_empty() || s.starts_with('#') || s.starts_with("//") {
            continue;
        }

        // Markdown 表格：只取第一列；跳过表头和分隔线
        if s.starts_with('|') {
            let cells: Vec<&str> = s.trim_matches('|').split('|').map(|c| c.trim()).collect();
            let first = cells.first().copied().unwrap_or("");
            let is_sep = !first.is_empty()
                && first.chars().all(|c| c == '-' || c == ':' || c == ' ')
                && cells
                    .iter()
                    .all(|c| c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '));
            let header_words = ["文件", "文件路径", "路径", "path", "file", "file path"];
            if is_sep || header_words.iter().any(|w| first.to_lowercase() == *w) {
                continue;
            }
            if first.is_empty() {
                continue;
            }
            s = first;
        }

        // 去掉列表符号 / 复选框 / 数字编号
        loop {
            let t = s.trim();
            let mut next: Option<&str> = None;
            for prefix in [
                "- [ ] ", "- [x] ", "- [X] ", "* [ ] ", "* [x] ", "[ ] ", "[x] ", "[X] ", "- ",
                "* ", "+ ", "• ",
            ] {
                if let Some(r) = t.strip_prefix(prefix) {
                    next = Some(r.trim());
                    break;
                }
            }
            if next.is_none() {
                next = strip_number_prefix(t).map(|r| r.trim());
            }
            match next {
                Some(r) if r != s => s = r,
                _ => break,
            }
        }

        // 去掉包裹路径的反引号 / 引号
        loop {
            let t = s.trim();
            let chars: Vec<char> = t.chars().collect();
            if chars.len() >= 2 {
                let a = chars[0];
                let b = *chars.last().unwrap();
                let paired =
                    (a == '`' && b == '`') || (a == '"' && b == '"') || (a == '\'' && b == '\'');
                if paired {
                    s = &t[a.len_utf8()..t.len() - b.len_utf8()];
                    continue;
                }
            }
            break;
        }

        let mut rel = Marks::normalize_rel(s);
        while let Some(rest) = rel.strip_prefix("./") {
            rel = rest.to_string();
        }
        if rel.is_empty() || rel == "." {
            continue;
        }
        if seen.insert(rel.to_lowercase()) {
            out.push(rel);
        }
    }
    out
}

/// 把清单里的路径和扫描结果对上号：只收集要设为「必须上传」的路径，并统计找不到/不能上传的项
fn plan_import(rep: &ScanReport, text: &str) -> ImportPlan {
    let mut plan = ImportPlan {
        add_must: Vec::new(),
        added_files: 0,
        already: 0,
        missing: Vec::new(),
        rejected: Vec::new(),
    };
    let paths = parse_import_list(text);
    let root_norm = rep
        .root
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let root_lower = root_norm.to_lowercase();
    let root_prefix = format!("{}/", root_lower);

    for p in paths {
        let mut rel = p.clone();
        let lower_p = p.to_lowercase();
        // 允许 AI 直接写绝对路径（只要在这个软件文件夹下面）
        if let Some(rest) = lower_p.strip_prefix(&root_prefix) {
            let cut = root_norm.len() + 1;
            if let Some(slice) = p.get(cut..) {
                if slice.to_lowercase() == rest {
                    rel = slice.to_string();
                }
            }
        }
        let rel = rel
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if rel.is_empty() || rel == "." {
            continue;
        }
        let lower = rel.to_lowercase();

        // 1) 已经在「可上传」或「将上传」里的文件
        if let Some(f) = rep.upload.iter().find(|f| f.rel.to_lowercase() == lower) {
            if f.must {
                plan.already += 1;
            } else {
                plan.add_must.push(f.rel.clone());
                plan.added_files += 1;
            }
            continue;
        }

        // 2) 被自动排除的敏感文件
        if let Some(b) = rep.blocked.iter().find(|b| b.rel.to_lowercase() == lower) {
            plan.rejected
                .push(format!("{}（{}，出于安全不会上传）", b.rel, b.why));
            continue;
        }

        // 3) 在「已跳过」列表里：普通跳过项可以强制上传，版本控制/超大/链接不行
        if let Some(s) = rep.skipped.iter().find(|s| s.rel.to_lowercase() == lower) {
            match s.reason {
                SkipReason::TooLarge | SkipReason::VersionControl | SkipReason::Link => {
                    plan.rejected
                        .push(format!("{}（{}）", s.rel, s.reason.label()));
                }
                _ => {
                    plan.add_must.push(s.rel.clone());
                    plan.added_files += if s.is_dir { s.files } else { 1 };
                }
            }
            continue;
        }

        // 4) 路径位于某个被整体跳过的文件夹里
        let mut skipped_parent: Option<&scanner::SkipEntry> = None;
        for s in &rep.skipped {
            if s.is_dir {
                let pref = format!("{}/", s.rel.to_lowercase());
                if lower.starts_with(&pref)
                    && skipped_parent.map_or(true, |cur| s.rel.len() > cur.rel.len())
                {
                    skipped_parent = Some(s);
                }
            }
        }
        if let Some(s) = skipped_parent {
            plan.rejected.push(format!(
                "{}（在已跳过的 {}/ 文件夹里：{}）",
                rel,
                s.rel,
                s.reason.label()
            ));
            continue;
        }

        // 5) 清单里写的是整个文件夹（例如 src 或 assets/），或者扫描没覆盖到的路径
        let joined = rep.root.join(&rel);
        if joined.exists() {
            let lower_first = rel.to_lowercase();
            if lower_first == ".git" || lower_first.starts_with(".git/") {
                plan.rejected.push(format!("{}（版本控制目录不上传）", rel));
                continue;
            }
            let actual = actual_rel(&rep.root, &joined).unwrap_or_else(|| rel.clone());
            if joined.is_dir() {
                let pref = format!("{}/", actual.to_lowercase());
                let count = rep
                    .upload
                    .iter()
                    .filter(|f| f.rel.to_lowercase().starts_with(&pref))
                    .count();
                plan.add_must.push(actual);
                plan.added_files += count;
            } else {
                let size = std::fs::metadata(&joined).map(|m| m.len()).unwrap_or(0);
                if size >= scanner::HARD_LIMIT {
                    plan.rejected.push(format!("{}（超过 100MB 上限）", actual));
                } else {
                    plan.add_must.push(actual);
                    plan.added_files += 1;
                }
            }
            continue;
        }

        plan.missing.push(rel);
    }
    plan
}

/// 把磁盘上的路径转回相对于软件文件夹的实际路径（修正大小写）
fn actual_rel(root: &Path, path: &Path) -> Option<String> {
    let r = std::fs::canonicalize(root).ok()?;
    let p = std::fs::canonicalize(path).ok()?;
    let rel = p.strip_prefix(&r).ok()?;
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn preview_items(items: &[String]) -> String {
    let head: Vec<&str> = items.iter().take(3).map(|s| s.as_str()).collect();
    if items.len() > 3 {
        format!("{} 等 {} 项", head.join("、"), items.len())
    } else {
        head.join("、")
    }
}

fn notice_from_plan(plan: &ImportPlan) -> ImportNotice {
    let title = if !plan.add_must.is_empty() {
        format!(
            "已按清单把 {} 个文件加入「将上传」",
            plan.added_files.max(plan.add_must.len())
        )
    } else if plan.already > 0 {
        "清单里的文件都已经在「将上传」里了".to_string()
    } else {
        "清单里没有找到可以加入「将上传」的文件".to_string()
    };
    let mut parts: Vec<String> = Vec::new();
    if plan.already > 0 && !plan.add_must.is_empty() {
        parts.push(format!(
            "另有 {} 个本来就在「将上传」里，没有重复添加",
            plan.already
        ));
    }
    if !plan.missing.is_empty() {
        parts.push(format!(
            "{} 个路径在当前文件夹里找不到：{}",
            plan.missing.len(),
            preview_items(&plan.missing)
        ));
    }
    if !plan.rejected.is_empty() {
        parts.push(format!(
            "{} 项已忽略：{}",
            plan.rejected.len(),
            preview_items(&plan.rejected)
        ));
    }
    let clean = plan.missing.is_empty() && plan.rejected.is_empty();
    let kind = if clean && (!plan.add_must.is_empty() || plan.already > 0) {
        NoticeKind::Good
    } else if !plan.add_must.is_empty() || plan.already > 0 {
        NoticeKind::Warn
    } else {
        NoticeKind::Bad
    };
    ImportNotice {
        kind,
        title,
        detail: parts.join("；"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_root_for_repo_does_not_cross_match_similar_repo_names() {
        let base = std::env::temp_dir().join(format!("ghpub_link_repo_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let win = base.join("PalmDeck-Windows");
        std::fs::create_dir_all(&win).unwrap();
        store::write_repo_marker_if_needed(&win, "Allezs/PalmDeck-Windows", "", "main").unwrap();
        assert_eq!(
            current_local_root_for_repo(&win, "Allezs/PalmDeck-Windows", Some("PalmDeck"), "PalmDeck"),
            Some(win.clone())
        );
        assert_eq!(
            current_local_root_for_repo(&win, "Allezs/PalmDeck-Android", Some("PalmDeck"), "PalmDeck"),
            None
        );
        // 没有识别文件时按文件夹名精确匹配，也不能被公共前缀带偏
        std::fs::remove_file(win.join(store::REPO_MARKER_FILE)).unwrap();
        assert_eq!(
            current_local_root_for_repo(&win, "Allezs/PalmDeck-Windows", Some("PalmDeck"), ""),
            Some(win.clone())
        );
        assert_eq!(
            current_local_root_for_repo(&win, "Allezs/PalmDeck-Android", Some("PalmDeck"), ""),
            None
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn repo_name_key_ignores_spaces_and_dashes() {
        assert_eq!(
            repo_name_key("OneClick-App-Switch"),
            repo_name_key("OneClick App Switch")
        );
        assert_eq!(
            repo_name_key("GitHub 一键发布"),
            repo_name_key("github一键发布")
        );
    }

    #[test]
    fn fingerprint_detects_new_local_file() {
        let root = std::env::temp_dir().join(format!("ghpub_fp_new_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.py"), "print(1)\n").unwrap();
        let fp1 = local_state_fingerprint(&[], &root, &[]);
        std::fs::write(root.join("new_file.py"), "print(2)\n").unwrap();
        let fp2 = local_state_fingerprint(&[], &root, &[]);
        assert_ne!(fp1, fp2);
        // 再算一次没变化，指纹应该稳定
        let fp3 = local_state_fingerprint(&[], &root, &[]);
        assert_eq!(fp2, fp3);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn edit_compare_cache_key_normalizes_repo_and_branch() {
        assert_eq!(
            edit_compare_key("Allezs/RepoPilot", "main"),
            edit_compare_key("allezs/repopilot", "MAIN")
        );
        assert_ne!(
            edit_compare_key("Allezs/RepoPilot", "main"),
            edit_compare_key("Allezs/RepoPilot", "dev")
        );
    }

    #[test]
    fn compare_cache_is_reused_only_when_local_folder_unchanged() {
        let root = std::env::temp_dir().join(format!("ghpub_cmp_cache_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.py"), "print(1)\n").unwrap();
        let cmp = EditCompareResult {
            repo_full: "Allezs/RepoPilot".to_string(),
            local_root: root.clone(),
            local_fingerprint: local_state_fingerprint(&[], &root, &[]),
            ..Default::default()
        };
        assert!(compare_result_is_fresh(&cmp, &root));
        std::fs::write(root.join("new_file.py"), "print(2)\n").unwrap();
        assert!(!compare_result_is_fresh(&cmp, &root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn beijing_time_format() {
        assert_eq!(format_unix_time_beijing(0), "1970-01-01 08:00");
        assert_eq!(format_unix_time_beijing(1798452000), "2026-12-28 18:00");
    }

    #[test]
    fn account_name_truncates_at_six_chars() {
        assert_eq!(shorten_account_name("71x11", 6), "71x11");
        assert_eq!(shorten_account_name("123456", 6), "123456");
        assert_eq!(shorten_account_name("1234567", 6), "123456...");
        assert_eq!(
            shorten_account_name("中文名字超过六个字符", 6),
            "中文名字超过..."
        );
    }

    #[test]
    fn history_path_shortening_keeps_head_and_tail() {
        // 用拼接方式构造盘符路径，避免测试代码里出现真实本机绝对路径。
        let drive = "E:";
        let demo = format!("{drive}\\Demo");
        assert_eq!(shorten_middle_path(&demo, 64), demo);
        let long = format!(
            "{drive}\\Projects\\VeryLongProjectFolder\\src\\nested\\more\\deep\\repo\\Demo"
        );
        let short = shorten_middle_path(&long, 24);
        assert!(short.contains('…'));
        assert!(short.starts_with(&format!("{drive}\\")));
        assert!(short.ends_with("Demo"));
        assert!(short.chars().map(path_char_units).sum::<usize>() <= 24);
        let chinese =
            format!("{drive}\\项目资料\\这是一个名字特别特别长的软件项目文件夹\\子目录\\最终软件");
        let short_cn = shorten_middle_path(&chinese, 30);
        assert!(short_cn.contains('…'));
        assert!(short_cn.chars().map(path_char_units).sum::<usize>() <= 30);
    }

    #[test]
    fn release_title_follows_previous_release_name() {
        assert_eq!(
            release_title_from_previous("GitHub一键发布 v0.29.5", "v0.29.5", "v0.30.0").as_deref(),
            Some("GitHub一键发布 v0.30.0")
        );
        assert_eq!(
            release_title_from_previous("我的软件 0.29.5", "v0.29.5", "v0.30.0").as_deref(),
            Some("我的软件 v0.30.0")
        );
        assert_eq!(
            release_title_from_previous("自定义 名称 V0.29.5", "v0.29.5", "v0.29.6").as_deref(),
            Some("自定义 名称 v0.29.6")
        );
        // 上次标题没有版本号：保留原标题名称再拼新版本号
        assert_eq!(
            release_title_from_previous("GitHub一键发布", "v0.29.5", "v0.30.0").as_deref(),
            Some("GitHub一键发布 v0.30.0")
        );
        // 上次标题带额外文字：只去掉版本号，其他保留
        assert_eq!(
            release_title_from_previous("GitHub一键发布 v0.29.5 正式版", "v0.29.5", "v0.30.0")
                .as_deref(),
            Some("GitHub一键发布 正式版 v0.30.0")
        );
        // 上次标题只有版本号，没有可参考的名称
        assert_eq!(
            release_title_from_previous("v0.29.5", "v0.29.5", "v0.30.0"),
            None
        );
        assert_eq!(release_title_from_previous("", "v0.29.5", "v0.30.0"), None);
    }

    #[test]
    fn import_parser_is_forgiving() {
        let text = r#"
# AI 上传清单
```text
- `src/main.rs`
- [x] "Cargo.toml"
1. assets/icon.png
2) docs\使用说明.md  # 说明文档
| 文件 | 原因 |
| --- | --- |
| demo.exe | 发布程序 |
SRC\MAIN.RS
```
"#;
        let got = parse_import_list(text);
        assert_eq!(
            got,
            vec![
                "src/main.rs",
                "Cargo.toml",
                "assets/icon.png",
                "docs/使用说明.md",
                "demo.exe",
            ]
        );
    }

    #[test]
    fn import_plan_marks_only_listed_files() {
        let root = std::env::temp_dir().join(format!("ghpub_import_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src").join("main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("src").join("lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(root.join("assets").join("icon.png"), [1u8, 2, 3]).unwrap();
        std::fs::write(root.join("demo.exe"), b"MZ").unwrap();

        let rep = scanner::scan_with(&root, &Marks::default()).unwrap();
        assert!(rep.upload.iter().any(|f| f.rel == "src/main.rs" && !f.must));
        assert!(rep.upload.iter().any(|f| f.rel == "src/lib.rs" && !f.must));
        let abs = root.join("assets").join("icon.png").display().to_string();
        let text = format!(
            "# 清单\nCargo.toml\n- src/main.rs\n1. demo.exe\n{}\nnot/exist.txt\n",
            abs
        );
        let plan = plan_import(&rep, &text);
        assert!(plan.add_must.contains(&"src/main.rs".to_string()));
        assert!(plan.add_must.contains(&"demo.exe".to_string()));
        assert!(plan.add_must.contains(&"assets/icon.png".to_string()));
        assert!(!plan.add_must.contains(&"src/lib.rs".to_string()));
        assert!(plan.already >= 1);
        assert_eq!(plan.missing, vec!["not/exist.txt".to_string()]);

        let mut store = Store::default();
        for rel in &plan.add_must {
            store.set_must(&root, rel, true);
        }
        let rep2 = scanner::scan_with(&root, &store.marks_for(&root)).unwrap();
        let must: HashSet<&str> = rep2
            .upload
            .iter()
            .filter(|f| f.must)
            .map(|f| f.rel.as_str())
            .collect();
        assert!(must.contains("Cargo.toml"));
        assert!(must.contains("src/main.rs"));
        assert!(must.contains("assets/icon.png"));
        assert!(must.contains("demo.exe"));
        assert!(!must.contains("src/lib.rs"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn release_assets_and_notes() {
        assert!(is_release_asset("OneClick App Switch.exe"));
        assert!(is_release_asset("dist/app.zip"));
        assert!(is_release_asset("安装包.msi"));
        assert!(is_release_asset("app.tar.gz"));
        assert!(!is_release_asset("app.dll"));
        assert!(!is_release_asset("README.md"));
        assert!(!is_release_asset("src/main.rs"));

        let root = std::env::temp_dir().join(format!("ghpub_release_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("更新日志.txt"),
            "[1.0.0] - 2026-01-01\n- 第一版\n\n[1.0.1] - 2026-02-01\n- 修复一些问题\n\n[1.0.2] - 2026-03-01\n- 新版本\n",
        )
        .unwrap();
        let notes = default_release_notes(&root, "1.0.1");
        assert!(notes.contains("[1.0.1]"));
        assert!(notes.contains("修复一些问题"));
        assert!(!notes.contains("第一版"));
        assert!(!notes.contains("新版本"));
        let fallback = default_release_notes(&root, "9.9.9");
        assert!(fallback.contains("v9.9.9"));

        // 兼容《掌控 / PalmDeck》这类“=电脑端 vX / 安卓端 vY（日期）”格式
        let root2 = std::env::temp_dir().join(format!("ghpub_release_multi_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root2);
        std::fs::create_dir_all(&root2).unwrap();
        std::fs::write(
            root2.join("更新日志.txt"),
            "掌控 / PalmDeck 更新日志\n=电脑端 v1.27.18 / 安卓端 v1.31.22（2027-01-02）\n----------------------------------------------------------------\n修复隐藏启动问题。\n\n\n=电脑端 v1.27.17 / 安卓端 v1.31.22（2027-01-02）\n----------------------------------------------------------------\n旧版本内容。\n",
        )
        .unwrap();
        let multi_notes = default_release_notes(&root2, "1.27.18");
        assert!(multi_notes.contains("=电脑端 v1.27.18"));
        assert!(multi_notes.contains("修复隐藏启动问题"));
        assert!(!multi_notes.contains("旧版本内容"));
        let android_notes = default_release_notes(&root2, "1.31.22");
        assert!(android_notes.contains("修复隐藏启动问题"));
        assert!(!android_notes.contains("旧版本内容"));
        let no_partial = default_release_notes(&root2, "1.27.1");
        assert!(no_partial.contains("发布 v1.27.1 版本"));
        assert!(!no_partial.contains("修复隐藏启动问题"));
        let _ = std::fs::remove_dir_all(&root2);

        assert_eq!(next_release_tag("v1.0.0"), "v1.0.1");
        assert_eq!(next_release_tag("v1.0.9"), "v1.0.10");
        assert_eq!(next_release_tag("v2"), "v3");
        assert_eq!(next_release_tag("v1.2-beta"), "v1.2-beta.1");
        assert_eq!(next_release_tag(""), "v1.0.0");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn line_diff_reports_added_and_removed_lines() {
        let (lines, added, removed, truncated) =
            compute_line_diff("第一行\n旧内容\n第三行\n", "第一行\n新内容\n第三行\n");
        assert_eq!((added, removed, truncated), (1, 1, false));
        assert!(lines
            .iter()
            .any(|l| l.kind == DiffLineKind::Remove && l.text.contains("旧内容")));
        assert!(lines
            .iter()
            .any(|l| l.kind == DiffLineKind::Add && l.text.contains("新内容")));
        assert!(lines
            .iter()
            .any(|l| l.kind == DiffLineKind::Same && l.text.contains("第一行")));
        let (_, added2, removed2, _) = compute_line_diff("同一份内容\n", "同一份内容\n");
        assert_eq!((added2, removed2), (0, 0));
    }

    #[test]
    fn edit_file_filter_matches_name_and_type() {
        assert_eq!(repo_file_type_group("main.rs"), 1);
        assert_eq!(repo_file_type_group("README.md"), 2);
        assert_eq!(repo_file_type_group("icon.PNG"), 3);
        assert_eq!(repo_file_type_group("setup.exe"), 4);
        assert_eq!(repo_file_type_group("data.xyz"), 5);
        assert!(repo_entry_matches_filter("main.rs", false, "MAIN", 0));
        assert!(repo_entry_matches_filter("main.rs", false, "", 1));
        assert!(!repo_entry_matches_filter("README.md", false, "", 1));
        assert!(!repo_entry_matches_filter("src", true, "", 1));
        assert!(repo_entry_matches_filter("src", true, "sr", 0));

        // 递归搜索：按完整路径匹配，能搜到子文件夹里的文件
        assert!(repo_tree_file_matches_filter("src/ui/main.rs", "ui/ma", 0));
        assert!(repo_tree_file_matches_filter("src/ui/main.rs", "MAIN.RS", 0));
        assert!(repo_tree_file_matches_filter("src/ui/main.rs", "src", 1));
        assert!(!repo_tree_file_matches_filter("src/ui/main.rs", "README", 0));
        assert!(!repo_tree_file_matches_filter("README.md", "", 1));
        assert!(repo_tree_file_matches_filter("docs/readme.md", "docs", 2));
    }

    #[test]
    fn delete_log_is_written_with_file_list() {
        let repo = format!("test-del-log-{}", std::process::id());
        let p = store::write_delete_log(&repo, &["src/a.rs".to_string(), "README.md".to_string()])
            .expect("写入删除操作记录失败");
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("src/a.rs"));
        assert!(text.contains("README.md"));
        assert!(text.contains(&repo));
        let _ = std::fs::remove_file(&p);
    }
}
