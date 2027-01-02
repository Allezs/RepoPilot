//! 扫描模块（第 1 步）：把选中的软件文件夹看清楚，分成三类：
//!
//!   · 将上传：应该放进 GitHub 仓库的文件（源码、配置、说明、截图等）
//!   · 已跳过：不该上传的文件（构建产物、缓存、exe、压缩包、大文件……）
//!   · 需注意：可能泄露隐私或需要提醒的地方（密钥文件、本机路径、缺少 README 等）
//!
//! 本模块只读文件、不改动任何东西。

use std::fs;
use std::path::{Path, PathBuf};

pub const KB: u64 = 1024;
pub const MB: u64 = 1024 * 1024;

/// GitHub 对单个文件的硬性上限是 100MB，达到或超过就不允许上传。
pub const HARD_LIMIT: u64 = 100 * MB;
/// GitHub 对 50MB 以上的文件会弹出警告，介于 50MB 和 100MB 之间只提醒、不拦截。
pub const WARN_LIMIT: u64 = 50 * MB;
/// 只对不超过这个大小的文本文件做内容检查（防止扫描太慢）。
const CONTENT_CHECK_LIMIT: u64 = 2 * MB;

// ---------------------------------------------------------------------------
// 跳过的原因
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SkipReason {
    /// 版本控制目录（.git 等）
    VersionControl,
    /// 构建产物、依赖缓存目录（target、node_modules 等）
    BuildDir,
    /// 编辑器 / IDE 的本地配置目录（.idea、.vs）
    IdeDir,
    /// 系统自动生成的无用文件（Thumbs.db、desktop.ini）
    SystemFile,
    /// 编译出来的程序或库（exe、dll、pdb……）
    Executable,
    /// 压缩包、镜像等大体积二进制
    Archive,
    /// 视频等大体积媒体文件
    Media,
    /// 日志、临时文件、备份
    LogTmp,
    /// 用户在 .gitignore 里写明忽略的内容
    GitIgnored,
    /// 单个文件达到 100MB 上限
    TooLarge,
    /// 快捷方式 / 符号链接（不跟随，避免把别处的私有文件带进来）
    Link,
    /// 用户手动排除了它（不进仓库）
    UserExcluded,
}

impl SkipReason {
    /// 列表里显示的简短原因
    pub fn label(self) -> &'static str {
        match self {
            SkipReason::VersionControl => "版本控制目录",
            SkipReason::BuildDir => "构建产物 / 缓存目录",
            SkipReason::IdeDir => "编辑器本地配置",
            SkipReason::SystemFile => "系统无用文件",
            SkipReason::Executable => "编译出的程序 / 库",
            SkipReason::Archive => "压缩包 / 镜像",
            SkipReason::Media => "视频等大媒体文件",
            SkipReason::LogTmp => "日志 / 临时文件",
            SkipReason::GitIgnored => ".gitignore 里已忽略",
            SkipReason::TooLarge => "超过 100MB 上限",
            SkipReason::Link => "快捷方式 / 链接",
            SkipReason::UserExcluded => "你手动排除了它",
        }
    }
}

// ---------------------------------------------------------------------------
// 内置规则表
// ---------------------------------------------------------------------------

/// 版本控制目录：整个不进、不上传
const VC_DIRS: &[&str] = &[".git", ".svn", ".hg"];

/// 编辑器 / IDE 的本地配置目录
const IDE_DIRS: &[&str] = &[".idea", ".vs"];

/// 构建产物、依赖缓存目录：里面的东西都能重新生成，不需要放进仓库
const BUILD_DIRS: &[&str] = &[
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

/// C# / .NET 或 Java 项目里 bin、obj 是编译输出；其他项目（比如 Rust 的 src/bin/）可能是源码，不能乱跳
const BIN_OBJ_DIRS: &[&str] = &["bin", "obj"];

/// 编译出来的程序 / 库文件（按扩展名）
const EXEC_EXTS: &[&str] = &[
    "exe", "dll", "pdb", "ilk", "exp", "lib", "obj", "o", "a", "so", "dylib", "pyc", "pyo",
    "class", "msi", "sys", "com", "scr",
];

/// 压缩包、光盘镜像等大体积二进制
const ARCHIVE_EXTS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "bz2", "xz", "iso", "dmg", "cab", "img", "apk",
];

/// 视频等大媒体文件：体积大，不适合放进源码仓库
const MEDIA_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg",
];

/// 日志、临时、备份文件
const LOGTMP_EXTS: &[&str] = &["log", "tmp", "bak", "swp", "swo", "old"];

/// 系统自动生成的无用文件
const SYSTEM_FILES: &[&str] = &["thumbs.db", "desktop.ini", ".ds_store"];

// ---------------------------------------------------------------------------
// 结果数据结构
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct FileEntry {
    /// 相对选中文件夹的路径，用 / 分隔
    pub rel: String,
    pub size: u64,
    /// 是不是「必须上传」的文件（受保护，不会被自动规则或 .gitignore 跳过）
    pub must: bool,
    /// 是不是软件自动标记的「必须上传」（项目核心文件 / 发布成品），而不是用户手动点的
    pub auto: bool,
}

/// 用户对某个文件夹做的标记（保存在本机，下次扫描还记得）
#[derive(Clone, Debug, Default)]
pub struct Marks {
    /// 必须上传：相对路径（文件或整个文件夹）
    pub must: Vec<String>,
    /// 手动排除：不上传的文件（相对路径）
    pub excluded: Vec<String>,
    /// 用户取消了的「自动必须上传」（相对路径）：软件就不再自动标记它了
    pub unmust: Vec<String>,
}

impl Marks {
    /// 把用户写的路径统一成 "a/b/c" 形式（反斜杠转正斜杠、去掉首尾斜杠）
    pub fn normalize_rel(s: &str) -> String {
        s.trim()
            .replace('\\', "/")
            .trim_start_matches('/')
            .trim_end_matches('/')
            .to_string()
    }
}

#[derive(Clone, Debug)]
pub struct SkipEntry {
    pub rel: String,
    pub size: u64,
    pub is_dir: bool,
    /// 目录被跳过时，目录里一共有多少个文件
    pub files: usize,
    pub reason: SkipReason,
}

#[derive(Clone, Debug)]
pub struct BlockedFile {
    pub rel: String,
    pub size: u64,
    /// 为什么被自动排除
    pub why: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WarnLevel {
    /// 危险：可能泄露密钥 / 令牌
    Danger,
    /// 提醒：建议处理
    Warn,
    /// 提示：了解即可
    Info,
}

#[derive(Clone, Debug)]
pub struct Warning {
    pub level: WarnLevel,
    pub title: String,
    pub detail: String,
    /// 相关文件或文件夹的相对路径（可为空）
    pub path: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProjectKind {
    Rust,
    Node,
    Python,
    Go,
    DotNet,
    Android,
    Unknown,
}

impl ProjectKind {
    pub fn label(self) -> &'static str {
        match self {
            ProjectKind::Rust => "Rust 项目",
            ProjectKind::Node => "Node.js 项目",
            ProjectKind::Python => "Python 项目",
            ProjectKind::Go => "Go 项目",
            ProjectKind::DotNet => "C# / .NET 项目",
            ProjectKind::Android => "Android 项目",
            ProjectKind::Unknown => "普通文件夹",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProjectInfo {
    pub kind: ProjectKind,
    /// 从 Cargo.toml / package.json 等读到的项目名
    #[allow(dead_code)]
    pub name: Option<String>,
    /// 读到的版本号
    pub version: Option<String>,
    /// 版本号来自哪个文件
    pub version_source: Option<String>,
    pub has_readme: bool,
    pub has_license: bool,
    pub has_git: bool,
    pub has_gitignore: bool,
    /// 推荐的 GitHub 仓库名（只用英文、数字、- _ .）
    pub suggested_repo_name: String,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub root: PathBuf,
    pub project: ProjectInfo,
    /// 将上传的文件
    pub upload: Vec<FileEntry>,
    /// 已跳过的文件或整个目录
    pub skipped: Vec<SkipEntry>,
    /// 因疑似密钥 / 凭据而被自动排除的文件
    pub blocked: Vec<BlockedFile>,
    /// 需要提醒的事项
    pub warnings: Vec<Warning>,
    pub upload_bytes: u64,
    pub skipped_files: usize,
    pub skipped_bytes: u64,
}

impl ScanReport {
    /// 需要注意的总条数（自动排除的敏感文件 + 提醒事项）
    pub fn notice_count(&self) -> usize {
        self.blocked.len() + self.warnings.len()
    }

    pub fn total_files(&self) -> usize {
        self.upload.len() + self.skipped_files + self.blocked.len()
    }

    /// 生成纯文本报告（命令行 --scan 自检用）
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("扫描文件夹：{}\n", self.root.display()));
        let p = &self.project;
        s.push_str(&format!(
            "项目识别：{}{}{}\n",
            p.kind.label(),
            p.version
                .as_ref()
                .map(|v| format!("  版本号 {}", v))
                .unwrap_or_default(),
            format!("  建议仓库名 {}", p.suggested_repo_name),
        ));
        s.push_str(&format!(
            "标记：README {}  LICENSE {}  .git {}  .gitignore {}\n",
            if p.has_readme { "有" } else { "无" },
            if p.has_license { "有" } else { "无" },
            if p.has_git { "有" } else { "无" },
            if p.has_gitignore { "有" } else { "无" },
        ));
        s.push_str(&format!(
            "\n【将上传】{} 个文件，共 {}\n",
            self.upload.len(),
            format_size(self.upload_bytes)
        ));
        for f in &self.upload {
            let tag = if f.must && f.auto {
                "  [必须上传·自动]"
            } else if f.must {
                "  [必须上传]"
            } else {
                ""
            };
            s.push_str(&format!(
                "  + {:<60} {:>10}{}\n",
                f.rel,
                format_size(f.size),
                tag
            ));
        }
        s.push_str(&format!(
            "\n【已跳过】{} 项，共 {} 个文件，{}\n",
            self.skipped.len(),
            self.skipped_files,
            format_size(self.skipped_bytes)
        ));
        for k in &self.skipped {
            if k.is_dir {
                s.push_str(&format!(
                    "  - {}/   [{}]  {} 个文件，{}\n",
                    k.rel,
                    k.reason.label(),
                    k.files,
                    format_size(k.size)
                ));
            } else {
                s.push_str(&format!(
                    "  - {}   [{}]  {}\n",
                    k.rel,
                    k.reason.label(),
                    format_size(k.size)
                ));
            }
        }
        s.push_str(&format!("\n【需注意】{} 条\n", self.notice_count()));
        for b in &self.blocked {
            s.push_str(&format!(
                "  ! 已排除 {}   {}   {}\n",
                b.rel,
                b.why,
                format_size(b.size)
            ));
        }
        for w in &self.warnings {
            let tag = match w.level {
                WarnLevel::Danger => "危险",
                WarnLevel::Warn => "提醒",
                WarnLevel::Info => "提示",
            };
            s.push_str(&format!("  ! [{}] {}\n      {}\n", tag, w.title, w.detail));
        }
        s
    }
}

/// 把字节数变成人看得懂的大小
pub fn format_size(bytes: u64) -> String {
    if bytes < KB {
        format!("{} B", bytes)
    } else if bytes < MB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else if bytes < 1024 * MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * MB as f64))
    }
}

// ---------------------------------------------------------------------------
// .gitignore 简单解析
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct IgnoreRule {
    negate: bool,
    dir_only: bool,
    has_slash: bool,
    pat: String,
}

#[derive(Clone, Debug, Default)]
pub struct GitIgnore {
    rules: Vec<IgnoreRule>,
}

impl GitIgnore {
    pub fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        for raw in text.lines() {
            let mut line = raw.trim().to_string();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut negate = false;
            if let Some(rest) = line.strip_prefix('!') {
                negate = true;
                line = rest.to_string();
            }
            if line.starts_with("\\#") || line.starts_with("\\!") {
                line.remove(0);
            }
            let mut dir_only = false;
            if line.ends_with('/') {
                dir_only = true;
                line.pop();
            }
            let has_slash = line.contains('/');
            let pat = line.trim_start_matches('/').to_string();
            if pat.is_empty() {
                continue;
            }
            rules.push(IgnoreRule {
                negate,
                dir_only,
                has_slash,
                pat,
            });
        }
        GitIgnore { rules }
    }

    /// rel / name 都是相对扫描根目录的路径；is_dir 表示当前项是不是目录
    pub fn is_ignored(&self, rel: &str, name: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for r in &self.rules {
            if r.dir_only && !is_dir {
                continue;
            }
            let hit = if r.has_slash {
                glob_match(&r.pat, rel)
                    || (r.pat.starts_with("**/") && glob_match(&r.pat[3..], rel))
            } else {
                glob_match(&r.pat, name)
            };
            if hit {
                ignored = !r.negate;
            }
        }
        ignored
    }
}

/// 简易通配符匹配：`*` 匹配任意字符但不跨过 `/`；`**` 可以跨过 `/`；`?` 匹配单个非 `/` 字符
pub fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();

    fn go(p: &[char], t: &[char]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            '*' => {
                if p.len() > 1 && p[1] == '*' {
                    let rest = &p[2..];
                    // "**/" 可以匹配“零层目录”
                    if rest.first() == Some(&'/') && go(&rest[1..], t) {
                        return true;
                    }
                    for i in 0..=t.len() {
                        if go(rest, &t[i..]) {
                            return true;
                        }
                    }
                    false
                } else {
                    let mut i = 0;
                    loop {
                        if go(&p[1..], &t[i..]) {
                            return true;
                        }
                        if i >= t.len() || t[i] == '/' {
                            return false;
                        }
                        i += 1;
                    }
                }
            }
            '?' => !t.is_empty() && t[0] != '/' && go(&p[1..], &t[1..]),
            c => !t.is_empty() && t[0] == c && go(&p[1..], &t[1..]),
        }
    }

    go(&p, &t)
}

// ---------------------------------------------------------------------------
// 文件名敏感判断
// ---------------------------------------------------------------------------

/// 根据文件名判断是不是密钥 / 凭据类文件。返回 Some(原因) 表示要自动排除。
pub fn sensitive_name_reason(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");

    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        return Some("环境变量文件（.env），里面常放着密码和 API 密钥".into());
    }
    if lower == ".npmrc" || lower == ".pypirc" || lower == ".netrc" || lower == ".git-credentials" {
        return Some("账号登录凭据文件".into());
    }
    if matches!(
        ext,
        "pem" | "key" | "pfx" | "p12" | "keystore" | "jks" | "ppk"
    ) {
        return Some("证书 / 私钥文件".into());
    }
    let is_ssh_key = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|k| {
            lower == *k
                || lower.starts_with(&format!("{}.", k))
                || lower.starts_with(&format!("{}_", k))
        });
    if is_ssh_key && !lower.ends_with(".pub") {
        return Some("SSH 私钥".into());
    }
    if lower.contains("credential")
        || lower.starts_with("secret.")
        || lower.starts_with("secrets.")
        || lower.starts_with("secret_")
        || lower.contains("_secret")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("private_key")
    {
        return Some("文件名看起来是密码 / 密钥类文件".into());
    }
    None
}

// ---------------------------------------------------------------------------
// 文本内容检查
// ---------------------------------------------------------------------------

fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(1024).any(|&b| b == 0)
}

/// 是否像一段私钥
fn has_private_key(text: &str) -> bool {
    // 字面量拆开写，避免扫描本软件自己的源码时误报「疑似包含私钥」
    text.contains(concat!("-----BEGIN", " ")) && text.contains(concat!("PRIVATE KEY", "-----"))
}

/// 是否包含 GitHub 令牌（ghp_ / gho_ / ghu_ / ghs_ / ghr_ / github_pat_）
fn find_github_token(text: &str) -> Option<String> {
    const PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];
    for p in PREFIXES {
        for (idx, _) in text.match_indices(p) {
            let tail = &text[idx + p.len()..];
            let n = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .count();
            if n >= 20 {
                return Some(format!(
                    "{}{}…",
                    p,
                    &tail.chars().take(6).collect::<String>()
                ));
            }
        }
    }
    None
}

/// 找出 Windows 风格的本机绝对路径（如 盘符:\文件夹\xxx），返回（数量，示例）
fn find_abs_paths(text: &str, max_sample: usize) -> (usize, Vec<String>) {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let mut samples: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        let b = bytes[i];
        let alpha = b.is_ascii_alphabetic();
        // 排除 "abc:\" 这种前面紧跟字母数字的情况
        let prev_ok = i == 0 || {
            let p = bytes[i - 1];
            !(p.is_ascii_alphanumeric() || p == b'_')
        };
        if alpha && prev_ok && bytes[i + 1] == b':' && bytes[i + 2] == b'\\' {
            // 前面不能紧跟另一个字母（否则 "ab:\" 中的 b:\ 会误判）
            let before_is_alpha = i > 0 && bytes[i - 1].is_ascii_alphabetic();
            if !before_is_alpha {
                // 截出这段路径的开头，用来判断它是不是真正的“本机路径”
                // （源码里的 "C:\\Windows" 这种写法会有两个反斜杠，先合并成一个再比较）
                let mut head_end = (i + 32).min(bytes.len());
                while head_end > i && !text.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let head = text[i..head_end].replace("\\\\", "\\").to_lowercase();
                // 盘符后面至少要跟一个名字（字母或中文等），否则只是 "C:\" 这种根目录写法
                let has_name = head
                    .get(3..)
                    .and_then(|rest| rest.chars().next())
                    .map(|c| c.is_alphabetic() || (c as u32) > 127)
                    .unwrap_or(false);
                let is_system_path = head.starts_with("c:\\windows")
                    || head.starts_with("c:\\program files")
                    || head.starts_with("c:\\programdata")
                    || head.starts_with("c:\\users\\public");
                if has_name && !is_system_path {
                    count += 1;
                    if samples.len() < max_sample {
                        let mut end = text[i..]
                            .find(['\n', '\r', '"', '\'', '`', ' ', '，', '。', '；', ')', '）'])
                            .map(|o| i + o)
                            .unwrap_or(bytes.len())
                            .min(i + 60);
                        // 防止截断在多字节字符中间导致 panic
                        while end > i && !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        let s = text[i..end].replace("\\\\", "\\");
                        if s.chars().count() > 2 {
                            samples.push(format!("{}…", s));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    (count, samples)
}

fn content_checks(
    path: &Path,
    rel: &str,
    size: u64,
    must: bool,
    auto: bool,
    upload: &mut Vec<FileEntry>,
    warnings: &mut Vec<Warning>,
) {
    if size == 0 || size > CONTENT_CHECK_LIMIT {
        upload.push(FileEntry {
            rel: rel.to_string(),
            size,
            must,
            auto,
        });
        return;
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => {
            upload.push(FileEntry {
                rel: rel.to_string(),
                size,
                must,
                auto,
            });
            return;
        }
    };
    if looks_binary(&bytes) {
        upload.push(FileEntry {
            rel: rel.to_string(),
            size,
            must,
            auto,
        });
        return;
    }
    let text = String::from_utf8_lossy(&bytes);

    if has_private_key(&text) {
        warnings.push(Warning {
            level: WarnLevel::Danger,
            title: "疑似包含私钥".into(),
            detail: format!(
                "「{}」的内容里出现了 “PRIVATE KEY” 字样，可能是一段私钥。公开后会泄露，请删除这段内容或把整个文件排除后再上传。",
                rel
            ),
            path: rel.to_string(),
        });
    }
    if let Some(tok) = find_github_token(&text) {
        warnings.push(Warning {
            level: WarnLevel::Danger,
            title: "疑似包含 GitHub 令牌".into(),
            detail: format!(
                "「{}」里出现了类似 {} 的令牌。任何人拿到它都能操作你的 GitHub 账号，请重新生成令牌并删除文件里的这一行。",
                rel, tok
            ),
            path: rel.to_string(),
        });
    }
    let (n, samples) = find_abs_paths(&text, 2);
    if n > 0 {
        let sample = samples.first().cloned().unwrap_or_default();
        warnings.push(Warning {
            level: WarnLevel::Warn,
            title: "包含本机绝对路径".into(),
            detail: format!(
                "「{}」里有 {} 处本机路径，例如 {}{}。这不是密码，但公开后别人能看到你的盘符和目录结构；如果介意，可以改成相对路径或删掉。",
                rel,
                n,
                sample,
                if n > 1 { " 等" } else { "" }
            ),
            path: rel.to_string(),
        });
    }

    upload.push(FileEntry {
        rel: rel.to_string(),
        size,
        must,
        auto,
    });
}

// ---------------------------------------------------------------------------
// 自动「必须上传」规则：软件自己认定哪些文件不能漏
// ---------------------------------------------------------------------------

/// 项目核心文件：README / LICENSE（放根目录）和各语言的项目清单文件
fn auto_core_reason(rel: &str) -> Option<&'static str> {
    let lower = rel.to_lowercase();
    let (dir, name) = match lower.rsplit_once('/') {
        Some((d, n)) => (d, n),
        None => ("", lower.as_str()),
    };
    if dir.is_empty() {
        if name.starts_with("readme") {
            return Some("项目说明文件");
        }
        if name.starts_with("license") || name.starts_with("licence") || name.starts_with("copying")
        {
            return Some("开源许可证");
        }
    }
    match name {
        "cargo.toml" => return Some("Rust 项目清单"),
        "package.json" => return Some("Node.js 项目清单"),
        "pyproject.toml" | "setup.py" => return Some("Python 项目清单"),
        "go.mod" => return Some("Go 项目清单"),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => return Some("Java 项目清单"),
        _ => {}
    }
    if name.ends_with(".csproj") || name.ends_with(".sln") {
        return Some("C# / .NET 项目清单");
    }
    None
}

// ---------------------------------------------------------------------------
// 项目类型识别
// ---------------------------------------------------------------------------

fn kwval(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?;
    let rest = rest.trim_start().strip_prefix('=')?.trim();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// 从 Cargo.toml 的 [package] 段里读 name 和 version
fn parse_cargo_meta(text: &str) -> (Option<String>, Option<String>) {
    let mut in_pkg = false;
    let (mut name, mut version) = (None, None);
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_pkg = l == "[package]";
            continue;
        }
        if !in_pkg {
            continue;
        }
        if name.is_none() {
            name = kwval(l, "name");
        }
        if version.is_none() {
            version = kwval(l, "version");
        }
    }
    (name, version)
}

/// 从 TOML 的 [project] 或 [tool.poetry] 段读 name / version
fn parse_pyproject_meta(text: &str) -> (Option<String>, Option<String>) {
    let mut in_sec = false;
    let (mut name, mut version) = (None, None);
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_sec = l == "[project]" || l == "[tool.poetry]";
            continue;
        }
        if !in_sec {
            continue;
        }
        if name.is_none() {
            name = kwval(l, "name");
        }
        if version.is_none() {
            version = kwval(l, "version");
        }
    }
    (name, version)
}

/// 从 AndroidManifest.xml 里读取 android:versionName 的版本号
fn parse_android_manifest_version(text: &str) -> Option<String> {
    let needle = "android:versionName";
    let mut from = 0usize;
    while let Some(pos) = text[from..].find(needle) {
        let idx = from + pos;
        from = idx + needle.len();
        let rest = text[from..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            continue;
        };
        let rest = &rest[quote.len_utf8()..];
        let Some(end) = rest.find(quote) else {
            continue;
        };
        let value = rest[..end].trim();
        if !value.is_empty() && !value.starts_with('@') {
            return Some(value.to_string());
        }
    }
    None
}

/// 从 JSON 顶层读一个字符串字段（简易实现，够读 package.json 的 name / version）
fn json_str_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut from = 0usize;
    while let Some(pos) = text[from..].find(&needle) {
        let idx = from + pos;
        from = idx + needle.len();
        let rest = text[from..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    None
}

fn sanitize_repo_name(raw: &str) -> String {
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
        "my-project".to_string()
    } else {
        out
    }
}

fn detect_project(root: &Path, names: &[String]) -> ProjectInfo {
    let lower: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    let has = |x: &str| lower.iter().any(|n| n == x);

    let has_readme = lower.iter().any(|n| n.starts_with("readme"));
    let has_license = lower
        .iter()
        .any(|n| n.starts_with("license") || n.starts_with("licence") || n == "copying");
    let has_git = root.join(".git").exists();
    let has_gitignore = has(".gitignore");

    let mut kind = ProjectKind::Unknown;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut version_source: Option<String> = None;

    if has("cargo.toml") {
        kind = ProjectKind::Rust;
        if let Ok(text) = fs::read_to_string(root.join("Cargo.toml")) {
            let (n, v) = parse_cargo_meta(&text);
            name = n;
            if v.is_some() {
                version_source = Some("Cargo.toml".into());
            }
            version = v;
        }
    }
    if kind == ProjectKind::Unknown && has("package.json") {
        kind = ProjectKind::Node;
        if let Ok(text) = fs::read_to_string(root.join("package.json")) {
            name = json_str_field(&text, "name");
            version = json_str_field(&text, "version");
            if version.is_some() {
                version_source = Some("package.json".into());
            }
        }
    }
    if kind == ProjectKind::Unknown
        && (has("pyproject.toml") || has("requirements.txt") || has("setup.py"))
    {
        kind = ProjectKind::Python;
        if has("pyproject.toml") {
            if let Ok(text) = fs::read_to_string(root.join("pyproject.toml")) {
                let (n, v) = parse_pyproject_meta(&text);
                name = n;
                if v.is_some() {
                    version_source = Some("pyproject.toml".into());
                }
                version = v;
            }
        }
    }
    if kind == ProjectKind::Unknown && has("go.mod") {
        kind = ProjectKind::Go;
        if let Ok(text) = fs::read_to_string(root.join("go.mod")) {
            for line in text.lines() {
                if let Some(m) = line.trim().strip_prefix("module ") {
                    let last = m.trim().rsplit('/').next().unwrap_or(m).to_string();
                    name = Some(last);
                    break;
                }
            }
        }
    }
    if kind == ProjectKind::Unknown {
        if let Some(csproj) = names.iter().find(|n| n.to_lowercase().ends_with(".csproj")) {
            kind = ProjectKind::DotNet;
            name = Some(csproj.trim_end_matches(".csproj").to_string());
        } else if names.iter().any(|n| n.to_lowercase().ends_with(".sln")) {
            kind = ProjectKind::DotNet;
        }
    }

    if kind == ProjectKind::Unknown && has("androidmanifest.xml") {
        kind = ProjectKind::Android;
        if let Ok(text) = fs::read_to_string(root.join("AndroidManifest.xml")) {
            version = parse_android_manifest_version(&text);
            if version.is_some() {
                version_source = Some("AndroidManifest.xml".into());
            }
        }
    }

    if kind == ProjectKind::Unknown {
        // 有些项目把源码放在一个子文件夹里（例如 xxx\rust\Cargo.toml、xxx\android\AndroidManifest.xml）：往下找一层
        let mut dirs: Vec<String> = names
            .iter()
            .filter(|n| root.join(n).is_dir())
            .cloned()
            .collect();
        dirs.sort();
        for d in dirs {
            if d.starts_with('.') {
                continue;
            }
            let sub = root.join(&d);
            let sub_lower: Vec<String> = match fs::read_dir(&sub) {
                Ok(rd) => rd
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().to_lowercase())
                    .collect(),
                Err(_) => continue,
            };
            if sub_lower.iter().any(|n| n == "cargo.toml") {
                kind = ProjectKind::Rust;
                if let Ok(text) = fs::read_to_string(sub.join("Cargo.toml")) {
                    let (n, v) = parse_cargo_meta(&text);
                    name = n;
                    version = v;
                    if version.is_some() {
                        version_source = Some(format!("{}/Cargo.toml", d));
                    }
                }
                break;
            }
            if sub_lower.iter().any(|n| n == "package.json") {
                kind = ProjectKind::Node;
                if let Ok(text) = fs::read_to_string(sub.join("package.json")) {
                    name = json_str_field(&text, "name");
                    version = json_str_field(&text, "version");
                    if version.is_some() {
                        version_source = Some(format!("{}/package.json", d));
                    }
                }
                break;
            }
            if sub_lower.iter().any(|n| n == "androidmanifest.xml") {
                kind = ProjectKind::Android;
                if let Ok(text) = fs::read_to_string(sub.join("AndroidManifest.xml")) {
                    version = parse_android_manifest_version(&text);
                    if version.is_some() {
                        version_source = Some(format!("{}/AndroidManifest.xml", d));
                    }
                }
                break;
            }
        }
    }

    let folder_name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let raw_for_repo = name.clone().unwrap_or_else(|| folder_name.clone());
    let suggested_repo_name = sanitize_repo_name(&raw_for_repo);

    ProjectInfo {
        kind,
        name,
        version,
        version_source,
        has_readme,
        has_license,
        has_git,
        has_gitignore,
        suggested_repo_name,
    }
}

/// 从本地文件夹重新读取当前项目的最新版本号（不沿用扫描时的旧结果）。
/// 支持根目录或下一层子目录里的 Cargo.toml、package.json、pyproject.toml 等。
pub fn read_local_project_version(root: &Path) -> Option<(String, String)> {
    let names: Vec<String> = fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    let info = detect_project(root, &names);
    let version = info.version?;
    let source = info.version_source.unwrap_or_else(|| "项目配置文件".into());
    Some((version, source))
}

// ---------------------------------------------------------------------------
// 扫描主流程
// ---------------------------------------------------------------------------

fn dir_stats(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                files += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (files, bytes)
}

struct Walk<'a> {
    ignore: &'a GitIgnore,
    /// 只有 C# / .NET / Java 项目才把 bin、obj 当作编译输出目录跳过
    skip_bin_obj: bool,
    /// 用户标记为「必须上传」的相对路径（文件或文件夹）
    must: &'a std::collections::HashSet<String>,
    /// 用户手动排除的相对路径
    excluded: &'a std::collections::HashSet<String>,
    /// 用户点了「取消必须上传」的相对路径（放在必须上传的文件夹里也能单独取消）
    unmust: &'a std::collections::HashSet<String>,
    upload: Vec<FileEntry>,
    skipped: Vec<SkipEntry>,
    blocked: Vec<BlockedFile>,
    warnings: Vec<Warning>,
}

fn ext_of(lower_name: &str) -> &str {
    match lower_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext,
        _ => "",
    }
}

fn walk_dir(w: &mut Walk, dir: &Path, rel_prefix: &str, forced: bool) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut items: Vec<(String, fs::FileType, PathBuf)> = Vec::new();
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let name = e.file_name().to_string_lossy().to_string();
        items.push((name, ft, e.path()));
    }
    items.sort_by(|a, b| {
        a.0.to_lowercase()
            .cmp(&b.0.to_lowercase())
            .then_with(|| a.0.cmp(&b.0))
    });

    for (name, ft, path) in items {
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", rel_prefix, name)
        };

        // 本软件放在项目根目录的仓库专属识别文件：只用于关联 GitHub 仓库，不算项目文件，
        // 不上传、不放进跳过清单、也不参与对比
        if rel_prefix.is_empty() && name.eq_ignore_ascii_case(crate::store::REPO_MARKER_FILE) {
            continue;
        }

        if ft.is_symlink() {
            w.skipped.push(SkipEntry {
                rel,
                size: 0,
                is_dir: false,
                files: 0,
                reason: SkipReason::Link,
            });
            continue;
        }

        if ft.is_dir() {
            let lname = name.to_lowercase();
            let is_vc = VC_DIRS.contains(&lname.as_str());
            // 用户手动排除了整个文件夹（.git 这类版本控制目录不参与）
            if !is_vc && w.excluded.contains(&rel) {
                let (files, size) = dir_stats(&path);
                w.skipped.push(SkipEntry {
                    rel,
                    size,
                    is_dir: true,
                    files,
                    reason: SkipReason::UserExcluded,
                });
                continue;
            }
            // 用户标记了「必须上传」的文件夹（或已经在强制上传的文件夹里面）：整个走一遍，不套用跳过规则
            // （.git 这类版本控制目录永远不强制；点了「取消必须上传」的目录不再强制）
            if !is_vc && (w.must.contains(&rel) || (forced && !w.unmust.contains(&rel))) {
                walk_dir(w, &path, &rel, true);
                continue;
            }
            let reason = if is_vc {
                Some(SkipReason::VersionControl)
            } else if IDE_DIRS.contains(&lname.as_str()) {
                Some(SkipReason::IdeDir)
            } else if BUILD_DIRS.contains(&lname.as_str())
                || (w.skip_bin_obj && BIN_OBJ_DIRS.contains(&lname.as_str()))
            {
                Some(SkipReason::BuildDir)
            } else if w.ignore.is_ignored(&rel, &name, true) {
                Some(SkipReason::GitIgnored)
            } else {
                None
            };
            if let Some(reason) = reason {
                let (files, size) = dir_stats(&path);
                w.skipped.push(SkipEntry {
                    rel,
                    size,
                    is_dir: true,
                    files,
                    reason,
                });
            } else {
                walk_dir(w, &path, &rel, false);
            }
            continue;
        }

        if !ft.is_file() {
            continue;
        }

        let lname = name.to_lowercase();
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

        // 1. 密钥 / 凭据类文件名：永远自动排除（即使被标记为必须上传也不放行）
        if let Some(why) = sensitive_name_reason(&name) {
            w.blocked.push(BlockedFile { rel, size, why });
            continue;
        }

        // 1.5 用户标记为「必须上传」的文件（或所在文件夹被标记了）：跳过所有自动规则，直接上传
        // 如果这个文件被单独点了「取消必须上传」（unmust），即使父文件夹仍强制，也让它在下面按普通规则归类
        if w.must.contains(&rel) || (forced && !w.unmust.contains(&rel)) {
            if size >= HARD_LIMIT {
                w.skipped.push(SkipEntry {
                    rel: rel.clone(),
                    size,
                    is_dir: false,
                    files: 0,
                    reason: SkipReason::TooLarge,
                });
                w.warnings.push(Warning {
                    level: WarnLevel::Warn,
                    title: "标记为必须上传的文件超过 100MB".into(),
                    detail: format!(
                        "「{}」有 {}，超过了 GitHub 单个文件 100MB 的上限，没法放进仓库。可以改用 Release 附件或网盘分享。",
                        rel,
                        format_size(size)
                    ),
                    path: rel.clone(),
                });
                continue;
            }
            content_checks(
                &path,
                &rel,
                size,
                true,
                false,
                &mut w.upload,
                &mut w.warnings,
            );
            continue;
        }

        // 1.6 用户手动排除了它
        if w.excluded.contains(&rel) {
            w.skipped.push(SkipEntry {
                rel,
                size,
                is_dir: false,
                files: 0,
                reason: SkipReason::UserExcluded,
            });
            continue;
        }

        // 2. 系统无用文件、Office 临时文件
        if SYSTEM_FILES.contains(&lname.as_str()) {
            w.skipped.push(SkipEntry {
                rel,
                size,
                is_dir: false,
                files: 0,
                reason: SkipReason::SystemFile,
            });
            continue;
        }
        if lname.starts_with("~$") {
            w.skipped.push(SkipEntry {
                rel,
                size,
                is_dir: false,
                files: 0,
                reason: SkipReason::LogTmp,
            });
            continue;
        }

        // 3. 按扩展名跳过
        let ext = ext_of(&lname);
        let ext_reason = if EXEC_EXTS.contains(&ext) {
            Some(SkipReason::Executable)
        } else if ARCHIVE_EXTS.contains(&ext) {
            Some(SkipReason::Archive)
        } else if MEDIA_EXTS.contains(&ext) {
            Some(SkipReason::Media)
        } else if LOGTMP_EXTS.contains(&ext) {
            Some(SkipReason::LogTmp)
        } else {
            None
        };
        if let Some(reason) = ext_reason {
            w.skipped.push(SkipEntry {
                rel,
                size,
                is_dir: false,
                files: 0,
                reason,
            });
            continue;
        }

        // 4. 用户自己的 .gitignore 写明忽略
        if w.ignore.is_ignored(&rel, &name, false) {
            w.skipped.push(SkipEntry {
                rel,
                size,
                is_dir: false,
                files: 0,
                reason: SkipReason::GitIgnored,
            });
            continue;
        }

        // 5. 超过 GitHub 单文件硬上限
        if size >= HARD_LIMIT {
            w.skipped.push(SkipEntry {
                rel,
                size,
                is_dir: false,
                files: 0,
                reason: SkipReason::TooLarge,
            });
            continue;
        }

        // 6. 50MB ~ 100MB 之间：只提醒
        if size >= WARN_LIMIT {
            w.warnings.push(Warning {
                level: WarnLevel::Warn,
                title: "文件比较大".into(),
                detail: format!(
                    "「{}」有 {}。GitHub 对 50MB 以上的文件会给出警告（单个文件上限 100MB），建议把安装包这类文件放进 Release 附件，而不是源码仓库。",
                    rel,
                    format_size(size)
                ),
                path: rel.clone(),
            });
        }

        // 7. 剩下的都是将上传的文件，再做一次内容检查
        content_checks(
            &path,
            &rel,
            size,
            false,
            false,
            &mut w.upload,
            &mut w.warnings,
        );
    }
}

/// 扫描一个文件夹，返回分类结果。只读，不会改动文件夹里的任何东西。
/// （界面和命令行现在走带标记的 scan_with，这个入口保留给测试和简单调用）
#[allow(dead_code)]
pub fn scan(root: &Path) -> Result<ScanReport, String> {
    scan_with(root, &Marks::default())
}

/// 带用户标记（必须上传 / 手动排除）的扫描
pub fn scan_with(root: &Path, marks: &Marks) -> Result<ScanReport, String> {
    if !root.exists() {
        return Err(format!("文件夹不存在：{}", root.display()));
    }
    if !root.is_dir() {
        return Err(format!("这不是一个文件夹：{}", root.display()));
    }

    // 顶层文件名列表（用来识别项目类型）
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            names.push(e.file_name().to_string_lossy().to_string());
        }
    }

    let project = detect_project(root, &names);

    let ignore = match fs::read_to_string(root.join(".gitignore")) {
        Ok(text) => GitIgnore::parse(&text),
        Err(_) => GitIgnore::default(),
    };

    // 只有 C# / .NET / Java 项目里 bin、obj 才是编译输出；Rust 的 src/bin/ 放的是源码
    let lower_names: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    let skip_bin_obj = lower_names
        .iter()
        .any(|n| n.ends_with(".csproj") || n.ends_with(".sln"))
        || lower_names
            .iter()
            .any(|n| n == "pom.xml" || n == "build.gradle" || n == "build.gradle.kts");

    let norm_must: std::collections::HashSet<String> = marks
        .must
        .iter()
        .map(|s| Marks::normalize_rel(s))
        .filter(|s| !s.is_empty())
        .collect();
    let norm_excluded: std::collections::HashSet<String> = marks
        .excluded
        .iter()
        .map(|s| Marks::normalize_rel(s))
        .filter(|s| !s.is_empty())
        .collect();
    let norm_unmust: std::collections::HashSet<String> = marks
        .unmust
        .iter()
        .map(|s| Marks::normalize_rel(s))
        .filter(|s| !s.is_empty())
        .collect();

    let mut walk = Walk {
        ignore: &ignore,
        skip_bin_obj,
        must: &norm_must,
        excluded: &norm_excluded,
        unmust: &norm_unmust,
        upload: Vec::new(),
        skipped: Vec::new(),
        blocked: Vec::new(),
        warnings: Vec::new(),
    };
    walk_dir(&mut walk, root, "", false);

    let mut upload = walk.upload;
    let mut skipped = walk.skipped;
    let mut warnings = walk.warnings;

    // ---- 自动「必须上传」规则 ----
    // 只标记项目核心文件（README / LICENSE / 项目清单）。
    // exe / msi 这类发布成品不放进仓库（会留在「已跳过」），发布时作为 Release 附件单独上传，
    // 需要放进仓库时可以在「已跳过」里手动点「必须上传」。
    for f in upload.iter_mut() {
        if !f.must && !norm_unmust.contains(&f.rel) && auto_core_reason(&f.rel).is_some() {
            f.must = true;
            f.auto = true;
        }
    }

    upload.sort_by(|a, b| a.rel.to_lowercase().cmp(&b.rel.to_lowercase()));
    let upload_bytes: u64 = upload.iter().map(|f| f.size).sum();

    skipped.sort_by(|a, b| a.rel.to_lowercase().cmp(&b.rel.to_lowercase()));
    let skipped_files: usize = skipped
        .iter()
        .map(|s| if s.is_dir { s.files } else { 1 })
        .sum();
    let skipped_bytes: u64 = skipped.iter().map(|s| s.size).sum();

    let mut blocked = walk.blocked;
    blocked.sort_by(|a, b| a.rel.to_lowercase().cmp(&b.rel.to_lowercase()));

    // ---- 项目级别的提醒 ----
    if upload.is_empty() {
        warnings.push(Warning {
            level: WarnLevel::Warn,
            title: "没有找到可以上传的文件".into(),
            detail: "这个文件夹里除了被跳过的内容以外没有别的文件。请确认选对了文件夹（比如选的是整个项目，而不是 target 或 dist 这种编译输出目录）。".into(),
            path: String::new(),
        });
    }
    if !project.has_readme {
        warnings.push(Warning {
            level: WarnLevel::Info,
            title: "没有 README（说明文件）".into(),
            detail: "README 是别人打开仓库看到的第一份说明，写着这个软件是做什么的、怎么用。没有也不影响上传，以后补一个更好。".into(),
            path: String::new(),
        });
    }
    if !project.has_license {
        warnings.push(Warning {
            level: WarnLevel::Info,
            title: "没有 LICENSE（开源许可证）".into(),
            detail: "没有许可证时，公开仓库默认「保留所有权利」，别人不能合法地使用和修改你的代码。如果希望别人能自由使用，可以加一个开源许可证（例如 GPL-3.0 或 MIT）；也可以点软件里的「一键生成缺失的模板文件」自动生成一份。".into(),
            path: String::new(),
        });
    }
    if project.has_git {
        warnings.push(Warning {
            level: WarnLevel::Info,
            title: "这个文件夹已经是 Git 仓库".into(),
            detail: "检测到文件夹里有 .git（以前用 Git 管理过）。软件不会上传 .git 目录里的历史记录，仍按本次「将上传」清单上传文件；如果想保留原有的提交历史，建议后续用 Git 命令推送到 GitHub。".into(),
            path: ".git".into(),
        });
    }
    if !project.has_gitignore && !upload.is_empty() {
        warnings.push(Warning {
            level: WarnLevel::Info,
            title: "没有 .gitignore 文件".into(),
            detail: "这次扫描已经用内置规则帮你跳过了构建产物，不需要你手动处理。发布时建议顺便生成一份 .gitignore 放进仓库，以后用 Git 提交时也会自动忽略它们。".into(),
            path: String::new(),
        });
    }

    // 危险 > 提醒 > 提示
    let rank = |l: WarnLevel| match l {
        WarnLevel::Danger => 0,
        WarnLevel::Warn => 1,
        WarnLevel::Info => 2,
    };
    warnings.sort_by_key(|w| rank(w.level));

    Ok(ScanReport {
        root: root.to_path_buf(),
        project,
        upload,
        skipped,
        blocked,
        warnings,
        upload_bytes,
        skipped_files,
        skipped_bytes,
    })
}

// ---------------------------------------------------------------------------
// .gitignore 生成（预览）
// ---------------------------------------------------------------------------

fn push_section(out: &mut String, title: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    out.push('\n');
    out.push_str("# ");
    out.push_str(title);
    out.push('\n');
    for it in items {
        out.push_str(it);
        out.push('\n');
    }
}

/// 根据这次扫描的结果，生成一份建议写进仓库的 .gitignore。
///
/// 规则：被「已跳过」的目录 / 文件原样列出来（`/路径`），
/// 因为用户标记为「必须上传」的内容已经不在「已跳过」里，所以不会被写进忽略清单。
pub fn generate_gitignore(rep: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("# 由「GitHub 一键发布」根据扫描结果生成\n");
    out.push_str("# 下面这些内容不需要上传到仓库\n");

    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut sys: Vec<String> = vec![
        "Thumbs.db".to_string(),
        "desktop.ini".to_string(),
        ".DS_Store".to_string(),
        crate::store::REPO_MARKER_FILE.to_string(),
    ];
    let mut excluded: Vec<String> = Vec::new();

    for s in &rep.skipped {
        match s.reason {
            SkipReason::BuildDir | SkipReason::IdeDir => {
                dirs.push(format!("/{}/", s.rel));
            }
            SkipReason::Executable
            | SkipReason::Archive
            | SkipReason::Media
            | SkipReason::LogTmp
            | SkipReason::TooLarge => {
                if s.is_dir {
                    dirs.push(format!("/{}/", s.rel));
                } else {
                    files.push(format!("/{}", s.rel));
                }
            }
            SkipReason::SystemFile => {
                let name = s.rel.rsplit('/').next().unwrap_or(&s.rel).to_string();
                if !sys.iter().any(|x| *x == name) {
                    sys.push(name);
                }
            }
            SkipReason::UserExcluded => excluded.push(format!("/{}", s.rel)),
            // 原有的 .gitignore 已经忽略了它们；版本控制目录和快捷方式本来就不进仓库
            SkipReason::GitIgnored | SkipReason::VersionControl | SkipReason::Link => {}
        }
    }

    dirs.sort();
    dirs.dedup();
    files.sort();
    files.dedup();
    excluded.sort();
    excluded.dedup();

    push_section(
        &mut out,
        "构建产物、依赖缓存、编辑器本地配置（可以重新生成，不需要放进仓库）",
        &dirs,
    );
    push_section(
        &mut out,
        "编译出来的程序、压缩包、视频、日志等大文件",
        &files,
    );
    push_section(&mut out, "系统自动生成的无用文件", &sys);
    push_section(&mut out, "你手动排除的文件", &excluded);

    out
}

// ---------------------------------------------------------------------------
// 单元测试：cargo test
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_local_project_version_fresh() {
        let dir = std::env::temp_dir().join(format!("repopilot-version-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\n",
        )
        .unwrap();
        let (v, source) = read_local_project_version(&dir).unwrap();
        assert_eq!(v, "1.2.3");
        assert_eq!(source, "Cargo.toml");
        // 修改磁盘上的版本后再读，必须拿到最新版本而不是旧值
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"2.0.0\"\n",
        )
        .unwrap();
        let (v2, _) = read_local_project_version(&dir).unwrap();
        assert_eq!(v2, "2.0.0");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_android_manifest_version() {
        let dir = std::env::temp_dir().join(format!("repopilot-android-version-{}", std::process::id()));
        let android = dir.join("android");
        fs::create_dir_all(&android).unwrap();
        fs::write(
            android.join("AndroidManifest.xml"),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest package=\"com.demo.app\" android:versionCode=\"79\" android:versionName=\"1.31.22\">\n</manifest>\n",
        )
        .unwrap();
        let (v, source) = read_local_project_version(&dir).unwrap();
        assert_eq!(v, "1.31.22");
        assert_eq!(source, "android/AndroidManifest.xml");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("*.exe", "app.exe"));
        assert!(!glob_match("*.exe", "sub/app.exe")); // * 不跨 /
        assert!(glob_match("**/*.exe", "sub/app.exe"));
        assert!(glob_match("**/*.exe", "app.exe")); // **/ 可以匹配零层
        assert!(glob_match("docs/**", "docs/a/b.txt"));
        assert!(glob_match("?.txt", "a.txt"));
        assert!(!glob_match("?.txt", "ab.txt"));
    }

    #[test]
    fn gitignore_rules() {
        let gi = GitIgnore::parse(
            "# 注释\n*.log\n/target_bak/\nsecret_stuff/\n!keep.log\ndocs/private\n",
        );
        assert!(gi.is_ignored("a.log", "a.log", false));
        assert!(gi.is_ignored("sub/a.log", "a.log", false));
        assert!(!gi.is_ignored("keep.log", "keep.log", false)); // ! 取反
        assert!(gi.is_ignored("target_bak", "target_bak", true));
        assert!(!gi.is_ignored("target_bak", "target_bak", false)); // 只忽略目录
        assert!(gi.is_ignored("secret_stuff", "secret_stuff", true));
        assert!(gi.is_ignored("docs/private", "private", true));
        assert!(!gi.is_ignored("docs/public", "public", true));
    }

    #[test]
    fn sensitive_names() {
        assert!(sensitive_name_reason(".env").is_some());
        assert!(sensitive_name_reason(".env.local").is_some());
        assert!(sensitive_name_reason("id_rsa").is_some());
        assert!(sensitive_name_reason("id_ed25519").is_some());
        assert!(sensitive_name_reason("id_rsa.pub").is_none());
        assert!(sensitive_name_reason("server.pem").is_some());
        assert!(sensitive_name_reason("credentials.json").is_some());
        assert!(sensitive_name_reason("main.rs").is_none());
        assert!(sensitive_name_reason("README.md").is_none());
        assert!(sensitive_name_reason("config.toml").is_none());
    }

    #[test]
    fn abs_path_finder() {
        // 测试样例在运行时拼出盘符和冒号，避免这行源码本身被扫描成「本机绝对路径」
        let w = |letter: char, rest: &str| format!("{letter}:{rest}");
        let (n, s) = find_abs_paths(
            &format!("路径是 {} 谢谢", w('E', r"\ruanjian\PDF原图提取\a.exe")),
            2,
        );
        assert_eq!(n, 1);
        assert!(s[0].starts_with(&w('E', r"\ruanjian")));
        let (n2, _) = find_abs_paths("网址 https://github.com/abc 和 ab:\\nope", 2);
        assert_eq!(n2, 0);
        let (n3, _) = find_abs_paths(&format!("{} 和 {}", w('A', r"\b"), w('C', r"\Users\me")), 2);
        assert_eq!(n3, 2);
        // 系统公共路径不算隐私，不提醒
        let (n4, _) = find_abs_paths(
            "C:\\Windows\\Fonts 和 C:\\Program Files\\App 还有 C:\\ProgramData\\x",
            2,
        );
        assert_eq!(n4, 0);
        // 源码里的转义写法 "C:\\Windows\\Fonts" 也不能误报
        let (n5, _) = find_abs_paths(r#"let p = "C:\\Windows\\Fonts";"#, 2);
        assert_eq!(n5, 0);
        // 只写盘符根目录 "C:\\" 不算本机路径
        let (n6, _) = find_abs_paths(r#"let x = "C:\\";"#, 2);
        assert_eq!(n6, 0);
        // 源码里的私有路径要提醒，且展示时合并反斜杠
        let (n7, s7) = find_abs_paths(&format!(r#"let p = "{}";"#, w('E', r"\\ruanjian\\demo")), 2);
        assert_eq!(n7, 1);
        assert!(s7[0].starts_with(&w('E', r"\ruanjian\demo")));
    }

    #[test]
    fn cargo_meta() {
        let t = "[package]\nname = \"pdf-image-extractor\"\nversion = \"1.0.1\"\nedition = \"2021\"\n\n[dependencies]\nversion = \"9.9.9\"\n";
        let (n, v) = parse_cargo_meta(t);
        assert_eq!(n.as_deref(), Some("pdf-image-extractor"));
        assert_eq!(v.as_deref(), Some("1.0.1"));
    }

    #[test]
    fn json_field() {
        let t = "{\n  \"name\": \"demo-app\",\n  \"version\": \"2.3.4\",\n  \"scripts\": {\"build\": \"x\"}\n}";
        assert_eq!(json_str_field(t, "name").as_deref(), Some("demo-app"));
        assert_eq!(json_str_field(t, "version").as_deref(), Some("2.3.4"));
    }

    #[test]
    fn token_finder() {
        // 同样在运行时拼出前缀/标记，避免测试样例本身被扫描成令牌或私钥
        let t = format!(
            "let token = \"{}abcdefghijklmnopqrstuvwxyz0123456789\";",
            concat!("gh", "p_")
        );
        assert!(find_github_token(&t).is_some());
        assert!(find_github_token("ghp_short").is_none());
        let key_sample = format!(
            "{}RSA {}abc",
            concat!("-----BEGIN", " "),
            concat!("PRIVATE KEY", "-----")
        );
        assert!(has_private_key(&key_sample));
    }

    #[test]
    fn repo_marker_is_invisible_to_scan() {
        let base = std::env::temp_dir().join(format!("ghpub_marker_scan_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("main.py"), "print('hi')\n").unwrap();
        crate::store::write_repo_marker_if_needed(&base, "Allezs/Demo", "", "main").unwrap();

        let rep = scan(&base).unwrap();
        assert!(rep.upload.iter().any(|f| f.rel == "main.py"));
        assert!(!rep
            .upload
            .iter()
            .any(|f| f.rel == crate::store::REPO_MARKER_FILE));
        assert!(!rep
            .skipped
            .iter()
            .any(|s| s.rel == crate::store::REPO_MARKER_FILE));
        let gi = generate_gitignore(&rep);
        assert!(gi.contains(crate::store::REPO_MARKER_FILE));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn end_to_end_scan() {
        let base = std::env::temp_dir().join(format!("ghpub_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("src/bin")).unwrap();
        fs::write(base.join("src/bin/cli.rs"), "fn main() {}\n").unwrap();
        fs::create_dir_all(base.join("target/debug")).unwrap();
        fs::create_dir_all(base.join("docs")).unwrap();
        fs::write(
            base.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n",
        )
        .unwrap();
        fs::write(base.join("README.md"), "# demo\n").unwrap();
        fs::write(base.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(base.join("app.exe"), vec![0u8; 32]).unwrap();
        fs::write(base.join("target/debug/demo.exe"), vec![0u8; 32]).unwrap();
        fs::write(base.join(".env"), "SECRET=1\n").unwrap();
        fs::write(
            base.join("docs/help.txt"),
            format!("程序在 {} 里\n", concat!("D", ":\\abc\\demo.exe")),
        )
        .unwrap();
        fs::write(base.join(".gitignore"), "*.log\n").unwrap();
        fs::write(base.join("old.log"), "x\n").unwrap();
        fs::write(base.join("video.mp4"), vec![0u8; 16]).unwrap();

        let rep = scan(&base).unwrap();
        let up: Vec<&str> = rep.upload.iter().map(|f| f.rel.as_str()).collect();
        assert!(up.contains(&"src/main.rs"));
        assert!(up.contains(&"src/bin/cli.rs")); // Rust 的 src/bin 是源码，不能当编译输出跳过
        assert!(up.contains(&"Cargo.toml"));
        assert!(up.contains(&"README.md"));
        assert!(up.contains(&".gitignore"));
        // exe 这类发布成品不进仓库（留作 Release 附件），仍然跳过
        assert!(!up.contains(&"app.exe"));
        assert!(!up.contains(&"target/debug/demo.exe"));
        assert!(!up.contains(&"old.log"));
        assert!(!up.contains(&".env"));

        let find = |rel: &str| rep.upload.iter().find(|f| f.rel == rel).unwrap();
        let cargo = find("Cargo.toml");
        assert!(cargo.must && cargo.auto);
        let readme = find("README.md");
        assert!(readme.must && readme.auto);
        // 普通源码、.gitignore 不自动标记
        assert!(!find(".gitignore").must);
        assert!(!find("src/main.rs").must);
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.rel == "app.exe" && s.reason == SkipReason::Executable));

        assert_eq!(rep.project.kind, ProjectKind::Rust);
        assert_eq!(rep.project.version.as_deref(), Some("0.2.0"));
        assert_eq!(rep.blocked.len(), 1);
        assert!(rep.blocked[0].rel == ".env");

        let skip_dirs: Vec<&str> = rep
            .skipped
            .iter()
            .filter(|s| s.is_dir)
            .map(|s| s.rel.as_str())
            .collect();
        assert!(skip_dirs.contains(&"target"));

        // docs/help.txt 应触发本机路径提醒
        assert!(rep
            .warnings
            .iter()
            .any(|w| w.title == "包含本机绝对路径" && w.path == "docs/help.txt"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn marks_must_and_excluded() {
        let base = std::env::temp_dir().join(format!("ghpub_marks_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("ignored_dir/sub")).unwrap();
        fs::write(
            base.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(base.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(base.join("docs.txt"), "hello\n").unwrap();
        fs::write(base.join("app.exe"), vec![0u8; 32]).unwrap();
        fs::write(base.join("ignored_dir/tool.exe"), vec![0u8; 32]).unwrap();
        fs::write(base.join("ignored_dir/sub/data.txt"), "data\n").unwrap();
        fs::write(base.join(".env"), "SECRET=1\n").unwrap();
        fs::write(base.join(".gitignore"), "ignored_dir/\n").unwrap();

        let marks = Marks {
            must: vec![
                "app.exe".into(),
                "ignored_dir".into(), // 整个文件夹必须上传
                ".env".into(),        // 密钥类文件不允许放行
                "docs.txt".into(),
            ],
            excluded: vec!["src/main.rs".into()],
            unmust: vec![],
        };
        let rep = scan_with(&base, &marks).unwrap();
        let find = |rel: &str| rep.upload.iter().find(|f| f.rel == rel);

        // 被标记必须上传的 exe、被忽略的整个文件夹都进入上传清单，并带上 must 标记
        let exe = find("app.exe").expect("app.exe 应被强制上传");
        assert!(exe.must);
        assert!(!exe.auto, "用户手动标记的不算自动标记");
        let tool = find("ignored_dir/tool.exe").expect("ignored_dir/tool.exe 应随文件夹强制上传");
        assert!(tool.must);
        assert!(!tool.auto);
        assert!(find("ignored_dir/sub/data.txt").is_some());
        // docs.txt 被标记也必须上传
        assert!(find("docs.txt").unwrap().must);
        // 用户没手动标、但软件自动识别的项目清单：必须上传（自动）
        let cargo = find("Cargo.toml").unwrap();
        assert!(cargo.must && cargo.auto);

        // 手动排除的文件进入「已跳过」，原因是 UserExcluded
        assert!(find("src/main.rs").is_none());
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.rel == "src/main.rs" && s.reason == SkipReason::UserExcluded));

        // .env 即使被标记必须上传也仍然拦截
        assert!(rep.blocked.iter().any(|b| b.rel == ".env"));
        assert!(find(".env").is_none());

        // 生成的 .gitignore：包含手动排除的文件，不包含必须上传的内容
        let gi = generate_gitignore(&rep);
        assert!(gi.contains("/src/main.rs"), "{}", gi);
        assert!(!gi.contains("/app.exe"), "{}", gi);
        assert!(!gi.contains("ignored_dir"), "{}", gi);
        assert!(gi.contains("Thumbs.db"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auto_must_rules() {
        let base = std::env::temp_dir().join(format!("ghpub_auto_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("target/debug")).unwrap();
        fs::write(
            base.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(base.join("README.md"), "# demo\n").unwrap();
        fs::write(base.join("LICENSE"), "MIT\n").unwrap();
        fs::write(base.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(base.join("demo.exe"), vec![0u8; 64]).unwrap();
        fs::write(base.join("安装包.msi"), vec![0u8; 64]).unwrap();
        fs::write(base.join("helper.dll"), vec![0u8; 64]).unwrap();
        fs::write(base.join("target/debug/demo.exe"), vec![0u8; 64]).unwrap();

        // 1) 默认扫描：只有核心文件（项目清单 / 说明 / 许可证）自动标成必须上传
        let rep = scan(&base).unwrap();
        let find = |rel: &str| rep.upload.iter().find(|f| f.rel == rel);
        for rel in ["Cargo.toml", "README.md", "LICENSE"] {
            let f = find(rel).unwrap_or_else(|| panic!("{} 应在将上传里", rel));
            assert!(f.must && f.auto, "{} 应为自动必须上传", rel);
        }
        // 普通源码不自动标；exe / msi / dll 都不进仓库，留作 Release 附件
        let main_rs = find("src/main.rs").unwrap();
        assert!(!main_rs.must && !main_rs.auto);
        assert!(find("demo.exe").is_none());
        assert!(find("安装包.msi").is_none());
        assert!(find("helper.dll").is_none());
        assert!(find("target/debug/demo.exe").is_none());
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.rel == "demo.exe" && s.reason == SkipReason::Executable));
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.rel == "安装包.msi" && s.reason == SkipReason::Executable));
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.rel == "helper.dll" && s.reason == SkipReason::Executable));
        let gi = generate_gitignore(&rep);
        assert!(gi.contains("/demo.exe"), "{}", gi);
        assert!(gi.contains("/helper.dll"), "{}", gi);

        // 2) 取消自动标记（unmust）：README 变成普通文件（不再必须上传），Cargo.toml 仍是自动必须上传
        let m = Marks {
            unmust: vec!["README.md".into()],
            ..Default::default()
        };
        let rep2 = scan_with(&base, &m).unwrap();
        let readme = rep2.upload.iter().find(|f| f.rel == "README.md").unwrap();
        assert!(!readme.must && !readme.auto);
        assert!(
            rep2.upload
                .iter()
                .find(|f| f.rel == "Cargo.toml")
                .unwrap()
                .must
        );

        // 3) 手动排除优先于自动标记：README 被排除后不再上传
        let m2 = Marks {
            excluded: vec!["README.md".into()],
            ..Default::default()
        };
        let rep3 = scan_with(&base, &m2).unwrap();
        assert!(rep3.upload.iter().find(|f| f.rel == "README.md").is_none());
        assert!(rep3
            .skipped
            .iter()
            .any(|s| s.rel == "README.md" && s.reason == SkipReason::UserExcluded));

        // 4) 在「已跳过」里手动把 exe 设为必须上传 → 进入将上传，auto = false
        let m3 = Marks {
            must: vec!["demo.exe".into()],
            ..Default::default()
        };
        let rep4 = scan_with(&base, &m3).unwrap();
        let exe = rep4.upload.iter().find(|f| f.rel == "demo.exe").unwrap();
        assert!(exe.must && !exe.auto);
        assert!(!generate_gitignore(&rep4).contains("/demo.exe"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn folder_must_and_exclude() {
        let base = std::env::temp_dir().join(format!("ghpub_folder_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("assets/sub")).unwrap();
        fs::write(
            base.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(base.join("assets/a.txt"), "a\n").unwrap();
        fs::write(base.join("assets/sub/b.txt"), "b\n").unwrap();
        fs::write(base.join("main.rs"), "fn main() {}\n").unwrap();

        // 整个文件夹标为必须上传：里面的文件（含子文件夹）全部进上传清单，must = true 且不是自动标记
        let m = Marks {
            must: vec!["assets".into()],
            ..Default::default()
        };
        let rep = scan_with(&base, &m).unwrap();
        for rel in ["assets/a.txt", "assets/sub/b.txt"] {
            let f = rep
                .upload
                .iter()
                .find(|f| f.rel == rel)
                .unwrap_or_else(|| panic!("{} 应上传", rel));
            assert!(f.must && !f.auto);
        }

        // 手动取消父文件夹里某一个文件的必须上传：该文件按普通规则回到「可上传」，同文件夹其他文件仍是必须上传
        let m_child = Marks {
            must: vec!["assets".into()],
            unmust: vec!["assets/a.txt".into()],
            ..Default::default()
        };
        let rep_child = scan_with(&base, &m_child).unwrap();
        let a = rep_child
            .upload
            .iter()
            .find(|f| f.rel == "assets/a.txt")
            .expect("assets/a.txt 应仍在可上传");
        assert!(!a.must && !a.auto, "取消必须上传的文件应回到可上传");
        let b = rep_child
            .upload
            .iter()
            .find(|f| f.rel == "assets/sub/b.txt")
            .expect("assets/sub/b.txt 应上传");
        assert!(b.must && !b.auto);

        // 取消整个文件夹的必须上传（store 清掉 must 并记 unmust assets）：里面文件都回到可上传
        let m_cancel = Marks {
            unmust: vec!["assets".into()],
            ..Default::default()
        };
        let rep_cancel = scan_with(&base, &m_cancel).unwrap();
        for rel in ["assets/a.txt", "assets/sub/b.txt"] {
            let f = rep_cancel
                .upload
                .iter()
                .find(|f| f.rel == rel)
                .unwrap_or_else(|| panic!("{} 应回到可上传", rel));
            assert!(
                !f.must && !f.auto,
                "{} 取消整个文件夹后不应再是必须上传",
                rel
            );
        }

        // 整个文件夹排除：目录整项进「已跳过」（原因：你手动排除了它），里面的文件一个都不上传
        let m2 = Marks {
            excluded: vec!["assets".into()],
            ..Default::default()
        };
        let rep2 = scan_with(&base, &m2).unwrap();
        assert!(rep2.upload.iter().all(|f| !f.rel.starts_with("assets/")));
        let dir = rep2
            .skipped
            .iter()
            .find(|s| s.rel == "assets")
            .expect("assets 应作为一个被排除的目录出现在已跳过");
        assert!(dir.is_dir && dir.reason == SkipReason::UserExcluded && dir.files == 2);
        // 生成的 .gitignore 里列出这个被排除的目录
        assert!(generate_gitignore(&rep2).contains("/assets"));

        let _ = fs::remove_dir_all(&base);
    }
}
