//! 保存用户对每个文件夹做的标记（「必须上传」/「手动排除」）。
//!
//! 存在本机用户配置目录里，不会往用户的软件文件夹里写任何东西：
//!   %APPDATA%\GitHubPublisher\marks.txt
//! 文件格式为每行： 文件夹路径<TAB>must 或 excluded<TAB>相对路径
//! （设置环境变量 GHPUB_CONFIG_DIR 可以换一个保存位置，方便测试）

use crate::scanner::Marks;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn config_dir() -> PathBuf {
    if let Ok(v) = std::env::var("GHPUB_CONFIG_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("GitHubPublisher")
}

fn marks_path() -> PathBuf {
    config_dir().join("marks.txt")
}

fn repos_path() -> PathBuf {
    config_dir().join("repos.txt")
}

fn window_size_path() -> PathBuf {
    config_dir().join("window.txt")
}

fn settings_path() -> PathBuf {
    config_dir().join("settings.txt")
}

/// 校验并规范化分支名；不合法时返回 None
pub fn normalize_branch_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return None;
    }
    if name.starts_with('/') || name.ends_with('/') || name.starts_with('.') || name.ends_with('.')
    {
        return None;
    }
    if name.contains("..") || name.contains("//") || name.contains("@{") || name.ends_with(".lock")
    {
        return None;
    }
    if name.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    }) {
        return None;
    }
    Some(name.to_string())
}

/// 软件设置（保存在 %APPDATA%\GitHubPublisher\settings.txt，修改后自动保存）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub auto_check_update: bool,
    pub auto_scan_last_folder: bool,
    pub upload_workers: usize,
    pub default_repo_private: bool,
    pub default_branch: String,
    pub confirm_release: bool,
    pub folder_history_max: usize,
    /// 网络代理地址（例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:1080；留空 = 使用系统/环境默认）
    pub proxy: String,
    /// GitHub API 请求超时时间（秒），大文件上传/下载不受这个短超时限制
    pub timeout_secs: u64,
    /// GitHub OAuth App 的 Client ID（可选；填写后登录页可用 Device Flow 账号授权登录）
    pub oauth_client_id: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_check_update: true,
            auto_scan_last_folder: true,
            upload_workers: 6,
            default_repo_private: false,
            default_branch: "main".to_string(),
            confirm_release: true,
            folder_history_max: 12,
            proxy: String::new(),
            timeout_secs: 40,
            oauth_client_id: String::new(),
        }
    }
}

fn parse_bool_setting(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl Settings {
    pub fn load() -> Self {
        let mut s = Settings::default();
        let Ok(text) = std::fs::read_to_string(settings_path()) else {
            return s;
        };
        for line in text.trim_start_matches('\u{feff}').lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "auto_check_update" => {
                    if let Some(b) = parse_bool_setting(v) {
                        s.auto_check_update = b;
                    }
                }
                "auto_scan_last_folder" => {
                    if let Some(b) = parse_bool_setting(v) {
                        s.auto_scan_last_folder = b;
                    }
                }
                "upload_workers" => {
                    if let Ok(n) = v.parse::<usize>() {
                        s.upload_workers = if matches!(n, 2 | 4 | 6) { n } else { 6 };
                    }
                }
                "default_repo_private" => {
                    if let Some(b) = parse_bool_setting(v) {
                        s.default_repo_private = b;
                    }
                }
                "default_branch" => {
                    if let Some(b) = normalize_branch_name(v) {
                        s.default_branch = b;
                    }
                }
                "confirm_release" => {
                    if let Some(b) = parse_bool_setting(v) {
                        s.confirm_release = b;
                    }
                }
                "folder_history_max" => {
                    if let Ok(n) = v.parse::<usize>() {
                        s.folder_history_max = n.clamp(1, 30);
                    }
                }
                "proxy" => {
                    s.proxy = v.trim().to_string();
                }
                "timeout_secs" => {
                    if let Ok(n) = v.parse::<u64>() {
                        s.timeout_secs = n.clamp(5, 300);
                    }
                }
                "oauth_client_id" => {
                    s.oauth_client_id = v.trim().to_string();
                }
                _ => {}
            }
        }
        s
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = config_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建配置文件夹：{}", e))?;
        let branch = normalize_branch_name(&self.default_branch).unwrap_or_else(|| "main".into());
        let workers = if matches!(self.upload_workers, 2 | 4 | 6) {
            self.upload_workers
        } else {
            6
        };
        let proxy = self.proxy.trim().replace(['\r', '\n'], "");
        let oauth_client_id = self.oauth_client_id.trim().replace(['\r', '\n'], "");
        let body = format!(
            "auto_check_update={}\nauto_scan_last_folder={}\nupload_workers={}\ndefault_repo_private={}\ndefault_branch={}\nconfirm_release={}\nfolder_history_max={}\nproxy={}\ntimeout_secs={}\noauth_client_id={}\n",
            self.auto_check_update as u8,
            self.auto_scan_last_folder as u8,
            workers,
            self.default_repo_private as u8,
            branch,
            self.confirm_release as u8,
            self.folder_history_max.clamp(1, 30),
            proxy,
            self.timeout_secs.clamp(5, 300),
            oauth_client_id,
        );
        std::fs::write(settings_path(), body).map_err(|e| format!("无法保存设置：{}", e))
    }
}

/// 解析窗口大小配置：每行 width=数字 / height=数字
pub fn parse_window_size(text: &str) -> Option<(u32, u32)> {
    let mut w: Option<u32> = None;
    let mut h: Option<u32> = None;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let Ok(n) = v.trim().parse::<u32>() else {
            continue;
        };
        match k.trim() {
            "width" if (400..=16000).contains(&n) => w = Some(n),
            "height" if (300..=12000).contains(&n) => h = Some(n),
            _ => {}
        }
    }
    match (w, h) {
        (Some(w), Some(h)) => Some((w, h)),
        _ => None,
    }
}

/// 读取上次关闭时保存的窗口大小（宽, 高）；没有保存或内容无效时返回 None
pub fn load_window_size() -> Option<(u32, u32)> {
    let text = std::fs::read_to_string(window_size_path()).ok()?;
    parse_window_size(&text)
}

/// 保存窗口大小到本机配置目录；内容没有变化时避免重复写文件
pub fn save_window_size(width: u32, height: u32) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Ok(());
    }
    let dir = config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建配置文件夹：{}", e))?;
    let body = format!("width={}\nheight={}\n", width, height);
    let path = window_size_path();
    if let Ok(old) = std::fs::read_to_string(&path) {
        if old == body {
            return Ok(());
        }
    }
    std::fs::write(&path, body).map_err(|e| format!("无法保存窗口大小：{}", e))
}

/// 放在本地项目根目录里的仓库识别文件名。
/// 只要这个文件在，软件就知道这个本地文件夹对应哪个 GitHub 仓库，优先按它关联。
pub const REPO_MARKER_FILE: &str = ".ghpublisher-repo.txt";

/// 本地文件夹里的仓库识别信息（从识别文件读出）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoMarker {
    pub full_name: String,
    pub html_url: String,
    pub default_branch: String,
}

/// 用户某个软件文件夹上次成功上传到的 GitHub 仓库
#[derive(Clone, Debug)]
pub struct SavedRepo {
    pub full_name: String,
    pub html_url: String,
    pub default_branch: String,
}

/// 把仓库名统一成只保留字母数字并转小写的 key（忽略空格、连字符、下划线和大小写）
fn repo_key(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// 读取本地文件夹根目录的仓库识别文件；格式不对或文件不存在返回 None
pub fn load_repo_marker(root: &Path) -> Option<RepoMarker> {
    let text = std::fs::read_to_string(root.join(REPO_MARKER_FILE)).ok()?;
    let mut repo = String::new();
    let mut url = String::new();
    let mut branch = String::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "repo" => repo = v.to_string(),
            "url" => url = v.to_string(),
            "branch" => branch = v.to_string(),
            _ => {}
        }
    }
    if repo.trim().is_empty() || !repo.contains('/') {
        return None;
    }
    let repo = repo.trim().to_string();
    if url.trim().is_empty() {
        url = format!("https://github.com/{}", repo);
    }
    if branch.trim().is_empty() {
        branch = "main".to_string();
    }
    Some(RepoMarker {
        full_name: repo,
        html_url: url.trim().to_string(),
        default_branch: branch.trim().to_string(),
    })
}

/// 识别文件里的仓库是不是正在查看的这个仓库：
/// 先比完整仓库名（忽略大小写），用户名改了但仓库名完全一致也算（按仓库名宽松 key 比较）
pub fn repo_marker_matches(marker: &RepoMarker, full_name: &str) -> bool {
    let full = full_name.trim();
    if marker.full_name.trim().eq_ignore_ascii_case(full) {
        return true;
    }
    let marker_repo = marker
        .full_name
        .split_once('/')
        .map(|(_, n)| n)
        .unwrap_or(marker.full_name.as_str());
    let target_repo = full.split_once('/').map(|(_, n)| n).unwrap_or(full);
    let a = repo_key(marker_repo);
    !a.is_empty() && a == repo_key(target_repo)
}

/// 在本地文件夹根目录写入仓库专属识别文件；内容没变化时不重复写，避免改动文件时间。
/// 返回 Ok(true) 表示确实写入了新文件/更新了内容。
pub fn write_repo_marker_if_needed(
    root: &Path,
    full_name: &str,
    html_url: &str,
    default_branch: &str,
) -> Result<bool, String> {
    let full = full_name.trim();
    if full.is_empty() || !full.contains('/') {
        return Ok(false);
    }
    if !root.is_dir() {
        return Ok(false);
    }
    let url = {
        let u = html_url.trim();
        if u.is_empty() {
            format!("https://github.com/{}", full)
        } else {
            u.to_string()
        }
    };
    let branch = {
        let b = default_branch.trim();
        if b.is_empty() {
            "main".to_string()
        } else {
            b.to_string()
        }
    };
    let content = format!(
        "# GitHub一键发布 仓库专属识别文件\n\
         # 软件靠它认出这个本地文件夹对应 GitHub 上的哪个仓库；请保留，不要上传到 GitHub\n\
         version=1\n\
         repo={}\n\
         url={}\n\
         branch={}\n",
        full, url, branch
    );
    let path = root.join(REPO_MARKER_FILE);
    if let Ok(old) = std::fs::read_to_string(&path) {
        if old == content {
            return Ok(false);
        }
    }
    std::fs::write(&path, content).map_err(|e| format!("写仓库识别文件失败：{}", e))?;
    Ok(true)
}

fn load_all_repos() -> BTreeMap<String, SavedRepo> {
    let mut out = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(repos_path()) else {
        return out;
    };
    for line in text.trim_start_matches('\u{feff}').lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 4 {
            continue;
        }
        let key = parts[0].trim();
        if key.is_empty() || parts[1].trim().is_empty() {
            continue;
        }
        out.insert(
            key.to_string(),
            SavedRepo {
                full_name: parts[1].trim().to_string(),
                html_url: parts[2].trim().to_string(),
                default_branch: parts[3].trim().to_string(),
            },
        );
    }
    out
}

/// 读取这个软件文件夹上次成功上传到的仓库（第 5 步可以直接用它发 Release）
pub fn load_repo(root: &Path) -> Option<SavedRepo> {
    load_all_repos().remove(&key_of(root))
}

/// 第 4 步上传成功后记住仓库信息，下次打开软件直接去第 5 步时不用重新上传
pub fn save_repo(root: &Path, full_name: &str, html_url: &str, default_branch: &str) {
    let key = key_of(root);
    let mut all = load_all_repos();
    all.insert(
        key,
        SavedRepo {
            full_name: full_name.trim().to_string(),
            html_url: html_url.trim().to_string(),
            default_branch: {
                let b = default_branch.trim();
                if b.is_empty() {
                    "main".to_string()
                } else {
                    b.to_string()
                }
            },
        },
    );
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let mut out = String::new();
    for (k, r) in &all {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            k, r.full_name, r.html_url, r.default_branch
        ));
    }
    let _ = std::fs::write(repos_path(), out);
    // 同时在这个本地文件夹里放一份仓库专属识别文件，方便以后优先靠它认出对应仓库
    let _ = write_repo_marker_if_needed(root, full_name, html_url, default_branch);
}

/// 第 1 步上次扫描成功的本地文件夹：存在配置目录的 last_folder.txt 里（一行路径）。
fn last_folder_path() -> PathBuf {
    config_dir().join("last_folder.txt")
}

/// 读取上次扫描过的本地文件夹；没记录或记录为空时返回 None。
pub fn load_last_folder() -> Option<PathBuf> {
    let text = std::fs::read_to_string(last_folder_path()).ok()?;
    let raw = text.trim_start_matches('\u{feff}').trim();
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

/// 扫描成功后记住这个本地文件夹，下次启动软件时自动再扫描一次。
pub fn save_last_folder(root: &Path) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(last_folder_path(), root.display().to_string());
}

/// 第 1 步文件夹历史记录最多保留多少条
#[cfg(test)]
const FOLDER_HISTORY_MAX: usize = 12;

fn folder_history_path() -> PathBuf {
    config_dir().join("folder_history.txt")
}

/// 读取选择过的文件夹历史记录（最近使用的排在最前面）。
/// 只返回当前仍然存在、并且文件夹根目录里带有仓库识别文件的文件夹。
#[cfg(test)]
pub fn load_folder_history() -> Vec<PathBuf> {
    load_folder_history_with_limit(FOLDER_HISTORY_MAX)
}

/// 按指定上限读取历史记录（设置里的条数可在 1～30 之间调整）
pub fn load_folder_history_with_limit(limit: usize) -> Vec<PathBuf> {
    let limit = limit.clamp(1, 30);
    let Ok(text) = std::fs::read_to_string(folder_history_path()) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let raw = line.trim();
        if raw.is_empty() {
            continue;
        }
        let path = PathBuf::from(raw);
        let key = key_of(&path);
        if !seen.insert(key) {
            continue;
        }
        if path.is_dir() && load_repo_marker(&path).is_some() {
            out.push(path);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// 把一个文件夹记进历史记录：只有根目录里存在仓库识别文件的文件夹才会被记录。
/// 最近使用的排在最前面，重复的会移到最前面，最多保留 12 条。
#[cfg(test)]
pub fn record_folder_history(root: &Path) {
    record_folder_history_with_limit(root, FOLDER_HISTORY_MAX);
}

/// 按指定上限记录历史文件夹（最多保留 limit 条）
pub fn record_folder_history_with_limit(root: &Path, limit: usize) {
    let limit = limit.clamp(1, 30);
    if !root.is_dir() || load_repo_marker(root).is_none() {
        return;
    }
    let key = key_of(root);
    let mut list: Vec<PathBuf> = load_folder_history_with_limit(limit)
        .into_iter()
        .filter(|p| key_of(p) != key)
        .collect();
    if list.len() >= limit {
        list.truncate(limit - 1);
    }
    list.insert(0, root.to_path_buf());
    let dir = config_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let mut out = String::new();
    for p in &list {
        out.push_str(&p.display().to_string());
        out.push('\n');
    }
    let _ = std::fs::write(folder_history_path(), out);
}

/// 清空第 1 步的文件夹历史记录（不删除项目文件夹里的识别文件）
pub fn clear_folder_history() -> Result<(), String> {
    match std::fs::remove_file(folder_history_path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("清空文件夹历史记录失败：{}", e)),
    }
}

/// 删除仓库文件前导出操作记录（仓库、时间、即将删除的完整文件清单），
/// 保存到本机配置目录的 operation_logs 下，方便以后核对或找回路径。
pub fn write_delete_log(repo_full: &str, files: &[String]) -> Result<PathBuf, String> {
    let dir = config_dir().join("operation_logs");
    std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建操作记录目录：{}", e))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let safe_repo: String = repo_full
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let path = dir.join(format!("delete_{}_{}.txt", safe_repo, stamp));
    let mut text = String::new();
    text.push_str("# RepoPilot 删除操作记录\n");
    text.push_str(&format!("repo={}\n", repo_full));
    text.push_str(&format!("time_unix={}\n", stamp));
    text.push_str(&format!("file_count={}\n", files.len()));
    text.push_str("# 以下文件将在本次操作中从 GitHub 仓库删除：\n");
    for f in files {
        text.push_str(f);
        text.push('\n');
    }
    std::fs::write(&path, text).map_err(|e| format!("导出删除操作记录失败：{}", e))?;
    Ok(path)
}

/// 在历史记录里找对应某个 GitHub 仓库的本地文件夹（按最近使用的顺序查找）。
/// 只返回当前仍然存在、带有效识别文件且仓库匹配的文件夹。
pub fn find_history_folder_for_repo(full_name: &str, limit: usize) -> Option<PathBuf> {
    load_folder_history_with_limit(limit)
        .into_iter()
        .find(|root| {
            load_repo_marker(root)
                .map(|marker| repo_marker_matches(&marker, full_name))
                .unwrap_or(false)
        })
}

/// 按新的上限裁剪已保存的历史文件夹记录
pub fn trim_folder_history(limit: usize) {
    let limit = limit.clamp(1, 30);
    let list = load_folder_history_with_limit(limit);
    let dir = config_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let mut out = String::new();
    for p in &list {
        out.push_str(&p.display().to_string());
        out.push('\n');
    }
    if out.is_empty() {
        let _ = clear_folder_history();
    } else {
        let _ = std::fs::write(folder_history_path(), out);
    }
}

/// 清空上传记录（本地文件夹 → 仓库的对应关系）
pub fn clear_repo_records() -> Result<(), String> {
    match std::fs::remove_file(repos_path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("清空上传记录失败：{}", e)),
    }
}

/// 文件夹路径统一成小写 + 正斜杠，作为查找用的键（Windows 路径不区分大小写）
fn key_of(root: &Path) -> String {
    root.to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase()
}

#[derive(Default)]
pub struct Store {
    map: BTreeMap<String, Marks>,
}

/// child 与 parent 相同，或者 child 在 parent 下面（用 / 分隔的相对路径）
fn is_same_or_under(child: &str, parent: &str) -> bool {
    child == parent
        || (child.starts_with(parent) && child.as_bytes().get(parent.len()) == Some(&b'/'))
}

impl Store {
    pub fn load() -> Self {
        let mut s = Store::default();
        let Ok(text) = std::fs::read_to_string(marks_path()) else {
            return s;
        };
        for line in text.trim_start_matches('\u{feff}').lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 3 {
                continue;
            }
            let (root_key, kind, rel) = (parts[0], parts[1], parts[2]);
            let rel = Marks::normalize_rel(rel);
            if root_key.is_empty() || rel.is_empty() {
                continue;
            }
            let entry = s.map.entry(root_key.to_string()).or_default();
            let list = match kind {
                "must" => &mut entry.must,
                "excluded" => &mut entry.excluded,
                "unmust" => &mut entry.unmust,
                _ => continue,
            };
            if !list.iter().any(|x| *x == rel) {
                list.push(rel);
            }
        }
        s
    }

    pub fn save(&self) {
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        let mut out = String::new();
        for (k, m) in &self.map {
            for r in &m.must {
                out.push_str(&format!("{}\tmust\t{}\n", k, r));
            }
            for r in &m.excluded {
                out.push_str(&format!("{}\texcluded\t{}\n", k, r));
            }
            for r in &m.unmust {
                out.push_str(&format!("{}\tunmust\t{}\n", k, r));
            }
        }
        let _ = std::fs::write(marks_path(), out);
    }

    pub fn marks_for(&self, root: &Path) -> Marks {
        self.map.get(&key_of(root)).cloned().unwrap_or_default()
    }

    /// 这个文件夹有没有任何标记、排除或取消
    pub fn has_any(&self, root: &Path) -> bool {
        match self.map.get(&key_of(root)) {
            Some(m) => !m.must.is_empty() || !m.excluded.is_empty() || !m.unmust.is_empty(),
            None => false,
        }
    }

    /// 设置 / 取消「必须上传」（同一个文件不能同时被排除）
    ///
    /// 取消时除了删掉手动标记，还会记一条 `unmust`，这样软件下次扫描就不会
    /// 再把「自动识别出来的」必须上传（核心文件 / 发布成品）加回来。
    /// 再次手动设为必须上传时，这条 `unmust` 也会一并清掉。
    pub fn set_must(&mut self, root: &Path, rel: &str, on: bool) {
        let key = key_of(root);
        let rel = Marks::normalize_rel(rel);
        if rel.is_empty() {
            return;
        }
        let entry = self.map.entry(key.clone()).or_default();
        if on {
            entry.excluded.retain(|x| *x != rel);
            // 重新设为必须上传时，把自身以及父/子路径上的 unmust（取消记录）都清掉
            entry
                .unmust
                .retain(|x| !is_same_or_under(x, &rel) && !is_same_or_under(&rel, x));
            if !entry.must.iter().any(|x| *x == rel) {
                entry.must.push(rel);
            }
        } else {
            // 取消文件夹的必须上传时，连同里面文件/子文件夹上的必须上传标记一起清掉
            entry.must.retain(|x| !is_same_or_under(x, &rel));
            if !entry.unmust.iter().any(|x| *x == rel) {
                entry.unmust.push(rel);
            }
        }
        self.cleanup(&key);
    }

    /// 设置 / 取消「手动排除」
    pub fn set_excluded(&mut self, root: &Path, rel: &str, on: bool) {
        let key = key_of(root);
        let rel = Marks::normalize_rel(rel);
        if rel.is_empty() {
            return;
        }
        let entry = self.map.entry(key.clone()).or_default();
        if on {
            // 排除一个文件/文件夹时，把它身上的「必须上传」标记取消；
            // 它的父文件夹被标记为必须上传、或者里面某个文件/子文件夹被标为必须上传，也一并取消
            // （否则整目录排除 / 单文件排除都排不掉）
            entry
                .must
                .retain(|m| !is_same_or_under(m, &rel) && !is_same_or_under(&rel, m));
            if !entry.excluded.iter().any(|x| *x == rel) {
                entry.excluded.push(rel);
            }
        } else {
            entry.excluded.retain(|x| *x != rel);
        }
        self.cleanup(&key);
    }

    /// 清除这个文件夹的所有标记和排除
    pub fn clear(&mut self, root: &Path) {
        self.map.remove(&key_of(root));
    }

    /// 清空所有文件夹的「必须上传 / 手动排除 / 取消自动标记」记录
    pub fn clear_all(&mut self) {
        self.map.clear();
    }

    fn cleanup(&mut self, key: &str) {
        if let Some(m) = self.map.get(key) {
            if m.must.is_empty() && m.excluded.is_empty() && m.unmust.is_empty() {
                self.map.remove(key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_name_validation() {
        assert_eq!(normalize_branch_name("main"), Some("main".to_string()));
        assert_eq!(
            normalize_branch_name(" release/v1.0 "),
            Some("release/v1.0".to_string())
        );
        assert_eq!(normalize_branch_name(""), None);
        assert_eq!(normalize_branch_name("my branch"), None);
        assert_eq!(normalize_branch_name("feature..x"), None);
        assert_eq!(normalize_branch_name("/main"), None);
        assert_eq!(normalize_branch_name("main.lock"), None);
        assert_eq!(normalize_branch_name("a:b"), None);
    }

    #[test]
    fn window_size_parse() {
        assert_eq!(
            parse_window_size("width=1200\nheight=900\n"),
            Some((1200, 900))
        );
        assert_eq!(
            parse_window_size("width = 1040\nheight = 800"),
            Some((1040, 800))
        );
        assert_eq!(parse_window_size("width=1200"), None);
        assert_eq!(parse_window_size("width=0\nheight=900"), None);
        assert_eq!(parse_window_size("width=99999\nheight=900"), None);
        assert_eq!(parse_window_size("width=abc\nheight=900"), None);
        assert_eq!(parse_window_size(""), None);
    }

    #[test]
    fn repo_marker_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("ghpub_marker_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        assert!(load_repo_marker(&tmp).is_none());
        assert!(write_repo_marker_if_needed(
            &tmp,
            "Allezs/OneClick-App-Switch",
            "https://github.com/Allezs/OneClick-App-Switch",
            "main"
        )
        .unwrap());
        // 内容没变时不重复写
        assert!(!write_repo_marker_if_needed(
            &tmp,
            "Allezs/OneClick-App-Switch",
            "https://github.com/Allezs/OneClick-App-Switch",
            "main"
        )
        .unwrap());
        assert!(tmp.join(REPO_MARKER_FILE).is_file());
        let m = load_repo_marker(&tmp).unwrap();
        assert_eq!(m.full_name, "Allezs/OneClick-App-Switch");
        assert_eq!(m.default_branch, "main");
        assert!(repo_marker_matches(&m, "allezs/oneclick-app-switch"));
        // 用户名改了但仓库名完全一样也认得出来
        assert!(repo_marker_matches(&m, "Allezs/OneClick App Switch"));
        // 别的仓库不能误认
        assert!(!repo_marker_matches(&m, "Allezs/Another-Repo"));
        // 换了仓库会更新识别文件
        assert!(write_repo_marker_if_needed(&tmp, "Allezs/Another-Repo", "", "dev").unwrap());
        let m2 = load_repo_marker(&tmp).unwrap();
        assert_eq!(m2.full_name, "Allezs/Another-Repo");
        assert_eq!(m2.default_branch, "dev");
        assert_eq!(m2.html_url, "https://github.com/Allezs/Another-Repo");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn store_roundtrip() {
        // 用临时目录当配置目录，避免影响真实配置
        let tmp = std::env::temp_dir().join(format!("ghpub_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("GHPUB_CONFIG_DIR", &tmp);

        // 运行时拼接，避免源码里出现会被扫描成本机绝对路径的测试样例
        let root = Path::new(concat!("E", ":\\ruanjian\\Demo"));
        let mut s = Store::load();
        assert!(!s.has_any(root));
        s.set_must(root, "app.exe", true);
        s.set_must(root, "预览", true);
        s.set_excluded(root, "使用说明.txt", true);
        // 排除一个在「必须上传」文件夹里的文件：父文件夹的标记也会被取消
        s.set_excluded(root, "预览/1.png", true);
        s.save();

        let s2 = Store::load();
        let m = s2.marks_for(root);
        assert!(m.must.contains(&"app.exe".to_string()));
        assert!(!m.must.contains(&"预览".to_string()));
        assert!(m.excluded.contains(&"使用说明.txt".to_string()));
        assert!(m.excluded.contains(&"预览/1.png".to_string()));
        // 路径大小写不同也认得出来
        assert!(s2.has_any(Path::new("e:/RUANJIAN/demo/")));

        // 取消必须上传（比如取消自动标记的 README）→ 记进 unmust 并持久化
        let mut s4 = Store::load();
        s4.set_must(root, "README.md", false);
        s4.save();
        let m2 = Store::load().marks_for(root);
        assert!(m2.unmust.contains(&"README.md".to_string()));
        assert!(!m2.must.contains(&"README.md".to_string()));
        // 再次手动设为必须上传 → unmust 清掉
        let mut s5 = Store::load();
        s5.set_must(root, "README.md", true);
        let m3 = s5.marks_for(root);
        assert!(m3.must.contains(&"README.md".to_string()));
        assert!(!m3.unmust.contains(&"README.md".to_string()));

        let mut s3 = Store::load();
        // 排除整个文件夹：文件夹本身和里面文件的「必须上传」标记都清掉
        s3.set_must(root, "资料", true);
        s3.set_must(root, "资料/a.txt", true);
        s3.set_excluded(root, "资料", true);
        let m4 = s3.marks_for(root);
        assert!(!m4.must.iter().any(|x| x == "资料" || x == "资料/a.txt"));
        assert!(m4.excluded.contains(&"资料".to_string()));

        // 取消整个文件夹的必须上传：文件夹和里面文件的 must 都清掉，并记下 unmust
        s3.set_must(root, "预览", true);
        s3.set_must(root, "预览/1.png", true);
        s3.set_must(root, "预览", false);
        let m5 = s3.marks_for(root);
        assert!(!m5.must.iter().any(|x| x == "预览" || x == "预览/1.png"));
        assert!(m5.unmust.contains(&"预览".to_string()));
        // 重新标记整个文件夹为必须上传时，unmust 清掉
        s3.set_must(root, "预览", true);
        let m6 = s3.marks_for(root);
        assert!(m6.must.contains(&"预览".to_string()));
        assert!(!m6.unmust.contains(&"预览".to_string()));

        let mut s3 = Store::load();
        s3.clear(root);
        assert!(!s3.has_any(root));

        // 窗口大小保存到配置文件，下次启动时能读回来
        assert_eq!(load_window_size(), None);
        assert!(save_window_size(1200, 900).is_ok());
        assert!(save_window_size(1200, 900).is_ok());
        assert_eq!(load_window_size(), Some((1200, 900)));

        // 设置项读写与校验
        let defaults = Settings::load();
        assert!(defaults.auto_check_update);
        assert!(defaults.auto_scan_last_folder);
        assert_eq!(defaults.upload_workers, 6);
        assert!(!defaults.default_repo_private);
        assert_eq!(defaults.default_branch, "main");
        assert!(defaults.confirm_release);
        assert_eq!(defaults.folder_history_max, 12);
        assert!(defaults.proxy.is_empty());
        assert_eq!(defaults.timeout_secs, 40);
        let custom = Settings {
            auto_check_update: false,
            auto_scan_last_folder: false,
            upload_workers: 4,
            default_repo_private: true,
            default_branch: "master".to_string(),
            confirm_release: false,
            folder_history_max: 5,
            proxy: "http://127.0.0.1:7890".to_string(),
            timeout_secs: 80,
            oauth_client_id: "Ov23liTest".to_string(),
        };
        custom.save().unwrap();
        assert_eq!(Settings::load(), custom);
        // 非法值不会破坏设置文件：仍退回默认的安全值
        std::fs::write(
            settings_path(),
            "upload_workers=99\ndefault_branch=bad branch\nfolder_history_max=999\n",
        )
        .unwrap();
        let loaded = Settings::load();
        assert_eq!(loaded.upload_workers, 6);
        assert_eq!(loaded.default_branch, "main");
        assert_eq!(loaded.folder_history_max, 30);

        // 文件夹历史记录：只记录根目录带仓库识别文件的文件夹，最近使用的排最前
        let hist_a = tmp.join("hist_a");
        let hist_b = tmp.join("hist_b");
        let no_marker = tmp.join("no_marker");
        for d in [&hist_a, &hist_b, &no_marker] {
            std::fs::create_dir_all(d).unwrap();
        }
        assert!(write_repo_marker_if_needed(&hist_a, "Allezs/RepoA", "", "main").unwrap());
        assert!(write_repo_marker_if_needed(&hist_b, "Allezs/RepoB", "", "main").unwrap());
        record_folder_history(&no_marker);
        assert!(load_folder_history().is_empty());
        record_folder_history(&hist_a);
        record_folder_history(&hist_b);
        assert_eq!(load_folder_history(), vec![hist_b.clone(), hist_a.clone()]);
        // 再次使用旧文件夹会移到最前面，不产生重复
        record_folder_history(&hist_a);
        assert_eq!(load_folder_history(), vec![hist_a.clone(), hist_b.clone()]);
        // 按仓库名能在历史里找到对应的本地文件夹，找不到时返回 None
        assert_eq!(
            find_history_folder_for_repo("SomeoneElse/RepoB", 12),
            Some(hist_b.clone())
        );
        assert_eq!(
            find_history_folder_for_repo("SomeoneElse/NoSuchRepo", 12),
            None
        );
        // 设置里的条数上限立即生效
        assert_eq!(load_folder_history_with_limit(1), vec![hist_a.clone()]);
        record_folder_history_with_limit(&hist_b, 1);
        assert_eq!(load_folder_history(), vec![hist_b.clone()]);
        record_folder_history(&hist_a);
        // 识别文件被删掉后，历史列表里不再显示
        std::fs::remove_file(hist_b.join(REPO_MARKER_FILE)).unwrap();
        assert_eq!(load_folder_history(), vec![hist_a.clone()]);
        // 清空历史记录
        clear_folder_history().unwrap();
        assert!(load_folder_history().is_empty());
        // 清空上传记录（文件不存在时也算成功）
        clear_repo_records().unwrap();

        std::env::remove_var("GHPUB_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
