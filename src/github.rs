//! GitHub 登录与接口调用（第 3 步）。
//!
//! 网络请求通过 Windows 10/11 自带的 curl.exe 发出去，不额外打包 TLS 库；
//! 令牌使用 Windows 自带的 DPAPI（当前 Windows 用户绑定）加密后保存在
//! %APPDATA%\GitHubPublisher\auth.dat，不会以明文写入磁盘，也不会写进用户的软件文件夹。

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::diag;
use crate::store::config_dir;

const AUTH_MAGIC: &[u8] = b"GHPUB_DPAPI_V1\n";

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

#[derive(Clone, Debug)]
pub struct UserInfo {
    pub login: String,
    /// GitHub 返回的 X-OAuth-Scopes（细粒度令牌可能没有这个响应头）
    pub scopes: Option<String>,
    /// GitHub 返回的 github-authentication-token-expiration（UTC Unix 秒数）；
    /// 没有设置过期时间或该类型令牌不上报时为空
    pub token_expires_at: Option<i64>,
}

struct ApiResult {
    status: u16,
    body: String,
    scopes: Option<String>,
    token_expires_at: Option<i64>,
    retry_after: Option<u64>,
    rate_limit_remaining: Option<u32>,
    rate_limit_reset: Option<i64>,
    location: Option<String>,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 创建后台命令并隐藏控制台黑窗口（curl / cmd 都不再闪出黑色窗口）
fn hidden_command(program: &str) -> Command {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn auth_path() -> PathBuf {
    config_dir().join("auth.dat")
}

fn legacy_auth_path() -> PathBuf {
    config_dir().join("auth.txt")
}

/// 用 Windows DPAPI 加密当前用户的机密数据（只有同一个 Windows 用户能解密）
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.is_empty() {
        return Err("要加密的内容是空的。".into());
    }
    let input = DataBlob {
        cb_data: plain.len() as u32,
        pb_data: plain.as_ptr() as *mut u8,
    };
    let mut out = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Windows 加密失败（错误码 {}）",
            std::io::Error::last_os_error()
        ));
    }
    let result = if out.pb_data.is_null() || out.cb_data == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec() }
    };
    unsafe {
        LocalFree(out.pb_data as *mut c_void);
    }
    if result.is_empty() {
        Err("Windows 加密返回了空内容。".into())
    } else {
        Ok(result)
    }
}

/// 解密 DPAPI 密文（必须由同一个 Windows 用户调用）
fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    if cipher.is_empty() {
        return Err("加密内容是空的。".into());
    }
    let input = DataBlob {
        cb_data: cipher.len() as u32,
        pb_data: cipher.as_ptr() as *mut u8,
    };
    let mut out = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Windows 解密失败（错误码 {}）",
            std::io::Error::last_os_error()
        ));
    }
    let result = if out.pb_data.is_null() || out.cb_data == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec() }
    };
    unsafe {
        LocalFree(out.pb_data as *mut c_void);
    }
    Ok(result)
}

fn parse_auth_text(text: &str) -> Option<(String, String)> {
    let text = text.trim_start_matches('\u{feff}');
    let mut lines = text.lines();
    let token = lines.next()?.trim().to_string();
    let login = lines.next().unwrap_or("").trim().to_string();
    if token.is_empty() || login.is_empty() {
        None
    } else {
        Some((token, login))
    }
}

fn encode_auth_blob(token: &str, login: &str) -> Result<Vec<u8>, String> {
    let payload = format!("{}\n{}\n", token.trim(), login.trim());
    let cipher = dpapi_protect(payload.as_bytes())?;
    let mut blob = Vec::with_capacity(AUTH_MAGIC.len() + cipher.len());
    blob.extend_from_slice(AUTH_MAGIC);
    blob.extend_from_slice(&cipher);
    Ok(blob)
}

fn decode_auth_blob(bytes: &[u8]) -> Option<(String, String)> {
    let cipher = bytes.strip_prefix(AUTH_MAGIC)?;
    let plain = dpapi_unprotect(cipher).ok()?;
    let text = String::from_utf8(plain).ok()?;
    parse_auth_text(&text)
}

/// 读取本机保存的登录信息： (令牌, 用户名)，令牌由 Windows DPAPI 加密保存
pub fn load_auth() -> Option<(String, String)> {
    if let Ok(bytes) = fs::read(auth_path()) {
        if let Some(pair) = decode_auth_blob(&bytes) {
            return Some(pair);
        }
        // 密文损坏或换了 Windows 用户，不能解密：当作没有保存过登录信息
        return None;
    }
    // 兼容旧版本的明文 auth.txt：读到后立刻加密迁移成 auth.dat，并删掉明文文件
    let legacy = fs::read_to_string(legacy_auth_path()).ok()?;
    let (token, login) = parse_auth_text(&legacy)?;
    let _ = save_auth(&token, &login);
    Some((token, login))
}

pub fn save_auth(token: &str, login: &str) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建保存登录信息的文件夹：{}", e))?;
    let blob = encode_auth_blob(token, login)?;
    fs::write(auth_path(), blob).map_err(|e| format!("无法保存登录信息：{}", e))?;
    // 删除旧版本留下的明文令牌文件
    let _ = fs::remove_file(legacy_auth_path());
    Ok(())
}

pub fn clear_auth() {
    let _ = fs::remove_file(auth_path());
    let _ = fs::remove_file(legacy_auth_path());
}

/// GitHub API 地址（默认 https://api.github.com；单元测试可用环境变量指到本地模拟服务）
fn api_base() -> String {
    let v = std::env::var("GHPUB_GITHUB_API").unwrap_or_default();
    let v = v.trim().trim_end_matches('/');
    if v.is_empty() {
        "https://api.github.com".to_string()
    } else {
        v.to_string()
    }
}

fn temp_path(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "ghpub_{}_{}_{}_{}.tmp",
        tag,
        std::process::id(),
        n,
        seq
    ))
}

/// 网络连接设置：代理地址（留空 = 使用系统/环境默认）和 API 超时秒数。
/// 在启动时和设置窗口修改后通过 set_network_config 更新，所有 curl 请求统一使用。
#[derive(Clone, Debug)]
struct NetworkConfig {
    proxy: String,
    timeout_secs: u64,
}

static NETWORK_CONFIG: std::sync::OnceLock<std::sync::Mutex<NetworkConfig>> = std::sync::OnceLock::new();

fn network_config_cell() -> &'static std::sync::Mutex<NetworkConfig> {
    NETWORK_CONFIG.get_or_init(|| {
        std::sync::Mutex::new(NetworkConfig {
            proxy: String::new(),
            timeout_secs: 40,
        })
    })
}

/// 设置全局网络代理和超时时间（由设置界面调用）。
pub fn set_network_config(proxy: &str, timeout_secs: u64) {
    if let Ok(mut cfg) = network_config_cell().lock() {
        cfg.proxy = proxy.trim().to_string();
        cfg.timeout_secs = timeout_secs.clamp(5, 300);
    }
}

fn network_config() -> NetworkConfig {
    network_config_cell()
        .lock()
        .map(|c| c.clone())
        .unwrap_or(NetworkConfig {
            proxy: String::new(),
            timeout_secs: 40,
        })
}

/// 统一给 curl 加上连接超时、总超时和代理参数。
/// max_time 为 None 时使用设置里的超时时间（API 请求）；下载/上传大文件传 Some(1800)。
fn apply_curl_network(cmd: &mut Command, max_time: Option<u64>) {
    let cfg = network_config();
    cmd.arg("--connect-timeout")
        .arg(cfg.timeout_secs.to_string())
        .arg("--max-time")
        .arg(max_time.unwrap_or(cfg.timeout_secs).to_string());
    if !cfg.proxy.is_empty() {
        cmd.arg("--proxy").arg(&cfg.proxy);
    }
}

/// 把 curl 的失败退出码翻译成用户能看懂的说明。
fn curl_transport_error(code: i32, stderr: &str, action: &str) -> String {
    let cfg = network_config();
    let proxy_hint = if cfg.proxy.is_empty() {
        "如果网络需要代理，可以到「设置 → 网络与连接」填写代理地址".to_string()
    } else {
        format!("当前设置的代理是 {}，请检查代理地址是否能正常访问 GitHub", cfg.proxy)
    };
    match code {
        28 => format!(
            "{}超时了（已超过设置的 {} 秒）。网络较慢时，可以到「设置 → 网络与连接」调大超时时间；{}。",
            action, cfg.timeout_secs, proxy_hint
        ),
        5 => format!(
            "{}失败：代理服务器地址解析不了（curl 5）。{}。",
            action, proxy_hint
        ),
        6 => format!(
            "{}失败：找不到 GitHub 服务器地址（curl 6），请检查电脑网络或 DNS；{}。",
            action, proxy_hint
        ),
        7 => format!(
            "{}失败：连不上 GitHub 或代理服务器（curl 7）。{}。",
            action, proxy_hint
        ),
        35 | 51 | 53 | 54 | 58 | 59 | 60 | 66 | 77 | 80 | 83 | 90 | 91 => format!(
            "{}失败：连接 GitHub 时 SSL/TLS 握手或证书校验失败（curl {}）。请检查系统时间、代理设置或公司网络证书；{}。",
            action, code, proxy_hint
        ),
        18 | 52 | 55 | 56 => format!(
            "{}失败：网络连接中途断开（curl {}），请检查网络或代理是否稳定后重试。",
            action, code
        ),
        _ => {
            if stderr.is_empty() {
                format!("{}失败（curl 错误码 {}），请检查网络或代理设置后重试。", action, code)
            } else {
                format!("{}失败（curl {}）：{}", action, code, stderr)
            }
        }
    }
}

/// 诊断日志里只保留请求路径，不记录查询参数，避免混入令牌等敏感信息。
fn url_path_no_query(url: &str) -> String {
    let without_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let path = without_scheme
        .split_once('/')
        .map(|(_, p)| format!("/{}", p))
        .unwrap_or_else(|| "/".to_string());
    path.split('?').next().unwrap_or("/").to_string()
}

/// 调一次 GitHub REST API。method 例如 "GET" / "POST"，url 是完整地址。
fn api_request(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<ApiResult, String> {
    let mut cmd = hidden_command("curl.exe");
    apply_curl_network(&mut cmd, None);
    cmd.arg("-sS")
        .arg("-X")
        .arg(method)
        .arg("-H")
        .arg("Accept: application/vnd.github+json")
        .arg("-H")
        .arg("User-Agent: GitHubPublisher")
        .arg("-H")
        .arg("X-GitHub-Api-Version: 2022-11-28");

    // 令牌通过临时的 curl 配置文件传入，避免出现在命令行里
    let mut cleanup: Vec<PathBuf> = Vec::new();
    if let Some(t) = token {
        if !t.trim().is_empty() {
            let cfg_path = temp_path("hdr");
            let cfg = format!(
                "header = \"Authorization: Bearer {}\"\n",
                t.trim().replace('"', "\\\"")
            );
            fs::write(&cfg_path, cfg).map_err(|e| format!("无法准备网络请求：{}", e))?;
            cleanup.push(cfg_path.clone());
            cmd.arg("-K").arg(&cfg_path);
        }
    }
    if let Some(b) = body {
        let body_path = temp_path("body");
        fs::write(&body_path, b).map_err(|e| format!("无法准备网络请求：{}", e))?;
        cleanup.push(body_path.clone());
        cmd.arg("-H")
            .arg("Content-Type: application/json")
            .arg("--data-binary")
            .arg(format!("@{}", body_path.display()));
    }
    let hdr_path = temp_path("resphead");
    cleanup.push(hdr_path.clone());
    cmd.arg("-D").arg(&hdr_path);
    cmd.arg("-w").arg("\n__GHPUB_STATUS__%{http_code}");
    cmd.arg(url);

    let output = cmd.output();
    let cleanup_files = |paths: &[PathBuf]| {
        for p in paths {
            let _ = fs::remove_file(p);
        }
    };
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            cleanup_files(&cleanup);
            let path = url_path_no_query(url);
            diag::log("请求", &format!("{} {} 启动失败：{}", method, path, e));
            if e.kind() == std::io::ErrorKind::NotFound {
                return Err(
                    "系统里找不到 curl.exe，无法连接 GitHub。请使用 Windows 10 或 Windows 11。"
                        .into(),
                );
            }
            return Err(format!("无法启动网络请求：{}", e));
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        cleanup_files(&cleanup);
        let code = output.status.code().unwrap_or(-1);
        let path = url_path_no_query(url);
        diag::log(
            "请求",
            &format!(
                "{} {} 网络失败（curl {}）：{}",
                method,
                path,
                code,
                if stderr.is_empty() {
                    "无详细错误输出"
                } else {
                    stderr.as_str()
                }
            ),
        );
        return Err(curl_transport_error(code, &stderr, "连接 GitHub "));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let (body_part, status_str) = stdout
        .rsplit_once("__GHPUB_STATUS__")
        .ok_or_else(|| "GitHub 返回的内容看不懂（缺少状态码）。".to_string())?;
    let status: u16 = status_str.trim().parse().unwrap_or(0);
    let body = body_part.trim_end_matches(['\r', '\n']).to_string();

    let headers = fs::read_to_string(&hdr_path).unwrap_or_default();
    let scopes = parse_scopes(&headers);
    let token_expires_at = parse_header_value(&headers, "github-authentication-token-expiration")
        .and_then(|v| parse_github_time(&v));
    let retry_after = parse_header_value(&headers, "retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let rate_limit_remaining = parse_header_value(&headers, "x-ratelimit-remaining")
        .and_then(|v| v.trim().parse::<u32>().ok());
    let rate_limit_reset = parse_header_value(&headers, "x-ratelimit-reset")
        .and_then(|v| v.trim().parse::<i64>().ok());
    let location = parse_header_value(&headers, "location");
    cleanup_files(&cleanup);
    if status >= 400 {
        let path = url_path_no_query(url);
        let preview: String = body.chars().take(240).collect();
        diag::log(
            "请求",
            &format!(
                "{} {} 返回 HTTP {}：{}",
                method,
                path,
                status,
                preview.replace(['\r', '\n'], " ")
            ),
        );
    }
    Ok(ApiResult {
        status,
        body,
        scopes,
        token_expires_at,
        retry_after,
        rate_limit_remaining,
        rate_limit_reset,
        location,
    })
}

fn parse_header_value(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case(name) {
                let v = value.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn parse_scopes(headers: &str) -> Option<String> {
    for line in headers.lines() {
        let lower = line.to_lowercase();
        if let Some(rest) = lower.strip_prefix("x-oauth-scopes:") {
            // 用原行截取，避免把大小写弄丢（权限名本来是小写）
            let raw = &line[line.len() - rest.len()..];
            let s = raw.trim().to_string();
            return Some(s);
        }
    }
    None
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_rate_limited_result(res: &ApiResult) -> bool {
    if res.status == 429 {
        return true;
    }
    if res.status != 403 {
        return false;
    }
    if res.rate_limit_remaining == Some(0) {
        return true;
    }
    let msg = json_get_string(&res.body, "message")
        .unwrap_or_default()
        .to_lowercase();
    msg.contains("rate limit")
}

/// 判断这次响应是否适合自动重试；返回需要等待的秒数（None 表示不重试或等待太久）
fn retry_wait_secs(res: &ApiResult, attempt: usize) -> Option<u64> {
    if is_rate_limited_result(res) {
        let wait = if let Some(secs) = res.retry_after {
            secs
        } else if res.rate_limit_remaining == Some(0) {
            res.rate_limit_reset
                .map(|reset| (reset - now_unix_secs()).max(0) as u64)
                .unwrap_or(60)
        } else {
            2u64.saturating_mul(1u64 << attempt.min(3))
        };
        // 等待太久就不在后台死等，直接把明确的恢复时间告诉用户，让用户稍后点击继续
        if wait > 30 {
            return None;
        }
        return Some(wait.max(1));
    }
    if res.status >= 500 {
        return Some((1u64 << attempt.min(3)).max(1));
    }
    None
}

fn is_transient_transport_error(err: &str) -> bool {
    err.contains("超时") || err.contains("连不上") || err.contains("连接 GitHub 失败")
}

fn sleep_cancelable(seconds: u64, cancel: Option<&AtomicBool>) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(100)));
    }
}

/// 带自动重试的 API 请求：网络临时失败、5xx、短时间限流会自动等待后重试（最多 3 次）；
/// 如果 GitHub 给出的等待时间较长，则不阻塞线程，交给调用方展示明确的恢复提示。
fn api_request_retry(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<ApiResult, String> {
    const MAX_ATTEMPTS: usize = 3;
    for attempt in 0..MAX_ATTEMPTS {
        if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
            return Err(CANCELLED_ERROR.into());
        }
        match api_request(method, url, token, body) {
            Ok(res) => {
                let last_attempt = attempt + 1 >= MAX_ATTEMPTS;
                if !last_attempt {
                    if let Some(wait) = retry_wait_secs(&res, attempt) {
                        if sleep_cancelable(wait, cancel) {
                            return Err(CANCELLED_ERROR.into());
                        }
                        continue;
                    }
                }
                return Ok(res);
            }
            Err(e) => {
                let last_attempt = attempt + 1 >= MAX_ATTEMPTS;
                if last_attempt || !is_transient_transport_error(&e) {
                    return Err(e);
                }
                if sleep_cancelable(1u64 << attempt.min(3), cancel) {
                    return Err(CANCELLED_ERROR.into());
                }
            }
        }
    }
    Err("连接 GitHub 重试多次后仍然失败，请检查网络后重试。".into())
}

/// 从 JSON 文本里取一个字符串字段（够用即可，不引入完整 JSON 库）
fn json_get_string(text: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(&pat) {
        let idx = search_from + rel;
        let after = &text[idx + pat.len()..];
        let after = after.trim_start();
        if let Some(rest) = after.strip_prefix(':') {
            let rest = rest.trim_start();
            if let Some(s) = parse_json_string(rest) {
                return Some(s);
            }
        }
        search_from = idx + pat.len();
    }
    None
}

fn parse_json_string(text: &str) -> Option<String> {
    let mut chars = text.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'u' => {
                    let hex: String = (0..4).filter_map(|_| chars.next()).collect();
                    if hex.len() == 4 {
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

// ---------------------------------------------------------------------------
// GitHub Device Flow（账号授权登录，不需要用户手动复制令牌）
// 需要在设置里配置 GitHub OAuth App 的 Client ID 才能启用。
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct DeviceFlowStart {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Clone, Debug)]
pub enum DeviceFlowPoll {
    Pending,
    SlowDown,
    Authorized(String),
    Expired,
    Denied,
}

fn github_web_base() -> String {
    let v = std::env::var("GHPUB_GITHUB_WEB")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://github.com".to_string());
    v.trim_end_matches('/').to_string()
}

fn web_form_post(path: &str, form: &str) -> Result<(u16, String), String> {
    use std::process::Stdio;
    let url = format!("{}{}", github_web_base(), path);
    let mut cmd = hidden_command("curl.exe");
    apply_curl_network(&mut cmd, None);
    cmd.arg("-sS")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg("Accept: application/json")
        .arg("-H")
        .arg("User-Agent: GitHubPublisher")
        .arg("-H")
        .arg("Content-Type: application/x-www-form-urlencoded")
        .arg("--data-binary")
        .arg(form)
        .arg("-w")
        .arg("\n__GHPUB_STATUS__%{http_code}")
        .arg(&url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| format!("无法启动设备授权请求：{}", e))?;
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        diag::log("授权", &format!("Device Flow 请求失败（curl {}）：{}", code, stderr));
        return Err(curl_transport_error(code, &stderr, "连接 GitHub 授权页面 "));
    }
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, status_str) = stdout
        .rsplit_once("__GHPUB_STATUS__")
        .ok_or_else(|| "GitHub 授权页面返回的内容看不懂。".to_string())?;
    let status: u16 = status_str.trim().parse().unwrap_or(0);
    Ok((status, body.trim().to_string()))
}

/// 第一步：向 GitHub 申请设备码和用户验证码。
pub fn start_device_flow(client_id: &str) -> Result<DeviceFlowStart, String> {
    let client_id = client_id.trim();
    if client_id.is_empty() {
        return Err("还没有配置 GitHub OAuth App Client ID。".into());
    }
    let form = format!(
        "client_id={}&scope={}",
        url_encode_component(client_id),
        url_encode_component("repo read:user")
    );
    let (status, body) = web_form_post("/login/device/code", &form)?;
    if status < 200 || status >= 300 {
        diag::log("授权", &format!("申请设备码失败：HTTP {} {}", status, body));
        return Err(format!("申请 GitHub 设备验证码失败：HTTP {}", status));
    }
    let Some(device_code) = json_get_string(&body, "device_code") else {
        diag::log("授权", &format!("申请设备码响应缺少 device_code：{}", body));
        return Err("GitHub 没有返回设备验证码，请检查 Client ID 是否正确。".into());
    };
    let Some(user_code) = json_get_string(&body, "user_code") else {
        return Err("GitHub 没有返回用户验证码。".into());
    };
    let verification_uri = json_get_string(&body, "verification_uri")
        .unwrap_or_else(|| "https://github.com/login/device".to_string());
    Ok(DeviceFlowStart {
        device_code,
        user_code,
        verification_uri,
        expires_in: json_get_u64(&body, "expires_in").unwrap_or(900),
        interval: json_get_u64(&body, "interval").unwrap_or(5).max(1),
    })
}

/// 第二步：轮询 GitHub 是否已经完成授权。
pub fn poll_device_flow(client_id: &str, device_code: &str) -> Result<DeviceFlowPoll, String> {
    let form = format!(
        "client_id={}&device_code={}&grant_type={}",
        url_encode_component(client_id.trim()),
        url_encode_component(device_code),
        url_encode_component("urn:ietf:params:oauth:grant-type:device_code")
    );
    let (status, body) = web_form_post("/login/oauth/access_token", &form)?;
    if status < 200 || status >= 300 {
        diag::log("授权", &format!("轮询设备授权失败：HTTP {} {}", status, body));
        return Err(format!("查询 GitHub 授权状态失败：HTTP {}", status));
    }
    if let Some(token) = json_get_string(&body, "access_token") {
        if !token.trim().is_empty() {
            return Ok(DeviceFlowPoll::Authorized(token));
        }
    }
    let err = json_get_string(&body, "error").unwrap_or_default();
    match err.as_str() {
        "authorization_pending" => Ok(DeviceFlowPoll::Pending),
        "slow_down" => Ok(DeviceFlowPoll::SlowDown),
        "expired_token" => Ok(DeviceFlowPoll::Expired),
        "access_denied" => Ok(DeviceFlowPoll::Denied),
        other => {
            let desc = json_get_string(&body, "error_description").unwrap_or_default();
            diag::log("授权", &format!("设备授权返回错误：{} {}", other, desc));
            Err(format!("GitHub 授权失败：{} {}", other, desc).trim().to_string())
        }
    }
}

/// 用令牌验证身份。成功返回 GitHub 用户名和令牌权限（如果能读到）。
pub fn get_user(token: &str) -> Result<UserInfo, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("请先把 GitHub 令牌粘贴到输入框里。".into());
    }
    if token.chars().any(|c| c.is_whitespace()) {
        return Err("令牌里不能有空格或换行，请确认只复制了令牌本身。".into());
    }
    let url = format!("{}/user", api_base());
    let res = api_request("GET", &url, Some(token), None)?;
    match res.status {
        200 => {
            let login = json_get_string(&res.body, "login")
                .ok_or_else(|| "GitHub 返回成功，但没读到用户名。".to_string())?;
            Ok(UserInfo {
                login,
                scopes: res.scopes,
                token_expires_at: res.token_expires_at,
            })
        }
        401 => Err("令牌无效、填错了或者已经过期。请重新生成令牌，确认完整复制后再试。".into()),
        403 => {
            let msg = json_get_string(&res.body, "message").unwrap_or_default();
            if msg.to_lowercase().contains("rate limit") {
                Err("GitHub 暂时限制了请求次数，请过一会儿再试。".into())
            } else {
                Err(format!("GitHub 拒绝了这次登录（403）。{}", msg))
            }
        }
        other => {
            let msg = json_get_string(&res.body, "message").unwrap_or_default();
            Err(format!(
                "登录失败（GitHub 返回 {}）。{}",
                other,
                if msg.is_empty() {
                    "请稍后再试。".into()
                } else {
                    msg
                }
            ))
        }
    }
}

pub fn open_in_browser(url: &str) {
    let _ = hidden_command("cmd").args(["/C", "start", "", url]).spawn();
}

// ---------------------------------------------------------------------------
// 读取当前账号里的仓库（第 5 步选择已有仓库）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RepoSummary {
    /// 完整仓库名，例如 alice/my-app
    pub full_name: String,
    pub private: bool,
    pub updated_at: String,
    pub description: String,
    pub default_branch: String,
}

fn json_get_bool(text: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(&pat) {
        let idx = search_from + rel;
        let after = &text[idx + pat.len()..];
        let after = after.trim_start();
        if let Some(rest) = after.strip_prefix(':') {
            let rest = rest.trim_start();
            if rest.starts_with("true") {
                return Some(true);
            }
            if rest.starts_with("false") {
                return Some(false);
            }
        }
        search_from = idx + pat.len();
    }
    None
}

/// 从 JSON 数组里分出顶层对象（只用来解析 GitHub 仓库列表，够用即可）
fn top_level_json_objects(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut start: Option<usize> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => {
                    if depth == 0 {
                        start = Some(i);
                    }
                    depth += 1;
                }
                b'}' => {
                    if depth > 0 {
                        depth -= 1;
                        if depth == 0 {
                            if let Some(s) = start {
                                out.push(&text[s..=i]);
                            }
                            start = None;
                        }
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    out
}

/// 读取当前登录账号自己名下的仓库（按最近更新时间排序，最多 100 个）
pub fn list_user_repos(token: &str) -> Result<Vec<RepoSummary>, String> {
    let url = format!(
        "{}/user/repos?affiliation=owner&sort=updated&per_page=100",
        api_base()
    );
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "读取仓库列表"));
    }
    let mut out = Vec::new();
    for obj in top_level_json_objects(&res.body) {
        let Some(full_name) = json_get_string(obj, "full_name") else {
            continue;
        };
        if full_name.trim().is_empty() {
            continue;
        }
        out.push(RepoSummary {
            full_name,
            private: json_get_bool(obj, "private").unwrap_or(false),
            updated_at: json_get_string(obj, "updated_at").unwrap_or_default(),
            description: json_get_string(obj, "description").unwrap_or_default(),
            default_branch: {
                let b = json_get_string(obj, "default_branch").unwrap_or_default();
                if b.trim().is_empty() {
                    "main".to_string()
                } else {
                    b.trim().to_string()
                }
            },
        });
    }
    // 按最近更新的时间从新到旧排（GitHub 返回的也是这个顺序，这里再保证一次）
    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Ok(out)
}

// ---------------------------------------------------------------------------
// 第 4 步：创建仓库并上传文件
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RepoInfo {
    pub full_name: String,
    pub html_url: String,
    pub default_branch: String,
}

/// 第 4 步上传源码时的断点记录：仓库已经创建、部分文件已经上传时保存，
/// 失败或取消后再次点击可以从断点继续，只补传还没上传的文件。
#[derive(Clone, Debug)]
pub struct UploadCheckpoint {
    pub root: String,
    pub repo_full_name: String,
    blobs: HashMap<String, String>,
}

fn checkpoint_path() -> PathBuf {
    config_dir().join("upload_checkpoint.txt")
}

fn same_root(a: &str, b: &Path) -> bool {
    let a = a.trim_end_matches(['\\', '/']);
    let b = b.to_string_lossy();
    let b = b.trim_end_matches(['\\', '/']);
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

fn read_upload_checkpoint() -> Option<UploadCheckpoint> {
    let text = fs::read_to_string(checkpoint_path()).ok()?;
    let mut root = String::new();
    let mut repo_full_name = String::new();
    let mut version_ok = false;
    let mut blobs = HashMap::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        if let Some(v) = line.strip_prefix("version=") {
            version_ok = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("root=") {
            root = v.to_string();
        } else if let Some(v) = line.strip_prefix("repo=") {
            repo_full_name = v.to_string();
        } else if let Some(rest) = line.strip_prefix("B\t") {
            if let Some((sha, path)) = rest.split_once('\t') {
                if !sha.is_empty() && !path.is_empty() {
                    blobs.insert(path.to_string(), sha.to_string());
                }
            }
        }
    }
    if !version_ok || root.is_empty() || repo_full_name.is_empty() {
        return None;
    }
    Some(UploadCheckpoint {
        root,
        repo_full_name,
        blobs,
    })
}

fn write_upload_checkpoint_header(
    root: &Path,
    repo_full_name: &str,
    html_url: &str,
    branch: &str,
) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建上传进度目录：{}", e))?;
    let text = format!(
        "version=1\nroot={}\nrepo={}\nurl={}\nbranch={}\n",
        root.display(),
        repo_full_name,
        html_url,
        branch
    );
    fs::write(checkpoint_path(), text).map_err(|e| format!("无法保存上传进度：{}", e))
}

fn append_upload_checkpoint_blob(path: &str, sha: &str) {
    if path.contains(['\t', '\n', '\r']) || sha.contains(['\t', '\n', '\r']) {
        return;
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(checkpoint_path())
    {
        let _ = writeln!(f, "B\t{}\t{}", sha, path);
    }
}

/// 查找和当前本地文件夹、目标仓库匹配的未完成上传记录
pub fn load_upload_checkpoint_repo(
    root: &Path,
    repo_full_name: &str,
) -> Option<UploadCheckpoint> {
    let cp = read_upload_checkpoint()?;
    if same_root(&cp.root, root) && cp.repo_full_name.eq_ignore_ascii_case(repo_full_name) {
        Some(cp)
    } else {
        None
    }
}

/// 统计断点记录里已经上传成功的文件数（用于失败后告诉用户已保留多少进度）。
#[allow(dead_code)]
pub fn upload_checkpoint_blob_count(root: &Path, repo_full_name: &str) -> usize {
    read_upload_checkpoint()
        .filter(|cp| same_root(&cp.root, root) && cp.repo_full_name.eq_ignore_ascii_case(repo_full_name))
        .map(|cp| cp.blobs.len())
        .unwrap_or(0)
}

/// 返回断点记录里已经上传成功的文件路径集合（小写原路径），用于列出尚未上传的失败清单。
pub fn upload_checkpoint_paths(root: &Path, repo_full_name: &str) -> std::collections::HashSet<String> {
    read_upload_checkpoint()
        .filter(|cp| same_root(&cp.root, root) && cp.repo_full_name.eq_ignore_ascii_case(repo_full_name))
        .map(|cp| cp.blobs.keys().cloned().collect())
        .unwrap_or_default()
}

pub fn init_upload_checkpoint(
    root: &Path,
    repo_full_name: &str,
    html_url: &str,
    branch: &str,
) {
    let _ = write_upload_checkpoint_header(root, repo_full_name, html_url, branch);
}

pub fn remove_upload_checkpoint() {
    let _ = fs::remove_file(checkpoint_path());
}

/// 修改已有仓库的设置：仓库名（重命名）、简介、公开/私有。
#[derive(Clone, Debug)]
pub struct RepoUpdateResult {
    pub full_name: String,
    pub html_url: String,
    pub description: String,
    pub private: bool,
}

pub fn update_repo_settings(
    token: &str,
    repo_full_name: &str,
    new_name: &str,
    description: &str,
    private: bool,
) -> Result<RepoUpdateResult, String> {
    let name = validate_repo_name(new_name)?;
    let url = format!("{}/repos/{}", api_base(), repo_full_name);
    let body = format!(
        "{{\"name\":{},\"description\":{},\"private\":{}}}",
        json_str(&name),
        json_str(description.trim()),
        if private { "true" } else { "false" }
    );
    let res = api_request_retry("PATCH", &url, Some(token), Some(&body), None)?;
    if res.status != 200 {
        let lower = res.body.to_lowercase();
        if res.status == 422 && (lower.contains("already_exists") || lower.contains("already exists")) {
            return Err(format!("仓库名「{}」已经被占用了，请换一个名字。", name));
        }
        if res.status == 404 {
            return Err(format!(
                "找不到仓库「{}」（404）。请刷新仓库列表后再试。",
                repo_full_name
            ));
        }
        return Err(api_fail_result(&res, "修改仓库设置"));
    }
    let full_name = json_get_string(&res.body, "full_name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let owner = repo_full_name.split_once('/').map(|(o, _)| o).unwrap_or("");
            format!("{}/{}", owner, name)
        });
    let html_url = json_get_string(&res.body, "html_url")
        .unwrap_or_else(|| format!("https://github.com/{}", full_name));
    let description = json_get_string(&res.body, "description").unwrap_or_else(|| description.trim().to_string());
    let private = json_get_bool(&res.body, "private").unwrap_or(private);
    Ok(RepoUpdateResult {
        full_name,
        html_url,
        description,
        private,
    })
}

/// 删除整个仓库（不可恢复）。需要令牌有删除仓库的权限（classic 令牌需要 delete_repo 权限）。
pub fn delete_repo(token: &str, repo_full_name: &str) -> Result<(), String> {
    let url = format!("{}/repos/{}", api_base(), repo_full_name);
    let res = api_request("DELETE", &url, Some(token), None)?;
    if res.status == 204 {
        return Ok(());
    }
    if res.status == 404 {
        return Err(format!(
            "找不到仓库「{}」（404），可能已经被删除了；请刷新仓库列表。",
            repo_full_name
        ));
    }
    Err(api_fail_result(&res, "删除仓库"))
}

/// 检查一个仓库是否存在；存在时返回它的默认分支和地址
pub fn get_repo_info(token: &str, repo_full_name: &str) -> Result<Option<RepoInfo>, String> {
    let url = format!("{}/repos/{}", api_base(), repo_full_name);
    let res = api_request_retry("GET", &url, Some(token), None, None)?;
    match res.status {
        200 => {
            let full = json_get_string(&res.body, "full_name")
                .unwrap_or_else(|| repo_full_name.to_string());
            let html_url = json_get_string(&res.body, "html_url")
                .unwrap_or_else(|| format!("https://github.com/{}", full));
            let default_branch = json_get_string(&res.body, "default_branch")
                .filter(|b| !b.trim().is_empty())
                .unwrap_or_else(|| "main".into());
            Ok(Some(RepoInfo {
                full_name: full,
                html_url,
                default_branch,
            }))
        }
        404 => Ok(None),
        _ => Err(api_fail_result(&res, "检查上次创建的仓库")),
    }
}

/// 解释 GET /repos/{owner}/{name} 的返回：
/// - Ok(Some(true))：这个仓库名当前确实存在同名仓库
/// - Ok(Some(false))：不存在（404，或只是仓库改名后旧名字的 301 跳转）
/// - Ok(None)：其他异常状态，由调用方转成错误提示
///
/// GitHub 仓库改名后，访问旧名字会返回 301 并跳到新仓库；如果跳转后的 full_name
/// 已经不是当前请求的名字，说明只是旧名字的自动跳转，不能算同名仓库已存在。
fn repo_lookup_exists(
    token: &str,
    owner: &str,
    name: &str,
    res: &ApiResult,
) -> Result<Option<bool>, String> {
    match res.status {
        200 => Ok(Some(true)),
        404 => Ok(Some(false)),
        301 | 302 | 303 | 307 | 308 => {
            let target_url = json_get_string(&res.body, "url")
                .filter(|u| !u.trim().is_empty())
                .or_else(|| res.location.clone().filter(|u| !u.trim().is_empty()));
            let Some(target_url) = target_url else {
                return Ok(Some(false));
            };
            let target = api_request_retry("GET", &target_url, Some(token), None, None)?;
            if target.status == 200 {
                let expected = format!("{}/{}", owner.trim(), name.trim());
                let full = json_get_string(&target.body, "full_name").unwrap_or_default();
                Ok(Some(
                    !full.trim().is_empty() && full.trim().eq_ignore_ascii_case(&expected),
                ))
            } else if target.status == 404 {
                Ok(Some(false))
            } else {
                Err(api_fail_result(&target, "检查同名仓库"))
            }
        }
        _ => Ok(None),
    }
}

/// 检查指定账号下是否已经存在同名仓库（GitHub 仓库名不区分大小写）。
/// 返回 Ok(true) 表示已存在，Ok(false) 表示可以使用这个仓库名。
pub fn repo_name_exists(token: &str, owner: &str, name: &str) -> Result<bool, String> {
    let url = format!("{}/repos/{}/{}", api_base(), owner, name);
    let res = api_request_retry("GET", &url, Some(token), None, None)?;
    match repo_lookup_exists(token, owner, name, &res)? {
        Some(exists) => Ok(exists),
        None => Err(api_fail_result(&res, "检查同名仓库")),
    }
}

fn api_fail(status: u16, body: &str, action: &str) -> String {
    let msg = json_get_string(body, "message").unwrap_or_default();
    let lower = msg.to_lowercase();
    match status {
        401 => "GitHub 登录已失效，请回到登录页重新登录。".into(),
        403 => {
            if lower.contains("rate limit") {
                "GitHub 暂时限制了操作次数，请过一会儿再试。".into()
            } else if lower.contains("scope") || lower.contains("permission") {
                "当前令牌权限不够（需要勾选 repo 仓库权限）。请到登录页退出登录后，重新生成令牌并勾选 repo。".into()
            } else {
                format!("GitHub 拒绝了这次操作（403）。{}", msg)
            }
        }
        429 => "GitHub 暂时限制了请求频率，请稍等一会儿再试。".into(),
        404 => format!("找不到对应的 GitHub 仓库（404）。{}", msg),
        422 => {
            if lower.contains("already exists") || lower.contains("name already exists") {
                "这个仓库名已经存在了，请换一个仓库名再试。".into()
            } else {
                format!("GitHub 校验没通过（422）：{}", msg)
            }
        }
        _ => {
            if msg.is_empty() {
                format!("{}失败（GitHub 返回 {}），请稍后再试。", action, status)
            } else {
                format!("{}失败（GitHub 返回 {}）：{}", action, status, msg)
            }
        }
    }
}

/// 比 api_fail 更具体的错误信息：把限流的恢复时间、5xx 服务器错误说清楚
fn api_fail_result(res: &ApiResult, action: &str) -> String {
    if is_rate_limited_result(res) {
        let keep_hint = "已上传的进度会保留，稍后再次点击「创建仓库并上传」可以继续。";
        if let Some(secs) = res.retry_after {
            return format!(
                "GitHub 限制请求太频繁（HTTP {}），请等待约 {} 秒后再试。{}",
                res.status, secs, keep_hint
            );
        }
        if res.rate_limit_remaining == Some(0) {
            if let Some(reset) = res.rate_limit_reset {
                let wait = (reset - now_unix_secs()).max(0);
                let mins = (wait + 59) / 60;
                return format!(
                    "GitHub API 请求次数已用完（每小时最多 5000 次），预计约 {} 分钟后恢复。{}",
                    mins.max(1),
                    keep_hint
                );
            }
            return format!("GitHub API 请求次数已用完，请过一段时间再试。{}", keep_hint);
        }
        return format!("GitHub 暂时限制了请求频率，请过一会儿再试。{}", keep_hint);
    }
    if res.status >= 500 {
        return format!(
            "GitHub 服务器暂时出错（HTTP {}），{}。{}",
            res.status,
            action,
            "已上传的进度会保留，稍后再次点击「创建仓库并上传」可以继续。"
        );
    }
    api_fail(res.status, &res.body, action)
}

/// 校验仓库名：GitHub 仓库名最稳妥的写法是英文、数字和 - _ .，不能有空格和中文
pub fn validate_repo_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("请先填写仓库名。".into());
    }
    if name.chars().count() > 100 {
        return Err("仓库名太长了，请控制在 100 个字符以内。".into());
    }
    if name == "." || name == ".." {
        return Err("仓库名不能是 . 或 ..".into());
    }
    if name.ends_with(".git") {
        return Err("仓库名不要以 .git 结尾。".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err("仓库名只能用英文、数字、-、_、.，不能有空格或中文。".into());
    }
    Ok(name.to_string())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_str(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// 先检查仓库名是否已存在，再在登录账号下新建一个仓库。
///
/// 这里必须带一个初始提交（auto_init: true）：全新的空仓库直接调用 Git 数据接口
/// 创建 blob 会被 GitHub 拒绝（409 Git Repository is empty）；后面的上传会用本次提交
/// 生成完整文件树，再把分支强制指向这份新提交（初始 README 不会保留）。
#[cfg(test)]
pub fn create_repo(
    token: &str,
    owner: &str,
    name: &str,
    private: bool,
    description: &str,
) -> Result<RepoInfo, String> {
    create_repo_with_branch(token, owner, name, private, description, None)
}

/// 创建仓库；如果设置了默认分支名且和 GitHub 创建出来的分支不同，就把分支改名成设置里的分支名。
pub fn create_repo_with_branch(
    token: &str,
    owner: &str,
    name: &str,
    private: bool,
    description: &str,
    desired_branch: Option<&str>,
) -> Result<RepoInfo, String> {
    let base = api_base();
    let name = validate_repo_name(name)?;
    let check_url = format!("{}/repos/{}/{}", base, owner, name);
    let check = api_request("GET", &check_url, Some(token), None)?;
    match repo_lookup_exists(token, owner, &name, &check)? {
        Some(true) => {
            return Err(format!(
                "你的 GitHub 账号里已经有叫「{}」的仓库了，请换一个仓库名（比如在后面加 -app）。",
                name
            ));
        }
        Some(false) => {}
        None => return Err(api_fail(check.status, &check.body, "检查仓库名")),
    }

    let mut body = format!(
        "{{\"name\":{},\"private\":{},\"auto_init\":true",
        json_str(&name),
        if private { "true" } else { "false" }
    );
    let desc = description.trim();
    if !desc.is_empty() {
        body.push_str(&format!(",\"description\":{}", json_str(desc)));
    }
    body.push('}');
    let created = api_request(
        "POST",
        &format!("{}/user/repos", base),
        Some(token),
        Some(&body),
    )?;
    if created.status != 201 {
        return Err(api_fail(created.status, &created.body, "创建仓库"));
    }
    let full_name = json_get_string(&created.body, "full_name")
        .unwrap_or_else(|| format!("{}/{}", owner, name));
    let html_url = json_get_string(&created.body, "html_url")
        .unwrap_or_else(|| format!("https://github.com/{}", full_name));
    let mut default_branch =
        json_get_string(&created.body, "default_branch").unwrap_or_else(|| "main".into());
    if let Some(desired) = desired_branch.map(str::trim).filter(|s| !s.is_empty()) {
        if !default_branch.eq_ignore_ascii_case(desired) {
            rename_repo_branch(token, &full_name, &default_branch, desired).map_err(|e| {
                format!(
                    "仓库「{}」已经创建，但把默认分支从「{}」改成「{}」失败：{}",
                    full_name, default_branch, desired, e
                )
            })?;
            default_branch = desired.to_string();
        }
    }
    Ok(RepoInfo {
        full_name,
        html_url,
        default_branch,
    })
}

/// 把仓库里的一个分支改名（用于新建仓库后按设置里的默认分支名命名）
fn rename_repo_branch(
    token: &str,
    repo_full_name: &str,
    old_name: &str,
    new_name: &str,
) -> Result<(), String> {
    let base = api_base();
    let url = format!(
        "{}/repos/{}/branches/{}/rename",
        base,
        repo_full_name,
        url_encode_component(old_name)
    );
    let body = format!("{{\"new_name\":{}}}", json_str(new_name));
    let res = api_request("POST", &url, Some(token), Some(&body))?;
    if res.status != 201 && res.status != 200 {
        return Err(api_fail(res.status, &res.body, "修改默认分支名"));
    }
    Ok(())
}

enum BlobJobSource {
    File(PathBuf),
    Inline(Vec<u8>),
}

struct BlobUploadJob {
    path: String,
    source: BlobJobSource,
}

/// 把一个文件内容上传成 Git blob，返回 blob sha。
fn upload_blob_job(
    token: &str,
    base: &str,
    repo_full_name: &str,
    job: &BlobUploadJob,
    cancel: Option<&AtomicBool>,
) -> Result<String, String> {
    let bytes = match &job.source {
        BlobJobSource::File(path) => {
            fs::read(path).map_err(|e| format!("读不到文件「{}」：{}", job.path, e))?
        }
        BlobJobSource::Inline(data) => data.clone(),
    };
    let body = format!(
        "{{\"content\":{},\"encoding\":\"base64\"}}",
        json_str(&base64_encode(&bytes))
    );
    let url = format!("{}/repos/{}/git/blobs", base, repo_full_name);
    let res = api_request_retry("POST", &url, Some(token), Some(&body), cancel)?;
    if res.status != 201 {
        return Err(api_fail_result(&res, &format!("上传文件 {}", job.path)));
    }
    json_get_string(&res.body, "sha")
        .ok_or_else(|| format!("上传文件 {} 后没拿到 GitHub 返回的编号。", job.path))
}

/// 把项目文件一次性提交到新建的空仓库（Git 数据接口：blob → tree → commit → ref）
///
/// 文件数量多时同时上传多个 blob（并发数由设置里的「上传并发数」决定，默认最多 6 个并发），
/// 比逐个文件串行等待快很多；文件树里的路径顺序仍按传入的 rels 顺序排列，不受上传完成先后影响。
/// root 下按 rels 里的相对路径读取文件；extra_gitignore 是自动生成的 .gitignore 内容（用户没有 .gitignore 时才传）。
pub fn upload_project_files(
    token: &str,
    repo_full_name: &str,
    branch: &str,
    root: &std::path::Path,
    rels: &[String],
    extra_gitignore: Option<&str>,
    cancel: Option<&AtomicBool>,
    max_workers: usize,
    mut progress: impl FnMut(String),
) -> Result<(), String> {
    let mut jobs: Vec<BlobUploadJob> = rels
        .iter()
        .map(|rel| BlobUploadJob {
            path: rel.clone(),
            source: BlobJobSource::File(root.join(rel)),
        })
        .collect();
    if let Some(gi) = extra_gitignore {
        jobs.push(BlobUploadJob {
            path: ".gitignore".to_string(),
            source: BlobJobSource::Inline(gi.as_bytes().to_vec()),
        });
    }
    let total = jobs.len();
    let branch_name = {
        let b = branch.trim();
        if b.is_empty() { "main" } else { b }
    };
    diag::log(
        "上传",
        &format!(
            "开始上传项目文件：{}，分支 {}，共 {} 个文件",
            repo_full_name, branch_name, total
        ),
    );

    // 1) 上传文件内容为 blob：3 个以内逐个上传，文件多时并发上传（最多 6 个同时进行）
    if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
        return Err(CANCELLED_ERROR.into());
    }
    let base = api_base();
    let mut blob_shas: Vec<Option<String>> = vec![None; total];
    let mut skipped = 0usize;
    let existing = read_upload_checkpoint().filter(|cp| {
        same_root(&cp.root, root) && cp.repo_full_name.eq_ignore_ascii_case(repo_full_name)
    });
    if let Some(cp) = existing {
        for (i, job) in jobs.iter().enumerate() {
            if let Some(sha) = cp.blobs.get(&job.path) {
                blob_shas[i] = Some(sha.clone());
                skipped += 1;
            }
        }
    } else {
        // 新上传先写好断点文件头；断点文件只保存在本机配置目录，不会写进用户的项目文件夹
        let _ = write_upload_checkpoint_header(root, repo_full_name, "", branch_name);
    }
    let mut pending: Vec<usize> = (0..total).filter(|&i| blob_shas[i].is_none()).collect();
    // 对比仓库里已有的文件：如果本地文件内容和仓库里完全一样（blob sha 相同），直接复用仓库里的 blob，不重复上传
    let mut same_skipped = 0usize;
    // 只有断点续传（已经上传过一部分文件）时才额外查一次仓库文件树，避免给首次上传多增加一次请求；
    // 编辑仓库页的批量上传/替换会在上传前单独对比内容哈希并跳过没有变化的文件。
    if !pending.is_empty() && skipped > 0 {
        if let Ok(tree) = get_repo_tree_files(token, repo_full_name, branch_name) {
            for &i in &pending {
                let job = &jobs[i];
                let Some(rf) = tree.get(&job.path.to_lowercase()) else {
                    continue;
                };
                let same = match &job.source {
                    BlobJobSource::File(path) => fs::read(path)
                        .map(|bytes| git_blob_sha(&bytes) == rf.sha)
                        .unwrap_or(false),
                    BlobJobSource::Inline(data) => git_blob_sha(data) == rf.sha,
                };
                if same {
                    blob_shas[i] = Some(rf.sha.clone());
                    append_upload_checkpoint_blob(&job.path, &rf.sha);
                    same_skipped += 1;
                }
            }
            if same_skipped > 0 {
                pending = (0..total).filter(|&i| blob_shas[i].is_none()).collect();
            }
        }
    }
    let pending_len = pending.len();
    if same_skipped > 0 {
        diag::log(
            "上传",
            &format!(
                "对比仓库已有文件：跳过 {} 个内容没有变化的文件，待上传 {} 个",
                same_skipped, pending_len
            ),
        );
        progress(format!(
            "对比仓库已有文件：跳过 {} 个内容没有变化的文件，只需上传 {} 个…",
            same_skipped, pending_len
        ));
    }
    if skipped > 0 {
        diag::log(
            "上传",
            &format!(
                "发现未完成上传的断点记录：跳过已上传 {} 个，继续上传 {} 个",
                skipped, pending_len
            ),
        );
        progress(format!(
            "发现上次未完成的上传：跳过已上传的 {} 个文件，继续上传剩下的 {} 个…",
            skipped, pending_len
        ));
    }
    let max_workers = max_workers.clamp(1, 8);
    let worker_count = if pending_len <= 3 {
        1
    } else {
        pending_len.min(max_workers)
    };
    let next_idx = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let mut first_err: Option<String> = None;
    let mut done = skipped + same_skipped;

    if pending_len > 0 {
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let tx = result_tx.clone();
                let jobs_ref = &jobs;
                let pending_ref = &pending;
                let next_ref = &next_idx;
                let stop_ref = &stop;
                let base_ref = base.as_str();
                scope.spawn(move || loop {
                    if stop_ref.load(Ordering::Relaxed)
                        || cancel.map_or(false, |c| c.load(Ordering::Relaxed))
                    {
                        break;
                    }
                    let pending_pos = next_ref.fetch_add(1, Ordering::Relaxed);
                    if pending_pos >= pending_ref.len() {
                        break;
                    }
                    let idx = pending_ref[pending_pos];
                    let res =
                        upload_blob_job(token, base_ref, repo_full_name, &jobs_ref[idx], cancel);
                    let failed = res.is_err();
                    if tx.send((idx, res)).is_err() {
                        break;
                    }
                    if failed {
                        stop_ref.store(true, Ordering::Relaxed);
                    }
                });
            }
            drop(result_tx);
            while let Ok((idx, res)) = result_rx.recv() {
                if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
                    if first_err.is_none() {
                        first_err = Some(CANCELLED_ERROR.to_string());
                    }
                    stop.store(true, Ordering::Relaxed);
                    continue;
                }
                match res {
                    Ok(sha) => {
                        if blob_shas[idx].is_none() {
                            done += 1;
                            append_upload_checkpoint_blob(&jobs[idx].path, &sha);
                            blob_shas[idx] = Some(sha);
                            progress(format!(
                                "正在上传文件（已完成 {}/{}）：{}",
                                done, total, jobs[idx].path
                            ));
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        stop.store(true, Ordering::Relaxed);
                    }
                }
            }
        });
    }

    if let Some(e) = first_err {
        diag::log("上传", &format!("上传文件内容失败：{}", e));
        return Err(e);
    }
    if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
        diag::log("上传", "上传被用户取消");
        return Err(CANCELLED_ERROR.into());
    }
    if done < total {
        diag::log(
            "上传",
            &format!("上传未全部完成：完成 {} / 共 {}", done, total),
        );
        return Err("文件没有全部上传完成，请检查网络后重试。".into());
    }
    diag::log("上传", &format!("文件内容已上传完成：{} 个", total));
    let mut tree_entries: Vec<String> = Vec::with_capacity(total);
    for (job, sha) in jobs.iter().zip(blob_shas.iter()) {
        let sha = sha
            .as_deref()
            .ok_or_else(|| format!("上传文件 {} 后没有拿到编号，请重试。", job.path))?;
        tree_entries.push(format!(
            "{{\"path\":{},\"mode\":\"100644\",\"type\":\"blob\",\"sha\":{}}}",
            json_str(&job.path),
            json_str(sha)
        ));
    }

    // 2) 生成文件树
    if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
        return Err(CANCELLED_ERROR.into());
    }
    progress("正在整理文件目录…".into());
    diag::log("上传", &format!("步骤 2/4：创建文件目录（{} 个条目）", tree_entries.len()));
    let tree_body = format!("{{\"tree\":[{}]}}", tree_entries.join(","));
    let tree_url = format!("{}/repos/{}/git/trees", base, repo_full_name);
    let tree_res = api_request_retry("POST", &tree_url, Some(token), Some(&tree_body), cancel)?;
    if tree_res.status != 201 {
        let e = api_fail_result(&tree_res, "创建文件目录");
        diag::log("上传", &format!("创建文件目录失败：{}", e));
        return Err(e);
    }
    let tree_sha = json_get_string(&tree_res.body, "sha")
        .ok_or_else(|| "创建文件目录后没拿到编号。".to_string())?;

    // 3) 创建一次提交
    if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
        return Err(CANCELLED_ERROR.into());
    }
    progress("正在生成版本记录…".into());
    diag::log("上传", "步骤 3/4：创建版本记录（commit）");
    let commit_body = format!(
        "{{\"message\":{},\"tree\":{}}}",
        json_str("首次发布：上传项目文件（GitHub 一键发布）"),
        json_str(&tree_sha)
    );
    let commit_url = format!("{}/repos/{}/git/commits", base, repo_full_name);
    let commit_res =
        api_request_retry("POST", &commit_url, Some(token), Some(&commit_body), cancel)?;
    if commit_res.status != 201 {
        let e = api_fail_result(&commit_res, "生成版本记录");
        diag::log("上传", &format!("创建版本记录失败：{}", e));
        return Err(e);
    }
    let commit_sha = json_get_string(&commit_res.body, "sha")
        .ok_or_else(|| "生成版本记录后没拿到编号。".to_string())?;

    // 4) 把分支指向这次提交（仓库创建时带初始提交，所以这里更新已有分支）
    if cancel.map_or(false, |c| c.load(Ordering::Relaxed)) {
        return Err(CANCELLED_ERROR.into());
    }
    progress("正在完成发布…".into());
    diag::log("上传", &format!("步骤 4/4：更新分支 {} 指向新提交", branch_name));
    let branch = branch_name;
    let ref_body = format!("{{\"sha\":{},\"force\":true}}", json_str(&commit_sha));
    let ref_url = format!(
        "{}/repos/{}/git/refs/heads/{}",
        base, repo_full_name, branch
    );
    let ref_res = api_request_retry("PATCH", &ref_url, Some(token), Some(&ref_body), cancel)?;
    if ref_res.status != 200 {
        // 强制上传到一个刚创建、还没有任何提交的空仓库时，默认分支可能还不存在：改为新建分支引用
        let lower_body = ref_res.body.to_lowercase();
        if ref_res.status == 422 && lower_body.contains("reference does not exist") {
            diag::log("上传", &format!("分支 {} 还不存在，改为新建分支引用", branch));
            let create_url = format!("{}/repos/{}/git/refs", base, repo_full_name);
            let create_body = format!(
                "{{\"ref\":{},\"sha\":{}}}",
                json_str(&format!("refs/heads/{}", branch)),
                json_str(&commit_sha)
            );
            let create_res =
                api_request_retry("POST", &create_url, Some(token), Some(&create_body), cancel)?;
            if create_res.status != 201 {
                let e = api_fail_result(&create_res, "创建分支");
                diag::log("上传", &format!("创建分支失败：{}", e));
                return Err(e);
            }
        } else {
            let e = api_fail_result(&ref_res, "更新分支");
            diag::log("上传", &format!("更新分支失败：{}", e));
            return Err(e);
        }
    }
    // 整个仓库真正提交成功后，才删掉本机的断点记录
    remove_upload_checkpoint();
    diag::log(
        "上传",
        &format!("上传完成：{}，分支 {}，共 {} 个文件", repo_full_name, branch_name, total),
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 编辑已有仓库里的文件（GitHub Contents API）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RepoEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub sha: String,
}

#[derive(Clone, Debug)]
pub struct RepoFileContent {
    pub sha: String,
    pub content: String,
}

fn json_get_u64(text: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(&pat) {
        let idx = search_from + rel;
        let after = &text[idx + pat.len()..];
        let after = after.trim_start();
        if let Some(rest) = after.strip_prefix(':') {
            let rest = rest.trim_start();
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                if let Ok(n) = digits.parse::<u64>() {
                    return Some(n);
                }
            }
        }
        search_from = idx + pat.len();
    }
    None
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        if b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("文件内容不是有效的 base64 编码。".into()),
        } as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn encode_repo_path(path: &str) -> String {
    let p = path.trim().trim_matches('/');
    if p.is_empty() {
        return String::new();
    }
    p.split('/')
        .map(url_encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn contents_url(repo_full_name: &str, path: &str) -> String {
    let encoded = encode_repo_path(path);
    if encoded.is_empty() {
        format!("{}/repos/{}/contents", api_base(), repo_full_name)
    } else {
        format!(
            "{}/repos/{}/contents/{}",
            api_base(),
            repo_full_name,
            encoded
        )
    }
}

/// 把 GitHub 的 ISO 8601 时间（例如 2026-12-28T10:00:00Z）转成 Unix 秒数
fn parse_github_time(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: i64 = s[5..7].parse().ok()?;
    let d: i64 = s[8..10].parse().ok()?;
    let hh: i64 = s[11..13].parse().ok()?;
    let mm: i64 = s[14..16].parse().ok()?;
    let ss: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    Some(days * 86400 + hh * 3600 + mm * 60 + ss)
}

/// 公历日期 -> 1970-01-01 起的天数（Howard Hinnant 算法）
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// 读取仓库里某个文件或文件夹最后一次提交的时间（Unix 秒数）。
/// 空仓库 / 还没有提交记录时返回 Ok(None)。
pub fn get_path_last_commit_time(
    token: &str,
    repo_full_name: &str,
    path: &str,
    branch: &str,
) -> Result<Option<i64>, String> {
    let p = path.trim().trim_matches('/');
    let mut url = format!(
        "{}/repos/{}/commits?path={}&per_page=1",
        api_base(),
        repo_full_name,
        url_encode_component(p)
    );
    let b = branch.trim();
    if !b.is_empty() {
        url.push_str("&sha=");
        url.push_str(&url_encode_component(b));
    }
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 409 {
        return Ok(None);
    }
    if res.status == 404 {
        return Err("读取仓库文件更新时间失败：找不到这个仓库或分支。".into());
    }
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "读取仓库文件更新时间"));
    }
    let Some(obj) = top_level_json_objects(&res.body).into_iter().next() else {
        return Ok(None);
    };
    // 优先用提交者时间 committer.date，读不到再用 author.date
    let after_commit = obj.find("\"commit\"").map(|i| &obj[i..]).unwrap_or(obj);
    let after_committer = after_commit
        .find("\"committer\"")
        .map(|i| &after_commit[i..])
        .unwrap_or(after_commit);
    let date = json_get_string(after_committer, "date")
        .or_else(|| json_get_string(after_commit, "date"))
        .ok_or_else(|| "GitHub 返回的提交记录里没有时间。".to_string())?;
    let secs = parse_github_time(&date)
        .ok_or_else(|| format!("看不懂 GitHub 返回的提交时间：{}", date))?;
    Ok(Some(secs))
}

fn with_branch_ref(mut url: String, branch: &str) -> String {
    let b = branch.trim();
    if b.is_empty() {
        url
    } else {
        url.push_str(&format!("?ref={}", url_encode_component(b)));
        url
    }
}

/// 读取仓库某个文件夹下的文件列表（path 为空表示仓库根目录）
pub fn get_repo_dir(
    token: &str,
    repo_full_name: &str,
    path: &str,
    branch: &str,
) -> Result<Vec<RepoEntry>, String> {
    let url = with_branch_ref(contents_url(repo_full_name, path), branch);
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status != 200 {
        if res.status == 404 {
            return Err(format!(
                "找不到仓库里的文件夹「{}」。请确认仓库还在、文件夹没有被删掉。",
                if path.trim().is_empty() {
                    "根目录"
                } else {
                    path
                }
            ));
        }
        return Err(api_fail(res.status, &res.body, "读取仓库文件列表"));
    }
    if !res.body.trim_start().starts_with('[') {
        return Err("这个路径不是文件夹。".into());
    }
    let mut entries = Vec::new();
    for obj in top_level_json_objects(&res.body) {
        let Some(name) = json_get_string(obj, "name") else {
            continue;
        };
        let Some(entry_path) = json_get_string(obj, "path") else {
            continue;
        };
        let kind = json_get_string(obj, "type").unwrap_or_default();
        let is_dir = kind == "dir";
        if !is_dir && kind != "file" {
            continue;
        }
        entries.push(RepoEntry {
            name,
            path: entry_path,
            is_dir,
            size: json_get_u64(obj, "size").unwrap_or(0),
            sha: json_get_string(obj, "sha").unwrap_or_default(),
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}

/// 用户点了「取消上传/取消删除」时内部使用的取消标记错误文字
pub const CANCELLED_ERROR: &str = "__GHPUB_CANCELLED__";

/// 把 Git Trees 接口返回的 JSON 里所有文件（type=blob）路径解析出来
#[allow(dead_code)]
fn parse_tree_paths(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = body[pos..].find("\"path\"") {
        let idx = pos + rel;
        let after = body[idx + "\"path\"".len()..].trim_start();
        let path = match after
            .strip_prefix(':')
            .and_then(|r| parse_json_string(r.trim_start()))
        {
            Some(p) => p,
            None => {
                pos = idx + "\"path\"".len();
                continue;
            }
        };
        let obj_end = body[idx..].find('}').map(|x| idx + x).unwrap_or(body.len());
        let segment = &body[idx..obj_end];
        if json_get_string(segment, "type").as_deref() == Some("blob") {
            out.push(path);
        }
        pos = idx + "\"path\"".len();
    }
    out
}

/// 读取仓库当前分支里全部文件的路径（统一转小写，用于上传前检查哪些文件会被覆盖）
///
/// 只发一次请求（Git Trees API）；空仓库返回空集合。
#[allow(dead_code)]
pub fn list_repo_file_paths(
    token: &str,
    repo_full_name: &str,
    branch: &str,
) -> Result<std::collections::HashSet<String>, String> {
    let b = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let url = format!(
        "{}/repos/{}/git/trees/{}?recursive=1",
        api_base(),
        repo_full_name,
        url_encode_component(b)
    );
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 409 {
        // 空仓库
        return Ok(std::collections::HashSet::new());
    }
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "检查仓库里有没有同名文件"));
    }
    Ok(parse_tree_paths(&res.body)
        .into_iter()
        .map(|p| p.to_lowercase())
        .collect())
}

/// 仓库目录树里的一个文件（path 是 GitHub 上的原始大小写路径，sha 是 Git blob 编号）
#[derive(Clone, Debug)]
pub struct RepoTreeFile {
    pub path: String,
    pub sha: String,
    pub size: u64,
}

fn json_object_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for i in start..bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    if depth > 0 {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// 解析 Git Trees 接口返回的所有文件（type=blob）的原始路径和 blob sha
fn parse_tree_files(body: &str) -> Vec<RepoTreeFile> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = body[pos..].find("\"path\"") {
        let idx = pos + rel;
        let after = body[idx + "\"path\"".len()..].trim_start();
        let path = match after
            .strip_prefix(':')
            .and_then(|r| parse_json_string(r.trim_start()))
        {
            Some(p) => p,
            None => {
                pos = idx + "\"path\"".len();
                continue;
            }
        };
        let obj_start = match body[..idx].rfind('{') {
            Some(s) => s,
            None => {
                pos = idx + "\"path\"".len();
                continue;
            }
        };
        let obj_end = match json_object_end(body, obj_start) {
            Some(e) => e,
            None => {
                pos = idx + "\"path\"".len();
                continue;
            }
        };
        let segment = &body[obj_start..=obj_end];
        if json_get_string(segment, "type").as_deref() == Some("blob") {
            if let Some(sha) = json_get_string(segment, "sha") {
                if !sha.trim().is_empty() {
                    let size = json_get_u64(segment, "size").unwrap_or(0);
                    out.push(RepoTreeFile { path, sha, size });
                }
            }
        }
        pos = idx + "\"path\"".len();
    }
    out
}

/// 一次请求读取仓库当前分支的全部文件（小写路径 -> 原始路径 + blob sha）。
/// 用来快速判断哪些本地文件内容和仓库里不一样，不需要每个文件都发一次请求。
pub fn get_repo_tree_files(
    token: &str,
    repo_full_name: &str,
    branch: &str,
) -> Result<std::collections::HashMap<String, RepoTreeFile>, String> {
    let b = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let url = format!(
        "{}/repos/{}/git/trees/{}?recursive=1",
        api_base(),
        repo_full_name,
        url_encode_component(b)
    );
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 409 {
        return Ok(std::collections::HashMap::new());
    }
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "读取仓库里的全部文件"));
    }
    let mut map = std::collections::HashMap::new();
    for f in parse_tree_files(&res.body) {
        map.insert(f.path.to_lowercase(), f);
    }
    Ok(map)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// 计算本地文件如果提交到 Git 时的 blob sha（sha1("blob <长度>\0" + 文件内容)），
/// 和 GitHub 目录树里的 blob sha 直接比较就知道内容是否一样。
pub fn git_blob_sha(content: &[u8]) -> String {
    let mut data = format!("blob {}\0", content.len()).into_bytes();
    data.extend_from_slice(content);
    let digest = sha1_digest(&data);
    let mut out = String::with_capacity(40);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// 从 Git commit 接口的 JSON 里取出 tree.sha
fn json_get_tree_sha(text: &str) -> Option<String> {
    let idx = text.find("\"tree\"")?;
    let rest = &text[idx + "\"tree\"".len()..];
    let sha_idx = rest.find("\"sha\"")?;
    let after = rest[sha_idx + "\"sha\"".len()..].trim_start();
    let after = after.strip_prefix(':')?;
    parse_json_string(after.trim_start())
}

/// 读取分支当前最新的 commit sha 和它的 tree sha
pub fn get_branch_commit(
    token: &str,
    repo_full_name: &str,
    branch: &str,
) -> Result<(String, String), String> {
    let b = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let ref_url = format!(
        "{}/repos/{}/git/ref/heads/{}",
        api_base(),
        repo_full_name,
        url_encode_component(b)
    );
    let res = api_request("GET", &ref_url, Some(token), None)?;
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "读取仓库当前版本"));
    }
    let parent = json_get_string(&res.body, "sha")
        .ok_or_else(|| "GitHub 没有返回分支最新的版本号。".to_string())?;
    let commit_url = format!(
        "{}/repos/{}/git/commits/{}",
        api_base(),
        repo_full_name,
        parent
    );
    let res2 = api_request("GET", &commit_url, Some(token), None)?;
    if res2.status != 200 {
        return Err(api_fail(res2.status, &res2.body, "读取仓库当前文件目录"));
    }
    let base_tree = json_get_tree_sha(&res2.body)
        .ok_or_else(|| "GitHub 没有返回仓库当前的目录编号。".to_string())?;
    Ok((parent, base_tree))
}

/// 把一份文件内容上传成 Git blob，返回 blob sha（不产生提交，供合并提交使用）
pub fn create_blob(token: &str, repo_full_name: &str, content: &[u8]) -> Result<String, String> {
    let body = format!(
        "{{\"content\":{},\"encoding\":\"base64\"}}",
        json_str(&base64_encode(content))
    );
    let url = format!("{}/repos/{}/git/blobs", api_base(), repo_full_name);
    let res = api_request("POST", &url, Some(token), Some(&body))?;
    if res.status != 201 {
        return Err(api_fail(res.status, &res.body, "上传文件内容"));
    }
    json_get_string(&res.body, "sha")
        .ok_or_else(|| "上传文件内容后没拿到 GitHub 返回的编号。".to_string())
}

/// 把多个文件（路径, blob sha）一次性合并成一次提交并更新分支
pub fn commit_blobs(
    token: &str,
    repo_full_name: &str,
    branch: &str,
    entries: &[(String, String)],
    message: &str,
) -> Result<String, String> {
    if entries.is_empty() {
        return Err("没有要提交的文件。".into());
    }
    let b = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let (parent, base_tree) = get_branch_commit(token, repo_full_name, b)?;
    let items: Vec<String> = entries
        .iter()
        .map(|(path, sha)| {
            format!(
                "{{\"path\":{},\"mode\":\"100644\",\"type\":\"blob\",\"sha\":{}}}",
                json_str(path),
                json_str(sha)
            )
        })
        .collect();
    let tree_body = format!(
        "{{\"base_tree\":{},\"tree\":[{}]}}",
        json_str(&base_tree),
        items.join(",")
    );
    let tree_url = format!("{}/repos/{}/git/trees", api_base(), repo_full_name);
    let tree_res = api_request("POST", &tree_url, Some(token), Some(&tree_body))?;
    if tree_res.status != 201 {
        return Err(api_fail(tree_res.status, &tree_res.body, "创建文件目录"));
    }
    let tree_sha = json_get_string(&tree_res.body, "sha")
        .ok_or_else(|| "创建文件目录后没拿到编号。".to_string())?;

    let commit_body = format!(
        "{{\"message\":{},\"tree\":{},\"parents\":[{}]}}",
        json_str(message),
        json_str(&tree_sha),
        json_str(&parent)
    );
    let commit_url = format!("{}/repos/{}/git/commits", api_base(), repo_full_name);
    let commit_res = api_request("POST", &commit_url, Some(token), Some(&commit_body))?;
    if commit_res.status != 201 {
        return Err(api_fail(
            commit_res.status,
            &commit_res.body,
            "生成版本记录",
        ));
    }
    let commit_sha = json_get_string(&commit_res.body, "sha")
        .ok_or_else(|| "生成版本记录后没拿到编号。".to_string())?;

    let ref_body = format!("{{\"sha\":{},\"force\":true}}", json_str(&commit_sha));
    let ref_url = format!(
        "{}/repos/{}/git/refs/heads/{}",
        api_base(),
        repo_full_name,
        url_encode_component(b)
    );
    let ref_res = api_request("PATCH", &ref_url, Some(token), Some(&ref_body))?;
    if ref_res.status != 200 {
        return Err(api_fail(ref_res.status, &ref_res.body, "更新分支"));
    }
    Ok(commit_sha)
}

/// 把多个仓库里的文件一次性合并成一次删除提交并更新分支
pub fn commit_deletions(
    token: &str,
    repo_full_name: &str,
    branch: &str,
    paths: &[String],
    message: &str,
) -> Result<String, String> {
    if paths.is_empty() {
        return Err("没有要删除的文件。".into());
    }
    let b = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let (parent, base_tree) = get_branch_commit(token, repo_full_name, b)?;
    let items: Vec<String> = paths
        .iter()
        .map(|path| {
            format!(
                "{{\"path\":{},\"mode\":\"100644\",\"type\":\"blob\",\"sha\":null}}",
                json_str(path)
            )
        })
        .collect();
    let tree_body = format!(
        "{{\"base_tree\":{},\"tree\":[{}]}}",
        json_str(&base_tree),
        items.join(",")
    );
    let tree_url = format!("{}/repos/{}/git/trees", api_base(), repo_full_name);
    let tree_res = api_request("POST", &tree_url, Some(token), Some(&tree_body))?;
    if tree_res.status != 201 {
        return Err(api_fail(
            tree_res.status,
            &tree_res.body,
            "创建删除后的文件目录",
        ));
    }
    let tree_sha = json_get_string(&tree_res.body, "sha")
        .ok_or_else(|| "创建删除后的文件目录后没拿到编号。".to_string())?;

    let commit_body = format!(
        "{{\"message\":{},\"tree\":{},\"parents\":[{}]}}",
        json_str(message),
        json_str(&tree_sha),
        json_str(&parent)
    );
    let commit_url = format!("{}/repos/{}/git/commits", api_base(), repo_full_name);
    let commit_res = api_request("POST", &commit_url, Some(token), Some(&commit_body))?;
    if commit_res.status != 201 {
        return Err(api_fail(
            commit_res.status,
            &commit_res.body,
            "生成删除版本记录",
        ));
    }
    let commit_sha = json_get_string(&commit_res.body, "sha")
        .ok_or_else(|| "生成删除版本记录后没拿到编号。".to_string())?;

    let ref_body = format!("{{\"sha\":{},\"force\":true}}", json_str(&commit_sha));
    let ref_url = format!(
        "{}/repos/{}/git/refs/heads/{}",
        api_base(),
        repo_full_name,
        url_encode_component(b)
    );
    let ref_res = api_request("PATCH", &ref_url, Some(token), Some(&ref_body))?;
    if ref_res.status != 200 {
        return Err(api_fail(ref_res.status, &ref_res.body, "更新分支"));
    }
    Ok(commit_sha)
}

/// 只读取仓库里某个文件当前的 sha（用于上传覆盖时自动获取旧版本标识），不下载文件内容
pub fn get_file_sha(
    token: &str,
    repo_full_name: &str,
    path: &str,
    branch: &str,
) -> Result<Option<String>, String> {
    let url = with_branch_ref(contents_url(repo_full_name, path), branch);
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 404 {
        return Ok(None);
    }
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "检查仓库里的同名文件"));
    }
    if !res.body.trim_start().starts_with('{') {
        return Ok(None);
    }
    let kind = json_get_string(&res.body, "type").unwrap_or_default();
    if kind != "file" {
        return Ok(None);
    }
    Ok(json_get_string(&res.body, "sha").filter(|s| !s.trim().is_empty()))
}

/// 读取仓库里的文本文件内容；二进制或超过 1MB 的文件返回中文提示
pub fn get_repo_file(
    token: &str,
    repo_full_name: &str,
    path: &str,
    branch: &str,
) -> Result<RepoFileContent, String> {
    let url = with_branch_ref(contents_url(repo_full_name, path), branch);
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status != 200 {
        if res.status == 404 {
            return Err(format!(
                "找不到文件「{}」，可能已经被删掉或改名了。请刷新文件列表。",
                path
            ));
        }
        return Err(api_fail(res.status, &res.body, "读取文件内容"));
    }
    let kind = json_get_string(&res.body, "type").unwrap_or_default();
    if kind != "file" {
        return Err("这个路径不是文件。".into());
    }
    let encoding = json_get_string(&res.body, "encoding").unwrap_or_default();
    let b64 = json_get_string(&res.body, "content").unwrap_or_default();
    if encoding != "base64" || b64.trim().is_empty() {
        return Err("这个文件超过 1MB 或者是二进制文件，不能在软件里直接当文字编辑；可以用「上传文件…」覆盖替换它。".into());
    }
    let bytes = base64_decode(&b64)?;
    let content = String::from_utf8(bytes).map_err(|_| {
        "这是二进制文件（比如图片、exe），不能用文字编辑器修改；可以用「上传文件…」覆盖替换它。"
            .to_string()
    })?;
    Ok(RepoFileContent {
        sha: json_get_string(&res.body, "sha").unwrap_or_default(),
        content,
    })
}

/// 新建或修改仓库里的文件（PUT contents）；sha 不为空表示覆盖已有文件
pub fn put_repo_file(
    token: &str,
    repo_full_name: &str,
    path: &str,
    branch: &str,
    content: &[u8],
    sha: Option<&str>,
    message: &str,
) -> Result<(), String> {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        return Err("文件名不能为空。".into());
    }
    if path.ends_with('/')
        || path
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err("文件路径格式不对，例如应该写 src/main.rs。".into());
    }
    let url = contents_url(repo_full_name, path);
    let branch = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let mut body = format!(
        "{{\"message\":{},\"content\":{},\"branch\":{}",
        json_str(message.trim()),
        json_str(&base64_encode(content)),
        json_str(branch)
    );
    if let Some(s) = sha {
        if !s.trim().is_empty() {
            body.push_str(&format!(",\"sha\":{}", json_str(s.trim())));
        }
    }
    body.push('}');
    let res = api_request("PUT", &url, Some(token), Some(&body))?;
    if res.status != 200 && res.status != 201 {
        let lower = res.body.to_lowercase();
        if res.status == 422 && lower.contains("sha wasn't supplied") {
            return Err("仓库里已经有同名文件了，不能在这里直接覆盖它。请返回文件列表，点那个文件的「编辑」修改，或者换一个新的文件名。".into());
        }
        if res.status == 409
            || (res.status == 422
                && (lower.contains("sha")
                    || lower.contains("does not match")
                    || lower.contains("sha mismatch")))
        {
            return Err("这个文件刚在 GitHub 上被别人改过，请返回文件列表刷新后再改一次。".into());
        }
        if res.status == 404 {
            return Err("找不到对应的仓库或分支，请确认仓库还在。".into());
        }
        return Err(api_fail(res.status, &res.body, "保存文件"));
    }
    Ok(())
}

/// 删除仓库里的一个文件
pub fn delete_repo_file(
    token: &str,
    repo_full_name: &str,
    path: &str,
    branch: &str,
    sha: &str,
    message: &str,
) -> Result<(), String> {
    let url = contents_url(repo_full_name, path);
    let branch = if branch.trim().is_empty() {
        "main"
    } else {
        branch.trim()
    };
    let body = format!(
        "{{\"message\":{},\"sha\":{},\"branch\":{}}}",
        json_str(message.trim()),
        json_str(sha),
        json_str(branch)
    );
    let res = api_request("DELETE", &url, Some(token), Some(&body))?;
    if res.status != 200 {
        if res.status == 409 || res.status == 404 {
            return Err("这个文件可能刚刚被改过或删掉了，请刷新文件列表后再试。".into());
        }
        return Err(api_fail(res.status, &res.body, "删除文件"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 第 5 步：发布Release并上传安装包附件
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ReleaseInfo {
    /// GitHub 返回的 Release 编号
    pub id: u64,
    pub html_url: String,
    /// GitHub 返回的附件上传地址模板（类似 https://uploads.github.com/.../assets{?name,label}）
    pub upload_url: String,
}

/// 校验版本标签：只允许英文、数字和 . _ -，例如 v1.0.0
pub fn validate_release_tag(raw: &str) -> Result<String, String> {
    let tag = raw.trim();
    if tag.is_empty() {
        return Err("请填写版本标签（例如 v1.0.0）。".into());
    }
    if tag.chars().count() > 100 {
        return Err("版本标签太长了，请控制在 100 个字符以内。".into());
    }
    if !tag
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err("版本标签只能用英文、数字和 . _ -（例如 v1.0.0）。".into());
    }
    Ok(tag.to_string())
}

#[derive(Clone, Debug)]
pub struct LatestReleaseSummary {
    pub tag_name: String,
    pub title: String,
}

/// 读取仓库最近一次正式 Release 的版本标签和发布标题
pub fn latest_release_summary(
    token: &str,
    repo_full_name: &str,
) -> Result<Option<LatestReleaseSummary>, String> {
    let url = format!("{}/repos/{}/releases/latest", api_base(), repo_full_name);
    let res = api_request("GET", &url, Some(token), None)?;
    match res.status {
        200 => {
            let Some(tag_name) = top_level_json_string(&res.body, "tag_name") else {
                return Ok(None);
            };
            let tag_name = tag_name.trim().to_string();
            if tag_name.is_empty() {
                return Ok(None);
            }
            let title = top_level_json_string(&res.body, "name")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| tag_name.clone());
            Ok(Some(LatestReleaseSummary { tag_name, title }))
        }
        404 => Ok(None),
        _ => Err(api_fail(res.status, &res.body, "读取最新 Release")),
    }
}

// ---------------------------------------------------------------------------
// 软件自身的版本更新：读取 Allezs/RepoPilot 的 Releases，并下载最新安装包
// ---------------------------------------------------------------------------

/// 软件自己的 GitHub 仓库。发布新版本时把 RepoPilot.exe 作为 Release 附件上传到这里，
/// 旧版本启动时就会检测到新版本并提示更新。
pub const APP_UPDATE_REPO: &str = "Allezs/RepoPilot";

#[derive(Clone, Debug)]
pub struct AppUpdateAsset {
    pub name: String,
    pub size: u64,
    pub download_url: String,
    pub digest: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AppUpdateInfo {
    pub tag_name: String,
    /// 去掉开头的 v 之后的版本号，例如 0.30.0
    pub new_version: String,
    pub current_version: String,
    pub title: String,
    pub notes: String,
    pub html_url: String,
    pub published_at: String,
    /// Release 里的 Windows 安装包（优先 RepoPilot.exe）
    pub asset: Option<AppUpdateAsset>,
}

#[derive(Clone, Debug)]
struct AppRelease {
    tag_name: String,
    title: String,
    notes: String,
    html_url: String,
    published_at: String,
    assets: Vec<AppUpdateAsset>,
}

/// 去掉版本标签开头的 v / V
pub fn normalize_version_label(raw: &str) -> String {
    raw.trim()
        .trim_start_matches(|c| c == 'v' || c == 'V')
        .trim()
        .to_string()
}

fn version_parts(raw: &str) -> Vec<u64> {
    let normalized = normalize_version_label(raw);
    let core = normalized
        .split(|c| c == '-' || c == '+')
        .next()
        .unwrap_or(normalized.as_str());
    let mut parts = Vec::new();
    for seg in core.split('.') {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        parts.push(digits.parse::<u64>().unwrap_or(0));
    }
    if parts.is_empty() {
        parts.push(0);
    }
    parts
}

/// candidate 是否比 current 新（按点分隔的数字逐段比较，v0.30.0 和 0.30.0 等价）
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    let a = version_parts(candidate);
    let b = version_parts(current);
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn pick_windows_asset(assets: &[AppUpdateAsset]) -> Option<AppUpdateAsset> {
    if let Some(exact) = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("RepoPilot.exe"))
    {
        return Some(exact.clone());
    }
    if let Some(preferred) = assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.contains("repopilot") && lower.ends_with(".exe")
    }) {
        return Some(preferred.clone());
    }
    assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
        .cloned()
}

fn skip_json_value_bytes(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len {
        return i;
    }
    match bytes[i] {
        b'"' => {
            i += 1;
            let mut escaped = false;
            while i < len {
                let b = bytes[i];
                i += 1;
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    break;
                }
            }
            i
        }
        b'{' | b'[' => {
            let open = bytes[i];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0i32;
            let mut in_str = false;
            let mut escaped = false;
            while i < len {
                let b = bytes[i];
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if b == open {
                    depth += 1;
                } else if b == close {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            i
        }
        _ => {
            while i < len && bytes[i] != b',' && bytes[i] != b'}' && !bytes[i].is_ascii_whitespace()
            {
                i += 1;
            }
            i
        }
    }
}

/// 只读取 JSON 根对象里的第一层字段（跳过数组 / 嵌套对象里的同名 "name" 等字段）
fn top_level_json_field<'a>(text: &'a str, wanted: &str) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len && bytes[i] != b'{' {
        i += 1;
    }
    if i >= len {
        return None;
    }
    i += 1;
    loop {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= len || bytes[i] == b'}' {
            break;
        }
        if bytes[i] != b'"' {
            break;
        }
        let key_quote_start = i;
        i += 1;
        let mut escaped = false;
        while i < len {
            let b = bytes[i];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                break;
            }
            i += 1;
        }
        if i >= len {
            break;
        }
        let key_raw = &text[key_quote_start..=i];
        let key = parse_json_string(key_raw);
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b':' {
            break;
        }
        i += 1;
        let mut vs = i;
        while vs < len && bytes[vs].is_ascii_whitespace() {
            vs += 1;
        }
        let value_end = skip_json_value_bytes(bytes, vs);
        if let Some(k) = key {
            if k == wanted {
                return Some(&text[vs..value_end.min(len)]);
            }
        }
        i = value_end;
    }
    None
}

fn top_level_json_string(text: &str, key: &str) -> Option<String> {
    let raw = top_level_json_field(text, key)?.trim_start();
    if !raw.starts_with('"') {
        return None;
    }
    parse_json_string(raw)
}

fn parse_app_release(body: &str) -> Option<AppRelease> {
    let tag_name = top_level_json_string(body, "tag_name")?.trim().to_string();
    if tag_name.is_empty() {
        return None;
    }
    let title = top_level_json_string(body, "name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| tag_name.clone());
    let notes = top_level_json_string(body, "body").unwrap_or_default();
    let html_url = top_level_json_string(body, "html_url").unwrap_or_default();
    let published_at = top_level_json_string(body, "published_at").unwrap_or_default();
    let mut assets = Vec::new();
    if let Some(raw_assets) = top_level_json_field(body, "assets") {
        let raw_assets = raw_assets.trim();
        if let Some(inner) = raw_assets
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            for a in top_level_json_objects(inner) {
                let Some(name) = json_get_string(a, "name") else {
                    continue;
                };
                let Some(download_url) = json_get_string(a, "browser_download_url") else {
                    continue;
                };
                if name.trim().is_empty() || download_url.trim().is_empty() {
                    continue;
                }
                assets.push(AppUpdateAsset {
                    name: name.trim().to_string(),
                    size: json_get_u64(a, "size").unwrap_or(0),
                    download_url: download_url.trim().to_string(),
                    digest: json_get_string(a, "digest").filter(|d| !d.trim().is_empty()),
                });
            }
        }
    }
    Some(AppRelease {
        tag_name,
        title,
        notes,
        html_url,
        published_at,
        assets,
    })
}

/// 校验更新包的发布来源：Release 页面和安装包下载地址必须来自
/// RepoPilot 的官方 GitHub 仓库（Allezs/RepoPilot），避免被替换成别的下载地址。
pub fn validate_update_source(info: &AppUpdateInfo) -> Result<(), String> {
    let expected_repo = APP_UPDATE_REPO;
    let html = info.html_url.trim();
    let html_prefix = format!("https://github.com/{}/releases/", expected_repo);
    if !html.starts_with(&html_prefix) {
        return Err(format!(
            "更新来源校验失败：Release 页面地址不是官方仓库 {}（{}），已取消更新。",
            expected_repo, html
        ));
    }
    let Some(asset) = info.asset.as_ref() else {
        return Err("这个 Release 没有可下载的 Windows 安装包。".into());
    };
    let download = asset.download_url.trim();
    let download_prefix = format!("https://github.com/{}/releases/download/", expected_repo);
    if !download.starts_with(&download_prefix) {
        return Err(format!(
            "更新来源校验失败：安装包下载地址不是官方仓库 {} 的 Release 附件（{}），已取消更新。",
            expected_repo, download
        ));
    }
    Ok(())
}

/// 检查软件自己的公开仓库最新 Release 是否比当前版本新。
/// 不需要登录（公开仓库匿名可读）；没有新版本或还没发布过 Release 时返回 None。
pub fn check_app_update() -> Result<Option<AppUpdateInfo>, String> {
    let url = format!("{}/repos/{}/releases/latest", api_base(), APP_UPDATE_REPO);
    let res = api_request("GET", &url, None, None)?;
    if res.status == 404 {
        return Ok(None);
    }
    if res.status != 200 {
        return Err(api_fail(res.status, &res.body, "检查软件更新"));
    }
    let rel = parse_app_release(&res.body)
        .ok_or_else(|| "GitHub 返回的新版本信息看不懂。".to_string())?;
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    if !is_newer_version(&rel.tag_name, &current_version) {
        return Ok(None);
    }
    let asset = pick_windows_asset(&rel.assets);
    Ok(Some(AppUpdateInfo {
        new_version: normalize_version_label(&rel.tag_name),
        tag_name: rel.tag_name,
        current_version,
        title: rel.title,
        notes: rel.notes,
        html_url: rel.html_url,
        published_at: rel.published_at,
        asset,
    }))
}

/// 下载软件自己的更新安装包。`progress` 会按已下载字节数被反复调用，
/// `cancel` 置为 true 时中止下载并返回 `CANCELLED_ERROR`。
/// 下载完成后会校验大小、SHA-256（如果 GitHub 提供了摘要）和 exe 文件头。
pub fn download_app_update<F>(
    url: &str,
    dest: &std::path::Path,
    expected_size: u64,
    expected_digest: Option<&str>,
    mut progress: F,
    cancel: std::sync::Arc<AtomicBool>,
) -> Result<(), String>
where
    F: FnMut(u64),
{
    use std::io::Read;
    use std::process::Stdio;

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建更新文件夹：{}", e))?;
    }
    let _ = fs::remove_file(dest);

    diag::log("更新", &format!("开始下载更新安装包：{} 字节，目标 {}", expected_size, dest.display()));
    let mut cmd = hidden_command("curl.exe");
    apply_curl_network(&mut cmd, Some(1800));
    cmd.arg("-sS")
        .arg("-L")
        .arg("--max-redirs")
        .arg("5")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--fail")
        .arg("--retry")
        .arg("2")
        .arg("--retry-delay")
        .arg("1")
        .arg("-H")
        .arg("User-Agent: GitHubPublisher")
        .arg("-o")
        .arg(dest)
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "系统里找不到 curl.exe，无法下载更新。请使用 Windows 10 或 Windows 11。".to_string()
        } else {
            format!("无法开始下载更新：{}", e)
        }
    })?;

    let mut last_reported = 0u64;
    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(dest);
            return Err(CANCELLED_ERROR.to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let len = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
                if len != last_reported {
                    last_reported = len;
                    progress(len);
                }
                std::thread::sleep(std::time::Duration::from_millis(90));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(dest);
                return Err(format!("下载更新失败：{}", e));
            }
        }
    };

    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    if !status.success() {
        let _ = fs::remove_file(dest);
        let code = status.code().unwrap_or(-1);
        return Err(if code == 22 {
            "下载失败：GitHub 上的安装包可能已经被删除，或者当前无法访问。请稍后重试，或打开 Release 页面手动下载。".into()
        } else {
            curl_transport_error(code, stderr.trim(), "下载更新")
        });
    }

    let actual_size = fs::metadata(dest)
        .map_err(|e| format!("下载完成但找不到安装包：{}", e))?
        .len();
    if actual_size == 0 {
        let _ = fs::remove_file(dest);
        return Err("下载到的安装包是空的，请稍后重试。".into());
    }
    if expected_size > 0 && actual_size != expected_size {
        let _ = fs::remove_file(dest);
        let msg = format!(
            "下载的文件大小和 GitHub 上记录的不一致（应为 {}，实际 {}），已删除损坏的文件，请重试。",
            expected_size, actual_size
        );
        diag::log("更新", &msg);
        return Err(msg);
    }
    let Some(expected) = expected_digest.and_then(normalize_sha256_digest) else {
        let _ = fs::remove_file(dest);
        let msg = "GitHub 没有提供这个安装包的 SHA-256 校验值，无法确认文件完整性，已取消更新并删除下载的文件。请打开 Release 页面手动核对后下载。".to_string();
        diag::log("更新", &msg);
        return Err(msg);
    };
    let actual = sha256_file_hex(dest, "新版本安装包")?;
    if actual != expected {
        let _ = fs::remove_file(dest);
        let msg = "下载文件的 SHA-256 校验值不对，文件可能不完整或被替换，已删除损坏的文件，请重试。".to_string();
        diag::log("更新", &msg);
        return Err(msg);
    }
    diag::log("更新", "SHA-256 与 GitHub Release 摘要一致");
    let mut magic = [0u8; 2];
    let ok_magic = fs::File::open(dest)
        .ok()
        .map(|mut f| f.read_exact(&mut magic).is_ok() && &magic == b"MZ")
        .unwrap_or(false);
    if !ok_magic {
        let _ = fs::remove_file(dest);
        return Err(
            "下载到的文件不是 Windows 程序，请稍后重试，或打开 Release 页面手动下载。".into(),
        );
    }
    progress(actual_size);
    diag::log("更新", &format!("更新安装包下载并校验完成：{} 字节", actual_size));
    Ok(())
}

/// 在已有仓库里创建一个正式 Release（draft=false，别人马上能看到）。单元测试用。
#[cfg(test)]
pub fn create_release(
    token: &str,
    repo_full_name: &str,
    tag: &str,
    title: &str,
    notes: &str,
) -> Result<ReleaseInfo, String> {
    create_release_with_options(token, repo_full_name, tag, title, notes, false, false, "")
}

/// 在已有仓库里创建 Release，可选择草稿/预发布、指定目标分支（留空 = 仓库默认分支）。
/// 版本标签可以填一个新版本号，也可以填仓库里已经存在的标签。
pub fn create_release_with_options(
    token: &str,
    repo_full_name: &str,
    tag: &str,
    title: &str,
    notes: &str,
    draft: bool,
    prerelease: bool,
    target_commitish: &str,
) -> Result<ReleaseInfo, String> {
    let tag = validate_release_tag(tag)?;
    let title = title.trim();
    let title = if title.is_empty() {
        tag.as_str()
    } else {
        title
    };
    let target = target_commitish.trim();
    let target_field = if target.is_empty() {
        String::new()
    } else {
        format!(",\"target_commitish\":{}", json_str(target))
    };
    let base = api_base();
    let url = format!("{}/repos/{}/releases", base, repo_full_name);
    let body = format!(
        "{{\"tag_name\":{},\"name\":{},\"body\":{},\"draft\":{},\"prerelease\":{}{}}}",
        json_str(&tag),
        json_str(title),
        json_str(notes.trim()),
        if draft { "true" } else { "false" },
        if prerelease { "true" } else { "false" },
        target_field,
    );
    let res = api_request("POST", &url, Some(token), Some(&body))?;
    if res.status != 201 {
        let lower = res.body.to_lowercase();
        if res.status == 422
            && (lower.contains("already_exists") || lower.contains("already exists"))
        {
            return Err(format!(
                "版本标签「{}」已经发布过了，请换一个版本号再试（比如把最后一位加 1）。",
                tag
            ));
        }
        if res.status == 404 {
            return Err(format!(
                "找不到仓库「{}」（404）。请检查仓库名有没有写错；如果还没上传源码，请先回到第 4 步创建仓库并上传。",
                repo_full_name
            ));
        }
        return Err(api_fail(res.status, &res.body, "创建 Release"));
    }
    let html_url = json_get_string(&res.body, "html_url")
        .unwrap_or_else(|| format!("https://github.com/{}/releases/tag/{}", repo_full_name, tag));
    let upload_url = json_get_string(&res.body, "upload_url")
        .ok_or_else(|| "GitHub 没有返回安装包的上传地址，请稍后再试。".to_string())?;
    let id = json_get_u64(&res.body, "id").unwrap_or(0);
    Ok(ReleaseInfo {
        id,
        html_url,
        upload_url,
    })
}

/// 修改已有 Release 的标题、更新说明、草稿/预发布状态（不修改版本标签）。
pub fn update_release(
    token: &str,
    repo_full_name: &str,
    release_id: u64,
    title: &str,
    notes: &str,
    draft: bool,
    prerelease: bool,
) -> Result<(), String> {
    if release_id == 0 {
        return Err("这个 Release 缺少编号，无法修改；请刷新列表后再试。".into());
    }
    let url = format!(
        "{}/repos/{}/releases/{}",
        api_base(),
        repo_full_name,
        release_id
    );
    let body = format!(
        "{{\"name\":{},\"body\":{},\"draft\":{},\"prerelease\":{}}}",
        json_str(title.trim()),
        json_str(notes.trim()),
        if draft { "true" } else { "false" },
        if prerelease { "true" } else { "false" }
    );
    let res = api_request("PATCH", &url, Some(token), Some(&body))?;
    if res.status != 200 {
        if res.status == 404 {
            return Err("找不到这个 Release，可能已经在 GitHub 网页上被删掉了；请刷新列表。"
                .to_string());
        }
        return Err(api_fail(res.status, &res.body, "修改 Release"));
    }
    Ok(())
}

/// 删除已有 Release；`delete_tag` 为 true 时同时删除对应的 Git 标签。
pub fn delete_release(
    token: &str,
    repo_full_name: &str,
    release_id: u64,
    tag_name: &str,
    delete_tag: bool,
) -> Result<(), String> {
    if release_id == 0 {
        return Err("这个 Release 缺少编号，无法删除；请刷新列表后再试。".into());
    }
    let url = format!(
        "{}/repos/{}/releases/{}",
        api_base(),
        repo_full_name,
        release_id
    );
    let res = api_request("DELETE", &url, Some(token), None)?;
    if res.status != 204 {
        if res.status == 404 {
            return Err("找不到这个 Release，可能已经在 GitHub 网页上被删掉了；请刷新列表。"
                .to_string());
        }
        return Err(api_fail(res.status, &res.body, "删除 Release"));
    }
    if delete_tag && !tag_name.trim().is_empty() {
        let tag_url = format!(
            "{}/repos/{}/git/refs/tags/{}",
            api_base(),
            repo_full_name,
            url_encode_component(tag_name.trim())
        );
        let tag_res = api_request("DELETE", &tag_url, Some(token), None)?;
        // 404 / 422 表示标签本来就不存在，可以忽略；其他错误要告诉用户 Release 已删除但标签没删掉
        if tag_res.status != 204 && tag_res.status != 404 && tag_res.status != 422 {
            return Err(format!(
                "Release 已经删除了，但对应的 Git 标签「{}」没能删除：{}",
                tag_name.trim(),
                api_fail(tag_res.status, &tag_res.body, "删除 Git 标签")
            ));
        }
    }
    Ok(())
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// 把一段文件名内容清理成 GitHub Release 不会改写的 ASCII 片段。
fn sanitize_release_name_part(s: &str) -> String {
    let mut out = String::new();
    let mut pending_sep = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            if pending_sep && !out.is_empty() && !out.ends_with(['-', '.']) {
                out.push('-');
            }
            pending_sep = false;
            out.push(c);
        } else {
            pending_sep = true;
        }
    }
    out.trim_matches(|c| c == '-' || c == '.').to_string()
}

/// GitHub 会剥掉 Release 附件原始文件名里的中文等非 ASCII 字符，甚至改成 default/空白。
/// 这里主动生成安全的 ASCII 上传文件名 `name`，同时返回原文件名作为 Release 页面的显示标签 `label`，
/// 这样 Release 页面仍然显示中文名，下载地址也稳定可用。
pub fn release_asset_upload_name(file_name: &str) -> (String, Option<String>) {
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e))
            if !s.is_empty()
                && !e.is_empty()
                && e.chars().all(|c| c.is_ascii_alphanumeric()) =>
        {
            (s, Some(e))
        }
        _ => (file_name, None),
    };
    let mut clean_stem = sanitize_release_name_part(stem);
    if clean_stem.is_empty() {
        // 文件名主体全是中文时用一个稳定短哈希避免同扩展名的不同附件撞名
        let mut h: u32 = 2166136261;
        for b in file_name.as_bytes() {
            h ^= *b as u32;
            h = h.wrapping_mul(16777619);
        }
        clean_stem = format!("asset-{:08x}", h);
    }
    let clean_name = match ext {
        Some(e) => format!("{}.{}", clean_stem, e),
        None => clean_stem,
    };
    if clean_name == file_name {
        (clean_name, None)
    } else {
        (clean_name, Some(file_name.to_string()))
    }
}

/// 把安装包作为 Release 附件上传（走 GitHub 的 uploads 地址，支持二进制文件）。
/// `progress` 会按已读入并交给 curl 的字节数被反复调用；`cancel` 置为 true 时中途取消并返回 `CANCELLED_ERROR`。
pub fn upload_release_asset<F>(
    token: &str,
    upload_url: &str,
    file_path: &std::path::Path,
    file_name: &str,
    mut progress: F,
    cancel: Option<std::sync::Arc<AtomicBool>>,
) -> Result<String, String>
where
    F: FnMut(u64) + Send + 'static,
{
    use std::process::Stdio;

    let meta =
        fs::metadata(file_path).map_err(|e| format!("读不到安装包「{}」：{}", file_name, e))?;
    if !meta.is_file() {
        return Err(format!("「{}」不是文件，不能作为附件上传。", file_name));
    }
    if meta.len() > 2 * 1024 * 1024 * 1024 {
        return Err(format!(
            "安装包「{}」超过 2GB，GitHub Release 不支持这么大的单个附件。",
            file_name
        ));
    }

    let base_url = upload_url.split('{').next().unwrap_or(upload_url).trim();
    let sep = if base_url.contains('?') { '&' } else { '?' };
    // GitHub 会剥掉非 ASCII 原始文件名：上传时用 ASCII 安全名，并用 label 保留中文显示名
    let (upload_name, display_label) = release_asset_upload_name(file_name);
    let mut url = format!(
        "{}{}name={}",
        base_url,
        sep,
        url_encode_component(&upload_name)
    );
    if let Some(label) = &display_label {
        url.push_str("&label=");
        url.push_str(&url_encode_component(label));
    }

    let cfg_path = temp_path("hdr");
    let cfg = format!(
        "header = \"Authorization: Bearer {}\"\n",
        token.trim().replace('"', "\\\"")
    );
    fs::write(&cfg_path, cfg).map_err(|e| format!("无法准备安装包上传：{}", e))?;
    let hdr_path = temp_path("resphead");

    let mut cmd = hidden_command("curl.exe");
    apply_curl_network(&mut cmd, Some(1800));
    cmd.arg("-sS")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg("Accept: application/vnd.github+json")
        .arg("-H")
        .arg("User-Agent: GitHubPublisher")
        .arg("-H")
        .arg("X-GitHub-Api-Version: 2022-11-28")
        .arg("-H")
        .arg("Content-Type: application/octet-stream")
        .arg("-H")
        .arg(format!("Content-Length: {}", meta.len()))
        .arg("-H")
        .arg("Expect:")
        .arg("-K")
        .arg(&cfg_path)
        .arg("--data-binary")
        .arg("@-")
        .arg("-D")
        .arg(&hdr_path)
        .arg("-w")
        .arg("\n__GHPUB_STATUS__%{http_code}")
        .arg(&url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let cleanup = || {
        let _ = fs::remove_file(&cfg_path);
        let _ = fs::remove_file(&hdr_path);
    };

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            cleanup();
            if e.kind() == std::io::ErrorKind::NotFound {
                return Err(
                    "系统里找不到 curl.exe，无法上传安装包。请使用 Windows 10 或 Windows 11。"
                        .into(),
                );
            }
            return Err(format!("无法启动安装包上传：{}", e));
        }
    };

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            cleanup();
            return Err("无法准备安装包上传。".into());
        }
    };
    let path_owned = file_path.to_path_buf();
    let fname_for_feed = file_name.to_string();
    let total_size = meta.len();
    let feeder = std::thread::spawn(move || -> Result<(), String> {
        use std::io::{Read, Write};
        let mut f = fs::File::open(&path_owned)
            .map_err(|e| format!("读不到安装包「{}」：{}", fname_for_feed, e))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut sent: u64 = 0;
        loop {
            if cancel
                .as_ref()
                .map(|c| c.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                return Err(CANCELLED_ERROR.to_string());
            }
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("读取安装包「{}」失败：{}", fname_for_feed, e))?;
            if n == 0 {
                break;
            }
            if let Err(e) = stdin.write_all(&buf[..n]) {
                // curl 提前退出（网络失败等）时写管道会失败；只有取消标记已置位才当作取消
                if cancel
                    .as_ref()
                    .map(|c| c.load(Ordering::Relaxed))
                    .unwrap_or(false)
                {
                    return Err(CANCELLED_ERROR.to_string());
                }
                return Err(format!("上传安装包「{}」时写入失败：{}", fname_for_feed, e));
            }
            sent += n as u64;
            progress(sent.min(total_size));
        }
        let _ = stdin.flush();
        Ok(())
    });

    let output = child.wait_with_output();
    let feed_res = feeder
        .join()
        .unwrap_or_else(|_| Err("上传安装包时出现内部错误。".to_string()));

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            cleanup();
            return Err(format!("无法上传安装包：{}", e));
        }
    };
    if let Err(e) = feed_res {
        cleanup();
        return Err(e);
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        cleanup();
        let code = output.status.code().unwrap_or(-1);
        return Err(curl_transport_error(
            code,
            &stderr,
            &format!("上传安装包「{}」", file_name),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let (body_part, status_str) = stdout
        .rsplit_once("__GHPUB_STATUS__")
        .ok_or_else(|| "GitHub 返回的内容看不懂（缺少状态码）。".to_string())?;
    let status: u16 = status_str.trim().parse().unwrap_or(0);
    let body = body_part.trim_end_matches(['\r', '\n']).to_string();
    cleanup();

    if status != 201 {
        let lower = body.to_lowercase();
        if status == 413 {
            return Err(format!(
                "安装包「{}」太大了，GitHub 拒绝上传（413）。",
                file_name
            ));
        }
        if status == 422 && (lower.contains("already_exists") || lower.contains("already exists")) {
            return Err(format!(
                "这个 Release 里已经有叫「{}」的附件了，请换一个版本号或删除旧附件后重试。",
                file_name
            ));
        }
        if status == 404 {
            return Err("Release 已经不存在了，请重新发布一次。".into());
        }
        return Err(api_fail(
            status,
            &body,
            &format!("上传安装包 {}", file_name),
        ));
    }
    Ok(json_get_string(&body, "browser_download_url").unwrap_or_default())
}

// ---------------------------------------------------------------------------
// 第 5 步：检测要上传的附件和往期 Release 里已上传的附件是否内容相同
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseDuplicateKind {
    /// 同名，且内容完全相同（通过 GitHub 返回的 sha256 判断）
    SameFile,
    /// 文件名不同，但内容完全相同（通过 GitHub 返回的 sha256 判断）
    SameContent,
}

#[derive(Clone, Debug)]
pub struct ReleaseDuplicateMatch {
    /// 本地选中的附件显示名（扫描出来的相对路径，或手动文件的名字）
    pub local_label: String,
    pub release_tag: String,
    pub asset_name: String,
    pub kind: ReleaseDuplicateKind,
}

#[derive(Clone, Debug, Default)]
pub struct ReleaseDuplicateReport {
    pub releases_checked: usize,
    pub matches: Vec<ReleaseDuplicateMatch>,
    /// 与「上次 Release」逐个附件对比的说明（文件名、大小、SHA-256 是否变化）
    pub latest_lines: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ReleaseAssetInfo {
    pub id: u64,
    pub name: String,
    /// GitHub 的附件显示标签（上传时传入的中文原名会保存在这里，Release 页面用它替代原始文件名显示）
    pub label: String,
    pub size: u64,
    pub digest: Option<String>,
    pub browser_download_url: String,
}

impl ReleaseAssetInfo {
    /// Release 页面实际显示的名字：有 label 用 label，否则用原始文件名
    pub fn display_name(&self) -> &str {
        let label = self.label.trim();
        if label.is_empty() {
            &self.name
        } else {
            label
        }
    }

    /// 本地文件名是否对应这个 Release 附件（兼容按原始安全名、中文 label 和清理后的 ASCII 名匹配）
    pub fn matches_local_name(&self, local_name: &str) -> bool {
        if self.name.eq_ignore_ascii_case(local_name)
            || self.display_name().eq_ignore_ascii_case(local_name)
        {
            return true;
        }
        let (ascii_name, _) = release_asset_upload_name(local_name);
        self.name.eq_ignore_ascii_case(&ascii_name)
    }
}

#[derive(Clone, Debug)]
pub struct ReleaseRecord {
    pub id: u64,
    pub tag_name: String,
    pub title: String,
    pub body: String,
    pub html_url: String,
    /// 上传附件的地址模板（GitHub 返回的 upload_url）
    pub upload_url: String,
    pub draft: bool,
    pub prerelease: bool,
    pub created_at: String,
    pub assets: Vec<ReleaseAssetInfo>,
}

fn parse_release_assets(arr: &str) -> Vec<ReleaseAssetInfo> {
    let mut assets = Vec::new();
    for a in top_level_json_objects(arr) {
        let Some(name) = json_get_string(a, "name") else {
            continue;
        };
        if name.trim().is_empty() {
            continue;
        }
        assets.push(ReleaseAssetInfo {
            id: json_get_u64(a, "id").unwrap_or(0),
            name,
            label: json_get_string(a, "label").unwrap_or_default(),
            size: json_get_u64(a, "size").unwrap_or(0),
            digest: json_get_string(a, "digest").filter(|d| !d.trim().is_empty()),
            browser_download_url: json_get_string(a, "browser_download_url").unwrap_or_default(),
        });
    }
    assets
}

/// 取出 JSON 对象里某个数组字段的内容（不包含外面的方括号），只处理一层数组边界。
fn json_array_slice_after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{}\"", key);
    let idx = text.find(&pat)?;
    let after = text[idx + pat.len()..].trim_start();
    let after = after.strip_prefix(':')?.trim_start();
    let bytes = after.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' => depth += 1,
                b']' => {
                    if depth > 0 {
                        depth -= 1;
                        if depth == 0 {
                            return Some(&after[1..i]);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn parse_release_records(body: &str) -> Vec<ReleaseRecord> {
    let mut out = Vec::new();
    for obj in top_level_json_objects(body) {
        let Some(tag_name) = json_get_string(obj, "tag_name") else {
            continue;
        };
        let tag_name = tag_name.trim().to_string();
        if tag_name.is_empty() {
            continue;
        }
        let assets = json_array_slice_after_key(obj, "assets")
            .map(parse_release_assets)
            .unwrap_or_default();
        let title = json_get_string(obj, "name")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| tag_name.clone());
        let created_at = json_get_string(obj, "published_at")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| json_get_string(obj, "created_at"))
            .unwrap_or_default();
        out.push(ReleaseRecord {
            id: json_get_u64(obj, "id").unwrap_or(0),
            tag_name,
            title,
            body: json_get_string(obj, "body").unwrap_or_default(),
            html_url: json_get_string(obj, "html_url").unwrap_or_default(),
            upload_url: json_get_string(obj, "upload_url").unwrap_or_default(),
            draft: json_get_bool(obj, "draft").unwrap_or(false),
            prerelease: json_get_bool(obj, "prerelease").unwrap_or(false),
            created_at,
            assets,
        });
    }
    out
}

/// 读取仓库里已有的 Release 列表（最新发布的在最前面，每个最多带附件信息）。
pub fn list_releases(
    token: &str,
    repo_full_name: &str,
) -> Result<Vec<ReleaseRecord>, String> {
    list_release_records(token, repo_full_name)
}

/// 读取某个 Release 当前的全部附件（用于上传完成后的附件校验）。
pub fn list_release_assets(
    token: &str,
    repo_full_name: &str,
    release_id: u64,
) -> Result<Vec<ReleaseAssetInfo>, String> {
    if release_id == 0 {
        return Err("这个 Release 缺少编号，无法校验附件；请刷新列表后再试。".into());
    }
    let url = format!(
        "{}/repos/{}/releases/{}/assets?per_page=100",
        api_base(),
        repo_full_name,
        release_id
    );
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 404 {
        return Err("找不到这个 Release，可能已经被删除了。".into());
    }
    if res.status != 200 {
        return Err(api_fail_result(&res, "读取 Release 附件"));
    }
    Ok(parse_release_assets(&res.body))
}

/// 删除 Release 里的某个附件（编辑已有 Release 时删除旧附件或替换同名附件用）。
pub fn delete_release_asset(
    token: &str,
    repo_full_name: &str,
    asset_id: u64,
) -> Result<(), String> {
    if asset_id == 0 {
        return Err("这个附件缺少编号，无法删除；请刷新 Release 列表后再试。".into());
    }
    let url = format!(
        "{}/repos/{}/releases/assets/{}",
        api_base(),
        repo_full_name,
        asset_id
    );
    let res = api_request("DELETE", &url, Some(token), None)?;
    if res.status != 204 {
        if res.status == 404 {
            return Err("找不到这个附件，可能已经被删除了；请刷新 Release 列表后再试。".into());
        }
        return Err(api_fail_result(&res, "删除 Release 附件"));
    }
    Ok(())
}

/// 读取仓库的分支列表（用于发布 Release 时选择目标分支）。
pub fn list_repo_branches(token: &str, repo_full_name: &str) -> Result<Vec<String>, String> {
    let url = format!(
        "{}/repos/{}/branches?per_page=100",
        api_base(),
        repo_full_name
    );
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 404 {
        return Err("找不到这个仓库，请检查仓库名有没有写错。".into());
    }
    if res.status != 200 {
        return Err(api_fail_result(&res, "读取分支列表"));
    }
    let mut out = Vec::new();
    for obj in top_level_json_objects(&res.body) {
        if let Some(name) = json_get_string(obj, "name") {
            let name = name.trim().to_string();
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    Ok(out)
}

/// 读取仓库的标签列表（用于发布 Release 时选择已有标签）。
pub fn list_repo_tags(token: &str, repo_full_name: &str) -> Result<Vec<String>, String> {
    let url = format!("{}/repos/{}/tags?per_page=100", api_base(), repo_full_name);
    let res = api_request("GET", &url, Some(token), None)?;
    if res.status == 404 {
        return Err("找不到这个仓库，请检查仓库名有没有写错。".into());
    }
    if res.status != 200 {
        return Err(api_fail_result(&res, "读取标签列表"));
    }
    let mut out = Vec::new();
    for obj in top_level_json_objects(&res.body) {
        if let Some(name) = json_get_string(obj, "name") {
            let name = name.trim().to_string();
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    Ok(out)
}

/// 读取仓库里已有的 Release 和其中的附件（最多读最近 500 个 Release，通常一页就够）。
fn list_release_records(token: &str, repo_full_name: &str) -> Result<Vec<ReleaseRecord>, String> {
    let mut all = Vec::new();
    for page in 1..=5usize {
        let url = format!(
            "{}/repos/{}/releases?per_page=100&page={}",
            api_base(),
            repo_full_name,
            page
        );
        let res = api_request("GET", &url, Some(token), None)?;
        if res.status == 404 {
            return Err(format!(
                "找不到仓库「{}」（404）。请检查仓库名有没有写错。",
                repo_full_name
            ));
        }
        if res.status != 200 {
            return Err(api_fail(res.status, &res.body, "读取 Release 列表"));
        }
        let count = top_level_json_objects(&res.body).len();
        all.extend(parse_release_records(&res.body));
        if count < 100 {
            break;
        }
    }
    Ok(all)
}

fn normalize_sha256_digest(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let hex = lower.strip_prefix("sha256:")?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_string())
    } else {
        None
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in self.buf.iter_mut().skip(self.buf_len) {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in self
            .buf
            .iter_mut()
            .skip(self.buf_len)
            .take(56 - self.buf_len)
        {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, v) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// 计算本地文件的 SHA-256 十六进制摘要（供界面在发布后核对附件用）。
pub fn release_local_file_sha256(path: &std::path::Path, display: &str) -> Result<String, String> {
    sha256_file_hex(path, display)
}

fn sha256_file_hex(path: &std::path::Path, display: &str) -> Result<String, String> {
    use std::io::Read;
    let mut f = fs::File::open(path).map_err(|e| format!("读不到附件「{}」：{}", display, e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("读取附件「{}」失败：{}", display, e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    Ok(s)
}

/// 检测选中的本地附件是否和仓库里已有 Release 的附件相同：
/// - 优先用 GitHub 返回的 sha256 摘要判断内容是否完全相同；
/// - 老接口没有摘要时，用「同名 + 同大小」判断；
/// - 同名但内容不同也会提示，因为同一个 Release 不允许重复上传同名附件。
fn format_asset_size(n: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if n >= GB {
        format!("{:.2} GB", n as f64 / GB as f64)
    } else if n >= MB {
        format!("{:.2} MB", n as f64 / MB as f64)
    } else if n >= KB {
        format!("{:.1} KB", n as f64 / KB as f64)
    } else {
        format!("{} 字节", n)
    }
}

pub fn check_release_duplicates(
    token: &str,
    repo_full_name: &str,
    files: &[(String, PathBuf)],
) -> Result<ReleaseDuplicateReport, String> {
    let releases = list_release_records(token, repo_full_name)?;
    let releases_checked = releases.len();
    let any_digest = releases.iter().any(|r| {
        r.assets.iter().any(|a| {
            a.digest
                .as_deref()
                .and_then(normalize_sha256_digest)
                .is_some()
        })
    });

    struct LocalAsset {
        label: String,
        name: String,
        size: u64,
        sha256: Option<String>,
    }
    let mut locals = Vec::new();
    for (label, path) in files {
        let meta = fs::metadata(path).map_err(|e| format!("读不到附件「{}」：{}", label, e))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| label.clone());
        let sha256 = if any_digest {
            Some(sha256_file_hex(path, label)?)
        } else {
            None
        };
        locals.push(LocalAsset {
            label: label.clone(),
            name,
            size: meta.len(),
            sha256,
        });
    }

    let mut matches = Vec::new();
    for local in &locals {
        for rel in &releases {
            for asset in &rel.assets {
                let same_name = asset.matches_local_name(&local.name);
                let asset_digest = asset.digest.as_deref().and_then(normalize_sha256_digest);
                // 只比较内容是否相同（SHA-256），不再因为和往期附件同名就提示；
                // 不同 Release 之间同名附件是允许的。
                let kind = match (asset_digest.as_deref(), local.sha256.as_deref()) {
                    (Some(ad), Some(ld)) if ad.eq_ignore_ascii_case(ld) => {
                        if same_name {
                            Some(ReleaseDuplicateKind::SameFile)
                        } else {
                            Some(ReleaseDuplicateKind::SameContent)
                        }
                    }
                    _ => None,
                };
                if let Some(kind) = kind {
                    matches.push(ReleaseDuplicateMatch {
                        local_label: local.label.clone(),
                        release_tag: rel.tag_name.clone(),
                        asset_name: asset.display_name().to_string(),
                        kind,
                    });
                }
            }
        }
    }

    // 和「上次 Release」（最新发布的那个）逐个附件对比文件名、大小、SHA-256
    let mut latest_lines = Vec::new();
    if let Some(latest) = releases.first() {
        latest_lines.push(format!(
            "上次 Release：{}（{}）",
            latest.tag_name, latest.title
        ));
        if latest.assets.is_empty() {
            latest_lines.push("上次 Release 没有上传附件，本次勾选的都是新增附件。".to_string());
        }
        for local in &locals {
            let local_sha = local.sha256.as_deref();
            let same_name = latest
                .assets
                .iter()
                .find(|a| a.matches_local_name(&local.name));
            if let Some(asset) = same_name {
                let size_note = if asset.size == local.size {
                    format!("大小相同（{}）", format_asset_size(local.size))
                } else {
                    format!(
                        "大小不同（上次 {} → 本次 {}）",
                        format_asset_size(asset.size),
                        format_asset_size(local.size)
                    )
                };
                let sha_note = match (
                    asset.digest.as_deref().and_then(normalize_sha256_digest),
                    local_sha,
                ) {
                    (Some(ad), Some(ld)) => {
                        if ad.eq_ignore_ascii_case(ld) {
                            "SHA-256 相同".to_string()
                        } else {
                            "SHA-256 不同".to_string()
                        }
                    }
                    _ => "GitHub 没有返回旧附件的 SHA-256，无法比较哈希".to_string(),
                };
                latest_lines.push(format!(
                    "• {}：和上次同名附件「{}」相比，{}，{}",
                    local.label,
                    asset.display_name(),
                    size_note,
                    sha_note
                ));
            } else if let Some(asset) = local_sha.and_then(|ld| {
                latest.assets.iter().find(|a| {
                    a.digest
                        .as_deref()
                        .and_then(normalize_sha256_digest)
                        .map(|ad| ad.eq_ignore_ascii_case(ld))
                        .unwrap_or(false)
                })
            }) {
                latest_lines.push(format!(
                    "• {}：本次是新增附件（{}），和上次的「{}」内容完全相同（SHA-256 相同），只是文件名不同",
                    local.label,
                    format_asset_size(local.size),
                    asset.display_name()
                ));
            } else {
                latest_lines.push(format!(
                    "• {}：本次是新增附件（{}，{}）",
                    local.label,
                    format_asset_size(local.size),
                    local_sha
                        .map(|s| format!("SHA-256 {}", &s[..s.len().min(12)]))
                        .unwrap_or_else(|| "未计算 SHA-256".to_string())
                ));
            }
        }
    } else {
        latest_lines.push("上次 Release：这个仓库还没有发布过 Release，这是第一次发布。".into());
    }

    Ok(ReleaseDuplicateReport {
        releases_checked,
        matches,
        latest_lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试里会临时改动 GHPUB_GITHUB_API，串行执行避免多个测试互相抢环境变量
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn release_asset_names_keep_chinese_label() {
        let (name, label) = release_asset_upload_name("掌控-v1.31.22.apk");
        assert_eq!(name, "v1.31.22.apk");
        assert_eq!(label.as_deref(), Some("掌控-v1.31.22.apk"));

        let (name, label) = release_asset_upload_name("RepoPilot.exe");
        assert_eq!(name, "RepoPilot.exe");
        assert!(label.is_none());

        let (name, label) = release_asset_upload_name("掌控.apk");
        assert!(name.starts_with("asset-") && name.ends_with(".apk"), "{}", name);
        assert_eq!(label.as_deref(), Some("掌控.apk"));

        let (name2, _) = release_asset_upload_name("更新日志.txt");
        let (name3, _) = release_asset_upload_name("使用说明.txt");
        assert!(name2.ends_with(".txt") && name3.ends_with(".txt"));
        assert_ne!(name2, name3);

        let asset = ReleaseAssetInfo {
            id: 1,
            name: "v1.31.22.apk".to_string(),
            label: "掌控-v1.31.22.apk".to_string(),
            size: 100,
            digest: None,
            browser_download_url: String::new(),
        };
        assert_eq!(asset.display_name(), "掌控-v1.31.22.apk");
        assert!(asset.matches_local_name("掌控-v1.31.22.apk"));
        assert!(asset.matches_local_name("v1.31.22.apk"));
        assert!(!asset.matches_local_name("other.apk"));
    }

    #[test]
    fn json_and_scope_parsing() {
        let body = r#"{"login":"octo-cat","id":1,"name":"Octo \"Cat\"","html_url":"https://github.com/octo-cat"}"#;
        assert_eq!(json_get_string(body, "login").as_deref(), Some("octo-cat"));
        assert_eq!(
            json_get_string(body, "name").as_deref(),
            Some("Octo \"Cat\"")
        );
        assert_eq!(json_get_string(body, "missing"), None);
        // 错误响应里没有 login，不会误当成功
        assert_eq!(
            json_get_string(r#"{"message":"Bad credentials"}"#, "login"),
            None
        );
        assert_eq!(
            json_get_string(r#"{"message":"Bad credentials"}"#, "message").as_deref(),
            Some("Bad credentials")
        );

        let headers =
            "HTTP/2 200\r\nx-oauth-scopes: repo, read:user\r\nx-ratelimit-limit: 5000\r\n";
        assert_eq!(parse_scopes(headers).as_deref(), Some("repo, read:user"));
        assert_eq!(
            parse_scopes("HTTP/2 200\r\ncontent-type: application/json\r\n"),
            None
        );
    }

    #[test]
    fn git_blob_sha_matches_git() {
        assert_eq!(
            git_blob_sha(b"hello"),
            "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"
        );
        assert_eq!(
            git_blob_sha(b"hello\n"),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        let body = r#"{"sha":"root","tree":[{"path":"src/main.rs","mode":"100644","type":"blob","sha":"aaa","size":4567},{"path":"src","mode":"040000","type":"tree","sha":"bbb"}],"truncated":false}"#;
        let files = parse_tree_files(body);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "src/main.rs");
        assert_eq!(files[0].sha, "aaa");
        assert_eq!(files[0].size, 4567);
    }

    #[test]
    fn github_time_parsing() {
        assert_eq!(parse_github_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_github_time("2000-01-01T00:00:00Z"), Some(946684800));
        assert_eq!(parse_github_time("2026-12-28T10:00:00Z"), Some(1798452000));
        assert_eq!(
            parse_github_time("2026-12-28 10:00:00 UTC"),
            Some(1798452000)
        );
        assert_eq!(parse_github_time("not a date"), None);
        let headers = "X-OAuth-Scopes: repo, user:email\r\nGitHub-Authentication-Token-Expiration: 2026-12-28 10:00:00 UTC\r\n";
        assert_eq!(
            parse_header_value(headers, "github-authentication-token-expiration"),
            Some("2026-12-28 10:00:00 UTC".to_string())
        );
        let obj = r#"{"sha":"c1","commit":{"author":{"date":"2026-12-28T10:00:00Z"},"committer":{"date":"2026-12-28T10:05:00Z"}}}"#;
        let after_commit = &obj[obj.find("\"commit\"").unwrap()..];
        let after_committer = &after_commit[after_commit.find("\"committer\"").unwrap()..];
        assert_eq!(
            parse_github_time(&json_get_string(after_committer, "date").unwrap()),
            Some(1798452300)
        );
    }

    #[test]
    fn retry_policy_and_messages() {
        let res_500 = ApiResult {
            status: 500,
            body: String::new(),
            scopes: None,
            token_expires_at: None,
            retry_after: None,
            rate_limit_remaining: None,
            rate_limit_reset: None,
            location: None,
        };
        assert_eq!(retry_wait_secs(&res_500, 0), Some(1));
        assert!(api_fail_result(&res_500, "上传文件").contains("服务器暂时出错"));

        let res_429 = ApiResult {
            status: 429,
            body: "{\"message\":\"secondary rate limit\"}".into(),
            scopes: None,
            token_expires_at: None,
            retry_after: Some(5),
            rate_limit_remaining: None,
            rate_limit_reset: None,
            location: None,
        };
        assert_eq!(retry_wait_secs(&res_429, 0), Some(5));
        assert!(api_fail_result(&res_429, "上传文件").contains("5 秒"));

        let res_primary = ApiResult {
            status: 403,
            body: "{\"message\":\"API rate limit exceeded\"}".into(),
            scopes: None,
            token_expires_at: None,
            retry_after: None,
            rate_limit_remaining: Some(0),
            rate_limit_reset: Some(now_unix_secs() + 600),
            location: None,
        };
        // 等待 Reset 太久时不在后台死等，而是返回明确提示
        assert_eq!(retry_wait_secs(&res_primary, 0), None);
        let msg = api_fail_result(&res_primary, "上传文件");
        assert!(msg.contains("5000"), "{}", msg);
        assert!(msg.contains("进度会保留"), "{}", msg);
    }

    #[test]
    fn token_format_check() {
        assert!(get_user("   ").is_err());
        let err = get_user("ghp_abc def").unwrap_err();
        assert!(err.contains("空格"), "{}", err);
    }

    #[test]
    fn repo_name_and_encoding() {
        assert_eq!(validate_repo_name(" my-app_1.0 ").unwrap(), "my-app_1.0");
        assert!(validate_repo_name("").is_err());
        assert!(validate_repo_name("中文名").is_err());
        assert!(validate_repo_name("a b").is_err());
        assert!(validate_repo_name("foo.git").is_err());

        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode("中文".as_bytes()), "5Lit5paH");

        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(json_str("使用说明.txt"), "\"使用说明.txt\"");
    }

    fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn read_http(stream: &mut std::net::TcpStream) -> (String, String) {
        use std::io::Read;
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut head_idx = None;
        let mut content_len = 0usize;
        loop {
            if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
                head_idx = Some(pos);
                let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                content_len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= pos + 4 + content_len {
                    break;
                }
            }
            let n = stream.read(&mut tmp).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let end = head_idx.unwrap_or(0);
        let head = String::from_utf8_lossy(&buf[..end]).to_string();
        let body_start = (end + 4).min(buf.len());
        let body_end = (body_start + content_len).min(buf.len());
        let body = String::from_utf8_lossy(&buf[body_start..body_end]).to_string();
        (head, body)
    }

    #[test]
    fn publish_flow_against_mock_api() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // 预期请求：检查仓库(GET)、创建仓库(POST)、3 个 blob（2 个文件 + .gitignore）、tree、commit、ref、
        // 创建 Release、上传 Release 附件、读取账号仓库列表、读取最新 Release、
        // 读取目录、读取文件、检查文件 sha、保存文件、删除文件、读取文件最后提交时间 = 18 次
        let server = std::thread::spawn(move || {
            let mut reqs: Vec<(String, String)> = Vec::new();
            let mut blob_seq = 0;
            for _ in 0..18 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("").to_string();
                let (status, reason, resp_body) = if first.starts_with("GET /repos/me/demo ") {
                    (404, "Not Found", r#"{"message":"Not Found"}"#.to_string())
                } else if first.starts_with("POST /user/repos ") {
                    (
                        201,
                        "Created",
                        r#"{"full_name":"me/demo","html_url":"https://github.com/me/demo","default_branch":"main"}"#
                            .to_string(),
                    )
                } else if first.contains("/git/blobs ") {
                    blob_seq += 1;
                    (201, "Created", format!("{{\"sha\":\"blob{}\"}}", blob_seq))
                } else if first.contains("/git/trees ") {
                    (201, "Created", r#"{"sha":"tree1"}"#.to_string())
                } else if first.contains("/git/commits ") {
                    (201, "Created", r#"{"sha":"commit1"}"#.to_string())
                } else if first.starts_with("PATCH /repos/me/demo/git/refs/heads/main ") {
                    (
                        200,
                        "OK",
                        r#"{"ref":"refs/heads/main","object":{"sha":"commit1"}}"#.to_string(),
                    )
                } else if first.starts_with("POST /repos/me/demo/releases ") {
                    (
                        201,
                        "Created",
                        format!(
                            "{{\"id\":9,\"html_url\":\"https://github.com/me/demo/releases/tag/v1.0.0\",\"upload_url\":\"http://127.0.0.1:{}/upload/releases/9/assets{{?name,label}}\"}}",
                            port
                        ),
                    )
                } else if first.starts_with("POST /upload/releases/9/assets?name=demo.exe ") {
                    (
                        201,
                        "Created",
                        r#"{"browser_download_url":"https://github.com/me/demo/releases/download/v1.0.0/demo.exe"}"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /user/repos?") {
                    (
                        200,
                        "OK",
                        r#"[{"full_name":"me/demo","private":false,"description":"我的软件","updated_at":"2026-12-28T10:00:00Z"},{"full_name":"me/secret-app","private":true,"description":null,"updated_at":"2026-12-27T10:00:00Z"}]"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /repos/me/demo/releases/latest ") {
                    (
                        200,
                        "OK",
                        r#"{"tag_name":"v1.0.0","name":"我的软件 v1.0.0","html_url":"https://github.com/me/demo/releases/tag/v1.0.0"}"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /repos/me/demo/contents?ref=main ") {
                    (
                        200,
                        "OK",
                        r#"[{"name":"src","path":"src","type":"dir","sha":"dir1"},{"name":"README.md","path":"README.md","type":"file","size":5,"sha":"f1"}]"#
                            .to_string(),
                    )
                } else if first
                    .starts_with("GET /repos/me/demo/commits?path=README.md&per_page=1&sha=main ")
                {
                    (
                        200,
                        "OK",
                        r#"[{"sha":"c9","commit":{"author":{"date":"2026-12-28T10:00:00Z"},"committer":{"date":"2026-12-28T10:05:00Z"}}}]"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /repos/me/demo/contents/README.md?ref=main ") {
                    (
                        200,
                        "OK",
                        r#"{"type":"file","sha":"f1","size":5,"encoding":"base64","content":"aGVsbG8="}"#
                            .to_string(),
                    )
                } else if first.starts_with("PUT /repos/me/demo/contents/README.md ") {
                    (200, "OK", r#"{"content":{"sha":"f2"}}"#.to_string())
                } else if first.starts_with("DELETE /repos/me/demo/contents/src/old.txt ") {
                    (200, "OK", r#"{"commit":{"sha":"c2"}}"#.to_string())
                } else {
                    (
                        500,
                        "Internal Server Error",
                        r#"{"message":"unexpected"}"#.to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    reason,
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                reqs.push((first, body));
            }
            reqs
        });

        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));

        let root = std::env::temp_dir().join(format!("ghpub_mock_upload_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("使用说明.txt"), b"hello").unwrap();
        fs::write(root.join("sub/中文 文件.txt"), "中文".as_bytes()).unwrap();

        let repo = create_repo("ghp_test", "me", "demo", false, "我的软件").unwrap();
        assert_eq!(repo.full_name, "me/demo");
        assert_eq!(repo.default_branch, "main");

        let rels = vec!["使用说明.txt".to_string(), "sub/中文 文件.txt".to_string()];
        let mut progress = Vec::new();
        upload_project_files(
            "ghp_test",
            "me/demo",
            "main",
            &root,
            &rels,
            Some("# ignore\n"),
            None,
            6,
            |m| progress.push(m),
        )
        .unwrap();

        let rel = create_release(
            "ghp_test",
            "me/demo",
            "v1.0.0",
            "我的软件 v1.0.0",
            "## 更新内容\n\n- 第一版",
        )
        .unwrap();
        assert!(rel.html_url.contains("/releases/tag/v1.0.0"));
        let exe = root.join("demo.exe");
        fs::write(&exe, b"MZfake-exe").unwrap();
        let download =
            upload_release_asset("ghp_test", &rel.upload_url, &exe, "demo.exe", |_| {}, None)
                .unwrap();
        assert!(download.contains("demo.exe"));
        let repos = list_user_repos("ghp_test").unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0].full_name, "me/demo");
        assert!(!repos[0].private);
        assert_eq!(repos[0].description, "我的软件");
        assert_eq!(repos[1].full_name, "me/secret-app");
        assert!(repos[1].private);
        let latest = latest_release_summary("ghp_test", "me/demo").unwrap();
        assert_eq!(latest.as_ref().map(|r| r.tag_name.as_str()), Some("v1.0.0"));
        assert_eq!(
            latest.as_ref().map(|r| r.title.as_str()),
            Some("我的软件 v1.0.0")
        );
        let dir = get_repo_dir("ghp_test", "me/demo", "", "main").unwrap();
        assert_eq!(dir.len(), 2);
        assert!(dir[0].is_dir);
        assert_eq!(dir[0].path, "src");
        assert_eq!(dir[1].name, "README.md");
        assert_eq!(dir[1].sha, "f1");
        let file = get_repo_file("ghp_test", "me/demo", "README.md", "main").unwrap();
        assert_eq!(file.content, "hello");
        assert_eq!(file.sha, "f1");
        assert_eq!(
            get_file_sha("ghp_test", "me/demo", "README.md", "main").unwrap(),
            Some("f1".to_string())
        );
        put_repo_file(
            "ghp_test",
            "me/demo",
            "README.md",
            "main",
            b"hello2",
            Some("f1"),
            "编辑 README",
        )
        .unwrap();
        delete_repo_file(
            "ghp_test",
            "me/demo",
            "src/old.txt",
            "main",
            "d2",
            "删除旧文件",
        )
        .unwrap();
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        let committed_at =
            get_path_last_commit_time("ghp_test", "me/demo", "README.md", "main").unwrap();
        assert_eq!(committed_at, Some(1798452300));

        let reqs = server.join().unwrap();
        std::env::remove_var("GHPUB_GITHUB_API");
        let _ = fs::remove_dir_all(&root);

        assert!(progress.iter().any(|m| m.contains("使用说明.txt")));
        assert!(reqs[0].0.starts_with("GET /repos/me/demo "));
        assert!(reqs[1].0.starts_with("POST /user/repos "));
        assert!(reqs[1].1.contains("\"name\":\"demo\""));
        assert!(reqs[1].1.contains("\"private\":false"));
        assert!(reqs[1].1.contains("\"description\":\"我的软件\""));
        // 必须带初始提交，否则空仓库上创建 blob 会得到 409 Git Repository is empty
        assert!(reqs[1].1.contains("\"auto_init\":true"));
        // blob：a.txt 内容 hello → aGVsbG8=；中文 → 5Lit5paH；.gitignore 也会上传
        assert!(reqs[2].1.contains("aGVsbG8="));
        assert!(reqs[3].1.contains("5Lit5paH"));
        assert!(reqs[4].1.contains("encoding\":\"base64"));
        // tree 里有三个文件（含中文和空格路径）
        let tree = &reqs[5].1;
        assert!(tree.contains("\"path\":\"使用说明.txt\""));
        assert!(tree.contains("\"path\":\"sub/中文 文件.txt\""));
        assert!(tree.contains("\"path\":\".gitignore\""));
        assert!(tree.contains("\"sha\":\"blob1\""));
        assert!(reqs[6].1.contains("\"tree\":\"tree1\""));
        assert!(reqs[7]
            .0
            .starts_with("PATCH /repos/me/demo/git/refs/heads/main "));
        assert!(reqs[7].1.contains("\"sha\":\"commit1\""));
        assert!(reqs[7].1.contains("\"force\":true"));
        // 第 5 步：创建 Release + 上传安装包附件
        assert!(reqs[8].0.starts_with("POST /repos/me/demo/releases "));
        assert!(reqs[8].1.contains("\"tag_name\":\"v1.0.0\""));
        assert!(reqs[8].1.contains("\"name\":\"我的软件 v1.0.0\""));
        assert!(reqs[8].1.contains("\"draft\":false"));
        assert!(reqs[9]
            .0
            .starts_with("POST /upload/releases/9/assets?name=demo.exe "));
        assert!(reqs[9].1.contains("MZfake-exe"));
        assert!(reqs[10].0.starts_with("GET /user/repos?"));
        assert!(reqs[10].0.contains("affiliation=owner"));
        assert!(reqs[11]
            .0
            .starts_with("GET /repos/me/demo/releases/latest "));
        assert!(reqs[12]
            .0
            .starts_with("GET /repos/me/demo/contents?ref=main "));
        assert!(reqs[13]
            .0
            .starts_with("GET /repos/me/demo/contents/README.md?ref=main "));
        assert!(reqs[14]
            .0
            .starts_with("GET /repos/me/demo/contents/README.md?ref=main "));
        assert!(reqs[15]
            .0
            .starts_with("PUT /repos/me/demo/contents/README.md "));
        assert!(reqs[15].1.contains("\"sha\":\"f1\""));
        assert!(reqs[15].1.contains("\"message\":\"编辑 README\""));
        assert!(reqs[16]
            .0
            .starts_with("DELETE /repos/me/demo/contents/src/old.txt "));
        assert!(reqs[16].1.contains("\"sha\":\"d2\""));
    }

    #[test]
    fn parallel_upload_keeps_all_files_and_tree_order() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let file_count = 10usize;
        let server = std::thread::spawn(move || {
            let mut blob_bodies: Vec<String> = Vec::new();
            let mut tree_body = String::new();
            let mut commit_body = String::new();
            let mut ref_body = String::new();
            let mut blob_seq = 0usize;
            for _ in 0..(file_count + 3) {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("").to_string();
                let (status, reason, resp_body) = if first.contains("/git/blobs ") {
                    blob_seq += 1;
                    blob_bodies.push(body.clone());
                    (201, "Created", format!("{{\"sha\":\"blob{}\"}}", blob_seq))
                } else if first.contains("/git/trees ") {
                    tree_body = body.clone();
                    (201, "Created", r#"{"sha":"tree1"}"#.to_string())
                } else if first.contains("/git/commits ") {
                    commit_body = body.clone();
                    (201, "Created", r#"{"sha":"commit1"}"#.to_string())
                } else if first.starts_with("PATCH /repos/me/demo/git/refs/heads/main ") {
                    ref_body = body.clone();
                    (200, "OK", r#"{"ref":"refs/heads/main"}"#.to_string())
                } else {
                    (
                        500,
                        "Internal Server Error",
                        r#"{"message":"unexpected"}"#.to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    reason,
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            (blob_bodies, tree_body, commit_body, ref_body)
        });

        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));
        let root =
            std::env::temp_dir().join(format!("ghpub_parallel_upload_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        let mut rels: Vec<String> = Vec::new();
        for i in 0..file_count {
            let rel = if i % 2 == 0 {
                format!("file{}.txt", i)
            } else {
                format!("sub/中文文件{}.txt", i)
            };
            fs::write(root.join(&rel), format!("content-{}", i)).unwrap();
            rels.push(rel);
        }
        let mut progress = Vec::new();
        upload_project_files(
            "ghp_test",
            "me/demo",
            "main",
            &root,
            &rels,
            None,
            None,
            6,
            |m| progress.push(m),
        )
        .unwrap();
        let (blob_bodies, tree_body, commit_body, ref_body) = server.join().unwrap();
        std::env::remove_var("GHPUB_GITHUB_API");
        let _ = fs::remove_dir_all(&root);

        assert_eq!(blob_bodies.len(), file_count);
        // 并发上传完成顺序可能不同，但每个文件都必须有对应 blob，且文件树路径顺序保持和 rels 一致
        for i in 0..file_count {
            let needle = format!("\"path\":\"{}\"", rels[i].replace('\\', "\\\\"));
            assert!(
                tree_body.contains(&needle),
                "missing tree path: {}",
                rels[i]
            );
        }
        let positions: Vec<usize> = rels
            .iter()
            .map(|rel| tree_body.find(&format!("\"path\":\"{}\"", rel)).unwrap())
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]));
        for i in 0..file_count {
            assert!(tree_body.contains(&format!("\"sha\":\"blob{}\"", i + 1)));
        }
        assert!(commit_body.contains("\"tree\":\"tree1\""));
        assert!(ref_body.contains("\"sha\":\"commit1\""));
        assert!(progress.iter().any(|m| m.contains("已完成 10/10")));
    }

    #[test]
    fn auth_blob_encrypted_and_roundtrip() {
        let blob = encode_auth_blob("ghp_secret_token_123456", "tester").unwrap();
        assert!(blob.starts_with(AUTH_MAGIC));
        // 密文里不能直接搜到明文令牌或用户名
        let raw = &blob[AUTH_MAGIC.len()..];
        assert!(!blob
            .windows(b"ghp_secret_token".len())
            .any(|w| w == b"ghp_secret_token"));
        // Windows DPAPI 加密后的内容不是简单 base64/明文
        assert!(!raw.starts_with(b"ghp_"));
        let (token, login) = decode_auth_blob(&blob).expect("DPAPI 应能解密");
        assert_eq!(token, "ghp_secret_token_123456");
        assert_eq!(login, "tester");
        // 篡改一个字节后无法解密
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(decode_auth_blob(&bad).is_none());
    }

    #[test]
    fn tree_paths_parsing() {
        let body = r#"{"sha":"root","truncated":false,"tree":[{"path":"src","mode":"040000","type":"tree","sha":"t0"},{"path":"src/中文 文件.rs","mode":"100644","type":"blob","sha":"b1"},{"path":"README.md","mode":"100644","type":"blob","sha":"b2"}]}"#;
        let paths = parse_tree_paths(body);
        assert_eq!(
            paths,
            vec!["src/中文 文件.rs".to_string(), "README.md".to_string()]
        );
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let long = vec![b'a'; 1000];
        assert_eq!(
            sha256_bytes_hex(&long),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn release_records_are_parsed_with_assets() {
        let body = r#" [
          {"id":1,"tag_name":"v1.0.0","name":"App v1.0.0","draft":false,
           "assets":[
             {"id":10,"name":"app.exe","size":123,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uploader":{"login":"Allezs","id":1}},
             {"id":11,"name":"readme.zip","size":456,"digest":null}
           ]},
          {"id":2,"tag_name":"v0.9.0","assets":[]}
        ] "#;
        let records = parse_release_records(body);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].id, 1);
        assert_eq!(records[0].tag_name, "v1.0.0");
        assert_eq!(records[0].title, "App v1.0.0");
        assert!(!records[0].draft);
        assert!(!records[0].prerelease);
        assert_eq!(records[0].assets.len(), 2);
        assert_eq!(records[0].assets[0].name, "app.exe");
        assert_eq!(records[0].assets[0].size, 123);
        assert_eq!(
            normalize_sha256_digest(records[0].assets[0].digest.as_deref().unwrap()).as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(records[0].assets[1].digest.is_none());
        assert!(records[1].assets.is_empty());
    }

    #[test]
    fn update_version_compare_and_release_parse() {
        assert!(is_newer_version("v0.30.0", "0.29.5"));
        assert!(is_newer_version("1.0.0", "0.30.9"));
        assert!(!is_newer_version("v0.30.0", "0.30.0"));
        assert!(!is_newer_version("0.29.9", "0.30.0"));
        assert!(is_newer_version("0.30.0-beta.1", "0.29.5"));
        assert_eq!(normalize_version_label(" v0.30.0 "), "0.30.0");
        let body = r#"{
          "tag_name":"v9.9.9",
          "name":"GitHub一键发布 v9.9.9",
          "body":"[9.9.9]\n修复了一些问题",
          "html_url":"https://github.com/Allezs/RepoPilot/releases/tag/v9.9.9",
          "published_at":"2026-12-29T02:17:07Z",
          "assets":[
            {"name":"notes.txt","size":12,"browser_download_url":"https://example.com/notes.txt","digest":null},
            {"name":"RepoPilot.exe","size":12345,"browser_download_url":"https://example.com/RepoPilot.exe","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
          ]
        }"#;
        let rel = parse_app_release(body).unwrap();
        assert_eq!(rel.tag_name, "v9.9.9");
        assert_eq!(rel.title, "GitHub一键发布 v9.9.9");
        assert!(rel.notes.contains("修复了一些问题"));
        let asset = pick_windows_asset(&rel.assets).unwrap();
        assert_eq!(asset.name, "RepoPilot.exe");
        assert_eq!(asset.size, 12345);
        assert_eq!(asset.download_url, "https://example.com/RepoPilot.exe");
        assert!(asset.digest.is_some());

        // 即使 assets 排在 name 前面，也要取顶层 Release 标题而不是附件文件名
        let reordered = r#"{
          "assets":[{"name":"RepoPilot.exe","size":10,"browser_download_url":"https://example.com/RepoPilot.exe"}],
          "name":"正确的发布标题",
          "tag_name":"v9.9.9",
          "body":"说明",
          "html_url":"https://example.com/release"
        }"#;
        let rel2 = parse_app_release(reordered).unwrap();
        assert_eq!(rel2.title, "正确的发布标题");
        assert_eq!(rel2.assets.len(), 1);
        assert_eq!(rel2.assets[0].name, "RepoPilot.exe");
    }

    #[test]
    fn update_source_validation_rejects_untrusted_urls() {
        let good = AppUpdateInfo {
            tag_name: "v9.9.9".into(),
            new_version: "9.9.9".into(),
            current_version: "0.0.1".into(),
            title: "t".into(),
            notes: String::new(),
            html_url: "https://github.com/Allezs/RepoPilot/releases/tag/v9.9.9".into(),
            published_at: String::new(),
            asset: Some(AppUpdateAsset {
                name: "RepoPilot.exe".into(),
                size: 10,
                download_url: "https://github.com/Allezs/RepoPilot/releases/download/v9.9.9/RepoPilot.exe".into(),
                digest: Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            }),
        };
        assert!(validate_update_source(&good).is_ok());
        let mut bad_html = good.clone();
        bad_html.html_url = "https://evil.example/Allezs/RepoPilot/releases/tag/v9.9.9".into();
        assert!(validate_update_source(&bad_html).is_err());
        let mut bad_dl = good.clone();
        bad_dl.asset.as_mut().unwrap().download_url = "https://evil.example/RepoPilot.exe".into();
        assert!(validate_update_source(&bad_dl).is_err());
        let mut other_repo = good.clone();
        other_repo.asset.as_mut().unwrap().download_url =
            "https://github.com/other/RepoPilot/releases/download/v9.9.9/RepoPilot.exe".into();
        assert!(validate_update_source(&other_repo).is_err());
    }

    #[test]
    fn repo_name_check_treats_renamed_redirect_as_not_exists() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for i in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, _body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("");
                if i == 0 && first.starts_with("GET /repos/Allezs/PalmDeck ") {
                    let body = format!(
                        "{{\"message\":\"Moved Permanently\",\"url\":\"http://127.0.0.1:{}/repositories/1521112088\"}}",
                        port
                    );
                    let resp = format!(
                        "HTTP/1.1 301 Moved Permanently\r\nContent-Type: application/json\r\nLocation: http://127.0.0.1:{}/repositories/1521112088\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        port,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if i == 1 && first.starts_with("GET /repositories/1521112088 ") {
                    let body = r#"{"name":"PalmDeck-Windows","full_name":"Allezs/PalmDeck-Windows"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));
        let exists = repo_name_exists("ghp_test_token", "Allezs", "PalmDeck").unwrap();
        assert!(!exists, "旧名字重定向到改名后的仓库时不应判定为同名仓库已存在");
        std::env::remove_var("GHPUB_GITHUB_API");
        server.join().unwrap();
    }

    #[test]
    fn app_update_check_and_download_against_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let exe_data = b"MZ-fake-new-version-payload-0123456789".to_vec();
        let digest = format!("sha256:{}", sha256_bytes_hex(&exe_data));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload = exe_data.clone();
        let release_json = format!(
            r#"{{"tag_name":"v9.9.9","name":"GitHub一键发布 v9.9.9","body":"更新说明","html_url":"https://github.com/Allezs/RepoPilot/releases/tag/v9.9.9","published_at":"2026-12-29T02:17:07Z","assets":[{{"name":"RepoPilot.exe","size":{},"browser_download_url":"http://127.0.0.1:{}/RepoPilot.exe","digest":"{}"}}]}}"#,
            exe_data.len(),
            port,
            digest
        );
        let server = std::thread::spawn(move || {
            for i in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, _body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("");
                let _ = i;
                if first.starts_with("GET /repos/Allezs/RepoPilot/releases/latest ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        release_json.len(),
                        release_json
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first.starts_with("GET /RepoPilot.exe ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&payload);
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));
        let info = check_app_update().unwrap().expect("应该检测到新版本");
        assert_eq!(info.new_version, "9.9.9");
        assert_eq!(info.current_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.title, "GitHub一键发布 v9.9.9");
        assert_eq!(info.notes, "更新说明");
        let asset = info.asset.unwrap();
        assert_eq!(asset.name, "RepoPilot.exe");

        let root = std::env::temp_dir().join(format!("ghpub_update_dl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dest = root.join("RepoPilot_v9.9.9.exe");
        let mut last_bytes = 0u64;
        download_app_update(
            &asset.download_url,
            &dest,
            asset.size,
            asset.digest.as_deref(),
            |b| last_bytes = b,
            std::sync::Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), exe_data);
        assert_eq!(last_bytes, exe_data.len() as u64);
        let _ = fs::remove_dir_all(&root);
        std::env::remove_var("GHPUB_GITHUB_API");
        server.join().unwrap();
    }

    #[test]
    fn device_flow_against_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for i in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, _body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("");
                let body = if i == 0 && first.contains("/login/device/code") {
                    r#"{"device_code":"dev123","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}"#
                } else if i == 1 && first.contains("/login/oauth/access_token") {
                    r#"{"error":"authorization_pending","error_description":"waiting"}"#
                } else if i == 2 && first.contains("/login/oauth/access_token") {
                    r#"{"access_token":"gho_test_token","token_type":"bearer","scope":"repo"}"#
                } else {
                    r#"{"error":"unexpected"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        std::env::set_var("GHPUB_GITHUB_WEB", format!("http://127.0.0.1:{}", port));
        let start = start_device_flow("Ov23liTest").unwrap();
        assert_eq!(start.user_code, "ABCD-1234");
        assert_eq!(start.device_code, "dev123");
        assert!(matches!(
            poll_device_flow("Ov23liTest", &start.device_code).unwrap(),
            DeviceFlowPoll::Pending
        ));
        match poll_device_flow("Ov23liTest", &start.device_code).unwrap() {
            DeviceFlowPoll::Authorized(t) => assert_eq!(t, "gho_test_token"),
            other => panic!("应授权成功，实际 {:?}", other),
        }
        std::env::remove_var("GHPUB_GITHUB_WEB");
        server.join().unwrap();
    }

    #[test]
    fn release_manage_create_update_delete_against_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            let mut lines = Vec::new();
            for i in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("").to_string();
                lines.push(first.clone());
                bodies.push(body);
                let resp = match i {
                    0 => format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        r#"{"id":5,"html_url":"https://github.com/me/demo/releases/tag/v1.0.0","upload_url":"http://127.0.0.1/upload{?name,label}"}"#.len(),
                        r#"{"id":5,"html_url":"https://github.com/me/demo/releases/tag/v1.0.0","upload_url":"http://127.0.0.1/upload{?name,label}"}"#
                    ),
                    1 => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
                    2 => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    _ => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            (lines, bodies)
        });

        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));
        let info = create_release_with_options(
            "ghp_test",
            "me/demo",
            "v1.0.0",
            "Demo v1.0.0",
            "更新说明",
            true,
            true,
            "dev",
        )
        .unwrap();
        assert_eq!(info.id, 5);
        assert!(info.html_url.contains("v1.0.0"));
        update_release("ghp_test", "me/demo", 5, "新标题", "新说明", false, true).unwrap();
        delete_release("ghp_test", "me/demo", 5, "v1.0.0", true).unwrap();
        std::env::remove_var("GHPUB_GITHUB_API");
        let (lines, bodies) = server.join().unwrap();
        assert!(lines[0].starts_with("POST /repos/me/demo/releases "));
        assert!(bodies[0].contains("\"draft\":true"));
        assert!(bodies[0].contains("\"prerelease\":true"));
        assert!(bodies[0].contains("\"target_commitish\":\"dev\""));
        assert!(lines[1].starts_with("PATCH /repos/me/demo/releases/5 "));
        assert!(bodies[1].contains("\"draft\":false"));
        assert!(lines[2].starts_with("DELETE /repos/me/demo/releases/5 "));
        assert!(lines[3].starts_with("DELETE /repos/me/demo/git/refs/tags/v1.0.0 "));
    }

    #[test]
    fn repo_settings_update_and_delete_against_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            let mut lines = Vec::new();
            for i in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, body) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("").to_string();
                lines.push(first.clone());
                bodies.push(body);
                let resp = if i == 0 {
                    let json = r#"{"full_name":"me/new-name","html_url":"https://github.com/me/new-name","description":"新的简介","private":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json.len(),
                        json
                    )
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            (lines, bodies)
        });

        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));
        let res = update_repo_settings("ghp_test", "me/old-name", "new-name", "新的简介", true)
            .unwrap();
        assert_eq!(res.full_name, "me/new-name");
        assert_eq!(res.description, "新的简介");
        assert!(res.private);
        delete_repo("ghp_test", "me/new-name").unwrap();
        std::env::remove_var("GHPUB_GITHUB_API");
        let (lines, bodies) = server.join().unwrap();
        assert!(lines[0].starts_with("PATCH /repos/me/old-name "));
        assert!(bodies[0].contains("\"name\":\"new-name\""));
        assert!(bodies[0].contains("\"description\":\"新的简介\""));
        assert!(bodies[0].contains("\"private\":true"));
        assert!(lines[1].starts_with("DELETE /repos/me/new-name "));
    }

    #[test]
    fn branch_tag_and_release_asset_apis_against_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for i in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, _) = read_http(&mut stream);
                let first = head.lines().next().unwrap_or("").to_string();
                lines.push(first.clone());
                let (status, body) = match i {
                    0 => (
                        "200 OK",
                        r#"[{"name":"main"},{"name":"dev"}]"#.to_string(),
                    ),
                    1 => (
                        "200 OK",
                        r#"[{"name":"v1.0.0"},{"name":"v1.1.0"}]"#.to_string(),
                    ),
                    2 => (
                        "200 OK",
                        r#"[{"id":77,"name":"demo.exe","size":123,"digest":"sha256:abc","browser_download_url":"https://example.com/demo.exe"}]"#.to_string(),
                    ),
                    _ => ("204 No Content", String::new()),
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            lines
        });
        std::env::set_var("GHPUB_GITHUB_API", format!("http://127.0.0.1:{}", port));
        let branches = list_repo_branches("ghp_test", "me/demo").unwrap();
        assert_eq!(branches, vec!["main".to_string(), "dev".to_string()]);
        let tags = list_repo_tags("ghp_test", "me/demo").unwrap();
        assert_eq!(tags, vec!["v1.0.0".to_string(), "v1.1.0".to_string()]);
        let assets = list_release_assets("ghp_test", "me/demo", 7).unwrap();
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].id, 77);
        assert_eq!(assets[0].name, "demo.exe");
        assert_eq!(assets[0].size, 123);
        assert_eq!(assets[0].digest.as_deref(), Some("sha256:abc"));
        assert_eq!(assets[0].browser_download_url, "https://example.com/demo.exe");
        delete_release_asset("ghp_test", "me/demo", 77).unwrap();
        std::env::remove_var("GHPUB_GITHUB_API");
        let lines = server.join().unwrap();
        assert!(lines[0].starts_with("GET /repos/me/demo/branches?per_page=100 "));
        assert!(lines[1].starts_with("GET /repos/me/demo/tags?per_page=100 "));
        assert!(lines[2].starts_with("GET /repos/me/demo/releases/7/assets?per_page=100 "));
        assert!(lines[3].starts_with("DELETE /repos/me/demo/releases/assets/77 "));
    }
}
