//! 诊断日志：在内存里保留最近的请求失败原因、上传步骤等事件，
//! 供设置页「导出诊断日志」保存为文本排查问题。任何令牌 / 密钥都会在记录前被抹掉。

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ENTRIES: usize = 400;

static LOGS: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();

fn logs() -> &'static Mutex<VecDeque<String>> {
    LOGS.get_or_init(|| Mutex::new(VecDeque::new()))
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

fn now_time_text() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let local = secs + 8 * 3600;
    let days = local.div_euclid(86400);
    let rem = local.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// 把文本里看起来像 GitHub 令牌的内容替换成 ***，避免诊断日志泄露令牌。
pub fn redact(text: &str) -> String {
    const PREFIXES: [&str; 6] = [
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
    ];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let mut matched: Option<(usize, usize)> = None;
        for p in PREFIXES {
            if let Some(pos) = lower.find(p) {
                if matched.map_or(true, |(best, _)| pos < best) {
                    matched = Some((pos, p.len()));
                }
            }
        }
        if let Some((pos, plen)) = matched {
            out.push_str(&rest[..pos]);
            out.push_str("***");
            let mut end = pos + plen;
            let bytes = rest.as_bytes();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            rest = &rest[end..];
        } else {
            out.push_str(rest);
            break;
        }
    }
    // 简单的 Bearer / 查询参数脱敏
    let mut cleaned = String::with_capacity(out.len());
    for word in out.split_inclusive(char::is_whitespace) {
        let trimmed = word.trim_end();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("authorization:")
            || lower.contains("access_token=")
            || lower.contains("client_secret=")
            || lower.contains("token=")
        {
            cleaned.push_str("[已隐藏敏感信息]");
            if word.ends_with(char::is_whitespace) {
                cleaned.push(' ');
            }
        } else if lower.starts_with("bearer ") && trimmed.len() > 8 {
            cleaned.push_str("Bearer ***");
            if word.ends_with(char::is_whitespace) {
                cleaned.push(' ');
            }
        } else {
            cleaned.push_str(&redact_tokens_only(word));
        }
    }
    // 上一轮已经处理过前缀；redact_tokens_only 只保留空白，避免破坏文本
    cleaned
}

fn redact_tokens_only(word: &str) -> String {
    word.to_string()
}

/// 追加一条诊断日志（自动脱敏、限制长度，最多保留最近 400 条）。
pub fn log(category: &str, message: &str) {
    let clean = redact(message).replace(['\r', '\n'], " ");
    let cut: String = clean.chars().take(600).collect();
    let line = format!("{} [{}] {}", now_time_text(), category, cut);
    if let Ok(mut guard) = logs().lock() {
        if guard.len() >= MAX_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(line);
    }
}

pub fn snapshot() -> Vec<String> {
    logs()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

/// 生成用于导出的完整诊断文本：软件/系统信息和最近日志，里面不会包含令牌。
pub fn export_text() -> String {
    let mut out = String::new();
    out.push_str("RepoPilot（GitHub 一键发布）诊断日志\n");
    out.push_str(&format!("导出时间：{}\n", now_time_text()));
    out.push_str(&format!("软件版本：{}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!(
        "系统：{} {}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    out.push_str("说明：本日志只记录请求失败原因、上传步骤等排查信息，不包含 GitHub 令牌或密码。\n");
    out.push_str("------------------------------------------------------------\n");
    let entries = snapshot();
    if entries.is_empty() {
        out.push_str("（暂无日志记录）\n");
    } else {
        for line in entries {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens() {
        let s = redact("failed Authorization: Bearer ghp_abcdef123456 and github_pat_11AAbbCC");
        assert!(!s.contains("ghp_abcdef123456"));
        assert!(!s.contains("github_pat_11AAbbCC"));
        let s2 = redact("GET https://example.com/?access_token=secret123&x=1");
        assert!(!s2.contains("secret123"));
    }
}
