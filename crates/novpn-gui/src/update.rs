//! “更新”按钮：读取 GitHub 最新发布，下载、校验并替换程序文件。
//!
//! 解析与版本比较部分与平台无关，可以在任何系统上测试；网络与文件替换只在 Windows 上编译。

pub const REPO: &str = "Freecode100Year/NO_VPN";
pub const REPO_URL: &str = "https://github.com/Freecode100Year/NO_VPN";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// 一个可用的发布。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub zip_url: String,
    /// "sha256:..."，GitHub 为每个附件计算的摘要（旧发布可能没有）。
    pub digest: Option<String>,
}

impl Release {
    pub fn page(&self) -> String {
        format!("{REPO_URL}/releases/tag/{}", self.tag)
    }
}

/// "v1.2.3" / "1.2.3" → (1, 2, 3)；缺的部分按 0。
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u32>());
    let a = it.next()?.ok()?;
    let b = it.next().unwrap_or(Ok(0)).ok()?;
    let c = it.next().unwrap_or(Ok(0)).ok()?;
    Some((a, b, c))
}

/// `latest` 是否比 `current` 新。
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// 读出 JSON 字符串值（从开头引号之后开始），处理常见转义。
fn json_string(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?).unwrap_or('?'));
                }
                c => out.push(c),
            },
            c => out.push(c),
        }
    }
}

/// `"key":` 之后的字符串值（null 或其它类型返回 None）。
fn value_after(s: &str, key: &str) -> Option<(usize, String)> {
    let pat = format!("\"{key}\"");
    let i = s.find(&pat)?;
    let rest = s[i + pat.len()..].trim_start().strip_prefix(':')?.trim_start();
    let v = rest.strip_prefix('"').and_then(json_string);
    Some((i, v?))
}

/// 从 GitHub `releases/latest` 的 JSON 里取出版本号和 Windows 压缩包。
pub fn parse_release(json: &str) -> Option<Release> {
    let (_, tag) = value_after(json, "tag_name")?;
    // 每个附件对象里 digest 在 browser_download_url 之前
    let mut pos = 0;
    while let Some((i, url)) = value_after(&json[pos..], "browser_download_url") {
        let abs = pos + i;
        if url.ends_with("-windows-x64.zip") {
            let obj_start = json[..abs].rfind("\"name\"").unwrap_or(0);
            let digest = value_after(&json[obj_start..abs], "digest").map(|(_, d)| d).filter(|d| d.starts_with("sha256:"));
            return Some(Release { tag, zip_url: url, digest });
        }
        pos = abs + 1;
    }
    None
}

/// 小写十六进制。
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.3.0"), Some((0, 3, 0)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("v1.2.3-beta"), Some((1, 2, 3)));
        assert_eq!(parse_version("abc"), None);
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(is_newer("v1.0.0", "0.99.0"));
        assert!(!is_newer("v0.3.0", "0.3.0"));
        assert!(!is_newer("v0.2.9", "0.3.0"));
        assert!(!is_newer("garbage", "0.3.0"));
    }

    #[test]
    fn release_json() {
        let j = r#"{"url":"https://api.github.com/repos/x/y/releases/1","html_url":"https://github.com/x/y/releases/tag/v0.4.0",
          "tag_name":"v0.4.0","author":{"login":"a","html_url":"https://github.com/a"},
          "assets":[
            {"url":"u1","name":"source.tar.gz","digest":"sha256:aaaa","browser_download_url":"https://github.com/x/y/releases/download/v0.4.0/src.tar.gz"},
            {"url":"u2","name":"NO_VPN-0.4.0-windows-x64.zip","label":null,"uploader":{"login":"a"},"size":5,
             "digest":"sha256:86f19ddc","download_count":0,
             "browser_download_url":"https:\/\/github.com\/x\/y\/releases\/download\/v0.4.0\/NO_VPN-0.4.0-windows-x64.zip"}
          ]}"#;
        let r = parse_release(j).unwrap();
        assert_eq!(r.tag, "v0.4.0");
        assert_eq!(r.zip_url, "https://github.com/x/y/releases/download/v0.4.0/NO_VPN-0.4.0-windows-x64.zip");
        assert_eq!(r.digest.as_deref(), Some("sha256:86f19ddc"));
        assert_eq!(r.page(), format!("{REPO_URL}/releases/tag/v0.4.0"));
    }

    #[test]
    fn release_without_zip_or_digest() {
        assert_eq!(parse_release(r#"{"tag_name":"v1.0.0","assets":[]}"#), None);
        let j = r#"{"tag_name":"v1.0.0","assets":[{"name":"NO_VPN-1.0.0-windows-x64.zip","digest":null,"browser_download_url":"https://h/NO_VPN-1.0.0-windows-x64.zip"}]}"#;
        assert_eq!(parse_release(j).unwrap().digest, None);
    }
}
