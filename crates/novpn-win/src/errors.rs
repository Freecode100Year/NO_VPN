//! Human readable (Chinese) explanations of Win32 errors seen when loading
//! and opening WinDivert.

use std::fmt;

pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_PATH_NOT_FOUND: u32 = 3;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
pub const ERROR_PROC_NOT_FOUND: u32 = 127;
pub const ERROR_BAD_EXE_FORMAT: u32 = 193;
pub const ERROR_NO_DATA: u32 = 232;
pub const ERROR_INVALID_IMAGE_HASH: u32 = 577;
pub const ERROR_DRIVER_FAILED_PRIOR_UNLOAD: u32 = 654;
pub const ERROR_IO_PENDING: u32 = 997;
pub const ERROR_SERVICE_DISABLED: u32 = 1058;
pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
pub const ERROR_HOST_UNREACHABLE: u32 = 1232;
pub const ERROR_DRIVER_BLOCKED: u32 = 1275;
pub const EPT_S_NOT_REGISTERED: u32 = 1753;

/// Explanation of an error returned by `LoadLibrary("WinDivert.dll")`.
pub fn explain_load(code: u32) -> &'static str {
    match code {
        ERROR_MOD_NOT_FOUND | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => "找不到 WinDivert.dll。请从 WinDivert 官方发布页下载 2.2.2 版（x64），把 WinDivert.dll 和 WinDivert64.sys 放到 no_vpn.exe 所在目录。",
        ERROR_BAD_EXE_FORMAT => "WinDivert.dll 位数不对：NO_VPN 是 64 位程序，需要 WinDivert 发布包 x64 目录里的 DLL。",
        ERROR_PROC_NOT_FOUND => "WinDivert.dll 版本不对，缺少需要的导出函数。请使用 WinDivert 2.2.x。",
        ERROR_INVALID_IMAGE_HASH => "WinDivert.dll 签名无效，文件可能被修改或损坏。请重新下载官方发布包。",
        _ => "无法加载 WinDivert.dll。",
    }
}

/// Explanation of an error returned by `WinDivertOpen`.
pub fn explain_open(code: u32) -> &'static str {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => "找不到驱动文件 WinDivert64.sys。它必须和 WinDivert.dll 放在同一目录。",
        ERROR_ACCESS_DENIED => "权限不足。请右键“以管理员身份运行”，或在管理员终端里启动。",
        ERROR_INVALID_PARAMETER => "WinDivert 过滤器或参数无效。可用 --wf-save=文件 导出过滤器检查。",
        ERROR_INVALID_IMAGE_HASH => "驱动签名校验失败。请安装最新的 Windows 更新；若仍失败，可能是驱动文件被替换，请重新下载 WinDivert。",
        ERROR_DRIVER_FAILED_PRIOR_UNLOAD => {
            "系统中已加载了另一个版本的 WinDivert 驱动（常见于 GoodbyeDPI、旧版 zapret 等）。请先退出这些程序，再在管理员终端执行 `sc stop windivert`，然后重试。"
        }
        ERROR_SERVICE_DOES_NOT_EXIST => "WinDivert 驱动服务不存在（使用了 NO_INSTALL 标志但驱动未安装）。",
        ERROR_SERVICE_DISABLED => "WinDivert 驱动服务被禁用。请在管理员终端执行 `sc config windivert start= demand` 后重试。",
        ERROR_DRIVER_BLOCKED => {
            "驱动被系统或安全软件阻止。可能原因：杀毒软件拦截、Windows“易受攻击的驱动程序阻止列表”、企业策略，或在不支持驱动的虚拟机/沙箱中运行。请把 WinDivert64.sys 加入杀毒软件白名单后重试。"
        }
        EPT_S_NOT_REGISTERED => "Windows 基础筛选引擎（BFE）服务没有运行。请在“服务”中启动 Base Filtering Engine，或执行 `sc start bfe`。",
        _ => "无法打开 WinDivert。",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinError {
    NotAdmin,
    Load { path: String, code: u32 },
    Open { code: u32 },
    Filter { msg: String, pos: u32 },
    Io { what: &'static str, code: u32 },
    Other(String),
}

impl fmt::Display for WinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WinError::NotAdmin => write!(f, "需要管理员权限：WinDivert 要加载内核驱动。请右键 no_vpn.exe →“以管理员身份运行”。"),
            WinError::Load { path, code } => write!(f, "{}\n（路径：{path}，Win32 错误码 {code}）", explain_load(*code)),
            WinError::Open { code } => write!(f, "{}\n（WinDivertOpen 失败，Win32 错误码 {code}）", explain_open(*code)),
            WinError::Filter { msg, pos } => write!(f, "WinDivert 过滤器语法错误：{msg}（位置 {pos}）"),
            WinError::Io { what, code } => write!(f, "{what} 失败，Win32 错误码 {code}"),
            WinError::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for WinError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        assert!(WinError::Open { code: 654 }.to_string().contains("sc stop windivert"));
        assert!(WinError::Open { code: 1753 }.to_string().contains("BFE"));
        assert!(explain_open(12345).contains("无法打开"));
        assert!(WinError::Load { path: "x".into(), code: 126 }.to_string().contains("WinDivert64.sys"));
    }
}
