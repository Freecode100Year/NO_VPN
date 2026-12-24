# 在真实 Windows 上端到端测试“自动优选”（命令行与图形界面）。需要管理员权限和网络。
# 用 fakedpi 示例模拟 DPI：丢弃单个报文里含有完整域名的 TLS 数据。
param([ValidateSet('cli', 'gui', 'all')][string]$Part = 'all', [string]$Bin = 'target\release', [string]$Out = 'e2e-out')
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$blocked = 'www.wikipedia.org'
$sites = "$blocked,example.com"
New-Item -ItemType Directory -Force $Out | Out-Null
$Bin = (Resolve-Path $Bin).Path; $Out = (Resolve-Path $Out).Path
function Check($ok, $what) { if ($ok) { Write-Host "OK   $what" } else { throw "FAIL $what" } }
function Until($sec, [scriptblock]$cond) { for ($i = 0; $i -lt $sec * 4; $i++) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 250 }; $false }
function Fetch($h) { & curl.exe -s -o NUL --max-time 8 "https://$h/"; $LASTEXITCODE -eq 0 }

if (-not (Test-Path "$Bin\WinDivert.dll")) {
    Invoke-WebRequest 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile "$Out\wd.zip"
    Expand-Archive "$Out\wd.zip" "$Out\wd" -Force
    Copy-Item "$Out\wd\WinDivert-2.2.2-A\x64\WinDivert.dll", "$Out\wd\WinDivert-2.2.2-A\x64\WinDivert64.sys" $Bin
}
Check (Fetch $blocked) "$blocked 在没有模拟 DPI 时可以打开"
if ($Part -ne 'gui') {
$r = & "$Bin\no_vpn.exe" "--auto=$sites" "--auto-out=$Out\none.conf" 2>&1 | Out-String
Write-Host $r
Check ($r -match '不需要 NO_VPN' -and -not (Test-Path "$Out\none.conf")) '没有封锁时报告不需要策略'
}

$dpi = Start-Process "$Bin\examples\fakedpi.exe" -ArgumentList "`"$Bin`"", $blocked -PassThru -NoNewWindow -RedirectStandardOutput "$Out\dpi.txt" -RedirectStandardError "$Out\dpi-err.txt"
$app = $null; $gui = $null
try {
    Check (Until 15 { (Get-Content "$Out\dpi.txt" -Raw) -match 'ready' }) '模拟 DPI 已启动'
    Check (-not (Fetch $blocked)) "模拟 DPI 封锁了 $blocked"
    Check (Fetch 'example.com') 'example.com 不受影响'
    if ($Part -ne 'gui') {
    $r = & "$Bin\no_vpn.exe" "--auto=$sites" "--auto-out=$Out\auto.conf" 2>&1 | Out-String
    Write-Host $r
    Check (Test-Path "$Out\auto.conf") '自动优选生成了配置'
    Get-Content "$Out\auto.conf" -Encoding UTF8 | Write-Host
    Check (-not (Fetch $blocked)) '优选结束后策略已停止'
    $app = Start-Process "$Bin\no_vpn.exe" -ArgumentList "`"@$Out\auto.conf`"", "`"--debug=@$Out\debug.txt`"" -PassThru -NoNewWindow
    Start-Sleep 3
    Check ((Fetch $blocked) -and (Fetch 'example.com')) '用生成的配置可以打开两个网站'
    foreach ($h in $blocked, $blocked, $blocked, 'example.com', 'example.com') { & curl.exe -s -o NUL --max-time 8 -w "$h %{remote_ip} tcp=%{time_connect} tls=%{time_appconnect} total=%{time_total}`n" "https://$h/" | Tee-Object -Append "$Out\timing.txt" }
    Stop-Process $app -Force; $app = $null
    }
    if ($Part -ne 'cli') {

    Add-Type -ReferencedAssemblies System.Drawing @'
using System; using System.Drawing; using System.Runtime.InteropServices; using System.Text;
public static class W {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string c, string t);
  [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h, int id);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, string l);
  [DllImport("user32.dll", CharSet=CharSet.Unicode, EntryPoint="SendMessageW")] static extern IntPtr GetT(IntPtr h, uint m, IntPtr w, StringBuilder l);
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out R r);
  struct R { public int l, t, r, b; }
  public static string Text(IntPtr h) { var s = new StringBuilder(200000); GetT(h, 13, (IntPtr)200000, s); return s.ToString(); }
  public static void Shot(IntPtr h, string f) { R r; GetWindowRect(h, out r); using (var b = new Bitmap(r.r - r.l, r.b - r.t)) {
    using (var g = Graphics.FromImage(b)) { var dc = g.GetHdc(); PrintWindow(h, dc, 2); g.ReleaseHdc(dc); } b.Save(f); } }
}
'@
    [void][W]::SetProcessDPIAware()
    $gui = Start-Process "$Bin\no_vpn_gui.exe" -PassThru
    # 标题不能传 $null：PowerShell 会把它变成空字符串
    Check (Until 20 { [W]::FindWindowW('NO_VPN_GUI', 'NO_VPN') -ne [IntPtr]::Zero }) '图形界面已打开'
    $w = [W]::FindWindowW('NO_VPN_GUI', 'NO_VPN')
    Start-Sleep 1
    [W]::Shot($w, "$Out\gui-start.png")
    [void][W]::SendMessageW([W]::GetDlgItem($w, 114), 12, [IntPtr]::Zero, $sites)   # WM_SETTEXT
    [void][W]::PostMessageW([W]::GetDlgItem($w, 115), 0xF5, [IntPtr]::Zero, [IntPtr]::Zero)   # BM_CLICK
    Start-Sleep 12
    [W]::Shot($w, "$Out\gui-auto.png")
    Check (Until 240 { [W]::FindWindowW('#32770', 'NO_VPN') -ne [IntPtr]::Zero }) '优选完成后弹出询问'
    $dlg = [W]::FindWindowW('#32770', 'NO_VPN')
    [W]::Shot($dlg, "$Out\gui-dialog.png")
    [void][W]::PostMessageW($dlg, 0x111, [IntPtr]6, [IntPtr]::Zero)   # WM_COMMAND IDYES
    Start-Sleep 4
    [W]::Shot($w, "$Out\gui-running.png")
    Check ([W]::Text([W]::GetDlgItem($w, 103)) -match '由“自动优选”生成') '策略已载入参数框'
    Check (Fetch $blocked) '界面启动策略后可以打开被封锁的网站'
    # 停止后再次优选并立即取消
    [void][W]::PostMessageW([W]::GetDlgItem($w, 105), 0xF5, [IntPtr]::Zero, [IntPtr]::Zero)
    Start-Sleep 3
    [void][W]::PostMessageW([W]::GetDlgItem($w, 115), 0xF5, [IntPtr]::Zero, [IntPtr]::Zero)
    Start-Sleep 2
    [void][W]::PostMessageW([W]::GetDlgItem($w, 105), 0xF5, [IntPtr]::Zero, [IntPtr]::Zero)
    Check (Until 30 { [W]::Text([W]::GetDlgItem($w, 116)) -match '已取消' }) '优选可以取消'
    Start-Sleep 1
    [W]::Shot($w, "$Out\gui-cancel.png")
    Check ([W]::FindWindowW('#32770', 'NO_VPN') -eq [IntPtr]::Zero) '取消后没有弹窗'
    [void][W]::PostMessageW($w, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
    Check ($gui.WaitForExit(15000)) '关闭窗口后进程退出'
    $gui = $null
    }
} finally {
    foreach ($p in $app, $gui, $dpi) { if ($p -and -not $p.HasExited) { Stop-Process $p -Force } }
    Write-Host '--- 模拟 DPI 日志'; Get-Content "$Out\dpi.txt", "$Out\dpi-err.txt" | Select-Object -First 15 | Write-Host
}
Write-Host '全部通过'
