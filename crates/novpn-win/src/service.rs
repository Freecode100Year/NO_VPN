//! Running as a Windows service, and installing / removing the service.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::errors::WinError;
use crate::ffi::{BOOL, last_error, wide};

type SCHandle = *mut c_void;

#[repr(C)]
struct ServiceTableEntry {
    name: *mut u16,
    proc_: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[repr(C)]
struct ServiceDescription {
    description: *mut u16,
}

#[repr(C)]
struct ScAction {
    ty: u32,
    delay: u32,
}

#[repr(C)]
struct ServiceFailureActions {
    reset_period: u32,
    reboot_msg: *mut u16,
    command: *mut u16,
    actions_count: u32,
    actions: *mut ScAction,
}

type HandlerEx = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> SCHandle;
    fn CreateServiceW(
        scm: SCHandle,
        name: *const u16,
        display: *const u16,
        access: u32,
        ty: u32,
        start: u32,
        error: u32,
        path: *const u16,
        group: *const u16,
        tag: *mut u32,
        deps: *const u16,
        user: *const u16,
        password: *const u16,
    ) -> SCHandle;
    fn OpenServiceW(scm: SCHandle, name: *const u16, access: u32) -> SCHandle;
    fn StartServiceW(svc: SCHandle, argc: u32, argv: *const *const u16) -> BOOL;
    fn ControlService(svc: SCHandle, control: u32, status: *mut ServiceStatus) -> BOOL;
    fn QueryServiceStatus(svc: SCHandle, status: *mut ServiceStatus) -> BOOL;
    fn DeleteService(svc: SCHandle) -> BOOL;
    fn CloseServiceHandle(h: SCHandle) -> BOOL;
    fn ChangeServiceConfig2W(svc: SCHandle, level: u32, info: *mut c_void) -> BOOL;
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> BOOL;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: HandlerEx, ctx: *mut c_void) -> *mut c_void;
    fn SetServiceStatus(h: *mut c_void, status: *const ServiceStatus) -> BOOL;
}

const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
const SERVICE_AUTO_START: u32 = 2;
const SERVICE_ERROR_NORMAL: u32 = 1;
const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
const SC_ACTION_RESTART: u32 = 1;
const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_INTERROGATE: u32 = 4;
const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
const SERVICE_ACCEPT_STOP: u32 = 1;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 4;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;
const NO_ERROR: u32 = 0;
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

struct Sc(SCHandle);
impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn scm() -> Result<Sc, WinError> {
    let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        return Err(match last_error() {
            5 => WinError::NotAdmin,
            code => WinError::Io { what: "OpenSCManager", code },
        });
    }
    Ok(Sc(h))
}

/// Register an auto start service running `exe --service args...` and start it.
pub fn install(name: &str, exe: &std::path::Path, args: &[String]) -> Result<(), WinError> {
    let mut cmd = crate::cmdline::quote_arg(&exe.to_string_lossy());
    cmd.push_str(" --service");
    if name != "no_vpn" {
        cmd.push_str(&format!(" --service-name={}", crate::cmdline::quote_arg(name)));
    }
    for a in args {
        cmd.push(' ');
        cmd.push_str(&crate::cmdline::quote_arg(a));
    }
    let m = scm()?;
    let wname = wide(name);
    let display = wide(&format!("NO_VPN ({name})"));
    let wcmd = wide(&cmd);
    let svc = unsafe {
        CreateServiceW(m.0, wname.as_ptr(), display.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, wcmd.as_ptr(), null(), null_mut(), null(), null(), null())
    };
    if svc.is_null() {
        return Err(match last_error() {
            ERROR_SERVICE_EXISTS => WinError::Other(format!("服务 {name} 已存在。如需更新参数，请先 --uninstall-service={name}")),
            code => WinError::Io { what: "CreateService", code },
        });
    }
    let svc = Sc(svc);
    let mut desc_text = wide("NO_VPN 报文级 DPI 对抗（WinDivert）");
    let mut desc = ServiceDescription { description: desc_text.as_mut_ptr() };
    let mut actions = [ScAction { ty: SC_ACTION_RESTART, delay: 5000 }, ScAction { ty: SC_ACTION_RESTART, delay: 30000 }, ScAction { ty: 0, delay: 0 }];
    let mut fa = ServiceFailureActions { reset_period: 86400, reboot_msg: null_mut(), command: null_mut(), actions_count: actions.len() as u32, actions: actions.as_mut_ptr() };
    unsafe {
        ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, (&mut desc as *mut ServiceDescription).cast());
        ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&mut fa as *mut ServiceFailureActions).cast());
    }
    if unsafe { StartServiceW(svc.0, 0, null()) } == 0 {
        return Err(WinError::Io { what: "StartService（服务已安装但启动失败，详见 no_vpn-service.log）", code: last_error() });
    }
    Ok(())
}

/// Stop and delete the service.
pub fn uninstall(name: &str) -> Result<(), WinError> {
    let m = scm()?;
    let wname = wide(name);
    let svc = unsafe { OpenServiceW(m.0, wname.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc.is_null() {
        return Err(match last_error() {
            ERROR_SERVICE_DOES_NOT_EXIST => WinError::Other(format!("服务 {name} 不存在")),
            code => WinError::Io { what: "OpenService", code },
        });
    }
    let svc = Sc(svc);
    let mut st = ServiceStatus::default();
    if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } != 0 || last_error() != ERROR_SERVICE_NOT_ACTIVE {
        for _ in 0..100 {
            if unsafe { QueryServiceStatus(svc.0, &mut st) } == 0 || st.current_state == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    if unsafe { DeleteService(svc.0) } == 0 {
        return Err(WinError::Io { what: "DeleteService", code: last_error() });
    }
    Ok(())
}

pub type ServiceBody = Box<dyn FnOnce(&'static AtomicBool) -> Result<(), String> + Send>;

static SERVICE_QUIT: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static BODY: Mutex<Option<ServiceBody>> = Mutex::new(None);
static RESULT: Mutex<Option<Result<(), String>>> = Mutex::new(None);

fn set_status(state: u32, exit: u32, specific: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst);
    if h.is_null() {
        return;
    }
    let st = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        win32_exit_code: exit,
        service_specific_exit_code: specific,
        check_point: 0,
        wait_hint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 10000 },
    };
    unsafe { SetServiceStatus(h, &st) };
}

unsafe extern "system" fn handler(control: u32, _ty: u32, _data: *mut c_void, _ctx: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SERVICE_QUIT.store(true, Ordering::SeqCst);
            set_status(SERVICE_STOP_PENDING, NO_ERROR, 0);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

static NAME: Mutex<Vec<u16>> = Mutex::new(Vec::new());

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = NAME.lock().unwrap().clone();
    let h = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), handler, null_mut()) };
    STATUS_HANDLE.store(h, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, NO_ERROR, 0);
    let body = BODY.lock().unwrap().take();
    set_status(SERVICE_RUNNING, NO_ERROR, 0);
    let r = match body {
        Some(b) => b(&SERVICE_QUIT),
        None => Err("internal: no service body".into()),
    };
    let failed = r.is_err();
    *RESULT.lock().unwrap() = Some(r);
    if failed {
        set_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, 1);
    } else {
        set_status(SERVICE_STOPPED, NO_ERROR, 0);
    }
}

/// Hand control to the service control manager; `body` runs until the service is stopped.
pub fn run_as_service(name: &str, body: ServiceBody) -> Result<(), String> {
    *BODY.lock().unwrap() = Some(body);
    *NAME.lock().unwrap() = wide(name);
    let mut wname = wide(name);
    let table = [ServiceTableEntry { name: wname.as_mut_ptr(), proc_: Some(service_main) }, ServiceTableEntry { name: null_mut(), proc_: None }];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        let code = last_error();
        return Err(if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            "--service 只能由 Windows 服务管理器启动。请用 --install-service 安装服务".into()
        } else {
            format!("StartServiceCtrlDispatcher 失败，Win32 错误码 {code}")
        });
    }
    RESULT.lock().unwrap().take().unwrap_or(Ok(()))
}

/// State of a service as the SCM reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvcState {
    NotInstalled,
    Stopped,
    Starting,
    Stopping,
    Running,
    Other(u32),
}

/// Query a service without needing administrator rights.
pub fn query(name: &str) -> Result<SvcState, WinError> {
    const SC_MANAGER_CONNECT: u32 = 1;
    const SERVICE_QUERY_STATUS: u32 = 4;
    let m = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if m.is_null() {
        return Err(WinError::Io { what: "OpenSCManager", code: last_error() });
    }
    let m = Sc(m);
    let wname = wide(name);
    let svc = unsafe { OpenServiceW(m.0, wname.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        return match last_error() {
            ERROR_SERVICE_DOES_NOT_EXIST => Ok(SvcState::NotInstalled),
            code => Err(WinError::Io { what: "OpenService", code }),
        };
    }
    let svc = Sc(svc);
    let mut st = ServiceStatus::default();
    if unsafe { QueryServiceStatus(svc.0, &mut st) } == 0 {
        return Err(WinError::Io { what: "QueryServiceStatus", code: last_error() });
    }
    Ok(match st.current_state {
        SERVICE_STOPPED => SvcState::Stopped,
        SERVICE_START_PENDING => SvcState::Starting,
        SERVICE_STOP_PENDING => SvcState::Stopping,
        SERVICE_RUNNING => SvcState::Running,
        x => SvcState::Other(x),
    })
}

/// 重启正在运行的服务（更新程序文件后让服务加载新版本）。
pub fn restart(name: &str) -> Result<(), WinError> {
    let m = scm()?;
    let wname = wide(name);
    let svc = unsafe { OpenServiceW(m.0, wname.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc.is_null() {
        return Err(WinError::Io { what: "OpenService", code: last_error() });
    }
    let svc = Sc(svc);
    let mut st = ServiceStatus::default();
    if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } != 0 {
        for _ in 0..150 {
            if unsafe { QueryServiceStatus(svc.0, &mut st) } == 0 || st.current_state == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    if unsafe { StartServiceW(svc.0, 0, null()) } == 0 {
        return Err(WinError::Io { what: "StartService", code: last_error() });
    }
    Ok(())
}
