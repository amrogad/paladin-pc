//! The CLI talks to the service over a local named pipe. Any signed-in user can ask; the service decides.

use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

pub const PIPE: &str = r"\\.\pipe\paladin";

/// The pipe's name; a test run can use its own with PALADIN_PIPE.
fn pipe() -> String {
    std::env::var("PALADIN_PIPE").map(|p| format!(r"\\.\pipe\{p}")).unwrap_or_else(|_| PIPE.to_string())
}
// SYSTEM and Administrators: full. Signed-in users: read and write, but not FILE_CREATE_PIPE_INSTANCE.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;AU)";

#[derive(Serialize, Deserialize)]
pub struct Ask {
    pub cmd: String,
    #[serde(default)]
    pub arg: String,
}

/// Who is asking: their account SID, and whether they asked from an elevated (administrator) window.
#[derive(Clone, Default)]
pub struct Caller {
    pub sid: Option<String>,
    pub elevated: bool,
    /// The full path of the program that asked.
    pub exe: Option<String>,
}

pub type Handler = Arc<dyn Fn(Ask, Caller) -> String + Send + Sync>;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct Security {
    attrs: SECURITY_ATTRIBUTES,
    descriptor: *mut c_void,
}

unsafe impl Send for Security {}

impl Security {
    fn new() -> Result<Security> {
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(SDDL).as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) };
        if ok == 0 {
            return Err(anyhow!("pipe security: {}", std::io::Error::last_os_error()));
        }
        let attrs = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
        Ok(Security { attrs, descriptor })
    }

    fn create(&mut self, first: bool) -> Result<NamedPipeServer> {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true);
        Ok(unsafe { opts.create_with_security_attributes_raw(pipe(), &mut self.attrs as *mut _ as *mut c_void)? })
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        unsafe { LocalFree(self.descriptor as HLOCAL) };
    }
}

fn caller(pipe: &NamedPipeServer) -> Caller {
    let (sid, elevated) = client_token(pipe).unwrap_or((None, false));
    Caller { sid, elevated, exe: client_exe(pipe) }
}

fn client_exe(pipe: &NamedPipeServer) -> Option<String> {
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    unsafe {
        let mut pid = 0u32;
        if GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) == 0 {
            return None;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(process);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// The account SID of whoever is on the other end of the pipe, and whether their token is elevated.
fn client_token(pipe: &NamedPipeServer) -> Option<(Option<String>, bool)> {
    unsafe {
        let mut pid = 0u32;
        if GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) == 0 {
            return None;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        CloseHandle(process);
        if opened == 0 {
            return None;
        }
        let mut buf = vec![0u8; 256];
        let mut len = 0u32;
        let got = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut len);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut elen = 0u32;
        let elevated = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut elen,
        ) != 0
            && elevation.TokenIsElevated != 0;
        CloseHandle(token);
        if got == 0 {
            return Some((None, elevated));
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return None;
        }
        let mut n = 0;
        while *text.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text as HLOCAL);
        Some((Some(sid), elevated))
    }
}

/// The longest request line read from a caller.
const MAX_REQUEST: u64 = 512 * 1024;

/// Callers served at once; more are turned away so idle connections can't pile up.
const MAX_CALLERS: usize = 32;
static CALLERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub async fn serve(handler: Handler) -> Result<()> {
    use std::sync::atomic::Ordering;
    let mut security = Security::new()?;
    let mut server = security.create(true).context("creating the pipe (is another Paladin running?)")?;
    loop {
        if let Err(e) = server.connect().await {
            crate::service::tick::log(&format!("pipe connect failed, trying again: {e}"));
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if let Ok(fresh) = security.create(false) {
                server = fresh;
            }
            continue;
        }
        let client = server;
        server = loop {
            match security.create(false) {
                Ok(fresh) => break fresh,
                Err(e) => {
                    crate::service::tick::log(&format!("pipe couldn't be opened again, retrying: {e:#}"));
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        };
        if CALLERS.load(Ordering::Relaxed) >= MAX_CALLERS {
            drop(client);
            continue;
        }
        CALLERS.fetch_add(1, Ordering::Relaxed);
        let handler = handler.clone();
        tokio::spawn(async move {
            serve_one(client, handler).await;
            CALLERS.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

async fn serve_one(client: NamedPipeServer, handler: Handler) {
    use tokio::io::AsyncReadExt;
    let who = caller(&client);
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    // A request is one line; the biggest is a fan configuration. An endless one must not fill memory.
    let mut limited = (&mut reader).take(MAX_REQUEST);
    let read = limited.read_line(&mut line);
    let reply = match tokio::time::timeout(std::time::Duration::from_secs(10), read).await {
        Ok(Ok(n)) if n > 0 && line.ends_with('\n') => match serde_json::from_str::<Ask>(&line) {
            Ok(ask) => tokio::task::spawn_blocking(move || handler(ask, who)).await.unwrap_or_else(|e| format!("Paladin hit an error: {e}")),
            Err(_) => "Paladin didn't understand that request.".to_string(),
        },
        _ => return,
    };
    let mut client = reader.into_inner();
    let _ = client.write_all(reply.as_bytes()).await;
    let _ = client.shutdown().await;
}

/// Sends one command to the service and returns its answer. A busy pipe is tried again for a few seconds,
/// so a busy service isn't reported as a stopped one.
pub fn ask(cmd: &str, arg: &str) -> Result<String> {
    const PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    let mut pipe = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(pipe()) {
            Ok(p) => break p,
            Err(e) if e.raw_os_error() == Some(PIPE_BUSY) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) if e.raw_os_error() == Some(PIPE_BUSY) => bail!("Paladin is busy right now. Try again in a moment."),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                bail!("Paladin's service is running but won't take commands from this account ({e}).")
            }
            Err(_) => bail!("Paladin's service isn't running. Run 'paladin setup' as administrator, or start the Paladin service."),
        }
    };
    let mut line = serde_json::to_string(&Ask { cmd: cmd.into(), arg: arg.into() })?;
    line.push('\n');
    pipe.write_all(line.as_bytes())?;
    let mut reply = String::new();
    pipe.read_to_string(&mut reply)?;
    Ok(reply)
}
