//! Current-user policy metadata and passive Windows network status only.
use crate::model::*;
use serde::Deserialize;
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use winreg::{enums::*, RegKey};

fn system_dir() -> PathBuf {
    let mut b = [0u16; 1024];
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    }
    let len = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), 1024) } as usize;
    if len == 0 || len >= b.len() {
        return PathBuf::new();
    }
    PathBuf::from(String::from_utf16_lossy(&b[..len]))
}
pub fn settings(i: usize) {
    let dir = system_dir();
    if !dir.is_absolute() {
        return;
    }
    let mut c = Command::new(dir.join("control.exe"));
    if i == 0 {
        c.args(["/name", "Microsoft.CredentialManager"]);
    } else {
        c.args(["/name", "Microsoft.DevicesAndPrinters"]);
    }
    let _ = c.current_dir(dir).spawn();
}
pub fn locate(p: &std::path::Path) {
    let dir = system_dir();
    if let Some(root) = dir.parent() {
        if let Some(parent) = p.parent() {
            if parent.is_dir() {
                let _ = Command::new(root.join("explorer.exe")).arg(parent).spawn();
            }
        }
    }
}
fn browser(r: &mut Report, name: &str, key: &str, folder: &str) {
    let exists = std::env::var_os("LOCALAPPDATA")
        .is_some_and(|root| PathBuf::from(root).join(folder).exists());
    let policy = |root| {
        RegKey::predef(root)
            .open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY)
            .ok()?
            .get_value::<u32, _>("PasswordManagerEnabled")
            .ok()
    };
    let machine = policy(HKEY_LOCAL_MACHINE);
    let user = policy(HKEY_CURRENT_USER);
    if !exists && machine.is_none() && user.is_none() {
        r.add(
            4,
            GAP,
            "WEB-00",
            &format!("{name} · 未发现默认配置"),
            "非标准安装、其他用户或云端状态无法确认。",
            None,
        );
        return;
    }
    let (s, d) = match (machine, user) {
        (Some(a), Some(b)) if a != b => (REVIEW, "计算机与用户策略不同，请核对实际生效策略。"),
        (Some(0), _) | (None, Some(0)) => (OK, "在本地策略中检测到禁用保存。旧记录仍需另外确认。"),
        (Some(1), _) | (None, Some(1)) => (REVIEW, "本地策略允许保存密码，核对集团要求。"),
        _ => (
            REVIEW,
            "未发现明确禁用的本地强制策略。请到浏览器检查实际设置。",
        ),
    };
    r.add(4, s, "WEB-01", &format!("{name} · 保存策略"), d, None);
    r.add(
        4,
        GAP,
        "WEB-02",
        &format!("{name} · 存量密码待人工核验"),
        "请在浏览器密码管理器逐个确认个人资料，不计入“永不保存”的例外。工具不读取登录库。",
        None,
    );
}
#[derive(Deserialize)]
struct Net {
    tcp: Option<Vec<(String, u16, u32, String)>>,
    udp: Option<Vec<(String, u16)>>,
    print: Option<u64>,
    spool: Option<bool>,
}
fn local_state() -> Option<Net> {
    let dir = system_dir();
    if !dir.is_absolute() {
        return None;
    }
    // The script has no user-supplied arguments. No remote requests or printer connections.
    let ps = r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$d=@{tcp=$null;udp=$null;print=$null;spool=$null}
try {
 $tcp=@()
 foreach($x in (Get-NetTCPConnection -State Listen)){
  $n=''; try { $n=(Get-Process -Id $x.OwningProcess).ProcessName } catch {}
  $tcp+=,@([string]$x.LocalAddress,[int]$x.LocalPort,[int]$x.OwningProcess,[string]$n)
 }
 $d.tcp=$tcp
} catch {}
try {
 $udp=@()
 foreach($x in ([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveUdpListeners())){ $udp+=,@($x.Address.ToString(),$x.Port) }
 $d.udp=$udp
} catch {}
try { $d.spool=((Get-Service Spooler).Status -eq 'Running') } catch {}
try { $d.print=@(Get-CimInstance -ClassName Win32_Printer -Filter 'Shared=True').Count } catch {}
ConvertTo-Json -InputObject $d -Compress -Depth 5
"#;
    let mut child = Command::new(dir.join("WindowsPowerShell\\v1.0\\powershell.exe"))
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps])
        .current_dir(&dir)
        .env("PSModulePath", dir.join("WindowsPowerShell\\v1.0\\Modules"))
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut pipe = child.stdout.take()?;
    let read = std::thread::spawn(move || {
        use std::io::Read;
        let mut v = vec![];
        (&mut pipe).take(2_000_000).read_to_end(&mut v).ok()?;
        Some(v)
    });
    let now = Instant::now();
    loop {
        if let Some(s) = child.try_wait().ok()? {
            if !s.success() {
                return None;
            }
            break;
        }
        if now.elapsed() > Duration::from_secs(18) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    serde_json::from_slice(&read.join().ok()??).ok()
}
fn endpoint(p: &Policy, r: &mut Report, addr: &str, port: u16, tcp: bool, extra: String) {
    let banned = if tcp {
        p.banned_tcp.contains(&port)
    } else {
        p.banned_udp.contains(&port)
    };
    if !banned && (!tcp || !p.review_tcp.contains(&port)) {
        return;
    }
    let ip = addr
        .split('%')
        .next()
        .unwrap_or("")
        .parse::<std::net::IpAddr>()
        .ok();
    let loopback = ip.is_some_and(|v| v.is_loopback());
    let scope = if loopback {
        "仅本机"
    } else if ip.is_some_and(|v| v.is_unspecified()) {
        "所有接口"
    } else {
        "指定接口"
    };
    let s = if banned && (!loopback || p.forbid_loopback) {
        BAD
    } else {
        REVIEW
    };
    let action = if tcp { "TCP 监听" } else { "UDP 绑定" };
    let title = format!("{action} · {port} · {scope}");
    r.add(
        5,
        s,
        if tcp { "NET-01" } else { "NET-02" },
        &title,
        format!("{extra}  请核实用途和防火墙策略。本机绑定不代表公网可达。"),
        None,
    )
}
fn network(p: &Policy, r: &mut Report, n: Net) {
    if let Some(v) = n.tcp {
        let before = r.items.len();
        for (addr, port, id, name) in v {
            endpoint(p, r, &addr, port, true, format!("进程 {name} · PID {id}"));
        }
        if before == r.items.len() {
            r.add(
                5,
                OK,
                "NET-01",
                "未命中指定 TCP 端口",
                "仅检查当前快照中的本地监听。",
                None,
            )
        }
    } else {
        r.add(
            5,
            GAP,
            "NET-01",
            "TCP 监听未检查",
            "系统组件不可用、受策略限制或超时。",
            None,
        )
    }
    if !p.banned_udp.is_empty() {
        if let Some(v) = n.udp {
            let old = r.items.len();
            for (addr, port) in v {
                endpoint(p, r, &addr, port, false, String::new())
            }
            if old == r.items.len() {
                r.add(
                    5,
                    OK,
                    "NET-02",
                    "未命中指定 UDP 端口",
                    "仅本机绑定状态。",
                    None,
                )
            }
        } else {
            r.add(5, GAP, "NET-02", "UDP 绑定未检查", "无法读取端点。", None)
        }
    }
    let status = match n.print {
        Some(0) => OK,
        Some(_) => REVIEW,
        None => GAP,
    };
    let title = match n.print {
        Some(v) => format!("共享打印机 · {v} 台"),
        None => "打印共享状态未知".into(),
    };
    let spool = match n.spool {
        Some(true) => "运行中",
        Some(false) => "未运行",
        None => "未知",
    };
    r.add(
        5,
        status,
        "NET-03",
        &title,
        format!("后台打印服务：{spool}。服务运行不代表开启共享，核对组织授权。"),
        None,
    )
}
pub fn inspect(p: &Policy, r: &mut Report) {
    r.add(
        3,
        GAP,
        "WIN-01",
        "Windows 凭据待人工核验",
        "请打开凭据管理器，检查 Windows 和普通凭据。不要删除来源未知的系统项。",
        None,
    );
    browser(
        r,
        "Edge",
        r"SOFTWARE\Policies\Microsoft\Edge",
        r"Microsoft\Edge\User Data",
    );
    browser(
        r,
        "Chrome",
        r"SOFTWARE\Policies\Google\Chrome",
        r"Google\Chrome\User Data",
    );
    network(
        p,
        r,
        local_state().unwrap_or(Net {
            tcp: None,
            udp: None,
            print: None,
            spool: None,
        }),
    );
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn print_and_ports() {
        let mut r = Report::default();
        let n:Net=serde_json::from_str(r#"{"tcp":[["::",9100,12,"mock"],["127.0.0.1",631,11,"mock"],["::1",4321,1,"mock"]],"udp":[],"print":0,"spool":true}"#).unwrap();
        let p = Policy {
            forbid_loopback: false,
            ..Policy::default()
        };
        network(&p, &mut r, n);
        assert_eq!(r.counts, [1, 1, 0, 0, 1]);
    }
}
