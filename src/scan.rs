use crate::{check::Rules, doc, model::*};
use std::{
    borrow::Cow,
    fs::File,
    io::Read,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
        Arc,
    },
};
pub enum Msg {
    Progress(u64, u64, String),
    Done(Box<Report>),
    Fail,
}
pub fn kind(name: &str) -> usize {
    let n = name.rsplit(['\\', '/']).next().unwrap_or("");
    let core = n
        .trim_end_matches('~')
        .trim_end_matches(".bak")
        .trim_end_matches(".old");
    if core.starts_with(".env")
        || matches!(
            core,
            ".npmrc" | ".pypirc" | ".my.cnf" | "dockerfile" | "credentials"
        )
    {
        return 2;
    }
    match core.rsplit('.').next().unwrap_or("") {
        "txt" | "csv" | "tsv" | "md" | "log" | "bak" | "old" | "text" | "rst" => 1,
        "xml" | "ini" | "config" | "cfg" | "cnf" | "conf" | "properties" | "toml" | "env"
        | "yaml" | "yml" | "json" | "jsonc" | "gradle" | "sql" | "bat" | "cmd" | "sh" | "ps1"
        | "py" | "php" | "java" | "js" | "ts" | "go" | "rs" | "cs" | "rb" | "kt" | "vue"
        | "kts" => 2,
        "xlsx" | "xlsm" | "docx" | "docm" => 3,
        "zip" => 4,
        "kdbx" => 5,
        "doc" | "xls" | "pdf" | "rar" | "7z" | "tar" | "gz" | "rtf" => 6,
        _ => 0,
    }
}
pub fn decode(b: &[u8]) -> Option<Cow<'_, str>> {
    if let Some(enc) = encoding_rs::Encoding::for_bom(b).map(|x| x.0) {
        let (t, _, bad) = enc.decode(b);
        return (!bad).then_some(t);
    }
    if b.contains(&0) {
        return None;
    }
    if let Ok(t) = std::str::from_utf8(b) {
        return Some(Cow::Borrowed(t));
    }
    let (t, _, bad) = encoding_rs::GBK.decode(b);
    (!bad).then_some(t)
}
pub fn drives() -> Vec<PathBuf> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(p: *const u16) -> u32;
    }
    (b'A'..=b'Z')
        .filter_map(|n| {
            let s = format!("{}:\\", n as char);
            let w: Vec<u16> = s.encode_utf16().chain([0]).collect();
            (unsafe { GetDriveTypeW(w.as_ptr()) } == 3).then(|| PathBuf::from(s))
        })
        .collect()
}
// Name-only hints are useful for personal notes, not generated components.
fn name_hint(path: &Path, kind: usize, rules: &Rules) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    if !rules.named(&name) {
        return false;
    }
    let ext = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "dll"
            | "exe"
            | "pdb"
            | "lib"
            | "obj"
            | "class"
            | "jar"
            | "woff"
            | "woff2"
            | "css"
            | "svg"
            | "ico"
            | "map"
            | "pyc"
            | "dylib"
            | "so"
            | "pak"
            | "mo"
            | "mui"
            | "resx"
            | "html"
            | "htm"
            | "wasm"
    ) {
        return false;
    }
    if kind == 2 {
        return false;
    }
    true
}
fn one(p: &Path, kind: usize, policy: &Policy, rules: &Rules, r: &mut Report, stop: &AtomicBool) {
    let limit = policy.max_file_mb * 1024 * 1024;
    let group = match kind {
        1 => 0,
        2 => 1,
        _ => 2,
    };
    let gap = |r: &mut Report, d: &str| r.add(group, GAP, "FILE-01", "文件未完成检查", d, Some(p));
    if kind == 6 {
        gap(r, "首版暂不解析此格式。");
        return;
    }
    let Ok(mut f) = File::open(p) else {
        gap(r, "无法读取或被占用。");
        return;
    };
    if kind == 5 {
        let mut sig = [0u8; 12];
        if f.read_exact(&mut sig).is_ok()
            && sig[..8] == [3, 217, 162, 154, 103, 251, 75, 181]
            && matches!(sig[10], 3 | 4)
        {
            r.add(
                2,
                ENC,
                "ENC-03",
                "KeePass 容器标记",
                "仅识别 KDBX 文件头，未验证主密码或内部内容。",
                Some(p),
            );
            r.checked += 1;
        } else {
            gap(r, "无法确认 KDBX 结构。")
        }
        return;
    }
    if f.metadata().map_or(true, |m| m.len() > limit) {
        gap(r, "文件超过单文件大小限制。");
        return;
    }
    let mut b = Vec::new();
    if f.take(limit + 1).read_to_end(&mut b).is_err() || b.len() as u64 > limit {
        gap(r, "内容无法完整读取。");
        return;
    }
    r.bytes += b.len() as u64;
    let before = r.items.len();
    let pass = match kind {
        3 => doc::office(&b, rules, p, r).is_ok(),
        4 => doc::archive(&b, rules, p, r, limit, stop).is_ok(),
        _ => {
            if let Some(t) = decode(&b) {
                rules.inspect(&t, group == 0, p, "文本", r);
                if p.file_name()
                    .is_some_and(|v| v.eq_ignore_ascii_case("settings-security.xml"))
                    && t.contains("<master>")
                {
                    r.add(
                        1,
                        REVIEW,
                        "DEV-03",
                        "Maven 主密码配置",
                        "核实密钥保管方式与组织要求。",
                        Some(p),
                    );
                }
                true
            } else {
                false
            }
        }
    };
    if pass {
        r.checked += 1;
    } else {
        gap(r, "解析失败、非文本、损坏或超过归档限制。")
    }
    if r.items.len() == before && name_hint(p, kind, rules) {
        r.add(
            group,
            REVIEW,
            "NAME-01",
            "文件名含台账线索",
            "仅名称匹配，需人工核实。",
            Some(p),
        );
    }
}
pub fn run(
    roots: Vec<PathBuf>,
    full: bool,
    policy: Policy,
    tx: Sender<Msg>,
    cancel: Arc<AtomicBool>,
) -> Report {
    let rules = Rules::new(&policy);
    let mut r = Report {
        start: stamp(),
        scope: hash(&format!("{full}:{roots:?}")),
        rule: policy.key(),
        full,
        ..Default::default()
    };
    let mut last = std::time::Instant::now();
    if roots.is_empty() {
        r.add(0, GAP, "FS-00", "无可用目录", "请检查磁盘和权限。", None)
    }
    if full {
        let _ = tx.send(Msg::Progress(0, 0, "核对系统策略与本机监听".into()));
        crate::system::inspect(&policy, &mut r);
    }
    for root in roots {
        let mut it = walkdir::WalkDir::new(&root)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter();
        while let Some(res) = it.next() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if last.elapsed().as_millis() > 220 {
                let _ = tx.send(Msg::Progress(
                    r.seen,
                    r.checked,
                    format!("正在检查 · {}", root.display()),
                ));
                last = std::time::Instant::now();
            }
            let e = match res {
                Ok(e) => e,
                Err(e) => {
                    r.add(
                        0,
                        GAP,
                        "FS-01",
                        "路径无法访问",
                        "目录内的文件数未知。",
                        e.path(),
                    );
                    continue;
                }
            };
            let p = e.path();
            let attr = e.metadata().map(|m| m.file_attributes()).unwrap_or(0x400);
            if attr & (0x400 | 0x1000 | 0x40000 | 0x400000) != 0 {
                if e.file_type().is_dir() {
                    it.skip_current_dir()
                }
                r.add(
                    0,
                    GAP,
                    "FS-02",
                    "跳过链接或离线路径",
                    "不跟随重解析点，不下载云端文件。",
                    Some(p),
                );
                continue;
            }
            if e.file_type().is_dir() {
                r.dirs += 1;
                continue;
            }
            if !e.file_type().is_file() {
                continue;
            }
            r.seen += 1;
            let name = e.file_name().to_string_lossy().to_lowercase();
            let k = kind(&name);
            if k == 0 {
                r.other += 1;
                if name_hint(p, k, &rules) {
                    r.add(
                        0,
                        REVIEW,
                        "NAME-01",
                        "非目标格式名称线索",
                        "仅名称匹配，未解析内容。",
                        Some(p),
                    );
                }
                continue;
            }
            one(p, k, &policy, &rules, &mut r, &cancel);
        }
        if cancel.load(Ordering::Relaxed) {
            break;
        }
    }
    r.cancel = cancel.load(Ordering::Relaxed);
    r.end = stamp();
    r.items.sort_by_key(|x| x.status);
    r
}

#[cfg(test)]
#[test]
fn name_only_noise() {
    let rules = Rules::new(&Policy::default());
    for (name, expected) in [
        ("PasswordReset.dll", false),
        ("password-validation.js", false),
        ("passwords.txt", true),
        ("密码台账.xlsx", true),
    ] {
        assert_eq!(
            name_hint(Path::new(name), kind(&name.to_lowercase()), &rules),
            expected
        );
    }
}
