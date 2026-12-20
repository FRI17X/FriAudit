#![windows_subsystem = "windows"]
mod check;
mod doc;
mod icons;
mod model;
mod scan;
mod system;
#[cfg(test)]
mod tests;
mod view;
use gpui::{prelude::*, *};
use model::*;
use rfd::FileDialog;
use scan::Msg;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{channel, Receiver},
        Arc,
    },
};

#[derive(Default)]
struct Audit {
    page: usize,
    filter: Option<usize>,
    category: Option<usize>,
    offset: usize,
    policy: Policy,
    report: Option<Box<Report>>,
    base: Option<Base>,
    status: String,
    progress: (u64, u64, String),
    rx: Option<Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    confirm: bool,
}
impl Audit {
    fn show(&mut self, p: usize) {
        self.page = p;
        self.filter = None;
        self.category = None;
        self.offset = 0;
        self.status.clear();
        self.confirm = false
    }
    fn begin(&mut self, dir: Option<PathBuf>) {
        if self.rx.is_some() {
            return;
        }
        self.show(0);
        let full = dir.is_none();
        let roots = dir.map(|p| vec![p]).unwrap_or_else(scan::drives);
        let rules = self.policy.clone();
        self.report = None;
        self.progress = (0, 0, "准备检查".into());
        let (tx, rx) = channel();
        self.rx = Some(rx);
        self.cancel = Arc::new(AtomicBool::new(false));
        let stop = self.cancel.clone();
        std::thread::spawn(move || {
            let res = std::panic::catch_unwind(|| scan::run(roots, full, rules, tx.clone(), stop));
            let _ = tx.send(match res {
                Ok(report) => Msg::Done(Box::new(report)),
                Err(_) => Msg::Fail,
            });
        });
    }
    fn poll(&mut self) {
        while let Some(m) = self.rx.as_ref().and_then(|r| r.try_recv().ok()) {
            match m {
                Msg::Progress(n, k, text) => self.progress = (n, k, text),
                Msg::Done(report) => {
                    self.rx = None;
                    self.report = Some(report);
                    self.show(0);
                }
                Msg::Fail => {
                    self.rx = None;
                    self.status = "检查未完成，请缩小检查范围后重试。".into();
                }
            }
        }
    }
    fn save(&mut self, name: &str, body: &str) {
        if let Some(p) = FileDialog::new().set_file_name(name).save_file() {
            self.status = if std::fs::write(p, body).is_ok() {
                "已保存到所选位置"
            } else {
                "保存失败，请选择可写目录"
            }
            .into();
        }
    }
    fn action(&mut self, id: &str) {
        self.status.clear();
        match id {
            "full" => self.confirm = true,
            "back" => self.confirm = false,
            "start" => self.begin(None),
            "cancel" => self.cancel.store(true, Ordering::Relaxed),
            "folder" => {
                if let Some(dir) = FileDialog::new().pick_folder() {
                    self.begin(Some(dir))
                }
            }
            "load" => {
                if let Some(p) = FileDialog::new().add_filter("JSON", &["json"]).pick_file() {
                    if let Some(v) = Policy::read(&p) {
                        self.policy = v;
                        self.status = "已载入本地模板，仅对下一次检查生效。".into()
                    } else {
                        self.status = "模板无效，请导出内置模板后按示例修改。".into()
                    }
                }
            }
            "reset" => self.policy = Policy::default(),
            "save" => self.save(
                "FriAudit-policy.json",
                &serde_json::to_string_pretty(&self.policy).unwrap(),
            ),
            "baseline" => {
                if let Some(r) = &self.report {
                    let b = r.baseline();
                    self.save(
                        "FriAudit-baseline.json",
                        &serde_json::to_string(&b).unwrap(),
                    );
                }
            }
            "compare" => {
                if let Some(p) = FileDialog::new().add_filter("JSON", &["json"]).pick_file() {
                    self.base = p
                        .metadata()
                        .ok()
                        .filter(|m| m.len() < 3_000_000)
                        .and_then(|_| std::fs::read(p).ok())
                        .and_then(|b| serde_json::from_slice(&b).ok());
                    if self.base.is_none() {
                        self.status = "无法加载基准，请检查文件格式。".into()
                    }
                }
            }
            "html" => {
                if let Some(r) = &self.report {
                    self.save("FriAudit-report.html", &r.export(true))
                }
            }
            "txt" => {
                if let Some(r) = &self.report {
                    self.save("FriAudit-report.txt", &r.export(false))
                }
            }
            "creds" => system::settings(0),
            "print" => system::settings(1),
            "next" => self.offset += 30,
            "prev" => self.offset = self.offset.saturating_sub(30),
            "all" => self.show(1),
            _ => {
                if let Some((action, idx)) = id.split_once(':') {
                    let Ok(i) = idx.parse::<usize>() else { return };
                    match action {
                        "nav" => self.show(i),
                        "group" => {
                            self.show(1);
                            self.category = Some(i);
                        }
                        "filter" => {
                            self.filter = Some(i);
                            self.offset = 0
                        }
                        "open" => {
                            if let Some(p) = self
                                .report
                                .as_ref()
                                .and_then(|r| r.items.get(i))
                                .and_then(|it| it.location.as_ref())
                            {
                                system::locate(p)
                            }
                        }
                        "yes" | "no" | "unknown" => {
                            if let Some(r) = self.report.as_mut() {
                                r.manual(
                                    i,
                                    match action {
                                        "yes" => BAD,
                                        "no" => OK,
                                        _ => GAP,
                                    },
                                );
                                self.filter = None;
                                self.offset = 0;
                            }
                        }
                        _ => (),
                    }
                }
            }
        }
    }
}
fn main() {
    Application::new().with_assets(icons::Symbols).run(|cx| {
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        let b = Bounds::centered(None, size(px(1120.), px(756.)), cx);
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(b)),
            window_min_size: Some(size(px(930.), px(620.))),
            titlebar: Some(TitlebarOptions {
                title: Some("FriAudit   ·   终端合规自查".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        cx.open_window(opts, |_, cx| cx.new(|_| Audit::default()))
            .unwrap();
        cx.activate(true);
    });
}
