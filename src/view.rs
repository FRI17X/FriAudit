use super::*;
use icons::icon;
const NAVY: u32 = 0x102133;
const TEAL: u32 = 0x00796e;
const GREEN: u32 = 0x5be5c3;
const INK: u32 = 0x182c41;
const GRAY: u32 = 0x52697e;
const LINE: u32 = 0xdde6ed;
const WHITE: u32 = 0xffffff;
const SOFT: u32 = 0xeff5f8;
const COLORS: [u32; 5] = [0xc24742, 0xaa6608, 0x147c69, 0x596d86, 0x2872aa];
const NAMES: [&str; 4] = ["自查概览", "检查结果", "规则模板", "报告与复查"];
const SYMBOLS: [&str; 6] = ["file", "code", "lock", "key", "web", "net"];
const INFO: [&str; 6] = [
    "表格、文档与台账线索",
    "Maven、数据库与脚本",
    "Office、ZIP 和 KeePass",
    "凭据管理器 · 人工核验",
    "Edge / Chrome · 策略与核验",
    "本机监听与打印共享",
];
fn row() -> Div {
    div().flex().items_center().gap_2()
}
fn col() -> Div {
    div().flex().flex_col().gap_2()
}
fn card() -> Div {
    col()
        .rounded_xl()
        .bg(rgb(WHITE))
        .border_1()
        .border_color(rgb(LINE))
        .p_5()
        .flex_none()
}
fn label(t: impl Into<SharedString>, size: f32, c: u32) -> Div {
    div().text_size(px(size)).text_color(rgb(c)).child(t.into())
}
fn strong(t: impl Into<SharedString>, size: f32, c: u32) -> Div {
    label(t, size, c).font_weight(FontWeight::SEMIBOLD)
}
fn pill(t: impl Into<SharedString>, c: u32) -> Div {
    label(t, 12., c)
        .bg(rgba((c << 8) | 23))
        .px_2()
        .py_1()
        .rounded_md()
        .flex_none()
}
fn btn(
    cx: &Context<Audit>,
    key: impl Into<String>,
    title: impl Into<SharedString>,
    symbol: &'static str,
    style: usize,
) -> Stateful<Div> {
    let id = key.into();
    let (bg, fg, hover) = match style {
        1 => (GREEN, 0x06372f, 0x83f4d4),
        2 => (0x214557, WHITE, 0x30566b),
        3 => (TEAL, WHITE, 0x08675e),
        _ => (SOFT, INK, 0xddecef),
    };
    row()
        .id(SharedString::from(id.clone()))
        .flex_none()
        .justify_center()
        .px_3()
        .h(px(35.))
        .rounded_md()
        .bg(rgb(bg))
        .cursor_pointer()
        .hover(move |s| s.bg(rgb(hover)))
        .when(!symbol.is_empty(), |d| d.child(icon(symbol, 16., fg)))
        .child(strong(title, 13., fg))
        .on_click(cx.listener(move |this, _, _, cx| {
            this.action(&id);
            cx.notify()
        }))
}
impl Audit {
    fn rail(&self, cx: &Context<Self>) -> Div {
        let mut nav = col()
            .w(px(200.))
            .flex_none()
            .h_full()
            .p_4()
            .bg(rgb(NAVY))
            .gap_2();
        nav = nav
            .child(
                row()
                    .mt_4()
                    .mb_6()
                    .pl_2()
                    .gap_3()
                    .child(icon("mark", 35., GREEN))
                    .child(strong("FriAudit", 24., WHITE)),
            )
            .child(label("WORKSPACE", 11., 0x8ba3b9).ml_3().mb_2());
        for (i, title) in NAMES.iter().enumerate() {
            let active = self.page == i;
            let c = if active { GREEN } else { 0xc1d2e1 };
            nav = nav.child(
                row()
                    .id(("nav", i))
                    .rounded_lg()
                    .h(px(45.))
                    .px_3()
                    .gap_3()
                    .cursor_pointer()
                    .when(active, |d| d.bg(rgb(0x1b404b)))
                    .hover(|d| d.bg(rgb(0x244356)))
                    .child(icon(["home", "list", "rules", "report"][i], 19., c))
                    .child(strong(*title, 14., c))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.show(i);
                        cx.notify()
                    })),
            );
        }
        nav.child(div().flex_1()).child(
            col()
                .border_t_1()
                .border_color(rgb(0x2b4155))
                .px_2()
                .pt_4()
                .pb_2()
                .child(row().child(icon("lock", 15., GREEN)).child(label(
                    "本地处理 · 只读",
                    13.,
                    0xb0c8d9,
                )))
                .child(label("FRI17X    /    v0.1.0", 12., 0x8ba3b9)),
        )
    }
    fn home(&self, cx: &Context<Self>) -> Div {
        let running = self.rx.is_some();
        let mut hero = row()
            .p_6()
            .rounded_xl()
            .bg(rgb(0x10384a))
            .justify_between()
            .flex_none();
        let mut left = col().gap_2().flex_1();
        let (title, sub) = if running {
            (
                format!("已发现 {} 个文件", self.progress.0),
                format!("{}   ·   已解析 {} 个", self.progress.2, self.progress.1),
            )
        } else if self.confirm {
            (
                "确认本机检查范围".into(),
                "所有可读固定盘、浏览器策略、本机监听与打印状态。凭据需人工核验。".into(),
            )
        } else if let Some(r) = self.report.as_ref() {
            (
                if r.cancel {
                    "检查已中止"
                } else if r.full {
                    "本机检查结束"
                } else {
                    "目录检查结束"
                }
                .into(),
                format!(
                    "发现 {} 个文件    /    解析 {} 个    /    其他格式 {} 个",
                    r.seen, r.checked, r.other
                ),
            )
        } else {
            (
                "开始终端合规自查".into(),
                "检查本地文件与系统配置，生成不含口令原文的整改清单。".into(),
            )
        };
        left = left
            .child(row().child(icon("pulse", 18., GREEN)).child(strong(
                if running {
                    "SCANNING"
                } else if self.report.is_some() {
                    "LOCAL AUDIT"
                } else {
                    "ENDPOINT CHECK"
                },
                11.,
                GREEN,
            )))
            .child(strong(title, 25., WHITE))
            .child(label(sub, 13., 0xc1d9e0).truncate());
        let mut bar = row().mt_2().gap_3();
        if running {
            bar = bar.child(btn(
                cx,
                "cancel",
                if self.cancel.load(Ordering::Relaxed) {
                    "正在停止"
                } else {
                    "停止检查"
                },
                "",
                2,
            ));
        } else if self.confirm {
            bar = bar
                .child(btn(cx, "start", "确认开始", "scan", 1))
                .child(btn(cx, "back", "返回", "", 2));
        } else {
            if self.report.is_some() {
                bar = bar.child(btn(cx, "all", "查看结果", "list", 1))
            }
            bar = bar
                .child(btn(
                    cx,
                    "full",
                    "全盘自查",
                    "scan",
                    if self.report.is_some() { 2 } else { 1 },
                ))
                .child(btn(cx, "folder", "选择目录", "file", 2));
        }
        let graphic = div()
            .size(px(136.))
            .rounded_full()
            .border_1()
            .border_color(rgb(0x256073))
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .mr_3()
            .child(
                div()
                    .size(px(108.))
                    .rounded_full()
                    .bg(rgb(0x154657))
                    .border_1()
                    .border_color(rgb(0x28736f))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icon(if running { "scan" } else { "mark" }, 62., GREEN)),
            );
        hero = hero.child(left.child(bar)).child(graphic);
        let mut stats = row().gap_3();
        for i in [0, 1, 2, 3] {
            let v = self
                .report
                .as_ref()
                .map(|r| r.counts[i].to_string())
                .unwrap_or_else(|| "—".into());
            stats = stats.child(
                row()
                    .flex_1()
                    .justify_between()
                    .bg(rgb(WHITE))
                    .border_1()
                    .border_color(rgb(LINE))
                    .px_4()
                    .py_3()
                    .rounded_lg()
                    .child(label(STATUS[i], 13., GRAY))
                    .child(strong(v, 23., COLORS[i])),
            );
        }
        let mut list = card().py_2().gap_0();
        for i in 0..6 {
            let active = self.report.as_ref().is_some_and(|r| r.full || i < 3);
            let note = if active {
                let a = self.report.as_ref().unwrap().totals[i];
                format!(
                    "{} 项风险  /  {} 项待核  /  {} 项未检查",
                    a[BAD], a[REVIEW], a[GAP]
                )
            } else if self.report.is_some() {
                "未纳入".into()
            } else if i == 3 {
                "人工核验".into()
            } else if i > 2 {
                "全盘专项".into()
            } else {
                "文件检查".into()
            };
            list = list.child(
                row()
                    .id(("group", i))
                    .gap_3()
                    .h(px(45.))
                    .px_1()
                    .when(i != 0, |d| d.border_t_1().border_color(rgb(SOFT)))
                    .child(icon(SYMBOLS[i], 18., TEAL))
                    .child(strong(GROUPS[i], 14., INK).w(px(108.)))
                    .child(label(INFO[i], 13., GRAY).flex_1().truncate())
                    .child(label(note, 12., if active { TEAL } else { GRAY }))
                    .when(active, |d| {
                        d.cursor_pointer()
                            .hover(|s| s.bg(rgb(0xf3faf9)))
                            .child(icon("arrow", 15., TEAL))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.action(&format!("group:{i}"));
                                cx.notify()
                            }))
                    }),
            );
        }
        col()
            .gap_4()
            .child(hero)
            .child(stats)
            .child(
                row()
                    .justify_between()
                    .child(strong("检查范围", 16., INK))
                    .child(label("目录检查只包含前三项", 12., GRAY)),
            )
            .child(list)
    }
    fn results(&self, cx: &Context<Self>) -> Div {
        let Some(r) = &self.report else {
            return self.empty(cx);
        };
        let mut boxx = col().gap_3();
        let mut bar = row().child(btn(
            cx,
            "all",
            "全部",
            "",
            if self.filter.is_none() && self.category.is_none() {
                3
            } else {
                0
            },
        ));
        for (i, title) in STATUS.iter().enumerate() {
            bar = bar.child(btn(
                cx,
                format!("filter:{i}"),
                *title,
                "",
                if self.filter == Some(i) { 3 } else { 0 },
            ));
        }
        let rows: Vec<_> = r
            .items
            .iter()
            .enumerate()
            .filter(|(_, it)| {
                self.filter.is_none_or(|f| f == it.status)
                    && self.category.is_none_or(|g| g == it.group)
            })
            .collect();
        let info = format!(
            "{}   ·   {} 条明细   /   仅本机可见路径   /   另有 {} 项仅计入统计",
            self.category.map(|i| GROUPS[i]).unwrap_or("全部范围"),
            rows.len(),
            r.clipped
        );
        boxx = boxx.child(bar).child(label(info, 13., GRAY));
        if rows.is_empty() {
            boxx = boxx.child(card().child(label(
                "当前筛选没有记录。请结合未检查项及覆盖范围判断。",
                14.,
                GRAY,
            )))
        }
        let mut pager = row().child(label(format!("第 {} 页", 1 + self.offset / 30), 13., GRAY));
        if self.offset > 0 {
            pager = pager.child(btn(cx, "prev", "上一页", "", 0))
        }
        if rows.len() > self.offset + 30 {
            pager = pager.child(btn(cx, "next", "下一页", "", 0))
        }
        if rows.len() > 30 {
            boxx = boxx.child(pager)
        }
        for (i, it) in rows.into_iter().skip(self.offset).take(30) {
            let mut panel = card()
                .p_4()
                .child(
                    row()
                        .child(pill(STATUS[it.status], COLORS[it.status]))
                        .child(strong(it.title.clone(), 15., INK))
                        .child(div().flex_1())
                        .child(label(
                            format!("{}    {}", GROUPS[it.group], it.code),
                            12.,
                            GRAY,
                        )),
                )
                .child(label(it.detail.clone(), 13., GRAY));
            if let Some(p) = &it.location {
                panel = panel.child(
                    row()
                        .child(label(p.display().to_string(), 12., TEAL).flex_1())
                        .child(btn(cx, format!("open:{i}"), "所在目录", "file", 0)),
                );
            }
            if matches!(it.code, "WIN-01" | "WEB-02") {
                let mut acts = row();
                if it.group == 3 {
                    acts = acts.child(btn(cx, "creds", "凭据管理器", "key", 0))
                }
                panel = panel.child(
                    acts.child(btn(cx, format!("yes:{i}"), "仍有保存", "", 0))
                        .child(btn(cx, format!("no:{i}"), "确认无保存", "", 0))
                        .child(btn(cx, format!("unknown:{i}"), "未确认", "", 0)),
                );
            }
            if it.code == "NET-03" {
                panel = panel.child(row().child(btn(cx, "print", "查看打印机", "", 0)))
            }
            boxx = boxx.child(panel);
        }
        boxx
    }
    fn empty(&self, cx: &Context<Self>) -> Div {
        card()
            .p_8()
            .child(strong("尚无检查结果", 20., INK))
            .child(label("先运行全盘自查或选择一个本地目录。", 14., GRAY))
            .child(row().mt_3().child(btn(cx, "nav:0", "返回概览", "arrow", 3)))
    }
    fn rules(&self, cx: &Context<Self>) -> Div {
        let p = &self.policy;
        let mut c = card()
            .gap_4()
            .child(row().child(strong(p.name.clone(), 19., INK)).child(pill(
                if *p == Policy::default() {
                    "内置 · 建议规则"
                } else {
                    "自定义 · 未认证"
                },
                TEAL,
            )));
        for (title, value) in [
            ("版本", format!("{}   /   {}", p.version, &p.key()[..12])),
            ("名称线索", p.keywords.join("、")),
            ("禁止 TCP 监听", format!("{:?}", p.banned_tcp)),
            ("复核 TCP 监听", format!("{:?}", p.review_tcp)),
            ("禁止 UDP 绑定", format!("{:?}", p.banned_udp)),
            (
                "含回环监听",
                if p.forbid_loopback { "是" } else { "否" }.into(),
            ),
            ("单文件上限", format!("{} MiB", p.max_file_mb)),
        ] {
            c = c.child(
                row()
                    .child(label(title, 14., GRAY).w(px(130.)))
                    .child(label(value, 14., INK).flex_1()),
            )
        }
        col().gap_4().child(c.child(row().mt_2().child(btn(cx,"load","载入 JSON","file",3)).child(btn(cx,"save","导出模板","down",0)).child(btn(cx,"reset","恢复内置","",0))))
 .child(card().child(strong("判定原则",16.,INK)).child(label("内置模板仅供自查，以组织正式规定为准。存量密码与保存策略独立核验。端口按本地绑定判断，不等于公网可达。",14.,GRAY)).child(label("加密标记不证明内部内容合规。重解析点、离线文件、超限文件和不支持的归档会单列。普通图片及其他非目标格式只统计，不检查内容。",14.,GRAY)))
    }
    fn reports(&self, cx: &Context<Self>) -> Div {
        let Some(r) = self.report.as_ref() else {
            return self.empty(cx);
        };
        let mut c = card().child(strong("同范围复查", 17., INK)).child(label(
            "基准只保留规则、范围指纹、问题标识及计数。先保存，下一次检查结束后加载对比。",
            13.,
            GRAY,
        ));
        if let Some(b) = &self.base {
            c = c.child(strong(b.compare(&r.baseline()), 14., TEAL))
        }
        c = c.child(
            row()
                .mt_2()
                .child(btn(cx, "baseline", "保存基准", "down", 0))
                .child(btn(cx, "compare", "载入对比", "file", 0)),
        );
        let mut preview = card().child(
            row()
                .child(strong("脱敏摘要", 17., INK))
                .child(div().flex_1())
                .child(btn(cx, "html", "导出 HTML", "down", 3))
                .child(btn(cx, "txt", "导出文本", "", 0)),
        );
        for l in r.summary().lines() {
            preview = preview.child(label(l.to_string(), 13., GRAY))
        }
        col().gap_4().child(c).child(preview)
    }
}
impl Render for Audit {
    fn render(&mut self, win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.poll();
        if self.rx.is_some() {
            win.request_animation_frame();
        }
        let page = match self.page {
            1 => self.results(cx),
            2 => self.rules(cx),
            3 => self.reports(cx),
            _ => self.home(cx),
        };
        let head = row()
            .justify_between()
            .child(strong(NAMES[self.page], 23., INK))
            .child(
                row()
                    .child(pill(
                        if self.rx.is_some() {
                            "检查中"
                        } else {
                            "本机模式"
                        },
                        TEAL,
                    ))
                    .child(
                        label(self.policy.name.clone(), 13., GRAY)
                            .max_w(px(200.))
                            .truncate(),
                    ),
            );
        let mut main = col()
            .id(("page", self.page * 100000 + self.offset))
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .bg(rgb(0xf3f7fa))
            .p_6()
            .gap_4()
            .child(head);
        if !self.status.is_empty() {
            main = main.child(label(self.status.clone(), 14., TEAL))
        }
        div()
            .flex()
            .size_full()
            .font_family("Microsoft YaHei UI")
            .text_color(rgb(INK))
            .child(self.rail(cx))
            .child(
                main.child(page.flex_none()).child(
                    label(
                        "仅供员工自查  ·  未检出不代表全机合规  ·  请以组织正式规则为准",
                        12.,
                        GRAY,
                    )
                    .mb_3(),
                ),
            )
    }
}
