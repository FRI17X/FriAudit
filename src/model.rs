use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf};
pub const GROUPS: [&str; 6] = [
    "文档与台账",
    "开发配置",
    "加密与归档",
    "系统凭据",
    "浏览器",
    "端口与打印",
];
pub const STATUS: [&str; 5] = ["需整改", "待复核", "加密存储", "未能检查", "未检出"];
pub const OK: usize = 4;
pub const GAP: usize = 3;
pub const REVIEW: usize = 1;
pub const BAD: usize = 0;
pub const ENC: usize = 2;
pub fn stamp() -> String {
    let t = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!(
        "{} {:02}:{:02}:{:02} {}",
        t.date(),
        t.hour(),
        t.minute(),
        t.second(),
        if t.offset().is_utc() { "UTC" } else { "" }
    )
}
pub fn hash(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub name: String,
    pub version: String,
    pub keywords: Vec<String>,
    pub banned_tcp: Vec<u16>,
    pub review_tcp: Vec<u16>,
    pub banned_udp: Vec<u16>,
    pub forbid_loopback: bool,
    pub max_file_mb: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            name: "员工自查模板".into(),
            version: "1.0".into(),
            keywords: [
                "密码", "口令", "台账", "password", "passwd", "账号", "帳號", "凭据",
            ]
            .map(String::from)
            .to_vec(),
            banned_tcp: vec![515, 631, 9100],
            review_tcp: vec![
                21, 23, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 27017,
            ],
            banned_udp: vec![],
            forbid_loopback: true,
            max_file_mb: 16,
        }
    }
}
impl Policy {
    pub fn read(p: &std::path::Path) -> Option<Self> {
        if p.metadata().ok()?.len() > 65536 {
            return None;
        }
        let v: Self = serde_json::from_str(
            std::fs::read_to_string(p)
                .ok()?
                .trim_start_matches('\u{feff}'),
        )
        .ok()?;
        (v.name.len() <= 90
            && !v.name.is_empty()
            && v.version.len() <= 32
            && (1..=64).contains(&v.max_file_mb)
            && v.keywords.len() <= 64
            && v.keywords
                .iter()
                .all(|s| !s.trim().is_empty() && s.len() <= 96)
            && [&v.review_tcp, &v.banned_tcp, &v.banned_udp]
                .iter()
                .all(|a| a.len() <= 512 && !a.contains(&0)))
        .then_some(v)
    }
    pub fn key(&self) -> String {
        hash(&format!("rules-2:{}", serde_json::to_string(self).unwrap()))
    }
}
#[derive(Clone)]
pub struct Item {
    pub group: usize,
    pub status: usize,
    pub code: &'static str,
    pub title: String,
    pub detail: String,
    pub location: Option<PathBuf>,
    pub count: u64,
}
#[derive(Default)]
pub struct Report {
    pub scope: String,
    pub rule: String,
    pub start: String,
    pub end: String,
    pub full: bool,
    pub cancel: bool,
    pub seen: u64,
    pub checked: u64,
    pub other: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub members: u64,
    pub items: Vec<Item>,
    pub counts: [u64; 5],
    pub totals: [[u64; 5]; 6],
    pub codes: BTreeMap<String, u64>,
    pub clipped: u64,
}
impl Report {
    pub fn manual(&mut self, i: usize, s: usize) {
        let Some(it) = self.items.get_mut(i) else {
            return;
        };
        if !matches!(it.code, "WIN-01" | "WEB-02") || !matches!(s, BAD | OK | GAP) {
            return;
        }
        let g = it.group;
        let old = it.status;
        self.counts[old] -= 1;
        self.totals[g][old] -= 1;
        self.counts[s] += 1;
        self.totals[g][s] += 1;
        if let Some(n) = self
            .codes
            .get_mut(&format!("{} / {}", it.code, STATUS[old]))
        {
            *n -= 1
        }
        let label = if s == GAP {
            "待人工核验"
        } else {
            " · 人工核验"
        };
        *self
            .codes
            .entry(format!("{} / {}", it.code, STATUS[s]))
            .or_default() += 1;
        it.status = s;
        it.title = format!(
            "{}{}",
            it.title
                .split('待')
                .next()
                .unwrap()
                .split(" · 人工")
                .next()
                .unwrap(),
            label
        );
        self.codes.retain(|_, v| *v > 0);
    }
    pub fn add(
        &mut self,
        g: usize,
        s: usize,
        code: &'static str,
        title: &str,
        d: impl Into<String>,
        p: Option<&std::path::Path>,
    ) {
        self.many(g, s, code, title, d, p, 1)
    }
    pub fn many(
        &mut self,
        g: usize,
        s: usize,
        code: &'static str,
        title: &str,
        d: impl Into<String>,
        p: Option<&std::path::Path>,
        n: u64,
    ) {
        self.counts[s] += n;
        self.totals[g][s] += n;
        *self
            .codes
            .entry(format!("{} / {}", code, STATUS[s]))
            .or_default() += n;
        if self.items.len() >= 12000 || (self.items.len() >= 3000 && (s == GAP || s == ENC)) {
            self.clipped += n;
            return;
        }
        self.items.push(Item {
            group: g,
            status: s,
            code,
            title: title.into(),
            detail: d.into(),
            location: p.map(|x| x.to_path_buf()),
            count: n,
        })
    }
    pub fn summary(&self) -> String {
        let mut out=format!("FriAudit  0.1.0    终端合规自查摘要\n开始：{}    结束：{}\n范围：{}    模板指纹：{}\n状态：{}\n目录 {}    发现文件 {}    解析文件 {}    非目标格式 {}    归档成员 {}\n\n",self.start,self.end,if self.full{"本机固定盘 + 当前用户专项"}else{"指定目录 / 仅文件"},&self.rule[..12],if self.cancel{"中断，结果不完整"}else{"检查结束，仅限可读范围"},self.dirs,self.seen,self.checked,self.other,self.members);
        for (i, name) in GROUPS.iter().enumerate() {
            let a = self.totals[i];
            if !self.full && i >= 3 {
                continue;
            }
            out += &format!(
                "{}   需整改 {}   待复核 {}   加密存储 {}   未能检查 {}   未检出 {}\n",
                name, a[0], a[1], a[2], a[3], a[4]
            );
        }
        if self.full {
            out += "\nWIN-01 与 WEB-02 为人工自报，工具未读取已保存的口令。\n";
        }
        out += "\n规则统计（按项计，单文件可命中多项）\n";
        for (k, v) in &self.codes {
            out += &format!("{}    {}\n", k, v);
        }
        out+=&format!("\n未显示明细 {} 项。非目标格式不做内容判断。未检出不代表全机合规。\n不含路径、账号、站点、命中原文或口令。",self.clipped);
        out
    }
    pub fn export(&self, html: bool) -> String {
        let t = self.summary();
        if !html {
            return t;
        }
        format!("<!doctype html><html lang=zh-CN><meta charset=utf-8><title>FriAudit 自查报告</title><style>body{{background:#eff4fa;color:#172e48;margin:6%;font:16px sans-serif}}pre{{background:white;border-top:4px solid #008d83;padding:32px;white-space:pre-wrap;font:15px/2 'Microsoft YaHei',sans-serif}}</style><h1>FriAudit · 终端合规自查</h1><pre>{}</pre></html>",t.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;"))
    }
    pub fn baseline(&self) -> Base {
        let mut entries = BTreeMap::new();
        for it in &self.items {
            if it.status <= REVIEW {
                let name = it
                    .location
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                let id = hash(&format!(
                    "{}|{}|{}|{}|{}",
                    name, it.code, it.group, it.status, it.title
                ));
                *entries.entry(id).or_insert(0u64) += it.count;
            }
        }
        Base {
            scope: self.scope.clone(),
            rule: self.rule.clone(),
            start: self.start.clone(),
            entries,
            limited: self.cancel || self.clipped > 0 || self.counts[GAP] > 0,
        }
    }
}
#[derive(Serialize, Deserialize)]
pub struct Base {
    pub scope: String,
    pub rule: String,
    pub start: String,
    pub entries: BTreeMap<String, u64>,
    pub limited: bool,
}
impl Base {
    pub fn compare(&self, new: &Self) -> String {
        if self.scope != new.scope || self.rule != new.rule {
            return "范围或规则已变更，不能直接复查。".into();
        }
        let both: u64 = self
            .entries
            .iter()
            .map(|(k, v)| (*v).min(*new.entries.get(k).unwrap_or(&0)))
            .sum();
        let newn = new
            .entries
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
            .saturating_sub(both);
        let oldn = self
            .entries
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
            .saturating_sub(both);
        format!(
            "新增 {}    仍存在 {}    {} {}    ·  按文件及规则计数，不证明已整改",
            newn,
            both,
            if self.limited || new.limited {
                "未能确认"
            } else {
                "本次未检出"
            },
            oldn
        )
    }
}
