use crate::model::*;
use regex::Regex;
use std::path::Path;

pub struct Rules {
    assign: Regex,
    uri: Regex,
    xml: Regex,
    header: Regex,
    note: Regex,
    placeholder: Regex,
    keywords: Vec<String>,
}
impl Rules {
    pub fn new(p: &Policy) -> Self {
        let re = |s: &str| Regex::new(s).unwrap();
        Self {
            assign: re(
                r#"(?i)(?:^|[\s"'.,;{?&])(?:[\w.-]*[_.-])?(?:password|passwd|passphrase|pwd|requirepass|masterauth|密码|口令)["']?\s*(?:[:=：]|\s)\s*["']?([^"',;\s<>&]+)"#,
            ),
            uri: re(
                r#"(?i)(?:mysql|redis[s]?|postgres(?:ql)?|mongodb(?:\+srv)?|mariadb|amqp[s]?|sqlserver)://[^/\s:@]*:([^@\s/]+)@"#,
            ),
            xml: re(r"(?is)<(?:\w+:)?(?:password|passphrase)\s*>\s*([^<\s]+)\s*</"),
            header: re(r"(?i)^(?:password|密码|口令|passwd|pwd|登录密码|登陆密码|用户密码)$"),
            note: re(
                r"(?i)^(?:account|user(?:name)?|login|账号|帐号|用户名|登录名|账户|系统名称|系统|站点|网址|地址|ip)$",
            ),
            placeholder: re(
                r"(?i)^(?:\*+|x{3,}|null|none|true|false|redacted|password_here|your_password|<.*>|\[redacted\])$",
            ),
            keywords: p.keywords.iter().map(|k| k.to_lowercase()).collect(),
        }
    }
    pub fn named(&self, n: &str) -> bool {
        self.keywords.iter().any(|k| n.contains(k))
    }
    fn classify(&self, v: &str) -> Option<usize> {
        let v = v.trim_matches(|c: char| c.is_whitespace() || c == '\'' || c == '"');
        if v.is_empty() || self.placeholder.is_match(v) {
            return None;
        }
        if v.starts_with('$')
            || v.starts_with('%')
            || v.starts_with("{{")
            || v.starts_with("ENC(")
            || v.starts_with('{')
            || v.starts_with("vault:")
            || v.starts_with("getenv(")
            || v.starts_with("os.")
            || v.starts_with("process.env.")
            || v.starts_with("System.")
        {
            return Some(REVIEW);
        }
        Some(BAD)
    }
    pub fn inspect(&self, text: &str, doc: bool, path: &Path, pos: &str, r: &mut Report) -> bool {
        let g = if doc { 0 } else { 1 };
        let mut found = false;
        let mut emit = |s, code, title: &str, line: usize| {
            let msg = if s == BAD {
                "发现疑似口令字面量，请核对是否为真实值，并按组织要求迁移或轮换。"
            } else {
                "可能是引用、示例、加密包装或注释，请核对来源与审批要求。"
            };
            r.add(
                g,
                s,
                code,
                title,
                format!("{} 第 {} 行 · {}", pos, line, msg),
                Some(path),
            );
            found = true;
        };
        let mut col = None;
        let mut seen = [false; 2];
        for (i, line) in text.lines().enumerate() {
            if line.contains('\t') || line.contains(',') || line.contains('|') || line.contains(';')
            {
                let fields: Vec<_> = line
                    .split(['\t', ',', '|', ';'])
                    .take(500)
                    .map(|v| v.trim().trim_matches(['"', '\'']))
                    .collect();
                if fields.iter().any(|v| self.note.is_match(v)) {
                    if let Some(j) = fields.iter().position(|v| self.header.is_match(v)) {
                        col = Some(j);
                        continue;
                    }
                }
                if let Some(j) = col {
                    if let Some(v) = fields.get(j) {
                        if let Some(s) = self.classify(v) {
                            if !seen[s] {
                                emit(s, "DOC-02", "账号表中含口令数据", i + 1);
                                seen[s] = true;
                            }
                        }
                    }
                }
            }
            for re in [&self.uri, &self.assign] {
                for cap in re.captures_iter(line).take(12) {
                    if let Some(mut s) = self.classify(&cap[1]) {
                        if line.trim_start().starts_with(['#', ';'])
                            || line.trim_start().starts_with("//")
                        {
                            s = REVIEW
                        }
                        if !seen[s] {
                            emit(
                                s,
                                if doc { "DOC-01" } else { "DEV-01" },
                                if s == BAD {
                                    "疑似明文口令"
                                } else {
                                    "口令配置需确认"
                                },
                                i + 1,
                            );
                            seen[s] = true;
                        }
                    }
                }
            }
            if seen == [true, true] {
                break;
            }
        }
        if text.contains('<') {
            for cap in self.xml.captures_iter(text).take(512) {
                if let Some(mut s) = self.classify(&cap[1]) {
                    let before = &text[..cap.get(0).unwrap().start()];
                    if before.rfind("<!--") > before.rfind("-->") {
                        s = REVIEW
                    }
                    if !seen[s] {
                        emit(
                            s,
                            "DEV-02",
                            "XML / Maven 口令字段",
                            before.bytes().filter(|b| *b == 10).count() + 1,
                        );
                        seen[s] = true;
                    }
                }
            }
        }
        found
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn examples() {
        let rules = Rules::new(&Policy::default());
        for (s, expect) in [
            ("spring.datasource.password: demo-fixture", Some(BAD)),
            ("requirepass sample-value", Some(BAD)),
            (
                "<server><password>\nmock-item</password></server>",
                Some(BAD),
            ),
            ("password: \u{24}{DB_PASSWORD}", Some(REVIEW)),
            ("redis://:dummy@localhost", Some(BAD)),
            ("用户,编号\n测试,123", None),
            ("账号,密码\ndemo,fixture", Some(BAD)),
            ("password: ****", None),
            ("password=ENC(example)", Some(REVIEW)),
            ("<!-- <password>fixture</password> -->", Some(REVIEW)),
        ] {
            let mut r = Report {
                rule: "123456789012".into(),
                ..Report::default()
            };
            rules.inspect(s, true, Path::new("mock"), "", &mut r);
            assert_eq!(r.items.first().map(|i| i.status), expect, "{s}");
            assert!(!r.summary().contains("fixture"));
        }
    }
}
