//! Read bounded Office XML in memory. Never extract to a directory.
use crate::{check::Rules, model::*};
use quick_xml::{events::Event, Reader};
use std::{
    io::{Cursor, Read},
    path::Path,
};
use zip::ZipArchive;

fn entry(z: &mut ZipArchive<Cursor<&[u8]>>, i: usize, left: &mut u64) -> Result<Vec<u8>, ()> {
    let f = z.by_index(i).map_err(|_| ())?;
    if f.size() > *left || f.size() > 32 * 1024 * 1024 {
        return Err(());
    }
    let mut bytes = Vec::new();
    f.take(*left + 1).read_to_end(&mut bytes).map_err(|_| ())?;
    *left = left.checked_sub(bytes.len() as u64).ok_or(())?;
    Ok(bytes)
}
fn parse(xml: &[u8], strings: &[String], shared: bool) -> Result<(Vec<String>, String), ()> {
    let mut reader = Reader::from_reader(xml);
    let mut table = String::new();
    let mut cell = String::new();
    let mut words = vec![];
    let mut indexed = false;
    let mut in_text = false;
    let mut para = String::new();
    let mut cell_depth = false;
    loop {
        match reader.read_event().map_err(|_| ())? {
            Event::Eof => break,
            Event::Start(e) => match e.local_name().as_ref() {
                b"c" => {
                    cell_depth = true;
                    cell.clear();
                    indexed = e
                        .attributes()
                        .flatten()
                        .any(|a| a.key.as_ref() == b"t" && a.value.as_ref() == b"s");
                }
                b"si" => cell.clear(),
                b"t" | b"v" | b"f" => in_text = true,
                _ => (),
            },
            Event::End(e) => match e.local_name().as_ref() {
                b"t" | b"v" | b"f" => in_text = false,
                b"si" if shared => {
                    if words.len() > 300000 {
                        return Err(());
                    }
                    words.push(std::mem::take(&mut cell));
                }
                b"c" => {
                    cell_depth = false;
                    if indexed {
                        let n: usize = cell.trim().parse().map_err(|_| ())?;
                        table.push_str(strings.get(n).ok_or(())?)
                    } else {
                        table.push_str(&cell)
                    }
                    table.push('\t');
                }
                b"row" | b"tr" => table.push('\n'),
                b"p" => {
                    table.push_str(&para);
                    para.clear();
                    table.push('\n')
                }
                b"tc" => {
                    if table.ends_with('\n') {
                        table.pop();
                    }
                    table.push('\t')
                }
                _ => (),
            },
            Event::Text(t) if in_text => {
                let v = t.unescape().map_err(|_| ())?;
                if shared || cell_depth {
                    cell.push_str(&v)
                } else {
                    para.push_str(&v)
                }
            }
            _ => (),
        }
        if table.len() > 32 * 1024 * 1024 {
            return Err(());
        }
    }
    Ok((words, table))
}
pub fn encrypted(data: &[u8]) -> bool {
    if let Ok(c) = cfb::CompoundFile::open(Cursor::new(data)) {
        c.is_stream("/EncryptionInfo") && c.is_stream("/EncryptedPackage")
    } else {
        false
    }
}
pub fn office(data: &[u8], rules: &Rules, p: &Path, r: &mut Report) -> Result<(), ()> {
    if encrypted(data) {
        r.add(
            2,
            ENC,
            "ENC-01",
            "Office 文件级加密标记",
            "检测到加密容器结构，未解密或检查内部数据。",
            Some(p),
        );
        return Ok(());
    }
    let mut zip = ZipArchive::new(Cursor::new(data)).map_err(|_| ())?;
    if zip.len() > 8192 {
        return Err(());
    }
    let mut left = 48 * 1024 * 1024;
    let mut strings = vec![];
    if let Some(n) = zip.index_for_name("xl/sharedStrings.xml") {
        strings = parse(&entry(&mut zip, n, &mut left)?, &[], true)?.0;
    }
    let mut checked = 0;
    for i in 0..zip.len() {
        let name = zip.by_index_raw(i).map_err(|_| ())?.name().to_lowercase();
        if name.ends_with(".xml")
            && (name.starts_with("xl/worksheets/sheet")
                || name == "word/document.xml"
                || name.starts_with("word/header")
                || name.starts_with("word/footer")
                || name.starts_with("word/comments"))
        {
            let xml = entry(&mut zip, i, &mut left)?;
            let (_, text) = parse(&xml, &strings, false)?;
            checked += 1;
            rules.inspect(&text, true, p, &format!("文档分区 {checked} · 提取文本"), r);
        }
    }
    if checked == 0 {
        return Err(());
    }
    Ok(())
}
pub fn archive(
    data: &[u8],
    rules: &Rules,
    p: &Path,
    r: &mut Report,
    max: u64,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(), ()> {
    let mut z = ZipArchive::new(Cursor::new(data)).map_err(|_| ())?;
    if z.len() > 2000 {
        return Err(());
    }
    let mut left = max * 3;
    let mut enc = 0;
    let mut skipped = 0;
    for i in 0..z.len() {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(());
        }
        let name = {
            let f = z.by_index_raw(i).map_err(|_| ())?;
            if f.is_dir() {
                continue;
            }
            r.members += 1;
            if f.encrypted() {
                enc += 1;
                continue;
            }
            if f.size() > max {
                skipped += 1;
                continue;
            }
            f.name().to_lowercase()
        };
        let kind = crate::scan::kind(&name);
        if kind == 0 {
            continue;
        }
        if kind >= 4 {
            skipped += 1;
            continue;
        }
        let Ok(b) = entry(&mut z, i, &mut left) else {
            skipped += 1;
            continue;
        };
        if kind == 3 {
            if office(&b, rules, p, r).is_err() {
                skipped += 1;
            }
        } else if let Some(t) = crate::scan::decode(&b) {
            rules.inspect(&t, kind == 1, p, &format!("归档成员 #{}", i + 1), r);
        } else {
            skipped += 1;
        }
    }
    if enc > 0 {
        r.add(
            2,
            ENC,
            "ENC-02",
            "ZIP 中存在加密成员",
            format!("已识别 {enc} 个加密成员，不表示整包加密。"),
            Some(p),
        );
    }
    if skipped > 0 {
        r.many(
            2,
            GAP,
            "ZIP-01",
            "归档部分未检查",
            "嵌套、超额、格式不支持或读取失败。",
            Some(p),
            skipped,
        )
    }
    Ok(())
}
