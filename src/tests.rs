use crate::{check::Rules, doc, model::*, scan};
use std::{
    io::{Cursor, Write},
    path::Path,
    sync::{atomic::AtomicBool, mpsc, Arc},
};
use zip::{write::SimpleFileOptions, ZipWriter};

fn pack(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut z = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in entries {
        z.start_file(*name, SimpleFileOptions::default()).unwrap();
        z.write_all(content.as_bytes()).unwrap();
    }
    z.finish().unwrap().into_inner()
}

#[test]
fn spreadsheet_shared_strings_and_sheet_protection() {
    let data = pack(&[
        (
            "xl/sharedStrings.xml",
            "<sst><si><t>账户</t></si><si><t>密码</t></si></sst>",
        ),
        (
            "xl/worksheets/sheet2.xml",
            r#"<worksheet><sheetProtection/><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row><row><c><v>demo</v></c><c><v>synthetic123</v></c></row></worksheet>"#,
        ),
    ]);
    let mut r = Report::default();
    doc::office(
        &data,
        &Rules::new(&Policy::default()),
        Path::new("test.xlsx"),
        &mut r,
    )
    .unwrap();
    assert_eq!(r.counts[BAD], 1);
    assert_eq!(r.counts[ENC], 0);
    assert_eq!(r.items[0].code, "DOC-02");
}

#[test]
fn archive_scan_and_export_privacy() {
    let root = std::env::temp_dir().join(format!(
        "friaudit-fixture-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("sensitive-name.zip");
    let data = pack(&[
        (
            "conf/settings.xml",
            "<server><password>synthetic123</password></server>",
        ),
        ("nested.zip", "unsupported"),
    ]);
    std::fs::write(&path, data).unwrap();
    let run = |cancel| {
        scan::run(
            vec![root.clone()],
            false,
            Policy::default(),
            mpsc::channel().0,
            Arc::new(AtomicBool::new(cancel)),
        )
    };
    let r = run(false);
    let other = run(true);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(root).unwrap();
    assert_eq!(r.seen, 1);
    assert_eq!(r.members, 2);
    assert_eq!(r.counts[BAD], 1);
    assert_eq!(r.counts[GAP], 1);
    assert!(other.cancel && other.seen == 0);
    assert!(r.baseline().compare(&other.baseline()).contains("未能确认"));
    for body in [
        r.export(true),
        r.export(false),
        serde_json::to_string(&r.baseline()).unwrap(),
    ] {
        for s in [
            "sensitive-name",
            "synthetic123",
            "settings.xml",
            "friaudit-fixture",
        ] {
            assert!(!body.contains(s));
        }
    }
}

#[test]
fn manual_check_can_be_reverted() {
    let mut r = Report::default();
    r.add(3, GAP, "WIN-01", "系统凭据待核验", "", None);
    for s in [BAD, OK, OK, GAP] {
        r.manual(0, s);
        assert_eq!(r.counts[s], 1);
        assert_eq!(r.codes.len(), 1);
    }
    let a = r.baseline();
    r.scope = "other".into();
    assert!(a.compare(&r.baseline()).contains("不能直接复查"));
}

#[test]
fn malformed_and_binary_inputs() {
    assert!(scan::decode(&[1, 0, 2]).is_none());
    assert_eq!(scan::decode(&[255, 254, 65, 0]).unwrap(), "A");
    assert!(doc::office(
        b"not an office document",
        &Rules::new(&Policy::default()),
        Path::new("broken.xlsx"),
        &mut Report::default()
    )
    .is_err());
}

#[test]
fn vendor_samples_are_filtered_per_value() {
    let rules = Rules::new(&Policy::default());
    for (name, txt, count) in [
        ("examples/redis.conf", "requirepass sample-value", 0),
        (
            "examples/redis.conf",
            "requirepass sample-value\nmasterauth local-change",
            1,
        ),
        ("redis.conf", "requirepass sample-value", 1),
        ("settings.example.xml", "<password>dummy</password>", 0),
        ("settings.xml", "<password>dummy</password>", 1),
        ("node_modules/app/defaults.ini", "password=custom-value", 1),
    ] {
        let mut r = Report::default();
        rules.inspect(txt, false, Path::new(name), "", &mut r);
        assert_eq!(r.items.len(), count, "{name}");
    }
}
