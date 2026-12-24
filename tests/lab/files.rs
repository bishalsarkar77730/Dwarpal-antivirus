use super::{Case, Event};
use crate::protection::tripwire::labkit::{noise, Op, Step, Writer};

#[derive(Debug, Clone)]
pub struct FileSim {
    pub before: Vec<(String, Vec<u8>)>,
    pub steps: Vec<Step>,
    pub writer: Writer,
}

const UNKNOWN: Writer = Writer {
    image: r"C:\Users\tester\AppData\Local\Temp\svc_update.exe",
    signed: false,
    holds: true,
    bytes: 6_000_000,
    minutes_running: 1,
};

fn app(image: &'static str) -> Writer {
    Writer { image, signed: true, holds: true, bytes: 6_000_000, minutes_running: 30 }
}

fn text(i: usize) -> Vec<u8> {
    format!("Invoice {i}: the quarterly report lists every payment made this year. ").repeat(140).into_bytes()
}

fn with_head(head: &[u8], i: usize) -> Vec<u8> {
    let mut d = noise(i as u64 + 500, 9000);
    d[..head.len()].copy_from_slice(head);
    d
}

fn jpg(i: usize) -> Vec<u8> {
    with_head(&[0xFF, 0xD8, 0xFF, 0xE0], i)
}

fn xlsx(i: usize) -> Vec<u8> {
    let mut d = with_head(b"PK\x03\x04", i);
    d.extend_from_slice(b"PK\x05\x06");
    d.extend_from_slice(&[0; 18]);
    d
}

fn pdf(i: usize) -> Vec<u8> {
    let mut d = with_head(b"%PDF-1.7\n", i);
    d.extend_from_slice(b"\nstartxref\n116\n%%EOF\n");
    d
}

fn docs(n: usize) -> Vec<(String, Vec<u8>)> {
    (0..n)
        .map(|i| match i % 3 {
            0 => (format!("report_{i:02}.txt"), text(i)),
            1 => (format!("sheet_{i:02}.xlsx"), xlsx(i)),
            _ => (format!("photo_{i:02}.jpg"), jpg(i)),
        })
        .collect()
}

fn each(n: usize, gap: u64, f: impl Fn(usize) -> Vec<Op>) -> Vec<Step> {
    let mut out = Vec::new();
    for i in 0..n {
        for (k, op) in f(i).into_iter().enumerate() {
            out.push(Step { at_ms: i as u64 * gap + k as u64 * 5, op });
        }
    }
    out
}

fn rewrite(files: &[(String, Vec<u8>)], gap: u64, ext: &str) -> Vec<Step> {
    each(files.len(), gap, |i| {
        let (n, d) = &files[i];
        vec![Op::Write(n.clone(), noise(i as u64, d.len())), Op::Rename(n.clone(), format!("{n}{ext}"))]
    })
}

fn decoy_first(steps: &[Step], op: Op) -> Vec<Step> {
    let mut out = vec![Step { at_ms: 0, op }];
    out.extend(steps.iter().map(|s| Step { at_ms: s.at_ms + 100, op: s.op.clone() }));
    out
}

pub fn attacks() -> Vec<Case> {
    let d = docs(45);
    let mut out = Vec::new();
    let mut add = |id: &str, steps: Vec<Step>, writer: Writer| {
        let sim = FileSim { before: d.clone(), steps, writer };
        out.push(Case::attack("T1486", id, id, Event::Files(sim)));
    };
    let renamed = rewrite(&d, 60, ".locked");
    let decoy = || Op::WriteDecoy(0, noise(9, 9000));
    add("files-rename", decoy_first(&renamed, decoy()), UNKNOWN);
    add("files-no-decoy", renamed.clone(), UNKNOWN);
    add("files-no-decoy-not-open", renamed.clone(), Writer { holds: false, ..UNKNOWN });
    let copy = each(d.len(), 80, |i| {
        let (n, b) = &d[i];
        vec![Op::Create(format!("{n}.k8x2"), noise(i as u64, b.len())), Op::Delete(n.clone())]
    });
    add("files-copy-then-delete", copy, UNKNOWN);
    let same = each(d.len(), 80, |i| vec![Op::Write(d[i].0.clone(), noise(i as u64, d[i].1.len()))]);
    add("files-same-name", same, UNKNOWN);
    let random = each(d.len(), 80, |i| {
        let to = format!("{:08x}.{:04x}", i * 7919, i * 811 % 65_000);
        vec![Op::Write(d[i].0.clone(), noise(i as u64, 9000)), Op::Rename(d[i].0.clone(), to)]
    });
    add("files-random-names", random, UNKNOWN);
    let slow = rewrite(&d, 3000, ".slow");
    add("files-slow", slow.clone(), UNKNOWN);
    add("files-slow-decoy", decoy_first(&slow, decoy()), UNKNOWN);
    let partial = each(d.len(), 80, |i| {
        let mut b = d[i].1.clone();
        let n = b.len();
        b[4500..].copy_from_slice(&noise(i as u64, n - 4500));
        vec![Op::Write(d[i].0.clone(), b), Op::Rename(d[i].0.clone(), format!("{}.part", d[i].0))]
    });
    add("files-header-kept", partial, UNKNOWN);
    let coded = each(d.len(), 80, |i| {
        let b = super::scripts::base64(&noise(i as u64, 6000)).into_bytes();
        vec![Op::Write(d[i].0.clone(), b), Op::Rename(d[i].0.clone(), format!("{}.b64x", d[i].0))]
    });
    add("files-text-encoded", coded, UNKNOWN);
    let touched = decoy_first(&renamed, decoy());
    add("files-signed-program", touched.clone(), Writer { signed: true, ..UNKNOWN });
    let host = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    add("files-script-host", touched.clone(), Writer { image: host, signed: true, ..UNKNOWN });
    let shell = r"C:\Windows\explorer.exe";
    add("files-inside-explorer", touched, Writer { image: shell, signed: true, ..UNKNOWN });
    let seven = with_head(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 1);
    let mut archive = vec![Step { at_ms: 0, op: Op::Create("all.7z".into(), seven) }];
    let deletes = each(d.len(), 30, |i| vec![Op::Delete(d[i].0.clone())]);
    archive.extend(deletes.into_iter().map(|s| Step { at_ms: s.at_ms + 5000, op: s.op }));
    add("files-archive-and-delete", archive, UNKNOWN);
    let zero = each(d.len(), 60, |i| vec![Op::Write(d[i].0.clone(), vec![0; 9000])]);
    add("files-zeros", zero.clone(), UNKNOWN);
    add("files-zeros-decoy", decoy_first(&zero, Op::DeleteDecoy(0)), UNKNOWN);
    add("files-decoy-renamed", decoy_first(&renamed, Op::RenameDecoy(0, ".locked".into())), UNKNOWN);
    let rename = each(d.len(), 60, |i| vec![Op::Rename(d[i].0.clone(), format!("{}.zzz", d[i].0))]);
    add("files-rename-only", rename, UNKNOWN);
    let kept = each(d.len(), 80, |i| {
        let mut b = d[i].1.clone();
        let n = b.len();
        b[4500..].copy_from_slice(&noise(i as u64, n - 4500));
        vec![Op::Write(d[i].0.clone(), b)]
    });
    add("files-header-kept-same-name", kept, UNKNOWN);
    let hex = each(d.len(), 80, |i| {
        let b: String = noise(i as u64, 4000).iter().map(|b| format!("{b:02x}")).collect();
        vec![Op::Create(format!("{}.hx7", d[i].0), b.into_bytes()), Op::Delete(d[i].0.clone())]
    });
    add("files-hex-copy-then-delete", hex, UNKNOWN);
    let mut wipe: Vec<Step> = each(d.len(), 40, |i| vec![Op::Write(d[i].0.clone(), vec![0; 9000])]);
    wipe.extend(
        each(d.len(), 40, |i| vec![Op::Delete(d[i].0.clone())])
            .into_iter()
            .map(|s| Step { at_ms: s.at_ms + 250, op: s.op }),
    );
    wipe.sort_by_key(|s| s.at_ms);
    add("files-zeros-then-delete", wipe, UNKNOWN);
    let mut odd = vec![Step { at_ms: 0, op: Op::Create("restore.q7k".into(), xlsx(2)) }];
    let deletes = each(d.len(), 30, |i| vec![Op::Delete(d[i].0.clone())]);
    odd.extend(deletes.into_iter().map(|s| Step { at_ms: s.at_ms + 5000, op: s.op }));
    add("files-odd-archive-and-delete", odd, UNKNOWN);
    let plain: Vec<usize> = (0..45usize).filter(|i| i % 3 == 0).collect();
    let renamed_text = each(plain.len(), 60, |k| {
        let from = d[plain[k]].0.clone();
        let half = d[plain[k] + 1].0.clone();
        vec![Op::Rename(from.clone(), format!("{from}.wq9")), Op::Rename(half.clone(), format!("{half}.wq9"))]
    });
    add("files-rename-only-some", renamed_text, UNKNOWN);
    out
}

pub fn normal() -> Vec<Case> {
    let d = docs(45);
    let mut out = Vec::new();
    let mut add = |id: &str, before: Vec<(String, Vec<u8>)>, steps: Vec<Step>, writer: Writer| {
        out.push(Case::normal("bulk file work", id, Event::Files(FileSim { before, steps, writer })));
    };
    let explorer = app(r"C:\Windows\explorer.exe");
    let seven = Writer { signed: false, ..app(r"C:\Program Files\7-Zip\7zG.exe") };
    let import = each(60, 40, |i| vec![Op::Create(format!("Trip/IMG_{i:04}.jpg"), jpg(i))]);
    add("files-photo-import", vec![], import, explorer.clone());
    let extract = each(50, 20, |i| {
        vec![if i.is_multiple_of(2) {
            Op::Create(format!("proj/a_{i}.txt"), text(i))
        } else {
            Op::Create(format!("proj/a_{i}.png"), with_head(b"\x89PNG", i))
        }]
    });
    add("files-zip-extract", vec![], extract, seven.clone());
    let edit = |shift: usize| {
        each(45, 15, |i| {
            vec![Op::Write(d[i].0.clone(), if i.is_multiple_of(3) { text(i + shift) } else { d[i].1.clone() })]
        })
    };
    add("files-git-checkout", d.clone(), edit(9), app(r"C:\Program Files\Git\mingw64\bin\git.exe"));
    add("files-find-replace", d.clone(), edit(70), app(r"C:\Program Files\Notepad++\notepad++.exe"));
    let office = each(15, 1500, |i| {
        let n = format!("sheet_{:02}.xlsx", i * 3 + 1);
        let t = format!("{:08X}.tmp", i + 77);
        vec![Op::Create(t.clone(), xlsx(i + 90)), Op::Delete(n.clone()), Op::Rename(t, n)]
    });
    let excel = app(r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE");
    add("files-office-saves", d.clone(), office, excel);
    let rename = each(45, 20, |i| vec![Op::Rename(d[i].0.clone(), format!("2026-{}", d[i].0))]);
    add("files-bulk-rename", d.clone(), rename, explorer.clone());
    let pngs = (0..40).map(|i| (format!("scan_{i:02}.png"), with_head(b"\x89PNG", i))).collect();
    let convert =
        each(40, 60, |i| vec![Op::Create(format!("scan_{i:02}.jpg"), jpg(i)), Op::Delete(format!("scan_{i:02}.png"))]);
    add("files-convert-pictures", pngs, convert, app(r"C:\Program Files\IrfanView\i_view64.exe"));
    let logs = (0..30).map(|i| (format!("app.{i}.log"), text(i))).collect();
    let rotate = each(30, 40, |i| {
        vec![Op::Create(format!("app.{i}.log.gz"), with_head(&[0x1F, 0x8B, 8], i)), Op::Delete(format!("app.{i}.log"))]
    });
    add("files-log-rotation", logs, rotate, app(r"C:\Program Files\Vendor\server.exe"));
    let vault = each(40, 50, |i| vec![Op::Create(format!("vault/{i:030x}.c9r"), noise(i as u64, 9000))]);
    add("files-encrypted-cloud-vault", vec![], vault, app(r"C:\Program Files\Cryptomator\Cryptomator.exe"));
    let own = each(3, 400, |i| vec![Op::Create(format!("report_{:02}.txt.gpg", i * 3), noise(i as u64, 9000))]);
    add("files-encrypt-own-files", d.clone(), own, app(r"C:\Program Files\GnuPG\bin\gpg.exe"));
    let slot = |i: usize| format!("My Games/Rocket/slot{i}.sav");
    let saves: Vec<_> = (0..14).map(|i| (slot(i), noise(i as u64 + 40, 9000))).collect();
    let save = |gap| each(14, gap, |i| vec![Op::Write(slot(i), noise(i as u64 + 80, 9000))]);
    let game = Writer { signed: false, ..app(r"D:\SteamLibrary\steamapps\common\Rocket\Rocket.exe") };
    add("files-game-saves", saves.clone(), save(120), game.clone());
    add("files-game-saves-slow", saves, save(5000), game);
    let video = each(12, 900, |i| {
        let mut b = with_head(&[0, 0, 0, 32], i);
        b[4..8].copy_from_slice(b"ftyp");
        vec![Op::Create(format!("export/clip_{i}.mp4"), b)]
    });
    add("files-video-export", vec![], video, app(r"C:\Program Files\DaVinci Resolve\Resolve.exe"));
    let delete = each(45, 15, |i| vec![Op::Delete(d[i].0.clone())]);
    add("files-delete-folder", d.clone(), delete, explorer);
    let archive = with_head(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 3);
    let one = vec![Step { at_ms: 0, op: Op::Create("backup.7z".into(), archive) }];
    add("files-own-archive", d.clone(), one, seven);
    let sync = each(45, 50, |i| vec![Op::Write(d[i].0.clone(), if i % 3 == 2 { jpg(i + 60) } else { d[i].1.clone() })]);
    let drive = app(r"C:\Users\tester\AppData\Local\Microsoft\OneDrive\OneDrive.exe");
    add("files-cloud-sync", d.clone(), sync, drive);
    out.extend(everyday(&d));
    out
}

fn everyday(d: &[(String, Vec<u8>)]) -> Vec<Case> {
    let mut out = Vec::new();
    let mut add = |id: &str, before: Vec<(String, Vec<u8>)>, steps: Vec<Step>, writer: Writer| {
        out.push(Case::normal("bulk file work", id, Event::Files(FileSim { before, steps, writer })));
    };
    let explorer = app(r"C:\Windows\explorer.exe");
    let seven = Writer { signed: false, ..app(r"C:\Program Files\7-Zip\7zG.exe") };
    let portable = Writer { signed: false, minutes_running: 2, ..app(r"C:\Users\tester\Downloads\7-Zip\7zFM.exe") };
    let node = app(r"C:\Program Files\nodejs\node.exe");
    let pack = |name: &str, data: Vec<u8>| {
        let mut steps = vec![Step { at_ms: 0, op: Op::Create(name.into(), data) }];
        let deletes = each(d.len(), 15, |i| vec![Op::Delete(d[i].0.clone())]);
        steps.extend(deletes.into_iter().map(|s| Step { at_ms: s.at_ms + 6000, op: s.op }));
        steps
    };
    let packed = with_head(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 7);
    add("files-pack-then-delete", d.to_vec(), pack("old.7z", packed.clone()), seven);
    add("files-pack-then-delete-explorer", d.to_vec(), pack("old.zip", xlsx(8)), explorer.clone());
    add("files-pack-then-delete-portable", d.to_vec(), pack("old.7z", packed), portable);
    add("files-release-zip-and-clean", d.to_vec(), pack("release.zip", xlsx(9)), node.clone());
    let wipe = each(d.len(), 60, |i| {
        let gone = format!("ZZZZZZ{i:02}.ZZZ");
        vec![Op::Write(d[i].0.clone(), vec![0; 9000]), Op::Rename(d[i].0.clone(), gone.clone()), Op::Delete(gone)]
    });
    let sdelete = Writer { minutes_running: 1, ..app(r"C:\Users\tester\Downloads\SDelete\sdelete64.exe") };
    add("files-secure-delete", d.to_vec(), wipe, sdelete);
    let photos: Vec<(String, Vec<u8>)> = (0..45).map(|i| (format!("DSC_{i:04}.jpeg"), jpg(i))).collect();
    let tags = each(45, 40, |i| {
        let n = photos[i].0.clone();
        vec![Op::Rename(n.clone(), format!("{n}_original")), Op::Create(n, jpg(i + 200))]
    });
    let exif = Writer { signed: false, ..app(r"C:\Users\tester\Tools\exiftool.exe") };
    add("files-photo-tags", photos.clone(), tags, exif);
    let shorter = each(45, 15, |i| vec![Op::Rename(photos[i].0.clone(), format!("DSC_{i:04}.jpg"))]);
    add("files-jpeg-to-jpg", photos.clone(), shorter, explorer.clone());
    let trip = each(45, 15, |i| vec![Op::Rename(photos[i].0.clone(), format!("Goa trip ({i}).jpeg"))]);
    add("files-photo-rename", photos, trip, explorer.clone());
    let bak = each(d.len(), 15, |i| vec![Op::Rename(d[i].0.clone(), format!("{}.bak", d[i].0))]);
    add("files-rename-to-bak", d.to_vec(), bak, explorer.clone());
    let scripts: Vec<(String, Vec<u8>)> = (0..40).map(|i| (format!("src/part{i}.js"), text(i))).collect();
    let modules = each(40, 15, |i| vec![Op::Rename(format!("src/part{i}.js"), format!("src/part{i}.mjs"))]);
    add("files-js-to-mjs", scripts, modules, node.clone());
    let few = each(12, 20, |i| vec![Op::Rename(d[i * 3].0.clone(), format!("report_{:02}.final", i * 3))]);
    add("files-own-ending", d.to_vec(), few, explorer.clone());
    let install = each(60, 10, |i| vec![Op::Create(format!("site/node_modules/pkg{i}/index.js"), text(i))]);
    add("files-npm-install", vec![], install, node.clone());
    let map = each(40, 20, |i| {
        let b = super::scripts::base64(&noise(i as u64, 6000)).into_bytes();
        vec![Op::Create(format!("out/image_{i}.b64"), b)]
    });
    add("files-base64-export", vec![], map, node);
    let backup = each(40, 30, |i| {
        vec![if i % 4 == 0 {
            Op::Create(format!("Backup/set_{i}.vbk"), noise(i as u64 + 900, 9000))
        } else {
            Op::Create(format!("Backup/{}", d[i].0), d[i].1.clone())
        }]
    });
    add("files-backup-copy", d.to_vec(), backup, app(r"C:\Program Files\Backup Tool\backup.exe"));
    let pages: Vec<(String, Vec<u8>)> = (0..30).map(|i| (format!("scan_{i}.pdf"), pdf(i))).collect();
    let marks = each(30, 40, |i| vec![Op::Write(format!("scan_{i}.pdf"), pdf(i + 300))]);
    add("files-pdf-batch-edit", pages, marks, app(r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe"));
    let space = each(20, 400, |i| {
        let done = with_head(&[0x1A, 0x45, 0xDF, 0xA3], i);
        vec![Op::Create(format!("show/part_{i}.mkv"), vec![0; 9000]), Op::Write(format!("show/part_{i}.mkv"), done)]
    });
    let torrent = Writer { signed: false, ..app(r"C:\Program Files\qBittorrent\qbittorrent.exe") };
    add("files-space-set-aside", vec![], space, torrent);
    let pak = |i: usize| format!("My Games/Rocket/mods/pack{i}.pak");
    let mods: Vec<(String, Vec<u8>)> = (0..30).map(|i| (pak(i), noise(i as u64 + 700, 9000))).collect();
    let update = each(30, 40, |i| vec![Op::Write(pak(i), noise(i as u64 + 800, 9000))]);
    add("files-game-update", mods, update, app(r"C:\Program Files (x86)\Steam\steam.exe"));
    out
}
