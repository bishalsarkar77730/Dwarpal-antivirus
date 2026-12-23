import sys, gzip, re, json, csv, glob, os
src, out_ext, out_typo = sys.argv[1], sys.argv[2], sys.argv[3]

def gz(path, text):
    data = gzip.compress(text.encode("utf-8"), 9, mtime=0)
    open(path, "wb").write(data)
    print(path, len(text), "->", len(data))

CRIT = {"malware", "spyware", "search hijacking", "adware", "bundling unwanted software"}
rows = list(csv.DictReader(open(os.path.join(src, "detailed.csv"), encoding="utf-8-sig")))
rows = [r for r in rows if re.fullmatch(r"[a-p]{32}", r["extension_id"]) and r["reason"].strip().lower() in CRIT]
rows.sort(key=lambda r: r["insert_date_fmt"], reverse=True)
seen, lines = set(), []
for r in rows:
    if r["extension_id"] in seen:
        continue
    seen.add(r["extension_id"])
    lines.append(r["extension_id"] + "\t" + r["reason"].strip())
    if len(lines) >= 2000:
        break
lines.sort()
gz(os.path.join(out_ext, "chrome-seed.tsv.gz"), "\n".join(lines) + "\n")

KEEP = {"malware", "untrustworthy", "impersonation", "typo-squatting", "potentially malicious", "spam / malware", "impersonation, malware"}
vs = {}
for line in open(os.path.join(src, "removed.md"), encoding="utf-8"):
    p = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(p) >= 3 and "." in p[0] and " " not in p[0] and p[2].lower() in KEEP:
        vs.setdefault(p[0].lower(), p[2])
gz(os.path.join(out_ext, "vscode-seed.tsv.gz"), "\n".join(f"{k}\t{v}" for k, v in sorted(vs.items())) + "\n")

npm = re.findall(r"^\s*'([^']+)',?$", open(os.path.join(src, "nhi/package/lib/top-download.js"), encoding="utf-8").read(), re.M)
gz(os.path.join(out_typo, "npm.txt.gz"), "\n".join(npm[:10000]) + "\n")
py = [r["project"] for r in json.load(open(os.path.join(src, "pypi.json"), encoding="utf-8"))["rows"]]
gz(os.path.join(out_typo, "pypi.txt.gz"), "\n".join(py[:8000]) + "\n")
cr = []
for p in range(1, 11):
    cr += [c["name"] for c in json.load(open(os.path.join(src, f"crates-{p}.json"), encoding="utf-8"))["crates"]]
gz(os.path.join(out_typo, "crates.txt.gz"), "\n".join(cr) + "\n")
print(len(npm), len(py), len(cr))
