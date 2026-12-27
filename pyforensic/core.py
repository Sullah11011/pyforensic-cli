from __future__ import annotations
import hashlib, json, os, sqlite3, shutil, subprocess, mimetypes, re
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

APP_DIR = Path.home() / ".pyforensic"
CASES_DIR = APP_DIR / "cases"
MAX_TEXT_BYTES = 5 * 1024 * 1024

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()

def ensure_dirs():
    CASES_DIR.mkdir(parents=True, exist_ok=True)

def db_for(case_id: str) -> Path:
    return case_dir(case_id) / "case.sqlite3"

def case_dir(case_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", case_id):
        raise ValueError("Case ID may contain only letters, numbers, '_' and '-'.")
    return CASES_DIR / case_id

def connect(case_id: str):
    p = db_for(case_id)
    if not p.exists():
        raise FileNotFoundError(f"Case '{case_id}' does not exist.")
    con = sqlite3.connect(p)
    con.row_factory = sqlite3.Row
    return con

def init_db(path: Path):
    con = sqlite3.connect(path)
    con.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS case_info(
      id INTEGER PRIMARY KEY CHECK(id=1), case_id TEXT, title TEXT,
      examiner TEXT, notes TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS evidence(
      id INTEGER PRIMARY KEY AUTOINCREMENT, source_path TEXT NOT NULL,
      name TEXT NOT NULL, size INTEGER, sha256 TEXT, md5 TEXT,
      added_at TEXT, status TEXT DEFAULT 'registered'
    );
    CREATE TABLE IF NOT EXISTS findings(
      id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id INTEGER,
      module TEXT, item TEXT, details TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, details TEXT, created_at TEXT
    );
    """)
    con.commit()
    con.close()

def audit(case_id: str, action: str, details: str):
    with connect(case_id) as con:
        con.execute("INSERT INTO audit(action,details,created_at) VALUES(?,?,?)",
                    (action, details, utcnow()))

def log_finding(case_id: str, evidence_id: int | None, module: str, item: str, details: Any):
    with connect(case_id) as con:
        con.execute("INSERT INTO findings(evidence_id,module,item,details,created_at) VALUES(?,?,?,?,?)",
                    (evidence_id, module, item, json.dumps(details, ensure_ascii=False), utcnow()))

def hash_file(path: Path, algorithms=("sha256", "md5")) -> dict:
    hashes = {name: hashlib.new(name) for name in algorithms}
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for h in hashes.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashes.items()}

def create_case(case_id: str, title: str, examiner: str, notes: str = ""):
    ensure_dirs()
    dest = case_dir(case_id)
    if dest.exists():
        raise FileExistsError(f"Case directory already exists: {dest}")
    dest.mkdir(parents=True)
    init_db(dest / "case.sqlite3")
    with sqlite3.connect(dest / "case.sqlite3") as con:
        con.execute("INSERT INTO case_info VALUES(1,?,?,?,?,?)",
                    (case_id, title, examiner, notes, utcnow()))
    audit(case_id, "CASE_CREATED", f"title={title}; examiner={examiner}")
    return dest

def list_cases():
    ensure_dirs()
    out = []
    for p in sorted(CASES_DIR.iterdir()):
        if p.is_dir() and (p / "case.sqlite3").exists():
            try:
                with sqlite3.connect(p / "case.sqlite3") as con:
                    row = con.execute("SELECT case_id,title,examiner,created_at FROM case_info").fetchone()
                    if row: out.append(row)
            except sqlite3.Error:
                pass
    return out

def add_evidence(case_id: str, source: str):
    p = Path(source).expanduser().resolve(strict=True)
    if not p.is_file():
        raise ValueError("Evidence source must be a regular file. For folders, use inventory.")
    st = p.stat()
    digests = hash_file(p)
    with connect(case_id) as con:
        cur = con.execute("""INSERT INTO evidence(source_path,name,size,sha256,md5,added_at,status)
          VALUES(?,?,?,?,?,?,?)""",
          (str(p), p.name, st.st_size, digests["sha256"], digests["md5"], utcnow(), "registered"))
        evidence_id = cur.lastrowid
    audit(case_id, "EVIDENCE_REGISTERED",
          f"id={evidence_id}; path={p}; sha256={digests['sha256']}; source was not copied or modified")
    return evidence_id, st.st_size, digests

def get_evidence(case_id: str, evidence_id: int | None = None):
    with connect(case_id) as con:
        if evidence_id is None:
            return con.execute("SELECT * FROM evidence ORDER BY id").fetchall()
        row = con.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        if not row: raise ValueError(f"Evidence ID {evidence_id} not found.")
        return row

def verify_evidence(case_id: str, evidence_id: int):
    row = get_evidence(case_id, evidence_id)
    p = Path(row["source_path"])
    if not p.exists():
        result = {"evidence_id": evidence_id, "status": "MISSING", "path": str(p)}
    else:
        current = hash_file(p)
        result = {"evidence_id": evidence_id,
                  "status": "MATCH" if current["sha256"] == row["sha256"] else "MISMATCH",
                  "recorded_sha256": row["sha256"], "current_sha256": current["sha256"],
                  "recorded_md5": row["md5"], "current_md5": current["md5"]}
    audit(case_id, "EVIDENCE_VERIFIED", json.dumps(result))
    return result

def file_metadata(path: Path) -> dict:
    st = path.lstat()
    mime, _ = mimetypes.guess_type(str(path))
    item = {
        "path": str(path), "name": path.name, "size": st.st_size,
        "is_symlink": path.is_symlink(), "mime_guess": mime or "unknown",
        "mode": oct(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
        "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
        "ctime_utc": datetime.fromtimestamp(st.st_ctime, timezone.utc).isoformat(),
        "atime_utc": datetime.fromtimestamp(st.st_atime, timezone.utc).isoformat(),
    }
    if path.is_file():
        item["sha256"] = hash_file(path, ("sha256",))["sha256"]
    return item

def inventory(case_id: str, target: str, limit: int = 100000):
    root = Path(target).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Inventory target must be a directory.")
    results, errors = [], []
    # Do not follow symlinks; this avoids escaping the selected evidence tree.
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(base) / d).is_symlink()]
        for name in names:
            p = Path(base) / name
            try:
                results.append(file_metadata(p))
            except (OSError, PermissionError) as exc:
                errors.append({"path": str(p), "error": str(exc)})
            if len(results) >= limit:
                break
        if len(results) >= limit: break
    for item in results:
        log_finding(case_id, None, "inventory", item["path"], item)
    audit(case_id, "INVENTORY_COMPLETED", f"target={root}; files={len(results)}; errors={len(errors)}")
    return results, errors

def keyword_search(case_id: str, target: str, terms: list[str], max_files: int = 50000):
    root = Path(target).expanduser().resolve(strict=True)
    if not root.is_dir(): raise ValueError("Search target must be a directory.")
    needles = [t.encode("utf-8").lower() for t in terms if t]
    if not needles: raise ValueError("Provide at least one non-empty search term.")
    hits, scanned, skipped = [], 0, 0
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(base) / d).is_symlink()]
        for name in names:
            p = Path(base) / name
            if p.is_symlink(): continue
            scanned += 1
            if scanned > max_files: break
            try:
                if not p.is_file() or p.stat().st_size > MAX_TEXT_BYTES:
                    skipped += 1; continue
                data = p.read_bytes()
                # Search only text-like content; skip binary data with NUL bytes.
                if b"\x00" in data[:8192]: skipped += 1; continue
                low = data.lower()
                for term, needle in zip([t for t in terms if t], needles):
                    pos = low.find(needle)
                    while pos >= 0:
                        excerpt = data[max(0,pos-80):min(len(data),pos+len(needle)+120)]
                        hits.append({"path": str(p), "term": term, "offset": pos,
                                     "excerpt": excerpt.decode("utf-8", "replace")})
                        pos = low.find(needle, pos + 1)
            except (OSError, PermissionError):
                skipped += 1
        if scanned > max_files: break
    for hit in hits:
        log_finding(case_id, None, "keyword_search", hit["path"], hit)
    audit(case_id, "KEYWORD_SEARCH", f"target={root}; scanned={min(scanned,max_files)}; hits={len(hits)}")
    return hits, scanned, skipped

def browser_history(case_id: str, db_path: str):
    src = Path(db_path).expanduser().resolve(strict=True)
    # Read from a temporary copy: SQLite may need WAL sidecars and must not be altered.
    import tempfile
    tmpdir = Path(tempfile.mkdtemp(prefix="pyforensic-"))
    copy = tmpdir / "browser.sqlite"
    shutil.copy2(src, copy)
    rows = []
    try:
        con = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "urls" in tables and "visits" in tables:
            q = """SELECT urls.url, urls.title, visits.visit_time
                   FROM visits JOIN urls ON visits.url=urls.id
                   ORDER BY visits.visit_time DESC LIMIT 10000"""
            for r in con.execute(q):
                # Chromium timestamps: microseconds since 1601-01-01 UTC
                try:
                    ts = datetime.fromtimestamp(r["visit_time"]/1_000_000 - 11644473600, timezone.utc).isoformat()
                except Exception: ts = str(r["visit_time"])
                rows.append({"url": r["url"], "title": r["title"], "visit_time_utc": ts})
        elif "moz_places" in tables:
            q = "SELECT url,title,last_visit_date FROM moz_places WHERE url IS NOT NULL ORDER BY last_visit_date DESC LIMIT 10000"
            for r in con.execute(q):
                try:
                    ts = datetime.fromtimestamp(r["last_visit_date"]/1_000_000, timezone.utc).isoformat()
                except Exception: ts = str(r["last_visit_date"])
                rows.append({"url": r["url"], "title": r["title"], "visit_time_utc": ts})
        else:
            raise ValueError("Unsupported browser database schema. Expected Chromium History or Firefox places.sqlite.")
        con.close()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    for r in rows: log_finding(case_id, None, "browser_history", r["url"], r)
    audit(case_id, "BROWSER_HISTORY_PARSED", f"source={src}; records={len(rows)}")
    return rows

def disk_image_info(case_id: str, image_path: str):
    p = Path(image_path).expanduser().resolve(strict=True)
    if not p.is_file(): raise ValueError("Image path must be a file.")
    result = {"path": str(p), "size": p.stat().st_size, "sha256": hash_file(p, ("sha256",))["sha256"]}
    for cmd in (["mmls", str(p)], ["img_stat", str(p)]):
        if shutil.which(cmd[0]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                result[cmd[0]] = {"returncode": proc.returncode, "stdout": proc.stdout[:30000], "stderr": proc.stderr[:5000]}
            except (subprocess.TimeoutExpired, OSError) as exc:
                result[cmd[0]] = {"error": str(exc)}
    log_finding(case_id, None, "disk_image", str(p), result)
    audit(case_id, "DISK_IMAGE_INSPECTED", str(p))
    return result

def export_report(case_id: str, output_dir: str):
    out = Path(output_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    with connect(case_id) as con:
        case = dict(con.execute("SELECT * FROM case_info").fetchone())
        evidence = [dict(r) for r in con.execute("SELECT * FROM evidence ORDER BY id")]
        findings = [dict(r) for r in con.execute("SELECT * FROM findings ORDER BY id")]
        audit_rows = [dict(r) for r in con.execute("SELECT * FROM audit ORDER BY id")]
    payload = {"case": case, "evidence": evidence, "findings": findings, "audit": audit_rows,
               "generated_at": utcnow(), "notice": "Investigative aid; validate findings independently."}
    (out / f"{case_id}_report.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    # HTML report escapes all user-controlled content through html.escape.
    import html
    def esc(v): return html.escape(str(v))
    ev_html = "".join(f"<tr><td>{esc(e['id'])}</td><td>{esc(e['name'])}</td><td>{esc(e['size'])}</td><td><code>{esc(e['sha256'])}</code></td></tr>" for e in evidence)
    fi_html = "".join(f"<tr><td>{esc(f['id'])}</td><td>{esc(f['module'])}</td><td>{esc(f['item'])}</td><td><pre>{esc(f['details'])}</pre></td></tr>" for f in findings)
    html_doc = f"""<!doctype html><html><head><meta charset="utf-8"><title>{esc(case['title'])}</title>
    <style>body{{font:14px system-ui;max-width:1200px;margin:35px auto;padding:0 20px;color:#222}}
    table{{border-collapse:collapse;width:100%;margin:16px 0}}td,th{{border:1px solid #ccc;padding:8px;text-align:left;vertical-align:top}}
    code,pre{{overflow-wrap:anywhere;white-space:pre-wrap}}.notice{{background:#fff4d6;padding:12px}}</style></head><body>
    <h1>PyForensic Investigation Report</h1><p><b>Case:</b> {esc(case['case_id'])} — {esc(case['title'])}</p>
    <p><b>Examiner:</b> {esc(case['examiner'])} | <b>Created:</b> {esc(case['created_at'])}</p>
    <p><b>Generated:</b> {esc(payload['generated_at'])}</p><div class="notice">This report is an investigative aid. Validate findings and maintain independent chain-of-custody procedures.</div>
    <h2>Evidence</h2><table><tr><th>ID</th><th>Name</th><th>Size</th><th>SHA-256 at registration</th></tr>{ev_html}</table>
    <h2>Findings</h2><table><tr><th>ID</th><th>Module</th><th>Item</th><th>Details</th></tr>{fi_html}</table>
    <h2>Audit log</h2><pre>{esc(json.dumps(audit_rows,indent=2))}</pre></body></html>"""
    (out / f"{case_id}_report.html").write_text(html_doc, encoding="utf-8")
    import csv
    with (out / f"{case_id}_findings.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["id","evidence_id","module","item","details","created_at"])
        writer.writeheader(); writer.writerows(findings)
    audit(case_id, "REPORT_EXPORTED", str(out))
    return out
