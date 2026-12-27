import argparse, json, sys
from pathlib import Path
from . import __version__
from .core import (create_case, list_cases, add_evidence, get_evidence, verify_evidence,
                   inventory, keyword_search, browser_history, disk_image_info, export_report,
                   connect, audit)

BANNER = r"""
 ____        _____                _          _
|  _ \ _   _|  ___|__  _ __ ___  | |__   ___| |__   ___
| |_) | | | | |_ / _ \| '__/ _ \ | '_ \ / _ \ '_ \ / _ \
|  __/| |_| |  _| (_) | | |  __/ | |_) |  __/ |_) | (_) |
|_|    \__, |_|  \___/|_|  \___| |_.__/ \___|_.__/ \___/
       |___/          DIGITAL FORENSICS CLI
"""

def emit(data):
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))

def build_parser():
    p = argparse.ArgumentParser(prog="pyforensic", description="Linux digital forensics CLI")
    p.add_argument("--version", action="version", version=f"PyForensic {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("case-create", help="Create an investigation case")
    c.add_argument("case_id"); c.add_argument("--title", required=True)
    c.add_argument("--examiner", required=True); c.add_argument("--notes", default="")
    sub.add_parser("case-list", help="List cases")
    e = sub.add_parser("evidence-add", help="Register evidence and record baseline hashes (does not copy source)")
    e.add_argument("case_id"); e.add_argument("path")
    v = sub.add_parser("evidence-list", help="List registered evidence"); v.add_argument("case_id")
    v = sub.add_parser("evidence-verify", help="Re-hash evidence and compare with baseline")
    v.add_argument("case_id"); v.add_argument("evidence_id", type=int)
    i = sub.add_parser("inventory", help="Recursively inventory a directory without following symlinks")
    i.add_argument("case_id"); i.add_argument("path"); i.add_argument("--limit", type=int, default=100000)
    k = sub.add_parser("keyword-search", help="Search small text files for terms")
    k.add_argument("case_id"); k.add_argument("path"); k.add_argument("terms", nargs="+")
    b = sub.add_parser("browser-history", help="Parse Chromium History or Firefox places.sqlite")
    b.add_argument("case_id"); b.add_argument("database")
    d = sub.add_parser("disk-image-info", help="Hash image and optionally call The Sleuth Kit mmls/img_stat")
    d.add_argument("case_id"); d.add_argument("image")
    r = sub.add_parser("report", help="Export JSON, HTML and CSV reports")
    r.add_argument("case_id"); r.add_argument("--out", default=".")
    a = sub.add_parser("audit", help="Show audit log"); a.add_argument("case_id")
    f = sub.add_parser("findings", help="Show findings"); f.add_argument("case_id")
    return p

def main():
    print(BANNER)
    args = build_parser().parse_args()
    try:
        if args.cmd == "case-create":
            print(f"Created case at {create_case(args.case_id,args.title,args.examiner,args.notes)}")
        elif args.cmd == "case-list":
            emit([dict(zip(["case_id","title","examiner","created_at"],r)) for r in list_cases()])
        elif args.cmd == "evidence-add":
            eid,size,hashes = add_evidence(args.case_id,args.path)
            emit({"evidence_id":eid,"size":size,"hashes":hashes,"note":"Source was registered, not copied or modified."})
        elif args.cmd == "evidence-list":
            emit([dict(r) for r in get_evidence(args.case_id)])
        elif args.cmd == "evidence-verify":
            emit(verify_evidence(args.case_id,args.evidence_id))
        elif args.cmd == "inventory":
            results,errors = inventory(args.case_id,args.path,args.limit)
            emit({"files":len(results),"errors":errors,"items":results})
        elif args.cmd == "keyword-search":
            hits,scanned,skipped = keyword_search(args.case_id,args.path,args.terms)
            emit({"scanned":scanned,"skipped":skipped,"hits":hits})
        elif args.cmd == "browser-history":
            emit(browser_history(args.case_id,args.database))
        elif args.cmd == "disk-image-info":
            emit(disk_image_info(args.case_id,args.image))
        elif args.cmd == "report":
            print(f"Reports written to {export_report(args.case_id,args.out)}")
        elif args.cmd == "audit":
            with connect(args.case_id) as con: emit([dict(r) for r in con.execute("SELECT * FROM audit ORDER BY id")])
        elif args.cmd == "findings":
            with connect(args.case_id) as con: emit([dict(r) for r in con.execute("SELECT * FROM findings ORDER BY id")])
    except (ValueError, FileNotFoundError, FileExistsError, PermissionError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr); sys.exit(2)

if __name__ == "__main__":
    main()
