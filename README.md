# PyForensic CLI

A Linux-first, terminal-based digital forensics investigation toolkit inspired by Autopsy. It is a practical starter framework built with Python 3.10+ and the standard library.

## Included modules

- Case creation and listing (SQLite case database)
- Evidence registration with SHA-256 and MD5 baseline hashes
- Evidence integrity verification
- Recursive file inventory with timestamps, permissions, MIME guesses and SHA-256
- Keyword searching of small text files (binary files are skipped)
- Chromium History and Firefox `places.sqlite` parsing
- Disk image hashing and optional `mmls` / `img_stat` integration from The Sleuth Kit
- Audit trail and findings database
- JSON, HTML and CSV report export

## Architecture

```text
pyforensic-cli/
├── pyforensic/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py       # argparse terminal interface
│   └── core.py      # case DB, evidence, analysis and reporting
├── install.sh
├── pyproject.toml
└── README.md
```

Case databases and audit records are stored under `~/.pyforensic/cases/<case-id>/`.

## Installation (Ubuntu / Kali / Debian)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip sleuthkit
unzip pyforensic-cli.zip
cd pyforensic-cli
chmod +x install.sh
./install.sh
source .venv/bin/activate
pyforensic --help
```

The Sleuth Kit package is optional; it enables partition-layout and image-statistics commands. The core tool does not require root.

## Quick start

```bash
# Create a case
pyforensic case-create CASE-001 --title "Incident 001" --examiner "Investigator" --notes "Authorized lab examination"

# Register an evidence file. This records its path and baseline hashes; it does NOT copy or modify the source.
pyforensic evidence-add CASE-001 /evidence/disk.dd

# Verify evidence has not changed since registration
pyforensic evidence-verify CASE-001 1

# Inspect a disk image; uses mmls/img_stat if The Sleuth Kit is installed
pyforensic disk-image-info CASE-001 /evidence/disk.dd

# Inventory an extracted evidence directory
pyforensic inventory CASE-001 /evidence/extracted --limit 20000

# Search text files for keywords
pyforensic keyword-search CASE-001 /evidence/extracted password admin confidential

# Parse browser history (use a forensic copy of the database)
pyforensic browser-history CASE-001 "/evidence/profile/History"

# Review results
pyforensic findings CASE-001
pyforensic audit CASE-001

# Export reports
pyforensic report CASE-001 --out ./reports
```

## Forensic handling notes

1. Work from a verified forensic image or a verified working copy. Do not point analysis at a live system when preservation matters.
2. `evidence-add` records a source path and hashes; it does not acquire, image, or preserve the source. The source must remain available at the same path for later verification.
3. Use hardware write blockers for physical media acquisition. This application does not provide write blocking or forensic acquisition.
4. Inventory and keyword search do not follow directory symlinks. Keyword search only scans files up to 5 MiB and skips likely binary files.
5. Browser parsing copies the SQLite database to a temporary directory before querying it. For best results, supply a consistent forensic copy including relevant SQLite WAL files when present.
6. File timestamps are reported as filesystem metadata. Their interpretation varies by filesystem and should not be treated as proof of user activity.
7. Hashes establish byte-level identity at the time of calculation, not authenticity or provenance.
8. Maintain a separate evidence transfer log, examiner notes, acquisition details, device identifiers, time-zone assumptions, and validated chain-of-custody documentation.

## Limitations / next engineering milestones

This is a functional starter tool, not a complete replacement for Autopsy. It does not currently parse E01 internally, reconstruct deleted filesystem entries, carve unallocated space, parse every filesystem, or perform memory forensics. For partition and filesystem analysis, integrate and validate The Sleuth Kit tools (`mmls`, `fls`, `icat`, `tsk_recover`) against known test images. Add EWF support with `libewf`/`ewf-tools` where required. Always validate results independently before using them in a formal report.

## Safe testing

Create a disposable test folder and files:

```bash
mkdir -p /tmp/forensic-lab
printf 'sample password artifact\\n' > /tmp/forensic-lab/notes.txt
pyforensic case-create LAB-001 --title "Training lab" --examiner "Student"
pyforensic inventory LAB-001 /tmp/forensic-lab
pyforensic keyword-search LAB-001 /tmp/forensic-lab password
pyforensic report LAB-001 --out /tmp/forensic-report
```

Use only evidence you own or are explicitly authorized to examine.
