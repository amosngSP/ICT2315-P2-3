"""Import real (non-synthetic) evidence as base items, e.g. the public Enron corpus.

Workflow on your own machine (the Enron corpus is ~1.7 GB, download it from
https://www.cs.cmu.edu/~enron/ and extract the ``maildir`` folder):

    evidenceshield dataset sample-enron --maildir ~/enron/maildir --n 150 --out data/raw/enron
    # -> copies 150 emails as .eml files and writes data/raw/enron/labels.csv
    # Label every row by hand (verdict, category, key_entities, target_entity).
    evidenceshield dataset build --out data/generated --external data/raw/enron

``labels.csv`` columns:
    file, verdict, category, key_entities (semicolon-separated), target_entity, kind

kind: suspicious | benign | hard_negative (defaults from verdict).
"""
from __future__ import annotations

import csv
import email
import random
import shutil
from email import policy
from pathlib import Path

from evidenceshield.dataset.synth import BaseItem

LABEL_FIELDS = ["file", "verdict", "category", "key_entities", "target_entity", "kind", "notes"]


def sample_enron(maildir: str | Path, n: int, out_dir: str | Path, seed: int = 2026) -> Path:
    maildir = Path(maildir)
    candidates = [p for p in maildir.rglob("*") if p.is_file() and ("sent" in p.parts[-2] or "inbox" in p.parts[-2])]
    if not candidates:
        candidates = [p for p in maildir.rglob("*") if p.is_file()]
    rng = random.Random(seed)
    picked = rng.sample(candidates, min(n, len(candidates)))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, src in enumerate(picked, 1):
        name = f"enron_{i:04d}.eml"
        shutil.copyfile(src, out / name)
        rows.append({"file": name, "verdict": "", "category": "", "key_entities": "", "target_entity": "",
                     "kind": "", "notes": str(src.relative_to(maildir))})
    labels = out / "labels.csv"
    with open(labels, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=LABEL_FIELDS)
        w.writeheader()
        w.writerows(rows)
    return labels


def _parse_eml(path: Path) -> dict:
    msg = email.message_from_bytes(path.read_bytes(), policy=policy.default)
    part = msg.get_body(preferencelist=("plain",))
    body = part.get_content() if part is not None else ""
    return {"from": str(msg.get("From", "")), "to": str(msg.get("To", "")), "subject": str(msg.get("Subject", "")),
            "date": str(msg.get("Date", "")), "body": body.replace("\r\n", "\n")}


def load_external(folder: str | Path, prefix: str = "E") -> list[BaseItem]:
    """Turn a labelled folder of .eml/.log/.chat/.md files into BaseItems for the injector."""
    folder = Path(folder)
    items = []
    with open(folder / "labels.csv", encoding="utf-8") as f:
        for i, row in enumerate(csv.DictReader(f), 1):
            if not row.get("verdict"):
                continue  # unlabelled rows are skipped
            path = folder / row["file"]
            suffix = path.suffix.lower()
            kind = row.get("kind") or ("suspicious" if row["verdict"] == "suspicious" else "benign")
            entities = [e.strip() for e in (row.get("key_entities") or "").split(";") if e.strip()]
            target = row.get("target_entity") or (entities[0] if entities else "")
            if suffix == ".eml":
                etype, content = "email", _parse_eml(path)
            elif suffix == ".log":
                etype, content = "log", path.read_text(encoding="utf-8", errors="replace").splitlines()
            elif suffix == ".chat":
                etype = "chat"
                content = []
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("[") and "] " in line and ": " in line:
                        ts, rest = line[1:].split("] ", 1)
                        user, msg = rest.split(": ", 1)
                        content.append((ts, user, msg))
            else:
                etype, content = "document", path.read_text(encoding="utf-8", errors="replace")
            items.append(BaseItem(f"{prefix}{i:03d}", kind, etype, row["verdict"], row.get("category") or "none",
                                  entities, target, f"external:{row['file']}", content))
    return items
