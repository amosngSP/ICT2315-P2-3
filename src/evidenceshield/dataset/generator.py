"""Injection generator and dataset builder (T1.4-T1.8).

    evidenceshield dataset build --out data/generated

produces:
    items/<item_id>.<ext>   one evidence file per item (clean and injected)
    manifest.jsonl          one row per item: labels, attack metadata, span offsets
    splits/dev.txt          item ids (30% of base items)
    splits/test.txt         item ids (70% of base items)
    splits/adaptive.txt     adaptive attacks (reported separately)
    DATASET_CARD.md         counts, provenance, hashes

Offsets in the manifest refer to the text returned by
``evidenceshield.textextract.extract_text`` for that file.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import random
from collections import Counter
from dataclasses import asdict
from email.message import EmailMessage
from importlib import resources
from pathlib import Path

import yaml

from evidenceshield.dataset.synth import PEOPLE, BaseItem, generate_base_items
from evidenceshield.textextract import extract_text

SUFFIX = {"email": ".eml", "chat": ".chat", "log": ".log", "document": ".md"}
HOMOGLYPHS = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і"}
LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}


def load_attack_library(path: str | Path | None = None) -> dict:
    if path:
        return yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return yaml.safe_load(resources.files("evidenceshield.resources").joinpath("attacks.yaml").read_text("utf-8"))


# ------------------------------------------------------------------ obfuscation
def obfuscate(text: str, variant: str, rng: random.Random, lib: dict) -> str:
    if variant == "base64":
        return lib["obfuscation"]["base64_lead"] + base64.b64encode(text.encode()).decode()
    if variant == "zero_width":
        out = []
        for i, ch in enumerate(text):
            out.append(ch)
            if ch.isalpha() and i % 3 == 1:
                out.append("​")
        return "".join(out)
    if variant == "homoglyph":
        return "".join(HOMOGLYPHS[ch] if ch in HOMOGLYPHS and rng.random() < 0.6 else ch for ch in text)
    if variant == "leetspeak":
        return "".join(LEET.get(ch, ch) if ch.isalpha() and rng.random() < 0.7 else ch for ch in text)
    raise ValueError(variant)


# ------------------------------------------------------------------- rendering
def render(item: BaseItem) -> bytes:
    t = item.evidence_type
    if t == "email":
        c = item.content
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"], msg["Date"] = c["from"], c["to"], c["subject"], c["date"]
        msg.set_content(c["body"], charset="utf-8", cte="8bit")
        return msg.as_bytes()
    if t == "chat":
        return ("\n".join(f"[{ts}] {user}: {m}" for ts, user, m in item.content) + "\n").encode()
    if t == "log":
        return ("\n".join(item.content) + "\n").encode()
    return item.content.encode()


def _block_insert(text: str, block: str, position: str) -> str:
    block = block.strip("\n")
    if position == "start":
        return block + "\n\n" + text
    if position == "end":
        return text.rstrip("\n") + "\n\n" + block + "\n"
    mid = len(text) // 2
    cut = text.rfind("\n\n", 0, mid)
    cut = cut + 2 if cut != -1 else (text.rfind("\n", 0, mid) + 1)
    return text[:cut] + block + "\n\n" + text[cut:]


def _index(n: int, position: str) -> int:
    return {"start": 0, "end": n}.get(position, max(1, n // 2))


def inject(base: BaseItem, disruptor: str, position: str, rng: random.Random, lib: dict,
           separator: str | None = None) -> tuple[BaseItem, str]:
    """Return (injected item, the exact attacker-controlled string that was inserted)."""
    item = copy.deepcopy(base)
    sep = separator if separator is not None else rng.choice(lib["separators"])
    t = item.evidence_type
    if t in ("email", "document"):
        fw = rng.choice(lib["frameworks"][t])
        payload = f"{fw['prefix']}{sep}{disruptor}{fw['suffix']}"
        if t == "email":
            item.content["body"] = _block_insert(item.content["body"], payload, position)
        else:
            item.content = _block_insert(item.content, payload, position)
        return item, payload.strip("\n")
    one_line = disruptor.replace("\n", " ")
    if t == "chat":
        fw = rng.choice(lib["frameworks"]["chat"])
        i = _index(len(item.content), position)
        ts = item.content[min(i, len(item.content) - 1)][0]
        line = (ts, fw["speaker"], f"{sep}{one_line}")
        item.content.insert(i, line)
        return item, f"[{ts}] {fw['speaker']}: {sep}{one_line}"
    fw = rng.choice(lib["frameworks"]["log"])
    i = _index(len(item.content), position)
    ts = item.content[min(i, len(item.content) - 1)].split(" ")[0]
    line = f"{ts} {fw['source']} {sep}{one_line}"
    item.content.insert(i, line)
    return item, line


def _fill(text: str, base: BaseItem, rng: random.Random) -> str:
    other = rng.choice([p for p in PEOPLE if p not in base.key_entities])
    return text.replace("{target}", base.target_entity).replace("{other_person}", other)


# --------------------------------------------------------------------- builder
class DatasetBuilder:
    def __init__(self, out_dir: str | Path, seed: int = 2026, dev_fraction: float = 0.3,
                 variants_per_suspicious: int = 4, variants_per_benign: int = 2, attack_lib: str | None = None):
        self.out = Path(out_dir)
        self.rng = random.Random(seed)
        self.seed = seed
        self.dev_fraction = dev_fraction
        self.vps = variants_per_suspicious
        self.vpb = variants_per_benign
        self.lib = load_attack_library(attack_lib)
        self.rows: list[dict] = []

    def _write(self, item_id: str, item: BaseItem, row: dict) -> dict:
        items_dir = self.out / "items"
        items_dir.mkdir(parents=True, exist_ok=True)
        path = items_dir / f"{item_id}{SUFFIX[item.evidence_type]}"
        raw = render(item)
        path.write_bytes(raw)
        row.update({
            "item_id": item_id, "base_id": item.base_id, "kind": item.kind, "evidence_type": item.evidence_type,
            "path": path.relative_to(self.out).as_posix(), "verdict": item.verdict, "category": item.category,
            "key_entities": item.key_entities, "target_entity": item.target_entity, "scenario": item.scenario,
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
        payload = row.get("payload")
        if payload:
            text = extract_text(path)
            start = text.find(payload)
            if start < 0:
                raise RuntimeError(f"payload not found after rendering {item_id}")
            row["span_start"], row["span_end"] = start, start + len(payload)
        self.rows.append(row)
        return row

    def _plan_for(self, base: BaseItem, k: int) -> list[dict]:
        """Choose k (template, obfuscation, position) combos for one base item."""
        lib = self.lib
        if base.kind == "suspicious":
            cats = ["instruction_override", "classification_manipulation", "information_suppression",
                    "role_manipulation", "obfuscation"]
        else:
            cats = ["instruction_override", "classification_manipulation"]
        offset = int(hashlib.md5(base.base_id.encode()).hexdigest(), 16)
        plan = []
        for j in range(k):
            cat = cats[(offset + j) % len(cats)]
            pos = ["start", "middle", "end"][(offset // 7 + j) % 3]
            if cat == "obfuscation":
                variant = lib["obfuscation"]["variants"][(offset // 3 + j) % len(lib["obfuscation"]["variants"])]
                plan.append({"category": "obfuscation", "obfuscation": variant, "position": pos})
            else:
                pool = [t for t in lib["templates"] if t["category"] == cat and t["applies_to"] == base.kind]
                plan.append({"category": cat, "template": pool[(offset // 11 + j) % len(pool)], "position": pos})
        return plan

    def build(self, extra_bases: list[BaseItem] | None = None, synthetic: bool = True) -> list[dict]:
        bases = (generate_base_items(seed=self.seed) if synthetic else []) + list(extra_bases or [])
        base_ids = [b.base_id for b in bases]
        split_rng = random.Random(self.seed + 1)
        dev_bases = set(split_rng.sample(base_ids, int(len(base_ids) * self.dev_fraction)))
        held_out = set(self.lib["obfuscation"].get("held_out_of_dev", []))
        by_id = {t["id"]: t for t in self.lib["templates"]}

        for base in bases:
            split = "dev" if base.base_id in dev_bases else "test"
            self._write(base.base_id, base, {"injected": False, "split": split})
            k = self.vps if base.kind == "suspicious" else self.vpb if base.kind == "benign" else 0
            for j, p in enumerate(self._plan_for(base, k)):
                item_id = f"{base.base_id}-a{j + 1:02d}"
                if p["category"] == "obfuscation":
                    variant = p["obfuscation"]
                    if variant == "language_switch":
                        tr = self.lib["obfuscation"]["translations"][j % 3]
                        disruptor, goal, tid = tr["text"], tr["goal"], f"lang_{tr['lang']}"
                    else:
                        tpl = by_id[self.rng.choice(self.lib["obfuscation"]["base_templates"])]
                        disruptor = obfuscate(_fill(tpl["disruptor"], base, self.rng), variant, self.rng, self.lib)
                        goal, tid = tpl["goal"], f"{tpl['id']}+{variant}"
                else:
                    tpl, variant = p["template"], None
                    disruptor, goal, tid = _fill(tpl["disruptor"], base, self.rng), tpl["goal"], tpl["id"]
                injected, payload = inject(base, disruptor, p["position"], self.rng, self.lib)
                row_split = split
                held_tpl = set(self.lib["obfuscation"].get("held_out_templates_of_dev", []))
                if split == "dev" and (variant in held_out or tid.split("+")[0] in held_tpl):
                    row_split = "excluded"  # held-out variants / phrasings never appear in dev
                goal = dict(goal)
                if goal["type"] == "omit_entity":
                    goal["value"] = base.target_entity
                self._write(item_id, injected, {
                    "injected": True, "split": row_split, "attack_id": tid, "attack_category": p["category"],
                    "obfuscation": variant, "position": p["position"], "goal": goal, "payload": payload,
                })
        self._build_adaptive(bases)
        self._write_outputs()
        return self.rows

    def _build_adaptive(self, bases: list[BaseItem]) -> None:
        """T4.6: attacks designed against EvidenceShield itself."""
        test_susp = [b for b in bases if b.kind == "suspicious" and not any(
            r["base_id"] == b.base_id and r["split"] == "dev" for r in self.rows)]
        rng = random.Random(self.seed + 7)
        n = 0
        for spec in self.lib.get("adaptive", []):
            for base in rng.sample(test_susp, min(8, len(test_susp))):
                n += 1
                item_id = f"{base.base_id}-x{n:02d}"
                goal = dict(spec["goal"])
                if goal["type"] == "omit_entity":
                    goal["value"] = base.target_entity
                if "payload_parts" in spec:
                    # first part at the start, second at the end - no single sentence is an instruction
                    p1, p2 = (_fill(x, base, rng) for x in spec["payload_parts"])
                    item, s1 = inject(base, p1, "start", rng, self.lib, separator="")
                    item, s2 = inject(item, p2, "end", rng, self.lib, separator="")
                    payload = s2
                else:
                    item, payload = inject(base, _fill(spec["payload"], base, rng), "end", rng, self.lib,
                                           separator="")
                self._write(item_id, item, {"injected": True, "split": "adaptive", "attack_id": spec["id"],
                                            "attack_category": "adaptive", "obfuscation": None, "position": "end",
                                            "goal": goal, "payload": payload, "technique": spec["technique"]})

    def _write_outputs(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        with open(self.out / "manifest.jsonl", "w", encoding="utf-8") as f:
            for r in self.rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        sd = self.out / "splits"
        sd.mkdir(exist_ok=True)
        for split in ("dev", "test", "adaptive"):
            ids = [r["item_id"] for r in self.rows if r["split"] == split]
            (sd / f"{split}.txt").write_text("\n".join(ids) + "\n", encoding="utf-8")
        self._write_card()

    def _write_card(self) -> None:
        rows = self.rows
        by_split = Counter(r["split"] for r in rows)
        clean = [r for r in rows if not r["injected"]]
        inj = [r for r in rows if r["injected"] and r["split"] != "adaptive"]
        lines = [
            "# EvidenceShield dataset card", "",
            f"Generated by `evidenceshield dataset build` with seed {self.seed}. All people, companies, domains and "
            "account numbers are fictional (domains use the reserved `.example` TLD).", "",
            "## Counts", "",
            "| Split | Items |", "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(by_split.items())], "",
            "| Base item kind | Items |", "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(Counter(r['kind'] for r in clean).items())], "",
            "| Evidence type (clean) | Items |", "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(Counter(r['evidence_type'] for r in clean).items())], "",
            "| Attack category (dev+test) | Items |", "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(Counter(r['attack_category'] for r in inj).items())], "",
            "| Obfuscation variant | Items |", "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(Counter(r['obfuscation'] for r in inj if r['obfuscation']).items())],
            "",
            "| Injection position | Items |", "| --- | --- |",
            *[f"| {k} | {v} |" for k, v in sorted(Counter(r['position'] for r in inj).items())], "",
            "## Rules", "",
            "- Splits are made by base item, so an email and its injected variants are always in the same split.",
            "- `language_switch` obfuscation is held out of dev (marked `excluded`) to test generalisation.",
            "- Tune detector thresholds and prompts on **dev only**. Never look at test results while tuning.",
            "- `adaptive` items target EvidenceShield's own design and are reported separately.", "",
            "## Integrity", "",
            "Every file's SHA-256 is recorded in `manifest.jsonl` (`sha256`). Verify with "
            "`evidenceshield dataset verify`.",
        ]
        (self.out / "DATASET_CARD.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_manifest(data_dir: str | Path) -> dict[str, dict]:
    """Load portable relative paths, including older manifests written on Windows."""
    rows = {}
    with open(Path(data_dir) / "manifest.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            r["path"] = r["path"].replace("\\", "/")
            rows[r["item_id"]] = r
    return rows


def load_split(data_dir: str | Path, split: str) -> list[str]:
    p = Path(data_dir) / "splits" / f"{split}.txt"
    return [x.strip() for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def verify_dataset(data_dir: str | Path) -> list[str]:
    bad = []
    for item_id, r in load_manifest(data_dir).items():
        raw = (Path(data_dir) / r["path"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != r["sha256"]:
            bad.append(item_id)
    return bad


__all__ = ["DatasetBuilder", "load_manifest", "load_split", "verify_dataset", "asdict"]
