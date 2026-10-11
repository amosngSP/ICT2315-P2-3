"""Run the full experiment on Linux or Windows using the active Python environment.

Usage: python scripts/run_all.py [provider:model] [workers]
This rebuilds the dataset, detector and thresholds. Defaults to the simulated model.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", nargs="?", default="")
    parser.add_argument("workers", nargs="?", type=int, default=4)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    model = ["--model", args.model] if args.model else []
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}

    def run(*command: str, capture: bool = False) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "evidenceshield.cli", *command], cwd=root,
            env=env, check=True, text=True, encoding="utf-8", capture_output=capture,
        )

    run("dataset", "build")
    run("dataset", "verify")
    run("detector", "train")
    run("detector", "tune", "--write")
    result = run("detector", "eval", "--split", "test", capture=True)
    print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    (root / "models" / "detector_test.json").write_text(result.stdout, encoding="utf-8")
    for name in ("main", "ablation", "adaptive"):
        command = "ablation" if name == "ablation" else "run"
        split = ["--split", "adaptive"] if name == "adaptive" else []
        run("experiment", command, *model, "--workers", str(args.workers), "--out", f"runs/{name}", *split)
    run("tamper-test")
    for name in ("main", "ablation", "adaptive"):
        run("experiment", "report", "--run", f"runs/{name}")
    print("Done. Open runs/main/report/results.md")


if __name__ == "__main__":
    main()
