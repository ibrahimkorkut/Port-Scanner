from __future__ import annotations

import csv
import json
from dataclasses import asdict
from typing import Iterable, TextIO

from .scanner import PortResult


def export_results_json(results: Iterable[PortResult], fp: TextIO) -> None:
    data = [asdict(r) for r in results]
    json.dump(data, fp, indent=2, ensure_ascii=False)
    fp.write("\n")


def export_results_csv(results: Iterable[PortResult], fp: TextIO) -> None:
    fieldnames = ["host", "port", "proto", "state", "service", "banner", "rtt_ms", "error"]
    w = csv.DictWriter(fp, fieldnames=fieldnames)
    w.writeheader()
    for r in results:
        d = asdict(r)
        w.writerow({k: d.get(k, "") for k in fieldnames})
