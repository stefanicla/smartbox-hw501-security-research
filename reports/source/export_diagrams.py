#!/usr/bin/env python3
"""Export the inline SVG diagrams used by the accessible PDF.

The diagram source is `reports/source/diagrams.py`. The exported files are
public assets; they contain no private paths or key material.

Usage:
    python3 reports/source/export_diagrams.py
"""

from __future__ import annotations

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = pathlib.Path(__file__).resolve().parent / "diagrams.py"
OUT = ROOT / "assets" / "diagrams"

DIAGRAMS = {
    "system-context.svg": "system_context",
    "partition-map.svg": "partition_map",
    "software-components.svg": "software_components",
    "boot-chain.svg": "boot_flow",
    "update-flow.svg": "update_flow",
    "getlogs-injection.svg": "injection_flow",
    "external-communications.svg": "external_comms",
    "risk-matrix.svg": "risk_matrix",
    "research-workflow.svg": "methodology_steps",
}


def main() -> int:
    spec = importlib.util.spec_from_file_location("sbx_diagrams", SOURCE)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {SOURCE}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    OUT.mkdir(parents=True, exist_ok=True)
    for filename, function_name in DIAGRAMS.items():
        function = getattr(module, function_name)
        svg = function()
        if not svg.lstrip().startswith("<svg"):
            raise SystemExit(f"{function_name} did not return an SVG")
        (OUT / filename).write_text(svg + "\n", encoding="utf-8")
        print("wrote", OUT / filename)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
