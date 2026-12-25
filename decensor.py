#!/usr/bin/env python3
"""
Drop-in CLI & library alias for PDFWitness (`pdfwitness.py`).
Supports both modern `pdfwitness` flags and legacy `decensor.py <input.pdf> [output_unmasked.pdf]` positional invocation.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional, Sequence

import pdfwitness
from pdfwitness import (  # noqa: F401
    VERSION,
    audit_pdf,
    carve_eof_revisions,
    correlate_case_bundle,
    export_unmasked_inspection_copy,
    mask_gdpr_preview,
    true_destructive_redact_and_scrub,
)


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_args: List[str] = list(sys.argv[1:] if argv is None else argv)
    for flag in ("-i", "--input"):
        if flag in raw_args:
            idx = raw_args.index(flag)
            if idx + 1 < len(raw_args):
                src = raw_args[idx + 1]
                del raw_args[idx:idx + 2]
                raw_args.insert(0, src)
                if "-o" in raw_args or "--output" in raw_args:
                    raw_args = ["--unmask" if a in ("-o", "--output") else a for a in raw_args]
                if "--fail-on" not in raw_args:
                    raw_args.extend(["--fail-on", "none"])
                break
    # Legacy 2-arg drop-in compatibility: `python decensor.py input.pdf unmasked_out.pdf`
    if (
        len(raw_args) == 2
        and not raw_args[0].startswith("-")
        and not raw_args[1].startswith("-")
        and Path(raw_args[0]).is_file()
        and not Path(raw_args[1]).exists()
        and raw_args[1].lower().endswith(".pdf")
    ):
        return pdfwitness.main([raw_args[0], "--unmask", raw_args[1], "--fail-on", "none"])
    return pdfwitness.main(raw_args)


if __name__ == "__main__":
    sys.exit(main())
