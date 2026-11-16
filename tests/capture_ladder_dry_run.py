#!/usr/bin/env python3
"""Capture the ladder's dry-run output for a given driftify.py.

Usage: python3 tests/capture_ladder_dry_run.py <driftify.py path> <out dir>

Writes <rung>-<os_id><os_major>.txt for every rung and OS below, with the
fields that vary between runs normalized, so two captures of different
driftify.py revisions can be compared with diff -r.

A bare UBI 9 image needs two packages first: git-core, because the ladder's
nonrpm step probes git even in a dry run, and diffutils, for diff -r:

    dnf install -y -q git-core diffutils
"""

import importlib.util
import io
import re
import shutil
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

RUNGS = ("minimal", "standard", "kitchen-sink")
TARGETS = (("rhel", 9), ("rhel", 10), ("fedora", 43))
ELAPSED_RE = re.compile(r"\d+m \d{2}s")
ELAPSED_PLACEHOLDER = "<elapsed>"


def _load(path):
    spec = importlib.util.spec_from_file_location("driftify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capture(module, rung, os_id, os_major, stamp_path, legacy_stamp_path):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_stamp = Path(tmp) / "driftify.stamp"
        tmp_legacy = Path(tmp) / "legacy-driftify.stamp"
        module.detect_os = lambda: (os_id, os_major)
        # An older driftify.py has no LEGACY_STAMP_PATH; setting it is harmless.
        module.STAMP_PATH = tmp_stamp
        module.LEGACY_STAMP_PATH = tmp_legacy
        buf = io.StringIO()
        with redirect_stdout(buf):
            module.Driftify(rung, dry_run=True, skip_sections=[], yes=True).run()
        text = buf.getvalue()
        text = text.replace(str(tmp_stamp), str(stamp_path))
        if legacy_stamp_path is not None:
            text = text.replace(str(tmp_legacy), str(legacy_stamp_path))
        return ELAPSED_RE.sub(ELAPSED_PLACEHOLDER, text)


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    module = _load(argv[1])
    out_dir = Path(argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    stamp_path = module.STAMP_PATH
    legacy_stamp_path = getattr(module, "LEGACY_STAMP_PATH", None)

    original_which = shutil.which
    shutil.which = lambda name: f"/usr/bin/{name}"
    try:
        for rung in RUNGS:
            for os_id, os_major in TARGETS:
                text = _capture(module, rung, os_id, os_major,
                                stamp_path, legacy_stamp_path)
                out = out_dir / f"{rung}-{os_id}{os_major}.txt"
                out.write_text(text)
    finally:
        shutil.which = original_which
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
