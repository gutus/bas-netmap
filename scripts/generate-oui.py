#!/usr/bin/env python3
"""Regenerate the offline IEEE OUI (MA-L) lookup table for BAS NetMap.

Source (authoritative IEEE Registration Authority registry):
    https://standards-oui.ieee.org/oui/oui.csv

Usage:
    python3 scripts/generate-oui.py              # download from IEEE, regenerate
    python3 scripts/generate-oui.py --input oui.csv   # regenerate from a local copy
    python3 scripts/generate-oui.py --date 2026-12-25 # override retrieval date in header

Output:
    src-tauri/src/modules/oui_data.rs

The generated Rust file is a compact, sorted, deduplicated static table
(`OUI_TABLE: &[(u32, &str)]`, 24-bit prefix integer -> organization name)
suitable for binary search. BAS NetMap itself never needs internet access
for OUI lookup; only this regeneration step does.

Notes:
- Only MA-L (24-bit OUI) assignments are included.
- A handful of prefixes are listed by IEEE under more than one
  organization; those names are merged into one entry joined by " / "
  so every prefix key stays unique for binary search.
- Organization names are whitespace-normalized (runs of spaces collapsed,
  ends trimmed) but otherwise reproduced as registered.
- Entries IEEE lists as "Private" are kept as-is.
"""

from __future__ import annotations

import argparse
import csv
import io
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

SOURCE_URL = "https://standards-oui.ieee.org/oui/oui.csv"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "src-tauri" / "src" / "modules" / "oui_data.rs"
ASSIGNMENT_RE = re.compile(r"^[0-9A-Fa-f]{6}$")


def fetch_csv() -> str:
    request = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "BAS-NetMap OUI generator (offline lookup data)"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read().decode("utf-8", errors="replace")


def rust_escape(text: str) -> str:
    out = []
    for ch in text:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u{%x}" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def parse(csv_text: str) -> tuple[list[tuple[int, str]], int, int]:
    """Return (sorted unique entries, source row count, merged duplicate count)."""
    reader = csv.DictReader(io.StringIO(csv_text))
    expected = {"Registry", "Assignment", "Organization Name"}
    if reader.fieldnames is None or not expected.issubset(set(reader.fieldnames)):
        raise SystemExit(f"Unexpected CSV header: {reader.fieldnames!r}")

    names_by_prefix: dict[int, list[str]] = {}
    rows = 0
    for row in reader:
        if (row.get("Registry") or "").strip() != "MA-L":
            continue
        assignment = (row.get("Assignment") or "").strip()
        if not ASSIGNMENT_RE.match(assignment):
            continue
        name = " ".join((row.get("Organization Name") or "").split())
        if not name:
            continue
        rows += 1
        prefix = int(assignment, 16)
        names = names_by_prefix.setdefault(prefix, [])
        if name not in names:
            names.append(name)

    entries = sorted(
        (prefix, " / ".join(names)) for prefix, names in names_by_prefix.items()
    )
    merged = rows - len(entries)
    return entries, rows, merged


def render(entries: list[tuple[int, str]], rows: int, merged: int, retrieved: str) -> str:
    lines = [
        "//! Offline IEEE OUI (MA-L) vendor lookup table — GENERATED FILE.",
        "//!",
        "//! Do not edit by hand. Regenerate with:",
        "//!     python3 scripts/generate-oui.py",
        "//!",
        f"//! Source: IEEE Registration Authority, MA-L registry (oui.csv)",
        f"//!         {SOURCE_URL}",
        f"//! Retrieved: {retrieved}",
        f"//! Source rows: {rows} MA-L assignments; {len(entries)} unique 24-bit",
        f"//! prefixes after deduplication ({merged} duplicate assignment(s) for an",
        "//! already-listed prefix were merged into that prefix's entry, names",
        "//! joined by \" / \", so every key stays unique).",
        "//!",
        "//! Organization names are reproduced as registered by IEEE",
        "//! (whitespace-normalized only); entries IEEE lists as \"Private\" are",
        "//! kept as-is. No runtime internet access is needed or used.",
        "",
        "/// Sorted by 24-bit OUI prefix integer (first three MAC octets,",
        "/// e.g. MAC `00:11:00:xx:xx:xx` -> `0x001100`), so lookups can",
        "/// binary-search. Value is the IEEE-registered organization name.",
        "#[rustfmt::skip]",
        "pub static OUI_TABLE: &[(u32, &str)] = &[",
    ]
    for prefix, name in entries:
        lines.append(f'    (0x{prefix:06X}, "{rust_escape(name)}"),')
    lines += [
        "];",
        "",
        "/// Number of unique OUI prefixes in [`OUI_TABLE`].",
        f"pub const OUI_ENTRY_COUNT: usize = {len(entries)};",
        "",
        "/// Look up the IEEE-registered organization for a 24-bit OUI prefix",
        "/// (e.g. `0x001100`). Returns `None` for an unregistered prefix.",
        "/// Only the low 24 bits of `prefix` are used.",
        "pub fn lookup_oui(prefix: u32) -> Option<&'static str> {",
        "    let prefix = prefix & 0x00FF_FFFF;",
        "    OUI_TABLE",
        "        .binary_search_by_key(&prefix, |&(key, _)| key)",
        "        .ok()",
        "        .map(|index| OUI_TABLE[index].1)",
        "}",
        "",
        "/// Look up the IEEE-registered organization for the first three",
        "/// octets of a MAC address. Returns `None` for an unregistered OUI.",
        "pub fn lookup_mac_octets(first: u8, second: u8, third: u8) -> Option<&'static str> {",
        "    lookup_oui(((first as u32) << 16) | ((second as u32) << 8) | third as u32)",
        "}",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, help="local oui.csv instead of downloading")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--date",
        default=date.today().isoformat(),
        help="retrieval date (YYYY-MM-DD) written into the file header",
    )
    args = parser.parse_args(argv)

    csv_text = (
        args.input.read_text(encoding="utf-8", errors="replace")
        if args.input
        else fetch_csv()
    )
    entries, rows, merged = parse(csv_text)
    if len(entries) < 10_000:
        raise SystemExit(f"Refusing to write suspiciously small table: {len(entries)} entries")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(entries, rows, merged, args.date), encoding="utf-8")
    print(
        f"Wrote {args.output}: {len(entries)} entries "
        f"from {rows} MA-L rows ({merged} duplicates merged), "
        f"{args.output.stat().st_size} bytes"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
