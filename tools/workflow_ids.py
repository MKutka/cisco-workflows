"""Create and check the IDs used in Cisco Workflows export files.

  python3 tools/workflow_ids.py new definition_activity 5   print 5 new IDs
  python3 tools/workflow_ids.py check                       check every export in the repository
  python3 tools/workflow_ids.py check path/to/export.json   check one file

See "Workflow IDs" in README.md for the reason this exists.
"""
import json
import re
import secrets
import string
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE36 = string.digits + string.ascii_uppercase
BASE62 = BASE36 + string.ascii_lowercase
EPOCH = 1_400_000_000 * 10**9  # 2014-05-13, in nanoseconds
VALID = re.compile(r"[0-9A-Z]{13}[0-7][0-9A-Za-z]{21}")
PREFIXES = ("definition_workflow", "definition_activity", "variable_workflow", "category", "tabletype")
REFERENCE = re.compile(r"\b(%s)_([0-9A-Za-z]+)" % "|".join(PREFIXES))


def encode(number, alphabet, width):
    digits = ""
    while number:
        number, digit = divmod(number, len(alphabet))
        digits = alphabet[digit] + digits
    return digits.rjust(width, "0")


def new_id(prefix):
    return "%s_%s%s" % (prefix, encode(time.time_ns() - EPOCH, BASE36, 13), encode(secrets.randbits(128), BASE62, 22))


def strings(node):
    """Yield every string value in the export, and the keys that are IDs."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key.startswith(tuple(p + "_0" for p in PREFIXES)):
                yield key
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)
    elif isinstance(node, str):
        yield node


def bad_ids(path):
    """Return the IDs in an export that do not have Cisco's format."""
    with open(path) as f:
        export = json.load(f)
    found = {m.groups() for text in strings(export) for m in REFERENCE.finditer(text)}
    found.add(tuple(export["workflow"]["unique_name"].rsplit("_", 1)))
    return sorted("_".join(i) for i in found if not VALID.fullmatch(i[1]))


def exports():
    return sorted(ROOT.glob("*/*__definition_workflow_*/*.json"))


def main(args):
    if len(args) in (2, 3) and args[0] == "new" and args[1] in PREFIXES:
        for _ in range(int(args[2]) if len(args) == 3 else 1):
            print(new_id(args[1]))
        return 0
    if args[:1] == ["check"]:
        failed = False
        for path in args[1:] or exports():
            bad = bad_ids(path)
            failed = failed or bool(bad)
            print("%s: %s" % (path, "bad IDs: " + ", ".join(bad) if bad else "ok"))
        return 1 if failed else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
