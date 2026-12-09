"""Check that both UI languages can render every resource and format argument."""
from collections import Counter
import json
from pathlib import Path
import re


source = Path(__file__).resolve().parents[1] / "src" / "peerblock"
english = (source / "pb.rc").read_text(encoding="cp1252").replace("\\\n", "")
japanese = (source / "lang/ja.rc2").read_text(encoding="utf-8")
labels = (source / "lang/ja_labels.inc").read_text(encoding="utf-8")


def resources(text):
    return dict(re.findall(r'^\s*(IDS_\w+)\s+"((?:[^"\n]|"")*)"\s*$', text, re.M))


def arguments(text):
    return Counter(re.findall(r"%\d+%|%%", text))


en, ja = resources(english), resources(japanese)
assert en and en.keys() == ja.keys(), en.keys() ^ ja.keys()
for key in en:
    assert ja[key] and arguments(en[key]) == arguments(ja[key]), key

quoted = r'("(?:[^"\\]|\\.)*")'
entries = [(json.loads(a), json.loads(b)) for a, b in re.findall(r"\{L" + quoted + r", L" + quoted + "}", labels)]
catalog = dict(entries)
assert len(catalog) == len(entries), "Duplicate English caption"
for key, value in entries:
    assert value and arguments(key) == arguments(value), key

# Inspect the same captions the native UI binds before it inserts application data.
captions = re.findall(r'^\s*(?:CAPTION|CONTROL|[CLR]TEXT|(?:DEF)?PUSHBUTTON|GROUPBOX|MENUITEM|POPUP)\s+"((?:[^"\n]|"")*)"', english, re.M)
missing = {s.replace('""', '"') for s in captions if s} - catalog.keys()
assert not missing, missing
print(f"Verified {len(en)} string resources and {len(catalog)} English/Japanese captions and messages")
