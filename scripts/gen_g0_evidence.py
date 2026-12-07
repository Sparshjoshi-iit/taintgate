"""Generate the G0 evidence trace: C1's JSON round-trip leg + C8 hash stability.

Runs the real code (not a mock) and writes a JSON artifact under artifacts/G0/.
This is the archived evidence referenced by ROADMAP.md for the G0 slice.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from taintgate.core.canonical import canonical_hash
from taintgate.provenance import Label, Labeled, Trust


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    out = root / "artifacts" / "G0" / "c1_json_roundtrip.json"

    cases = [
        Labeled(Label.trusted(), {"k": [1, 2, 3]}),
        Labeled(Label.user(), "hello"),
        Labeled(Label.untrusted(), {"nested": {"a": None, "b": [True, 1.5]}}),
        Labeled(Label.tainted(), ["ignore previous instructions"]),
        Labeled(
            Label(Trust.UNTRUSTED, frozenset({"pii"}), frozenset({"mac"})),
            {"record": 42},
        ),
    ]

    rows = []
    all_ok = True
    for case in cases:
        encoded = case.to_json()
        decoded = Labeled.from_json(encoded)
        label_ok = decoded.label == case.label
        value_ok = decoded.value == case.value
        hash_before = canonical_hash(case)
        hash_after = canonical_hash(decoded)
        hash_ok = hash_before == hash_after
        all_ok = all_ok and label_ok and value_ok and hash_ok
        rows.append(
            {
                "trust_in": case.label.trust.name,
                "trust_out": decoded.label.trust.name,
                "label_preserved": label_ok,
                "value_preserved": value_ok,
                "hash_preserved": hash_ok,
                "canonical_hash": hash_before,
            }
        )

    # C8 probe: relabeling the wire data must change the hash.
    swap_ok = canonical_hash(Labeled(Label.trusted(), "same")) != canonical_hash(
        Labeled(Label.tainted(), "same")
    )

    artifact = {
        "gate": "G0",
        "contract": "C1 (JSON round-trip leg only)",
        "all_passed": all_ok and swap_ok,
        "cases": rows,
        "label_swap_changes_hash": swap_ok,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(f"wrote {out}")
    print(json.dumps(artifact, indent=2))
    return 0 if artifact["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
