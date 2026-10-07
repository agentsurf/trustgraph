"""Print "name<TAB>hash" for each canonical JSON vector. Used by audit-lint --vectors."""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from trustgraph_audit.canonical import CanonicalError, canonicalize, parse_json  # noqa: E402


def main() -> int:
    vectors = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    for v in vectors:
        try:
            form = canonicalize(parse_json(v["input"]))
        except CanonicalError:
            print(f"{v['name']}\tREFUSED")
            continue
        if not v.get("refused") and form.decode("utf-8") != v["canonical"]:
            print(f"{v['name']}\tWRONG-FORM")
            continue
        print(f"{v['name']}\t{hashlib.sha256(form).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
