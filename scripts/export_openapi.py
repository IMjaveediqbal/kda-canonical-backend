"""Write the API contract generated from the code to docs/api/openapi.json.

Run this after changing any route or schema, and commit the result:

    python scripts/export_openapi.py

tests/test_openapi_contract.py fails in CI when the committed file is out of date, so the
contract that the Android app, the website and the admin panel build against always matches
the running backend.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "docs" / "api" / "openapi.json"


def render_contract() -> str:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from app.main import app

    return json.dumps(app.openapi(), indent=2, ensure_ascii=False) + "\n"


def main() -> None:
    CONTRACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONTRACT_PATH.write_text(render_contract(), encoding="utf-8")
    print(f"Wrote {CONTRACT_PATH.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
