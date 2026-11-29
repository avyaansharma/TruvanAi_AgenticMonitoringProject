"""CLI entrypoint to provision/update the TruvanAI AWS EventBridge AI governance rule."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.aws.eventbridge_trigger import ensure_eventbridge_rule
from backend.config import get_settings


def main() -> None:
    settings = get_settings()
    result = ensure_eventbridge_rule(settings)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
