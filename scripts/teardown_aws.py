"""CLI entrypoint to tear down TruvanAI seeded mock AI workloads from AWS."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.aws.teardown import teardown_aws_estate
from backend.config import get_settings


def main() -> None:
    settings = get_settings()
    result = teardown_aws_estate(settings)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
