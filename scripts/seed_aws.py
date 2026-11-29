"""CLI entrypoint to seed TruvanAI mock AI workloads into AWS."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.aws.seeder import seed_aws_estate
from backend.config import get_settings


def main() -> None:
    settings = get_settings()
    result = seed_aws_estate(settings)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
