"""CLI entrypoint to tear down TruvanAI seeded mock AI workloads from AWS."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.aws.teardown import teardown_aws_estate
from backend.config import get_settings


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tear down TruvanAI seeded mock AI workloads from AWS."
    )
    parser.add_argument(
        "--yes-delete-demo-resources",
        action="store_true",
        help="Required confirmation flag to delete TruvanAI-Demo tagged AWS resources.",
    )
    args = parser.parse_args()
    if not args.yes_delete_demo_resources:
        print(
            "Refusing to tear down AWS resources without --yes-delete-demo-resources.",
            file=sys.stderr,
        )
        sys.exit(1)

    settings = get_settings()
    result = teardown_aws_estate(settings)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
