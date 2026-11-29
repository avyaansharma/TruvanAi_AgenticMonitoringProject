"""Run Alembic database migrations (`alembic upgrade head`)."""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from alembic import command
from alembic.config import Config

from backend.config import get_settings
from backend.db.database import normalize_database_url


def main() -> None:
    settings = get_settings()
    url = normalize_database_url(settings.database_url)
    if not url:
        raise SystemExit("DATABASE_URL is not configured. Set DATABASE_URL in .env or environment.")
    alembic_cfg = Config(str(REPO_ROOT / "alembic.ini"))
    alembic_cfg.attributes["database_url"] = url
    command.upgrade(alembic_cfg, "head")
    print("Alembic migrations applied successfully (head).")


if __name__ == "__main__":
    main()
