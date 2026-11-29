"""CLI entrypoint to run the TruvanAI Agentic Observability Agent."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.agents.observability_agent import run_observability_agent
from backend.config import get_settings
from backend.db.database import build_engine, build_session_factory, ensure_postgres_database, init_db
from backend.telemetry.otel_exporter import create_tracer


def main() -> None:
    force_resummarize = "--force" in sys.argv or "--force-resummarize" in sys.argv
    settings = get_settings()
    if not settings.database_url.strip():
        print(
            "ERROR: DATABASE_URL is not set in .env. Add DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/truvanai",
            file=sys.stderr,
        )
        sys.exit(1)
    ensure_postgres_database(settings.database_url)
    engine = build_engine(settings.database_url)
    try:
        init_db(engine)
        session_factory = build_session_factory(engine)
        tracer, provider = create_tracer("truvanai-observer", session_factory)
        try:
            result = run_observability_agent(
                session_factory=session_factory,
                settings=settings,
                tracer=tracer,
                force_resummarize=force_resummarize,
            )
            print(json.dumps(result, indent=2))
        finally:
            provider.shutdown()
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
