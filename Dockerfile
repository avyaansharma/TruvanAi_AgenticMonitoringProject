# syntax=docker/dockerfile:1

# --- Stage 1: Builder (production dependencies only) ---
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml ./
COPY backend ./backend

RUN pip install --upgrade pip && \
    pip install --no-cache-dir .


# --- Stage 2: Runtime (minimal, non-root) ---
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    TRUVANAI_AUTO_MIGRATE=false

RUN groupadd --gid 10001 truvanai && \
    useradd --uid 10001 --gid truvanai --create-home --shell /usr/sbin/nologin truvanai

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=truvanai:truvanai backend ./backend
COPY --chown=truvanai:truvanai alembic ./alembic
COPY --chown=truvanai:truvanai alembic.ini ./alembic.ini
COPY --chown=truvanai:truvanai scripts/migrate.py ./scripts/migrate.py
COPY --chown=truvanai:truvanai eval/latest.json ./eval/latest.json

USER truvanai

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/live', timeout=3)" || exit 1

CMD ["uvicorn", "backend.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
