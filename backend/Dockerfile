FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app \
    HF_HOME=/opt/hf_cache

WORKDIR /app

COPY pyproject.toml ./
RUN mkdir -p app && pip install --retries 5 --default-timeout=180 --extra-index-url https://download.pytorch.org/whl/cpu ".[dev]"
RUN mkdir -p /opt/hf_cache && python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')"

COPY app ./app
COPY alembic.ini ./
COPY alembic ./alembic
COPY tests ./tests

RUN mkdir -p /var/lib/aegisgraph/ingestion

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
