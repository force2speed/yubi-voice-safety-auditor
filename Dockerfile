FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock || \
    pip install --no-cache-dir -r requirements.lock

COPY policies/ ./policies/
COPY data/ ./data/
COPY src/ ./src/
COPY tests/ ./tests/

RUN pip install --no-cache-dir --no-deps -e .

CMD ["python", "-m", "auditor.cli"]