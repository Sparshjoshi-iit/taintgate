# TaintGate application image (C-13).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

# Run the (future) API entrypoint; the package is importable regardless.
ENTRYPOINT ["python", "-m", "taintgate"]
