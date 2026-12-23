# syntax=docker/dockerfile:1
# OWASP LLM Top 10 (2026) lab: the app, its Python packages and Node.js in one image.
#
#   docker compose up --build        # then open http://127.0.0.1:8000
#
# The container needs outbound internet only for the Anthropic API.

# Node.js runs defense code written in JavaScript on the server side (tests, defense grading).
# Only the binary is copied; both stages are Debian trixie, so its shared libraries match.
FROM node:24-trixie-slim AS node

FROM python:3.14-slim-trixie

COPY --from=node /usr/local/bin/node /usr/local/bin/node

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /lab

# Dependencies first, so code changes don't reinstall them.
COPY requirements.txt .
RUN pip install -r requirements.txt

# The app runs as an unprivileged user. Its code stays root-owned (read-only to the app);
# only runtime/ (per-session scratch databases) is writable.
RUN useradd --create-home --uid 1000 lab
COPY app ./app
COPY tests ./tests
COPY LICENSE ./
RUN mkdir runtime && chown lab:lab runtime
USER lab

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/config', timeout=4)"]

# 0.0.0.0 inside the container so Docker's port mapping can reach it; compose.yaml publishes
# the port on the host's 127.0.0.1 only. One worker: sessions and the spend cap live in memory.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
