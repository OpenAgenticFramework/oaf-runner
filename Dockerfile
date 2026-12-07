# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.19 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# git is needed only here, to fetch the oaf-kernel dependency over https.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim AS runtime
ARG BUILD_COMMIT=dev
ENV OAF_BUILD_COMMIT=${BUILD_COMMIT} \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home oaf
# The broker's spend journal (oaf-runner#74, OAF_BROKER_STATE_DIR): owned by the service user, in
# the container's own layer unless a volume is mounted over it.
RUN mkdir -p -m 0700 /var/lib/oaf-broker && chown oaf:oaf /var/lib/oaf-broker
WORKDIR /app
COPY --from=build --chown=oaf:oaf /app/.venv /app/.venv
RUN ["python", "-c", "import oaf_runner.app, oaf_runner.broker.main, oaf_runner.migrations"]
USER oaf
# oaf-runner: 8002, the operator routes the gateway forwards; 9000, the internal listener (ADR 0020).
# oaf-runner-broker (the same image, `command: ["oaf-runner-broker"]`): 8090, the control listener
# on its platform address. Its 8080 and 8081 are bound per run, on each run's network, so they are
# deliberately not published here.
EXPOSE 8002 9000 8090
CMD ["oaf-runner"]
