# syntax=docker/dockerfile:1

ARG PYTHON_VERSION=3.15

FROM ghcr.io/astral-sh/uv:python${PYTHON_VERSION}-trixie-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Install dependencies separately from the project to reuse this layer when only
# application code changes.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=README.md,target=README.md \
    uv sync --locked --no-dev --no-install-project

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

FROM python:${PYTHON_VERSION}-slim-trixie AS runtime

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        ca-certificates iputils-ping libcap2-bin \
    && setcap cap_net_raw=ep /usr/bin/ping \
    && setcap -v cap_net_raw=ep /usr/bin/ping \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 watchdoggy \
    && useradd --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin watchdoggy \
    && mkdir -p /etc/watchdoggy /var/lib/watchdoggy \
    && chown 10001:10001 /var/lib/watchdoggy

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WATCHDOGGY_CONFIG=/etc/watchdoggy/config.yaml \
    WATCHDOGGY_SECRETS=/etc/watchdoggy/secrets.yaml

USER 10001:10001

ENTRYPOINT ["/app/.venv/bin/watchdoggy"]
CMD ["run"]
