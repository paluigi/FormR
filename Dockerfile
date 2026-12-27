# syntax=docker/dockerfile:1

# ---- Build stage -----------------------------------------------------------
FROM rust:1-bookworm AS build

# aws-lc-sys, the TLS library behind the S3 and Telegram clients, is compiled
# from C sources and needs cmake.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .
# Downloaded crates and compiled dependencies are cached between builds, so a
# change to the sources only recompiles FormR itself. A multi-platform build
# compiles for every platform at once, so each one gets its own directory
# under the shared cache.
ARG TARGETPLATFORM
ENV CARGO_TARGET_DIR=/build/target/${TARGETPLATFORM}
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked \
    && cp "$CARGO_TARGET_DIR/release/formr" /usr/local/bin/formr

# ---- Runtime stage ---------------------------------------------------------
FROM debian:bookworm-slim AS runtime

# CA certificates are needed for TLS to the mail server, Telegram and S3.
# The app runs as an unprivileged user that owns /data, where the database
# lives.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin formr \
    && mkdir -p /data \
    && chown formr:formr /data

COPY --from=build /usr/local/bin/formr /usr/local/bin/formr

# Shown on Docker Hub; `source` links the image to its repository.
LABEL org.opencontainers.image.title="FormR" \
    org.opencontainers.image.description="Self-hosted form backend and builder: embed forms on any website or share them as standalone pages." \
    org.opencontainers.image.source="https://github.com/paluigi/FormR" \
    org.opencontainers.image.licenses="MIT"

USER formr
ENV APP_URL=http://localhost:8080 \
    PORT=8080 \
    DATABASE_URL=sqlite:///data/forms.db?mode=rwc
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["formr"]
