FROM rust:1-slim-bookworm AS builder

WORKDIR /app

# Copy manifest(s) first to cache Cargo dependency compilation
COPY Cargo.toml Cargo.lock* ./

RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && touch src/lib.rs \
    && cargo build --release \
    && rm -rf src

# Copy actual application sources, SQL migrations, and embedded static assets
COPY src ./src
COPY migrations ./migrations
COPY assets ./assets

# Ensure Cargo detects updated source timestamps and builds the real binary
RUN rm -rf target/release/.fingerprint/pulserust-* \
    && find src -type f -exec touch {} + \
    && cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 pulserust \
    && useradd --system --uid 10001 --gid pulserust --create-home --home-dir /home/pulserust --shell /usr/sbin/nologin pulserust

COPY --from=builder /app/target/release/pulserust /usr/local/bin/pulserust

RUN mkdir -p /data \
    && chown -R pulserust:pulserust /data

ENV PORT=8080 \
    DATABASE_URL=sqlite:///data/pulserust.db?mode=rwc \
    APP_NAME=PulseRust \
    ALLOW_REGISTRATION=true \
    RUST_LOG=pulserust=info,tower_http=info

WORKDIR /data

USER pulserust

VOLUME ["/data"]

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/pulserust", "--healthcheck"]

CMD ["/usr/local/bin/pulserust"]
