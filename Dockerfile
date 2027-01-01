FROM rust:1-bookworm AS rust-builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools/riksu-stress ./tools/riksu-stress
RUN cargo build --release --locked --bin riksu

FROM node:22-bookworm-slim AS node-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/riksu-compiler/Cargo.toml ./crates/riksu-compiler/Cargo.toml
COPY crates/riksu-vault/Cargo.toml ./crates/riksu-vault/Cargo.toml
COPY crates/riksu-gate/Cargo.toml ./crates/riksu-gate/Cargo.toml
COPY crates/riksu-cli/Cargo.toml ./crates/riksu-cli/Cargo.toml
COPY playground/wasm/Cargo.toml ./playground/wasm/Cargo.toml
COPY LICENSE NOTICE README.md ./
COPY runtime ./runtime
COPY packages ./packages
COPY scripts ./scripts

RUN cd runtime && npm ci && npm run build
RUN node scripts/stage-npm.mjs
RUN cd packages/riksu && npm install --omit=dev --omit=optional --ignore-scripts

FROM node:22-bookworm-slim AS runtime
LABEL org.opencontainers.image.source="https://github.com/cookit001/riksu"
LABEL org.opencontainers.image.licenses="Apache-2.0"

COPY --from=rust-builder --chmod=755 /src/target/release/riksu /usr/local/bin/riksu
COPY --from=node-builder /src/packages/riksu/runtime /opt/riksu/runtime
COPY --from=node-builder /src/packages/riksu/node_modules /opt/riksu/node_modules
COPY --from=node-builder /src/LICENSE /opt/riksu/LICENSE
COPY --from=node-builder /src/NOTICE /opt/riksu/NOTICE

ENV RIKSU_RUNTIME_DIR=/opt/riksu/runtime
ENV NODE_ENV=production

RUN groupadd --system riksu && useradd --system --gid riksu --home-dir /work riksu \
    && mkdir -p /work && chown riksu:riksu /work

WORKDIR /work
USER riksu
ENTRYPOINT ["riksu"]
CMD ["--help"]
