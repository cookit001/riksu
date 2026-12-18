FROM rust:1-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY compiler ./compiler
RUN cargo build --release --locked --bin riksu

FROM node:22-slim AS node-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY compiler/Cargo.toml ./compiler/Cargo.toml
COPY playground/wasm/Cargo.toml ./playground/wasm/Cargo.toml
COPY LICENSE-MIT LICENSE-APACHE README.md ./
COPY runtime ./runtime
COPY packages ./packages
COPY scripts ./scripts

RUN cd runtime && npm ci && npm run build
RUN node scripts/stage-npm.mjs
RUN cd packages/riksu && npm install --omit=dev --omit=optional --ignore-scripts

FROM node:22-slim AS runtime
LABEL org.opencontainers.image.source="https://github.com/cookit001/riksu"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=rust-builder /src/target/release/riksu /usr/local/bin/riksu
COPY --from=node-builder /src/packages/riksu/runtime /opt/riksu/runtime
COPY --from=node-builder /src/packages/riksu/node_modules /opt/riksu/node_modules

ENV RIKSU_RUNTIME_DIR=/opt/riksu/runtime
ENV NODE_ENV=production

RUN groupadd --system riksu && useradd --system --gid riksu --home-dir /work riksu \
    && mkdir -p /work && chown riksu:riksu /work

WORKDIR /work
USER riksu
ENTRYPOINT ["riksu"]
CMD ["--help"]
