# Built through pixi with the locked environment and pinned toolchain `pixi run build` uses.
FROM ghcr.io/prefix-dev/pixi:0.87.0-bookworm-slim AS builder
# rustup's toolchain links with the system C compiler, as `ring` builds with it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY pixi.toml pixi.lock rust-toolchain.toml ./
COPY scripts/activate-rust.sh ./scripts/
RUN pixi install --frozen
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY keyhoster_sdk ./keyhoster_sdk
RUN pixi run --frozen build --locked

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source=https://github.com/rymskip/keyhoster
COPY --from=builder /build/target/release/keyhoster /usr/local/bin/keyhoster
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["keyhoster", "health"]
ENTRYPOINT ["keyhoster"]
CMD ["serve"]
