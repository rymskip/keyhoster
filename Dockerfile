FROM rust:1-slim-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src ./src
COPY keyhoster_sdk ./keyhoster_sdk
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/keyhoster /usr/local/bin/keyhoster
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["keyhoster"]
CMD ["serve"]
