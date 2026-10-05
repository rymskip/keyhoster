FROM rust:1-slim-bookworm AS builder
WORKDIR /build
ARG KEYHOSTER_POLICY_FILE=policy.toml
COPY Cargo.toml Cargo.lock build.rs rust-toolchain.toml ./
COPY src ./src
COPY keyhoster_policy ./keyhoster_policy
COPY keyhoster_sdk ./keyhoster_sdk
COPY ${KEYHOSTER_POLICY_FILE} ./policy.toml
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/keyhoster /usr/local/bin/keyhoster
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["keyhoster"]
CMD ["serve"]
