# Synthetic benchmark fixture image (zero external crates, minimal non-root runtime).
FROM rust:1.86-alpine AS builder
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --offline

FROM alpine:3.21
COPY --from=builder /src/target/release/orders-rust /usr/local/bin/orders-rust
RUN chmod 0555 /usr/local/bin/orders-rust
USER 10001:10001
EXPOSE 8082
ENTRYPOINT ["/usr/local/bin/orders-rust"]
