FROM rust:slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl dnsutils && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/google-maps-b2b-compliance-lead-workflow /usr/local/bin/actor-bin
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/actor-bin"]
