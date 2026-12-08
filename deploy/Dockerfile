FROM node:22-bookworm AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json* ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1.99-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends cmake pkg-config && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY config.example.yaml config.server.yaml ./
COPY --from=ui /ui/dist ./ui/dist
# Small machines pass --build-arg CARGO_BUILD_JOBS=1. Unset keeps one job per CPU.
ARG CARGO_BUILD_JOBS
RUN cargo build --locked --release -p pinghubd

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tini && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/pinghubd /src/target/release/pinghubctl /usr/local/bin/
COPY deploy/config.yaml /usr/share/pinghub/config.yaml
COPY deploy/entrypoint.sh /usr/local/bin/pinghub-entrypoint
RUN sed -i 's/\r$//' /usr/local/bin/pinghub-entrypoint && chmod +x /usr/local/bin/pinghub-entrypoint
WORKDIR /app
EXPOSE 80 443 443/udp 9080
ENV PINGHUB_ADMIN_USER=admin
ENTRYPOINT ["/usr/local/bin/pinghub-entrypoint"]
