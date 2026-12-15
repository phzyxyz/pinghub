FROM node:22-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31 AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json* ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends cmake pkg-config python3 && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY config.example.yaml config.server.yaml ./
COPY --from=ui /ui/dist ./ui/dist
# Small machines pass --build-arg CARGO_BUILD_JOBS=1. Unset keeps one job per CPU.
ARG CARGO_BUILD_JOBS
ARG PINGHUB_BUILD_ID=local
RUN PINGHUB_BUILD_ID="$PINGHUB_BUILD_ID" cargo build --locked --release -p pinghubd -p pinghub-plugin

COPY LICENSE NOTICE TRADEMARKS.md THIRD_PARTY.md ./
COPY licenses ./licenses
COPY scripts/release_notices.py ./scripts/
RUN --mount=type=bind,from=ui,source=/ui,target=/src/ui python3 scripts/release_notices.py /notices

# The source packager mirrors the runtime suite and the curl backport.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN echo 'deb http://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/pinghub-backports.list \
 && apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update \
 && apt-get -y --no-install-recommends upgrade \
 && apt-get install -y --no-install-recommends ca-certificates curl/trixie-backports tini \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/pinghubd /src/target/release/pinghubctl /src/target/release/pinghub-plugin /usr/local/bin/
ARG PINGHUB_BUILD_ID=local
LABEL org.opencontainers.image.licenses="Apache-2.0" org.opencontainers.image.revision="$PINGHUB_BUILD_ID"
COPY docs/docker-release.md /usr/share/pinghub/docs/
COPY --from=build /notices/ /usr/share/pinghub/
COPY deploy/config.yaml deploy/config.demo.yaml /usr/share/pinghub/
COPY deploy/entrypoint.sh /usr/local/bin/pinghub-entrypoint
RUN sed -i 's/\r$//' /usr/local/bin/pinghub-entrypoint && chmod +x /usr/local/bin/pinghub-entrypoint
RUN mkdir -p /app/data && chown 10001:10001 /app /app/data
USER 10001:10001
WORKDIR /app
EXPOSE 80 443 443/udp 9080
ENV PINGHUB_ADMIN_USER=admin
ENTRYPOINT ["/usr/local/bin/pinghub-entrypoint"]
