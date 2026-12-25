# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM rust:1.85-alpine AS builder
ARG TARGETARCH
ARG CFSMX_GIT_SHA=unknown

RUN apk add --no-cache musl-dev perl make clang lld

WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml rustfmt.toml ./
COPY crates ./crates

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rustup target add "${RUST_TARGET}"; \
    if [ "${TARGETARCH}" = "arm64" ] && [ "$(uname -m)" != "aarch64" ]; then \
      apk add --no-cache gcc-aarch64-none-elf || true; \
    fi; \
    CFSMX_GIT_SHA="${CFSMX_GIT_SHA}" cargo build --release --locked --target "${RUST_TARGET}" -p cfsmx-agent; \
    cp "target/${RUST_TARGET}/release/cfsmx-agent" /out-cfsmx-agent

FROM scratch
LABEL org.opencontainers.image.title="cfsmx-agent"
LABEL org.opencontainers.image.description="Lightweight cross-platform Rust probe agent for CFSMX"
LABEL org.opencontainers.image.source="https://github.com/tanpengsccd/cfsmx-agent"
LABEL org.opencontainers.image.licenses="LicenseRef-MIT-NC"

COPY --from=builder /out-cfsmx-agent /cfsmx-agent
VOLUME ["/data"]
ENTRYPOINT ["/cfsmx-agent"]
CMD ["run", "--config=/data/config.conf"]
