# syntax=docker/dockerfile:1

FROM alpine:3.21 AS builder

ARG TARGETARCH

RUN apk add --no-cache musl-dev gcc build-base curl ca-certificates && \
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
      sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path

ENV PATH="/root/.cargo/bin:${PATH}"
ENV RUSTFLAGS="-C target-feature=+crt-static"

WORKDIR /src

COPY Cargo.toml Cargo.lock LICENSE ./
COPY crates ./crates
COPY vibeslayer-native-core/rust_core ./vibeslayer-native-core/rust_core

RUN set -eux; \
    ARCH="${TARGETARCH:-$(uname -m)}"; \
    case "${ARCH}" in \
      amd64|x86_64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64|aarch64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;; \
    esac; \
    cargo build --locked --release --target "${RUST_TARGET}" --bin vibe-slayer; \
    install -Dm755 "target/${RUST_TARGET}/release/vibe-slayer" /out/vibe-slayer; \
    /out/vibe-slayer --version

FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION="2.0.0-alpha.1"
ARG REVISION=""
ARG CREATED=""

LABEL org.opencontainers.image.title="vibe-slayer" \
      org.opencontainers.image.description="Anti-vibe-RE CLI: ring-backed AEAD vaults, sealed web/3D servers, and blind leak tracing" \
      org.opencontainers.image.url="https://husx99.github.io/vibe-slayer/" \
      org.opencontainers.image.source="https://github.com/HusX99/vibe-slayer" \
      org.opencontainers.image.documentation="https://github.com/HusX99/vibe-slayer#readme" \
      org.opencontainers.image.vendor="HusX99" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=builder --chmod=0755 /out/vibe-slayer /usr/local/bin/vibe-slayer
COPY --from=builder --chmod=0644 /src/LICENSE /usr/share/licenses/vibe-slayer/LICENSE

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/vibe-slayer"]
CMD ["--help"]
