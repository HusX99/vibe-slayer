# syntax=docker/dockerfile:1

FROM rust:1-alpine3.22 AS builder

ARG TARGETARCH

RUN apk add --no-cache file

ENV CARGO_INCREMENTAL=0 \
    RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup"

WORKDIR /src

COPY Cargo.toml Cargo.lock LICENSE ./
COPY crates ./crates

RUN set -eux; \
    touch README.md; \
    ARCH="${TARGETARCH:-$(uname -m)}"; \
    case "${ARCH}" in \
      amd64|x86_64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64|aarch64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;; \
    esac; \
    cargo build --locked --release --target "${RUST_TARGET}" --bin vibe-slayer; \
    bin="target/${RUST_TARGET}/release/vibe-slayer"; \
    file "${bin}" | grep -Eq 'static(ally|-pie)? linked'; \
    install -Dm755 "${bin}" /out/vibe-slayer; \
    /out/vibe-slayer --version

FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION="2.9.1"
ARG REVISION=""
ARG CREATED=""

LABEL org.opencontainers.image.title="vibe-slayer" \
      org.opencontainers.image.description="Runtime protection for web apps, AI models, 3D assets, APIs, and binaries" \
      org.opencontainers.image.url="https://vibeslayer.temperature0.org" \
      org.opencontainers.image.source="https://github.com/HusX99/vibe-slayer" \
      org.opencontainers.image.documentation="https://github.com/HusX99/vibe-slayer#readme" \
      org.opencontainers.image.vendor="HusX99" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=builder --chmod=0755 /out/vibe-slayer /usr/local/bin/vibe-slayer
COPY --from=builder --chmod=0644 /src/LICENSE /usr/share/licenses/vibe-slayer/LICENSE

USER 65532:65532
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
      CMD ["/usr/local/bin/vibe-slayer", "doctor", "--probe", "auto"]
ENTRYPOINT ["/usr/local/bin/vibe-slayer"]
CMD ["--help"]
