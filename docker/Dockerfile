# syntax=docker/dockerfile:1

# FoundationDB client package, shared by the builder and runtime stages.
# The SHA-256 values are the ones Apple publishes as .sha256 files next to the
# release assets (https://github.com/apple/foundationdb/releases). Update them
# together with FDB_VERSION.
ARG FDB_VERSION=7.3.75
ARG FDB_SHA256_AMD64=642841a90acd7f2cc0ae08297245f4f9df76fe250b7b1331f2f99702fec3bee8
ARG FDB_SHA256_ARM64=ab58b30f6bc2fa2c8ba0a30e156e292be1322b804340e089e55d21de878398c0

# ------------------------------------------------------------------------------
# Stage 1: Build the mosaic binary
# ------------------------------------------------------------------------------
FROM ubuntu:24.04 AS builder

ARG TARGETARCH

# Rust toolchain. Pinned to a dated nightly so image builds do not drift with
# whatever nightly is current; keep in sync with RUST_NIGHTLY in
# .github/workflows/publish-baremetal-binaries.yml. rustup-init is fetched as a
# versioned binary and checked against the .sha256 published next to it on
# static.rust-lang.org.
ARG RUST_TOOLCHAIN=nightly-2026-07-10
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_INIT_SHA256_AMD64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ARG RUSTUP_INIT_SHA256_ARM64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282

# Install build dependencies and the pinned Rust toolchain.
RUN case "${TARGETARCH:-amd64}" in \
    amd64) RUSTUP_TARGET=x86_64-unknown-linux-gnu; RUSTUP_INIT_SHA256="${RUSTUP_INIT_SHA256_AMD64}" ;; \
    arm64) RUSTUP_TARGET=aarch64-unknown-linux-gnu; RUSTUP_INIT_SHA256="${RUSTUP_INIT_SHA256_ARM64}" ;; \
    *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
    adduser build-essential ca-certificates clang curl libclang-dev pkg-config \
    && curl -fsSL --proto '=https' --tlsv1.2 -o /tmp/rustup-init \
    "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${RUSTUP_TARGET}/rustup-init" \
    && printf '%s  %s\n' "${RUSTUP_INIT_SHA256}" /tmp/rustup-init > /tmp/rustup-init.sha256 \
    && sha256sum -c /tmp/rustup-init.sha256 \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --default-toolchain "${RUST_TOOLCHAIN}" --profile minimal \
    && rm -f /tmp/rustup-init /tmp/rustup-init.sha256 \
    && rm -rf /var/lib/apt/lists/*
ENV PATH="/root/.cargo/bin:${PATH}"

# Install FoundationDB client library (required by the fdb crate at link time).
# Map Docker TARGETARCH (amd64/arm64) to FDB's naming (amd64/aarch64).
ARG FDB_VERSION
ARG FDB_SHA256_AMD64
ARG FDB_SHA256_ARM64
RUN case "${TARGETARCH:-amd64}" in \
    amd64) FDB_ARCH=amd64; FDB_SHA256="${FDB_SHA256_AMD64}" ;; \
    arm64) FDB_ARCH=aarch64; FDB_SHA256="${FDB_SHA256_ARM64}" ;; \
    *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && FDB_DEB="foundationdb-clients_${FDB_VERSION}-1_${FDB_ARCH}.deb" \
    && curl -fsSLO --proto "=https" --tlsv1.2 \
    "https://github.com/apple/foundationdb/releases/download/${FDB_VERSION}/${FDB_DEB}" \
    && printf '%s  %s\n' "${FDB_SHA256}" "${FDB_DEB}" > "${FDB_DEB}.sha256" \
    && sha256sum -c "${FDB_DEB}.sha256" \
    && dpkg -i "${FDB_DEB}" \
    && rm -f "${FDB_DEB}" "${FDB_DEB}.sha256"

WORKDIR /build

# Copy manifests first for dependency caching
COPY Cargo.toml Cargo.lock rust-toolchain.toml* ./
COPY .cargo .cargo
COPY bin bin
COPY crates crates

# Build both release binaries so runtime can switch via env var.
RUN cargo build --locked --release --bin mosaic \
    && cp target/release/mosaic target/release/mosaic-default \
    && cargo build --locked --release --features=reduced-circuits --bin mosaic \
    && mv target/release/mosaic target/release/mosaic-unsafe-test \
    && strip --strip-debug target/release/mosaic-default target/release/mosaic-unsafe-test

# ------------------------------------------------------------------------------
# Stage 2: Minimal runtime image
# ------------------------------------------------------------------------------
FROM ubuntu:24.04 AS runtime

# Install FoundationDB client library (required at runtime).
ARG TARGETARCH
ARG FDB_VERSION
ARG FDB_SHA256_AMD64
ARG FDB_SHA256_ARM64
RUN case "${TARGETARCH:-amd64}" in \
    amd64) FDB_ARCH=amd64; FDB_SHA256="${FDB_SHA256_AMD64}" ;; \
    arm64) FDB_ARCH=aarch64; FDB_SHA256="${FDB_SHA256_ARM64}" ;; \
    *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && FDB_DEB="foundationdb-clients_${FDB_VERSION}-1_${FDB_ARCH}.deb" \
    && apt-get update \
    && apt-get install -y --no-install-recommends adduser ca-certificates curl \
    && curl -fsSLO --proto "=https" --tlsv1.2 \
    "https://github.com/apple/foundationdb/releases/download/${FDB_VERSION}/${FDB_DEB}" \
    && printf '%s  %s\n' "${FDB_SHA256}" "${FDB_DEB}" > "${FDB_DEB}.sha256" \
    && sha256sum -c "${FDB_DEB}.sha256" \
    && dpkg -i "${FDB_DEB}" \
    && rm -f "${FDB_DEB}" "${FDB_DEB}.sha256" \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Volume mounts expected at runtime:
#   /etc/mosaic/config.toml            – mosaic configuration (required)
#   circuit artifact (.v5c)            – path configured via circuit.path in config.toml
#   table store directory              – path configured via table_store.root in config.toml (local_filesystem backend only)
#   FDB cluster file                   – path configured via storage.cluster_file in config.toml
RUN mkdir -p /etc/mosaic && chown ubuntu:ubuntu /etc/mosaic

COPY --from=builder /build/target/release/mosaic-default /usr/local/bin/mosaic
COPY --from=builder /build/target/release/mosaic-unsafe-test /usr/local/bin/mosaic-unsafe-test
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER ubuntu

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
