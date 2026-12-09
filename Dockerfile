# syntax=docker/dockerfile:1.7
# Ultra-lean pure-Rust Distroless runtime for `quant-agent`.
# Zero shell, zero package manager, zero Node/Python.
# glibc parity: Debian 12 bookworm builder (`rust:1-slim-bookworm`) -> `gcr.io/distroless/cc-debian12:nonroot`.
# AI harnesses (`agent-acp`, `agent-codex`) and broker execution (`quantvibe-trade-gateway`)
# run in strictly separate isolated containers.

ARG RUST_VERSION=1-slim-bookworm

FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION} AS builder
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config ca-certificates gcc libc6-dev \
       $( [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ] && echo "gcc-aarch64-linux-gnu libc6-dev-arm64-cross" || true ) \
       $( [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ] && echo "gcc-x86-64-linux-gnu libc6-dev-amd64-cross" || true ) \
    && rm -rf /var/lib/apt/lists/* \
    && if [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ]; then rustup target add aarch64-unknown-linux-gnu; fi \
    && if [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ]; then rustup target add x86_64-unknown-linux-gnu; fi

COPY Cargo.toml Cargo.lock ./
COPY templates ./templates
COPY src ./src

ENV CARGO_BUILD_JOBS=12
RUN --mount=type=cache,id=cargo-reg-qagent-${TARGETARCH},target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-qagent-${TARGETARCH},target=/build/target \
    set -eu; \
    if [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ]; then \
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
      export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
      cargo build --release --locked --target aarch64-unknown-linux-gnu; \
      BIN="/build/target/aarch64-unknown-linux-gnu/release/quant-agent"; \
    elif [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ]; then \
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
      export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
      cargo build --release --locked --target x86_64-unknown-linux-gnu; \
      BIN="/build/target/x86_64-unknown-linux-gnu/release/quant-agent"; \
    else \
      cargo build --release --locked; \
      BIN="/build/target/release/quant-agent"; \
    fi; \
    install -Dm0755 "${BIN}" /out/usr/local/bin/quant-agent \
    && mkdir -p /out/var/lib/quant-agent /out/etc \
    && chmod 0700 /out/var/lib/quant-agent \
    && printf 'root:x:0:0:root:/root:/sbin/nologin\nquantagent:x:1000:1000:quantagent:/tmp:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n' > /out/etc/passwd \
    && printf 'root:x:0:\nquantagent:x:1000:\nnonroot:x:65532:\n' > /out/etc/group \
    && chown -R 1000:1000 /out/var/lib/quant-agent

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

ENV MALLOC_ARENA_MAX=2 \
    HOME=/tmp \
    QUANTVIBE_STATE_DIR=/var/lib/quant-agent \
    QUANTVIBE_STRICT_GATEWAY_ONLY=1

COPY --from=builder /out/etc/passwd /etc/passwd
COPY --from=builder /out/etc/group /etc/group
COPY --from=builder /out/usr/local/bin/quant-agent /usr/local/bin/quant-agent
COPY --from=builder --chown=1000:1000 /out/var/lib/quant-agent /var/lib/quant-agent

EXPOSE 8787
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/quant-agent"]
CMD ["daemon"]
