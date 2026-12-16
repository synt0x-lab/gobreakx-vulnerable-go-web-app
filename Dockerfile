# syntax=docker/dockerfile:1
#
# Breakpoint Events (gobreakx) application image.
#
#   docker build -t gobreakx:dev .
#   docker build -t gobreakx:dev-secure --build-arg TAGS=secure .
#   docker build -t gobreakx:dev-practice --build-arg TAGS=practice .
#
# Release images set VERSION and REVISION (the tag and the commit), which
# end up in the OCI labels.
#
# Stages: web (Vite build) -> build (static Go binary embedding the web app)
# -> runtime (distroless/static, non-root, no shell). Base images are pinned
# by digest.

FROM node:26.13.0-trixie-slim@sha256:5adad64f9a1fca2d51972caa65983634c8a774eb300d72b20f7f2a0f60368072 AS web

# pnpm is fetched as a tarball and checked against the registry integrity.
ARG PNPM_VERSION=12.25.1
ARG PNPM_INTEGRITY=sha512-psZ31wNNPXmvE28z2zPNbUEz1z+lZaBr1kqPCW0lN92HoI1o4Y/zd3cf9RwY4uwxvgO0RnDrGeJBiQ6uOu0Bag==
RUN node -e ' \
      const crypto = require("node:crypto"), fs = require("node:fs"); \
      const [version, integrity] = process.argv.slice(1); \
      fetch(`https://registry.npmjs.org/pnpm/-/pnpm-${version}.tgz`) \
        .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.arrayBuffer(); }) \
        .then((buf) => { \
          const got = "sha512-" + crypto.createHash("sha512").update(Buffer.from(buf)).digest("base64"); \
          if (got !== integrity) throw new Error(`pnpm integrity mismatch: ${got}`); \
          fs.writeFileSync("/tmp/pnpm.tgz", Buffer.from(buf)); \
        }) \
        .catch((e) => { console.error(e.message); process.exit(1); }); \
    ' "$PNPM_VERSION" "$PNPM_INTEGRITY" \
 && npm install --global --ignore-scripts --no-audit --no-fund /tmp/pnpm.tgz \
 && rm /tmp/pnpm.tgz

WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY web/ ./
ARG TAGS=""
RUN if [ "$TAGS" = secure ]; then export VITE_GBX_SECURE=1; fi && pnpm run build

FROM golang:1.27.4-trixie@sha256:b54b2639de8c1bfe538ec5ffc45f29b1932235ac5f6d63c059853646677112d9 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY --from=web /src/internal/web/dist/app/ internal/web/dist/app/
ARG TAGS=""
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
RUN --mount=type=cache,id=gomod,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,target=/root/.cache/go-build \
    go build -trimpath -tags "${TAGS}" -ldflags "-s -w -buildid=" -o /out/ ./cmd/... \
 && mkdir -m 0700 /out/data

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="gobreakx" \
      org.opencontainers.image.description="Breakpoint Events, a training web application" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/synt0x-lab/gobreakx-vulnerable-go-web-app" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=build /out/gobreakx /out/edgeproxy /out/partnersim /usr/local/bin/
COPY LICENSE NOTICE /usr/share/doc/gobreakx/
COPY --from=build --chown=65532:65532 /out/data /var/lib/gobreakx

USER 65532:65532
ENV GBX_LISTEN=":8080" GBX_DATA=/var/lib/gobreakx
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/gobreakx", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/gobreakx"]
