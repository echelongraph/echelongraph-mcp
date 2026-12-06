# echelongraph-mcp as a container: the same stdio server `npx -y echelongraph-mcp` runs, built
# from this directory's source (#2723, for the Docker MCP Catalog, docker/mcp-registry).
#
# This directory is published as the root of github.com/echelongraph/echelongraph-mcp, so the
# catalog entry (listings/docker/server.yaml) builds this file from that repo at a pinned commit.
#
#   docker build -t echelongraph-mcp .
#   docker run -i --rm echelongraph-mcp          # stdio: newline-delimited JSON-RPC on stdin/stdout
#
# Reproducible by construction:
#   * the base image is pinned by its multi-platform index digest, not by a moving tag;
#   * the only network use is `npm ci`, which installs exactly package-lock.json (integrity
#     hashes checked) and runs no install scripts;
#   * the runtime stage holds only dist/, the production node_modules and package.json (the
#     server reads its name and version from it for serverInfo and its User-Agent).
# The server sends no telemetry and makes no request other than the API call a tool needs to
# answer; it runs as the image's unprivileged `node` user (uid 1000).
#
# Base: node 22.23.5 on Alpine 3.24 (node:22.23.5-alpine3.24, published 2026-11-12; moved for #3018's
# scan on 2026-12-06). Its busybox and openssl still carry fixed HIGHs (CVE-2026-140044,
# CVE-2026-107494, CVE-2026-124709) that postdate it, so the runtime stage runs
# `apk upgrade --no-cache`, as Dockerfile.http does. To move the base, resolve the new tag's index
# digest and change both parts together.
ARG NODE_IMAGE=node:22.23.5-alpine3.24@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a

# ── build: compile src/ to dist/ with the locked dev dependencies ──────────────
FROM ${NODE_IMAGE} AS build
WORKDIR /src
ENV npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# ── deps: the production dependencies only, from the same lockfile ────────────
FROM ${NODE_IMAGE} AS deps
WORKDIR /src
ENV npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

# ── runtime ───────────────────────────────────────────────────────────────────
FROM ${NODE_IMAGE}
ENV NODE_ENV=production
# Alpine 3.24's security fixes that postdate the pinned base (see the header; #3018's scan).
RUN apk upgrade --no-cache
# #3345, as in Dockerfile.http: the base image's own npm, npx and corepack leave the runtime stage.
# Nothing here runs them (the ENTRYPOINT is node on dist/index.js; the dependencies come from the
# deps stage). On 2026-12-06 they carried all 33 fixable HIGH or CRITICAL findings Trivy reported
# for this image (tar, brace-expansion, cross-spawn, pacote, ip-address, picomatch, sigstore).
# test/dockerfile-base.test.mjs holds both files to this.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
 && ! command -v npm && ! command -v npx && ! command -v corepack \
 && [ -z "$(ls -A /usr/local/lib/node_modules 2>/dev/null)" ]
WORKDIR /app
COPY --from=deps /src/node_modules ./node_modules
COPY --from=build /src/dist ./dist
COPY package.json LICENSE ./
# The image's unprivileged `node` user, by number so a host can resolve it. Everything above is
# owned by root and not writable by that user, so the server cannot rewrite its own code.
USER 1000:1000
ENTRYPOINT ["node", "/app/dist/index.js"]
