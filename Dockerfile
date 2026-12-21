# syntax=docker/dockerfile:1

# Base images are pinned by digest so a build always uses the same bytes.
# Dependabot updates the tag and the digest together.

# Build on the runner's own platform and cross-compile: Go does this natively,
# which is much faster than emulating the target CPU.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src

# Download dependencies first so this layer is cached until go.mod changes.
COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/honeypot . \
    && mkdir /out/data

# Distroless "static" has no shell or package manager, so there is little for
# an attacker to use if they ever break out of the honeypot process.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=build /out/honeypot /honeypot
# The host key lives in /data. Mount a volume here, or the server fingerprint
# changes every time the container is recreated. A new named volume inherits
# this directory's owner, which is what lets the non-root user write to it.
COPY --from=build --chown=65532:65532 /out/data /data

# Inside a container 127.0.0.1 is unreachable from outside, so listen on all
# interfaces. What is exposed is decided by `docker run -p`.
ENV HONEYPOT_LISTEN=0.0.0.0:2222 \
    HONEYPOT_HOSTKEY=/data/host_ed25519

USER 65532:65532
EXPOSE 2222
ENTRYPOINT ["/honeypot"]
