# syntax=docker/dockerfile:1
#
# The relay image, built reproducibly: pinned base images, a static binary with no
# paths, build IDs or VCS stamps in it, and timestamps fixed by SOURCE_DATE_EPOCH.
# The only thing that differs between releases of the same source is VERSION, which
# the relay prints when it starts. Anyone can rebuild a release tag and compare the
# digest with the published one; see docs/deploy.md.

FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY spec/reference/go/go.mod spec/reference/go/go.sum spec/reference/go/
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS=linux TARGETARCH=amd64
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.version=$VERSION" -o /out/relay ./cmd/relay \
 && mkdir -p /out/certs

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/relay /relay
COPY --from=build --chown=65532:65532 /out/certs /var/lib/achatroom/certs
USER 65532:65532
EXPOSE 443
ENTRYPOINT ["/relay"]
