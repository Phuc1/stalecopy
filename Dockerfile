# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY cmd cmd
COPY internal internal
COPY signatures signatures
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/stalecopy ./cmd/stalecopy \
 && mkdir -p /out/sigs

# A command line program: no port, no shell, no service that keeps running.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/stalecopy /stalecopy
COPY --from=build --chown=65532:65532 /out/sigs /sigs
COPY LICENSE /LICENSE
ENV STALECOPY_CACHE=/sigs
USER 65532:65532
WORKDIR /src
ENTRYPOINT ["/stalecopy"]
CMD ["scan"]
