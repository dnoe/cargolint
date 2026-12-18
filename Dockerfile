FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=0.1.9
ARG COMMIT=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/cargolint ./cmd/cargolint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/cargolint"
LABEL org.opencontainers.image.description="IATA Cargo-IMP air freight EDI linter, AWB Mod-7 checker & PII redactor MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/cargolint"
COPY --from=builder /out/cargolint /usr/local/bin/cargolint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/cargolint", "mcp"]
