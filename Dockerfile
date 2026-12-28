# syntax=docker/dockerfile:1
# safeLLMAuthGateway — Sıfır üçüncü parti bağımlılıklı, statik, shell'siz (FROM scratch) Auth + RBAC + BFF Gateway

FROM golang:1.23-bookworm AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/gatewayd ./cmd/gatewayd

FROM scratch
COPY --from=builder /out/gatewayd /gatewayd

USER 65532:65532
ENTRYPOINT ["/gatewayd"]
