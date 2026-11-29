# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS api
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/faultline ./cmd/faultline

FROM alpine:3.24
RUN apk add --no-cache ca-certificates tzdata wget && adduser -D -H -u 10001 faultline \
    && mkdir -p /var/lib/faultline/spool && chown -R faultline /var/lib/faultline
WORKDIR /app
COPY --from=api /out/faultline /app/faultline
COPY --from=web /web/dist /app/web
ENV FAULTLINE_SPOOL_DIR=/var/lib/faultline/spool
USER faultline
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s CMD wget -qO- http://127.0.0.1:8000/healthz || exit 1
ENTRYPOINT ["/app/faultline"]
