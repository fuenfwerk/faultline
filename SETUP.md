# Setup

Faultline ships as a single container image (Go backend + built frontend). It needs a PostgreSQL database,
which you either bring yourself or run next to it with Docker Compose. Database migrations run automatically on
startup.

## Image

GitHub Actions (`.github/workflows/image.yml`) builds the `Dockerfile` for `linux/amd64` and `linux/arm64` and
pushes it to the GitHub Container Registry:

| Trigger            | Tags                                                                 |
| ------------------ | -------------------------------------------------------------------- |
| push to `main`     | `ghcr.io/fuenfwerk/faultline:latest`, `…:sha-<commit>`               |
| tag `v1.2.3`       | `…:1.2.3`, `…:1.2`, `…:sha-<commit>`                                 |

The image is rebuilt weekly for base image updates.

Pin a version tag in production if you want controlled updates. To build it yourself: `docker build -t faultline .`

## Running

The container listens on port `8000` and exposes `/healthz`. The important settings:

| Variable                   | Purpose                                                                      |
| -------------------------- | ---------------------------------------------------------------------------- |
| `FAULTLINE_DATABASE_URL`   | `postgres://user:pass@host:5432/faultline?sslmode=disable` (required)       |
| `FAULTLINE_BASE_URL`       | Public URL, e.g. `https://faultline.example.com`. Used for DSNs, links, cookies |
| `FAULTLINE_ADMIN_EMAIL`    | Creates the admin on startup (recommended for internet-facing instances)     |
| `FAULTLINE_ADMIN_PASSWORD` | Password for that admin                                                      |
| `FAULTLINE_TRUST_PROXY`    | `true` behind a reverse proxy (see [DOCS.md](DOCS.md#reverse-proxy))                                   |

Mount a volume at `/var/lib/faultline/spool`: incoming attachments wait there until they are stored in the
database (see [DOCS.md](DOCS.md#ingest-queue-and-limits)). It needs no backup, but keep it across updates: it holds
attachments that are not stored yet. OIDC, SMTP, retention etc. are described in [DOCS.md](DOCS.md).

### Option A: your own PostgreSQL

Create an empty database and a user that owns it, then:

```bash
docker run -d --name faultline --restart unless-stopped \
  -p 8686:8000 \
  -v faultline-spool:/var/lib/faultline/spool \
  -e FAULTLINE_DATABASE_URL='postgres://faultline:secret@db.example.com:5432/faultline?sslmode=require' \
  -e FAULTLINE_BASE_URL='https://faultline.example.com' \
  -e FAULTLINE_ADMIN_EMAIL='admin@example.com' \
  -e FAULTLINE_ADMIN_PASSWORD='change-me' \
  -e FAULTLINE_TRUST_PROXY=true \
  ghcr.io/fuenfwerk/faultline:latest
```

### Option B: Docker Compose with bundled PostgreSQL

Same as the repo's `docker-compose.yml`, but using the registry image instead of building locally:

```yaml
services:
  db:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: faultline
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}
      POSTGRES_DB: faultline
    volumes:
      - db-data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U faultline -d faultline"]
      interval: 5s
      timeout: 3s
      retries: 20

  faultline:
    image: ghcr.io/fuenfwerk/faultline:latest
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
    ports:
      - "8686:8000"
    env_file:
      - path: .env
        required: false
    environment:
      FAULTLINE_DATABASE_URL: postgres://faultline:${POSTGRES_PASSWORD}@db:5432/faultline?sslmode=disable
    volumes:
      - spool:/var/lib/faultline/spool

volumes:
  db-data:
  spool:
```

Put `POSTGRES_PASSWORD`, `FAULTLINE_BASE_URL`, `FAULTLINE_ADMIN_*` etc. into `.env` next to it, then:

```bash
docker compose up -d
```

Without `FAULTLINE_ADMIN_*`, create the admin with the one-time setup link from the log
(`docker compose logs faultline | grep setup`, or `docker logs faultline` for option A). Each Faultline process
logs a token of its own; with several replicas, set `FAULTLINE_ADMIN_*` instead.

### Updating

```bash
docker compose pull && docker compose up -d     # Compose
# or: docker pull … && docker rm -f faultline && docker run … (same arguments as above)
```

Migrations are applied on startup. Back up the database before updating.

## HTTPS with Caddy

[Caddy](https://caddyserver.com) in front of Faultline obtains and renews Let's Encrypt certificates on its own. The
`docker-compose.yml` has an optional `caddy` service for it. Pick one of two ways:

- **Server reachable from the internet on ports 80/443:** the HTTP challenge with the stock `caddy:2` image. Nothing
  to prepare.
- **Internal-only server, or wildcard certificates:** the DNS-01 challenge with a TSIG key. Caddy creates the
  challenge record via RFC 2136 dynamic updates (BIND, PowerDNS, Knot, …), so the server never has to be reachable
  from the internet. This needs [`fuenfwerk/caddy-rfc2136`](https://hub.docker.com/r/fuenfwerk/caddy-rfc2136), the
  stock image plus the `caddy-dns/rfc2136` module.

### HTTP challenge

In `.env`:

```bash
COMPOSE_PROFILES=caddy
FAULTLINE_DOMAIN=faultline.example.com
FAULTLINE_BASE_URL=https://faultline.example.com
FAULTLINE_TRUST_PROXY=true
FAULTLINE_PORT=127.0.0.1:8686        # only Caddy talks to Faultline
```

Then `docker compose up -d`.

### DNS-01 with TSIG

Create a key on the DNS server (BIND):

```bash
tsig-keygen -a hmac-sha256 caddy-faultline
```

Add the printed `key` block to `named.conf` and allow it to update only the challenge record:

```
zone "example.com" {
  ...
  update-policy { grant caddy-faultline name _acme-challenge.faultline.example.com. TXT; };
};
```

In `.env`, in addition to the settings of the HTTP challenge:

```bash
CADDY_IMAGE=fuenfwerk/caddy-rfc2136:latest
CADDYFILE=Caddyfile.rfc2136
TSIG_KEY_NAME=caddy-faultline
TSIG_KEY=<secret from tsig-keygen>
TSIG_SERVER=ns1.example.com:53
```

Then `docker compose up -d`.

### Notes

- `caddy-data` holds the certificates. Without it Caddy requests new ones on every restart and runs into Let's
  Encrypt rate limits.
- `FAULTLINE_BASE_URL` must start with `https://`: session cookies are only marked `Secure` then, and DSNs point at
  HTTPS.
- `FAULTLINE_TRUST_PROXY=true` makes the login rate limit use the client IP Caddy puts into `X-Forwarded-For`. Only
  set it when Faultline's port is not reachable directly (hence `FAULTLINE_PORT=127.0.0.1:8686`), otherwise clients
  can spoof that header.
