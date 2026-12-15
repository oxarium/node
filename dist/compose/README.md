# Self-host Oxarium in 5 minutes

One server, Docker, one command. Every Oxarium service runs from `compose.yaml`: the control
Postgres, the backend with the dashboard, the node (HTTP router, database router, your apps and
databases) and its agent.

## You need

- A Linux server with 1 GiB of memory or more (2 GiB for real use), 20 GB of disk, a public IP.
- Docker Engine 25 or newer with the compose plugin (`docker compose version`).
- A domain whose DNS points `console.`, `*.apps.` and `*.auth.` at the server, and ports 80 and
  443 open.

## Install

```sh
tar xzf oxarium-compose.tar.gz && cd oxarium
./oxarium setup --domain example.com --email you@example.com
```

Setup writes `.env` (mode 0600, every secret generated there; never commit it), pulls the
images, starts everything, joins the node and prints a link:

```
Create the owner account (the link works once):
  https://console.example.com/setup#token=…
```

Open it and create the owner account. That's it.

- `--email` turns on Let's Encrypt for the console, app and sign-in hosts and for your apps'
  custom domains. Without it, setup makes a self-signed certificate in `./tls`. You can also put
  your own `cert.pem` and `key.pem` in `./tls` before setup.
- `--public-ip` binds ports 80 and 443 to one address only.

## Mail and backups

Both come from providers, set in `.env`, then `docker compose up -d`:

- **Mail** (sign-in codes, invitations): `MAIL_SMTP_URL` and `MAIL_FROM` from your SMTP provider.
- **Backups** (databases, WAL, restore, exports): `BACKUP_S3_*` for Cloudflare R2 or any S3.

Until they are set, mail is not sent and databases have no backups. Oxarium never runs its own
mail or S3 server.

## Databases from your laptop

Databases are never open to the internet. Reach one through the console with the CLI:
`oxa db tunnel` listens on `127.0.0.1:54329` and prints a connection string.

## Upgrade

Take the new release's `compose.yaml` (only its image digests change), then:

```sh
docker compose pull && docker compose up -d
```

Apps and databases keep running: a new agent is swapped in without restarting them. The console
restarts in about 2 seconds.

## Everyday

| | |
|---|---|
| Logs | `docker compose logs -f backend` (or `node`, `postgres`) |
| Stop, start | `docker compose stop`, `docker compose up -d` |
| Back up the control plane | `docker compose exec postgres pg_dump -U postgres -Fc oxarium > oxarium.dump` |
| Remove (keeps data) | `docker compose down` |
| Remove with all data | `docker compose down -v` |

Data lives in the volumes `oxarium_postgres` (accounts, workspaces, settings),
`oxarium_node` (your databases and apps) and `oxarium_containerd` (images).
