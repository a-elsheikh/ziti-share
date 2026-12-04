# ziti-share

Share an [OpenZiti](https://openziti.io) service with someone who doesn't run OpenZiti. ziti-share is a small self-hosted gateway that gives a private web app a public HTTPS link, or makes a private SSH server reachable over HTTPS. Recipients need only a browser or an SSH client.

![The ziti-share portal, listing two HTTP shares](docs/portal.png)

- **Links that end.** HTTP shares expire on a timer, or stay until you revoke them.
- **Hard to guess, easy to limit.** Each link contains a random 256-bit name. An exclusive link works only in the first browser that claims it.
- **Your own hostnames.** Add names like `app.example.com` or `*.app.example.com` to a share.
- **SSH without an open port.** SSH, SCP and SFTP run through the same HTTPS listener.
- **Least privilege.** Every share gets its own OpenZiti identity that can dial one service, and is deleted with the share.

## How it works

```text
browser ──HTTPS──> TLS proxy ──HTTP──> ziti-share ──OpenZiti──> private service
```

You sign in to the portal with an OpenZiti account. For each share, ziti-share creates an identity and a `Dial` policy for one service, then proxies requests through it. There is no database: saved shares live in small files on a volume.

## Requirements

- An OpenZiti network, version 1.x or 2.x. CI tests 1.6.12, 1.6.23 and 2.0.9.
- An OpenZiti account with a username and password that can list services and manage identities and service policies. An admin account works. Accounts with MFA are not supported.
- A domain with wildcard DNS and a wildcard certificate, such as `*.share.example.com`, plus `share.example.com` itself.
- A reverse proxy that terminates TLS, keeps the original `Host` header and allows WebSocket upgrades.
- Docker with Compose.

## Quick start

1. Mark the services you want to share with the role attribute `public-shareable`:

   ```sh
   ziti edge update service my-app --role-attributes public-shareable
   ```

   This replaces the service's existing role attributes, so list those too.

2. Get the code, then set your domain and controller URL:

   ```sh
   git clone https://github.com/a-elsheikh/ziti-share.git
   cd ziti-share
   cp .env.example .env
   $EDITOR .env
   ```

3. Create the network that the gateway shares with your reverse proxy, then start it:

   ```sh
   docker network create ziti_share_backend
   docker compose up --build -d
   ```

4. Connect your reverse proxy to `ziti_share_backend`, and forward `share.example.com` and `*.share.example.com` to `http://share-gateway:8443`. See [Reverse proxy](#reverse-proxy).

5. Open `https://share.example.com` and sign in with your OpenZiti account.

The gateway stays locked until someone signs in, and again after every restart. It then restores SSH aliases and shares without expiry. Timed shares end when the gateway restarts.

If your controller's certificate isn't publicly trusted, mount its CA into the container and set `ZITI_CA_FILE`.

## HTTP shares

Choose a service under **HTTP shares** and create a link. The target host and port come from the service's `host.v1` or `intercept.v1` configuration, and you can change them for one share.

**Exclusive links** show a claim page first, so link previews in chat and email can't use them up. The first browser to claim the link keeps it. If that browser loses its cookie, revoke the share and create a new one.

**Custom hostnames** can be exact (`app.example.com`), or have a wildcard at the start (`*.app.example.com`) or end (`app.example.*`). Point DNS, a certificate and your proxy at the gateway for each one. A wildcard doesn't include its base name. These names are guessable, so use an exclusive link or the application's own login to protect them.

### What applications see

| | Generated link | Custom hostname |
|---|---|---|
| `Host` | The upstream host | The hostname the visitor used |
| `Referrer-Policy` | Always `no-referrer`, so the link doesn't leak | The application's own, or `no-referrer` |

The visitor's IP address and `Referer` are never passed on. HTTPS upstreams must have a valid certificate; use `SHARE_GATEWAY_UPSTREAM_CA_FILE` for a private CA.

## SSH aliases

1. Under **SSH aliases**, pick a name such as `build`, the service in front of your SSH server, and its port.
2. Install [websocat](https://github.com/vi/websocat) v1 on the client and copy **connection details** into `~/.ssh/config`:

   ```sshconfig
   Host build
       HostName build.share.example.com
       StrictHostKeyChecking yes
       ServerAliveInterval 30
       ProxyCommand websocat --binary --no-line wss://build.share.example.com/ssh
   ```

3. Add the server's public host key to `~/.ssh/known_hosts` under `build.share.example.com`. Copy it over a channel you trust, for example from `/etc/ssh/ssh_host_ed25519_key.pub` on the server's console.
4. Connect with `ssh user@build`.

Anyone can reach an alias, so your SSH server is what authenticates users. To use a different hostname, set **public hostname** on the alias.

## Configuration

### Portal settings

These can be changed in the portal under **Settings** and apply immediately. Setting the environment variable instead locks the value in the portal.

| Setting | Variable | Default |
|---|---|---|
| Shareable service roles | `SHARE_GATEWAY_SERVICE_ROLE` | `public-shareable` |
| Default link lifetime | `SHARE_GATEWAY_DEFAULT_TTL` | `1h` |
| Maximum link lifetime | `SHARE_GATEWAY_MAX_TTL` | `24h` |
| Maximum active shares | `SHARE_GATEWAY_MAX_SHARES` | `20` |
| Portal idle timeout | `SHARE_GATEWAY_SESSION_IDLE_TIMEOUT` | `30m` |
| Portal session lifetime | `SHARE_GATEWAY_SESSION_LIFETIME` | `12h` |

Service roles can be a comma-separated list. `*` offers every service the account can see.

### Environment variables

With Compose, put these in `.env`.

| Variable | Default | Purpose |
|---|---|---|
| `SHARE_GATEWAY_PUBLIC_DOMAIN` | required | Domain for generated links and SSH aliases |
| `ZITI_CONTROLLER_URL` | required | OpenZiti controller, starting with `https://` |
| `ZITI_CA_FILE` | system CAs | Additional CA for the controller |
| `ZITI_AUTH_MODE` | `auto` | Controller sign-in: `auto`, `oidc` or `legacy`. `auto` uses OIDC on 2.x and API sessions on 1.x |
| `SHARE_GATEWAY_ADMIN_HOST` | the public domain | Hostname of the portal |
| `SHARE_GATEWAY_LISTEN` | `:8443` | Address for plain HTTP from the reverse proxy |
| `SHARE_GATEWAY_STATE_DIR` | `/var/lib/ziti-share` | Saved shares, aliases and settings |
| `SHARE_GATEWAY_ALIAS_FILE` | `aliases.json` in the state directory | Saved SSH aliases |
| `SHARE_GATEWAY_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | Proxy addresses allowed to report the client's IP |
| `SHARE_GATEWAY_CLIENT_IP_HEADER` | `X-Ziti-Share-Client-IP` | Header those proxies use |
| `SHARE_GATEWAY_RESOURCE_PREFIX` | `ziti-share-` | Name prefix for OpenZiti identities and policies |
| `SHARE_GATEWAY_MANAGED_BY` | `ziti-share-gateway` | Tag for those resources. Use a different one for each gateway |
| `SHARE_GATEWAY_UPSTREAM_CA_FILE` | system CAs | Additional CA for HTTPS applications |
| `SHARE_GATEWAY_UPSTREAM_HEADER_TIMEOUT` | `30s` | Wait for an application to start responding |
| `SHARE_GATEWAY_SSH_DIAL_TIMEOUT` | `30s` | Wait for an SSH server to accept a connection |
| `SHARE_GATEWAY_MAX_BODY_BYTES` | `10737418240` | Largest request body (10 GiB) |
| `SHARE_GATEWAY_MAX_CONNECTIONS_PER_SHARE` | `64` | Concurrent connections to one share |
| `SHARE_GATEWAY_MAX_CONNECTIONS_TOTAL` | `256` | Concurrent connections to all shares |
| `SHARE_GATEWAY_PROVISION_TIMEOUT` | `45s` | Time allowed to create a share |
| `SHARE_GATEWAY_CLEANUP_INTERVAL` | `5s` | How often expired shares are removed |
| `SHARE_GATEWAY_SHUTDOWN_TIMEOUT` | `25s` | Time allowed to clean up when stopping |

### Reverse proxy

[`deploy/nginx.conf.example`](deploy/nginx.conf.example) is a complete nginx configuration, and [`deploy/nginx-aliases.conf.example`](deploy/nginx-aliases.conf.example) adds custom hostnames. Any proxy works if it:

- preserves `Host` and allows WebSocket upgrades (**Websockets Support** in Nginx Proxy Manager)
- doesn't log hostnames, because a generated link is a secret
- is the only thing that can reach port 8443

Sign-in attempts are limited to five a minute per client. Behind a proxy in another container, every visitor looks like the same client until you tell the gateway which proxy to trust:

```sh
SHARE_GATEWAY_TRUSTED_PROXIES=172.16.0.0/12
SHARE_GATEWAY_CLIENT_IP_HEADER=X-Real-IP
```

Only use a header that your proxy always overwrites or appends to.

## Security

- The portal keeps your OpenZiti credentials in memory only. They are never written to disk or sent to the browser.
- After the first sign-in, only the same OpenZiti account can use the portal until the gateway restarts.
- Revoking a share stops its traffic immediately, then deletes its identity and policy. Anything left after a crash is deleted at the next sign-in.
- Run one gateway per `SHARE_GATEWAY_MANAGED_BY` value. A second one would delete the first one's resources.
- Treat the state directory and its backups as secrets: `http-shares.json` contains working links.

## API

The portal's API uses the portal session cookie. Requests that change something also need the page's CSRF token in `X-CSRF-Token`.

| Request | Purpose |
|---|---|
| `GET /api/services` | List shareable services |
| `GET /api/shares` | List HTTP shares |
| `POST /api/shares` | Create an HTTP share |
| `DELETE /api/shares/{id}` | Revoke an HTTP share |

```json
{
  "serviceId": "abc123",
  "ttlSeconds": 3600,
  "description": "Temporary access",
  "exclusive": true,
  "aliases": ["app.example.com"]
}
```

Use `"noExpiry": true` instead of `ttlSeconds` for a share that stays until you revoke it. `upstreamScheme`, `upstreamHost` and `upstreamPort` override the service's target. `GET /healthz` reports that the gateway is running, and `GET /readyz` that it is unlocked.

## Development

You need Go 1.27.4 or later.

```sh
go test ./...
```

To test against a real OpenZiti network, start one and point the live test at it:

```sh
docker run -d --network host openziti/ziti-cli:2.0.9 edge quickstart \
  --ctrl-address localhost --router-address localhost --password admin

ZITI_TEST_CONTROLLER=https://localhost:1280 ZITI_TEST_USERNAME=admin ZITI_TEST_PASSWORD=admin \
  go test ./internal/ziti -run TestLiveController -v
```

## License

[Apache License 2.0](LICENSE)

## AI disclosure

ziti-share was built agentically: AI coding agents, using a mix of models, worked on its code, tests and documentation. The software itself doesn't use AI or send data to any AI service.
