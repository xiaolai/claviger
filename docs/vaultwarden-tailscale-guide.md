# Self-Hosted Vaultwarden over Tailscale Only (and Headscale)

> Bind Vaultwarden strictly to `127.0.0.1:8080`. Publish it privately inside your Tailnet with `tailscale serve` so you get valid HTTPS with zero public ports open to the internet. If you want zero reliance on Tailscale Inc.'s coordination servers, swap the control plane for your own self-hosted Headscale.

Published web version: [claviger.pro/vaultwarden](https://claviger.pro/vaultwarden)

## 1. Why Vaultwarden + Tailscale-only?

A public password server invites automated vulnerability scanners, brute-force traffic, and credential stuffing from the first hour it goes online. Keeping Vaultwarden behind a private WireGuard mesh removes your server from the public internet entirely while keeping native multi-device sync across iOS, iPadOS, macOS, Android, Desktop, and Browser.

- **Zero public ports:** Ports `80`, `443`, and `8080` stay closed on the public interface. Nobody outside your Tailnet can even reach a TLS handshake.
- **No shared vendor honey pot:** Your encrypted vault lives on hardware you control (a home mini PC, Raspberry Pi, NAS, or small VPS) instead of a centralized cloud password provider.
- **Stock Bitwarden protocol:** Claviger speaks standard Vaultwarden HTTPS APIs (including FIDO2 passkeys) with zero server patches and keeps an encrypted offline cache on each device.

| Model | Public ports open | TLS certificates | External dependency |
| --- | --- | --- | --- |
| **Public HTTPS Vaultwarden** | 443 (and 80 for ACME) | Reverse proxy (Caddy / Nginx) | Public DNS + exposed attack surface |
| **Vaultwarden + Tailscale Serve** | None (0 public ports) | Automatic via Tailscale MagicDNS | Tailscale coordination plane (data stays E2E WireGuard) |
| **Vaultwarden + Self-Hosted Headscale** | Only your Headscale control plane | Caddy (internal CA or ACME DNS-01) | None (100% sovereign infrastructure) |

## 2. Step 1: Run Vaultwarden bound strictly to loopback

Run Vaultwarden on any Linux host or home server with Docker Compose. Bind the container port explicitly to `127.0.0.1:8080` so Docker never publishes port 8080 on your LAN or public IP. Replace `<machine>` and `<tailnet>` with the hostname and tailnet suffix shown in your Tailscale admin panel.

```yaml
# docker-compose.yml
services:
  vaultwarden:
    image: vaultwarden/server:latest
    container_name: vaultwarden
    restart: unless-stopped
    environment:
      DOMAIN: "https://<machine>.<tailnet>.ts.net"
      # Flip to "false" right after creating your account
      SIGNUPS_ALLOWED: "true"
      INVITATIONS_ALLOWED: "false"
      SHOW_PASSWORD_HINT: "false"
      WEBSOCKET_ENABLED: "true"
    volumes:
      - ./vw-data:/data
    ports:
      - "127.0.0.1:8080:80"
```

Start the container and verify it answers on loopback only:

```sh
mkdir -p ~/vaultwarden && cd ~/vaultwarden
docker compose up -d
curl -sI http://127.0.0.1:8080/alive
ss -tlnp | grep 8080
```

Confirm `curl` returns `HTTP/1.1 200 OK` and `ss` shows `127.0.0.1:8080` (never `0.0.0.0:8080` or `*:8080`).

## 3. Step 2: Expose strictly over Tailscale with automatic HTTPS

Install Tailscale on the same host and join your Tailnet. In the Tailscale admin console under **DNS**, enable both **MagicDNS** and **HTTPS Certificates**. Then run `tailscale serve` to terminate TLS automatically and proxy traffic to your loopback Vaultwarden container:

```sh
sudo tailscale up
sudo tailscale serve --bg http://127.0.0.1:8080
tailscale serve status
```

`tailscale serve` keeps the HTTPS endpoint strictly private inside your Tailnet. Never run `tailscale funnel` for a password manager, because Funnel opens the service to the public internet.

Lock down the host firewall so incoming connections are accepted only through the Tailscale interface:

```sh
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow in on tailscale0
sudo ufw enable
sudo ufw status verbose
```

Verify you still have SSH access over Tailscale before closing your current terminal session. With this rule set in place, the host responds only to authenticated devices on your Tailnet.

## 4. Step 3: Create your account, lock signups & automate backups

From a laptop or phone connected to your Tailnet, open `https://<machine>.<tailnet>.ts.net` and create your account using a unique six-word Diceware master passphrase. See [`docs/security-guide.md`](security-guide.md) (or [claviger.pro/guide](https://claviger.pro/guide)) for how to generate and store your paper recovery sheet.

Immediately disable new signups in `docker-compose.yml` so nobody else can register on your instance:

```sh
sed -i 's/SIGNUPS_ALLOWED: "true"/SIGNUPS_ALLOWED: "false"/' ~/vaultwarden/docker-compose.yml
cd ~/vaultwarden && docker compose up -d
```

### Daily SQLite backups (never raw-copy an active database)

SQLite runs in WAL mode inside Vaultwarden. Use SQLite's online `.backup` command rather than copying `db.sqlite3` while the server is writing, then bundle your RSA keys and attachments and encrypt the archive before sending it off-host:

```bash
#!/usr/bin/env bash
set -euo pipefail

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

sqlite3 "$HOME/vaultwarden/vw-data/db.sqlite3" ".backup '$STAGE/db.sqlite3'"
cp -a "$HOME/vaultwarden/vw-data"/rsa_key* "$STAGE/" 2>/dev/null || true
cp -a "$HOME/vaultwarden/vw-data/attachments" "$STAGE/" 2>/dev/null || true

mkdir -p "$HOME/vaultwarden-backups"
tar -C "$STAGE" -czf - . | age -r "$AGE_RECIPIENT" > "$HOME/vaultwarden-backups/vw-$STAMP.tar.gz.age"
find "$HOME/vaultwarden-backups" -name 'vw-*.tar.gz.age' -mtime +30 -delete
```

Sync `~/vaultwarden-backups` to a second machine, NAS, or encrypted cloud bucket, and test restoring one backup into a fresh temporary container so you know the procedure works before you ever need it.

## 5. Step 4: Connect Claviger across all your devices

Install Tailscale on each device you use (iOS, iPadOS, macOS, Android, Windows, or Linux) and sign in to the same Tailnet. Then install Claviger from the [Apple App Store](https://apps.apple.com/app/id6845828909) or [GitHub Releases](https://github.com/xiaolai/claviger/releases).

1. **Point Claviger at your Tailnet URL:** Open Claviger, choose **Self-Hosted Vaultwarden**, and enter `https://<machine>.<tailnet>.ts.net` as the server URL. Because Tailscale provisions a real Let's Encrypt certificate for your MagicDNS hostname, iOS, macOS, Android, and desktop clients trust it automatically with zero custom CA installs.
2. **Sign in and enable biometrics + AutoFill:** Sign in with your email and master passphrase. All encryption, Argon2id key derivation, TOTP generation, and passkey signing run strictly on your device. Enable Face ID / Touch ID and turn on system AutoFill and Passkeys.
3. **Work offline without worry:** When Tailscale is turned off or you are offline, Claviger keeps your encrypted offline snapshot readable on device so AutoFill, passwords, and TOTP keep working. Whenever Tailscale reconnects, Claviger syncs cleanly. You can also keep a standalone local `.claviger` vault mounted side by side for items you never want on any server.

## 6. Step 5: Full sovereignty with self-hosted Headscale

Standard Tailscale encrypts your Vaultwarden traffic peer-to-peer with WireGuard, so Tailscale Inc. never sees inside the tunnel. However, Tailscale Inc. still operates the coordination control plane (node discovery, WireGuard public-key exchange, and MagicDNS).

If you do not want to depend on Tailscale Inc. at all, you can replace the control plane with **Headscale**, an open-source, self-hosted implementation of the Tailscale control server. You keep using the exact same official Tailscale apps on iOS, macOS, Android, Windows, and Linux, pointed at your own coordination server:

```sh
sudo tailscale up --login-server https://headscale.<your-domain>
```

### HTTPS certificates on a Headscale mesh

Headscale does not use Tailscale Inc.'s managed `ts.net` certificates. Instead, place a lightweight reverse proxy such as **Caddy** on your Vaultwarden host bound to your mesh IP (or private hostname) and issue automatic Let's Encrypt TLS certificates via **ACME DNS-01** (no public port 80 or 443 required):

```caddyfile
vault.<your-domain> {
  tls {
    dns cloudflare {env.CF_API_TOKEN}
  }
  encode zstd gzip
  reverse_proxy 127.0.0.1:8080
}
```

Point the DNS record for `vault.<your-domain>` strictly at your server's private mesh IP (or resolve it via Headscale's built-in `extra_records` DNS), keep public ports closed on the Vaultwarden host, and you have a 100% sovereign personal password stack: your vault, your Vaultwarden server, and your own WireGuard mesh control plane.

## References

- Vaultwarden: https://github.com/dani-garcia/vaultwarden
- Tailscale Serve: https://tailscale.com/kb/1312/serve
- Headscale: https://github.com/juanfont/headscale
- Claviger Personal Password Management Security Strategy: [`docs/security-guide.md`](security-guide.md)
