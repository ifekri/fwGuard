# Web Management Console Guide (`fwguard-web`)

`fwguard-web` is an optional, unprivileged, 100% Rust server-side-rendered (SSR) web dashboard built on Axum and Rustls. It never executes `nft` directly and communicates exclusively with `fwguardd` over `/run/fwguard/control.sock` (via kernel `SO_PEERCRED`).

---

## 1. Security Model

- **Enabled out-of-the-box with TLS 1.3 (optional loopback/off):** `fwguard install` and `.deb` packages automatically provision `fwguard-web.service` with a self-signed ECDSA TLS 1.3 certificate (`0600` private key, SANs populated from discovered host IPs), bind `0.0.0.0:8448`, and print the clickable URL in the terminal. Pass `--web-loopback` (SSH tunnel only) or `--no-web` to `fwguard install` if preferred.
- **No hardcoded default passwords:** On first install, `fwguard-web setup` generates a fresh cryptographically random 16-character passphrase via `OsRng`, stores only its Argon2id hash (`0600` `/var/lib/fwguard-web/users.json`), and displays it once in the root install summary. Subsequent upgrades preserve existing credentials.
- **Random 8-character stealth login path:** Every installation generates a cryptographically random 8-character alphanumeric path (e.g., `/aBtF50bv`, configurable in **Panel Settings**). Unauthenticated requests to `/`, `/login`, or any wrong slug return `404 Not Found`.
- **Cleartext non-loopback rejected:** Passing a non-loopback address to `fwguard-web serve` without `--allow-public-bind` AND TLS (`--tls-auto` or `--tls-cert`/`--tls-key`) is rejected at startup.
- **Hardened auth & HTTP headers:** Argon2id password hashes (`0600` credential file), `HttpOnly; SameSite=Strict` cookies (`Secure` when TLS is enabled), 30-minute idle / 12-hour absolute session expiry, constant-time CSRF tokens, `Sec-Fetch-Site` validation, per-client login rate limiting (5 failures -> 120s cooldown), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and strict CSP (`script-src 'none'` on all pages except `/logs`, which permits only the embedded zero-dependency SSE updater `/assets/live-logs.js` via `script-src 'self'`).

Query the host-specific URL anytime from the terminal:

```bash
sudo fwguard web url
```

---

## 2. Enrolling the Local Administrator

Enroll an administrator account before starting the web server. Use `--password-stdin` so secrets never appear in `ps` output or shell history (password must be `10..=128` bytes):

```bash
printf '%s\n' 'YourStrongPassphraseHere!' | sudo -u fwguard-web \
  /usr/lib/fwguard/fwguard-web \
  --auth-file /var/lib/fwguard-web/users.json \
  enroll --username admin --password-stdin
```

The command writes:
- `/var/lib/fwguard-web/users.json` (`0600` Argon2id hash store)
- `/var/lib/fwguard-web/config.json` (`0600` storing the generated 8-character `login_slug`)

And prints the unique login path, e.g.:
```text
Login Path: /Xy9Kp2Qw  (8-char secret path)
```

You can also pass `--login-path <8-CHAR-SLUG>` during `enroll`, or rotate/customize it anytime under **Panel Settings** (`/settings`) in the web UI.

---

## 3. Running Locally via SSH Port Forwarding (Recommended)

By default, [packaging/systemd/fwguard-web.service](../../packaging/systemd/fwguard-web.service) binds strictly to `127.0.0.1:8448`:

```bash
sudo systemctl enable --now fwguard-web.service
```

Forward port `8448` over your SSH session from your workstation:

```bash
ssh -L 8448:127.0.0.1:8448 operator@your-server-ip
```

Then open in your browser:
`http://127.0.0.1:8448/<YOUR_8_CHAR_SLUG>`

---

## 4. Optional Direct HTTPS Exposure (TLS 1.3)

If you cannot use an SSH tunnel and explicitly want direct HTTPS access on port `8448`:

1. Create a systemd drop-in override:
   ```bash
   sudo systemctl edit fwguard-web.service
   ```
2. Override `ExecStart` with either auto-generated ECDSA TLS (`--tls-auto`) or an existing Let's Encrypt certificate (`--tls-cert` + `--tls-key`):

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/lib/fwguard/fwguard-web \
     --auth-file /var/lib/fwguard-web/users.json \
     serve \
     --bind 0.0.0.0:8448 \
     --allow-public-bind \
     --tls-auto /var/lib/fwguard-web/tls \
     --tls-san your-domain-or-ip.example \
     --socket /run/fwguard/control.sock
   ```
   *(Or replace `--tls-auto` and `--tls-san` with `--tls-cert /etc/letsencrypt/live/.../fullchain.pem --tls-key /etc/letsencrypt/live/.../privkey.pem`, ensuring `fwguard-web` has read access to the cert/key.)*

3. Allow TCP port `8448` (ideally restricted to your trusted admin IP/CIDR) in your firewall policy before reloading `fwguard-web.service`:
   ```bash
   sudo systemctl restart fwguard-web.service
   ```

> **Note on MFA:** TOTP / WebAuthn MFA is planned in [docs/12-WEB-UI.md](../12-WEB-UI.md) and is not yet implemented in `0.1.0-alpha`. For public exposure without MFA, restrict port `8448` by source IP or use SSH/VPN tunneling.

---

## 5. Offline Preview Mode (Safe Demo)

You can inspect all 9 Web UI views locally with zero root permissions and zero kernel changes:

```bash
cargo run -p fw-web -- \
  --auth-file /tmp/fwg-users.json \
  --config-file /tmp/fwg-cfg.json \
  enroll --username admin --password-stdin <<< 'CorrectHorseBattery99!'

cargo run -p fw-web -- \
  --auth-file /tmp/fwg-users.json \
  --config-file /tmp/fwg-cfg.json \
  serve --bind 127.0.0.1:8448 \
  --preview-fixtures fixtures/hosts/ubuntu-24.04
```

---

## 6. Optional Offline GeoIP Database

On the **Live Traffic Logs** (`/logs`) view, `fwguard-web` resolves country codes and crisp inline SVG flags completely offline (zero runtime external requests). By default it uses built-in fallback prefixes plus special ranges (`LO` for loopback, `LAN` for RFC 1918/ULA/CGNAT).

To supply a full sorted IPv4 TSV/CSV database (`start_u32\tend_u32\tCC`):
- Place it at `/usr/share/fwguard/geoip-country.tsv` or `/var/lib/fwguard/geoip-country.tsv`, or
- Set `FWGUARD_GEOIP_DB=/path/to/geoip-country.tsv`.

---

## 7. Panel Settings & Auto-Update Toggle (`/settings`)

Under **Panel Settings** (`/settings`), an authenticated administrator can:
- Inspect, customize, or rotate the secret 8-character login slug (`/abcdefgh`) live.
- Rotate the Argon2id administrator password.
- View the active FWGuard version, `fwguard-updater.timer` status, and switch **Automatic Updates ON or OFF** (`POST /settings/auto-update` backed by `fwguardd` IPC `update.configure`).
