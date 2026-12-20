# Deployment & Reverse Proxies

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [CLI & Configuration](./cli-and-configuration.md) | [Websites & Web Components](./web-and-web-components.md) | [3D Streaming](./3d-shield-and-stream.md)

`vibe-slayer serve` and `vibe-slayer serve-3d` run on an async Tokio/Axum server supporting HTTP/1.1 and HTTP/2. In production, bind VibeSlayer to localhost (`127.0.0.1`) and put Nginx, Caddy, or Cloudflare in front to terminate HTTPS.

## 1. Recommended production stack

1. **TLS & edge caching:** Terminate HTTPS at Nginx, Caddy, or Cloudflare.
2. **Active anti-bot & anti-proxy gate (optional):** Place [ProxySnare](https://github.com/HusX99/proxysnare) and [VeilBreak](https://github.com/HusX99/veilbreak) in front of VibeSlayer if you want to actively block automated browsers, `curl`, and Burp/Caido replay tools. Share a `>= 32`-byte secret via `VEILBREAK_UPSTREAM_SIGN_KEY` (on `veilbreak protect`) and `VS_VEILBREAK_KEY` (on `vibe-slayer serve` / `serve-3d`) to enforce `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) origin handoff—see [`docker-compose.yml`](../docker-compose.yml). Match VeilBreak's `--paths` to the upstream server you are fronting:
   - **Sealed web (`vibe-slayer serve`)**: run `veilbreak protect --mode balanced --paths /__vibeslayer/lease,/assets`. The empty HTML bootstrap shell (`/`, `/__vibeslayer/loader.js`, `/healthz`, and SPA fallback) remains reachable so VeilBreak can inject its browser gate, while `POST /__vibeslayer/lease` and `GET /assets/*` fail closed (`403`) without a valid MAC.
   - **3D pixel streaming (`vibe-slayer serve-3d`)**: run `veilbreak protect --mode balanced --paths /v1/models,/v1/forensics/trace`. `/healthz`, `/v1/embed/vs-3d-viewer.js`, `/v1/models/{id}/poster`, and CORS `OPTIONS` preflights remain reachable on `serve-3d`, while session, frame, turntable, and forensic trace APIs fail closed (`403`) without a valid MAC. For cross-origin embeds behind Nginx/Caddy (or when tightening VeilBreak beyond `balanced`), pass `OPTIONS` preflights directly to `serve-3d` (which enforces `--allow-origin` before the handoff layer) while routing all `GET`/`POST` API traffic through VeilBreak so verified requests receive `X-VeilBreak-Verified`.
3. **VibeSlayer origin (`127.0.0.1`):** Run `vibe-slayer serve` (for `.vsweb` sites) or `vibe-slayer serve-3d` (for 3D streaming) bound only to loopback.

## 2. Reverse proxy examples

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name app.example.com;

    ssl_certificate     /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Connection "";
        proxy_buffering off;
    }
}
```

Start VibeSlayer behind Nginx (use port `8080` in `proxy_pass` for `serve`, or update `proxy_pass` to `http://127.0.0.1:8090` when proxying `serve-3d`):

```bash
# Sealed web site (upstream 127.0.0.1:8080)
./target/release/vibe-slayer serve ./site.vsweb \
  --bind 127.0.0.1:8080 \
  --key-file /etc/vibeslayer/site.key \
  --allow-anonymous-public-site

# 3D pixel streaming (upstream 127.0.0.1:8090; update Nginx proxy_pass / Caddy reverse_proxy to 127.0.0.1:8090)
./target/release/vibe-slayer serve-3d /srv/models \
  --bind 127.0.0.1:8090 \
  --key-file /etc/vibeslayer/watermark.key \
  --auth-key-file /etc/vibeslayer/auth.key \
  --allow-origin https://app.example.com \
  --frame-ancestors "'self' https://app.example.com" \
  --trust-proxy 127.0.0.1/32
```

### Caddy (automatic HTTPS)

```caddyfile
app.example.com {
    # Use 127.0.0.1:8080 for `serve`, or 127.0.0.1:8090 for `serve-3d`
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto {scheme}
        flush_interval -1
    }
}
```

> **Trust-proxy safety:** Only list proxy IP ranges (CIDRs) you control in `--trust-proxy` (for example `127.0.0.1/32` or a private VPC subnet like `10.0.0.0/8`). Leaving `--trust-proxy` unset ignores `X-Forwarded-For` so clients cannot spoof their IP address.

## 3. Production hygiene checklist

1. **Keep keys `0600` and outside the webroot:** Store `.key` files in a restricted directory such as `/etc/vibeslayer/` (`chmod 600`). Pass `--key-file`, `--key-stdin`, or `VIBESLAYER_KEY` instead of `--key`.
2. **Separate bundle/watermark keys from auth keys:** Use a distinct `--auth-key-file` for signing session tokens (`web:lease`, `stream:3d`, `forensics:trace`).
3. **Never enable dev flags in production:** Do not pass `--allow-unauthenticated-trace`, `--allow-any-origin`, or `--allow-insecure-key-file` on public servers.
4. **Pin origins and frame ancestors on `serve-3d`:** Set `--allow-origin https://your-site.example` and `--frame-ancestors "'self' https://your-site.example"` explicitly.
5. **Run `audit-ux` before deploy:** Catch blocking cursor prompts, broken routes, or low tablet/mobile contrast with `vibe-slayer audit-ux ./dist --strict`.
6. **Health checks:** Point your load balancer or container health probe at `GET /healthz` (supported on both `serve` and `serve-3d`, and exempt from `VS_VEILBREAK_KEY` handoff verification).

## 4. Common errors and fixes

| Symptom or HTTP status | Likely cause | Fix |
| :--- | :--- | :--- |
| CLI refuses to read `--key-file` | Key file is readable by group or others on Unix | Run `chmod 600 <key-file>` |
| `serve` exits on startup | Neither `--auth-key-file` nor `--allow-anonymous-public-site` was set | Pass `--auth-key-file` for private apps or `--allow-anonymous-public-site` for public sites |
| `401` / `403` on `/__vibeslayer/lease` or `/v1/models/.../session` | Missing, expired, or wrong-scope bearer token | Mint a fresh token with the matching `--origin`, `--asset-id`, and `--scope` (`web:lease` or `stream:3d`) |
| `403` on `/v1/forensics/trace` | Token lacks `forensics:trace` scope | Mint a trace token with `--scope forensics:trace` |
| `404` on SPA client-side route | `--no-spa-fallback` is enabled | Remove `--no-spa-fallback` so unknown paths load the bootstrap shell |
| `408 Request Timeout` | Upstream took longer than the 20s request timeout | Check server CPU load for 3D rendering or proxy buffering (`proxy_buffering off`) |
| `413 Payload Too Large` | Request exceeded route body limit (16 KiB JSON / 4 MiB trace image) | Resize uploaded trace images under 4 MiB |
