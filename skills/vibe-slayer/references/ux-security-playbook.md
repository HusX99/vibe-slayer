# Silent-UX, All-Platform & Anti-RE Playbook

Protecting a site against automated AI reverse engineering must NEVER degrade legitimate human experience.

## Silent Boot & Cross-Page Continuity

- **No blocking cursor/tap modals**: Never inject interactive continuation overlays (e.g. `"Move cursor or tap anywhere to continue"` / `_vs_gate`) or flashing `"Loading..."` cards (`_vs_boot`) on page loads.
- **Keep cryptographic & hardware attestation silent**: Rely on per-navigation polymorphic Stage-1 scripts, SVG Cubic-Bezier key derivation, Worker-isolated HMAC/AES keys, parallel Worker wall-clock/gap/CPU-contention checks, dual-coordinate WebGL + Canvas/Audio/DOM/font witnesses, ECDH P-256 + AES-256-GCM `.vsweb` WebCrypto `SubtleCrypto` decryption, and persistent IP/subnet ban ledgers.
- **Domain-separated sliding cross-route verified session cookie**:
  - On first verified Stage-1 pass, derive a domain-separated subkey (e.g. `HMAC-SHA256(secret, "VS_SESSION_V1")`) separate from the per-route asset capability secret, and issue an `HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=300` cookie named `__Host-vs_s` (explicitly omitting `Domain` per RFC 6265bis `__Host-` prefix rules) whose signed payload carries application claims `(ip, uaHash, routeKey: "*")`.
  - On intra-site navigation (e.g. `/ -> /docs -> /pricing`), verify the session cookie **and** assert clean rate-limiter strike/tier state (`uaStrikes === 0 && tier === 0`) before setting `difficulty = 0`. That keeps page transitions silent and sub-100ms while preserving per-navigation `SubtleCrypto` asset decryption and preventing post-strike cookie replay from bypassing escalated PoW.
  - Never fabricate synthetic kinematics telemetry on the client when `requireHumanKinematics: false`; send `{}` and let `evaluateBlindTelemetry` skip kinematics cleanly.

## All-Platform Zero-FP Checklist

Every site or shield update must pass across all four human surfaces:

- **Desktop (`1440x900`)**: Zero console/CSP/page errors, zero failed network assets, zero horizontal overflow.
- **Tablet (`768x1024`)**: Verify hero typography contrast over animated WebGL/canvas backdrops meets the **`>= 4.5:1` project contrast target** (satisfying WCAG AA `4.5:1` for normal body/subheadline copy and exceeding WCAG AA `3:1` for qualifying large headings) via a responsive `@media (max-width: 1024px)` (covering `>= 768px`) legibility veil & text-shadow.
- **Mobile (`390x844`, touch)**: `<meta name="viewport" content="width=device-width, initial-scale=1.0">`, no clipped terminals/cards, lower mobile PoW (`powBits - 2`) on initial cold visit.
- **Social Media In-App Browsers (iOS `WKWebView` / Android WebView) & Preview Crawlers**:
   - Serve lightweight Open Graph HTML (`og:image`, `og:title`, `og:description`) to link-preview crawlers without minting Stage-1 tickets.
   - Allow atomic single-use script ticket rebind (`allowRebind: true`) for social-app link prefetching and Happy Eyeballs IPv4/IPv6 switches.
   - Include encrypted capability fallback header (e.g. `X-VS-C`) inside the Stage-2 encrypted metadata for cookie-lagging iOS `WKWebView` instances.

## Clean URLs, Path Traversal & Local-Only Playwright Boundary

- Redirect legacy `.html` paths (`/index.html` -> `301 /`) and forbid internal `.html` links in source HTML.
- Reject raw URI traversal (`..`, `%2e`, `%2f`, `%5c`, `\`, NUL) at reverse proxy, shield, and origin with uniform 0-byte `404`/`403`.
- Keep `.key` and `.vsweb` files (`0600` permissions) strictly outside any served static webroot (`vibe-slayer website` automatically excludes `sealed-deploy/`, `.key`, and `.vsweb` from `.vsweb` bundles; for raw static web servers, keep `sealed-deploy/` (`0700`) outside the served document root) and forbid symlinks escaping the site root.
- **Playwright Dev Boundary**: Run Playwright visual/UI regression checks strictly against loopback (`127.0.0.1`) dev/preview servers. Never ship `ALLOW_PLAYWRIGHT` or dev bypass flags inside production shields.

## Automated Verification Commands

```bash
vibe-slayer audit-ux <project-path> --strict --json
node <skill-dir>/scripts/verify-setup.js --dir <project-path> --strict --json
```
