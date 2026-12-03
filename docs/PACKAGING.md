# Packaging & Multi-Distro Distribution Guide

Vibe-Slayer ships portable native binaries and distro packages across Linux (`amd64` / `arm64`), Windows (`x86_64`), and macOS (`arm64`) from every tagged GitHub Release (`v*`).

## Binary Portability Architecture

| Target Artifact | Build Environment | Runtime Compatibility |
| :--- | :--- | :--- |
| `vibe-slayer-v<ver>-x86_64-unknown-linux-musl.tar.gz` | Native `alpine:3.21` (`+crt-static`) | Statically linked ELF — zero `glibc` dependency; runs on Debian 12/13, Ubuntu 22.04/24.04, Fedora 42, Rocky/RHEL 9, Arch, and Alpine 3.21 |
| `vibe-slayer-v<ver>-aarch64-unknown-linux-musl.tar.gz` | Native `alpine:3.21` on `ubuntu-24.04-arm` (`+crt-static`) | Statically linked ARM64 ELF — zero `glibc` dependency across all ARM64 Linux distros |
| `vibe-slayer-v<ver>-x86_64-unknown-linux-gnu.tar.gz` | Baseline `debian:12` (`glibc 2.36`) | CLI + dynamic C99 FFI `libvibeslayer.so` + `vibeslayer.h` compatible with Debian 12/13, Ubuntu 24.04, Fedora, Rocky, and Arch without `GLIBC_2.41` symbol traps |
| `vibe-slayer-v<ver>-x86_64-pc-windows-msvc.zip` | `windows-2025` (MSVC) | Native `vibe-slayer.exe` + `libvibeslayer.dll` + `vibeslayer.h` |
| `vibe-slayer-v<ver>-aarch64-apple-darwin.tar.gz` | `macos-15` (Apple Silicon) | Native `vibe-slayer` + `libvibeslayer.dylib` + `vibeslayer.h` |
| `.deb`, `.rpm`, `.apk` (`amd64` / `arm64`) | `nFPM v2.49.0` (`packaging/nfpm.yaml`) | Wraps the static `musl` CLI at `/usr/bin/vibe-slayer`, `/usr/include/vibeslayer.h`, and docs at `/usr/share/doc/vibe-slayer/` |

> **Why static `musl` + baseline `debian:12` `glibc`?**
> Building a dynamically linked binary on bleeding-edge runners (such as Debian 13 with `glibc 2.41`) breaks older LTS targets with `GLIBC_2.41 not found`. Compiling the CLI statically inside `alpine:3.21` eliminates libc ABI coupling entirely, while compiling `libvibeslayer.so` inside `debian:12` (`glibc 2.36`) keeps downstream C99/Go FFI callers portable everywhere.

---

## Installing on Each Platform

Always verify release downloads against `SHA256SUMS.txt` from the GitHub Release page:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
```

### Debian 13 (Trixie) & Ubuntu 24.04 / 22.04 (`.deb` / APT)

Download the `.deb` for `amd64` or `arm64` from [GitHub Releases](https://github.com/HusX99/vibe-slayer/releases):

```bash
sudo apt-get update
sudo apt-get install -y ./vibe-slayer_*_amd64.deb
vibe-slayer --version
vibe-slayer demo
```

For C99 FFI linking against `libvibeslayer.so`, download the `x86_64-unknown-linux-gnu.tar.gz` archive (built against `glibc 2.36`) and link with `-I/usr/include -L<extract-dir> -lvibeslayer`.

### Fedora 42 & Rocky Linux / RHEL 9 (`.rpm` / DNF)

```bash
sudo dnf install -y ./vibe-slayer-*.x86_64.rpm
vibe-slayer --version
vibe-slayer demo
```

### Alpine Linux 3.21 (`.apk` / APK)

Alpine prerelease `.apk` versions strip the dot inside the prerelease suffix (`2.0.0-alpha.1` → `2.0.0_alpha1`, producing `vibe-slayer_2.0.0_alpha1_x86_64.apk`):

```bash
apk add --allow-untrusted ./vibe-slayer_2.0.0_alpha1_x86_64.apk
vibe-slayer --version
vibe-slayer demo
```

### Arch Linux (AUR)

A ready-to-publish `-bin` package template lives at [`packaging/aur/PKGBUILD`](../packaging/aur/PKGBUILD).

Maintainer publish steps for AUR (`vibe-slayer-bin`):

```bash
# 1. Copy packaging/aur/PKGBUILD into your AUR git clone
# 2. Update pkgver and populate sha256sums_x86_64 / sha256sums_aarch64 from SHA256SUMS.txt
updpkgsums
makepkg --printsrcinfo > .SRCINFO
makepkg -si
```

### macOS & Linux (Homebrew Tap)

A ready-to-sync formula lives at [`packaging/homebrew/vibe-slayer.rb`](../packaging/homebrew/vibe-slayer.rb) targeting `HusX99/homebrew-tap`:

```bash
brew tap HusX99/tap
brew install HusX99/tap/vibe-slayer
vibe-slayer --version
```

Maintainers update `version` and each platform `sha256` from `SHA256SUMS.txt` into `Formula/vibe-slayer.rb` in `HusX99/homebrew-tap`.

### NixOS, Linux & macOS (Nix Flake)

The root [`flake.nix`](../flake.nix) supports direct installation and ephemeral execution:

```bash
# Run directly without installing
nix run github:HusX99/vibe-slayer -- demo

# Install into your user profile
nix profile install github:HusX99/vibe-slayer

# Enter the polyglot development shell (Rust, GCC, Go, Node.js 22)
nix develop github:HusX99/vibe-slayer
```

### Rust (`cargo-binstall`)

`vibeslayer-native-core/rust_core/Cargo.toml` defines `[package.metadata.binstall]` pointing directly at GitHub Release tarballs and Windows `.zip` archives:

```bash
cargo binstall vibeslayer-core
```

### Windows (Scoop & WinGet)

- **Scoop:** A ready-to-sync bucket manifest lives at [`packaging/scoop/vibe-slayer.json`](../packaging/scoop/vibe-slayer.json) with `checkver` + `autoupdate` wired to `SHA256SUMS.txt`:
  ```powershell
  scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
  scoop install husx99/vibe-slayer
  vibe-slayer --version
  ```
- **WinGet:** Submit `HusX99.VibeSlayer` manifests to `microsoft/winget-pkgs` referencing `vibe-slayer-v<ver>-x86_64-pc-windows-msvc.zip` (`InstallerType: zip`, `NestedInstallerType: portable`, `RelativeFilePath: vibe-slayer-v<ver>-x86_64-pc-windows-msvc\vibe-slayer.exe`, and the SHA-256 digest from `SHA256SUMS.txt`).

---

## Hosted Package Registries (APT / RPM / OCI)

Once `.deb`, `.rpm`, and `.apk` artifacts are produced by `.github/workflows/release.yml`, maintainers can publish them into managed repositories:

1. **Cloudsmith (APT + RPM + Alpine):**
   ```bash
   cloudsmith push deb husx99/vibe-slayer/any-distro/any-version dist/vibe-slayer_*.deb
   cloudsmith push rpm husx99/vibe-slayer/any-distro/any-version dist/vibe-slayer-*.rpm
   cloudsmith push alpine husx99/vibe-slayer/alpine/v3.21 dist/vibe-slayer_*.apk
   ```
2. **openSUSE Build Service (OBS):** Create an OBS package targeting Debian 13, Ubuntu 24.04, Fedora 42, and Rocky 9 to publish signed native APT and DNF repositories with automatic GPG metadata.
3. **Self-Hosted GitHub Pages APT Repo (`reprepro`):** Index signed `.deb` packages into a dedicated `apt` branch/repo using `reprepro` and serve over HTTPS with a published detached GPG public key.
4. **GitHub Container Registry (GHCR) OCI Artifacts:** Distribute release archives and packages via [ORAS](https://oras.land/) to `ghcr.io/husx99/vibe-slayer:<tag>`:
   ```bash
   oras push ghcr.io/husx99/vibe-slayer:v2.0.0-alpha.1 \
     dist/vibe-slayer_*.deb:application/vnd.debian.binary-package \
     dist/vibe-slayer-*.rpm:application/x-rpm \
     dist/vibe-slayer_*.apk:application/vnd.alpine.apk \
     dist/SHA256SUMS.txt:text/plain
   ```

---

## Building Native Packages Locally (`nFPM v2.49.0`)

```bash
# 1. Download pinned nFPM v2.49.0 and verify SHA-256
NFPM_URL="https://github.com/goreleaser/nfpm/releases/download/v2.49.0/nfpm_2.49.0_Linux_x86_64.tar.gz"
NFPM_SHA256="2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7"
curl -fsSL "$NFPM_URL" -o /tmp/nfpm.tar.gz
echo "${NFPM_SHA256}  /tmp/nfpm.tar.gz" | sha256sum -c -
tar -xzf /tmp/nfpm.tar.gz -C /tmp nfpm

# 2. Build static musl CLI inside Alpine 3.21
docker run --rm -v "$PWD:/work:ro" -v /tmp/vs-musl-target:/target -w /work \
  -e CARGO_TARGET_DIR=/target -e RUSTFLAGS="-C target-feature=+crt-static" \
  alpine:3.21 sh -euxc '
    apk add --no-cache musl-dev gcc build-base curl ca-certificates
    curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    export PATH="$HOME/.cargo/bin:$PATH"
    cargo build --locked --release --target x86_64-unknown-linux-musl --bin vibe-slayer
  '

# 3. Package .deb, .rpm, and .apk via packaging/nfpm.yaml
mkdir -p /tmp/vs-pkg
export VERSION="$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)"/\1/')"
APK_VERSION="$(printf '%s' "$VERSION" | sed 's/-\([a-zA-Z]*\)\.\([0-9]\)/-\1\2/')"
export ARCH="amd64"
export BIN_PATH="/tmp/vs-musl-target/x86_64-unknown-linux-musl/release/vibe-slayer"
envsubst < packaging/nfpm.yaml > /tmp/vs-pkg/nfpm.rendered.yaml
for fmt in deb rpm; do
  /tmp/nfpm package --config /tmp/vs-pkg/nfpm.rendered.yaml --packager "$fmt" --target /tmp/vs-pkg/
done
# Normalize Alpine prerelease dot (e.g., 2.0.0-alpha.1 -> 2.0.0-alpha1 -> vibe-slayer_2.0.0_alpha1_x86_64.apk)
VERSION="$APK_VERSION" envsubst < packaging/nfpm.yaml > /tmp/vs-pkg/nfpm.apk.rendered.yaml
/tmp/nfpm package --config /tmp/vs-pkg/nfpm.apk.rendered.yaml --packager apk --target /tmp/vs-pkg/
```
