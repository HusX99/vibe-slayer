# Packaging & Distribution Guide

[Back to README](../README.md)

Every tagged GitHub Release (`v*`) publishes portable binaries and native packages for Linux (`amd64` and `arm64`), Windows (`x86_64`), and macOS (`arm64`), licensed under Apache License 2.0.

## 1. Release artifacts

| Artifact | Compatibility |
| :--- | :--- |
| `vibe-slayer-v<ver>-x86_64-unknown-linux-musl.tar.gz` | Static Linux x86_64 CLI (zero `glibc` dependency; works on Debian, Ubuntu, Fedora, Rocky/RHEL, Arch, Alpine) |
| `vibe-slayer-v<ver>-aarch64-unknown-linux-musl.tar.gz` | Static Linux ARM64 CLI (zero `glibc` dependency) |
| `vibe-slayer-v<ver>-x86_64-unknown-linux-gnu.tar.gz` | CLI + Rust `vs-ffi` `libvibeslayer.so`/`libvibeslayer.a` + `vibeslayer.h` built on Debian 12 (`glibc 2.36`) for broad C/Go FFI compatibility |
| `vibe-slayer-v<ver>-x86_64-pc-windows-msvc.zip` | Windows `vibe-slayer.exe` + `vibeslayer.dll` (+ `vibeslayer.dll.lib`) + `vibeslayer.h` |
| `vibe-slayer-v<ver>-aarch64-apple-darwin.tar.gz` | macOS Apple Silicon `vibe-slayer` + `libvibeslayer.dylib` + `vibeslayer.h` |
| `.deb`, `.rpm`, `.apk` (`amd64` / `arm64`) | Native distro packages installing `/usr/bin/vibe-slayer`, `/usr/include/vibeslayer.h`, and docs in `/usr/share/doc/vibe-slayer/` |

## 2. Verify downloads

Always check release files against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/HusX99/vibe-slayer/releases):

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
```

## 3. Install by platform

### Debian & Ubuntu (`.deb`)

```bash
sudo apt-get update
sudo apt-get install -y ./vibe-slayer_*_amd64.deb
vibe-slayer --version
vibe-slayer demo
```

For C99 FFI linking against `libvibeslayer.so`, download the `x86_64-unknown-linux-gnu.tar.gz` archive and link with `-I/usr/include -L<extract-dir> -lvibeslayer`.

### Fedora, Rocky Linux & RHEL (`.rpm`)

```bash
sudo dnf install -y ./vibe-slayer-*.x86_64.rpm
vibe-slayer --version
```

### Alpine Linux (`.apk`)

```bash
apk add --allow-untrusted ./vibe-slayer_*_x86_64.apk
vibe-slayer --version
```

### Arch Linux (AUR)

Package template: [`packaging/aur/PKGBUILD`](../packaging/aur/PKGBUILD).

```bash
updpkgsums
makepkg --printsrcinfo > .SRCINFO
makepkg -si
```

### macOS & Linux (Homebrew)

Formula template: [`packaging/homebrew/vibe-slayer.rb`](../packaging/homebrew/vibe-slayer.rb).

```bash
brew tap HusX99/tap
brew install HusX99/tap/vibe-slayer
vibe-slayer --version
```

### Nix / NixOS

Uses the root [`flake.nix`](../flake.nix):

```bash
nix run github:HusX99/vibe-slayer -- demo
nix profile install github:HusX99/vibe-slayer
```

### Rust (`cargo-binstall`)

```bash
cargo binstall vibeslayer-core
```

### Windows (Scoop)

Bucket manifest: [`packaging/scoop/vibe-slayer.json`](../packaging/scoop/vibe-slayer.json).

```powershell
scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
scoop install husx99/vibe-slayer
vibe-slayer --version
```

## 4. Building Linux packages locally

Requires Docker and pinned `nFPM v2.49.0` (`packaging/nfpm.yaml`):

```bash
# 1. Download and verify nFPM v2.49.0
NFPM_URL="https://github.com/goreleaser/nfpm/releases/download/v2.49.0/nfpm_2.49.0_Linux_x86_64.tar.gz"
NFPM_SHA256="2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7"
curl -fsSL "$NFPM_URL" -o /tmp/nfpm.tar.gz
echo "${NFPM_SHA256}  /tmp/nfpm.tar.gz" | sha256sum -c -
tar -xzf /tmp/nfpm.tar.gz -C /tmp nfpm

# 2. Build static musl CLI in Alpine 3.21
docker run --rm -v "$PWD:/work:ro" -v /tmp/vs-musl-target:/target -w /work \
  -e CARGO_TARGET_DIR=/target -e RUSTFLAGS="-C target-feature=+crt-static" \
  alpine:3.21 sh -euxc '
    apk add --no-cache musl-dev gcc build-base curl ca-certificates
    curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    export PATH="$HOME/.cargo/bin:$PATH"
    cargo build --locked --release --target x86_64-unknown-linux-musl --bin vibe-slayer
  '

# 3. Package .deb, .rpm, and .apk (normalizes prerelease suffix for APK like release.yml)
mkdir -p /tmp/vs-pkg
export VERSION="$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)"/\1/')"
APK_VERSION="$(printf '%s' "$VERSION" | sed 's/-\([a-zA-Z]*\)\.\([0-9]\)/-\1\2/')"
export ARCH="amd64"
export BIN_PATH="/tmp/vs-musl-target/x86_64-unknown-linux-musl/release/vibe-slayer"
envsubst < packaging/nfpm.yaml > /tmp/vs-pkg/nfpm.rendered.yaml
for fmt in deb rpm; do
  /tmp/nfpm package --config /tmp/vs-pkg/nfpm.rendered.yaml --packager "$fmt" --target /tmp/vs-pkg/
done
VERSION="$APK_VERSION" envsubst < packaging/nfpm.yaml > /tmp/vs-pkg/nfpm-apk.rendered.yaml
/tmp/nfpm package --config /tmp/vs-pkg/nfpm-apk.rendered.yaml --packager apk --target /tmp/vs-pkg/
```
