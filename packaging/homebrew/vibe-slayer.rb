# Ready-to-sync Homebrew Tap formula for HusX99/homebrew-tap (Formula/vibe-slayer.rb).
# Update `version` and each `sha256` from the GitHub Release `SHA256SUMS.txt` on release.

class VibeSlayer < Formula
  desc "Anti-vibe-RE CLI: ring-backed AEAD vaults, sealed web/3D servers, and blind leak tracing"
  homepage "https://github.com/HusX99/vibe-slayer"
  version "2.0.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/HusX99/vibe-slayer/releases/download/v#{version}/vibe-slayer-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "805aa8c0e73598c1051e3e344186ebb32482cfe23c5d01910876367841449cba"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/HusX99/vibe-slayer/releases/download/v#{version}/vibe-slayer-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3bf66d7a93a18695c1645a4ee26e978fab53020d3f590f26e142815923fd7350"
    end

    on_arm do
      url "https://github.com/HusX99/vibe-slayer/releases/download/v#{version}/vibe-slayer-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "8d4e861c45bd0147257d0eb7246a662fa785c05829f51941f90dae5c7fef6ff0"
    end
  end

  def install
    bin.install "vibe-slayer"
    include.install "vibeslayer.h" if File.exist?("vibeslayer.h")
    lib.install "libvibeslayer.dylib" if OS.mac? && File.exist?("libvibeslayer.dylib")
    doc.install "README.md", "LICENSE"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/vibe-slayer --version")
    output = shell_output("#{bin}/vibe-slayer demo")
    assert_match "ok", output
  end
end
