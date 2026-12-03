# Ready-to-sync Homebrew Tap formula for HusX99/homebrew-tap (Formula/vibe-slayer.rb).
# Update `version` and each `sha256` from the GitHub Release `SHA256SUMS.txt` on release.

class VibeSlayer < Formula
  desc "Anti-vibe-RE CLI: ring-backed AEAD vaults, sealed web/3D servers, and blind leak tracing"
  homepage "https://github.com/HusX99/vibe-slayer"
  version "2.0.0-alpha.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/HusX99/vibe-slayer/releases/download/v#{version}/vibe-slayer-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "1045aec30119fb8b64b6c2f4249ce3030cc322dce488f1876ac99af7646ff168"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/HusX99/vibe-slayer/releases/download/v#{version}/vibe-slayer-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "0d55640642daed0f65869efc89e283ef0b751a2ad46b04605f37dae047138303"
    end

    on_arm do
      url "https://github.com/HusX99/vibe-slayer/releases/download/v#{version}/vibe-slayer-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "2f82823be0bfdc90ebee30983efbfbd4c3430fb6b4cd027063ab56311279701b"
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
