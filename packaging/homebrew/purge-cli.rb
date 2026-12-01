# Homebrew formula TEMPLATE — UNPUBLISHED.
#
# Do not claim `brew install purge-cli` works. This file is a starting point for
# a maintainer-owned tap after publishing signed, notarized release artifacts
# and replacing the URL/SHA-256 below with real values.
class PurgeCli < Formula
  desc "Native macOS storage analysis and safety-first cleanup CLI"
  homepage "https://github.com/purge-cli/purge"
  url "https://github.com/purge-cli/purge/releases/download/v0.1.0/purge-0.1.0-universal-macos.tar.gz"
  sha256 "REPLACE_WITH_REAL_SHA256"
  license "MIT"
  version "0.1.0"

  depends_on :macos

  def install
    bin.install "purge-universal" => "purge"
  end

  test do
    assert_match "purge", shell_output("#{bin}/purge --version")
  end
end
