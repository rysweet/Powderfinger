# typed: false
# frozen_string_literal: true

# Homebrew formula template for Powderfinger.
#
# This file is intended to live in a Homebrew tap
# (e.g. `cloud-ecosystem-security/homebrew-tap`) as
# `Formula/powderfinger.rb`. The release workflow is expected to substitute the
# @@VERSION@@ and @@SHA256@@ placeholders when publishing a new tagged release.
#
# Two install paths are supported:
#   1. Stable: build from a released source tarball (url + sha256).
#   2. HEAD:   build from the main branch of the upstream repo.
class Powderfinger < Formula
  desc "Deploy vulnerable Azure infrastructure and investigate tenants for CWE-mapped weaknesses"
  homepage "https://github.com/cloud-ecosystem-security/Powderfinger"
  license "MIT"
  head "https://github.com/cloud-ecosystem-security/Powderfinger.git", branch: "main"

  # The release workflow replaces @@VERSION@@ with the tag (without the leading
  # "v") and @@SHA256@@ with the sha256 of the source tarball.
  version "@@VERSION@@"
  url "https://github.com/cloud-ecosystem-security/Powderfinger/archive/refs/tags/v@@VERSION@@.tar.gz"
  sha256 "@@SHA256@@"

  depends_on "rust" => :build
  depends_on "azure-cli"
  depends_on "terraform"

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/pf-cli")
  end

  test do
    assert_match(/powderfinger/i, shell_output("#{bin}/powderfinger --version"))
    assert_match(/CWE-/, shell_output("#{bin}/powderfinger analyze CWE-532"))
  end
end
