# Homebrew Formula for cryptkeeper-cli (publish to cryptkeeperhq/homebrew-tap as Formula/cryptkeeper-cli.rb)
class CryptkeeperCli < Formula
  desc "CLI for CryptKeeper — Post-Quantum KMS, PKI, Secrets Vault, Transform & Encrypted WAL"
  homepage "https://github.com/cryptkeeperhq/cryptkeeper"
  version "2.0.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/cryptkeeperhq/cryptkeeper/releases/download/v#{version}/cryptkeeper-cli_#{version}_darwin_arm64"
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    else
      url "https://github.com/cryptkeeperhq/cryptkeeper/releases/download/v#{version}/cryptkeeper-cli_#{version}_darwin_amd64"
      sha256 "REPLACE_WITH_DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/cryptkeeperhq/cryptkeeper/releases/download/v#{version}/cryptkeeper-cli_#{version}_linux_arm64"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    else
      url "https://github.com/cryptkeeperhq/cryptkeeper/releases/download/v#{version}/cryptkeeper-cli_#{version}_linux_amd64"
      sha256 "REPLACE_WITH_LINUX_AMD64_SHA256"
    end
  end

  def install
    bin.install Dir["cryptkeeper-cli*"].first => "cryptkeeper-cli"
  end

  test do
    assert_match "cryptkeeper-cli", shell_output("#{bin}/cryptkeeper-cli --help")
  end
end
