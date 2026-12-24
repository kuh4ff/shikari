# RELEASE-PLACEHOLDER: replace OWNER, version, URLs, sha256 values and the
# license once the owner has chosen one. Hashes come from checksums.txt.
class Shikari < Formula
  desc "OWASP testing for websites you own or are authorised to test"
  homepage "https://github.com/OWNER/shikari"
  version "0.117.0"
  license "LICENSE-PLACEHOLDER"

  on_macos do
    on_intel do
      url "https://github.com/OWNER/shikari/releases/download/v0.117.0/shikari_0.117.0_darwin_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_arm do
      url "https://github.com/OWNER/shikari/releases/download/v0.117.0/shikari_0.117.0_darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/OWNER/shikari/releases/download/v0.117.0/shikari_0.117.0_linux_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_arm do
      url "https://github.com/OWNER/shikari/releases/download/v0.117.0/shikari_0.117.0_linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "shikari"
  end

  test do
    assert_match "shikari #{version}", shell_output("#{bin}/shikari version")
    assert_match "hunters: 121", shell_output("#{bin}/shikari version")
  end
end
