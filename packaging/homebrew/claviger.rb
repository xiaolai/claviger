# frozen_string_literal: true

cask "claviger" do
  version "0.4.1"
  sha256 :no_check # Replace with SHA-256 from dist/Claviger-<version>.dmg.sha256 before publishing

  url "https://github.com/xiaolai/claviger/releases/download/v#{version}/Claviger-#{version}.dmg",
      verified: "github.com/xiaolai/claviger/"
  name "Claviger"
  desc "Native, cross-platform Bitwarden-compatible password manager for self-hosted Vaultwarden"
  homepage "https://github.com/xiaolai/claviger"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :sonoma"

  app "Claviger.app"

  zap trash: [
    "~/Library/Application Support/Claviger",
    "~/Library/Caches/pro.claviger.macos",
    "~/Library/Preferences/pro.claviger.macos.plist",
  ]
end
