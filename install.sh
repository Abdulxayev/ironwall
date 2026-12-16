#!/bin/sh
# Install the latest IronWall release as a user or system service.
# Usage: curl -fsSL https://raw.githubusercontent.com/Abdulxayev/ironwall/main/install.sh | sh
set -eu

REPO="${IRONWALL_REPO:-Abdulxayev/ironwall}"
VERSION="${IRONWALL_VERSION:-latest}"

os=$(uname -s)
arch=$(uname -m)
case "$os:$arch" in
  Linux:x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux:aarch64|Linux:arm64) target=aarch64-unknown-linux-gnu ;;
  Darwin:x86_64) target=x86_64-apple-darwin ;;
  Darwin:arm64) target=aarch64-apple-darwin ;;
  *) echo "Unsupported platform: $os $arch" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
archive="ironwall-${target}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  url="https://github.com/${REPO}/releases/latest/download/${archive}"
  sum_url="https://github.com/${REPO}/releases/latest/download/SHA256SUMS"
else
  url="https://github.com/${REPO}/releases/download/${VERSION}/${archive}"
  sum_url="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS"
fi

echo "Downloading ${url}"
curl -fsSL "$url" -o "$tmp/$archive"
curl -fsSL "$sum_url" -o "$tmp/SHA256SUMS"
(
  cd "$tmp"
  if command -v sha256sum >/dev/null 2>&1; then
    grep " ${archive}$" SHA256SUMS | sha256sum -c -
  else
    grep " ${archive}$" SHA256SUMS | shasum -a 256 -c -
  fi
)
tar -C "$tmp" -xzf "$tmp/$archive"

if [ "$(id -u)" -eq 0 ]; then
  install -d -m 0755 /usr/local/bin /var/lib/ironwall
  install -m 0755 "$tmp/ironwall/ironwall" /usr/local/bin/ironwall
  if [ "$os" = "Linux" ] && ! id ironwall >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/ironwall --shell /usr/sbin/nologin ironwall
    chown ironwall:ironwall /var/lib/ironwall
  fi
  if [ "$os" = "Linux" ] && command -v systemctl >/dev/null 2>&1; then
    cat >/etc/systemd/system/ironwall.service <<'UNIT'
[Unit]
Description=IronWall SIEM and web application firewall
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ironwall --data-dir /var/lib/ironwall serve
Restart=on-failure
RestartSec=3
User=ironwall
Group=ironwall
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/ironwall

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now ironwall.service
    echo "IronWall is running. Read the setup token with: journalctl -u ironwall -n 50"
  elif [ "$os" = "Darwin" ]; then
    plist=/Library/LaunchDaemons/dev.ironwall.agent.plist
    cat >"$plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.ironwall.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/ironwall</string>
    <string>--data-dir</string>
    <string>/var/lib/ironwall</string>
    <string>serve</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/lib/ironwall/ironwall.log</string>
  <key>StandardErrorPath</key><string>/var/lib/ironwall/ironwall.log</string>
</dict></plist>
PLIST
    launchctl bootout system "$plist" >/dev/null 2>&1 || true
    launchctl bootstrap system "$plist"
    echo "IronWall is running. The setup token is in /var/lib/ironwall/ironwall.log"
  fi
else
  bindir="${HOME}/.local/bin"
  datadir="${HOME}/.ironwall"
  mkdir -p "$bindir" "$datadir"
  install -m 0755 "$tmp/ironwall/ironwall" "$bindir/ironwall"
  echo "Installed $bindir/ironwall"
  echo "Start it with: $bindir/ironwall --data-dir $datadir serve"
  if [ "$os" = "Linux" ] && command -v systemctl >/dev/null 2>&1; then
    unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    mkdir -p "$unit_dir"
    cat >"$unit_dir/ironwall.service" <<UNIT
[Unit]
Description=IronWall SIEM and web application firewall
After=network-online.target

[Service]
ExecStart=${bindir}/ironwall --data-dir ${datadir} serve
Restart=on-failure

[Install]
WantedBy=default.target
UNIT
    systemctl --user daemon-reload
    systemctl --user enable --now ironwall.service
    echo "User service started. Logs: journalctl --user -u ironwall -n 50"
  fi
fi
