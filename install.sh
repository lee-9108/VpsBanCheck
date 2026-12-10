#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "请使用 sudo 或 root 运行：sudo bash install.sh"; exit 1; fi
BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
[ -f "$BASE_DIR/vpsbancheck.sh" ] || { echo "未找到 vpsbancheck.sh"; exit 1; }
install -D -m 0755 "$BASE_DIR/vpsbancheck.sh" /usr/local/bin/vpsbancheck
install -d -m 0755 /etc/vpsbancheck
if [ ! -f /etc/vpsbancheck/config.conf ]; then
  if [ -f "$BASE_DIR/config/config.conf.example" ]; then
    install -m 0644 "$BASE_DIR/config/config.conf.example" /etc/vpsbancheck/config.conf
  fi
fi
echo "VpsBanCheck 已安装。运行：sudo vpsbancheck"
