#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "请使用 sudo 或 root 运行：sudo bash uninstall.sh"; exit 1; fi
rm -f /usr/local/bin/vpsbancheck
rm -rf /etc/vpsbancheck
echo "VpsBanCheck 命令及其配置目录已移除。不会卸载或更改被审计的系统服务。"
