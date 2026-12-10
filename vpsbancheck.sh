#!/usr/bin/env bash
# VpsBanCheck - local, read-only VPS security and abuse indicator audit
set -u
export LC_ALL=C

VERSION="1.0.0"
REPORT_FILE=""
MODE="all"
ISSUES=0
WARNINGS=0

red()    { printf '\033[31m%s\033[0m' "$*"; }
yellow() { printf '\033[33m%s\033[0m' "$*"; }
green()  { printf '\033[32m%s\033[0m' "$*"; }
section(){ printf '\n\n==== %s ====\n' "$*"; }
info()   { printf '[INFO] %s\n' "$*"; }
ok()     { printf '[ OK ] %s\n' "$*"; }
warn()   { WARNINGS=$((WARNINGS+1)); printf '[WARN] %s\n' "$*"; }
risk()   { ISSUES=$((ISSUES+1)); printf '[RISK] %s\n' "$*"; }
have()   { command -v "$1" >/dev/null 2>&1; }
is_root(){ [ "$(id -u)" -eq 0 ]; }

usage() {
  cat <<'EOF'
VpsBanCheck - Debian VPS 本机只读审计
用法: vpsbancheck [选项]
  --weak       弱协议/服务线索
  --ssh        SSH 配置与认证日志
  --network    本机监听端口与进程
  --abuse      进程、邮件队列、面板及滥用线索
  --report     保存完整文本报告
  -h, --help   显示帮助

不扫描远端主机，不尝试登录，不自动修改或清理系统。
EOF
}

# Keep report output local; never transmit it.
if [ -t 1 ]; then
  :
fi

check_tools() {
  section "环境信息"
  info "版本: $VERSION"
  info "系统: $(. /etc/os-release 2>/dev/null; printf '%s %s' "${ID:-unknown}" "${VERSION_ID:-unknown}")"
  info "内核: $(uname -sr)"
  info "主机: $(hostname 2>/dev/null || echo unknown)"
  if is_root; then ok "当前为 root，检查信息较完整"; else warn "当前不是 root，部分进程/日志/配置可能无法读取；建议 sudo 运行"; fi
}

listening_data() {
  if have ss; then ss -H -lntup 2>/dev/null || ss -H -lntu 2>/dev/null
  elif have netstat; then netstat -lntup 2>/dev/null
  else return 1
  fi
}

network_audit() {
  section "本机监听端口"
  local data
  data="$(listening_data || true)"
  if [ -n "$data" ]; then printf '%s\n' "$data"; else warn "未找到 ss/netstat，无法列出监听端口"; fi
  info "监听端口仅表示本机有服务监听；不能据此单独认定服务违规。"
}

weak_audit() {
  section "弱协议与代理服务线索"
  local data
  data="$(listening_data || true)"
  if [ -z "$data" ]; then warn "无法读取监听端口"; return; fi

  # Port-to-service mapping is deliberately advisory, not a protocol fingerprint.
  local found=0
  while IFS='|' read -r port label; do
    if printf '%s\n' "$data" | grep -Eq "[:.]$port([[:space:]]|$)"; then
      warn "发现常见端口 $port ($label) 正在监听；请核实实际协议、认证和加密配置"
      found=1
    fi
  done <<'EOF'
80|HTTP（可能为明文 Web/代理入口）
1080|SOCKS 代理常见端口
3128|HTTP 代理常见端口
8080|HTTP/代理常见端口
8388|Shadowsocks 常见端口
10808|代理客户端/服务常见端口
10809|代理客户端/服务常见端口
4433|代理或自定义 TLS 服务常见端口
1723|PPTP
500|IPsec IKE
4500|IPsec NAT-T
1701|L2TP
EOF
  if [ "$found" -eq 0 ]; then ok "未发现上述常见端口线索（不代表没有相关服务）"; fi

  if have pgrep; then
    local patterns='(ss-server|ss-local|shadowsocks|shadowsocks-r|ssr-server|xray|v2ray|sing-box|brook|trojan|gost|danted|3proxy|haproxy)'
    if pgrep -af "$patterns" 2>/dev/null; then
      warn "发现代理/隧道相关进程名称；请核对是否为授权业务及其安全配置"
    else
      ok "未发现匹配的常见代理/隧道进程名称"
    fi
  fi
  info "端口与进程名称不能可靠识别实际协议。请检查服务端配置：加密套件、TLS、认证、访问控制和日志策略。"
}

ssh_audit() {
  section "SSH 配置审计"
  if ! have sshd; then warn "未找到 sshd；可能未安装 OpenSSH Server"; return; fi
  local cfg=""
  cfg="$(sshd -T 2>/dev/null || true)"
  if [ -z "$cfg" ]; then
    warn "无法读取 sshd -T 生效配置；尝试检查主配置文件"
    cfg="$(cat /etc/ssh/sshd_config 2>/dev/null || true)"
  fi
  if [ -z "$cfg" ]; then warn "无法读取 SSH 配置"; return; fi

  local value
  value="$(printf '%s\n' "$cfg" | awk '$1=="permitrootlogin"{print $2; exit}')"
  case "$value" in yes) risk "PermitRootLogin=yes：建议改为密钥登录并限制管理账户";; prohibit-password|without-password) ok "Root 仅允许非密码方式登录（仍建议评估是否需要 root 远程登录）";; no) ok "PermitRootLogin=no";; *) warn "未能确定 PermitRootLogin 生效值";; esac

  value="$(printf '%s\n' "$cfg" | awk '$1=="passwordauthentication"{print $2; exit}')"
  case "$value" in yes) warn "PasswordAuthentication=yes：建议评估改用密钥认证并配置可靠的带外恢复方式";; no) ok "PasswordAuthentication=no";; *) warn "未能确定 PasswordAuthentication 生效值";; esac

  value="$(printf '%s\n' "$cfg" | awk '$1=="permitemptypasswords"{print $2; exit}')"
  [ "$value" = "yes" ] && risk "PermitEmptyPasswords=yes" || ok "未发现允许空密码的生效设置"

  value="$(printf '%s\n' "$cfg" | awk '$1=="maxauthtries"{print $2; exit}')"
  if [ -n "$value" ] && [ "$value" -gt 6 ] 2>/dev/null; then warn "MaxAuthTries=$value，建议评估降低认证尝试上限"; else info "MaxAuthTries: ${value:-未识别}"; fi

  section "SSH 登录失败日志线索"
  local logs=""
  if have journalctl; then
    logs="$(journalctl -u ssh -u sshd --since '7 days ago' --no-pager 2>/dev/null | grep -Ei 'failed password|invalid user|authentication failure' | tail -n 30 || true)"
  fi
  if [ -z "$logs" ] && [ -r /var/log/auth.log ]; then
    logs="$(grep -Ei 'failed password|invalid user|authentication failure' /var/log/auth.log 2>/dev/null | tail -n 30 || true)"
  fi
  if [ -n "$logs" ]; then
    warn "最近日志中存在认证失败线索（最多显示 30 行）："
    printf '%s\n' "$logs"
    info "大量失败记录可能来自互联网背景扫描；请结合来源、频率和成功登录记录判断。"
  else
    ok "未读取到 SSH 认证失败日志线索，或日志不可用"
  fi
}

abuse_audit() {
  section "进程与滥用风险线索"
  if have ps; then
    local p
    p="$(ps -eo pid,comm,args --no-headers 2>/dev/null | grep -Ei '(xmrig|minerd|cpuminer|kinsing|kdevtmpfsi|cryptonight)' | grep -v grep || true)"
    if [ -n "$p" ]; then warn "发现名称疑似矿工/异常程序的进程，请人工核验："; printf '%s\n' "$p"; else ok "未发现常见矿工名称线索"; fi
  fi

  section "邮件服务与队列线索"
  local mail_proc=""
  if have pgrep; then mail_proc="$(pgrep -af '(postfix|exim4|sendmail|opensmtpd)' 2>/dev/null || true)"; fi
  if [ -n "$mail_proc" ]; then info "发现邮件服务进程："; printf '%s\n' "$mail_proc"; else info "未发现常见邮件服务进程"; fi
  for d in /var/spool/postfix/maildrop /var/spool/postfix/deferred /var/spool/exim4/input /var/spool/mqueue; do
    if [ -d "$d" ]; then
      local count
      count="$(find "$d" -type f 2>/dev/null | wc -l | tr -d ' ')"
      [ "$count" -gt 100 ] 2>/dev/null && warn "邮件队列目录 $d 文件数较多：$count" || info "邮件队列 $d 文件数：$count"
    fi
  done

  section "常见面板与管理服务线索"
  local panel
  panel="$(ps -eo pid,comm,args --no-headers 2>/dev/null | grep -Ei '(宝塔|1panel| aaPanel|bt-panel|x-ui|3x-ui|hestia|cyberpanel|webmin)' | grep -v grep || true)"
  if [ -n "$panel" ]; then
    info "发现以下面板/管理程序线索，请确认是否为你允许使用的管理工具："
    printf '%s\n' "$panel"
  else
    ok "未发现匹配的常见面板进程名称"
  fi

  section "近期系统服务异常线索"
  if have systemctl; then
    local failed
    failed="$(systemctl --failed --no-legend --no-pager 2>/dev/null || true)"
    if [ -n "$failed" ]; then warn "存在失败的 systemd 服务（需结合业务判断）："; printf '%s\n' "$failed"; else ok "未发现 systemd failed 服务"; fi
  fi

  info "本工具不判断违法内容，不检查用户文件内容，也不将面板或邮件服务本身判定为违规。请按服务商政策和实际授权核查。"
}

run_all() {
  check_tools
  case "$MODE" in
    weak) weak_audit ;;
    ssh) ssh_audit ;;
    network) network_audit ;;
    abuse) abuse_audit ;;
    all) weak_audit; ssh_audit; network_audit; abuse_audit ;;
  esac
  section "审计摘要"
  printf '风险提示: %s\n警告提示: %s\n' "$ISSUES" "$WARNINGS"
  info "审计结束。所有结果均为本机只读检查线索，请人工复核。"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --weak) MODE="weak" ;;
    --ssh) MODE="ssh" ;;
    --network) MODE="network" ;;
    --abuse) MODE="abuse" ;;
    --report) REPORT_FILE="/var/log/vpsbancheck-$(date +%Y%m%d-%H%M%S).txt" ;;
    -h|--help) usage; exit 0 ;;
    *) printf '未知选项: %s\n' "$1" >&2; usage; exit 2 ;;
  esac
  shift
done

if [ -n "$REPORT_FILE" ]; then
  umask 077
  run_all 2>&1 | tee "$REPORT_FILE"
  printf '\n报告已保存: %s\n' "$REPORT_FILE"
else
  run_all
fi
