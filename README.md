# VpsBanCheck

轻量级 Debian VPS 本机安全与滥用风险审计工具。只检查运行脚本的服务器本机状态，不扫描第三方主机、不尝试登录、不修改防火墙、不自动停止服务或删除文件。

## 功能

- **弱协议线索**：结合本机监听端口、进程名称和服务状态，提示可能需要复核的 HTTP 明文代理、SOCKS、Shadowsocks、SSR、PPTP、L2TP/IPsec、未启用 TLS 的 VMess 等服务。
- **SSH 安全检查**：读取 sshd 生效配置（优先使用 `sshd -T`），检查 root 登录、密码认证、空密码和认证限制等设置。
- **进程与网络检查**：列出监听端口、相关进程及可疑矿工/代理/隧道程序名称线索。
- **日志线索**：从 systemd journal 或常见认证日志中汇总 SSH 登录失败线索。
- **邮件与面板线索**：检查常见邮件队列目录、邮件服务进程及常见管理面板服务/进程。
- **报告**：终端彩色输出，可保存文本报告。

> 检测结果是供管理员复核的线索，不构成“违规”或“被封禁”的结论。开放端口、进程名称或单条日志都不能单独证明滥用。请结合业务用途、服务配置、流量记录和服务商政策判断。

## 支持环境

- Debian 11 / 12 / 13
- 建议使用 root 或 sudo 运行，以获得完整的进程、端口和日志信息
- 依赖：bash、coreutils；可选：iproute2、procps、systemd、openssh-server

## 安装

```bash
git clone https://github.com/lee-9108/VpsBanCheck.git
cd VpsBanCheck
sudo bash install.sh
```

安装后运行：

```bash
sudo vpsbancheck
sudo vpsbancheck --weak
sudo vpsbancheck --ssh
sudo vpsbancheck --network
sudo vpsbancheck --abuse
sudo vpsbancheck --report
```

也可以不安装，直接运行：`sudo bash vpsbancheck.sh`。

## 卸载

```bash
sudo bash uninstall.sh
```

卸载只移除本工具安装的命令和配置目录，不会卸载或更改被检查的服务。

## 安全与隐私

- 所有检查均在本机执行；不上传日志、配置、IP 或检测结果。
- 默认不进行主动端口探测，不连接远端目标。
- 不执行密码猜测、漏洞利用、流量攻击、规避检测或自动清理操作。
- 报告可能包含主机名、用户名、进程参数、内网地址和日志片段；分享前请先检查并脱敏。
- 脚本只读取配置和状态信息。仍建议先审阅源码，再以 root 身份运行。

## 项目结构

- `vpsbancheck.sh`：审计主程序
- `install.sh`：安装命令
- `uninstall.sh`：卸载本工具
- `config/config.conf.example`：可选配置示例

## 许可证

MIT，详见 [LICENSE](LICENSE)。
