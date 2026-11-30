#!/bin/bash

# 检查是否以 root 权限运行
if [ "$EUID" -ne 0 ]; then
  echo "请使用 root 权限或 sudo 运行此脚本！"
  exit 1
fi

echo "=========================================="
echo "开始自动安装并配置 Fail2Ban..."
echo "=========================================="

# 自动检测 SSH 端口（默认 22）
SSH_PORT=$(ss -tlnp | grep sshd | awk '{print $4}' | awk -F':' '{print $NF}' | head -n 1)
if [ -z "$SSH_PORT" ]; then
  SSH_PORT=22
fi
echo "检测到当前 SSH 端口为: $SSH_PORT"

# 识别操作系统并安装 Fail2Ban
if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS=$ID
else
  echo "无法识别操作系统版本，退出安装。"
  exit 1
fi

case "$OS" in
  ubuntu|debian)
    echo "检测到 $OS 系统，正在更新软件源并安装..."
    apt-get update -y
    # Debian 12+ / Ubuntu 22.04+ 默认使用 systemd 日志，安装 python3-systemd 确保正常读取日志
    apt-get install -y fail2ban python3-systemd
    ;;
  centos|rhel|rocky|almalinux)
    echo "检测到 $OS 系统，正在安装 EPEL 源及 Fail2Ban..."
    if command -v dnf &> /dev/null; then
      dnf install -y epel-release
      dnf install -y fail2ban fail2ban-systemd
    else
      yum install -y epel-release
      yum install -y fail2ban fail2ban-systemd
    fi
    ;;
  *)
    echo "暂不支持的操作系统: $OS"
    exit 1
    ;;
esac

# 备份原有配置（如果存在）
if [ -f /etc/fail2ban/jail.local ]; then
  cp /etc/fail2ban/jail.local /etc/fail2ban/jail.local.bak.$(date +%F_%T)
fi

# 生成基础的 jail.local 配置文件
echo "正在生成 /etc/fail2ban/jail.local 配置文件..."
cat <<EOF > /etc/fail2ban/jail.local
[DEFAULT]
# 忽略的 IP 地址（建议将自己常用的固定公网 IP 加入此处，防止误封）
ignoreip = 127.0.0.1/8 ::1

# 封禁时间（秒），此处设为 1 小时 (3600秒)，设为 -1 为永久封禁
bantime = 3600

# 检测时间窗口（秒），在此时间内达到最大重试次数即封禁
findtime = 600

# 最大失败尝试次数
maxretry = 5

# 使用 systemd 读取日志（兼容 Debian 12/Ubuntu 22.04+/RHEL 8+ 等现代系统）
backend = systemd

[sshd]
enabled = true
port = $SSH_PORT
filter = sshd
maxretry = 5
bantime = 86400
EOF

# 启动并设置开机自启
echo "正在启动 Fail2Ban 服务..."
systemctl enable fail2ban
systemctl restart fail2ban

# 检查运行状态
if systemctl is-active --quiet fail2ban; then
  echo "=========================================="
  echo "Fail2Ban 安装并启动成功！"
  echo "当前防护状态："
  fail2ban-client status sshd
  echo "=========================================="
else
  echo "Fail2Ban 启动失败，请执行 'journalctl -u fail2ban' 查看错误日志。"
  exit 1
fi
