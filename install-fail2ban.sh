#!/usr/bin/env bash
# ==============================================================================
# Fail2Ban 一键自动安装与 SSH 防护配置脚本
# 兼容: Debian 10/11/12+, Ubuntu 20.04/22.04/24.04+, RHEL/CentOS/Rocky/AlmaLinux 8/9+
# 用法: curl -fsSL https://raw.githubusercontent.com/KochiyaSanaeNya/utility-sh/main/install-fail2ban.sh | sudo bash
# ==============================================================================

set -euo pipefail

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# 1. 检查 root 权限
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    log_error "请使用 root 权限或通过 sudo 运行此脚本！"
    exit 1
fi

echo "=========================================="
echo "   开始自动安装并配置 Fail2Ban SSH 防护"
echo "=========================================="

# 2. 识别操作系统
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_LIKE="${ID_LIKE:-}"
else
    log_error "无法读取 /etc/os-release，无法识别操作系统。"
    exit 1
fi

# 3. 精准检测当前 SSH 监听端口（支持多端口，默认回退 22）
detect_ssh_ports() {
    local ports=""
    # 优先通过 sshd -T 获取实际生效的端口配置
    if command -v sshd >/dev/null 2>&1; then
        ports=$(sshd -T 2>/dev/null | awk '/^port / {print $2}' | sort -nu | paste -sd, -)
    fi
    # 若 sshd -T 未获取到，则通过 ss 或 netstat 探测监听端口
    if [[ -z "$ports" ]] && command -v ss >/dev/null 2>&1; then
        ports=$(ss -tlnp 2>/dev/null | awk '/sshd/ {print $4}' | awk -F':' '{print $NF}' | grep -E '^[0-9]+$' | sort -nu | paste -sd, -)
    fi
    echo "${ports:-22}"
}

SSH_PORTS=$(detect_ssh_ports)
log_info "检测到当前 SSH 监听端口: ${SSH_PORTS}"

# 4. 获取当前管理员 SSH 连接 IP，防止误封自己
CURRENT_CLIENT_IP=""
if [[ -n "${SSH_CONNECTION:-}" ]]; then
    CURRENT_CLIENT_IP=$(echo "$SSH_CONNECTION" | awk '{print $1}')
fi

IGNORE_IPS="127.0.0.1/8 ::1"
if [[ -n "$CURRENT_CLIENT_IP" ]]; then
    IGNORE_IPS="${IGNORE_IPS} ${CURRENT_CLIENT_IP}"
    log_info "已自动将当前连接 IP (${CURRENT_CLIENT_IP}) 加入白名单，防止误封。"
fi

# 5. 安装 Fail2Ban 及日志后端依赖
install_packages() {
    case "$OS_ID" in
        ubuntu|debian|kali|linuxmint)
            log_info "检测到 ${PRETTY_NAME:-$OS_ID}，正在更新软件源并安装依赖..."
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq
            # python3-systemd 确保现代 systemd 日志后端正常工作
            apt-get install -y -qq fail2ban python3-systemd
            ;;
        centos|rhel|rocky|almalinux|ol|fedora)
            log_info "检测到 ${PRETTY_NAME:-$OS_ID}，正在安装 EPEL 源及 Fail2Ban..."
            if command -v dnf >/dev/null 2>&1; then
                [[ "$OS_ID" != "fedora" ]] && dnf install -y -q epel-release || true
                dnf install -y -q fail2ban fail2ban-systemd
            else
                yum install -y -q epel-release || true
                yum install -y -q fail2ban fail2ban-systemd
            fi
            ;;
        *)
            # 兼容基于 Debian 或 RHEL 的衍生版
            if [[ "$OS_LIKE" == *"debian"* || "$OS_LIKE" == *"ubuntu"* ]]; then
                export DEBIAN_FRONTEND=noninteractive
                apt-get update -qq && apt-get install -y -qq fail2ban python3-systemd
            elif [[ "$OS_LIKE" == *"rhel"* || "$OS_LIKE" == *"fedora"* ]]; then
                dnf install -y -q epel-release fail2ban fail2ban-systemd 2>/dev/null || yum install -y -q epel-release fail2ban fail2ban-systemd
            else
                log_error "暂不支持的操作系统: ${OS_ID}"
                exit 1
            fi
            ;;
    esac
}

install_packages

# 6. 备份已有配置
JAIL_LOCAL="/etc/fail2ban/jail.local"
if [[ -f "$JAIL_LOCAL" ]]; then
    BACKUP_FILE="${JAIL_LOCAL}.bak.$(date +%Y%m%d_%H%M%S)"
    cp -a "$JAIL_LOCAL" "$BACKUP_FILE"
    log_info "已备份现有配置至: ${BACKUP_FILE}"
fi

# 7. 自动选择最佳防火墙封禁动作 (nftables / iptables / firewalld)
detect_banaction() {
    if systemctl is-active --quiet firewalld 2>/dev/null; then
        echo "firewallcmd-rich-rules[actiontype=<multiport>]"
    elif command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then
        echo "nftables-multiport"
    else
        echo "iptables-multiport"
    fi
}

BAN_ACTION=$(detect_banaction)
log_info "选用防火墙封禁动作: ${BAN_ACTION}"

# 8. 生成 jail.local 配置文件
log_info "正在写入 ${JAIL_LOCAL}..."
cat <<EOF > "$JAIL_LOCAL"
[DEFAULT]
# 白名单 IP（支持单个 IP、CIDR 网段或域名，空格分隔）
ignoreip = ${IGNORE_IPS}

# 默认封禁时长（秒）：3600 = 1 小时，-1 = 永久封禁
bantime  = 3600

# 失败统计时间窗口（秒）：10 分钟内
findtime = 600

# 最大允许失败次数
maxretry = 5

# 使用 systemd 读取日志（兼容现代无 rsyslog 精简系统）
backend  = systemd

# 防火墙封禁动作
banaction = ${BAN_ACTION}

[sshd]
enabled  = true
mode     = normal
port     = ${SSH_PORTS}
filter   = sshd
maxretry = 5
findtime = 600
# 针对 SSH 爆破加重惩罚：封禁 24 小时 (86400 秒)
bantime  = 86400
EOF

# 9. 校验配置语法
log_info "正在校验 Fail2Ban 配置语法..."
if ! fail2ban-client -t >/dev/null 2>&1; then
    log_error "Fail2Ban 配置文件语法校验失败，详细信息如下："
    fail2ban-client -t
    exit 1
fi

# 10. 启动并设置开机自启
log_info "正在启动 Fail2Ban 服务并设置开机自启..."
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban

# 11. 验证运行状态
sleep 1
if systemctl is-active --quiet fail2ban; then
    echo "=========================================="
    log_ok "Fail2Ban 安装并启动成功！"
    echo "------------------------------------------"
    fail2ban-client status sshd || true
    echo "=========================================="
else
    log_error "Fail2Ban 服务启动失败！最近日志输出如下："
    journalctl -u fail2ban -n 20 --no-pager
    exit 1
fi
