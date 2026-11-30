#!/usr/bin/env bash
# ==============================================================================
# Fail2Ban 一键自动安装与 SSH 防护配置脚本
# 兼容: Debian 10+, Ubuntu 20.04+, RHEL/CentOS/Rocky/Alma/OL 8+, Fedora, Arch, openSUSE
# 默认用法:
#   curl -fsSL https://raw.githubusercontent.com/KochiyaSanaeNya/utility-sh/main/install-fail2ban.sh | sudo bash
# 自定义参数示例:
#   curl -fsSL https://raw.githubusercontent.com/KochiyaSanaeNya/utility-sh/main/install-fail2ban.sh | sudo bash -s -- --maxretry 3 --bantime 7d --ignoreip "1.2.3.4"
# ==============================================================================

set -euo pipefail

# 补全标准 sbin 路径，防止普通 su 提权后找不到 sshd / nft / iptables
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# 仅在终端输出时启用 ANSI 颜色
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' NC=''
fi

log_info()  { printf '%b[INFO]%b %s\n'  "$BLUE"   "$NC" "$*"; }
log_ok()    { printf '%b[OK]%b %s\n'    "$GREEN"  "$NC" "$*"; }
log_warn()  { printf '%b[WARN]%b %s\n'  "$YELLOW" "$NC" "$*" >&2; }
log_error() { printf '%b[ERROR]%b %s\n' "$RED"    "$NC" "$*" >&2; }

# 默认配置参数（可通过命令行参数覆盖）
CUSTOM_PORTS=""
MAXRETRY="5"
FINDTIME="10m"
DEFAULT_BANTIME="1h"
SSHD_BANTIME="24h"
SSHD_MODE="normal"
EXTRA_IGNOREIPS=""
AUTO_IGNORE_SELF="true"
ENABLE_INCREMENT="true"
JAIL_LOCAL="/etc/fail2ban/jail.local"
BACKUP_FILE=""
CONFIG_WRITTEN="false"

usage() {
    cat <<'EOF'
用法: install-fail2ban.sh [选项]

选项:
  -p, --port <PORTS>        指定 SSH 端口，多个端口用逗号分隔（默认自动检测）
  -m, --maxretry <NUM>      允许最大失败次数（默认: 5）
  -f, --findtime <TIME>     失败统计窗口，支持 10m/600 等格式（默认: 10m）
  -b, --bantime <TIME>      SSH 初始封禁时长，如 24h / 7d / -1（默认: 24h）
      --mode <MODE>         sshd 过滤模式: normal|ddos|extra|aggressive（默认: normal）
  -i, --ignoreip <IPS>      额外白名单 IP/CIDR，空格或逗号分隔
      --no-auto-ignore      不自动将当前 SSH 连接 IP 加入白名单
      --no-increment        禁用累犯封禁时间递增 (bantime.increment)
  -h, --help                显示此帮助信息
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -p|--port)
                [[ $# -ge 2 ]] || { log_error "$1 需要参数值"; exit 1; }
                CUSTOM_PORTS="$2"; shift 2 ;;
            -m|--maxretry)
                [[ $# -ge 2 ]] || { log_error "$1 需要参数值"; exit 1; }
                MAXRETRY="$2"; shift 2 ;;
            -f|--findtime)
                [[ $# -ge 2 ]] || { log_error "$1 需要参数值"; exit 1; }
                FINDTIME="$2"; shift 2 ;;
            -b|--bantime)
                [[ $# -ge 2 ]] || { log_error "$1 需要参数值"; exit 1; }
                SSHD_BANTIME="$2"; shift 2 ;;
            --mode)
                [[ $# -ge 2 ]] || { log_error "$1 需要参数值"; exit 1; }
                SSHD_MODE="$2"; shift 2 ;;
            -i|--ignoreip)
                [[ $# -ge 2 ]] || { log_error "$1 需要参数值"; exit 1; }
                EXTRA_IGNOREIPS="${EXTRA_IGNOREIPS} ${2//,/ }"; shift 2 ;;
            --no-auto-ignore)
                AUTO_IGNORE_SELF="false"; shift ;;
            --no-increment)
                ENABLE_INCREMENT="false"; shift ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_error "未知参数: $1（使用 --help 查看用法）"
                exit 1 ;;
        esac
    done

    if ! [[ "$MAXRETRY" =~ ^[1-9][0-9]*$ ]]; then
        log_error "--maxretry 必须为正整数，当前值: ${MAXRETRY}"
        exit 1
    fi
    if ! [[ "$SSHD_MODE" =~ ^(normal|ddos|extra|aggressive)$ ]]; then
        log_error "--mode 必须为 normal / ddos / extra / aggressive 之一"
        exit 1
    fi
}

# 校验 IPv4 / IPv6 地址合法性（允许可选 CIDR 后缀）
is_valid_ip_or_cidr() {
    local raw="${1%%%*}" # 去除 IPv6 链路本地接口后缀 %eth0
    local ip="${raw%%/*}"
    local prefix=""
    if [[ "$raw" == */* ]]; then
        prefix="${raw#*/}"
        [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    fi

    # IPv4 校验
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        local IFS='.'
        local -a octets
        read -ra octets <<< "$ip"
        local o
        for o in "${octets[@]}"; do
            (( 10#$o <= 255 )) || return 1
        done
        if [[ -n "$prefix" ]]; then
            (( 10#$prefix <= 32 )) || return 1
        fi
        return 0
    fi

    # IPv6 校验
    if [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+$ ]]; then
        if [[ -n "$prefix" ]]; then
            (( 10#$prefix <= 128 )) || return 1
        fi
        return 0
    fi

    return 1
}

# 识别操作系统
detect_os() {
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_LIKE="${ID_LIKE:-}"
        OS_NAME="${PRETTY_NAME:-$OS_ID}"
    else
        log_error "无法读取 /etc/os-release，无法识别操作系统。"
        exit 1
    fi
}

# 检查是否运行在 systemd 环境
is_systemd() {
    [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1
}

# 多重探测 SSH 实际监听端口（兼容 ssh.socket、Match 块、多端口与精简镜像）
detect_ssh_ports() {
    if [[ -n "$CUSTOM_PORTS" ]]; then
        local cleaned
        cleaned=$(echo "$CUSTOM_PORTS" | tr ' ' ',' | tr -s ',' | sed 's/^,//; s/,$//')
        echo "$cleaned"
        return 0
    fi

    local ports=""

    # 1. 优先检查 Ubuntu 22.10+/24.04+ 的 systemd socket 激活监听端口
    if is_systemd; then
        local unit
        for unit in ssh.socket sshd.socket; do
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                ports=$(LC_ALL=C systemctl show "$unit" -p Listen --value 2>/dev/null \
                    | tr ' ' '\n' \
                    | awk -F':' '{print $NF}' \
                    | grep -E '^[0-9]+$' || true)
                [[ -n "$ports" ]] && break
            fi
        done
    fi

    # 2. 通过 sshd -T 获取实际生效配置（传入虚拟上下文以兼容 Match 块）
    if [[ -z "$ports" ]] && command -v sshd >/dev/null 2>&1; then
        ports=$(LC_ALL=C sshd -T -C user=root -C host=localhost -C addr=127.0.0.1 2>/dev/null \
            | awk '/^port / {print $2}' \
            | grep -E '^[0-9]+$' || true)
        if [[ -z "$ports" ]]; then
            ports=$(LC_ALL=C sshd -T 2>/dev/null | awk '/^port / {print $2}' | grep -E '^[0-9]+$' || true)
        fi
    fi

    # 3. 通过 ss 探测实际监听端口
    if [[ -z "$ports" ]] && command -v ss >/dev/null 2>&1; then
        ports=$(LC_ALL=C ss -tlnp 2>/dev/null \
            | awk '/"sshd"|"ssh"/ {print $4}' \
            | awk -F':' '{print $NF}' \
            | grep -E '^[0-9]+$' || true)
    fi

    # 4. 兜底解析 sshd_config 及 drop-in 目录
    if [[ -z "$ports" && -r /etc/ssh/sshd_config ]]; then
        ports=$(grep -hEi '^[[:space:]]*Port[[:space:]]+[0-9]+' \
            /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
            | awk '{print $2}' \
            | grep -E '^[0-9]+$' || true)
    fi

    # 过滤有效端口范围 (1-65535) 并去重合并
    local valid_ports=""
    if [[ -n "$ports" ]]; then
        valid_ports=$(echo "$ports" | awk '$1 >= 1 && $1 <= 65535' | sort -nu | paste -sd, - || true)
    fi

    echo "${valid_ports:-22}"
}

# 获取当前管理员 SSH 客户端 IP（兼容 curl | sudo bash 管道及环境变量重置场景）
detect_client_ip() {
    local ip=""

    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        ip=$(awk '{print $1}' <<< "$SSH_CONNECTION")
    elif [[ -n "${SSH_CLIENT:-}" ]]; then
        ip=$(awk '{print $1}' <<< "$SSH_CLIENT")
    fi

    # sudo 清空 SSH_* 且 stdin 为管道时，通过控制终端 TTY 反查 who 记录
    if [[ -z "$ip" ]] && command -v ps >/dev/null 2>&1 && command -v who >/dev/null 2>&1; then
        local cur_tty
        cur_tty=$(ps -o tty= -p $$ 2>/dev/null | tr -d ' ' || true)
        if [[ -n "$cur_tty" && "$cur_tty" != "?" ]]; then
            ip=$(who --ips 2>/dev/null | awk -v t="$cur_tty" '$2 == t {print $NF; exit}' | tr -d '()' || true)
            if [[ -z "$ip" ]]; then
                ip=$(who 2>/dev/null | awk -v t="$cur_tty" '$2 == t {print $NF; exit}' | tr -d '()' || true)
            fi
        fi
    fi

    # 去除可能存在的 IPv6 作用域后缀
    ip="${ip%%%*}"
    if [[ -n "$ip" ]] && is_valid_ip_or_cidr "$ip"; then
        echo "$ip"
    fi
}

# 安装 Fail2Ban、日志读取组件及底层防火墙工具
install_packages() {
    local need_fw_pkg="false"
    if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1 && ! command -v firewall-cmd >/dev/null 2>&1; then
        need_fw_pkg="true"
    fi

    case "$OS_ID" in
        ubuntu|debian|kali|linuxmint|raspbian)
            log_info "检测到 ${OS_NAME}，正在更新软件源并安装依赖..."
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq
            local pkgs=(fail2ban)
            is_systemd && pkgs+=(python3-systemd)
            if [[ "$need_fw_pkg" == "true" ]]; then
                pkgs+=(nftables)
            fi
            if ! apt-get install -y -qq "${pkgs[@]}"; then
                log_warn "部分可选包安装失败，尝试使用基础包重试..."
                apt-get install -y -qq fail2ban iptables || {
                    log_error "Fail2Ban 安装失败，请检查软件源配置。"
                    exit 1
                }
            fi
            ;;
        centos|rhel|rocky|almalinux|ol|fedora)
            log_info "检测到 ${OS_NAME}，正在安装 Fail2Ban 及依赖..."
            local pm="yum"
            command -v dnf >/dev/null 2>&1 && pm="dnf"

            if [[ "$OS_ID" != "fedora" ]]; then
                if ! rpm -q epel-release >/dev/null 2>&1; then
                    "$pm" install -y -q epel-release || log_warn "未能自动安装 epel-release，尝试继续安装 fail2ban..."
                fi
            fi

            "$pm" install -y -q fail2ban
            if is_systemd; then
                "$pm" install -y -q fail2ban-systemd 2>/dev/null || "$pm" install -y -q python3-systemd 2>/dev/null || true
            fi
            if [[ "$need_fw_pkg" == "true" ]]; then
                "$pm" install -y -q nftables 2>/dev/null || "$pm" install -y -q iptables 2>/dev/null || true
            fi
            ;;
        arch|manjaro|endeavouros)
            log_info "检测到 ${OS_NAME}，正在安装依赖..."
            local pkgs=(fail2ban)
            is_systemd && pkgs+=(python-systemd)
            [[ "$need_fw_pkg" == "true" ]] && pkgs+=(nftables)
            pacman -Sy --noconfirm --needed "${pkgs[@]}"
            ;;
        opensuse*|sles)
            log_info "检测到 ${OS_NAME}，正在安装依赖..."
            local pkgs=(fail2ban)
            is_systemd && pkgs+=(python3-systemd)
            [[ "$need_fw_pkg" == "true" ]] && pkgs+=(nftables)
            zypper --non-interactive install "${pkgs[@]}"
            ;;
        *)
            if [[ "$OS_LIKE" == *"debian"* || "$OS_LIKE" == *"ubuntu"* ]]; then
                export DEBIAN_FRONTEND=noninteractive
                apt-get update -qq
                apt-get install -y -qq fail2ban python3-systemd nftables 2>/dev/null || apt-get install -y -qq fail2ban iptables
            elif [[ "$OS_LIKE" == *"rhel"* || "$OS_LIKE" == *"fedora"* || "$OS_LIKE" == *"centos"* ]]; then
                local pm="yum"
                command -v dnf >/dev/null 2>&1 && pm="dnf"
                "$pm" install -y -q epel-release 2>/dev/null || true
                "$pm" install -y -q fail2ban
                "$pm" install -y -q fail2ban-systemd 2>/dev/null || true
                [[ "$need_fw_pkg" == "true" ]] && "$pm" install -y -q nftables 2>/dev/null || true
            else
                log_error "暂不支持的操作系统: ${OS_NAME} (${OS_ID})"
                exit 1
            fi
            ;;
    esac
}

# 查找 fail2ban-server 实际绑定的 Python 解释器
get_fail2ban_python() {
    local f2b_bin shebang py_cmd
    f2b_bin=$(command -v fail2ban-server 2>/dev/null || true)
    if [[ -n "$f2b_bin" && -r "$f2b_bin" ]]; then
        shebang=$(head -n 1 "$f2b_bin" | sed 's/^#![[:space:]]*//')
        if [[ "$shebang" == *"/env "* ]]; then
            py_cmd=$(awk '{print $2}' <<< "$shebang")
        else
            py_cmd=$(awk '{print $1}' <<< "$shebang")
        fi
        if [[ -n "$py_cmd" ]] && command -v "$py_cmd" >/dev/null 2>&1; then
            echo "$py_cmd"
            return 0
        fi
    fi
    command -v python3 2>/dev/null || true
}

# 自动检测可用的日志后端与日志路径
detect_log_backend() {
    F2B_BACKEND="auto"
    F2B_LOGPATH=""
    F2B_JOURNALMATCH=""

    if is_systemd && command -v journalctl >/dev/null 2>&1; then
        local f2b_py
        f2b_py=$(get_fail2ban_python)
        if [[ -n "$f2b_py" ]] && "$f2b_py" -c 'import systemd.journal' >/dev/null 2>&1; then
            F2B_BACKEND="systemd"
            # 兼容 OpenSSH 9.8+ 拆分出的 sshd-session 进程（仅当旧版 filter 未包含时补充）
            if [[ -x /usr/lib/openssh/sshd-session || -x /usr/libexec/openssh/sshd-session || -x /usr/libexec/sshd-session ]]; then
                if [[ -r /etc/fail2ban/filter.d/sshd.conf ]] && ! grep -q 'sshd-session' /etc/fail2ban/filter.d/sshd.conf; then
                    F2B_JOURNALMATCH="_SYSTEMD_UNIT=sshd.service + _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session"
                    log_info "检测到 OpenSSH 9.8+ (sshd-session)，已自动补全 journalmatch 规则。"
                fi
            fi
            return 0
        else
            log_warn "当前 Fail2Ban Python 环境缺少 systemd.journal 模块，回退至文件日志模式。"
        fi
    fi

    # 非 systemd 或缺少 python3-systemd 时检测传统日志文件
    local candidate
    for candidate in /var/log/auth.log /var/log/secure; do
        if [[ -f "$candidate" ]]; then
            F2B_LOGPATH="$candidate"
            return 0
        fi
    done

    log_error "既无法使用 systemd 日志后端，也未找到 /var/log/auth.log 或 /var/log/secure。"
    log_error "请先安装 python3-systemd（systemd 系统）或 rsyslog（传统日志系统）后重试。"
    exit 1
}

# 检测可用防火墙后端（校验内核实际可用性及 action.d 配置文件存在性）
detect_banactions() {
    local action_dir="/etc/fail2ban/action.d"
    BAN_ACTION=""
    BAN_ACTION_ALLPORTS=""

    # 1. firewalld 运行中
    if is_systemd && systemctl is-active --quiet firewalld 2>/dev/null; then
        if [[ -f "${action_dir}/firewallcmd-rich-rules.conf" ]]; then
            if grep -q 'actiontype' "${action_dir}/firewallcmd-rich-rules.conf"; then
                BAN_ACTION="firewallcmd-rich-rules[actiontype=<multiport>]"
                BAN_ACTION_ALLPORTS="firewallcmd-rich-rules[actiontype=<allports>]"
            else
                BAN_ACTION="firewallcmd-rich-rules"
                BAN_ACTION_ALLPORTS="firewallcmd-rich-rules"
            fi
            return 0
        fi
    fi

    # 2. nftables（原生同时支持 IPv4 与 IPv6，且高性能）
    if command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then
        if [[ -f "${action_dir}/nftables-multiport.conf" ]]; then
            BAN_ACTION="nftables-multiport"
            BAN_ACTION_ALLPORTS="nftables-allports"
            [[ -f "${action_dir}/nftables-allports.conf" ]] || BAN_ACTION_ALLPORTS="nftables[type=allports]"
            return 0
        elif [[ -f "${action_dir}/nftables.conf" ]]; then
            BAN_ACTION="nftables[type=multiport]"
            BAN_ACTION_ALLPORTS="nftables[type=allports]"
            return 0
        fi
    fi

    # 3. iptables
    if command -v iptables >/dev/null 2>&1 && iptables -L -n >/dev/null 2>&1; then
        if [[ -f "${action_dir}/iptables-multiport.conf" ]]; then
            BAN_ACTION="iptables-multiport"
            BAN_ACTION_ALLPORTS="iptables-allports"
            return 0
        fi
    fi

    # 4. UFW 兜底
    if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qi "Status: active"; then
        if [[ -f "${action_dir}/ufw.conf" ]]; then
            BAN_ACTION="ufw"
            BAN_ACTION_ALLPORTS="ufw"
            return 0
        fi
    fi

    log_error "未检测到可用的防火墙后端（firewalld / nftables / iptables / ufw 均不可用或无内核权限）。"
    log_error "若当前处于 LXC/OpenVZ/Docker 容器内，请确认宿主机已授予 CAP_NET_ADMIN 权限并加载 netfilter 模块。"
    exit 1
}

# 检查 Fail2Ban 版本是否支持 bantime.increment (>= 0.11)
supports_bantime_increment() {
    local ver major minor
    ver=$(fail2ban-client --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -n 1 || true)
    [[ -n "$ver" ]] || return 1
    major="${ver%%.*}"
    minor="${ver#*.}"
    (( major > 0 || (major == 0 && minor >= 11) ))
}

# 失败自动回滚配置文件
rollback_config() {
    if [[ "$CONFIG_WRITTEN" != "true" ]]; then
        return 0
    fi
    if [[ -n "$BACKUP_FILE" && -f "$BACKUP_FILE" ]]; then
        log_warn "正在自动回滚原有配置: ${BACKUP_FILE} -> ${JAIL_LOCAL}"
        cp -a "$BACKUP_FILE" "$JAIL_LOCAL"
    else
        log_warn "正在清理未能生效的配置文件: ${JAIL_LOCAL}"
        rm -f "$JAIL_LOCAL"
    fi
}

# 重启并等待 Fail2Ban 真正就绪
start_and_verify() {
    if is_systemd; then
        log_info "正在启动 Fail2Ban 服务并设置开机自启..."
        systemctl enable fail2ban >/dev/null 2>&1 || true
        systemctl restart fail2ban || true
    elif command -v service >/dev/null 2>&1; then
        log_info "非 systemd 环境，尝试通过 service 启动 Fail2Ban..."
        service fail2ban restart || true
    else
        log_error "未找到 systemctl 或 service 命令，无法管理 Fail2Ban 服务。"
        return 1
    fi

    # 轮询等待服务端 Socket 响应（最长 15 秒）
    local i=0
    local ready="false"
    while (( i < 30 )); do
        if fail2ban-client ping >/dev/null 2>&1; then
            ready="true"
            break
        fi
        if is_systemd && (( i >= 4 )) && systemctl is-failed --quiet fail2ban 2>/dev/null; then
            break
        fi
        sleep 0.5
        i=$((i + 1))
    done

    if [[ "$ready" != "true" ]]; then
        return 1
    fi

    # 必须确认 sshd jail 已成功加载
    fail2ban-client status sshd >/dev/null 2>&1
}

print_diagnostics() {
    log_error "Fail2Ban 启动或 sshd 防护规则加载失败！诊断日志如下："
    if is_systemd && command -v journalctl >/dev/null 2>&1; then
        journalctl -u fail2ban -n 30 --no-pager >&2 || true
    fi
    if [[ -r /var/log/fail2ban.log ]]; then
        echo "--- /var/log/fail2ban.log (最近 20 行) ---" >&2
        tail -n 20 /var/log/fail2ban.log >&2 || true
    fi
}

main() {
    parse_args "$@"

    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        log_error "请使用 root 权限或通过 sudo 运行此脚本！"
        exit 1
    fi

    echo "=========================================="
    echo "   Fail2Ban 自动安装与 SSH 防护配置"
    echo "=========================================="

    detect_os
    install_packages

    local ssh_ports
    ssh_ports=$(detect_ssh_ports)
    log_info "SSH 防护端口: ${ssh_ports}"

    # 组装并去重白名单 IP
    local -a ignore_list=("127.0.0.1/8" "::1")
    if [[ "$AUTO_IGNORE_SELF" == "true" ]]; then
        local client_ip
        client_ip=$(detect_client_ip || true)
        if [[ -n "$client_ip" ]]; then
            ignore_list+=("$client_ip")
            log_info "已自动将当前连接 IP (${client_ip}) 加入白名单，防止误封。"
        else
            log_warn "未能检测到当前 SSH 来源 IP，若需防止误封请使用 --ignoreip 手动添加。"
        fi
    fi

    local extra_ip
    for extra_ip in $EXTRA_IGNOREIPS; do
        if is_valid_ip_or_cidr "$extra_ip"; then
            ignore_list+=("${extra_ip%%%*}")
        else
            log_warn "忽略无效的白名单地址: ${extra_ip}"
        fi
    done

    local ignore_ips
    ignore_ips=$(printf '%s\n' "${ignore_list[@]}" | awk '!seen[$0]++' | paste -sd' ' -)

    detect_log_backend
    log_info "选用日志后端: ${F2B_BACKEND}${F2B_LOGPATH:+ (${F2B_LOGPATH})}"

    detect_banactions
    log_info "选用防火墙动作: ${BAN_ACTION} (全端口: ${BAN_ACTION_ALLPORTS})"

    # 检查是否存在可能覆盖 jail.local 的第三方 jail.d/*.local 文件
    local extra_locals
    extra_locals=$(find /etc/fail2ban/jail.d -maxdepth 1 -type f -name '*.local' 2>/dev/null || true)
    if [[ -n "$extra_locals" ]]; then
        log_warn "检测到 /etc/fail2ban/jail.d/ 中存在其他 .local 文件，其优先级高于 jail.local，请留意是否冲突："
        printf '%s\n' "$extra_locals" >&2
    fi

    # 备份已有配置
    if [[ -f "$JAIL_LOCAL" ]]; then
        BACKUP_FILE="${JAIL_LOCAL}.bak.$(date +%Y%m%d_%H%M%S)"
        cp -a "$JAIL_LOCAL" "$BACKUP_FILE"
        log_info "已备份现有配置至: ${BACKUP_FILE}"
    fi

    # 原子写入新配置
    local tmp_conf
    tmp_conf=$(mktemp /tmp/fail2ban-jail.XXXXXX)
    {
        cat <<EOF
# 由 install-fail2ban.sh 自动生成 ($(date '+%F %T'))
[DEFAULT]
# 白名单 IP（空格分隔）
ignoreip = ${ignore_ips}

# 默认封禁时长与检测窗口
bantime  = ${DEFAULT_BANTIME}
findtime = ${FINDTIME}
maxretry = ${MAXRETRY}

# 日志读取后端与防火墙动作
backend            = ${F2B_BACKEND}
banaction          = ${BAN_ACTION}
banaction_allports = ${BAN_ACTION_ALLPORTS}
EOF

        if [[ "$ENABLE_INCREMENT" == "true" ]] && supports_bantime_increment; then
            cat <<'EOF'

# 累犯递增惩罚（重复触发封禁时长按指数增长，最高 30 天）
bantime.increment = true
bantime.factor    = 2
bantime.maxtime   = 30d
EOF
        fi

        cat <<EOF

[sshd]
enabled  = true
mode     = ${SSHD_MODE}
port     = ${ssh_ports}
filter   = sshd
maxretry = ${MAXRETRY}
findtime = ${FINDTIME}
bantime  = ${SSHD_BANTIME}
EOF

        if [[ -n "$F2B_LOGPATH" ]]; then
            echo "logpath  = ${F2B_LOGPATH}"
        fi
        if [[ -n "$F2B_JOURNALMATCH" ]]; then
            echo "journalmatch = ${F2B_JOURNALMATCH}"
        fi
    } > "$tmp_conf"

    chmod 644 "$tmp_conf"
    mv -f "$tmp_conf" "$JAIL_LOCAL"
    CONFIG_WRITTEN="true"
    log_info "已写入配置至 ${JAIL_LOCAL}"

    # 校验配置语法
    log_info "正在校验 Fail2Ban 配置语法..."
    if ! fail2ban-client -t >/dev/null 2>&1; then
        log_error "Fail2Ban 配置文件语法校验失败："
        fail2ban-client -t >&2 || true
        rollback_config
        exit 1
    fi

    # 启动并验证 sshd jail 状态
    if start_and_verify; then
        echo "=========================================="
        log_ok "Fail2Ban 安装并启动成功！"
        echo "------------------------------------------"
        fail2ban-client status sshd
        echo "=========================================="
    else
        print_diagnostics
        rollback_config
        exit 1
    fi
}

main "$@"
