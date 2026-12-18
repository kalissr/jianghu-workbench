#!/bin/bash
# ============================================================
# 环境侦察脚本 (One-Shot Reconnaissance)
# 用途: 一次性收集目标环境的完整信息，判断逃逸/提权路径
# 输出: 结构化的环境画像
# 警告: 仅用于授权安全测试
# ============================================================

set +e  # 不因单个命令失败而退出

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

SECTION_SEP="=========================================="

section() { echo -e "\n${CYAN}${SECTION_SEP}${NC}"; echo -e "${CYAN}[SECTION] $*${NC}"; echo -e "${CYAN}${SECTION_SEP}${NC}"; }
subsection() { echo -e "\n${BLUE}  --- $* ---${NC}"; }
info()      { echo -e "  ${GREEN}[+]${NC} $*"; }
warn()      { echo -e "  ${YELLOW}[!]${NC} $*"; }
danger()    { echo -e "  ${RED}[!!]${NC} $*"; }
found()     { echo -e "  ${GREEN}[FOUND]${NC} $*"; }
not_found() { echo -e "  ${RED}[MISS]${NC} $*"; }

# ============================================================
# 基础信息
# ============================================================
recon_basic() {
    section "基础信息 (Basic Info)"

    subsection "系统标识"
    info "主机名: $(hostname 2>/dev/null || echo N/A)"
    info "内核版本: $(uname -r 2>/dev/null || echo N/A)"
    info "操作系统: $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || uname -s)"
    info "架构: $(uname -m 2>/dev/null || echo N/A)"
    info "完整 uname: $(uname -a 2>/dev/null || echo N/A)"

    subsection "用户信息"
    info "当前用户: $(id 2>/dev/null || echo N/A)"
    info "有效 UID: $(id -u 2>/dev/null || echo N/A)"
    info "有效 GID: $(id -g 2>/dev/null || echo N/A)"

    subsection "进程信息"
    info "当前 PID: $$"
    info "Shell: ${SHELL:-unknown}"
    info "PATH: ${PATH:-unknown}"

    subsection "登录用户"
    w 2>/dev/null || who 2>/dev/null || echo "  (无法获取)"

    subsection "最近登录"
    last -10 2>/dev/null || echo "  (last 命令不可用)"
}

# ============================================================
# 容器检测
# ============================================================
recon_container() {
    section "容器/虚拟化检测 (Container/VM Detection)"

    local is_container="unknown"
    local container_type="unknown"

    subsection "容器技术检测"

    # Docker 检测
    if [ -f /.dockerenv ]; then
        found "存在 /.dockerenv 文件 => Docker 容器"
        is_container="yes"
        container_type="docker"
    fi

    # cgroup 检测
    if [ -f /proc/1/cgroup ]; then
        local cgroup_content
        cgroup_content=$(cat /proc/1/cgroup 2>/dev/null)
        if echo "$cgroup_content" | grep -qi "docker"; then
            found "cgroup 包含 'docker' 标记"
            container_type="docker"
        fi
        if echo "$cgroup_content" | grep -qi "kubepods\|pod"; then
            found "cgroup 包含 Kubernetes pod 标记"
            container_type="kubernetes"
        fi
        if echo "$cgroup_content" | grep -qi "lxc"; then
            found "cgroup 包含 'lxc' 标记"
            container_type="lxc"
        fi
    fi

    # PID 1 检测
    local pid1_comm
    pid1_comm=$(cat /proc/1/comm 2>/dev/null || echo "unknown")
    info "PID 1 进程名: ${pid1_comm}"
    if [ "$pid1_comm" != "systemd" ] && [ "$pid1_comm" != "init" ]; then
        warn "PID 1 非 systemd/init，可能在容器中: ${pid1_comm}"
        is_container="yes"
    fi

    # /proc/1/root vs / 的 inode 对比
    local root_inode proc_inode
    root_inode=$(stat -c '%i' / 2>/dev/null || echo "0")
    proc_inode=$(stat -c '%i' /proc/1/root 2>/dev/null || echo "0")
    if [ "$root_inode" != "$proc_inode" ] && [ "$root_inode" != "0" ]; then
        found "根目录 inode 不匹配: /=${root_inode}, /proc/1/root=${proc_inode} => chroot 环境"
    fi

    # 检查容器管理文件
    for f in /run/secrets /run/secrets/kubernetes.io /var/run/docker.sock /var/run/containerd.sock; do
        [ -e "$f" ] && found "存在: ${f}"
    done

    info "容器状态: ${is_container}"
    info "容器类型: ${container_type}"

    subsection "虚拟化检测"
    local is_vm="unknown"

    if [ -d /sys/class/dmi/id ]; then
        local sys_vendor product_name
        sys_vendor=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || echo "")
        product_name=$(cat /sys/class/dmi/id/product_name 2>/dev/null || echo "")
        info "sys_vendor: ${sys_vendor}"
        info "product_name: ${product_name}"

        if echo "${sys_vendor}${product_name}" | grep -qiE "vmware|virtualbox|qemu|kvm|xen|bochs|parallels|hyperv|microsoft"; then
            found "DMI 信息表明是虚拟机"
            is_vm="yes"
        fi
    fi

    if [ -f /proc/cpuinfo ]; then
        if grep -qiE "hypervisor|vmware|qemu|kvm" /proc/cpuinfo 2>/dev/null; then
            found "CPU 信息中检测到虚拟化标记"
            is_vm="yes"
        fi
    fi

    for tool in vmware-rpctool VBoxClient qemu-ga; do
        command -v "$tool" &>/dev/null && found "VM 工具可用: ${tool}"
    done

    info "虚拟机状态: ${is_vm}"
}

# ============================================================
# Kubernetes 检测
# ============================================================
recon_kubernetes() {
    section "Kubernetes 环境检测 (K8s Detection)"

    local is_k8s=0

    subsection "K8s 环境变量"
    for var in KUBERNETES_SERVICE_HOST KUBERNETES_SERVICE_PORT POD_NAME POD_NAMESPACE POD_IP NODE_NAME; do
        local val="${!var:-}"
        if [ -n "$val" ]; then
            found "${var}=${val}"
            is_k8s=1
        fi
    done

    subsection "Service Account Token"
    local sa_dir="/var/run/secrets/kubernetes.io/serviceaccount"
    if [ -d "$sa_dir" ]; then
        found "Service Account 目录存在: ${sa_dir}"
        is_k8s=1
        [ -r "$sa_dir/token" ] && info "  Token: $(head -c 50 "$sa_dir/token" 2>/dev/null)..."
        [ -r "$sa_dir/namespace" ] && info "  Namespace: $(cat "$sa_dir/namespace" 2>/dev/null)"
        [ -r "$sa_dir/ca.crt" ] && info "  CA 证书存在"
    else
        not_found "Service Account 目录不存在"
    fi

    subsection "K8s 工具"
    for tool in kubectl kubectx k9s helm; do
        command -v "$tool" &>/dev/null && found "${tool}: $(command -v "$tool")" || not_found "${tool}"
    done

    subsection "K8s API 访问"
    if [ -n "${KUBERNETES_SERVICE_HOST:-}" ]; then
        local api_url="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT:-443}"
        info "API Server: ${api_url}"
        if command -v curl &>/dev/null; then
            local version_resp
            version_resp=$(curl -sk --connect-timeout 3 "${api_url}/version" 2>/dev/null) || version_resp=""
            if [ -n "$version_resp" ]; then
                found "API /version 可访问"
                echo "$version_resp" | head -5
            fi
        fi
    fi

    if [ $is_k8s -eq 0 ]; then
        info "未检测到 Kubernetes 环境"
    fi
}

# ============================================================
# 权限与安全机制检测
# ============================================================
recon_privileges() {
    section "权限与安全机制 (Privileges & Security)"

    subsection "用户权限"
    info "UID: $(id -u 2>/dev/null)"
    info "GID: $(id -g 2>/dev/null)"
    info "Groups: $(id -Gn 2>/dev/null || echo N/A)"

    if [ "$(id -u)" = "0" ]; then
        danger "当前用户是 root!"
    fi

    subsection "Sudo 配置"
    sudo -l 2>/dev/null || info "sudo 不可用或无权限"

    subsection "SUID/SGID 二进制文件"
    info "搜索 SUID 文件..."
    find / -perm -4000 -type f 2>/dev/null | head -30 | while read -r f; do
        found "SUID: ${f}"
    done

    subsection "Capabilities (Linux 能力)"
    if [ -r /proc/self/status ]; then
        local caps
        caps=$(grep -i "cap" /proc/self/status 2>/dev/null) || caps=""
        [ -n "$caps" ] && echo "$caps"
    fi

    if command -v getcap &>/dev/null; then
        info "搜索带 capabilities 的文件..."
        getcap -r / 2>/dev/null | head -20 | while read -r line; do
            found "CapFile: ${line}"
        done
    fi

    subsection "Security Modules"

    # SELinux
    if command -v getenforce &>/dev/null; then
        local selinux_status
        selinux_status=$(getenforce 2>/dev/null) || selinux_status="unknown"
        if [ "$selinux_status" = "Enforcing" ]; then
            danger "SELinux: Enforcing (严格模式)"
        elif [ "$selinux_status" = "Permissive" ]; then
            warn "SELinux: Permissive (宽容模式)"
        else
            info "SELinux: ${selinux_status}"
        fi
    fi

    # AppArmor
    if [ -d /sys/kernel/security/apparmor ]; then
        info "AppArmor: 已加载"
        if [ -f /proc/self/attr/current ]; then
            local aa_profile
            aa_profile=$(cat /proc/self/attr/current 2>/dev/null) || aa_profile=""
            info "  当前 profile: ${aa_profile:-unknown}"
        fi
    fi

    # Seccomp
    if [ -r /proc/self/status ]; then
        local seccomp
        seccomp=$(grep Seccomp /proc/self/status 2>/dev/null | awk '{print $2}') || seccomp="0"
        case "$seccomp" in
            0) info "Seccomp: 未启用 (0)" ;;
            1) warn "Seccomp: Strict 模式 (1)" ;;
            2) warn "Seccomp: Filter 模式 (2)" ;;
            *) info "Seccomp: ${seccomp}" ;;
        esac
    fi

    subsection "Namespaces"
    if [ -d /proc/self/ns ]; then
        for ns in /proc/self/ns/*; do
            local ns_name ns_inode
            ns_name=$(basename "$ns")
            ns_inode=$(readlink "$ns" 2>/dev/null | grep -oP '\[\K[0-9]+' || echo "unknown")
            info "  ${ns_name}: ${ns_inode}"
        done
    fi
}

# ============================================================
# 内核信息
# ============================================================
recon_kernel() {
    section "内核信息 (Kernel Info)"

    subsection "内核版本与配置"
    info "内核版本: $(uname -r)"
    info "完整内核: $(uname -a)"

    if [ -f /proc/version ]; then
        info "版本信息: $(cat /proc/version)"
    fi

    subsection "已加载内核模块"
    lsmod 2>/dev/null | head -30 || warn "lsmod 不可用"

    subsection "内核参数 (sysctl)"
    local sysctl_params=(
        "kernel.unprivileged_userns_clone"
        "kernel.dmesg_restrict"
        "kernel.kptr_restrict"
        "kernel.yama.ptrace_scope"
        "net.ipv4.ip_forward"
        "user.max_user_namespaces"
        "kernel.modules_disabled"
    )
    for param in "${sysctl_params[@]}"; do
        local val
        val=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
        info "  ${param} = ${val}"
    done

    subsection "内核漏洞线索"
    local kver
    kver=$(uname -r)
    info "内核版本: ${kver}"

    local major minor
    major=$(echo "$kver" | cut -d. -f1)
    minor=$(echo "$kver" | cut -d. -f2)
    if echo "$kver" | grep -qE '^5\.(8|9|1[0-5])\.'; then
        warn "内核版本可能受 Dirty Pipe (CVE-2022-0847) 影响"
    fi
    if [ "$major" -lt 4 ] 2>/dev/null || { [ "$major" -eq 4 ] && [ "$minor" -lt 8 ] 2>/dev/null; }; then
        warn "内核版本可能受 DirtyCow (CVE-2016-5195) 影响"
    fi
}

# ============================================================
# 网络信息
# ============================================================
recon_network() {
    section "网络信息 (Network)"

    subsection "网络接口"
    ip addr show 2>/dev/null || ifconfig 2>/dev/null || warn "ip/ifconfig 均不可用"

    subsection "路由表"
    ip route show 2>/dev/null || route -n 2>/dev/null || warn "路由信息不可用"

    subsection "DNS 配置"
    cat /etc/resolv.conf 2>/dev/null || warn "resolv.conf 不可读"

    subsection "监听端口"
    ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || warn "ss/netstat 不可用"

    subsection "已建立连接"
    ss -tnp 2>/dev/null | head -20 || netstat -tnp 2>/dev/null | head -20 || echo "  (不可用)"

    subsection "防火墙规则"
    iptables -L -n 2>/dev/null | head -30 || warn "iptables 不可用"

    subsection "网络可达性 - 元数据服务检测"
    local metadata_urls=(
        "http://169.254.169.254/latest/meta-data/"          # AWS
        "http://metadata.google.internal/computeMetadata/v1/" # GCP
        "http://169.254.169.254/metadata/instance"            # Azure
    )
    for url in "${metadata_urls[@]}"; do
        local resp
        resp=$(curl -s --connect-timeout 2 "$url" 2>/dev/null) || resp=""
        if [ -n "$resp" ] && [ "$resp" != "404" ] && [ "$resp" != "401" ]; then
            found "元数据服务可访问: ${url}"
            echo "$resp" | head -5
        fi
    done
}

# ============================================================
# 可用工具检测
# ============================================================
recon_tools() {
    section "可用工具检测 (Available Tools)"

    subsection "利用相关工具"
    local exploit_tools=(
        "python3" "python" "perl" "ruby" "php" "node"
        "gcc" "g++" "cc" "make"
        "curl" "wget" "nc" "ncat" "socat"
        "ssh" "scp" "rsync"
        "tar" "gzip" "unzip" "zip"
        "awk" "sed" "grep" "find"
        "dd" "base64" "xxd" "od"
        "nsenter" "unshare" "chroot"
        "mount" "umount" "fdisk" "lsblk"
        "gdb" "strace"
        "apt" "yum" "dnf" "apk" "pip" "pip3" "npm"
    )

    for tool in "${exploit_tools[@]}"; do
        if command -v "$tool" &>/dev/null; then
            found "${tool}: $(command -v "$tool")"
        fi
    done
}

# ============================================================
# 文件系统信息
# ============================================================
recon_filesystem() {
    section "文件系统信息 (Filesystem)"

    subsection "挂载点"
    mount 2>/dev/null | head -30 || cat /proc/mounts 2>/dev/null | head -30

    subsection "磁盘使用"
    df -h 2>/dev/null | head -20 || echo "  (df 不可用)"

    subsection "关键目录权限"
    local check_dirs=("/" "/tmp" "/var/tmp" "/dev/shm" "/proc" "/sys")
    for dir in "${check_dirs[@]}"; do
        if [ -d "$dir" ]; then
            local perms
            perms=$(stat -c '%a %U:%G' "$dir" 2>/dev/null || echo "unknown")
            local noexec=""
            mount 2>/dev/null | grep " ${dir} " | grep -q "noexec" && noexec=" [noexec]"
            info "  ${dir}: ${perms}${noexec}"
        fi
    done

    subsection "可写关键目录"
    for dir in /tmp /var/tmp /dev/shm /run /var/run; do
        [ -w "$dir" ] && found "可写: ${dir}"
    done

    subsection "敏感文件可读性"
    local sensitive_files=(
        "/etc/passwd" "/etc/shadow" "/etc/group"
        "/etc/sudoers" "/etc/ssh/sshd_config"
        "/root/.ssh/id_rsa" "/root/.ssh/authorized_keys"
    )
    for f in "${sensitive_files[@]}"; do
        [ -r "$f" ] && found "可读: ${f}"
    done
}

# ============================================================
# 定时任务与持久化检测
# ============================================================
recon_persistence() {
    section "定时任务与持久化 (Persistence)"

    subsection "Cron 任务"
    [ -r /etc/crontab ] && info "/etc/crontab:" && cat /etc/crontab 2>/dev/null | grep -v '^#' | grep -v '^$'
    [ -d /etc/cron.d ] && info "/etc/cron.d:" && ls -la /etc/cron.d/ 2>/dev/null

    subsection "Systemd 定时器"
    systemctl list-timers --all 2>/dev/null | head -20 || echo "  (systemctl 不可用)"
}

# ============================================================
# 环境变量敏感信息
# ============================================================
recon_env() {
    section "环境变量 (Environment Variables)"

    subsection "敏感环境变量"
    local sensitive_vars=(
        "AWS_ACCESS_KEY_ID" "AWS_SECRET_ACCESS_KEY" "AWS_SESSION_TOKEN"
        "GOOGLE_APPLICATION_CREDENTIALS"
        "AZURE_CLIENT_ID" "AZURE_CLIENT_SECRET"
        "DOCKER_HOST" "KUBECONFIG" "KUBERNETES_SERVICE_HOST"
        "DATABASE_URL" "DB_PASSWORD" "MYSQL_ROOT_PASSWORD"
        "API_KEY" "API_SECRET" "SECRET_KEY" "TOKEN"
    )
    for var in "${sensitive_vars[@]}"; do
        local val="${!var:-}"
        if [ -n "$val" ]; then
            found "${var}=${val:0:30}..."
        fi
    done
}

# ============================================================
# 综合评估
# ============================================================
recon_assessment() {
    section "综合评估 (Assessment Summary)"

    local risks=0

    echo ""
    echo "  [评估] 可能的逃逸/提权路径:"
    echo ""

    if [ -S /var/run/docker.sock ]; then
        danger "  [CRITICAL] Docker socket 暴露 - 可直接逃逸到宿主机"
        risks=$((risks + 1))
    fi

    if [ "$(id -u)" = "0" ]; then
        warn "  [HIGH] 已经是 root - 寻找容器逃逸路径"
        risks=$((risks + 1))
    fi

    local suid_count
    suid_count=$(find / -perm -4000 -type f 2>/dev/null | wc -l)
    if [ "$suid_count" -gt 0 ]; then
        warn "  [MEDIUM] 发现 ${suid_count} 个 SUID 文件"
        risks=$((risks + 1))
    fi

    if [ -w /proc/sys ]; then
        warn "  [HIGH] /proc/sys 可写 - 可修改内核参数"
        risks=$((risks + 1))
    fi

    if command -v insmod &>/dev/null && [ "$(id -u)" = "0" ]; then
        warn "  [HIGH] 可加载内核模块 (insmod 可用 + root)"
        risks=$((risks + 1))
    fi

    echo ""
    info "风险评估: 发现 ${risks} 个潜在攻击向量"
    echo ""
}

# ============================================================
# 主函数
# ============================================================
main() {
    echo ""
    echo "============================================"
    echo "  环境侦察脚本 (Reconnaissance)"
    echo "  仅用于授权安全测试"
    echo "============================================"
    echo ""
    echo "执行时间: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "执行用户: $(id)"

    local module="${1:-all}"

    case "$module" in
        basic)       recon_basic ;;
        container)   recon_container ;;
        k8s)         recon_kubernetes ;;
        priv)        recon_privileges ;;
        kernel)      recon_kernel ;;
        network)     recon_network ;;
        tools)       recon_tools ;;
        fs)          recon_filesystem ;;
        persist)     recon_persistence ;;
        env)         recon_env ;;
        all)
            recon_basic
            recon_container
            recon_kubernetes
            recon_privileges
            recon_kernel
            recon_network
            recon_tools
            recon_filesystem
            recon_persistence
            recon_env
            recon_assessment
            ;;
        *)
            echo "用法: $0 [模块名]"
            echo "  basic, container, k8s, priv, kernel, network, tools, fs, persist, env, all"
            exit 1
            ;;
    esac

    echo ""
    echo "=========================================="
    echo "  侦察完成"
    echo "=========================================="
}

main "$@"
