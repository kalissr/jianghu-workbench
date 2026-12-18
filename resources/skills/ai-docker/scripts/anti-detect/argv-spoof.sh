#!/bin/bash
# ============================================================
# 进程名/argv 伪装 (Process Name Spoofing)
# 用途: 修改进程在 ps/top/htop 中显示的名称，规避监控
# 警告: 仅用于授权安全测试
# ============================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${GREEN}[+]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
log_error() { echo -e "${RED}[-]${NC} $*"; }
log_step()  { echo -e "[*] $*"; }

# ============================================================
# 显示当前进程信息 (用于对比)
# ============================================================
show_current_info() {
    local label="${1:-当前}"
    echo "--- ${label} 进程信息 ---"
    echo "  PID: $$"
    echo "  命令行 (argv): $(tr '\0' ' ' < /proc/self/cmdline 2>/dev/null)"
    echo "  进程名 (comm): $(cat /proc/self/comm 2>/dev/null)"
    echo "  exe 链接: $(readlink /proc/self/exe 2>/dev/null)"
    echo "  ps 输出: $(ps -p $$ -o comm= 2>/dev/null)"
    echo "----------------------------"
}

# ============================================================
# 方法1: exec -a 伪装 (最常用)
# 通过 bash 的 exec 内置命令替换进程映像
# -a 参数设置 argv[0]
# ============================================================
method_exec_a() {
    local fake_name="${1:-[kworker/0:0]}"
    local real_cmd="${2:-/bin/bash}"

    log_step "=== 方法1: exec -a 进程名伪装 ==="
    log_info "伪装名称: ${fake_name}"
    log_info "实际命令: ${real_cmd}"

    show_current_info "伪装前"

    log_step "执行 exec -a ..."
    (
        exec -a "$fake_name" "$real_cmd" -c "
echo '--- 伪装后信息 ---'
echo \"  PID: \$\$\"
echo \"  命令行 (argv): \$(tr '\0' ' ' < /proc/self/cmdline 2>/dev/null)\"
echo \"  进程名 (comm): \$(cat /proc/self/comm 2>/dev/null)\"
echo \"  ps 输出: \$(ps -p \$\$ -o comm= 2>/dev/null)\"
echo '----------------------'
echo '[+] exec -a 伪装演示完成'
"
    )

    return 0
}

# ============================================================
# 方法2: Python prctl(PR_SET_NAME)
# 使用 prctl 系统调用修改 /proc/self/comm
# 影响 ps, top, htop 中显示的进程名
# ============================================================
method_python_prctl() {
    local fake_name="${1:-[kworker/0:0]}"

    log_step "=== 方法2: Python prctl(PR_SET_NAME) ==="
    log_info "伪装名称: ${fake_name}"

    if ! command -v python3 &>/dev/null; then
        log_error "Python3 不可用"
        return 1
    fi

    python3 << PYEOF
import ctypes
import os

fake_name = "${fake_name}"

PR_SET_NAME = 15
PR_GET_NAME = 16

print("[*] 使用前:")
print(f"  PID: {os.getpid()}")
print(f"  /proc/self/comm: {open('/proc/self/comm').read().strip()}")

try:
    libc = ctypes.CDLL('libc.so.6')

    # 获取当前进程名
    buf = ctypes.create_string_buffer(16)
    libc.prctl(PR_GET_NAME, buf, 0, 0, 0)
    print(f"  prctl GET_NAME: {buf.value.decode()}")

    # 设置新的进程名 (最长15字节 + null终止符)
    name_bytes = fake_name[:15].encode('utf-8')
    result = libc.prctl(PR_SET_NAME, name_bytes, 0, 0, 0)
    print(f"\n[*] prctl(PR_SET_NAME, '{fake_name[:15]}') => {result}")

    # 验证
    libc.prctl(PR_GET_NAME, buf, 0, 0, 0)
    print(f"\n[+] 使用后:")
    print(f"  prctl GET_NAME: {buf.value.decode()}")
    print(f"  /proc/self/comm: {open('/proc/self/comm').read().strip()}")
    print(f"  ps -p {os.getpid()} -o comm= 输出已改变")

except Exception as e:
    print(f"[-] prctl 失败: {e}")
PYEOF

    return $?
}

# ============================================================
# 方法3: Perl 进程名伪装
# 使用 $0 赋值和 prctl 修改进程名
# ============================================================
method_perl_spoof() {
    local fake_name="${1:-[kworker/0:0]}"

    log_step "=== 方法3: Perl 进程名伪装 ==="
    log_info "伪装名称: ${fake_name}"

    if ! command -v perl &>/dev/null; then
        log_error "Perl 不可用"
        return 1
    fi

    perl << PERLEOF
use strict;
use warnings;

my \$fake_name = "${fake_name}";

print "[*] 伪装前:\n";
print "  PID: \$\$\n";
print "  /proc/self/comm: " . \`cat /proc/self/comm\` . "\n";

# 方法3a: 修改 \$0 (影响 ps 显示)
print "[*] 设置 \\\$0 = '\${fake_name}'...\n";
\$0 = \$fake_name;
print "  \\\$0 已设置\n";

# 方法3b: 直接写入 /proc/self/comm
if (open(my \$fh, '>', '/proc/self/comm')) {
    print \$fh substr(\$fake_name, 0, 15);
    close(\$fh);
    print "  已写入 /proc/self/comm\n";
}

print "\n[+] 伪装后:\n";
print "  PID: \$\$\n";
print "  /proc/self/comm: " . \`cat /proc/self/comm\` . "\n";
print "  ps 输出: " . \`ps -p \$\$ -o comm=\` . "\n";
print "[+] Perl 伪装完成\n";
PERLEOF

    return $?
}

# ============================================================
# 方法4: C 编译执行 (最彻底)
# 直接修改内存中的 argv 和 prctl
# ============================================================
method_c_spoof() {
    local fake_name="${1:-[kworker/0:0]}"

    log_step "=== 方法4: C 编译并执行 ==="
    log_info "伪装名称: ${fake_name}"

    if ! command -v gcc &>/dev/null && ! command -v cc &>/dev/null; then
        log_warn "C 编译器不可用，跳过此方法"
        return 1
    fi

    local cc_cmd
    cc_cmd=$(command -v gcc 2>/dev/null || command -v cc 2>/dev/null)
    local tmp_bin="/tmp/.spoof_$$_$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' ')"

    cat > "${tmp_bin}.c" << 'CEOF'
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    printf("[*] 伪装前: PID=%d, argv[0]=%s\n", getpid(), argv[0]);

    // 通过 prctl 修改进程名 (影响 /proc/self/comm)
    prctl(PR_SET_NAME, "SPOOFED_NAME", 0, 0, 0);

    // 直接覆盖 argv 内存区域 (影响 /proc/self/cmdline)
    int total_len = 0;
    for (int i = 0; i < argc; i++) {
        total_len += strlen(argv[i]) + 1;
    }
    memset(argv[0], 0, total_len);
    strncpy(argv[0], "SPOOFED_NAME", total_len - 1);

    // 更新 /proc/self/comm
    FILE *f = fopen("/proc/self/comm", "w");
    if (f) {
        fprintf(f, "%.15s", "SPOOFED_NAME");
        fclose(f);
    }

    printf("[+] 伪装后: PID=%d\n", getpid());
    printf("[+] /proc/self/comm: ");
    fflush(stdout);
    system("cat /proc/self/comm");

    printf("[+] /proc/self/cmdline: ");
    fflush(stdout);
    system("tr '\\0' ' ' < /proc/self/cmdline");

    printf("[*] 暂停 3 秒供观察...\n");
    sleep(3);

    return 0;
}
CEOF

    sed -i "s/SPOOFED_NAME/${fake_name}/g" "${tmp_bin}.c"

    "$cc_cmd" -o "$tmp_bin" "${tmp_bin}.c" 2>/dev/null
    rm -f "${tmp_bin}.c"

    if [ -f "$tmp_bin" ]; then
        chmod +x "$tmp_bin"
        "$tmp_bin"
        rm -f "$tmp_bin"
    else
        log_error "编译失败"
        return 1
    fi

    return 0
}

# ============================================================
# 方法5: 直接写入 /proc/self/comm (需要 root)
# ============================================================
method_proc_comm_write() {
    local fake_name="${1:-[kworker/0:0]}"

    log_step "=== 方法5: 写入 /proc/self/comm ==="

    show_current_info "写入前"

    if [ -w /proc/self/comm ]; then
        echo "${fake_name:0:15}" > /proc/self/comm 2>/dev/null && {
            log_info "comm 写入成功"
            log_info "当前 comm: $(cat /proc/self/comm)"
        } || {
            log_warn "comm 写入失败"
        }
    else
        log_warn "/proc/self/comm 不可写 (可能需要 root)"
    fi

    show_current_info "写入后"
    return 0
}

# ============================================================
# 预设伪装方案列表
# ============================================================
list_presets() {
    echo "可用伪装预设:"
    echo "  内核线程:"
    echo "    [kworker/0:0], [kworker/0:1], [ksoftirqd/0]"
    echo "    [migration/0], [rcu_gp], [watchdog/0]"
    echo "  系统服务:"
    echo "    systemd, systemd-journal, systemd-udevd"
    echo "    cron, rsyslogd, dbus-daemon"
    echo "  网络服务:"
    echo "    sshd, nginx, apache2, node"
    echo "  开发工具:"
    echo "    git, vim, python3, make"
}

# ============================================================
# 主函数
# ============================================================
main() {
    echo "============================================"
    echo "  进程名/argv 伪装工具"
    echo "  仅用于授权安全测试"
    echo "============================================"
    echo ""

    show_current_info "原始"
    echo ""

    local fake_name="${1:-[kworker/0:0]}"
    local method="${2:-auto}"

    case "$method" in
        1|exec)      method_exec_a "$fake_name" ;;
        2|prctl)     method_python_prctl "$fake_name" ;;
        3|perl)      method_perl_spoof "$fake_name" ;;
        4|c)         method_c_spoof "$fake_name" ;;
        5|proc)      method_proc_comm_write "$fake_name" ;;
        presets)     list_presets ;;
        auto)
            if command -v python3 &>/dev/null; then
                method_python_prctl "$fake_name"
            elif command -v perl &>/dev/null; then
                method_perl_spoof "$fake_name"
            else
                method_exec_a "$fake_name"
            fi
            ;;
        *)
            echo "用法: $0 [伪装名] [方法]"
            echo "  1/exec   - exec -a 伪装"
            echo "  2/prctl  - Python prctl(PR_SET_NAME)"
            echo "  3/perl   - Perl 伪装"
            echo "  4/c      - C 编译执行 (最彻底)"
            echo "  5/proc   - /proc/self/comm 直接写入"
            echo "  presets  - 显示预设伪装名列表"
            echo "  auto     - 自动选择 (默认)"
            exit 1
            ;;
    esac
}

main "$@"
