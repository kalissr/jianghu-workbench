# 安全机制绕过参考

## 概述
覆盖 seccomp、AppArmor、SELinux、Linux Capabilities、审计系统等安全机制的检测、分析和绕过技术。

---

## 一、seccomp 绕过

### 1. 检测与分析

```bash
# 检查 seccomp 状态
cat /proc/self/status | grep Seccomp
# Seccomp: 2 = filter mode, 1 = strict mode, 0 = disabled

# 使用 seccomp-tools 分析 filter 规则
# (需要 Ruby 环境)
# gem install seccomp-tools
# seccomp-tools dump ./target_binary

# 手动读取 seccomp BPF filter
cat /proc/self/status | grep Seccomp_filters

# 使用 bpftool 查看
bpftool prog list 2>/dev/null | grep seccomp
```

### 2. 绕过策略

#### 策略 A: 使用允许的 syscall 组合
```bash
# 如果分析发现以下 syscall 被允许:
# - open (或 openat)
# - read
# - write
# - mmap/mprotect

# 则可以:
# 1. open /etc/shadow
# 2. read 内容
# 3. write 到 stdout

# 纯 syscall shellcode (x86_64):
# openat(AT_FDCWD, "/etc/shadow", O_RDONLY)
# read(fd, buf, size)
# write(1, buf, size)
```

#### 策略 B: execve 替代
```bash
# 如果 execve 被禁止但以下允许:
# - execveat
# - socket + connect (网络)
# - openat + read/write

# 使用 execveat 替代 execve
# 或通过网络接收命令
```

#### 策略 C: seccomp notify (SECCOMP_RET_USER_NOTIF)
```bash
# 如果 seccomp 返回 SECCOMP_RET_USER_NOTIF
# 内核会将 syscall 通知发送给用户态监督进程
# 监督进程可以:
# 1. 检查 syscall 参数
# 2. 代替执行或拒绝
# 3. 如果监督进程有漏洞，可以绕过

# 检查是否有 seccomp notify
cat /proc/PID/status | grep Seccomp_filters
```

#### 策略 D: BPF 漏洞利用
```bash
# 如果 BPF filter 本身有 bug
# (如边界检查错误、逻辑错误)
# 可以构造特定的 syscall 参数绕过规则

# 常见 BPF 漏洞:
# - 整数溢出在 size 检查
# - 架构差异 (x86 vs x86_64 syscall 号不同)
# - 竞争条件 (TOCTOU)
```

### 3. 容器环境常见 seccomp 配置

```
Docker 默认 seccomp profile 允许的 syscall:
- 大多数常用 syscall 被允许
- 禁止: mount, umount2, ptrace, reboot, kexec_load, open_by_handle_at 等

绕过思路:
- 如果有 CAP_SYS_ADMIN → mount 允许 → 容器逃逸
- 利用 openat + read 的组合读取文件
- 利用 socket + connect 建立网络连接
```

---

## 二、AppArmor 绕过

### 1. 检测

```bash
# 检查 AppArmor 状态
cat /proc/self/attr/current
# "enforce" = 强制模式
# "complain" = 抱怨模式 (不阻止)
# unconfined = 未限制

# 或
aa-status 2>/dev/null
# 查看当前 profile
cat /proc/self/attr/apparmor/current
```

### 2. 绕过策略

#### Profile 转换
```bash
# AppArmor 支持 profile 转换 (px, cx, Px, Cx)
# px = 使用目标程序的 profile 执行
# cx = 继承当前 profile

# 如果当前 profile 允许执行某些程序:
/bin/bash -c 'id'  # 如果 bash 有 px 标记，可能切换到更宽松的 profile

# 检查 profile 的执行规则
cat /etc/apparmor.d/* | grep -A2 "profile_name"
```

#### Unconfined 进程利用
```bash
# 如果有 unconfined 进程:
# 可以通过 unconfined 进程执行受限操作
# 例如: 从 unconfined 的 cron job 执行命令
```

#### 文件访问绕过
```bash
# AppArmor 文件规则可能有遗漏:
# - 硬链接访问
# - 符号链接遍历
# - 通过 /proc/pid/root 访问
# - 通过 fd 引用访问

# 如果 /etc/shadow 被 AppArmor 保护:
# 尝试通过 /proc/1/root/etc/shadow 访问
# 或通过已打开的文件描述符
```

---

## 三、SELinux 绕过

### 1. 检测

```bash
# 检查 SELinux 状态
getenforce 2>/dev/null
# Enforcing / Permissive / Disabled

# 查看当前 context
id -Z
ps -eZ | grep $$

# 查看 SELinux 布尔值
getsebool -a 2>/dev/null | grep -i container
```

### 2. 绕过策略

#### Permissive 模式
```bash
# 如果是 Permissive 模式，SELinux 只记录不阻止
# 可以直接执行操作，日志会被记录但不阻止
```

#### Boolean 操纵
```bash
# 如果有 setsebool 权限
setsebool -P container_manage_cgroup true
# 或其他安全布尔值
```

#### Context 切换
```bash
# 如果可以切换到更宽松的 context
# runcon system_u:system_r:spc_t:s0 bash
# 或通过 newrole 切换角色
```

#### Policy 模块注入
```bash
# 如果有 semodule 权限
# 可以加载自定义 policy 模块允许受限操作
# semodule -i custom_policy.pp
```

---

## 四、Linux Capabilities 绕过

### 危险 Capabilities 分析

| Capability | 逃逸潜力 | 利用方式 |
|-----------|---------|---------|
| CAP_SYS_ADMIN | **极高** | mount、namespace 操作、cgroup 逃逸 |
| CAP_SYS_PTRACE | **高** | ptrace 宿主机进程、注入代码 |
| CAP_NET_ADMIN | **中** | 网络配置修改、ARP 欺骗、中间人 |
| CAP_DAC_OVERRIDE | **中** | 绕过文件权限检查 |
| CAP_DAC_READ_SEARCH | **中** | 绕过文件读权限和目录搜索权限 |
| CAP_SYS_RAWIO | **高** | 直接 I/O 端口访问、/dev/mem |
| CAP_MKNOD | **低** | 创建设备文件 |
| CAP_CHOWN | **低** | 修改文件所有者 |
| CAP_FOWNER | **低** | 绕过文件所有者检查 |
| CAP_SETUID/SETGID | **中** | 切换到 root 用户 |
| CAP_NET_RAW | **低** | 原始套接字、网络嗅探 |

### 利用示例

```bash
# CAP_SYS_PTRACE 利用
# 如果容器有此 capability 且 hostPID 开启:
# 可以 ptrace 宿主机进程
nsenter -t 1 -m -u -i -n -p -- bash

# CAP_NET_ADMIN 利用
# 修改网络配置访问宿主机
ip route add default via HOST_IP
# ARP 欺骗
# arpspoof -i eth0 -t TARGET GATEWAY

# CAP_SYS_RAWIO 利用
# 读取物理内存
dd if=/dev/mem bs=1 count=1024 skip=OFFSET
```

---

## 五、审计系统绕过 (auditd/Falco)

### auditd 检测与绕过

```bash
# 检查 auditd 状态
auditctl -s 2>/dev/null
# 查看当前规则
auditctl -l 2>/dev/null

# 绕过策略:
# 1. 分析规则: 找出哪些 syscall 被审计
# 2. 使用未审计的 syscall 完成相同目标
# 3. 利用时间窗口: auditd 的异步日志可能遗漏短暂操作
```

### Falco 绕过

```bash
# Falco 检测特征:
# - 特定 syscall 组合 (如 spawn_shell)
# - 读取敏感文件
# - 异常网络连接
# - 容器逃逸行为

# 绕过策略:
# 1. 避免触发 "shell spawn" 规则
#    - 不直接 exec /bin/bash
#    - 使用 python/perl 等解释器
# 2. 分散操作: 不在一个短时间内完成所有逃逸步骤
# 3. 使用合法的系统管理路径
# 4. 避免明显的敏感文件访问模式
```

---

## AI 推理指引

当预定义绕过不适用时：
1. **规则分析** — 精确分析安全机制阻止了什么，允许了什么
2. **等效替代** — 被阻止的操作是否有等效的替代 syscall？
3. **规则冲突** — 多个安全规则之间是否有冲突可以利用？
4. **时间竞争** — 安全检查和执行之间是否有 TOCTOU 窗口？
5. **配置错误** — 安全配置是否有遗漏或过于宽松的规则？
6. **降级攻击** — 能否将安全机制从 enforcing 降级到 permissive？
