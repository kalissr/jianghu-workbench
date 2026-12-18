# 逃逸原语与推理框架

## 概述
本文档定义了容器/沙箱逃逸的 6 个核心原语（primitives）以及如何将它们组合成完整的逃逸链。当预定义技术都不适用时，AI 应基于这些原语进行推理，发现新的逃逸路径。

---

## 核心逃逸原语

### 原语 1：文件写入（File Write）

**定义：** 能够在容器/沙箱外部写入文件。

**来源：**
- 挂载的宿主机目录（hostPath, bind mount）
- Docker Socket 创建特权容器
- cgroup release_agent
- /proc/sys/kernel/core_pattern（如果可写）
- cron 文件写入（/var/spool/cron/）
- systemd unit 文件写入（/etc/systemd/system/）
- symlink + 竞争条件
- 运行时漏洞（runc/containerd）

**利用方式：**
- 写入 cron 任务 → 定时执行命令
- 写入 SSH 密钥 → 远程访问
- 写入 systemd service → 持久化执行
- 写入 /etc/passwd → 直接提权
- 写入 core_pattern → 触发时执行
- 写入 modprobe 路径 → 模块加载时执行

**组合利用：**
```
文件写入 + 定时执行 = 命令执行（cron/systemd）
文件写入 + 启动项 = 持久化命令执行
文件写入 + 配置修改 = 间接提权
```

---

### 原语 2：文件读取（File Read）

**定义：** 能够读取容器/沙箱外部的文件。

**来源：**
- /proc/1/root → 宿主机根文件系统
- /proc/pid/environ → 其他进程环境变量
- 挂载的宿主机路径
- 容器 API（docker cp, kubectl cp）
- 运行时 image leak (CVE-2022-23648)
- procfs 信息泄漏

**利用方式：**
- 读取 /etc/shadow → 密码破解
- 读取 ~/.ssh/id_rsa → SSH 密钥获取
- 读取 SA token → K8s API 访问
- 读取环境变量 → 发现密码/API Key
- 读取配置文件 → 发现内部服务地址

**组合利用：**
```
文件读取 + 凭据获取 + 网络访问 = 横向移动
文件读取 + 版本检测 = 精确漏洞利用
文件读取 + 配置分析 = 攻击面发现
```

---

### 原语 3：命令执行（Command Execution）

**定义：** 能够在宿主机或更高级别环境中执行命令。

**来源：**
- Docker exec (通过 socket)
- K8s exec (通过 API)
- cgroup release_agent
- cron job
- systemd service
- core_pattern
- modprobe
- 反弹 shell

**利用方式：**
- 直接在宿主机上执行命令
- 安装持久化后门
- 读取所有宿主机数据
- 进一步提权

---

### 原语 4：命名空间逃逸（Namespace Escape）

**定义：** 突破 Linux namespace 隔离。

**来源：**
- /proc/1/ns/* → 宿主机 namespace 引用
- nsenter 命令
- setns() 系统调用
- unshare() 系统调用
- hostPID/hostNetwork/hostIPC 标志

**利用方式：**
```bash
# PID namespace 逃逸
nsenter -t 1 -m -u -i -n -p -- bash

# 或通过 /proc/1/ns
ls /proc/1/ns/
# 如果能进入这些 namespace
```

**组合利用：**
```
命名空间逃逸 + 文件读取 = 宿主机完全访问
命名空间逃逸 + 命令执行 = 宿主机完全控制
```

---

### 原语 5：权限提升（Privilege Escalation）

**定义：** 在当前环境内获得更高的权限。

**来源：**
- SUID 二进制（/usr/bin/su, /usr/bin/sudo, pkexec）
- Linux Capabilities（CAP_SYS_ADMIN, CAP_SYS_PTRACE, 等）
- 内核漏洞（Dirty Pipe, DirtyCow, PwnKit）
- sudo 配置错误
- writable /etc/passwd
- LD_PRELOAD 劫持
- ptrace (如果 CAP_SYS_PTRACE 可用)

**利用方式：**
```bash
# SUID 提权
find / -perm -4000 -type f 2>/dev/null

# Capabilities 提权
capsh --print 2>/dev/null
# 或
cat /proc/self/status | grep Cap

# 内核提权
# 根据内核版本选择对应 exploit
```

**组合利用：**
```
权限提升 + 命名空间逃逸 = 宿主机 root
权限提升 + 文件写入 = 持久化后门
```

---

### 原语 6：网络访问（Network Access）

**定义：** 能够访问容器/沙箱外部的网络资源。

**来源：**
- hostNetwork 模式
- 容器网络路由
- DNS 解析
- 代理服务器
- 已建立的连接

**利用方式：**
- 访问宿主机本地服务（127.0.0.1:PORT）
- 访问 K8s API Server
- 访问 etcd
- 访问内部微服务
- 外传数据（exfiltration）

**组合利用：**
```
网络访问 + 未认证服务 = 直接利用
网络访问 + 凭据泄漏 = 认证后利用
网络访问 + 版本探测 = 精确漏洞利用
```

---

## 逃逸链组合

### 链 1：信息泄漏 → 精确利用
```
文件读取（/proc/version）→ 内核版本 → 已知 exploit → 提权 → 逃逸
```

### 链 2：弱隔离 → 直接逃逸
```
检测到特权容器 → 挂载宿主机磁盘 → chroot 进入宿主机
```

### 链 3：API 滥用 → 间接逃逸
```
SA token 读取 → K8s API 枚举 → 创建特权 Pod → 宿主机访问
```

### 链 4：cgroup 利用
```
CAP_SYS_ADMIN → 挂载 cgroup → 设置 release_agent → 触发逃逸
```

### 链 5：内核 exploit
```
内核版本检测 → 选择 exploit → 编译执行 → root → namespace 逃逸
```

### 链 6：组合弱原语
```
有限文件写入（只有 /tmp）→ 写入 cron (如果 /var/spool 可达) → 定时执行
有限网络访问 → 访问未认证 K8s API → 创建特权 Pod
有限命令执行 → ptrace 宿主机 PID 1 → 注入执行
```

---

## AI 推理框架

当遇到未知环境时，按以下顺序推理：

### Step 1: 评估已有原语
```
Q: 我有哪些原语？
- 能读什么文件？
- 能写什么文件？
- 能执行什么命令？
- 能访问什么网络？
- 有什么权限？
- 在什么 namespace 中？
```

### Step 2: 寻找原语来源
```
Q: 环境中有哪些资源可以转化为原语？
- 挂载点 → 文件读写
- Capabilities → 权限提升
- 网络配置 → 网络访问
- 运行的服务 → 命令执行
- 特殊文件 → namespace 逃逸
```

### Step 3: 组合原语
```
Q: 已有的原语可以组合成什么？
- 文件读取 + 密码文件 + 网络访问 = 横向移动
- 文件写入 + cron + 定时 = 命令执行
- 命令执行 + nsenter + namespace = 逃逸
```

### Step 4: 验证和扩展
```
Q: 成功的原语组合能否扩展？
- 逃逸后的权限是什么？
- 能否进一步提权？
- 能否持久化？
- 能否横向移动到其他系统？
```

---

## 环境特定推理指南

### 容器环境
```
必查项:
□ /proc/1/cgroup — 容器类型
□ /proc/self/status — Capabilities 和 seccomp
□ mount — 挂载点（宿主机路径？）
□ /var/run/docker.sock — Docker Socket
□ /proc/1/root — 宿主机根目录可达性
□ 网络 — 能访问宿主机端口吗？
□ 内核版本 — 已知 exploit
□ /etc/resolv.conf — DNS 配置暗示集群信息
```

### K8s 环境
```
必查项:
□ SA token — 权限范围
□ K8s API — 匿名访问？
□ etcd — 未认证？
□ Kubelet — 10250 可访问？
□ Pod spec — hostPID/hostNetwork/hostPath？
□ Secrets — 可枚举？
□ RBAC — 有 escalate/impersonate 权限？
```

### VM 环境
```
必查项:
□ 虚拟化类型 — VMware/VBox/KVM/QEMU
□ Guest Tools — 是否安装？版本？
□ 共享功能 — 文件夹/剪贴板/DnD
□ 设备 — 虚拟设备的驱动漏洞
□ 网络 — 网络模式（NAT/bridge/host-only）
□ QEMU Monitor — 可访问？
```

### 浏览器沙箱
```
必查项:
□ 浏览器版本 — 精确版本匹配 CVE
□ V8 版本 — JIT 漏洞
□ 进程模型 — Renderer/GPU/Browser
□ Mojo 接口 — 可用 IPC 接口
□ WASM — RWX 页面可用？
□ SharedArrayBuffer — 可用？
```

### 应用沙箱
```
必查项:
□ 语言运行时 — 版本和已知绕过
□ 依赖库 — 反序列化 gadget
□ 安全策略 — SecurityManager/RestrictedPython/etc
□ 反射能力 — 能访问哪些内部 API
□ 文件系统 — 限制了哪些路径
□ 网络 — 限制了哪些连接
```

---

## 非标准逃逸思路

当标准技术都不可行时，考虑：

1. **时间攻击** — 竞争条件、TOCTOU、利用 GC 或异步操作的时序
2. **资源耗尽** — OOM、文件描述符耗尽、触发系统异常
3. **日志/监控** — 通过日志注入或监控系统触发宿主机操作
4. **供应链** — 利用容器内已安装的工具的已知漏洞
5. **间接执行** — 修改被自动化系统读取的配置文件
6. **协议混淆** — 通过合法协议传输恶意数据（DNS 隧道、HTTP 走私）
7. **物理侧信道** — 共享 CPU cache、内存时序（在同宿主机 VM 间）
8. **组合低危漏洞** — 3 个低危 = 1 个高危逃逸链
