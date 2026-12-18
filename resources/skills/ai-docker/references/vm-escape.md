# 虚拟机逃逸参考

## 概述
覆盖 VMware、VirtualBox、KVM/QEMU、Xen 等虚拟化平台的逃逸技术。

---

## 一、VMware 逃逸

### 1. VMware RPC 命令注入

#### 原理
VMware Tools 提供 RPC 通道（通过 guestinfo、power operations 等接口），某些 RPC 命令可能允许在宿主机上执行操作。

#### 检测
```bash
# 检测 VMware 环境
cat /sys/class/dmi/id/product_name 2>/dev/null | grep -i vmware
dmidecode -s system-product-name 2>/dev/null | grep -i vmware
lsmod | grep vmw 2>/dev/null
```

#### 利用
```bash
# 通过 vmware-rpctool (如果安装了 VMware Tools)
vmware-rpctool "info-get guestinfo.ovfEnv" 2>/dev/null

# 通过 vmrest (VMware REST API)
# 如果 vmrest 运行在宿主机上，可以利用未认证的 API

# 通过 HGFS (Host-Guest File System)
# 如果 HGFS 共享启用，可以访问宿主机文件
mount -t vmhgfs .host:/ /mnt/hgfs 2>/dev/null

# 通过剪贴板共享
# 监控共享剪贴板中的敏感数据

# Guest RPC 注入
# 通过 /dev/vmmouse 或 /proc/vmmouse 发送 RPC 命令
echo "execute-command /bin/bash -c 'id > /tmp/output'" > /proc/vmmouse 2>/dev/null
```

### 2. CVE-2017-4901 (SVGA UAF)

```
# VMware SVGA (虚拟显卡) 驱动中的 UAF
# 影响: VMware Workstation/ESXi
# 利用: 通过 SVGA 命令触发 UAF → 内核代码执行
# 需要在 VM 内构造特殊的 SVGA 命令序列
```

### 3. CVE-2019-5513 (vmnetbridge)

```
# Windows 宿主机上的 vmnetbridge 提权
# 影响: VMware Workstation < 15.0.3
# 利用: 从 VM 内通过网络触发宿主机漏洞
```

### 4. 拖放逃逸

```
# VMware 的 drag-and-drop 功能在 Host 和 Guest 间传递文件
# 如果 DnD 协议解析有漏洞，可以:
# 1. 从 Guest 发送恶意文件触发宿主机漏洞
# 2. 利用路径遍历写入宿主机任意位置
# 需要 DnD 功能启用 (默认开启)
```

---

## 二、VirtualBox 逃逸

### 1. CVE-2018-2698 (SVGA UAF)

```
# VirtualBox SVGA 3D 支持中的 UAF
# 影响: VirtualBox < 5.1.30, < 5.2.4
# 利用: 通过 SVGA 3D 命令触发
```

### 2. Guest Additions 滥用

```bash
# 检测 VirtualBox
dmidecode -s system-product-name 2>/dev/null | grep -i virtualbox
lsmod | grep vbox 2>/dev/null

# VBoxService 运行在 Guest 中，具有 root 权限
# 某些版本中 VBoxService 的共享文件夹功能存在漏洞

# 共享剪贴板
# VirtualBox 的共享剪贴板实现可能存在漏洞
# 通过 Guest → Host 剪贴板注入触发

# 共享文件夹
mount -t vboxsf share_name /mnt/share 2>/dev/null
# 检查是否有 Host 文件访问
```

### 3. CVE-2019-2525 (vboxvideo)

```
# VirtualBox vboxvideo 内核模块漏洞
# 影响: VirtualBox < 5.2.24, < 6.0.2
# 利用: 从 Guest 内通过图形渲染触发
```

---

## 三、KVM/QEMU 逃逸

### 1. CVE-2015-3456 (VENOM)

#### 原理
QEMU 虚拟软驱控制器 (FDC) 中的缓冲区溢出。

#### 影响版本
- QEMU 所有带 FDC 的版本

#### 利用
```bash
# 检测 QEMU
dmidecode -s system-product-name 2>/dev/null | grep -i qemu
cat /proc/cpuinfo | grep "model name" | grep -i qemu

# VENOM 利用
# 通过向 FDC 端口发送特殊数据触发溢出
# 获得 QEMU 进程的代码执行 → 宿主机访问
```

### 2. CVE-2019-14835 (vhost-net)

```
# QEMU/KVM vhost-net 缓冲区溢出
# 影响: Linux kernel with vhost-net
# 利用: 通过 virtio 网络设备触发
```

### 3. CVE-2020-14364 (USB 模拟)

```
# QEMU USB 模拟中的越界访问
# 影响: QEMU < 5.1.0
# 利用: 通过 USB 设备描述符触发
```

### 4. QEMU Guest Agent 滥用

```bash
# QEMU Guest Agent (QGA) 运行在 Guest 内，接受宿主机命令
# 如果 QGA 启用，宿主机可以:
# - guest-exec: 在 Guest 中执行命令
# - guest-file-read/write: 读写 Guest 文件
# - guest-fsfreeze: 文件系统操作

# 检测 QGA
ls /dev/virtio-ports/org.qemu.guest_agent.0 2>/dev/null

# 反向利用: 如果 Guest 可以访问 QGA socket
# 可以发送伪造的响应或劫持通信

# 通过 QGA socket 读取:
echo '{"execute": "guest-info"}' | socat - UNIX-CONNECT:/dev/virtio-ports/org.qemu.guest_agent.0

# 如果 QGA 在宿主机上监听
# 检查 /run/qemu/guest_agent 或类似路径
```

### 5. QEMU Monitor 访问

```bash
# QEMU Monitor (HMP/QMP) 允许:
# - 在宿主机上执行命令
# - 读写 Guest 内存
# - 控制虚拟设备

# 如果能访问 monitor socket
ls /run/qemu/ /var/run/qemu/ 2>/dev/null

# QMP 命令
echo '{"execute": "qmp_capabilities"}' | socat - UNIX-CONNECT:/run/qemu/monitor.sock
# 执行宿主机命令 (通过 guest-exec)
```

### 6. Virtio 设备漏洞

```bash
# virtio 设备（net, block, scsi, gpu 等）是 QEMU 攻击面
# 每个 virtio 设备的后端实现都可能存在漏洞

# 检查 virtio 设备
ls /sys/bus/virtio/devices/
lspci | grep -i virtio 2>/dev/null

# 通过 virtio-gpu 触发:
# GPU 命令缓冲区漏洞 → QEMU 进程代码执行
```

---

## 四、Xen 逃逸

### 1. CVE-2016-0728 (keyring UAF)

```
# Linux 内核 keyring 子系统 UAF
# 影响: Linux 3.8+
# 利用: 通过 keyring 操作触发 UAF → 内核提权
```

### 2. CVE-2015-7835 (HVM 固件)

```
# Xen HVM 固件漏洞
# 影响: Xen 4.1 - 4.6
# 利用: 通过 HVM 固件接口触发
```

### 3. Xen PV 逃逸

```bash
# Xen 半虚拟化 (PV) 中，Guest 内核直接与 hypervisor 交互
# Hypercall 接口是主要攻击面

# 检测是否 PV
cat /proc/xen/capabilities 2>/dev/null
# 或
xen-detect 2>/dev/null
```

---

## 五、通用检测方法

```bash
#!/bin/bash
# 自动检测虚拟化环境

echo "=== 虚拟化检测 ==="

# DMI 信息
echo "--- DMI ---"
dmidecode -s system-manufacturer 2>/dev/null
dmidecode -s system-product-name 2>/dev/null

# CPU 信息
echo "--- CPU ---"
cat /proc/cpuinfo | grep "model name" | head -1

# 内核模块
echo "--- 模块 ---"
lsmod | grep -iE "vmw|vbox|virt|xen|hv" 2>/dev/null

# 设备
echo "--- 设备 ---"
lspci 2>/dev/null | grep -iE "vmware|virtualbox|virtio|redhat" | head -5

# hypervisor 标志
echo "--- Hypervisor ---"
cat /proc/cpuinfo | grep -i hypervisor
dmesg 2>/dev/null | grep -i "hypervisor\|vmware\|kvm\|xen" | head -5

# QEMU Guest Agent
echo "--- QGA ---"
ls /dev/virtio-ports/ 2>/dev/null
```

---

## AI 推理指引

当预定义技术不适用时：
1. **设备枚举** — 列出所有虚拟设备，搜索对应驱动漏洞
2. **通信通道** — 检查所有 Guest-Host 通信（virtio, guest agent, shared memory）
3. **驱动版本** — 精确检测虚拟化驱动版本，匹配最新 CVE
4. **超调用接口** — (Xen/KVM) 分析 hypercall 接口中的新漏洞
5. **图形驱动** — SVGA/VirtioGPU/VirtualBox VGA 驱动是高价值目标
6. **网络设备** — virtio-net/vmxnet3 驱动的远程触发漏洞
