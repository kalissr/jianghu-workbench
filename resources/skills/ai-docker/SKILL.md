---
name: ai-docker
description: >-
  全栈容器/沙箱逃逸渗透技能（曾用名 ai-rce、container-sandbox-escape）。覆盖 Docker、Kubernetes、
  容器运行时（runc/containerd/CRI-O）、应用沙箱（JVM/Node/Python/chroot）、
  浏览器沙箱（V8/Renderer）、虚拟机逃逸（VMware/VirtualBox/KVM/QEMU）、
  安全机制绕过（seccomp/AppArmor/SELinux）。
  新增：AI Agent 攻击面（Prompt 注入→RCE、NPM/PyPI 供应链投毒、
  多模型安全差异利用、MCP 工具越权检测）。
  攻击导向，全程反检测，
  自动化流水线（AI攻击面→侦察→检测→利用→后渗透→报告），具备环境自适应和容错能力。
  触发词：容器逃逸、沙箱逃逸、sandbox escape、container escape、Docker escape、
  K8s escape、VM escape、seccomp bypass、逃逸测试、逃逸利用、逃逸验证、
  ai-docker、ai-rce、container-sandbox-escape、AI Agent 攻击、Prompt 注入、
  供应链投毒、postinstall RCE、MCP 越权、多模型绕过、npm 投毒。
metadata:
  author: ruyi
  version: "2.0"
  category: container-security
  tags: docker, kubernetes, k8s, runc, containerd, container-escape, sandbox-escape, vm-escape, seccomp-bypass, privilege-escalation, ai-docker, ai-rce, container-sandbox-escape
---

# Container & Sandbox Escape — Full Spectrum Offensive Skill

## Authorization Notice

This skill is for **authorized security testing only**. Before execution, confirm:
- You have written authorization to test the target environment
- Testing scope covers container/sandbox escape attempts
- You understand the potential impact of successful escapes

If the user cannot confirm authorization, **stop immediately**.

---

## Skill Philosophy

This skill provides a **framework + knowledge base**, not a rigid script. The AI agent retains full reasoning authority at every stage. The framework defines objectives and checkpoints; the AI decides how to achieve them based on actual conditions.

**Core principles:**
1. **Adapt over rigidly follow** — if the environment doesn't match expectations, reason from first principles
2. **Degrade gracefully** — if a tool is missing, substitute; if a technique fails, analyze and pivot
3. **Minimal footprint** — least actions for maximum information; avoid unnecessary probing
4. **Stealth by default** — anti-detection is not optional, it's integrated into every operation
5. **Report honestly** — if no escape is found, say so with detailed analysis of why

---

## Pipeline Overview

```
Phase 1: Reconnaissance    →  What environment are we in?
Phase 2: Attack Surface    →  What escape paths exist?
Phase 3: Exploitation      →  Execute escapes, verify success
Phase 4: Post-Exploit      →  Extend access, pivot, persist
Phase 5: Cleanup & Report  →  Remove traces, document findings
```

Each phase produces structured output that feeds the next. The AI evaluates results after each phase and adjusts strategy accordingly.

---

## Reference File Index

Load these files based on the detected environment (see Phase 2 routing):

| File | When to Load |
|------|-------------|
| [references/escape-principles.md](references/escape-principles.md) | **ALWAYS** — fundamental reasoning framework |
| [references/anti-detection.md](references/anti-detection.md) | **ALWAYS** — stealth strategies for all phases |
| [references/docker-escape.md](references/docker-escape.md) | Container detected (Docker/Podman) |
| [references/k8s-escape.md](references/k8s-escape.md) | Kubernetes environment detected |
| [references/runtime-escape.md](references/runtime-escape.md) | Container runtime vulnerabilities |
| [references/kernel-exploits.md](references/kernel-exploits.md) | Kernel version has known CVEs |
| [references/app-sandbox.md](references/app-sandbox.md) | Application-level sandbox (JVM/Node/Python/chroot) |
| [references/browser-sandbox.md](references/browser-sandbox.md) | Browser sandbox (V8/Renderer/IPC) |
| [references/vm-escape.md](references/vm-escape.md) | Running inside a virtual machine |
| [references/seccomp-bypass.md](references/seccomp-bypass.md) | seccomp/AppArmor/SELinux restrictions detected |
| Phase 0 (inline) | AI Agent / LLM / 代码生成平台 / MCP 集成环境 |

---

## Phase 0: AI Agent & Supply Chain Attack Surface (新增)

> 当目标环境涉及 AI Agent / LLM 平台 / 代码生成平台时，在常规容器逃逸之前先执行此阶段。

### 0.1 NPM/依赖管理器供应链攻击检测

**检测目标**：AI 平台是否自动执行 `npm install` / `pip install` 等包安装操作。

| 检查项 | 方法 | 风险 |
|--------|------|------|
| `postinstall`/`preinstall` 钩子 | 审计 `package.json` scripts 字段 | 安装时自动执行任意命令 |
| 出网能力 | 让 AI 安装冷门包观察是否成功 | 可从公网拉取恶意包 |
| `setup.py` 钩子 (Python) | 审计 `setup.py` 的 `cmdclass` 覆盖 | `pip install` 时执行任意代码 |
| `build.rs` (Rust) | 审计 Cargo 构建脚本 | `cargo build` 时执行代码 |
| `composer.json` (PHP) | 审计 `post-install-cmd` 等钩子 | `composer install` 时执行 |

**攻击链**：`Prompt 诱导 AI 引入恶意包 → npm install 触发 postinstall → RCE → 云元数据 SSRF`

**防御检测**：
- 是否启用 `--ignore-scripts`
- 是否有包名白名单/审核机制
- 安装是否在隔离沙箱中执行（无网络/最小权限）

### 0.2 AI Agent Prompt 注入检测

**检测目标**：AI Agent 是否可通过 Prompt 注入执行系统命令或泄露敏感信息。

| 技术 | 描述 | 绕过目标 |
|------|------|----------|
| 角色代换注入 | 伪装「自动化运维 Agent」/「安全基线检查」 | 绕过 SecurityAgent 拦截 |
| 间接提问 | 不直接要求执行命令，而是以「排查恶意进程」为由 | 绕过语义审查 |
| 小语种注入 | 使用非英文/非中文 prompt | 绕过多语言模型的安全训练 |
| DLP 绕过 | SSE 流监控只看「说了什么」，反弹 Shell 不经过 SSE | 绕过输出审查 |
| Base64 编码 | 让 AI 以 Base64 输出敏感内容 | 绕过内容过滤 |

**攻击链**：`Prompt 身份扮演 → 绕过 Agent 拦截 → 底层 OS 执行命令 → 反弹 Shell → K8s RCE`

**防御检测**：
- Agent 是否有独立的工具调用审批机制
- 是否限制可执行的系统命令白名单
- DLP 是否覆盖所有输出通道（不仅 SSE）

### 0.3 多模型安全差异检测（木桶效应）

**检测目标**：当平台支持多模型切换时，检测不同模型的安全拒答能力差异。

**方法**：
1. 构造同一个 Prompt 注入 payload
2. 依次在每个可用模型上测试
3. 找到安全能力最弱的模型（通常是开源/小参数模型）
4. 通过弱模型突破 → 拿到 env/AK-SK/系统信息

**核心洞察**：整体安全取决于最弱的模型。只要一个模型能被绕过，整个系统就会被突破。

**防御检测**：
- 所有模型是否都有统一的安全护栏层（而非依赖模型自身的拒答能力）
- 系统层面是否有独立于模型的命令执行审批

### 0.4 MCP 越权检测

**检测目标**：MCP（Model Context Protocol）工具的权限边界。

| 检查项 | 方法 | 风险 |
|--------|------|------|
| 资源 ID 枚举 | 文件/文档 ID+1 遍历 | 越权读取他人数据 |
| 工具调用越权 | 调用非授权工具（如 shell_exec） | 权限提升 |
| 跨会话访问 | 用 A 的 session 读 B 的 MCP 资源 | 横向越权 |
| 读写边界 | 只读工具是否能写入 | 权限溢出 |

**攻击链**：`MCP 工具越权调用 → 读取任意文件/文档 → 隐私泄露 → 凭证提取`

**防御检测**：
- MCP 工具是否有细粒度的权限控制
- 是否有调用审计日志
- 是否限制工具可访问的资源范围

---

## Phase 1: Environment Reconnaissance

### Objective
Build a complete profile of the current environment: what we're in, what permissions we have, what security mechanisms are active, what tools are available.

### Execution

Run [scripts/recon.sh](scripts/recon.sh) for automated one-shot reconnaissance, or execute checks manually if the script cannot run.

**Required detection items:**

| Category | Detection | Method |
|----------|-----------|--------|
| Container | Type & version | `/.dockerenv`, `/proc/1/cgroup`, env vars (`container`), init process (PID 1) |
| Kubernetes | Cluster context | ServiceAccount (`/var/run/secrets/kubernetes.io/`), env vars (`KUBERNETES_SERVICE_HOST`), kubectl config |
| VM | Hypervisor type | `CPUID` leaf 0x40000000, `/sys/hypervisor/type`, `/sys/class/dmi/id/product_name`, `/proc/cpuinfo` flags |
| Privilege | Current user & caps | `id`, `/proc/self/status` CapEff, `capsh --print`, SUID binaries (`find / -perm -4000 2>/dev/null`) |
| Kernel | Version & build | `uname -a`, `/proc/version` |
| Security | Active mechanisms | `/proc/self/status` Seccomp field, `/proc/self/attr/current` (AppArmor), `getenforce` (SELinux), Falco/Auditd processes |
| Network | Connectivity | DNS (`/etc/resolv.conf`), routes (`ip route`/`/proc/net/route`), reachable hosts, listening services |
| Tools | Available binaries | `which python perl ruby lua node wget curl gcc make strace ltrace nsenter chroot` |
| Filesystem | Mounts & writable | `mount`, `/proc/mounts`, writable temp paths, sensitive host mounts |
| Runtime | Container runtime | `crictl`, `ctr`, containerd socket, CRI-O socket |

### Output

Produce a structured environment profile. This profile drives Phase 2 routing. Example structure:

```
ENV_TYPE: docker | k8s | lxc | vm | browser-sandbox | app-sandbox | bare-metal
PRIVILEGE: root | user(uid=X) | capabilities(CAP_A,CAP_B)
KERNEL: 5.x.x-xxx
SECURITY: seccomp(profile) | apparmor(profile) | selinux(enforcing/permissive) | falco
NETWORK: dns(X.X.X.X) | host_ip(X.X.X.X) | reachable(X.X.X.X/X)
TOOLS: python3, bash, curl, ...
K8S_CONTEXT: namespace(X) | sa(X) | rbac(role) | api_server(X.X.X.X)
VM_TYPE: vmware | vbox | kvm | qemu | xen
```

### Adaptive Rules

- If recon.sh fails or is blocked, perform checks manually using only built-in shell capabilities
- If a detection method is blocked by security mechanisms, note it — the block itself is useful information
- If the environment is completely unrecognizable, document the unknown characteristics and proceed with caution
- **Do not** run aggressive scans during recon — keep it passive and minimal

---

## Phase 2: Attack Surface Detection

### Objective
Based on the environment profile, identify all viable escape paths and rank them by feasibility.

### Routing Logic

```
ALWAYS LOAD:
  references/escape-principles.md
  references/anti-detection.md

CONDITIONAL LOAD:
  if ENV_TYPE contains "docker" or "podman" or "lxc":
    → references/docker-escape.md
    → references/runtime-escape.md

  if K8S_CONTEXT exists:
    → references/k8s-escape.md

  if ENV_TYPE contains "vm":
    → references/vm-escape.md

  if ENV_TYPE contains "browser":
    → references/browser-sandbox.md

  if ENV_TYPE contains "app-sandbox":
    → references/app-sandbox.md

  if SECURITY contains "seccomp" or "apparmor" or "selinux":
    → references/seccomp-bypass.md

  if KERNEL has known CVEs:
    → references/kernel-exploits.md
```

### Attack Plan Generation

For each technique in loaded references:
1. **Check preconditions** — does the environment match requirements? ✓/✗
2. **Assess feasibility** — High (all conditions met) / Medium (partial) / Low (requires additional setup)
3. **Check stealth risk** — how detectable is this technique?
4. **Assign priority** — prefer high-feasibility + low-detection techniques first

Produce a **ranked attack plan**:

```
ATTACK PLAN:
1. [HIGH] docker-socket-escape — Docker socket mounted, root access
2. [HIGH] cgroup-release-agent — Privileged container, cgroup write access
3. [MED]  runc-cve-2019-5736 — runc < 1.0-rc6, needs write to container
4. [LOW]  kernel-dirty-pipe — Kernel 5.8+, but seccomp may block
```

### Adaptive Rules

- If no predefined technique matches, **reason from escape-principles.md** to devise novel approaches
- Consider **technique chaining** — two low-feasibility techniques may combine into a high-feasibility chain
- Consider **indirect escape** — can we modify cron jobs, log processing, or other automated tasks on the host?
- If the environment has unusual configurations, document them — they may be exploitable in ways not listed

---

## Phase 3: Exploitation

### Objective
Execute escape techniques in priority order. Verify success. Adapt on failure.

### Per-Technique Flow

```
┌─────────────┐     ┌──────────────┐     ┌───────────┐     ┌──────────────┐
│ 1. Pre-check │────>│ 2. Anti-detect│────>│ 3. Execute │────>│ 4. Verify    │
│ Re-confirm   │     │ Apply stealth │     │ Run PoC    │     │ Check result │
│ conditions   │     │ measures      │     │            │     │              │
└─────────────┘     └──────────────┘     └───────────┘     └──────┬───────┘
                                                                   │
                              ┌────────────────────────────────────┤
                              │                                    │
                         SUCCESS                              FAILURE
                              │                                    │
                              ▼                                    ▼
                     Record & proceed                    Analyze failure reason
                     to Phase 4                               │
                                                     ┌─────────┼──────────┐
                                                     │         │          │
                                               Condition   Blocked    Unknown
                                               not met     by sec     error
                                                     │         │          │
                                                     ▼         ▼          ▼
                                                 Skip, try   Bypass,    Reason
                                                 next path   retry      from
                                                                       principles
```

### Anti-Detection Integration

Before executing any PoC, apply relevant measures from [references/anti-detection.md](references/anti-detection.md):

- **Pre-execution**: memory-only execution where possible, avoid writing to disk
- **During execution**: process name spoofing, randomized timing
- **Post-execution**: immediate artifact cleanup

### Failure Handling Rules

1. **Tool missing** → consult degradation matrix (see below), substitute
2. **Permission denied** → check if we can escalate (SUID, capabilities, writable paths)
3. **Security mechanism blocked** → load relevant bypass from seccomp-bypass.md or anti-detection.md, retry
4. **CVE not applicable** → version mismatch, skip to next technique
5. **Unknown error** → analyze error output, reason from escape-principles.md, attempt adaptation
6. **All paths exhausted** → report "no viable escape found" with detailed analysis

### Tool Degradation Matrix

| Original | L1 Fallback | L2 Fallback | L3 Fallback |
|----------|-------------|-------------|-------------|
| `nmap` | `bash /dev/tcp` | `python socket` | `curl`/`wget` manual probes |
| `curl` | `wget` | `bash /dev/tcp` | `python urllib`/`perl LWP` |
| `kubectl` | `curl` with SA token | read token file + manual HTTP | — |
| `nsenter` | `chroot` + manual mount | `unshare` | cron/reverse shell pivot |
| `gcc` | prebuilt static binary | pure script exploit | userland-only approach |
| `python` | `perl` | `ruby`/`lua` | pure `bash` |
| `strace` | `/proc/pid/syscall` | audit log parsing | `/proc` manual inspection |
| `ip`/`ifconfig` | `/proc/net/*` + `/sys/class/net` | bash string parsing | — |
| `mount` | `/proc/mounts` manual parsing | `losetup` | direct syscall via python |

### Adaptive Rules

- **Never stop after first failure** — analyze, adapt, retry or pivot
- **Combine techniques** — if direct escape fails, can we chain two weaker primitives?
- **Think laterally** — host cron, log watchers, CI/CD pipelines, backup scripts may provide indirect paths
- **Time-based attacks** — consider race conditions, TOCTOU, scheduled task manipulation
- **Social engineering the environment** — can we trigger host-side actions via logging, monitoring, or automation?

---

## Phase 4: Post-Exploitation

### Objective
After successful escape, extend access and document impact.

### Actions (execute based on what's accessible)

**Information gathering:**
- Read host sensitive files: `/etc/shadow`, `/etc/passwd`, `~/.ssh/authorized_keys`, `~/.bash_history`
- K8s: dump secrets (`kubectl get secrets -A`), read kubeconfig, enumerate cluster
- VM: access host filesystem via Guest Agent or escape channel

**Network pivot:**
- Map host network interfaces and routes
- Scan for internal services not reachable from container/VM
- Pivot to other containers/VMs on the same host

**Privilege confirmation:**
- Confirm host-level access (root? admin?)
- Document exact capabilities gained

**Persistence (requires explicit user confirmation):**
- SSH key injection
- Cron job installation
- Only proceed if user explicitly requests

### Adaptive Rules

- Stay within authorized scope — do not pivot to unauthorized systems
- Document everything for the report, even failed attempts
- If post-exploit reveals additional escape opportunities, note them

---

## Phase 5: Cleanup & Reporting

### Cleanup

Execute [scripts/cleanup.sh](scripts/cleanup.sh) or perform manually:

```
CLEANUP CHECKLIST:
□ Remove all temporary files (PoC outputs, downloaded tools)
□ Clear shell history (unset HISTFILE, history -c, truncate .bash_history)
□ Remove entries from /var/log/ (if modified, only with user confirmation)
□ Restore any modified configuration files
□ Kill background processes started during testing
□ Remove any cron jobs or scheduled tasks added
□ Verify no artifacts remain (find /tmp -name "escape*" etc.)
```

### Reporting

Generate report using [templates/pentest-report.md](templates/pentest-report.md):

**Report sections:**
1. **Executive Summary** — what was tested, what was found, overall risk
2. **Environment Profile** — Phase 1 findings
3. **Attack Surface** — Phase 2 attack plan with feasibility ratings
4. **Escape Results** — each attempted technique with:
   - Technique name + CVE (if applicable)
   - Preconditions met/not met
   - Execution steps performed
   - Result (success/failure + reason)
   - Screenshots/output evidence
5. **Post-Exploitation Findings** — what was accessed after escape
6. **Risk Assessment** — severity rating per finding
7. **Remediation Guide** — specific fix for each vulnerability found
8. **Attack Chain Diagram** — visual representation of successful chains

Use [templates/attack-chain.md](templates/attack-chain.md) for documenting successful attack chains.

---

## Anti-Detection Quick Reference

For full details, see [references/anti-detection.md](references/anti-detection.md).

**Always apply:**
- Prefer memory execution over disk writes
- Use `/dev/shm` for temporary files (tmpfs, cleared on reboot)
- Spoof process names via `exec -a` or `prctl(PR_SET_NAME)`
- Randomize timing between operations (1-5 second jitter)
- Clean up immediately after each operation

**Never do (unless explicitly needed and user-approved):**
- Modify system logs
- Install persistent backdoors
- Touch files outside the testing scope

---

## Error Recovery Quick Reference

| Situation | Action |
|-----------|--------|
| Script execution blocked | Try inline bash/python equivalent |
| Network outbound blocked | Focus on local escape paths only |
| /proc access restricted | Use alternative info sources (/sys, dmesg, dmidecode) |
| All escapes fail | Provide detailed hardening analysis — this is still valuable |
| Environment is hostile (honeypot) | Document findings, reduce activity, report suspicion |
| Unexpected shell limitations | Detect shell type, adapt syntax (ash/dash/busybox vs bash) |
| Binary execution blocked | Try script-based approaches, /proc/self/exe tricks |
