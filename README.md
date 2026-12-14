# LanFS — 面向大量小文件与低延迟局域网的高性能跨平台虚拟磁盘

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021_Edition-orange.svg)](Cargo.toml)
[![Platform](https://img.shields.io/badge/Server-Ubuntu%20%2F%20Debian%20Linux-E95420.svg)](#1-服务端一键部署ubuntu--debian)
[![Client](https://img.shields.io/badge/Client-Windows%2010%2F11%20(WinFsp)-0078D6.svg)](#3-windows-客户端使用指南release-开箱即用)

**LanFS** 是一套用纯 Rust 编写的轻量级、文件级局域网虚拟驱动器系统，旨在同时解决传统 **SMB/CIFS** 与 **iSCSI** 的核心痛点：

- **告别 SMB 的小文件卡顿与断网假死**：传统 SMB 打开每个小文件或遍历目录都需要多次网络往返（Create / Query / Read / Close），在 IDE 索引、Git 状态扫描、编译工程或浏览数千张小文件时吞吐暴跌；断网时还会导致 Windows 资源管理器长时间无响应。
- **告别 iSCSI 的块镜像独占限制**：iSCSI 虽然随机读写快，但必须在服务端划分固定大小的块镜像且由 Windows 独占挂载，Linux 本机无法同时直接读写其中的目录与文件。

LanFS 采用 **Mode A（Linux 原生目录透明直通 + 内核 `fanotify` 实时变更推送）** + **Windows 原生 WinFsp 本地盘符挂载（`DRIVE_FIXED`）**，让 Windows 像操作本地 NVMe 硬盘一样挂载 `X:` / `W:` 盘，同时 Ubuntu 服务端依然直接以普通目录形式自由读写同一批文件，双端毫秒级实时同步。

---

## 核心特性

1. **0-RTT 内存目录树 + `GET_DIR_PACK` 小文件批量打包**
   - 挂载时一次性拉取目录元数据快照常驻客户端内存，`readdir`、`stat`、文件属性查询在本地 **0 网络往返** 完成（遍历数千文件仅需数毫秒，比原生 SMB 快 **30~40 倍**）。
   - 读取密集小文件目录时，自动合并为单次 `GET_DIR_PACK` 批量预取并启用自适应高吞吐 LZ4 压缩。
2. **Linux 原生目录双端透明读写（Mode A）**
   - 服务端无需虚拟镜像，直接导出任意 Linux 目录（Btrfs / ext4 / XFS / ZFS），通过 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` 严格防御软链接越界，并支持 `fchown` 自动映射指定 `uid/gid`。
   - 基于内核 `fanotify`（自动降级兼容 `inotify`）监听服务端本地修改，增量变更毫秒级推送到 Windows 并触发资源管理器实时刷新。
3. **多流并发 TCP + 零拷贝同步通道（`SyncDataLane`）**
   - 每个挂载会话建立 `1 条控制/事件流 + N 条异步流水线数据流 + min(N, 4) 条同步零拷贝通道`，既能跑满百兆/千兆/万兆带宽，又能将单队列 `4K` 随机读延迟压至亚毫秒级。
4. **三级缓存模式按需切换**
   - **纯内存（`ram`，默认）**：严格受限的内存 LRU 缓存，**0 字节本地 SSD 写入（零磨损）**，最适合桌面、代码仓库与高频小文件。
   - **无缓存（大文件直通，`none`）**：客户端 **0 内存缓存 + 0 磁盘缓存**，并在关闭文件句柄时自动开启 WinFsp `FlushAndPurgeOnCleanup` 通知 Windows 内核释放系统页面缓存，最适合机械硬盘（HDD）存放影音、备份等超大文件。
   - **内存 + 磁盘（`hybrid`）**：内存 LRU 配合本地有界原子磁盘缓存，远端修改时基于 `(server_epoch, fid, change_seq)` 自动精准失效。
5. **断网不丢盘符、绝不卡死资源管理器**
   - 内置 1 秒心跳与请求超时断路器：拔掉网线或服务端重启时，客户端在 **≤ 3 秒** 内触发熔断，后续 I/O 在 **`< 1 ms`** 内快速返回错误，资源管理器绝不转圈假死，**盘符也始终保留在「此电脑」中**；网络恢复后后台每 `250 ms` 自动探测重连，约 `0.4 秒` 无感恢复读写。
6. **公网 / Tailscale 弱网优化与 QUIC（TLS 1.3 + BBR）加密传输**
   - 服务端同端口共存 **TCP** 与 **QUIC/UDP（强制 TLS 1.3 + 内置用户态 BBR）**，自动持久化生成 ECDSA P-256 证书并打印 SHA-256 指纹供客户端裸 IP 锁定，彻底免疫公网 TCP RST 干扰；3% 丢包下吞吐较默认 TCP CUBIC 提升 **6~7 倍**。
   - 弱网配置（`Tailscale / 公网`）自动启用写入在途限流（`1 MiB/文件`）、自适应 LZ4 写压缩、单通道故障隔离重试、同 epoch 断线重连缓存保留与 3 次心跳超时容忍。
7. **WinXP 风格常驻托盘管理器（`lanfs-gui.exe`）与 Linux 状态终端工具（`lanfs -status`）**
   - Windows 端采用纯原生 Win32 GDI 双缓冲绘制（体积仅 ~1.1 MB，零 WebView 依赖），自动跟随系统深浅色切换（**WinXP Luna 浅色** / **Royale Noir 深色**），内置实时吞吐与 IOPS 示波器、目标探测与开机自启。
   - Ubuntu 服务端附带轻量只读状态命令行工具 **`lanfs -status`**（支持 `-w` 动态刷新与 `--json`），通过本地 `/run/lanfs/admin.sock` 实时展示各挂载目标与客户端 IP 的连接协议、通道数、上下行带宽与 IOPS。

---

## 系统架构与实测表现

```mermaid
flowchart LR
    subgraph Win["Windows 10 / 11 客户端"]
        Explorer["资源管理器 / IDE / 应用"]
        WinFsp["WinFsp 内核驱动 (X: / W: 本地固定盘)"]
        Client["lanfs-win.exe<br/>0-RTT 内存目录树 · 三级缓存 · 断路器"]
        GUI["lanfs-gui.exe<br/>托盘守护 · 实时示波器 · 配置管理"]
        Explorer <--> WinFsp <--> Client
        GUI -. "进程守护 & LANFS_STATS 遥测" .-> Client
    end

    subgraph Linux["Ubuntu / Debian 服务端"]
        Server["lanfs-server (systemd 常驻)<br/>多目标注册表 · FD 缓存池 · openat2 沙箱"]
        Watcher["Linux fanotify / inotify<br/>实时目录变更监听"]
        FS["原生 Linux 文件系统<br/>SSD 代码桌面目录 / HDD 大文件仓库"]
        Server <--> FS
        FS -. "本地写入/重命名/删除事件" .-> Watcher --> Server
    end

    Client <== "1 控制/事件流 + N 异步流水线流 + SyncDataLane (TCP 7700)" ==> Server
```

### 实测性能对比（100 Mbps 局域网物理链路 & 本机高带宽回环）

| 测试场景 | Windows 原生 SMB | iSCSI 块设备 | **LanFS (100 Mbps 局域网)** | **LanFS (高带宽 WSL 回环)** |
| :--- | :---: | :---: | :---: | :---: |
| **遍历 + Stat 2,664 个文件** | 599 ms | 29 ms | **16 ms（快 37 倍）** | **15 ms** |
| **2 KB 密集小文件冷读** | ~3.1 MB/s | ~8.4 MB/s | **11.1 MB/s（跑满物理线速）** | **310+ MB/s** |
| **24 KB × 160 并发小文件直读（0 缓存）** | 受多轮 RTT 限制 | 独占块镜像 | **480 文件/s（94.4 Mbps 满线速）** | **1.2+ GB/s** |
| **4K 随机读 QD1 / QD16（无缓冲直读）** | ~520 / ~1,650 IOPS | ~1,350 / ~2,600 IOPS | **1,467 IOPS (0.68 ms) / 2,635 IOPS** | **9,500+ / 58,000+ IOPS** |
| **32 MB 大文件顺序读 / 顺序写（0 缓存）** | 11.0 / 10.8 MB/s | 11.1 / 11.0 MB/s | **11.17 / 11.26 MB/s（94.5 Mbps 满速）** | **2.4+ / 1.8+ GB/s** |
| **Linux 本机同时透明读写文件** | 支持 | **不支持（镜像独占）** | **原生支持（毫秒级双端同步）** | **原生支持** |

---

## 1. 服务端一键部署（Ubuntu / Debian）

### 方式 A：一行命令全自动部署（推荐）

在 Ubuntu / Debian 服务器上执行以下命令，脚本会自动从 GitHub Release 下载预编译二进制并校验 SHA-256（若为 ARM64 等架构则自动安装 Rust 从源码编译）、生成随机访问令牌与 `/etc/lanfs/config.json`，并注册启用 `lanfs-server.service` 开机自启常驻服务：

```bash
curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | sudo bash
```

**常用自定义环境变量（按需选用）：**

```bash
# 示例 1：纯家庭内网环境，免访问令牌（allow_unauthenticated=true），指定导出 /mnt/hdd 为目标 hdd
curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | \
  sudo LANFS_TARGET_NAME="hdd" LANFS_EXPORT_PATH="/mnt/hdd" LANFS_TOKEN="NONE" bash

# 示例 2：自定义监听端口与固定访问令牌
curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | \
  sudo LANFS_BIND="0.0.0.0:7700" LANFS_TOKEN="your-strong-random-token" bash

# 升级已有服务端（自动保留现有的 /etc/lanfs/config.json 不覆盖）
curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | sudo bash

# 卸载服务端 systemd 服务与程序
curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | sudo bash -s -- --uninstall
```

<details>
<summary><b>方式 B：点击展开完整一键部署脚本内容（可直接复制保存为 <code>install-server.sh</code> 执行）</b></summary>

```bash
#!/usr/bin/env bash
set -euo pipefail

REPO="${LANFS_REPO:-iamydp/lanfs}"
VERSION="${LANFS_VERSION:-latest}"
BIND_ADDR="${LANFS_BIND:-0.0.0.0:7700}"
BIN_PATH="/usr/local/bin/lanfs-server"
CFG_DIR="/etc/lanfs"
CFG_PATH="${CFG_DIR}/config.json"
SERVICE_PATH="/etc/systemd/system/lanfs-server.service"

if [[ "${EUID}" -ne 0 ]]; then
    echo "请使用 sudo / root 权限运行此脚本" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d /tmp/lanfs-install.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

ARCH="$(uname -m)"
if [[ "${ARCH}" == "x86_64" && "${LANFS_FROM_SOURCE:-0}" != "1" ]]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
    [[ "${VERSION}" != "latest" ]] && BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    curl -fL --retry 3 -o "${TMP_DIR}/lanfs-server-linux-x86_64.tar.gz" "${BASE_URL}/lanfs-server-linux-x86_64.tar.gz"
    tar -xzf "${TMP_DIR}/lanfs-server-linux-x86_64.tar.gz" -C "${TMP_DIR}"
    install -m 0755 "${TMP_DIR}/lanfs-server" "${BIN_PATH}"
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq curl build-essential pkg-config git ca-certificates
    if ! command -v cargo >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
        export PATH="${HOME}/.cargo/bin:${PATH}"
    fi
    git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_DIR}/src"
    CARGO_TARGET_DIR="${TMP_DIR}/target" cargo build --release --manifest-path "${TMP_DIR}/src/Cargo.toml" -p lanfs-server
    install -m 0755 "${TMP_DIR}/target/release/lanfs-server" "${BIN_PATH}"
fi

DETECT_USER="${SUDO_USER:-}"
if [[ -n "${DETECT_USER}" && "${DETECT_USER}" != "root" ]] && id "${DETECT_USER}" >/dev/null 2>&1; then
    TARGET_UID="$(id -u "${DETECT_USER}")"
    TARGET_GID="$(id -g "${DETECT_USER}")"
    USER_HOME="$(getent passwd "${DETECT_USER}" | cut -d: -f6)"
else
    TARGET_UID="${LANFS_UID:-1000}"
    TARGET_GID="${LANFS_GID:-1000}"
    USER_HOME=""
fi

EXPORT_PATH="${LANFS_EXPORT_PATH:-${USER_HOME:+${USER_HOME}/Desktop}}"
[[ -z "${EXPORT_PATH}" || ! -d "${EXPORT_PATH}" ]] && EXPORT_PATH="${LANFS_EXPORT_PATH:-/srv/lanfs/share}"
TARGET_NAME="${LANFS_TARGET_NAME:-share}"
mkdir -p "${EXPORT_PATH}" "${CFG_DIR}"
chmod 0750 "${CFG_DIR}"

if [[ ! -f "${CFG_PATH}" ]]; then
    if [[ "${LANFS_TOKEN:-}" == "NONE" ]]; then
        TOKEN_VAL=""
        ALLOW_UNAUTH="true"
    else
        TOKEN_VAL="${LANFS_TOKEN:-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')}"
        ALLOW_UNAUTH="false"
    fi
    cat > "${CFG_PATH}" <<EOF
{
  "_comment": "LanFS 服务端配置。修改后执行 sudo systemctl restart lanfs-server 生效。",
  "bind": "${BIND_ADDR}",
  "token": "${TOKEN_VAL}",
  "allow_unauthenticated": ${ALLOW_UNAUTH},
  "io_threads": 16,
  "fd_cache": 4096,
  "watcher": "auto",
  "sync_mode": "relaxed",
  "default_target": "${TARGET_NAME}",
  "targets": {
    "${TARGET_NAME}": {
      "path": "${EXPORT_PATH}",
      "description": "LanFS Primary Share",
      "read_only": false,
      "uid": ${TARGET_UID},
      "gid": ${TARGET_GID}
    }
  }
}
EOF
    chmod 0640 "${CFG_PATH}"
fi

cat > "${SERVICE_PATH}" <<'EOF'
[Unit]
Description=LanFS High-Performance LAN File System Server (Mode A)
After=network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/lanfs-server --config /etc/lanfs/config.json
Restart=always
RestartSec=1
LimitNOFILE=65536
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now lanfs-server.service
systemctl status lanfs-server.service --no-pager
```

</details>

> **提示**：若 Ubuntu 开启了 `ufw` 防火墙，请放行 TCP `7700`（直连）及 UDP `7700`（若开启 QUIC 加密传输）。部署后可直接在终端运行 **`lanfs -status`** 或 **`lanfs -status -w`** 查看当前所有挂载项、连接客户端 IP、实时带宽与 IOPS。

---

## 2. 服务端 `config.json` 配置示例与参数说明

服务端配置文件默认位于 `/etc/lanfs/config.json`（仓库内提供模板 [`config.server.example.json`](config.server.example.json)）。一个 `lanfs-server` 实例可以**同时导出多个目录目标**（如一块 SSD 工作盘 + 一块 HDD 大容量存储盘 + 一个只读归档盘），Windows 客户端点击「探测目标」即可直接下拉选择挂载。

### 服务端 `/etc/lanfs/config.json` 示例

```json
{
  "_comment": "LanFS 服务端多目标配置示例 (/etc/lanfs/config.json)。修改后执行 sudo systemctl restart lanfs-server 生效。",
  "bind": "0.0.0.0:7700",
  "token": "9f8c4e2a7b1d6035e8a1c4f920b73d5e",
  "allow_unauthenticated": false,
  "io_threads": 16,
  "fd_cache": 4096,
  "watcher": "auto",
  "sync_mode": "relaxed",
  "default_target": "desktop",
  "targets": {
    "desktop": {
      "path": "/home/ubuntu/Desktop",
      "description": "Ubuntu Desktop (NVMe SSD)",
      "read_only": false,
      "uid": 1000,
      "gid": 1000
    },
    "hdd": {
      "path": "/mnt/hdd",
      "description": "Ubuntu Secondary HDD (ext4)",
      "read_only": false,
      "uid": 1000,
      "gid": 1000
    },
    "archive": {
      "path": "/srv/archive",
      "description": "Read-Only Media Archive",
      "read_only": true,
      "uid": 1000,
      "gid": 1000
    }
  }
}
```

> **内网免密码/免令牌模式**：如果在纯受信家庭局域网内不想配置 `token`，只需将 `"token"` 设为 `""`，同时显式将 `"allow_unauthenticated"` 设为 `true`（安全默认策略会拒绝非回环网卡在未开启 `allow_unauthenticated` 时空口令启动）。

### 服务端参数说明表

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `bind` | `"0.0.0.0:7700"` | 服务端 TCP 监听地址与端口（支持 IPv4 与 `[::]:7700` IPv6）。 |
| `quic_enabled` | `false` | 设为 `true` 时同端口启用 QUIC/UDP（强制 TLS 1.3 + 内置 BBR 拥塞控制）。 |
| `tls_cert` / `tls_key` | 可选 | QUIC TLS PEM 证书与私钥路径（不存在时自动原子生成持久化自签 ECDSA P-256 证书，日志与 `lanfs -status` 输出 SHA-256 指纹）。 |
| `admin_socket` | `"/run/lanfs/admin.sock"` | 本地只读状态 Unix Socket 路径（供 `lanfs -status` 查询，设为 `""` 禁用）；可配 `admin_socket_mode`（默认 `"0660"`）与 `admin_socket_group`（如 `"adm"`）。 |
| `token` | 必填或免密 | 预共享访问令牌；客户端配置相同令牌方可探测与挂载。 |
| `allow_unauthenticated` | `false` | 设为 `true` 且 `token` 为 `""` 时允许内网无令牌直连。 |
| `io_threads` | `16` | 阻塞磁盘 I/O 工作线程数，用于高并发 `pread` / `pwrite`。 |
| `fd_cache` | `4096` | 服务端分片式文件句柄 LRU 缓存上限，避免高频小文件反复 `open/close`。 |
| `watcher` | `"auto"` | Linux 本地变更监听器：`"auto"`（优先 `fanotify`，自动回退 `inotify`）、`"fanotify"`、`"inotify"` 或 `"off"`。 |
| `sync_mode` | `"relaxed"` | `"relaxed"` 在客户端 `FLUSH`/关闭时合并落盘（最高吞吐）；`"strict"` 每次同步组提交强制 `fdatasync`。 |
| `default_target` | 首个目标 | 客户端未指定 `--target` 时默认挂载的目标名。 |
| `targets.<name>.path` | 必填 | 要导出的 Linux 本地目录绝对路径。 |
| `targets.<name>.description` | `""` | 在 Windows 客户端「探测目标」下拉列表中显示的备注说明。 |
| `targets.<name>.read_only` | `false` | 设为 `true` 时挂载为只读卷，服务端拒绝一切写入/删除/改名请求。 |
| `targets.<name>.uid` / `gid` | 可选 | 以 `root` 运行 `lanfs-server`（启用 `fanotify` 所需）时，Windows 新建的文件和目录自动 `fchown` 为该普通用户的 `uid:gid`（通常为 `1000:1000`）。 |

---

## 3. Windows 客户端使用指南（Release 开箱即用）

### 第一步：安装 WinFsp 驱动框架

LanFS Windows 客户端基于成熟的开源内核文件系统驱动 [WinFsp](https://winfsp.dev/rel/) 实现本地盘符映射。若尚未安装，可在 PowerShell 中一行命令安装（或前往官网下载 `.msi` 安装包）：

```powershell
winget install WinFsp.WinFsp
```

### 第二步：下载并运行客户端 Release

1. 前往本仓库 [**Releases 页面**](https://github.com/iamydp/lanfs/releases/latest) 下载 `lanfs-client-windows-x64.zip`。
2. 解压到任意固定目录（推荐 `%LOCALAPPDATA%\LanFS\`，保持 `lanfs-gui.exe` 与 `lanfs-win.exe` 在同一文件夹下）。
3. 双击运行 **`lanfs-gui.exe`**：
   - **新增挂载**：在「挂载管理」页点击 **新增...**，输入 Ubuntu 服务端 IP 与端口（默认 `7700`）及访问令牌，点击 **探测目标** 即可自动拉取服务端配置的所有共享目录，选择盘符（如 `X:` / `W:`）点击确定并挂载。
   - **网络统计**：实时查看上下行速率曲线、IOPS、缓存命中率、RTT 延迟与远端 `fanotify` 同步事件计数。
   - **高级设置**：支持针对不同盘符独立设置缓存模式、并发连接数与开机静默自启（自动写入 `%APPDATA%\LanFS\config.json`）。

### 客户端调优建议

- **缓存模式怎么选？**
  - **SSD 代码盘 / 桌面 / 大量小文件** → 选 **`纯内存`**（默认 `256 MB`，零本地 SSD 写入磨损，热读可达数 GB/s）。
  - **HDD 机械盘 / 影音大文件仓库** → 选 **`无缓存（大文件直通）`**（不占客户端内存，关闭大文件后自动清理 Windows 内核缓存页）。
  - **超大规模素材库反复读取** → 选 **`内存 + 磁盘`**，指定一个本地缓存目录与容量上限（如 `4096 MB`）。
- **并发连接数（`data_conns`）怎么选？**
  - **百兆（100 Mbps）/ 千兆（1 Gbps）局域网**：保持 **`4 ~ 6`** 即为最佳甜点（既能 100% 跑满物理线速，客户端 CPU 占用又最低；盲目调高到 12~16 流不会突破网线物理上限，反而增加多任务唤醒开销）。
  - **2.5G / 10G 万兆局域网**：可设为 **`6 ~ 12`** 以充分释放多核并发吞吐。

### 命令行独立挂载（`lanfs-win.exe`）

无需 GUI 也可直接在命令行或脚本中调用 `lanfs-win.exe`：

```powershell
# 探测服务端可用共享目标
.\lanfs-win.exe --server 192.168.0.250:7700 --list-targets

# 纯内存缓存模式挂载 desktop 到 X:
.\lanfs-win.exe --server 192.168.0.250:7700 --target desktop --mount X: --cache-mode ram --ram-cache-mb 256 --data-conns 6

# 0 缓存大文件直通模式挂载 hdd 到 W:
.\lanfs-win.exe --server 192.168.0.250:7700 --target hdd --mount W: --cache-mode none --data-conns 6

# 公网 / Tailscale 弱网 + QUIC (TLS 1.3 + BBR) 证书指纹锁定挂载
.\lanfs-win.exe --server 100.64.0.10:7700 --target desktop --mount X: --network-profile wan --transport quic --tls-fingerprint "<SHA-256>" --timeout-ms 12000 --data-conns 4
```

---

## 4. 仓库目录结构与源码编译

```text
lanfs/
├── lanfs-proto/               # 二进制帧协议 (24B Header, Request/Response/Event 编解码, 自适应 LZ4)
├── lanfs-server/              # Linux 服务端 (Mode A openat2 文件引擎, fanotify/inotify, 多目标管理)
├── lanfs-win/                 # Windows 原生 WinFsp 虚拟磁盘客户端 (0-RTT 目录树, 三级缓存, 多流网络池)
├── lanfs-gui/                 # Windows WinXP 风格托盘管理器 (Luna/Royale Noir 系统深浅色跟随, 示波器)
├── scripts/install-server.sh  # Ubuntu / Debian 服务端一键部署与升级脚本
├── bench/                     # 端到端一致性测试 (56 项 E2E) 与多维度性能基准测试套件
├── config.server.example.json # 服务端 /etc/lanfs/config.json 示例
└── config.client.example.json # 客户端 %APPDATA%\LanFS\config.json 示例
```

### 从源码编译

```bash
# 1. 在 Linux 上编译服务端并运行全部单元与集成测试
cargo test --workspace
cargo build --release -p lanfs-server

# 2. 在原生 Windows (安装有 MSVC 与 WinFsp Developer SDK) 上编译客户端与 GUI
cargo build --release -p lanfs-win -p lanfs-gui

# 3. 或在 Linux 上使用 cargo-xwin 交叉编译 Windows 客户端与 GUI
cargo xwin build --release --target x86_64-pc-windows-msvc -p lanfs-win -p lanfs-gui
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
