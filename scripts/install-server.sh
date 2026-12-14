#!/usr/bin/env bash
# ==============================================================================
# LanFS Ubuntu / Debian 服务端一键部署与升级脚本
# 仓库地址: https://github.com/iamydp/lanfs
#
# 默认一键安装:
#   curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | sudo bash
#
# 自定义目录/端口/免密局域网模式示例:
#   curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | \
#     sudo LANFS_BIND="0.0.0.0:7700" LANFS_TARGET_NAME="nas" LANFS_EXPORT_PATH="/mnt/hdd" LANFS_TOKEN="NONE" bash
#
# 卸载服务:
#   curl -fsSL https://raw.githubusercontent.com/iamydp/lanfs/main/scripts/install-server.sh | sudo bash -s -- --uninstall
# ==============================================================================
set -euo pipefail

REPO="${LANFS_REPO:-iamydp/lanfs}"
VERSION="${LANFS_VERSION:-latest}"
BIND_ADDR="${LANFS_BIND:-0.0.0.0:7700}"
FROM_SOURCE="${LANFS_FROM_SOURCE:-0}"
BIN_PATH="/usr/local/bin/lanfs-server"
CLI_BIN_PATH="/usr/local/bin/lanfs"
CFG_DIR="/etc/lanfs"
CFG_PATH="${CFG_DIR}/config.json"
SERVICE_PATH="/etc/systemd/system/lanfs-server.service"

log_info()  { printf "\033[1;32m[LanFS]\033[0m %s\n" "$*"; }
log_warn()  { printf "\033[1;33m[LanFS]\033[0m %s\n" "$*"; }
log_error() { printf "\033[1;31m[LanFS ERROR]\033[0m %s\n" "$*" >&2; }

if [[ "${EUID}" -ne 0 ]]; then
    log_error "请使用 root 权限运行此脚本（例如在命令前加 sudo）。"
    exit 1
fi

if [[ "${1:-}" == "--uninstall" ]]; then
    log_info "正在停止并卸载 lanfs-server 服务..."
    systemctl disable --now lanfs-server.service 2>/dev/null || true
    rm -f "${SERVICE_PATH}" "${BIN_PATH}" "${CLI_BIN_PATH}"
    systemctl daemon-reload 2>/dev/null || true
    log_info "已卸载二进制与 systemd 服务（保留配置文件 ${CFG_PATH}，如需彻底清除请手动删除）。"
    exit 0
fi

if ! command -v systemctl >/dev/null 2>&1; then
    log_error "未检测到 systemd，当前一键脚本仅支持基于 systemd 的 Linux 发行版（如 Ubuntu / Debian）。"
    exit 1
fi

ensure_pkg() {
    local cmd="$1" pkg="$2"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        log_info "正在安装依赖软件包: ${pkg} ..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq "${pkg}"
    fi
}

ensure_pkg curl curl
ensure_pkg tar tar
ensure_pkg sha256sum coreutils

ARCH="$(uname -m)"
TMP_DIR="$(mktemp -d /tmp/lanfs-install.XXXXXX)"
cleanup() { rm -rf "${TMP_DIR}"; }
trap cleanup EXIT

install_binary_from_release() {
    if [[ "${ARCH}" != "x86_64" || "${FROM_SOURCE}" == "1" ]]; then
        return 1
    fi

    local base_url
    if [[ "${VERSION}" == "latest" ]]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    local tarball="lanfs-server-linux-x86_64.tar.gz"
    log_info "正在从 GitHub Release 下载预编译服务端 (${tarball}) ..."
    if ! curl -fL --retry 3 --connect-timeout 10 -o "${TMP_DIR}/${tarball}" "${base_url}/${tarball}"; then
        log_warn "预编译包下载失败，将自动回退至源码编译安装..."
        return 1
    fi

    if curl -fsSL --connect-timeout 8 -o "${TMP_DIR}/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt" 2>/dev/null; then
        local expected_hash
        expected_hash="$(awk -v f="${tarball}" '$2 == f || $2 == "*"f {print $1; exit}' "${TMP_DIR}/SHA256SUMS.txt")"
        if [[ -n "${expected_hash}" ]]; then
            local actual_hash
            actual_hash="$(sha256sum "${TMP_DIR}/${tarball}" | awk '{print $1}')"
            if [[ "${expected_hash}" != "${actual_hash}" ]]; then
                log_error "SHA-256 校验失败! 期望=${expected_hash}, 实际=${actual_hash}"
                exit 1
            fi
            log_info "SHA-256 完整性校验通过 (${actual_hash:0:16}...)"
        fi
    fi

    tar -xzf "${TMP_DIR}/${tarball}" -C "${TMP_DIR}"
    if [[ ! -f "${TMP_DIR}/lanfs-server" ]]; then
        log_warn "压缩包中未找到 lanfs-server，回退至源码编译..."
        return 1
    fi
    install -m 0755 "${TMP_DIR}/lanfs-server" "${BIN_PATH}"
    if [[ -f "${TMP_DIR}/lanfs" ]]; then
        install -m 0755 "${TMP_DIR}/lanfs" "${CLI_BIN_PATH}"
    fi
    return 0
}

install_binary_from_source() {
    log_info "正在准备 Rust 工具链并从源码编译 lanfs-server (架构: ${ARCH}) ..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq build-essential pkg-config git ca-certificates

    if ! command -v cargo >/dev/null 2>&1; then
        if [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
            export PATH="${HOME}/.cargo/bin:${PATH}"
        else
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
            export PATH="${HOME}/.cargo/bin:${PATH}"
        fi
    fi

    git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_DIR}/src"
    CARGO_TARGET_DIR="${TMP_DIR}/target" cargo build --release --manifest-path "${TMP_DIR}/src/Cargo.toml" -p lanfs-server
    install -m 0755 "${TMP_DIR}/target/release/lanfs-server" "${BIN_PATH}"
    if [[ -f "${TMP_DIR}/target/release/lanfs" ]]; then
        install -m 0755 "${TMP_DIR}/target/release/lanfs" "${CLI_BIN_PATH}"
    fi
}

if ! install_binary_from_release; then
    install_binary_from_source
fi

log_info "已安装服务端与状态工具 -> ${BIN_PATH} / ${CLI_BIN_PATH}"

# 检测默认归属用户 UID/GID 与默认导出目录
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

if [[ -n "${LANFS_EXPORT_PATH:-}" ]]; then
    EXPORT_PATH="${LANFS_EXPORT_PATH}"
    TARGET_NAME="${LANFS_TARGET_NAME:-share}"
elif [[ -n "${USER_HOME}" && -d "${USER_HOME}/Desktop" ]]; then
    EXPORT_PATH="${USER_HOME}/Desktop"
    TARGET_NAME="${LANFS_TARGET_NAME:-desktop}"
else
    EXPORT_PATH="/srv/lanfs/share"
    TARGET_NAME="${LANFS_TARGET_NAME:-share}"
fi

if [[ ! -d "${EXPORT_PATH}" ]]; then
    mkdir -p "${EXPORT_PATH}"
    chown "${TARGET_UID}:${TARGET_GID}" "${EXPORT_PATH}" || true
fi

CREATED_NEW_CFG=0
GENERATED_TOKEN=""

mkdir -p "${CFG_DIR}"
chmod 0750 "${CFG_DIR}"

if [[ -f "${CFG_PATH}" ]]; then
    log_info "检测到已有配置文件 ${CFG_PATH}，保留原配置不覆盖。"
else
    CREATED_NEW_CFG=1
    if [[ "${LANFS_TOKEN:-}" == "NONE" ]]; then
        GENERATED_TOKEN=""
        ALLOW_UNAUTH="true"
    elif [[ -n "${LANFS_TOKEN:-}" ]]; then
        GENERATED_TOKEN="${LANFS_TOKEN}"
        ALLOW_UNAUTH="false"
    else
        GENERATED_TOKEN="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
        ALLOW_UNAUTH="false"
    fi

    cat > "${CFG_PATH}" <<EOF
{
  "_comment": "LanFS 服务端配置文件 (Mode A 透明目录导出 + fanotify 实时同步 + QUIC TLS 1.3/BBR)。修改后执行 sudo systemctl restart lanfs-server 生效。",
  "bind": "${BIND_ADDR}",
  "quic_enabled": true,
  "tls_cert": "/etc/lanfs/cert.pem",
  "tls_key": "/etc/lanfs/key.pem",
  "admin_socket": "/run/lanfs/admin.sock",
  "admin_socket_mode": "0660",
  "admin_socket_group": "adm",
  "token": "${GENERATED_TOKEN}",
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
    chown root:root "${CFG_PATH}"
    chmod 0640 "${CFG_PATH}"
    log_info "已生成默认配置文件 -> ${CFG_PATH}"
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
systemctl enable lanfs-server.service >/dev/null
systemctl restart lanfs-server.service
sleep 0.5

if ! systemctl is-active --quiet lanfs-server.service; then
    log_error "lanfs-server 启动失败，请检查日志: sudo journalctl -u lanfs-server -n 50 --no-pager"
    exit 1
fi

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
LISTEN_PORT="${BIND_ADDR##*:}"

printf "\n\033[1;36m======================================================================\033[0m\n"
printf "\033[1;32m  LanFS 服务端部署成功并已设为开机自启 (systemd active)\033[0m\n"
printf "\033[1;36m======================================================================\033[0m\n"
printf "  服务端地址 : %s:%s\n" "${LAN_IP:-<服务器局域网IP>}" "${LISTEN_PORT}"
printf "  配置文件   : %s\n" "${CFG_PATH}"
if [[ "${CREATED_NEW_CFG}" -eq 1 ]]; then
    printf "  默认目标名 : %s  (对应目录: %s)\n" "${TARGET_NAME}" "${EXPORT_PATH}"
    if [[ -n "${GENERATED_TOKEN}" ]]; then
        printf "  访问令牌   : \033[1;33m%s\033[0m\n" "${GENERATED_TOKEN}"
    else
        printf "  访问令牌   : (已开启内网免令牌模式 allow_unauthenticated=true)\n"
    fi
else
    printf "  配置状态   : 已沿用现有配置文件\n"
fi
printf "\n  常用运维命令:\n"
printf "    状态监控 : lanfs -status  (或 lanfs -status -w 动态刷新)\n"
printf "    编辑配置 : sudo nano %s\n" "${CFG_PATH}"
printf "    重启服务 : sudo systemctl restart lanfs-server\n"
printf "    实时日志 : sudo journalctl -u lanfs-server -f\n"
printf "\033[1;36m======================================================================\033[0m\n"
