#!/usr/bin/env bash
# =============================================================================
# QuantVibe 群晖 Synology NAS 一键部署与运维脚本
# 适用系统：群晖 DSM 7.x (Container Manager / Docker + SSH)
# 架构支持：x86_64 (amd64) & ARM64 自动匹配官方多架构 Distroless 镜像
# =============================================================================
set -euo pipefail

# 群晖 DSM SSH 默认 secure_path 可能不含 /usr/local/bin（Docker 所在路径）
export PATH="/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
BUILD_OVERRIDE_FILE="${SCRIPT_DIR}/docker-compose.build.yml"

info()  { printf '\033[1;34m[INFO]\033[0m  %s\n' "$*"; }
ok()    { printf '\033[1;32m[OK]\033[0m    %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m  %s\n' "$*"; }
err()   { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

# 自动探测 docker 与 docker compose（兼顾群晖免 sudo 与需 sudo 场景）
DOCKER_BIN=""
if command -v docker >/dev/null 2>&1; then
  DOCKER_BIN="$(command -v docker)"
elif [ -x /usr/local/bin/docker ]; then
  DOCKER_BIN="/usr/local/bin/docker"
else
  err "未检测到 Docker。请先在群晖【套件中心】安装 Container Manager（或 Docker）套件。"
  exit 1
fi

SUDO_CMD=()
if [ "$(id -u)" -ne 0 ] && [ ! -w /var/run/docker.sock ]; then
  info "当前用户无 /var/run/docker.sock 写权限，将通过 sudo 调用 Docker（可能需要输入群晖管理员密码）..."
  SUDO_CMD=(sudo)
fi

COMPOSE_CMD=()
if "${SUDO_CMD[@]}" "${DOCKER_BIN}" compose version >/dev/null 2>&1; then
  COMPOSE_CMD=("${SUDO_CMD[@]}" "${DOCKER_BIN}" compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=("${SUDO_CMD[@]}" "$(command -v docker-compose)")
elif [ -x /usr/local/bin/docker-compose ]; then
  COMPOSE_CMD=("${SUDO_CMD[@]}" /usr/local/bin/docker-compose)
else
  err "未检测到 docker compose 或 docker-compose，请在群晖套件中心升级 Container Manager。"
  exit 1
fi

generate_hex_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  elif [ -r /dev/urandom ]; then
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n'
  else
    err "无法生成高强度随机密钥（缺少 openssl 与 /dev/urandom）"
    exit 1
  fi
}

detect_nas_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
  fi
  if [ -z "${ip}" ] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  printf '%s' "${ip:-<群晖局域网IP>}"
}

check_parent_dir_traverse() {
  # 容器以非 root UID 1000:1000 运行，需要读取挂载的 ./agent_config.txtpb
  # 群晖 /volume1/homes/<用户名> 默认是 0700，会导致 UID 1000 无法穿透目录读取配置文件
  case "${SCRIPT_DIR}" in
    /volume*/homes/*|/var/services/homes/*)
      warn "检测到当前目录位于群晖个人家目录 (${SCRIPT_DIR}) 下！"
      warn "群晖 homes 目录默认权限可能阻止非 root 容器 (UID 1000) 读取 agent_config.txtpb。"
      warn "强烈建议将仓库部署在 /volume1/docker/quantvibe-agent 目录下。"
      ;;
  esac
}

ensure_initialized() {
  check_parent_dir_traverse
  chmod 0755 "${SCRIPT_DIR}" 2>/dev/null || true

  # 1. 初始化非机密配置文件 agent_config.txtpb (0644 以便容器内 UID 1000 只读挂载读取)
  if [ ! -f "${SCRIPT_DIR}/agent_config.txtpb" ]; then
    cp "${SCRIPT_DIR}/agent_config.nas.example.txtpb" "${SCRIPT_DIR}/agent_config.txtpb"
    chmod 0644 "${SCRIPT_DIR}/agent_config.txtpb"
    ok "已生成默认 Alpaca 模拟盘配置：${SCRIPT_DIR}/agent_config.txtpb"
  else
    chmod 0644 "${SCRIPT_DIR}/agent_config.txtpb"
    info "复用已有配置：${SCRIPT_DIR}/agent_config.txtpb"
  fi

  # 2. 初始化 .env 并自动写入 48 位随机 TRADE_GATEWAY_TOKEN (0600 严格私密权限)
  if [ ! -f "${SCRIPT_DIR}/.env" ]; then
    umask 077
    cp "${SCRIPT_DIR}/.env.example" "${SCRIPT_DIR}/.env"
    chmod 0600 "${SCRIPT_DIR}/.env"
    ok "已创建 ${SCRIPT_DIR}/.env (0600)"
  else
    chmod 0600 "${SCRIPT_DIR}/.env"
  fi

  if ! grep -Eq '^TRADE_GATEWAY_TOKEN=.{16,}' "${SCRIPT_DIR}/.env"; then
    local gw_tok
    gw_tok="$(generate_hex_secret)"
    if grep -q '^TRADE_GATEWAY_TOKEN=' "${SCRIPT_DIR}/.env"; then
      sed -i "s|^TRADE_GATEWAY_TOKEN=.*|TRADE_GATEWAY_TOKEN=${gw_tok}|" "${SCRIPT_DIR}/.env"
    else
      printf '\nTRADE_GATEWAY_TOKEN=%s\n' "${gw_tok}" >> "${SCRIPT_DIR}/.env"
    fi
    chmod 0600 "${SCRIPT_DIR}/.env"
    ok "已自动生成 48 位随机内部鉴权令牌 TRADE_GATEWAY_TOKEN（双容器自动同步，未在终端回显）"
  fi

  # 3. 初始化网关专属 .env.gateway 并自动写入随机 QUANT_GATEWAY_VAULT_KEY (0600 权限)
  if [ ! -f "${SCRIPT_DIR}/.env.gateway" ]; then
    umask 077
    cp "${SCRIPT_DIR}/.env.gateway.example" "${SCRIPT_DIR}/.env.gateway"
    chmod 0600 "${SCRIPT_DIR}/.env.gateway"
    ok "已创建 ${SCRIPT_DIR}/.env.gateway (0600)"
  else
    chmod 0600 "${SCRIPT_DIR}/.env.gateway"
  fi

  if ! grep -Eq '^QUANT_GATEWAY_VAULT_KEY=.{16,}' "${SCRIPT_DIR}/.env.gateway"; then
    local vault_key
    vault_key="$(generate_hex_secret)"
    if grep -q '^QUANT_GATEWAY_VAULT_KEY=' "${SCRIPT_DIR}/.env.gateway"; then
      sed -i "s|^QUANT_GATEWAY_VAULT_KEY=.*|QUANT_GATEWAY_VAULT_KEY=${vault_key}|" "${SCRIPT_DIR}/.env.gateway"
    else
      printf '\nQUANT_GATEWAY_VAULT_KEY=%s\n' "${vault_key}" >> "${SCRIPT_DIR}/.env.gateway"
    fi
    chmod 0600 "${SCRIPT_DIR}/.env.gateway"
    ok "已自动生成网关只写加密金库主密钥 QUANT_GATEWAY_VAULT_KEY (0600)"
  fi
}

wait_local_health() {
  info "正在检查双容器本机健康探针..."
  local i=0
  local gw_ok=0
  local ag_ok=0
  while [ "${i}" -lt 20 ]; do
    if curl -fsS -H "Host: 127.0.0.1:8788" http://127.0.0.1:8788/healthz >/dev/null 2>&1; then
      gw_ok=1
    fi
    if curl -fsS -H "Host: 127.0.0.1:8787" http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
      ag_ok=1
    fi
    if [ "${gw_ok}" -eq 1 ] && [ "${ag_ok}" -eq 1 ]; then
      break
    fi
    i=$((i + 1))
    sleep 1
  done

  if [ "${gw_ok}" -eq 1 ]; then
    ok "quantvibe-trade-gateway (127.0.0.1:8788/healthz) 运行正常！"
  else
    warn "quantvibe-trade-gateway 暂未就绪，请运行 ./nas-manage.sh logs 查看日志。"
  fi

  if [ "${ag_ok}" -eq 1 ]; then
    ok "quant-agent             (127.0.0.1:8787/api/health) 运行正常！"
  else
    warn "quant-agent 暂未就绪，请运行 ./nas-manage.sh logs 查看日志。"
  fi
}

print_tunnel_guide() {
  local nas_ip
  local nas_user
  nas_ip="$(detect_nas_ip)"
  nas_user="$(id -un 2>/dev/null || echo admin)"

  cat <<EOF

================================================================================
  下一步：在你的电脑（Mac / Windows PowerShell / Linux）终端建立 SSH 安全隧道
================================================================================
  1) 在【你自己的电脑】终端运行以下命令（如群晖修改过 SSH 端口，请加上 -p <SSH端口>）：

     ssh -N -L 8787:127.0.0.1:8787 -L 8788:127.0.0.1:8788 ${nas_user}@${nas_ip}

  2) 保持上述 SSH 窗口开启，在电脑浏览器打开两个本地管理界面：
     - 交易网关 (保存 Alpaca Paper PK... 密钥 & 交易护栏/告警)：
       http://127.0.0.1:8788
     - Agent 控制台 (选择策略模板 / 可选保存大模型 Key / 查看运行状态)：
       http://127.0.0.1:8787

  3) 在 8788 保存好 Alpaca 模拟盘 API Key 后，回到群晖 SSH 验证全链路连通性：
     ./nas-manage.sh doctor
     ./nas-manage.sh dry-run
================================================================================
EOF
}

cmd_up() {
  ensure_initialized
  info "拉取官方多架构 Distroless 镜像并启动双容器隔离栈..."
  "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" pull
  "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" up -d
  wait_local_health
  print_tunnel_guide
}

cmd_build_up() {
  ensure_initialized
  if [ ! -f "${SCRIPT_DIR}/../../../quantvibe-trade-gateway/Dockerfile" ]; then
    err "未找到并排目录 ../../../quantvibe-trade-gateway/Dockerfile。"
    err "如需本地源码编译，请确保 quantvibe-agent 与 quantvibe-trade-gateway 并排克隆在同一父目录下；"
    err "或者直接运行 ./nas-manage.sh up 拉取官方预编译多架构镜像（无需在 NAS 上编译 Rust）。"
    exit 1
  fi
  info "从本地双仓库源码编译并启动双容器隔离栈..."
  "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" -f "${BUILD_OVERRIDE_FILE}" up -d --build
  wait_local_health
  print_tunnel_guide
}

cmd_backup() {
  local backup_dir="${SCRIPT_DIR}/backups"
  local ts
  ts="$(date +%Y%m%d-%H%M%S)"
  local archive="${backup_dir}/quantvibe-nas-state-${ts}.tar.gz"

  umask 077
  mkdir -p "${backup_dir}"
  chmod 0700 "${backup_dir}"

  local proj_name
  proj_name="$("${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" config --format json 2>/dev/null | grep -o '"name":[[:space:]]*"[^"]*"' | head -n1 | cut -d'"' -f4 || true)"
  if [ -z "${proj_name}" ]; then
    proj_name="$(basename "${SCRIPT_DIR}")"
  fi

  local ag_vol="${proj_name}_quant_agent_state"
  local gw_vol="${proj_name}_quant_gateway_state"

  local host_uid host_gid archive_name
  host_uid="$(id -u)"
  host_gid="$(id -g)"
  archive_name="$(basename "${archive}")"

  info "正在加密打包命名卷 (${ag_vol}, ${gw_vol}) 到 ${archive} ..."
  "${SUDO_CMD[@]}" "${DOCKER_BIN}" run --rm \
    -v "${ag_vol}:/backup_src/agent:ro" \
    -v "${gw_vol}:/backup_src/gateway:ro" \
    -v "${backup_dir}:/backup_out" \
    alpine:3.20 \
    sh -ceu "umask 077 && tar -czf '/backup_out/${archive_name}' -C /backup_src agent gateway && chown ${host_uid}:${host_gid} '/backup_out/${archive_name}' && chmod 0600 '/backup_out/${archive_name}'"

  ok "备份完成 (权限 0600，归属当前用户，可纳入群晖 Hyper Backup 加密备份)：${archive}"
}

warn_if_gateway_plugin_unconfigured() {
  local ready_body=""
  ready_body="$(curl -s -H "Host: 127.0.0.1:8788" http://127.0.0.1:8788/readyz 2>/dev/null || true)"
  if printf '%s' "${ready_body}" | grep -Fq 'is not registered'; then
    warn "提示：交易网关当前默认插件为 alpaca，但尚未在 http://127.0.0.1:8788 保存 Alpaca Paper API Key (PK...)。"
    warn "  -> 测 Alpaca 模拟盘：请先通过 SSH 隧道打开 http://127.0.0.1:8788 保存 Paper Key 后再测；"
    warn "  -> 零密钥本地联调测试：可在 .env 中将 QUANT_GATEWAY_DEFAULT_PLUGIN=papersim 后再执行 ./nas-manage.sh up。"
  fi
}

usage() {
  cat <<EOF
用法: ./nas-manage.sh <命令>

命令列表:
  init        仅生成 .env / .env.gateway / agent_config.txtpb 并设置安全权限（不启动容器）
  up          (默认推荐) 自动初始化配置、拉取官方多架构镜像并后台启动双容器
  build-up    从并排克隆的双仓库本地源码编译并启动双容器
  status      查看容器运行状态与本机健康检查
  doctor      执行 quant-agent doctor 全链路诊断（验证网关 Protobuf 连通性与 Alpaca 模拟盘状态）
  dry-run     执行单次本地沙盒模拟推演（不向券商发单、不上传遥测）
  run-once    立即触发一次真实模拟盘（Paper）周期执行
  logs        实时查看双容器运行日志 (Ctrl+C 退出)
  tunnel-cmd  打印电脑端 SSH 本地端口转发命令
  update      拉取最新镜像并平滑滚动重启双容器
  backup      将双容器持久化状态卷导出为 0600 权限压缩包（便于群晖 Hyper Backup 备份）
  restart     重启双容器
  down        停止并移除容器（保留持久化密钥金库与历史状态卷）
EOF
}

ACTION="${1:-up}"
shift || true

case "${ACTION}" in
  init)
    ensure_initialized
    ok "初始化完成！运行 ./nas-manage.sh up 即可启动。"
    ;;
  up|start)
    cmd_up
    ;;
  build-up)
    cmd_build_up
    ;;
  status|ps)
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" ps
    wait_local_health
    ;;
  doctor)
    warn_if_gateway_plugin_unconfigured
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" exec quant-agent \
      /usr/local/bin/quant-agent doctor --config /etc/quant-agent/agent_config.txtpb "$@"
    ;;
  dry-run)
    warn_if_gateway_plugin_unconfigured
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" exec quant-agent \
      /usr/local/bin/quant-agent run --once --dry-run --config /etc/quant-agent/agent_config.txtpb "$@"
    ;;
  run-once)
    warn_if_gateway_plugin_unconfigured
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" exec quant-agent \
      /usr/local/bin/quant-agent run --once --config /etc/quant-agent/agent_config.txtpb "$@"
    ;;
  logs)
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" logs -f --tail=100 "$@"
    ;;
  tunnel-cmd)
    print_tunnel_guide
    ;;
  update|upgrade)
    ensure_initialized
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" pull
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" up -d
    wait_local_health
    ;;
  backup)
    cmd_backup
    ;;
  restart)
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" restart "$@"
    wait_local_health
    ;;
  down|stop)
    "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" down "$@"
    ;;
  help|-h|--help)
    usage
    ;;
  *)
    err "未知命令: ${ACTION}"
    usage
    exit 1
    ;;
esac
