#!/bin/bash

# ==============================================================================
# Cloudflare SOCKS5 多 IP 代理一键部署后台管理守护套件 (Sing-Box 物理单进程版)
# 支持 VPS 真机运行/全网自适应干净度净化过滤，完全剔除 Docker 依赖
# ==============================================================================

# 1. 字体颜色定义
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}========== 开始执行 Cloudflare 多 IP 代理以及前端管理面板一键部署 (Pure Sing-Box) ==========${NC}"

# -- 2. 检测并配置 Node.js 运行环境供前端管理系统使用 --
if ! command -v node &> /dev/null; then
    echo -e "${YELLOW}[1/4] 检测到未安装 Node.js，正在为您自动部署极速 Node.js LTS 运行环境...${NC}"
    if command -v apt-get &> /dev/null; then
        apt-get update -y
        apt-get install -y curl ca-certificates gnupg
        mkdir -p /etc/apt/keyrings
        curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
        echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" | tee /etc/apt/sources.list.d/nodesource.list
        apt-get update -y
        apt-get install -y nodejs wget lsof
    elif command -v yum &> /dev/null; then
        curl -fsSL https://rpm.nodesource.com/setup_20.x | bash -
        yum install -y nodejs wget lsof
    else
        echo -e "${RED}无法自动适配您的 Linux 包管理器。请先手动部署 Node.js 以便跑起管理面板！${NC}"
        exit 1
    fi
else
    echo -e "${GREEN}[1/4] 检测到 Node.js 已就绪，版本为: $(node -v)${NC}"
fi

# -- 3. 构建并启动管理面板守护进程端口 :59418 --
PROJECT_DIR="/root/cfip-center"
echo -e "${GREEN}[2/4] 正在创建部署目录 ${PROJECT_DIR} 并初始化...${NC}"
mkdir -p "${PROJECT_DIR}"

# If deploying from local files, they will be copied to /root/cfip-center.
# But just in case this script runs on the VPS, we navigate to PROJECT_DIR:
cd "${PROJECT_DIR}"

# Stop existing panels to release port 59418
echo -e "${GREEN}[3/4] 正在保障 59418 端口通畅，重加载后台管理器...${NC}"
PID=$(lsof -t -i:59418 2>/dev/null || ps aux | grep 'server.cjs' | grep -v grep | awk '{print $2}')
if [ ! -z "$PID" ]; then
    kill -9 $PID >/dev/null 2>&1 || true
fi

# Kill any existing sing-box processes or services
systemctl stop cfip-singbox 2>/dev/null || true
systemctl disable cfip-singbox 2>/dev/null || true
rm -f /etc/systemd/system/cfip-singbox.service
killall -9 sing-box 2>/dev/null || true

# Check if dist/server.cjs exists (precompiled on local)
if [ ! -f "dist/server.cjs" ]; then
    echo -e "${YELLOW}未检测到预编译包，正在本地进行编译打包...${NC}"
    npm install
    npm run build
fi

# Write defaults JSON configuration so server and client match starting parameter
IP_COUNT=$1
if [ -z "$IP_COUNT" ]; then
    echo -e "${GREEN}请输入您需要配置的 IP 数量 (例如: 5, 10, 20):${NC}"
    read -p "数量 N = " IP_COUNT
fi

# Verify integer counts
if ! [[ "$IP_COUNT" =~ ^[0-9]+$ ]] || [ "$IP_COUNT" -le 0 ]; then
    echo -e "${RED}错误: 请输入有效的正整数！${NC}"
    exit 1
fi

PROXY_USER="cfuser"
PROXY_PASSWORD=$(tr -dc 'a-zA-Z0-9' < /dev/urandom | head -c 12)
VPS_IP=$(curl -s https://ifconfig.me || curl -s https://api.ipify.org || echo "35.212.156.56")

mkdir -p "${PROJECT_DIR}"
cat <<EOF > "${PROJECT_DIR}/panel-config.json"
{
  "ipCount": $IP_COUNT,
  "ipVersion": "v4",
  "maxFraudScore": 3,
  "startPort": 10001,
  "proxyUser": "$PROXY_USER",
  "proxyPass": "$PROXY_PASSWORD",
  "autoRebuildThreshold": true,
  "mode": "warp",
  "zeroTrustKey": "",
  "country": "ALL"
}
EOF

# Start Web server daemon
export NODE_ENV=production
export PORT=59418
nohup node dist/server.cjs > "${PROJECT_DIR}/panel.log" 2>&1 &
sleep 3

# Wait briefly and verify server is listening
if ! lsof -i:59418 >/dev/null 2>&1; then
    echo -e "${RED}警告: 管理后台进程未成功在 59418 端口拉起！请检查 ${PROJECT_DIR}/panel.log 错误日志。${NC}"
fi

# -- 4. 端口放行与防火墙配置 --
echo -e "${GREEN}[4/4] 正在配置系统防火墙放行策略...${NC}"
START_PORT=10001
END_PORT=$((START_PORT + IP_COUNT - 1))

if command -v ufw &> /dev/null && ufw status | grep -q "active"; then
    ufw allow $START_PORT:$END_PORT/tcp > /dev/null
    ufw allow 59418/tcp > /dev/null
elif command -v firewall-cmd &> /dev/null && systemctl is-active --quiet firewalld; then
    firewall-cmd --zone=public --add-port=$START_PORT-$END_PORT/tcp --permanent > /dev/null
    firewall-cmd --zone=public --add-port=59418/tcp --permanent > /dev/null
    firewall-cmd --reload > /dev/null
fi

# -- 5. 成功返回汇总 --
echo -e "\n${GREEN}==================== 部署成功！====================${NC}"
echo -e "极致轻量级 Sing-Box 纯净 IP 矩阵控制台部署完成！"
echo -e "访问地址: ${GREEN}http://${VPS_IP}:59418${NC}"
echo -e "面板已剔除所有 Docker 进程，完全基于 Sing-Box 高性能单进程矩阵 + 物理多端口映射运行！"
echo -e "------------------------------------------------------"
echo -e "当前 ${IP_COUNT} 个独立代理端口信息:"
echo -e "代理统一验证账号: ${GREEN}${PROXY_USER}${NC}"
echo -e "代理统一验证密码为: ${GREEN}${PROXY_PASSWORD}${NC}"
echo -e "\n复制下方代理列表快速填入指纹浏览器："
echo -e "------------------------------------------------------"
for ((i=1; i<=IP_COUNT; i++)); do
    CURRENT_PORT=$((START_PORT + i - 1))
    echo -e "${VPS_IP}:${CURRENT_PORT}:${PROXY_USER}:${PROXY_PASSWORD}"
done
echo -e "------------------------------------------------------"
echo -e "祝您使用愉快！"
