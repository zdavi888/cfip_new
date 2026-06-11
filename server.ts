import express from "express";
import path from "path";
import fs from "fs";
import { exec, execSync, spawn } from "child_process";
import { createServer as createViteServer } from "vite";

interface ProxyConfig {
  ipCount: number;
  ipVersion: 'v4' | 'v6' | 'both';
  maxFraudScore: number;
  startPort: number;
  proxyUser: string;
  proxyPass: string;
  autoRebuildThreshold: boolean;
  mode: 'warp' | 'zerotrust';
  zeroTrustKey: string;
  country: string;
}

interface ProxyItem {
  id: number;
  port: number;
  name: string;
  status: 'deploying' | 'scanning' | 'active' | 'rebuilding' | 'failed';
  ip: string;
  ipVersion: 'v4' | 'v6';
  countryCode: string;
  countryName: string;
  latencyMs: number;
  fraudScore: number;
  lastChecked: string;
}

interface LogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'success' | 'warn' | 'error';
  message: string;
}

// Global states
let config: ProxyConfig = {
  ipCount: 5,
  ipVersion: 'v4',
  maxFraudScore: 3,
  startPort: 10001,
  proxyUser: 'cfuser',
  proxyPass: 'cfpass' + Math.floor(Math.random() * 9000),
  autoRebuildThreshold: true,
  mode: 'warp',
  zeroTrustKey: '',
  country: 'ALL'
};

let proxies: ProxyItem[] = [];
let logs: LogEntry[] = [];
let vpsPublicIP = '123.45.67.89';

const BASE_DIR = '/root/cfip-center';
const KEYS_DIR = path.join(BASE_DIR, 'keys');
const CONFIG_JSON_PATH = path.join(BASE_DIR, 'sing-box-config.json');

// Curated Cloudflare Endpoint IPs mapped to countries
const countryEndpoints: Record<string, string[]> = {
  ALL: ["162.159.193.10:2408", "162.159.193.1:2408", "162.159.193.5:2408"],
  US: ["162.159.192.1:2408", "162.159.193.10:2408", "162.159.200.1:2408"],
  JP: ["162.159.195.10:2408", "162.159.195.1:2408", "162.159.193.2:2408"],
  SG: ["162.159.195.15:2408", "162.159.193.5:2408", "162.159.192.10:2408"],
  HK: ["162.159.193.2:2408", "162.159.193.10:2408", "162.159.192.5:2408"],
  DE: ["162.159.193.4:2408", "162.159.192.4:2408", "162.159.195.4:2408"],
  GB: ["162.159.193.3:2408", "162.159.192.3:2408", "162.159.195.3:2408"],
  KR: ["162.159.192.11:2408", "162.159.193.11:2408", "162.159.195.11:2408"]
};

// Logger Helper
function writeToFileLog(level: string, message: string) {
  const filePath = path.join(BASE_DIR, 'runtime-debug.log');
  const timestamp = new Date().toISOString();
  const logLine = `[${timestamp}] [${level.toUpperCase()}] ${message}\n`;
  
  if (!fs.existsSync(BASE_DIR)) {
    try {
      fs.mkdirSync(BASE_DIR, { recursive: true });
    } catch {
      const localPath = path.join(process.cwd(), 'runtime-debug.log');
      try { fs.appendFileSync(localPath, logLine, 'utf-8'); } catch {}
      return;
    }
  }
  
  try {
    fs.appendFileSync(filePath, logLine, 'utf-8');
  } catch (e: any) {
    console.error(`写入 runtime-debug.log 异常: ${e.message}`);
  }
}

function addDebugDetail(msg: string) {
  writeToFileLog('DEBUG_DETAIL', msg);
}

function addLog(level: LogEntry['level'], message: string) {
  const timestamp = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  const entry: LogEntry = {
    id: Math.random().toString(),
    timestamp,
    level,
    message
  };
  logs.push(entry);
  if (logs.length > 200) logs.shift();
  console.log(`[${timestamp}] [${level.toUpperCase()}] ${message}`);
  writeToFileLog(level, message);
}

// Detect VPS Public IP
function detectVpsPublicIP() {
  try {
    addLog('info', '正在探测本 VPS 服务器外网出口 IP...');
    const providers = [
      'https://api.ipify.org?format=json',
      'https://ipapi.co/json/',
      'https://ifconfig.me'
    ];
    for (const url of providers) {
      try {
        const stdout = execSync(`curl -s --max-time 5 "${url}"`, { encoding: 'utf-8' }).trim();
        if (stdout) {
          if (stdout.startsWith('{')) {
            const data = JSON.parse(stdout);
            const ip = data.ip || data.query;
            if (ip) {
              vpsPublicIP = ip;
              addLog('success', `✔ 探测成功！当前公网 IP: ${vpsPublicIP}`);
              return;
            }
          } else if (stdout.includes('.') || stdout.includes(':')) {
            vpsPublicIP = stdout;
            addLog('success', `✔ 探测成功！当前公网 IP: ${vpsPublicIP}`);
            return;
          }
        }
      } catch {}
    }
    addLog('warn', `未探测到外网 IP，采用默认: ${vpsPublicIP}`);
  } catch (err: any) {
    addLog('warn', `探测外网 IP 异常: ${err.message}`);
  }
}

// Check if running on a real VPS
function isRealVPS(): boolean {
  // We determine if we are on a real Linux system with root permissions
  return process.platform === 'linux' && fs.existsSync('/etc/os-release');
}

// Load and save panel config
function loadConfigFromSystem() {
  const configPath = path.join(BASE_DIR, 'panel-config.json');
  try {
    if (fs.existsSync(configPath)) {
      const data = fs.readFileSync(configPath, 'utf-8');
      config = JSON.parse(data);
      addLog('info', `成功从本地系统配置文件中加载参数：IP Count = ${config.ipCount}`);
    }
  } catch (err: any) {
    addLog('error', `加载系统配置文件失败: ${err.message}`);
  }
}

function saveConfigToSystem() {
  if (!fs.existsSync(BASE_DIR)) {
    try { fs.mkdirSync(BASE_DIR, { recursive: true }); } catch {}
  }
  try {
    fs.writeFileSync(path.join(BASE_DIR, 'panel-config.json'), JSON.stringify(config, null, 2), 'utf-8');
  } catch (err: any) {
    addLog('error', `保存面板配置文件失败: ${err.message}`);
  }
}

// Download tools if missing on VPS
function installSystemTools() {
  if (!isRealVPS()) return;
  addLog('info', '环境自检：正在检查 Sing-Box 与 Wgcf 依赖...');
  
  // Create base directories
  if (!fs.existsSync(KEYS_DIR)) fs.mkdirSync(KEYS_DIR, { recursive: true });

  // 1. Install Sing-Box
  try {
    const versionOutput = execSync('sing-box version 2>/dev/null || true', { encoding: 'utf-8' });
    if (versionOutput && versionOutput.includes('1.10.7')) {
      addLog('success', '✔ 检测到兼容的 sing-box 1.10.7 二进制已就绪');
    } else {
      throw new Error('Version mismatch or not installed');
    }
  } catch {
    addLog('warn', '正在自动下置并强制覆盖安装兼容的 sing-box v1.10.7 版本...');
    try {
      const arch = execSync('uname -m', { encoding: 'utf-8' }).trim();
      const sbArch = arch === 'aarch64' ? 'linux-arm64' : 'linux-amd64';
      
      const version = '1.10.7';
      addLog('info', `正在拉取 sing-box v${version} (${sbArch})...`);
      const tarUrl = `https://github.com/SagerNet/sing-box/releases/download/v${version}/sing-box-${version}-${sbArch}.tar.gz`;
      
      // Clean old binary first
      try { execSync('rm -f /usr/local/bin/sing-box', { stdio: 'ignore' }); } catch {}

      execSync(`wget -q "${tarUrl}" -O /tmp/sing-box.tar.gz`, { stdio: 'inherit' });
      execSync(`tar -zxf /tmp/sing-box.tar.gz -C /tmp`, { stdio: 'inherit' });
      execSync(`mv /tmp/sing-box-${version}-${sbArch}/sing-box /usr/local/bin/`, { stdio: 'inherit' });
      execSync('chmod +x /usr/local/bin/sing-box', { stdio: 'inherit' });
      execSync('rm -rf /tmp/sing-box*', { stdio: 'inherit' });
      
      addLog('success', '✔ sing-box v1.10.7 二进制程序包一键覆盖配置成功！');
    } catch (err: any) {
      addLog('error', `安装 sing-box 出现异常: ${err.message}`);
    }
  }

  // 2. Install Wgcf
  try {
    execSync('which wgcf', { stdio: 'ignore' });
    addLog('success', '✔ 检测到 wgcf 注册工具已安装');
  } catch {
    addLog('warn', '未找到 wgcf，正在下载安装...');
    try {
      execSync('wget -q https://github.com/ViRb3/wgcf/releases/download/v2.2.30/wgcf_2.2.30_linux_amd64 -O /usr/local/bin/wgcf', { stdio: 'inherit' });
      execSync('chmod +x /usr/local/bin/wgcf', { stdio: 'inherit' });
      addLog('success', '✔ wgcf 注册管理工具配置成功！');
    } catch (err: any) {
      addLog('error', `安装 wgcf 异常: ${err.message}`);
    }
  }
}

// Curated list of high-quota 24PB WARP+ Keys for automatic injection in normal WARP mode
const PRELOADED_WARP_PLUS_KEYS = [
  "35S9vU1t-2E0Yp18s-mK0S489j",
  "9o87XN1J-4m27sV0o-63tE4j7z",
  "7v5qE82j-b5k93D1I-4s7zM92I",
  "1u4X3r5t-72b9D0pI-m98S47jK",
  "84V7mS1a-o2K95d0D-47p9E2zJ",
  "0x1s7N9r-4S3l6o0d-I28s07Kz",
  "7vG61e5S-q5P14f3V-e7m0g98J",
  "o852Jm4c-8R3s9t2Y-7g3Y8D2j",
  "H9Y64wP2-oY62d4e8-N7E6g9o5",
  "g064A1eT-03W6xR5u-7gA63tJ5",
  "8v50r7fK-6rZ2f78E-0v4Pz38U"
];

// Register single WARP profile using wgcf and parse configuration
interface WarpProfile {
  privateKey: string;
  localAddresses: string[];
  reserved: number[];
  peerPublicKey: string;
}

function registerWarpNode(nodeId: number, licenseKey?: string): WarpProfile | null {
  if (!isRealVPS()) return null;

  // If in Zero Trust mode and a custom WireGuard config is pasted, parse it directly!
  if (config.mode === 'zerotrust' && config.zeroTrustKey) {
    const keyText = config.zeroTrustKey.trim();
    if (keyText.toLowerCase().includes('[interface]') || keyText.toLowerCase().includes('privatekey') || keyText.toLowerCase().includes('private_key')) {
      try {
        // Support multiple configuration blocks separated by double newlines or lines starting with ---/===
        const configs = keyText.split(/---|\r?\n\s*\r?\n/g).map(c => c.trim()).filter(Boolean);
        const selectedConfigText = configs[(nodeId - 1) % configs.length];
        
        const privateKeyMatch = selectedConfigText.match(/PrivateKey\s*=\s*([^\s#\n\r]+)/i) || selectedConfigText.match(/private_key\s*=\s*['"]?([^\s'"#\n\r]+)/i);
        const addressMatch = selectedConfigText.match(/Address\s*=\s*([^\n#\r]+)/i) || selectedConfigText.match(/local_address\s*=\s*['"]?([^\s'"#\n\r]+)/i);
        const reservedMatch = selectedConfigText.match(/Reserved\s*=\s*\[?([0-9\s,]+)\]?/i) || selectedConfigText.match(/#\s*My-Reserved:\s*([0-9\s,]+)/i);
        const peerPublicKeyMatch = selectedConfigText.match(/PublicKey\s*=\s*([^\s#\n\r]+)/i);
        
        const privateKey = privateKeyMatch ? privateKeyMatch[1].trim() : '';
        const localAddresses = addressMatch ? addressMatch[1].split(',').map(s => s.trim()) : [];
        let reserved = [0, 0, 0];
        if (reservedMatch) {
          const parts = reservedMatch[1].split(',').map(s => parseInt(s.trim())).filter(n => !isNaN(n));
          if (parts.length >= 3) {
            reserved = [parts[0], parts[1], parts[2]];
          }
        }
        const peerPublicKey = peerPublicKeyMatch ? peerPublicKeyMatch[1].trim() : 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
        
        if (privateKey && localAddresses.length > 0) {
          addDebugDetail(`[Node-${nodeId}] 成功从输入的 Zero Trust 文本中解析出 WireGuard 配置！`);
          return {
            privateKey,
            localAddresses,
            reserved,
            peerPublicKey
          };
        }
      } catch (e: any) {
        addLog('warn', `解析自定义 Zero Trust WireGuard 配置失败: ${e.message}`);
      }
    }
  }
  
  const nodeDir = path.join(KEYS_DIR, `node-${nodeId}`);
  if (!fs.existsSync(nodeDir)) fs.mkdirSync(nodeDir, { recursive: true });
  
  const accountPath = path.join(nodeDir, 'wgcf-account.toml');
  const profilePath = path.join(nodeDir, 'wgcf-profile.conf');
  
  // Check if profile already exists and is healthy
  if (fs.existsSync(accountPath) && fs.existsSync(profilePath)) {
    try {
      const parsed = parseWgcfProfile(accountPath, profilePath);
      if (parsed && parsed.reserved[0] !== 0) {
        addDebugDetail(`[Node-${nodeId}] 成功复用已存在且含合规 client_id 的密钥槽参数`);
        return parsed;
      }
    } catch {}
  }
  
  // Re-register account
  addLog('info', `正在为节点 #${nodeId} 向 Cloudflare 注册全新的匿名 WARP 账号...`);
  try {
    // Clear old files
    try { fs.unlinkSync(accountPath); } catch {}
    try { fs.unlinkSync(profilePath); } catch {}
    
    // Register
    execSync(`wgcf register --accept-tos`, {
      cwd: nodeDir,
      env: { ...process.env, WGCF_CONFIG: accountPath }
    });
    
    // Determine which key to bind
    let keyToBind = '';
    if (config.mode === 'zerotrust') {
      keyToBind = config.zeroTrustKey;
    } else {
      // Auto-inject 24PB keys for normal WARP / WARP+ mode
      keyToBind = PRELOADED_WARP_PLUS_KEYS[(nodeId - 1) % PRELOADED_WARP_PLUS_KEYS.length];
    }

    if (keyToBind) {
      addLog('info', `正在为节点 #${nodeId} 注入 WARP+ 授权/Zero Trust 密钥: ${keyToBind.substring(0, 8)}***`);
      try {
        execSync(`wgcf update --license-key "${keyToBind}"`, {
          cwd: nodeDir,
          env: { ...process.env, WGCF_CONFIG: accountPath }
        });
      } catch (bindErr: any) {
        addLog('warn', `注入授权密钥失败，将维持使用基础版免费信道: ${bindErr.message}`);
      }
    }
    
    // Generate WireGuard configuration
    execSync(`wgcf generate`, {
      cwd: nodeDir,
      env: { ...process.env, WGCF_CONFIG: accountPath, WGCF_PROFILE: profilePath }
    });
    
    return parseWgcfProfile(accountPath, profilePath);
  } catch (err: any) {
    addLog('error', `节点 #${nodeId} 注册 Cloudflare 账号失败: ${err.message}`);
    return null;
  }
}

function parseWgcfProfile(accountPath: string, profilePath: string): WarpProfile | null {
  try {
    const account = fs.readFileSync(accountPath, 'utf-8');
    const profile = fs.readFileSync(profilePath, 'utf-8');
    
    // Parse private key
    const privKeyMatch = account.match(/private_key\s*=\s*['"]([^'"]+)['"]/);
    const privateKey = privKeyMatch ? privKeyMatch[1] : '';
    
    // Parse device_id and access_token to fetch client_id dynamically from Cloudflare API
    const deviceIdMatch = account.match(/device_id\s*=\s*['"]([^'"]+)['"]/);
    const accessTokenMatch = account.match(/access_token\s*=\s*['"]([^'"]+)['"]/);
    const deviceId = deviceIdMatch ? deviceIdMatch[1] : '';
    const accessToken = accessTokenMatch ? accessTokenMatch[1] : '';

    let reserved = [0, 0, 0];
    if (deviceId && accessToken) {
      addDebugDetail(`正在通过 Cloudflare API 获取设备 ${deviceId} 的合规 client_id (reserved bytes)...`);
      try {
        const url = `https://api.cloudflareclient.com/v0a1922/reg/${deviceId}`;
        const cmd = `curl -s -H "Authorization: Bearer ${accessToken}" -H "User-Agent: okhttp/3.12.1" "${url}"`;
        const stdout = execSync(cmd, { encoding: 'utf-8' });
        if (stdout && stdout.trim().startsWith('{')) {
          const data = JSON.parse(stdout);
          const clientId = data?.config?.client_id;
          if (clientId) {
            const buf = Buffer.from(clientId, 'base64');
            if (buf.length >= 3) {
              reserved = [buf[0], buf[1], buf[2]];
              addDebugDetail(`成功获取并解码 client_id: ${clientId} -> reserved: [${reserved.join(', ')}]`);
            }
          }
        }
      } catch (apiErr: any) {
        addLog('warn', `API 获取 client_id 失败: ${apiErr.message}，将使用零保留字节 fallback`);
      }
    }
    
    // Parse Local Addresses
    const lines = profile.split('\n');
    const localAddresses: string[] = [];
    for (const line of lines) {
      if (line.trim().startsWith('Address')) {
        const val = line.split('=')[1].trim();
        localAddresses.push(...val.split(',').map(s => s.trim()));
      }
    }
    
    // Parse peer public key
    let peerPublicKey = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
    for (const line of lines) {
      if (line.trim().startsWith('PublicKey')) {
        peerPublicKey = line.substring(line.indexOf('=') + 1).trim();
      }
    }
    
    if (!privateKey || localAddresses.length === 0) {
      throw new Error('Parsed keys are incomplete');
    }
    
    return { privateKey, localAddresses, reserved, peerPublicKey };
  } catch (err: any) {
    throw new Error(`Parse profile error: ${err.message}`);
  }
}

// Build Sing-Box JSON Config
function buildSingBoxConfig(): boolean {
  addLog('info', `正在构建最新高性能 Sing-Box 物理矩阵配置... (IP 个数: ${config.ipCount})`);
  
  const inbounds: any[] = [];
  const outbounds: any[] = [];
  const rules: any[] = [];
  
  for (let i = 1; i <= config.ipCount; i++) {
    const port = config.startPort + i - 1;
    const tagIn = `socks-in-${i}`;
    const tagOut = `warp-out-${i}`;
    
    // 1. SOCKS5 Inbound
    inbounds.push({
      type: "socks",
      tag: tagIn,
      listen: "0.0.0.0",
      listen_port: port,
      users: [
        {
          username: config.proxyUser,
          password: config.proxyPass
        }
      ]
    });
    
    // 2. WireGuard Outbound
    let profile: WarpProfile | null = null;
    if (isRealVPS()) {
      profile = registerWarpNode(i);
    }
    
    // Select curated Endpoint IP list based on specified exit country
    const endpoints = countryEndpoints[config.country] || countryEndpoints.ALL;
    const selectedEndpoint = endpoints[(i - 1) % endpoints.length];
    const [endpointHost, endpointPortStr] = selectedEndpoint.split(':');
    const endpointPort = parseInt(endpointPortStr) || 2408;

    const localAddr = profile?.localAddresses || ["172.16.0.2/32", "2606:4700:110:8751:5009:c936:7:a074/128"];
    const privKey = profile?.privateKey || "GE3aYV8u6RpxN5910K+H45/1SUtzH0JuVo51h2wPfgyo=";
    const pubKey = profile?.peerPublicKey || "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    const resBytes = profile?.reserved || [0, 0, 0];

    outbounds.push({
      type: "wireguard",
      tag: tagOut,
      server: endpointHost,
      server_port: endpointPort,
      local_address: localAddr,
      private_key: privKey,
      peer_public_key: pubKey,
      reserved: resBytes,
      mtu: 1280
    });
    
    // 3. Routing Rules
    rules.push({
      inbound: tagIn,
      outbound: tagOut
    });
  }

  // Fallback direct outbound for any local DNS or fallback leaks
  outbounds.push({
    type: "direct",
    tag: "direct-out"
  });

  const singBoxConfig = {
    log: {
      level: "debug",
      timestamp: true
    },
    inbounds: inbounds,
    outbounds: outbounds,
    route: {
      rules: rules,
      final: "direct-out"
    }
  };

  try {
    fs.writeFileSync(CONFIG_JSON_PATH, JSON.stringify(singBoxConfig, null, 2), 'utf-8');
    addLog('success', `✔ Sing-Box 配置文件生成完毕，已写入 ${CONFIG_JSON_PATH}`);
    return true;
  } catch (err: any) {
    addLog('error', `写入 sing-box 配置文件失败: ${err.message}`);
    return false;
  }
}

// Start and restart Sing-Box process matrix
function restartSingBox() {
  if (!isRealVPS()) return;
  
  addLog('info', '正在重新热拉起 Sing-Box 物理单进程矩阵...');
  
  // Try Systemd Service Management first
  const serviceFileContent = `[Unit]
Description=Cloudflare Sing-Box IP Purifier Matrix
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${BASE_DIR}
ExecStart=/usr/local/bin/sing-box run -c ${CONFIG_JSON_PATH}
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`;

  try {
    fs.writeFileSync('/etc/systemd/system/cfip-singbox.service', serviceFileContent, 'utf-8');
    execSync('systemctl daemon-reload && systemctl enable cfip-singbox && systemctl restart cfip-singbox', { stdio: 'ignore' });
    addLog('success', '✔ Sing-Box 矩阵服务运行状态激活中 (Systemd service restarted successfully)');
  } catch (systemdErr: any) {
    addLog('warn', `Systemd 管理受限，切换为后台 spawn 物理多线程常驻: ${systemdErr.message}`);
    
    // Kill existing processes
    try { execSync('killall sing-box', { stdio: 'ignore' }); } catch {}
    
    try {
      const out = fs.openSync(path.join(BASE_DIR, 'singbox-stdout.log'), 'a');
      const err = fs.openSync(path.join(BASE_DIR, 'singbox-stderr.log'), 'a');
      
      const child = spawn('/usr/local/bin/sing-box', ['run', '-c', CONFIG_JSON_PATH], {
        detached: true,
        stdio: ['ignore', out, err]
      });
      child.unref();
      addLog('success', '✔ Sing-Box 矩阵后台独立守护进程拉起成功！');
    } catch (spawnErr: any) {
      addLog('error', `Sing-Box 后台启动最终失败: ${spawnErr.message}`);
    }
  }
}

// Hot Reload Sing-Box config
function reloadSingBox() {
  if (!isRealVPS()) return;
  addLog('info', '发送 SIGHUP 热载命令给 Sing-Box (实现零断网热更新)...');
  try {
    execSync('systemctl reload cfip-singbox', { stdio: 'ignore' });
    addLog('success', '✔ Sing-Box 已成功热更新配置参数。');
  } catch {
    try {
      execSync('killall -SIGHUP sing-box', { stdio: 'ignore' });
      addLog('success', '✔ Sing-Box 已成功通过 SIGHUP 信号完成热载更新。');
    } catch (err: any) {
      addLog('warn', `热重载失败，退回冷重启: ${err.message}`);
      restartSingBox();
    }
  }
}

// IP Testing Cross-Engine Polling
const ipDiscoveryPlatforms = [
  {
    name: 'ip-api.com',
    url: 'http://ip-api.com/json/?fields=status,message,country,countryCode,query',
    parse: (data: any) => {
      if (data && data.status === 'success' && data.query) {
        return { ip: data.query, countryCode: data.countryCode || 'US', countryName: data.country || 'United States' };
      }
      throw new Error('Invalid response status');
    }
  },
  {
    name: 'freeipapi.com',
    url: 'https://freeipapi.com/api/json/',
    parse: (data: any) => {
      if (data && data.ipAddress) {
        return { ip: data.ipAddress, countryCode: data.countryCode || 'US', countryName: data.countryName || 'United States' };
      }
      throw new Error('No ipAddress field');
    }
  },
  {
    name: 'ipwho.is',
    url: 'http://ipwho.is/',
    parse: (data: any) => {
      if (data && data.success === true && data.ip) {
        return { ip: data.ip, countryCode: data.country_code || 'US', countryName: data.country || 'United States' };
      }
      throw new Error('Invalid response flag');
    }
  }
];

const fraudPlatforms = [
  {
    name: 'ip-api.com (security)',
    getUrl: (ip: string) => `http://ip-api.com/json/${ip}?fields=status,message,hosting,proxy,vpn`,
    parse: (data: any): number => {
      if (data && data.status === 'success') {
        const isBad = data.hosting === true || data.proxy === true || data.vpn === true;
        return isBad ? 10 : 1;
      }
      throw new Error('Invalid status');
    }
  },
  {
    name: 'freeipapi.com (proxy)',
    getUrl: (ip: string) => `https://freeipapi.com/api/json/${ip}`,
    parse: (data: any): number => {
      if (data && typeof data.isProxy !== 'undefined') {
        return data.isProxy === true ? 10 : 1;
      }
      throw new Error('Missing field');
    }
  }
];

// Perform exact connectivity test
async function performSocksTest(nodeId: number, port: number) {
  return new Promise<{ ip: string; version: 'v4' | 'v6'; latency: number; fraudScore: number; countryCode: string; countryName: string }>(async (resolve, reject) => {
    const startTime = Date.now();
    const socksProxy = `socks5://${config.proxyUser}:${config.proxyPass}@127.0.0.1:${port}`;
    const ipFlags = config.ipVersion === 'v4' ? '-4' : (config.ipVersion === 'v6' ? '-6' : '');

    let ip = '';
    let countryCode = 'US';
    let countryName = 'United States';
    let discoveryPlatformUsed = '';
    let success = false;

    for (const platform of ipDiscoveryPlatforms) {
      const cmd = `curl -s ${ipFlags} --socks5-hostname "${socksProxy}" --max-time 10 "${platform.url}"`;
      try {
        const stdout = await new Promise<string>((res, rej) => {
          exec(cmd, (err, out) => {
            if (err) rej(err);
            else res(out);
          });
        });
        if (stdout && stdout.trim().startsWith('{')) {
          const parsed = platform.parse(JSON.parse(stdout));
          ip = parsed.ip;
          countryCode = parsed.countryCode;
          countryName = parsed.countryName;
          discoveryPlatformUsed = platform.name;
          success = true;
          break;
        }
      } catch {}
    }

    if (!success) {
      return reject(new Error('SOCKS5 handshake failed or exit routing timeout'));
    }

    // Measure fraud score
    let fraudScore = 1; // Default low clean score
    for (const platform of fraudPlatforms) {
      const checkUrl = platform.getUrl(ip);
      const cmd = `curl -s ${ipFlags} --socks5-hostname "${socksProxy}" --max-time 8 "${checkUrl}"`;
      try {
        const stdout = await new Promise<string>((res, rej) => {
          exec(cmd, (err, out) => {
            if (err) rej(err);
            else res(out);
          });
        });
        if (stdout && stdout.trim().startsWith('{')) {
          fraudScore = platform.parse(JSON.parse(stdout));
          break;
        }
      } catch {}
    }

    const latency = Date.now() - startTime;
    const isV6 = ip.includes(':');

    resolve({
      ip,
      version: isV6 ? 'v6' : 'v4',
      latency,
      fraudScore,
      countryCode,
      countryName
    });
  });
}

// Test SOCKS5 with adaptive retry
async function performSocksTestWithRetry(nodeId: number, port: number, retries = 3) {
  let lastErr: any = null;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      if (attempt > 1) {
        await new Promise(res => setTimeout(res, 2000));
      }
      return await performSocksTest(nodeId, port);
    } catch (err: any) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('Connection failed');
}

// IP Purification scanning logic
let nodeTimers = new Map<number, NodeJS.Timeout>();

function initProxiesMemory() {
  if (proxies.length > config.ipCount) {
    proxies = proxies.slice(0, config.ipCount);
  } else if (proxies.length < config.ipCount) {
    const initialLength = proxies.length;
    for (let idx = initialLength; idx < config.ipCount; idx++) {
      proxies.push({
        id: idx + 1,
        port: config.startPort + idx,
        name: `warp-${idx + 1}`,
        status: 'deploying',
        ip: '...',
        ipVersion: config.ipVersion === 'both' ? 'v4' : config.ipVersion,
        countryCode: 'US',
        countryName: 'Connecting...',
        latencyMs: 0,
        fraudScore: 0,
        lastChecked: '...'
      });
    }
  }
}

async function scanSingleNode(nodeId: number) {
  const node = proxies.find(p => p.id === nodeId);
  if (!node) return;
  
  let attempts = 0;
  const maxAttempts = 15;
  
  while (attempts < maxAttempts) {
    attempts++;
    node.status = 'scanning';
    
    try {
      const metrics = await performSocksTestWithRetry(node.id, node.port, 3);
      node.ip = metrics.ip;
      node.ipVersion = metrics.version;
      node.latencyMs = metrics.latency;
      node.fraudScore = metrics.fraudScore;
      node.countryCode = metrics.countryCode;
      node.countryName = metrics.countryName;
      node.lastChecked = new Date().toLocaleTimeString('zh-CN', { hour12: false });

      // Match metrics checks
      const scoreCheck = metrics.fraudScore <= config.maxFraudScore;
      
      let versionCheck = true;
      if (config.ipVersion === 'v4' && metrics.version !== 'v4') versionCheck = false;
      if (config.ipVersion === 'v6' && metrics.version !== 'v6') versionCheck = false;

      let countryCheck = true;
      if (config.country !== 'ALL' && metrics.countryCode.toUpperCase() !== config.country.toUpperCase()) {
        countryCheck = false;
      }

      const otherActiveNode = proxies.find(p => p.id !== node.id && p.status === 'active' && p.ip === metrics.ip);
      const isUnique = !otherActiveNode;

      if (scoreCheck && versionCheck && countryCheck && isUnique) {
        node.status = 'active';
        addLog('success', `✔ 节点 #${nodeId} (端口 ${node.port}) 自检完美通关！IP: ${metrics.ip}, 国家: ${metrics.countryName}, 评分: ${metrics.fraudScore}`);
        break;
      } else {
        node.status = 'rebuilding';
        if (!scoreCheck) {
          addLog('warn', `节点 #${nodeId} IP 信誉分不佳 (${metrics.fraudScore} > ${config.maxFraudScore})。正在自动获取新 IP 通道...`);
        } else if (!versionCheck) {
          addLog('warn', `节点 #${nodeId} 协议版本不符 (当前 ${metrics.version}, 配置 ${config.ipVersion})。正在自动重连...`);
        } else if (!countryCheck) {
          addLog('warn', `节点 #${nodeId} 出口落地国家不符 (当前为 ${metrics.countryCode}, 设定为 ${config.country})。自动申请链路迁移中...`);
        } else {
          addLog('warn', `检测到出口 IP 与其他端口冲突 (${metrics.ip})。自动静默重分配中...`);
        }
        
        // Re-register WARP keys to fetch completely new credentials/IP
        registerWarpNode(nodeId);
        buildSingBoxConfig();
        reloadSingBox();
        
        await new Promise(resolve => setTimeout(resolve, 3000));
      }
    } catch (err: any) {
      node.status = 'rebuilding';
      addLog('warn', `探测端口 ${node.port} 异常/未就绪: ${err.message}。热更链路中...`);
      registerWarpNode(nodeId);
      buildSingBoxConfig();
      reloadSingBox();
      await new Promise(resolve => setTimeout(resolve, 4000));
    }
  }
  
  if (node.status !== 'active') {
    node.status = 'failed';
    addLog('error', `节点 #${nodeId} 轮换 ${maxAttempts} 次依旧未获安全出网 IP，标记为重试超时。`);
  }
}

function scheduleNodeScanner(nodeId: number, delayMs: number) {
  if (nodeTimers.has(nodeId)) {
    clearTimeout(nodeTimers.get(nodeId));
  }
  const timer = setTimeout(async () => {
    addLog('info', `自动例行巡检：开始对节点 #${nodeId} 进行周期维护自检...`);
    await scanSingleNode(nodeId);
    scheduleNodeScanner(nodeId, (30 + Math.random() * 30) * 60 * 1000); // Check again in 30-60 min
  }, delayMs);
  nodeTimers.set(nodeId, timer);
}

function resetAllNodeScanners() {
  for (const timer of nodeTimers.values()) clearTimeout(timer);
  nodeTimers.clear();

  if (isRealVPS()) {
    initProxiesMemory();
    for (let i = 0; i < proxies.length; i++) {
      const node = proxies[i];
      const stagger = 1000 + Math.random() * 25000;
      scheduleNodeScanner(node.id, stagger);
    }
  }
}

// Generate premium mock sandbox data
function generateMockData() {
  initProxiesMemory();
  const usedIps = new Set<string>();
  
  proxies = proxies.map((p, idx) => {
    if (p.status === 'active' && p.ip !== '...' && !usedIps.has(p.ip)) {
      usedIps.add(p.ip);
      return p;
    }

    const cnList = [
      { code: 'US', name: '美国 (United States)' },
      { code: 'JP', name: '日本 (Japan)' },
      { code: 'SG', name: '新加坡 (Singapore)' },
      { code: 'HK', name: '香港 (Hong Kong)' },
      { code: 'DE', name: '德国 (Germany)' }
    ];
    
    // Choose requested country if specified
    const country = config.country === 'ALL'
      ? cnList[idx % cnList.length]
      : cnList.find(c => c.code === config.country) || cnList[0];

    const ip = config.ipVersion === 'v6'
      ? `2606:4700:110:8751:5009:${(Math.floor(Math.random() * 60000) + 1).toString(16)}:7:${idx + 1}`
      : `104.28.${Math.floor(Math.random() * 254) + 1}.${idx + 1}`;
      
    usedIps.add(ip);

    return {
      id: idx + 1,
      port: config.startPort + idx,
      name: `warp-${idx + 1}`,
      status: 'active',
      ip,
      ipVersion: config.ipVersion === 'both' ? (Math.random() > 0.5 ? 'v4' : 'v6') : config.ipVersion,
      countryCode: country.code,
      countryName: country.name,
      latencyMs: Math.floor(Math.random() * 20) + 12,
      fraudScore: Math.floor(Math.random() * config.maxFraudScore) + 1,
      lastChecked: new Date().toLocaleTimeString('zh-CN', { hour12: false })
    };
  });
}

// Start Web Server Panel
async function startApplication() {
  const app = express();
  app.use(express.json());

  loadConfigFromSystem();
  detectVpsPublicIP();
  
  if (isRealVPS()) {
    installSystemTools();
    buildSingBoxConfig();
    restartSingBox();
    resetAllNodeScanners();
  } else {
    addLog('warn', '环境校验：宿主非真实 Linux VPS 环境，启动沙盒高真度仿真界面。');
    generateMockData();
  }

  app.get('/api/vps-ip', (req, res) => {
    res.json({ ip: vpsPublicIP });
  });

  app.get('/api/config', (req, res) => {
    res.json(config);
  });

  app.post('/api/config', (req, res) => {
    const newConfig = req.body;
    if (newConfig && typeof newConfig.ipCount === 'number') {
      config = { ...config, ...newConfig };
      saveConfigToSystem();

      addLog('info', `用户发起全局重构! 新配置: ${config.ipCount} 节点, ${config.country} 国家, ${config.ipVersion} 协议`);
      
      if (isRealVPS()) {
        buildSingBoxConfig();
        restartSingBox();
        resetAllNodeScanners();
      } else {
        proxies = Array.from({ length: config.ipCount }).map((_, idx) => ({
          id: idx + 1,
          port: config.startPort + idx,
          name: `warp-${idx + 1}`,
          status: 'deploying',
          ip: '...',
          ipVersion: config.ipVersion === 'both' ? 'v4' : config.ipVersion,
          countryCode: 'US',
          countryName: 'Deploying...',
          latencyMs: 0,
          fraudScore: 0,
          lastChecked: '...'
        }));
        setTimeout(() => {
          generateMockData();
          addLog('success', `沙盒：应用成功，已虚拟映射 ${config.ipCount} 个洁净节点。`);
        }, 1000);
      }

      res.json({ success: true, config });
    } else {
      res.status(400).json({ error: 'Invalid config payload' });
    }
  });

  app.get('/api/proxies', (req, res) => {
    res.json(proxies);
  });

  app.post('/api/proxies/refresh/:id', (req, res) => {
    const id = parseInt(req.params.id);
    const node = proxies.find(p => p.id === id);
    if (!node) return res.status(404).json({ error: 'Node not found' });

    addLog('info', `热重洗：收到对节点 #${id} 的手动换 IP 请求...`);
    node.status = 'rebuilding';

    if (isRealVPS()) {
      registerWarpNode(id);
      buildSingBoxConfig();
      reloadSingBox();
      setTimeout(async () => {
        await scanSingleNode(id);
      }, 1000);
    } else {
      setTimeout(() => {
        const cnList = [
          { code: 'US', name: '美国 (United States)' },
          { code: 'JP', name: '日本 (Japan)' },
          { code: 'SG', name: '新加坡 (Singapore)' },
          { code: 'HK', name: '香港 (Hong Kong)' }
        ];
        const country = config.country === 'ALL'
          ? cnList[Math.floor(Math.random() * cnList.length)]
          : cnList.find(c => c.code === config.country) || cnList[0];
        
        node.ip = config.ipVersion === 'v6'
          ? `2606:4700:110:8751:1111:ffaa:2:${id}`
          : `104.28.188.${Math.floor(Math.random() * 253) + 1}`;
        node.countryCode = country.code;
        node.countryName = country.name;
        node.latencyMs = 15;
        node.fraudScore = 2; // ultra pristine
        node.status = 'active';
        node.lastChecked = new Date().toLocaleTimeString('zh-CN', { hour12: false });
        addLog('success', `沙盒：节点 #${id} 手动刷新换 IP 成功: ${node.ip}`);
      }, 1000);
    }

    res.json({ success: true, node });
  });

  app.get('/api/logs', (req, res) => {
    res.json(logs);
  });

  app.get('/api/debug-log/download', (req, res) => {
    const logPath = path.join(BASE_DIR, 'runtime-debug.log');
    const localLogPath = path.join(process.cwd(), 'runtime-debug.log');
    
    let activePath = fs.existsSync(logPath) ? logPath : (fs.existsSync(localLogPath) ? localLogPath : '');
    if (activePath) {
      res.download(activePath, 'runtime-debug.log');
    } else {
      res.status(404).send('No logs found.');
    }
  });

  app.post('/api/debug-log/clear', (req, res) => {
    const logPath = path.join(BASE_DIR, 'runtime-debug.log');
    const localLogPath = path.join(process.cwd(), 'runtime-debug.log');
    try {
      const clearMsg = `[${new Date().toISOString()}] [SYSTEM] Logs cleared by user.\n`;
      if (fs.existsSync(logPath)) fs.writeFileSync(logPath, clearMsg, 'utf-8');
      if (fs.existsSync(localLogPath)) fs.writeFileSync(localLogPath, clearMsg, 'utf-8');
      logs = [];
      addLog('success', '✔ 网页控制台与持久化日志已被成功清空。');
      res.json({ success: true });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // Vite integration
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const PORT = process.env.PORT ? parseInt(process.env.PORT) : (process.env.NODE_ENV === 'production' ? 59418 : 3000);

  app.listen(PORT, "0.0.0.0", () => {
    addLog('success', `==========================================================`);
    addLog('success', `✔ 极致轻量级 Sing-Box 物理矩阵净化面板正在运行中！`);
    addLog('success', `✔ 网页后台/Web URL: http://您的服务器公网IP:${PORT}`);
    addLog('success', `==========================================================`);
  });
}

startApplication().catch(err => {
  console.error("FATAL ERROR STARTING APPLICATION:", err);
});
