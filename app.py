#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Proxy Tool Ultimate & IPv6 Manager - Fusion Edition v34.0
Consolidated UI: 2 Tabs Architecture (Tab 1: Native Engine / Tab 2: Forwarder Tunnel Hub)
Realtime Auto-Check on Creation & Boosted Tab 1 Check Speed.
Full State Persistence & Engineered DOM Copy All Algorithms.
Optimized for Execution inside Python /venv/ Environments.
"""
import os
import sys
import socket
import threading
import base64
import random
import time
import requests
import json
import shutil
import hashlib
import string
import psutil
import subprocess
import ipaddress
from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
app.secret_key = "hproxy_ultimate_fusion_secret_key_2026"

# --- SYSTEM SETTINGS & PERSISTENCE PATHS ---
CONF_PATH = os.environ.get("CONF_PATH", "/etc/3proxy/3proxy.cfg")
BIN_PATH = os.environ.get("BIN_PATH", "/usr/bin/3proxy")
SAVE_DATA_PATH = os.environ.get("SAVE_DATA_PATH", "config_save.json")          # Cấu hình & Trạng thái mạng gốc IPv6
JSON_STATE_FILE = os.environ.get("JSON_STATE_FILE", "forwarder_state.json")      # Cấu hình & Trạng thái Forwarder Tunnel
LOG_FILE = os.environ.get("LOG_FILE", "system_activity.log")             # Nhật ký hoạt động toàn diện của ứng dụng

ADMIN_USER = "admin"
ADMIN_PASS = "123"

# --- CONFIG NET ENGINE ---
REQUEST_TIMEOUT = 3                          # Giảm timeout xuống 3s để tăng tốc độ quét mạng gốc
LOCAL_PORT_START = 5500
MAX_WORKERS_TAB2 = 500
SPEED_URL = "https://httpbin.org/stream-bytes/102400"
IP_DISCOVERY_INTERVAL = 20
TIER1_IP_APIS = ["https://api64.ipify.org?format=json", "https://api.ipify.org", "https://ipv4.icanhazip.com/"]
COUNTRY_APIS = ["http://ip-api.com/json/{}", "https://ipwhois.app/json/{}"]

# --- GLOBAL RUNTIME STATES ---
auto_rotate_active = False
rotate_interval = 5
connection_rotate_active = False
public_ip_watcher_active = True
last_discovered_ipv4 = ""
last_discovered_ipv6_prefix = ""
TAB1_BEGIN, TAB1_END = "# BEGIN TAB1\n", "# END TAB1\n"
IPV6_GRACE_SECONDS = 180
pending_ipv6_cleanup = []
cleanup_lock = Lock()

FORWARDERS_RUNNING = {}  # local_port -> socket server
FORWARDER_LOCK = threading.Lock()
SAVED_FORWARDERS = []    # Mảng lưu trạng thái Forwarder Tunnel

# --- ADVANCED WRITABLE LOGGING SYSTEM ---
def write_sys_log(msg, type="INFO"):
    tm = time.strftime("%Y-%m-%d %H:%M:%S")
    formatted_msg = f"[{tm}] [{type}] {msg}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(formatted_msg)

def read_sys_logs(lines_count=30):
    if not os.path.exists(LOG_FILE):
        return "> Hệ thống sẵn sàng hoạt động..."
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
            return "".join(lines[-lines_count:])
    except:
        return "> Lỗi đọc file nhật ký."

# --- PERSISTENCE STATE UTILS ---
def save_user_config(data):
    try:
        with open(SAVE_DATA_PATH, "w", encoding='utf-8') as f:
            json.dump(data, f, indent=4)
        write_sys_log("Đã lưu cấu hình mạng IPv6 gốc xuống đĩa thành công.")
    except Exception as e:
        write_sys_log(f"Lỗi ghi cấu hình mạng gốc: {e}", "ERROR")

def load_user_config():
    if os.path.exists(SAVE_DATA_PATH):
        try:
            with open(SAVE_DATA_PATH, "r", encoding='utf-8') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_forwarders_state():
    try:
        with open(JSON_STATE_FILE, 'w', encoding='utf-8') as f:
            state_to_save = [{
                'original': item['original'],
                'local': item['local'],
                'ip': item['ip'],
                'status': item['status'],
                'ping_ms': item['ping_ms']
            } for item in SAVED_FORWARDERS]
            json.dump(state_to_save, f, indent=4)
    except Exception as e:
        write_sys_log(f"Lỗi lưu trạng thái Forwarder Tunnel: {e}", "ERROR")

def load_forwarders_state():
    global SAVED_FORWARDERS
    if os.path.exists(JSON_STATE_FILE):
        try:
            with open(JSON_STATE_FILE, 'r', encoding='utf-8') as f:
                SAVED_FORWARDERS = json.load(f)
            restart_saved_forwarders(silent=True)
            write_sys_log(f"Đã nạp thành công {len(SAVED_FORWARDERS)} luồng Forwarder từ cơ sở dữ liệu.")
        except Exception as e:
            write_sys_log(f"Lỗi nạp trạng thái Forwarder: {e}", "ERROR")
            SAVED_FORWARDERS = []
    else:
        SAVED_FORWARDERS = []

# --- NET UTILS ---
def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def normalize_ipv6_prefix(value):
    value = (value or "").strip()
    if not value:
        return ""
    try:
        if "/" in value:
            network = ipaddress.IPv6Network(value, strict=False)
            parts = network.network_address.exploded.split(":")[:4]
        else:
            addr = ipaddress.IPv6Address(value)
            parts = addr.exploded.split(":")[:4]
        return ":".join(part.lstrip("0") or "0" for part in parts)
    except Exception:
        parts = value.split(":")[:4]
        return ":".join(parts) if len(parts) == 4 else value

def detect_default_iface():
    for cmd in (
        "ip -4 route show default 2>/dev/null | awk 'NR==1{print $5}'",
        "ip -6 route show default 2>/dev/null | awk 'NR==1{print $5}'",
        "route -n get default 2>/dev/null | awk '/interface:/{print $2}'",
    ):
        iface = subprocess.getoutput(cmd).strip().split("\n")[0]
        if iface:
            return iface
    return "eth0"

def detect_ipv6_prefix(iface=None):
    iface_filter = f" dev {iface}" if iface else ""
    commands = [
        f"ip -6 addr show{iface_filter} scope global 2>/dev/null | awk '/inet6/ && $2 !~ /^fe80/ {{print $2; exit}}'",
        "ifconfig 2>/dev/null | awk '/inet6 / && $2 !~ /^fe80/ {print $2; exit}'",
    ]
    for cmd in commands:
        raw = subprocess.getoutput(cmd).strip().split("\n")[0]
        prefix = normalize_ipv6_prefix(raw)
        if prefix:
            return prefix
    return ""

def fetch_public_ip(version=None):
    urls = {
        4: ["https://api.ipify.org", "https://ipv4.icanhazip.com/", "https://ifconfig.me/ip"],
        6: ["https://api64.ipify.org", "https://ipv6.icanhazip.com/"],
        None: ["https://api.ipify.org", "https://api64.ipify.org", "https://ifconfig.me/ip"],
    }.get(version, [])
    for url in urls:
        try:
            ip = requests.get(url, timeout=2, verify=False).text.strip()
            if not ip:
                continue
            parsed = ipaddress.ip_address(ip)
            if version and parsed.version != version:
                continue
            return ip
        except Exception:
            continue
    return ""

def get_sys_info():
    iface = detect_default_iface()
    prefix = detect_ipv6_prefix(iface)
    host_ip = fetch_public_ip(4) or subprocess.getoutput("hostname -I | awk '{print $1}'").strip()
    return iface, prefix, host_ip

def sync_detected_network(force=False):
    global last_discovered_ipv4, last_discovered_ipv6_prefix
    iface, prefix, host_ip = get_sys_info()
    saved = load_user_config()
    changed = force
    if host_ip and host_ip != saved.get("host_ip"):
        saved["host_ip"] = host_ip
        last_discovered_ipv4 = host_ip
        changed = True
    if iface and iface != saved.get("iface"):
        saved["iface"] = iface
        changed = True
    if prefix and prefix != saved.get("prefix"):
        saved["prefix"] = prefix
        last_discovered_ipv6_prefix = prefix
        changed = True
    if changed:
        save_user_config(saved)
        write_sys_log(f"Đồng bộ IP tự động: IPv4={host_ip or '-'} | IPv6 prefix={prefix or '-'} | iface={iface}")
    return {"iface": iface, "prefix": prefix, "host_ip": host_ip, "changed": changed}

def public_ip_watcher_loop():
    while True:
        if public_ip_watcher_active:
            try:
                sync_detected_network(force=False)
            except Exception as e:
                write_sys_log(f"Lỗi bộ theo dõi đổi IP: {e}", "WARN")
        time.sleep(IP_DISCOVERY_INTERVAL)

def discover_proxy_check_host(port):
    saved = load_user_config()
    bind_ip = (saved.get("bind_ip") or "").strip()
    candidates = []
    if bind_ip and bind_ip not in ("0.0.0.0", "::"):
        candidates.append(bind_ip)
    host_ip = (saved.get("host_ip") or "").strip()
    if host_ip:
        candidates.append(host_ip)
    iface_ip = subprocess.getoutput("hostname -I | awk '{print $1}'").strip()
    if iface_ip:
        candidates.append(iface_ip)
    candidates.extend(["127.0.0.1", "localhost"])

    tried = set()
    for host in candidates:
        if not host or host in tried:
            continue
        tried.add(host)
        try:
            with socket.create_connection((host, int(port)), timeout=0.5):
                return host
        except:
            continue
    return "127.0.0.1"

def gen_ipv6(prefix):
    return f"{prefix}:{random.getrandbits(16):x}:{random.getrandbits(16):x}:{random.getrandbits(16):x}:{random.getrandbits(16):x}"

def is_3proxy_running():
    for p in psutil.process_iter(['name']):
        if "3proxy" in (p.info.get('name') or ""):
            return True
    return False

def ensure_3proxy_running():
    if not os.path.exists(CONF_PATH):
        return False
    if is_3proxy_running():
        return True
    bin_path = resolve_3proxy_bin()
    try:
        os.system(f"{bin_path} {CONF_PATH} > /dev/null 2>&1")
    except:
        return False
    return is_3proxy_running()

def resolve_3proxy_bin():
    for candidate in (BIN_PATH, "/usr/local/bin/3proxy", shutil.which("3proxy")):
        if candidate and os.path.exists(candidate):
            return candidate
    return BIN_PATH

def run_shell_fallback(commands):
    for cmd in commands:
        if os.system(cmd + " > /dev/null 2>&1") == 0:
            return True
    return False

def add_ipv6_addr(iface, ipv6):
    return run_shell_fallback([f"ip -6 addr add {ipv6}/64 dev {iface}", f"/sbin/ip -6 addr add {ipv6}/64 dev {iface}"])

def del_ipv6_addr(iface, ipv6):
    return run_shell_fallback([f"ip -6 addr del {ipv6}/64 dev {iface}", f"/sbin/ip -6 addr del {ipv6}/64 dev {iface}"])

def flush_ipv6_addr(iface):
    return run_shell_fallback([f"ip -6 addr flush dev {iface} scope global", f"/sbin/ip -6 addr flush dev {iface} scope global"])

# --- CLEANUP EXPIRING IPV6 ENGINE ---
def schedule_ipv6_cleanup(iface, ipv6):
    if not iface or not ipv6:
        return
    with cleanup_lock:
        pending_ipv6_cleanup.append({
            "iface": iface,
            "ipv6": ipv6,
            "delete_after": time.time() + IPV6_GRACE_SECONDS
        })

def cleanup_expired_ipv6():
    now = time.time()
    remain = []
    with cleanup_lock:
        for item in pending_ipv6_cleanup:
            if item["delete_after"] > now:
                remain.append(item)
                continue
            del_ipv6_addr(item['iface'], item['ipv6'])
        pending_ipv6_cleanup[:] = remain

# --- INTERNAL ROTATION ENGINE ---
def rotate_all_internal():
    s = load_user_config()
    iface, prefix = s.get('iface', 'eth0'), s.get('prefix', '')
    if not os.path.exists(CONF_PATH) or not prefix:
        return 0
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        lines = f.readlines()
    new_lines, count = [], 0
    for l in lines:
        if "proxy -6" in l and "-e" in l:
            old_ip = l.split("-e")[1].strip()
            if old_ip:
                schedule_ipv6_cleanup(iface, old_ip)
            ip = gen_ipv6(prefix)
            if not add_ipv6_addr(iface, ip):
                continue
            new_lines.append(l.split("-e")[0] + f"-e{ip}\n")
            count += 1
        else:
            new_lines.append(l)
    with open(CONF_PATH, "w", encoding="utf-8") as f:
        f.writelines(new_lines)
    os.system("pkill -USR1 3proxy")
    return count

def auto_rotate_loop():
    global auto_rotate_active, rotate_interval, connection_rotate_active
    last_rotate = 0
    while True:
        ensure_3proxy_running()
        cleanup_expired_ipv6()
        if connection_rotate_active:
            rotate_all_internal()
            time.sleep(1)
            continue
        if auto_rotate_active:
            now = time.time()
            if now - last_rotate >= max(1, rotate_interval) * 60:
                rotate_all_internal()
                last_rotate = now
        time.sleep(1)

# --- FORWARDER CORE PIPING & AUTH ---
def parse_upstream(proxy_input):
    parts = proxy_input.split(":")
    if len(parts) == 4:
        return (parts[0], int(parts[1]), parts[2], parts[3])
    elif len(parts) == 2:
        return (parts[0], int(parts[1]), "", "")
    return None

def pipe(src, dst):
    def run(s_in, s_out):
        try:
            while True:
                data = s_in.recv(65535)
                if not data:
                    break
                s_out.sendall(data)
        except:
            pass
        finally:
            try:
                s_in.close()
                s_out.close()
            except:
                pass
    threading.Thread(target=run, args=(src,dst), daemon=True).start()
    threading.Thread(target=run, args=(dst,src), daemon=True).start()

def inject_proxy_auth(raw_request, auth_string):
    try:
        if raw_request.startswith(b'CONNECT'):
            return raw_request.replace(b'\r\n\r\n', f'\r\nProxy-Authorization: Basic {auth_string}\r\n\r\n'.encode())
        header = raw_request.decode(errors="ignore")
        lines = header.split("\r\n")
        new_lines = []
        injected = False
        for l in lines:
            new_lines.append(l)
            if l.lower().startswith("host:") and not injected:
                new_lines.append(f"Proxy-Authorization: Basic {auth_string}")
                injected = True
        return ("\r\n".join(new_lines)).encode()
    except:
        return raw_request

def handle_forwarder_client(client_socket, upstream_config):
    remote_host, remote_port, user, pwd = upstream_config
    proxy_sock = None
    try:
        proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy_sock.settimeout(10)
        proxy_sock.connect((remote_host, remote_port))
        req = client_socket.recv(65535)
        if user and pwd:
            auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
            req = inject_proxy_auth(req, auth)
        proxy_sock.sendall(req)
        pipe(proxy_sock, client_socket)
    except:
        try:
            client_socket.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        except:
            pass
        finally:
            try:
                if proxy_sock:
                    proxy_sock.close()
                client_socket.close()
            except:
                pass

def start_http_forwarder(local_port, upstream_config, listen_ip="0.0.0.0"):
    def server_thread():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with FORWARDER_LOCK:
            FORWARDERS_RUNNING[local_port] = srv
        try:
            srv.bind((listen_ip, local_port))
            srv.listen(200)
            srv.settimeout(0.5)
            while local_port in FORWARDERS_RUNNING:
                try:
                    client, addr = srv.accept()
                    threading.Thread(target=handle_forwarder_client, args=(client, upstream_config), daemon=True).start()
                except:
                    continue
        finally:
            with FORWARDER_LOCK:
                if local_port in FORWARDERS_RUNNING:
                    del FORWARDERS_RUNNING[local_port]
    threading.Thread(target=server_thread, daemon=True).start()

def stop_all_forwarders():
    with FORWARDER_LOCK:
        count = len(FORWARDERS_RUNNING)
        for port in list(FORWARDERS_RUNNING.keys()):
            try:
                FORWARDERS_RUNNING.pop(port).close()
            except:
                pass
        return count

def restart_saved_forwarders(silent=False):
    count = stop_all_forwarders()
    iplan = get_local_ip()
    with FORWARDER_LOCK:
        for idx, f in enumerate(SAVED_FORWARDERS):
            upstream = parse_upstream(f["original"])
            if upstream:
                new_local_port = LOCAL_PORT_START + idx
                start_http_forwarder(new_local_port, upstream, listen_ip="0.0.0.0")
                open_firewall_port(new_local_port)
                f["local"] = f"{iplan}:{new_local_port}"
    if not silent:
        save_forwarders_state()
    return len(SAVED_FORWARDERS), count

# --- INTEGRATED REALTIME CHECKER ENGINE ---
def requests_proxies_for(proxy_str):
    s = proxy_str.strip()
    parts = s.split(":")
    if len(parts) == 2:
        host, port, auth = parts[0], parts[1], ""
    elif len(parts) == 4:
        host, port, user, pwd, auth = parts[0], parts[1], parts[2], parts[3], f"{parts[2]}:{parts[3]}@"
    else:
        return None
    return {"http": f"http://{auth}{host}:{port}", "https": f"http://{auth}{host}:{port}"}

def check_single_proxy(proxy_raw, full_check=False):
    proxy_raw = proxy_raw.strip()
    proxies = requests_proxies_for(proxy_raw)
    ip, ping = None, None
    try:
        api = random.choice(TIER1_IP_APIS)
        t0 = time.perf_counter()
        r = requests.get(api, proxies=proxies, timeout=REQUEST_TIMEOUT, verify=False)
        ping = round((time.perf_counter() - t0) * 1000, 2)
        if r.ok and r.text.strip():
            ip = r.json().get("ip", "").strip() if "json" in (r.headers.get("content-type") or "") else r.text.strip()
    except:
        pass

    if not ip:
        return {"status": "DIE", "original": proxy_raw, "local": "", "ip": "", "country": "", "speed_kbps": None, "ping_ms": None}

    country, speed = None, None
    if full_check:
        apis = COUNTRY_APIS.copy()
        random.shuffle(apis)
        for api in apis:
            try:
                r = requests.get(api.format(ip), proxies=proxies, timeout=REQUEST_TIMEOUT, verify=False)
                if r.ok:
                    j = r.json()
                    country = j.get("country") or j.get("countryCode") or j.get("country_name") or j.get("country_code")
                    if country:
                        break
            except:
                continue
    return {"status": "LIVE", "original": proxy_raw, "local": "", "ip": ip, "country": country, "speed_kbps": None, "ping_ms": ping}

def process_proxy_batch_forwarder(raw_proxy_text, is_local_ip):
    global SAVED_FORWARDERS
    lines = [l.strip() for l in raw_proxy_text.strip().split("\n") if l.strip()]
    new_forwarders = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS_TAB2) as executor:
        future_to_proxy = {executor.submit(check_single_proxy, proxy, False): proxy for proxy in lines}
        for future in future_to_proxy:
            proxy_input = future_to_proxy[future]
            try:
                result = future.result()
            except:
                result = {"status": "DIE", "original": proxy_input, "local": "", "ip": "", "country": "", "speed_kbps": None, "ping_ms": None}
            new_forwarders.append({
                "original": proxy_input, "local": "", "ip": result["ip"] or "-", "status": result["status"], "ping_ms": result["ping_ms"]
            })
    with FORWARDER_LOCK:
        SAVED_FORWARDERS.extend(new_forwarders)
    restart_saved_forwarders()
    return SAVED_FORWARDERS

# --- FIREWALL & PORT EXPOSURE UTILS ---
def command_exists(name):
    return bool(shutil.which(name))

def run_quiet(cmd):
    try:
        return subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8).returncode == 0
    except Exception:
        return False

def open_firewall_port(port, proto="tcp"):
    try:
        port = int(port)
    except Exception:
        return False
    commands = []
    if command_exists("ufw"):
        commands.append(f"ufw allow {port}/{proto}")
    if command_exists("firewall-cmd"):
        commands.extend([
            f"firewall-cmd --permanent --add-port={port}/{proto}",
            "firewall-cmd --reload",
        ])
    if command_exists("iptables"):
        commands.append(f"iptables -C INPUT -p {proto} --dport {port} -j ACCEPT || iptables -I INPUT -p {proto} --dport {port} -j ACCEPT")
    ok = False
    for cmd in commands:
        ok = run_quiet(cmd) or ok
    return ok

def open_firewall_range(start_port, count):
    opened = 0
    try:
        start_port, count = int(start_port), int(count)
    except Exception:
        return 0
    if count <= 0:
        return 0
    end_port = start_port + count - 1
    batched = []
    if command_exists("ufw"):
        batched.append(f"ufw allow {start_port}:{end_port}/tcp")
    if command_exists("firewall-cmd"):
        batched.extend([f"firewall-cmd --permanent --add-port={start_port}-{end_port}/tcp", "firewall-cmd --reload"])
    if command_exists("iptables"):
        batched.append(f"iptables -C INPUT -p tcp --match multiport --dports {start_port}:{end_port} -j ACCEPT || iptables -I INPUT -p tcp --match multiport --dports {start_port}:{end_port} -j ACCEPT")
    for cmd in batched:
        if run_quiet(cmd):
            opened = count
    if not batched:
        write_sys_log("Không phát hiện ufw/firewalld/iptables; bỏ qua mở tường lửa tự động.", "WARN")
    elif opened:
        write_sys_log(f"Đã yêu cầu mở tường lửa TCP {start_port}-{end_port}.")
    return opened

# --- SECURITY SYSTEM CONTROL ---
@app.before_request
def require_login():
    if 'logged_in' not in session and request.endpoint not in ['login', 'static']:
        return redirect(url_for('login'))
    if not FORWARDERS_RUNNING and SAVED_FORWARDERS and request.endpoint not in ['login', 'static']:
        restart_saved_forwarders(silent=True)

@app.route('/login', methods=['GET', 'POST'])
def login():
    err = False
    if request.method == 'POST':
        if request.form.get('username') == ADMIN_USER and request.form.get('password') == ADMIN_PASS:
            session['logged_in'] = True
            return redirect(url_for('index'))
        err = True
    return render_template_string(LOGIN_HTML, error=err)

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/')
def index():
    iface, prefix, host_ip = get_sys_info()
    return render_template_string(HTML_DASHBOARD, iface=iface, prefix=prefix, host_ip=host_ip, saved=load_user_config())

# --- NATIVE IPV6 PROXY APIS ---
@app.route('/api/deploy', methods=['POST'])
def deploy():
    try:
        d = request.json
        detected = sync_detected_network(force=True)
        if detected.get('host_ip'):
            d['host_ip'] = detected['host_ip']
        if detected.get('iface') and not d.get('iface'):
            d['iface'] = detected['iface']
        if detected.get('prefix'):
            d['prefix'] = detected['prefix']
        save_user_config(d)
        iface, prefix, auth, bind = d['iface'], d['prefix'], d['auth'], d.get('bind_ip', '0.0.0.0')
        cfg = []
        flush_ipv6_addr(iface)

        for i in range(int(d['count'])):
            port = int(d['portStart']) + i
            ip = None
            for _ in range(3):
                trial = gen_ipv6(prefix)
                if add_ipv6_addr(iface, trial):
                    ip = trial
                    break
            if not ip:
                continue
            cfg.append(f"proxy -6 -n -a -p{port} -i{bind} -e{ip}\n")

        auth_part = f"auth strong\\nusers {auth.split(':')[0]}:CL:{auth.split(':')[1]}\\nallow {auth.split(':')[0]}" if (auth and ":" in auth) else "auth none\\nallow * *"
        full = f"daemon\\nmaxconn 50000\\nnserver 1.1.1.1\\nstacksize 65536\\nflush\\n{auth_part}\\n{TAB1_BEGIN}{''.join(cfg)}{TAB1_END}"
        with open(CONF_PATH, "w", encoding="utf-8") as f:
            f.write(full.replace("\\n", "\n"))
        os.system("pkill -9 3proxy > /dev/null 2>&1")
        ensure_3proxy_running()
        open_firewall_range(int(d['portStart']), len(cfg))
        write_sys_log(f"Triển khai dải proxy gốc: Cấp phát thành công {len(cfg)}/{d['count']} cổng IPv6.")
        return jsonify({"message": f"✅ Triển khai hệ thống IPv6 gốc thành công ({len(cfg)} cổng)!", "detected": detected})
    except Exception as e:
        write_sys_log(f"Lỗi triển khai cấu hình gốc: {e}", "ERROR")
        return jsonify({"message": f"❌ Deploy lỗi: {e}"}), 500

@app.route('/api/list')
def api_list():
    t1 = []
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            for l in f:
                if "proxy -6" in l:
                    p = l.split("-p")[1].split()[0]
                    ex = l.split("-e")[1].strip() if "-e" in l else "---"
                    t1.append({"port": p, "exit": ex})
    return jsonify({"proxies_tab1": t1})

@app.route('/api/check/<int:port>')
def check_proxy(port):
    auth = ""
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            content = f.read()
            if "users " in content:
                try:
                    u_p = content.split("users ")[1].split(":")[0] + ":" + content.split(":CL:")[1].split()[0]
                    auth = f"{u_p}@"
                except:
                    pass
    proxy_host = discover_proxy_check_host(port)
    proxy_url = f"http://{auth}{proxy_host}:{port}"
    for url in TIER1_IP_APIS:
        try:
            r = requests.get(url, proxies={"http": proxy_url, "https": proxy_url}, timeout=2) # Tối ưu hóa timeout mạng gốc để check siêu tốc
            ip = r.json().get("ip", "").strip() if "json" in (r.headers.get("content-type") or "") else r.text.strip()
            if ip and ":" in ip:
                return jsonify({"status": "live", "ip": ip})
        except:
            continue
    return jsonify({"status": "dead"})

@app.route('/api/rotate_all')
def api_rotate_all():
    write_sys_log("Kích hoạt lệnh xoay toàn bộ IP của hệ thống mạng gốc.")
    return jsonify({"count": rotate_all_internal()})

@app.route('/api/rotate/<int:port>')
def rotate_single(port):
    try:
        s = load_user_config()
        iface, prefix = s.get('iface', 'eth0'), s.get('prefix', '')
        if not prefix or not os.path.exists(CONF_PATH):
            return jsonify({"success": False})
        new = gen_ipv6(prefix)
        if not add_ipv6_addr(iface, new):
            return jsonify({"success": False, "error": "Lỗi add IPv6"})
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
        new_lines, found = [], False
        for l in lines:
            if f"-p{port}" in l and "-e" in l:
                old_ip = l.split("-e")[1].strip()
                schedule_ipv6_cleanup(iface, old_ip)
                new_lines.append(l.split("-e")[0] + f"-e{new}\n")
                found = True
            else:
                new_lines.append(l)
        if found:
            with open(CONF_PATH, "w", encoding="utf-8") as f:
                f.writelines(new_lines)
            os.system("pkill -USR1 3proxy")
            write_sys_log(f"Đã xoay đơn lẻ đơn vị cổng gốc {port} ➔ {new}")
        return jsonify({"success": found, "ip": new if found else None})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/api/delete/<int:port>')
def delete_single(port):
    try:
        s = load_user_config()
        iface = s.get('iface', 'eth0')
        if not os.path.exists(CONF_PATH):
            return jsonify({"success": False})
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
        kept, removed = [], False
        for l in lines:
            if f"-p{port}" in l and "proxy -6" in l:
                if "-e" in l:
                    del_ipv6_addr(iface, l.split("-e")[1].strip())
                removed = True
                continue
            kept.append(l)
        if removed:
            with open(CONF_PATH, "w", encoding="utf-8") as f:
                f.writelines(kept)
            os.system("pkill -USR1 3proxy")
            write_sys_log(f"Đã hủy bỏ cổng proxy gốc: {port}")
        return jsonify({"success": removed})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/api/flush')
def api_flush():
    try:
        s = load_user_config()
        flush_ipv6_addr(s.get('iface', 'eth0'))
        os.system("pkill -9 3proxy > /dev/null 2>&1")
        if os.path.exists(CONF_PATH):
            os.remove(CONF_PATH)
        write_sys_log("Xóa sạch toàn bộ cấu hình 3proxy mạng gốc.")
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/api/status')
def api_status():
    st = {"running": is_3proxy_running(), "cpu": psutil.cpu_percent(), "ram": round(psutil.virtual_memory().used / 1024 / 1024)}
    pc = 0
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            pc = sum(1 for l in f if "proxy -6" in l)
    st["port_count"] = pc
    st["logs"] = read_sys_logs(20)
    return jsonify(st)

@app.route('/api/install_3proxy', methods=['POST'])
def install_3proxy():
    try:
        write_sys_log("Khởi chạy quy trình cài đặt 3Proxy tự động đa Linux/Docker.")
        commands = [
            "mkdir -p /etc/3proxy/logs",
            "if command -v apt-get >/dev/null 2>&1; then apt-get update -y && apt-get install -y 3proxy iproute2 iptables curl wget ca-certificates; fi",
            "if command -v dnf >/dev/null 2>&1; then dnf install -y 3proxy iproute iptables curl wget ca-certificates || true; fi",
            "if command -v yum >/dev/null 2>&1; then yum install -y epel-release || true; yum install -y 3proxy iproute iptables curl wget ca-certificates || true; fi",
            "if command -v apk >/dev/null 2>&1; then apk add --no-cache 3proxy iproute2 iptables curl wget ca-certificates; fi",
            "if ! command -v 3proxy >/dev/null 2>&1; then wget -q https://github.com/3proxy/3proxy/releases/download/0.9.4/3proxy-0.9.4.x86_64.deb -O /tmp/3proxy.deb && (dpkg -i /tmp/3proxy.deb || apt-get -f install -y); fi",
            "if command -v 3proxy >/dev/null 2>&1; then cp $(command -v 3proxy) /usr/local/bin/3proxy 2>/dev/null || true; chmod +x /usr/local/bin/3proxy 2>/dev/null || true; fi",
        ]
        for cmd in commands:
            subprocess.run(cmd, shell=True, check=False)
        if not shutil.which("3proxy") and not os.path.exists(BIN_PATH) and not os.path.exists("/usr/local/bin/3proxy"):
            raise RuntimeError("Chưa tìm thấy binary 3proxy sau khi cài. Hãy chạy Dockerfile hoặc cài gói 3proxy thủ công theo README.")
        ensure_3proxy_running()
        return jsonify({"message": "✅ Cài đặt/kiểm tra 3Proxy hoàn tất! Có thể chạy trên Docker hoặc Linux phổ biến."})
    except Exception as e:
        write_sys_log(f"Lỗi cài đặt 3Proxy: {e}", "ERROR")
        return jsonify({"message": f"❌ Lỗi cài đặt: {str(e)}"}), 500

@app.route('/api/system_info')
def api_system_info():
    return jsonify(sync_detected_network(force=True))

@app.route('/api/auto_rotate/toggle', methods=['POST'])
def toggle_auto_rotate():
    global auto_rotate_active, rotate_interval, connection_rotate_active
    d = request.json
    auto_rotate_active, rotate_interval = d['active'], int(d['interval'])
    if auto_rotate_active:
        connection_rotate_active = False
    saved = load_user_config()
    saved.update({"autoRotateActive": auto_rotate_active, "autoDelay": rotate_interval, "connectionRotateActive": connection_rotate_active})
    save_user_config(saved)
    return jsonify({"success": True, "message": f"Tự động xoay {'BẬT' if auto_rotate_active else 'TẮT'}"})

@app.route('/api/connection_rotate/toggle', methods=['POST'])
def toggle_connection_rotate():
    global connection_rotate_active, auto_rotate_active
    connection_rotate_active = bool(request.json.get('active', False))
    if connection_rotate_active:
        auto_rotate_active = False
        rotate_all_internal()
    saved = load_user_config()
    saved.update({"connectionRotateActive": connection_rotate_active, "autoRotateActive": auto_rotate_active})
    save_user_config(saved)
    return jsonify({"success": True, "message": f"Xoay theo từng kết nối mới {'BẬT' if connection_rotate_active else 'TẮT'}"})

# --- FORWARDER & CHECKER EXTENSION APIS ---
@app.route("/api/start_forwarders", methods=["POST"])
def api_start_forwarders():
    d = request.get_json(force=True)
    try:
        forwarders = process_proxy_batch_forwarder(d.get("proxies_raw", ""), d.get("is_local_ip", True))
        return jsonify({"ok": True, "forwarders": forwarders})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})

@app.route("/api/check_single_forwarder_status", methods=["POST"])
def api_check_single_forwarder_status():
    orig = request.get_json(force=True).get("original_proxy", "")
    res = check_single_proxy(orig, full_check=False)
    with FORWARDER_LOCK:
        for f in SAVED_FORWARDERS:
            if f["original"] == orig:
                f.update({"status": res["status"], "ip": res["ip"] or "-", "ping_ms": res["ping_ms"]})
                break
        save_forwarders_state()
    return jsonify({"status": res["status"], "ip": res["ip"] or "-", "ping_ms": res["ping_ms"]})

@app.route("/api/check_single", methods=["POST"])
def api_check_single():
    return jsonify(check_single_proxy(request.get_json(force=True).get("proxy", ""), full_check=True))

@app.route("/api/get_local_forwarders", methods=["GET"])
def api_get_local_forwarders():
    return jsonify({"ok": True, "forwarders": SAVED_FORWARDERS})

@app.route("/api/delete_forwarder", methods=["POST"])
def api_delete_forwarder():
    orig = request.get_json(force=True).get("original")
    global SAVED_FORWARDERS
    with FORWARDER_LOCK:
        SAVED_FORWARDERS = [f for f in SAVED_FORWARDERS if f["original"] != orig]
    restart_saved_forwarders()
    return jsonify({"ok": True})

@app.route("/api/delete_all_forwarders", methods=["POST"])
def api_delete_all_forwarders():
    cnt = stop_all_forwarders()
    global SAVED_FORWARDERS; SAVED_FORWARDERS = []
    save_forwarders_state()
    return jsonify({"ok": True, "stopped_count": cnt})

@app.route("/api/stop_all_forwarders_running", methods=["POST"])
def api_stop_all_forwarders_running():
    return jsonify({"ok": True, "stopped_count": stop_all_forwarders()})

@app.route("/api/restart_all_forwarders", methods=["POST"])
def api_restart_all_forwarders():
    started, stopped = restart_saved_forwarders()
    return jsonify({"ok": True, "started_count": started, "stopped_count": stopped})

# --- TEMPLATES UI SYSTEM ---
LOGIN_HTML = """
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PROXY MANAGER LOGIN</title>
    <style>
        body { font-family: 'Inter', sans-serif; background: #0b0e14; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; color: white; }
        .login-card { background: #151921; padding: 30px; border-radius: 16px; border: 1px solid #262c36; width: 300px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
        h2 { color: #3b82f6; margin-bottom: 20px; font-size: 1.2rem; letter-spacing: 2px; }
        input { width: 100%; padding: 12px; margin-bottom: 15px; border-radius: 8px; border: 1px solid #262c36; background: #000; color: #fff; box-sizing: border-box; }
        button { width: 100%; padding: 12px; border-radius: 8px; border: none; background: #3b82f6; color: #fff; font-weight: 700; cursor: pointer; }
        .error { color: #ef4444; font-size: 0.8rem; margin-bottom: 10px; }
    </style>
</head>
<body>
    <div class="login-card">
        <h2>PROXY MANAGER</h2>
        {% if error %}<div class="error">Sai tài khoản hoặc mật khẩu!</div>{% endif %}
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">ĐĂNG NHẬP</button>
        </form>
    </div>
</body>
</html>
"""

HTML_DASHBOARD = r"""
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PROXY MANAGER & FORWARDER</title>
    <link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css"/>
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
    <script src="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/js/bootstrap.min.js"></script>
    <style>
        :root { --bg: #070b12; --card: rgba(21,25,33,.92); --card-border: rgba(148,163,184,.16); --primary: #3b82f6; --success: #10b981; --danger: #ef4444; --warning: #f59e0b; --text-main: #e2e8f0; --text-dim: #94a3b8; --glass: rgba(15,23,42,.72); }
        * { scrollbar-width: thin; scrollbar-color: #334155 #020617; }
        body { background: radial-gradient(circle at top left, rgba(59,130,246,.18), transparent 28%), linear-gradient(135deg, #070b12 0%, #111827 100%); color: var(--text-main); font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; padding: 15px; min-height:100vh; }
        .card { background: var(--card); border: 1px solid var(--card-border); border-radius: 16px; padding: 16px; margin-bottom: 15px; box-shadow: 0 18px 40px rgba(0,0,0,.26); backdrop-filter: blur(10px); transition: transform .18s ease, border-color .18s ease, box-shadow .18s ease; }
        .card:hover { transform: translateY(-1px); border-color: rgba(59,130,246,.32); box-shadow: 0 22px 46px rgba(0,0,0,.32); }
        h3 { font-size: 0.88rem; text-transform: uppercase; color: var(--primary); border-bottom: 1px solid var(--card-border); padding-bottom: 9px; margin-bottom: 13px; font-weight: 800; letter-spacing:.03em; }
        label { color: #cbd5e1; font-size:.78rem; font-weight:700; }
        input, select, textarea { width: 100%; padding: 9px 12px; background: rgba(2,6,23,.9); border: 1px solid var(--card-border); color: #fff; border-radius: 10px; font-size: 0.85rem; box-sizing: border-box; outline:none; transition: border-color .18s, box-shadow .18s, background .18s; }
        input:focus, select:focus, textarea:focus { border-color: var(--primary); box-shadow: 0 0 0 3px rgba(59,130,246,.16); background:#020617; }
        .btn, .btn-sm, .btn-direct { font-weight: 700; font-size: 0.75rem; border-radius: 10px; padding: 7px 12px; transition: transform .16s ease, filter .16s ease, box-shadow .16s ease; }
        .btn:hover, .btn-direct:hover { transform: translateY(-1px); filter: brightness(1.08); box-shadow: 0 8px 18px rgba(0,0,0,.25); }
        .table-wrap { max-height: 520px; overflow-y: auto; background: rgba(2,6,23,.8); border: 1px solid var(--card-border); border-radius: 12px; }
        table { width: 100%; border-collapse: collapse; }
        th { background: #111827; color: var(--text-dim); font-size: 0.7rem; text-transform: uppercase; padding: 11px; position: sticky; top:0; z-index:5; }
        td { padding: 9px 10px; border-bottom: 1px solid rgba(148,163,184,.1); font-size: 0.75rem; vertical-align: middle; }
        tr { transition: background .16s; } tr:hover { background: rgba(59,130,246,.08); }
        #console { background: #020617; color: #22c55e; padding: 12px; border-radius: 10px; height: 140px; overflow-y: auto; font-family: 'SFMono-Regular', Consolas, monospace; font-size: 0.72rem; border: 1px solid #1e293b; }
        .status-badge { padding: 3px 7px; border-radius: 999px; font-size: 0.65rem; font-weight: 800; display: inline-block; }
        .badge-live { background: rgba(16, 185, 129, 0.15); color: var(--success); border: 1px solid var(--success); }
        .badge-dead { background: rgba(239, 68, 68, 0.15); color: var(--danger); border: 1px solid var(--danger); }
        .badge-checking { background: rgba(245, 158, 11, 0.15); color: var(--warning); border: 1px solid var(--warning); }
        .copy-btn { cursor: pointer; color: var(--primary); margin-left: 6px; font-size: 0.9rem; transition: transform .16s, color .16s; }
        .copy-btn:hover { color: #60a5fa; transform: scale(1.12); }
        .status-dot { height: 8px; width: 8px; border-radius: 50%; display: inline-block; margin-right: 5px; box-shadow:0 0 12px currentColor; }
        .online { background: var(--success); color:var(--success); } .offline { background: var(--danger); color:var(--danger); }
        .btn-direct { background: linear-gradient(135deg, #f97316, #f59e0b); color: #fff; border: none; }
        .ip-badge, .ip-badge-tab2 { font-family: 'SFMono-Regular', Consolas, monospace; color: #38bdf8; background: rgba(56, 189, 248, 0.1); padding: 3px 7px; border-radius: 8px; border: 1px solid rgba(56, 189, 248, 0.22); word-break: break-all; }
        .country-badge-tab2 { font-weight: bold; color: #fbbf24; background: rgba(251, 191, 36, 0.1); padding: 3px 7px; border-radius: 999px; border: 1px solid rgba(251, 191, 36, 0.2); }
        #toast { pointer-events:none; transform: translateY(10px); }
    </style>
</head>
<body>
<div class="container-fluid">
    <div class="d-flex justify-content-between align-items-center mb-3 border-bottom pb-2 border-secondary">
        <div class="d-flex align-items-center" style="font-size:0.8rem;">
            <div id="status-ind" class="mr-3"><span class="status-dot offline"></span> MONITOR TẮT</div>
            <div class="text-muted">CPU: <span id="sys-cpu" class="text-white">0%</span> | RAM: <span id="sys-ram" class="text-white">0M</span> | PORT NATIVE: <span id="sys-port" class="text-white">0</span></div>
            <a href="/logout" class="btn btn-outline-danger btn-sm ml-3">Đăng xuất</a>
        </div>
    </div>

    <ul class="nav nav-tabs border-secondary mb-3" id="mainTabStructure">
        <li class="nav-item"><a class="nav-link active bg-dark text-white" id="nav-native-tab" data-toggle="tab" href="#tab-native">Proxy & IPv6 </a></li>
        <li class="nav-item"><a class="nav-link text-white" id="nav-forwarder-tab" data-toggle="tab" href="#tab-forwarder">Forwarder Tunnel Hub</a></li>
    </ul>

    <div class="tab-content">
        <div class="tab-pane fade show active" id="tab-native">
            <div class="row">
                <div class="col-md-4">
                    <div class="card">
                        <h3>⚙️ Cấu hình cấu trúc mạng gốc</h3>
                        <div class="row">
                            <div class="col-6"><label>IP Bind</label><select id="bind_ip"><option value="0.0.0.0">Public (0.0.0.0)</option><option value="127.0.0.1">Local (127.0.0.1)</option></select></div>
                            <div class="col-6"><label>Số lượng Port</label><input type="number" id="count" value="{{ saved.count or 100 }}"></div>
                        </div>
                        <div class="row mt-2">
                            <div class="col-6"><label>Cổng bắt đầu</label><input type="number" id="portStart" value="{{ saved.portStart or 2000 }}"></div>
                            <div class="col-6"><label>Card mạng (Iface)</label><input type="text" id="iface" value="{{ saved.iface or iface }}"></div>
                        </div>
                        <label class="mt-2">Prefix IPv6 (/64)</label><input type="text" id="prefix" value="{{ saved.prefix or prefix }}">
                        <label class="mt-2">IP Host hiển thị</label><input type="text" id="host_ip" value="{{ saved.host_ip or host_ip }}">
                        <label class="mt-2">Auth Xác Thực (user:pass)</label><input type="text" id="auth" value="{{ saved.auth or '' }}" placeholder="user:pass">
                        
                        <div class="d-flex align-items-center justify-content-between mt-3 bg-dark p-2 rounded">
                            <label class="m-0 font-weight-bold text-warning" style="font-size:0.75rem;">Tự động xoay dải (Delay phút):</label>
                            <input type="number" id="autoDelay" value="{{ saved.autoDelay or 5 }}" class="form-control p-1 text-center" style="width:50px; height:28px;">
                            <input type="checkbox" id="autoSwitch" onchange="toggleAuto()" style="width:20px; height:20px;" {% if saved.autoRotateActive %}checked{% endif %}>
                        </div>
                        <div class="d-flex align-items-center justify-content-between mt-2 bg-dark p-2 rounded">
                            <label class="m-0 font-weight-bold text-info" style="font-size:0.75rem;">Xoay dải theo từng kết nối mới:</label>
                            <input type="checkbox" id="connRotateSwitch" onchange="togglePerConnectionMode()" style="width:20px; height:20px;" {% if saved.connectionRotateActive %}checked{% endif %}>
                        </div>

                        <div class="mt-3 p-2 border border-warning rounded bg-dark">
                            <label class="text-warning font-weight-bold mb-1" style="font-size:0.75rem;">⚡ Đồng bộ & Chuyển hướng Tab nhanh:</label>
                            <button class="btn-direct btn-block" onclick="actionSwitchAndForwardDirectly()">Chuyển Tiếp Trực Tiếp Sang Forwarder ➔</button>
                        </div>

                        <div class="row mt-3">
                            <div class="col-6"><button class="btn btn-primary btn-block btn-sm" onclick="deploy()">🚀 TRIỂN KHAI</button></div>
                            <div class="col-6"><button class="btn btn-warning btn-block btn-sm text-dark font-weight-bold" onclick="rotateManual()">🔄 XOAY ALL IP</button></div>
                        </div>
                        <div class="row mt-2">
                            <div class="col-6"><button class="btn btn-secondary btn-block btn-sm" onclick="install3Proxy()">🛠️ CÀI 3PROXY</button></div>
                            <div class="col-6"><button class="btn btn-danger btn-block btn-sm" onclick="flushAll()">🗑️ XÓA SẠCH NATIVE</button></div>
                        </div>
                    </div>
                </div>
                <div class="col-md-8">
                    <div class="card" style="min-height:560px;">
                        <h3>📦 Bảng điều khiển IPv6 <button class="btn btn-info btn-sm float-right" onclick="checkAllNative()">🔍 CHECK LIVE ALL NATIVE</button><button class="btn btn-sm btn-secondary float-right mr-2" onclick="copyAllNativeProxy()">📋 COPY ALL LIST</button></h3>
                        <div class="table-wrap" style="height:500px;">
                            <table class="table table-dark m-0">
                                <thead><tr><th>IP:PORT</th><th>IPv6 Exit Address</th><th>Status (LIVE → Target)</th><th>Thao tác</th></tr></thead>
                                <tbody id="nativeTableBody"></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="tab-pane fade" id="tab-forwarder">
            <div class="row">
                <div class="col-md-4">
                    <div class="card">
                        <h3>🔗 Tạo Forwarder Tunnel</h3>
                        <div class="p-2 mb-2 rounded border border-success bg-dark" id="syncInfoBox">
                            <label class="text-success font-weight-bold mb-0" style="font-size:0.75rem;">Nguồn nhận trực tiếp:</label>
                            <div id="lblForwardSource" class="font-weight-bold text-white p-1" style="font-size:0.8rem; word-break:break-all;">Chưa nhận dữ liệu từ Trình Tạo Proxy</div>
                        </div>
                        
                        <label class="text-warning font-weight-bold">Nhập danh sách Proxy cần Forwarder (Mồi):</label>
                        <textarea id="proxyInputForwarder" class="form-control mb-2" rows="12" placeholder="Mỗi dòng 1 Proxy dạng IP:Port hoặc IP:Port:User:Pass..."></textarea>
                        
                        <div class="form-check form-check-inline mb-1">
                            <input class="form-check-input" type="radio" name="ipChoiceFwd" id="radioLanF" checked><label class="form-check-label text-white">LAN IP</label>
                        </div>
                        <div class="form-check form-check-inline mb-1">
                            <input class="form-check-input" type="radio" name="ipChoiceFwd" id="radioVpsF"><label class="form-check-label text-white">VPS IP</label>
                        </div>
                        <button id="createForwarderBtn" class="btn btn-primary btn-block btn-sm mt-1" onclick="createForwarders()">▶ KÍCH HOẠT TUNNEL MƯỢN IP</button>
                        <div class="row mt-2">
                            <div class="col-6"><button class="btn btn-danger btn-block btn-sm" onclick="deleteAllForwarders()">❌ Delete All Fwd</button></div>
                            <div class="col-6"><button class="btn btn-info btn-block btn-sm" onclick="restartAllForwarders()">🔄 Restart All Fwd</button></div>
                        </div>
                        <button class="btn btn-warning btn-block btn-sm text-dark font-weight-bold mt-2" onclick="stopAllRunningForwarders()">■ Stop Running Fwd</button>
                        <button class="btn btn-outline-info btn-block btn-sm mt-2" onclick="copyRunningPorts()">📋 Copy Danh sách Cổng Forwarder</button>
                    </div>
                </div>

                <div class="col-md-8">
                    <div class="card" style="min-height:560px;">
                        <h3>
                            <span>📦 Hệ thống Forwarder </span>
                            <button class="btn btn-success btn-sm float-right text-dark font-weight-bold" onclick="startCheckAllForwardersAndChecker()">🩺 CHECK LIVE TẤT CẢ CÁC CỔNG</button>
                        </h3>
                        <div class="table-wrap" style="height:500px;">
                            <table class="table table-dark m-0">
                                <thead><tr>
                                    <th style="width:23%;">Original Target Upstream <span class="copy-btn" onclick="copyAllForwarderTargets()" title="Copy tất cả Target mồi">📋</span></th>
                                    <th style="width:20%;">Local Forwarder Port <span class="copy-btn" onclick="copyAllForwarderLocals()" title="Copy tất cả proxy trung chuyển">📋</span></th>
                                    <th style="width:24%;">Exit IP Address (Real V4/V6)</th>
                                    <th style="width:11%;">Country</th>
                                    <th style="width:22%;">Thao tác / Trạng thái</th>
                                </tr></thead>
                                <tbody id="forwarderTableBody"></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <div class="card mt-1">
        <h3>📄 Nhật ký hoạt động lưu trữ (Terminal Logs System)</h3>
        <div id="console">...</div>
    </div>
</div>

<div id="toast" style="position:fixed; bottom:20px; right:20px; z-index:1000; min-width:260px; background:rgba(15,23,42,.92); color:#93c5fd; border:1px solid rgba(59,130,246,.45); padding:12px 18px; border-radius:12px; opacity:0; transition:opacity .35s, transform .35s; font-weight:800; font-size:.82rem; box-shadow:0 14px 34px rgba(0,0,0,.42); backdrop-filter:blur(8px);"></div>

<script>
    let checkingState = {}; 
    let isCheckingTab2 = false;
    let lastAutoSyncSignature = "";

    function showToast(msg, count = 0){ 
        let finalMsg = msg;
        if (count > 0) finalMsg = `🎉 Đã sao chép thành công ${count} dòng dữ liệu!`;
        const t = $("#toast"); t.text(finalMsg); t.css({opacity: 1, transform: "translateY(0)"}); 
        setTimeout(()=>t.css({opacity: 0, transform: "translateY(10px)"}), 2600); 
    }

    function copyToClipboard(text, successMsg, count = 0) {
        if (!text || !text.trim()) { showToast("Không có dữ liệu để thực hiện sao chép."); return; }
        navigator.clipboard.writeText(text).then(() => { showToast(successMsg, count); }).catch(err => { showToast('Lỗi: ' + err); });
    }

    // --- THUẬT TOÁN ĐỌC DOM SỬA LỖI COPY ALL TAB 1 THUẦN TÚY ---
    function copyAllNativeProxy() {
        const auth = document.getElementById('auth').value;
        const entries = document.querySelectorAll('#nativeTableBody tr');
        if(entries.length === 0) { showToast("Không có danh sách cổng mạng gốc để copy."); return; }
        let fullList = "";
        entries.forEach(row => {
            const el = row.querySelector('td:first-child b');
            if (el) {
                const entryText = el.innerText.trim();
                fullList += (auth && auth.includes(':')) ? `${entryText}:${auth}\n` : `${entryText}\n`;
            }
        });
        copyToClipboard(fullList.trim(), "Đã copy toàn bộ danh sách proxy mạng gốc!", entries.length);
    }

    // --- THUẬT TOÁN ĐỌC DOM SỬA LỖI COPY ALL ORIGINAL TAB 2 THUẦN TÚY ---
    function copyAllForwarderTargets() {
        const entries = document.querySelectorAll('#forwarderTableBody tr');
        if(entries.length === 0) { showToast("Bảng Forwarder trống."); return; }
        let fullList = "";
        entries.forEach(row => {
            const origText = row.getAttribute('data-original');
            if(origText) fullList += origText.trim() + "\n";
        });
        copyToClipboard(fullList.trim(), "Đã copy toàn bộ Upstream Targets mồi!", entries.length);
    }

    // --- THUẬT TOÁN ĐỌC DOM SỬA LỖI COPY ALL LOCAL PORT TAB 2 THUẦN TÚY ---
    function copyAllForwarderLocals() {
        const entries = document.querySelectorAll('#forwarderTableBody tr');
        if(entries.length === 0) { showToast("Bảng Forwarder trống."); return; }
        let fullList = "";
        entries.forEach(row => {
            const localText = row.getAttribute('data-local');
            if(localText) fullList += localText.trim() + "\n";
        });
        copyToClipboard(fullList.trim(), "Đã copy toàn bộ Proxy Forwarder nội bộ!", entries.length);
    }

    // --- COPY ĐƠN LẺ TỪNG DÒNG TAB 2 ---
    function copySingleRowForwarder(localPort) {
        const auth = document.getElementById('auth').value;
        let proxyStr = localPort;
        if (auth && auth.includes(':')) {
            proxyStr = `${localPort}:${auth}`;
        }
        copyToClipboard(proxyStr.trim(), "Đã copy cấu hình proxy cổng hiện tại!", 1);
    }

    // --- XÓA ĐƠN LẺ TỪNG DÒNG TAB 2 ---
    async function deleteSingleRowForwarder(originalTarget) {
        if(confirm(`Xóa cấu hình Forwarder cho luồng: ${originalTarget}?`)) {
            const resp = await fetch("/api/delete_forwarder", {
                method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({original: originalTarget})
            });
            const d = await resp.json();
            if(d.ok) {
                refreshForwarderTable();
                showToast("Đã loại bỏ luồng Forwarder thành công.");
            }
        }
    }

    function actionSwitchAndForwardDirectly() {
        const hostIp = document.getElementById('host_ip').value;
        const portStart = parseInt(document.getElementById('portStart').value) || 2000;
        const count = parseInt(document.getElementById('count').value) || 100;
        const auth = document.getElementById('auth').value;

        if (!hostIp) { alert("Vui lòng cấu hình trường IP Host hiển thị hợp lệ."); return; }

        let rawGeneratedList = "";
        for (let i = 0; i < count; i++) {
            const currentPort = portStart + i;
            rawGeneratedList += (auth && auth.includes(':')) ? `${hostIp}:${currentPort}:${auth}\n` : `${hostIp}:${currentPort}\n`;
        }

        document.getElementById('proxyInputForwarder').value = rawGeneratedList.trim();
        document.getElementById('lblForwardSource').innerText = `Đã đồng bộ ${count} cổng từ Trình Tạo Proxy (${hostIp}:${portStart}➔${portStart + count - 1})`;
        document.getElementById('lblForwardSource').style.color = "#10b981";

        $('#mainTabStructure a[href="#tab-forwarder"]').tab('show');
        showToast("⚡ Đã đồng bộ luồng proxy và chuyển sang Tab 2!");
    }

    async function deploy(){
        const data = {
            bind_ip: document.getElementById('bind_ip').value, iface: document.getElementById('iface').value,
            prefix: document.getElementById('prefix').value, host_ip: document.getElementById('host_ip').value,
            auth: document.getElementById('auth').value, portStart: document.getElementById('portStart').value,
            count: document.getElementById('count').value, autoDelay: document.getElementById('autoDelay').value,
            autoRotateActive: document.getElementById('autoSwitch').checked, connectionRotateActive: document.getElementById('connRotateSwitch').checked
        };
        showToast("Đang kích hoạt và gán dải mạng gốc...");
        const res = await fetch('/api/deploy', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)});
        const d = await res.json();
        if (d.detected) {
            if (d.detected.host_ip) document.getElementById('host_ip').value = d.detected.host_ip;
            if (d.detected.prefix) document.getElementById('prefix').value = d.detected.prefix;
            if (d.detected.iface) document.getElementById('iface').value = d.detected.iface;
        }
        showToast(d.message || 'Đã triển khai xong.');
        await loadNativeData(); checkAllNative();
    }

    async function loadNativeData(){
        const res = await fetch('/api/list'); const data = await res.json();
        const host = document.getElementById('host_ip').value;
        document.getElementById('nativeTableBody').innerHTML = data.proxies_tab1.map(p => `<tr>
            <td><b>${host}:${p.port}</b></td>
            <td><span class="ip-badge">${p.exit}</span></td>
            <td><span id="check-native-${p.port}" class="status-badge">---</span></td>
            <td>
                <button class="btn btn-primary btn-sm px-2 py-1" onclick="checkNativeProxy('${p.port}')">🔍</button>
                <button class="btn btn-warning btn-sm px-2 py-1 text-dark" onclick="rotateNativeSingle('${p.port}')">🔄</button>
                <button class="btn btn-danger btn-sm px-2 py-1" onclick="deleteSingleNative('${p.port}')">🗑️</button>
            </td>
        </tr>`).join('');
    }

    async function checkNativeProxy(port){
        const el = document.getElementById(`check-native-${port}`);
        el.innerText = "Checking"; el.className = "status-badge badge-checking";
        try {
            const res = await fetch(`/api/check/${port}`); const d = await res.json();
            if(d.status === 'live') { el.innerText = `LIVE → ${d.ip}`; el.className = "status-badge badge-live"; }
            else { el.innerText = "Dead"; el.className = "status-badge badge-dead"; }
        } catch(e) { el.innerText = "Error"; el.className = "status-badge badge-dead"; }
    }

    async function checkAllNative() {
        const rows = document.querySelectorAll('[id^="check-native-"]');
        const jobs = [];
        for (let row of rows) jobs.push(checkNativeProxy(row.id.split('-')[2]));
        await Promise.all(jobs);
    }

    async function rotateNativeSingle(port){
        const preEl = document.getElementById(`check-native-${port}`);
        if (preEl) { preEl.innerText = "Xoay..."; preEl.className = "status-badge badge-checking"; }
        const res = await fetch(`/api/rotate/${port}`); const d = await res.json();
        await loadNativeData();
        const el = document.getElementById(`check-native-${port}`);
        if (el && d.success) { el.innerText = `LIVE → ${d.ip}`; el.className = "status-badge badge-live"; }
    }

    async function deleteSingleNative(port){
        if (confirm(`Xóa cổng mạng ${port}?`)) { await fetch(`/api/delete/${port}`); await loadNativeData(); }
    }

    async function toggleAuto(){
        const active = document.getElementById('autoSwitch').checked;
        const interval = document.getElementById('autoDelay').value;
        await fetch('/api/auto_rotate/toggle', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({active, interval})});
        if (active) document.getElementById('connRotateSwitch').checked = false;
    }

    async function togglePerConnectionMode(){
        const active = document.getElementById('connRotateSwitch').checked;
        await fetch('/api/connection_rotate/toggle', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({active})});
        if (active) document.getElementById('autoSwitch').checked = false;
    }

    async function rotateManual(){ await fetch('/api/rotate_all'); await loadNativeData(); checkAllNative(); }
    async function flushAll(){ if (confirm("Xóa toàn bộ cấu hình mạng gốc?")) { await fetch('/api/flush'); await loadNativeData(); } }
    async function install3Proxy(){ const res = await fetch('/api/install_3proxy', {method: 'POST'}); const d = await res.json(); showToast(d.message); }

    async function refreshForwarderTable(){
        const resp = await fetch("/api/get_local_forwarders"); const data = await resp.json();
        if(!data.ok) return;
        const tbody = $("#forwarderTableBody"); tbody.html("");
        $("#forwarderCount").text(data.forwarders.length);
        
        data.forwarders.forEach(f=>{
            const color = f.status=='LIVE'?'#10b981':'#ef4444';
            tbody.append(`<tr id="row-fwd-${f.local.split(':')[1]}" data-original="${f.original}" data-local="${f.local}">
                <td>${f.original}</td>
                <td><b>${f.local}</b></td>
                <td id="exit-ip-tab2-${f.local.split(':')[1]}"><span class="ip-badge-tab2">---</span></td>
                <td id="country-tab2-${f.local.split(':')[1]}"><span class="country-badge-tab2">--</span></td>
                <td>
                    <div class="d-flex align-items-center gap-1">
                        <button class="btn btn-primary btn-sm p-1 px-2 mr-1" onclick="checkSingleRowForwarder('${f.original}', '${f.local}')" title="Kiểm tra cổng này">🔍</button>
                        <button class="btn btn-success btn-sm p-1 px-2 mr-1" onclick="copySingleRowForwarder('${f.local}')" title="Copy proxy cổng này">📋</button>
                        <button class="btn btn-danger btn-sm p-1 px-2 mr-2" onclick="deleteSingleRowForwarder('${f.original}')" title="Xóa cổng này">🗑️</button>
                        <span id="status-fwd-${f.local.split(':')[1]}" style="color:${color}; font-weight:bold; font-size:0.75rem;">${f.status}</span>
                    </div>
                </td>
            </tr>`);
        });
    }

    // HOẠT ĐỘNG TẠO XONG TỰ ĐỘNG CHECK LUÔN KHÔNG CẦN BẤM NÚT QUÉT LỚN
    async function createForwarders(){
        const raw = $("#proxyInputForwarder").val().trim();
        if(!raw){ showToast("Vui lòng nạp danh sách proxy mồi!"); return; }
        const isLocal = $("#radioLanF").is(":checked");
        showToast("Đang kích hoạt đường truyền Tunnel...");
        
        const resp = await fetch("/api/start_forwarders", {
            method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({proxies_raw: raw, is_local_ip: isLocal})
        });
        const d = await resp.json();
        if(d.ok) { 
            await refreshForwarderTable(); 
            showToast("Kích hoạt bổ sung luồng Forwarder thành công. Hệ thống tự khởi động cơ chế quét...", d.forwarders.length); 
            startCheckAllForwardersAndChecker(); // Gọi luôn hàm tự động check
        }
    }

    // --- CHECK ĐƠN LẺ TỪNG CỔNG TAB 2 ---
    async function checkSingleRowForwarder(originalProxy, localProxy) {
        const port = localProxy.split(':')[1];
        const statusEl = document.getElementById(`status-fwd-${port}`);
        const exitIpEl = document.getElementById(`exit-ip-tab2-${port}`);
        const countryEl = document.getElementById(`country-tab2-${port}`);

        statusEl.innerText = "⏳ ..."; statusEl.style.color = "var(--warning)";

        const resp = await fetch("/api/check_single", {
            method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({proxy: originalProxy})
        });
        const res = await resp.json();
        const status = res.status || "DIE";

        if(status === "LIVE") {
            statusEl.innerHTML = `<span class="status-badge badge-live">LIVE (${res.ping_ms}ms)</span>`;
            exitIpEl.innerHTML = `<span class="ip-badge-tab2">${res.ip}</span>`;
            countryEl.innerHTML = `<span class="country-badge-tab2">${res.country || "UN"}</span>`;
        } else {
            statusEl.innerHTML = `<span class="status-badge badge-dead">DIE</span>`;
            exitIpEl.innerHTML = `<span style="color:var(--danger)">Offline</span>`;
            countryEl.innerHTML = `<span class="country-badge-tab2" style="background:rgba(239,68,68,0.1); color:var(--danger); border-color:var(--danger);">--</span>`;
        }
    }

    // --- THUẬT TOÁN CHECK NATIVE ĐỒNG BỘ IP V6/V4 RA BẢNG TAB 2 ---
    async function startCheckAllForwardersAndChecker() {
        if (isCheckingTab2) { showToast("Hệ thống check đang chạy ngầm!"); return; }
        const rows = document.querySelectorAll('#forwarderTableBody tr');
        if(rows.length === 0) { showToast("Không có cổng proxy nào ở bảng để quét."); return; }

        isCheckingTab2 = true;
        showToast("Hệ thống đang thực thi luồng check tự động toàn diện...");

        for (let row of rows) {
            const originalProxy = row.getAttribute('data-original');
            const localProxy = row.getAttribute('data-local');
            const port = localProxy.split(':')[1];
            
            const statusEl = document.getElementById(`status-fwd-${port}`);
            const exitIpEl = document.getElementById(`exit-ip-tab2-${port}`);
            const countryEl = document.getElementById(`country-tab2-${port}`);

            statusEl.innerText = "⏳ Checking"; statusEl.style.color = "var(--warning)";

            const resp = await fetch("/api/check_single", {
                method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({proxy: originalProxy})
            });
            const res = await resp.json();
            const status = res.status || "DIE";

            if(status === "LIVE") {
                statusEl.innerHTML = `<span class="status-badge badge-live">LIVE (${res.ping_ms}ms)</span>`;
                exitIpEl.innerHTML = `<span class="ip-badge-tab2">${res.ip}</span>`;
                countryEl.innerHTML = `<span class="country-badge-tab2">${res.country || "UN"}</span>`;
            } else {
                statusEl.innerHTML = `<span class="status-badge badge-dead">DIE</span>`;
                exitIpEl.innerHTML = `<span style="color:var(--danger)">Offline</span>`;
                countryEl.innerHTML = `<span class="country-badge-tab2" style="background:rgba(239,68,68,0.1); color:var(--danger); border-color:var(--danger);">--</span>`;
            }
        }
        isCheckingTab2 = false;
        showToast("🩺 Quét hiệu năng toàn bộ hệ thống cổng mượn thành công!");
    }

    async function deleteAllForwarders(){
        if(confirm("Xóa toàn bộ cấu hình Forwarder cũ?")){
            await fetch("/api/delete_all_forwarders", {method:"POST"});
            refreshForwarderTable();
            showToast("Đã dọn sạch cấu hình Forwarder.");
        }
    }
    async function stopAllRunningForwarders(){ await fetch('/api/stop_all_forwarders_running', {method:"POST"}); showToast("Đã ngắt socket các cổng."); }
    async function restartAllForwarders(){ await fetch('/api/restart_all_forwarders', {method:"POST"}); refreshForwarderTable(); showToast("Đã khởi chạy lại Tunnel."); }
    function copyRunningPorts(){
        const rows = document.querySelectorAll('#forwarderTableBody tr');
        let ports = "";
        rows.forEach(r => { const txt = r.getAttribute('data-local'); if(txt) ports += txt + "\n"; });
        copyToClipboard(ports.trim(), "Đã copy list cổng Tunnel!", rows.length);
    }


    async function autoSyncSystemIpFields(showNotice = false) {
        try {
            const resp = await fetch('/api/system_info');
            const d = await resp.json();
            const signature = `${d.host_ip}|${d.prefix}|${d.iface}`;
            if (d.host_ip) document.getElementById('host_ip').value = d.host_ip;
            if (d.prefix) document.getElementById('prefix').value = d.prefix;
            if (d.iface) document.getElementById('iface').value = d.iface;
            if (lastAutoSyncSignature && signature !== lastAutoSyncSignature) {
                await loadNativeData();
                showToast(`🔄 Đã phát hiện đổi IP và đồng bộ IPv4/IPv6 mới: ${d.host_ip || '-'} / ${d.prefix || '-'}`);
            } else if (showNotice) {
                showToast(`✅ Đã lấy IPv4/IPv6 tự động: ${d.host_ip || '-'} / ${d.prefix || '-'}`);
            }
            lastAutoSyncSignature = signature;
        } catch(e){}
    }

    $(document).ready(function() {
        setInterval(async () => {
            try {
                const res = await fetch('/api/status'); const d = await res.json();
                document.getElementById('status-ind').innerHTML = d.running ? `<span class="status-dot online"></span> NATIVE CHẠY` : `<span class="status-dot offline"></span> NATIVE TẮT`;
                document.getElementById('sys-cpu').innerText = d.cpu + '%';
                document.getElementById('sys-ram').innerText = d.ram + 'M';
                document.getElementById('sys-port').innerText = d.port_count;
                document.getElementById('console').innerText = d.logs;
                document.getElementById('console').scrollTop = document.getElementById('console').scrollHeight;
            } catch(e){}
        }, 3000);

        autoSyncSystemIpFields(true);
        setInterval(() => autoSyncSystemIpFields(false), 20000);
        loadNativeData(); refreshForwarderTable();
    });
</script>
</body>
</html>
"""

if __name__ == "__main__":
    cfg = load_user_config()
    auto_rotate_active = bool(cfg.get('autoRotateActive', False))
    rotate_interval = int(cfg.get('autoDelay', 5))
    connection_rotate_active = bool(cfg.get('connectionRotateActive', False))
    
    threading.Thread(target=auto_rotate_loop, daemon=True).start()
    threading.Thread(target=public_ip_watcher_loop, daemon=True).start()
    sync_detected_network(force=True)
    load_forwarders_state()
    
    if not os.path.exists(BIN_PATH) and not shutil.which("3proxy"):
        if shutil.which("apt-get"):
            os.system("apt-get update -y && apt-get install -y sudo curl wget net-tools jq nano 3proxy iproute2")
        elif shutil.which("apk"):
            os.system("apk add --no-cache curl wget 3proxy iproute2")
    os.system("mkdir -p /etc/3proxy")
    
    app.run(host='0.0.0.0', port=88, debug=False, threaded=True)
