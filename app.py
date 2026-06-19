#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tor HTTP Centralized Matrix Manager.

Ứng dụng Flask quản lý một process Tor duy nhất với nhiều HTTPTunnelPort,
lưu trạng thái cổng, kiểm tra IP exit, chỉnh sửa torrc và giao diện tiếng Việt.
"""
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import psutil
import requests
import urllib3
from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for
from flask_wtf.csrf import CSRFProtect

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==============================================================================
# 1. KHỞI TẠO CẤU HÌNH BIẾN MÔI TRƯỜNG & CORE CONFIG
# ==============================================================================
APP_HOST = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT = int(os.getenv("APP_PORT", "5050"))
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "123")
MAX_INSTANCES = int(os.getenv("MAX_INSTANCES", "1000"))

SINGLE_TORRC_PATH = os.getenv("SINGLE_TORRC_PATH", "/etc/tor/torrc")
SINGLE_TOR_DATA = os.getenv("SINGLE_TOR_DATA", "/var/lib/tor")
SINGLE_CONTROL_PORT = int(os.getenv("SINGLE_CONTROL_PORT", "9051"))
STATE_FILE = os.getenv("STATE_FILE", "tor_matrix_state.json")
SPEED_URL = os.getenv("SPEED_URL", "https://httpbin.org/stream-bytes/102400")

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))
csrf = CSRFProtect(app)

TIER1_IP_APIS = ["https://ipv4.icanhazip.com/", "https://ipv6.icanhazip.com/", "https://api.ipify.org"]
COUNTRY_APIS = ["http://ip-api.com/json/{}", "https://ipwhois.app/json/{}"]


@dataclass
class ProxyInfo:
    socks_port: int
    rotate_min: int
    status: str = "STARTING"
    ip: str = "-"
    ip_type: str = "-"
    country: str = "-"
    ping_ms: str = "-"
    check_ms: str = "-"


# ==============================================================================
# 2. CORE ENGINE: QUẢN LÝ 1 PROCESS TOR - NHIỀU CỔNG CENTRALIZED
# ==============================================================================
class TorSingleProcessManager:
    def __init__(self):
        self.lock = threading.RLock()
        self.proxies_db = {}
        self.ports_history = []
        self.load_state_from_disk()

    def get_vps_ipv6_subnet(self):
        try:
            result = subprocess.run(["ip", "-6", "addr", "show"], capture_output=True, text=True, timeout=2)
            for line in result.stdout.splitlines():
                if "inet6" in line and "global" in line and "temporary" not in line:
                    return line.strip().split()[1]
        except Exception:
            pass
        return "Không tìm thấy Subnet"

    def save_state_to_disk(self):
        with self.lock:
            try:
                Path(STATE_FILE).parent.mkdir(parents=True, exist_ok=True)
                with open(STATE_FILE, "w", encoding="utf-8") as f:
                    json.dump(self.ports_history, f, ensure_ascii=False, indent=2)
            except Exception as e:
                print(f"Lỗi ghi trạng thái: {e}")

    def load_state_from_disk(self):
        if not os.path.exists(STATE_FILE):
            self.sync_from_torrc_file()
            return
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                self.ports_history = json.load(f)
            with self.lock:
                for entry in self.ports_history:
                    p = int(entry["port"])
                    rm = int(entry.get("rotate_min", 5))
                    if p not in self.proxies_db:
                        self.proxies_db[p] = ProxyInfo(socks_port=p, rotate_min=rm, status="STARTING")
            print(f">>> Khôi phục thành công {len(self.ports_history)} cổng từ ổ cứng...")
            threading.Thread(target=self.apply_and_reload_torrc, daemon=True).start()
        except Exception as e:
            print(f"Lỗi đọc file trạng thái: {e}")

    def sync_from_torrc_file(self):
        if not os.path.exists(SINGLE_TORRC_PATH):
            return
        try:
            content = Path(SINGLE_TORRC_PATH).read_text(encoding="utf-8")
            ports = re.findall(r"HTTPTunnelPort\s+(?:0\.0\.0\.0:)?(\d+)", content)
            with self.lock:
                for p in ports:
                    port = int(p)
                    if not any(c["port"] == port for c in self.ports_history):
                        self.ports_history.append({"port": port, "rotate_min": 5})
                        self.proxies_db[port] = ProxyInfo(socks_port=port, rotate_min=5, status="STARTING")
            if ports:
                self.save_state_to_disk()
                threading.Thread(target=self.apply_and_reload_torrc, daemon=True).start()
        except Exception as e:
            print(f"Lỗi đồng bộ torrc: {e}")

    def apply_and_reload_torrc(self):
        """Tổng hợp danh sách cổng và sinh file torrc hoàn chỉnh."""
        with self.lock:
            base_rotate_min = int(self.ports_history[0].get("rotate_min", 5)) if self.ports_history else 5
            ports_lines = []
            for entry in self.ports_history:
                p = int(entry["port"])
                rm = int(entry.get("rotate_min", base_rotate_min))
                ports_lines.append(f"HTTPTunnelPort 0.0.0.0:{p}")
                if p not in self.proxies_db:
                    self.proxies_db[p] = ProxyInfo(socks_port=p, rotate_min=rm, status="STARTING")

            ports_config = "\n".join(ports_lines)
            rotate_seconds = max(60, base_rotate_min * 60)

        content = f"""User root
RunAsDaemon 1
DataDirectory {SINGLE_TOR_DATA}
ControlPort 127.0.0.1:{SINGLE_CONTROL_PORT}

CookieAuthentication 0
AvoidDiskWrites 1
ClientUseIPv6 1
ClientPreferIPv6ORPort auto
UseMicrodescriptors 1

NewCircuitPeriod {rotate_seconds}
MaxCircuitDirtiness {rotate_seconds}

ExitNodes {{vn}}
StrictNodes 0
NumEntryGuards 4
CircuitBuildTimeout 30
KeepalivePeriod 6
ExitPolicy reject *:*
IPv6Exit 1
VirtualAddrNetworkIPv4 10.192.0.0/10

# --- DANH SÁCH CỔNG HTTP TUNNEL MATRIX ---
{ports_config}

Log notice stdout
"""
        try:
            Path(SINGLE_TOR_DATA).mkdir(parents=True, exist_ok=True)
            Path(SINGLE_TORRC_PATH).parent.mkdir(parents=True, exist_ok=True)
            Path(SINGLE_TORRC_PATH).write_text(content, encoding="utf-8")
        except Exception as e:
            print(f"Lỗi ghi file hệ thống {SINGLE_TORRC_PATH}: {e}")
            return

        self._reload_tor_service()

    def _service_cmd(self, action):
        if shutil.which("systemctl"):
            return ["systemctl", action, "tor"]
        if shutil.which("service"):
            return ["service", "tor", action]
        return []

    def _direct_tor_control(self, action):
        if action in {"reload", "restart"}:
            subprocess.run(["pkill", "-HUP", "tor"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if action == "reload":
                return True
        if action in {"stop", "restart"}:
            subprocess.run(["pkill", "tor"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if action == "stop":
                return True
            time.sleep(0.5)
        if action in {"start", "restart"}:
            if not shutil.which("tor"):
                return False
            subprocess.Popen(["tor", "-f", SINGLE_TORRC_PATH], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        return False

    def _reload_tor_service(self):
        reloaded = False
        for action in ("reload", "restart"):
            cmd = self._service_cmd(action)
            if not cmd:
                break
            result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                reloaded = True
                break
        if not reloaded:
            self._direct_tor_control("restart")

        with self.lock:
            ports = [int(entry["port"]) for entry in self.ports_history]
        for port in ports:
            if self.proxies_db.get(port) and self.proxies_db[port].status in ["STARTING", "CHECKING"]:
                threading.Thread(target=self.verify_proxy, args=(port,), daemon=True).start()

    def add_batch_ports(self, start_port, count, rotate_min):
        with self.lock:
            active_ports = {int(x["port"]) for x in self.ports_history}
            actual_start_port = int(start_port)
            allocated_count = 0
            new_entries = []
            while allocated_count < int(count):
                if actual_start_port not in active_ports:
                    new_entries.append({"port": actual_start_port, "rotate_min": int(rotate_min)})
                    self.proxies_db[actual_start_port] = ProxyInfo(
                        socks_port=actual_start_port, rotate_min=int(rotate_min), status="STARTING"
                    )
                    active_ports.add(actual_start_port)
                    allocated_count += 1
                actual_start_port += 1
            self.ports_history.extend(new_entries)

        self.save_state_to_disk()
        self.apply_and_reload_torrc()

    def remove_single_port(self, port):
        port = int(port)
        with self.lock:
            self.proxies_db.pop(port, None)
            self.ports_history = [x for x in self.ports_history if int(x["port"]) != port]
        self.save_state_to_disk()
        self.apply_and_reload_torrc()

    def clean_all_system(self):
        with self.lock:
            self.proxies_db = {}
            self.ports_history = []
        self.save_state_to_disk()
        blank_config = f"User root\nRunAsDaemon 1\nDataDirectory {SINGLE_TOR_DATA}\nExitPolicy reject *:*\n"
        try:
            Path(SINGLE_TORRC_PATH).write_text(blank_config, encoding="utf-8")
            self._reload_tor_service()
        except Exception:
            pass

    def verify_proxy(self, port):
        proxies = {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}
        self._update_ram(port, status="CHECKING")

        for _ in range(5):
            try:
                time.sleep(2.5)
                started = time.time()
                ip = None
                for url in TIER1_IP_APIS:
                    try:
                        res = requests.get(url, proxies=proxies, timeout=4, verify=False)
                        if res.status_code == 200 and res.text.strip():
                            ip = res.text.strip()
                            break
                    except Exception:
                        continue

                ping_ms = int((time.time() - started) * 1000)
                if ip:
                    ip_type = "IPv6" if ":" in ip else "IPv4"
                    country = "Unknown"
                    for api_url in COUNTRY_APIS:
                        try:
                            c_res = requests.get(api_url.format(ip), proxies=proxies, timeout=3, verify=False)
                            if c_res.status_code == 200:
                                body = c_res.json()
                                country = body.get("country") or body.get("country_name") or "Unknown"
                                break
                        except Exception:
                            continue

                    check_ms = "Nghẽn tốc độ"
                    try:
                        speed_started = time.time()
                        speed_res = requests.get(SPEED_URL, proxies=proxies, timeout=6, verify=False)
                        duration = max(time.time() - speed_started, 0.001)
                        if speed_res.status_code == 200:
                            check_ms = f"{round((102400 * 8) / (1024 * 1024 * duration), 2)} Mbps"
                    except Exception:
                        pass

                    self._update_ram(
                        port,
                        status="LIVE",
                        ip=ip,
                        ip_type=ip_type,
                        country=country,
                        ping_ms=f"{ping_ms}ms",
                        check_ms=check_ms,
                    )
                    return
            except Exception:
                pass
        self._update_ram(port, status="DEAD", ip="-", ip_type="-", country="-", ping_ms="-", check_ms="-")

    def check_all_parallel(self):
        with self.lock:
            ports = list(self.proxies_db.keys())
        for p in ports:
            threading.Thread(target=self.verify_proxy, args=(p,), daemon=True).start()

    def _update_ram(self, port, **kwargs):
        with self.lock:
            item = self.proxies_db.get(int(port))
            if item:
                for k, v in kwargs.items():
                    setattr(item, k, v)

    def list_all(self):
        with self.lock:
            rows = [asdict(v) for v in self.proxies_db.values()]
        return sorted(rows, key=lambda x: x["socks_port"])

    def get_console_logs(self, lines=250):
        try:
            if shutil.which("journalctl"):
                return subprocess.check_output(["journalctl", "-u", "tor", "-n", str(lines), "--no-pager"], text=True).strip()
        except Exception:
            pass
        return "Chưa có log hệ thống phát sinh hoặc thiếu quyền đọc."


manager = TorSingleProcessManager()

# ==============================================================================
# 3. ROUTING CONTROL LAYER (API & VIEWS)
# ==============================================================================
@app.before_request
def auth_gate():
    if request.endpoint == "login" or request.path.startswith("/static/"):
        return None
    if not session.get("logged_in"):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Unauthorized"}), 401
        return redirect(url_for("login"))
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session.clear()
            session["logged_in"] = True
            return redirect(url_for("dashboard"))
        error = "Mật khẩu quản trị không chính xác"
    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def dashboard():
    return render_template_string(DASHBOARD_HTML, max_instances=MAX_INSTANCES, subnet=manager.get_vps_ipv6_subnet())


@app.route("/api/stats")
def api_stats():
    rows = manager.list_all()
    metrics = {
        "cpu": psutil.cpu_percent(),
        "ram": psutil.virtual_memory().percent,
        "total": len(rows),
        "live": len([x for x in rows if x["status"] == "LIVE"]),
        "dead": len([x for x in rows if x["status"] == "DEAD"]),
        "ipv6": len([x for x in rows if x["ip_type"] == "IPv6"]),
    }
    return jsonify({"system": metrics, "proxies": rows})


@app.route("/api/setup", methods=["POST"])
def api_setup():
    payload = request.get_json(force=True, silent=True) or {}
    start_port = int(payload.get("start_port", 10000))
    count = int(payload.get("count", 1))
    rotate_min = int(payload.get("rotate_min", 5))

    if count < 1 or count > MAX_INSTANCES:
        return jsonify({"status": "error", "message": "Số lượng vượt định mức"}), 400
    if not 1 <= start_port <= 65535 or start_port + count - 1 > 65535:
        return jsonify({"status": "error", "message": "Dải cổng không hợp lệ"}), 400

    threading.Thread(target=manager.add_batch_ports, args=(start_port, count, rotate_min), daemon=True).start()
    return jsonify({"status": "success", "message": f"Đã xử lý dồn thành công {count} cổng proxy mới!"})


@app.route("/api/check-all", methods=["POST"])
def api_check_all():
    manager.check_all_parallel()
    return jsonify({"status": "success", "message": "Đang tiến hành quét dải cổng..."})


@app.route("/api/stop-one", methods=["POST"])
def api_stop_one():
    port = int((request.get_json(force=True, silent=True) or {}).get("port"))
    manager.remove_single_port(port)
    return jsonify({"status": "success", "message": f"Đã gỡ cổng {port} khỏi cấu hình hệ thống"})


@app.route("/api/stop-all", methods=["POST"])
def api_stop_all():
    manager.clean_all_system()
    return jsonify({"status": "success", "message": "Đã làm sạch file cấu hình hệ thống và giải phóng cổng"})


@app.route("/api/tor/logs")
def api_tor_logs():
    return jsonify({"logs": manager.get_console_logs()})


@app.route("/api/torrc/raw", methods=["GET", "POST"])
def api_torrc_raw():
    if request.method == "POST":
        payload = request.get_json(force=True, silent=True) or {}
        new_content = payload.get("content", "").strip()
        if not new_content:
            return jsonify({"status": "error", "message": "Nội dung file cấu hình không được để trống!"}), 400
        try:
            Path(SINGLE_TORRC_PATH).write_text(new_content, encoding="utf-8")
            manager.sync_from_torrc_file()
            return jsonify({"status": "success", "message": "Đã lưu và nạp lại tệp torrc hệ thống thành công!"})
        except Exception as e:
            return jsonify({"status": "error", "message": f"Lỗi khi lưu file: {str(e)}"}), 500

    try:
        if os.path.exists(SINGLE_TORRC_PATH):
            return jsonify({"content": Path(SINGLE_TORRC_PATH).read_text(encoding="utf-8")})
        return jsonify({"content": "# File cấu hình hiện không tồn tại trên hệ thống"})
    except Exception as e:
        return jsonify({"content": f"# Lỗi đọc file hệ thống: {str(e)}"})


@app.route("/api/tor/control", methods=["POST"])
def api_tor_control():
    payload = request.get_json(force=True, silent=True) or {}
    action = payload.get("action")
    if action not in {"start", "stop", "restart", "reload"}:
        return jsonify({"ok": False, "message": "Hành động không hợp lệ"}), 400
    try:
        cmd = manager._service_cmd(action)
        if cmd:
            subprocess.run(cmd, check=True)
        elif not manager._direct_tor_control(action):
            return jsonify({"ok": False, "message": "Không tìm thấy systemctl/service hoặc binary tor"}), 500
        if action in {"restart", "reload"}:
            manager.apply_and_reload_torrc()
        return jsonify({"ok": True, "message": f"Dịch vụ Tor đã thực hiện: {action}"})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@app.route("/api/export")
def api_export():
    lines = [f"127.0.0.1:{x['socks_port']}" for x in manager.list_all() if x["status"] == "LIVE"]
    return "\n".join(lines) + ("\n" if lines else ""), 200, {"Content-Type": "text/plain; charset=utf-8"}


# ==============================================================================
# 4. GIAO DIỆN FRONTEND DARK UI HIỆN ĐẠI KHÔNG BỂ FONT
# ==============================================================================
LOGIN_HTML = """
<!doctype html>
<html lang="vi" class="h-full bg-slate-950">
<head><meta charset="utf-8"><title>Đăng nhập Tor Matrix</title><script src="https://cdn.tailwindcss.com"></script></head>
<body class="min-h-screen text-slate-100 flex items-center justify-center p-4">
  <form method="post" class="w-full max-w-sm bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-2xl space-y-4">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div><p class="text-emerald-400 text-xs font-bold uppercase tracking-widest">Tor Centralized Engine</p><h1 class="text-2xl font-black mt-1">Hệ thống Đăng Nhập</h1></div>
    {% if error %}<div class="text-sm bg-rose-500/10 text-rose-300 border border-rose-500/30 rounded-lg p-3">{{ error }}</div>{% endif %}
    <input name="password" type="password" autofocus required placeholder="Mật khẩu" class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-3 outline-none focus:border-emerald-500 text-sm">
    <button class="w-full bg-emerald-600 hover:bg-emerald-500 rounded-lg py-3 font-bold transition text-sm">Vào bảng điều khiển</button>
  </form>
</body>
</html>
"""

DASHBOARD_HTML = """
<!doctype html>
<html lang="vi" class="h-full bg-slate-950">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Tor Http Centralized Matrix</title><script src="https://cdn.tailwindcss.com"></script></head>
<body class="text-slate-100 min-h-screen font-sans">
  <header class="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/95 backdrop-blur">
    <div class="max-w-7xl mx-auto px-4 py-3 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
      <div><p class="text-xs text-emerald-400 font-black uppercase tracking-widest">Single-Process Architecture</p><h1 class="text-xl font-black">Bảng điều khiển Tor HTTP Matrix (/etc/tor/torrc)</h1></div>
      <div class="flex flex-wrap items-center gap-2 text-xs">
        <span class="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-blue-400 font-mono">Mạng Subnet: {{ subnet }}</span>
        <span class="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900">Giới hạn: {{ max_instances }} cổng</span>
        <a href="/logout" class="px-3 py-2 rounded-lg border border-rose-800 bg-rose-950/50 text-rose-200">Thoát</a>
      </div>
    </div>
  </header>

  <main class="max-w-7xl mx-auto p-4 space-y-5">
    <section class="grid grid-cols-2 md:grid-cols-6 gap-3">
      <div class="rounded-lg border border-slate-800 bg-slate-900 p-4"><p class="text-xs text-slate-400 uppercase font-bold">Tổng Cổng</p><p id="stat-total" class="text-3xl font-black">0</p></div>
      <div class="rounded-lg border border-emerald-900 bg-emerald-950/30 p-4"><p class="text-xs text-emerald-300 uppercase font-bold">LIVE (Xanh)</p><p id="stat-live" class="text-3xl font-black text-emerald-300">0</p></div>
      <div class="rounded-lg border border-rose-900 bg-rose-950/30 p-4"><p class="text-xs text-rose-300 uppercase font-bold">DEAD (Lỗi)</p><p id="stat-dead" class="text-3xl font-black text-rose-300">0</p></div>
      <div class="rounded-lg border border-indigo-900 bg-indigo-950/30 p-4"><p class="text-xs text-indigo-300 uppercase font-bold">Mạch IPv6</p><p id="stat-ipv6" class="text-3xl font-black text-indigo-300">0</p></div>
      <div class="rounded-lg border border-amber-900 bg-amber-950/30 p-4"><p class="text-xs text-amber-300 uppercase font-bold">CPU Host</p><p id="stat-cpu" class="text-2xl font-bold text-amber-500 mt-1">0%</p></div>
      <div class="rounded-lg border border-sky-900 bg-sky-950/30 p-4"><p class="text-xs text-sky-300 uppercase font-bold">RAM Host</p><p id="stat-ram" class="text-2xl font-bold text-sky-500 mt-1">0%</p></div>
    </section>

    <section class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="rounded-lg border border-slate-800 bg-slate-900 p-5 space-y-4">
        <h2 class="font-black text-sm uppercase text-slate-300">Cộng dồn cổng mạng mới (Hỗ trợ tạo từ 1 proxy)</h2>
        <div class="grid grid-cols-3 gap-3">
          <label class="text-xs text-slate-400">Cổng đầu<input id="start-port" type="number" value="10000" class="mt-1 w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-emerald-500 text-xs font-mono"></label>
          <label class="text-xs text-slate-400">Số lượng<input id="count" type="number" value="1" min="1" max="{{ max_instances }}" class="mt-1 w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-emerald-500 text-xs font-mono"></label>
          <label class="text-xs text-slate-400">Xoay IP (m)<input id="rotate" type="number" value="5" min="1" class="mt-1 w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-emerald-500 text-xs font-mono"></label>
        </div>
        <button onclick="setupBatch()" class="w-full bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg py-2.5 font-black transition text-xs uppercase tracking-wide">Xác Nhận Khởi Tạo Dồn</button>
      </div>

      <div class="rounded-lg border border-slate-800 bg-slate-900 p-5 flex flex-col justify-between">
        <div>
          <h2 class="font-black text-sm uppercase text-slate-300 mb-2">Thao tác điều khiển Matrix nhanh</h2>
          <div class="grid grid-cols-2 gap-2">
            <button onclick="checkAll()" class="bg-violet-700 hover:bg-violet-600 rounded-lg py-2 font-bold text-xs transition">Quét Lại IP Toàn Bộ</button>
            <button onclick="copyAllLive()" class="bg-emerald-700 hover:bg-emerald-600 rounded-lg py-2 font-bold text-xs transition">Copy Tất Cả Proxy LIVE</button>
          </div>
        </div>
        <div class="grid grid-cols-2 gap-2 mt-2">
          <button onclick="exportLive()" class="bg-slate-800 hover:bg-slate-700 rounded-lg py-2 font-bold text-xs border border-slate-700 transition">Xuất File .TXT</button>
          <button onclick="stopAll()" class="bg-rose-950 border border-rose-800 text-rose-300 hover:bg-rose-900 rounded-lg py-2 font-bold text-xs transition">Dừng & Clear Sạch Torrc</button>
        </div>
      </div>

      <div class="rounded-lg border border-slate-800 bg-slate-900 p-5 flex flex-col justify-between">
        <div>
          <h2 class="font-black text-sm uppercase text-slate-300 mb-2">Dịch Vụ Linux Core System</h2>
          <div class="flex gap-2">
            <button onclick="controlTor('restart')" class="flex-1 bg-amber-600 hover:bg-amber-500 text-slate-950 font-black rounded-lg py-2 text-xs transition">Restart Core Tor</button>
            <button onclick="controlTor('start')" class="flex-1 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg py-2 text-xs transition">Start</button>
          </div>
        </div>
        <div class="bg-slate-950 p-2.5 rounded border border-slate-800/80 text-[11px] font-mono text-slate-400 mt-2">
          Hệ thống ghi cấu hình tập trung vào file hệ thống gốc giúp giảm thiểu tối đa tài nguyên và dung lượng RAM.
        </div>
      </div>
    </section>

    <section class="grid grid-cols-1 gap-4">
      <div class="rounded-lg border border-slate-800 bg-slate-900 p-4 space-y-3">
        <div class="flex justify-between items-center">
          <h2 class="font-black text-sm uppercase text-slate-300">Trình Chỉnh Sửa Trực Tiếp File Cấu Hình Tổng: /etc/tor/torrc</h2>
          <div class="space-x-1">
            <button onclick="loadRawTorrc()" class="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1 rounded text-xs border border-slate-700 transition">Đọc/Tải lại file</button>
            <button onclick="saveRawTorrc()" class="bg-blue-600 hover:bg-blue-500 text-white px-4 py-1 rounded text-xs font-bold transition">Lưu & Nạp Cấu Hình</button>
          </div>
        </div>
        <textarea id="torrc-raw-editor" rows="10" class="w-full bg-slate-950 p-3 rounded-lg border border-slate-800 text-slate-300 font-mono text-xs focus:outline-none focus:border-blue-500 whitespace-pre" placeholder="# Đang đọc nội dung file /etc/tor/torrc..."></textarea>
      </div>
    </section>

    <section class="rounded-lg border border-slate-800 bg-slate-900 p-4 space-y-2">
      <div class="flex justify-between items-center"><h2 class="font-black text-sm uppercase text-slate-300">Nhật ký lõi hệ thống dịch vụ Tor (Realtime Log)</h2><button onclick="fetchLogs()" class="bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 px-3 py-1 rounded text-xs transition">Tải Lại Log</button></div>
      <pre id="tor-logs-console" class="bg-slate-950 p-3 rounded-lg border border-slate-800 text-emerald-400 font-mono text-xs h-36 overflow-y-auto whitespace-pre-wrap">Đang phân tích log hệ thống...</pre>
    </section>

    <section class="rounded-lg border border-slate-800 bg-slate-900 overflow-hidden">
      <div class="p-3 bg-slate-950/50 border-b border-slate-800"><input id="search" oninput="renderTable()" placeholder="Tìm kiếm nhanh cổng mạng, quốc gia hoặc Exit IP..." class="w-full max-w-sm bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 outline-none focus:border-emerald-500 text-xs font-mono"></div>
      <div class="overflow-x-auto"><table class="w-full text-xs text-left font-mono"><thead class="bg-slate-950 text-slate-400 uppercase border-b border-slate-800"><tr><th class="p-3">Proxy HTTP</th><th class="p-3">Exit IP Thiết Bị</th><th class="p-3">Trạng thái</th><th class="p-3">Cổng HTTP Port</th><th class="p-3">Chuẩn Mạng</th><th class="p-3">Quốc gia</th><th class="p-3">Tốc Độ Phản Hồi</th><th class="p-3 text-right">Hành động</th></tr></thead><tbody id="rows" class="divide-y divide-slate-800/60"></tbody></table></div>
    </section>
  </main>

  <div id="toast" class="fixed bottom-4 right-4 hidden max-w-sm rounded-lg border p-4 shadow-xl z-50 text-xs font-bold"></div>

  <script>
    const csrfToken = "{{ csrf_token() }}";
    let rows = [];

    const fn = {
      toast: function(m, ok=true) {
        const el = document.getElementById("toast");
        el.className = `fixed bottom-4 right-4 max-w-sm rounded-lg border p-4 shadow-xl z-50 text-xs font-bold ${ok ? "bg-emerald-950 border-emerald-700 text-emerald-100" : "bg-rose-950 border-rose-700 text-rose-100"}`;
        el.textContent = m;
        el.classList.remove("hidden");
        setTimeout(() => el.classList.add("hidden"), 3000);
      }
    };

    async function post(url, payload={}) {
      const res = await fetch(url, { method: "POST", headers: {"Content-Type": "application/json", "X-CSRFToken": csrfToken}, body: JSON.stringify(payload) });
      const data = await res.json();
      fn.toast(data.message || data.error || "Tác vụ hoàn tất", res.ok && data.status !== "error" && data.ok !== false);
      fetchStats();
      return data;
    }
    async function fetchStats() {
      try {
        const res = await fetch("/api/stats"); const data = await res.json(); rows = data.proxies;
        document.getElementById("stat-total").textContent = data.system.total; document.getElementById("stat-live").textContent = data.system.live;
        document.getElementById("stat-dead").textContent = data.system.dead; document.getElementById("stat-ipv6").textContent = data.system.ipv6;
        document.getElementById("stat-cpu").textContent = data.system.cpu + "%"; document.getElementById("stat-ram").textContent = data.system.ram + "%";
        renderTable();
      } catch(e) {}
    }
    function fetchLogs() { fetch("/api/tor/logs").then(r => r.json()).then(d => { const c = document.getElementById("tor-logs-console"); c.textContent = d.logs || "Trống"; c.scrollTop = c.scrollHeight; }); }
    function controlTor(action) { post("/api/tor/control", { action }).then(() => setTimeout(fetchLogs, 1500)); }

    function loadRawTorrc() {
      fetch("/api/torrc/raw").then(r => r.json()).then(d => { document.getElementById("torrc-raw-editor").value = d.content; });
    }
    async function saveRawTorrc() {
      const text = document.getElementById("torrc-raw-editor").value;
      const res = await fetch("/api/torrc/raw", { method: "POST", headers: {"Content-Type": "application/json", "X-CSRFToken": csrfToken}, body: JSON.stringify({content: text}) });
      const data = await res.json(); fn.toast(data.message || data.error, res.ok && data.status !== "error"); fetchStats();
    }

    function renderTable() {
      const q = document.getElementById("search").value.toLowerCase();
      const filtered = rows.filter(p => `${p.socks_port} ${p.ip} ${p.country}`.toLowerCase().includes(q));
      document.getElementById("rows").innerHTML = filtered.map(p => {
        const proxy = `127.0.0.1:${p.socks_port}`;
        const statusClass = p.status === 'LIVE' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : (p.status === 'DEAD' ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20' : 'bg-amber-500/10 text-amber-400 border border-amber-500/20');
        return `<tr class="hover:bg-slate-900/40 transition">
          <td class="p-3 font-bold text-emerald-300">${proxy}</td>
          <td class="p-3 font-bold text-slate-200">${p.ip}</td>
          <td class="p-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${statusClass}">${p.status}</span></td>
          <td class="p-3 text-slate-400 font-bold">${p.socks_port}</td>
          <td class="p-3 text-slate-500">${p.ip_type}</td>
          <td class="p-3 text-slate-300">${p.country}</td>
          <td class="p-3 text-slate-400">⚡ ${p.ping_ms} / ⏳ ${p.check_ms}</td>
          <td class="p-3 text-right"><button onclick="copyStr(${p.socks_port})" class="px-2 py-1 bg-emerald-950 text-emerald-400 border border-emerald-900 rounded text-[11px]">Copy</button> <button onclick="stopOne(${p.socks_port})" class="px-2 py-1 bg-slate-800 text-rose-400 rounded text-[11px] ms-1">Gỡ</button></td>
        </tr>`;
      }).join("") || `<tr><td colspan="8" class="p-4 text-center text-slate-600">Dải cổng trống hoặc không có dữ liệu</td></tr>`;
    }

    function copyStr(p) { navigator.clipboard.writeText(`127.0.0.1:${p}`).then(() => fn.toast("Đã copy proxy HTTP")); }
    function copyAllLive() {
      const txt = rows.filter(p => p.status === "LIVE").map(p => `127.0.0.1:${p.socks_port}`).join("\n");
      if(!txt) { fn.toast("Không có proxy live", false); return; } navigator.clipboard.writeText(txt).then(() => fn.toast("Đã copy toàn bộ live!"));
    }
    function setupBatch() { post("/api/setup", { start_port: Number(document.getElementById("start-port").value), count: Number(document.getElementById("count").value), rotate_min: Number(document.getElementById("rotate").value) }); }
    function checkAll() { post("/api/check-all"); }
    function stopOne(port) { post("/api/stop-one", {port}); }
    function stopAll() { if(confirm("Xóa toàn bộ dải cổng?")) post("/api/stop-all"); }
    function exportLive() { window.open("/api/export", "_blank"); }

    fetchStats(); fetchLogs(); loadRawTorrc();
    setInterval(fetchStats, 5000); setInterval(fetchLogs, 15000);
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    app.run(host=APP_HOST, port=APP_PORT, debug=False)
