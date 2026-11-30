#!/usr/bin/env python3
"""
Server Monitoring Dashboard (Local Web)
Zero-dependency, Python stdlib only.
Monitors configured gateways, servers and workstations on Windows.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import html
import http.server
import importlib.util
import json
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import urlparse

PORT = 8765
# Tanpa ini, proses anak (ping/arp/powershell) memunculkan jendela konsol
# sendiri saat dashboard dijalankan hidden via pythonw (autostart).
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard_config.json")
CONFIG_LOCK = threading.Lock()
DEFAULT_CONFIG = {
    "telegram_schedule_enabled": False,
    "telegram_schedule_time": "08:00",
    "last_sent_date": "",
    "last_sent_at": "",
    "telegram_offline_alert_enabled": False,
    "offline_check_interval_sec": 60,
    "offline_fail_threshold": 2,
    "node_alert_state": {},
}

def clamp_int(value, default, lo, hi):
    try:
        return min(hi, max(lo, int(value)))
    except (TypeError, ValueError):
        return default

def validate_schedule_time(t):
    if not isinstance(t, str):
        return False
    m = re.match(r"^(\d{2}):(\d{2})$", t.strip())
    if not m:
        return False
    hh, mm = int(m.group(1)), int(m.group(2))
    return 0 <= hh <= 23 and 0 <= mm <= 59

def get_dashboard_config(config_path=None):
    path = config_path or CONFIG_PATH
    with CONFIG_LOCK:
        cfg = dict(DEFAULT_CONFIG)
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    cfg["telegram_schedule_enabled"] = bool(data.get("telegram_schedule_enabled", False))
                    t = str(data.get("telegram_schedule_time", "08:00")).strip()
                    cfg["telegram_schedule_time"] = t if validate_schedule_time(t) else "08:00"
                    cfg["last_sent_date"] = str(data.get("last_sent_date", "") or "")
                    cfg["last_sent_at"] = str(data.get("last_sent_at", "") or "")
                    cfg["telegram_offline_alert_enabled"] = bool(data.get("telegram_offline_alert_enabled", False))
                    cfg["offline_check_interval_sec"] = clamp_int(data.get("offline_check_interval_sec"), 60, 15, 600)
                    cfg["offline_fail_threshold"] = clamp_int(data.get("offline_fail_threshold"), 2, 1, 10)
                    st = data.get("node_alert_state")
                    cfg["node_alert_state"] = st if isinstance(st, dict) else {}
            except Exception:
                pass
        return cfg

def save_dashboard_config(new_cfg, config_path=None):
    path = config_path or CONFIG_PATH
    if "telegram_schedule_time" in new_cfg:
        t = str(new_cfg["telegram_schedule_time"]).strip()
        if not validate_schedule_time(t):
            return False, "Format jam tidak valid (gunakan HH:MM 24 jam, mis. 08:00)"
    with CONFIG_LOCK:
        cur = dict(DEFAULT_CONFIG)
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    old = json.load(f)
                if isinstance(old, dict):
                    cur.update(old)
            except Exception:
                pass
        if "telegram_schedule_enabled" in new_cfg:
            cur["telegram_schedule_enabled"] = bool(new_cfg["telegram_schedule_enabled"])
        if "telegram_schedule_time" in new_cfg:
            cur["telegram_schedule_time"] = str(new_cfg["telegram_schedule_time"]).strip()
        if "last_sent_date" in new_cfg:
            cur["last_sent_date"] = str(new_cfg["last_sent_date"] or "")
        if "last_sent_at" in new_cfg:
            cur["last_sent_at"] = str(new_cfg["last_sent_at"] or "")
        if "telegram_offline_alert_enabled" in new_cfg:
            cur["telegram_offline_alert_enabled"] = bool(new_cfg["telegram_offline_alert_enabled"])
        if "offline_check_interval_sec" in new_cfg:
            cur["offline_check_interval_sec"] = clamp_int(new_cfg["offline_check_interval_sec"], 60, 15, 600)
        if "offline_fail_threshold" in new_cfg:
            cur["offline_fail_threshold"] = clamp_int(new_cfg["offline_fail_threshold"], 2, 1, 10)
        if "node_alert_state" in new_cfg and isinstance(new_cfg["node_alert_state"], dict):
            cur["node_alert_state"] = new_cfg["node_alert_state"]
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(cur, f, indent=2)
        os.replace(tmp_path, path)
    return True, None

# Use loopback for the first run; real inventory stays outside Git.
CATALOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nodes.json")


def load_node_catalog(path=CATALOG_PATH):
    try:
        with open(path, encoding="utf-8-sig") as f:
            nodes = json.load(f)
    except FileNotFoundError:
        return [{"ip": "127.0.0.1", "default_name": "Localhost", "role": "workstation"}]
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("nodes.json harus berupa array yang berisi minimal satu node")
    seen = set()
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError("Setiap node harus berupa objek JSON")
        ip = node.get("ip")
        name = node.get("default_name")
        role = node.get("role")
        script = node.get("winrm_script")
        if not isinstance(ip, str) or not is_valid_node_ip(ip) or ip != ip.strip() or ip in seen:
            raise ValueError("Setiap node memerlukan alamat IPv4 unik dan valid")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("default_name wajib diisi")
        if role not in ("gateway", "server", "winrm_server", "workstation"):
            raise ValueError("role node tidak dikenal")
        if script is not None and (role != "winrm_server" or not isinstance(script, str) or not re.fullmatch(r"diag_[A-Za-z0-9_]+[.]py", script)):
            raise ValueError("winrm_script harus berupa nama file diag_*.py untuk node winrm_server")
        seen.add(ip)
    return sorted(nodes, key=node_sort_key)


SERVER_CATALOG = []

def node_sort_key(node):
    # ponytail: natural sort on ASCII digits; upgrade to natsort if non-ASCII numbers appear
    role_priority = {"gateway": 0, "winrm_server": 1, "server": 1, "workstation": 2}.get(node.get("role", ""), 3)
    name = node.get("default_name") or node.get("name") or node.get("ip", "")
    return (role_priority, [int(c) if c.isdigit() else c.lower() for c in re.split(r"(\d+)", name)])


def query_netbios_name(ip, timeout=0.25):
    query = b'\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01'
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, (ip, 137))
        data, _ = s.recvfrom(1024)
        if len(data) > 57:
            num_names = data[56]
            offset = 57
            for _ in range(num_names):
                if offset + 18 > len(data): break
                name_bytes = data[offset:offset+15]
                suffix = data[offset+15]
                flags = int.from_bytes(data[offset+16:offset+18], 'big')
                is_group = (flags & 0x8000) != 0
                if not is_group and suffix == 0x00:
                    return name_bytes.decode('ascii', errors='replace').strip()
                offset += 18
    except Exception:
        pass
    finally:
        s.close()
    return None

def check_tcp_port(ip, port, timeout=0.25):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        res = s.connect_ex((ip, port))
        ms = max(1, round((time.time() - t0) * 1000))
        return (res == 0), ms
    except Exception:
        return False, None
    finally:
        s.close()

def check_arp(ip):
    try:
        r = subprocess.run(["arp", "-a", ip], capture_output=True, text=True, timeout=0.5, creationflags=NO_WINDOW)
        return any(ip in l and "dynamic" in l for l in r.stdout.splitlines())
    except Exception:
        return False

def ping_host(ip, timeout_ms=350):
    try:
        r = subprocess.run(
            ["ping", "-n", "1", "-w", str(timeout_ms), ip],
            capture_output=True, text=True, timeout=timeout_ms / 1000 + 0.6,
            creationflags=NO_WINDOW
        )
        up = (r.returncode == 0)
        ms = None
        if up:
            m = re.search(r"(?:time[=<]|waktu[=<])\s*(\d+)ms", r.stdout, re.IGNORECASE)
            ms = int(m.group(1)) if m else 1
        return up, ms
    except Exception:
        return False, None

def run_winrm_diagnostic(script_filename, days=1):
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    script_path = os.path.join(scripts_dir, script_filename)
    if not os.path.isfile(script_path):
        return {"error": f"Script not found: {script_filename}"}
    try:
        spec = importlib.util.spec_from_file_location("diag_mod", script_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        pw = mod.load_password()
        now = datetime.now()
        start = now - timedelta(days=days) if days > 0 else now.replace(hour=0, minute=0, second=0, microsecond=0)

        ident_raw = mod.collect_identity(pw)
        ident = mod.parse_json(ident_raw, default={"raw": ident_raw})

        acc_raw = mod.collect_accurate(pw, start, now)
        acc = mod.parse_json(acc_raw, default={"raw": acc_raw})

        rst_raw = mod.collect_restart_events(pw, start, now)
        rst = mod.parse_json(rst_raw, default=[])

        winrm_err = None
        for raw in (ident_raw, acc_raw, rst_raw):
            if isinstance(raw, str) and "WINRM_ERROR" in raw:
                winrm_err = raw.split("WINRM_ERROR:", 1)[-1].strip()
                break

        return {
            "identity": ident,
            "accurate": acc,
            "restarts": mod.as_list(rst),
            "period": {"start": str(start), "end": str(now)},
            "error": winrm_err
        }
    except Exception as e:
        return {"error": str(e)}

def inspect_node(node_cfg, fetch_winrm=True):
    ip = node_cfg["ip"]
    up, ping_ms = ping_host(ip)
    nb_name = query_netbios_name(ip)

    # Probe ports
    fb_open, fb_ms = check_tcp_port(ip, 3051)
    if not fb_open:
        fb_open, fb_ms = check_tcp_port(ip, 3050)
    smb_open, smb_ms = check_tcp_port(ip, 445)
    ad_open, ad_ms = check_tcp_port(ip, 7070)
    http_open, http_ms = check_tcp_port(ip, 80)
    winrm_port, winrm_ms = check_tcp_port(ip, 5985)

    alt_ms = (fb_ms if fb_open else None) or (smb_ms if smb_open else None) or (ad_ms if ad_open else None) or (http_ms if http_open else None) or (winrm_ms if winrm_port else None)
    if not up:
        if fb_open or smb_open or ad_open or http_open or winrm_port or nb_name:
            up = True
            ping_ms = alt_ms
        elif check_arp(ip):
            up = True
            ping_ms = 1

    display_name = node_cfg.get("default_name") or ip
    latency = ping_ms if (up and ping_ms is not None) else (1 if up else None)

    res = {
        "ip": ip,
        "name": display_name,
        "role": node_cfg.get("role", "node"),
        "up": up,
        "latency_ms": latency,
        "ports": {
            "firebird_3051": fb_open,
            "smb_445": smb_open,
            "anydesk_7070": ad_open,
            "http_80": http_open,
            "winrm_5985": winrm_port
        },
        "winrm": None
    }

    # Jika server mendukung diagnostik WinRM penuh
    if fetch_winrm and node_cfg.get("winrm_script") and up:
        res["winrm"] = run_winrm_diagnostic(node_cfg["winrm_script"])
    elif http_open and up:
        res["http_info"] = check_http_header(ip)

    res["analysis"] = analyze_node_daily(res)
    return res

def check_http_header(ip, timeout=0.8):
    # ponytail: lightweight HEAD probe for clock skew / Apache banner; add phpMyAdmin SQL check if deep DB triage needed
    info = {"status": None, "server": "", "clock_skew": False, "date_str": ""}
    try:
        req = urllib.request.Request(f"http://{ip}/", method="HEAD")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            info["status"] = resp.status
            info["server"] = resp.headers.get("Server", "")
            date_hdr = resp.headers.get("Date", "")
            info["date_str"] = date_hdr
            if date_hdr:
                from email.utils import parsedate_to_datetime
                dt = parsedate_to_datetime(date_hdr)
                local_utc = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now(timezone.utc).replace(tzinfo=None)
                if abs((dt - local_utc).total_seconds()) > 3600:
                    info["clock_skew"] = True
    except Exception:
        pass
    return info

def analyze_node_daily(node):
    if not node.get("up"):
        return {
            "status": "OFFLINE",
            "badge": "critical",
            "summary": "Host tidak merespons (Ping/TCP/ARP offline)"
        }

    role = node.get("role", "node")
    ports = node.get("ports") or {}
    lat = node.get("latency_ms") or 1

    if role == "winrm_server":
        w = node.get("winrm") or {}
        if w.get("error"):
            return {
                "status": "PERLU DICEK",
                "badge": "warning",
                "summary": f"WinRM error: {w['error']}"
            }
        restarts = w.get("restarts") or []
        crash_events = [
            r for r in restarts
            if str(r.get("Id")) in ("41", "6008", "1001")
        ]
        acc = w.get("accurate") or {}
        cur_svcs = acc.get("Current") or []
        if isinstance(cur_svcs, dict):
            cur_svcs = [cur_svcs]
        bad_svcs = [str(s.get("Name") or "Unknown") for s in cur_svcs if isinstance(s, dict) and str(s.get("Status", "")).lower() not in ("running", "4")]

        if crash_events or bad_svcs:
            parts = []
            if crash_events:
                parts.append(f"{len(crash_events)} restart abnormal")
            if bad_svcs:
                parts.append(f"Service mati: {', '.join(bad_svcs)}")
            return {
                "status": "PERLU DICEK",
                "badge": "warning",
                "summary": "; ".join(parts)
            }
        boot = ((w.get("identity") or {}).get("LastBoot") or "-").split(" ")[0]
        svc_count = len(cur_svcs)
        req_1074 = [r for r in restarts if str(r.get("Id")) == "1074"]
        info_extra = f" ({len(req_1074)} shutdown/restart manual)" if req_1074 else ""
        return {
            "status": "AMAN",
            "badge": "healthy",
            "summary": f"Online ({lat} ms) | Boot {boot} | {svc_count} service Running | 0 crash/restart abnormal{info_extra}"
        }

    http_info = node.get("http_info") or {}
    if http_info.get("clock_skew"):
        return {
            "status": "PERLU DICEK",
            "badge": "warning",
            "summary": f"Jam sistem anomali ({http_info.get('date_str')}) — indikasi baterai CMOS/NTP"
        }

    active_p = []
    if ports.get("firebird_3051"): active_p.append("FB 3051")
    if ports.get("smb_445"): active_p.append("SMB")
    if ports.get("anydesk_7070"): active_p.append("AnyDesk")
    if ports.get("http_80"): active_p.append("HTTP 80")
    if ports.get("winrm_5985"): active_p.append("WinRM")
    port_str = ", ".join(active_p) if active_p else "ICMP/ARP"

    return {
        "status": "AMAN",
        "badge": "healthy",
        "summary": f"Online ({lat} ms) | Port: {port_str}"
    }

def load_telegram_credentials():
    return os.environ.get("TELEGRAM_BOT_TOKEN", ""), os.environ.get("TELEGRAM_HOME_CHANNEL", "")

def send_telegram_message(text, token=None, chat_id=None):
    if token is None or chat_id is None:
        env_token, env_chat = load_telegram_credentials()
        if token is None: token = env_token
        if chat_id is None: chat_id = env_chat
    if not token or not chat_id:
        return False, "Kredensial Telegram (TELEGRAM_BOT_TOKEN / TELEGRAM_HOME_CHANNEL) tidak ditemukan"

    def _scrub(s):
        txt = str(s or "")
        clean_tok = str(token).strip()
        if clean_tok:
            txt = txt.replace(clean_tok, "********")
            for part in clean_tok.split():
                if len(part) >= 6:
                    txt = txt.replace(part, "********")
        return re.sub(r"bot[^\s/\"']+", "bot********", txt)

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": text[:4096],
        "parse_mode": "HTML",
        "disable_web_page_preview": "true",
    }).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=payload, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            if resp.status == 200:
                return True, None
            return False, f"HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return False, f"Telegram HTTP {e.code}: {_scrub(body)[:160]}"
    except Exception as e:
        return False, f"Gagal kirim Telegram: {_scrub(e)}"

def generate_daily_report(nodes_data, now=None):
    dt = now or datetime.now()
    total = len(nodes_data)
    online = sum(1 for n in nodes_data if n.get("up"))
    offline = total - online
    fb_count = sum(1 for n in nodes_data if (n.get("ports") or {}).get("firebird_3051"))

    anomalies = []
    for n in nodes_data:
        an = n.get("analysis") or analyze_node_daily(n)
        if an["badge"] != "healthy":
            anomalies.append(f"• <b>{html.escape(n.get('name', ''))}</b> ({html.escape(n.get('ip', ''))}): {html.escape(an['summary'])}")

    lines = [
        "📊 <b>LAPORAN ANALISIS HARIAN SERVER &amp; LAN</b>",
        f"🕐 <i>{dt:%d-%m-%Y %H:%M} waktu lokal</i>",
        "",
        "<b>Ringkasan Jaringan:</b>",
        f"• Total Node: {total} | 🟢 Online: {online} | 🔴 Offline: {offline}",
        f"• 🔌 Firebird 3051 Aktif: {fb_count} node",
        "",
        "<b>⚠️ Perlu Perhatian / Anomali:</b>",
    ]
    if anomalies:
        lines.extend(anomalies)
    else:
        lines.append("• ✅ Tidak ada anomali. Semua node terpantau normal.")

    lines.extend(["", "<b>Core Database Servers (WinRM):</b>"])

    for n in nodes_data:
        if n.get("role") != "winrm_server":
            continue
        an = n.get("analysis") or analyze_node_daily(n)
        icon = "🟢" if an["badge"] == "healthy" else ("🟠" if an["badge"] == "warning" else "🔴")
        lines.append(f"{icon} <b>{html.escape(n.get('name', ''))}</b> ({html.escape(n.get('ip', ''))}): {html.escape(an['status'])}")
        w = n.get("winrm") or {}
        if w and not w.get("error"):
            boot = ((w.get("identity") or {}).get("LastBoot") or "-")
            acc = w.get("accurate") or {}
            svcs = acc.get("Current") or []
            if isinstance(svcs, dict): svcs = [svcs]
            svc_txt = ", ".join(f"{s.get('Name')}={s.get('Status')}" for s in svcs if isinstance(s, dict)) if svcs else "-"
            restarts = w.get("restarts") or []
            lines.append(f"  └ Boot: {html.escape(str(boot))}")
            lines.append(f"  └ Service: {html.escape(svc_txt)}")
            lines.append(f"  └ Event Restart 24j: {len(restarts)} event")
        else:
            lines.append(f"  └ {html.escape(an['summary'])}")

    lines.append("")
    lines.append("<b>Server Non-WinRM:</b>")
    for n in nodes_data:
        if n.get("role") == "server":
            an = n.get("analysis") or analyze_node_daily(n)
            icon = "🟢" if an["badge"] == "healthy" else ("🟠" if an["badge"] == "warning" else "🔴")
            lines.append(f"{icon} <b>{html.escape(n.get('name', ''))}</b> ({html.escape(n.get('ip', ''))}): {html.escape(an['summary'])}")

    lines.append("")
    lines.append("<b>Workstations &amp; Gateway:</b>")
    for n in nodes_data:
        if n.get("role") in ("gateway", "workstation"):
            an = n.get("analysis") or analyze_node_daily(n)
            icon = "🟢" if an["badge"] == "healthy" else ("🟠" if an["badge"] == "warning" else "🔴")
            lines.append(f"{icon} <b>{html.escape(n.get('name', ''))}</b> ({html.escape(n.get('ip', ''))}): {html.escape(an['summary'])}")

    out = []
    tot = 0
    for line in lines:
        if tot + len(line) + 1 > 3900:
            out.append("... (terpotong, lihat dashboard)")
            break
        out.append(line)
        tot += len(line) + 1
    return "\n".join(out)

def scan_all_nodes(fetch_winrm=True):
    with ThreadPoolExecutor(max_workers=25) as executor:
        results = list(executor.map(lambda n: inspect_node(n, fetch_winrm=fetch_winrm), SERVER_CATALOG))
    results.sort(key=node_sort_key)
    return results

def send_telegram_report(nodes_data=None, manual=False, config_path=None):
    if nodes_data is None:
        nodes_data = scan_all_nodes()
    now = datetime.now()
    report_text = generate_daily_report(nodes_data, now=now)
    ok, err = send_telegram_message(report_text)
    if ok:
        upd = {"last_sent_at": now.strftime("%Y-%m-%d %H:%M:%S")}
        if not manual:
            upd["last_sent_date"] = now.strftime("%Y-%m-%d")
        save_dashboard_config(upd, config_path=config_path)
        cfg = get_dashboard_config(config_path=config_path)
        return {
            "ok": True,
            "message": f"Laporan berhasil dikirim ke Telegram ({now:%H:%M:%S})",
            "last_sent_date": cfg["last_sent_date"],
            "last_sent_at": cfg["last_sent_at"],
        }
    return {"ok": False, "error": err or "Gagal mengirim pesan Telegram"}

SEND_LOCK = threading.Lock()

def should_run_schedule(cfg, now_dt):
    if not cfg.get("telegram_schedule_enabled", False):
        return False
    target_time = cfg.get("telegram_schedule_time", "08:00")
    cur_hhmm = now_dt.strftime("%H:%M")
    cur_date = now_dt.strftime("%Y-%m-%d")
    return cur_hhmm == target_time and cfg.get("last_sent_date") != cur_date

def schedule_worker_loop(stop_event=None, check_interval=20, config_path=None):
    while not (stop_event and stop_event.is_set()):
        try:
            now = datetime.now()
            cfg = get_dashboard_config(config_path=config_path)
            if should_run_schedule(cfg, now):
                if SEND_LOCK.acquire(blocking=False):
                    try:
                        # Re-check after lock acquisition
                        cfg2 = get_dashboard_config(config_path=config_path)
                        if should_run_schedule(cfg2, now):
                            res = send_telegram_report(manual=False, config_path=config_path)
                            print(f"[Scheduler] {now:%Y-%m-%d %H:%M:%S} -> {res}")
                    finally:
                        SEND_LOCK.release()
        except Exception as e:
            print(f"[Scheduler] Error: {e}")
        if stop_event:
            stop_event.wait(check_interval)
        else:
            time.sleep(check_interval)

def start_schedule_worker(check_interval=20, config_path=None):
    stop_ev = threading.Event()
    t = threading.Thread(
        target=schedule_worker_loop,
        args=(stop_ev, check_interval, config_path),
        daemon=True,
        name="TelegramScheduler"
    )
    t.start()
    return t, stop_ev

def build_offline_alert_message(new_off, recovered, now=None):
    dt = now or datetime.now()
    lines = [
        "🚨 <b>ALERT MONITORING PC &amp; SERVER</b>",
        f"🕐 <i>{dt:%d-%m-%Y %H:%M:%S} waktu lokal</i>",
        "",
    ]
    if new_off:
        lines.append(f"🔴 <b>OFFLINE ({len(new_off)} node):</b>")
        for n in new_off:
            lines.append(f"• <b>{html.escape(str(n.get('name', '')))}</b> ({html.escape(str(n.get('ip', '')))}): tidak merespons ping/TCP/ARP")
    if recovered:
        if new_off:
            lines.append("")
        lines.append(f"🟢 <b>ONLINE LAGI ({len(recovered)} node):</b>")
        for n in recovered:
            lines.append(f"• <b>{html.escape(str(n.get('name', '')))}</b> ({html.escape(str(n.get('ip', '')))})")
    lines.append("")
    lines.append("<i>Detail: buka dashboard → 🔍 Analysis pada node terkait.</i>")
    return "\n".join(lines)[:3900]

def evaluate_offline_transitions(prev_state, down_nodes, up_nodes, now=None):
    """down_nodes/up_nodes: dict ip -> node dict (node hasil scan).

    Return (newly_offline, recovered, next_state). prev_state/next_state:
    {ip: {"name": ..., "since": "YYYY-MM-DD HH:MM:SS"}}. Node yang sudah
    pernah di-alert tidak dikirim ulang sampai pulih (hindari spam).
    """
    dt = now or datetime.now()
    prev = prev_state if isinstance(prev_state, dict) else {}
    new_off = [down_nodes[ip] for ip in down_nodes if ip not in prev]
    recovered = [up_nodes[ip] for ip in up_nodes if ip in prev]
    next_state = {ip: v for ip, v in prev.items() if ip not in up_nodes}
    for n in new_off:
        next_state[n["ip"]] = {"name": n.get("name", ""), "since": dt.strftime("%Y-%m-%d %H:%M:%S")}
    return new_off, recovered, next_state

def offline_watcher_loop(stop_event=None, config_path=None):
    fails = {}
    while not (stop_event and stop_event.is_set()):
        interval = 60
        try:
            cfg = get_dashboard_config(config_path=config_path)
            interval = cfg["offline_check_interval_sec"]
            if cfg["telegram_offline_alert_enabled"]:
                threshold = cfg["offline_fail_threshold"]
                down, up = {}, {}
                for n in scan_all_nodes(fetch_winrm=False):
                    ip = n["ip"]
                    if n.get("up"):
                        fails.pop(ip, None)
                        up[ip] = n
                    else:
                        fails[ip] = fails.get(ip, 0) + 1
                        if fails[ip] >= threshold:
                            down[ip] = n
                new_off, recovered, next_state = evaluate_offline_transitions(
                    cfg["node_alert_state"], down, up
                )
                if new_off or recovered:
                    ok, err = send_telegram_message(
                        build_offline_alert_message(new_off, recovered, datetime.now())
                    )
                    print(f"[OfflineWatch] {len(new_off)} offline / {len(recovered)} pulih -> {'OK' if ok else err}")
                    if ok:
                        save_dashboard_config({"node_alert_state": next_state}, config_path=config_path)
        except Exception as e:
            print(f"[OfflineWatch] Error: {e}")
        if stop_event:
            stop_event.wait(interval)
        else:
            time.sleep(interval)

def start_offline_watcher(config_path=None):
    stop_ev = threading.Event()
    t = threading.Thread(
        target=offline_watcher_loop,
        args=(stop_ev, config_path),
        daemon=True,
        name="OfflineWatcher"
    )
    t.start()
    return t, stop_ev

def check_port_state(ip, port, timeout=0.45):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        rc = s.connect_ex((ip, port))
        ms = max(1, round((time.time() - t0) * 1000))
        if rc == 0:
            return "OPEN", ms, 0
        if rc == 10061:
            return "REFUSED", ms, rc
        return "TIMEOUT", ms, rc
    except Exception:
        return "ERROR", None, -1
    finally:
        s.close()

def ping_multi(ip, count=3, timeout_ms=400):
    try:
        r = subprocess.run(
            ["ping", "-n", str(count), "-w", str(timeout_ms), ip],
            capture_output=True, text=True, timeout=(count * timeout_ms / 1000) + 1.5,
            creationflags=NO_WINDOW
        )
        up = (r.returncode == 0)
        loss_m = re.search(r"\((\d+)%\s*loss", r.stdout, re.IGNORECASE)
        loss_pct = int(loss_m.group(1)) if loss_m else (0 if up else 100)
        avg_m = re.search(r"(?:Average|Rata-rata)\s*=\s*(\d+)ms", r.stdout, re.IGNORECASE)
        avg_ms = int(avg_m.group(1)) if avg_m else (0 if up else None)
        return up, loss_pct, avg_ms
    except Exception:
        return False, 100, None

def format_duration(sec):
    if sec < 60:
        return f"{sec} detik"
    m = sec // 60
    if m < 60:
        return f"{m} menit"
    h = m // 60
    rem_m = m % 60
    return f"{h} jam {rem_m} menit" if rem_m else f"{h} jam"

def parse_iso_dt(ts):
    try:
        return datetime.strptime(str(ts or "").strip(), "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None

def analyze_winrm_restarts(events, last_boot=None):
    """
    Analisis forensik log restart/shutdown Windows (Event 41, 1074, 6005, 6006, 6008, 1001).
    Menghasilkan diagnosis detail:
      - Apakah DISENGAJA (manual via Start Menu / CLI) atau TIDAK DISENGAJA (mati lampu / drop PSU / BSOD).
      - Pelaku, metode, proses pemanggil, kerapian shutdown (Event 6006), dan durasi downtime.
    """
    def _key(x):
        dt = parse_iso_dt(x.get("Time", ""))
        return dt or datetime.min

    sorted_ev = sorted(events or [], key=_key)
    incidents = []
    used_ids = set()

    for idx, e in enumerate(sorted_ev):
        eid = str(e.get("Id", ""))
        ts_str = str(e.get("Time", ""))
        t_dt = parse_iso_dt(ts_str)
        msg = str(e.get("Message", ""))

        if eid == "1074":
            u_m = re.search(r"(?i)on behalf of user\s+(.+?)\s+for the following reason:", msg)
            if not u_m:
                u_m = re.search(r"(?i)on behalf of user\s+(\S+)", msg)
            user = u_m.group(1).strip() if u_m else "Sistem/User"

            t_m = re.search(r"(?i)shutdown type:\s*([a-zA-Z ]+?)(?:\s+Comment:|$)", msg)
            if not t_m:
                t_m = re.search(r"(?i)initiated the (power off|restart|shutdown)", msg)
            stype = t_m.group(1).strip().lower() if t_m else "restart"

            p_m = re.search(r"(?i)the process\s+(\S+)", msg)
            raw_proc = p_m.group(1).strip() if p_m else ""
            proc_leaf = raw_proc.split("\\")[-1] if raw_proc else "sistem"

            r_m = re.search(r"(?i)for the following reason:\s*(.+?)\s*Reason Code:", msg)
            raw_reason = r_m.group(1).strip() if r_m else ""

            proc_l = proc_leaf.lower()
            reason_l = raw_reason.lower()

            if any(k in proc_l for k in ("startmenuexperiencehost", "explorer", "logonui", "shellexperiencehost")):
                action_status = "DISENGAJA (Manual oleh User)"
                cat = "Manual User"
                method = "Klik tombol Power di Start Menu / Desktop Windows"
            elif "shutdown.exe" in proc_l:
                action_status = "DISENGAJA (Perintah Manual / Skrip)"
                cat = "CLI / Skrip"
                method = "Perintah command line (shutdown.exe)"
            elif any(k in proc_l for k in ("trustedinstaller", "tiworker", "usoclient", "mousocoreworker")) or "windows update" in reason_l or "service pack" in reason_l:
                action_status = "OTOMATIS SISTEM (Windows Update)"
                cat = "Windows Update"
                method = "Pembaruan sistem Windows Update (otomatis)"
            elif "msiexec.exe" in proc_l:
                action_status = "DISENGAJA (Pemasangan Software)"
                cat = "Installer Aplikasi"
                method = f"Installer aplikasi ({proc_leaf})"
            else:
                action_status = f"DIMINTA SISTEM / APLIKASI ({proc_leaf})"
                cat = "Aplikasi/Sistem"
                method = f"Dipicu proses {proc_leaf}"

            # Cek kerapian shutdown (Event 6006) dan waktu boot berikutnya (Event 6005)
            clean_6006 = None
            next_boot_6005 = None
            if t_dt:
                for nxt in sorted_ev[idx+1:]:
                    nxt_dt = parse_iso_dt(nxt.get("Time", ""))
                    if not nxt_dt: continue
                    nxt_id = str(nxt.get("Id"))
                    if nxt_id == "6006" and 0 <= (nxt_dt - t_dt).total_seconds() <= 180 and not clean_6006:
                        clean_6006 = nxt
                    elif nxt_id == "6005" and nxt_dt > t_dt and not next_boot_6005:
                        next_boot_6005 = nxt
                        break
                    elif nxt_id in ("1074", "41"):
                        break

            if "power off" in stype:
                action_lbl = "MATIKAN PC (POWER OFF)"
            elif "restart" in stype:
                action_lbl = "RESTART (REBOOT)"
            else:
                action_lbl = stype.upper()

            detail_lines = [
                f"[{ts_str}] {action_lbl} ({cat})",
                f"   • Status Tindakan : {action_status}",
                f"   • Pelaku          : User '{user}'",
                f"   • Cara / Metode   : {method} (proses: {proc_leaf})",
            ]
            if clean_6006:
                detail_lines.append(f"   • Kerapian        : Shutdown BERSIH & NORMAL (Event 6006 tercatat {clean_6006.get('Time','')})")
            else:
                detail_lines.append("   • Kerapian        : Shutdown diminta (menunggu Event 6006)")

            if next_boot_6005 and t_dt:
                b_dt = parse_iso_dt(next_boot_6005.get("Time", ""))
                if b_dt:
                    diff_sec = int((b_dt - t_dt).total_seconds())
                    dur_str = format_duration(diff_sec)
                    if "power off" in stype and diff_sec > 300:
                        detail_lines.append(f"   • Durasi Mati     : Dimatikan selama {dur_str}, baru dinyalakan pada {next_boot_6005.get('Time','')}")
                    elif "restart" in stype:
                        detail_lines.append(f"   • Downtime        : Server aktif kembali dalam {dur_str} ({next_boot_6005.get('Time','')})")

            incidents.append({
                "time": ts_str,
                "is_crash": False,
                "lines": detail_lines
            })

        elif eid in ("41", "6008", "1001") and idx not in used_ids:
            used_ids.add(idx)
            grp_ids = [eid]
            grp_msgs = [msg]
            if t_dt:
                for j in range(idx+1, len(sorted_ev)):
                    if j in used_ids: continue
                    other = sorted_ev[j]
                    oid = str(other.get("Id"))
                    if oid in ("41", "6008", "1001"):
                        odt = parse_iso_dt(other.get("Time", ""))
                        if odt and abs((odt - t_dt).total_seconds()) <= 120:
                            used_ids.add(j)
                            grp_ids.append(oid)
                            grp_msgs.append(str(other.get("Message", "")))

            is_bsod = ("1001" in grp_ids) or any("bugcheck" in m.lower() for m in grp_msgs)
            unexp_time_str = ""
            for m in grp_msgs:
                m_unexp = re.search(r"(?i)shutdown at\s+(.+?)\s+was unexpected", m)
                if m_unexp:
                    unexp_time_str = m_unexp.group(1).strip()
                    break

            if is_bsod:
                cat = "CRASH / BLUE SCREEN (BSOD)"
                reason_exp = "Sistem mengalami Blue Screen (BSOD) dan restart otomatis."
            else:
                cat = "MATI MENDADAK / KEHILANGAN DAYA LISTRIK"
                reason_exp = "PC mati seketika tanpa proses shutdown Windows (listrik padam / kabel power copot / drop UPS / tombol power ditekan paksa)."

            detail_lines = [
                f"[{ts_str}] CRASH / RESTART ABNORMAL — {cat}",
                f"   • Status Tindakan : TIDAK DISENGAJA (Abnormal)",
                f"   • Indikasi Event   : Event {' + '.join(sorted(set(grp_ids)))}",
                f"   • Akar Masalah     : {reason_exp}",
            ]
            if unexp_time_str:
                detail_lines.append(f"   • Waktu Padam      : Terdeteksi mati pada kisaran {unexp_time_str}")

            incidents.append({
                "time": ts_str,
                "is_crash": True,
                "lines": detail_lines
            })

    incidents.reverse()
    return incidents

def diagnose_offline_node(ip, name, ping_info=None, arp_found=False):
    now = datetime.now()
    diagnoses = [
        "Host tidak merespons ICMP ping, port TCP layanan, maupun tabel ARP (Offline total).",
        "STATUS TINDAKAN: Riwayat Event Log tidak dapat diakses saat PC mati. Tinjau dua kemungkinan berikut:",
        "1. KEMUNGKINAN DISENGAJA: PC dimatikan manual oleh staf saat jam pulang kantor atau saat tidak digunakan.",
        "2. KEMUNGKINAN TIDAK DISENGAJA (Daya/PSU): Kehilangan pasokan daya mendadak, UPS padam, atau kabel power longgar.",
        "3. KEMUNGKINAN TIDAK DISENGAJA (BIOS/POST): PC restart lalu NYANGKUT DI LAYAR BIOS / POST (misal 'CMOS checksum error' / 'Press F1 to continue' / boot disk tidak terbaca).",
        "4. KEMUNGKINAN TIDAK DISENGAJA (Thermal/Freeze): Thermal trip CPU (fan macet/pasta kering) atau Windows hard-freeze.",
        "5. KEMUNGKINAN JARINGAN: Kabel LAN terlepas atau port switch jaringan offline.",
    ]
    remedies = [
        "1. Cek Layar Monitor PC: Periksa langsung apakah berhenti di layar BIOS / POST / F1 / boot error.",
        "2. Cek & Ganti Baterai CMOS (CR2032): Bila jam BIOS sering reset ke tahun awal (misal 2014) atau muncul pesan F1 saat booting, ganti baterai CR2032 di motherboard.",
        "3. Cek Power Supply Unit (PSU): Periksa tegangan/kabel daya & UPS; tukar test PSU bila PC sering mati mendadak saat beban naik.",
        "4. Cek Pendingin CPU: Bersihkan debu heatsink/fan dan ganti pasta termal prosesor untuk cegah thermal trip.",
        "5. Cek Kesehatan Disk (HDD/SSD): Periksa kabel SATA dan jalankan CrystalDiskInfo (cek status S.M.A.R.T. / bad sector).",
        "6. Cek Fisik Kabel LAN: Pastikan lampu indikator port RJ45 NIC dan switch menyala normal.",
    ]
    res = {
        "ip": ip,
        "name": name,
        "role": "offline",
        "up": False,
        "status": "OFFLINE",
        "badge": "critical",
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
        "evidence": {
            "ping": ping_info or {"up": False, "loss_pct": 100, "avg_ms": None},
            "arp_active": arp_found,
            "open_ports": [],
            "dummy_12345": "N/A",
        },
        "diagnoses": diagnoses,
        "remedies": remedies,
    }
    res["report_text"], res["telegram_html"] = format_single_node_reports(res, now)
    return res

def format_single_node_reports(data, now=None):
    dt = now or datetime.now()
    name = data.get("name", data.get("ip", ""))
    ip = data.get("ip", "")
    status = data.get("status", "AMAN")
    badge = data.get("badge", "healthy")
    icon = "🟢" if badge == "healthy" else ("🟠" if badge == "warning" else "🔴")
    ev = data.get("evidence") or {}
    ping_ev = ev.get("ping") or {}
    avg_display = str(ping_ev.get("avg_ms")) if ping_ev.get("avg_ms") is not None else "-"
    open_p = ev.get("open_ports") or []
    diagnoses = data.get("diagnoses") or []
    remedies = data.get("remedies") or []

    # Plain text for Web UI Modal
    txt_lines = [
        f"[{status}] {name} ({ip})",
        f"Waktu Analisis: {dt:%d-%m-%Y %H:%M:%S} waktu lokal",
        "-" * 48,
        "BUKTI TEKNIS:",
        f"• Ping: {'OK' if ping_ev.get('up') else 'TIMEOUT'} (loss {ping_ev.get('loss_pct', 100)}%, avg {avg_display} ms)",
        f"• NetBIOS / ARP: {ev.get('netbios') or '-'} | ARP={'Aktif' if ev.get('arp_active') else 'Tidak ada'}",
        f"• Port Terbuka: {', '.join(str(p) for p in open_p) if open_p else 'Tidak ada'}",
        f"• Uji Firewall (Port 12345): {ev.get('dummy_12345', '-')}",
    ]
    if ev.get("http_info"):
        hi = ev["http_info"]
        txt_lines.append(f"• HTTP/Web: {hi.get('server') or 'Aktif'} | Jam server: {hi.get('date_str') or '-'} {'(SKEW!)' if hi.get('clock_skew') else ''}")
    if ev.get("winrm_summary"):
        for wl in ev["winrm_summary"]:
            txt_lines.append(f"• WinRM: {wl}")

    txt_lines.append("")
    txt_lines.append("ANALISA & AKAR MASALAH:")
    for d in diagnoses:
        if d.startswith("   •") or d.startswith("   -"):
            txt_lines.append(d)
        elif any(d.startswith(k) for k in ("RIWAYAT", "KESIMPULAN", "STATUS", "KEMUNGKINAN")):
            txt_lines.append(f"\n{d}")
        elif d.startswith("• "):
            txt_lines.append(d)
        else:
            txt_lines.append(f"• {d}")

    txt_lines.append("")
    txt_lines.append("LANGKAH PENANGGULANGAN & REKOMENDASI:")
    for r in remedies:
        txt_lines.append(f"{r}")

    # Telegram HTML (line-bounded <= 3900)
    tg_lines = [
        f"{icon} <b>ANALISIS MENDALAM: {html.escape(name)}</b> ({html.escape(ip)})",
        f"Status: <b>{html.escape(status)}</b> | 🕐 <i>{dt:%d-%m-%Y %H:%M} waktu lokal</i>",
        "",
        "<b>Bukti Teknis:</b>",
        f"• Ping: {'OK' if ping_ev.get('up') else 'TIMEOUT'} (loss {ping_ev.get('loss_pct', 100)}%, avg {avg_display} ms)",
        f"• NetBIOS / ARP: {html.escape(str(ev.get('netbios') or '-'))} | ARP={'Aktif' if ev.get('arp_active') else 'Kosong'}",
        f"• Port Terbuka: <code>{', '.join(str(p) for p in open_p) if open_p else 'Tidak ada'}</code>",
        f"• Dummy Port 12345: {html.escape(str(ev.get('dummy_12345', '-')))}",
    ]
    if ev.get("http_info"):
        hi = ev["http_info"]
        tg_lines.append(f"• HTTP/Web: {html.escape(str(hi.get('server') or 'Aktif'))} | Clock={html.escape(str(hi.get('date_str') or '-'))}")
    if ev.get("winrm_summary"):
        for wl in ev["winrm_summary"]:
            tg_lines.append(f"• WinRM: {html.escape(str(wl))}")

    tg_lines.append("")
    tg_lines.append("<b>Analisa &amp; Akar Masalah:</b>")
    for d in diagnoses:
        if d.startswith("   •") or d.startswith("   -"):
            tg_lines.append(f"  {html.escape(d.strip())}")
        elif any(d.startswith(k) for k in ("RIWAYAT", "KESIMPULAN", "STATUS", "KEMUNGKINAN")):
            tg_lines.append(f"\n<b>{html.escape(d)}</b>")
        elif d.startswith("• "):
            tg_lines.append(f"{html.escape(d)}")
        else:
            tg_lines.append(f"• {html.escape(d)}")

    tg_lines.append("")
    tg_lines.append("<b>Penanggulangan &amp; Rekomendasi:</b>")
    for r in remedies:
        tg_lines.append(html.escape(r))

    out = []
    tot = 0
    for line in tg_lines:
        if tot + len(line) + 1 > 3900:
            out.append("... (terpotong)")
            break
        out.append(line)
        tot += len(line) + 1
    return "\n".join(txt_lines), "\n".join(out)

def run_deep_node_analysis(ip, fetch_remote=True, send_telegram=False):
    now = datetime.now()
    ip = (ip or "").strip()
    if not is_valid_node_ip(ip):
        return {"ok": False, "error": f"IP tidak valid: {ip}"}

    node_cfg = next((n for n in SERVER_CATALOG if n["ip"] == ip), None)
    if not node_cfg:
        node_cfg = {"ip": ip, "default_name": ip, "role": "workstation"}
    name = node_cfg.get("default_name") or ip
    role = node_cfg.get("role", "workstation")

    if not fetch_remote:
        # Offline/dry test fixture mode
        res = {
            "ok": True,
            "ip": ip,
            "name": name,
            "role": role,
            "up": True,
            "status": "AMAN",
            "badge": "healthy",
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "evidence": {
                "ping": {"up": True, "loss_pct": 0, "avg_ms": 1},
                "netbios": name,
                "arp_active": True,
                "open_ports": [445, 3051, 7070],
                "dummy_12345": "TIMEOUT(10035)",
            },
            "diagnoses": [
                "Mode simulasi (tanpa probe jaringan aktif).",
            ],
            "remedies": [
                "Cek baterai CMOS CR2032, PSU, pendingin CPU, dan kondisi harddisk secara berkala.",
            ],
        }
        res["report_text"], res["telegram_html"] = format_single_node_reports(res, now)
        return res

    ping_up, loss_pct, avg_ms = ping_multi(ip, count=3, timeout_ms=400)
    arp_found = check_arp(ip)
    nb_name = query_netbios_name(ip)

    probe_ports = [80, 135, 139, 443, 445, 1433, 3050, 3051, 3306, 3389, 5357, 5985, 7070]
    open_ports = []
    port_lat = {}
    with ThreadPoolExecutor(max_workers=14) as ex:
        futs = {p: ex.submit(check_port_state, ip, p, 0.45) for p in probe_ports + [12345]}
        dummy_state, _, dummy_rc = futs[12345].result()
        for p in probe_ports:
            st, ms, _ = futs[p].result()
            if st == "OPEN":
                open_ports.append(p)
                port_lat[p] = ms

    up = ping_up or bool(open_ports) or bool(nb_name) or arp_found
    if not up:
        res = diagnose_offline_node(ip, name, ping_info={"up": False, "loss_pct": loss_pct, "avg_ms": avg_ms}, arp_found=arp_found)
        res["ok"] = True
        if send_telegram:
            tg_ok, tg_err = send_telegram_message(res["telegram_html"])
            res["telegram"] = {"sent": tg_ok, "error": tg_err}
        return res

    diagnoses = []
    remedies = []
    winrm_summary = []
    http_info = None
    status = "AMAN"
    badge = "healthy"

    # 1. WinRM deep check for onboarded servers
    if role == "winrm_server" and node_cfg.get("winrm_script"):
        w = run_winrm_diagnostic(node_cfg["winrm_script"], days=7)
        if w.get("error"):
            status = "PERLU DICEK"
            badge = "warning"
            diagnoses.append(f"WinRM gagal diakses: {w['error']}")
            remedies.append("1. Periksa konektivitas, layanan WinRM, dan konfigurasi adaptor lokal.")
        else:
            ident = w.get("identity") or {}
            boot = ident.get("LastBoot", "-")
            os_name = ident.get("OS", "-")
            restarts = w.get("restarts") or []

            # Analisis mendalam seluruh event restart/shutdown (disengaja vs tidak disengaja)
            incidents = analyze_winrm_restarts(restarts, last_boot=boot)
            crash_incidents = [inc for inc in incidents if inc.get("is_crash")]
            intentional_incidents = [inc for inc in incidents if not inc.get("is_crash")]

            acc = w.get("accurate") or {}
            svcs = acc.get("Current") or []
            if isinstance(svcs, dict): svcs = [svcs]
            bad_svcs = [str(s.get("Name") or "Unknown") for s in svcs if isinstance(s, dict) and str(s.get("Status", "")).lower() not in ("running", "4")]

            winrm_summary.append(f"OS: {os_name} | Boot terakhir: {boot}")
            winrm_summary.append("Services: " + (", ".join(f"{s.get('Name')}={s.get('Status')}" for s in svcs if isinstance(s, dict)) or "-"))
            winrm_summary.append(f"Histori 7 Hari: {len(incidents)} aktivitas power/restart ({len(crash_incidents)} crash/abnormal, {len(intentional_incidents)} disengaja/terjadwal)")

            if incidents:
                diagnoses.append(f"RIWAYAT RESTART & SHUTDOWN (7 HARI TERAKHIR) — {len(incidents)} Kejadian:")
                for inc in incidents:
                    for line in inc["lines"]:
                        diagnoses.append(line)
            else:
                diagnoses.append(f"STATUS UPTIME: Server menyala stabil sejak {boot}. Tidak ada riwayat restart atau shutdown dalam 7 hari terakhir.")

            if crash_incidents or bad_svcs:
                status = "PERLU DICEK"
                badge = "warning"
                if crash_incidents:
                    diagnoses.append(f"KESIMPULAN: Terdeteksi {len(crash_incidents)} kejadian MATI MENDADAK / CRASH (TIDAK DISENGAJA).")
                    remedies.append("1. Cek suplai daya / UPS & PSU server bila muncul Kernel-Power 41 / Event 6008.")
                    remedies.append("2. Periksa suhu CPU dan Event Log WHEA jika reboot terjadi saat jam sibuk.")
                if bad_svcs:
                    diagnoses.append(f"KESIMPULAN SERVICE: Service Accurate/Firebird berstatus tidak Running: {', '.join(bad_svcs)}.")
                    remedies.append("3. Periksa koneksi aktif dan ikuti prosedur perubahan sebelum memulai ulang layanan.")
            else:
                if intentional_incidents:
                    diagnoses.append(f"KESIMPULAN: Semua ({len(intentional_incidents)}) kejadian restart/shutdown tercatat dilakukan secara DISENGAJA (Manual User / Terjadwal). 0 crash abnormal terdeteksi.")
                    remedies.append("1. Jika server memang dimatikan oleh staf saat jam pulang kantor, kondisi ini aman & normal.")
                    remedies.append("2. Jika server harus beroperasi 24 jam untuk melayani database LAN, koordinasikan dengan pengguna agar tidak mematikan PC.")
                    remedies.append("3. Proteksi auto-restart Windows Update aktif; pantau stabilitas beban secara berkala.")
                else:
                    diagnoses.append("KESIMPULAN: Server menyala normal, semua layanan Accurate/Firebird Running, dan 0 indikasi crash/restart abnormal dalam 7 hari.")
                    remedies.append("1. Tidak perlu tindakan darurat. Lanjutkan pemantauan beban jam sibuk secara berkala.")

    # 2. HTTP / Web inspection
    if 80 in open_ports:
        http_info = check_http_header(ip, timeout=1.0)
        if http_info.get("clock_skew"):
            status = "PERLU DICEK"
            badge = "warning"
            diagnoses.append(f"Jam sistem server menyimpang jauh ({http_info.get('date_str')}) — indikasi kuat BATERAI CMOS CR2032 HABIS (jam reset ke 2014). Menyebabkan error SSL/HTTPS.")
            remedies.append("1. Segera ganti baterai CMOS (CR2032) di motherboard, set jam di BIOS, dan jalankan `w32tm /resync`.")
        else:
            diagnoses.append(f"Web Server HTTP (port 80) aktif ({http_info.get('server') or 'Apache/HTTP'}) dengan waktu sistem sinkron.")

    # 3. General workstation / non-WinRM server checks
    if role in ("workstation", "server"):
        if not ping_up and open_ports:
            diagnoses.append("ICMP Ping diblokir Windows Firewall (profil Public), namun host terbukti menyala via TCP port aktif.")
        if 3051 in open_ports:
            diagnoses.append("Firebird (port 3051) terbuka dan merespons normal.")
        elif 7070 in open_ports and role == "workstation":
            if dummy_state == "TIMEOUT":
                diagnoses.append(f"AnyDesk (7070) terbuka, tetapi port 3051 & port uji 12345 TIMEOUT ({dummy_rc}) — membuktikan Firewall/Antivirus (profil Public) masih menyaring paket masuk.")
                remedies.append("1. Jika host ini seharusnya menyediakan Firebird, minta administrator meninjau izin jaringan dan status layanan.")
            elif dummy_state == "REFUSED":
                diagnoses.append("Firewall terbuka (10061 Connection Refused), namun service FirebirdServer25 tidak berjalan atau Accurate terpasang mode Client Only.")
                remedies.append("1. Jika host ini hanya klien database, kondisi ini mungkin normal. Jika host menjalankan database, periksa layanan Firebird.")
        if not remedies:
            remedies.append("1. Host dalam kondisi sehat. Lakukan cek rutin suhu, kebersihan fan, dan kestabilan listrik/UPS.")
        diagnoses.append("Catatan: Windows Event Log hanya tersedia pada node dengan adaptor WinRM yang dikonfigurasi.")

    if not diagnoses:
        diagnoses.append(f"Host online dan merespons normal (latency rata-rata {avg_ms or port_lat.get(7070) or 1} ms).")
    if not remedies:
        remedies.append("1. Tidak ada gangguan terdeteksi.")

    res = {
        "ok": True,
        "ip": ip,
        "name": name,
        "role": role,
        "up": True,
        "status": status,
        "badge": badge,
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
        "evidence": {
            "ping": {"up": ping_up, "loss_pct": loss_pct, "avg_ms": avg_ms},
            "netbios": nb_name,
            "arp_active": arp_found,
            "open_ports": open_ports,
            "dummy_12345": f"{dummy_state}({dummy_rc})",
            "http_info": http_info,
            "winrm_summary": winrm_summary,
        },
        "diagnoses": diagnoses,
        "remedies": remedies,
    }
    res["report_text"], res["telegram_html"] = format_single_node_reports(res, now)

    if send_telegram:
        tg_ok, tg_err = send_telegram_message(res["telegram_html"])
        res["telegram"] = {"sent": tg_ok, "error": tg_err}
    return res

def find_anydesk_exe():
    paths = [
        r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
        r"C:\Program Files\AnyDesk\AnyDesk.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\AnyDesk\AnyDesk.exe"),
    ]
    for p in paths:
        if os.path.isfile(p):
            return p
    return "anydesk.exe"

def is_valid_node_ip(ip):
    # ponytail: regex ipv4 validation; upgrade to ipaddress module if ipv6 added
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", (ip or "").strip())
    if not m:
        return False
    return all(0 <= int(part) <= 255 for part in m.groups())

def port_in_use(port=PORT):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.4)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False
    finally:
        s.close()

def open_explorer_smb(ip, dry_run=False):
    if not is_valid_node_ip(ip):
        return {"ok": False, "error": f"Invalid IP address: {ip}"}
    target = f"\\\\{ip.strip()}"
    if not dry_run:
        try:
            subprocess.Popen(["explorer.exe", target])
        except FileNotFoundError:
            return {"ok": False, "error": "File Explorer tidak ditemukan di PC dashboard."}
        except OSError as exc:
            return {"ok": False, "error": f"Gagal membuka File Explorer: {exc}"}
    return {"ok": True, "action": "smb", "target": target}

def open_anydesk(ip, dry_run=False):
    if not is_valid_node_ip(ip):
        return {"ok": False, "error": f"Invalid IP address: {ip}"}
    exe = find_anydesk_exe()
    target = ip.strip()
    if not dry_run:
        try:
            subprocess.Popen([exe, target])
        except FileNotFoundError:
            return {"ok": False, "error": "AnyDesk tidak ditemukan di PC dashboard."}
        except OSError as exc:
            return {"ok": False, "error": f"Gagal membuka AnyDesk: {exc}"}
    return {"ok": True, "action": "anydesk", "target": target, "exe": exe}

def find_mstsc_exe():
    p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "mstsc.exe")
    return p if os.path.isfile(p) else "mstsc.exe"

def open_rdp(ip, dry_run=False):
    # ponytail: mstsc /v:<ip>; upgrade with /admin or custom .rdp profile if requested
    if not is_valid_node_ip(ip):
        return {"ok": False, "error": f"Invalid IP address: {ip}"}
    exe = find_mstsc_exe()
    target = ip.strip()
    if not dry_run:
        try:
            subprocess.Popen([exe, f"/v:{target}"])
        except FileNotFoundError:
            return {"ok": False, "error": "Remote Desktop tidak ditemukan di PC dashboard."}
        except OSError as exc:
            return {"ok": False, "error": f"Gagal membuka Remote Desktop: {exc}"}
    return {"ok": True, "action": "rdp", "target": target, "exe": exe}

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Server Monitoring Dashboard</title>
<style>
  :root {
    --bg: #0b1120; --panel: #1e293b; --card: #182234; --border: #334155;
    --text: #f8fafc; --muted: #94a3b8; --green: #22c55e;
    --red: #ef4444; --yellow: #eab308; --blue: #38bdf8; --indigo: #818cf8;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; }
  body { background: var(--bg); color: var(--text); padding: 18px 24px; }

  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px; flex-wrap: wrap; gap: 12px; }
  .title-group { display: flex; align-items: baseline; gap: 12px; }
  h1 { font-size: 20px; font-weight: 700; color: #fff; letter-spacing: -0.3px; }
  .badge { font-size: 11px; padding: 3px 8px; border-radius: 4px; background: #334155; color: var(--blue); font-weight: 600; }
  .sub-text { font-size: 12px; color: var(--muted); }

  .controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  select, input[type="text"], input[type="time"] {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    padding: 7px 12px; border-radius: 6px; font-size: 13px; outline: none;
  }
  input[type="text"] { width: 180px; }
  input[type="text"]:focus, input[type="time"]:focus { border-color: var(--blue); }

  button {
    background: #2563eb; color: #fff; border: none; padding: 7px 14px; border-radius: 6px;
    cursor: pointer; font-size: 13px; font-weight: 500; display: flex; align-items: center; gap: 6px;
  }
  button:hover { background: #1d4ed8; }
  button:disabled { background: #475569; cursor: not-allowed; }
  .btn-tg { background: #0284c7; }
  .btn-tg:hover { background: #0369a1; }
  .btn-sm { padding: 5px 10px; font-size: 12px; }

  .schedule-panel {
    background: var(--card); border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 14px; margin-bottom: 18px; display: flex; align-items: center;
    justify-content: space-between; flex-wrap: wrap; gap: 12px; font-size: 13px;
  }
  .sched-left { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
  .sched-toggle { display: flex; align-items: center; gap: 6px; cursor: pointer; user-select: none; font-weight: 600; color: #e2e8f0; }
  .sched-toggle input[type="checkbox"] { width: 16px; height: 16px; accent-color: #38bdf8; cursor: pointer; }
  .sched-status { font-size: 12px; color: var(--muted); }

  /* Stats bar */
  .stats-bar { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .stat-card { background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 12px; }
  .stat-lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; font-weight: 600; margin-bottom: 4px; }
  .stat-val { font-size: 22px; font-weight: 700; font-family: monospace; }

  /* Filter chips */
  .filter-row { display: flex; gap: 8px; margin-bottom: 16px; overflow-x: auto; padding-bottom: 4px; }
  .chip {
    background: var(--panel); border: 1px solid var(--border); color: var(--muted);
    padding: 5px 12px; border-radius: 20px; font-size: 12px; cursor: pointer; white-space: nowrap; user-select: none;
  }
  .chip.active { background: #1e3a8a; border-color: #3b82f6; color: #fff; font-weight: 600; }

  /* Grid */
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px;
    display: flex; flex-direction: column; justify-content: space-between; transition: transform 0.15s, border-color 0.15s;
  }
  .card:hover { border-color: #475569; }
  .card.winrm-card { border-left: 4px solid var(--blue); }

  .card-top { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 10px; }
  .node-name { font-size: 15px; font-weight: 600; color: #fff; word-break: break-all; }
  .node-ip { font-size: 12px; color: var(--muted); font-family: monospace; }

  .status-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-top: 4px; }
  .dot-green { background: var(--green); box-shadow: 0 0 7px var(--green); }
  .dot-red { background: var(--red); box-shadow: 0 0 7px var(--red); }

  .meta-row { display: flex; justify-content: space-between; align-items: center; margin: 8px 0; font-size: 12px; }
  .latency { font-family: monospace; font-weight: 600; }

  /* Tags & port badges */
  .tag-group { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px; }
  .tag { font-size: 10px; padding: 2px 6px; border-radius: 4px; font-weight: 600; text-transform: uppercase; font-family: monospace; }
  .tag-fb { background: #14532d; color: #4ade80; border: 1px solid #166534; }
  .tag-smb { background: #1e293b; color: #94a3b8; border: 1px solid #334155; }
  .tag-http { background: #312e81; color: #a5b4fc; border: 1px solid #3730a3; }
  .tag-winrm { background: #0c4a6e; color: #38bdf8; border: 1px solid #075985; }
  .tag-ad { background: #831843; color: #f472b6; border: 1px solid #9d174d; }
  .tag-clickable { cursor: pointer; user-select: none; transition: transform 0.1s, filter 0.1s; }
  .tag-clickable:hover { transform: translateY(-1px); filter: brightness(1.25); text-decoration: underline; }
  .tag-clickable:active { transform: translateY(0); }

  .card-actions { display: flex; gap: 6px; margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--border); }
  .act-btn {
    flex: 1; background: #0f172a; border: 1px solid var(--border); color: #cbd5e1;
    padding: 5px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; cursor: pointer;
    display: flex; align-items: center; justify-content: center; gap: 4px;
    transition: background 0.15s, border-color 0.15s, color 0.15s;
  }
  .act-btn:hover { background: #1e293b; border-color: var(--blue); color: #fff; }
  .act-btn:active { transform: translateY(1px); }
  .act-btn-an { border-color: #0284c7; color: #38bdf8; }
  .act-btn-an:hover { background: #0c4a6e; border-color: #38bdf8; color: #fff; }

  /* Modal Dialog for Analysis */
  .modal-overlay {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.75); z-index: 1000;
    display: none; align-items: center; justify-content: center; padding: 16px;
    backdrop-filter: blur(2px);
  }
  .modal-overlay.open { display: flex; }
  .modal-card {
    background: #0f172a; border: 1px solid var(--border); border-radius: 10px;
    width: 100%; max-width: 740px; max-height: 88vh; display: flex; flex-direction: column;
    box-shadow: 0 10px 40px rgba(0,0,0,0.8);
  }
  .modal-header {
    display: flex; justify-content: space-between; align-items: center;
    padding: 14px 18px; border-bottom: 1px solid var(--border);
  }
  .modal-title { font-size: 16px; font-weight: 700; color: #fff; display: flex; align-items: center; gap: 10px; }
  .modal-close { background: transparent; border: none; font-size: 18px; color: var(--muted); cursor: pointer; padding: 4px 8px; border-radius: 4px; }
  .modal-close:hover { background: #1e293b; color: #fff; }
  .modal-body {
    padding: 16px 18px; overflow-y: auto; font-size: 12px; line-height: 1.5; color: #cbd5e1;
    font-family: monospace; white-space: pre-wrap; word-break: break-word; background: #0b1120;
  }
  .modal-footer {
    display: flex; justify-content: space-between; align-items: center;
    padding: 12px 18px; border-top: 1px solid var(--border); background: #111c30;
    gap: 10px; flex-wrap: wrap;
  }
  .modal-footer-left { font-size: 12px; color: var(--muted); }
  .modal-footer-right { display: flex; gap: 8px; }

  #toast {
    visibility: hidden; min-width: 250px; background: #0f172a; color: var(--blue);
    border: 1px solid var(--blue); text-align: center; border-radius: 6px; padding: 10px 16px;
    position: fixed; z-index: 999; bottom: 20px; right: 24px; font-size: 13px; font-weight: 500;
    box-shadow: 0 4px 16px rgba(0,0,0,0.6); opacity: 0; transition: opacity 0.25s, bottom 0.25s;
  }
  #toast.show { visibility: visible; opacity: 1; bottom: 28px; }

  /* Service Box for WinRM & Daily Analysis */
  .analysis-box { margin-top: 10px; border-top: 1px solid var(--border); padding-top: 8px; font-size: 11px; }
  .analysis-hdr { display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; color: var(--muted); font-weight: 600; }
  .analysis-text { color: #cbd5e1; line-height: 1.4; word-break: break-word; }
  .winrm-details { margin-top: 8px; border-top: 1px dashed var(--border); padding-top: 8px; font-size: 11px; }
  .winrm-row { display: flex; justify-content: space-between; padding: 2px 0; }
  .pill { font-size: 10px; padding: 1px 5px; border-radius: 3px; font-weight: 600; }
  .pill-ok { background: #14532d; color: #4ade80; }
  .pill-warn { background: #78350f; color: #fde047; }
  .pill-err { background: #7f1d1d; color: #f87171; }
  .restart-log { background: #0b1120; border-radius: 4px; padding: 6px; margin-top: 6px; font-size: 11px; color: #cbd5e1; max-height: 80px; overflow-y: auto; }

  .spinner { display: inline-block; width: 13px; height: 13px; border: 2px solid #fff; border-top-color: transparent; border-radius: 50%; animation: spin 0.8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>

<header>
  <div>
    <div class="title-group">
      <h1>Server & LAN Monitoring</h1>
      <span class="badge" id="node-badge">Nodes</span>
    </div>
    <div class="sub-text" id="last-updated">Memuat status...</div>
  </div>

  <div class="controls">
    <input type="text" id="search-input" placeholder="Cari nama / IP..." oninput="renderCards()">
    <select id="auto-refresh-select" onchange="setupAutoRefresh()">
      <option value="0">Auto: Mati</option>
      <option value="15" selected>Auto: 15s</option>
      <option value="30">Auto: 30s</option>
      <option value="60">Auto: 60s</option>
    </select>
    <button id="btn-refresh" onclick="fetchData()">
      <span id="btn-icon">↻</span> Periksa Sekarang
    </button>
    <button id="btn-telegram" class="btn-tg" onclick="sendTelegramNow()">
      <span id="tg-icon">📢</span> Kirim Telegram
    </button>
  </div>
</header>

<div class="schedule-panel">
  <div class="sched-left">
    <label class="sched-toggle">
      <input type="checkbox" id="sched-enabled">
      Kirim Otomatis Telegram
    </label>
    <span class="sub-text">Jam:</span>
    <input type="time" id="sched-time" value="08:00">
    <button id="btn-save-sched" class="btn-sm" onclick="saveSchedule()">Simpan Jadwal</button>
  </div>
  <div class="sched-left">
    <label class="sched-toggle">
      <input type="checkbox" id="offline-alert-enabled" checked>
      Alert Telegram saat PC/Server Mati
    </label>
    <span class="sub-text">Cek tiap</span>
    <input type="text" id="offline-interval" style="width:60px" value="60">
    <span class="sub-text">detik</span>
    <button id="btn-save-alert" class="btn-sm" onclick="saveSchedule()">Simpan Alert</button>
  </div>
  <div class="sched-status" id="sched-status">Memuat jadwal...</div>
</div>

<div class="stats-bar">
  <div class="stat-card">
    <div class="stat-lbl">Total Node</div>
    <div class="stat-val" id="stat-total">22</div>
  </div>
  <div class="stat-card">
    <div class="stat-lbl">Online</div>
    <div class="stat-val" style="color:var(--green)" id="stat-online">-</div>
  </div>
  <div class="stat-card">
    <div class="stat-lbl">Offline</div>
    <div class="stat-val" style="color:var(--red)" id="stat-offline">-</div>
  </div>
  <div class="stat-card">
    <div class="stat-lbl">Firebird (3051)</div>
    <div class="stat-val" style="color:var(--blue)" id="stat-fb">-</div>
  </div>
</div>

<div class="filter-row">
  <div class="chip active" id="chip-all" onclick="setFilter('all', this)">Semua</div>
  <div class="chip" onclick="setFilter('online', this)">Online</div>
  <div class="chip" onclick="setFilter('offline', this)">Offline</div>
  <div class="chip" onclick="setFilter('firebird', this)">Accurate / Firebird (3051)</div>
  <div class="chip" onclick="setFilter('winrm', this)">Core Server (WinRM)</div>
</div>

<div class="grid" id="grid-container"></div>

<script>
let allData = [];
let activeFilter = 'all';
let autoRefreshTimer = null;

function setFilter(flt, el) {
  activeFilter = flt;
  document.querySelectorAll('.filter-row .chip').forEach(c => c.classList.remove('active'));
  el.classList.add('active');
  renderCards();
}

function renderCards() {
  const q = (document.getElementById('search-input').value || '').toLowerCase().trim();
  const container = document.getElementById('grid-container');

  const filtered = allData.filter(d => {
    // Search filter
    const matchesSearch = !q || d.name.toLowerCase().includes(q) || d.ip.includes(q);
    if (!matchesSearch) return false;

    // Tab filter
    if (activeFilter === 'online') return d.up;
    if (activeFilter === 'offline') return !d.up;
    if (activeFilter === 'firebird') return d.ports && d.ports.firebird_3051;
    if (activeFilter === 'winrm') return d.role === 'winrm_server';
    return true;
  });

  if (filtered.length === 0) {
    container.innerHTML = '<div style="grid-column: 1/-1; text-align: center; color: var(--muted); padding: 40px 0;">Tidak ada server yang sesuai dengan filter.</div>';
    return;
  }

  container.innerHTML = filtered.map(d => {
    const isWinRM = d.role === 'winrm_server';
    const dotClass = d.up ? 'dot-green' : 'dot-red';
    const statusText = d.up ? (d.latency_ms + ' ms') : 'OFFLINE';
    const statusColor = d.up ? 'var(--green)' : 'var(--red)';

    // Port badges
    const p = d.ports || {};
    let badges = [];
    if (p.firebird_3051) badges.push('<span class="tag tag-fb">FB 3051</span>');
    if (p.smb_445) badges.push(`<span class="tag tag-smb tag-clickable" onclick="openSmb('${d.ip}')" title="Klik untuk buka \\\\${d.ip} di File Explorer">SMB 445 ↗</span>`);
    if (p.anydesk_7070) badges.push(`<span class="tag tag-ad tag-clickable" onclick="openAnydesk('${d.ip}')" title="Klik untuk koneksi AnyDesk ke ${d.ip}">AnyDesk ↗</span>`);
    if (p.http_80) badges.push('<span class="tag tag-http">HTTP 80</span>');
    if (p.winrm_5985) badges.push('<span class="tag tag-winrm">WinRM</span>');

    // WinRM Service details
    let winrmHtml = '';
    if (isWinRM && d.winrm) {
      const w = d.winrm;
      if (w.error) {
        winrmHtml = `<div class="winrm-details"><span style="color:var(--yellow)">WinRM: ${escHtml(w.error)}</span></div>`;
      } else {
        let svcsHtml = '';
        if (w.accurate && w.accurate.Current) {
          const svcs = Array.isArray(w.accurate.Current) ? w.accurate.Current : [w.accurate.Current];
          svcsHtml = svcs.map(s => {
            const isRun = s.Status === 'Running';
            const cls = isRun ? 'pill pill-ok' : 'pill pill-err';
            return `<div class="winrm-row"><span>${escHtml(String(s.Name ?? ''))}</span><span class="${cls}">${escHtml(String(s.Status ?? ''))}</span></div>`;
          }).join('');
        }

        let restartHtml = '';
        const restarts = w.restarts || [];
        if (restarts.length > 0) {
          restartHtml = `<div class="restart-log">${restarts.map(r => `<div><b>${escHtml(String(r.Time ?? ''))}</b>: Event ${escHtml(String(r.Id ?? ''))}</div>`).join('')}</div>`;
        } else {
          restartHtml = `<div class="winrm-row" style="color:var(--green)"><span>Restarts 24h</span><span>0 event</span></div>`;
        }

        const boot = (w.identity && w.identity.LastBoot) ? String(w.identity.LastBoot).split(' ')[0] : '-';
        winrmHtml = `
          <div class="winrm-details">
            <div class="winrm-row"><span>Booted</span><span style="font-family:monospace">${escHtml(boot)}</span></div>
            ${svcsHtml}
            ${restartHtml}
          </div>
        `;
      }
    }

    const an = d.analysis || { status: 'AMAN', badge: 'healthy', summary: '' };
    let anBadgeCls = 'pill-ok';
    if (an.badge === 'warning') anBadgeCls = 'pill-warn';
    else if (an.badge === 'critical') anBadgeCls = 'pill-err';
    const anHtml = `
      <div class="analysis-box">
        <div class="analysis-hdr">
          <span>Analisis Harian</span>
          <span class="pill ${anBadgeCls}">${escHtml(an.status)}</span>
        </div>
        <div class="analysis-text">${escHtml(an.summary || '-')}</div>
      </div>
    `;

    return `
      <div class="card ${isWinRM ? 'winrm-card' : ''}">
        <div>
          <div class="card-top">
            <div>
              <div class="node-name">${escHtml(d.name)}</div>
              <div class="node-ip">${d.ip}</div>
            </div>
            <span class="status-dot ${dotClass}" title="${d.up ? 'Online' : 'Offline'}"></span>
          </div>
          <div class="meta-row">
            <span style="color:var(--muted)">Latency / Ping</span>
            <span class="latency" style="color:${statusColor}">${statusText}</span>
          </div>
          <div class="tag-group">${badges.join('')}</div>
        </div>
        ${anHtml}
        ${winrmHtml}
        <div class="card-actions">
          <button class="act-btn" onclick="openSmb('${d.ip}')" title="Buka \\\\${d.ip} di File Explorer">📁 Explorer</button>
          <button class="act-btn" onclick="openRdp('${d.ip}')" title="Koneksi Remote Desktop (RDP) ke ${d.ip}">🪟 RDP</button>
          <button class="act-btn" onclick="openAnydesk('${d.ip}')" title="Koneksi AnyDesk ke ${d.ip}">🖥️ AnyDesk</button>
          <button class="act-btn act-btn-an" onclick="analyzeNode('${d.ip}')" title="Analisis forensik ${escHtml(d.name)} (kirim Telegram manual dari modal)">🔍 Analysis</button>
        </div>
      </div>
    `;
  }).join('');
}

function updateStats() {
  const online = allData.filter(d => d.up).length;
  const offline = allData.length - online;
  const fb = allData.filter(d => d.ports && d.ports.firebird_3051).length;

  document.getElementById('stat-total').innerText = allData.length;
  document.getElementById('stat-online').innerText = online;
  document.getElementById('stat-offline').innerText = offline;
  document.getElementById('stat-fb').innerText = fb;
  const badge = document.getElementById('node-badge');
  if (badge) badge.innerText = allData.length + ' Nodes';
  const chipAll = document.getElementById('chip-all');
  if (chipAll) chipAll.innerText = 'Semua (' + allData.length + ')';
}

function fetchData() {
  const btn = document.getElementById('btn-refresh');
  const icon = document.getElementById('btn-icon');
  btn.disabled = true;
  icon.innerHTML = '<span class="spinner"></span>';

  fetch('/api/scan')
    .then(r => r.json())
    .then(data => {
      allData = data;
      updateStats();
      renderCards();
      document.getElementById('last-updated').innerText = 'Terakhir diperiksa: ' + new Date().toLocaleTimeString();
    })
    .catch(err => {
      console.error(err);
      document.getElementById('last-updated').innerText = 'Gagal memeriksa status: ' + err;
    })
    .finally(() => {
      btn.disabled = false;
      icon.innerText = '↻';
    });
}

function setupAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
  const sec = parseInt(document.getElementById('auto-refresh-select').value, 10);
  if (sec > 0) {
    autoRefreshTimer = setInterval(fetchData, sec * 1000);
  }
}

window.addEventListener('DOMContentLoaded', () => {
  fetchData();
  loadSchedule();
  setupAutoRefresh();
});

function escHtml(s) {
  return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function updateScheduleStatusText(cfg) {
  const el = document.getElementById('sched-status');
  if (!el || !cfg) return;
  const state = cfg.telegram_schedule_enabled ? ('Aktif (' + cfg.telegram_schedule_time + ' waktu lokal)') : 'Nonaktif';
  const alert = cfg.telegram_offline_alert_enabled
    ? ('ON tiap ' + cfg.offline_check_interval_sec + 's')
    : 'OFF';
  const last = cfg.last_sent_at ? (' | Terakhir report: ' + cfg.last_sent_at) : '';
  const downCount = cfg.node_alert_state ? Object.keys(cfg.node_alert_state).length : 0;
  const down = downCount ? (' | Node offline: ' + downCount) : '';
  el.innerText = 'Report harian: ' + state + ' | Alert node mati: ' + alert + last + down;
}

function loadSchedule() {
  fetch('/api/schedule')
    .then(r => r.json())
    .then(cfg => {
      document.getElementById('sched-enabled').checked = !!cfg.telegram_schedule_enabled;
      if (cfg.telegram_schedule_time) {
        document.getElementById('sched-time').value = cfg.telegram_schedule_time;
      }
      document.getElementById('offline-alert-enabled').checked = cfg.telegram_offline_alert_enabled !== false;
      if (cfg.offline_check_interval_sec) {
        document.getElementById('offline-interval').value = cfg.offline_check_interval_sec;
      }
      updateScheduleStatusText(cfg);
    })
    .catch(err => console.error('Load schedule error:', err));
}

function dashboardPost(path, payload) {
  return fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Dashboard-Request': '1' },
    body: JSON.stringify(payload || {})
  });
}

function saveSchedule() {
  const btn = document.getElementById('btn-save-sched');
  const enabled = document.getElementById('sched-enabled').checked;
  const timeVal = document.getElementById('sched-time').value || '08:00';
  const alertOn = document.getElementById('offline-alert-enabled').checked;
  const intervalVal = (document.getElementById('offline-interval').value || '60').trim();
  btn.disabled = true;
  dashboardPost('/api/schedule', {
    telegram_schedule_enabled: enabled,
    telegram_schedule_time: timeVal,
    telegram_offline_alert_enabled: alertOn,
    offline_check_interval_sec: intervalVal
  })
    .then(r => r.json())
    .then(res => {
      if (res.ok) {
        updateScheduleStatusText(res.config);
        showToast('Pengaturan disimpan (report ' + (enabled ? 'Aktif ' + timeVal : 'Nonaktif') + ', alert ' + (alertOn ? 'ON tiap ' + res.config.offline_check_interval_sec + 's' : 'OFF') + ')');
      } else {
        alert('Gagal simpan pengaturan: ' + (res.error || 'Unknown error'));
      }
    })
    .catch(err => alert('Gagal simpan pengaturan: ' + err))
    .finally(() => { btn.disabled = false; });
}

function sendTelegramNow() {
  const btn = document.getElementById('btn-telegram');
  const icon = document.getElementById('tg-icon');
  btn.disabled = true;
  icon.innerHTML = '<span class="spinner"></span>';
  showToast('Menganalisis & mengirim laporan ke Telegram...');
  dashboardPost('/api/send_telegram')
    .then(r => r.json())
    .then(res => {
      if (res.ok) {
        showToast(res.message || 'Laporan berhasil dikirim ke Telegram!');
        loadSchedule();
      } else {
        alert('Gagal kirim Telegram: ' + (res.error || 'Unknown error'));
      }
    })
    .catch(err => alert('Error koneksi kirim Telegram: ' + err))
    .finally(() => {
      btn.disabled = false;
      icon.innerText = '📢';
    });
}

let toastTimer = null;
function showToast(msg) {
  let t = document.getElementById('toast');
  if (!t) {
    t = document.createElement('div');
    t.id = 'toast';
    document.body.appendChild(t);
  }
  t.innerText = msg;
  t.className = 'show';
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = t.className.replace('show', ''); }, 2500);
}

function copyText(txt) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(txt);
  }
  const ta = document.createElement('textarea');
  ta.value = txt;
  ta.style.position = 'fixed';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (e) {}
  document.body.removeChild(ta);
  return ok ? Promise.resolve() : Promise.reject();
}

function openSmb(ip) {
  const isLocal = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
  if (isLocal) {
    showToast('Membuka Explorer ke \\\\' + ip + '...');
    dashboardPost('/api/open_smb', { ip })
      .then(r => r.json())
      .then(res => { if (!res.ok) alert('Gagal membuka Explorer: ' + (res.error || 'Unknown error')); })
      .catch(err => console.error(err));
  } else {
    const path = '\\\\' + ip;
    copyText(path).then(() => {
      showToast('Path ' + path + ' disalin! Tekan Win+R lalu Paste.');
    }).catch(() => {
      prompt('Salin path share berikut untuk File Explorer:', path);
    });
  }
}

function openAnydesk(ip) {
  const isLocal = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
  if (isLocal) {
    showToast('Membuka AnyDesk ke ' + ip + '...');
    dashboardPost('/api/open_anydesk', { ip })
      .then(r => r.json())
      .then(res => { if (!res.ok) alert('Gagal membuka AnyDesk: ' + (res.error || 'Unknown error')); })
      .catch(err => console.error(err));
  } else {
    copyText(ip).then(() => {
      showToast('IP ' + ip + ' disalin! Buka AnyDesk di PC Anda lalu Paste.');
    }).catch(() => {
      prompt('Salin IP berikut untuk koneksi AnyDesk:', ip);
    });
  }
}

function openRdp(ip) {
  const isLocal = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
  if (isLocal) {
    showToast('Membuka Remote Desktop ke ' + ip + '...');
    dashboardPost('/api/open_rdp', { ip })
      .then(r => r.json())
      .then(res => { if (!res.ok) alert('Gagal membuka Remote Desktop: ' + (res.error || 'Unknown error')); })
      .catch(err => console.error(err));
  } else {
    const cmd = 'mstsc /v:' + ip;
    copyText(cmd).then(() => {
      showToast('Perintah "' + cmd + '" disalin! Tekan Win+R lalu Paste.');
    }).catch(() => {
      prompt('Salin perintah RDP berikut (Win+R):', cmd);
    });
  }
}
const openRemoteDesktop = openRdp;

let currentModalNodeIp = null;
let currentModalReportText = '';

function openAnalysisModal() {
  document.getElementById('analysis-modal').classList.add('open');
}

function closeAnalysisModal() {
  document.getElementById('analysis-modal').classList.remove('open');
}

function onModalBackdropClick(e) {
  if (e.target && e.target.id === 'analysis-modal') {
    closeAnalysisModal();
  }
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeAnalysisModal();
});

function copyModalReport() {
  if (!currentModalReportText) return;
  copyText(currentModalReportText).then(() => {
    showToast('Laporan analisis disalin ke clipboard!');
  }).catch(() => {
    prompt('Salin laporan berikut:', currentModalReportText);
  });
}

function analyzeNode(ip, sendTg) {
  currentModalNodeIp = ip;
  openAnalysisModal();
  const titleEl = document.getElementById('modal-node-title');
  const pillEl = document.getElementById('modal-status-pill');
  const bodyEl = document.getElementById('modal-body');
  const tgStatEl = document.getElementById('modal-tg-status');
  const btnTg = document.getElementById('btn-modal-tg');

  titleEl.innerText = 'Menganalisis ' + ip + '...';
  pillEl.className = 'pill';
  pillEl.innerText = 'SCANNING';
  bodyEl.innerHTML = '<div style="text-align:center;padding:30px 0;"><span class="spinner" style="width:24px;height:24px;border-width:3px;"></span><br><br>Menjalankan inspeksi mendalam (Ping, Port Sweep, WinRM/HTTP, Baterai BIOS, PSU, dll)...' + (sendTg ? '<br><span style="color:#38bdf8">Dan mengirim report otomatis ke Telegram...</span>' : '') + '</div>';
  tgStatEl.innerText = sendTg ? 'Mengirim ke Telegram...' : '';
  btnTg.disabled = true;

  dashboardPost('/api/analyze_node', { ip, send_telegram: Boolean(sendTg) })
    .then(r => r.json())
    .then(res => {
      if (!res.ok) {
        bodyEl.innerText = 'Gagal menganalisis: ' + (res.error || 'Unknown error');
        pillEl.className = 'pill pill-err';
        pillEl.innerText = 'ERROR';
        return;
      }
      titleEl.innerText = (res.name || ip) + ' (' + ip + ')';
      const badgeCls = res.badge === 'healthy' ? 'pill-ok' : (res.badge === 'warning' ? 'pill-warn' : 'pill-err');
      pillEl.className = 'pill ' + badgeCls;
      pillEl.innerText = res.status || 'SELESAI';
      currentModalReportText = res.report_text || '';
      bodyEl.innerText = res.report_text || 'Tidak ada detail laporan.';

      if (res.telegram) {
        if (res.telegram.sent) {
          const tsPart = (res.timestamp || '').split(' ')[1] || '';
          tgStatEl.innerHTML = '<span style="color:var(--green)">✔ Report terkirim ke Telegram (' + escHtml(tsPart) + ')</span>';
          showToast('Laporan ' + (res.name || ip) + ' terkirim ke Telegram!');
        } else {
          tgStatEl.innerHTML = '<span style="color:var(--yellow)">⚠ Gagal kirim Telegram: ' + escHtml(res.telegram.error || 'Unknown error') + '</span>';
        }
      } else {
        tgStatEl.innerText = 'Report tidak dikirim otomatis — klik 📢 Kirim ke Telegram bila perlu.';
      }
    })
    .catch(err => {
      bodyEl.innerText = 'Error koneksi: ' + err;
      pillEl.className = 'pill pill-err';
      pillEl.innerText = 'ERROR';
    })
    .finally(() => {
      btnTg.disabled = false;
    });
}

function resendModalTelegram() {
  if (!currentModalNodeIp) return;
  analyzeNode(currentModalNodeIp, true);
}
</script>
<div id="analysis-modal" class="modal-overlay" onclick="onModalBackdropClick(event)">
  <div class="modal-card" onclick="event.stopPropagation()">
    <div class="modal-header">
      <div class="modal-title">
        <span id="modal-node-title">Analisis Server</span>
        <span id="modal-status-pill" class="pill pill-ok">AMAN</span>
      </div>
      <button class="modal-close" onclick="closeAnalysisModal()" title="Tutup">✕</button>
    </div>
    <div id="modal-body" class="modal-body">Memuat analisis...</div>
    <div class="modal-footer">
      <div class="modal-footer-left" id="modal-tg-status">-</div>
      <div class="modal-footer-right">
        <button id="btn-modal-tg" class="btn-sm btn-tg" onclick="resendModalTelegram()">📢 Kirim ke Telegram</button>
        <button class="btn-sm" style="background:#334155" onclick="copyModalReport()">📋 Salin Laporan</button>
        <button class="btn-sm" style="background:#475569" onclick="closeAnalysisModal()">Tutup</button>
      </div>
    </div>
  </div>
</div>
<div id="toast"></div>
</body>
</html>
"""

class DashboardHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # ponytail: suppress noisy http console logs; add when debugging request headers
        pass

    def _local_request(self):
        port = self.server.server_address[1]
        local_hosts = (f"localhost:{port}", f"127.0.0.1:{port}")
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin")
        if (host in local_hosts and
                self.headers.get("Sec-Fetch-Site") in (None, "none", "same-origin") and
                (origin is None or origin.lower() == f"http://{host}")):
            return True
        self.send_error(403, "Only same-origin loopback requests are supported")
        return False

    def do_GET(self):
        if not self._local_request():
            return
        u = urlparse(self.path)
        path = u.path
        if path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(INDEX_HTML.encode("utf-8"))
            return

        if path == "/api/scan":
            # Scan semua node secara paralel dengan ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=25) as executor:
                results = list(executor.map(inspect_node, SERVER_CATALOG))
            results.sort(key=node_sort_key)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(results).encode("utf-8"))
            return

        if path == "/api/schedule":
            cfg = get_dashboard_config()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(cfg).encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

    def _handle_analyze_node(self, ip, send_tg):
        if not any(node["ip"] == ip for node in SERVER_CATALOG):
            res = {"ok": False, "error": "IP tidak valid atau tidak terdaftar dalam katalog node"}
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(res).encode("utf-8"))
            return
        res = run_deep_node_analysis(ip, fetch_remote=True, send_telegram=send_tg)
        self.send_response(200 if res.get("ok") else 400)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(res).encode("utf-8"))

    def _handle_send_telegram(self):
        if not SEND_LOCK.acquire(timeout=1):
            res = {"ok": False, "error": "Sedang memproses pengiriman Telegram, tunggu sebentar..."}
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(res).encode("utf-8"))
            return
        try:
            res = send_telegram_report(manual=True)
            self.send_response(200 if res.get("ok") else 500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(res).encode("utf-8"))
        finally:
            SEND_LOCK.release()

    def _json_response(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))

    def _read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type harus application/json")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 16384:
            raise ValueError("Ukuran body tidak valid")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise ValueError("Payload harus berupa JSON object")
        return payload

    def do_POST(self):
        if not self._local_request():
            return
        # A cross-origin browser request cannot supply a custom header without
        # a successful CORS preflight; this server does not implement CORS.
        if self.headers.get("X-Dashboard-Request") != "1":
            self._json_response(403, {"ok": False, "error": "Request dashboard tidak valid"})
            return
        path = urlparse(self.path).path
        launchers = {
            "/api/open_smb": open_explorer_smb,
            "/api/open_anydesk": open_anydesk,
            "/api/open_rdp": open_rdp,
            "/api/open_remote_desktop": open_rdp,
        }
        if path in launchers:
            try:
                ip = self._read_json().get("ip")
            except ValueError as e:
                self._json_response(400, {"ok": False, "error": str(e)})
                return
            if not any(node["ip"] == ip for node in SERVER_CATALOG):
                self._json_response(400, {"ok": False, "error": "IP tidak terdaftar dalam katalog node"})
                return
            result = launchers[path](ip)
            self._json_response(200 if result["ok"] else 400, result)
            return

        if path == "/api/send_telegram":
            self._handle_send_telegram()
            return

        if path == "/api/analyze_node":
            try:
                payload = self._read_json()
                ip = str(payload.get("ip", ""))
                send_tg = payload.get("send_telegram") is True
            except Exception as e:
                res = {"ok": False, "error": f"Request tidak valid: {e}"}
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(res).encode("utf-8"))
                return
            self._handle_analyze_node(ip, send_tg)
            return

        if path == "/api/schedule":
            try:
                payload = self._read_json()
            except Exception as e:
                res = {"ok": False, "error": f"Request tidak valid: {e}"}
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(res).encode("utf-8"))
                return

            ok, err = save_dashboard_config(payload)
            if ok:
                res = {"ok": True, "config": get_dashboard_config()}
                self.send_response(200)
            else:
                res = {"ok": False, "error": err or "Gagal menyimpan jadwal"}
                self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(res).encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

def self_test():
    import tempfile
    from unittest.mock import patch

    fixtures = [
        {"ip": "192.0.2.254", "default_name": "Gateway", "role": "gateway"},
        {"ip": "192.0.2.18", "default_name": "SERVER-18", "role": "winrm_server"},
        {"ip": "192.0.2.43", "default_name": "WORKSTATION-10", "role": "workstation"},
        {"ip": "192.0.2.5", "default_name": "WORKSTATION-3", "role": "workstation"},
        {"ip": "127.0.0.1", "default_name": "WORKSTATION-1", "role": "workstation"},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        catalog = os.path.join(tmp, "nodes.json")
        with open(catalog, "w", encoding="utf-8") as f:
            json.dump(fixtures, f)
        nodes = load_node_catalog(catalog)
        assert load_node_catalog(os.path.join(tmp, "missing.json"))[0]["ip"] == "127.0.0.1"
        with patch.dict(globals(), SERVER_CATALOG=nodes, CONFIG_PATH=os.path.join(tmp, "dashboard_config.json")):
            _self_test()


def _self_test():
    from unittest.mock import patch

    p, _ = ping_host("127.0.0.1", 500)
    assert p is True, "Localhost ping test failed"
    with patch.dict(globals(), ping_host=lambda ip: (True, 1), query_netbios_name=lambda ip: "IGNORED", check_tcp_port=lambda ip, port: (False, None)):
        node = next(n for n in SERVER_CATALOG if n["role"] == "winrm_server")
        assert inspect_node(node, fetch_winrm=False)["name"] == "SERVER-18"
    assert port_in_use(1) is False, "port_in_use false-positive di port kosong"

    ws_names = [n["default_name"] for n in SERVER_CATALOG if n.get("role") == "workstation"]
    assert ws_names == ["WORKSTATION-1", "WORKSTATION-3", "WORKSTATION-10"]

    # Pastikan server ada sebelum workstation pertama
    first_ws_idx = next(i for i, n in enumerate(SERVER_CATALOG) if n.get("role") == "workstation")
    for i, n in enumerate(SERVER_CATALOG[:first_ws_idx]):
        assert n.get("role") in ("gateway", "winrm_server", "server"), f"Non-server before workstation at idx {i}: {n}"

    # Test 3: node_sort_key robustness
    test_nodes = [
        {"name": "WORKSTATION-10", "role": "workstation"},
        {"name": "SERVER-41", "role": "server"},
        {"name": "WORKSTATION-2", "role": "workstation"},
        {"name": "SERVER-18", "role": "winrm_server"},
        {"name": "Gateway", "role": "gateway"},
        {"name": "WORKSTATION-1", "role": "workstation"},
    ]
    sorted_names = [n["name"] for n in sorted(test_nodes, key=node_sort_key)]
    assert sorted_names == ["Gateway", "SERVER-18", "SERVER-41", "WORKSTATION-1", "WORKSTATION-2", "WORKSTATION-10"], f"Unexpected sort: {sorted_names}"

    # Test 4: open_explorer_smb & open_anydesk functions
    assert open_explorer_smb("192.0.2.18", dry_run=True)["ok"] is True
    assert open_explorer_smb("192.0.2.999", dry_run=True)["ok"] is False
    assert open_anydesk("192.0.2.18", dry_run=True)["ok"] is True
    assert open_anydesk("invalid-ip", dry_run=True)["ok"] is False
    assert open_rdp("192.0.2.18", dry_run=True)["ok"] is True
    assert open_rdp("invalid-ip", dry_run=True)["ok"] is False

    # Test 5: ThreadedTCPServer creation & reuse
    s_test = ThreadedTCPServer(("127.0.0.1", 0), DashboardHandler)
    assert s_test.server_address[1] > 0
    s_test.server_close()

    # Test 6 (Task 1): Config persistence & time validation
    import tempfile
    assert validate_schedule_time("08:00") is True
    assert validate_schedule_time("23:59") is True
    assert validate_schedule_time("24:00") is False
    assert validate_schedule_time("12:60") is False
    assert validate_schedule_time("invalid") is False
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_cfg = os.path.join(tmpdir, "test_cfg.json")
        cfg = get_dashboard_config(config_path=tmp_cfg)
        assert cfg["telegram_schedule_enabled"] is False
        assert cfg["telegram_schedule_time"] == "08:00"
        assert cfg["last_sent_date"] == ""
        ok, err = save_dashboard_config({"telegram_schedule_enabled": True, "telegram_schedule_time": "09:15", "last_sent_date": "2026-11-11"}, config_path=tmp_cfg)
        assert ok is True and err is None
        cfg2 = get_dashboard_config(config_path=tmp_cfg)
        assert cfg2["telegram_schedule_enabled"] is True
        assert cfg2["telegram_schedule_time"] == "09:15"
        assert cfg2["last_sent_date"] == "2026-11-11"
        ok_bad, err_bad = save_dashboard_config({"telegram_schedule_enabled": True, "telegram_schedule_time": "25:99"}, config_path=tmp_cfg)
        assert ok_bad is False and err_bad is not None
        # Partial update must NOT reset existing time
        ok_partial, err_partial = save_dashboard_config({"telegram_schedule_enabled": False}, config_path=tmp_cfg)
        assert ok_partial is True and err_partial is None
        cfg3 = get_dashboard_config(config_path=tmp_cfg)
        assert cfg3["telegram_schedule_enabled"] is False
        assert cfg3["telegram_schedule_time"] == "09:15", f"Time clobbered to {cfg3['telegram_schedule_time']}"
        # Partial metadata update preserves both enabled and time
        save_dashboard_config({"last_sent_at": "2026-11-11 08:00:00"}, config_path=tmp_cfg)
        cfg4 = get_dashboard_config(config_path=tmp_cfg)
        assert cfg4["telegram_schedule_time"] == "09:15"
        assert cfg4["last_sent_at"] == "2026-11-11 08:00:00"

    # Test 6b: config alert node offline + clamp + logika transisi (anti-spam)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_cfg2 = os.path.join(tmpdir, "alert_cfg.json")
        c0 = get_dashboard_config(config_path=tmp_cfg2)
        assert c0["telegram_offline_alert_enabled"] is False
        assert c0["offline_check_interval_sec"] == 60
        assert c0["node_alert_state"] == {}
        save_dashboard_config({"telegram_offline_alert_enabled": False, "offline_check_interval_sec": 5}, config_path=tmp_cfg2)
        c1 = get_dashboard_config(config_path=tmp_cfg2)
        assert c1["telegram_offline_alert_enabled"] is False
        assert c1["offline_check_interval_sec"] == 15, f"clamp bawah gagal: {c1['offline_check_interval_sec']}"
        save_dashboard_config({"offline_check_interval_sec": "abc"}, config_path=tmp_cfg2)
        assert get_dashboard_config(config_path=tmp_cfg2)["offline_check_interval_sec"] == 60

    n_down = {"ip": "192.0.2.99", "name": "WORKSTATION-X", "up": False}
    n_up = {"ip": "192.0.2.5", "name": "WORKSTATION-3", "up": True}
    off1, rec1, st1 = evaluate_offline_transitions({}, {"192.0.2.99": n_down}, {"192.0.2.5": n_up})
    assert [x["ip"] for x in off1] == ["192.0.2.99"] and rec1 == []
    assert st1["192.0.2.99"]["name"] == "WORKSTATION-X"
    off2, rec2, _ = evaluate_offline_transitions(st1, {"192.0.2.99": n_down}, {"192.0.2.5": n_up})
    assert off2 == [] and rec2 == [], "Node offline di-alert berulang (spam)"
    off3, rec3, st3 = evaluate_offline_transitions(st1, {}, {"192.0.2.99": n_down, "192.0.2.5": n_up})
    assert off3 == [] and [x["ip"] for x in rec3] == ["192.0.2.99"]
    assert st3 == {}, f"State tidak bersih setelah pulih: {st3}"
    msg_alert = build_offline_alert_message([n_down], [n_up], datetime(2026, 11, 12, 17, 0, 0))
    assert "OFFLINE (1 node)" in msg_alert and "ONLINE LAGI (1 node)" in msg_alert
    assert "WORKSTATION-X" in msg_alert and "WORKSTATION-3" in msg_alert
    assert msg_alert.count("<b>") == msg_alert.count("</b>"), "Tag <b> tidak seimbang di alert"

    # Test 7 (Task 2): Daily Analysis & Report Generation & Telegram Dispatch
    dummy_nodes = [
        {
            "ip": "192.0.2.254", "name": "Gateway", "role": "gateway", "up": True, "latency_ms": 1,
            "ports": {"firebird_3051": False, "smb_445": False, "anydesk_7070": False, "http_80": False, "winrm_5985": False},
            "winrm": None
        },
        {
            "ip": "192.0.2.18", "name": "SERVER-18", "role": "winrm_server", "up": True, "latency_ms": 2,
            "ports": {"firebird_3051": True, "smb_445": True, "anydesk_7070": True, "http_80": False, "winrm_5985": True},
            "winrm": {
                "identity": {"Name": "SERVER-18", "LastBoot": "2026-11-10 07:15:00"},
                "accurate": {"Current": [{"Name": "FirebirdServer25", "Status": "Running"}, {"Name": "Acc5LicSvc", "Status": "Running"}]},
                "restarts": []
            }
        },
        {
            "ip": "192.0.2.43", "name": "WORKSTATION-10", "role": "workstation", "up": True, "latency_ms": 1,
            "ports": {"firebird_3051": True, "smb_445": True, "anydesk_7070": True, "http_80": False, "winrm_5985": False},
            "winrm": None
        },
        {
            "ip": "192.0.2.19", "name": "WORKSTATION-99", "role": "workstation", "up": False, "latency_ms": None,
            "ports": {"firebird_3051": False, "smb_445": False, "anydesk_7070": False, "http_80": False, "winrm_5985": False},
            "winrm": None
        }
    ]
    for n in dummy_nodes:
        an = analyze_node_daily(n)
        assert "status" in an and "badge" in an and "summary" in an
    rep = generate_daily_report(dummy_nodes)
    assert "SERVER-18" in rep
    assert "WORKSTATION-10" in rep
    assert "WORKSTATION-99" in rep
    assert len(rep) <= 4096

    # Missing credentials test
    ok_disp, err_disp = send_telegram_message("Test", token="", chat_id="")
    assert ok_disp is False
    assert "Kredensial" in err_disp or "tidak ditemukan" in err_disp

    # Test 8 (Task 3): Background scheduler trigger logic
    t_target = datetime(2026, 11, 11, 8, 0, 15)
    t_other = datetime(2026, 11, 11, 8, 1, 0)
    cfg_disabled = {"telegram_schedule_enabled": False, "telegram_schedule_time": "08:00", "last_sent_date": ""}
    assert should_run_schedule(cfg_disabled, t_target) is False
    cfg_enabled = {"telegram_schedule_enabled": True, "telegram_schedule_time": "08:00", "last_sent_date": ""}
    assert should_run_schedule(cfg_enabled, t_target) is True
    assert should_run_schedule(cfg_enabled, t_other) is False
    cfg_already_sent = {"telegram_schedule_enabled": True, "telegram_schedule_time": "08:00", "last_sent_date": "2026-11-11"}
    assert should_run_schedule(cfg_already_sent, t_target) is False

    # Test 9 (Task 4): API endpoints (/api/schedule GET/POST)
    orig_cfg = get_dashboard_config()
    s_api = ThreadedTCPServer(("127.0.0.1", 0), DashboardHandler)
    port_api = s_api.server_address[1]
    threading.Thread(target=s_api.serve_forever, daemon=True).start()
    try:
        # GET /api/schedule
        with urllib.request.urlopen(f"http://127.0.0.1:{port_api}/api/schedule", timeout=5) as r:
            assert r.status == 200
            j_sched = json.loads(r.read().decode())
            assert "telegram_schedule_enabled" in j_sched
            assert "telegram_schedule_time" in j_sched
        # POST valid
        post_req = urllib.request.Request(
            f"http://127.0.0.1:{port_api}/api/schedule",
            data=json.dumps({"telegram_schedule_enabled": True, "telegram_schedule_time": "07:30"}).encode(),
            headers={"Content-Type": "application/json", "X-Dashboard-Request": "1"},
            method="POST"
        )
        with urllib.request.urlopen(post_req, timeout=5) as r:
            assert r.status == 200
            j_res = json.loads(r.read().decode())
            assert j_res["ok"] is True
            assert j_res["config"]["telegram_schedule_time"] == "07:30"
        # POST invalid time
        post_bad = urllib.request.Request(
            f"http://127.0.0.1:{port_api}/api/schedule",
            data=json.dumps({"telegram_schedule_time": "99:99"}).encode(),
            headers={"Content-Type": "application/json", "X-Dashboard-Request": "1"},
            method="POST"
        )
        try:
            urllib.request.urlopen(post_bad, timeout=5)
            assert False, "Should have returned 400 for bad time"
        except urllib.error.HTTPError as he:
            assert he.code == 400
        # Verify dispatch without probing services, launching clients, or sending Telegram.
        base = f"http://127.0.0.1:{port_api}"

        def post(path, data, **headers):
            return urllib.request.Request(base + path, data=json.dumps(data).encode(),
                headers={"Content-Type": "application/json", **headers}, method="POST")

        def expect_error(request, status):
            try:
                with urllib.request.urlopen(request, timeout=5):
                    assert False, f"Expected HTTP {status}"
            except urllib.error.HTTPError as exc:
                assert exc.code == status

        ajax = {"X-Dashboard-Request": "1"}
        with patch.dict(globals(), run_deep_node_analysis=lambda *args, **kwargs: {"ok": True, "diagnoses": [], "remedies": [], "report_text": "Test"}):
            with urllib.request.urlopen(post("/api/analyze_node", {"ip": "127.0.0.1"}, **ajax), timeout=5) as r:
                assert r.status == 200
                j_an = json.load(r)
                assert j_an["ok"] and {"diagnoses", "remedies", "report_text"} <= j_an.keys()
        expect_error(post("/api/analyze_node", {"ip": "bad-ip"}, **ajax), 400)
        expect_error(post("/api/send_telegram", {}), 403)
        expect_error(post("/api/schedule", {}, Origin="http://example.invalid", **ajax), 403)
        for action in ("/api/open_anydesk", "/api/open_smb", "/api/open_rdp", "/api/send_telegram", "/api/analyze_node"):
            expect_error(base + action, 404)
        with patch.object(subprocess, "Popen", side_effect=FileNotFoundError):
            assert not open_anydesk("127.0.0.1")["ok"]
            assert not open_rdp("127.0.0.1")["ok"]
            assert not open_explorer_smb("127.0.0.1")["ok"]
    finally:
        s_api.shutdown()
        s_api.server_close()
        save_dashboard_config(orig_cfg)

    # Test 10 (Task 5): Frontend UI elements & analysis card rendering
    for marker in ("btn-telegram", "sched-enabled", "sched-time", "btn-save-sched", "sendTelegramNow", "saveSchedule", "loadSchedule", "analysis-box", "escHtml(w.error)", "toastTimer", "analyzeNode", "analysis-modal", "modal-body", "btn-modal-tg", "🔍 Analysis",
                   "offline-alert-enabled", "offline-interval", "btn-save-alert", "Alert Telegram saat PC/Server Mati", "openRdp", "🪟 RDP"):
        assert marker in INDEX_HTML, f"Missing UI marker in INDEX_HTML: {marker}"
    # Analysis dari kartu TIDAK boleh auto-kirim Telegram (manual via tombol modal)
    assert "analyzeNode('${d.ip}')" in INDEX_HTML, "Card Analysis masih auto-send Telegram"
    assert "analyzeNode('${d.ip}', true)" not in INDEX_HTML, "Card Analysis masih memanggil send_telegram=true"

    # Test 11 (Code Review Findings): HTML truncation, token scrubbing, None latency, Anomali section
    many_nodes = [
        {"ip": f"198.51.100.{i}", "name": f"WORKSTATION-BIG-{i}", "role": "workstation", "up": True, "latency_ms": 1, "ports": {"smb_445": True}}
        for i in range(1, 90)
    ]
    big_rep = generate_daily_report(many_nodes)
    assert len(big_rep) <= 4096
    assert big_rep.count("<b>") == big_rep.count("</b>"), "Unbalanced <b> tags after truncation"
    assert big_rep.count("<i>") == big_rep.count("</i>"), "Unbalanced <i> tags after truncation"

    ok_leak, err_leak = send_telegram_message("test", token="999:SECRET_LEAK_TOKEN\nBAD", chat_id="123")
    assert ok_leak is False
    assert "SECRET_LEAK_TOKEN" not in err_leak, f"Token leaked in error: {err_leak}"

    an_none_lat = analyze_node_daily({"ip": "192.0.2.5", "name": "WORKSTATION-3", "role": "workstation", "up": True, "latency_ms": None, "ports": {}})
    assert "None ms" not in an_none_lat["summary"], f"Printed None ms: {an_none_lat['summary']}"
    an_none_svc = analyze_node_daily({
        "ip": "192.0.2.18", "name": "SERVER-18", "role": "winrm_server", "up": True, "latency_ms": 1,
        "winrm": {"accurate": {"Current": [{"Name": None, "Status": "Stopped"}]}, "restarts": []}
    })
    assert an_none_svc["badge"] == "warning"

    assert "Perlu Perhatian" in rep or "Anomali" in rep, "Missing Anomali summary section for offline node"

    # Test 12 (Tasks A & B): Deep forensic node analysis & single-PC report
    res_mks10 = run_deep_node_analysis("192.0.2.43", fetch_remote=False)
    assert res_mks10["name"] == "WORKSTATION-10"
    assert "remedies" in res_mks10 and len(res_mks10["remedies"]) > 0
    assert any("CMOS" in r for r in res_mks10["remedies"]), "Missing CMOS remedy"
    assert "telegram_html" in res_mks10 and "report_text" in res_mks10
    assert res_mks10["telegram_html"].count("<b>") == res_mks10["telegram_html"].count("</b>")

    # avg_ms=0 must render "0 ms" not "- ms"
    txt_0ms, _ = format_single_node_reports({
        "ip": "192.0.2.1", "name": "TEST", "status": "AMAN", "badge": "healthy",
        "evidence": {"ping": {"up": True, "loss_pct": 0, "avg_ms": 0}, "open_ports": [80]},
        "diagnoses": ["OK"], "remedies": ["OK"]
    })
    assert "avg 0 ms" in txt_0ms, f"0ms formatted wrongly: {txt_0ms}"

    # Offline simulation
    with patch.dict(globals(), ping_multi=lambda *a, **k: {"up": False, "loss_pct": 100, "avg_ms": None}):
        res_off = diagnose_offline_node("192.0.2.99", "WORKSTATION-OFF", ping_info={"up": False, "loss_pct": 100, "avg_ms": None})
    assert res_off["status"] == "OFFLINE"
    assert res_off["badge"] == "critical"
    assert any("BIOS" in d for d in res_off["diagnoses"]), "Missing BIOS diagnosis"
    assert any("PSU" in r for r in res_off["remedies"]), "Missing PSU remedy"
    assert any("CMOS" in r for r in res_off["remedies"]), "Missing CMOS remedy"

    # Test 13: Forensik Restart Event Parser (Disengaja vs Crash vs Update)
    t_events = [
        {"Id": "1074", "Time": "2026-11-11 19:12:20", "Message": "The process C:\\Windows\\SystemApps\\StartMenuExperienceHost.exe has initiated the power off on behalf of user SERVER-30\\demo-operator for the following reason: Other (Unplanned) Reason Code: 0x0 Shutdown Type: power off Comment:"},
        {"Id": "6006", "Time": "2026-11-11 19:12:27", "Message": "The Event log service was stopped."},
        {"Id": "6005", "Time": "2026-11-12 07:54:35", "Message": "The Event log service was started."},
        {"Id": "41", "Time": "2026-10-30 14:57:56", "Message": "The system has rebooted without cleanly shutting down first."},
        {"Id": "6008", "Time": "2026-10-30 14:58:05", "Message": "The previous system shutdown at 11:45:38 AM on 10/30/2026 was unexpected."},
        {"Id": "1074", "Time": "2026-10-25 03:00:00", "Message": "The process C:\\Windows\\servicing\\TrustedInstaller.exe has initiated the restart on behalf of user NT AUTHORITY\\SYSTEM for the following reason: Operating System: Service pack (Planned) Reason Code: 0x80020010 Shutdown Type: restart Comment:"},
    ]
    inc_parsed = analyze_winrm_restarts(t_events)
    assert len(inc_parsed) == 3, f"Expected 3 incidents (grouped 41+6008), got {len(inc_parsed)}"
    inc_manual = next(i for i in inc_parsed if "2026-11-11" in i["time"])
    assert inc_manual["is_crash"] is False
    assert any("DISENGAJA" in line for line in inc_manual["lines"])
    assert any("demo-operator" in line for line in inc_manual["lines"])
    assert any("Start Menu" in line for line in inc_manual["lines"])
    assert any("12 jam" in line for line in inc_manual["lines"])
    inc_crash = next(i for i in inc_parsed if "2026-10-30" in i["time"])
    assert inc_crash["is_crash"] is True
    assert any("TIDAK DISENGAJA" in line for line in inc_crash["lines"])
    assert any("Event 41 + 6008" in line for line in inc_crash["lines"])
    inc_wu = next(i for i in inc_parsed if "2026-10-25" in i["time"])
    assert inc_wu["is_crash"] is False
    assert any("Windows Update" in line for line in inc_wu["lines"])

    print("[OK] Self-test passed")

class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

if __name__ == "__main__":
    if "--test" in sys.argv:
        self_test()
        sys.exit(0)

    if port_in_use():
        print(f"[!] Dashboard sudah berjalan di port {PORT}. Keluar (cegah instance ganda / alert dobel).")
        sys.exit(0)

    print(f"[*] Menjalankan Server Dashboard di port {PORT}")
    print(f"[*] Akses lokal : http://localhost:{PORT}")
    try:
        SERVER_CATALOG = load_node_catalog()
    except (OSError, ValueError) as exc:
        sys.exit(f"[!] Gagal membaca katalog node: {exc}")
    server = ThreadedTCPServer(("127.0.0.1", PORT), DashboardHandler)
    sched_thread, sched_stop = start_schedule_worker()
    alert_thread, alert_stop = start_offline_watcher()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server dihentikan.")
    finally:
        sched_stop.set()
        alert_stop.set()
