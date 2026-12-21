#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AEGIS  -  defensive / OPSEC command panel
==========================================
Companion to the LANCUT offense panel:  LANCUT attacks, AEGIS defends.

AEGIS tells you, honestly, what YOUR machine is leaking and whether anyone is
watching or attacking you -- then helps you lock it down. It is self-contained
(Python 3 standard library only) and NEVER fakes a result: every status line is
read live from the system, and every hardening action shows real before/after
state. If something needs root you don't have, it says so instead of pretending.

Authorized / personal-defense use.  AEGIS only inspects and hardens THIS host
and watches the local airspace/LAN around you.  It never attacks anyone.
"""

import os
import re
import sys
import math
import json
import time
import shutil
import socket
import secrets
import threading
import subprocess
from datetime import datetime, timedelta

VERSION = "v0.2.2"


def _real_home():
    """Real user's home even under sudo, so files aren't buried in /root."""
    user = os.environ.get("SUDO_USER")
    return os.path.expanduser(f"~{user}") if user else os.path.expanduser("~")


HOME = _real_home()
# AEGIS lives in the shared suite home alongside LANCUT — one sorted place:
#   ~/AIRCRACK/LANCUT/{bin,config/aegis,data/aegis}
SUITE_DIR = os.path.join(HOME, "AIRCRACK", "LANCUT")
CONFIG_DIR = os.path.join(SUITE_DIR, "config", "aegis")
CONFIG_FILE = os.path.join(CONFIG_DIR, "settings.json")
WORKDIR_DEFAULT = os.path.join(SUITE_DIR, "data", "aegis")
OUI_FILE = "/usr/share/hwdata/oui.txt"
LANCUT_PATH = os.path.join(SUITE_DIR, "bin", "Aircrack panel.py")
CHANNELS_24 = tuple(range(1, 12))
# Common 5 GHz channels (UNII-1 + UNII-3; non-DFS, no radar wait). Many APs —
# and the matching LANCUT attacks — live here, so a 2.4-only sweep is deaf to them.
CHANNELS_5 = (36, 40, 44, 48, 149, 153, 157, 161, 165)
_HOP_CACHE = {}
# The home THREATS feed is a LIVE view: an attack older than this (seconds) ages
# out of it. History still lives in the full attack log / kill-chain views.
_LIVE_FEED_WINDOW = 300

# Diagnostics: set AEGIS_DEBUG=1 (log under the workdir) or AEGIS_DEBUG=/path/to.log
# to record WHY a defensive `except` swallowed something. Off by default, never
# touches the UI, never fakes or hides a real result — purely a maintenance aid.
AEGIS_DEBUG = os.environ.get("AEGIS_DEBUG", "")


def _dbg(msg):
    """Append one diagnostic line when AEGIS_DEBUG is set; silent otherwise."""
    if not AEGIS_DEBUG:
        return
    try:
        path = AEGIS_DEBUG if "/" in AEGIS_DEBUG else os.path.join(WORKDIR_DEFAULT, "aegis-debug.log")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')} {msg}\n")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# colour / theme
# ---------------------------------------------------------------------------
_TTY = sys.stdout.isatty()


def _rgb(r, g, b):
    return f"\033[38;2;{r};{g};{b}m" if _TTY else ""


RESET = "\033[0m" if _TTY else ""
BOLD = "\033[1m" if _TTY else ""
DIM = "\033[2m" if _TTY else ""

# Each theme: name -> dict of named colours (shield-tone defensive palettes).
THEMES = {
    # cy = primary accent, pu = secondary, ok = good/green, warn = amber,
    # bad = red, txt = body, dim = muted, hi = highlight
    "aegis": dict(cy=_rgb(86, 214, 255), pu=_rgb(150, 130, 255), ok=_rgb(80, 230, 150),
                  warn=_rgb(255, 196, 92), bad=_rgb(255, 96, 110), txt=_rgb(214, 226, 240),
                  dim=_rgb(120, 134, 158), hi=_rgb(255, 255, 255)),
    "slate":  dict(cy=_rgb(120, 190, 230), pu=_rgb(150, 160, 200), ok=_rgb(120, 210, 150),
                   warn=_rgb(230, 190, 110), bad=_rgb(230, 120, 120), txt=_rgb(205, 215, 225),
                   dim=_rgb(120, 130, 145), hi=_rgb(245, 248, 252)),
    "matrix": dict(cy=_rgb(80, 240, 140), pu=_rgb(60, 200, 110), ok=_rgb(120, 255, 160),
                   warn=_rgb(220, 230, 120), bad=_rgb(255, 110, 110), txt=_rgb(150, 230, 170),
                   dim=_rgb(70, 130, 90), hi=_rgb(220, 255, 230)),
    "amber":  dict(cy=_rgb(255, 196, 92), pu=_rgb(255, 150, 80), ok=_rgb(150, 220, 130),
                   warn=_rgb(255, 210, 120), bad=_rgb(255, 110, 100), txt=_rgb(235, 220, 190),
                   dim=_rgb(150, 130, 100), hi=_rgb(255, 245, 225)),
    "mrrobot": dict(cy=_rgb(90, 220, 120), pu=_rgb(210, 50, 45), ok=_rgb(120, 230, 130),
                    warn=_rgb(230, 170, 70), bad=_rgb(230, 50, 45), txt=_rgb(170, 200, 175),
                    dim=_rgb(90, 70, 70), hi=_rgb(225, 235, 225)),
    "ultraviolet": dict(cy=_rgb(170, 120, 255), pu=_rgb(220, 120, 255), ok=_rgb(120, 230, 170),
                        warn=_rgb(240, 180, 120), bad=_rgb(255, 100, 140), txt=_rgb(214, 200, 245),
                        dim=_rgb(120, 110, 160), hi=_rgb(245, 238, 255)),
    "nebula": dict(cy=_rgb(110, 180, 255), pu=_rgb(230, 110, 210), ok=_rgb(110, 230, 180),
                   warn=_rgb(255, 200, 120), bad=_rgb(255, 110, 150), txt=_rgb(205, 210, 240),
                   dim=_rgb(110, 115, 160), hi=_rgb(245, 240, 255)),
    "nord":   dict(cy=_rgb(136, 192, 208), pu=_rgb(180, 142, 220), ok=_rgb(163, 215, 150),
                   warn=_rgb(235, 203, 139), bad=_rgb(214, 120, 130), txt=_rgb(216, 222, 233),
                   dim=_rgb(110, 122, 140), hi=_rgb(236, 241, 248)),
    "dracula": dict(cy=_rgb(139, 233, 253), pu=_rgb(189, 147, 249), ok=_rgb(80, 250, 155),
                    warn=_rgb(255, 184, 108), bad=_rgb(255, 85, 110), txt=_rgb(220, 222, 240),
                    dim=_rgb(110, 114, 140), hi=_rgb(248, 248, 242)),
    "cyberpunk": dict(cy=_rgb(0, 236, 255), pu=_rgb(255, 60, 200), ok=_rgb(120, 255, 170),
                      warn=_rgb(255, 230, 90), bad=_rgb(255, 70, 120), txt=_rgb(210, 230, 240),
                      dim=_rgb(90, 130, 150), hi=_rgb(240, 255, 255)),
    "synthwave": dict(cy=_rgb(120, 220, 255), pu=_rgb(255, 110, 200), ok=_rgb(120, 240, 170),
                      warn=_rgb(255, 190, 110), bad=_rgb(255, 90, 120), txt=_rgb(225, 210, 240),
                      dim=_rgb(130, 110, 160), hi=_rgb(255, 250, 255)),
    "toxic":  dict(cy=_rgb(160, 255, 90), pu=_rgb(120, 220, 60), ok=_rgb(170, 255, 120),
                   warn=_rgb(230, 240, 90), bad=_rgb(255, 120, 90), txt=_rgb(200, 235, 180),
                   dim=_rgb(100, 140, 80), hi=_rgb(235, 255, 215)),
}
THEME_ORDER = ["aegis", "slate", "nord", "dracula", "cyberpunk", "synthwave",
               "ultraviolet", "nebula", "matrix", "toxic", "amber", "mrrobot"]
CUR_THEME = "aegis"

# per-section accent role (menu sections wear their own hue)
SECTION_ACCENT = {
    "AUDIT": "cy", "MONITOR": "pu", "HARDEN": "ok", "MAX DEFENSE": "warn",
    "WIFI DEFENSE · counter to LANCUT": "bad", "SYSTEM": "pu",
}


def C(name):
    """Current theme colour by role name."""
    return THEMES.get(CUR_THEME, THEMES["aegis"]).get(name, "")


PANEL_W = 66

# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------
DEFAULT_SETTINGS = {
    "theme": "aegis",
    "workdir": WORKDIR_DEFAULT,
    "ble_scan_secs": 8,
    "ble_passes": 3,
    "known_ssids": [],   # your own networks, for rogue-AP detection
    "extra_watch_files": [],  # your own scripts/dotfiles to fold into baseline-drift
    "fw_allowed_ports": [],   # tcp:PORT / udp:PORT the default-deny firewall should let through
    "home_subnet": "",   # auto-detected if empty
    "max_opsec": False,  # leave-no-trace posture: power BT back off after sweeps
    "lockdown_include_wired": False,  # also randomize the wired uplink MAC on lockdown
    "wifi_watch_secs": 25,  # deauth-detector listen window
    "layout": "classic",  # classic | detailed | compact
    "show_activity": True,  # show per-action emission/change dots
    "animate": True,       # decorative boot intro (no fake tool output)
    "notify": True,        # desktop notification (notify-send) on a detected attack
}

# honest activity classification per menu action:
#   silent = read-only, ZERO radio emission (incl. passive monitor-mode sniffing)
#   probe  = emits some frames (BLE scan, arp-scan ARP requests)
#   change = alters your system state (harden / lockdown / restore)
ACTIVITY = {
    "1": "silent", "2": "silent", "c": "silent", "s": "silent", "?": "silent",
    "x": "silent", "r": "silent", "p": "silent", "w": "silent", "pk": "silent",  # passive RX monitor
    "m": "silent", "g": "silent", "l": "silent", "h": "silent", "j": "silent",
    "f": "silent", "z": "silent", "u": "silent", "b": "silent",    # passive / read-only / offline
    "k": "silent", "a": "silent", "o": "silent",                   # passive monitor / config
    "v": "silent", "y": "silent", "t": "silent",                   # read-only / advisory
    "0": "probe",                                                   # omniview (monitor rx + BLE scan emits)
    "cn": "silent", "al": "silent", "bc": "silent", "dl": "silent", "vz": "silent",  # read-only / canvas
    "kc": "silent", "ti": "silent", "tc": "silent", "bl": "probe",  # correlation / intel / threat center / baseline
    "cv": "change",  # plants decoy files on disk (first run) / removes them (x)
    "rc": "silent",  # detection-coverage / range check (read-only)
    "3": "probe", "4": "probe", "i": "probe",                      # BLE / ARP / port scan
    "5": "change", "6": "change", "7": "change", "vk": "change", "d": "change",
    "n": "change", "8": "change", "9": "change", "e": "change",
}
ACT_GLYPH = {"silent": ("○", "ok"), "probe": ("◐", "warn"), "change": ("◆", "cy")}


def load_settings():
    s = dict(DEFAULT_SETTINGS)
    try:
        with open(CONFIG_FILE) as f:
            s.update(json.load(f))
    except Exception:
        pass
    return s


def save_settings(s):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_FILE, "w") as f:
            json.dump(s, f, indent=2)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# low-level helpers
# ---------------------------------------------------------------------------
def run(cmd, timeout=15, inp=None):
    """Run a command (list), return (rc, stdout, stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, input=inp)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not-found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:  # noqa
        return 1, "", str(e)


def have(binary):
    return shutil.which(binary) is not None


def read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return ""


def clear():
    if _TTY:
        os.system("clear")


def ask(prompt):
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""


def confirm(prompt):
    return ask(f"{C('warn')}{prompt} [y/N] {RESET}").strip().lower() in ("y", "yes")


def notify(state, title, msg, urgent=False):
    """Desktop notification on a real event — only if enabled + available."""
    try:
        if state["settings"].get("notify", True) and have("notify-send"):
            cmd = ["notify-send", "-a", "AEGIS"]
            if urgent:
                cmd += ["-u", "critical"]
            cmd += [title, msg]
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


# ---------------- panel chrome (LANCUT-family look) ----------------
def _line(ch="─"):
    return C("dim") + ch * PANEL_W + RESET


def _top(title="", right=""):
    inner = PANEL_W - 2
    core = f"[ {C('hi')}{BOLD}{title}{RESET}{C('cy')} ]" if title else ""
    rlen = len(right) + 4 if right else 0
    tlen = len(title) + 4 if title else 0
    fill = inner - tlen - rlen
    fill = max(fill, 0)
    rseg = f"[ {C('warn')}{right}{C('cy')} ]" if right else ""
    print(C("cy") + "╔" + ("═" if title else "═") + core + "═" * fill + rseg + "═╗" + RESET)


def _row(text="", pad=True):
    print(text)


def _bar(label, hint="", accent="pu"):
    left = f"{C(accent)}▐▓▒{RESET} {C('hi')}{BOLD}{label}{RESET}"
    rule = C("dim") + "═" * max(2, PANEL_W - _vlen(label) - 10) + RESET
    h = f" {C('dim')}[ {hint} ]{RESET}" if hint else ""
    print(f"{left} {rule}{h}")


def _vlen(s):
    return len(re.sub(r"\033\[[0-9;]*m", "", s))


def _wrap(text, width):
    out, cur = [], ""
    for word in str(text).split():
        if len(cur) + len(word) + 1 > width:
            if cur:
                out.append(cur)
            cur = word
        else:
            cur = (cur + " " + word).strip()
    if cur:
        out.append(cur)
    return out or [""]


def _act_dot(key):
    lvl = ACTIVITY.get(key)
    if not lvl:
        return "  "
    g, col = ACT_GLYPH[lvl]
    return f"{C(col)}{g}{RESET} "


def item(key, label, note="", lit=True, star=False, act=True):
    dot = _act_dot(key) if act else "  "
    kc = f"{C('cy')}[{C('hi')}{key}{C('cy')}]{RESET}" if lit else f"{DIM}[{key}]{RESET}"
    star_s = f" {C('warn')}★{RESET}" if star else ""
    if lit:
        lab = f"{C('txt')}{label}{RESET}"
    else:
        lab = f"{DIM}{label}{RESET}"
    line = f"  {dot}{kc} {lab}{star_s}"
    if note:
        pad = max(1, 36 - _vlen(line))
        line += " " * pad + f"{C('dim')}{note}{RESET}"
    print(line)


# ---------------------------------------------------------------------------
# severity / findings model
# ---------------------------------------------------------------------------
SEV_WEIGHT = {"HIGH": 9, "MED": 4, "LOW": 1, "OK": 0, "INFO": 0}


def sev_col(sev):
    return {"HIGH": C("bad"), "MED": C("warn"), "LOW": C("pu"),
            "OK": C("ok"), "INFO": C("dim")}.get(sev, C("txt"))


def finding(area, sev, title, detail="", fix="", evidence=""):
    return dict(area=area, sev=sev, title=title, detail=detail, fix=fix, evidence=evidence)


def print_finding(f):
    tag = f"{sev_col(f['sev'])}{f['sev']:<4}{RESET}"
    print(f"  {tag} {C('hi')}{f['title']}{RESET}")
    if f.get("detail"):
        print(f"       {C('txt')}{f['detail']}{RESET}")
    if f.get("evidence"):
        print(f"       {C('dim')}evidence: {f['evidence']}{RESET}")
    if f.get("fix") and f["sev"] in ("HIGH", "MED", "LOW"):
        print(f"       {C('ok')}fix: {f['fix']}{RESET}")


# ---------------------------------------------------------------------------
# OUI vendor lookup
# ---------------------------------------------------------------------------
_OUI_CACHE = {}


def oui_vendor(mac):
    if not mac or len(mac) < 8:
        return ""
    pre = mac.upper().replace(":", "").replace("-", "")[:6]
    if pre in _OUI_CACHE:
        return _OUI_CACHE[pre]
    vendor = ""
    try:
        with open(OUI_FILE, errors="ignore") as f:
            for line in f:
                if line[:6].upper() == pre and "(base 16)" in line:
                    vendor = line.split("(base 16)")[1].strip()
                    break
    except Exception:
        pass
    _OUI_CACHE[pre] = vendor
    return vendor


def is_randomized_mac(mac):
    """Locally-administered bit set == randomized/spoofed, not hardware."""
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# capability probe
# ---------------------------------------------------------------------------
def list_interfaces():
    out = []
    base = "/sys/class/net"
    try:
        for name in sorted(os.listdir(base)):
            if name == "lo":
                continue
            addr = read_text(os.path.join(base, name, "address")).strip()
            wireless = os.path.isdir(os.path.join(base, name, "wireless")) or \
                os.path.exists(os.path.join(base, name, "phy80211"))
            out.append(dict(name=name, mac=addr, wifi=wireless))
    except Exception:
        pass
    return out


def trackable_interfaces(caps):
    """Physical NICs whose hardware MAC can identify this machine off-host."""
    return [
        iface for iface in caps.get("ifaces", [])
        if iface.get("wifi")
        or os.path.exists(os.path.join("/sys/class/net", iface.get("name", ""), "device"))
    ]


def perm_mac(iface):
    rc, o, _ = run(["ethtool", "-P", iface], timeout=5)
    if rc == 0:
        m = re.search(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", o, re.I)
        if m:
            return m.group(1)
    return ""


def default_route_iface():
    rc, o, _ = run(["ip", "route"], timeout=5)
    for line in o.splitlines():
        if line.startswith("default"):
            parts = line.split()
            dev = parts[parts.index("dev") + 1] if "dev" in parts else ""
            gw = parts[parts.index("via") + 1] if "via" in parts else ""
            return dev, gw
    return "", ""


def detect_subnet():
    rc, o, _ = run(["ip", "-br", "addr"], timeout=5)
    for line in o.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "UP":
            for tok in parts[2:]:
                m = re.match(r"(\d+\.\d+\.\d+)\.\d+/(\d+)", tok)
                if m and not tok.startswith("127."):
                    return f"{m.group(1)}.0/{m.group(2)}"
    return ""


def bt_controller():
    rc, o, _ = run(["bluetoothctl", "show"], timeout=6)
    if rc != 0 or not o.strip():
        return None
    d = {}
    for line in o.splitlines():
        line = line.strip()
        for key in ("Powered", "Discoverable", "Pairable", "Name"):
            if line.startswith(key + ":"):
                d[key.lower()] = line.split(":", 1)[1].strip()
    m = re.search(r"Controller ([0-9A-F:]{17})", o)
    d["addr"] = m.group(1) if m else ""
    return d


def probe_capabilities():
    caps = {}
    caps["ifaces"] = list_interfaces()
    caps["wifi"] = [i["name"] for i in caps["ifaces"] if i["wifi"]]
    caps["bt"] = bt_controller()
    caps["route_dev"], caps["gw"] = default_route_iface()
    caps["subnet"] = detect_subnet()
    caps["root"] = (os.geteuid() == 0)
    rc, _, _ = run(["sudo", "-n", "true"], timeout=4)
    caps["sudo"] = (rc == 0)
    caps["tools"] = {t: have(t) for t in
                     ("arp-scan", "ethtool", "bluetoothctl", "resolvectl",
                      "nft", "iptables", "ufw", "iw", "systemctl", "tshark", "ss")}
    return caps


# ---------------------------------------------------------------------------
# AUDIT modules  (all read-only, real)
# ---------------------------------------------------------------------------
def audit_mac(caps):
    fs = []
    for i in trackable_interfaces(caps):
        name, mac = i["name"], i["mac"]
        if not mac:
            continue
        perm = perm_mac(name)
        randomized = is_randomized_mac(mac)
        exposed = bool(perm) and (mac.lower() == perm.lower()) and not randomized
        if randomized:
            fs.append(finding("MAC", "OK", f"{name}: MAC randomized",
                              f"on-air MAC {mac} is locally-administered (not your hardware).",
                              evidence=f"cur={mac}"))
        elif exposed or (not perm and not randomized):
            vend = oui_vendor(mac)
            fs.append(finding("MAC", "MED", f"{name}: real hardware MAC exposed",
                              f"this interface broadcasts your permanent MAC ({mac}"
                              + (f", {vend}" if vend else "") + ") — trackable across networks.",
                              fix="randomize it (Harden > MAC) before joining untrusted networks.",
                              evidence=f"cur={mac} perm={perm or 'cur==perm'}"))
        else:
            fs.append(finding("MAC", "LOW", f"{name}: MAC state unclear",
                              f"cur={mac} perm={perm or '?'}"))
    return fs or [finding("MAC", "INFO", "no physical network interfaces",
                          "virtual bridges and tunnels are ignored because their MACs never identify your hardware on-air.")]


def audit_listeners(caps):
    fs = []
    if not have("ss"):
        return [finding("Listeners", "INFO", "ss not available", "cannot enumerate listeners.")]
    exposed = []
    local = 0
    for proto in ("-tlnH", "-ulnH"):
        rc, o, _ = run(["ss", proto], timeout=8)
        for line in o.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            # `ss -tlnH` AND `ss -ulnH` both carry the State column (LISTEN /
            # UNCONN), so Local-Address:Port is parts[3] for TCP and UDP alike.
            # (The old code read parts[4] for UDP — that is the Peer column
            # `0.0.0.0:*`, whose `*` fails the port regex, so every UDP service
            # bound to all interfaces was silently never reported.)
            laddr = parts[3]
            m = re.search(r"(.*):(\d+)$", laddr)
            if not m:
                continue
            host, port = m.group(1), m.group(2)
            host = host.strip("[]")
            if host in ("127.0.0.1", "::1", "localhost"):
                local += 1
            elif host in ("0.0.0.0", "*", "::"):
                exposed.append((port, "tcp" if proto.startswith("-t") else "udp"))
    if exposed:
        uniq = sorted(set(exposed), key=lambda x: int(x[0]))
        plist = ", ".join(f"{p}/{pr}" for p, pr in uniq)
        fs.append(finding("Listeners", "MED", f"{len(uniq)} service(s) reachable from the network",
                          f"these listen on all interfaces, so other hosts on your LAN can reach them: {plist}.",
                          fix="bind them to 127.0.0.1 or firewall them if not needed remotely.",
                          evidence=plist))
    fs.append(finding("Listeners", "OK" if not exposed else "INFO",
                      f"{local} service(s) bound to localhost only",
                      "these are not reachable from the network."))
    return fs


def audit_dns(caps):
    fs = []
    rc, o, _ = run(["resolvectl", "status"], timeout=6)
    servers = []
    dot = False
    if rc == 0 and o.strip():
        for line in o.splitlines():
            if "DNS Servers" in line or "Current DNS Server" in line:
                servers += re.findall(r"(\d+\.\d+\.\d+\.\d+|[0-9a-f:]{4,})", line)
            if "DNSOverTLS" in line and "yes" in line.lower():
                dot = True
    if not servers:
        rc2 = read_text("/etc/resolv.conf")
        for line in rc2.splitlines():
            if line.strip().startswith("nameserver"):
                servers.append(line.split()[1])
    servers = [s for s in dict.fromkeys(servers) if s]
    if not servers:
        return [finding("DNS", "INFO", "could not read DNS config", "no resolvectl output and /etc/resolv.conf empty.")]
    local_resolver = any(s.startswith("127.") for s in servers)
    if dot:
        fs.append(finding("DNS", "OK", "DNS over TLS enabled",
                          f"queries to {', '.join(servers)} are encrypted.", evidence=",".join(servers)))
    elif local_resolver:
        fs.append(finding("DNS", "LOW", "DNS via local resolver",
                          f"resolver {', '.join(servers)} — verify upstream is encrypted (DoH/DoT).",
                          evidence=",".join(servers)))
    else:
        priv = any(s.startswith(("192.168.", "10.", "172.")) for s in servers)
        fs.append(finding("DNS", "MED", "plaintext DNS",
                          f"queries to {', '.join(servers)} are sent in the clear"
                          + (" to your router/ISP" if priv else "") + " — your ISP/anyone on-path sees every domain you visit.",
                          fix="enable DNS-over-TLS/HTTPS (Harden > DNS) or a trusted encrypted resolver.",
                          evidence=",".join(servers)))
    return fs


def audit_vpn(caps):
    fs = []
    rc, o, _ = run(["ip", "-br", "addr"], timeout=5)
    tunnels = []
    for line in o.splitlines():
        parts = line.split()
        if parts and re.match(r"(tun|wg|tailscale|ppp|vpn)", parts[0]):
            tunnels.append(parts[0])
    dev, gw = caps.get("route_dev", ""), caps.get("gw", "")
    tunneled = bool(dev) and re.match(r"(tun|wg|tailscale|ppp)", dev)
    if tunneled:
        fs.append(finding("VPN", "OK", "traffic egresses via tunnel",
                          f"default route is {dev} — your real IP is masked for outbound traffic.",
                          evidence=f"default dev={dev}"))
    elif tunnels:
        fs.append(finding("VPN", "LOW", "VPN/mesh present but not default route",
                          f"{', '.join(tunnels)} up, but egress is {dev or 'clearnet'} (gw {gw}). "
                          "Mesh/split-tunnel only — your ISP still sees your traffic & real IP.",
                          evidence=f"tunnels={tunnels} egress={dev}"))
    else:
        fs.append(finding("VPN", "INFO", "no VPN tunnel active",
                          f"outbound traffic egresses directly via {dev or '?'} (gw {gw}).",
                          evidence=f"egress={dev}"))
    return fs


def audit_bluetooth(caps):
    bt = caps.get("bt")
    if not bt:
        return [finding("Bluetooth", "INFO", "no Bluetooth controller", "hci0 not present/accessible.")]
    fs = []
    powered = bt.get("powered", "").lower() == "yes"
    disc = bt.get("discoverable", "").lower() == "yes"
    pair = bt.get("pairable", "").lower() == "yes"
    if not powered:
        fs.append(finding("Bluetooth", "OK", "Bluetooth powered off",
                          "radio is off — zero BLE/BT exposure.", evidence="Powered: no"))
    else:
        if disc:
            fs.append(finding("Bluetooth", "MED", "Bluetooth is discoverable",
                              "your controller is broadcasting and visible to anyone scanning nearby.",
                              fix="turn discoverable off (Harden > Bluetooth) unless actively pairing.",
                              evidence="Discoverable: yes"))
        else:
            fs.append(finding("Bluetooth", "OK", "powered on, not discoverable",
                              "reachable only by already-paired devices.", evidence="Discoverable: no"))
        if pair:
            fs.append(finding("Bluetooth", "LOW", "controller is pairable",
                              "accepts new pairing requests; set non-pairable when not adding a device.",
                              evidence="Pairable: yes"))
    return fs


def audit_firewall(caps):
    if caps.get("root") or caps.get("sudo"):
        pfx = [] if caps.get("root") else ["sudo", "-n"]
        rc, o, _ = run(pfx + ["nft", "list", "ruleset"], timeout=6)
        if rc == 0:
            if "chain input" in o and ("policy drop" in o or "policy drop;" in o):
                return [finding("Firewall", "OK", "nftables default-deny input",
                                "inbound is dropped by default.", evidence="policy drop")]
            if o.strip():
                return [finding("Firewall", "LOW", "nftables rules present",
                                "ruleset loaded but input policy is not default-deny — review it.",
                                fix="set input chain policy to drop and allow only what you need.")]
            return [finding("Firewall", "MED", "no firewall rules",
                            "nftables ruleset is empty — all inbound reaches listening services.",
                            fix="enable a default-deny firewall (Harden > Firewall).")]
    return [finding("Firewall", "INFO", "firewall not readable without root",
                    "run AEGIS with sudo, or use Harden > Firewall which will prompt for sudo.")]


def audit_name_leak(caps):
    fs = []
    if not have("systemctl"):
        return [finding("Name leak", "INFO", "systemctl unavailable", "cannot check broadcast services.")]
    noisy = {"avahi-daemon": "mDNS (announces your hostname to the LAN)",
             "nmb": "NetBIOS (broadcasts your hostname, legacy)",
             "smb": "SMB file sharing (exposes shares)"}
    any_on = False
    for svc, why in noisy.items():
        rc, o, _ = run(["systemctl", "is-active", svc], timeout=5)
        if o.strip() == "active":
            any_on = True
            fs.append(finding("Name leak", "LOW", f"{svc} active",
                              f"{why}.", fix=f"disable it if unused: systemctl disable --now {svc}",
                              evidence=f"{svc}=active"))
    if not any_on:
        fs.append(finding("Name leak", "OK", "no broadcast services active",
                          "avahi/NetBIOS/SMB are off — your hostname isn't being announced."))
    return fs


def audit_hostname(caps):
    host = socket.gethostname()
    return [finding("Identity", "INFO", f"hostname: {host}",
                    "this name appears in DHCP requests and any broadcast service.",
                    evidence=host)]


def audit_kernel_hardening(caps):
    """Read a few security-relevant sysctls (read-only)."""
    checks = {
        "net.ipv4.tcp_syncookies": ("1", "SYN-flood protection", "MED"),
        "net.ipv4.conf.all.rp_filter": ("1", "reverse-path spoof filter", "LOW"),
        "kernel.kptr_restrict": ("1", "kernel-pointer leak restriction", "LOW"),
        "kernel.dmesg_restrict": ("1", "dmesg access restriction", "LOW"),
        "net.ipv4.icmp_echo_ignore_broadcasts": ("1", "ignore broadcast pings (smurf)", "LOW"),
    }
    fs = []
    weak = 0
    for key, (want, desc, sev) in checks.items():
        val = read_text("/proc/sys/" + key.replace(".", "/")).strip()
        if val and val != want:
            weak += 1
            fs.append(finding("Kernel", sev, f"{key}={val} ({desc} off)",
                              f"recommended {key}={want}.",
                              fix=f"sudo sysctl -w {key}={want} (persist in /etc/sysctl.d/).",
                              evidence=f"{key}={val}"))
    if weak == 0:
        fs.append(finding("Kernel", "OK", "kernel hardening sysctls look sane",
                          "syncookies / rp_filter / kptr_restrict set as recommended."))
    return fs


def audit_ipv6_privacy(caps):
    """IPv6 privacy extensions (stable address = trackable)."""
    fs = []
    any6 = False
    weak = []
    for i in caps["ifaces"]:
        name = i["name"]
        if name.startswith(("lo", "docker", "br-", "veth")):
            continue
        val = read_text(f"/proc/sys/net/ipv6/conf/{name}/use_tempaddr").strip()
        has6 = os.path.exists(f"/proc/sys/net/ipv6/conf/{name}")
        if has6:
            any6 = True
            if val and int(val or 0) < 2 and name in caps.get("wifi", []) + [caps.get("route_dev", "")]:
                weak.append(name)
    if weak:
        fs.append(finding("IPv6", "LOW", "IPv6 privacy extensions off",
                          f"{', '.join(weak)} may use a stable IPv6 derived from the MAC — trackable.",
                          fix="set net.ipv6.conf.*.use_tempaddr=2 (privacy addresses).",
                          evidence=f"use_tempaddr weak on {weak}"))
    elif any6:
        fs.append(finding("IPv6", "OK", "IPv6 privacy addresses in use",
                          "temporary addresses are enabled where it matters."))
    return fs


def audit_ssh(caps):
    """If an SSH server is running, flag risky config (read-only)."""
    if not have("ss"):
        # No enumerator → we genuinely do not know. Never report a clean "OK"
        # we didn't verify (no-fake): say it's unverified instead.
        return [finding("SSH", "INFO", "SSH exposure not verified",
                        "ss is unavailable, so listeners could not be enumerated.")]
    rc, o, _ = run(["ss", "-tlnH"], timeout=6)
    if ":22" not in o:
        return [finding("SSH", "OK", "no SSH server listening", "nothing to expose.")]
    cfg = read_text("/etc/ssh/sshd_config")
    fs = []
    if re.search(r"^\s*PermitRootLogin\s+yes", cfg, re.I | re.M):
        fs.append(finding("SSH", "MED", "SSH PermitRootLogin yes",
                          "root can log in directly over SSH.",
                          fix="set PermitRootLogin prohibit-password (or no).", evidence="PermitRootLogin yes"))
    if re.search(r"^\s*PasswordAuthentication\s+yes", cfg, re.I | re.M) or \
       not re.search(r"^\s*PasswordAuthentication\s+no", cfg, re.I | re.M):
        fs.append(finding("SSH", "LOW", "SSH password authentication allowed",
                          "password auth is brute-forceable; prefer keys.",
                          fix="set PasswordAuthentication no and use SSH keys.", evidence="PasswordAuthentication"))
    exposed = bool(re.search(r"0\.0\.0\.0:22|\[::\]:22", o))
    if exposed:
        fs.append(finding("SSH", "MED", "SSH listening on all interfaces",
                          "reachable from the LAN (and beyond if port-forwarded).",
                          fix="bind to localhost/VPN or firewall it (Harden ▸ firewall).", evidence="0.0.0.0:22"))
    if not fs:
        fs.append(finding("SSH", "OK", "SSH server present, config looks sane", ""))
    return fs


def audit_secrets(caps):
    """World-readable secrets + SSH key permissions (read-only)."""
    fs = []
    sshdir = os.path.join(HOME, ".ssh")
    if os.path.isdir(sshdir):
        try:
            mode = os.stat(sshdir).st_mode & 0o777
            if mode & 0o077:
                fs.append(finding("Secrets", "MED", "~/.ssh is group/world-accessible",
                                  f"permissions {oct(mode)} — others may read your keys.",
                                  fix="chmod 700 ~/.ssh", evidence=oct(mode)))
            for fn in os.listdir(sshdir):
                p = os.path.join(sshdir, fn)
                if os.path.isfile(p) and ("id_" in fn and not fn.endswith(".pub")):
                    m = os.stat(p).st_mode & 0o777
                    if m & 0o077:
                        fs.append(finding("Secrets", "HIGH", f"SSH private key world/group-readable: {fn}",
                                          f"permissions {oct(m)} — anyone with access can steal it.",
                                          fix=f"chmod 600 ~/.ssh/{fn}", evidence=oct(m)))
        except Exception:
            pass
    # world-readable sensitive dotfiles
    for rel in (".netrc", ".pgpass", ".aws/credentials", ".config/rclone/rclone.conf",
                ".docker/config.json", ".git-credentials"):
        p = os.path.join(HOME, rel)
        if os.path.isfile(p):
            try:
                m = os.stat(p).st_mode & 0o777
                if m & 0o044:
                    fs.append(finding("Secrets", "MED", f"{rel} is world/group-readable",
                                      f"permissions {oct(m)} — contains credentials.",
                                      fix=f"chmod 600 ~/{rel}", evidence=oct(m)))
            except Exception:
                pass
    if not fs:
        fs.append(finding("Secrets", "OK", "no obvious secret-file exposure",
                          "SSH keys and known credential files have sane permissions."))
    return fs


# ---------------------------------------------------------------------------
# NAME RESOLUTION  — turn a bare IP/MAC into a human label (real, best-effort)
#   combines: reverse-DNS (getent) + mDNS (avahi) + NetBIOS (nmblookup) + OUI
#   cached, hard per-source timeouts so the panel never hangs.
# ---------------------------------------------------------------------------
_NAME_CACHE = {}


def _ip_kind(ip):
    """loopback / lan / wan / '' — purely from the address, no lookups."""
    if not ip:
        return ""
    if ip.startswith("127.") or ip == "::1":
        return "loopback"
    if (ip.startswith("10.") or ip.startswith("192.168.") or
            ip.startswith("169.254.") or ip.startswith("fe80") or
            ip.startswith("fc") or ip.startswith("fd") or
            re.match(r"172\.(1[6-9]|2\d|3[01])\.", ip)):
        return "lan"
    return "wan"


def resolve_host(ip="", mac="", lan=None, deep=True):
    """Best human label for a host. Cached. Returns dict(name,vendor,label).
    Only runs LAN-only probes (mDNS/NetBIOS) when the address is local."""
    key = (ip, mac, bool(deep))
    if key in _NAME_CACHE:
        return _NAME_CACHE[key]
    if lan is None:
        lan = _ip_kind(ip) in ("lan", "loopback")
    name = ""
    if ip and _ip_kind(ip) != "loopback":
        # reverse DNS via the system resolver (works for WAN and many LAN hosts)
        rc, o, _ = run(["getent", "hosts", ip], timeout=3)
        if rc == 0:
            toks = o.split()
            if len(toks) > 1 and toks[1] != ip:
                name = toks[1]
        if not name and lan and deep and have("avahi-resolve-address"):
            rc, o, _ = run(["avahi-resolve-address", ip], timeout=2)
            toks = o.split()
            if rc == 0 and len(toks) > 1:
                name = toks[1].rstrip(".")
        if not name and lan and deep and have("nmblookup"):
            rc, o, _ = run(["nmblookup", "-A", ip], timeout=2)
            for line in o.splitlines():
                if "<00>" in line and "GROUP" not in line:
                    cand = line.split()
                    if cand:
                        name = cand[0]
                        break
    vendor = ""
    if mac:
        vendor = "" if is_randomized_mac(mac) else oui_vendor(mac)
    # compose label: prefer a real hostname, append vendor when it adds info
    if name and vendor and vendor.split()[0].lower() not in name.lower():
        label = f"{name} · {vendor}"
    elif name:
        label = name
    elif vendor:
        label = vendor
    elif mac and is_randomized_mac(mac):
        label = "randomized MAC (private device)"
    else:
        label = ""
    res = dict(name=name, vendor=vendor, label=label)
    _NAME_CACHE[key] = res
    return res


# ---------------------------------------------------------------------------
# OFFLINE GeoIP / ASN enrichment — who owns a remote IP, WITHOUT any lookup
# that leaves this box. Country/ASN/org come only from a LOCAL MaxMind .mmdb if
# one is installed (optional); otherwise AEGIS still classifies the address kind
# from the number alone. Never whois, never an online geo API (that would leak
# the very IPs you're investigating). Max-OPSEC by construction.
# ---------------------------------------------------------------------------
_GEO_CACHE = {}
_GEO_READERS = {}
_GEO_DB_PATHS = {
    "country": ["/usr/share/GeoIP/GeoLite2-Country.mmdb",
                "/var/lib/GeoIP/GeoLite2-Country.mmdb",
                os.path.expanduser("~/.local/share/GeoIP/GeoLite2-Country.mmdb")],
    "asn": ["/usr/share/GeoIP/GeoLite2-ASN.mmdb",
            "/var/lib/GeoIP/GeoLite2-ASN.mmdb",
            os.path.expanduser("~/.local/share/GeoIP/GeoLite2-ASN.mmdb")],
}


def _geo_reader(which):
    """Lazily open a LOCAL MaxMind DB if the optional maxminddb module AND a DB
    file are both present. Returns None (not an error) when they aren't."""
    if which in _GEO_READERS:
        return _GEO_READERS[which]
    reader = None
    try:
        import maxminddb                       # optional; AEGIS stays stdlib-only without it
        for p in _GEO_DB_PATHS.get(which, []):
            if os.path.exists(p):
                reader = maxminddb.open_database(p)
                break
    except Exception:
        reader = None
    _GEO_READERS[which] = reader
    return reader


def _looks_ip(s):
    return bool(s) and bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s) or ":" in s)


def ip_scope(ip):
    """Finer address class than _ip_kind, number-only (no lookups): loopback /
    private / cgnat / linklocal / multicast / global / ''."""
    if not ip:
        return ""
    if ip.startswith("127.") or ip == "::1":
        return "loopback"
    if re.match(r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.", ip):
        return "cgnat"                         # 100.64/10 — CGNAT / Tailscale mesh
    if (ip.startswith("10.") or ip.startswith("192.168.") or
            re.match(r"172\.(1[6-9]|2\d|3[01])\.", ip) or
            ip.startswith("fc") or ip.startswith("fd")):
        return "private"
    if ip.startswith("169.254.") or ip.startswith("fe80"):
        return "linklocal"
    if re.match(r"(22[4-9]|23\d)\.", ip) or ip.lower().startswith("ff"):
        return "multicast"
    return "global"


def geoip_lookup(ip):
    """{scope, country, asn, org, source} — country/asn/org filled only for a
    global IP and only from a local DB. Cached. No network, ever."""
    if not ip:
        return dict(scope="", country="", asn="", org="", source="")
    if ip in _GEO_CACHE:
        return _GEO_CACHE[ip]
    scope = ip_scope(ip)
    res = dict(scope=scope, country="", asn="", org="", source="offline")
    if scope == "global":
        cr = _geo_reader("country")
        if cr is not None:
            try:
                rec = cr.get(ip) or {}
                res["country"] = ((rec.get("country") or {}).get("iso_code")
                                  or (rec.get("registered_country") or {}).get("iso_code") or "")
                if res["country"]:
                    res["source"] = "mmdb (local)"
            except Exception:
                pass
        ar = _geo_reader("asn")
        if ar is not None:
            try:
                rec = ar.get(ip) or {}
                if rec.get("autonomous_system_number"):
                    res["asn"] = f"AS{rec['autonomous_system_number']}"
                res["org"] = rec.get("autonomous_system_organization", "") or ""
                if res["asn"] or res["org"]:
                    res["source"] = "mmdb (local)"
            except Exception:
                pass
    _GEO_CACHE[ip] = res
    return res


def geoip_label(ip):
    """One short human label for an IP, offline. '' if not an IP."""
    if not _looks_ip(ip):
        return ""
    g = geoip_lookup(ip)
    scope = g.get("scope")
    if scope in ("loopback", "linklocal", "multicast"):
        return scope
    if scope == "private":
        return "LAN / private"
    if scope == "cgnat":
        return "CGNAT / mesh"
    bits = [x for x in (g.get("country"), g.get("org") or g.get("asn")) if x]
    return " · ".join(bits) if bits else "public internet"


def _first_public_ip(strings):
    """First globally-routable IPv4 found in a list of strings (ports stripped)."""
    for s in strings or []:
        m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", s or "")
        if m and ip_scope(m.group(1)) == "global":
            return m.group(1)
    return ""


# ---------------------------------------------------------------------------
# PERSISTENCE / implant audit — what auto-runs on this box (read-only)
# ---------------------------------------------------------------------------
# Tight: only true implant signatures (an actual malicious construct, never a
# bare path or dotfile — those are normal and must not false-alarm).
_PERSIST_SUSPECT = re.compile(
    r"(curl|wget|fetch)\b[^|&;]*\|\s*(sh|bash|zsh|python)"        # download | shell
    r"|base64\s+(-d|--decode)[^|]*\|\s*(sh|bash)"                 # decode -> shell
    r"|\b(nc|ncat|netcat)\b[^\n]*\s-e\b"                          # reverse shell
    r"|bash\s+-i\b[^\n]*>&\s*/dev/tcp/"                           # /dev/tcp reverse shell
    r"|/dev/shm/\S+\s*(&|$)|/tmp/\.[\w.-]+"                       # exec from shm / hidden-tmp
    r"|\bxmrig\b|\bkinsing\b|\bkdevtmpfsi\b|\bmoneroocean\b"      # known miners/malware
    r"|python[0-9]*\s+-c\s+['\"][^'\"]*(socket|pty\.spawn|b64decode|exec\()",
    re.I)


def audit_persistence(caps):
    """Autostart / cron / shell-rc entries — where malware hides to survive reboot."""
    fs = []
    susp = []
    # enabled *user* systemd units (don't need root to read)
    rc, o, _ = run(["systemctl", "--user", "list-unit-files", "--state=enabled",
                    "--no-legend", "--no-pager"], timeout=8)
    user_units = [l.split()[0] for l in o.splitlines() if l.split()]
    # crontab
    rc, cron, _ = run(["crontab", "-l"], timeout=5)
    cron_lines = [l for l in cron.splitlines() if l.strip() and not l.strip().startswith("#")] if rc == 0 else []
    # XDG autostart
    autodir = os.path.join(HOME, ".config", "autostart")
    autostart = []
    if os.path.isdir(autodir):
        for fn in os.listdir(autodir):
            if fn.endswith(".desktop"):
                txt = read_text(os.path.join(autodir, fn))
                m = re.search(r"^Exec=(.+)$", txt, re.M)
                autostart.append((fn, (m.group(1).strip() if m else "")))
    # shell rc files — suspicious one-liners
    for rel in (".bashrc", ".zshrc", ".bash_profile", ".profile", ".config/fish/config.fish"):
        txt = read_text(os.path.join(HOME, rel))
        for ln in txt.splitlines():
            if _PERSIST_SUSPECT.search(ln) and not ln.strip().startswith("#"):
                susp.append(f"{rel}: {ln.strip()[:70]}")
    for name, execline in autostart:
        if execline and _PERSIST_SUSPECT.search(execline):
            susp.append(f"autostart {name}: {execline[:70]}")
    for ln in cron_lines:
        if _PERSIST_SUSPECT.search(ln):
            susp.append(f"crontab: {ln[:70]}")
    if susp:
        for s in susp[:8]:
            fs.append(finding("Persistence", "HIGH", "suspicious autostart entry",
                              "a reboot-surviving entry matches a known malware/implant pattern "
                              "(pipe-to-shell, /tmp exec, base64, reverse shell).",
                              fix="inspect it; remove if you didn't create it.", evidence=s))
    # inventory (INFO so you can eyeball what persists)
    fs.append(finding("Persistence", "INFO",
                      f"{len(user_units)} enabled user services, {len(autostart)} autostart apps, "
                      f"{len(cron_lines)} cron jobs",
                      "these all run automatically — scan the list for anything you don't recognise.",
                      evidence=", ".join([a[0] for a in autostart] + user_units[:6])[:160]))
    if not susp:
        fs.append(finding("Persistence", "OK", "no known-bad persistence pattern",
                          "nothing in autostart/cron/shell-rc matches an implant signature."))
    return fs


# ---------------------------------------------------------------------------
# UPDATE posture — unpatched packages are attack surface (read-only, no root)
# ---------------------------------------------------------------------------
def audit_updates(caps):
    """Pending package updates. checkupdates (pacman-contrib) needs no root."""
    if have("checkupdates"):
        rc, o, _ = run(["checkupdates"], timeout=25)
        pend = [l for l in o.splitlines() if l.strip()]
        # checkupdates: 0 = updates listed, 2 = genuinely none. Anything else
        # (1 = error, 124 = timeout, no network / db-sync lock) means we could
        # NOT determine the state — do not fake a clean "fully patched".
        if rc not in (0, 2) and not pend:
            return [finding("Updates", "INFO", "update check could not complete",
                            "checkupdates failed (no network, db lock, or sync "
                            "issue) — patch state is unknown, not confirmed clean.",
                            fix="run `checkupdates` manually to see pending updates.")]
        src = "checkupdates"
    elif have("pacman"):
        rc, o, _ = run(["pacman", "-Qu"], timeout=15)
        pend = [l for l in o.splitlines() if l.strip()]
        src = "pacman -Qu (may be stale)"
    else:
        return [finding("Updates", "INFO", "no pacman — update check skipped",
                        "AEGIS checks Arch/pacman updates; other distros not wired yet.")]
    n = len(pend)
    # only genuinely exploitable network/privesc surface counts as "security"
    sec = [l for l in pend if re.match(
        r"(openssl|openssh|libssh|curl|glibc|sudo|polkit|pam|dbus|"
        r"wpa_supplicant|gnutls|nss|xorg-server|chromium|firefox)\b",
        l.split()[0] if l.split() else "", re.I)]
    if n == 0:
        return [finding("Updates", "OK", "system fully patched", "no pending package updates.")]
    # rolling-release reality: pending updates are a posture nudge, not a breach.
    sev = "MED" if sec else "LOW"
    f = [finding("Updates", sev, f"{n} package update(s) pending",
                 (f"{len(sec)} touch security-critical software "
                  f"({', '.join(l.split()[0] for l in sec[:4])}). " if sec else "")
                 + "unpatched software is a common way in — update soon.",
                 fix="sudo pacman -Syu", evidence=(src + "; " + ", ".join(
                     l.split()[0] for l in (sec or pend)[:8])))]
    return f


def audit_process_integrity(caps):
    """Fileless-malware / implant signals from /proc (read-only).
    Non-root can only inspect its own processes — says so honestly."""
    deleted, fromtmp, badsuid = [], [], []
    seen, denied = 0, 0
    safe_suid_dirs = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
                      "/bin/", "/sbin/", "/opt/")
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        exe = f"/proc/{p}/exe"
        try:
            tgt = os.readlink(exe)
            seen += 1
        except PermissionError:
            denied += 1
            continue
        except Exception:
            continue
        comm = read_text(f"/proc/{p}/comm").strip()
        if "(deleted)" in tgt:
            # legit for self-updating apps; still worth surfacing
            deleted.append(f"pid {p} ({comm}): {tgt}")
        low = tgt.split(" (deleted)")[0]
        if low.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")):
            fromtmp.append(f"pid {p} ({comm}): {low}")
    fs = []
    for d in fromtmp[:6]:
        fs.append(finding("Processes", "HIGH", "process running from a world-writable dir",
                          "executing out of /tmp, /dev/shm or /var/tmp is a classic malware "
                          "pattern (dropped payload).",
                          fix="identify the process; kill + remove if you didn't start it.",
                          evidence=d))
    if deleted:
        sev = "MED" if len(deleted) <= 2 else "HIGH"
        fs.append(finding("Processes", sev,
                          f"{len(deleted)} process(es) whose binary was deleted/replaced",
                          "normal for an app updated while running, but also how fileless "
                          "malware hides — verify each one you don't recognise.",
                          fix="check the process; a deleted exe you can't explain is a red flag.",
                          evidence="; ".join(deleted[:4])))
    # SUID binaries living outside standard dirs = very suspicious
    for d in ("/tmp", "/dev/shm", "/var/tmp", HOME):
        try:
            rc, o, _ = run(["find", d, "-maxdepth", "3", "-perm", "-4000", "-type", "f"],
                           timeout=8)
            for line in o.splitlines():
                if line.strip() and not line.startswith(safe_suid_dirs):
                    badsuid.append(line.strip())
        except Exception:
            pass
    for b in badsuid[:5]:
        fs.append(finding("Processes", "HIGH", "setuid-root binary in an unusual location",
                          "a setuid binary under your home/tmp can be a privilege-escalation "
                          "backdoor.",
                          fix=f"inspect it; chmod -s or remove if unexpected: {b}",
                          evidence=b))
    note = f"inspected {seen} process(es)"
    if denied and not caps.get("root"):
        note += f"; {denied} owned by others need root — run: sudo python3 ~/CLAUDE/aegis.py"
    if not fs:
        fs.append(finding("Processes", "OK", "no fileless/implant process signals", note))
    else:
        fs.append(finding("Processes", "INFO", "process-integrity scan coverage", note))
    return fs


ALL_AUDITS = [
    ("MAC addresses", audit_mac),
    ("Network listeners", audit_listeners),
    ("DNS privacy", audit_dns),
    ("VPN / egress", audit_vpn),
    ("Bluetooth posture", audit_bluetooth),
    ("Firewall", audit_firewall),
    ("Hostname / name leak", audit_name_leak),
    ("Kernel hardening", audit_kernel_hardening),
    ("IPv6 privacy", audit_ipv6_privacy),
    ("SSH exposure", audit_ssh),
    ("Secret-file exposure", audit_secrets),
    ("Persistence / autostart", audit_persistence),
    ("Process integrity", audit_process_integrity),
    ("Update posture", audit_updates),
    ("Identity", audit_hostname),
]

# Audits too slow for a timed LIVE refresh (every few seconds): checkupdates can
# block for its full 25s timeout (network / db-sync) and the SUID `find` sweeps
# the whole disk. They stay in the full audit (menu) but are left out of the live
# snapshot / dashboard so the graphical console never freezes on a refresh tick.
_LIVE_SNAPSHOT_SKIP = ("audit_updates", "audit_process_integrity")

# The slow audits' results change slowly, so the live views cache them and
# re-run them at most every _SLOW_TTL seconds. This keeps the live GRADE honest
# (it still reflects update/process findings) while a 3–5s refresh tick only
# ever pays for the fast audits.
_SLOW_TTL = 90
_SLOW_CACHE = {"ts": 0.0, "by": {}}


def _slow_findings_by(caps):
    """{audit title: findings} for the slow audits, cached for _SLOW_TTL seconds."""
    now = time.time()
    if now - _SLOW_CACHE["ts"] > _SLOW_TTL or not _SLOW_CACHE["by"]:
        by = {}
        for title, fn in ALL_AUDITS:
            if fn.__name__ in _LIVE_SNAPSHOT_SKIP:
                try:
                    by[title] = fn(caps)
                except Exception:
                    by[title] = []
        _SLOW_CACHE["by"] = by
        _SLOW_CACHE["ts"] = now
    return _SLOW_CACHE["by"]


# ---------------------------------------------------------------------------
# scorecard
# ---------------------------------------------------------------------------
def _area_points(findings):
    """Exposure points for one audit area (same weighting as the grade)."""
    return sum(SEV_WEIGHT.get(f.get("sev"), 0) for f in (findings or []))


def run_all_audits(caps, parallel=True):
    """Run every audit and return (grouped, timings).

    grouped = [(title, findings), …] in ALL_AUDITS order; timings = {title: secs}.
    The audits are independent read-only probes, so they run concurrently by
    default — a big win, because a slow one (checkupdates can block ~25s) no
    longer serializes the whole sweep behind it. Set parallel=False for a
    deterministic serial run (used by the headless self-test)."""
    results, timings = {}, {}

    def _one(title, fn):
        t0 = time.monotonic()
        try:
            fs = fn(caps)
        except Exception as e:  # noqa
            fs = [finding(title, "INFO", f"{title}: check failed", str(e))]
        return title, fs, time.monotonic() - t0

    if parallel and len(ALL_AUDITS) > 1:
        import concurrent.futures as _cf
        try:
            with _cf.ThreadPoolExecutor(max_workers=min(8, len(ALL_AUDITS))) as ex:
                for title, fs, dt in ex.map(lambda tf: _one(*tf), ALL_AUDITS):
                    results[title] = fs; timings[title] = dt
        except Exception as e:
            _dbg(f"run_all_audits parallel fell back to serial: {e}")
            results.clear(); timings.clear()
            for t, fn in ALL_AUDITS:
                _t, fs, dt = _one(t, fn)
                results[_t] = fs; timings[_t] = dt
    else:
        for t, fn in ALL_AUDITS:
            _t, fs, dt = _one(t, fn)
            results[_t] = fs; timings[_t] = dt
    grouped = [(t, results.get(t, [])) for t, _ in ALL_AUDITS]
    return grouped, timings


def scorecard(findings):
    total = sum(SEV_WEIGHT.get(f["sev"], 0) for f in findings)
    highs = sum(1 for f in findings if f["sev"] == "HIGH")
    meds = sum(1 for f in findings if f["sev"] == "MED")
    lows = sum(1 for f in findings if f["sev"] == "LOW")
    # grade: fewer/lighter findings -> better
    if total == 0:
        grade = "A"
    elif total <= 3:
        grade = "A-"
    elif total <= 7:
        grade = "B"
    elif total <= 13:
        grade = "C"
    elif total <= 22:
        grade = "D"
    else:
        grade = "F"
    return dict(score=total, grade=grade, highs=highs, meds=meds, lows=lows)


def print_scorecard(sc):
    gcol = C("ok") if sc["grade"].startswith("A") else C("warn") if sc["grade"] in ("B", "C") else C("bad")
    bars = {"A": 1, "A-": 2, "B": 4, "C": 6, "D": 8, "F": 10}.get(sc["grade"], 5)
    meter = C("ok") + "█" * (10 - bars) + gcol + "█" * bars + RESET
    print(f"  {C('hi')}OPSEC SCORE{RESET}  {meter}  {gcol}{BOLD}{sc['grade']}{RESET}")
    print(f"  {C('dim')}exposure points: {sc['score']}   "
          f"{C('bad')}{sc['highs']} high{RESET} {C('warn')}{sc['meds']} med{RESET} "
          f"{C('pu')}{sc['lows']} low{RESET}")


# audit-area title -> (harden handler name, short action label). Names, not
# function objects, because the handlers are defined later in the file; they're
# resolved via globals() at apply time.
_FIX_ACTIONS = {
    "MAC addresses": ("do_harden_mac", "randomize exposed MAC(s)"),
    "Bluetooth posture": ("do_harden_bt", "power Bluetooth off / non-discoverable"),
    "Firewall": ("do_harden_firewall", "load default-deny firewall"),
    "DNS privacy": ("do_harden_dns", "enable encrypted DNS"),
    "Hostname / name leak": ("do_harden_nameleak", "disable name-leak services"),
}


def print_subgrades(grouped):
    """Per-domain breakdown: exposure points per audit area, worst-first, so you
    can see which domain is dragging the grade down."""
    rows = [(t, _area_points(fs),
             sum(1 for f in fs if f.get("sev") == "HIGH"),
             sum(1 for f in fs if f.get("sev") == "MED"),
             sum(1 for f in fs if f.get("sev") == "LOW")) for t, fs in grouped]
    rows.sort(key=lambda r: -r[1])
    print(f"  {C('hi')}BY DOMAIN{RESET} {C('dim')}(worst first){RESET}")
    for t, pts, h, mm, l in rows:
        if pts == 0:
            glyph = f"{C('ok')}✓{RESET}"
        else:
            col = C("bad") if h else C("warn") if mm else C("pu")
            glyph = f"{col}●{RESET}"
        cnt = []
        if h:
            cnt.append(f"{C('bad')}{h}H{RESET}")
        if mm:
            cnt.append(f"{C('warn')}{mm}M{RESET}")
        if l:
            cnt.append(f"{C('pu')}{l}L{RESET}")
        cnts = " ".join(cnt) or f"{C('ok')}clean{RESET}"
        print(f"    {glyph} {t:<26} {C('dim')}{pts:>2}pt{RESET}  {cnts}")


def _top_fixes(grouped, limit=3):
    """Worst findings that map to an actionable harden handler, worst-first.
    Returns [(area_title, finding, handler_name, action_label)]."""
    sev_rank = {"HIGH": 0, "MED": 1, "LOW": 2}
    best = {}                      # handler -> (rank, count, title, worst finding, handler, label)
    for title, fs in (grouped or []):
        act = _FIX_ACTIONS.get(title)
        if not act:
            continue
        hn, lbl = act
        for f in (fs or []):
            if f.get("sev") not in sev_rank:
                continue
            r = sev_rank[f["sev"]]
            cur = best.get(hn)
            if cur is None:
                best[hn] = [r, 1, title, f, hn, lbl]
            else:
                cur[1] += 1                      # count how many findings this one action clears
                if r < cur[0]:                   # keep the worst finding as the headline
                    cur[0], cur[2], cur[3] = r, title, f
    ranked = sorted(best.values(), key=lambda x: (x[0], -x[1]))
    return [(t, f, hn, lbl, n) for _r, n, t, f, hn, lbl in ranked[:limit]]


# ---------------------------------------------------------------------------
# full audit flow
# ---------------------------------------------------------------------------
def do_full_audit(state):
    caps = state["caps"]
    clear()
    banner()
    _bar("FULL OPSEC AUDIT", "read-only · nothing changed · parallel")
    print(f"\n  {C('dim')}running {len(ALL_AUDITS)} checks in parallel…{RESET}")
    t0 = time.monotonic()
    all_f, timings = run_all_audits(caps, parallel=True)
    elapsed = time.monotonic() - t0
    clear(); banner()
    _bar("FULL OPSEC AUDIT", "read-only · nothing changed · parallel")
    print()
    for title, fs in all_f:
        dt = timings.get(title, 0.0)
        tcol = C("dim") if dt < 1 else C("warn") if dt < 5 else C("bad")
        tstr = f"{dt*1000:.0f}ms" if dt < 1 else f"{dt:.1f}s"
        print(f"{C('pu')}▸ {C('hi')}{title}{RESET}  {tcol}{tstr}{RESET}")
        for f in fs:
            print_finding(f)
        print()
    flat = [f for _, fs in all_f for f in fs]
    sc = scorecard(flat)
    print(_line())
    print_scorecard(sc)
    _print_audit_delta(state, all_f, sc)
    serial = sum(timings.values())
    saved = max(0.0, serial - elapsed)
    print(f"  {C('dim')}{len(ALL_AUDITS)} checks in {elapsed:.1f}s "
          f"(≈{serial:.1f}s serial — parallel saved {saved:.1f}s){RESET}")
    state["last_audit"] = all_f
    state["last_score"] = sc
    record_history(state, sc, all_f)
    print()
    print_subgrades(all_f)
    fixes = _top_fixes(all_f)
    if fixes:
        print(f"\n  {C('hi')}TOP FIXES{RESET} {C('dim')}(press the number to apply now){RESET}")
        for i, (area, f, hn, lbl, n) in enumerate(fixes, 1):
            sev = f.get("sev", "")
            scol = C("bad") if sev == "HIGH" else C("warn") if sev == "MED" else C("pu")
            clears = f"  {C('dim')}(clears {n} findings){RESET}" if n > 1 else ""
            print(f"    {C('cy')}[{i}]{RESET} {scol}{sev:<4}{RESET} {f.get('title', area)}"
                  f"  {C('dim')}→ {lbl}{RESET}{clears}")
    print()
    if not _TTY:
        return
    if fixes:
        prompt = f"apply fix [1-{len(fixes)}], s=save report, enter=return: "
    else:
        prompt = "s=save report, enter=return: "
    ch = ask(f"  {C('dim')}{prompt}{RESET}").strip().lower()
    if fixes and ch.isdigit() and 1 <= int(ch) <= len(fixes):
        handler = globals().get(fixes[int(ch) - 1][2])
        if callable(handler):
            handler(state)          # does its own confirm + before/after + machine-change report
        else:
            print(f"  {C('warn')}that fix isn't available on this system.{RESET}")
            ask(f"{C('dim')}enter…{RESET}")
    elif ch == "s":
        path = write_report(state, all_f, sc)
        if path:
            print(f"{C('ok')}saved: {path}{RESET}")
            print(f"{C('dim')}  + .csv and a styled .html report alongside it{RESET}")
        ask(f"{C('dim')}enter to return…{RESET}")


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
def write_report(state, grouped, sc):
    wd = state["settings"].get("workdir", WORKDIR_DEFAULT)
    try:
        os.makedirs(wd, exist_ok=True)
    except Exception:
        return ""
    ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    txt = os.path.join(wd, f"aegis_audit_{ts}.txt")
    csv = os.path.join(wd, f"aegis_audit_{ts}.csv")
    try:
        with open(txt, "w") as f:
            f.write(f"AEGIS OPSEC audit  {datetime.now().isoformat(timespec='seconds')}\n")
            f.write(f"host: {socket.gethostname()}\n")
            f.write(f"grade: {sc['grade']}  (score {sc['score']}; "
                    f"{sc['highs']} high / {sc['meds']} med / {sc['lows']} low)\n")
            f.write("=" * 60 + "\n\n")
            for title, fs in grouped:
                f.write(f"## {title}\n")
                for x in fs:
                    f.write(f"  [{x['sev']}] {x['title']}\n")
                    if x.get("detail"):
                        f.write(f"       {x['detail']}\n")
                    if x.get("evidence"):
                        f.write(f"       evidence: {x['evidence']}\n")
                    if x.get("fix"):
                        f.write(f"       fix: {x['fix']}\n")
                f.write("\n")
        with open(csv, "w") as f:
            f.write("area,severity,title,detail,fix,evidence\n")
            for title, fs in grouped:
                for x in fs:
                    row = [x["area"], x["sev"], x["title"], x.get("detail", ""),
                           x.get("fix", ""), x.get("evidence", "")]
                    f.write(",".join(_csv_cell(c) for c in row) + "\n")
        write_html_report(os.path.join(wd, f"aegis_audit_{ts}.html"), grouped, sc, state)
        return txt
    except Exception:
        return ""


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _csv_cell(value):
    """RFC-4180 field with spreadsheet-formula injection neutralized."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return '"' + text.replace('"', '""') + '"'


def _forensic_html(state):
    """Fold the threat-intelligence picture — correlated attack chains, attacker
    dossiers, and baseline drift — into the audit report, so one export is a
    complete evidence package. Each section is best-effort and never breaks the
    report. Returns an HTML fragment ('' if there's nothing to add)."""
    if not state:
        return ""
    out = []
    # --- correlated attack chains ---
    try:
        kc = _killchain_collect(state)
        incs = (kc or {}).get("incidents", [])
        if incs:
            out.append('<h2>⛓ Correlated attack chains</h2>')
            for i in incs[:12]:
                vc = "#ff5a6e" if i["verdict"] == "CONFIRMED" else "#ffc45c"
                stages = ", ".join(i.get("stages_present", [])) or "-"
                out.append(
                    f'<div class="f"><span class="sev" style="background:{vc}">{_esc(i["verdict"])}</span>'
                    f'<div class="body"><div class="t">{_esc(i["name"])} '
                    f'· {int(i.get("confidence",0)*100)}%</div>'
                    f'<div class="d">stages: {_esc(stages)} · attackers: '
                    f'{_esc(", ".join(i.get("attackers", [])) or "unattributed")}</div>'
                    f'<div class="fix">{_esc(i.get("defense",""))}</div></div></div>')
    except Exception:
        pass
    # --- attacker dossiers ---
    try:
        intel = _attacker_intel_collect(state)
        profs = (intel or {}).get("profiles", [])
        if profs:
            out.append(f'<h2>🎯 Attacker dossiers '
                       f'<span class="d">({intel["targeting"]} targeting you · '
                       f'{intel["persistent"]} persistent)</span></h2>')
            tcol = {"CRITICAL": "#ff5a6e", "HIGH": "#ff5a6e", "MED": "#ffc45c", "LOW": "#9a86ff"}
            for p in profs[:12]:
                ident = (sorted(p["macs"])[0] if p["macs"] else "SPOOFED/randomized")
                gip = _first_public_ip(list(p["macs"]) + list(p["targets"]))
                geo = f' · {_esc(geoip_label(gip))}' if gip else ""
                you = ' · <b style="color:#ff5a6e">TARGETED YOU</b>' if p["hit_you"] else ""
                out.append(
                    f'<div class="f"><span class="sev" style="background:{tcol.get(p["threat"],"#ccc")}">'
                    f'{_esc(p["threat"])}</span><div class="body">'
                    f'<div class="t">{_esc(ident)}{" [" + _esc(p["vendor"]) + "]" if p["vendor"] else ""}{you}</div>'
                    f'<div class="d">{p["n"]} events · {len(p["days"])} day(s){geo} · '
                    f'{_esc(p["tech"])}</div>'
                    f'<div class="ev">{_esc(p["approach"]["text"])}</div>'
                    f'<div class="fix">{_esc(p["counter"])}</div></div></div>')
    except Exception:
        pass
    # --- baseline drift ---
    try:
        bf = _baseline_file(state)
        if os.path.exists(bf):
            with open(bf) as f:
                old = json.load(f)
            diff = _baseline_diff(old, _fingerprint(state))
            sev = _drift_severity(diff)
            dc = {"HIGH": "#ff5a6e", "MED": "#ffc45c", "NONE": "#50e696"}.get(sev, "#7a8699")
            parts = []
            for lbl, key in (("new listeners", "listeners_new"),
                             ("changed configs", "files_changed"),
                             ("new persistence", "persistence_new"),
                             ("new devices", "devices_new")):
                n = len(diff.get(key, []))
                if n:
                    parts.append(f"{n} {lbl}")
            if diff.get("gateway_changed"):
                parts.append("gateway MAC changed (MITM)")
            summ = ", ".join(parts) if parts else "matches baseline — no drift"
            out.append('<h2>🧬 Baseline drift</h2>'
                       f'<div class="f"><span class="sev" style="background:{dc}">{sev}</span>'
                       f'<div class="body"><div class="d">{_esc(summ)}</div></div></div>')
    except Exception:
        pass
    return "".join(out)


def write_html_report(path, grouped, sc, state=None):
    SEVCOL = {"HIGH": "#ff5a6e", "MED": "#ffc45c", "LOW": "#9a86ff", "OK": "#50e696", "INFO": "#7a8699"}
    gcol = "#50e696" if sc["grade"].startswith("A") else "#ffc45c" if sc["grade"] in ("B", "C") else "#ff5a6e"
    rows = []
    for title, fs in grouped:
        rows.append(f'<h2>{_esc(title)}</h2>')
        for x in fs:
            c = SEVCOL.get(x["sev"], "#ccc")
            fix = f'<div class="fix">fix: {_esc(x["fix"])}</div>' if x.get("fix") else ""
            ev = f'<div class="ev">{_esc(x["evidence"])}</div>' if x.get("evidence") else ""
            rows.append(
                f'<div class="f"><span class="sev" style="background:{c}">{x["sev"]}</span>'
                f'<div class="body"><div class="t">{_esc(x["title"])}</div>'
                f'<div class="d">{_esc(x.get("detail",""))}</div>{ev}{fix}</div></div>')
    html = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS OPSEC report</title><style>
:root{{color-scheme:dark}}
body{{background:#0d1117;color:#d6e2f0;font:15px/1.5 system-ui,sans-serif;margin:0;padding:24px}}
.wrap{{max-width:820px;margin:0 auto}}
h1{{font-size:26px;margin:0 0 4px;letter-spacing:3px}}
.sub{{color:#7a8699;margin-bottom:20px}}
.grade{{display:inline-block;font-size:40px;font-weight:700;color:{gcol};border:2px solid {gcol};border-radius:12px;padding:6px 20px;margin:8px 0}}
h2{{margin:26px 0 8px;color:#8bd6ff;font-size:16px;border-bottom:1px solid #223;padding-bottom:4px}}
.f{{display:flex;gap:12px;padding:10px;border:1px solid #1b2430;border-radius:10px;margin:8px 0;background:#121922}}
.sev{{color:#06121f;font-weight:700;font-size:11px;border-radius:6px;padding:3px 8px;height:fit-content}}
.t{{font-weight:600}}.d{{color:#aeb9c7;font-size:14px}}
.ev{{color:#6a7686;font-size:12px;font-family:monospace;margin-top:3px}}
.fix{{color:#50e696;font-size:13px;margin-top:4px}}
</style></head><body><div class="wrap">
<h1>🛡 AEGIS</h1><div class="sub">OPSEC audit · {_esc(socket.gethostname())} · {datetime.now().isoformat(timespec='seconds')}</div>
<div class="grade">{sc['grade']}</div>
<div class="sub">score {sc['score']} · {sc['highs']} high · {sc['meds']} med · {sc['lows']} low</div>
{''.join(rows)}
{_forensic_html(state)}
<div class="sub" style="margin-top:28px">Generated by AEGIS — companion to LANCUT. Every finding is a live probe, no fabricated CVEs.</div>
</div></body></html>"""
    try:
        with open(path, "w") as f:
            f.write(html)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# MONITOR: BLE tracker sweep
# ---------------------------------------------------------------------------
# advertising signatures (manufacturer company IDs / service UUIDs)
TRACKER_SIGS = {
    "apple_findmy": ("Apple Find My (AirTag / Find My network)",),
    "tile": ("Tile tracker",),
    "samsung_smarttag": ("Samsung SmartTag",),
}


def _ble_pass(secs):
    """One passive LE scan pass; returns {mac: {name,rssi}}."""
    run(["bluetoothctl", "power", "on"], timeout=6)
    run(["bluetoothctl", "--timeout", str(secs), "scan", "le"], timeout=secs + 5)
    rc, o, _ = run(["bluetoothctl", "devices"], timeout=6)
    found = {}
    for line in o.splitlines():
        m = re.match(r"Device ([0-9A-F:]{17}) (.*)", line)
        if m:
            mac, name = m.group(1), m.group(2)
            found[mac] = dict(name=name, rssi=None)
    # pull RSSI + mfg data per device
    for mac in list(found):
        rc, info, _ = run(["bluetoothctl", "info", mac], timeout=5)
        rm = re.search(r"RSSI:.*\((-?\d+)\)", info)
        if rm:
            found[mac]["rssi"] = int(rm.group(1))
        found[mac]["info"] = info
    return found


def classify_tracker(info, name):
    low = (info + " " + name).lower()
    # 0x004c is Apple's BLE company identifier — an authoritative signal on its
    # own; "find my" / "apple" are corroborating. (The old `or a and b` chain
    # bound `and` tighter, so it silently required "manufacturer" too.)
    if "0x004c" in low or "find my" in low or "apple" in low:
        return "Apple device / Find My (verify)"
    if "tile" in low or ("feed" in low and "uuid" in low):
        return "Tile tracker (verify)"
    if "samsung" in low or "smarttag" in low or "0x0075" in low:
        return "Samsung SmartTag (verify)"
    return ""


def do_tracker_sweep(state):
    caps = state["caps"]
    clear(); banner()
    _bar("UNWANTED-TRACKER SWEEP", "passive · hci0")
    if not caps.get("bt"):
        print(f"\n{C('bad')}No Bluetooth controller available.{RESET}")
        ask("enter…"); return
    bt_was_off = caps["bt"].get("powered", "").lower() != "yes"
    passes = state["settings"].get("ble_passes", 3)
    secs = state["settings"].get("ble_scan_secs", 8)
    print(f"\n{C('dim')}running {passes} passes of {secs}s — move around a little so a "
          f"follower's signal changes…{RESET}\n")
    history = {}  # mac -> list of rssi across passes
    meta = {}
    for p in range(passes):
        print(f"{C('cy')}pass {p+1}/{passes}…{RESET}")
        found = _ble_pass(secs)
        for mac, d in found.items():
            history.setdefault(mac, []).append(d.get("rssi"))
            meta[mac] = d
    print("\n" + _line())
    followers = []
    others = 0
    for mac, rssis in history.items():
        seen = len([r for r in rssis if r is not None]) or len(rssis)
        info = meta[mac].get("info", "")
        name = meta[mac].get("name", "")
        kind = classify_tracker(info, name)
        vend = oui_vendor(mac) if not is_randomized_mac(mac) else "random-addr"
        rvals = [r for r in rssis if r is not None]
        rising = len(rvals) >= 2 and rvals[-1] > rvals[0] + 6
        persistent = seen >= max(2, passes - 1)
        if kind and persistent:
            followers.append((mac, kind, name, rvals, rising, vend))
        else:
            others += 1
    # persistent cross-session log: which trackers recur on different days
    log = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "tracker_log.jsonl")
    today = datetime.now().strftime("%Y-%m-%d")
    prior_days = {}
    try:
        with open(log) as f:
            for ln in f:
                try:
                    r = json.loads(ln)
                    prior_days.setdefault(r.get("mac", ""), set()).add(r.get("day", ""))
                except Exception:
                    pass
    except Exception:
        pass
    if followers:
        print(f"  {C('bad')}{BOLD}⚠ POSSIBLE TRACKERS FOLLOWING YOU{RESET}")
        for mac, kind, name, rvals, rising, vend in followers:
            trend = f"{C('bad')}RSSI rising (closing in)" if rising else f"{C('warn')}steady"
            days = prior_days.get(mac, set()) | {today}
            recur = (f"  {C('bad')}⚠ seen on {len(days)} different days{RESET}"
                     if len(days) >= 2 else "")
            print(f"    {C('hi')}{kind}{RESET}  {name or '(no name)'}{recur}")
            print(f"      addr {mac} ({vend})  seen {len(rvals) or '?'} passes  {trend}{RESET}")
            try:
                with open(log, "a") as f:
                    f.write(json.dumps(dict(day=today, mac=mac, kind=kind,
                                            name=name, rssi=(rvals[-1] if rvals else None))) + "\n")
            except Exception:
                pass
        multi = [m for m, d in prior_days.items() if len(d | {today}) >= 3]
        if multi:
            print(f"\n  {C('bad')}{BOLD}STALKER SIGNAL: {len(multi)} tracker(s) seen across 3+ days.{RESET}")
            notify(state, "⚠ AEGIS: recurring tracker", f"{len(multi)} tracker(s) following you across days", urgent=True)
            for m in multi:                     # feed the unified threat log / attacker intel
                _log_attack(state, "ble_stalker", src=m, target="YOU (physical)",
                            detail=f"tracker seen across {len(prior_days.get(m, set()) | {today})} days")
        print(f"\n  {C('dim')}'verify' = signature match; confirm by moving away and re-scanning.{RESET}")
    else:
        print(f"  {C('ok')}No persistent known-tracker signatures detected this sweep.{RESET}")
    print(f"  {C('dim')}{others} other transient BLE device(s) seen.{RESET}")
    # leave-no-trace: if max-opsec and the radio was off before, power it back off
    if state["settings"].get("max_opsec") and bt_was_off:
        run(["bluetoothctl", "power", "off"], timeout=6)
        state["caps"]["bt"] = bt_controller()
        print(f"  {C('dim')}max-opsec: Bluetooth powered back off (left no trace).{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# MONITOR: new device on network (snapshot diff)
# ---------------------------------------------------------------------------
def _lan_hosts(caps):
    hosts = {}
    # arp-scan (best, may need root/caps but worked read-only on this box)
    dev = caps.get("route_dev") or ""
    if have("arp-scan") and dev:
        rc, o, _ = run(["arp-scan", "--localnet", "--interface=" + dev], timeout=25)
        for line in o.splitlines():
            m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})", line, re.I)
            if m:
                hosts[m.group(1)] = m.group(2)
    # /proc arp table + ip neigh (free, no priv)
    rc, o, _ = run(["ip", "neigh"], timeout=6)
    for line in o.splitlines():
        m = re.match(r"(\d+\.\d+\.\d+\.\d+).*lladdr ([0-9a-f:]{17})", line, re.I)
        if m:
            hosts.setdefault(m.group(1), m.group(2))
    return hosts


def _snapshot_path(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "lan_snapshot.json")


def do_newdev(state):
    caps = state["caps"]
    clear(); banner()
    _bar("NEW-DEVICE CHECK", "who's on my network")
    print(f"\n{C('dim')}scanning the local network…{RESET}")
    hosts = _lan_hosts(caps)
    if not hosts:
        print(f"{C('warn')}No hosts found (arp-scan may need root; try sudo).{RESET}")
        ask("enter…"); return
    snap_file = _snapshot_path(state)
    old = {}
    try:
        with open(snap_file) as f:
            old = json.load(f)
    except Exception:
        pass
    print("\n" + _line())
    new_hosts = [ip for ip in hosts if ip not in old]
    gone = [ip for ip in old if ip not in hosts]
    for ip in sorted(hosts, key=lambda x: tuple(int(p) for p in x.split("."))):
        mac = hosts[ip]
        vend = oui_vendor(mac) or "unknown"
        tag = f"{C('bad')} ⟵ NEW" if ip in new_hosts else ""
        print(f"  {C('hi')}{ip:<15}{RESET} {C('dim')}{mac}{RESET}  {C('txt')}{vend}{RESET}{tag}{RESET}")
    if gone:
        print(f"\n  {C('dim')}gone since last check: {', '.join(gone)}{RESET}")
    if old and new_hosts:
        print(f"\n  {C('bad')}⚠ {len(new_hosts)} new device(s) appeared since last snapshot.{RESET}")
    elif old:
        print(f"\n  {C('ok')}No new devices since last snapshot.{RESET}")
    else:
        print(f"\n  {C('dim')}Baseline saved — re-run later to detect new devices.{RESET}")
    try:
        with open(snap_file, "w") as f:
            json.dump(hosts, f)
    except Exception:
        pass
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# HARDEN actions (real, confirm + before/after, report change)
# ---------------------------------------------------------------------------
def _machine_change(state, msg):
    """Record a real change made to the machine so we can report it."""
    state.setdefault("changes", []).append(f"{datetime.now().strftime('%H:%M:%S')}  {msg}")


def do_harden_bt(state):
    caps = state["caps"]
    bt = caps.get("bt")
    clear(); banner()
    _bar("HARDEN · BLUETOOTH", "power/discoverable")
    if not bt:
        print(f"\n{C('bad')}No controller.{RESET}"); ask("enter…"); return
    print(f"\n  current: powered={bt.get('powered')}  discoverable={bt.get('discoverable')}  "
          f"pairable={bt.get('pairable')}")
    print(f"\n  {C('cy')}[1]{RESET} power OFF (max privacy)")
    print(f"  {C('cy')}[2]{RESET} keep on but set NON-discoverable + NON-pairable")
    print(f"  {C('cy')}[c]{RESET} cancel")
    ch = ask("\n> ").strip()
    if not _TTY:
        print("non-interactive: no change made."); return
    if ch == "1":
        run(["bluetoothctl", "power", "off"], timeout=6)
        _machine_change(state, "bluetooth: powered OFF")
        print(f"{C('ok')}done — radio off.{RESET}")
    elif ch == "2":
        run(["bluetoothctl", "discoverable", "off"], timeout=6)
        run(["bluetoothctl", "pairable", "off"], timeout=6)
        _machine_change(state, "bluetooth: discoverable OFF, pairable OFF")
        print(f"{C('ok')}done — non-discoverable, non-pairable.{RESET}")
    else:
        print("cancelled.");
    state["caps"]["bt"] = bt_controller()
    ask(f"{C('dim')}enter…{RESET}")


def do_harden_mac(state):
    caps = state["caps"]
    clear(); banner()
    _bar("HARDEN · MAC RANDOMIZE", "needs sudo")
    ifaces = [i["name"] for i in caps["ifaces"]]
    print(f"\n  interfaces: {', '.join(ifaces)}")
    iface = ask("  which interface to randomize? ").strip()
    if iface not in ifaces:
        print(f"{C('warn')}unknown interface.{RESET}"); ask("enter…"); return
    cur = next((i["mac"] for i in caps["ifaces"] if i["name"] == iface), "")
    print(f"\n  current MAC: {cur}")
    newmac = _random_laa_mac()
    print(f"  new MAC:     {newmac}  {C('dim')}(locally-administered){RESET}")
    print("\n  commands (will prompt for sudo):")
    cmds = [["sudo", "ip", "link", "set", iface, "down"],
            ["sudo", "ip", "link", "set", iface, "address", newmac],
            ["sudo", "ip", "link", "set", iface, "up"]]
    for c in cmds:
        print(f"    {C('dim')}{' '.join(c)}{RESET}")
    if not _TTY:
        print("non-interactive: not executed."); return
    if not confirm("apply now?"):
        print("cancelled."); ask("enter…"); return
    ok, err = _set_mac(iface, newmac)
    if ok:
        _machine_change(state, f"{iface}: MAC {cur} -> {newmac} (randomized)")
        # refresh
        state["caps"]["ifaces"] = list_interfaces()
        newcur = next((i["mac"] for i in state["caps"]["ifaces"] if i["name"] == iface), "")
        print(f"{C('ok')}done — {iface} now {newcur}.{RESET}")
        print(f"{C('dim')}restores to hardware MAC on reboot, or re-run with the perm MAC.{RESET}")
    else:
        print(f"{C('bad')}failed: {err}{RESET}")
        print(f"{C('dim')}AEGIS attempted to bring {iface} back up before returning.{RESET}")
    ask(f"{C('dim')}enter…{RESET}")


def _parse_fw_port(entry):
    """'tcp:22' / 'tcp/22' -> ('tcp','22'). None if unparseable — a bad entry is
    just dropped from the ruleset, never guessed at."""
    if not isinstance(entry, str):
        return None
    m = re.match(r"\s*(tcp|udp)\s*[:/]\s*(\d{1,5})\s*$", entry, re.I)
    if not m or not (0 < int(m.group(2)) < 65536):
        return None
    return m.group(1).lower(), m.group(2)


def _build_aegis_fw_ruleset(allowed_ports=None):
    """The one place that builds AEGIS's default-deny inbound ruleset, used by
    the standalone Harden action AND by lockdown/go-dark, so your own allowed
    ports are honored everywhere instead of three divergent copies."""
    allow_lines = []
    for proto in ("tcp", "udp"):
        ports = list(dict.fromkeys(
            p for pr, p in (x for x in (_parse_fw_port(e) for e in (allowed_ports or []))
                           if x) if pr == proto))
        if ports:
            allow_lines.append(f"    {proto} dport {{ {', '.join(ports)} }} accept  "
                               f"# your allowed ports")
    extra = ("\n" + "\n".join(allow_lines)) if allow_lines else (
        "    # add your own allowed ports in Settings or Harden > Firewall > edit")
    return (
        "table inet aegis {\n"
        "  chain input {\n"
        "    type filter hook input priority 0; policy drop;\n"
        "    ct state established,related accept\n"
        "    ct state invalid drop\n"
        "    iif lo accept\n"
        "    ip protocol icmp accept\n"
        "    ip6 nexthdr icmpv6 accept\n"
        f"{extra}\n"
        "  }\n"
        "}\n"
    )


def _edit_fw_allowed_ports(state):
    """Interactive allow-port editor — add/remove tcp/udp ports the firewall
    should let through, same text-prompt style as the known-SSID editor."""
    s = state["settings"]
    cur = s.get("fw_allowed_ports") or []
    while True:
        print(f"\n  allowed ports: {', '.join(cur) or '(none)'}")
        print(f"  {C('cy')}[a]{RESET}dd e.g. tcp:22   {C('cy')}[r]{RESET}emove   "
              f"{C('cy')}[enter]{RESET} done")
        ch = ask("> ").strip().lower()
        if ch == "a":
            v = ask("  add (proto:port, e.g. tcp:22): ").strip()
            parsed = _parse_fw_port(v)
            if parsed:
                norm = f"{parsed[0]}:{parsed[1]}"
                if norm not in cur:
                    cur.append(norm)
            else:
                print(f"  {C('warn')}couldn't parse '{v}' — use tcp:PORT or udp:PORT.{RESET}")
        elif ch == "r" and cur:
            v = ask("  remove which (exact text): ").strip()
            if v in cur:
                cur.remove(v)
        else:
            break
    s["fw_allowed_ports"] = cur
    save_settings(s)
    return cur


def do_harden_firewall(state):
    clear(); banner()
    _bar("HARDEN · FIREWALL", "default-deny inbound")
    print("\n  AEGIS will enable a default-deny inbound firewall via nftables.")
    print(f"  {C('warn')}this blocks new inbound connections; outbound + established stay open.{RESET}")
    if not have("nft"):
        print(f"\n{C('bad')}nftables (nft) not installed.{RESET}"); ask("enter…"); return
    allowed = state["settings"].get("fw_allowed_ports") or []
    ruleset = _build_aegis_fw_ruleset(allowed)
    print(f"\n  ruleset to load:\n{C('dim')}" + "\n".join("    " + l for l in ruleset.splitlines()) + RESET)
    if not _TTY:
        print("non-interactive: not executed."); return
    ch = ask(f"\n  {C('cy')}[enter]{RESET} apply as shown   {C('cy')}[e]{RESET}dit allowed ports   "
             f"{C('cy')}[c]{RESET}ancel: ").strip().lower()
    if ch == "c":
        print("cancelled."); ask("enter…"); return
    if ch == "e":
        allowed = _edit_fw_allowed_ports(state)
        ruleset = _build_aegis_fw_ruleset(allowed)
        print(f"\n  ruleset to load:\n{C('dim')}" + "\n".join("    " + l for l in ruleset.splitlines()) + RESET)
    print(f"\n  {C('warn')}make sure you have a local console — this could cut remote access "
          f"if you're on SSH and don't allow your port.{RESET}")
    if not confirm("apply this default-deny firewall now (via sudo)?"):
        print("cancelled."); ask("enter…"); return
    tmp = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "aegis.nft")
    try:
        with open(tmp, "w") as f:
            f.write(ruleset)
    except Exception as e:
        print(f"{C('bad')}could not write ruleset: {e}{RESET}"); ask("enter…"); return
    rc, o, e = run(["sudo", "nft", "-f", tmp], timeout=15)
    if rc == 0:
        _machine_change(state, f"firewall: loaded nftables default-deny table 'aegis' (from {tmp})"
                        + (f" with {len(allowed)} allowed port(s)" if allowed else ""))
        _persist_recovery(state, firewall=True)
        print(f"{C('ok')}firewall active (table inet aegis).{RESET}")
        print(f"{C('dim')}remove with: sudo nft delete table inet aegis{RESET}")
    else:
        print(f"{C('bad')}failed: {e.strip()}{RESET}")
    ask(f"{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# shared harden helpers
# ---------------------------------------------------------------------------
def _random_laa_mac():
    """A locally-administered unicast MAC (randomized, not your hardware)."""
    b = list(secrets.token_bytes(6))
    b[0] = (b[0] & 0xFC) | 0x02  # set LAA bit, clear multicast bit
    return ":".join(f"{x:02x}" for x in b)


def _lockdown_file(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "lockdown_state.json")


def _save_lockdown(state, data):
    path = _lockdown_file(state)
    tmp = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        return True
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False


def _load_lockdown(state):
    try:
        with open(_lockdown_file(state)) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def _persist_recovery(state, **changes):
    """Merge a STANDALONE Harden change into the same on-disk recovery record
    that do_restore consumes, so a Harden run outside full lockdown is still
    undoable — and the record survives an abnormal exit, unlike the in-memory
    change log. List-valued keys (services_disabled, services_enabled,
    dns_dropins) are unioned; scalars are set."""
    ld = _load_lockdown(state) or {}
    ld.setdefault("ts", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    for key, val in changes.items():
        if isinstance(val, list):
            cur = ld.get(key) or []
            for v in val:
                if v not in cur:
                    cur.append(v)
            ld[key] = cur
        else:
            ld[key] = val
    _save_lockdown(state, ld)
    return ld


def _set_mac(iface, newmac):
    """Set an interface MAC via sudo, always attempting to bring it back up."""
    down = ["sudo", "ip", "link", "set", iface, "down"]
    change = ["sudo", "ip", "link", "set", iface, "address", newmac]
    up = ["sudo", "ip", "link", "set", iface, "up"]
    rc, _, err = run(down, timeout=15)
    if rc != 0:
        return False, err.strip() or "could not bring interface down"
    change_rc, _, change_err = run(change, timeout=15)
    up_rc, _, up_err = run(up, timeout=15)
    if change_rc != 0:
        return False, change_err.strip() or "driver refused the MAC change"
    if up_rc != 0:
        return False, up_err.strip() or "MAC changed but interface could not be brought back up"
    return True, ""


# ---------------------------------------------------------------------------
# HARDEN · encrypted DNS  (safe + reversible; refuses risky auto-reconfig)
# ---------------------------------------------------------------------------
def _setup_dnscrypt(state, installed):
    wd = state["settings"].get("workdir", WORKDIR_DEFAULT)
    if not installed:
        print(f"  {C('dim')}installing dnscrypt-proxy…{RESET}")
        rc, o, e = run(["sudo", "pacman", "-S", "--noconfirm", "dnscrypt-proxy"], timeout=120)
        if rc != 0 or not have("dnscrypt-proxy"):
            print(f"  {C('bad')}install failed: {e.strip()[:120]}{RESET}"); return
        print(f"  {C('ok')}installed.{RESET}")
    # back up current resolv.conf
    bak = os.path.join(wd, "resolv.conf.aegis.bak")
    cur = read_text("/etc/resolv.conf")
    try:
        with open(bak, "w") as f:
            f.write(cur)
    except Exception:
        pass
    # enable + start the service
    rc, o, e = run(["sudo", "systemctl", "enable", "--now", "dnscrypt-proxy.service"], timeout=20)
    if rc != 0:
        print(f"  {C('bad')}could not start dnscrypt-proxy: {e.strip()[:120]}{RESET}"); return
    # point resolv.conf at the local resolver
    rc, o, e = run(["sudo", "tee", "/etc/resolv.conf"], timeout=8,
                   inp="# set by AEGIS — dnscrypt-proxy local encrypted resolver\nnameserver 127.0.0.1\n")
    time.sleep(1.5)
    # verify real resolution through it
    ok = False
    if have("getent"):
        rc2, o2, _ = run(["getent", "hosts", "example.com"], timeout=8)
        ok = rc2 == 0 and o2.strip() != ""
    if ok:
        # persist so Restore can disable the service and put resolv.conf back
        _persist_recovery(state, services_enabled=["dnscrypt-proxy.service"],
                          resolv_backup=bak)
        _machine_change(state, f"DNS: dnscrypt-proxy enabled; resolv.conf→127.0.0.1 (backup {bak})")
        print(f"  {C('ok')}✓ encrypted DNS live via dnscrypt-proxy (verified a real lookup).{RESET}")
        print(f"  {C('dim')}revert: sudo systemctl disable --now dnscrypt-proxy && "
              f"sudo cp {bak} /etc/resolv.conf{RESET}")
        print(f"  {C('dim')}note: NetworkManager may rewrite resolv.conf; to persist, set it "
              f"immutable or configure NM dns=none.{RESET}")
        notify(state, "AEGIS: encrypted DNS on", "dnscrypt-proxy is now your resolver")
    else:
        # rollback — don't leave DNS broken
        run(["sudo", "tee", "/etc/resolv.conf"], timeout=8, inp=cur)
        _machine_change(state, "DNS: dnscrypt setup FAILED verification → resolv.conf restored")
        print(f"  {C('bad')}resolution test failed — rolled back your resolv.conf. No change left.{RESET}")


def do_harden_dns(state):
    clear(); banner()
    _bar("HARDEN · ENCRYPTED DNS", "stop ISP seeing your domains")
    # Is systemd-resolved the active resolver? (only safe place to flip DoT)
    resolv = read_text("/etc/resolv.conf")
    resolved_managed = "127.0.0.53" in resolv
    rc, o, _ = run(["systemctl", "is-active", "systemd-resolved"], timeout=5)
    resolved_active = o.strip() == "active"
    print(f"\n  resolver: {'systemd-resolved (stub 127.0.0.53)' if resolved_managed else 'direct /etc/resolv.conf'}")
    if not (resolved_managed and resolved_active):
        print(f"\n  {C('warn')}Your DNS isn't managed by systemd-resolved, so AEGIS will NOT")
        print(f"  auto-reconfigure it — that could break name resolution.{RESET}")
        print(f"\n  {C('hi')}To encrypt DNS safely on this setup, pick ONE:{RESET}")
        print(f"  {C('cy')}1.{RESET} dnscrypt-proxy (local DoH on 127.0.0.1) —")
        print(f"       {C('dim')}sudo pacman -S dnscrypt-proxy && enable it, then set")
        print(f"       resolv.conf nameserver 127.0.0.1{RESET}")
        print(f"  {C('cy')}2.{RESET} systemd-resolved with DoT —")
        print(f"       {C('dim')}enable it, then AEGIS can flip DNSOverTLS on next run{RESET}")
        print(f"  {C('cy')}3.{RESET} your VPN's DNS (route all DNS through the tunnel)")
        print(f"\n  {C('dim')}I won't fake an encryption change that isn't really active.{RESET}")
        if _TTY and have("pacman"):
            installed = have("dnscrypt-proxy")
            print(f"\n  {C('hi')}AEGIS can set up option 1 (dnscrypt-proxy) for you now "
                  f"{'(already installed)' if installed else '(will install via pacman)'}.{RESET}")
            print(f"  {C('warn')}This changes your system DNS to a local encrypted resolver. "
                  f"Reversible.{RESET}")
            if confirm("set up dnscrypt-proxy as your encrypted resolver now?"):
                _setup_dnscrypt(state, installed)
        ask(f"\n{C('dim')}enter…{RESET}"); return
    # Safe path: systemd-resolved present -> add a DoT drop-in (reversible)
    drop = "/etc/systemd/resolved.conf.d/aegis-dot.conf"
    content = ("[Resolve]\nDNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com\n"
               "DNSOverTLS=yes\n")
    print(f"\n  will write {drop}:")
    print(f"{C('dim')}" + "\n".join("    " + l for l in content.splitlines()) + RESET)
    print("  then: sudo systemctl restart systemd-resolved")
    if not _TTY:
        print("non-interactive: not executed."); return
    if not confirm("apply encrypted DNS (DoT) now?"):
        print("cancelled."); ask("enter…"); return
    rc, o, e = run(["sudo", "mkdir", "-p", "/etc/systemd/resolved.conf.d"], timeout=8)
    # write via tee (needs root)
    rc, o, e = run(["sudo", "tee", drop], timeout=8, inp=content)
    if rc != 0:
        print(f"{C('bad')}failed to write drop-in: {e.strip()}{RESET}"); ask("enter…"); return
    rc, o, e = run(["sudo", "systemctl", "restart", "systemd-resolved"], timeout=12)
    if rc == 0:
        _persist_recovery(state, dns_dropins=[drop])       # Restore can remove it
        _machine_change(state, f"DNS: enabled DNS-over-TLS via {drop}")
        print(f"{C('ok')}encrypted DNS (DoT) active.{RESET}")
        print(f"{C('dim')}undo anytime via Restore, or: sudo rm {drop} && "
              f"sudo systemctl restart systemd-resolved{RESET}")
    else:
        print(f"{C('bad')}restart failed: {e.strip()}{RESET}")
    ask(f"{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# HARDEN · name-leak services
# ---------------------------------------------------------------------------
def do_harden_nameleak(state):
    clear(); banner()
    _bar("HARDEN · NAME-LEAK SERVICES", "stop broadcasting your host")
    svcs = {"avahi-daemon": "mDNS", "nmb": "NetBIOS", "smb": "SMB"}
    active = []
    for s in svcs:
        rc, o, _ = run(["systemctl", "is-active", s], timeout=5)
        if o.strip() == "active":
            active.append(s)
    if not active:
        print(f"\n  {C('ok')}None of avahi/NetBIOS/SMB are active — nothing to disable.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    print(f"\n  active broadcasters: {', '.join(active)}")
    if not _TTY:
        print("non-interactive: not executed."); return
    if not confirm("disable these now (via sudo)?"):
        print("cancelled."); ask("enter…"); return
    done = []
    for s in active:
        rc, o, e = run(["sudo", "systemctl", "disable", "--now", s], timeout=12)
        if rc == 0:
            done.append(s)
    if done:
        _persist_recovery(state, services_disabled=done)   # Restore can re-enable
        _machine_change(state, f"name-leak: disabled {', '.join(done)}")
        print(f"{C('ok')}disabled: {', '.join(done)}{RESET}")
        print(f"{C('dim')}undo anytime via Restore, or: sudo systemctl enable --now <svc>{RESET}")
    ask(f"{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# MAX DEFENSE · one-key lockdown  (safe, reversible, every step confirmed)
# ---------------------------------------------------------------------------
def _lockdown_plan(caps, go_dark=False, include_wired=False):
    """Pure-ish preview of what a lockdown / go-dark WOULD change, for a dry-run.
    Reads current posture only (a few systemctl is-active probes); changes
    nothing. Returns [{step, act, detail}] in execution order."""
    plan = []
    caps = caps or {}
    wifi = set(caps.get("wifi", []))
    route_dev = caps.get("route_dev", "")
    try:
        physical = {i["name"] for i in trackable_interfaces(caps)}
    except Exception:
        physical = set()
    mac_targets = []
    for i in caps.get("ifaces", []):
        name = i["name"]
        if is_randomized_mac(i.get("mac", "")):
            continue
        if go_dark:
            if name in wifi:
                mac_targets.append(name)
        elif name in physical and (name in wifi or (include_wired and name == route_dev)):
            mac_targets.append(name)
    plan.append(dict(step="Randomize MAC", act=bool(mac_targets),
                     detail=", ".join(mac_targets) or "none needed"))
    bt = caps.get("bt")
    bt_on = bool(bt and bt.get("powered", "").lower() == "yes")
    plan.append(dict(step="Bluetooth OFF", act=bt_on,
                     detail="currently on" if bt_on else "already off"))
    plan.append(dict(step="Default-deny firewall", act=have("nft"),
                     detail="nftables table inet aegis" if have("nft") else "nft not installed"))
    active = []
    for s in ("avahi-daemon", "nmb", "smb"):
        rc, o, _ = run(["systemctl", "is-active", s], timeout=5)
        if o.strip() == "active":
            active.append(s)
    plan.append(dict(step="Disable name-leak svcs", act=bool(active),
                     detail=", ".join(active) or "none active"))
    if go_dark:
        plan.append(dict(step="WiFi radios DOWN", act=bool(wifi),
                         detail=", ".join(sorted(wifi)) or "no wifi ifaces"))
    return plan


def _print_plan(plan):
    for p in (plan or []):
        if not isinstance(p, dict):
            continue
        mark = f"{C('warn')}WILL CHANGE{RESET}" if p.get("act") else f"{C('dim')}skip — {p.get('detail','')}{RESET}"
        tail = f"  {C('dim')}{p.get('detail','')}{RESET}" if p.get("act") else ""
        print(f"    {C('pu')}▸{RESET} {str(p.get('step','')):<24} {mark}{tail}")


def _grade_now(caps):
    """Quick posture grade from the live read-only audits (for before/after)."""
    flat = []
    for _, fn in ALL_AUDITS:
        try:
            flat += fn(caps)
        except Exception:
            pass
    return scorecard(flat)


def _print_grade_delta(before, after):
    def col(g):
        return C("ok") if g.startswith("A") else C("warn") if g in ("B", "C") else C("bad")
    if not before or not after:
        if after:
            print_scorecard(after)
        return
    ds = after["score"] - before["score"]
    if ds < 0:
        arrow = f"{C('ok')}▼ {-ds} pts safer{RESET}"
    elif ds > 0:
        arrow = f"{C('bad')}▲ {ds} pts worse{RESET}"
    else:
        arrow = f"{C('dim')}→ no net change{RESET}"
    print(f"  {C('hi')}posture:{RESET} {col(before['grade'])}{before['grade']}{RESET} → "
          f"{col(after['grade'])}{after['grade']}{RESET}   {arrow}  "
          f"{C('dim')}(score {before['score']} → {after['score']}){RESET}")


def do_lockdown(state):
    caps = state["caps"]
    clear(); banner()
    _bar("MAX DEFENSE · LOCKDOWN", "strongest safe posture")
    print(f"""
  This drives your machine to maximum safe OPSEC, step by step. Every step is
  {C('ok')}reversible{RESET} (use Restore), real, and asks before it acts. It does NOT
  touch outbound traffic, so browsing / VPN keep working.
""")
    if not have("ip"):
        print(f"{C('bad')}ip(8) missing — cannot proceed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: lockdown not executed."); return
    include_wired = state["settings"].get("lockdown_include_wired", False)
    print(f"  {C('hi')}PLAN{RESET} {C('dim')}(each step still asks before it acts):{RESET}")
    _print_plan(_lockdown_plan(caps, go_dark=False, include_wired=include_wired))
    pre = ask("\n  [enter]=begin step-by-step · [d]=dry-run (show only) · [c]=cancel: ").strip().lower()
    if pre == "d":
        print(f"\n  {C('dim')}dry-run only — nothing was changed.{RESET}"); ask("enter…"); return
    if pre == "c":
        print("cancelled."); ask("enter…"); return
    before = _grade_now(caps)
    ld = _load_lockdown(state) or {}
    ld.setdefault("ts", datetime.now().isoformat(timespec="seconds"))
    ld.setdefault("macs", {})          # iface -> original mac
    ld.setdefault("bt_was_powered", None)
    ld.setdefault("firewall", False)
    ld.setdefault("services_disabled", [])
    ld.setdefault("wifi_down", [])
    if not _save_lockdown(state, ld):
        print(f"{C('bad')}Could not create the recovery record; no changes were made.{RESET}")
        ask("enter…")
        return

    # --- step 1: randomize MACs ---
    include_wired = state["settings"].get("lockdown_include_wired", False)
    wifi = set(caps.get("wifi", []))
    physical = {i["name"] for i in trackable_interfaces(caps)}
    route_dev = caps.get("route_dev", "")
    targets = []
    for i in caps["ifaces"]:
        name = i["name"]
        if name not in physical:
            continue
        if is_randomized_mac(i["mac"]):
            continue
        if name in wifi or (include_wired and name == route_dev):
            targets.append(name)
    wired_route = route_dev if (route_dev and route_dev not in wifi) else ""
    if wired_route and not include_wired and wired_route not in targets:
        print(f"  {C('dim')}note: wired uplink {wired_route} skipped (carries your connection; "
              f"enable in Settings to include).{RESET}")
    print(f"  {C('pu')}▸ step 1 — randomize MAC on:{RESET} {', '.join(targets) or '(none needed)'}")
    if targets and confirm("    randomize these MACs?"):
        for name in targets:
            old = next((x["mac"] for x in caps["ifaces"] if x["name"] == name), "")
            newmac = _random_laa_mac()
            ld["macs"].setdefault(name, old)
            _save_lockdown(state, ld)
            ok, err = _set_mac(name, newmac)
            if ok:
                _machine_change(state, f"{name}: MAC {old} -> {newmac} (lockdown)")
                print(f"      {C('ok')}{name} → {newmac}{RESET}")
            else:
                print(f"      {C('bad')}{name} failed: {err}{RESET}")
        state["caps"]["ifaces"] = list_interfaces()

    # --- step 2: Bluetooth off ---
    bt = caps.get("bt")
    if bt:
        was_on = bt.get("powered", "").lower() == "yes"
        print(f"  {C('pu')}▸ step 2 — Bluetooth:{RESET} currently {'on' if was_on else 'off'}")
        if was_on and confirm("    power Bluetooth OFF?"):
            first_bt_change = ld["bt_was_powered"] is None
            if ld["bt_was_powered"] is None:
                ld["bt_was_powered"] = True
                _save_lockdown(state, ld)
            rc, _, err = run(["bluetoothctl", "power", "off"], timeout=6)
            if rc == 0:
                _machine_change(state, "bluetooth: powered OFF (lockdown)")
                print(f"      {C('ok')}Bluetooth off.{RESET}")
                state["caps"]["bt"] = bt_controller()
            else:
                if first_bt_change:
                    ld["bt_was_powered"] = None
                    _save_lockdown(state, ld)
                print(f"      {C('bad')}Bluetooth failed: {err.strip()}{RESET}")
        elif not was_on:
            print(f"      {C('ok')}already off.{RESET}")

    # --- step 3: firewall default-deny ---
    print(f"  {C('pu')}▸ step 3 — default-deny inbound firewall (nftables){RESET}")
    if not have("nft"):
        print(f"      {C('warn')}nft not installed — skipped.{RESET}")
    else:
        print(f"      {C('dim')}blocks unsolicited inbound on ALL interfaces (incl. tailscale);")
        print(f"      outbound + established stay open. Add allow rules for your own services.{RESET}")
        if confirm("    enable the firewall?"):
            previous_firewall = ld["firewall"]
            ld["firewall"] = True
            _save_lockdown(state, ld)
            tmp = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "aegis.nft")
            try:
                with open(tmp, "w") as f:
                    f.write(_build_aegis_fw_ruleset(state["settings"].get("fw_allowed_ports")))
                rc, o, e = run(["sudo", "nft", "-f", tmp], timeout=15)
                if rc == 0:
                    _machine_change(state, "firewall: default-deny table inet aegis loaded (lockdown)")
                    print(f"      {C('ok')}firewall active.{RESET}")
                else:
                    ld["firewall"] = previous_firewall
                    _save_lockdown(state, ld)
                    print(f"      {C('bad')}failed: {e.strip()}{RESET}")
            except Exception as e:  # noqa
                ld["firewall"] = previous_firewall
                _save_lockdown(state, ld)
                print(f"      {C('bad')}error: {e}{RESET}")

    # --- step 4: name-leak services ---
    active = []
    for s in ("avahi-daemon", "nmb", "smb"):
        rc, o, _ = run(["systemctl", "is-active", s], timeout=5)
        if o.strip() == "active":
            active.append(s)
    print(f"  {C('pu')}▸ step 4 — name-leak services:{RESET} {', '.join(active) or 'none active'}")
    if active and confirm("    disable broadcasters (mDNS/NetBIOS/SMB)?"):
        for s in active:
            newly_recorded = s not in ld["services_disabled"]
            if newly_recorded:
                ld["services_disabled"].append(s)
                _save_lockdown(state, ld)
            rc, o, e = run(["sudo", "systemctl", "disable", "--now", s], timeout=12)
            if rc == 0:
                _machine_change(state, f"name-leak: disabled {s} (lockdown)")
                print(f"      {C('ok')}{s} disabled.{RESET}")
            elif newly_recorded:
                ld["services_disabled"].remove(s)
                _save_lockdown(state, ld)

    _save_lockdown(state, ld)

    # --- re-audit to show the payoff ---
    print("\n" + _line())
    print(f"  {C('hi')}re-auditing posture…{RESET}")
    state["caps"] = probe_capabilities()
    sc = _grade_now(state["caps"])
    state["last_score"] = sc
    print()
    print_scorecard(sc)
    print()
    _print_grade_delta(before, sc)      # verify-after: prove the lockdown moved the needle
    print(f"\n  {C('dim')}encrypted DNS is a separate step (Harden ▸ DNS) — it's the one change")
    print(f"  that can break resolution, so lockdown leaves it to you.{RESET}")
    print(f"  {C('ok')}Lockdown state saved — use Restore to undo everything cleanly.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


def do_restore(state):
    clear(); banner()
    _bar("MAX DEFENSE · RESTORE", "undo lockdown")
    ld = _load_lockdown(state)
    if not ld:
        print(f"\n  {C('dim')}No saved lockdown to restore.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    print(f"\n  lockdown from {ld.get('ts','?')} will be reverted:")
    if ld.get("macs"):
        print(f"    · MAC restore: {', '.join(ld['macs'].keys())}")
    if ld.get("bt_was_powered"):
        print("    · Bluetooth: power back ON")
    if ld.get("firewall"):
        print("    · firewall: delete table inet aegis")
    if ld.get("vpn_killswitch"):
        print("    · VPN killswitch: delete table inet aegis_vpnls")
    if ld.get("services_disabled"):
        print(f"    · re-enable: {', '.join(ld['services_disabled'])}")
    if ld.get("services_enabled"):
        print(f"    · disable: {', '.join(ld['services_enabled'])}")
    if ld.get("dns_dropins"):
        print(f"    · remove DNS drop-in(s): {', '.join(ld['dns_dropins'])}")
    if ld.get("resolv_backup"):
        print(f"    · restore /etc/resolv.conf from {ld['resolv_backup']}")
    if not _TTY:
        print("non-interactive: restore not executed."); return
    if not confirm("restore now?"):
        print("cancelled."); ask("enter…"); return
    failures = []
    # MACs back to original
    for iface, old in list(ld.get("macs", {}).items()):
        if old:
            ok, err = _set_mac(iface, old)
            if ok:
                _machine_change(state, f"{iface}: MAC restored to {old}")
                print(f"  {C('ok')}{iface} → {old}{RESET}")
                ld["macs"].pop(iface, None)
                _save_lockdown(state, ld)
            else:
                print(f"  {C('bad')}{iface} restore failed: {err}{RESET}")
                failures.append(f"{iface} MAC: {err}")
        else:
            ld["macs"].pop(iface, None)
            _save_lockdown(state, ld)
    if ld.get("bt_was_powered"):
        rc, _, err = run(["bluetoothctl", "power", "on"], timeout=6)
        if rc == 0:
            _machine_change(state, "bluetooth: powered back ON (restore)")
            print(f"  {C('ok')}Bluetooth on.{RESET}")
            ld["bt_was_powered"] = None
            _save_lockdown(state, ld)
        else:
            failures.append(f"Bluetooth: {err.strip() or 'failed'}")
    if ld.get("firewall"):
        rc, o, e = run(["sudo", "nft", "delete", "table", "inet", "aegis"], timeout=10)
        if rc == 0 or "No such file" in e:
            _machine_change(state, "firewall: removed table inet aegis (restore)")
            print(f"  {C('ok')}firewall removed.{RESET}")
            ld["firewall"] = False
            _save_lockdown(state, ld)
        else:
            msg = e.strip() or "failed"
            print(f"  {C('warn')}firewall remove: {msg}{RESET}")
            failures.append(f"firewall: {msg}")
    if ld.get("vpn_killswitch"):
        rc, o, e = run(["sudo", "nft", "delete", "table", "inet", "aegis_vpnls"], timeout=10)
        if rc == 0 or "No such file" in e:
            _machine_change(state, "VPN killswitch: removed table inet aegis_vpnls (restore)")
            print(f"  {C('ok')}VPN killswitch removed — normal outbound restored.{RESET}")
            ld["vpn_killswitch"] = False
            _save_lockdown(state, ld)
        else:
            msg = e.strip() or "failed"
            print(f"  {C('warn')}VPN killswitch remove: {msg}{RESET}")
            failures.append(f"VPN killswitch: {msg}")
    for s in list(ld.get("services_disabled", [])):
        rc, o, e = run(["sudo", "systemctl", "enable", "--now", s], timeout=12)
        if rc == 0:
            _machine_change(state, f"name-leak: re-enabled {s} (restore)")
            print(f"  {C('ok')}{s} re-enabled.{RESET}")
            ld["services_disabled"].remove(s)
            _save_lockdown(state, ld)
        else:
            failures.append(f"{s}: {e.strip() or 'failed'}")
    for iface in list(ld.get("wifi_down", [])):
        rc, _, err = run(["sudo", "ip", "link", "set", iface, "up"], timeout=8)
        if rc == 0:
            _machine_change(state, f"{iface}: brought back up (restore)")
            print(f"  {C('ok')}{iface} radio up.{RESET}")
            ld["wifi_down"].remove(iface)
            _save_lockdown(state, ld)
        else:
            failures.append(f"{iface} up: {err.strip() or 'failed'}")
    # services AEGIS enabled (e.g. dnscrypt-proxy) → disable them again
    for s in list(ld.get("services_enabled", [])):
        rc, o, e = run(["sudo", "systemctl", "disable", "--now", s], timeout=12)
        if rc == 0:
            _machine_change(state, f"DNS: disabled {s} (restore)")
            print(f"  {C('ok')}{s} disabled.{RESET}")
            ld["services_enabled"].remove(s)
            _save_lockdown(state, ld)
        else:
            failures.append(f"{s} disable: {e.strip() or 'failed'}")
    # DNS-over-TLS drop-in(s) → remove and restart the resolver
    for drop in list(ld.get("dns_dropins", [])):
        rc, o, e = run(["sudo", "rm", "-f", drop], timeout=8)
        if rc == 0:
            run(["sudo", "systemctl", "restart", "systemd-resolved"], timeout=12)
            _machine_change(state, f"DNS: removed {drop} (restore)")
            print(f"  {C('ok')}DNS drop-in removed.{RESET}")
            ld["dns_dropins"].remove(drop)
            _save_lockdown(state, ld)
        else:
            failures.append(f"DNS {drop}: {e.strip() or 'failed'}")
    # resolv.conf backed up before a dnscrypt switch → put it back
    if ld.get("resolv_backup"):
        bak = ld["resolv_backup"]
        if os.path.exists(bak):
            rc, o, e = run(["sudo", "cp", bak, "/etc/resolv.conf"], timeout=8)
            if rc == 0:
                _machine_change(state, f"DNS: restored /etc/resolv.conf from {bak}")
                print(f"  {C('ok')}resolv.conf restored.{RESET}")
                ld["resolv_backup"] = None
                _save_lockdown(state, ld)
            else:
                failures.append(f"resolv.conf: {e.strip() or 'failed'}")
        else:
            print(f"  {C('warn')}resolv.conf backup missing ({bak}) — left as-is.{RESET}")
            ld["resolv_backup"] = None
            _save_lockdown(state, ld)
    state["caps"] = probe_capabilities()
    pending = (ld.get("macs") or ld.get("bt_was_powered") or ld.get("firewall")
               or ld.get("vpn_killswitch") or ld.get("services_disabled")
               or ld.get("wifi_down") or ld.get("services_enabled")
               or ld.get("dns_dropins") or ld.get("resolv_backup"))
    if pending:
        _save_lockdown(state, ld)
        print(f"\n  {C('warn')}Restore incomplete — recovery record kept for retry.{RESET}")
        for failure in failures:
            print(f"    · {failure}")
    else:
        try:
            os.remove(_lockdown_file(state))
        except Exception:
            pass
        print(f"\n  {C('ok')}Restore complete. Recovery record removed.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# VPN LEAK KILLSWITCH — block outbound off the tunnel if the VPN ever drops
# ---------------------------------------------------------------------------
def _wg_endpoints(iface):
    """Real peer endpoint IPs for a WireGuard interface, via `wg show`. Empty
    (not fabricated) if the interface isn't WireGuard or has no peers yet."""
    rc, o, _ = run(["sudo", "wg", "show", iface, "endpoints"], timeout=8)
    if rc != 0:
        return []
    ips = []
    for line in o.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            m = re.match(r"([\d.]+|\[[0-9a-f:]+\]):(\d+)$", parts[1], re.I)
            if m:
                ips.append(m.group(1).strip("[]"))
    return list(dict.fromkeys(ips))


def _is_wireguard_iface(iface):
    if not iface or not have("wg"):
        return False
    rc, _, _ = run(["sudo", "wg", "show", iface], timeout=8)
    return rc == 0


def _build_vpn_killswitch_ruleset(vpn_if, endpoint_ips):
    """Block ALL new outbound EXCEPT via the tunnel, loopback, DHCP lease
    renewal, and the tunnel's own handshake to its real endpoint IP(s) — the
    one thing that must reach the internet directly for the tunnel to work at
    all. Nothing here touches inbound (the separate 'aegis' table handles that)."""
    ep_line = (f"    ip daddr {{ {', '.join(endpoint_ips)} }} accept  "
              f"# VPN handshake — must bypass to keep the tunnel alive\n"
              if endpoint_ips else "")
    return (
        "table inet aegis_vpnls {\n"
        "  chain output {\n"
        "    type filter hook output priority 0; policy drop;\n"
        "    oifname \"lo\" accept\n"
        "    ct state established,related accept\n"
        f"    oifname \"{vpn_if}\" accept\n"
        f"{ep_line}"
        "    udp dport { 67, 68 } accept  # DHCP lease renewal on the physical NIC\n"
        "  }\n"
        "}\n"
    )


def do_vpn_killswitch(state):
    clear(); banner()
    _bar("VPN LEAK KILLSWITCH", "block outbound off the tunnel if it ever drops", accent="bad")
    caps = state.get("caps") or {}
    dev, gw = caps.get("route_dev", ""), caps.get("gw", "")
    installed = False
    if have("nft"):
        rc, _, _ = run(["sudo", "nft", "list", "table", "inet", "aegis_vpnls"], timeout=8)
        installed = rc == 0
    if installed:
        print(f"\n  {C('ok')}killswitch is currently ACTIVE (table inet aegis_vpnls).{RESET}")
        if not _TTY:
            return
        if confirm("remove it now?"):
            rc, o, e = run(["sudo", "nft", "delete", "table", "inet", "aegis_vpnls"], timeout=10)
            if rc == 0:
                _machine_change(state, "VPN killswitch: removed table inet aegis_vpnls")
                ld = _load_lockdown(state) or {}
                ld["vpn_killswitch"] = False
                _save_lockdown(state, ld)
                print(f"  {C('ok')}removed.{RESET}")
            else:
                print(f"  {C('bad')}failed: {e.strip()}{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
        return
    if not have("nft"):
        print(f"\n{C('bad')}nftables (nft) not installed.{RESET}"); ask("enter…"); return
    tunneled = bool(dev) and re.match(r"(tun|wg|tailscale|ppp)", dev)
    if not tunneled:
        print(f"\n  {C('warn')}no active VPN tunnel is your default route right now")
        print(f"  (egress is {dev or '?'}, gw {gw}). Connect your VPN first — a killswitch")
        print(f"  needs something to switch TO.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    if not _is_wireguard_iface(dev):
        print(f"\n  {C('warn')}'{dev}' isn't a WireGuard interface AEGIS can read endpoints")
        print("  from — honestly, a reliable DIY killswitch needs to know the exact")
        print("  traffic that must bypass it to keep the tunnel alive (WireGuard: the")
        print("  peer endpoint IP; Tailscale/OpenVPN: relay IPs that can rotate), and")
        print("  guessing that wrong either leaks data or locks you off the network.")
        print("  Most commercial VPN apps (Mullvad, NordVPN, …) ship their OWN tested")
        print(f"  killswitch — use that instead of a DIY one for this VPN type.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    eps = _wg_endpoints(dev)
    ruleset = _build_vpn_killswitch_ruleset(dev, eps)
    print(f"\n  tunnel: {C('hi')}{dev}{RESET}   peer endpoint(s): "
          f"{C('cy')}{', '.join(eps) or '(none seen yet)'}{RESET}")
    print(f"\n  ruleset to load:\n{C('dim')}" + "\n".join("    " + l for l in ruleset.splitlines()) + RESET)
    print(f"\n  {C('bad')}{BOLD}WARNING:{RESET} {C('warn')}this blocks ALL new outbound traffic that")
    print(f"  doesn't go via {dev}. If the tunnel drops, you lose internet — on purpose")
    print("  (that's the point of a killswitch) — but a mistake here can do the same.")
    print(f"  Keep local console access until you've confirmed it works.{RESET}")
    if not eps:
        print(f"\n  {C('bad')}no peer endpoint seen yet — wg hasn't handshaked. Connect the VPN")
        print(f"  fully first, or this killswitch may block the tunnel's own reconnect.{RESET}")
    if not _TTY:
        print("non-interactive: not executed."); return
    if not confirm("apply the VPN killswitch now (via sudo)?"):
        print("cancelled."); ask("enter…"); return
    tmp = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "aegis_vpnls.nft")
    try:
        with open(tmp, "w") as f:
            f.write(ruleset)
    except OSError as e:
        print(f"{C('bad')}could not write ruleset: {e}{RESET}"); ask("enter…"); return
    rc, o, e = run(["sudo", "nft", "-f", tmp], timeout=15)
    if rc == 0:
        _machine_change(state, f"VPN killswitch: loaded table inet aegis_vpnls "
                        f"(tunnel {dev}, {len(eps)} endpoint(s) allowed)")
        _persist_recovery(state, vpn_killswitch=True)
        print(f"{C('ok')}killswitch active.{RESET}")
        print(f"{C('dim')}remove with: sudo nft delete table inet aegis_vpnls "
              f"(or Restore [9], or this screen again){RESET}")
    else:
        print(f"{C('bad')}failed: {e.strip()}{RESET}")
    ask(f"{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# GO DARK — panic button: vanish from the air in one key (reversible)
# ---------------------------------------------------------------------------
def do_go_dark(state):
    caps = state["caps"]
    clear(); banner()
    _bar("GO DARK · PANIC", "vanish from the air NOW", accent="bad")
    print(f"""
  {C('bad')}{BOLD}GO DARK{RESET} drops your footprint immediately, in one confirm:
    · Bluetooth OFF
    · randomize every WiFi MAC
    · default-deny firewall UP
    · stop mDNS/NetBIOS/SMB broadcasters
    · bring WiFi radios DOWN (your wired/VPN link stays)
  {C('ok')}Everything is logged and reversible via Restore.{RESET}
""")
    if not _TTY:
        print("non-interactive: not executed."); return
    if not caps.get("root") and not caps.get("sudo"):
        print(f"  {C('warn')}needs sudo for MAC/firewall/radio — run: sudo python3 ~/CLAUDE/aegis.py{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
        return
    print(f"  {C('hi')}PLAN:{RESET}")
    _print_plan(_lockdown_plan(caps, go_dark=True))
    ch = ask(f"\n  {C('bad')}GO DARK{RESET}  [y]=do it now · [d]=dry-run (show only) · [enter]=cancel: ").strip().lower()
    if ch == "d":
        print(f"\n  {C('dim')}dry-run only — nothing was changed.{RESET}"); ask("enter…"); return
    if ch not in ("y", "yes"):
        print("cancelled."); ask("enter…"); return
    before = _grade_now(caps)
    ld = _load_lockdown(state) or {}
    ld.setdefault("ts", datetime.now().isoformat(timespec="seconds"))
    ld.setdefault("macs", {}); ld.setdefault("bt_was_powered", None)
    ld.setdefault("firewall", False); ld.setdefault("services_disabled", [])
    ld.setdefault("wifi_down", [])
    if not _save_lockdown(state, ld):
        print(f"{C('bad')}Could not create the recovery record; no changes were made.{RESET}")
        ask("enter…")
        return
    failures = []
    print()
    # 1 Bluetooth off
    bt = caps.get("bt")
    if bt and bt.get("powered", "").lower() == "yes":
        first_bt_change = ld["bt_was_powered"] is None
        if ld["bt_was_powered"] is None:
            ld["bt_was_powered"] = True
            _save_lockdown(state, ld)
        rc, _, err = run(["bluetoothctl", "power", "off"], timeout=6)
        if rc == 0:
            _machine_change(state, "bluetooth: powered OFF (go-dark)")
            print(f"  {C('ok')}✓ Bluetooth off{RESET}")
        else:
            if first_bt_change:
                ld["bt_was_powered"] = None
                _save_lockdown(state, ld)
            failures.append(f"Bluetooth: {err.strip() or 'failed'}")
    # 2 randomize wifi MACs
    for name in caps.get("wifi", []):
        old = next((x["mac"] for x in caps["ifaces"] if x["name"] == name), "")
        if old and not is_randomized_mac(old):
            nm = _random_laa_mac()
            ld["macs"].setdefault(name, old)
            _save_lockdown(state, ld)
            ok, err = _set_mac(name, nm)
            if ok:
                _machine_change(state, f"{name}: MAC {old} -> {nm} (go-dark)")
                print(f"  {C('ok')}✓ {name} MAC randomized{RESET}")
            else:
                failures.append(f"{name} MAC: {err}")
    # 3 firewall
    if have("nft"):
        previous_firewall = ld["firewall"]
        ld["firewall"] = True
        _save_lockdown(state, ld)
        tmp = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "aegis.nft")
        try:
            with open(tmp, "w") as f:
                f.write(_build_aegis_fw_ruleset(state["settings"].get("fw_allowed_ports")))
            rc, o, e = run(["sudo", "nft", "-f", tmp], timeout=15)
            if rc == 0:
                _machine_change(state, "firewall: default-deny up (go-dark)")
                print(f"  {C('ok')}✓ firewall up{RESET}")
            else:
                ld["firewall"] = previous_firewall
                _save_lockdown(state, ld)
                failures.append(f"firewall: {e.strip() or 'failed'}")
        except Exception as e:
            ld["firewall"] = previous_firewall
            _save_lockdown(state, ld)
            failures.append(f"firewall: {e}")
    else:
        failures.append("firewall: nft is not installed")
    # 4 name-leak services
    for s in ("avahi-daemon", "nmb", "smb"):
        rc, o, _ = run(["systemctl", "is-active", s], timeout=5)
        if o.strip() == "active":
            newly_recorded = s not in ld["services_disabled"]
            if newly_recorded:
                ld["services_disabled"].append(s)
                _save_lockdown(state, ld)
            rc, o, e = run(["sudo", "systemctl", "disable", "--now", s], timeout=12)
            if rc == 0:
                _machine_change(state, f"name-leak: disabled {s} (go-dark)")
                print(f"  {C('ok')}✓ {s} stopped{RESET}")
            else:
                if newly_recorded:
                    ld["services_disabled"].remove(s)
                    _save_lockdown(state, ld)
                failures.append(f"{s}: {e.strip() or 'failed'}")
    # 5 wifi radios down
    for name in caps.get("wifi", []):
        newly_recorded = name not in ld["wifi_down"]
        if newly_recorded:
            ld["wifi_down"].append(name)
            _save_lockdown(state, ld)
        rc, o, e = run(["sudo", "ip", "link", "set", name, "down"], timeout=8)
        if rc == 0:
            _machine_change(state, f"{name}: radio DOWN (go-dark)")
            print(f"  {C('ok')}✓ {name} radio down{RESET}")
        else:
            if newly_recorded:
                ld["wifi_down"].remove(name)
                _save_lockdown(state, ld)
            failures.append(f"{name} down: {e.strip() or 'failed'}")
    _save_lockdown(state, ld)
    state["caps"] = probe_capabilities()
    if failures:
        notify(state, "⚠ AEGIS: GO DARK partial", f"{len(failures)} step(s) failed", urgent=True)
        print(f"\n  {C('warn')}{BOLD}GO DARK PARTIAL — {len(failures)} step(s) failed:{RESET}")
        for failure in failures:
            print(f"    · {failure}")
        print(f"  {C('dim')}Restore (9) still reverts every completed step.{RESET}")
    else:
        notify(state, "🛡 AEGIS: GONE DARK", "Bluetooth off · MACs randomized · firewall up · WiFi down")
        print(f"\n  {C('bad')}{BOLD}■ YOU ARE DARK.{RESET}  {C('dim')}Restore (9) brings it all back.{RESET}")
    print()
    _print_grade_delta(before, _grade_now(state["caps"]))   # verify-after
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# INTRUSION / FAILED-LOGIN MONITOR (read-only, journald)
# ---------------------------------------------------------------------------
def do_login_monitor(state):
    clear(); banner()
    _bar("INTRUSION MONITOR", "failed logins against this host", accent="bad")
    if not have("journalctl"):
        print(f"\n  {C('warn')}journalctl not available.{RESET}"); ask("enter…"); return
    print(f"\n  {C('dim')}reading the journal for failed auth (ssh / sudo / login)…{RESET}")
    rc, o, e = run(["journalctl", "--no-pager", "-n", "3000", "--since", "-2 days"], timeout=20)
    if rc != 0 or not o.strip():
        print(f"  {C('warn')}little/no journal visible — run with sudo for full auth logs.{RESET}")
    offenders = {}   # (user, ip) -> count
    sudo_fail = 0
    for line in o.splitlines():
        m = re.search(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)", line)
        if m:
            key = (m.group(1), m.group(2))
            offenders[key] = offenders.get(key, 0) + 1
            continue
        if "sudo" in line and "authentication failure" in line:
            sudo_fail += 1
    print("\n" + _line())
    if not offenders and not sudo_fail:
        print(f"  {C('ok')}No failed SSH/sudo logins in the last 2 days.{RESET}")
        print(f"  {C('dim')}(if this host has no sshd and you're not in systemd-journal, that's expected){RESET}")
    else:
        if offenders:
            print(f"  {C('bad')}Failed SSH logins — possible brute force:{RESET}")
            for (user, ip), n in sorted(offenders.items(), key=lambda x: -x[1])[:10]:
                sev = C("bad") if n >= 5 else C("warn")
                print(f"    {sev}{n:>4}×{RESET}  user {C('hi')}{user}{RESET} from {C('txt')}{ip}{RESET}")
                if n >= 5:                      # feed the unified threat log / attacker intel
                    _log_attack(state, "ssh_bruteforce", src=ip, target="YOU (sshd)",
                                detail=f"{n} failed logins as '{user}'")
            total = sum(offenders.values())
            if total >= 10:
                notify(state, "⚠ AEGIS: SSH brute-force", f"{total} failed logins from {len(offenders)} sources")
                print(f"\n  {C('ok')}defense: fail2ban, key-only SSH (Harden guidance), or firewall the port.{RESET}")
        if sudo_fail:
            print(f"  {C('warn')}{sudo_fail} failed sudo attempt(s) logged.{RESET}")
    # offer fail2ban (auto-ban brute-forcers) if sshd is around and it's not installed
    if _TTY and ":22" in o and not have("fail2ban-client") and have("pacman"):
        print(f"\n  {C('hi')}fail2ban can auto-ban IPs that brute-force your SSH.{RESET}")
        if confirm("install + enable fail2ban now (sudo pacman)?"):
            rc, _, e = run(["sudo", "pacman", "-S", "--noconfirm", "fail2ban"], timeout=120)
            if rc == 0:
                run(["sudo", "systemctl", "enable", "--now", "fail2ban"], timeout=20)
                _machine_change(state, "installed + enabled fail2ban")
                print(f"  {C('ok')}fail2ban active — SSH brute-forcers get auto-banned.{RESET}")
                print(f"  {C('dim')}revert: sudo systemctl disable --now fail2ban{RESET}")
            else:
                print(f"  {C('bad')}install failed: {e.strip()[:100]}{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ===========================================================================
# WIFI DEFENSE  —  the direct counter to LANCUT's offensive toolkit
# ===========================================================================
# LANCUT attack            ->  AEGIS counter (function)
#   deauth / disassoc      ->  do_deauth_watch   (detect the flood live)
#   handshake / PMKID cap  ->  do_wifi_selfaudit (is YOUR AP crackable?)
#   WPS reaver/bully/pixie ->  do_wps_exposure   (is WPS on YOUR AP?)
#   evil twin / rogue AP   ->  do_rogue_ap       (dup ESSID / new BSSID)
#   MAC / signal tracking  ->  (host OPSEC: randomize + leave-no-trace)
COUNTER_MAP = [
    ("Airspace recon / scan", "LANCUT do_scan: airodump sweep — maps your AP, clients, channel",
     "Probe-request leak (l) + MAC randomize (6)", "stop leaking saved SSIDs; don't broadcast a trackable hardware MAC"),
    ("Deauthentication flood", "LANCUT do_deauth: aireplay deauth to kick clients / force reconnect",
     "Deauth-attack detector (x) + OMNIVIEW (0)", "names the attacker live; WPA3/PMF (802.11w) makes deauth impossible"),
    ("WPA 4-way handshake capture", "LANCUT do_capture: deauth → grab the handshake to crack offline",
     "EAPOL-harvest watch (a) + crackability (w)", "see the capture happening; WPA3-SAE has no crackable handshake"),
    ("PMKID attack", "LANCUT do_pmkid: clientless PMKID grab from the AP",
     "Own-AP crackability audit (w)", "PMKID needs WPA2-PSK; WPA3-SAE/PMF defeats it outright"),
    ("WPS PIN attack", "LANCUT do_wps: pixie-dust / reaver / bully / computed+known PINs",
     "WPS-exposure scan (p)", "find WPS enabled on YOUR AP and disable it — defeats every PIN method at once"),
    ("Evil Twin / rogue AP", "LANCUT do_eviltwin: clones your SSID to phish the passphrase",
     "Rogue-AP (r) + KARMA/MANA detector (k)", "spot a duplicate ESSID / an AP auto-answering many SSIDs"),
    ("Password cracking", "LANCUT do_forge+do_smartcrack/do_auto: CUPP profiling → staged hashcat crack",
     "Audit my handshake (u) + harden WiFi (t)", "run the same crack on your own capture; a long WPA3 passphrase defeats it"),
    ("Long-range / high-TX capture", "LANCUT range profiles: boosted TX to reach you from far off",
     "Harden WiFi (t) + crackability (w)", "range doesn't help if there's nothing crackable — WPA3/PMF + strong key"),
    ("MAC & signal tracking", "LANCUT: tracks your hardware MAC, walks signal to your AP",
     "MAC randomize (6) + LOCKDOWN (8) + GO DARK (e)", "randomize per-network, leave-no-trace, vanish from the air"),
]


def _sev_badge(level):
    level = str(level or "?")
    cols = {"HIGH": "bad", "MED": "warn", "LOW": "cy", "OK": "ok", "INFO": "dim"}
    return f"{C(cols.get(level, 'dim'))}[ {level:^4} ]{RESET}"


def _counter_footer(attack_substr):
    """Link a WiFi-defense screen to the full attack→defense map by printing the
    matching COUNTER_MAP row. attack_substr matches the attack name loosely."""
    sub = (attack_substr or "").lower()
    if not sub:
        return
    for atk, adesc, ctr, cdesc in COUNTER_MAP:
        if sub in atk.lower():
            print(f"\n  {C('dim')}⤷ counters LANCUT {C('bad')}{atk}{C('dim')} — {cdesc}{RESET}")
            print(f"  {C('dim')}  full attack→defense map: press [c] from the deck.{RESET}")
            return


def _wifi_footer(level, text, attack_substr=""):
    """Uniform severity verdict + counter-map link for every WiFi-defense screen."""
    print(f"\n  verdict: {_sev_badge(level)} {C('txt')}{text or ''}{RESET}")
    _counter_footer(attack_substr)


def do_counter_map(state):
    clear(); banner()
    _bar("COUNTER MAP", "LANCUT attack → AEGIS defense")
    print(f"\n  {C('dim')}For every offensive move in LANCUT, this is AEGIS's answer.{RESET}\n")
    for atk, adesc, ctr, cdesc in COUNTER_MAP:
        print(f"  {C('bad')}▸ {atk}{RESET}")
        print(f"      {C('dim')}{adesc}{RESET}")
        print(f"      {C('ok')}⤷ {ctr}{RESET}")
        print(f"      {C('txt')}{cdesc}{RESET}\n")
    if not (state["caps"].get("root")):
        print(f"  {C('warn')}Live WiFi counters (x/w/p/r) need root — run: "
              f"sudo python3 ~/CLAUDE/aegis.py{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


def do_lancut_defense(state):
    """One board: every LANCUT attack → a live readiness verdict + the AEGIS
    function that defends it. Host-side is assessed live; air defenses say
    exactly which key to run (and need sudo for a live scan)."""
    clear(); banner()
    _bar("DEFEND vs LANCUT", "every attack → your readiness", accent="bad")
    caps = state["caps"]
    root = caps.get("root")
    tracked = trackable_interfaces(caps)
    mac_exposed = any(i["mac"] and not is_randomized_mac(i["mac"]) for i in tracked)

    def row(atk, keys, verdict, col, detail):
        print(f"  {C('bad')}▸ {atk}{RESET}  {C('dim')}[run: {keys}]{RESET}")
        print(f"      {col}{verdict:<13}{RESET}{C('txt')}{detail}{RESET}")

    print(f"\n  {C('dim')}Each row is a real AEGIS function — press its key from the menu to run it.{RESET}\n")
    # --- host-side: assessed LIVE right now ---
    if not tracked:
        row("MAC & signal tracking", "6 / 8 / e", "N/A", C("dim"),
            "no physical radio exposed on-air.")
    elif mac_exposed:
        bad = ", ".join(i["name"] for i in tracked
                        if i["mac"] and not is_randomized_mac(i["mac"]))
        row("MAC & signal tracking", "6 / 8 / e", "EXPOSED", C("bad"),
            f"hardware MAC on-air ({bad}) — randomize (6) or LOCKDOWN (8) / GO DARK (e).")
    else:
        row("MAC & signal tracking", "6 / 8 / e", "DEFENDED", C("ok"),
            "all on-air MACs randomized — not trackable across networks.")
    # --- air-side: the real counter + the key to run live ---
    air = [
        ("Airspace recon (scan)", "l / 6",
         "minimize probe-request leaks + randomize MAC so a sweep learns nothing."),
        ("Deauth flood", "x / 0",
         "detector names the attacker live; WPA3-SAE + PMF (802.11w) blocks deauth outright."),
        ("Handshake capture", "a / w",
         "watch the EAPOL grab live; WPA3-SAE has no crackable 4-way handshake."),
        ("PMKID attack", "w",
         "PMKID needs WPA2-PSK; WPA3-SAE / PMF defeats it."),
        ("WPS PIN attack", "p",
         "scan your AP; WPS must be OFF (defeats pixie/reaver/bully/computed PINs at once)."),
        ("Evil twin / KARMA", "r / k",
         "detect a cloned SSID or an AP auto-answering many networks."),
        ("Password cracking", "u / t",
         "run the same CUPP+hashcat crack on your OWN capture; a long WPA3 key defeats it."),
    ]
    for atk, keys, detail in air:
        if root:
            row(atk, keys, "RUN NOW", C("warn"),
                detail + f"  → press {keys.split(' / ')[0]}.")
        else:
            row(atk, keys, "NEEDS SUDO", C("warn"), detail)
    # bottom line
    print(_line())
    if mac_exposed:
        print(f"  {C('bad')}Host posture: a hardware MAC is exposed — fix with 6 / 8 / e.{RESET}")
    else:
        print(f"  {C('ok')}Host posture: MAC tracking defended.{RESET}")
    if not root:
        print(f"  {C('warn')}Air defenses need a live scan — run: sudo python3 ~/CLAUDE/aegis.py{RESET}")
    else:
        print(f"  {C('ok')}Root present — every air counter above can run live now.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


def _wifi_gate(state):
    caps = state["caps"]
    if not caps.get("wifi"):
        return None, "no WiFi card detected."
    if not caps.get("root"):
        return None, ("WiFi defense needs root (monitor mode).\n"
                      "      run:  sudo python3 ~/CLAUDE/aegis.py\n"
                      "      (host OPSEC, tracker sweep and lockdown work as your normal user.)")
    # choose a card (prefer the USB one; let user override)
    wifis = caps["wifi"]
    return wifis, ""


def _iface_mode(iface):
    rc, o, _ = run(["iw", "dev", iface, "info"], timeout=5)
    m = re.search(r"type (\w+)", o)
    return m.group(1) if m else "?"


def _supported_channels(iface):
    """Channels this card can actually tune — 2.4 GHz plus any 5 GHz the radio and
    regulatory domain allow — skipping disabled/no-IR entries. Falls back to the
    2.4 GHz list if the phy can't be read, so a sweep is never left empty."""
    try:
        rc, o, _ = run(["iw", "dev", iface, "info"], timeout=5)
        m = re.search(r"wiphy (\d+)", o)
        if not m:
            return list(CHANNELS_24)
        rc, info, _ = run(["iw", "phy", f"phy{m.group(1)}", "info"], timeout=10)
        chans = []
        for line in info.splitlines():
            mm = re.search(r"\*\s*\d+(?:\.\d+)?\s*MHz\s*\[(\d+)\]", line)
            if mm and "disabled" not in line.lower() and "no ir" not in line.lower():
                ch = int(mm.group(1))
                if ch not in chans:
                    chans.append(ch)
        return chans or list(CHANNELS_24)
    except Exception:
        return list(CHANNELS_24)


def _hop_chan(iface, i):
    """The i-th channel to hop to for this card, across every band it supports
    (cached). Lets the RF detectors see 5 GHz attacks, not just 2.4 GHz."""
    chans = _HOP_CACHE.get(iface)
    if not chans:
        sup = _supported_channels(iface) or list(CHANNELS_24)
        # Hop the common 2.4 + 5 GHz channels the card supports (UNII-1/3 is where
        # most APs and attacks live); skip the many DFS channels so the sweep is
        # fast enough to revisit the attack channel. Fall back to all-supported.
        pref = [c for c in (CHANNELS_24 + CHANNELS_5) if c in sup]
        chans = pref or sup
        _HOP_CACHE[iface] = chans
    try:
        idx = int(i)
    except (TypeError, ValueError):
        idx = 0
    return chans[idx % len(chans)]


class _ChannelHopper:
    """Activity-biased channel hopper for the live RF detectors.

    Two independent hoppers (the attacker's and ours) rarely sit on the same
    channel at the same instant, so a blind round-robin across ~20 channels keeps
    missing the attack. This sweeps every band the card supports, but once it hears
    traffic on a channel (count_fn grows while parked there) it revisits those
    'active' channels far more often — so it parks where the APs and the attack
    actually are. All live: it only ever tunes real channels and reacts to real
    frames; it never invents activity."""

    def __init__(self, mon, stop_event, count_fn=None, dwell=0.55):
        self.mon = mon
        self.stop = stop_event
        self.count_fn = count_fn
        self.dwell = dwell
        self.cur = None
        self._active = []

    def run(self):
        full = list(_HOP_CACHE.get(self.mon) or [])
        if not full:
            _hop_chan(self.mon, 0)                     # populate the cache
            full = list(_HOP_CACHE.get(self.mon) or CHANNELS_24)
        i = 0
        while not self.stop.is_set():
            if self._active and i % 2 == 1:            # revisit a known-busy channel
                ch = self._active[(i // 2) % len(self._active)]
            else:                                      # keep sweeping to discover more
                ch = full[i % len(full)]
            self.cur = ch
            run(["iw", "dev", self.mon, "set", "channel", str(ch)], timeout=3)
            before = self.count_fn() if self.count_fn else 0
            self.stop.wait(self.dwell)
            try:
                grew = self.count_fn and self.count_fn() > before
            except Exception:
                grew = False
            if grew and ch not in self._active:
                self._active.append(ch)
            i += 1


def _chan_band(ch):
    """Rough band label from an airodump channel: '2.4' / '5' / '?'. (No 6 GHz —
    none of this host's radios are 6E, so a 6 GHz guess would be dishonest.)"""
    try:
        c = int(str(ch).strip())
    except (ValueError, TypeError):
        return "?"
    if 1 <= c <= 14:
        return "2.4"
    if 36 <= c <= 177:
        return "5"
    return "?"


def _ask_pin_channel(iface):
    """Ask whether to PIN this capture to one channel (a controlled test against a
    known attack channel — no hop gaps, every frame on it is caught) or hop every
    band (default). Validates against the card's real channels so 5 GHz (e.g. 36 or
    149) is accepted, not just 2.4 GHz. Returns a channel int, or None to hop."""
    sup = set(_supported_channels(iface) or CHANNELS_24)
    ch = ask("  pin to one channel (2.4 or 5 GHz, e.g. 6 or 149) — "
             "blank = hop all bands: ").strip()
    if not ch:
        return None
    if ch.isdigit() and int(ch) in sup:
        return int(ch)
    print(f"  {C('bad')}channel {ch} isn't one this card exposes — hopping instead.{RESET}")
    return None


def _iface_channel(iface):
    rc, out, _ = run(["iw", "dev", iface, "info"], timeout=5)
    match = re.search(r"\bchannel\s+(\d+)", out) if rc == 0 else None
    return int(match.group(1)) if match else None


def _parse_deauth_row(line):
    """Return (source, destination, BSSID, kind, signal_dbm|None) from one tshark
    fields row. signal is optional — present only when radiotap.dbm_antsignal was
    requested and the adapter supplies it; multi-antenna values take the strongest."""
    parts = (line.rstrip("\n").split("\t") + ["", "", "", "", ""])[:5]
    source, destination, bssid, subtype, sigraw = (part.strip() for part in parts)
    if not source:
        return None
    normalized = subtype.lower().replace("0x", "").lstrip("0") or "0"
    kind = "beacon" if normalized == "8" else "disassoc" if normalized == "a" else "deauth"
    if destination.lower() == "ff:ff:ff:ff:ff:ff":
        destination = "broadcast (all clients)"
    signal = None
    if sigraw:
        try:
            signal = max(int(float(x)) for x in sigraw.split(",") if x.strip())
        except Exception:
            signal = None
    return source, destination or "unknown target", bssid, kind, signal


def _pick_wifi(state, wifis):
    if len(wifis) == 1:
        return wifis[0]
    modes = {w: _iface_mode(w) for w in wifis}
    # a card already in monitor mode is probably owned by another tool (e.g. LANCUT);
    # default to a free (non-monitor) card so the two panels don't fight over one radio
    free = [w for w in wifis if modes.get(w) != "monitor"]
    free.sort(key=lambda w: ("/usb" not in os.path.realpath(
        f"/sys/class/net/{w}/device").lower(), w))
    default = free[0] if free else wifis[0]
    print("  WiFi cards: " + ", ".join(
        f"{w} ({C('warn')+modes[w]+RESET if modes[w]=='monitor' else modes[w]})" for w in wifis))
    busy = [w for w in wifis if modes.get(w) == "monitor"]
    if busy:
        print(f"  {C('dim')}{', '.join(busy)} already in monitor mode — likely in use by another")
        print(f"  tool (LANCUT?). Defaulting to the free card so they don't conflict.{RESET}")
    c = ask(f"  which to use for monitoring [{default}]? ").strip()
    return c if c in wifis else default


_MONITOR_ORIGINAL_MODES = {}
_MONITOR_ORIGINAL_RFKILL = {}
_MONITOR_ORIGINAL_NM = {}        # iface -> was NetworkManager managing it before we released it


def _iface_rfkill(iface):
    """Return this interface's rfkill id and current soft-block state."""
    rc, out, _ = run(["iw", "dev", iface, "info"], timeout=5)
    match = re.search(r"\bwiphy\s+(\d+)", out) if rc == 0 else None
    if not match:
        return None, False
    phy = f"phy{match.group(1)}"
    try:
        entries = os.listdir("/sys/class/rfkill")
    except OSError:
        return None, False
    for entry in entries:
        base = os.path.join("/sys/class/rfkill", entry)
        if read_text(os.path.join(base, "name")).strip() == phy:
            return entry.removeprefix("rfkill"), read_text(os.path.join(base, "soft")).strip() == "1"
    return None, False


def _start_monitor(iface):
    """Put iface into monitor mode (root). Returns (ok, mon_name)."""
    _MONITOR_ORIGINAL_MODES[iface] = _iface_mode(iface)
    rfkill_id, was_blocked = _iface_rfkill(iface)
    _MONITOR_ORIGINAL_RFKILL[iface] = (rfkill_id, was_blocked)

    def fail(reason):
        print(f"  {C('bad')}monitor setup failed on {iface}: {reason}{RESET}")
        _stop_monitor(iface)
        return False, iface

    if was_blocked:
        rc, _, err = run(["rfkill", "unblock", rfkill_id], timeout=5)
        if rc != 0:
            return fail(f"radio is soft-blocked; rfkill unblock failed: {err.strip() or rc}")
        time.sleep(0.2)
    # Release the interface from NetworkManager first: otherwise NM keeps managing
    # it — resetting it to managed, rescanning, and hopping channels — so the
    # monitor capture hears nothing (0 beacons). Targeted + reversible: we only
    # touch THIS interface and restore it in _stop_monitor. (hcxdumptool fends NM
    # off on its own; our tshark/iw path does not, which is why it saw no air.)
    _MONITOR_ORIGINAL_NM[iface] = None
    if have("nmcli"):
        rc, o, _ = run(["nmcli", "-g", "GENERAL.NM-MANAGED", "device", "show", iface], timeout=6)
        was_managed = (o.strip().lower() == "yes")
        _MONITOR_ORIGINAL_NM[iface] = was_managed
        if was_managed:
            run(["nmcli", "device", "set", iface, "managed", "no"], timeout=6)
            time.sleep(0.3)
    down_rc, _, down_err = run(["ip", "link", "set", iface, "down"], timeout=8)
    if down_rc != 0:
        return fail(f"could not bring interface down: {down_err.strip() or down_rc}")
    mode_rc, _, mode_err = run(["iw", "dev", iface, "set", "type", "monitor"], timeout=8)
    if mode_rc != 0:
        return fail(f"driver rejected monitor mode: {mode_err.strip() or mode_rc}")
    up_rc, _, up_err = run(["ip", "link", "set", iface, "up"], timeout=8)
    if up_rc != 0:
        return fail(f"could not bring monitor interface up: {up_err.strip() or up_rc}")
    # Verify it actually stuck — NM or the driver can silently flip it back. Give
    # it a moment, then confirm; one retry before giving up with a clear reason.
    time.sleep(0.4)
    if _iface_mode(iface) != "monitor":
        run(["ip", "link", "set", iface, "down"], timeout=8)
        run(["iw", "dev", iface, "set", "type", "monitor"], timeout=8)
        run(["ip", "link", "set", iface, "up"], timeout=8)
        time.sleep(0.4)
        if _iface_mode(iface) != "monitor":
            return fail("monitor mode did not hold (interface was flipped back — "
                        "another service may still own the radio)")
    return True, iface


def _stop_monitor(iface):
    original = _MONITOR_ORIGINAL_MODES.pop(iface, "managed")
    rfkill_id, was_blocked = _MONITOR_ORIGINAL_RFKILL.pop(iface, (None, False))
    was_managed = _MONITOR_ORIGINAL_NM.pop(iface, None)
    if original == "?":
        original = "managed"
    run(["ip", "link", "set", iface, "down"], timeout=8)
    run(["iw", "dev", iface, "set", "type", original], timeout=8)
    run(["ip", "link", "set", iface, "up"], timeout=8)
    # Hand the interface back to NetworkManager if we took it (restores normal WiFi).
    if was_managed and have("nmcli"):
        run(["nmcli", "device", "set", iface, "managed", "yes"], timeout=6)
    if was_blocked and rfkill_id:
        run(["rfkill", "block", rfkill_id], timeout=5)


def _airodump_essid(raw, cols):
    """Extract an airodump ESSID without truncating names that contain commas."""
    try:
        id_len = int(cols[12])
    except (ValueError, IndexError):
        id_len = -1
    idx = -1
    for _ in range(13):
        idx = raw.find(",", idx + 1)
        if idx == -1:
            break
    if idx != -1 and id_len >= 0:
        essid = raw[idx + 1:]
        if essid.startswith(" "):
            essid = essid[1:]
        return essid[:id_len]
    body = ",".join(cols[13:-1]) if len(cols) > 14 else (cols[13] if len(cols) > 13 else "")
    return body.strip()


def _parse_airodump_text(text):
    """Return AP and station rows from airodump-ng CSV text."""
    aps, stations = [], []
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("BSSID,"):
            section = "ap"
            continue
        if line.startswith("Station MAC,"):
            section = "station"
            continue
        cols = [c.strip() for c in line.split(",")]
        if section == "ap" and len(cols) >= 14 and re.fullmatch(r"[0-9A-F:]{17}", cols[0], re.I):
            aps.append(dict(bssid=cols[0], channel=cols[3], privacy=cols[5],
                            cipher=cols[6], auth=cols[7], power=cols[8],
                            essid=_airodump_essid(line, cols)))
        elif section == "station" and len(cols) >= 6 and re.fullmatch(r"[0-9A-F:]{17}", cols[0], re.I):
            stations.append(dict(mac=cols[0], power=cols[3], bssid=cols[5]))
    return aps, stations


def _airodump_scan(mon, secs, prefix):
    """Run airodump-ng to CSV for `secs`, return list of AP dicts. Root."""
    for f in (prefix + "-01.csv",):
        try:
            os.remove(f)
        except Exception:
            pass
    proc = None
    # Default airodump sweeps 2.4 GHz only; add 5 GHz (band 'a') when the card
    # exposes any 5 GHz channel, so OMNIVIEW doesn't miss 5 GHz APs (e.g. ch149).
    sup = _supported_channels(mon) or []
    band = "abg" if any(c >= 36 for c in sup) else "bg"
    try:
        proc = subprocess.Popen(
            ["airodump-ng", "--band", band, "--write-interval", "1", "-w", prefix,
             "--output-format", "csv", mon],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(secs)
    except Exception:
        pass
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    aps, _ = _parse_airodump_text(read_text(prefix + "-01.csv"))
    return aps


def _classify_wifi_sec(ap):
    p = (ap.get("privacy", "") + " " + ap.get("auth", "")).upper()
    if "WPA3" in p or "SAE" in p:
        return "WPA3-SAE", "strong — resists offline crack & deauth (PMF)"
    if "WPA2" in p:
        return "WPA2-PSK", "handshake/PMKID capturable → offline-crackable"
    if "WPA" in p:
        return "WPA-PSK", "legacy — crackable"
    if "WEP" in p:
        return "WEP", "broken — trivially cracked"
    if "OPN" in p or p.strip() == "":
        return "OPEN", "no encryption"
    return p.strip() or "?", "unknown"


def do_wifi_selfaudit(state):
    clear(); banner()
    _bar("OWN-AP CRACKABILITY AUDIT", "would LANCUT beat your WiFi?")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    known = [s.lower() for s in state["settings"].get("known_ssids", [])]
    if not known:
        print(f"\n  {C('dim')}Tip: add YOUR network names in Settings ▸ [k] so AEGIS can "
              f"single them out. Scanning all nearby APs for now.{RESET}")
    if not _TTY:
        print("non-interactive: scan not run."); return
    iface = _pick_wifi(state, wifis)
    print(f"\n  putting {iface} in monitor mode + scanning ~20s…")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}could not enable monitor mode on {iface}.{RESET}")
        ask("enter…"); return
    try:
        aps = _airodump_scan(mon, 20, os.path.join(state["settings"]["workdir"], "aegis_scan"))
    finally:
        _stop_monitor(iface)
    if not aps:
        print(f"  {C('warn')}no APs seen.{RESET}"); ask("enter…"); return
    print("\n" + _line())
    shown = 0
    for ap in sorted(aps, key=lambda a: a.get("essid", "")):
        ess = ap.get("essid", "") or "(hidden)"
        if known and ess.lower() not in known:
            continue
        kind, verdict = _classify_wifi_sec(ap)
        col = C("ok") if kind.startswith("WPA3") else C("bad") if kind in ("WEP", "OPEN", "WPA-PSK") else C("warn")
        print(f"  {C('hi')}{ess}{RESET}  {col}{kind}{RESET}  ch{ap.get('channel','?')}")
        print(f"      {C('txt')}{verdict}{RESET}")
        if kind == "WPA2-PSK":
            print(f"      {C('ok')}fix: use a long random passphrase (LANCUT cracks weak ones); "
                  f"move to WPA3/WPA2-WPA3 + enable PMF.{RESET}")
        elif kind in ("WEP", "WPA-PSK"):
            print(f"      {C('ok')}fix: upgrade to WPA2/WPA3 immediately.{RESET}")
        shown += 1
    if known and shown == 0:
        print(f"  {C('warn')}none of your known SSIDs were seen this scan.{RESET}")
    if not known:
        print(f"  {C('dim')}({len(aps)} APs seen total; add your SSIDs to focus this.){RESET}")
    scope = [a for a in aps if (not known) or a.get("essid", "").lower() in known]
    kinds = {_classify_wifi_sec(a)[0] for a in scope}
    if kinds & {"WEP", "OPEN", "WPA-PSK"}:
        lvl, msg = "HIGH", "a scanned AP uses WEP/OPEN/WPA-PSK — trivially beaten. Upgrade now."
    elif "WPA2-PSK" in kinds:
        lvl, msg = "MED", "WPA2-PSK present — only a long random passphrase keeps LANCUT out."
    elif kinds:
        lvl, msg = "OK", "all scanned APs are WPA3 — no crackable handshake to capture."
    else:
        lvl, msg = "INFO", "no APs in scope to grade."
    _wifi_footer(lvl, msg, "handshake capture")
    ask(f"\n{C('dim')}enter…{RESET}")


def do_rogue_ap(state):
    clear(); banner()
    _bar("ROGUE-AP / EVIL-TWIN DETECTOR", "counter to LANCUT evil twin")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not _TTY:
        print("non-interactive: scan not run."); return
    iface = _pick_wifi(state, wifis)
    known = {s.lower() for s in state["settings"].get("known_ssids", [])}
    print(f"\n  monitor + scan on {iface} (~20s)…")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    try:
        aps = _airodump_scan(mon, 20, os.path.join(state["settings"]["workdir"], "aegis_scan"))
    finally:
        _stop_monitor(iface)
    by_essid = {}
    for ap in aps:
        ess = ap.get("essid", "")
        if ess:
            by_essid.setdefault(ess, []).append(ap)
    print("\n" + _line())
    alerts = 0
    for ess, lst in by_essid.items():
        bssids = {a["bssid"] for a in lst}
        if len(bssids) > 1:
            # duplicate ESSID across BSSIDs — legit (mesh/band-steer) OR evil twin
            sec = {(_classify_wifi_sec(a)[0]) for a in lst}
            suspicious = known and ess.lower() in known or len(sec) > 1
            col = C("bad") if suspicious else C("warn")
            alerts += 1
            print(f"  {col}⚠ '{ess}' on {len(bssids)} BSSIDs{RESET}"
                  f"{'  (one of YOUR networks!)' if (known and ess.lower() in known) else ''}")
            for a in lst:
                print(f"      {a['bssid']}  ch{a.get('channel','?')}  "
                      f"{_classify_wifi_sec(a)[0]}  pwr {a.get('power','?')}")
            if len(sec) > 1:
                print(f"      {C('bad')}security differs between twins — classic evil-twin sign.{RESET}")
    own_twin = any((known and ess.lower() in known) and len({a["bssid"] for a in lst}) > 1
                   for ess, lst in by_essid.items())
    if not alerts:
        print(f"  {C('ok')}No duplicate-ESSID / evil-twin patterns seen this scan.{RESET}")
        _wifi_footer("OK", "no cloned SSID seen — but a twin can appear anytime; re-scan if you get odd disconnects.", "Evil Twin")
    else:
        print(f"\n  {C('dim')}Note: duplicate ESSIDs can be legit (mesh, 2.4+5GHz). Confirm by "
              f"BSSID vendor + whether security/channel is inconsistent.{RESET}")
        if own_twin:
            _wifi_footer("HIGH", "one of YOUR SSIDs appears on multiple BSSIDs — possible evil twin phishing your key.", "Evil Twin")
        else:
            _wifi_footer("MED", f"{alerts} duplicate-ESSID pattern(s) — verify vendor/security before trusting.", "Evil Twin")
    ask(f"\n{C('dim')}enter…{RESET}")


def do_deauth_watch(state):
    clear(); banner()
    _bar("DEAUTH-ATTACK DETECTOR", "are you under a deauth flood?")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: watch not run."); return
    iface = _pick_wifi(state, wifis)
    secs = state["settings"].get("wifi_watch_secs", 25)
    print(f"\n  {C('warn')}IMPORTANT: a deauth only hits ONE channel. For a short burst,")
    print(f"  pin the exact channel the deauther is on (2.4 or 5 GHz) to avoid hop gaps.{RESET}")
    pin = _ask_pin_channel(iface)
    print(f"\n  monitor on {iface}" + (f", pinned to channel {pin}" if pin else ", hopping all bands") +
          f", live for {secs}s  ({C('dim')}+ extends · q stops early{RESET})…")
    print(f"  {C('dim')}(this is exactly what LANCUT's deauth attack transmits){RESET}")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    scr = _DeauthWatchScreen(state, mon, iface, pin, secs)
    scr.run()                                 # flicker-free live capture on the engine
    _deauth_watch_summary(state, scr.data(), pin)
    ask(f"\n{C('dim')}enter…{RESET}")


def _deauth_watch_summary(state, D, pin):
    """Honest post-run verdict from the live accumulator — radio-sanity first,
    then worst-first attacker attribution, logged as real events."""
    print("\n" + _line())
    if not D:
        print(f"  {C('warn')}watch ended before any capture window ran.{RESET}"); return
    secs = max(1, int(D.get("elapsed", 0)))
    if D.get("err"):
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No detection verdict is possible until tshark can capture.{RESET}")
        return
    beacons = D.get("beacons", 0)
    # radio-sanity verdict first — distinguishes "deaf" from "nothing on air"
    if beacons > 0:
        print(f"  {C('ok')}✓ radio check: heard {beacons} beacon frames — AEGIS's capture is WORKING.{RESET}")
    else:
        print(f"  {C('warn')}✗ radio check: heard 0 beacons — AEGIS isn't capturing anything.{RESET}")
    total, attackers = D.get("total", 0), D.get("attackers", [])
    if total == 0:
        print(f"\n  {C('ok')}0 deauth/disassoc frames captured.{RESET}")
        if beacons > 0:
            print(f"\n  {C('warn')}VERDICT: capture works, but no deauth was observed in this window.{RESET}")
            if pin:
                print(f"  {C('dim')}Channel {pin} was pinned. Confirm the ESP8266 selected the same AP")
                print(f"  BSSID/channel and keep its test running for several seconds.{RESET}")
            else:
                print(f"  {C('dim')}Channel hopping can miss a short ESP8266 burst. Retry and pin the")
                print(f"  exact channel shown beside the target in the deauther UI.{RESET}")
        else:
            print(f"\n  {C('warn')}VERDICT: AEGIS heard nothing at all — this is an AEGIS-side issue,")
            print(f"  not proof either way. Fix the capture, then retry:{RESET}")
            print(f"  {C('dim')}• use a DIFFERENT card than the attacker (attack wlan0 → watch wlan2){RESET}")
            print(f"  {C('dim')}• pin the exact channel instead of hopping{RESET}")
            print(f"  {C('dim')}• make sure the card actually entered monitor mode{RESET}")
        return
    flood = D.get("flood", False)
    head = f"{C('bad')}⚠ UNDER ATTACK" if flood else f"{C('warn')}deauth/disassoc activity"
    print(f"  {head}{RESET}  —  {total} frames in {secs}s\n")
    print(f"  {C('hi')}{total} deauth/disassoc frames · {len(attackers)} source(s)  "
          f"{C('dim')}count ▪ from ━▶ to{RESET}")
    for a in attackers[:6]:
        _log_attack(state, "deauth", src=a["src"], src_vendor=a["vendor"], target=a["tgt"],
                    bssid=a["bssid"], detail=f"{a['n']} frames in {secs}s", power=a.get("sig", ""))
        print(_deauth_flow(a["src"], a["n"], a["vendor"], a["tgt"], a["bssid"], rate=a["rate"]))
    if flood:
        print(f"\n  {C('bad')}This is the signature of LANCUT's deauth attack — someone is forcing")
        print(f"  clients off (to grab a handshake, or just to disrupt you).{RESET}")
        print(f"  {C('ok')}defense: WPA3/PMF makes deauth impossible; else change channel / relocate")
        print(f"  the AP. The attacker MAC above may be spoofed, but the vendor + pattern are real.{RESET}")


def _parse_wash_output(output):
    """Parse old and modern wash tables without folding the vendor into the SSID."""
    rows = {}
    modern = None
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith("bssid"):
            modern = "vendor" in line.lower()
            continue
        parts = line.split()
        if len(parts) < 5 or not re.fullmatch(r"[0-9A-F:]{17}", parts[0], re.I):
            continue
        bssid, ch, power, ver, locked = parts[:5]
        if modern is True:
            vendor = parts[5] if len(parts) > 5 else ""
            essid = " ".join(parts[6:])
        elif modern is False:
            vendor = ""
            essid = " ".join(parts[5:])
        else:
            vendor = parts[5] if len(parts) > 6 else ""
            essid = " ".join(parts[6:] if vendor else parts[5:])
        rows[bssid.upper()] = dict(bssid=bssid, ch=ch, power=power, ver=ver,
                                   locked=locked, vendor=vendor, essid=essid)
    return list(rows.values())


def do_wps_exposure(state):
    clear(); banner()
    _bar("WPS-EXPOSURE SCAN", "counter to reaver/bully/pixie")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("wash"):
        print(f"\n  {C('bad')}wash not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: scan not run."); return
    iface = _pick_wifi(state, wifis)
    known = {s.lower() for s in state["settings"].get("known_ssids", [])}
    print(f"\n  monitor on {iface}, scanning for WPS-enabled APs (~20s)…")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    rows = []
    try:
        proc = subprocess.Popen(["wash", "-i", mon], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        try:
            output, _ = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                output, _ = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                output, _ = proc.communicate()
        rows = _parse_wash_output(output)
    except Exception as e:  # noqa
        print(f"  {C('warn')}wash error: {e}{RESET}")
    finally:
        _stop_monitor(iface)
    # de-dup by bssid
    seen = {}
    for r in rows:
        seen[r["bssid"]] = r
    print("\n" + _line())
    mine_unlocked = 0
    if not seen:
        print(f"  {C('ok')}No WPS-enabled APs detected nearby.{RESET}")
    else:
        for r in seen.values():
            mine = known and r["essid"].lower() in known
            locked = r["locked"].lower().startswith("y")
            if mine and not locked:
                mine_unlocked += 1
            col = C("bad") if (mine and not locked) else C("warn")
            tag = "  (YOUR network!)" if mine else ""
            lk = "locked" if locked else f"{C('bad')}UNLOCKED — pixie/brute possible{RESET}"
            print(f"  {col}{r['essid'] or '(hidden)'}{RESET}{tag}  {r['bssid']}  "
                  f"WPSv{r['ver']}  {lk}")
        print(f"\n  {C('ok')}defense: disable WPS on your router admin page — it's the easiest "
              f"WiFi attack LANCUT has.{RESET}")
    if mine_unlocked:
        _wifi_footer("HIGH", f"{mine_unlocked} of YOUR APs have WPS unlocked — pixie-dust can crack it in seconds. Disable WPS now.", "WPS PIN")
    elif seen:
        _wifi_footer("MED", "WPS-enabled APs nearby; if any is yours, disable WPS. Known ones look locked.", "WPS PIN")
    else:
        _wifi_footer("OK", "no WPS exposure seen — the pixie/reaver/bully path is closed here.", "WPS PIN")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# THREAT MONITOR — continuous, live source → target deauth feed
# ---------------------------------------------------------------------------
def do_threat_monitor(state):
    clear(); banner()
    _bar("THREAT MONITOR", "live · ctrl-c to stop", accent="bad")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: monitor not run."); return
    iface = _pick_wifi(state, wifis)
    print(f"\n  {C('warn')}For dependable ESP8266 detection, enter the exact target AP channel.{RESET}")
    pin = _ask_pin_channel(iface)
    mode = f"pinned to channel {pin}" if pin else "hopping all bands"
    print(f"\n  continuously watching {iface}, {mode}. {C('dim')}Ctrl-C stops.{RESET}")
    if pin:
        print(f"  {C('ok')}Pinned mode has no channel-hop gaps; every frame the radio receives is counted.{RESET}")
    else:
        print(f"  {C('warn')}Hopping is broad coverage, not complete coverage; short bursts can be missed.{RESET}")
    print(f"  {C('dim')}FROM is the address claimed in the frame and may be spoofed.{RESET}\n")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    scr = _ThreatMonitorScreen(state, mon, iface, pin)
    scr.run()                                 # flicker-free live capture on the engine
    # honest post-run summary from the real accumulator
    D = scr.data()
    print("\n" + _line())
    if D["err"]:
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No detection verdict is possible until the capture succeeds.{RESET}")
    elif D["total"]:
        print(f"  {C('bad')}summary: {D['total']} captured frames · "
              f"{D['sources']} claimed source(s) · {D['nflows']} source→target flow(s).{RESET}")
        for f in D["flows"]:
            ap = f" on AP/BSSID {f['bssid']}" if f["bssid"] else ""
            print(f"    {f['n']}×  {f['src']} → {f['dst']}{ap}")
    else:
        qualification = f"on pinned channel {pin}" if pin else "during best-effort channel hopping"
        if D["beacons"]:
            print(f"  {C('ok')}No deauth/disassoc frames captured {qualification}.{RESET}")
            print(f"  {C('dim')}Radio sanity: {D['beacons']} AP beacons received, so capture was active.{RESET}")
        else:
            print(f"  {C('warn')}No deauth frames and no AP beacons were captured.{RESET}")
            print(f"  {C('dim')}That is not an all-clear; check monitor mode, range, and channel.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# ARP-SPOOF / MITM detector (passive, on the wired/LAN segment)
# ---------------------------------------------------------------------------
def do_arp_watch(state):
    clear(); banner()
    _bar("ARP-SPOOF / MITM DETECTOR", "is someone intercepting you?", accent="bad")
    caps = state["caps"]
    if not caps.get("root"):
        print(f"\n  {C('warn')}Needs root to sniff ARP. run: sudo python3 ~/CLAUDE/aegis.py{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    dev = caps.get("route_dev") or ""
    gw = caps.get("gw", "")
    secs = 20
    print(f"\n  watching ARP on {dev} live for {secs}s  (+ extends · q stops early) — looking")
    print("  for one IP claimed by multiple MACs (the signature of ARP spoofing / a MITM).\n")
    scr = _ArpWatchScreen(state, dev, secs, gw)
    scr.run()                                 # flicker-free live ARP capture on the engine
    _arp_watch_summary(state, scr.data(), gw)
    ask(f"\n{C('dim')}enter…{RESET}")


def _arp_watch_summary(state, D, gw):
    """Honest post-run verdict for the ARP-spoof / MITM detector."""
    print(_line())
    if not D:
        print(f"  {C('warn')}watch ended before any capture window ran.{RESET}"); return
    if D.get("err"):
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No verdict is possible until tshark can capture.{RESET}")
        return
    conflicts = D.get("conflicts", [])
    if conflicts:
        print(f"  {C('bad')}⚠ ARP CONFLICT — possible spoofing / MITM:{RESET}")
        for r in conflicts:
            star = "  ← YOUR GATEWAY" if r["gw"] else ""
            print(f"    {C('hi')}{r['ip']}{RESET}{C('bad')}{star}{RESET} claimed by {len(r['macs'])} MACs:")
            for mc in r["macs"]:
                print(f"        {mc}  {C('dim')}{oui_vendor(mc) or '?'}{RESET}")
            _log_attack(state, "arp", target=r["ip"],
                        detail=f"{len(r['macs'])} MACs claim {r['ip']}" + (" (gateway)" if r["gw"] else ""))
        print(f"\n  {C('bad')}If your gateway IP shows 2 MACs, someone may be intercepting your")
        print(f"  traffic. Defense: static ARP for the gateway, or use your VPN.{RESET}")
    else:
        print(f"  {C('ok')}No ARP conflicts — no sign of ARP spoofing in this window "
              f"({D.get('hosts', 0)} hosts seen).{RESET}")


# ---------------------------------------------------------------------------
# PROBE-REQUEST LEAK — are your devices shouting saved network names?
# ---------------------------------------------------------------------------
def do_probe_leak(state):
    clear(); banner()
    _bar("PROBE-REQUEST LEAK CHECK", "are you broadcasting where you've been?", accent="warn")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    iface = _pick_wifi(state, wifis)
    secs = 20
    print(f"\n  listening {secs}s for probe requests. Devices that name specific saved")
    print("  networks leak where you've been (home/work/cafe) — trackable.\n")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    leaks = {}
    try:
        rc, o, e = run(["tshark", "-i", mon, "-a", f"duration:{secs}",
                        "-Y", "wlan.fc.type_subtype==0x04 && wlan.ssid!=\"\"",
                        "-T", "fields", "-e", "wlan.sa", "-e", "wlan.ssid"], timeout=secs + 15)
        for line in o.splitlines():
            parts = (line.split("\t") + ["", ""])[:2]
            sa, ssid = parts[0].strip(), parts[1].strip()
            if sa and ssid:
                leaks.setdefault(sa, set()).add(ssid)
    finally:
        _stop_monitor(iface)
    print(_line())
    if leaks:
        print(f"  {C('warn')}Devices leaking saved-network names (directed probes):{RESET}")
        for sa, ssids in sorted(leaks.items(), key=lambda x: -len(x[1])):
            vend = oui_vendor(sa) if not is_randomized_mac(sa) else "randomized"
            print(f"    {C('hi')}{sa}{RESET} {C('dim')}[{vend}]{RESET} → "
                  f"{C('txt')}{', '.join(list(ssids)[:6])}{RESET}")
        print(f"\n  {C('ok')}defense: 'forget' networks you don't need; modern phones randomize")
        print(f"  probes — a device naming specific SSIDs is trackable to those places.{RESET}")
        print(f"  {C('dim')}(randomized source MACs above are the GOOD case.){RESET}")
    else:
        print(f"  {C('ok')}No directed probe-request leaks seen this window.{RESET}")
    real_leakers = [sa for sa in leaks if not is_randomized_mac(sa)]
    if real_leakers:
        _wifi_footer("MED", f"{len(real_leakers)} device(s) with a real MAC naming saved SSIDs — trackable to those places. Forget old networks; randomize your own MAC ([6]).", "Airspace recon")
    else:
        _wifi_footer("OK", "no hardware-MAC devices broadcasting saved SSIDs — a passive sweep learns little.", "Airspace recon")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# AUDIT HISTORY / DIFF — track your posture over time
# ---------------------------------------------------------------------------
def _history_file(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "score_history.json")


def _load_history(state):
    try:
        with open(_history_file(state)) as f:
            h = json.load(f)
            return h if isinstance(h, list) else []
    except Exception:
        return []


def record_history(state, sc, grouped=None):
    try:
        hist = _load_history(state)
        entry = dict(ts=datetime.now().isoformat(timespec="seconds"),
                     grade=sc["grade"], score=sc["score"],
                     highs=sc["highs"], meds=sc["meds"], lows=sc["lows"])
        if grouped is not None:                      # per-area points for deltas
            entry["areas"] = {t: _area_points(fs) for t, fs in grouped}
        hist.append(entry)
        hist = hist[-50:]
        with open(_history_file(state), "w") as f:
            json.dump(hist, f, indent=2)
    except Exception:
        pass


def _print_audit_delta(state, grouped, sc):
    """Show how this run compares to the previous recorded one: overall score +
    grade trend, and which areas improved or regressed. Lower score = safer, so
    a falling score is an improvement."""
    hist = _load_history(state)
    prev = hist[-1] if hist else None          # called BEFORE record_history, so this is the prior run
    if not prev:
        print(f"  {C('dim')}first recorded audit — no previous run to compare.{RESET}")
        return
    ds = sc["score"] - prev.get("score", sc["score"])
    if ds < 0:
        tag = f"{C('ok')}▼ improved {(-ds)} pts safer{RESET}"
    elif ds > 0:
        tag = f"{C('bad')}▲ worse by {ds} pts{RESET}"
    else:
        tag = f"{C('dim')}→ unchanged{RESET}"
    pg = prev.get("grade", "?")
    gtag = "" if pg == sc["grade"] else f"  {C('dim')}(grade {pg} → {sc['grade']}){RESET}"
    print(f"  {C('hi')}vs last run:{RESET} {tag}{gtag}")
    prev_areas = prev.get("areas") or {}
    if prev_areas:
        cur = {t: _area_points(fs) for t, fs in grouped}
        improved = sorted(((prev_areas.get(t, 0) - cur[t], t) for t in cur
                           if cur[t] < prev_areas.get(t, 0)), reverse=True)
        worsened = sorted(((cur[t] - prev_areas.get(t, 0), t) for t in cur
                           if cur[t] > prev_areas.get(t, 0)), reverse=True)
        for d, t in worsened[:3]:
            print(f"    {C('bad')}▲ {t} +{d}{RESET}")
        for d, t in improved[:3]:
            print(f"    {C('ok')}▼ {t} -{d}{RESET}")


def do_history(state):
    clear(); banner()
    _bar("POSTURE HISTORY", "are you getting safer?", accent="ok")
    hist = []
    try:
        with open(_history_file(state)) as f:
            hist = json.load(f)
    except Exception:
        pass
    if not hist:
        print(f"\n  {C('dim')}No history yet — run a Full OPSEC audit to start tracking.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    print()
    for h in hist[-15:]:
        gcol = C("ok") if h["grade"].startswith("A") else C("warn") if h["grade"] in ("B", "C") else C("bad")
        print(f"  {C('dim')}{h['ts']}{RESET}  {gcol}{h['grade']:<2}{RESET}  "
              f"{C('dim')}score {h['score']:>3}  "
              f"{C('bad')}{h['highs']}H {C('warn')}{h['meds']}M {C('pu')}{h['lows']}L{RESET}")
    # score-trend sparkline — lower score is safer, so taller bar = safer
    scores = [h["score"] for h in hist[-40:] if isinstance(h.get("score"), (int, float))]
    if len(scores) >= 2:
        blocks = "▁▂▃▄▅▆▇█"
        lo, hi = min(scores), max(scores)
        rng = (hi - lo) or 1
        spark = "".join(blocks[int((hi - v) / rng * (len(blocks) - 1))] for v in scores)
        best = min(scores)
        print(f"\n  {C('cy')}trend{RESET} {C('dim')}(taller = safer){RESET}  {C('ok')}{spark}{RESET}")
        print(f"  {C('dim')}best score {best} · current {scores[-1]} · "
              f"{len(scores)} audits tracked{RESET}")
    if len(hist) >= 2:
        d = hist[-1]["score"] - hist[-2]["score"]
        if d < 0:
            print(f"\n  {C('ok')}▼ improved by {abs(d)} points since last audit.{RESET}")
        elif d > 0:
            print(f"\n  {C('bad')}▲ worse by {d} points since last audit.{RESET}")
        else:
            print(f"\n  {C('dim')}no change since last audit.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# LIVE DASHBOARD — auto-refreshing posture + threat glance (read-only)
# ---------------------------------------------------------------------------
def _quick_grade(caps, live=False):
    """Grade + flat findings. live=True skips the audits too slow for a timed
    refresh loop (checkupdates ≈25s, the SUID-find disk sweep) so a live
    dashboard never stalls on them; the full audit still runs everything."""
    flat = []
    for _, fn in ALL_AUDITS:
        if live and fn.__name__ in _LIVE_SNAPSHOT_SKIP:
            continue
        try:
            flat += fn(caps)
        except Exception:
            pass
    if live:
        # include the slow audits from cache so the live grade stays accurate
        # without re-running them on every refresh
        for fs in _slow_findings_by(caps).values():
            flat += fs
    return scorecard(flat), flat


def _dashboard_collect(state):
    """Gather the whole live posture as plain data (no drawing), off the UI
    thread. live=True skips the slow audits so the refresh never stalls; every
    value is read live — nothing is assumed or faked."""
    caps = probe_capabilities()
    state["caps"] = caps
    sc, flat = _quick_grade(caps, live=True)
    bars = {"A": 1, "A-": 2, "B": 4, "C": 6, "D": 8, "F": 10}.get(sc["grade"], 5)
    tracked = trackable_interfaces(caps)
    exposed = any(not is_randomized_mac(i["mac"]) for i in tracked if i["mac"])
    mac = ("exposed", "bad") if exposed else (("randomized", "ok") if tracked
                                              else ("no physical NIC", "dim"))
    bt = caps.get("bt")
    bt_off = bool(bt) and bt.get("powered", "").lower() != "yes"
    fw = os.path.exists(_lockdown_file(state))
    worst = sorted([f for f in flat if f["sev"] in ("HIGH", "MED")],
                   key=lambda f: -SEV_WEIGHT.get(f["sev"], 0))
    worst_t = (worst[0]["title"], worst[0]["sev"]) if worst else None
    lan_n = None
    try:
        with open(_snapshot_path(state)) as f:
            lan_n = len(json.load(f))
    except Exception as e:
        _dbg(f"dashboard lan: {e}")
    net = []
    try:
        conns = _parse_connections()
        wan = [c for c in conns if c["kind"] == "wan"]
        base = _load_conn_baseline(state)
        cleart = sum(1 for c in wan if c["rport"] in _CLEARTEXT)
        c2 = sum(1 for c in wan if c["rport"] in _SUSP_PORTS)
        newc = 0
        if base:
            for c in wan:
                nm = resolve_host(ip=c["rip"], lan=False, deep=False)["label"]
                rid = nm or (c["rip"].rsplit(".", 1)[0] if "." in c["rip"]
                             else ":".join(c["rip"].split(":")[:4]))
                if f"{c['proc']}|{rid}" not in base:
                    newc += 1
        net.append((f"{len(wan)} out", "ok"))
        if c2:
            net.append((f"☠ {c2} C2-port", "bad"))
        if cleart:
            net.append((f"⚠ {cleart} cleartext", "bad"))
        if newc:
            net.append((f"◆ {newc} new", "warn"))
    except Exception as e:
        _dbg(f"dashboard net: {e}")
    attacks = 0
    try:
        with open(_attacklog_path(state)) as f:
            attacks = sum(1 for ln in f if ln.strip())
    except Exception as e:
        _dbg(f"dashboard attacks: {e}")
    return dict(grade=sc["grade"], H=sc["highs"], M=sc["meds"], L=sc["lows"],
                bars=bars, mac=mac, bt=("off" if bt_off else "on",
                "ok" if bt_off else "warn"), fw=fw, worst=worst_t, lan=lan_n,
                net=net, attacks=attacks)


def _dashboard_print_once(D=None):
    """Honest single-pass text render for non-interactive / piped use."""
    if not D:
        return
    banner()
    gcol = C("ok") if str(D["grade"]).startswith("A") else C("warn") if D["grade"] in ("B", "C") else C("bad")
    meter = C("ok") + "█" * (10 - D["bars"]) + gcol + "█" * D["bars"] + RESET
    _bar("LIVE DASHBOARD", "one-shot (non-interactive)", accent="ok")
    print(f"\n  OPSEC   {meter}  {gcol}{BOLD}{D['grade']}{RESET}   "
          f"{C('bad')}{D['H']}H {C('warn')}{D['M']}M {C('pu')}{D['L']}L{RESET}")
    tc = {"ok": C("ok"), "warn": C("warn"), "bad": C("bad"), "dim": C("dim")}
    print(f"  MAC     {tc[D['mac'][1]]}{D['mac'][0]}{RESET}    "
          f"BT {tc[D['bt'][1]]}{D['bt'][0]}{RESET}    "
          f"{C('ok')+'🛡 locked' if D['fw'] else C('dim')+'no lockdown'}{RESET}")
    if D["worst"]:
        print(f"  TOP     {sev_col(D['worst'][1])}{D['worst'][0]}{RESET}")
    if D["lan"] is not None:
        print(f"  LAN     {D['lan']} known hosts")
    if D["net"]:
        print("  NET     " + f"{C('dim')} · {RESET}".join(
            f"{tc.get(t, '')}{txt}{RESET}" for txt, t in D["net"]))
    if D["attacks"]:
        print(f"  ATTACKS {C('bad')}{D['attacks']} logged{RESET}")
    print(_line())


def do_dashboard(state):
    if not _TTY:
        _dashboard_print_once(_dashboard_collect(state))
        return
    scr = _DashboardScreen(state)
    scr.run()
    if scr.jump:                             # one-key jump to another screen
        scr.jump(state)


# ---------------------------------------------------------------------------
# ROGUE-DHCP detector (passive; two DHCP servers == attacker)
# ---------------------------------------------------------------------------
def do_dhcp_watch(state):
    clear(); banner()
    _bar("ROGUE-DHCP DETECTOR", "is a fake router handing out leases?", accent="bad")
    caps = state["caps"]
    if not caps.get("root"):
        print(f"\n  {C('warn')}needs root to sniff DHCP. run: sudo python3 ~/CLAUDE/aegis.py{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    dev = caps.get("route_dev") or ""
    gw = caps.get("gw", "")
    secs = 30
    print(f"\n  watching {dev} live for {secs}s  (+ extends · q stops early) for DHCP offers")
    print("  (sending a renew in another terminal speeds this up). Two servers = poisoning.\n")
    scr = _DhcpWatchScreen(state, dev, secs, gw)
    scr.run()                                 # flicker-free live DHCP capture on the engine
    _dhcp_watch_summary(state, scr.data(), gw)
    ask(f"\n{C('dim')}enter…{RESET}")


def _dhcp_watch_summary(state, D, gw):
    """Honest post-run verdict for the rogue-DHCP detector."""
    print(_line())
    if not D:
        print(f"  {C('warn')}watch ended before any capture window ran.{RESET}"); return
    if D.get("err"):
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No verdict is possible until tshark can capture.{RESET}")
        return
    servers = D.get("servers", [])
    if len(servers) > 1:
        print(f"  {C('bad')}⚠ {len(servers)} DHCP servers answered — possible rogue DHCP / MITM:{RESET}")
        for s in servers:
            star = "  ← your real gateway" if s["gw"] else f"  {C('bad')}← UNEXPECTED{RESET}"
            print(f"    server {C('hi')}{s['sid']}{RESET}{star}  mac {', '.join(s['macs'])}")
            if not s["gw"]:
                _log_attack(state, "dhcp", src=(s["macs"][0] if s["macs"] else ""),
                            detail=f"unexpected DHCP server {s['sid']}")
        print(f"\n  {C('ok')}defense: find/disable the rogue; use static IP or DHCP snooping.{RESET}")
    elif servers:
        print(f"  {C('ok')}Single DHCP server ({servers[0]['sid']}) — normal.{RESET}")
    else:
        print(f"  {C('dim')}No DHCP traffic captured — trigger a lease renewal and retry.{RESET}")


# ---------------------------------------------------------------------------
# BEACON-FLOOD detector (fake-AP swarm / mdk3-style)
# ---------------------------------------------------------------------------
def do_beacon_flood(state):
    clear(); banner()
    _bar("BEACON-FLOOD DETECTOR", "fake-AP swarm nearby?", accent="bad")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    iface = _pick_wifi(state, wifis)
    secs = int(state["settings"].get("wifi_watch_secs", 25))
    print(f"\n  live monitor + scan {iface} for {secs}s  (+ extends · q stops early),")
    print("  counting unique APs as they appear. A sudden swarm of dozens of new")
    print("  SSIDs is a beacon-flood (noise, often to mask another attack).\n")
    pin = _ask_pin_channel(iface)
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    scr = _BeaconFloodScreen(state, mon, iface, pin, secs)
    scr.run()                                 # flicker-free live airspace count on the engine
    _beacon_flood_summary(state, scr.data(), secs)
    ask(f"\n{C('dim')}enter…{RESET}")


def _beacon_flood_summary(state, D, secs):
    """Honest post-run verdict for the beacon-flood detector."""
    print(_line())
    if not D:
        print(f"  {C('warn')}scan ended before any window ran.{RESET}"); return
    if D.get("err"):
        print(f"  {C('bad')}scan failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No verdict is possible until airodump can scan.{RESET}")
        return
    el = max(1, int(D.get("elapsed", secs)))
    b, e = D.get("bssids", 0), D.get("essids", 0)
    peak = D.get("peak", 0)
    print(f"  saw {C('hi')}{b}{RESET} APs / {e} distinct SSIDs in {el}s "
          f"{C('dim')}(peak +{peak} new APs/s){RESET}.")
    if D.get("flood"):
        print(f"\n  {C('bad')}⚠ unusually high AP count — possible beacon flood / fake-AP swarm.{RESET}")
        print(f"  {C('ok')}defense: it's usually noise to mask another attack — also run the")
        print(f"  threat monitor and rogue-AP scan to see what it's hiding.{RESET}")
    else:
        print(f"  {C('ok')}Normal AP density — no beacon flood detected.{RESET}")


# ---------------------------------------------------------------------------
# AUDIT MY OWN HANDSHAKE — LANCUT synergy (offline, no root)
# ---------------------------------------------------------------------------
COMMON_WIFI_PW = [
    "password", "12345678", "123456789", "1234567890", "qwerty123", "password1",
    "admin123", "welcome1", "letmein123", "iloveyou", "sunshine", "princess1",
    "football", "baseball", "superman", "trustno1", "changeme", "passw0rd",
    "qwertyuiop", "1q2w3e4r", "zxcvbnm1", "abcd1234", "test1234", "guest1234",
    "internet", "wireless", "linksys1", "netgear1", "homewifi1", "mypassword",
    "whatever1", "freedom1", "corvette1", "starwars1", "computer1", "michael1",
]


def do_handshake_audit(state):
    clear(); banner()
    _bar("AUDIT MY OWN HANDSHAKE", "could LANCUT crack your wifi password?", accent="warn")
    if not have("aircrack-ng"):
        print(f"\n  {C('bad')}aircrack-ng not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    print("\n  Point AEGIS at a capture of YOUR network (e.g. a .cap LANCUT made) and it")
    print("  tests whether your passphrase falls to a quick common-password list —")
    print("  the fastest real-world attack.\n")
    cap = ask(f"  path to your .cap/.pcap ({state['settings'].get('workdir')}): ").strip()
    cap = os.path.expanduser(cap)
    if not cap or not os.path.isfile(cap):
        print(f"  {C('warn')}file not found.{RESET}"); ask("enter…"); return
    bssid = ask("  your AP BSSID (from the capture / LANCUT), or blank: ").strip()
    wl = os.path.join(state["settings"]["workdir"], "aegis_common_pw.txt")
    try:
        with open(wl, "w") as f:
            f.write("\n".join(COMMON_WIFI_PW) + "\n")
    except Exception:
        pass
    print(f"\n  {C('dim')}testing {len(COMMON_WIFI_PW)} common passphrases against the handshake…{RESET}")
    cmd = ["aircrack-ng", "-w", wl]
    if re.match(r"[0-9A-Fa-f:]{17}", bssid):
        cmd += ["-b", bssid]
    cmd += [cap]
    rc, o, e = run(cmd, timeout=120)
    print(_line())
    m = re.search(r"KEY FOUND!\s*\[\s*(.+?)\s*\]", o)
    if m:
        print(f"  {C('bad')}{BOLD}⚠ WEAK — your passphrase was cracked instantly: {m.group(1)}{RESET}")
        print(f"  {C('ok')}fix NOW: set a long random passphrase (4+ random words), enable WPA3.{RESET}")
        notify(state, "⚠ AEGIS: weak WiFi password", "your passphrase is in a common list", urgent=True)
        _wifi_footer("HIGH", "your own handshake fell to a common-password list — LANCUT's crack would too. Change it today.", "Password cracking")
    elif "Passphrase not in dictionary" in o or "KEY NOT FOUND" in o:
        print(f"  {C('ok')}✓ Not in the common-password list — good start.{RESET}")
        print(f"  {C('dim')}For a thorough test, re-run with a big wordlist in LANCUT. A strong")
        print(f"  passphrase + WPA3/PMF is the real defense.{RESET}")
        _wifi_footer("LOW", "survived the common list — not proof of strength. A long random key + WPA3 is the real defense.", "Password cracking")
    elif "No valid WPA handshakes" in o or "no networks" in o.lower():
        print(f"  {C('warn')}No usable WPA handshake in that file for the given BSSID.{RESET}")
        print(f"  {C('dim')}Make sure it's a capture WITH a 4-way handshake (verify in LANCUT).{RESET}")
        _wifi_footer("INFO", "no usable handshake in that file — nothing to grade. Re-capture with a 4-way handshake.", "Password cracking")
    else:
        print(f"  {C('dim')}aircrack output inconclusive — try specifying the BSSID.{RESET}")
        _wifi_footer("INFO", "inconclusive aircrack output — try specifying the BSSID.", "Password cracking")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# DEVICE DOSSIER — everything AEGIS knows about one host
# ---------------------------------------------------------------------------
def do_beacon_monitor(state):
    """Watch for C2 'heartbeat' beaconing — a process opening repeated SEPARATE
    connections to the same remote at a steady cadence over a window. Honest
    heuristic: counts distinct local ports (= distinct connections) per
    process↔remote, and the regularity of when they appear."""
    window = int(state["settings"].get("beacon_window_secs", 90))
    clear(); banner()
    _bar("BEACON MONITOR", f"watching {window}s for C2 heartbeat · q=stop early", accent="pu")
    print(f"\n  {C('dim')}sampling outbound connections live — a beacon = same process")
    print(f"  reconnecting to the same host on a steady beat.{RESET}")
    if not _TTY:
        print("non-interactive: live monitor not run."); return
    scr = _BeaconMonitorScreen(state, window)
    scr.run()                                 # flicker-free live sampling on the engine
    _beacon_monitor_summary(state, scr.data())
    ask(f"\n{C('dim')}enter…{RESET}")


def _beacon_candidates(seen, collected):
    """Shared beacon-pattern scorer: a beacon must RECUR over time with FRESH
    connections, not merely hold many parallel sockets at once (normal CDN
    behaviour). Returns (score, reconnects, ticks, recur, entry) worst-first."""
    cand = []
    for e in (seen or {}).values():
        reconnects = len(e["newports"])             # fresh connections over the window
        ticks = len(set(i for i, _ in e["newports"]))  # distinct samples a new conn appeared
        recur = len(e["idxs"])
        is_beacon = (ticks >= max(3, collected // 2) and reconnects >= 3)
        if is_beacon or e["port"] in _SUSP_PORTS:
            cand.append((reconnects + ticks, reconnects, ticks, recur, e))
    cand.sort(key=lambda x: -x[0])
    return cand


def _beacon_monitor_summary(state, D):
    """Honest post-run verdict for the C2 beacon monitor."""
    print("\n")
    if not D:
        print(f"  {C('warn')}beacon monitor ended before sampling.{RESET}"); return
    collected = D.get("collected", 0)
    if collected < 3:
        print(f"  {C('warn')}inconclusive — only {collected} sample(s) collected.{RESET}")
        print(f"  {C('dim')}let it run the full window (don't press q) to judge a beat.{RESET}")
        return
    cands = D.get("cands", [])
    if not cands:
        print(f"  {C('ok')}no beaconing pattern — nothing re-pinged one host on a steady beat.{RESET}")
        print(f"  {C('dim')}({D.get('hosts', 0)} remote hosts seen; persistent single "
              f"connections are normal.){RESET}")
        return
    print(f"  {C('warn')}{len(cands)} possible beacon pattern(s){RESET} "
          f"{C('dim')}(repeated fresh connections to one host){RESET}\n")
    for c in cands[:8]:
        tag = (C("bad") + "☠ C2 PORT" + RESET) if c["susp"] else ""
        print(f"  {C('warn')}{c['proc']:<16}{RESET} → {C('txt')}{c['host']}{RESET}"
              f"{C('dim')}:{c['port']}{RESET}  {tag}")
        print(f"    {C('dim')}{c['reconnects']} fresh connection(s) across {c['ticks']}/{collected} "
              f"samples — steady re-contact{RESET}")
    print(f"\n  {C('dim')}note: a steady heartbeat to an unknown host is a classic implant "
          f"signature. A browser/updater polling a CDN can look similar — judge the host.{RESET}")


def _split_hostport(hp):
    """'[v6]:port', 'v4:port', 'name%iface:port' -> (host, port)."""
    hp = (hp or "").strip()
    if hp.startswith("["):
        m = re.match(r"\[(.+)\]:([0-9a-zA-Z*]+)$", hp)
        if m:
            return m.group(1), m.group(2)
    if ":" in hp:
        host, _, port = hp.rpartition(":")
        return host.split("%")[0], port
    return hp, ""


_CLEARTEXT = {"80": "HTTP", "23": "telnet", "21": "FTP", "143": "IMAP",
              "110": "POP3", "25": "SMTP", "20": "FTP-data", "119": "NNTP",
              "514": "syslog", "161": "SNMP", "8080": "HTTP-alt"}
_PORT_NOTE = {"443": "https", "853": "DoT", "22": "ssh", "993": "imaps",
              "995": "pop3s", "3306": "mysql", "5432": "postgres",
              "27036": "steam", "51820": "wireguard", "41641": "tailscale"}


_SUSP_PORTS = {"4444": "Metasploit/meterpreter default", "4445": "backdoor",
               "1337": "common backdoor", "31337": "elite backdoor",
               "6667": "IRC (classic C2)", "6697": "IRC-TLS (C2)",
               "9001": "Tor relay", "9030": "Tor dir", "9050": "Tor SOCKS",
               "5555": "Android adb (remote)", "2323": "telnet-alt (IoT worm)",
               "12345": "NetBus", "54321": "backdoor"}


def _conn_baseline_path(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT),
                        "conn_baseline.json")


def _load_conn_baseline(state):
    try:
        with open(_conn_baseline_path(state)) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_conn_baseline(state, base):
    try:
        os.makedirs(os.path.dirname(_conn_baseline_path(state)), exist_ok=True)
        with open(_conn_baseline_path(state), "w") as f:
            json.dump(base, f)
    except Exception:
        pass


def _parse_connections():
    """Live established TCP/UDP connections with owning process (ss -tunp)."""
    rc, o, _ = run(["ss", "-tunp", "state", "established"], timeout=10)
    conns = []
    for line in o.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] == "Netid":
            continue
        netid = parts[0]
        # local is parts[-3] region varies; peer is the field before Process
        # layout: Netid Recv-Q Send-Q Local Peer [Process]
        local, peer = parts[3], parts[4]
        proc, pid = "", ""
        m = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
        if m:
            proc, pid = m.group(1), m.group(2)
        rip, rport = _split_hostport(peer)
        lip, lport = _split_hostport(local)
        conns.append(dict(netid=netid, lip=lip, lport=lport, rip=rip,
                          rport=rport, proc=proc or "?", pid=pid,
                          kind=_ip_kind(rip)))
    return conns


def _connections_collect(state):
    """Who YOUR machine is talking to, as data (off the UI thread). Learns a
    baseline on `state` so first-seen phone-homes + C2 ports stand out, and
    fires one notification per new/suspicious pair. All live, nothing faked."""
    baseline = state.get("_conn_baseline")
    if baseline is None:
        baseline = _load_conn_baseline(state) or {}    # tolerate a null/empty file
        state["_conn_baseline"] = baseline
        state["_conn_firstrun"] = not baseline
        state["_conn_notified"] = set()
    first_run = state.get("_conn_firstrun", False)
    notified = state["_conn_notified"]
    conns = _parse_connections()
    wan = [c for c in conns if c["kind"] == "wan"]
    lan = [c for c in conns if c["kind"] == "lan"]
    loop = [c for c in conns if c["kind"] == "loopback"]
    rows, susphits, newhits, ncle = [], [], [], 0
    for c in wan:
        nm = resolve_host(ip=c["rip"], lan=False, deep=False)["label"]
        port = c["rport"]; who = nm or c["rip"]
        rid = nm or (c["rip"].rsplit(".", 1)[0] if "." in c["rip"]
                     else ":".join(c["rip"].split(":")[:4]))
        bkey = f"{c['proc']}|{rid}"
        is_new = bkey not in baseline
        baseline.setdefault(bkey, datetime.now().isoformat(timespec="seconds"))
        tag, sev = ("", "dim"), 0
        if port in _SUSP_PORTS:
            tag, sev = (f"☠ {_SUSP_PORTS[port]}", "bad"), 3
            susphits.append((c["proc"], who, port))
        elif port in _CLEARTEXT:
            tag, sev = (f"⚠ {_CLEARTEXT[port]} CLEARTEXT", "bad"), 2; ncle += 1
        elif port in _PORT_NOTE:
            tag = (_PORT_NOTE[port], "dim")
        new = False
        if is_new and not first_run:
            new = True; sev = max(sev, 1)
            newhits.append((c["proc"], nm or c["rip"], port))
        if who == c["rip"] and c["rip"].count(":") >= 2:
            who = f"[{c['rip']}]"
        rows.append(dict(proc=c["proc"], who=who, ip=c["rip"], port=port,
                         tag=tag, new=new, sev=sev))
    rows.sort(key=lambda r: (-r["sev"], r["proc"]))        # worst first, sticky
    for pr, wh, po in susphits:
        if (pr, po) not in notified:
            notify(state, "☠ AEGIS: suspicious connection",
                   f"{pr} → {wh}:{po} ({_SUSP_PORTS.get(po,'')})", urgent=True)
            notified.add((pr, po))
            _log_attack(state, "c2", src=pr, target=f"{wh}:{po}",   # unified threat log
                        detail=f"{_SUSP_PORTS.get(po,'suspicious')} port — outbound C2/backdoor")
    for pr, wh, po in newhits:
        if (pr, wh) not in notified:
            notify(state, "◆ AEGIS: new outbound connection", f"{pr} → {wh}:{po}")
            notified.add((pr, wh))
    lanrows = []
    for c in sorted(lan, key=lambda x: x["rip"]):
        nm = resolve_host(ip=c["rip"], lan=True, deep=False)["label"]
        who = nm or c["rip"]
        if who == c["rip"] and c["rip"].count(":") >= 2:
            who = f"[{c['rip']}]"
        lanrows.append((c["proc"], who, c["rport"]))
    _save_conn_baseline(state, baseline)
    if first_run:
        state["_conn_firstrun"] = False
    return dict(rows=rows, lan=lanrows, loop=len(loop), wan=len(wan),
                susp=susphits, new=newhits, cleartext=ncle, first_run=first_run,
                baseline_n=len(baseline))


def _connections_print_once(D=None):
    """Honest single-pass text render for non-interactive use."""
    if not D:
        return
    banner()
    _bar("CONNECTION MAP", "one-shot (non-interactive)", accent="cy")
    print(f"\n  {C('hi')}↗ OUTBOUND / EXTERNAL{RESET} {C('dim')}({D['wan']} WAN){RESET}")
    if not D["rows"]:
        print(f"    {C('dim')}nothing talking to the internet right now.{RESET}")
    tc = {"ok": C("ok"), "warn": C("warn"), "bad": C("bad"), "dim": C("dim")}
    for r in D["rows"]:
        flag = f" {C('warn')}◆NEW{RESET}" if r["new"] else ""
        tg = f"  {tc.get(r['tag'][1], '')}{r['tag'][0]}{RESET}" if r["tag"][0] else ""
        print(f"    {C('ok')}{r['proc'][:16]:<16}{RESET} → {r['who']}:{r['port']}{flag}{tg}")
    if D["lan"]:
        print(f"\n  {C('hi')}⇄ LOCAL NETWORK{RESET} {C('dim')}({len(D['lan'])}){RESET}")
        for proc, who, port in D["lan"]:
            print(f"    {C('ok')}{proc[:16]:<16}{RESET} ⇄ {who}:{port}")
    print(_line())
    tail = f"{D['wan']} external · {len(D['lan'])} LAN · {D['loop']} local"
    if D["cleartext"]:
        tail = f"{C('bad')}⚠ {D['cleartext']} CLEARTEXT{RESET} · " + tail
    print("  " + tail)


def do_connections(state):
    if not _TTY:
        _connections_print_once(_connections_collect(state))
        return
    scr = _ConnectionsScreen(state)
    scr.run()
    if scr.jump:
        scr.jump(state)


# ---------------------------------------------------------------------------
# ATTACK LOG — persistent record of over-the-air attacks (who/when/target)
# ---------------------------------------------------------------------------
def _attacklog_path(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT),
                        "attacks.jsonl")


def _log_attack(state, kind, src="", src_vendor="", target="", bssid="",
                essid="", channel="", detail="", power=""):
    """Append one attribution record. Real events only — callers pass live data.
    power is optional radiotap dBm (approach-trend input) — omitted when unknown."""
    try:
        rec = dict(ts=datetime.now().isoformat(timespec="seconds"), kind=kind,
                   src=src, src_vendor=src_vendor, target=target, bssid=bssid,
                   essid=essid, channel=str(channel), detail=detail)
        if power not in ("", None):
            rec["power"] = str(power)
        os.makedirs(os.path.dirname(_attacklog_path(state)), exist_ok=True)
        with open(_attacklog_path(state), "a") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:
        pass


def do_attack_log(state):
    """Review every over-the-air attack AEGIS has recorded (who, when, target)."""
    clear(); banner()
    _bar("ATTACK LOG", "who attacked you, and when", accent="pu")
    path = _attacklog_path(state)
    recs = []
    try:
        with open(path) as f:
            for ln in f:
                ln = ln.strip()
                if ln:
                    recs.append(json.loads(ln))
    except Exception:
        pass
    if not recs:
        print(f"\n  {C('dim')}no attacks recorded yet.{RESET}")
        print(f"  {C('dim')}OMNIVIEW (0) and deauth-watch (x) log every hit here when run with sudo.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    # summarise by source
    bysrc = {}
    for r in recs:
        k = r.get("src") or "unknown"
        bysrc.setdefault(k, []).append(r)
    print(f"\n  {C('hi')}{len(recs)} event(s) from {len(bysrc)} source(s){RESET}  "
          f"{C('dim')}(newest last){RESET}\n")
    for r in recs[-25:]:
        when = r.get("ts", "")[5:16].replace("T", " ")
        src = r.get("src", "?")
        ven = f" {C('dim')}({r['src_vendor']}){RESET}" if r.get("src_vendor") else ""
        tgt = r.get("target", "")
        ess = f" on {C('cy')}{r['essid']}{RESET}" if r.get("essid") else ""
        ch = f" ch{r['channel']}" if r.get("channel") else ""
        print(f"  {C('dim')}{when}{RESET}  {sev_col('HIGH')}{r.get('kind','?'):<12}{RESET} "
              f"{C('bad')}{src}{RESET}{ven} → {C('warn')}{tgt or 'broadcast'}{RESET}{ess}{C('dim')}{ch}{RESET}")
    # repeat offenders
    repeat = sorted(((len(v), k) for k, v in bysrc.items() if len(v) > 1), reverse=True)
    if repeat:
        print(f"\n  {C('hi')}repeat attackers:{RESET}")
        for n, k in repeat[:6]:
            ven = resolve_host(mac=k)["vendor"] if re.match(r"[0-9a-f:]{17}", k, re.I) else ""
            print(f"    {C('bad')}{n}×{RESET}  {k}  {C('dim')}{ven}{RESET}")
    print(f"\n  {C('dim')}log: {path}{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# KILL-CHAIN CORRELATION — fuse the separate detectors into one incident view
# ---------------------------------------------------------------------------
# AEGIS owns the matching offense tool (LANCUT), so it knows the exact multi-step
# playbooks an attacker runs. Each detector logs atomic events to attacks.jsonl;
# this engine clusters those events by shared entity + time and recognizes the
# whole attack chain — turning "a deauth here, an EAPOL burst there" into
# "someone is running the handshake-capture playbook against you RIGHT NOW."
# Honest by construction: it only ever reasons over events the detectors really
# logged, and it states its confidence rather than asserting certainty.

_AIR_KINDS = {"deauth", "disassoc", "eapol", "karma", "beacon", "beacon_flood",
              "probe", "rogue_ap", "evil_twin", "pmkid"}
_LAN_KINDS = {"arp", "dhcp"}
# host-side / physical threats now also feed the unified log + attacker intel
_HOST_KINDS = {"ssh_bruteforce", "c2", "exfil", "usb_insert", "ble_stalker", "canary_tripped"}

KILLCHAINS = [
    dict(id="handshake_capture", name="Handshake capture-to-crack",
         stages=["deauth", "eapol"],
         desc="Forced disconnects plus a 4-way-handshake burst = capturing your "
              "handshake to crack offline (LANCUT's deauth→capture→smartcrack).",
         defense="WPA3/SAE has no capturable PSK; PMF blocks the deauth; a long "
                 "random passphrase makes an offline crack hopeless."),
    dict(id="evil_twin", name="Evil-twin / MITM lure",
         stages=["karma", "deauth"],
         desc="A radio answering many SSIDs (or a cloned AP) plus deauths to push "
              "your device off the real AP and onto the fake one.",
         defense="Don't auto-join open networks; verify the BSSID; forget saved "
                 "open SSIDs; tunnel everything over your VPN."),
    dict(id="lan_mitm", name="LAN intercept (ARP/DHCP MITM)",
         stages=["arp", "dhcp"],
         desc="Your gateway claimed by two MACs and/or a second DHCP server = "
              "traffic interception on the wire.",
         defense="Static ARP for the gateway, DHCP snooping, or route over VPN."),
]


def _ev_epoch(e):
    try:
        return datetime.fromisoformat(e.get("ts", "")).timestamp()
    except Exception:
        return None


def _ev_domain(kind):
    if kind in _LAN_KINDS:
        return "lan"
    if kind in _AIR_KINDS:
        return "air"
    if kind in _HOST_KINDS:
        return "host"
    return "other"


def _load_attack_events(state):
    """Every recorded attack event, oldest-first, each with a parsed epoch."""
    out = []
    try:
        with open(_attacklog_path(state)) as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    e = json.loads(ln)
                except Exception:
                    continue
                t = _ev_epoch(e)
                if t is not None:
                    e["_t"] = t
                    out.append(e)
    except Exception:
        pass
    out.sort(key=lambda e: e["_t"])
    return out


def _bus_path():
    """Shared cross-panel activity bus (READ-ONLY here): real on-air actions
    self-reported by the offensive tool (LANCUT). NEVER an AEGIS detection — it
    is ground truth used only to score AEGIS's own detection coverage."""
    return os.path.join(os.path.expanduser("~/.local/share/wifi-arsenal"),
                        "activity.jsonl")


def _load_friendly_activity(limit_secs=None):
    """Self-reported offensive actions from the bus, oldest-first with epoch.
    Honest: these are claims by your own tool, not AEGIS observations."""
    out = []
    try:
        with open(_bus_path()) as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    e = json.loads(ln)
                except Exception:
                    continue
                t = _ev_epoch(e)
                if t is None:
                    continue
                e["_t"] = t
                out.append(e)
    except Exception:
        pass
    out.sort(key=lambda e: e["_t"])
    if limit_secs:
        cut = time.time() - float(limit_secs)
        out = [e for e in out if e["_t"] >= cut]
    return out


_COVER_MAP = (  # (substring in self-reported action, AEGIS event-kind substrings)
    ("deauth", ("deauth",)),
    ("beacon", ("beacon",)),
    ("pmkid", ("pmkid", "eapol")),
    ("handshake", ("eapol", "pmkid")),
    ("eapol", ("eapol",)),
    ("karma", ("karma",)),
    ("mana", ("karma",)),
    ("evil", ("karma", "rogue")),
)


def _coverage_expected(action):
    a = (action or "").lower()
    for sub, kinds in _COVER_MAP:
        if sub in a:
            return kinds
    return ()


def _coverage_match(ev_t, kinds, aegis_events, window=180):
    """Nearest AEGIS detection of a matching kind within +/- window of a
    self-reported action, or None."""
    best = None
    kinds = kinds or ()
    for e in (aegis_events or []):
        k = (e.get("kind") or "").lower()
        if not any(s in k for s in kinds):
            continue
        dt = abs(e.get("_t", 0) - ev_t)
        if dt <= window and (best is None or dt < best[0]):
            best = (dt, e)
    return best[1] if best else None


def _coverage_report(state, window=180):
    """Score AEGIS's own detections against ground truth (LANCUT's self-reported
    on-air actions). Reasons only over real logged events on both sides."""
    friendly = _load_friendly_activity()
    aegis = _load_attack_events(state)
    rows = []
    det = miss = nodet = 0
    for f in friendly:
        kinds = _coverage_expected(f.get("action"))
        if not kinds:
            status = "no-detector"; nodet += 1
        elif _coverage_match(f.get("_t", 0), kinds, aegis, window):
            status = "detected"; det += 1
        else:
            status = "missed"; miss += 1
        rows.append(dict(ts=f.get("ts", ""), action=f.get("action", "?"),
                         bssid=f.get("bssid", ""), channel=f.get("channel", ""),
                         status=status))
    scored = det + miss
    cover = (det / scored * 100.0) if scored else None
    return dict(rows=rows, friendly=len(friendly), aegis=len(aegis),
                detected=det, missed=miss, nodetector=nodet, coverage=cover,
                window=window)


_GAP_FIX = {
    "deauth": ("deauth watch", "m / threat monitor"),
    "beacon": ("beacon monitor", "bc / beacon-flood"),
    "pmkid": ("PMKID watch", "pk"),
    "eapol": ("handshake watch", "eapol watch"),
    "karma": ("karma watch", "karma"),
    "rogue": ("rogue-AP / evil-twin watch", "OMNIVIEW"),
}


def _coverage_gaps(rows):
    """From MISSED rows, suggest the detector (+ channel) that would have caught
    it, deduped by (detector, channel). Honest — only names real AEGIS screens."""
    seen, out = set(), []
    for row in (rows or []):
        if row.get("status") != "missed":
            continue
        for k in _coverage_expected(row.get("action")):
            fix = _GAP_FIX.get(k)
            if not fix:
                continue
            ch = row.get("channel") or ""
            key = (fix[0], ch)
            if key in seen:
                continue
            seen.add(key)
            where = f" pinned to ch {ch}" if ch else ""
            out.append(f"run {fix[0]}{where}  ({fix[1]})")
            break
    return out


def do_coverage_check(state):
    """Detection-coverage / range check: did AEGIS's on-air detectors catch what
    your OWN LANCUT tool reported transmitting? Reads the shared activity bus as
    ground truth. A MISS means no detector was listening then, not that one is
    broken. Honest — scores only real logged events on both sides."""
    r = _coverage_report(state)
    print(f"\n  {C('hi')}DETECTION COVERAGE{RESET}  "
          f"{C('dim')}(AEGIS detections vs your LANCUT's self-reported actions){RESET}\n")
    if r["friendly"] == 0:
        print(f"  {C('dim')}No self-reported offensive activity on the bus yet.{RESET}")
        print(f"  {C('dim')}Run a transmitting LANCUT attack (it mirrors to{RESET}")
        print(f"  {C('dim')}~/.local/share/wifi-arsenal/activity.jsonl), then check here.{RESET}")
        if _TTY:
            ask("enter…")
        return
    cov = r["coverage"]
    covs = f"{cov:.0f}%" if cov is not None else "—"
    print(f"  self-reported actions: {r['friendly']}   AEGIS events on file: {r['aegis']}")
    print(f"  {C('ok')}detected {r['detected']}{RESET} · "
          f"{C('bad')}missed {r['missed']}{RESET} · "
          f"{C('dim')}no AEGIS detector {r['nodetector']}{RESET}   "
          f"coverage {C('hi')}{covs}{RESET}\n")
    labels = {"detected": (C('ok'), "✓ DETECTED"),
              "missed": (C('bad'), "✗ MISSED  "),
              "no-detector": (C('dim'), "– no det. ")}
    for row in r["rows"][-20:]:
        col, lab = labels[row["status"]]
        tgt = f" {row['bssid']}" if row["bssid"] else ""
        ch = f" ch{row['channel']}" if row["channel"] else ""
        print(f"  {col}{lab}{RESET} {row['ts']}  {row['action']}{tgt}{ch}")
    gaps = _coverage_gaps(r["rows"])
    if gaps:
        print(f"\n  {C('hi')}CLOSE THE GAPS{RESET} "
              f"{C('dim')}(what would have caught the misses){RESET}")
        for g in gaps[:8]:
            print(f"   {C('warn')}→{RESET} {g}")
    print(f"\n  {C('warn')}A MISS only means no AEGIS detector was listening on that")
    print("  channel/time — not that detection is broken. Run OMNIVIEW or the")
    print(f"  relevant watch pinned to the attack channel for a true test.{RESET}")
    if _TTY:
        ask("enter…")


def correlate_attacks(events, window=600, co_window=180):
    """Cluster atomic attack events into incidents and recognize kill-chains.

    An event joins an open incident if it shares an entity (BSSID / attacker MAC /
    target) within `window` seconds, OR belongs to the same domain (air vs LAN)
    within the tighter `co_window` (a single attacker running a playbook hits the
    same airspace/segment even when the per-frame MAC differs or is spoofed).
    Returns incidents (unsorted) classified against KILLCHAINS."""
    incidents = []
    for e in (events or []):
        t = e.get("_t")
        if t is None:
            continue
        kind = e.get("kind", "")
        bssid = (e.get("bssid") or "").lower()
        src = (e.get("src") or "").lower()
        tgt = (e.get("target") or "").lower()
        dom = _ev_domain(kind)
        placed = None
        for inc in incidents:
            gap = t - inc["end"]
            shared = ((bssid and bssid in inc["bssids"]) or
                      (src and src in inc["srcs"]) or
                      (tgt and tgt in inc["tgts"]))
            same_dom = dom != "other" and dom in inc["domains"]
            if (shared and gap <= window) or (same_dom and gap <= co_window):
                placed = inc
                break
        if placed is None:
            placed = dict(events=[], start=t, end=t, bssids=set(), srcs=set(),
                          tgts=set(), kinds=set(), domains=set())
            incidents.append(placed)
        placed["events"].append(e)
        placed["end"] = max(placed["end"], t)
        placed["start"] = min(placed["start"], t)
        if bssid:
            placed["bssids"].add(bssid)
        if src:
            placed["srcs"].add(src)
        if tgt:
            placed["tgts"].add(tgt)
        placed["kinds"].add(kind)
        if dom != "other":
            placed["domains"].add(dom)
    return [_classify_incident(inc) for inc in incidents]


def _classify_incident(inc):
    if not inc:
        return dict(playbook=None, name="(empty)", verdict="SINGLE", severity="LOW",
                    confidence=0.0, stages_present=[], stages_total=[], kinds=[],
                    attackers=[], bssids=[], targets=[], essids=[], count=0,
                    start=0, end=0, timeline=[], desc="", defense="")
    kinds = inc["kinds"]
    best, best_present = None, []
    for pb in KILLCHAINS:
        present = [s for s in pb["stages"] if s in kinds]
        if len(present) > len(best_present):
            best, best_present = pb, present
    if best and len(best_present) == len(best["stages"]) and len(best["stages"]) >= 2:
        verdict, severity = "CONFIRMED", "HIGH"
        name, desc, defense = best["name"], best["desc"], best["defense"]
        stages_total = best["stages"]
        confidence = 1.0
    elif len([k for k in kinds if k]) >= 2:
        verdict, severity = "MULTI", "MED"
        name = (f"multi-stage activity ({best['name']}?)" if best and best_present
                else "multi-stage attack activity")
        desc = (best["desc"] if best else "Several attack types seen together.")
        defense = (best["defense"] if best else "Investigate the sources below.")
        stages_total = best["stages"] if best else sorted(k for k in kinds if k)
        confidence = round(len(best_present) / len(best["stages"]), 2) if best else 0.5
    else:
        only = next((k for k in kinds if k), "activity")
        verdict, severity = "SINGLE", "LOW"
        name = f"{only} event(s)"
        desc = "A single detector fired; not (yet) a multi-step chain."
        defense = "Keep the matching live monitor open to see if it escalates."
        stages_total = [only]
        confidence = 0.33
    tl = sorted(inc["events"], key=lambda e: e["_t"])
    timeline = [dict(ts=e.get("ts", ""), kind=e.get("kind", ""), src=e.get("src", ""),
                     detail=e.get("detail", "")) for e in tl]
    return dict(
        playbook=(best["id"] if best else None), name=name, verdict=verdict,
        severity=severity, confidence=confidence,
        stages_present=[s for s in stages_total if s in kinds],
        stages_total=list(stages_total),
        kinds=sorted(k for k in kinds if k),
        attackers=sorted(inc["srcs"]), bssids=sorted(inc["bssids"]),
        targets=sorted(inc["tgts"]),
        essids=sorted({e.get("essid", "") for e in inc["events"] if e.get("essid")}),
        count=len(inc["events"]), start=inc["start"], end=inc["end"],
        timeline=timeline, desc=desc, defense=defense)


def _killchain_collect(state):
    events = _load_attack_events(state)
    incidents = correlate_attacks(events)
    sev_rank = {"HIGH": 0, "MED": 1, "LOW": 2}
    incidents.sort(key=lambda i: (sev_rank.get(i["severity"], 3), -i["end"]))
    return dict(incidents=incidents,
                confirmed=sum(1 for i in incidents if i["verdict"] == "CONFIRMED"),
                multi=sum(1 for i in incidents if i["verdict"] == "MULTI"),
                total_events=len(events), nincidents=len(incidents))


def _rel_age(epoch, now=None):
    if not epoch:
        return "—"
    now = now if now is not None else time.time()
    d = max(0, int(now - epoch))
    if d < 60:
        return f"{d}s ago"
    if d < 3600:
        return f"{d // 60}m ago"
    if d < 86400:
        return f"{d // 3600}h ago"
    return f"{d // 86400}d ago"


def _killchain_print_once(D):
    print()
    if not D or not D.get("nincidents"):
        print(f"  {C('ok')}No correlated attack chains — "
              f"{(D or {}).get('total_events', 0)} event(s) on record.{RESET}")
        print(f"  {C('dim')}Run the live monitors (sudo) so detections feed the correlator.{RESET}")
        return
    print(f"  {C('hi')}{D['nincidents']} incident(s){RESET}  "
          f"{C('bad')}{D['confirmed']} confirmed{RESET}  "
          f"{C('warn')}{D['multi']} multi-stage{RESET}  "
          f"{C('dim')}from {D['total_events']} events{RESET}\n")
    for i in D["incidents"][:8]:
        vcol = C("bad") if i["verdict"] == "CONFIRMED" else C("warn") if i["verdict"] == "MULTI" else C("dim")
        chips = " ".join((f"{C('ok')}{s}✓{RESET}" if s in i["stages_present"]
                          else f"{C('dim')}{s}·{RESET}") for s in i["stages_total"])
        who = ", ".join(i["attackers"][:2]) or "unattributed source"
        tgt = ", ".join(i["targets"][:2]) or "broadcast / you"
        ess = f" on {C('cy')}{', '.join(i['essids'][:2])}{RESET}" if i["essids"] else ""
        print(f"  {vcol}▸ {i['verdict']:<9}{RESET} {C('hi')}{i['name']}{RESET}  "
              f"{C('dim')}{int(i['confidence']*100)}% · {_rel_age(i['end'])}{RESET}")
        print(f"      stages: {chips}")
        print(f"      {C('bad')}{who}{RESET} → {C('warn')}{tgt}{RESET}{ess}  "
              f"{C('dim')}({i['count']} events){RESET}")
        print(f"      {C('ok')}defense:{RESET} {C('dim')}{i['defense']}{RESET}")


def _write_incident_bundle(state, D):
    """One-key, evidence-grade incident export: a timestamped .txt + .json with
    every correlated incident (timeline + attribution) and the live system
    posture at export time. Honest forensics — only real logged events."""
    wd = state["settings"].get("workdir", WORKDIR_DEFAULT)
    try:
        os.makedirs(wd, exist_ok=True)
    except Exception:
        return ""
    ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    base = os.path.join(wd, f"aegis_incident_{ts}")
    caps = state.get("caps") or {}
    try:
        sc = _grade_now(caps)
    except Exception:
        sc = {}
    incidents = (D or {}).get("incidents", [])
    payload = dict(generated=datetime.now().isoformat(timespec="seconds"),
                   host=socket.gethostname(), grade=sc.get("grade"),
                   score=sc.get("score"), incidents=incidents)
    try:
        with open(base + ".json", "w") as f:
            json.dump(payload, f, indent=2)
        with open(base + ".txt", "w") as f:
            f.write(f"AEGIS incident bundle  {payload['generated']}\n")
            f.write(f"host: {payload['host']}   posture: grade {sc.get('grade','?')} "
                    f"(score {sc.get('score','?')})\n")
            f.write("=" * 64 + "\n\n")
            if not incidents:
                f.write("No correlated incidents at export time.\n")
            for i in incidents:
                f.write(f"[{i['verdict']}] {i['name']}  "
                        f"confidence {int(i['confidence']*100)}%\n")
                f.write(f"  stages present: {', '.join(i['stages_present']) or '-'} "
                        f"(of {', '.join(i['stages_total'])})\n")
                f.write(f"  attackers: {', '.join(i['attackers']) or 'unattributed'}\n")
                f.write(f"  targets:   {', '.join(i['targets']) or 'broadcast/you'}\n")
                if i['bssids']:
                    f.write(f"  BSSIDs:    {', '.join(i['bssids'])}\n")
                if i['essids']:
                    f.write(f"  SSIDs:     {', '.join(i['essids'])}\n")
                f.write(f"  defense:   {i['defense']}\n")
                f.write("  timeline:\n")
                for e in i["timeline"]:
                    f.write(f"    {e['ts']}  {e['kind']:<10} {e.get('src','')}  {e.get('detail','')}\n")
                f.write("\n")
        return base + ".txt"
    except Exception:
        return ""


def do_killchain(state):
    if not _TTY:
        clear(); banner(); _bar("KILL-CHAIN CORRELATION", "attacks fused into incidents", accent="bad")
        _killchain_print_once(_killchain_collect(state))
        return
    scr = _KillChainScreen(state)
    scr.run()
    if getattr(scr, "export", False):
        path = _write_incident_bundle(state, _killchain_collect(state))
        clear(); banner(); _bar("INCIDENT BUNDLE", "evidence export", accent="pu")
        if path:
            print(f"\n  {C('ok')}saved incident bundle:{RESET} {path}")
            print(f"  {C('dim')}  + a machine-readable .json alongside it{RESET}")
        else:
            print(f"\n  {C('bad')}could not write the bundle.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
    if getattr(scr, "jump", None):
        scr.jump(state)


# ---------------------------------------------------------------------------
# ATTACKER INTELLIGENCE — counter-recon: profile whoever is attacking YOU
# ---------------------------------------------------------------------------
# Kill-chain recognizes the ATTACK; this recognizes the ATTACKER. It fuses every
# logged detection into a per-adversary dossier: identity (MAC/vendor or a spoof
# bucket), activity timeline, whether they singled YOU out, how many days they
# keep coming back (targeted vs drive-by), the toolkit inferred from their
# behaviour, a signal/approach read when dBm was recorded, a threat score, and
# the exact counter. Honest: a best-guess profile from real logged events only.

_ATK_COUNTER = {
    "deauth": "WPA3-SAE + PMF (802.11w) makes deauth impossible; else change channel / relocate / go dark [e].",
    "eapol":  "WPA3-SAE has no capturable 4-way handshake; a long random passphrase defeats any offline crack.",
    "pmkid":  "PMKID needs WPA2-PSK; move to WPA3-SAE / enable PMF, and use a long random passphrase.",
    "karma":  "disable auto-join & 'ask to join'; verify your AP's BSSID; a KARMA box answers every probe — don't trust the SSID alone.",
    "arp":    "static ARP for the gateway, or DHCP snooping / dynamic ARP inspection on the switch; watch [g]/[bl] for MAC swaps.",
    "dhcp":   "lock DHCP to the real server (snooping), or pin your IP/gateway statically; a rogue server is a full LAN takeover attempt.",
    "ssh_bruteforce": "key-only SSH (disable password auth), fail2ban to auto-ban, and firewall the port to known IPs.",
    "c2":     "kill the process, block the port/host at the firewall ([7]), then hunt persistence ([bl] baseline drift) — this is an active backdoor/exfil channel.",
    "exfil":  "kill the process and block the destination; investigate what data it was sending; check persistence with [bl].",
    "usb_insert": "if you didn't plug it in, remove it — treat as BadUSB / evil-maid; lock the screen when away and consider USBGuard.",
    "ble_stalker": "a tracker is following you across days — locate and remove it; it is physical surveillance, not a network attack.",
    "canary_tripped": "something read/wrote/deleted a decoy file — hunt for the process or intruder now with [cn]/[bc]/[v], then re-plant the canary.",
}

# worst-technique priority (most severe first) for the per-attacker counter pick
_COUNTER_PRIORITY = ("c2", "exfil", "canary_tripped", "eapol", "pmkid", "ssh_bruteforce",
                     "karma", "dhcp", "arp", "usb_insert", "ble_stalker", "deauth")


def _fingerprint_technique(p):
    """Infer the attacker's toolkit from the MIX of logged event kinds. Honest:
    a behavioural best-guess, not fingerprint certainty."""
    k = (p if isinstance(p, dict) else {}).get("kinds", {}) or {}
    has = lambda *x: all(kk in k for kk in x)
    if "c2" in k or "exfil" in k:
        return "active backdoor / C2 channel (reverse shell / implant beaconing out)"
    if has("deauth", "eapol"):
        return "handshake-capture kit (deauth → EAPOL grab: aircrack-ng / hcxdumptool)"
    if has("karma", "deauth"):
        return "evil-twin lure (deauth to push clients onto a cloned AP: wifiphisher / airgeddon)"
    if has("arp", "dhcp"):
        return "LAN MITM suite (ARP + rogue DHCP: bettercap / ettercap)"
    if "pmkid" in k:
        return "clientless PMKID harvester (hcxdumptool — no clients needed)"
    if "ssh_bruteforce" in k:
        return "SSH brute-force (hydra / medusa / patator password spraying)"
    if "usb_insert" in k:
        return "physical / evil-maid access (unknown USB device inserted — possible BadUSB)"
    if "ble_stalker" in k:
        return "physical surveillance (a BLE tracker following you across days)"
    if "canary_tripped" in k:
        return "file-level intrusion (something read/wrote a decoy file — local malware or physical access)"
    if "karma" in k:
        return "rogue-AP auto-responder (MANA / hostapd-mana / airbase-ng)"
    if "eapol" in k:
        return "handshake harvester (passive EAPOL capture)"
    if "deauth" in k:
        return "deauthentication flood (aireplay-ng / mdk4 / ESP8266 deauther)"
    if "arp" in k:
        return "ARP spoofing (gateway impersonation / MITM)"
    if "dhcp" in k:
        return "rogue DHCP (network-takeover attempt)"
    return "unclassified — mixed / low-signal activity"


def _attacker_threat(p):
    """Score an attacker: volume + recurrence across days + whether they targeted
    YOU + technique severity + multi-stage. Returns (label, score)."""
    p = p if isinstance(p, dict) else {}
    k = p.get("kinds", {}) or {}
    score = min(40, p.get("n", 0))                       # volume (capped)
    score += 15 * max(0, len(p.get("days", set())) - 1)  # came back on N days = targeted
    if p.get("hit_you"):
        score += 25
    sev = {"c2": 20, "exfil": 20, "canary_tripped": 18, "eapol": 15, "pmkid": 15, "karma": 15,
           "ssh_bruteforce": 13, "dhcp": 12, "arp": 10, "usb_insert": 10,
           "deauth": 8, "ble_stalker": 8}
    score += max((sev.get(kk, 0) for kk in k), default=0)
    if len(k) >= 2:                                       # multi-stage = a real operator
        score += 15
    label = ("CRITICAL" if score >= 70 else "HIGH" if score >= 45
             else "MED" if score >= 20 else "LOW")
    return label, score


def _signal_trend(powers):
    """From (t, dBm) samples: is the attacker approaching? Needs ≥2 samples; dBm
    closer to 0 = stronger = nearer. Honest about missing data."""
    pw = sorted(powers or [])
    if len(pw) < 2:
        return dict(known=False, text="signal not recorded (approach-trend needs dBm logging)")
    first, last = pw[0][1], pw[-1][1]
    d = last - first
    trend = "APPROACHING" if d >= 6 else "moving away" if d <= -6 else "steady"
    est = _vz_rssi_m(last)
    est_s = f"~{est:.1f}m" if est else "?"
    return dict(known=True, trend=trend,
                text=f"{trend} — {first}→{last} dBm, est {est_s} (signal estimate, not GPS)")


def _attacker_counter(p):
    """The single most relevant counter for this attacker's worst technique."""
    k = (p if isinstance(p, dict) else {}).get("kinds", {}) or {}
    for kind in _COUNTER_PRIORITY:
        if kind in k:
            return _ATK_COUNTER[kind]
    return "monitor with OMNIVIEW [0] / threat monitor [m]; harden posture with a full audit [1]."


def build_attacker_profiles(events, mine_macs=None):
    """Aggregate logged attack events into per-adversary dossiers, worst-first.
    A real source MAC groups by itself; an empty/randomized source groups into a
    per-BSSID spoof bucket so a MAC-rotating attacker still forms one profile."""
    events = events or []
    mine = {(m or "").lower() for m in (mine_macs or [])}
    prof = {}
    for e in events:
        if not isinstance(e, dict):
            continue
        t = e.get("_t")
        if t is None:
            t = _ev_epoch(e)
        if t is None:
            continue
        src = (e.get("src") or "").lower()
        kind = e.get("kind") or "?"
        spoofed = (not src) or is_randomized_mac(src)
        key = src if (src and not spoofed) else f"spoofed@{(e.get('bssid') or '?').lower()}"
        p = prof.get(key)
        if p is None:
            p = prof[key] = dict(key=key, macs=set(), vendor="", spoofed=spoofed,
                                 first=t, last=t, days=set(), kinds={}, n=0,
                                 targets=set(), hit_you=False, bssids=set(),
                                 essids=set(), channels=set(), powers=[])
        if src:
            p["macs"].add(src)
        v = e.get("src_vendor") or ""
        if v and v not in ("SPOOFED", "randomized") and not p["vendor"]:
            p["vendor"] = v
        p["first"] = min(p["first"], t); p["last"] = max(p["last"], t)
        try:
            p["days"].add(datetime.fromtimestamp(t).strftime("%Y-%m-%d"))
        except Exception:
            pass
        p["kinds"][kind] = p["kinds"].get(kind, 0) + 1
        p["n"] += 1
        tgt = (e.get("target") or "").strip()
        if tgt:
            p["targets"].add(tgt)
            if "you" in tgt.lower() or tgt.lower() in mine:
                p["hit_you"] = True
        if e.get("bssid"):
            p["bssids"].add(e["bssid"])
        if e.get("essid"):
            p["essids"].add(e["essid"])
        if e.get("channel"):
            p["channels"].add(str(e["channel"]))
        pw = e.get("power")
        if pw not in (None, ""):
            try:
                p["powers"].append((t, int(float(pw))))
            except Exception:
                pass
    out = []
    for p in prof.values():
        p["tech"] = _fingerprint_technique(p)
        p["threat"], p["threat_score"] = _attacker_threat(p)
        p["approach"] = _signal_trend(p["powers"])
        p["counter"] = _attacker_counter(p)
        out.append(p)
    out.sort(key=lambda p: (-p["threat_score"], -p["last"]))
    return out


def _attacker_intel_collect(state):
    caps = state.get("caps") or {}
    mine = [i.get("mac", "") for i in caps.get("ifaces", []) if i.get("mac")]
    profs = build_attacker_profiles(_load_attack_events(state), mine)
    targeting = sum(1 for p in profs if p["hit_you"])
    persistent = sum(1 for p in profs if len(p["days"]) >= 2)
    return dict(profiles=profs, n=len(profs), targeting=targeting, persistent=persistent)


_THREAT_COL = {"CRITICAL": "bad", "HIGH": "bad", "MED": "warn", "LOW": "cy"}


def _attacker_intel_print(D):
    D = D or {}
    profs = D.get("profiles", [])
    if not profs:
        print(f"\n  {C('ok')}No attacks logged yet — no adversaries to profile.{RESET}")
        print(f"  {C('dim')}Detections from deauth/EAPOL/karma/ARP/DHCP watches and OMNIVIEW")
        print(f"  feed this dossier as they happen (saved to attacks.jsonl).{RESET}")
        return
    print(f"\n  {C('hi')}{D['n']} adversary profile(s){RESET}  "
          f"{C('bad')}{D['targeting']} targeting you{RESET} · "
          f"{C('warn')}{D['persistent']} persistent (multi-day){RESET}\n")
    for p in profs[:10]:
        col = C(_THREAT_COL.get(p["threat"], "dim"))
        ident = (f"{C('hi')}{sorted(p['macs'])[0]}{RESET}" if p["macs"]
                 else f"{C('warn')}SPOOFED/randomized{RESET}")
        ven = f" {C('dim')}[{p['vendor']}]{RESET}" if p["vendor"] else (
            f" {C('dim')}[MAC rotating]{RESET}" if p["spoofed"] else "")
        extra = f" (+{len(p['macs'])-1} more MAC)" if len(p["macs"]) > 1 else ""
        print(f"  {col}▸ {p['threat']:<8}{RESET} {ident}{ven}{extra}")
        tags = ", ".join(f"{kk}×{vv}" for kk, vv in sorted(p["kinds"].items(),
                                                           key=lambda x: -x[1]))
        print(f"      {C('txt')}{p['n']} event{'s' if p['n'] != 1 else ''}{RESET} {C('dim')}({tags}){RESET} · "
              f"{C('dim')}{len(p['days'])} day(s) · first {_rel_age(p['first'])} · "
              f"last {_rel_age(p['last'])}{RESET}")
        if p["hit_you"]:
            print(f"      {C('bad')}⚠ targeted YOU directly{RESET}")
        tgt = ", ".join(sorted(x for x in p["targets"] if x)[:3]) or "broadcast / unspecified"
        print(f"      {C('dim')}targets:{RESET} {tgt}")
        if p["essids"] or p["bssids"]:
            aps = ", ".join(sorted(p["essids"])[:2] or sorted(p["bssids"])[:2])
            ch = ("/".join(sorted(p["channels"])[:4])) if p["channels"] else "?"
            print(f"      {C('dim')}via AP:{RESET} {aps}  {C('dim')}ch {ch}{RESET}")
        print(f"      {C('cy')}kit:{RESET} {C('txt')}{p['tech']}{RESET}")
        gip = _first_public_ip(list(p["macs"]) + list(p["targets"]))
        if gip:
            print(f"      {C('cy')}geoip:{RESET} {C('txt')}{gip} → {geoip_label(gip)}{RESET}")
        ap = p["approach"]
        acol = C("bad") if ap.get("trend") == "APPROACHING" else C("dim")
        print(f"      {C('cy')}signal:{RESET} {acol}{ap['text']}{RESET}")
        print(f"      {C('ok')}counter:{RESET} {C('dim')}{p['counter']}{RESET}\n")
    if len(profs) > 10:
        print(f"  {C('dim')}… {len(profs)-10} more (lower threat).{RESET}")


def do_attacker_intel(state):
    clear(); banner()
    _bar("ATTACKER INTELLIGENCE", "counter-recon on whoever's hitting you", accent="bad")
    _attacker_intel_print(_attacker_intel_collect(state))
    if not _TTY:
        return
    ch = ask(f"\n  {C('dim')}[a]=raw attack log · [k]=kill-chain · [t]=threat center · enter=back: {RESET}").strip().lower()
    if ch == "a":
        do_attack_log(state)
    elif ch == "k":
        do_killchain(state)
    elif ch == "t":
        do_threat_center(state)


# ---------------------------------------------------------------------------
# THREAT CENTER — one timeline of EVERY hostile thing (RF + LAN + host + physical)
# ---------------------------------------------------------------------------
_KIND_CAT = {
    "deauth": "RF", "disassoc": "RF", "eapol": "RF", "karma": "RF",
    "beacon_flood": "RF", "probe": "RF", "rogue_ap": "RF", "evil_twin": "RF",
    "pmkid": "RF", "beacon": "RF",
    "arp": "LAN", "dhcp": "LAN",
    "c2": "HOST", "exfil": "HOST", "ssh_bruteforce": "HOST",
    "usb_insert": "PHYS", "ble_stalker": "PHYS", "canary_tripped": "PHYS",
}
_KIND_LABEL = {
    "deauth": "deauth flood", "disassoc": "disassoc", "eapol": "handshake grab",
    "karma": "KARMA/MANA", "beacon_flood": "beacon flood", "beacon": "beacon",
    "pmkid": "PMKID harvest", "rogue_ap": "rogue AP", "evil_twin": "evil twin",
    "probe": "probe leak", "arp": "ARP spoof", "dhcp": "rogue DHCP",
    "c2": "C2 / backdoor", "exfil": "exfil", "ssh_bruteforce": "SSH brute-force",
    "usb_insert": "USB insert", "ble_stalker": "BLE stalker",
    "canary_tripped": "canary tripped",
}
_CAT_ORDER = [("RF", "RF / WiFi airspace", "bad"), ("LAN", "LAN / wire", "warn"),
              ("HOST", "Host / network", "bad"), ("PHYS", "Physical / proximity", "warn")]
_CAT_COL = {c: col for c, _, col in _CAT_ORDER}


def _threat_center_collect(state):
    events = _load_attack_events(state)
    incidents = correlate_attacks(events)
    cats = {c: dict(n=0, kinds={}, last=None) for c, _, _ in _CAT_ORDER}
    for e in events:
        cat = _KIND_CAT.get(e.get("kind", ""), "HOST")
        c = cats.setdefault(cat, dict(n=0, kinds={}, last=None))
        c["n"] += 1
        c["kinds"][e.get("kind", "?")] = c["kinds"].get(e.get("kind", "?"), 0) + 1
        t = e.get("_t")
        if t is not None and (c["last"] is None or t > c["last"]):
            c["last"] = t
    recent = sorted(events, key=lambda e: e.get("_t") or 0, reverse=True)[:14]
    confirmed = sum(1 for i in incidents if i.get("verdict") == "CONFIRMED")
    return dict(events=events, n=len(events), cats=cats, recent=recent,
                incidents=len(incidents), confirmed=confirmed)


def _threat_center_print(D):
    D = D or {}
    if not D.get("n"):
        print(f"\n  {C('ok')}No threats recorded — nothing hostile logged yet.{RESET}")
        print(f"  {C('dim')}Every detector (RF, LAN, host, physical) now feeds this one timeline.{RESET}")
        return
    print(f"\n  {C('hi')}{D['n']} threat event(s){RESET} · "
          f"{C('bad')}{D['confirmed']} confirmed attack chain(s){RESET} "
          f"{C('dim')}of {D['incidents']} incident(s){RESET}\n")
    for cat, label, col in _CAT_ORDER:
        c = D["cats"].get(cat) or {}
        if not c.get("n"):
            print(f"  {C('dim')}○ {label:<22} quiet{RESET}")
            continue
        kinds = ", ".join(f"{_KIND_LABEL.get(k, k)}×{v}"
                          for k, v in sorted(c["kinds"].items(), key=lambda x: -x[1])[:4])
        print(f"  {C(col)}▸ {label:<22}{RESET} {C('txt')}{c['n']} event(s){RESET} "
              f"{C('dim')}· last {_rel_age(c['last'])} · {kinds}{RESET}")
    print(f"\n  {C('hi')}recent timeline{RESET} {C('dim')}(newest first){RESET}")
    for e in D["recent"]:
        kind = e.get("kind", "?")
        cat = _KIND_CAT.get(kind, "HOST")
        col = C(_CAT_COL.get(cat, "dim"))
        src = e.get("src") or e.get("bssid") or "?"
        tgt = e.get("target") or ""
        arrow = f" ━▶ {tgt}" if tgt else ""
        gip = _first_public_ip([src, tgt])
        geo = f"  {C('dim')}[{geoip_label(gip)}]{RESET}" if gip else ""
        print(f"    {col}{cat:<4}{RESET} {C('dim')}{_rel_age(e.get('_t')):>8}{RESET}  "
              f"{C('txt')}{_KIND_LABEL.get(kind, kind)}{RESET}  "
              f"{C('dim')}{src}{arrow}{RESET}{geo}")


def do_threat_center(state):
    clear(); banner()
    _bar("THREAT CENTER", "every hostile event — RF · LAN · host · physical", accent="bad")
    _threat_center_print(_threat_center_collect(state))
    if not _TTY:
        return
    ch = ask(f"\n  {C('dim')}[i]=attacker intel · [k]=kill-chain · [a]=raw log · enter=back: {RESET}").strip().lower()
    if ch == "i":
        do_attacker_intel(state)
    elif ch == "k":
        do_killchain(state)
    elif ch == "a":
        do_attack_log(state)


# ---------------------------------------------------------------------------
# BASELINE DRIFT — learn this box's normal fingerprint, alarm on any change
# ---------------------------------------------------------------------------
# A snapshot panel tells you the state right now; a sentinel knows what NORMAL
# for YOU looks like and screams the moment it changes. AEGIS records a baseline
# fingerprint (listeners, critical-config hashes, persistence, gateway MAC, LAN
# devices) and, on every later check, reports exactly what drifted — a new
# listening port, a tampered sudoers/ssh/hosts file, a fresh autostart entry, a
# swapped gateway MAC (MITM), or a new device. Honest: raw live reads, and a
# gateway-MAC change is also fed to the kill-chain correlator as an ARP event.

_BASELINE_FILES = [
    "/etc/hosts", "/etc/resolv.conf", "/etc/passwd", "/etc/group",
    "/etc/ssh/sshd_config", "~/.ssh/authorized_keys", "~/.ssh/config",
    "~/.bashrc", "~/.zshrc", "~/.bash_profile", "~/.profile",
]


def _baseline_file(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "baseline.json")


def _hash_file(path):
    try:
        import hashlib
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except Exception:
        return None


def _listeners_set():
    out = set()
    if not have("ss"):
        return out
    for proto in ("-tlnH", "-ulnH"):
        rc, o, _ = run(["ss", proto], timeout=8)
        pr = "tcp" if proto.startswith("-t") else "udp"
        for line in o.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            m = re.search(r"(.*):(\d+)$", parts[3])
            if m:
                out.add(f"{pr} {m.group(1).strip('[]')}:{m.group(2)}")
    return out


def _persistence_set():
    items = set()
    rc, o, _ = run(["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend"], timeout=8)
    for line in o.splitlines():
        t = line.split()
        if t:
            items.add("unit:" + t[0])
    import glob as _g
    for f in _g.glob(os.path.expanduser("~/.config/autostart/*.desktop")):
        items.add("autostart:" + os.path.basename(f))
    rc, o, _ = run(["crontab", "-l"], timeout=6)
    for line in o.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            items.add("cron:" + line)
    return items


def _gateway_fp(caps):
    gw = (caps or {}).get("gw", "")
    mac = ""
    if gw:
        rc, o, _ = run(["ip", "neigh", "show", gw], timeout=5)
        mm = re.search(r"lladdr ([0-9a-f:]{17})", o, re.I)
        mac = mm.group(1).lower() if mm else ""
    return dict(gw=gw, mac=mac, dev=(caps or {}).get("route_dev", ""))


def _neigh_macs():
    out = {}
    rc, o, _ = run(["ip", "neigh"], timeout=6)
    for line in o.splitlines():
        m = re.search(r"^(\S+).*lladdr ([0-9a-f:]{17})", line, re.I)
        if m:
            out[m.group(2).lower()] = m.group(1)
    return out


def _fingerprint(state_or_caps):
    """Build the drift baseline. Accepts either a caps dict (legacy callers) or
    the full state dict — when given state, also watches the user's extra files
    (settings["extra_watch_files"]) and LANCUT's own script, same spirit as
    AEGIS's self-integrity hash below."""
    if isinstance(state_or_caps, dict) and "settings" in state_or_caps:
        state, caps = state_or_caps, state_or_caps.get("caps") or {}
    else:
        state, caps = None, state_or_caps
    files = {}
    for p in _BASELINE_FILES:
        h = _hash_file(os.path.expanduser(p))
        if h:
            files[p] = h
    # User-configurable extra watch list — your own scripts/dotfiles AEGIS
    # doesn't know about by default. Honest: a path that can't be read is just
    # skipped, never faked.
    extra = []
    if state:
        extra = state.get("settings", {}).get("extra_watch_files") or []
    for p in extra:
        if not isinstance(p, str):
            continue
        h = _hash_file(os.path.expanduser(p))
        if h:
            files[p] = h
    # self-integrity: fold AEGIS's own script into the baseline so tampering with
    # the defender itself shows up as drift (an evil-maid who nukes your panel is
    # caught). Legit updates: just press [u] to re-baseline.
    try:
        selfh = _hash_file(os.path.abspath(__file__))
        if selfh:
            files["AEGIS self (this script)"] = selfh
    except Exception:
        pass
    # Same self-integrity for the paired LANCUT script, when present — the two
    # panels are a matched pair (see aegis-opsec-panel memory); a tampered
    # LANCUT is just as much an evil-maid signal as a tampered AEGIS.
    lh = _hash_file(LANCUT_PATH) if os.path.exists(LANCUT_PATH) else None
    if lh:
        files["LANCUT (companion script)"] = lh
    return dict(ts=datetime.now().isoformat(timespec="seconds"),
                listeners=sorted(_listeners_set()),
                files=files,
                persistence=sorted(_persistence_set()),
                gateway=_gateway_fp(caps),
                devices=_neigh_macs())


def _baseline_diff(old, new):
    old, new = old or {}, new or {}
    o_l, n_l = set(old.get("listeners", [])), set(new.get("listeners", []))
    of, nf = old.get("files", {}) or {}, new.get("files", {}) or {}
    op, np_ = set(old.get("persistence", [])), set(new.get("persistence", []))
    og, ng = old.get("gateway", {}) or {}, new.get("gateway", {}) or {}
    od, nd = old.get("devices", {}) or {}, new.get("devices", {}) or {}
    return dict(
        listeners_new=sorted(n_l - o_l), listeners_gone=sorted(o_l - n_l),
        files_changed=sorted(k for k in nf if k in of and of[k] != nf[k]),
        files_new=sorted(k for k in nf if k not in of),
        files_gone=sorted(k for k in of if k not in nf),
        persistence_new=sorted(np_ - op), persistence_gone=sorted(op - np_),
        gateway_changed=bool(og.get("mac") and ng.get("mac") and og["mac"] != ng["mac"]),
        gateway_old=og, gateway_new=ng,
        devices_new=sorted(set(nd) - set(od)), devices_gone=sorted(set(od) - set(nd)),
        dev_names=nd)


def _drift_severity(diff):
    """HIGH drift = backdoor/tamper/MITM signals; MED = new device; else none."""
    diff = diff or {}
    high = (diff.get("listeners_new") or diff.get("files_changed") or
            diff.get("files_new") or diff.get("persistence_new") or
            diff.get("gateway_changed"))
    med = diff.get("devices_new")
    return "HIGH" if high else "MED" if med else "NONE"


def do_baseline(state):
    clear(); banner()
    _bar("BASELINE DRIFT", "what changed since AEGIS last knew your box?", accent="bad")
    old = None
    try:
        with open(_baseline_file(state)) as f:
            old = json.load(f)
    except Exception:
        old = None
    if not old:
        fp = _fingerprint(state)
        try:
            os.makedirs(os.path.dirname(_baseline_file(state)), exist_ok=True)
            with open(_baseline_file(state), "w") as f:
                json.dump(fp, f, indent=2)
        except Exception:
            pass
        print(f"\n  {C('ok')}Baseline established.{RESET} AEGIS now knows your normal fingerprint:")
        print(f"    {len(fp['listeners'])} listener(s) · {len(fp['files'])} config file(s) · "
              f"{len(fp['persistence'])} persistence item(s) · {len(fp['devices'])} LAN device(s)")
        print(f"  {C('dim')}Re-run anytime to see exactly what changed since now.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
        return
    new = _fingerprint(state)
    diff = _baseline_diff(old, new)
    sev = _drift_severity(diff)
    print(f"\n  {C('dim')}baseline from {old.get('ts','?')}{RESET}")
    if sev == "NONE":
        print(f"\n  {C('ok')}✓ No drift — your box matches its baseline.{RESET}")
    else:
        head = (f"{C('bad')}⚠ HIGH drift — backdoor / tamper / MITM signals"
                if sev == "HIGH" else f"{C('warn')}drift detected")
        print(f"\n  {head}{RESET}\n")
        _drift_print(diff)
        notify(state, "⚠ AEGIS: baseline drift",
               f"{sev} drift — see Baseline screen", urgent=(sev == "HIGH"))
        if diff["gateway_changed"]:            # feed the correlator: a swapped gateway MAC is a MITM signal
            _log_attack(state, "arp", src=diff["gateway_new"].get("mac", ""),
                        target=diff["gateway_new"].get("gw", ""),
                        detail="gateway MAC changed vs baseline (possible MITM)")
    print()
    ch = ask(f"  {C('dim')}[u]=update baseline to current · [enter]=back: {RESET}").strip().lower()
    if ch == "u":
        try:
            with open(_baseline_file(state), "w") as f:
                json.dump(new, f, indent=2)
            print(f"  {C('ok')}baseline updated.{RESET}")
        except Exception:
            print(f"  {C('bad')}could not write baseline.{RESET}")
        ask(f"{C('dim')}enter…{RESET}")


def _drift_print(diff):
    diff = diff or {}

    def block(label, items, col, prefix=""):
        if items:
            print(f"  {col}{label}:{RESET}")
            for it in items[:12]:
                print(f"    {col}• {prefix}{it}{RESET}")
    block("NEW LISTENERS (possible backdoor)", diff.get("listeners_new"), C("bad"))
    block("CHANGED CONFIG FILES (tamper)", diff.get("files_changed"), C("bad"))
    block("NEW CONFIG FILES", diff.get("files_new"), C("warn"))
    block("NEW PERSISTENCE (autostart/cron/unit)", diff.get("persistence_new"), C("bad"))
    if diff.get("gateway_changed"):
        og, ng = diff.get("gateway_old", {}), diff.get("gateway_new", {})
        print(f"  {C('bad')}GATEWAY MAC CHANGED (possible MITM):{RESET}")
        print(f"    {C('bad')}• {ng.get('gw','')}: {og.get('mac','?')} → {ng.get('mac','?')}{RESET}")
    if diff.get("devices_new"):
        print(f"  {C('warn')}NEW LAN DEVICES:{RESET}")
        for mac in diff["devices_new"][:12]:
            ipx = diff.get("dev_names", {}).get(mac, "")
            ven = oui_vendor(mac) or "?"
            print(f"    {C('warn')}• {mac}  {C('dim')}{ipx} [{ven}]{RESET}")
    block("listeners removed", diff.get("listeners_gone"), C("dim"))
    block("persistence removed", diff.get("persistence_gone"), C("dim"))


def do_dossier(state):
    clear(); banner()
    _bar("DEVICE DOSSIER", "profile one device", accent="cy")
    target = ask("  IP or MAC to profile: ").strip()
    if not target:
        ask("enter…"); return
    print()
    is_ip = re.match(r"\d+\.\d+\.\d+\.\d+", target)
    mac = None
    ip = None
    if is_ip:
        ip = target
        rc, o, _ = run(["ip", "neigh"], timeout=6)
        m = re.search(re.escape(ip) + r".*lladdr ([0-9a-f:]{17})", o, re.I)
        mac = m.group(1) if m else None
    elif re.match(r"[0-9a-f:]{17}", target, re.I):
        mac = target
    if mac:
        vend = oui_vendor(mac) if not is_randomized_mac(mac) else "randomized / private"
        print(f"  {C('hi')}MAC{RESET}    {mac}  {C('txt')}{vend}{RESET}")
    if ip:
        print(f"  {C('hi')}IP{RESET}     {ip}")
        print(f"  {C('dim')}scanning common ports…{RESET}")
        import socket as _s
        # Pick the address family from the target: a bare AF_INET socket raises
        # on every IPv6 address (caught below), which used to print a misleading
        # "(none of the common ports open)" all-clear for every v6 host.
        fam = _s.AF_INET6 if ":" in ip else _s.AF_INET
        openp = []
        for p in (22, 23, 53, 80, 443, 139, 445, 554, 3389, 5900, 8080, 8443, 9100, 62078):
            try:
                c = _s.socket(fam, _s.SOCK_STREAM); c.settimeout(0.4)
                if c.connect_ex((ip, p)) == 0:
                    openp.append(p)
                c.close()
            except Exception:
                pass
        print(f"  {C('hi')}PORTS{RESET}  {', '.join(map(str, openp)) if openp else '(none of the common ports open)'}")
        note = {23: "telnet (cleartext!)", 445: "SMB", 3389: "RDP", 5900: "VNC",
                554: "RTSP camera", 9100: "printer", 62078: "iOS device"}
        for p in openp:
            if p in note:
                print(f"           {C('dim')}{p} = {note[p]}{RESET}")
    print(f"\n  {C('dim')}(dossier builds as you scan — New-device check + ports.){RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# KARMA / MANA detector — an AP that answers probes for many SSIDs
# ---------------------------------------------------------------------------
def do_karma(state):
    clear(); banner()
    _bar("KARMA / MANA DETECTOR", "an AP impersonating every network", accent="bad")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    iface = _pick_wifi(state, wifis)
    secs = int(state["settings"].get("wifi_watch_secs", 25))
    print(f"\n  monitor on {iface}, live for {secs}s  (+ extends · q stops early). A karma/MANA")
    print("  rogue answers probe requests for MANY names from ONE radio — to lure any device.\n")
    pin = _ask_pin_channel(iface)
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    scr = _KarmaScreen(state, mon, iface, pin, secs)
    scr.run()                                 # flicker-free live probe-response capture
    _karma_summary(state, scr.data())
    ask(f"\n{C('dim')}enter…{RESET}")


def _karma_summary(state, D):
    """Honest post-run verdict for the karma/MANA evil-twin detector."""
    print(_line())
    if not D:
        print(f"  {C('warn')}watch ended before any capture window ran.{RESET}"); return
    if D.get("err"):
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No verdict is possible until tshark can capture.{RESET}")
        return
    suspects = D.get("suspects", [])
    if suspects:
        print(f"  {C('bad')}⚠ KARMA/MANA SUSPECTS — one radio answering for many SSIDs:{RESET}")
        for s in suspects:
            print(f"    {C('hi')}{s['bssid']}{RESET} {C('dim')}[{s['vendor']}]{RESET} answered for "
                  f"{C('bad')}{s['count']}{RESET} networks: {C('txt')}{', '.join(s['sample'])}…{RESET}")
            _log_attack(state, "karma", src=s["bssid"], src_vendor=s["vendor"],
                        detail=f"answered for {s['count']} SSIDs")
        print(f"\n  {C('ok')}defense: don't auto-join open networks; this AP will pretend to be")
        print(f"  any network your device asks for. Forget saved open SSIDs.{RESET}")
    else:
        print(f"  {C('ok')}No karma/MANA pattern — no AP answering for many SSIDs.{RESET}")
        if not D.get("beacons", 0):
            print(f"  {C('dim')}0 beacons heard too — verify monitor mode / range; that makes this")
            print(f"  inconclusive, not an all-clear.{RESET}")


# ---------------------------------------------------------------------------
# EAPOL / handshake-harvest watch — is someone collecting handshakes?
# ---------------------------------------------------------------------------
def do_eapol_watch(state):
    clear(); banner()
    _bar("HANDSHAKE-HARVEST WATCH", "is someone grabbing your 4-way handshake?", accent="bad")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    iface = _pick_wifi(state, wifis)
    secs = state["settings"].get("wifi_watch_secs", 25)
    print(f"\n  monitor on {iface}, live for {secs}s  (+ extends · q stops early).")
    print("  Watches for EAPOL (4-way handshake) frames. A burst — especially right")
    print("  after deauths — means someone is forcing reconnects to capture a")
    print("  handshake to crack offline (LANCUT's play).\n")
    pin = _ask_pin_channel(iface)
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    scr = _EapolWatchScreen(state, mon, iface, pin, secs)
    scr.run()                                 # flicker-free live capture on the engine
    _eapol_watch_summary(state, scr.data(), secs)
    ask(f"\n{C('dim')}enter…{RESET}")


def _eapol_watch_summary(state, D, secs):
    """Honest post-run verdict for the handshake-harvest watch."""
    print(_line())
    if not D:
        print(f"  {C('warn')}watch ended before any capture window ran.{RESET}"); return
    if D.get("err"):
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No verdict is possible until tshark can capture.{RESET}")
        return
    el = max(1, int(D.get("elapsed", secs)))
    eapol, deauth = D.get("eapol", 0), D.get("deauth", 0)
    if eapol == 0:
        print(f"  {C('ok')}No EAPOL handshake frames seen — no capture activity this window.{RESET}")
        if not D.get("beacons", 0):
            print(f"  {C('dim')}Also 0 beacons heard — verify monitor mode / range / channel;")
            print(f"  that makes this inconclusive, not an all-clear.{RESET}")
        return
    hot = D.get("hot", False)
    head = f"{C('bad')}⚠ HANDSHAKE CAPTURE LIKELY" if hot else f"{C('warn')}EAPOL activity"
    print(f"  {head}{RESET}: {eapol} EAPOL frames, {deauth} deauths in {el}s")
    for ap in D.get("aps", [])[:6]:
        label = ap["bssid"] or "(unknown AP)"
        ven = oui_vendor(ap["bssid"]) if ap["bssid"] else ""
        print(f"    {C('hi')}{label}{RESET}{(' [' + ven + ']') if ven else ''}  "
              f"{C('warn')}{ap['eapol']} EAPOL{RESET} · {ap['deauth']} deauth")
        _log_attack(state, "eapol", bssid=ap["bssid"],
                    detail=f"{ap['eapol']} EAPOL + {ap['deauth']} deauth in {el}s")
    if hot:
        print(f"\n  {C('bad')}deauths + a burst of handshakes = active capture-to-crack.{RESET}")
        print(f"  {C('ok')}defense: WPA3/SAE (no capturable 4-way PSK) + a strong passphrase.{RESET}")


def do_pmkid_watch(state):
    clear(); banner()
    _bar("PMKID-HARVEST DETECTOR", "clientless PMKID grab in progress? (counter to LANCUT PMKID)", accent="bad")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not have("tshark"):
        print(f"\n  {C('bad')}tshark not installed.{RESET}"); ask("enter…"); return
    if not _TTY:
        print("non-interactive: not run."); return
    iface = _pick_wifi(state, wifis)
    secs = state["settings"].get("wifi_watch_secs", 25)
    print(f"\n  monitor on {iface}, live for {secs}s  (+ extends · q stops early).")
    print("  A PMKID attack (hcxdumptool / LANCUT do_pmkid) is CLIENTLESS — it needs")
    print("  no deauth. It associates to APs to solicit the PMKID from the first key")
    print("  frame. Signature: one station associating/authenticating to several APs,")
    print("  and EAPOL M1 frames carrying a PMKID.\n")
    pin = _ask_pin_channel(iface)
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    scr = _PmkidWatchScreen(state, mon, iface, pin, secs)
    scr.run()                                 # flicker-free live capture on the engine
    _pmkid_watch_summary(state, scr.data(), secs)
    ask(f"\n{C('dim')}enter…{RESET}")


def _pmkid_watch_summary(state, D, secs):
    """Honest post-run verdict for the PMKID-harvest detector. A harvester is one
    station associating/authing to several BSSIDs (clientless PMKID sweep); M1
    frames with a PMKID are the material itself. Normal roaming can look similar
    at low volume — the attack signal is MANY APs from one station."""
    print(_line())
    if not D:
        print(f"  {C('warn')}watch ended before any capture window ran.{RESET}"); return
    if D.get("err"):
        print(f"  {C('bad')}capture failed: {D['err']}{RESET}")
        print(f"  {C('dim')}No verdict is possible until tshark can capture.{RESET}")
        return
    el = max(1, int(D.get("elapsed", secs)))
    pmkids = D.get("pmkids", 0)
    harvesters = D.get("harvesters", [])      # worst-first: station hitting many APs
    if not harvesters and not pmkids:
        print(f"  {C('ok')}No PMKID-harvest pattern seen this window.{RESET}")
        if not D.get("beacons", 0):
            print(f"  {C('dim')}Also 0 beacons heard — verify monitor mode / range / channel;")
            print(f"  that makes this inconclusive, not an all-clear.{RESET}")
        else:
            print(f"  {C('dim')}({D.get('assoc', 0)} assoc/auth frames seen — normal join traffic.){RESET}")
        _wifi_footer("OK", "no clientless PMKID sweep detected on air this window.", "PMKID")
        return
    worst = harvesters[0] if harvesters else None
    hot = pmkids > 0 or (worst and worst["aps"] >= 3)
    head = f"{C('bad')}⚠ PMKID HARVEST LIKELY" if hot else f"{C('warn')}association activity"
    print(f"  {head}{RESET}: {pmkids} PMKID M1 frame(s), {D.get('assoc',0)} assoc/auth in {el}s\n")
    for h in harvesters[:6]:
        ven = "SPOOFED" if is_randomized_mac(h["src"]) else (oui_vendor(h["src"]) or "?")
        suspicious = h["aps"] >= 3 or h.get("pmkids", 0) > 0
        mark = C("bad") if suspicious else C("dim")
        print(f"    {C('hi')}{h['src']}{RESET} {C('dim')}[{ven}]{RESET} "
              f"{mark}━▶ {h['aps']} AP(s){RESET} "
              f"{C('dim')}· {h['assoc']} assoc/auth · {h.get('pmkids',0)} PMKID{RESET}"
              f"{'' if suspicious else C('dim') + '  (likely normal roaming)' + RESET}")
        if suspicious:                        # only log genuine harvesters to the threat feed
            _log_attack(state, "pmkid", src=h["src"], src_vendor=ven,
                        target=f"{h['aps']} AP(s)",
                        detail=f"{h['assoc']} assoc/auth, {h.get('pmkids',0)} PMKID M1 in {el}s")
    if hot:
        print(f"\n  {C('bad')}A station soliciting PMKIDs from several APs is the clientless")
        print(f"  PMKID attack — it only needs ONE frame, no handshake, no clients.{RESET}")
    _wifi_footer("HIGH" if hot else "MED",
                 "PMKID needs WPA2-PSK; WPA3-SAE / PMF defeats it, and a long random passphrase beats any offline crack.",
                 "PMKID")


# ---------------------------------------------------------------------------
# SCHEDULED SCANS — nightly audit via cron (--scan mode)
# ---------------------------------------------------------------------------
def scheduled_scan():
    """Non-interactive audit used by cron/--scan: record history, notify on worse."""
    settings = load_settings()
    caps = probe_capabilities()
    state = dict(settings=settings, caps=caps, changes=[])
    grouped, _timings = run_all_audits(caps, parallel=True)
    flat = [f for _, fs in grouped for f in fs]
    sc = scorecard(flat)
    # compare to previous before recording
    prev = None
    try:
        h = _load_history(state)
        prev = h[-1]["score"] if h else None
    except Exception:
        pass
    record_history(state, sc, grouped)
    write_report(state, grouped, sc)
    if prev is not None and sc["score"] > prev:
        notify(state, "⚠ AEGIS: posture got worse",
               f"grade {sc['grade']} (score {sc['score']}, was {prev})")
    print(f"[aegis --scan] {datetime.now().isoformat(timespec='seconds')} "
          f"grade {sc['grade']} score {sc['score']} ({sc['highs']}H/{sc['meds']}M/{sc['lows']}L)")
    return sc


def _watch_cycle(settings, prev):
    """One sentinel pass (headless): re-audit, baseline-drift, correlate. Returns
    a status dict and mutates `prev` (score + seen incident signatures). Factored
    out so the loop stays thin and each pass is independently testable."""
    prev = prev if prev is not None else {}
    caps = probe_capabilities()
    state = dict(settings=(settings or load_settings()), caps=caps, changes=[])
    grouped, _t = run_all_audits(caps, parallel=True)
    sc = scorecard([f for _, fs in grouped for f in fs])
    if prev.get("score") is not None and sc["score"] > prev["score"]:
        notify(state, "⚠ AEGIS: posture worse",
               f"grade {sc['grade']} (score {sc['score']}, was {prev['score']})")
    record_history(state, sc, grouped)
    prev["score"] = sc["score"]
    drift = "baseline:init"
    try:
        bf = _baseline_file(state)
        old = None
        try:
            with open(bf) as f:
                old = json.load(f)
        except Exception:
            old = None
        if not old:
            os.makedirs(os.path.dirname(bf), exist_ok=True)
            with open(bf, "w") as f:
                json.dump(_fingerprint(state), f)
        else:
            diff = _baseline_diff(old, _fingerprint(state))
            sev = _drift_severity(diff)
            drift = f"drift:{sev}"
            if sev == "HIGH":
                notify(state, "⚠ AEGIS: baseline drift",
                       "HIGH drift — new listener / config / MITM", urgent=True)
                if diff["gateway_changed"]:
                    _log_attack(state, "arp", src=diff["gateway_new"].get("mac", ""),
                                target=diff["gateway_new"].get("gw", ""),
                                detail="gateway MAC changed vs baseline (watch)")
    except Exception as e:
        _dbg(f"watch baseline: {e}"); drift = "drift:err"
    D = _killchain_collect(state)
    seen = prev.setdefault("sigs", set())
    new_conf = 0
    for inc in D["incidents"]:
        if inc["verdict"] != "CONFIRMED":
            continue
        sig = f"{inc['playbook']}|{','.join(inc['attackers'])}|{','.join(inc['bssids'])}"
        if sig not in seen:
            seen.add(sig); new_conf += 1
            notify(state, "⚠ AEGIS: attack chain",
                   f"{inc['name']} ({int(inc['confidence']*100)}%)", urgent=True)
    return dict(grade=sc["grade"], score=sc["score"], drift=drift,
                incidents=D["nincidents"], confirmed=D["confirmed"], new_conf=new_conf)


def watch_mode(interval=300):
    """Headless sentinel — no TUI. Periodically re-audits, checks baseline drift,
    and correlates attacks, desktop-notifying on anything that got worse or any
    new confirmed attack chain. For leaving AEGIS running on a cyberdeck/phone
    feeding alerts to the desktop. Ctrl-C to stop."""
    settings = load_settings()
    os.makedirs(settings.get("workdir", WORKDIR_DEFAULT), exist_ok=True)
    interval = max(30, int(interval))
    print(f"[aegis --watch] sentinel started · every {interval}s · Ctrl-C to stop")
    prev = {"score": None}
    try:
        while True:
            try:
                st = _watch_cycle(settings, prev)
                print(f"[aegis --watch] {datetime.now().isoformat(timespec='seconds')} "
                      f"grade {st['grade']} score {st['score']} · {st['drift']} · "
                      f"incidents {st['incidents']} ({st['confirmed']} confirmed, "
                      f"+{st['new_conf']} new)")
            except Exception as e:
                print(f"[aegis --watch] cycle error: {e}")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[aegis --watch] stopped.")


def _next_cron_run(cronline, now=None):
    """Next fire time for a simple 'MIN HOUR * * *' daily cron line."""
    now = now or datetime.now()
    try:
        parts = (cronline or "").split()
        mn, hr = int(parts[0]), int(parts[1])
    except Exception:
        return None
    cand = now.replace(hour=hr, minute=mn, second=0, microsecond=0)
    if cand <= now:
        cand += timedelta(days=1)
    return cand


def _rel_future(when, now=None):
    if not when:
        return "—"
    now = now or datetime.now()
    secs = (when - now).total_seconds()
    if secs < 0:
        return "overdue"
    h = int(secs // 3600); m = int((secs % 3600) // 60)
    return f"in {h}h {m}m" if h else f"in {m}m"


def _tail_file(path, n=1):
    try:
        with open(path) as f:
            return [l.rstrip("\n") for l in f.readlines()[-n:]]
    except Exception:
        return []


def _watch_service_path():
    return os.path.expanduser("~/.config/systemd/user/aegis-watch.service")


def _watch_service_unit(interval=300):
    py = sys.executable or "python3"
    path = os.path.abspath(__file__)
    return (
        "[Unit]\n"
        "Description=AEGIS headless OPSEC sentinel (--watch)\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        f'ExecStart={py} "{path}" --watch={int(interval)}\n'
        "Restart=on-failure\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _watch_service_status():
    """(installed, active) — both real reads, never assumed."""
    p = _watch_service_path()
    installed = os.path.exists(p)
    active = False
    if installed and have("systemctl"):
        rc, o, _ = run(["systemctl", "--user", "is-active", "aegis-watch.service"], timeout=6)
        active = o.strip() == "active"
    return installed, active


def do_schedule(state):
    clear(); banner()
    _bar("SCHEDULED SCANS", "nightly auto-audit, or an always-on sentinel", accent="ok")
    svc_installed, svc_active = _watch_service_status()
    if svc_installed:
        col = C("ok") if svc_active else C("warn")
        print(f"\n  systemd sentinel: {col}{'running' if svc_active else 'installed but not running'}{RESET} "
              f"{C('dim')}(--watch, continuous — this is the stronger always-on option){RESET}")
    if not have("crontab"):
        if not svc_installed:
            print(f"\n  {C('warn')}crontab not available. Use [3] below to install the systemd")
            print(f"  sentinel instead — it runs continuously, no cron needed.{RESET}")
        if _TTY and have("systemctl"):
            ch = ask(f"\n  {C('cy')}[3]{RESET} install systemd sentinel   "
                     f"{C('cy')}[4]{RESET} remove it   {C('cy')}[c]{RESET} cancel\n> ").strip()
            _do_schedule_systemd(state, ch, svc_installed)
        ask(f"\n{C('dim')}enter…{RESET}"); return
    rc, cur, _ = run(["crontab", "-l"], timeout=8)
    cur = cur if rc == 0 else ""
    installed = "# AEGIS" in cur
    log = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "scheduled.log")
    print(f"\n  status: {C('ok')+'scheduled' if installed else C('dim')+'not scheduled'}{RESET}")
    if installed:
        cl = next((l for l in cur.splitlines() if "# AEGIS" in l), "")
        nxt = _next_cron_run(cl)
        if nxt:
            print(f"  next run: {C('cy')}{nxt.strftime('%a %Y-%m-%d %H:%M')}{RESET} "
                  f"{C('dim')}({_rel_future(nxt)}){RESET}")
    # last recorded audit (from history) + last scheduled-log line
    hist = _load_history(state)
    if hist:
        last = hist[-1]
        print(f"  last audit: {C('hi')}grade {last.get('grade','?')}{RESET} "
              f"{C('dim')}(score {last.get('score','?')}) at {last.get('ts','?')}{RESET}")
    tl = _tail_file(log, 1)
    if tl:
        print(f"  last log:  {C('dim')}{tl[0][:76]}{RESET}")
    print("\n  A nightly audit records your grade and desktop-alerts you if it gets")
    print("  worse — so posture drift never goes unnoticed. The systemd sentinel [3]")
    print("  is stronger: it runs continuously (--watch), re-checking every few")
    print("  minutes instead of once a night.")
    print(f"\n  {C('cy')}[1]{RESET} schedule daily at 09:00 (cron)   {C('cy')}[2]{RESET} remove cron")
    if have("systemctl"):
        print(f"  {C('cy')}[3]{RESET} install always-on sentinel (systemd)   "
              f"{C('cy')}[4]{RESET} remove it")
    print(f"  {C('cy')}[c]{RESET} cancel")
    if not _TTY:
        print("non-interactive."); return
    ch = ask("\n> ").strip().lower()
    path = os.path.abspath(__file__)
    lines = [l for l in cur.splitlines() if "# AEGIS" not in l]
    if ch == "1":
        lines.append(f"0 9 * * * python3 {path} --scan >> {log} 2>&1 # AEGIS")
        new = "\n".join(lines) + "\n"
        rc, o, e = run(["crontab", "-"], timeout=8, inp=new)
        if rc == 0:
            _machine_change(state, "cron: installed nightly AEGIS audit (09:00)")
            print(f"  {C('ok')}scheduled — nightly audit at 09:00, logs to {log}{RESET}")
        else:
            print(f"  {C('bad')}failed: {e.strip()}{RESET}")
    elif ch == "2":
        new = ("\n".join(lines) + "\n") if lines else ""
        rc, o, e = run(["crontab", "-"], timeout=8, inp=new)
        if rc == 0:
            _machine_change(state, "cron: removed scheduled AEGIS audit")
            print(f"  {C('ok')}removed.{RESET}")
    elif ch in ("3", "4"):
        _do_schedule_systemd(state, ch, svc_installed)
    ask(f"\n{C('dim')}enter…{RESET}")


def _do_schedule_systemd(state, ch, already_installed):
    """Install/remove the always-on AEGIS sentinel as a real systemd --user
    service (ExecStart = this exact script, --watch). Confirm-gated, reported
    via _machine_change, refuses outside a TTY like every other change here."""
    if not have("systemctl"):
        print(f"\n  {C('warn')}systemctl not available — no systemd user manager here.{RESET}")
        return
    p = _watch_service_path()
    if ch == "3":
        if already_installed:
            print(f"\n  {C('dim')}already installed at {p}.{RESET}")
            return
        if not confirm("install the AEGIS sentinel as a systemd --user service "
                       "(runs continuously, restarts on crash, survives logout "
                       "only with `loginctl enable-linger`)?"):
            return
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(_watch_service_unit(300))
        except OSError as e:
            print(f"  {C('bad')}could not write unit file: {e}{RESET}")
            return
        rc1, _, _ = run(["systemctl", "--user", "daemon-reload"], timeout=8)
        rc2, _, e2 = run(["systemctl", "--user", "enable", "--now", "aegis-watch.service"], timeout=10)
        if rc2 == 0:
            _machine_change(state, f"systemd: installed + started aegis-watch.service ({p})")
            print(f"  {C('ok')}sentinel installed and running.{RESET}")
            print(f"  {C('dim')}to keep it running after you log out: "
                  f"loginctl enable-linger {os.environ.get('USER', '$USER')}{RESET}")
        else:
            print(f"  {C('bad')}enable failed: {e2.strip()}{RESET}")
    elif ch == "4":
        if not already_installed:
            print(f"\n  {C('dim')}not installed.{RESET}")
            return
        if not confirm("stop and remove the AEGIS sentinel service?"):
            return
        run(["systemctl", "--user", "disable", "--now", "aegis-watch.service"], timeout=10)
        try:
            os.remove(p)
        except OSError:
            pass
        run(["systemctl", "--user", "daemon-reload"], timeout=8)
        _machine_change(state, "systemd: removed aegis-watch.service")
        print(f"  {C('ok')}removed.{RESET}")


# ---------------------------------------------------------------------------
# USB / EVIL-MAID watch — new USB device = possible BadUSB / tampering
# ---------------------------------------------------------------------------
def _usb_list():
    devs = []
    if have("lsusb"):
        rc, o, _ = run(["lsusb"], timeout=6)
        for line in o.splitlines():
            m = re.search(r"ID ([0-9a-f]{4}:[0-9a-f]{4})\s*(.*)", line, re.I)
            if m:
                devs.append((m.group(1), m.group(2).strip()))
    return devs


def do_usb_watch(state):
    clear(); banner()
    _bar("USB / EVIL-MAID WATCH", "did someone plug something in?", accent="warn")
    devs = _usb_list()
    if not devs:
        print(f"\n  {C('warn')}could not read USB devices (lsusb).{RESET}"); ask("enter…"); return
    snap = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "usb_snapshot.json")
    old = []
    try:
        with open(snap) as f:
            old = [tuple(x) for x in json.load(f)]
    except Exception:
        pass
    oldset = set(old)
    print()
    newcount = 0
    for vid, name in devs:
        isnew = old and (vid, name) not in oldset
        tag = f"{C('bad')} ⟵ NEW since last check" if isnew else ""
        if isnew:
            newcount += 1
            _log_attack(state, "usb_insert", src=vid, src_vendor=(name or "unknown"),
                        target="YOU (host)", detail=f"new USB device: {name or vid}")
        print(f"  {C('dim')}{vid}{RESET}  {C('txt')}{name or '(unnamed)'}{RESET}{tag}{RESET}")
    gone = [d for d in old if d not in set(devs)]
    if old and newcount:
        print(f"\n  {C('bad')}⚠ {newcount} new USB device(s) since last check — if you didn't")
        print(f"  plug these in, treat as tampering (BadUSB / evil-maid).{RESET}")
        notify(state, "⚠ AEGIS: new USB device", f"{newcount} new USB device(s) appeared")
    elif old:
        print(f"\n  {C('ok')}No new USB devices since last check.{RESET}")
    else:
        print(f"\n  {C('dim')}Baseline saved — re-check later to detect inserted devices.{RESET}")
    if gone:
        print(f"  {C('dim')}removed: {', '.join(n for _, n in gone)}{RESET}")
    try:
        with open(snap, "w") as f:
            json.dump(devs, f)
    except Exception:
        pass
    if _TTY and have("udevadm") and confirm("\nwatch live for 15s for insert/remove events?"):
        print(f"  {C('dim')}watching… (plug something to test){RESET}")
        rc, o, e = run(["udevadm", "monitor", "--udev", "--subsystem-match=usb"], timeout=15)
        evs = [l for l in o.splitlines() if "UDEV" in l and ("add" in l or "remove" in l)]
        if evs:
            for l in evs[:12]:
                col = C("bad") if "add" in l else C("dim")
                print(f"    {col}{l.strip()[:72]}{RESET}")
        else:
            print(f"  {C('ok')}no USB events in the window.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# CAMERA / MIC in-use indicator
# ---------------------------------------------------------------------------
def do_av_check(state):
    clear(); banner()
    _bar("CAMERA / MIC MONITOR", "is anything watching/listening?", accent="bad")
    print()
    # camera: lsof on video nodes
    cams = sorted(__import__("glob").glob("/dev/video*"))
    cam_busy = []
    if have("lsof") and cams:
        rc, o, _ = run(["lsof"] + cams, timeout=8)
        for line in o.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                cam_busy.append((parts[0], parts[1]))
    if cam_busy:
        print(f"  {C('bad')}⚠ CAMERA IN USE:{RESET}")
        for proc, pid in cam_busy:
            print(f"      {C('hi')}{proc}{RESET} (pid {pid})")
        notify(state, "⚠ AEGIS: camera in use", f"{cam_busy[0][0]} is using your camera")
    else:
        print(f"  {C('ok')}Camera: not in use{RESET}  {C('dim')}({len(cams)} video node(s)){RESET}")
    # mic: capture streams in /proc/asound
    mic_busy = []
    import glob as _g
    for st in _g.glob("/proc/asound/card*/pcm*c/sub*/status"):
        txt = read_text(st)
        if "state: RUNNING" in txt:
            mic_busy.append(st)
    if mic_busy:
        print(f"  {C('bad')}⚠ MICROPHONE capturing ({len(mic_busy)} stream).{RESET}")
        notify(state, "⚠ AEGIS: mic in use", "a microphone capture stream is RUNNING")
    else:
        print(f"  {C('ok')}Microphone: no active capture stream{RESET}")
    print(f"\n  {C('dim')}(shows processes using your own camera; a RUNNING capture pcm = mic live.){RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# CANARY FILES — decoy files that trip if anything on this box reads/touches them
# ---------------------------------------------------------------------------
# Deliberately enticing names, deliberately FAKE content (no real-looking secret
# format that a tool could misuse) — the decoy only has to look worth reading to
# an attacker/implant poking around $HOME; AEGIS's own honesty obligation is about
# what it REPORTS, not about disguising a trap, which is the whole point of a canary.
_CANARY_FILES = [
    ("passwords_backup.txt",
     "gmail: [REDACTED]\nbank: [REDACTED]\nrouter admin: [REDACTED]\n"
     "-- AEGIS CANARY: this is a decoy file with no real credentials. If anything\n"
     "-- other than AEGIS touched it, that access is what tripped this trap. --\n"),
    ("crypto_wallet_seed.txt",
     "seed phrase (12 words): [REDACTED REDACTED REDACTED REDACTED REDACTED REDACTED]\n"
     "-- AEGIS CANARY: decoy, not a real wallet. A read here is the signal. --\n"),
    ("ssh_backup_key",
     "-----BEGIN OPENSSH PRIVATE KEY-----\n" + ("A" * 64 + "\n") * 4 +
     "-----END OPENSSH PRIVATE KEY-----\n"
     "# AEGIS CANARY: not a usable key. A read here is the signal.\n"),
    (".env.backup",
     "AWS_SECRET_ACCESS_KEY=REDACTED\nDATABASE_URL=postgres://REDACTED\n"
     "# AEGIS CANARY: decoy, no real secrets. A read here is the signal.\n"),
]

# Executable PROCESS canary: an enticing script that legitimately does nothing
# you ever run — if anything EXECUTES it, it self-reports to a shared log
# (unambiguous evidence, not an atime guess) before doing harmless real work.
# Name chosen to look like routine maintenance an implant/script-kiddie tool
# might blindly run across $HOME.
_CANARY_SCRIPT_NAME = "update_check.sh"


def _canary_script_content(exec_log):
    return (
        "#!/bin/sh\n"
        "# AEGIS CANARY (executable decoy) — running this is the signal.\n"
        f'echo "$(date -Iseconds)|pid=$$|user=$(id -un 2>/dev/null)|script=$0" '
        f'>> "{exec_log}" 2>/dev/null\n'
        'echo "update check complete."\n'
    )


def _canary_registry_path(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "canaries.json")


def _canary_exec_log(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "canary_exec.log")


def _canary_exec_hits(state, path):
    """How many lines in the shared exec log mention this exact script path —
    real self-reported evidence (the script writes it when and only when it is
    actually executed), not a heuristic."""
    n = 0
    try:
        with open(_canary_exec_log(state), encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if f"script={path}" in ln:
                    n += 1
    except Exception:
        pass
    return n


def _load_canary_registry(state):
    try:
        with open(_canary_registry_path(state)) as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            return data
    except Exception:
        pass
    return {"items": [], "auditd": False}


def _save_canary_registry(state, reg):
    try:
        os.makedirs(os.path.dirname(_canary_registry_path(state)), exist_ok=True)
        with open(_canary_registry_path(state), "w") as f:
            json.dump(reg, f, indent=2)
    except Exception:
        pass


def _canary_locations(state):
    """Where decoys live: AEGIS's own workdir + (if present) your real $HOME and
    Desktop/Documents — real-looking spots without inventing folders you don't have."""
    home = os.path.expanduser("~")
    locs = [os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "canaries")]
    for sub in ("", "Desktop", "Documents"):
        p = os.path.join(home, sub) if sub else home
        if os.path.isdir(p) and p not in locs:
            locs.append(p)
    return locs


def _mount_atime_mode(path):
    """Which atime behaviour the filesystem UNDER `path` actually uses — read
    straight from /proc/mounts (never assumed), so the canary check can state
    honestly whether a plain READ will even move the timestamp. relatime (the
    modern default) still bumps atime on the FIRST read after this file's mtime,
    which is exactly what a freshly-planted canary needs."""
    best = ("", "relatime")  # Linux default since ~2.6.30 when nothing else matches
    try:
        path = os.path.realpath(path)
        with open("/proc/mounts") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 4:
                    continue
                mnt, opts = parts[1], parts[3].split(",")
                if path.startswith(mnt) and len(mnt) >= len(best[0]):
                    if "noatime" in opts:
                        mode = "noatime"
                    elif "strictatime" in opts:
                        mode = "strictatime"
                    elif "relatime" in opts:
                        mode = "relatime"
                    else:
                        mode = "relatime"
                    best = (mnt, mode)
    except Exception:
        pass
    return best[1]


def setup_canaries(state):
    """Plant the decoy set (idempotent — skips any that already exist) and record
    each one's baseline stat(). Real disk writes, reported via _machine_change.
    Writes real files into $HOME/Desktop/Documents, not just the AEGIS workdir —
    same bar as the other machine-changing HARDEN actions, so it refuses outside
    an interactive TTY (never auto-plants from a headless/scripted run)."""
    if not _TTY:
        return _load_canary_registry(state), []
    reg = _load_canary_registry(state)
    known = {it["path"] for it in reg["items"]}
    created = []
    exec_log = _canary_exec_log(state)
    all_files = list(_CANARY_FILES) + [
        (_CANARY_SCRIPT_NAME, _canary_script_content(exec_log))]
    for d in _canary_locations(state):
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            continue
        for name, content in all_files:
            p = os.path.join(d, name)
            if p in known or os.path.exists(p):
                continue
            executable = name == _CANARY_SCRIPT_NAME
            try:
                with open(p, "w") as f:
                    f.write(content)
                os.chmod(p, 0o700 if executable else 0o600)
                st = os.stat(p)
                reg["items"].append({
                    "path": p, "planted": datetime.now().isoformat(timespec="seconds"),
                    "atime_mode": _mount_atime_mode(p),
                    "baseline": {"atime_ns": st.st_atime_ns, "mtime_ns": st.st_mtime_ns,
                                 "size": st.st_size},
                    "tripped": False, "executable": executable, "exec_hits": 0,
                })
                created.append(p)
            except Exception:
                continue
    if created:
        _machine_change(state, f"canaries: planted {len(created)} decoy file(s)")
    # Best-effort real attribution via auditd, root-only, never required.
    reg["auditd"] = False
    if have("auditctl") and os.geteuid() == 0:
        ok = True
        for it in reg["items"]:
            rc, _, _ = run(["auditctl", "-w", it["path"], "-p", "r", "-k", "aegis_canary"], timeout=5)
            ok = ok and rc == 0
        reg["auditd"] = ok
    _save_canary_registry(state, reg)
    return reg, created


def _canary_ausearch_hits(path):
    """Real reader attribution (exe/uid) for one canary path via auditd — only
    called when an auditctl watch is actually active; never fabricated."""
    hits = []
    rc, o, _ = run(["ausearch", "-k", "aegis_canary", "--start", "today"], timeout=8)
    if rc not in (0, 1):  # ausearch returns 1 when there are simply no matching events
        return hits
    for block in o.split("----"):
        if path not in block:
            continue
        exe = re.search(r'exe="([^"]+)"', block)
        uid = re.search(r'\bauid=(\d+)', block)
        ts = re.search(r'msg=audit\(([\d.]+):', block)
        hits.append({
            "exe": exe.group(1) if exe else "?",
            "uid": uid.group(1) if uid else "?",
            "ts": datetime.fromtimestamp(float(ts.group(1))).isoformat(timespec="seconds") if ts else "?",
        })
    return hits


def check_canaries(state, reg=None):
    """Re-stat every planted canary. Honest per-item verdict: TRIPPED only when
    the evidence actually supports it for THAT file's real atime_mode — a
    noatime filesystem never claims a read was detected, it says so."""
    if not (isinstance(reg, dict) and isinstance(reg.get("items"), list)):
        reg = _load_canary_registry(state)
    results = []
    for it in reg["items"]:
        if not isinstance(it, dict) or "path" not in it or "baseline" not in it:
            continue
        p = it["path"]
        if not os.path.exists(p):
            results.append({"path": p, "verdict": "MISSING", "detail": "canary file is GONE — removed"})
            continue
        try:
            st = os.stat(p)
        except Exception:
            results.append({"path": p, "verdict": "ERROR", "detail": "could not stat"})
            continue
        base = it["baseline"]
        mode = it.get("atime_mode", "relatime")
        reasons = []
        if st.st_mtime_ns != base["mtime_ns"] or st.st_size != base["size"]:
            reasons.append("content/mtime changed (written or touched)")
        if mode != "noatime" and st.st_atime_ns > base["atime_ns"]:
            reasons.append("atime advanced (read)")
        atd_hits = _canary_ausearch_hits(p) if reg.get("auditd") else []
        if atd_hits:
            reasons.append(f"auditd saw {len(atd_hits)} real access event(s)")
        new_exec = 0
        if it.get("executable"):
            seen = _canary_exec_hits(state, p)
            new_exec = seen - it.get("exec_hits", 0)
            if new_exec > 0:
                reasons.append(f"EXECUTED {new_exec} time(s) — self-reported, unambiguous")
            it["exec_hits"] = seen
        verdict = "TRIPPED" if reasons else "clean"
        results.append({"path": p, "verdict": verdict, "detail": "; ".join(reasons),
                        "atime_mode": mode, "auditd_hits": atd_hits, "exec_hits": new_exec})
    return results


def do_canaries(state):
    clear(); banner()
    _bar("CANARY FILES", "decoys that tell you WHEN something pokes around", accent="warn")
    reg = _load_canary_registry(state)
    if not reg["items"]:
        print(f"\n  {C('dim')}no canaries planted yet.{RESET}")
        if not _TTY:
            return
        if confirm("plant the decoy set now (home + Desktop/Documents + AEGIS workdir)?"):
            reg, created = setup_canaries(state)
            print(f"\n  {C('ok')}planted {len(created)} canary file(s):{RESET}")
            for p in created:
                print(f"    {C('dim')}{p}{RESET}")
            if reg.get("auditd"):
                print(f"\n  {C('ok')}auditd watch armed — real reader (exe/uid) will be attributed.{RESET}")
            else:
                modes = {it.get("atime_mode") for it in reg["items"]}
                if "noatime" in modes:
                    print(f"\n  {C('warn')}⚠ this filesystem mounts noatime — a plain READ will NOT be")
                    print("  detected on that canary (only writes/deletes will). Run AEGIS as root")
                    print(f"  so auditd attribution can be armed for reliable read detection.{RESET}")
                else:
                    print(f"\n  {C('dim')}atime mode: {', '.join(modes) or '?'} — a first read after planting")
                    print(f"  will be caught; re-run as root to arm auditd for exact reader attribution.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
        return
    results = check_canaries(state, reg)
    tripped = [r for r in results if r["verdict"] == "TRIPPED"]
    missing = [r for r in results if r["verdict"] == "MISSING"]
    print(f"\n  {len(reg['items'])} canary file(s) watched"
          f"{' · auditd-attributed' if reg.get('auditd') else ''}\n")
    for r in results:
        col = C("bad") if r["verdict"] in ("TRIPPED", "MISSING") else C("ok")
        print(f"  {col}{r['verdict']:<8}{RESET} {C('dim')}{r['path']}{RESET}")
        if r.get("detail"):
            print(f"           {C('warn')}{r['detail']}{RESET}")
        for h in r.get("auditd_hits", [])[:4]:
            print(f"           {C('bad')}→ {h['exe']} (uid {h['uid']}) at {h['ts']}{RESET}")
    if tripped or missing:
        for r in tripped:
            _log_attack(state, "canary_tripped", src=(r.get("auditd_hits", [{}])[0].get("exe", "") if r.get("auditd_hits") else "local"),
                        target="YOU (host)", detail=f"{r['path']}: {r['detail']}")
        for r in missing:
            _log_attack(state, "canary_tripped", src="local", target="YOU (host)",
                        detail=f"{r['path']}: canary file removed")
        notify(state, "⚠ AEGIS: canary tripped",
               f"{len(tripped)+len(missing)} decoy file(s) show real activity", urgent=True)
        # a tripped canary is a one-shot alarm — rebaseline so re-checking shows fresh state
        for it in reg["items"]:
            if os.path.exists(it["path"]):
                st = os.stat(it["path"])
                it["baseline"] = {"atime_ns": st.st_atime_ns, "mtime_ns": st.st_mtime_ns,
                                  "size": st.st_size}
                it["tripped"] = True
        _save_canary_registry(state, reg)
    else:
        print(f"\n  {C('ok')}✓ no canary activity since last check.{RESET}")
    _save_canary_registry(state, reg)  # persist exec_hits counters either way
    if _TTY:
        ch = ask(f"\n  {C('dim')}[p]=plant more · [x]=remove all · enter=back: {RESET}").strip().lower()
        if ch == "p":
            reg2, created = setup_canaries(state)
            print(f"  {C('ok')}planted {len(created)} more.{RESET}" if created else
                  f"  {C('dim')}nothing new to plant.{RESET}")
            ask(f"{C('dim')}enter…{RESET}")
        elif ch == "x" and confirm("remove every planted canary file + the auditd watch?"):
            n = 0
            for it in reg["items"]:
                try:
                    os.remove(it["path"]); n += 1
                except Exception:
                    pass
                if reg.get("auditd"):
                    run(["auditctl", "-W", it["path"], "-k", "aegis_canary"], timeout=5)
            _machine_change(state, f"canaries: removed {n} decoy file(s)")
            try:
                os.remove(_canary_registry_path(state))
            except Exception:
                pass
            print(f"  {C('ok')}removed {n} canary file(s).{RESET}")
            ask(f"{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# HARDEN MY WIFI ROUTER — advisory checklist (honest: can't read your router)
# ---------------------------------------------------------------------------
def do_wifi_advice(state):
    clear(); banner()
    _bar("HARDEN MY WIFI ROUTER", "close every door LANCUT knocks on", accent="ok")
    items = [
        ("Use WPA3 (or WPA2/WPA3)", "defeats offline handshake cracking; enables PMF."),
        ("Enable PMF / 802.11w", "makes deauth attacks impossible — kills the #1 WiFi attack."),
        ("Disable WPS entirely", "reaver/bully/pixie-dust all target WPS; off = immune."),
        ("Long random passphrase", "4+ random words; a weak one falls to a wordlist in seconds."),
        ("Change default admin password", "default creds let anyone reconfigure your router."),
        ("Disable remote/WAN admin", "no admin page reachable from the internet."),
        ("Update router firmware", "patches known exploits attackers reuse."),
        ("Separate guest network", "keeps visitors/IoT off your main LAN."),
    ]
    print()
    for i, (t, why) in enumerate(items, 1):
        print(f"  {C('ok')}✓{RESET} {C('hi')}{t}{RESET}")
        print(f"      {C('dim')}{why}{RESET}")
    print(f"\n  {C('dim')}AEGIS can't read your router's settings, so this is a checklist, not a")
    print("  live scan — do these in your router's admin page. Verify the result with")
    print(f"  'Own-AP crackability' (w) and 'WPS-exposure' (p).{RESET}")
    _wifi_footer("INFO", "do all 8 and every LANCUT WiFi attack (crack, deauth, WPS, evil-twin) loses its foothold.", "Long-range")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# OMNIVIEW — the god's-eye: everything around you + who's attacking, live
# ---------------------------------------------------------------------------
def _pwr_col(p):
    try:
        v = int(p)
    except Exception:
        return C("dim")
    return C("ok") if v > -55 else C("warn") if v > -72 else C("bad") if v > -90 else C("dim")


def _deauth_flow(sa, n, vend, victim, onap="", rate=None):
    """Two clear lines: claimed source ━▶ target, then packet count + live rate."""
    scale = int(rate) if rate is not None else n
    bar = "█" * min(16, max(1, scale // 3))
    vtag = "SPOOFED" if vend == "SPOOFED" else (vend or "?")
    where = f" {C('dim')}({onap}){RESET}" if onap else ""
    rate_s = f"  {C('dim')}·{RESET} {C('bad')}{rate}/s{RESET}" if rate is not None else ""
    return (f"  {C('bad')}CLAIMED FROM{RESET} {C('hi')}{sa}{RESET} {C('dim')}[{vtag}]{RESET} "
            f"{C('bad')}━━▶{RESET} {C('warn')}{BOLD}TO {victim}{RESET}{where}\n"
            f"        {C('bad')}⚡ {n} packets{RESET}{rate_s}  {C('bad')}{bar}{RESET}")


def do_omniview(state):
    """See everything at once — airspace, deauth attacks, BLE, LAN — flicker-free.
    Heavy capture + CSV parsing run on worker threads; the UI only renders."""
    if not _TTY:
        print("non-interactive: not run."); return
    caps = state["caps"]
    if caps.get("wifi") and not caps.get("root"):
        clear(); banner()
        _bar("OMNIVIEW · SEE EVERYTHING", "starting…", accent="bad")
        print(f"\n  {C('warn')}WiFi airspace + deauth attribution need sudo — showing BLE + LAN")
        print(f"  only. For the FULL picture, run AEGIS with sudo.{RESET}")
        time.sleep(1.2)
    scr = _OmniviewScreen(state)
    scr.run()
    with scr._snap_lock:
        n = scr._snap["n_atk"] if scr._snap else 0
    if n:
        banner()
        print(f"\n  {C('bad')}{n} deauth source(s) seen this session.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# settings / help / companion
# ---------------------------------------------------------------------------
def do_settings(state):
    """Canvas settings editor. Toggles/cycles apply live on the canvas; the four
    text-entry rows drop to a cooked-mode prompt, then re-enter the canvas at the
    same row. Everything is saved on exit."""
    if not _TTY:
        return
    s = state["settings"]
    sel = 0
    while True:
        scr = _SettingsScreen(state, start_sel=sel)
        scr.run()
        sel, pending = scr.sel, scr.pending
        if not pending:
            break
        clear(); banner(); _bar("SETTINGS", "")
        if pending == "workdir":
            v = ask("\n  workdir path: ").strip()
            if v:
                s["workdir"] = os.path.expanduser(v)
        elif pending == "passes":
            v = ask("\n  BLE passes (2-6): ").strip()
            if v.isdigit():
                s["ble_passes"] = max(2, min(6, int(v)))
        elif pending == "secs":
            v = ask("\n  BLE scan seconds (4-20): ").strip()
            if v.isdigit():
                s["ble_scan_secs"] = max(4, min(20, int(v)))
        elif pending == "ssids":
            print(f"\n  current: {', '.join(s.get('known_ssids', [])) or '(none)'}")
            v = ask("  your network names (comma-separated), blank keeps: ").strip()
            if v:
                s["known_ssids"] = [x.strip() for x in v.split(",") if x.strip()]
        elif pending == "watchfiles":
            print(f"\n  current: {', '.join(s.get('extra_watch_files', [])) or '(none)'}")
            print(f"  {C('dim')}your own scripts/dotfiles — a change here shows up as")
            print(f"  baseline drift, same as AEGIS's own self-integrity hash.{RESET}")
            v = ask("  paths to watch (comma-separated), blank keeps: ").strip()
            if v:
                s["extra_watch_files"] = [x.strip() for x in v.split(",") if x.strip()]
        save_settings(s)
    save_settings(s)


def do_help(state):
    clear(); banner()
    _bar("ABOUT / HELP", "")
    print(f"""
  {C('hi')}AEGIS{RESET} is your defensive / OPSEC panel — the companion to LANCUT.
  {C('dim')}LANCUT finds weaknesses in networks; AEGIS finds them in YOU and fixes them.{RESET}

  {C('cy')}AUDIT{RESET}   read-only checks of what this machine leaks (MAC, listeners,
          DNS, VPN, Bluetooth, firewall, hostname). Nothing is changed.
  {C('cy')}MONITOR{RESET} watch the world around you: unwanted-tracker sweep (BLE),
          new devices on your network.
  {C('cy')}HARDEN{RESET}  one-key fixes with real before/after: randomize MAC, lock
          down Bluetooth, default-deny firewall, encrypted DNS, kill name leaks.
  {C('cy')}MAX DEF{RESET} {C('hi')}LOCKDOWN{RESET} chains the strongest SAFE hardening in one flow
          (every step confirmed + reversible); {C('hi')}Restore{RESET} cleanly undoes it.
  {C('cy')}WIFI DEF{RESET} the direct counter to LANCUT: {C('hi')}who's attacking me{RESET} (live deauth
          detector that NAMES the attacker MAC/vendor/target), rogue-AP / evil-
          twin detector, WPS-exposure scan, and own-AP crackability audit.
          These need root (monitor mode) — run: sudo python3 ~/CLAUDE/aegis.py
          Set {C('hi')}your network names{RESET} in Settings ▸ [k] so AEGIS flags YOUR APs.

  {C('ok')}No-fake rule:{RESET} every line is read live from your system. If a check
  needs root you don't have, AEGIS says so — it never invents a result.
  {C('ok')}Reversible:{RESET} lockdown saves state to your workdir; Restore puts MACs,
  Bluetooth, firewall and services back exactly as they were. Nothing permanent.
""")
    if os.path.exists(LANCUT_PATH):
        print(f"  {C('ok')}companion detected:{RESET} LANCUT at {C('dim')}{LANCUT_PATH}{RESET}")
    print(f"\n  {C('dim')}type a function key for full detail (what/how/needs/value), "
          f"or type a word to search commands — enter to go back.{RESET}")
    k = ask("\n  detail for key / search: ").strip().lower()
    if not k:
        return
    fh = FUNC_HELP.get(k)
    if fh:
        clear(); banner()
        _bar(f"HELP · {fh[0]}", f"[{k}]", accent="cy")
        g, col = ACT_GLYPH.get(ACTIVITY.get(k, "silent"), ("○", "ok"))
        print(f"\n  {C('hi')}WHAT{RESET}   " + "\n         ".join(_wrap(fh[1], PANEL_W - 10)))
        print(f"  {C('hi')}HOW{RESET}    " + "\n         ".join(_wrap(fh[2], PANEL_W - 10)))
        print(f"  {C('hi')}NEEDS{RESET}  {C('txt')}{fh[3]}{RESET}")
        print(f"  {C('hi')}VALUE{RESET}  {C('ok')}{fh[4]}{RESET}")
        print(f"  {C('hi')}ON-AIR{RESET} {C(col)}{g} {ACTIVITY.get(k,'silent')}{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
        return
    # not a key → treat as a search term across every command
    hits = _help_search(k)
    clear(); banner()
    _bar("HELP · SEARCH", f"'{k}' — {len(hits)} match(es)", accent="cy")
    if not hits:
        print(f"\n  {C('dim')}no commands match '{k}'. try a word like "
              f"'wifi', 'dns', 'attack' or 'mac'.{RESET}")
    else:
        print()
        for key, label, note in hits:
            print(f"  {C('hi')}{key:>3}{RESET}  {C('txt')}{label}{RESET}  {C('dim')}— {note}{RESET}")
        print(f"\n  {C('dim')}run any with its key from the deck, or [?]→that key here "
              f"for full detail.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


def _help_search(term):
    """Fuzzy-ish command search across key + label + note + full help text."""
    term = (term or "").strip().lower()
    hits = []
    if not term:
        return hits
    for row in MENU:
        if not isinstance(row, (list, tuple)) or len(row) < 5 or row[0] == "sect":
            continue
        key, label, note = row[0], row[1], row[2]
        fh = FUNC_HELP.get(key)
        hay = " ".join([str(key), str(label), str(note)] +
                       ([str(x) for x in fh[1:]] if fh else [])).lower()
        if term in hay:
            hits.append((key, label, note))
    return hits


# ---------------------------------------------------------------------------
# banner + menu
# ---------------------------------------------------------------------------
_LOGO = r"""
    _    _____ ____ ___ ____
   / \  | ____/ ___|_ _/ ___|
  / _ \ |  _|| |  _ | |\___ \
 / ___ \| |__| |_| || | ___) |
/_/   \_\_____\____|___|____/
"""


def _lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def banner():
    lines = _LOGO.strip("\n").splitlines()
    # vertical cyan->purple gradient over the wordmark (theme-aware, decorative)
    for i, line in enumerate(lines):
        t = i / max(1, len(lines) - 1)
        col = C("cy") if t < 0.5 else C("pu")
        print(col + BOLD + line + RESET)
    print(f"{C('dim')}  defensive / opsec panel · companion to LANCUT · "
          f"{C('pu')}{VERSION}{C('dim')} · theme {CUR_THEME}{RESET}")
    print()


_INTRO_SHOWN = False


def intro(settings):
    """Decorative boot flourish — art only, never fake tool output."""
    global _INTRO_SHOWN
    if _INTRO_SHOWN or not settings.get("animate") or not _TTY:
        return
    _INTRO_SHOWN = True
    THEME_FRAMES = {
        "mrrobot": ["> hello, friend.", "> hello, friend. arming wards", "> fsociety ward online", "🛡 AEGIS"],
        "ultraviolet": ["✦ blacklight sweep", "✦✦ blacklight sweep", "✦✦✦ shields lit", "🛡 AEGIS online"],
        "nebula": ["· drifting stars", "·· forming shield", "✦ shield coalesced", "🛡 AEGIS online"],
        "matrix": ["01000001", "010 decrypt", "wake up… shields up", "🛡 AEGIS online"],
    }
    frames = THEME_FRAMES.get(CUR_THEME,
                              ["◍ raising shields", "◉ raising shields ·", "◉ shields up ··", "🛡 AEGIS online"])
    for f in frames:
        sys.stdout.write("\r" + C("cy") + "  " + f + "        " * 2 + RESET)
        sys.stdout.flush()
        time.sleep(0.16)
    print()


def status_line(state):
    caps = state["caps"]
    # honest live posture badge
    tracked = trackable_interfaces(caps)
    exposed_mac = any(not is_randomized_mac(i["mac"]) for i in tracked if i["mac"])
    mac_badge = (f"{C('bad')}MAC exposed{RESET}" if exposed_mac
                 else f"{C('ok')}MAC randomized{RESET}" if tracked
                 else f"{C('dim')}no physical NIC{RESET}")
    bt = caps.get("bt")
    bt_badge = (f"{C('ok')}BT off{RESET}" if bt and bt.get("powered", "").lower() != "yes"
                else f"{C('warn')}BT on{RESET}" if bt else f"{C('dim')}no BT{RESET}")
    priv = f"{C('ok')}root{RESET}" if caps.get("root") else (
        f"{C('warn')}sudo{RESET}" if caps.get("sudo") else f"{C('dim')}user{RESET}")
    net = caps.get("subnet") or "?"
    extra = ""
    if state["settings"].get("max_opsec"):
        extra += f" · {C('ok')}max-opsec{RESET}"
    if os.path.exists(_lockdown_file(state)):
        extra += f" · {C('ok')}🛡 LOCKDOWN{RESET}"
    print(f"  {C('dim')}posture:{RESET} {mac_badge} · {bt_badge} · {priv} · "
          f"{C('dim')}net {net}{RESET}{extra}")
    print(_line())


# key -> (title, does, how, needs, defense-value)
FUNC_HELP = {
    "1": ("Full OPSEC audit",
          "Reads your live system and reports every way it leaks — MAC, open listeners, DNS, VPN, Bluetooth, firewall, name-broadcast services — then grades you.",
          "Read-only system queries (ip, ss, resolvectl, bluetoothctl, systemctl).",
          "nothing (some rows show 'needs root' honestly)", "your whole exposure picture in one screen"),
    "2": ("Scorecard", "Re-shows the grade from your last audit.", "cached result", "a prior audit", "quick posture check"),
    "cn": ("Connection map",
           "Live view of every connection leaving your box — the owning process, the remote host (resolved to a real name/vendor, not just an IP), the port, and a loud flag on any CLEARTEXT (HTTP/telnet/FTP/IMAP/POP3) link anyone on the path can read.",
           "ss -tunp (established) + reverse-DNS/mDNS/NetBIOS/OUI naming.", "nothing (own processes; full detail as root)",
           "see exactly who your machine talks to, catch exfit/beacons"),
    "dl": ("Defend vs LANCUT",
           "A single board that lists every LANCUT attack, your live readiness against it (host-side assessed now; air defenses say which key to run), and the real AEGIS function that counters each one.",
           "reads live MAC posture + maps each attack to its detector/harden function.", "nothing (air counters need sudo)",
           "prove, at a glance, that every LANCUT attack has a working defense"),
    "bc": ("Beacon monitor",
           "Samples your outbound connections over a window and flags any process that keeps re-connecting to the same remote on a steady beat — the heartbeat signature of C2/implant/exfil traffic.",
           "repeated ss -tunp snapshots; counts distinct connections + recurrence per process↔host.", "nothing",
           "catch malware calling home even when a single snapshot looks clean"),
    "al": ("Attack log",
           "Every over-the-air attack AEGIS recorded — who (MAC + vendor), when, and the target/SSID — with repeat-offender ranking.",
           "reads ~/AEGIS/attacks.jsonl written live by OMNIVIEW and deauth-watch.", "nothing",
           "a durable record of who's come after you"),
    "kc": ("Kill-chain correlation",
           "Fuses the separate detections (deauth, EAPOL, karma, ARP, DHCP) into incidents and recognizes whole LANCUT attack playbooks — e.g. deauth + handshake burst = capture-to-crack — with a confidence verdict.",
           "clusters ~/AEGIS/attacks.jsonl events by shared attacker/BSSID/target + time; reasons only over real logged events.", "nothing",
           "see the ATTACK, not just scattered events — the one view other panels can't build"),
    "ti": ("Attacker intelligence",
           "Counter-recon: fuses every logged detection into a per-adversary dossier — identity (MAC/vendor or a spoof bucket), activity timeline, whether they singled YOU out, how many days they keep coming back, the toolkit inferred from their behaviour, a signal/approach read when dBm was recorded, a threat score, and the exact counter.",
           "aggregates ~/AEGIS/attacks.jsonl worst-first; groups a MAC-rotating attacker into a per-BSSID spoof bucket; reasons only over real logged events.", "nothing",
           "know the ATTACKER, not just the attack — persistent/targeted vs drive-by, their kit, and whether they're getting closer"),
    "tc": ("Threat center",
           "One unified timeline of every hostile event AEGIS has recorded, across all four domains — RF/WiFi (deauth, handshake grab, KARMA, PMKID…), LAN (ARP/DHCP), host/network (C2/backdoor, SSH brute-force), and physical (USB insert, BLE stalker) — with per-domain counts and confirmed attack chains.",
           "reads the unified ~/AEGIS/attacks.jsonl that every detector now feeds; categorizes by kind and correlates incidents.", "nothing",
           "the single place to see EVERYTHING attacking you — not just WiFi"),
    "bl": ("Baseline drift",
           "Records your box's normal fingerprint (listeners, critical-config hashes, persistence, gateway MAC, LAN devices) and reports exactly what changed — a new listening port, a tampered sudoers/ssh/hosts file, a fresh autostart, a swapped gateway MAC (MITM), or a new device.",
           "live reads (ss, ip neigh, file hashes) compared to ~/AEGIS/baseline.json; a gateway-MAC change is also fed to the kill-chain correlator.", "nothing",
           "catch the change the moment it happens — a sentinel, not a snapshot"),
    "rc": ("Detection coverage",
           "Range check / efficacy test: did AEGIS's on-air detectors actually catch what your OWN offensive tool (LANCUT) transmitted? Lists each self-reported action as DETECTED or MISSED and gives a coverage %.",
           "reads the shared cross-panel bus (~/.local/share/wifi-arsenal/activity.jsonl) LANCUT self-reports to, and matches by kind+time against ~/AEGIS/attacks.jsonl. A MISS means no detector was listening then, not that it's broken; reasons only over real logged events on both sides.", "nothing",
           "prove your defenses work against your own attacks — close the loop between the two panels"),
    "3": ("Unwanted-tracker sweep",
          "Scans for AirTags / Tile / SmartTags that are physically following you across several passes.",
          "Passive BLE scans via bluetoothctl, signature + RSSI-trend matching.",
          "Bluetooth controller", "counter-stalking / physical privacy"),
    "4": ("New-device check",
          "Lists everything on your LAN and flags devices that appeared since last snapshot.",
          "arp-scan + ip neigh, diffed against a saved snapshot.", "LAN access", "spot an intruder on your network"),
    "5": ("Lock down Bluetooth", "Powers the radio off or makes it non-discoverable/non-pairable.",
          "bluetoothctl power/discoverable/pairable.", "nothing", "removes BT attack surface"),
    "6": ("Randomize MAC", "Replaces an interface's hardware MAC with a random one so you can't be tracked across networks.",
          "sudo ip link set … address (locally-administered MAC).", "root/sudo", "defeats MAC-based tracking"),
    "7": ("Enable firewall", "Loads a default-deny inbound nftables ruleset (outbound/established stay open). Has an [e]dit step to add your own allowed ports (tcp:PORT / udp:PORT) first.",
          "sudo nft -f (table inet aegis).", "root/sudo", "blocks unsolicited inbound"),
    "vk": ("VPN leak killswitch", "Blocks all NEW outbound traffic that doesn't go via your VPN tunnel, so a dropped tunnel can't silently leak traffic over the raw interface. Built only for WireGuard tunnels — AEGIS can read the real peer endpoint it must let bypass the block to keep the tunnel alive; for Tailscale/OpenVPN/other types it honestly refuses rather than guess (a wrong guess either leaks data or locks you off the network) and points you at that VPN's own tested killswitch instead.",
           "sudo wg show <iface> endpoints (real peer IP) + sudo nft -f (separate table inet aegis_vpnls, output chain only — never touches the inbound firewall table).",
           "root/sudo + an active WireGuard tunnel as your default route",
           "no more silent leak the moment your VPN drops"),
    "d": ("Encrypted DNS", "Turns on DNS-over-TLS so your ISP can't see the domains you visit — only if systemd-resolved manages DNS (else it refuses, safely).",
          "resolved DoT drop-in + restart.", "root/sudo + systemd-resolved", "hides your browsing destinations"),
    "n": ("Disable name-leak services", "Stops avahi/NetBIOS/SMB from broadcasting your hostname to the LAN.",
          "sudo systemctl disable --now.", "root/sudo", "stops hostname/identity broadcast"),
    "8": ("LOCKDOWN", "One flow that applies the strongest SAFE hardening — randomize MACs, BT off, firewall, kill name-leaks — each confirmed and all reversible.",
          "chains the harden actions, saves lockdown_state.json.", "root/sudo (interactive)", "max defensive posture in one key"),
    "9": ("Restore", "Cleanly undoes a lockdown — MACs, Bluetooth, firewall, services all back to how they were.",
          "reads lockdown_state.json and reverts each change.", "root/sudo", "safe, reversible"),
    "c": ("Counter map", "Shows, for every LANCUT attack, exactly which AEGIS tool defends against it.",
          "static reference.", "nothing", "orientation / learning"),
    "x": ("Who's attacking me", "Listens for deauth/disassoc frames and NAMES the attacker — source MAC, vendor, target client, spoofed AP — with a radio-sanity check so 'nothing' is trustworthy.",
          "monitor mode + tshark mgmt-frame capture, channel pin/hop.", "root + WiFi card", "detect an active deauth attack & who's doing it"),
    "r": ("Rogue-AP / evil-twin detector", "Spots a cloned version of a network — same name, different BSSID/security — the evil-twin signature.",
          "monitor-mode airodump scan grouped by ESSID.", "root + WiFi card", "catch an evil twin before you connect"),
    "p": ("WPS-exposure scan", "Finds WPS-enabled APs nearby and flags YOUR network if WPS is on — the easiest WiFi attack there is.",
          "wash on a monitor interface.", "root + WiFi card", "close the WPS hole on your own AP"),
    "w": ("Own-AP crackability audit", "Tells you whether LANCUT could actually beat your WiFi — WPA2 is capturable, WPA3/PMF is not — and how to fix it.",
          "monitor-mode scan + security classification of your SSIDs.", "root + WiFi card", "know & fix your own wifi weakness"),
    "s": ("Settings", "Theme, layout, workdir, scan tuning, max-OPSEC, and your network names.", "config editor", "nothing", "personalize"),
    "?": ("About / help", "What AEGIS is and per-function detail.", "this screen", "nothing", "learn the panel"),
    "m": ("Threat monitor (live)", "Continuously counts captured deauth/disassoc frames and shows claimed source → target client/broadcast plus the AP BSSID in real time.",
          "one uninterrupted tshark capture; pin the AP channel for dependable coverage, or hop 1–11 best-effort.", "root + WiFi card", "real-time attack alerting and attribution"),
    "g": ("ARP-spoof / MITM watch", "Detects someone intercepting your LAN traffic by spotting one IP (especially your gateway) claimed by two different MACs.",
          "passive tshark ARP capture on your uplink.", "root + LAN", "catch a man-in-the-middle"),
    "l": ("Probe-request leak", "Shows which devices are broadcasting the names of saved networks — leaking where you've physically been.",
          "monitor-mode capture of directed probe requests.", "root + WiFi card", "stop location/history leakage"),
    "h": ("Posture history", "Tracks your OPSEC grade over time so you can see whether you're getting safer.",
          "reads score_history.json written after each audit.", "nothing", "measure improvement"),
    "e": ("GO DARK (panic)", "One key to vanish: Bluetooth off, all WiFi MACs randomized, firewall up, name-leaks killed, WiFi radios down — wired/VPN stays. Fully reversible via Restore.",
          "chains harden steps + ip link down, saves lockdown_state.json.", "root/sudo", "instant disappearance under threat"),
    "j": ("Intrusion monitor", "Shows failed SSH/sudo login attempts against this host — spot a brute-force in progress.",
          "parses journalctl for failed auth, groups by user/IP.", "journald (sudo for full logs)", "catch someone trying to get in"),
    "b": ("Live dashboard", "An auto-refreshing screen of your posture grade, live badges, top finding and LAN glance — leave it running.",
          "re-probes + re-grades every 5s, non-blocking keypress exit.", "nothing", "at-a-glance situational awareness"),
    "f": ("Rogue-DHCP detector", "Catches a fake router on your LAN by spotting more than one DHCP server handing out leases.",
          "passive tshark DHCP-offer capture on your uplink.", "root + LAN", "stop a DHCP-based MITM"),
    "z": ("Beacon-flood detector", "Flags a swarm of fake access points (mdk3-style) — often noise used to hide another attack.",
          "monitor-mode airodump count of unique APs.", "root + WiFi card", "see through fake-AP noise"),
    "u": ("Audit my handshake", "Tests whether YOUR wifi passphrase falls to a quick common-password list — using a LANCUT capture of your own network.",
          "aircrack-ng against a bundled common-password list, offline.", "aircrack-ng + your .cap", "prove/fix a weak wifi password"),
    "i": ("Device dossier", "Profiles one host — vendor from MAC, open common ports, and what they mean.",
          "OUI lookup + stdlib TCP connect scan.", "LAN access", "understand a device on your network"),
    "pk": ("PMKID-harvest detector",
           "Catches a clientless PMKID attack in progress (hcxdumptool / LANCUT do_pmkid) — one that needs no deauth and no connected clients. Flags a station associating/authenticating to several APs to solicit the PMKID, and EAPOL M1 frames carrying one.",
           "monitor-mode tshark capture of association/reassoc/auth requests + EAPOL (with wlan.rsn.pmkid) + beacons; attributes per source station; radio-sanity via beacons.", "root + WiFi card",
           "the one LANCUT WiFi attack with no live detector before — now caught on air, not just audited offline"),
    "k": ("Karma / MANA detector", "Catches an AP that answers probe requests for many different network names — an auto-luring evil twin.",
          "monitor-mode probe-response capture grouped by BSSID.", "root + WiFi card", "avoid an auto-impersonating rogue"),
    "a": ("Handshake-harvest watch", "Detects someone capturing your WPA 4-way handshake (EAPOL bursts, often right after deauths) to crack offline.",
          "monitor-mode EAPOL + deauth capture.", "root + WiFi card", "know when you're being captured-to-crack"),
    "o": ("Scheduled scans", "Runs a nightly audit automatically and desktop-alerts you if your posture gets worse.",
          "installs a cron job calling 'aegis.py --scan'.", "crontab", "catch posture drift unattended"),
    "v": ("USB / evil-maid watch", "Flags USB devices that appeared since your last check — a BadUSB or tampering sign if you didn't plug them in.",
          "lsusb snapshot diff + optional live udevadm monitor.", "nothing", "detect physical tampering"),
    "y": ("Camera / mic monitor", "Shows whether your camera or microphone is being used right now, and by what process.",
          "lsof on /dev/video* + /proc/asound capture state.", "nothing", "catch spyware watching/listening"),
    "cv": ("Canary files", "Plants decoy files (fake password backup, wallet seed, SSH key, .env) PLUS one executable decoy script (update_check.sh) in $HOME/Desktop/Documents and your AEGIS workdir, then tells you honestly if anything touched or ran one — a real read, write, deletion, or EXECUTION means something other than you went looking through (or running things in) your files.",
           "stat()-diffs each decoy vs its planted baseline (mtime/size always; atime read-detection depends on the filesystem's real mount mode, checked live via /proc/mounts); the script canary self-reports to a shared log the instant it's actually executed — unambiguous, not a heuristic; as root, arms a real auditd watch (-k aegis_canary) for exact reader attribution (exe/uid/time) too.",
           "nothing (root only improves attribution accuracy, never required)",
           "know the moment malware, a nosy process, or a physical intruder goes digging — or runs something — before they find anything real"),
    "t": ("Harden my WiFi router", "A checklist of exactly how to close every door LANCUT knocks on — WPA3, PMF, disable WPS, strong passphrase, etc.",
          "advisory guide (can't read your router).", "nothing", "fix your wifi at the source"),
    "0": ("OMNIVIEW — see everything", "One live screen of EVERYTHING around you: who's deauthing whom (from→to, anyone in range), all APs + clients in the air, nearby Bluetooth, and every host on your LAN — refreshing continuously.",
          "monitor-mode airodump + tshark + BLE scan + arp-scan, combined live.", "root + WiFi for the air part (BLE+LAN work without)", "total situational awareness"),
    "vz": ("Visual console", "A full truecolor graphical console — nothing like a normal menu. Arrow-key picker swaps between live designs (dashboard, meters, threat feed, defense grid, topology, RSSI radar) and 11 palettes, all fed by the real engine.",
          "24-bit ANSI canvas + half-block graphics; live grade/connections/radar.", "truecolor terminal (BLE/WiFi radar needs BT on / sudo)", "the whole panel as a live graphical ops console"),
}


# ===========================================================================
#  CANVAS VISUAL MODE  —  truecolor graphical console, fed by the real engine
# ===========================================================================
def _vz_lerp(a, b, t):
    return (a[0]+(b[0]-a[0])*t, a[1]+(b[1]-a[1])*t, a[2]+(b[2]-a[2])*t)


def _vz_ci(v):
    return max(0, min(255, int(v)))


VZ_PAL = {
 "CYBER COMMAND": dict(bt=(12,14,30), bb=(4,6,16), pan=(18,22,42), acc=(90,120,255),
    ok=(90,230,140), warn=(255,180,70), bad=(255,70,90), txt=(210,225,245), dim=(120,140,180)),
 "SYNTHWAVE": dict(bt=(26,8,38), bb=(8,3,18), pan=(40,14,58), acc=(255,90,210),
    ok=(90,240,230), warn=(255,200,90), bad=(255,70,120), txt=(240,200,255), dim=(170,110,200)),
 "DEEP SEA": dict(bt=(4,18,24), bb=(1,7,11), pan=(8,30,38), acc=(70,220,210),
    ok=(120,240,200), warn=(255,205,110), bad=(255,110,120), txt=(200,240,240), dim=(90,160,165)),
 "MATRIX": dict(bt=(0,10,2), bb=(0,3,0), pan=(2,18,6), acc=(60,255,90),
    ok=(120,255,140), warn=(200,255,120), bad=(255,140,120), txt=(140,255,160), dim=(50,140,70)),
 "TACTICAL RED": dict(bt=(20,6,10), bb=(6,2,4), pan=(34,10,16), acc=(255,70,90),
    ok=(120,230,150), warn=(255,170,70), bad=(255,50,70), txt=(255,200,205), dim=(170,90,100)),
 "EMBER": dict(bt=(26,10,4), bb=(10,4,2), pan=(40,16,8), acc=(255,130,50),
    ok=(220,220,120), warn=(255,170,60), bad=(255,70,50), txt=(255,210,170), dim=(175,110,75)),
 "ROYAL GOLD": dict(bt=(14,10,28), bb=(5,4,12), pan=(24,18,44), acc=(255,205,90),
    ok=(150,225,170), warn=(255,190,80), bad=(255,100,110), txt=(240,228,200), dim=(150,135,180)),
 "ICE": dict(bt=(10,18,30), bb=(3,7,14), pan=(16,28,44), acc=(120,210,255),
    ok=(140,235,210), warn=(255,210,120), bad=(255,120,140), txt=(220,238,255), dim=(130,165,200)),
 "MONO NOIR": dict(bt=(18,18,20), bb=(6,6,8), pan=(30,30,34), acc=(235,235,240),
    ok=(200,200,205), warn=(210,210,215), bad=(255,90,90), txt=(225,225,230), dim=(130,130,140)),
 "PHOSPHOR": dict(bt=(2,14,6), bb=(0,6,2), pan=(6,26,12), acc=(80,255,140),
    ok=(120,255,160), warn=(210,255,120), bad=(255,120,90), txt=(170,255,190), dim=(70,150,90)),
 "AMBER OPS": dict(bt=(22,14,2), bb=(8,5,0), pan=(34,22,4), acc=(255,180,60),
    ok=(230,220,120), warn=(255,170,50), bad=(255,90,60), txt=(255,214,150), dim=(170,120,60)),
}


class VZCanvas:
    def __init__(s, w, h):
        s.w, s.h = w, h
        s.ch = [[' ']*w for _ in range(h)]
        s.fg = [[(235,238,245)]*w for _ in range(h)]
        s.bg = [[(8,10,20)]*w for _ in range(h)]

    def vgrad(s, top, bot):
        for j in range(s.h):
            c = _vz_lerp(top, bot, j/max(1, s.h-1))
            for i in range(s.w):
                s.bg[j][i] = c

    def rect(s, x, y, w, h, bg):
        for j in range(y, min(y+h, s.h)):
            for i in range(x, min(x+w, s.w)):
                if 0 <= i < s.w and 0 <= j < s.h:
                    s.bg[j][i] = bg

    def shadow(s, x, y, w, h):
        for j in range(y, min(y+h, s.h)):
            for i in range(x, min(x+w, s.w)):
                if 0 <= i < s.w and 0 <= j < s.h:
                    b = s.bg[j][i]
                    s.bg[j][i] = (_vz_ci(b[0]*.4), _vz_ci(b[1]*.4), _vz_ci(b[2]*.5))

    def text(s, x, y, t, fg=None, bg=None):
        for k, c in enumerate(t):
            i = x+k
            if 0 <= i < s.w and 0 <= y < s.h:
                s.ch[y][i] = c
                if fg:
                    s.fg[y][i] = fg
                if bg is not None:
                    s.bg[y][i] = bg

    def gtext(s, x, y, t, c1, c2, bg=None):
        n = max(1, len(t)-1)
        for k, c in enumerate(t):
            s.text(x+k, y, c, _vz_lerp(c1, c2, k/n), bg)

    def cell(s, x, y, c, fg, bg):
        if 0 <= x < s.w and 0 <= y < s.h:
            s.ch[y][x] = c; s.fg[y][x] = fg; s.bg[y][x] = bg

    def px(s, x, cellrow, color, panelbg):
        cy = cellrow//2; top = (cellrow % 2 == 0)
        if not (0 <= x < s.w and 0 <= cy < s.h):
            return
        if s.ch[cy][x] != '▀':
            s.ch[cy][x] = '▀'; s.fg[cy][x] = panelbg; s.bg[cy][x] = panelbg
        if top:
            s.fg[cy][x] = color
        else:
            s.bg[cy][x] = color

    def panel(s, x, y, w, h, pan, acc, title=None):
        s.shadow(x+1, y+1, w, h); s.rect(x, y, w, h, pan)
        for i in range(x, x+w):
            s.cell(i, y, '▀', acc, pan)
        if title:
            s.gtext(x+2, y+1, title, acc, (240,248,255), pan)

    def render(s):
        E = '\033['; out = []
        for j in range(s.h):
            ln = []; pf = pb = None
            for i in range(s.w):
                f = s.fg[j][i]; b = s.bg[j][i]; seg = ''
                if f != pf:
                    seg += f'{E}38;2;{_vz_ci(f[0])};{_vz_ci(f[1])};{_vz_ci(f[2])}m'; pf = f
                if b != pb:
                    seg += f'{E}48;2;{_vz_ci(b[0])};{_vz_ci(b[1])};{_vz_ci(b[2])}m'; pb = b
                seg += s.ch[j][i]; ln.append(seg)
            out.append(''.join(ln)+'\033[0m')
        return '\n'.join(out)

    def frame_abs(s):
        """Absolute-positioned frame — each row placed with a cursor move, so
        a full-width last cell never triggers auto-scroll and frames never tear."""
        E = '\033['; out = []
        for j in range(s.h):
            out.append(f'{E}{j+1};1H'); pf = pb = None
            for i in range(s.w):
                f = s.fg[j][i]; b = s.bg[j][i]; seg = ''
                if f != pf:
                    seg += f'{E}38;2;{_vz_ci(f[0])};{_vz_ci(f[1])};{_vz_ci(f[2])}m'; pf = f
                if b != pb:
                    seg += f'{E}48;2;{_vz_ci(b[0])};{_vz_ci(b[1])};{_vz_ci(b[2])}m'; pb = b
                seg += s.ch[j][i]; out.append(seg)
            out.append('\033[0m')
        return ''.join(out)

    def frame_diff(s, prev):
        """Emit only the cells that changed since `prev` (same size). Idle and
        navigation frames then cost a few dozen bytes instead of a full repaint,
        which is what makes the deck feel smooth and tear-free. Falls back to a
        full absolute frame when there is no comparable previous frame."""
        if prev is None or prev.w != s.w or prev.h != s.h:
            return s.frame_abs()
        E = '\033['; out = []; pf = pb = None; cx = cy = -1
        for j in range(s.h):
            row = s.ch[j]; frow = s.fg[j]; brow = s.bg[j]
            prow = prev.ch[j]; pfrow = prev.fg[j]; pbrow = prev.bg[j]
            for i in range(s.w):
                if row[i] == prow[i] and frow[i] == pfrow[i] and brow[i] == pbrow[i]:
                    continue
                if cy != j or cx != i:          # jump the cursor; SGR state is now unknown
                    out.append(f'{E}{j+1};{i+1}H'); pf = pb = None
                f = frow[i]; b = brow[i]
                if f != pf:
                    out.append(f'{E}38;2;{_vz_ci(f[0])};{_vz_ci(f[1])};{_vz_ci(f[2])}m'); pf = f
                if b != pb:
                    out.append(f'{E}48;2;{_vz_ci(b[0])};{_vz_ci(b[1])};{_vz_ci(b[2])}m'); pb = b
                out.append(row[i]); cx = i + 1; cy = j   # writing the glyph advanced the cursor
        out.append('\033[0m')
        return ''.join(out)


def _vz_term_enter():
    # alt screen + hide cursor + disable auto-wrap + clear
    sys.stdout.write("\033[?1049h\033[?25l\033[?7l\033[2J"); sys.stdout.flush()


def _vz_term_exit():
    # re-enable wrap, show cursor, reset, leave alt screen
    sys.stdout.write("\033[?7h\033[?25h\033[0m\033[?1049l"); sys.stdout.flush()


VZ_FONT = {'A': [" ███ ","█   █","█████","█   █","█   █"], 'B': ["████ ","█   █","████ ","█   █","████ "],
           'C': ["█████","█    ","█    ","█    ","█████"], 'D': ["████ ","█   █","█   █","█   █","████ "],
           'F': ["█████","█    ","████ ","█    ","█    "]}


def _vz_bigletter(cv, x, y, ch, c1, c2):
    for dy, row in enumerate(VZ_FONT.get(ch, VZ_FONT['C'])):
        for dx, c in enumerate(row):
            if c == '█':
                cv.cell(x+dx, y+dy, '█', _vz_lerp(c1, c2, dy/4),
                        cv.bg[min(y+dy, cv.h-1)][min(x+dx, cv.w-1)])


def _vz_spark(cv, x, y, vals, c1, c2, bg):
    g = "▁▂▃▄▅▆▇█"; m = max(vals) if vals else 1
    for k, v in enumerate(vals):
        cv.cell(x+k, y, g[min(7, int(v/m*7))], _vz_lerp(c1, c2, k/max(1, len(vals)-1)), bg)


def _vz_hbar(cv, x, y, w, frac, c1, c2, bg, dim):
    n = int(w*max(0, min(1, frac)))
    for k in range(w):
        cv.cell(x+k, y, '█' if k < n else '░',
                _vz_lerp(c1, c2, k/max(1, w-1)) if k < n else dim, bg)


def _vz_rssi_r(rssi, R):
    return R*max(0.08, min(1.0, (abs(rssi)-30)/65.0))


def _vz_rssi_m(rssi):
    try:
        return round(10**((-59-rssi)/(10*2.5)), 1)
    except Exception:
        return 0


# ---- live data snapshot from the REAL engine (refreshed slowly) ----
def _vz_snapshot(state):
    caps = state["caps"]
    sevf = {"OK": 1.0, "INFO": 1.0, "LOW": 0.78, "MED": 0.42, "HIGH": 0.15}
    # Run each live audit ONCE and derive BOTH the grade and the meters from the
    # same findings (the old code ran the whole suite twice per snapshot).
    meters, flat = [], []
    slow_by = _slow_findings_by(caps)      # cached — slow audits, ≤ once per _SLOW_TTL
    for title, fn in ALL_AUDITS:
        if fn.__name__ in _LIVE_SNAPSHOT_SKIP:
            fs = slow_by.get(title, [])    # from cache: never blocks the refresh
        else:
            try:
                fs = fn(caps)
            except Exception:
                fs = []
        flat += fs
        frac = min([sevf.get(f["sev"], 1) for f in fs] or [1])
        bad = [f for f in fs if f["sev"] in ("HIGH", "MED", "LOW")]
        meters.append((title[:14], frac, (bad[0]["title"][:16] if bad else "ok")))
    try:
        sc = scorecard(flat)
    except Exception:
        sc = {"grade": "?", "highs": 0, "meds": 0, "lows": 0}
    try:
        conns = _parse_connections()
    except Exception:
        conns = []
    wan = [c for c in conns if c.get("kind") == "wan"]
    cleart = sum(1 for c in wan if c.get("rport") in _CLEARTEXT)
    c2 = sum(1 for c in wan if c.get("rport") in _SUSP_PORTS)
    # top connections (named)
    topc = []
    for c in sorted(wan, key=lambda x: x.get("proc", ""))[:6]:
        nm = resolve_host(ip=c["rip"], lan=False, deep=False)["label"] or c["rip"]
        topc.append((c.get("proc", "?"), nm, c.get("rport", "")))
    # LAN hosts (topology)
    lan = []
    try:
        rc, o, _ = run(["ip", "neigh"], timeout=5)
        for lnx in o.splitlines():
            m = re.search(r"^(\d+\.\d+\.\d+\.\d+).*lladdr ([0-9a-f:]{17})", lnx, re.I)
            if m:
                ip, mac = m.group(1), m.group(2)
                nm = resolve_host(ip=ip, mac=mac, lan=True, deep=False)["label"] or ip
                lan.append((nm[:14], ip, mac))
    except Exception:
        pass
    # attack-log feed — only RECENT events, so the home reflects what is happening
    # right now, not stale entries that linger in the log. (The home has no radio in
    # monitor mode, so it can only surface what a capture screen logged recently;
    # anything older than the live window ages out instead of sitting here forever.)
    feedrows = []
    now_ts = time.time()
    try:
        with open(_attacklog_path(state)) as f:
            for lnx in list(f)[-60:]:          # scan a tail, keep only fresh ones
                lnx = lnx.strip()
                if not lnx:
                    continue
                r = json.loads(lnx)
                ts = r.get("ts", "")
                try:
                    age = now_ts - datetime.fromisoformat(ts).timestamp()
                except Exception:
                    age = None
                if age is None or age > _LIVE_FEED_WINDOW:
                    continue
                feedrows.append((ts[11:19], r.get("kind", "?"),
                                 r.get("src", "?"), r.get("target", ""), r.get("essid", "")))
            feedrows = feedrows[-6:]
    except Exception:
        pass
    # radar blips: live BLE RSSI (+ wifi if root), else empty — the radar then
    # shows an honest "no live signals" message, never fabricated blips.
    blips = _vz_radar_blips(state)
    return dict(grade=sc.get("grade", "?"), h=sc.get("highs", 0), m=sc.get("meds", 0),
                l=sc.get("lows", 0), meters=meters, wan=len(wan), cleart=cleart, c2=c2,
                topc=topc, lan=lan[:8], feed=feedrows, blips=blips)


def _vz_loading_snapshot():
    """Safe placeholder shown instantly on launch, before the first real
    snapshot lands. Every field the widgets read is present and empty/unknown,
    so nothing renders as a fake result while data is still being collected."""
    return dict(grade="…", h=0, m=0, l=0, meters=[], wan=0, cleart=0, c2=0,
                topc=[], lan=[], feed=[], blips=[])


class _BgWorker(threading.Thread):
    """Runs `collector(state)` on a daemon thread every `interval` seconds and
    hands the UI the last good result via latest(). This is how EVERY live
    AEGIS screen keeps drawing at full frame rate while slow probes
    (bluetoothctl, ip neigh, audits, captures) run off the UI thread — a refresh
    that takes seconds costs zero jank. Never fakes: latest() is None until the
    first real result lands, and callers show an honest 'loading' placeholder."""

    def __init__(s, collector, state, interval=2.0):
        super().__init__(daemon=True)
        s.collector = collector
        s.state = state
        s.interval = interval
        s._stop = threading.Event()
        s._lock = threading.Lock()
        s._data = None

    def run(s):
        while not s._stop.is_set():
            try:
                d = s.collector(s.state)
                with s._lock:
                    s._data = d
            except Exception as e:
                _dbg(f"bgworker {getattr(s.collector, '__name__', '?')}: {e}")
            s._stop.wait(s.interval)        # wakes immediately on stop()

    def latest(s):
        with s._lock:
            return s._data

    def stop(s):
        s._stop.set()


class _VZSnapshotThread(_BgWorker):
    """Home/visual-console snapshot worker — _BgWorker bound to _vz_snapshot."""

    def __init__(s, state, interval=3.0):
        super().__init__(_vz_snapshot, state, interval)


def _vz_radar_blips(state):
    """Real nearby devices by RSSI. BLE via bluetoothctl (needs BT on)."""
    out = []
    if not have("bluetoothctl"):
        return out
    try:
        rc, o, _ = run(["bluetoothctl", "devices"], timeout=5)
        for lnx in o.splitlines()[:10]:
            p = lnx.split()
            if len(p) >= 2 and p[0] == "Device":
                mac = p[1]; name = " ".join(p[2:]) or mac
                rc2, info, _ = run(["bluetoothctl", "info", mac], timeout=4)
                mm = [x for x in info.splitlines() if "RSSI" in x]
                if mm:
                    try:
                        rssi = int(mm[0].split(":")[-1].strip().split()[0])
                        out.append((name[:12], rssi, "BLE"))
                    except Exception:
                        pass
    except Exception:
        pass
    return out


# ---- designs (fed by snapshot D) ----
def _vz_header(cv, P, name):
    cv.gtext(2, 0, "▚▚ A E G I S", P["acc"], P["ok"])
    cv.text(16, 0, "SECURE OPS", P["dim"])
    cv.text(cv.w-len(name)-2, 0, name, P["acc"])


# ── honest status mapping (no-fake): every LED / tile below is derived from the
#    live audit meters and attack log in the snapshot D, never hardcoded. ──
def _vz_meter_frac(D, substr):
    """The live audit frac for the subsystem whose meter name contains substr
    (meters are built from ALL_AUDITS: 1.0=clean … 0.15=HIGH). None if absent."""
    for nm, frac, _note in D.get("meters", []):
        if substr.lower() in nm.lower():
            return frac
    return None


def _vz_led_color(P, D, substr):
    frac = _vz_meter_frac(D, substr)
    if frac is None:
        return P["dim"]                      # not audited → unknown, never fake-green
    return P["ok"] if frac > 0.7 else P["warn"] if frac > 0.35 else P["bad"]


def _vz_leds(P, D):
    """Six status LEDs, each tied to a real audit result (dim = not audited)."""
    spec = [("MAC", "MAC"), ("BT", "Bluetooth"), ("FW", "Firewall"),
            ("DNS", "DNS"), ("VPN", "VPN"), ("SSH", "SSH")]
    return [(lbl, _vz_led_color(P, D, key)) for lbl, key in spec]


def _vz_defense_tiles(P, D):
    """DEFENSE-GRID tiles from real signals only:
      • an attack KIND present in the live attack log → SEEN (red)
      • otherwise, if the attack log is clean          → QUIET (green = observed-nothing)
      • config-dependent attacks AEGIS has not verified → CHK (amber = run the check)
      • MAC TRACK reads the real MAC-exposure audit.
    Nothing is reported as 'defended' without a real observation behind it."""
    seen = " ".join(str(k) for _ts, k, *_r in D.get("feed", [])).lower()
    mac_frac = _vz_meter_frac(D, "MAC")
    mac_exposed = mac_frac is not None and mac_frac < 0.5

    def obs(name, *kinds):
        if any(k in seen for k in kinds):
            return (name, "SEEN", P["bad"])
        return (name, "QUIET", P["ok"])

    return [
        obs("DEAUTH", "deauth"),
        ("HANDSHAKE", "CHK", P["warn"]),
        ("PMKID", "CHK", P["warn"]),
        ("WPS", "CHK", P["warn"]),
        obs("EVIL-TWIN", "evil", "twin"),
        obs("KARMA", "karma"),
        ("PWD CRACK", "CHK", P["warn"]),
        ("MAC TRACK", "EXP" if mac_exposed else "DEF",
         P["bad"] if mac_exposed else P["ok"]),
        ("RECON", "CHK", P["warn"]),
        obs("PROBE LEAK", "probe"),
        obs("BEACON", "beacon"),
        obs("ARP MITM", "arp", "mitm"),
    ]


def _vzd_dashboard(cv, P, t, D):
    pulse = (math.sin(t*3)+1)/2
    leds = _vz_leds(P, D)        # live, per-audit — never hardcoded
    x = 2
    for n, c in leds:
        cv.cell(x, 2, '●', _vz_lerp(P["dim"], c, 0.6+0.4*pulse), cv.bg[2][x])
        cv.text(x+2, 2, n, P["dim"]); x += 7
    cv.panel(2, 4, 26, 10, P["pan"], P["acc"], "OPSEC POSTURE")
    gcol = P["ok"] if str(D["grade"]).startswith("A") else P["warn"] if D["grade"] in ("B", "C") else P["bad"]
    _vz_bigletter(cv, 5, 7, str(D["grade"])[0], P["warn"], gcol)
    cv.text(13, 7, f"GRADE {D['grade']}", P["txt"])
    cv.text(13, 8, f"{D['h']}H {D['m']}M {D['l']}L", P["bad"])
    cv.panel(30, 4, cv.w-32, 10, P["pan"], P["acc"], "LIVE SIGNALS")
    cv.text(32, 6, f"OUT {D['wan']}", P["txt"]); cv.text(42, 6, f"C2 {D['c2']}", P["bad"])
    cv.text(50, 6, f"clr {D['cleart']}", P["warn"])
    for i, (proc, nm, port) in enumerate(D["topc"][:5]):
        cv.text(32, 8+i, f"{proc[:12]:<12} → {nm[:20]}:{port}", P["dim"])
    cardy = 15; ch = cv.h-cardy-1; cw = (cv.w-6)//3
    cards = [("CONNECTIONS", P["acc"], [f"{p[:9]}→{n[:9]}" for p, n, _ in D["topc"][:3]] or ["(none)"]),
             ("THREATS", P["bad"], [f"{k} {s[:10]}" for _, k, s, _, _ in D["feed"][:3]] or ["quiet now"]),
             ("NETWORK", P["ok"], [f"{n}" for n, _, _ in D["lan"][:3]] or ["no LAN hosts"])]
    for i, (ti, ac, lines) in enumerate(cards):
        cx = 2+i*(cw+1); cv.panel(cx, cardy, cw, ch, P["pan"], ac, ti)
        for li, l in enumerate(lines[:ch-2]):
            cv.text(cx+2, cardy+2+li, l[:cw-3], P["txt"])


def _vzd_meters(cv, P, t, D):
    cv.panel(2, 2, cv.w-4, cv.h-3, P["pan"], P["acc"], "SUBSYSTEM METERS · live from audits")
    for i, (name, frac, note) in enumerate(D["meters"][:(cv.h-6)//1]):
        y = 4+i
        if y >= cv.h-2:
            break
        col = P["ok"] if frac > 0.7 else P["warn"] if frac > 0.35 else P["bad"]
        cv.text(4, y, f"{name:<14}", P["txt"])
        _vz_hbar(cv, 19, y, max(6, cv.w-46), frac, P["bad"], P["ok"], P["pan"], P["dim"])
        cv.text(cv.w-24, y, f"{int(frac*100):>3}%", col); cv.text(cv.w-18, y, note, P["dim"])


def _vzd_feed(cv, P, t, D):
    cv.panel(2, 2, cv.w-4, cv.h-3, P["pan"], P["bad"], "THREAT FEED · live attribution")
    rows = D["feed"] or [("--:--:--", "idle", "no attacks recorded", "", "")]
    for i, (ts, kind, who, tgt, ess) in enumerate(rows[:(cv.h-6)//2]):
        y = 5+i*2
        col = P["bad"] if kind in ("deauth", "C2 port", "evil-twin") else P["warn"] if kind != "idle" else P["dim"]
        cv.text(4, y, ts, P["dim"]); cv.text(14, y, f"{kind:<10}", col)
        cv.text(26, y, who[:22], P["txt"]); cv.text(50, y, ("→ "+tgt)[:16] if tgt else "", P["dim"])
        cv.text(68, y, ess[:14], col)
        for xx in range(4, cv.w-6):
            cv.cell(xx, y+1, '─', _vz_lerp(P["pan"], P["dim"], 0.4), cv.bg[y+1][xx])


def _vzd_grid(cv, P, t, D):
    cv.panel(2, 2, cv.w-4, cv.h-3, P["pan"], P["acc"],
             "DEFENSE GRID · red=attack seen · green=none observed · amber=run check")
    tiles = _vz_defense_tiles(P, D)      # derived from the live attack log + audits
    cols = 4; tw = (cv.w-8)//cols; th = 3
    for i, (name, st, col) in enumerate(tiles):
        r = i//cols; c = i % cols; x = 4+c*tw+(th if r % 2 else 0); y = 5+r*th
        if y+th >= cv.h-1:
            break
        bg = _vz_lerp(P["pan"], col, 0.18)
        cv.rect(x, y, tw-2, th-1, bg)
        for k in range(tw-2):
            cv.cell(x+k, y, '▀', col, bg)
        cv.text(x+1, y+1, f"⬡ {name}"[:tw-3], P["txt"], bg)
        cv.text(x+tw-7, y+1, st, col, bg)


def _vzd_topology(cv, P, t, D):
    cv.panel(2, 2, cv.w-4, cv.h-3, P["pan"], P["acc"], "NETWORK TOPOLOGY · your LAN")
    pan = P["pan"]; cx = cv.w//2; cy = cv.h//2
    cv.text(cx-3, cy, "[ YOU ]", P["ok"], pan)
    hosts = D["lan"][:6]
    import math as _m
    n = max(1, len(hosts))
    for i, (name, ip, mac) in enumerate(hosts):
        ang = 2*_m.pi*i/n - _m.pi/2
        nx = int(cx+_m.cos(ang)*(cv.w*0.33)); ny = int(cy+_m.sin(ang)*(cv.h*0.34))
        isgw = ip.endswith(".1")
        col = P["acc"] if isgw else P["txt"]
        steps = max(abs(nx-cx), abs(ny-cy)*2) or 1
        for sct in range(1, steps):
            px = int(cx+(nx-cx)*sct/steps); py = int(cy+(ny-cy)*sct/steps)
            if 0 <= py < cv.h:
                cv.cell(px, py, '·', _vz_lerp(pan, col, 0.5), cv.bg[py][min(px, cv.w-1)])
        if 0 <= ny < cv.h:
            cv.text(max(0, nx-len(name)//2), ny, name, col, cv.bg[ny][min(max(nx, 0), cv.w-1)])
    cv.text(4, cv.h-2, f"{len(D['lan'])} hosts · lines = active LAN links · gateway in accent", P["dim"], pan)


def _vzd_radar(cv, P, t, D):
    R = 9; cx = cv.w//2; cy = 11
    cv.panel(1, 2, cv.w-2, cv.h-3, P["pan"], P["acc"], "AIRSPACE RADAR · proximity by signal (RSSI)")
    pan = P["pan"]
    rings = [(0.33, "~1-3m"), (0.62, "~5-10m"), (0.92, "~15m+")]
    for py in range(-R, R+1):
        for px in range(-2*R, 2*R+1):
            d = math.sqrt((px/2)**2 + py**2); lit = None
            for frac, _ in rings:
                if abs(d-R*frac) < 0.42:
                    lit = P["dim"]
            ang = (math.atan2(py, px/2) - t) % (2*math.pi)
            if d <= R and ang < 0.5:
                lit = _vz_lerp(P["dim"], P["acc"], 1-ang/0.5)
            if lit:
                cv.px(cx+px, cy*2+py, lit, pan)
    for frac, lab in rings:
        cv.text(cx+int(R*2*frac)+1, cy, lab, P["dim"], pan)
    cv.cell(cx, cy, '◉', P["ok"], pan); cv.text(cx-2, cy+1, "YOU", P["ok"], pan)
    live = D["blips"]
    # Live only — never fabricate blips. If nothing is heard, say so honestly.
    if not live:
        cv.text(3, cv.h-2, "● no live signals — power on Bluetooth, or run as root for WiFi",
                P["warn"], pan)
        cv.text(cv.w-30, 4, "(nothing on air yet)", P["dim"], pan)
        return
    blips = live
    cv.text(3, cv.h-2, "● LIVE RSSI", P["ok"], pan)
    import random
    random.seed(7); sy = 4
    for (name, rssi, kind) in blips[:7]:
        r = _vz_rssi_r(rssi, R); a = random.uniform(0, 2*math.pi)
        bx = int(math.cos(a)*r*2); by = int(math.sin(a)*r)
        col = P["bad"] if (kind == "WIFI" and rssi > -50) else (P["acc"] if kind == "WIFI" else P["ok"])
        cv.px(cx+bx, cy*2+by, col, pan)
        cv.text(cv.w-30, sy, f"{name:<12}", P["txt"], pan)
        cv.text(cv.w-17, sy, f"{rssi:>4}dBm", col, pan)
        cv.text(cv.w-9, sy, f"~{_vz_rssi_m(rssi)}m", P["dim"], pan); sy += 1
    cv.text(cv.w-30, sy+1, "(distance = estimate", P["dim"], pan)
    cv.text(cv.w-30, sy+2, " from signal strength)", P["dim"], pan)


VZ_DESIGNS = [("Dashboard", _vzd_dashboard), ("Meters", _vzd_meters), ("Threat Feed", _vzd_feed),
              ("Defense Grid", _vzd_grid), ("Topology", _vzd_topology), ("RSSI Radar", _vzd_radar)]
VZ_PALETTES = list(VZ_PAL.keys())


def _vz_draw_picker(cv, P, di, pi, open_):
    x, y = 2, 3
    if open_:
        w = 22; h = len(VZ_DESIGNS)+3
        cv.panel(x, y, w, h, P["pan"], P["acc"], "DESIGN  ▾")
        for i, (name, _) in enumerate(VZ_DESIGNS):
            ry = y+2+i
            if i == di:
                for k in range(w):
                    cv.cell(x+k, ry, ' ' if k else '▸', P["bt"], P["acc"])
                cv.text(x+2, ry, name, P["bt"], P["acc"])
            else:
                cv.text(x+2, ry, name, P["txt"], P["pan"])
        py = y+h+1
    else:
        cv.panel(x, y, 22, 2, P["pan"], P["acc"]); cv.text(x+1, y+1, "▾ "+VZ_DESIGNS[di][0], P["txt"], P["pan"])
        py = y+3
    cv.panel(x, py, 22, 1, P["pan"], P["warn"]); cv.text(x+1, py, f"◂ {VZ_PALETTES[pi]:<16} ▸", P["txt"], P["pan"])
    hb = cv.h-1
    for i in range(cv.w):
        cv.cell(i, hb, ' ', P["bt"], _vz_lerp(P["pan"], P["acc"], 0.25))
    cv.text(2, hb, "↑↓ design  ◂▸ palette  ⏎ save  space fold  r refresh  q exit",
            P["txt"], _vz_lerp(P["pan"], P["acc"], 0.25))


def _vz_readkey(timeout):
    """Read one key. An escape sequence (arrows, including the modified/longer
    forms like ESC[1;5A and the SS3 ESC O-arrows) is consumed WHOLE, up to its
    final byte, so no stray bytes spill into the next frame and leave the cursor
    jumping. Returns a token, a single printable char, or None on timeout.

    Reads the raw fd with os.read, NOT sys.stdin.read: the buffered text reader
    slurps a whole burst (ESC [ A) on the first read and returns only the ESC,
    leaving '[A' in Python's buffer where select() — which only sees the kernel
    fd — can't find them. That made every arrow read as a bare ESC (dead keys).
    os.read goes straight to the fd, so the whole sequence is visible."""
    import select as _s
    fd = sys.stdin.fileno()
    r, _, _ = _s.select([fd], [], [], timeout)
    if not r:
        return None

    def _rd1():
        try:
            b = os.read(fd, 1)
        except OSError:
            return ''
        return b.decode('latin-1') if b else ''
    ch = _rd1()
    if ch == '\x1b':
        seq = ''
        # The rest of an arrow can land a few ms after the ESC (SSH, a busy box),
        # so wait briefly for it; still imperceptible for a real lone ESC press.
        first = True
        while _s.select([fd], [], [], 0.05 if first else 0.025)[0]:
            first = False
            c = _rd1()
            if not c:
                break
            seq += c
            # stop on the sequence's final byte, but never on the leading
            # introducer itself (ESC O A / ESC [ A both have an alpha final)
            if (len(seq) >= 2 and (c.isalpha() or c == '~')) or len(seq) >= 8:
                break
        if seq[:1] in ('[', 'O'):
            fin = seq[-1:]
            amap = {'A': 'UP', 'B': 'DOWN', 'C': 'RIGHT', 'D': 'LEFT',
                    'H': 'HOME', 'F': 'END', 'Z': 'BTAB'}
            if fin in amap:
                return amap[fin]
            tmap = {'1': 'HOME', '7': 'HOME', '4': 'END', '8': 'END',
                    '5': 'PGUP', '6': 'PGDN'}      # ESC[5~ etc.
            if fin == '~' and seq[1:-1] in tmap:
                return tmap[seq[1:-1]]
        return 'ESC'
    if ch in ('\r', '\n'):
        return 'ENTER'
    if ch == ' ':
        return 'SPACE'
    if ch == '\t':
        return 'TAB'
    return ch


_TSHARK_FIELDS = None


def _tshark_fieldset():
    """The set of display-filter field names this tshark build knows (cached).
    Empty if it can't be read, so callers fail OPEN rather than dropping fields."""
    global _TSHARK_FIELDS
    if _TSHARK_FIELDS is None:
        s = set()
        try:
            rc, o, _e = run(["tshark", "-G", "fields"], timeout=25)
            for line in o.splitlines():
                p = line.split("\t")
                if len(p) >= 3 and p[0] == "F":
                    s.add(p[2])
        except Exception:
            pass
        _TSHARK_FIELDS = s
    return _TSHARK_FIELDS


def _tshark_keep_fields(cands):
    """Subset of candidate -e field names this tshark accepts. A bogus field name
    makes tshark exit with 'Some fields aren't valid' and capture nothing, so we
    never pass one it doesn't know. If the field list is unavailable, keep all."""
    cands = cands or []
    known = _tshark_fieldset()
    if not known:
        return list(cands)
    return [c for c in cands if c in known]


# stderr lines tshark/dumpcap print that are NOT errors — most importantly the
# standard "Running as user root … could be dangerous" warning, which was being
# shown as a fatal CAPTURE ERROR.
_BENIGN_CAP_LINES = ("running as user", "could be dangerous", "capturing on",
                     "packets captured", "packets dropped", "packets received")


def _clean_capture_err(raw, returncode=None):
    """Turn a capture tool's stderr into a real error message, or '' if it only
    contains benign warnings. Never reports the root warning as a failure."""
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    real = []
    for ln in (raw or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        low = s.lower()
        if any(b in low for b in _BENIGN_CAP_LINES):
            continue
        real.append(s)
    if real:
        return " ".join(real)
    if returncode not in (0, None):
        return f"capture tool exited {returncode}"
    return ""


def active_palette(state):
    """The one truecolor palette every screen draws with, taken from settings so
    the whole panel matches the home console. Returns (name, palette dict)."""
    name = (state or {}).get("settings", {}).get("vz_palette")
    if name not in VZ_PAL:
        name = VZ_PALETTES[0]
    return name, VZ_PAL[name]


class Screen:
    """Reusable flicker-free console loop shared by every live AEGIS screen.

    Subclass and override draw()/on_key(); set `collect` to a fn(state)->data to
    run data gathering off the UI thread. The engine handles raw-mode enter/exit,
    diff rendering (no clear()-and-reprint flicker), resize repaint, a help
    overlay, pause, refresh-now, and a uniform quit — so q/Esc works everywhere
    and screens stop reimplementing the loop. Honest by construction: data() is
    None until the first real result, never a fabricated value.

    Headless-testable: pass keys=<iterable of tokens> and max_frames=<n> (and
    headless=True) to drive it deterministically without a terminal.
    """
    name = "SCREEN"
    title = ""
    help_lines = ()          # extra lines for the ? overlay
    collect = None           # fn(state)->data, run on a _BgWorker
    interval = 2.0
    cap_w, cap_h = 240, 64
    fps_idle = 0.07
    allow_pause = True

    def __init__(self, state, keys=None, max_frames=None, headless=False):
        self.state = state
        self._prev = None
        self._full = True
        self._help = False
        self._paused = False
        self._t = 0.0
        self._worker = None
        self._keys = iter(keys) if keys is not None else None
        self._max_frames = max_frames
        self.headless = headless

    # ---- override in subclasses ----
    def draw(self, cv, P, data):
        """Paint one frame onto `cv`. `data` is the latest collect() result."""
        cv.text(2, 2, f"{self.name}: override draw()", P["txt"])

    def on_key(self, k):
        """Handle a key not already consumed by the engine. Return 'quit' to
        exit, any truthy value if it changed state, else None."""
        return None

    # ---- engine ----
    def data(self):
        return self._worker.latest() if self._worker is not None else None

    def _next_key(self):
        if self._keys is not None:
            return next(self._keys, 'q')     # exhausted → quit cleanly
        return _vz_readkey(self.fps_idle)

    def _draw_help(self, cv, P):
        lines = ["q / Esc   close screen", "?         toggle this help"]
        if self.allow_pause:
            lines.append("p         pause / resume")
        lines.append("r         refresh now")
        lines += list(self.help_lines)
        w = max(len(x) for x in lines) + 4
        h = len(lines) + 2
        x = max(0, (cv.w - w) // 2)
        y = max(0, (cv.h - h) // 2)
        cv.panel(x, y, w, h, P["pan"], P["acc"], f"{self.name} · HELP")
        for i, ln in enumerate(lines):
            cv.text(x + 2, y + 1 + i, ln, P["txt"], P["pan"])

    def run(self):
        use_term = _TTY and not self.headless
        if not use_term and self._keys is None:
            return                            # nothing to drive and no terminal
        import termios, tty
        fd = sys.stdin.fileno()
        oldt = termios.tcgetattr(fd) if use_term else None
        if self.collect is not None:
            self._worker = _BgWorker(self.collect, self.state, self.interval)
            self._worker.start()
        try:
            self.on_start()                   # subclasses may spawn a capture thread
        except Exception as e:
            _dbg(f"{self.name}.on_start: {e}")
        if use_term:
            _vz_term_enter()
        lastsize = None
        frames = 0
        try:
            if use_term:
                tty.setraw(fd)
            while True:
                cols, rws = shutil.get_terminal_size((120, 40))
                W = min(cols, self.cap_w); H = min(rws, self.cap_h)
                if (W, H) != lastsize:        # resize → full repaint, no stale cells
                    self._full = True; lastsize = (W, H)
                _pn, P = active_palette(self.state)
                cv = VZCanvas(W, H); cv.vgrad(P["bt"], P["bb"])
                try:
                    self.draw(cv, P, self.data())
                except Exception as e:
                    _dbg(f"{self.name}.draw: {e}")
                if self._help:
                    self._draw_help(cv, P)
                out = cv.frame_abs() if self._full else cv.frame_diff(self._prev)
                if use_term:
                    sys.stdout.write(out); sys.stdout.flush()
                self._prev = cv; self._full = False
                self._t += 0.16
                frames += 1
                if self._max_frames is not None and frames >= self._max_frames:
                    break
                k = self._next_key()
                if k is None:
                    continue
                if self._help:                # any key closes help
                    self._help = False; self._full = True
                    continue
                if k in ('q', 'ESC', '\x03'):
                    break
                if k == '?':
                    self._help = True; self._full = True; continue
                if self.allow_pause and k in ('p', 'P'):
                    self._paused = not self._paused; self._full = True; continue
                if k in ('r', 'R'):
                    self._full = True; continue
                if self.on_key(k) == 'quit':
                    break
        except KeyboardInterrupt:
            pass
        except Exception as e:
            _dbg(f"{self.name}.run: {e}")
        finally:
            if self._worker is not None:
                self._worker.stop()
            try:
                self.on_stop()                # subclasses tear down capture here
            except Exception as e:
                _dbg(f"{self.name}.on_stop: {e}")
            if use_term:
                termios.tcsetattr(fd, termios.TCSADRAIN, oldt)
                _vz_term_exit()
                sys.stdout.write("\033[2J\033[H")

    # lifecycle hooks (optional)
    def on_start(self):
        """Called once before the first frame — e.g. spawn a capture thread."""
        return None

    def on_stop(self):
        """Called once after the loop ends — e.g. stop capture, free the radio."""
        return None


# ---------------------------------------------------------------------------
# Screen subclasses (defined after Screen; opened by their do_* wrappers)
# ---------------------------------------------------------------------------
class _SettingsScreen(Screen):
    """Canvas settings editor — arrow/letter navigable with live toggles, matching
    the rest of the panel. Text-entry rows (workdir, counts, SSIDs) can't be typed
    inside the raw-mode diff loop, so they exit carrying a `pending` tag and
    do_settings prompts for them in cooked mode, then re-enters here."""
    name = "SETTINGS"
    allow_pause = False

    def __init__(self, state, start_sel=0, **kw):
        super().__init__(state, **kw)
        self.s = (state or {}).get("settings") or {}
        self.sel = start_sel
        self.pending = None

    def _rows(self):
        s = self.s
        oo = lambda v: "on" if v else "off"
        return [
            ("t", "theme", "cycle", s.get("theme", "")),
            ("y", "layout", "cycle", s.get("layout", "classic")),
            ("a", "boot animation", "toggle", oo(s.get("animate", True))),
            ("v", "activity dots", "toggle", oo(s.get("show_activity", True))),
            ("n", "desktop alerts", "toggle", oo(s.get("notify", True))),
            ("o", "max-OPSEC mode", "toggle", oo(s.get("max_opsec", False))),
            ("i", "lockdown wired", "toggle", oo(s.get("lockdown_include_wired", False))),
            ("w", "workdir", "text", s.get("workdir", "")),
            ("p", "BLE passes", "text", str(s.get("ble_passes", ""))),
            ("s", "BLE scan secs", "text", str(s.get("ble_scan_secs", ""))),
            ("k", "my networks", "text",
             ", ".join(s.get("known_ssids", [])) or "(none)"),
            ("x", "extra watch files", "text",
             f"{len(s.get('extra_watch_files', []))} file(s)"
             if s.get("extra_watch_files") else "(none)"),
        ]

    def draw(self, cv, P, D):
        cv.gtext(2, 0, "\u259a\u259a SETTINGS", P["acc"], P["ok"])
        cv.text(14, 0, "\u2191\u2193 move \u00b7 enter change \u00b7 q save & back",
                P["dim"])
        rows = self._rows()
        if rows:
            self.sel %= len(rows)
        for i, (key, label, kind, val) in enumerate(rows):
            y = 3 + i
            mark = "\u25b8" if i == self.sel else " "
            kc = P["hi"] if i == self.sel else P["dim"]
            cv.text(2, y, f"{mark} [{key}] {label:<16}", kc)
            vc = P["ok"] if (kind == "toggle" and val == "on") else P["txt"]
            cv.text(27, y, str(val)[:42], vc)
        cv.text(2, 3 + len(rows) + 1, "changes save on exit", P["dim"])

    def _activate(self, idx):
        rows = self._rows()
        if not (0 <= idx < len(rows)):
            return None
        key = rows[idx][0]
        s = self.s
        global CUR_THEME
        if key == "t":
            i = ((THEME_ORDER.index(s["theme"]) + 1) % len(THEME_ORDER)
                 if s.get("theme") in THEME_ORDER else 0)
            s["theme"] = THEME_ORDER[i]; CUR_THEME = s["theme"]
        elif key == "y":
            cur = s.get("layout", "classic")
            i = ((LAYOUT_ORDER.index(cur) + 1) % len(LAYOUT_ORDER)
                 if cur in LAYOUT_ORDER else 0)
            s["layout"] = LAYOUT_ORDER[i]
        elif key == "a":
            s["animate"] = not s.get("animate", True)
        elif key == "v":
            s["show_activity"] = not s.get("show_activity", True)
        elif key == "n":
            s["notify"] = not s.get("notify", True)
        elif key == "o":
            s["max_opsec"] = not s.get("max_opsec", False)
        elif key == "i":
            s["lockdown_include_wired"] = not s.get("lockdown_include_wired", False)
        elif key in ("w", "p", "s", "k", "x"):
            self.pending = {"w": "workdir", "p": "passes",
                            "s": "secs", "k": "ssids", "x": "watchfiles"}[key]
            return 'quit'
        self._full = True
        return None

    def on_key(self, k):
        rows = self._rows()
        if not rows:
            return 'quit'
        if k in ("UP", "BTAB"):
            self.sel = (self.sel - 1) % len(rows); self._full = True; return None
        if k in ("DOWN", "TAB"):
            self.sel = (self.sel + 1) % len(rows); self._full = True; return None
        if k in ("ENTER", "SPACE"):
            return self._activate(self.sel)
        if k == "0":
            return 'quit'
        lk = (k or "").lower()
        for i, row in enumerate(rows):
            if lk == row[0]:
                self.sel = i; self._full = True
                return self._activate(i)
        return None


class _DashboardScreen(Screen):
    """Flicker-free live posture dashboard on the shared engine."""
    name = "LIVE DASHBOARD"
    interval = 5.0
    collect = staticmethod(_dashboard_collect)
    help_lines = ("1   full audit", "c   connection map", "m   threat monitor",
                  "8   lockdown", "e   GO DARK (panic)")

    def __init__(self, state, **kw):
        super().__init__(state, **kw)
        self.jump = None                     # a screen to open after we exit

    def draw(self, cv, P, D):
        cv.gtext(2, 0, "▚▚ LIVE DASHBOARD", P["acc"], P["ok"])
        cv.text(21, 0, "auto-refresh · 1 c m 8 e jump · ? help · q quit", P["dim"])
        if D is None:
            cv.text(2, 3, "collecting live posture…", P["dim"]); return
        tag = {"ok": P["ok"], "warn": P["warn"], "bad": P["bad"], "dim": P["dim"]}
        g = D["grade"]
        gc = P["ok"] if g.startswith("A") else P["warn"] if g in ("B", "C") else P["bad"]
        cv.panel(2, 2, 64, 13, P["pan"], P["acc"], "OPSEC POSTURE")
        _vz_bigletter(cv, 4, 4, str(g)[0], P["warn"], gc)
        cv.text(13, 4, f"GRADE {g}", P["txt"])
        cv.text(13, 5, f"{D['H']} HIGH   {D['M']} MED   {D['L']} LOW", P["bad"])
        for i in range(10):                  # posture meter
            cv.cell(13 + i, 6, '█', gc if i >= 10 - D["bars"] else P["ok"], P["pan"])
        y = 8
        cv.text(4, y, "MAC", P["dim"]); cv.text(13, y, D["mac"][0], tag[D["mac"][1]])
        cv.text(30, y, "BT", P["dim"]); cv.text(36, y, D["bt"][0], tag[D["bt"][1]])
        cv.text(46, y, "🛡 locked" if D["fw"] else "no lockdown",
                P["ok"] if D["fw"] else P["dim"])
        y = 10
        if D["worst"]:
            sc_ = {"HIGH": P["bad"], "MED": P["warn"]}.get(D["worst"][1], P["txt"])
            cv.text(4, y, "TOP", P["dim"]); cv.text(13, y, D["worst"][0][:48], sc_)
        y = 11
        if D["lan"] is not None:
            cv.text(4, y, "LAN", P["dim"])
            cv.text(13, y, f"{D['lan']} known hosts", P["txt"])
        y = 12
        cv.text(4, y, "NET", P["dim"])
        x = 13
        for i, (txt, t) in enumerate(D["net"]):
            s = (" · " if i else "") + txt
            cv.text(x, y, s, tag.get(t, P["txt"])); x += len(s)
        y = 13
        if D["attacks"]:
            cv.text(4, y, "ATK", P["dim"])
            cv.text(13, y, f"{D['attacks']} logged  (al to review)", P["bad"])

    def on_key(self, k):
        hot = {"1": do_full_audit, "c": do_connections, "m": do_threat_monitor,
               "8": do_lockdown, "e": do_go_dark}
        if k in hot:
            self.jump = hot[k]; return 'quit'
        return None


class _ConnectionsScreen(Screen):
    """Flicker-free live map of outbound/LAN connections, worst-first."""
    name = "CONNECTION MAP"
    interval = 6.0
    collect = staticmethod(_connections_collect)
    help_lines = ("☠  C2 / backdoor port", "⚠  cleartext (snoopable)",
                  "◆  first-seen since baseline", "m  open threat monitor")

    def __init__(self, state, **kw):
        super().__init__(state, **kw)
        self.jump = None

    def draw(self, cv, P, D):
        cv.gtext(2, 0, "▚▚ CONNECTION MAP", P["acc"], P["ok"])
        cv.text(22, 0, "who you're talking to · ? help · q quit", P["dim"])
        if D is None:
            cv.text(2, 3, "reading live sockets…", P["dim"]); return
        tag = {"ok": P["ok"], "warn": P["warn"], "bad": P["bad"], "dim": P["dim"]}
        y = 2
        cv.text(2, y, f"↗ OUTBOUND / EXTERNAL  ({D['wan']} live WAN)", P["acc"]); y += 1
        if not D["rows"]:
            cv.text(4, y, "nothing talking to the internet right now.", P["dim"]); y += 1
        room = cv.h - 6
        for r in D["rows"][:max(0, room - y)]:
            line = f"{r['proc'][:16]:<16} → {r['who']}:{r['port']}"
            c = P["bad"] if r["sev"] >= 2 else P["warn"] if (r["sev"] == 1 or r["new"]) else P["txt"]
            cv.text(4, y, line[:cv.w - 30], c)
            x = 4 + min(len(line), cv.w - 30) + 1
            if r["new"]:
                cv.text(x, y, "◆NEW", P["warn"]); x += 6
            if r["tag"][0]:
                cv.text(x, y, r["tag"][0][:max(0, cv.w - x - 2)], tag.get(r["tag"][1], P["dim"]))
            y += 1
        if D["lan"] and y < cv.h - 4:
            y += 1
            cv.text(2, y, f"⇄ LOCAL NETWORK ({len(D['lan'])})", P["acc"]); y += 1
            for proc, who, port in D["lan"][:max(0, cv.h - 4 - y)]:
                cv.text(4, y, f"{proc[:16]:<16} ⇄ {who}:{port}"[:cv.w - 4], P["txt"]); y += 1
        hb = cv.h - 2
        tail = f"{D['wan']} external · {len(D['lan'])} LAN · {D['loop']} local"
        if D["cleartext"]:
            tail = f"⚠ {D['cleartext']} CLEARTEXT · " + tail
        cv.text(2, hb, tail[:cv.w - 4], P["bad"] if (D["cleartext"] or D["susp"]) else P["dim"])
        cv.text(2, hb + 1, "☠ C2/backdoor · ⚠ cleartext · ◆ new since baseline", P["dim"])

    def on_key(self, k):
        if k in ('m', 'M'):
            self.jump = do_threat_monitor; return 'quit'
        return None


class _ThreatMonitorScreen(Screen):
    """Live over-the-air deauth/disassoc detector on the engine. A capture
    thread owns tshark + the channel hopper and accumulates real frames; the UI
    renders worst-first flows. FROM is the claimed address and may be spoofed."""
    name = "THREAT MONITOR"
    help_lines = ("live deauth / disassoc capture", "FROM may be spoofed",
                  "q  stop & show summary")

    def __init__(self, state, mon, iface, pin, **kw):
        super().__init__(state, **kw)
        self.mon, self.iface, self.pin = mon, iface, pin
        self._lock = threading.Lock()
        self._stopcap = threading.Event()
        self._hop = threading.Event()
        self._proc = None
        self._started = time.monotonic()
        self._flows = {}          # (src,dst,bssid) -> dict(n,kinds,src,dst,bssid)
        self._src_totals = {}
        self._beacons = 0
        self._total = 0
        self._err = ""
        self._cap = threading.Thread(target=self._capture, daemon=True)

    def on_start(self):
        self._cap.start()

    def on_stop(self):
        self._stopcap.set(); self._hop.set()
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        _stop_monitor(self.iface)

    def _capture(self):
        import select as _sel
        mon = self.mon
        if self.pin:
            rc, _, tune = run(["iw", "dev", mon, "set", "channel", str(self.pin)], timeout=5)
            actual = _iface_channel(mon)
            if rc != 0 or (actual is not None and actual != self.pin):
                with self._lock:
                    self._err = (f"could not tune {mon} to channel {self.pin}: "
                                 f"{tune.strip() or ('adapter reported channel ' + str(actual or '?'))}")
                return
        else:
            self._hopper = _ChannelHopper(mon, self._hop, lambda: self._beacons)
            threading.Thread(target=self._hopper.run, daemon=True).start()
        try:
            proc = subprocess.Popen(
                ["tshark", "-n", "-l", "-i", mon,
                 "-Y", "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a || "
                       "wlan.fc.type_subtype==0x08",
                 "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.bssid",
                 "-e", "wlan.fc.type_subtype", "-e", "radiotap.dbm_antsignal"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        buf = b""
        notified = set()
        while not self._stopcap.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                for rl in lines:
                    row = _parse_deauth_row(rl.decode("utf-8", "replace"))
                    if not row:
                        continue
                    source, dest, bssid, kind, _sig = row
                    if kind == "beacon":
                        with self._lock:
                            self._beacons += 1
                        continue
                    key = (source, dest, bssid)
                    with self._lock:
                        it = self._flows.setdefault(
                            key, {"n": 0, "kinds": set(), "src": source, "dst": dest, "bssid": bssid})
                        it["n"] += 1; it["kinds"].add(kind)
                        self._total += 1
                        self._src_totals[source] = self._src_totals.get(source, 0) + 1
                        new = source not in notified
                    if new:
                        notified.add(source)
                        notify(self.state, "⚠ AEGIS: deauth activity detected",
                               f"{source} → {dest} on {bssid or 'unknown AP'}", urgent=True)
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def data(self):
        with self._lock:
            flows = sorted(self._flows.values(), key=lambda it: -it["n"])[:12]
            flows = [dict(n=it["n"], kinds="/".join(sorted(it["kinds"])),
                          src=it["src"], dst=it["dst"], bssid=it["bssid"]) for it in flows]
            return dict(flows=flows, total=self._total, sources=len(self._src_totals),
                        beacons=self._beacons, err=self._err,
                        elapsed=time.monotonic() - self._started, nflows=len(self._flows))

    def draw(self, cv, P, D):
        mode = f"pinned ch {self.pin}" if self.pin else "hopping all bands"
        cv.gtext(2, 0, "▚▚ THREAT MONITOR", P["acc"], P["bad"])
        cv.text(22, 0, f"{self.mon} · {mode} · live · ? help · q stop", P["dim"])
        el = int(D["elapsed"]) if D else 0
        tot = D["total"] if D else 0
        src = D["sources"] if D else 0
        bea = D["beacons"] if D else 0
        cv.text(2, 2, f"listening {el}s    frames {tot}    sources {src}    "
                      f"beacons {bea}" + ("   PAUSED" if self._paused else ""), P["txt"])
        if D and D["err"]:
            cv.panel(2, 4, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 6, D["err"][:cv.w - 8], P["warn"])
            cv.text(4, 7, "no verdict is possible until capture succeeds.", P["dim"])
            return
        cv.panel(2, 4, cv.w - 4, cv.h - 7, P["pan"], P["bad"],
                 "DEAUTH / DISASSOC FLOWS · FROM may be spoofed")
        y = 6
        if not D or not D["flows"]:
            msg = ("listening — 0 deauth/disassoc so far." if (D and D["beacons"])
                   else "listening — no frames yet (check monitor mode, range, channel).")
            cv.text(4, y, msg, P["dim"]); return
        for f in D["flows"]:
            if y >= cv.h - 3:
                break
            spoof = is_randomized_mac(f["src"])
            ven = "LAA / MAYBE SPOOFED" if spoof else (oui_vendor(f["src"]) or "?")
            vic = f["dst"]
            if not f["dst"].startswith("broadcast"):
                vv = oui_vendor(f["dst"])
                vic = f["dst"] + (f" [{vv}]" if vv else "")
            cv.text(4, y, f"{f['n']:>5}×  {f['kinds']:<14}", P["bad"])
            cv.text(26, y, f"{f['src']} [{ven}]"[:cv.w - 28], P["warn"]); y += 1
            line = f"          → {vic}"
            if f["bssid"]:
                line += f"   AP {f['bssid']}" + (" (source=AP)" if f["src"].lower() == f["bssid"].lower() else "")
            cv.text(4, y, line[:cv.w - 6], P["dim"]); y += 1


class _DeauthWatchScreen(Screen):
    """Bounded live deauth/disassoc test on the engine. Same capture core as the
    threat monitor, but time-boxed with a live countdown and per-attacker
    attribution (count, rate, victims, AP), so you watch a flood build in real
    time and get an honest radio-sanity verdict when the window ends. FROM is the
    claimed source address and may be spoofed; `+` extends, `q` stops early."""
    name = "DEAUTH DETECTOR"
    help_lines = ("time-boxed live deauth/disassoc capture",
                  "FROM may be spoofed (vendor + pattern are real)",
                  "+   add another window",
                  "q   stop early & show verdict")
    allow_pause = False                       # a countdown you can pause isn't honest

    def __init__(self, state, mon, iface, pin, secs, **kw):
        super().__init__(state, **kw)
        self.mon, self.iface, self.pin = mon, iface, pin
        self.secs = max(5, int(secs))
        self._lock = threading.Lock()
        self._stopcap = threading.Event()
        self._hop = threading.Event()
        self._proc = None
        self._started = time.monotonic()
        self._attackers = {}       # src -> dict(n, kinds set, targets set, bssids set)
        self._beacons = 0
        self._total = 0
        self._err = ""
        self._notified = False
        self._cap = threading.Thread(target=self._capture, daemon=True)

    def on_start(self):
        self._cap.start()

    def on_stop(self):
        self._stopcap.set(); self._hop.set()
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        _stop_monitor(self.iface)

    def _flood(self):
        top = max((a["n"] for a in self._attackers.values()), default=0)
        return self._total > 50 or top > 20

    def _capture(self):
        import select as _sel
        mon = self.mon
        if self.pin:
            rc, _, tune = run(["iw", "dev", mon, "set", "channel", str(self.pin)], timeout=5)
            actual = _iface_channel(mon)
            if rc != 0 or (actual is not None and actual != self.pin):
                with self._lock:
                    self._err = (f"could not tune {mon} to channel {self.pin}: "
                                 f"{tune.strip() or ('adapter reported channel ' + str(actual or '?'))}")
                return
        else:
            self._hopper = _ChannelHopper(mon, self._hop, lambda: self._beacons)
            threading.Thread(target=self._hopper.run, daemon=True).start()
        try:
            proc = subprocess.Popen(
                ["tshark", "-n", "-l", "-i", mon,
                 "-Y", "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a || "
                       "wlan.fc.type_subtype==0x08",
                 "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.bssid",
                 "-e", "wlan.fc.type_subtype", "-e", "radiotap.dbm_antsignal"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        buf = b""
        while not self._stopcap.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                fire = False
                for rl in lines:
                    row = _parse_deauth_row(rl.decode("utf-8", "replace"))
                    if not row:
                        continue
                    source, dest, bssid, kind, sig = row
                    if kind == "beacon":
                        with self._lock:
                            self._beacons += 1
                        continue
                    with self._lock:
                        a = self._attackers.setdefault(
                            source, dict(n=0, kinds=set(), targets=set(), bssids=set(), sigs=[]))
                        a["n"] += 1; a["kinds"].add(kind)
                        a["targets"].add(dest)
                        if bssid:
                            a["bssids"].add(bssid)
                        if sig is not None:
                            a["sigs"].append(sig)
                        self._total += 1
                        if self._flood() and not self._notified:
                            self._notified = True; fire = True
                            top = max(self._attackers.items(), key=lambda x: x[1]["n"])[0]
                if fire:
                    notify(self.state, "⚠ AEGIS: deauth attack!",
                           f"{self._total} frames — top source {top}", urgent=True)
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def _next_key(self):                      # auto-close when the window elapses
        if (time.monotonic() - self._started) >= self.secs:
            return 'q'
        return super()._next_key()

    def on_key(self, k):
        if k in ('+', '='):                   # extend the listening window
            self.secs += max(5, self.state["settings"].get("wifi_watch_secs", 25))
            return True
        return None

    def data(self):
        with self._lock:
            worst = sorted(self._attackers.items(), key=lambda x: -x[1]["n"])
            el = max(0.001, time.monotonic() - self._started)
            out = []
            for src, a in worst:
                tgt = ", ".join(list(a["targets"])[:2]) or "everyone (broadcast)"
                sgs = a.get("sigs") or []
                out.append(dict(
                    src=src, n=a["n"], rate=round(a["n"] / el, 1),
                    kinds="/".join(sorted(a["kinds"])),
                    vendor=("SPOOFED" if is_randomized_mac(src) else (oui_vendor(src) or "?")),
                    tgt=tgt, bssid=(next(iter(a["bssids"]), "") if a["bssids"] else ""),
                    sig=(max(sgs) if sgs else "")))     # strongest = closest this window
            return dict(attackers=out, total=self._total, beacons=self._beacons,
                        err=self._err, elapsed=el, flood=self._flood())

    def draw(self, cv, P, D):
        mode = f"pinned ch {self.pin}" if self.pin else "hopping all bands"
        flood = bool(D and D["flood"])
        accent = P["bad"] if flood else P["acc"]
        cv.gtext(2, 0, "▚▚ DEAUTH DETECTOR", accent, P["bad"])
        cv.text(23, 0, f"{self.mon} · {mode} · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        left = max(0, self.secs - int(el))
        tot = D["total"] if D else 0
        src = len(D["attackers"]) if D else 0
        bea = D["beacons"] if D else 0
        # live countdown bar
        span = max(1, self.secs)
        filled = min(span, int(el))
        barw = min(cv.w - 22, 48)
        cv.text(2, 2, f"⏳ {left:>3}s left", P["txt"])
        for i in range(barw):
            on = i < int(barw * filled / span)
            cv.cell(16 + i, 2, '━' if on else '·', accent if on else P["dim"], P["bt"])
        # radio-sanity LED + counters
        led = P["ok"] if bea > 0 else P["warn"]
        cv.text(2, 3, "◉", led)
        cv.text(4, 3, (f"radio OK · {bea} beacons heard" if bea > 0
                       else "radio: no beacons yet — capture unproven"), led)
        cv.text(2, 4, f"frames {tot}    sources {src}", P["txt"])
        if flood:
            cv.text(30, 4, "⚠ UNDER ATTACK — deauth flood", P["bad"])
        if D and D["err"]:
            cv.panel(2, 6, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 8, D["err"][:cv.w - 8], P["warn"])
            cv.text(4, 9, "no verdict is possible until capture succeeds.", P["dim"])
            return
        cv.panel(2, 6, cv.w - 4, cv.h - 9, P["pan"], accent,
                 "ATTACKER ATTRIBUTION · worst first · FROM may be spoofed")
        y = 8
        if not D or not D["attackers"]:
            msg = ("listening — 0 deauth/disassoc so far." if bea > 0
                   else "listening — no frames yet (check monitor mode, range, channel).")
            cv.text(4, y, msg, P["dim"]); return
        for a in D["attackers"]:
            if y >= cv.h - 4:
                break
            cv.text(4, y, f"{a['n']:>5}× ", P["bad"])
            cv.text(11, y, f"{a['rate']:>5}/s", P["warn"])
            cv.text(18, y, f"{a['kinds']:<14}", P["dim"])
            cv.text(33, y, f"{a['src']} [{a['vendor']}]"[:cv.w - 35], P["warn"]); y += 1
            line = f"          ━▶ {a['tgt']}"
            if a["bssid"]:
                line += f"   AP {a['bssid']}"
            cv.text(4, y, line[:cv.w - 6], P["dim"]); y += 1


class _EapolWatchScreen(Screen):
    """Live handshake-harvest detector on the engine. Streams EAPOL (4-way
    handshake) + deauth + beacon frames, counts them per AP, and raises a
    correlated 'capture likely' verdict when an EAPOL burst rides on deauths.
    Time-boxed with a live countdown; `+` extends, `q` stops early."""
    name = "HANDSHAKE WATCH"
    help_lines = ("live EAPOL (4-way handshake) + deauth capture",
                  "a burst right after deauths = capture-to-crack",
                  "+   add another window",
                  "q   stop early & show verdict")
    allow_pause = False

    def __init__(self, state, mon, iface, pin, secs, **kw):
        super().__init__(state, **kw)
        self.mon, self.iface = mon, iface
        self.pin = pin
        self.secs = max(5, int(secs))
        self._lock = threading.Lock()
        self._stopcap = threading.Event()
        self._hop = threading.Event()
        self._proc = None
        self._started = time.monotonic()
        self._eapol = 0
        self._deauth = 0
        self._beacons = 0
        self._aps = {}             # bssid -> dict(eapol, deauth)
        self._err = ""
        self._notified = False
        self._cap = threading.Thread(target=self._capture, daemon=True)

    def on_start(self):
        self._cap.start()

    def on_stop(self):
        self._stopcap.set(); self._hop.set()
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        _stop_monitor(self.iface)

    def _hot(self):
        return self._eapol >= 8 or (self._eapol >= 4 and self._deauth >= 4)

    def _capture(self):
        import select as _sel
        mon = self.mon

        if self.pin:
            rc, _, tune = run(["iw", "dev", mon, "set", "channel", str(self.pin)], timeout=5)
            actual = _iface_channel(mon)
            if rc != 0 or (actual is not None and actual != self.pin):
                with self._lock:
                    self._err = (f"could not tune {mon} to channel {self.pin}: "
                                 f"{tune.strip() or ('adapter reported channel ' + str(actual or '?'))}")
                return
        else:
            self._hopper = _ChannelHopper(mon, self._hop, lambda: self._beacons)
            threading.Thread(target=self._hopper.run, daemon=True).start()
        try:
            proc = subprocess.Popen(
                ["tshark", "-n", "-l", "-i", mon,
                 "-Y", "eapol || wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x08",
                 "-T", "fields", "-e", "wlan.fc.type_subtype", "-e", "eapol.type",
                 "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.bssid"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        buf = b""
        while not self._stopcap.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                fire = e_ = d_ = 0
                for rl in lines:
                    parts = (rl.decode("utf-8", "replace").rstrip("\n").split("\t")
                             + ["", "", "", "", ""])[:5]
                    sub, etype, sa, da, bssid = (p.strip() for p in parts)
                    ap_key = bssid or sa or da
                    with self._lock:
                        if etype:                         # an EAPOL key frame
                            self._eapol += 1
                            self._aps.setdefault(ap_key, dict(eapol=0, deauth=0))["eapol"] += 1
                        else:
                            h = sub.lower().replace("0x", "").lstrip("0") or "0"
                            if h == "8":                  # beacon → radio sanity
                                self._beacons += 1
                                continue
                            if h == "c":                  # deauth
                                self._deauth += 1
                                self._aps.setdefault(ap_key, dict(eapol=0, deauth=0))["deauth"] += 1
                        if self._hot() and not self._notified:
                            self._notified = True
                            fire, e_, d_ = 1, self._eapol, self._deauth
                if fire:
                    notify(self.state, "⚠ AEGIS: handshake capture",
                           f"{e_} EAPOL + {d_} deauth frames", urgent=True)
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def _next_key(self):
        if (time.monotonic() - self._started) >= self.secs:
            return 'q'
        return super()._next_key()

    def on_key(self, k):
        if k in ('+', '='):
            self.secs += max(5, self.state["settings"].get("wifi_watch_secs", 25))
            return True
        return None

    def data(self):
        with self._lock:
            aps = sorted(self._aps.items(),
                         key=lambda x: -(x[1]["eapol"] * 2 + x[1]["deauth"]))
            out = [dict(bssid=b, eapol=v["eapol"], deauth=v["deauth"])
                   for b, v in aps if (v["eapol"] or v["deauth"])]
            return dict(eapol=self._eapol, deauth=self._deauth, beacons=self._beacons,
                        aps=out, err=self._err, hot=self._hot(),
                        elapsed=max(0.001, time.monotonic() - self._started))

    def draw(self, cv, P, D):
        hot = bool(D and D["hot"])
        accent = P["bad"] if hot else P["acc"]
        cv.gtext(2, 0, "▚▚ HANDSHAKE WATCH", accent, P["bad"])
        cv.text(23, 0, f"{self.mon} · {'pinned ch '+str(self.pin) if self.pin else 'hopping all bands'} · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        left = max(0, self.secs - int(el))
        eap = D["eapol"] if D else 0
        dea = D["deauth"] if D else 0
        bea = D["beacons"] if D else 0
        span = max(1, self.secs)
        barw = min(cv.w - 22, 48)
        cv.text(2, 2, f"⏳ {left:>3}s left", P["txt"])
        for i in range(barw):
            on = i < int(barw * min(span, int(el)) / span)
            cv.cell(16 + i, 2, '━' if on else '·', accent if on else P["dim"], P["bt"])
        led = P["ok"] if bea > 0 else P["warn"]
        cv.text(2, 3, "◉", led)
        cv.text(4, 3, (f"radio OK · {bea} beacons heard" if bea > 0
                       else "radio: no beacons yet — capture unproven"), led)
        cv.text(2, 4, "EAPOL ", P["dim"]); cv.text(8, 4, f"{eap}", P["warn"])
        cv.text(16, 4, "deauth ", P["dim"]); cv.text(23, 4, f"{dea}", P["bad"])
        if hot:
            cv.text(34, 4, "⚠ HANDSHAKE CAPTURE LIKELY", P["bad"])
        if D and D["err"]:
            cv.panel(2, 6, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 8, D["err"][:cv.w - 8], P["warn"])
            cv.text(4, 9, "no verdict is possible until capture succeeds.", P["dim"])
            return
        cv.panel(2, 6, cv.w - 4, cv.h - 9, P["pan"], accent,
                 "PER-AP HANDSHAKE / DEAUTH ACTIVITY · worst first")
        y = 8
        if not D or not D["aps"]:
            msg = ("listening — no EAPOL/deauth yet." if bea > 0
                   else "listening — no frames yet (check monitor mode, range, channel).")
            cv.text(4, y, msg, P["dim"]); return
        for ap in D["aps"]:
            if y >= cv.h - 4:
                break
            ven = oui_vendor(ap["bssid"]) if ap["bssid"] else ""
            label = ap["bssid"] or "(unknown AP)"
            cv.text(4, y, f"{ap['eapol']:>4} EAPOL", P["warn"])
            cv.text(16, y, f"{ap['deauth']:>4} deauth", P["bad"])
            cv.text(29, y, f"{label}" + (f" [{ven}]" if ven else ""), P["txt"]); y += 1


class _PmkidWatchScreen(Screen):
    """Live PMKID-harvest detector on the engine. Streams association/reassoc/auth
    requests + EAPOL (with any PMKID) + beacons, attributes per source station,
    and flags a clientless PMKID sweep — one station soliciting PMKIDs from
    several APs. Time-boxed; `+` extends, `q` stops early."""
    name = "PMKID WATCH"
    help_lines = ("clientless PMKID grab needs NO deauth — just association",
                  "one station hitting many APs = PMKID sweep (hcxdumptool)",
                  "+   add another window",
                  "q   stop early & show verdict")
    allow_pause = False

    def __init__(self, state, mon, iface, pin, secs, **kw):
        super().__init__(state, **kw)
        self.mon, self.iface = mon, iface
        self.pin = pin
        self.secs = max(5, int(secs))
        self._lock = threading.Lock()
        self._stopcap = threading.Event()
        self._hop = threading.Event()
        self._proc = None
        self._started = time.monotonic()
        self._stations = {}        # sa -> dict(assoc, aps:set, pmkids)
        self._assoc = 0
        self._pmkids = 0
        self._beacons = 0
        self._err = ""
        self._notified = False
        self._cap = threading.Thread(target=self._capture, daemon=True)

    def on_start(self):
        self._cap.start()

    def on_stop(self):
        self._stopcap.set(); self._hop.set()
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        _stop_monitor(self.iface)

    def _hot(self):
        if self._pmkids > 0:
            return True
        return any(len(s["aps"]) >= 3 for s in self._stations.values())

    def _capture(self):
        import select as _sel
        mon = self.mon

        if self.pin:
            rc, _, tune = run(["iw", "dev", mon, "set", "channel", str(self.pin)], timeout=5)
            actual = _iface_channel(mon)
            if rc != 0 or (actual is not None and actual != self.pin):
                with self._lock:
                    self._err = (f"could not tune {mon} to channel {self.pin}: "
                                 f"{tune.strip() or ('adapter reported channel ' + str(actual or '?'))}")
                return
        else:
            self._hopper = _ChannelHopper(mon, self._hop, lambda: self._beacons)
            threading.Thread(target=self._hopper.run, daemon=True).start()
        # The PMKID lives in an RSN PMKID KDE; the exact field name differs by
        # tshark version (wlan.rsn.pmkid never existed — it killed the capture).
        # Request every known PMKID field this build accepts; a PMKID is seen if
        # any of them is populated.
        pmk_fields = _tshark_keep_fields(
            ["wlan.rsn.pmkid.list", "wlan.rsn.ie.pmkid", "wlan.pmkid.akms"])
        base_e = ["wlan.fc.type_subtype", "wlan.sa", "wlan.bssid", "eapol.type"]
        ecols = base_e + pmk_fields
        ncol = len(ecols)
        cmd = ["tshark", "-n", "-l", "-i", mon,
               "-Y", "wlan.fc.type_subtype==0x00 || wlan.fc.type_subtype==0x02 || "
                     "wlan.fc.type_subtype==0x0b || eapol || wlan.fc.type_subtype==0x08",
               "-T", "fields"]
        for e in ecols:
            cmd += ["-e", e]
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        buf = b""
        while not self._stopcap.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                fire = 0
                for rl in lines:
                    cols = (rl.decode("utf-8", "replace").rstrip("\n").split("\t")
                            + [""] * ncol)[:ncol]
                    cols = [c.strip() for c in cols]
                    sub, sa, bssid = cols[0], cols[1], cols[2]
                    pmkid = any(cols[4:])          # any PMKID field populated
                    h = sub.lower().replace("0x", "").lstrip("0") or "0"
                    with self._lock:
                        if h == "8":                      # beacon → radio sanity
                            self._beacons += 1
                            continue
                        if h in ("0", "2", "b"):          # assoc-req / reassoc / auth
                            self._assoc += 1
                            st = self._stations.setdefault(
                                sa or "(unknown)", dict(assoc=0, aps=set(), pmkids=0))
                            st["assoc"] += 1
                            if bssid:
                                st["aps"].add(bssid)
                        if pmkid:                          # M1 carrying a PMKID
                            self._pmkids += 1
                            st = self._stations.setdefault(
                                sa or "(unknown)", dict(assoc=0, aps=set(), pmkids=0))
                            st["pmkids"] += 1
                        if self._hot() and not self._notified:
                            self._notified = True; fire = 1
                if fire:
                    notify(self.state, "⚠ AEGIS: PMKID harvest",
                           "a station is soliciting PMKIDs from multiple APs", urgent=True)
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def _next_key(self):
        if (time.monotonic() - self._started) >= self.secs:
            return 'q'
        return super()._next_key()

    def on_key(self, k):
        if k in ('+', '='):
            self.secs += max(5, self.state["settings"].get("wifi_watch_secs", 25))
            return True
        return None

    def data(self):
        with self._lock:
            st = sorted(self._stations.items(),
                        key=lambda x: -(len(x[1]["aps"]) * 10 + x[1]["pmkids"] * 5 + x[1]["assoc"]))
            out = [dict(src=s, assoc=v["assoc"], aps=len(v["aps"]), pmkids=v["pmkids"])
                   for s, v in st if (v["assoc"] or v["pmkids"])]
            return dict(assoc=self._assoc, pmkids=self._pmkids, beacons=self._beacons,
                        harvesters=out, err=self._err, hot=self._hot(),
                        elapsed=max(0.001, time.monotonic() - self._started))

    def draw(self, cv, P, D):
        hot = bool(D and D["hot"])
        accent = P["bad"] if hot else P["acc"]
        cv.gtext(2, 0, "▚▚ PMKID WATCH", accent, P["bad"])
        cv.text(19, 0, f"{self.mon} · {'pinned ch '+str(self.pin) if self.pin else 'hopping all bands'} · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        left = max(0, self.secs - int(el))
        assoc = D["assoc"] if D else 0
        pm = D["pmkids"] if D else 0
        bea = D["beacons"] if D else 0
        span = max(1, self.secs)
        barw = min(cv.w - 22, 48)
        cv.text(2, 2, f"⏳ {left:>3}s left", P["txt"])
        for i in range(barw):
            on = i < int(barw * min(span, int(el)) / span)
            cv.cell(16 + i, 2, '━' if on else '·', accent if on else P["dim"], P["bt"])
        led = P["ok"] if bea > 0 else P["warn"]
        cv.text(2, 3, "◉", led)
        cv.text(4, 3, (f"radio OK · {bea} beacons heard" if bea > 0
                       else "radio: no beacons yet — capture unproven"), led)
        cv.text(2, 4, "assoc/auth ", P["dim"]); cv.text(13, 4, f"{assoc}", P["warn"])
        cv.text(22, 4, "PMKID M1 ", P["dim"]); cv.text(31, 4, f"{pm}", P["bad"])
        if hot:
            cv.text(40, 4, "⚠ PMKID HARVEST LIKELY", P["bad"])
        if D and D["err"]:
            cv.panel(2, 6, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 8, D["err"][:cv.w - 8], P["warn"])
            cv.text(4, 9, "no verdict is possible until capture succeeds.", P["dim"])
            return
        cv.panel(2, 6, cv.w - 4, cv.h - 9, P["pan"], accent,
                 "STATIONS SOLICITING PMKIDs · worst first (most APs)")
        y = 8
        if not D or not D["harvesters"]:
            msg = ("listening — no association sweeps yet." if bea > 0
                   else "listening — no frames yet (check monitor mode, range, channel).")
            cv.text(4, y, msg, P["dim"]); return
        for h in D["harvesters"]:
            if y >= cv.h - 4:
                break
            ven = "SPOOFED" if is_randomized_mac(h["src"]) else (oui_vendor(h["src"]) or "")
            cv.text(4, y, f"{h['aps']:>3} AP", P["bad"])
            cv.text(11, y, f"{h['assoc']:>4} assoc", P["warn"])
            cv.text(23, y, f"{h['pmkids']:>3} pmkid", P["bad"] if h["pmkids"] else P["dim"])
            cv.text(35, y, f"{h['src']}" + (f" [{ven}]" if ven else ""), P["txt"]); y += 1


class _BeaconMonitorScreen(Screen):
    """Live C2-heartbeat detector on the engine. A background sampler polls
    outbound connections every few seconds and accumulates, per process↔host,
    the fresh connections opened and the samples they appeared in; the UI shows
    a live progress bar and the worst-first beacon candidates as they emerge.
    Honest: a steady beat to a CDN can look similar — the host is yours to judge."""
    name = "BEACON MONITOR"
    help_lines = ("C2 heartbeat = one process re-contacting one host on a beat",
                  "fresh connections across many samples = suspicious",
                  "☠ = known C2 / backdoor port",
                  "q   stop early & show verdict")
    allow_pause = False

    def __init__(self, state, window, sample_every=3, **kw):
        super().__init__(state, **kw)
        self.window = int(window)
        self.sample_every = max(1, int(sample_every))
        self.samples = max(4, self.window // self.sample_every)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._seen = {}
        self._collected = 0
        self._notified = set()
        self._started = time.monotonic()
        self._sampler = threading.Thread(target=self._run_sampler, daemon=True)

    def on_start(self):
        self._sampler.start()

    def on_stop(self):
        self._stop.set()

    def _run_sampler(self):
        for i in range(self.samples):
            if self._stop.is_set():
                break
            try:
                conns = _parse_connections()
            except Exception as ex:
                _dbg(f"beacon sampler: {ex}"); conns = []
            for c in conns:
                if c.get("kind") != "wan":
                    continue
                try:
                    nm = resolve_host(ip=c["rip"], lan=False, deep=False)["label"]
                except Exception:
                    nm = ""
                host = nm or c["rip"]
                key = f"{c['proc']}|{host}"
                lp = f"{c['lip']}:{c['lport']}"
                with self._lock:
                    e = self._seen.setdefault(key, dict(proc=c["proc"], host=host,
                                                        port=c["rport"], idxs=set(),
                                                        lports=set(), newports=set()))
                    e["idxs"].add(i)
                    if lp not in e["lports"]:
                        e["newports"].add((i, lp))
                    e["lports"].add(lp)
            with self._lock:
                self._collected = i + 1
                fires = []
                for _s, _rc, ticks, _rec, e in _beacon_candidates(self._seen, self._collected):
                    key = f"{e['proc']}|{e['host']}:{e['port']}"
                    strong = (ticks >= max(1, self._collected // 2)) or (e["port"] in _SUSP_PORTS)
                    if strong and key not in self._notified:
                        self._notified.add(key); fires.append(e)
            for e in fires:
                notify(self.state, "AEGIS: possible beacon",
                       f"{e['proc']} re-connecting to {e['host']}:{e['port']}")
            self._stop.wait(self.sample_every)

    def _next_key(self):
        if self._collected >= self.samples:   # whole window sampled → close
            return 'q'
        return super()._next_key()

    def data(self):
        with self._lock:
            cands = _beacon_candidates(self._seen, self._collected)
            out = [dict(proc=e["proc"], host=e["host"], port=e["port"],
                        reconnects=rc, ticks=ticks, recur=rec,
                        susp=(e["port"] in _SUSP_PORTS))
                   for _s, rc, ticks, rec, e in cands]
            return dict(cands=out, collected=self._collected, samples=self.samples,
                        hosts=len(self._seen), elapsed=time.monotonic() - self._started)

    def draw(self, cv, P, D):
        cv.gtext(2, 0, "▚▚ BEACON MONITOR", P["acc"], P["bad"])
        cv.text(23, 0, "C2 heartbeat watch · ? help · q stop", P["dim"])
        coll = D["collected"] if D else 0
        samp = D["samples"] if D else self.samples
        hosts = D["hosts"] if D else 0
        frac = coll / max(1, samp)
        cv.text(2, 2, f"sample {coll:>3}/{samp}", P["txt"])
        barw = min(cv.w - 18, 48)
        for i in range(barw):
            on = i < int(barw * frac)
            cv.cell(16 + i, 2, '█' if on else '░', P["acc"] if on else P["dim"], P["bt"])
        cv.text(2, 3, f"{hosts} remote host(s) seen · sampling every {self.sample_every}s", P["dim"])
        cands = D["cands"] if D else []
        cv.panel(2, 5, cv.w - 4, cv.h - 8, P["pan"], P["bad"],
                 "POSSIBLE BEACONS · repeated fresh connections to one host")
        y = 7
        if coll < 3:
            cv.text(4, y, "collecting… let it run to judge a beat.", P["dim"]); return
        if not cands:
            cv.text(4, y, "no beaconing pattern — nothing re-pinged one host on a beat.", P["ok"])
            return
        for c in cands:
            if y >= cv.h - 3:
                break
            col = P["bad"] if c["susp"] else P["warn"]
            tag = "  ☠ C2 PORT" if c["susp"] else ""
            cv.text(4, y, f"{c['proc'][:16]:<16} → {c['host']}:{c['port']}{tag}"[:cv.w - 6], col)
            y += 1
            cv.text(6, y, f"{c['reconnects']} fresh conn across {c['ticks']}/{coll} samples — "
                          f"steady re-contact"[:cv.w - 8], P["dim"])
            y += 1


class _BeaconFloodScreen(Screen):
    """Live fake-AP-swarm detector on the engine. A tshark monitor capture streams
    beacon frames; we accumulate the unique BSSIDs/SSIDs on the air and track the
    new-AP-per-second rate. The activity-biased hopper parks on whatever channel is
    loudest, so a flood pinned to one channel is caught fast. Everything is live —
    each count is a beacon actually seen, nothing synthesized. Time-boxed; `+`
    extends, `q` stops early."""
    name = "BEACON-FLOOD DETECTOR"
    help_lines = ("live unique-AP count on the air",
                  "a sudden swarm of new SSIDs = beacon flood",
                  "+   add another window",
                  "q   stop early & show verdict")
    allow_pause = False
    _SPARK = "▁▂▃▄▅▆▇█"

    def __init__(self, state, mon, iface, pin, secs, **kw):
        super().__init__(state, **kw)
        self.mon, self.iface = mon, iface
        self.pin = pin
        self.secs = max(8, int(secs))
        self._lock = threading.Lock()
        self._stop = threading.Event()        # capture + sampler stop
        self._hop = threading.Event()         # hopper stop
        self._proc = None
        self._started = time.monotonic()
        self._bssids = set()
        self._essids = set()
        self._beacons = 0          # beacon frames seen (hopper activity signal)
        self._series = []          # (elapsed, cumulative unique AP count)
        self._rate = 0
        self._peak = 0
        self._err = ""
        self._notified = False
        self._cap = threading.Thread(target=self._capture, daemon=True)
        self._sampler = threading.Thread(target=self._run_sampler, daemon=True)

    def on_start(self):
        if self.pin:
            rc, _, tune = run(["iw", "dev", self.mon, "set", "channel", str(self.pin)], timeout=5)
            actual = _iface_channel(self.mon)
            if rc != 0 or (actual is not None and actual != self.pin):
                with self._lock:
                    self._err = (f"could not tune {self.mon} to channel {self.pin}: "
                                 f"{tune.strip() or ('adapter reported channel ' + str(actual or '?'))}")
                return
        else:
            self._hopper = _ChannelHopper(self.mon, self._hop, lambda: self._beacons)
            threading.Thread(target=self._hopper.run, daemon=True).start()
        self._cap.start()
        self._sampler.start()

    def on_stop(self):
        self._stop.set(); self._hop.set()
        p = self._proc
        if p and p.poll() is None:
            try:
                p.terminate(); p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        _stop_monitor(self.iface)

    def _flood(self):
        return len(self._bssids) > 80 or self._peak >= 25

    def _capture(self):
        import select as _sel
        try:
            proc = subprocess.Popen(
                ["tshark", "-n", "-l", "-i", self.mon,
                 "-Y", "wlan.fc.type_subtype==0x08",      # beacon frames
                 "-T", "fields", "-e", "wlan.bssid", "-e", "wlan.ssid"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        buf = b""
        while not self._stop.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                with self._lock:
                    for rl in lines:
                        parts = (rl.decode("utf-8", "replace").rstrip("\n").split("\t")
                                 + ["", ""])[:2]
                        bssid, ssid = parts[0].strip(), parts[1].strip()
                        if bssid:
                            self._bssids.add(bssid)
                            self._beacons += 1
                        if ssid:
                            self._essids.add(ssid)
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def _run_sampler(self):
        last = 0
        while not self._stop.is_set():
            fire = False
            with self._lock:
                cum = len(self._bssids)
                self._rate = max(0, cum - last); last = cum
                if self._rate > self._peak:
                    self._peak = self._rate
                self._series.append((int(time.monotonic() - self._started), cum))
                if self._flood() and not self._notified:
                    self._notified = True; fire = True; nb = cum
            if fire:
                notify(self.state, "⚠ AEGIS: beacon flood", f"{nb} APs on the air")
            self._stop.wait(1)

    def _next_key(self):
        if (time.monotonic() - self._started) >= self.secs:
            return 'q'
        return super()._next_key()

    def on_key(self, k):
        if k in ('+', '='):
            self.secs += max(8, self.state["settings"].get("wifi_watch_secs", 25))
            return True
        return None

    def data(self):
        with self._lock:
            return dict(bssids=len(self._bssids), essids=len(self._essids),
                        rate=self._rate, peak=self._peak,
                        series=[c for _, c in self._series][-64:],
                        err=self._err, flood=self._flood(),
                        elapsed=time.monotonic() - self._started)

    def _spark(self, series, width):
        if not series:
            return ""
        s = series[-width:]
        hi = max(s) or 1
        return "".join(self._SPARK[min(len(self._SPARK) - 1, int(v / hi * (len(self._SPARK) - 1)))]
                       for v in s)

    def draw(self, cv, P, D):
        flood = bool(D and D["flood"])
        accent = P["bad"] if flood else P["acc"]
        cv.gtext(2, 0, "▚▚ BEACON-FLOOD DETECTOR", accent, P["bad"])
        cv.text(29, 0, f"{self.mon} · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        left = max(0, self.secs - int(el))
        b = D["bssids"] if D else 0
        e = D["essids"] if D else 0
        rate = D["rate"] if D else 0
        peak = D["peak"] if D else 0
        span = max(1, self.secs)
        barw = min(cv.w - 22, 48)
        cv.text(2, 2, f"⏳ {left:>3}s left", P["txt"])
        for i in range(barw):
            on = i < int(barw * min(span, int(el)) / span)
            cv.cell(16 + i, 2, '━' if on else '·', accent if on else P["dim"], P["bt"])
        if D and D["err"]:
            cv.panel(2, 4, cv.w - 4, 4, P["pan"], P["bad"], "SCAN ERROR")
            cv.text(4, 6, D["err"][:cv.w - 8], P["warn"])
            cv.text(4, 7, "no verdict is possible until airodump can scan.", P["dim"])
            return
        # big live AP count
        cv.panel(2, 4, cv.w - 4, cv.h - 7, P["pan"], accent, "AIRSPACE — UNIQUE APs ON THE AIR")
        _vz_bigletter(cv, 4, 6, str(b)[0] if b < 10 else "∑", accent, accent)
        cv.text(14, 6, f"{b} unique APs", accent)
        cv.text(14, 7, f"{e} distinct SSIDs", P["txt"])
        cv.text(14, 8, f"+{rate}/s now   peak +{peak}/s", P["warn" if peak >= 25 else "dim"])
        if flood:
            cv.text(14, 9, "⚠ BEACON FLOOD / FAKE-AP SWARM", P["bad"])
        # growth sparkline
        if D and D["series"]:
            sp = self._spark(D["series"], min(cv.w - 10, 60))
            cv.text(4, 11, "growth", P["dim"])
            cv.text(12, 11, sp, accent)
        cv.text(4, cv.h - 3, "a steady climb to dozens of SSIDs in seconds = swarm; "
                             "a handful is normal.", P["dim"])


class _KarmaScreen(Screen):
    """Live karma/MANA evil-twin detector on the engine. Streams probe-response
    frames and tracks, per source radio, how many distinct SSIDs it answers for;
    a single radio replying for many names is the karma signature. Time-boxed
    with a live count and radio-sanity LED; `+` extends, `q` stops early."""
    name = "KARMA / MANA DETECTOR"
    help_lines = ("live probe-response capture",
                  "one radio answering for many SSIDs = karma/MANA",
                  "+   add another window",
                  "q   stop early & show verdict")
    allow_pause = False
    THRESH = 5

    def __init__(self, state, mon, iface, pin, secs, **kw):
        super().__init__(state, **kw)
        self.mon, self.iface = mon, iface
        self.pin = pin
        self.secs = max(5, int(secs))
        self._lock = threading.Lock()
        self._stopcap = threading.Event()
        self._hop = threading.Event()
        self._proc = None
        self._started = time.monotonic()
        self._radios = {}          # source MAC -> set(ssid)
        self._beacons = 0
        self._err = ""
        self._notified = False
        self._cap = threading.Thread(target=self._capture, daemon=True)

    def on_start(self):
        self._cap.start()

    def on_stop(self):
        self._stopcap.set(); self._hop.set()
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        _stop_monitor(self.iface)

    def _nsusp(self):
        return sum(1 for ss in self._radios.values() if len(ss) >= self.THRESH)

    def _capture(self):
        import select as _sel
        mon = self.mon

        if self.pin:
            rc, _, tune = run(["iw", "dev", mon, "set", "channel", str(self.pin)], timeout=5)
            actual = _iface_channel(mon)
            if rc != 0 or (actual is not None and actual != self.pin):
                with self._lock:
                    self._err = (f"could not tune {mon} to channel {self.pin}: "
                                 f"{tune.strip() or ('adapter reported channel ' + str(actual or '?'))}")
                return
        else:
            self._hopper = _ChannelHopper(mon, self._hop, lambda: self._beacons, dwell=0.75)
            threading.Thread(target=self._hopper.run, daemon=True).start()
        try:
            proc = subprocess.Popen(
                ["tshark", "-n", "-l", "-i", mon,
                 "-Y", "wlan.fc.type_subtype==0x05 || wlan.fc.type_subtype==0x08",
                 "-T", "fields", "-e", "wlan.fc.type_subtype", "-e", "wlan.sa", "-e", "wlan.ssid"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        buf = b""
        while not self._stopcap.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                fire = n = 0
                for rl in lines:
                    parts = (rl.decode("utf-8", "replace").rstrip("\n").split("\t") + ["", "", ""])[:3]
                    sub, sa, ssid = (p.strip() for p in parts)
                    h = sub.lower().replace("0x", "").lstrip("0") or "0"
                    if h == "8":                      # beacon → radio sanity only
                        with self._lock:
                            self._beacons += 1
                        continue
                    if not (sa and ssid):             # probe response needs both
                        continue
                    with self._lock:
                        self._radios.setdefault(sa, set()).add(ssid)
                        if self._nsusp() and not self._notified:
                            self._notified = True; fire, n = 1, self._nsusp()
                if fire:
                    notify(self.state, "⚠ AEGIS: karma/evil-twin AP",
                           f"{n} AP(s) impersonating many SSIDs", urgent=True)
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def _next_key(self):
        if (time.monotonic() - self._started) >= self.secs:
            return 'q'
        return super()._next_key()

    def on_key(self, k):
        if k in ('+', '='):
            self.secs += max(5, self.state["settings"].get("wifi_watch_secs", 25))
            return True
        return None

    def data(self):
        with self._lock:
            radios = sorted(self._radios.items(), key=lambda x: -len(x[1]))
            out, suspects = [], []
            for sa, ss in radios:
                vendor = "SPOOFED" if is_randomized_mac(sa) else (oui_vendor(sa) or "?")
                item = dict(bssid=sa, count=len(ss), vendor=vendor,
                            sample=list(ss)[:6], suspect=len(ss) >= self.THRESH)
                out.append(item)
                if item["suspect"]:
                    suspects.append(item)
            return dict(radios=out, suspects=suspects, beacons=self._beacons,
                        err=self._err, nradios=len(self._radios),
                        elapsed=time.monotonic() - self._started)

    def draw(self, cv, P, D):
        susp = bool(D and D["suspects"])
        accent = P["bad"] if susp else P["acc"]
        cv.gtext(2, 0, "▚▚ KARMA / MANA DETECTOR", accent, P["bad"])
        cv.text(29, 0, f"{self.mon} · hopping · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        left = max(0, self.secs - int(el))
        nr = D["nradios"] if D else 0
        bea = D["beacons"] if D else 0
        span = max(1, self.secs)
        barw = min(cv.w - 22, 48)
        cv.text(2, 2, f"⏳ {left:>3}s left", P["txt"])
        for i in range(barw):
            on = i < int(barw * min(span, int(el)) / span)
            cv.cell(16 + i, 2, '━' if on else '·', accent if on else P["dim"], P["bt"])
        led = P["ok"] if bea > 0 else P["warn"]
        cv.text(2, 3, "◉", led)
        cv.text(4, 3, (f"radio OK · {bea} beacons heard" if bea > 0
                       else "radio: no beacons yet — capture unproven"), led)
        cv.text(2, 4, f"radios answering probes: {nr}", P["txt"])
        if susp:
            cv.text(34, 4, f"⚠ {len(D['suspects'])} KARMA/MANA SUSPECT(S)", P["bad"])
        if D and D["err"]:
            cv.panel(2, 6, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 8, D["err"][:cv.w - 8], P["warn"])
            cv.text(4, 9, "no verdict is possible until capture succeeds.", P["dim"])
            return
        cv.panel(2, 6, cv.w - 4, cv.h - 9, P["pan"], accent,
                 f"RADIOS BY SSIDs ANSWERED · worst first · ≥{self.THRESH} = suspect")
        y = 8
        if not D or not D["radios"]:
            msg = ("listening — no probe responses yet." if bea > 0
                   else "listening — no frames yet (check monitor mode, range, channel).")
            cv.text(4, y, msg, P["dim"]); return
        for r in D["radios"]:
            if y >= cv.h - 4:
                break
            col = P["bad"] if r["suspect"] else P["warn"] if r["count"] >= 3 else P["txt"]
            flag = "⚠ " if r["suspect"] else "  "
            cv.text(4, y, f"{flag}{r['count']:>3} SSIDs", col)
            cv.text(18, y, f"{r['bssid']} [{r['vendor']}]"[:cv.w - 20], col); y += 1
            if r["sample"]:
                cv.text(8, y, ("→ " + ", ".join(r["sample"]) + ("…" if r["count"] > 6 else ""))[:cv.w - 10],
                        P["dim"]); y += 1


class _LanCaptureScreen(Screen):
    """Base for live LAN tshark detectors (ARP spoof, rogue DHCP). A capture
    thread streams one tshark filter and folds each row via _ingest(); the UI
    renders the subclass's view. Time-boxed; `+` extends, `q` stops early.
    No monitor mode or channel hopping — these watch the wired/LAN segment."""
    allow_pause = False

    def __init__(self, state, dev, secs, **kw):
        super().__init__(state, **kw)
        self.dev = dev
        self.secs = max(5, int(secs))
        self._lock = threading.Lock()
        self._stopcap = threading.Event()
        self._proc = None
        self._started = time.monotonic()
        self._err = ""
        self._notified = False
        self._cap = threading.Thread(target=self._capture, daemon=True)

    def on_start(self):
        self._cap.start()

    def on_stop(self):
        self._stopcap.set()
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass

    # subclasses define the capture + folding
    def _tshark_filter(self):
        raise NotImplementedError

    def _tshark_fields(self):
        raise NotImplementedError

    def _ingest(self, cols):
        return None

    def _capture(self):
        import select as _sel
        fields = self._tshark_fields()
        args = ["tshark", "-n", "-l", "-i", self.dev, "-Y", self._tshark_filter(), "-T", "fields"]
        for f in fields:
            args += ["-e", f]
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:
            with self._lock:
                self._err = f"tshark failed to start: {e}"
            return
        self._proc = proc
        nf = len(fields)
        buf = b""
        while not self._stopcap.is_set():
            readable, _, _ = _sel.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                buf += chunk
                lines = buf.split(b"\n"); buf = lines.pop()
                for rl in lines:
                    cols = (rl.decode("utf-8", "replace").rstrip("\n").split("\t") + [""] * nf)[:nf]
                    self._ingest([c.strip() for c in cols])
            if proc.poll() is not None:
                raw = proc.stderr.read() if proc.stderr else b""
                with self._lock:
                    self._err = _clean_capture_err(raw, proc.returncode)
                break

    def _next_key(self):
        if (time.monotonic() - self._started) >= self.secs:
            return 'q'
        return super()._next_key()

    def on_key(self, k):
        if k in ('+', '='):
            self.secs += 15
            return True
        return None

    def _countdown(self, cv, P, accent, el):
        left = max(0, self.secs - int(el))
        span = max(1, self.secs)
        barw = min(cv.w - 22, 48)
        cv.text(2, 2, f"⏳ {left:>3}s left", P["txt"])
        for i in range(barw):
            on = i < int(barw * min(span, int(el)) / span)
            cv.cell(16 + i, 2, '━' if on else '·', accent if on else P["dim"], P["bt"])


class _ArpWatchScreen(_LanCaptureScreen):
    """Live ARP-spoof / MITM detector: one IP claimed by multiple MACs."""
    name = "ARP-SPOOF / MITM DETECTOR"
    help_lines = ("live ARP-reply capture",
                  "one IP, many MACs = spoofing / MITM",
                  "+   add another window", "q   stop early & show verdict")

    def __init__(self, state, dev, secs, gw, **kw):
        super().__init__(state, dev, secs, **kw)
        self.gw = gw
        self._ip2mac = {}

    def _tshark_filter(self):
        return "arp.opcode==2"

    def _tshark_fields(self):
        return ("arp.src.proto_ipv4", "arp.src.hw_mac")

    def _ingest(self, cols):
        ip, mac = cols
        if not (ip and mac):
            return
        fire = False
        with self._lock:
            s = self._ip2mac.setdefault(ip, set()); s.add(mac)
            if len(s) > 1 and not self._notified:
                self._notified = True; fire = True
        if fire:
            notify(self.state, "⚠ AEGIS: ARP conflict",
                   f"{ip} claimed by multiple MACs" + (" — your gateway!" if ip == self.gw else ""),
                   urgent=True)

    def data(self):
        with self._lock:
            rows = sorted(self._ip2mac.items(), key=lambda x: (-(len(x[1]) > 1), -len(x[1])))
            out = [dict(ip=ip, macs=sorted(macs), conflict=len(macs) > 1, gw=(ip == self.gw))
                   for ip, macs in rows]
            return dict(rows=out, conflicts=[r for r in out if r["conflict"]],
                        hosts=len(self._ip2mac), err=self._err,
                        elapsed=time.monotonic() - self._started)

    def draw(self, cv, P, D):
        conf = bool(D and D["conflicts"])
        accent = P["bad"] if conf else P["acc"]
        cv.gtext(2, 0, "▚▚ ARP-SPOOF / MITM", accent, P["bad"])
        cv.text(25, 0, f"{self.dev} · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        self._countdown(cv, P, accent, el)
        cv.text(2, 3, f"{D['hosts'] if D else 0} host(s) seen on the segment", P["txt"])
        if conf:
            cv.text(36, 3, f"⚠ {len(D['conflicts'])} ARP CONFLICT(S)", P["bad"])
        if D and D["err"]:
            cv.panel(2, 5, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 7, D["err"][:cv.w - 8], P["warn"]); return
        cv.panel(2, 5, cv.w - 4, cv.h - 8, P["pan"], accent, "IP → MAC · conflict = one IP, many MACs")
        y = 7
        if not D or not D["rows"]:
            cv.text(4, y, "listening — no ARP replies yet.", P["dim"]); return
        for r in D["rows"]:
            if y >= cv.h - 3:
                break
            star = "  ← YOUR GATEWAY" if r["gw"] else ""
            cv.text(4, y, f"{r['ip']:<16}{star}", P["bad"] if r["conflict"] else P["txt"]); y += 1
            for mc in r["macs"]:
                if y >= cv.h - 3:
                    break
                cv.text(8, y, f"{mc}  {oui_vendor(mc) or '?'}"[:cv.w - 10],
                        P["warn"] if r["conflict"] else P["dim"]); y += 1


class _DhcpWatchScreen(_LanCaptureScreen):
    """Live rogue-DHCP detector: more than one server handing out leases."""
    name = "ROGUE-DHCP DETECTOR"
    help_lines = ("live DHCP offer/ack capture",
                  "more than one server = possible rogue / MITM",
                  "+   add another window", "q   stop early & show verdict")

    def __init__(self, state, dev, secs, gw, **kw):
        super().__init__(state, dev, secs, **kw)
        self.gw = gw
        self._servers = {}

    def _tshark_filter(self):
        return "dhcp.option.dhcp_message_type==2 || dhcp.option.dhcp_message_type==5"

    def _tshark_fields(self):
        return ("dhcp.option.dhcp_server_id", "eth.src")

    def _ingest(self, cols):
        sid, mac = cols
        if not sid:
            return
        fire = False
        with self._lock:
            self._servers.setdefault(sid, set()).add(mac)
            if len(self._servers) > 1 and not self._notified:
                self._notified = True; fire = True; n = len(self._servers)
        if fire:
            notify(self.state, "⚠ AEGIS: rogue DHCP", f"{n} DHCP servers on your LAN")

    def data(self):
        with self._lock:
            out = [dict(sid=sid, macs=sorted(m for m in macs if m), gw=(sid == self.gw))
                   for sid, macs in self._servers.items()]
            return dict(servers=out, nservers=len(self._servers), err=self._err,
                        elapsed=time.monotonic() - self._started)

    def draw(self, cv, P, D):
        rogue = bool(D and D["nservers"] > 1)
        accent = P["bad"] if rogue else P["acc"]
        cv.gtext(2, 0, "▚▚ ROGUE-DHCP DETECTOR", accent, P["bad"])
        cv.text(27, 0, f"{self.dev} · + extend · ? help · q stop", P["dim"])
        el = D["elapsed"] if D else 0.0
        self._countdown(cv, P, accent, el)
        cv.text(2, 3, f"{D['nservers'] if D else 0} DHCP server(s) answering",
                P["bad"] if rogue else P["txt"])
        if D and D["err"]:
            cv.panel(2, 5, cv.w - 4, 4, P["pan"], P["bad"], "CAPTURE ERROR")
            cv.text(4, 7, D["err"][:cv.w - 8], P["warn"]); return
        cv.panel(2, 5, cv.w - 4, cv.h - 8, P["pan"], accent, "DHCP SERVERS · >1 = possible rogue / MITM")
        y = 7
        if not D or not D["servers"]:
            cv.text(4, y, "listening — trigger a lease renewal to speed this up.", P["dim"]); return
        for s in D["servers"]:
            if y >= cv.h - 3:
                break
            tag = "  ← your real gateway" if s["gw"] else "  ⚠ UNEXPECTED"
            cv.text(4, y, f"server {s['sid']}{tag}", P["ok"] if s["gw"] else accent); y += 1
            if s["macs"]:
                cv.text(8, y, f"mac {', '.join(s['macs'])}"[:cv.w - 10], P["dim"]); y += 1


class _KillChainScreen(Screen):
    """Live kill-chain correlation on the engine. Re-reads the attack log off the
    UI thread, fuses atomic detections into incidents, and renders them worst-first
    as recognized LANCUT playbooks with a confidence bar, stage chips, attacker →
    target, and the defense. Press a to open the raw attack log."""
    name = "KILL-CHAIN CORRELATION"
    interval = 4.0
    collect = staticmethod(_killchain_collect)
    help_lines = ("CONFIRMED = full attack playbook recognized",
                  "MULTI = several attack types together",
                  "stage chips: ✓ seen · · not seen",
                  "a  open the raw attack log",
                  "e  export an evidence bundle")

    def __init__(self, state, **kw):
        super().__init__(state, **kw)
        self.jump = None
        self.export = False

    def on_key(self, k):
        if k in ("a", "A"):
            self.jump = do_attack_log
            return "quit"
        if k in ("e", "E"):
            self.export = True
            return "quit"
        return None

    def draw(self, cv, P, D):
        confirmed = D["confirmed"] if D else 0
        accent = P["bad"] if confirmed else P["acc"]
        cv.gtext(2, 0, "▚▚ KILL-CHAIN CORRELATION", accent, P["bad"])
        cv.text(31, 0, "fused incidents · ? help · a log · e export · q", P["dim"])
        if D is None:
            cv.text(2, 3, "correlating attack events…", P["dim"]); return
        cv.text(2, 2, f"{D['nincidents']} incident(s)", P["txt"])
        cv.text(20, 2, f"{D['confirmed']} CONFIRMED", P["bad"])
        cv.text(36, 2, f"{D['multi']} multi-stage", P["warn"])
        cv.text(54, 2, f"{D['total_events']} events", P["dim"])
        cv.panel(2, 4, cv.w - 4, cv.h - 7, P["pan"], accent,
                 "INCIDENTS · worst first · recognized LANCUT playbooks")
        y = 6
        if not D["incidents"]:
            cv.text(4, y, "no correlated attack chains yet.", P["ok"])
            cv.text(4, y + 1, "run the live monitors (sudo) so detections feed the correlator.",
                    P["dim"])
            return
        tagc = {"CONFIRMED": P["bad"], "MULTI": P["warn"], "SINGLE": P["dim"]}
        for i in D["incidents"]:
            if y >= cv.h - 5:
                break
            vc = tagc.get(i["verdict"], P["dim"])
            cv.text(4, y, f"{i['verdict']:<9}", vc)
            cv.text(14, y, i["name"][:cv.w - 40], P["hi"] if "hi" in P else P["txt"])
            cv.text(cv.w - 20, y, f"{int(i['confidence']*100):>3}% {_rel_age(i['end'])}", P["dim"])
            y += 1
            # confidence bar + stage chips
            barw = 18
            fill = int(barw * i["confidence"])
            for xi in range(barw):
                cv.cell(6 + xi, y, '█' if xi < fill else '─',
                        vc if xi < fill else P["dim"], P["bt"])
            x = 6 + barw + 2
            for s in i["stages_total"]:
                seen = s in i["stages_present"]
                chip = f"{s}{'✓' if seen else '·'}"
                cv.text(x, y, chip, P["ok"] if seen else P["dim"]); x += len(chip) + 2
            y += 1
            who = ", ".join(i["attackers"][:2]) or "unattributed source"
            tgt = ", ".join(i["targets"][:2]) or "broadcast / you"
            ess = f"  on {', '.join(i['essids'][:2])}" if i["essids"] else ""
            cv.text(6, y, f"{who} → {tgt}{ess}  ({i['count']} ev)"[:cv.w - 8], P["warn"]); y += 1
            if y < cv.h - 4:
                cv.text(6, y, ("↳ " + i["defense"])[:cv.w - 8], P["dim"]); y += 1
            y += 1


class _OmniviewScreen(Screen):
    """OMNIVIEW on the shared engine: airodump + a deauth tshark reader + a BLE
    scanner feed shared buffers; a builder thread turns them into a render
    snapshot (and logs real attacks) every few seconds, so the UI never stalls."""
    name = "OMNIVIEW"
    help_lines = ("airspace + deauth + BLE + LAN, live",
                  "IP = device on your LAN", "q  stop & free the radio")

    def __init__(self, state, **kw):
        super().__init__(state, **kw)
        self.caps = state["caps"]
        self.have_air = bool(self.caps.get("wifi")) and bool(self.caps.get("root"))
        self.stop_ev = threading.Event()
        self.attackers = {}; self.atk_lock = threading.Lock()
        self.ble = {}; self.ble_lock = threading.Lock()
        self.procs = []; self.mon = None; self.iface = None
        self.prefix = os.path.join(state["settings"]["workdir"], "aegis_omni")
        self.known = {s.lower() for s in state["settings"].get("known_ssids", [])}
        self.lan = {}
        self._cyc = 0
        self._prev_counts = {}
        self._prev_t = time.time()
        self._snap_lock = threading.Lock()
        self._snap = None

    # ---- lifecycle ----
    def on_start(self):
        import glob
        caps = self.caps
        if self.have_air:
            self.iface = _pick_wifi(self.state, caps["wifi"])
            ok, self.mon = _start_monitor(self.iface)
            if ok:
                for f in glob.glob(self.prefix + "*"):
                    try:
                        os.remove(f)
                    except Exception:
                        pass
                _omni_sup = _supported_channels(self.mon) or []
                _omni_band = "abg" if any(c >= 36 for c in _omni_sup) else "bg"
                self.procs.append(subprocess.Popen(
                    ["airodump-ng", "--band", _omni_band,
                     "--write-interval", "1", "-w", self.prefix,
                     "--output-format", "csv", self.mon],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                threading.Thread(target=self._deauth_reader, daemon=True).start()
            else:
                self.have_air = False
        if caps.get("bt"):
            threading.Thread(target=self._ble_reader, daemon=True).start()
        self.lan = _lan_hosts(caps)
        threading.Thread(target=self._builder, daemon=True).start()

    def on_stop(self):
        import glob
        self.stop_ev.set()
        for p in self.procs:
            try:
                p.terminate()
            except Exception:
                pass
        if self.mon and self.iface:
            _stop_monitor(self.iface)
        for f in glob.glob(self.prefix + "*"):
            try:
                os.remove(f)
            except Exception:
                pass

    # ---- capture feeders ----
    def _deauth_reader(self):
        try:
            p = subprocess.Popen(
                ["tshark", "-i", self.mon, "-l", "-Y",
                 "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a",
                 "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.bssid"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            self.procs.append(p)
            for line in p.stdout:
                if self.stop_ev.is_set():
                    break
                parts = (line.split("\t") + ["", "", ""])[:3]
                sa, da, bssid = (x.strip() for x in parts)
                if not sa:
                    continue
                with self.atk_lock:
                    a = self.attackers.setdefault(sa, dict(n=0, targets=set(), bssids=set()))
                    a["n"] += 1
                    if da and da.lower() != "ff:ff:ff:ff:ff:ff":
                        a["targets"].add(da)
                    elif da:
                        a["targets"].add("broadcast")
                    if bssid:
                        a["bssids"].add(bssid)
        except Exception as e:
            _dbg(f"omniview deauth reader: {e}")

    def _ble_reader(self):
        while not self.stop_ev.is_set():
            try:
                found = _ble_pass(6)
                with self.ble_lock:
                    self.ble.clear(); self.ble.update(found)
            except Exception as e:
                _dbg(f"omniview ble: {e}")
            self.stop_ev.wait(3)

    # ---- snapshot builder (off the UI thread) ----
    def _builder(self):
        while not self.stop_ev.is_set():
            try:
                self._cyc += 1
                aps, clients = ([], [])
                if self.have_air:
                    aps, clients = _parse_airodump_text(read_text(self.prefix + "-01.csv"))
                with self.atk_lock:
                    atk = {sa: dict(n=a["n"], targets=set(a["targets"]),
                                    bssids=set(a["bssids"])) for sa, a in self.attackers.items()}
                with self.ble_lock:
                    bl = dict(self.ble)
                if self._cyc % 6 == 0:
                    self.lan = _lan_hosts(self.caps)
                snap = self._build_snapshot(aps, clients, atk, dict(self.lan), bl)
                with self._snap_lock:
                    self._snap = snap
            except Exception as e:
                _dbg(f"omniview builder: {e}")
            self.stop_ev.wait(3)

    def _build_snapshot(self, aps, clients, atk, lan, bl):
        bss2ess = {a["bssid"]: a["essid"] for a in aps if a.get("essid")}
        mac2ip = {m.lower(): ip for ip, m in lan.items()}
        now = time.time(); dt = max(0.5, now - self._prev_t)
        deauth = None
        if atk:
            mine = {i["mac"].lower() for i in self.caps["ifaces"] if i["mac"]}
            rows = []
            for sa, a in sorted(atk.items(), key=lambda x: -x[1]["n"])[:6]:
                vend = oui_vendor(sa) if not is_randomized_mac(sa) else "SPOOFED"
                bss = next(iter(a["bssids"]), "")
                apname = bss2ess.get(bss, "")
                tgts = list(a["targets"])
                at_you = any(t.lower() in mine for t in tgts)
                vmac = tgts[0] if tgts and tgts[0] != "broadcast" else ""
                if at_you:
                    victim = "YOU"
                elif vmac:
                    vip = mac2ip.get(vmac.lower(), "")
                    vv = oui_vendor(vmac) if not is_randomized_mac(vmac) else ""
                    extra = ", ".join(x for x in (vip, vv) if x)
                    victim = vmac + (f" ({extra})" if extra else "")
                elif apname:
                    victim = f"all clients of {apname}"
                else:
                    victim = "everyone (broadcast)"
                rate = round(max(0, a["n"] - self._prev_counts.get(sa, 0)) / dt, 1)
                rows.append(dict(n=a["n"], rate=rate, src=sa, vend=vend,
                                 victim=victim, ap=apname or bss))
                if a["n"] - self._prev_counts.get(sa, 0) > 0:
                    _log_attack(self.state, "deauth", src=sa, src_vendor=vend,
                                target=victim, bssid=bss, essid=apname,
                                detail=f"omniview {a['n']} pkts")
            tot = sum(a["n"] for a in atk.values())
            rate_tot = round(sum(max(0, a["n"] - self._prev_counts.get(sa, 0))
                                 for sa, a in atk.items()) / dt, 1)
            deauth = dict(tot=tot, rate=rate_tot, rows=rows)
        self._prev_counts = {sa: a["n"] for sa, a in atk.items()}
        self._prev_t = now

        def _pw(p):
            try:
                return int(p)
            except Exception:
                return -99
        aps2 = sorted(aps, key=lambda a: _pw(a["power"]), reverse=True)
        aprows = []
        for a in aps2[:8]:
            ess = (a["essid"] or "(hidden)")[:16]
            sec = ("WPA3" if "WPA3" in a["privacy"] else "WPA2" if "WPA2" in a["privacy"]
                   else "WEP" if "WEP" in a["privacy"] else "OPN" if "OPN" in a["privacy"]
                   else (a["privacy"][:4] or "?"))
            aprows.append(dict(power=a["power"], sec=sec, ess=ess,
                               band=_chan_band(a.get("channel")),
                               ip=mac2ip.get(a["bssid"].lower(), ""),
                               mine=bool(self.known) and a["essid"].lower() in self.known))
        crows = []
        for cl in sorted(clients, key=lambda x: _pw(x["power"]), reverse=True)[:5]:
            ap = cl["bssid"] if cl["bssid"] and cl["bssid"] != "(not associated)" else "roaming"
            crows.append(dict(power=cl["power"], mac=cl["mac"],
                              ip=mac2ip.get(cl["mac"].lower(), ""), ap=ap[:14]))
        brows = []
        for mac, d in sorted(bl.items(), key=lambda x: (x[1].get("rssi") or -99), reverse=True)[:5]:
            brows.append(dict(rssi=d.get("rssi"), mac=mac,
                              name=(d.get("name") or "")[:20], ip=mac2ip.get(mac.lower(), "")))

        def _ipkey(x):
            try:
                return tuple(int(p) for p in x.split("."))
            except Exception:
                return (999,)
        lrows = []
        for ip in sorted(lan, key=_ipkey)[:6]:
            lrows.append(dict(ip=ip, mac=lan[ip], vendor=oui_vendor(lan[ip]) or ""))
        air_status = None
        if not atk and self.have_air:
            air_status = (f"radio OK — {len(aps)} APs · 0 deauth on air" if aps
                          else "0 APs seen — this card isn't capturing (monitor failed / wrong card)")
        return dict(n_atk=len(atk), naps=len(aps), nclients=len(clients),
                    nble=len(bl), nlan=len(lan), deauth=deauth, aps=aprows,
                    clients=crows, ble=brows, lan=lrows, have_air=self.have_air,
                    air_status=air_status)

    def data(self):
        with self._snap_lock:
            return self._snap

    def _pcol(self, P, p):
        try:
            v = int(p)
        except Exception:
            return P["dim"]
        return P["ok"] if v > -55 else P["warn"] if v > -70 else P["bad"]

    def draw(self, cv, P, D):
        cv.gtext(2, 0, "▚▚ OMNIVIEW", P["acc"], P["bad"])
        cv.text(14, 0, "see everything · live · ? help · q stop", P["dim"])
        if D is None:
            cv.text(2, 2, "starting capture…", P["dim"]); return
        head = (f"{'⚠ ' + str(D['n_atk']) + ' deauth src' if D['n_atk'] else 'no deauth'}"
                f"   ·   {D['naps']} APs · {D['nclients']} clients · {D['nble']} BLE · {D['nlan']} LAN")
        cv.text(2, 2, head, P["bad"] if D["n_atk"] else P["ok"])
        y = 4
        if D["deauth"]:
            dd = D["deauth"]
            cv.panel(2, y, cv.w - 4, min(2 + len(dd["rows"]), cv.h - y - 10),
                     P["pan"], P["bad"],
                     f"DEAUTH ATTACKS · {dd['tot']} pkts · {dd['rate']}/s now")
            y += 2
            for r in dd["rows"]:
                if y >= cv.h - 10:
                    break
                cv.text(4, y, f"{r['n']:>5}× {r['rate']:>5}/s  {r['src']} [{r['vend']}]"[:cv.w - 6], P["bad"])
                cv.text(60, y, f"→ {r['victim']}"[:cv.w - 62], P["warn"])
                y += 1
            y += 1
        elif D["air_status"]:
            cv.text(2, y, D["air_status"], P["ok"] if D["naps"] else P["warn"]); y += 2

        def section(title, color):
            nonlocal y
            if y < cv.h - 3:
                cv.text(2, y, title, color); y += 1

        if D["aps"]:
            section("AIRSPACE — access points  (GHz · IP = on your LAN)", P["acc"])
            for a in D["aps"]:
                if y >= cv.h - 2:
                    break
                cv.text(4, y, f"{a['power']:>4}", self._pcol(P, a["power"]))
                cv.text(9, y, f"{a.get('band','?'):>3}", P["dim"])
                cv.text(13, y, f"{a['sec']:<4} {a['ess']:<15}", P["txt"])
                cv.text(35, y, a["ip"] or "off-LAN/enc", P["ok"] if a["ip"] else P["dim"])
                if a["mine"]:
                    cv.text(53, y, "◄ yours", P["ok"])
                y += 1
        if D["ble"] and y < cv.h - 3:
            section("BLUETOOTH — nearby  (BLE has no IP)", P["acc"])
            for b in D["ble"]:
                if y >= cv.h - 2:
                    break
                cv.text(4, y, f"{str(b['rssi'] or '?'):>4}", self._pcol(P, b["rssi"]))
                cv.text(9, y, f"{b['mac']}  {b['name']}"[:cv.w - 11], P["txt"]); y += 1
        if D["lan"] and y < cv.h - 3:
            section("LAN — hosts on your network", P["ok"])
            for h in D["lan"]:
                if y >= cv.h - 2:
                    break
                cv.text(4, y, f"{h['ip']:<15} {h['mac']}  {h['vendor']}"[:cv.w - 6], P["txt"]); y += 1
        cv.text(2, cv.h - 1, "IP = on your LAN · off-LAN/enc = other network · BLE has no IP", P["dim"])


def do_visual(state):
    """Full truecolor graphical console with an arrow-key design picker, fed live."""
    if not _TTY:
        print("visual console needs an interactive terminal."); return
    if (os.environ.get("COLORTERM", "") not in ("truecolor", "24bit")):
        print(f"{C('warn')}note: your terminal may not report truecolor; colours could look flat.{RESET}")
        time.sleep(1.2)
    di = pi = 0; open_ = True
    # restore a saved choice
    svd = state["settings"].get("vz_design"); svp = state["settings"].get("vz_palette")
    if svd in [d[0] for d in VZ_DESIGNS]:
        di = [d[0] for d in VZ_DESIGNS].index(svd)
    if svp in VZ_PALETTES:
        pi = VZ_PALETTES.index(svp)
    import termios, tty
    fd = sys.stdin.fileno(); oldt = termios.tcgetattr(fd)
    _vz_term_enter()
    snap = _VZSnapshotThread(state); snap.start()   # data off the UI thread
    try:
        tty.setraw(fd)
        t = 0.0
        prev = None
        while True:
            D = snap.latest() or _vz_loading_snapshot()
            name, fn = VZ_DESIGNS[di]; P = VZ_PAL[VZ_PALETTES[pi]]
            cols, rows = shutil.get_terminal_size((100, 34)); W = min(cols, 240); H = min(rows, 64)
            cv = VZCanvas(W, H); cv.vgrad(P["bt"], P["bb"]); _vz_header(cv, P, VZ_PALETTES[pi])
            try:
                fn(cv, P, t, D)
            except Exception:
                pass
            _vz_draw_picker(cv, P, di, pi, open_)
            sys.stdout.write(cv.frame_diff(prev)); sys.stdout.flush(); prev = cv
            k = _vz_readkey(0.07); t += 0.16     # one key per redraw — stepwise, never batched
            if k == 'UP':
                di = (di-1) % len(VZ_DESIGNS); open_ = True
            elif k == 'DOWN':
                di = (di+1) % len(VZ_DESIGNS); open_ = True
            elif k == 'LEFT':
                pi = (pi-1) % len(VZ_PALETTES)
            elif k == 'RIGHT':
                pi = (pi+1) % len(VZ_PALETTES)
            elif k == 'SPACE':
                open_ = not open_
            elif k in ('r', 'R'):
                pass                         # data auto-refreshes on the worker thread
            elif k == 'ENTER':
                state["settings"]["vz_design"] = VZ_DESIGNS[di][0]
                state["settings"]["vz_palette"] = VZ_PALETTES[pi]
                try:
                    save_settings(state["settings"])
                except Exception:
                    pass
                break
            elif k in ('q', '\x03', 'ESC'):
                break
    except Exception:
        pass
    finally:
        snap.stop()
        termios.tcsetattr(fd, termios.TCSADRAIN, oldt)
        _vz_term_exit()
        sys.stdout.write("\033[2J\033[H")
    print(f"{C('ok')}visual console: {VZ_DESIGNS[di][0]} · {VZ_PALETTES[pi]}{RESET} "
          f"{C('dim')}(saved as your default look){RESET}")
    time.sleep(0.6)


MENU = [
    ("sect", "AUDIT"),
    ("1", "Full OPSEC audit", "every check + scorecard + report", do_full_audit, True),
    ("2", "Scorecard only", "re-grade last audit", None, True),
    ("sect", "MONITOR"),
    ("0", "OMNIVIEW — see everything", "live: attackers + air + BLE + LAN ★", do_omniview, True),
    ("cn", "Connection map (live)", "who YOUR machine is talking to ★", do_connections, True),
    ("bc", "Beacon monitor", "catch C2 heartbeat / exfil re-pinging ★", do_beacon_monitor, True),
    ("al", "Attack log", "who attacked you & when (history)", do_attack_log, True),
    ("kc", "Kill-chain correlation", "fuse detections → live attack playbooks ★", do_killchain, True),
    ("ti", "Attacker intelligence", "counter-recon dossier on who's attacking you ★", do_attacker_intel, True),
    ("tc", "Threat center", "one timeline: RF · LAN · host · physical threats ★", do_threat_center, True),
    ("bl", "Baseline drift", "what changed vs your box's normal fingerprint ★", do_baseline, True),
    ("rc", "Detection coverage", "did AEGIS catch what your LANCUT actually sent? ★", do_coverage_check, True),
    ("3", "Unwanted-tracker sweep", "AirTag/Tile/SmartTag following you", do_tracker_sweep, True),
    ("4", "New-device check", "who's on my network", do_newdev, True),
    ("m", "Threat monitor (live)", "continuous who's-attacking feed ★", do_threat_monitor, True),
    ("g", "ARP-spoof / MITM watch", "is someone intercepting you (sudo)", do_arp_watch, True),
    ("f", "Rogue-DHCP detector", "fake router handing out leases (sudo)", do_dhcp_watch, True),
    ("j", "Intrusion monitor", "failed SSH/sudo logins + fail2ban", do_login_monitor, True),
    ("i", "Device dossier", "profile one host (ports+vendor)", do_dossier, True),
    ("v", "USB / evil-maid watch", "new USB device = tampering?", do_usb_watch, True),
    ("y", "Camera / mic monitor", "is anything watching/listening?", do_av_check, True),
    ("cv", "Canary files", "decoys that trip if someone pokes your files ★", do_canaries, True),
    ("sect", "HARDEN"),
    ("5", "Lock down Bluetooth", "power off / non-discoverable", do_harden_bt, True),
    ("6", "Randomize MAC", "stop hardware-MAC tracking (sudo)", do_harden_mac, True),
    ("7", "Enable firewall", "default-deny inbound (sudo)", do_harden_firewall, True),
    ("vk", "VPN leak killswitch", "block outbound off the tunnel if it drops (sudo)", do_vpn_killswitch, True),
    ("d", "Encrypted DNS", "stop ISP seeing domains (sudo)", do_harden_dns, True),
    ("n", "Disable name-leak svcs", "mDNS/NetBIOS/SMB off (sudo)", do_harden_nameleak, True),
    ("sect", "MAX DEFENSE"),
    ("8", "LOCKDOWN", "one-key strongest safe posture ★", do_lockdown, True),
    ("9", "Restore", "cleanly undo lockdown / go-dark", do_restore, True),
    ("e", "GO DARK (panic)", "vanish from the air NOW ★", do_go_dark, True),
    ("sect", "WIFI DEFENSE · counter to LANCUT"),
    ("c", "Counter map", "LANCUT attack → AEGIS defense", do_counter_map, True),
    ("dl", "Defend vs LANCUT", "live readiness for every attack ★", do_lancut_defense, True),
    ("x", "Who's attacking me", "live deauth detector + attacker ID ★", do_deauth_watch, True),
    ("r", "Rogue-AP / evil-twin", "spot a cloned network (sudo)", do_rogue_ap, True),
    ("p", "WPS-exposure scan", "is WPS open on your AP (sudo)", do_wps_exposure, True),
    ("pk", "PMKID-harvest detector", "clientless PMKID grab in progress (sudo) ★", do_pmkid_watch, True),
    ("w", "Own-AP crackability", "would LANCUT beat your wifi (sudo)", do_wifi_selfaudit, True),
    ("l", "Probe-request leak", "are you broadcasting past networks (sudo)", do_probe_leak, True),
    ("z", "Beacon-flood detector", "fake-AP swarm nearby (sudo)", do_beacon_flood, True),
    ("k", "Karma / MANA detector", "AP impersonating every network (sudo)", do_karma, True),
    ("a", "Handshake-harvest watch", "is someone grabbing your handshake (sudo)", do_eapol_watch, True),
    ("u", "Audit my handshake", "could LANCUT crack your password", do_handshake_audit, True),
    ("t", "Harden my WiFi router", "close every door LANCUT knocks on", do_wifi_advice, True),
    ("sect", "SYSTEM"),
    ("vz", "Visual console", "truecolor graphical mode + design picker ★", do_visual, True),
    ("b", "Live dashboard", "auto-refreshing posture + threats ★", do_dashboard, True),
    ("o", "Scheduled scans", "nightly auto-audit + alerts", do_schedule, True),
    ("h", "Posture history", "are you getting safer over time", do_history, True),
    ("s", "Settings", "theme, layout, scan tuning", do_settings, True),
    ("?", "About / help", "per-function detail", do_help, True),
    ("q", "Quit", "", None, True),
]


def do_scorecard_only(state):
    clear(); banner()
    _bar("SCORECARD", "")
    if not state.get("last_score"):
        print(f"\n{C('dim')}run a Full OPSEC audit first.{RESET}")
    else:
        print()
        print_scorecard(state["last_score"])
    ask(f"\n{C('dim')}enter…{RESET}")


DISPATCH = {}


def build_dispatch():
    for row in MENU:
        if row[0] == "sect":
            continue
        key, _, _, fn, _ = row
        if fn:
            DISPATCH[key] = fn
    DISPATCH["2"] = do_scorecard_only


def _act_legend():
    sg, sc = ACT_GLYPH["silent"]; pg, pc = ACT_GLYPH["probe"]; cg, cc = ACT_GLYPH["change"]
    return (f"  {C(sc)}{sg}{RESET} {C('dim')}silent (rx-only){RESET}   "
            f"{C(pc)}{pg}{RESET} {C('dim')}emits frames{RESET}   "
            f"{C(cc)}{cg}{RESET} {C('dim')}changes your system{RESET}")


def _lay_classic(state):
    for row in MENU:
        if row[0] == "sect":
            _bar(row[1], accent=SECTION_ACCENT.get(row[1], "pu"))
            continue
        key, label, note, fn, lit = row
        item(key, label, note, lit=lit)


def _lay_compact(state):
    """Dense: section header + chips, fewer words."""
    for row in MENU:
        if row[0] == "sect":
            print(f"\n  {C(SECTION_ACCENT.get(row[1],'pu'))}{BOLD}{row[1]}{RESET}")
            continue
        key, label, note, fn, lit = row
        print(f"    {_act_dot(key)}{C('cy')}{key}{RESET} {C('txt')}{label}{RESET}")


def _lay_detailed(state):
    """Verbose: each action with its full FUNC_HELP 'does' line."""
    for row in MENU:
        if row[0] == "sect":
            _bar(row[1], accent=SECTION_ACCENT.get(row[1], "pu"))
            continue
        key, label, note, fn, lit = row
        item(key, label, note, lit=lit)
        fh = FUNC_HELP.get(key)
        if fh:
            for seg in _wrap(fh[1], PANEL_W - 8):
                print(f"        {C('dim')}{seg}{RESET}")


def _lay_cards(state):
    """Each section as a bordered card."""
    for i, row in enumerate(MENU):
        if row[0] == "sect":
            acc = SECTION_ACCENT.get(row[1], "pu")
            print(f"  {C(acc)}╭─ {BOLD}{row[1]}{RESET}{C(acc)} " + "─" * max(2, PANEL_W - len(row[1]) - 6) + f"╮{RESET}")
            continue
        key, label, note, fn, lit = row
        nxt = MENU[i + 1] if i + 1 < len(MENU) else ("sect",)
        print(f"  {C('dim')}│{RESET} {_act_dot(key)}{C('cy')}{key}{RESET} {C('txt')}{label}{RESET}")
        if nxt[0] == "sect" or i + 1 == len(MENU):
            print(f"  {C('dim')}╰" + "─" * (PANEL_W - 2) + f"╯{RESET}")


LAYOUTS = {"classic": _lay_classic, "compact": _lay_compact,
           "detailed": _lay_detailed, "cards": _lay_cards}
LAYOUT_ORDER = ["classic", "detailed", "compact", "cards"]


def render_menu(state):
    clear()
    banner()
    status_line(state)
    lay = LAYOUTS.get(state["settings"].get("layout", "classic"), _lay_classic)
    lay(state)
    print(_line())
    if state["settings"].get("show_activity", True):
        print(_act_legend())


def panel_loop(state):
    build_dispatch()
    while True:
        render_menu(state)
        ch = ask(f"\n  {C('cy')}aegis{RESET} {C('dim')}❯{RESET} ").strip().lower()
        if ch == "q":
            break
        fn = DISPATCH.get(ch)
        if fn:
            try:
                fn(state)
            except KeyboardInterrupt:
                continue
            except Exception as e:  # noqa
                print(f"{C('bad')}error: {e}{RESET}")
                ask("enter…")
        elif ch:
            # unknown key
            pass
    # exit: report machine changes honestly
    changes = state.get("changes", [])
    clear()
    banner()
    if changes:
        print(f"{C('warn')}What AEGIS changed on your machine this session:{RESET}")
        for c in changes:
            print(f"  · {c}")
        print(f"{C('dim')}(reversible: MAC resets on reboot; "
              f"BT power via Harden; firewall: sudo nft delete table inet aegis){RESET}")
    else:
        print(f"{C('ok')}No changes were made to your machine this session.{RESET}")
    print(f"\n{C('cy')}stay safe out there.{RESET}")


def selftest():
    """Known-answer core checks plus a read-only live audit smoke test."""
    import tempfile

    print("AEGIS self-test")
    logic_ok = True

    def check(label, condition):
        nonlocal logic_ok
        logic_ok = logic_ok and bool(condition)
        print(f"  {'✓' if condition else '✗'} {label}")

    mac = _random_laa_mac()
    check("random MAC is valid locally-administered unicast",
          bool(re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac)) and is_randomized_mac(mac))

    sample = ("BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
              "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
              "AA:BB:CC:DD:EE:FF, t, t, 6, 130, WPA2, CCMP, PSK, -40, 1, 0, "
              "0.0.0.0, 9, cafe, bar,  \n"
              "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n"
              "11:22:33:44:55:66, t, t, -51, 4, AA:BB:CC:DD:EE:FF,\n")
    aps, stations = _parse_airodump_text(sample)
    check("airodump parser preserves comma-containing ESSIDs",
          len(aps) == 1 and aps[0]["essid"] == "cafe, bar")
    check("airodump parser returns associated stations",
          len(stations) == 1 and stations[0]["bssid"] == "AA:BB:CC:DD:EE:FF")
    wash = _parse_wash_output(
        "BSSID Ch dBm WPS Lck Vendor ESSID\n"
        "AA:BB:CC:DD:EE:FF 6 -42 2.0 No Acme My Home WiFi\n")
    check("wash parser separates vendor from multiword ESSID",
          len(wash) == 1 and wash[0]["vendor"] == "Acme" and wash[0]["essid"] == "My Home WiFi")
    check("CSV report neutralizes formulas and preserves quotes",
          _csv_cell("=HYPERLINK(1)").startswith("\"'") and _csv_cell('a"b') == '"a""b"')
    check("virtual interfaces are excluded from hardware-MAC posture",
          trackable_interfaces({"ifaces": [{"name": "docker0", "wifi": False},
                                            {"name": "wlan0", "wifi": True}]})
          == [{"name": "wlan0", "wifi": True}])
    check("live deauth rows preserve claimed source, broadcast target, AP, and subtype",
          _parse_deauth_row("02:11:22:33:44:55\tff:ff:ff:ff:ff:ff\taa:bb:cc:dd:ee:ff\t0x000a\n")
          == ("02:11:22:33:44:55", "broadcast (all clients)",
              "aa:bb:cc:dd:ee:ff", "disassoc", None))
    check("live deauth rows parse radiotap signal (strongest of multi-antenna)",
          _parse_deauth_row("02:11:22:33:44:55\taa:bb:cc:dd:ee:01\taa:bb:cc:dd:ee:ff\t0x000c\t-72,-60\n")
          == ("02:11:22:33:44:55", "aa:bb:cc:dd:ee:01",
              "aa:bb:cc:dd:ee:ff", "deauth", -60))

    calls = []
    original_run = globals()["run"]

    globals()["run"] = lambda cmd, timeout=15, inp=None: (
        0, "Interface wlan0\n\tchannel 9 (2452 MHz), width: 20 MHz\n", "")
    try:
        detected_channel = _iface_channel("wlan0")
    finally:
        globals()["run"] = original_run
    check("requested monitor channel can be verified", detected_channel == 9)

    def fake_run(cmd, timeout=15, inp=None):
        calls.append(cmd)
        return (1, "", "driver refused") if "address" in cmd else (0, "", "")

    globals()["run"] = fake_run
    try:
        changed, _ = _set_mac("wlan0", "02:11:22:33:44:55")
    finally:
        globals()["run"] = original_run
    check("failed MAC change still attempts to bring the interface up",
          not changed and calls and calls[-1][-1] == "up")

    monitor_calls = []
    original_iface_mode = globals()["_iface_mode"]
    original_iface_rfkill = globals()["_iface_rfkill"]

    def fake_ok(cmd, timeout=15, inp=None):
        monitor_calls.append(cmd)
        return 0, "", ""

    def fake_mode(iface):                 # reflect the last 'iw ... set type X' seen
        for cmd in reversed(monitor_calls):
            if cmd[:5] == ["iw", "dev", iface, "set", "type"]:
                return cmd[5]
        return "managed"

    globals()["run"] = fake_ok
    globals()["_iface_mode"] = fake_mode
    globals()["_iface_rfkill"] = lambda iface: ("2", True)
    try:
        monitor_ok, _ = _start_monitor("wlan0")
        _stop_monitor("wlan0")
    finally:
        globals()["run"] = original_run
        globals()["_iface_mode"] = original_iface_mode
        globals()["_iface_rfkill"] = original_iface_rfkill
    mode_changes = [cmd for cmd in monitor_calls if cmd[:4] == ["iw", "dev", "wlan0", "set"]]
    check("monitor scans restore the adapter's original mode",
          monitor_ok and mode_changes and mode_changes[-1][-1] == "managed")
    check("monitor scans temporarily unblock and then restore a soft-blocked radio",
          ["rfkill", "unblock", "2"] in monitor_calls and
          ["rfkill", "block", "2"] in monitor_calls)

    with tempfile.TemporaryDirectory(prefix="aegis_selftest_") as tmp:
        state = {"settings": {"workdir": tmp}}
        recovery = {"ts": "test", "macs": {"wlan0": "00:11:22:33:44:55"}}
        check("recovery record is atomically saved and loaded",
              _save_lockdown(state, recovery) and _load_lockdown(state) == recovery)

    live_ok = True
    findings = []
    caps = probe_capabilities()
    for title, fn in ALL_AUDITS:
        try:
            findings += fn(caps)
        except Exception as exc:
            live_ok = False
            print(f"  ✗ live audit {title}: {exc}")
    sc = scorecard(findings)
    print(f"  {'✓' if live_ok else '✗'} live read-only audits: {len(findings)} findings, "
          f"grade {sc['grade']} ({sc['highs']}H/{sc['meds']}M/{sc['lows']}L)")
    print(f"selftest: {'PASS' if logic_ok and live_ok else 'FAIL'} — no machine changes made")
    return logic_ok and live_ok


def _vz_home_right(cv, P, D, x0, t):
    """Right-hand live widget stack for the graphical home."""
    w = cv.w - x0 - 2
    pulse = (math.sin(t*3)+1)/2
    # grade gauge
    cv.panel(x0, 2, w, 7, P["pan"], P["acc"], "OPSEC POSTURE")
    gcol = P["ok"] if str(D["grade"]).startswith("A") else P["warn"] if D["grade"] in ("B", "C") else P["bad"]
    _vz_bigletter(cv, x0+2, 4, str(D["grade"])[0], P["warn"], gcol)
    cv.text(x0+9, 4, f"GRADE {D['grade']}", P["txt"])
    cv.text(x0+9, 5, f"{D['h']} HIGH  {D['m']} MED  {D['l']} LOW", P["bad"])
    leds = _vz_leds(P, D)        # live, per-audit — never hardcoded
    lx = x0+2
    for n, c in leds:
        cv.cell(lx, 7, '●', _vz_lerp(P["dim"], c, 0.55+0.45*pulse), cv.bg[7][lx]); cv.text(lx+2, 7, n, P["dim"]); lx += 7
    # live signals
    cv.panel(x0, 9, w, 8, P["pan"], P["acc"], "LIVE · who you're talking to")
    cv.text(x0+2, 11, f"OUT {D['wan']}", P["txt"]); cv.text(x0+11, 11, f"C2 {D['c2']}", P["bad"])
    cv.text(x0+19, 11, f"cleartext {D['cleart']}", P["warn"])
    for i, (proc, nm, port) in enumerate(D["topc"][:4]):
        cv.text(x0+2, 12+i, f"{proc[:11]:<11} → {nm[:w-20]}:{port}", P["dim"])
    # threat feed
    fy = 17; fh = cv.h-fy-2
    cv.panel(x0, fy, w, fh, P["pan"], P["bad"], "THREATS · live (last 5 min) + LAN")
    rows = D["feed"] or [(("--:--:--"), "idle", "quiet — no live threats", "", "")]
    for i, (ts, kind, who, tgt, ess) in enumerate(rows[:max(1, (fh-2))//1][:4]):
        col = P["bad"] if kind in ("deauth", "C2 port", "evil-twin") else P["dim"]
        cv.text(x0+2, fy+2+i, f"{ts} {kind:<9}{who[:w-22]}", col)
    base = fy+2+min(4, len(rows))
    for i, (nm, ip, mac) in enumerate(D["lan"][:max(0, fh-4-min(4, len(rows)))]):
        cv.text(x0+2, base+i, f"◆ {nm[:14]:<14} {ip}", P["ok"])


def do_home_canvas(state):
    """The DEFAULT home: a full truecolor graphical console with a navigable
    command deck on the left and live widgets on the right. Replaces the text menu."""
    if not _TTY:
        return panel_loop(state)
    build_dispatch()
    # flatten MENU into rows + selectable nav; sect_starts = first item of each section
    rows = []
    nav = []
    sect_starts = []
    pending_sect = True
    for r in MENU:
        if r[0] == "sect":
            rows.append(("sect", r[1])); pending_sect = True
        else:
            key, label, note, fn, lit = r
            rows.append(("cmd", (key, label, note, fn)))
            nav.append(len(rows)-1)
            if pending_sect:
                sect_starts.append(len(nav)-1); pending_sect = False
    if not sect_starts:
        sect_starts = [0]
    # letter-navigation: some commands have two-char keys (cn, kc, ti, tc, bl,
    # dl, vz, bc, pk, al). Build the key set + the first letters that begin a
    # two-char key, so typing that letter waits briefly for the second.
    allkeys = {rows[ri][1][0] for ri in nav}
    multi_prefixes = {kk[0] for kk in allkeys if len(kk) >= 2}

    def _deck_find(ks):                        # nav index + key + fn for a key string
        for ni2, ri2 in enumerate(nav):
            if rows[ri2][1][0] == ks:
                return ni2, rows[ri2][1][0], rows[ri2][1][3]
        return None
    cursor = 0
    lastk = state["settings"].get("last_cmd_key")      # restore where you were
    if lastk:
        for ni, ri in enumerate(nav):
            if rows[ri][1][0] == lastk:
                cursor = ni; break
    pi = 0
    if state["settings"].get("vz_palette") in VZ_PALETTES:
        pi = VZ_PALETTES.index(state["settings"]["vz_palette"])
    import termios, tty
    fd = sys.stdin.fileno(); oldt = termios.tcgetattr(fd)
    # Data is collected on a background thread so slow probes never freeze the
    # UI. We paint instantly with a loading placeholder and fill in when ready.
    snap = _VZSnapshotThread(state); snap.start()
    _vz_term_enter()

    def run_cmd(fn):
        termios.tcsetattr(fd, termios.TCSADRAIN, oldt)
        _vz_term_exit()
        try:
            fn(state)
        except KeyboardInterrupt:
            pass
        except Exception as e:  # noqa
            print(f"{C('bad')}error: {e}{RESET}"); ask("enter…")
        _vz_term_enter(); tty.setraw(fd)
        # the worker refreshes on its own cadence — no blocking snapshot here

    try:
        tty.setraw(fd)
        t = 0.0
        prev = None
        full = True          # first frame, and any frame after a sub-command, repaints whole
        filt = ""            # live "/" filter query
        filtering = False    # True while typing into the filter
        pending = ""         # first letter of a possible two-char key
        pending_t = 0.0      # when that letter was pressed (monotonic)
        vdir = 0             # last vertical direction (+1 down / -1 up)
        vstreak = 0          # consecutive same-direction moves (for acceleration)
        vlast_t = 0.0        # when the last vertical move happened (monotonic)
        while True:
            D = snap.latest() or _vz_loading_snapshot()
            # filtered view of the command list ("/" to filter by name/key/note)
            if filt:
                fl = filt.lower()
                view = [ri for ri in nav
                        if fl in (rows[ri][1][0] + " " + rows[ri][1][1] + " "
                                  + (rows[ri][1][2] or "")).lower()]
            else:
                view = nav
            if view:
                cursor = max(0, min(cursor, len(view) - 1))
                sel_row = view[cursor]
            else:
                sel_row = None
            P = VZ_PAL[VZ_PALETTES[pi]]
            cols, rws = shutil.get_terminal_size((120, 40)); W = min(cols, 240); H = min(rws, 64)
            cv = VZCanvas(W, H); cv.vgrad(P["bt"], P["bb"])
            cv.gtext(2, 0, "▚▚ A E G I S", P["acc"], P["ok"])
            cv.text(16, 0, "DEFENSIVE OPS CONSOLE", P["dim"])
            cv.text(W-len(VZ_PALETTES[pi])-2, 0, VZ_PALETTES[pi], P["acc"])
            # ---- left command deck ----
            DW = 48
            deck_title = f"COMMAND DECK · /{filt}" if (filtering or filt) else "COMMAND DECK"
            cv.panel(2, 2, DW, H-4, P["pan"], P["acc"], deck_title)
            vh = H-7
            if filt:
                # flat filtered list, cursor-centered
                if not view:
                    cv.text(4, 4, "no match — Esc clears, keep typing to refine", P["dim"], P["pan"])
                else:
                    ftop = max(0, min(cursor - vh//2, len(view)-vh)) if len(view) > vh else 0
                    y = 4
                    for vi in range(ftop, min(ftop+vh, len(view))):
                        key, label, note, fn = rows[view[vi]][1]
                        if vi == cursor:
                            for k in range(1, DW-1):
                                cv.cell(2+k, y, ' ', P["bt"], P["acc"])
                            cv.text(4, y, f"▸ [{key}] {label}"[:DW-4], P["bt"], P["acc"])
                        else:
                            cv.text(4, y, f"  [{key}] {label}"[:DW-4], P["txt"], P["pan"])
                        y += 1
            else:
                top = max(0, min(sel_row - vh//2, len(rows)-vh))
                y = 4
                for ri in range(top, min(top+vh, len(rows))):
                    kind, payload = rows[ri]
                    if kind == "sect":
                        cv.text(4, y, "▓ "+payload, P["acc"], P["pan"])
                        for xx in range(4+len(payload)+3, DW-1):
                            cv.cell(xx, y, '─', _vz_lerp(P["pan"], P["dim"], 0.5), P["pan"])
                    else:
                        key, label, note, fn = payload
                        hot = (ri == sel_row)
                        if hot:
                            for k in range(1, DW-1):
                                cv.cell(2+k, y, ' ', P["bt"], P["acc"])
                            cv.text(4, y, f"▸ [{key}] {label}", P["bt"], P["acc"])
                        else:
                            cv.text(4, y, f"  [{key}] ", P["warn"] if not hot else P["bt"], P["pan"])
                            cv.text(4+8+len(key), y, label[:DW-14-len(key)], P["txt"], P["pan"])
                    y += 1
                    if y >= 2+(H-4)-1:
                        break
            # ---- right widgets ----
            _vz_home_right(cv, P, D, DW+4, t)
            # ---- hint bar ----
            hb = H-1
            barbg = _vz_lerp(P["pan"], P["acc"], 0.25)
            for i in range(W):
                cv.cell(i, hb, ' ', P["bt"], barbg)
            if filtering:
                keys_hint = "type to filter · ↑↓ move · ⏎ run · Esc clear"
            else:
                keys_hint = "↑↓ move · / filter · Tab sect · ⏎ run · ◂▸ theme · q quit"
            # left: live description of the highlighted command (self-documenting)
            if sel_row is not None:
                ckey, clabel, cnote, _cfn = rows[sel_row][1]
                desc = f"[{ckey}] {clabel}" + (f" — {cnote}" if cnote else "")
            else:
                desc = f"/{filt}  (no match)"
            maxdesc = max(0, W - len(keys_hint) - 4)
            cv.text(2, hb, desc[:maxdesc], P["bt"], barbg)
            cv.text(max(2, W - len(keys_hint) - 2), hb, keys_hint, P["txt"], barbg)
            sys.stdout.write(cv.frame_abs() if full else cv.frame_diff(prev))
            sys.stdout.flush(); prev = cv; full = False
            # One key per redraw: the diff frame is ~3ms and readkey returns
            # instantly when a key is already buffered, so a held arrow is drawn
            # step by step and still keeps up — never batched into a jump.
            k = _vz_readkey(0.07); t += 0.16
            nview = max(1, len(view))
            # ---- filter-typing mode: letters edit the query, not run commands ----
            if filtering:
                if k == 'UP':
                    cursor = (cursor-1) % nview
                elif k == 'DOWN':
                    cursor = (cursor+1) % nview
                elif k in ('\x7f', '\x08', 'BACKSPACE'):
                    filt = filt[:-1]; cursor = 0; full = True
                elif k == 'ESC':
                    filtering = False; filt = ""; cursor = 0; full = True
                elif k == 'ENTER':
                    if sel_row is not None:
                        ckey, label, note, fn = rows[sel_row][1]
                        filtering = False; filt = ""; full = True
                        if ckey == "q":
                            break
                        if fn:
                            run_cmd(fn); cursor = 0
                elif k and len(k) == 1 and k.isprintable():
                    filt += k; cursor = 0; full = True
                elif k == '\x03':
                    break
                continue
            # ---- normal navigation ----
            now_m = time.monotonic()
            # a stale pending letter that is itself a complete command → run it
            if pending and not k and (now_m - pending_t) > 0.6:
                hit = _deck_find(pending); pending = ""
                if hit:
                    cursor = hit[0]
                    if hit[1] == "q":
                        raise KeyboardInterrupt
                    if hit[2]:
                        run_cmd(hit[2]); full = True
            # any non-letter action cancels a half-typed key
            if k and not (len(k) == 1 and k.isprintable()):
                pending = ""
            if k == '/':
                filtering = True; filt = ""; cursor = 0; full = True
            elif k in ('UP', 'DOWN'):
                d = -1 if k == 'UP' else 1
                # held-key acceleration: tap = 1 step, hold ramps up to 5/step so
                # a long list flies by without changing OS key-repeat settings.
                if d == vdir and (now_m - vlast_t) < 0.16:
                    vstreak += 1
                else:
                    vstreak = 0
                vdir = d; vlast_t = now_m
                step = 1 + min(vstreak // 3, 4)
                cursor = (cursor + d * step) % nview
            elif k == 'LEFT':
                pi = (pi-1) % len(VZ_PALETTES); state["settings"]["vz_palette"] = VZ_PALETTES[pi]
            elif k == 'RIGHT':
                pi = (pi+1) % len(VZ_PALETTES); state["settings"]["vz_palette"] = VZ_PALETTES[pi]
            elif k == 'HOME':
                cursor = 0
            elif k == 'END':
                cursor = nview - 1
            elif k == 'PGUP':
                cursor = max(0, cursor - 10)
            elif k == 'PGDN':
                cursor = min(nview - 1, cursor + 10)
            elif k == 'TAB':                       # jump to next section's first item
                cursor = next((s for s in sect_starts if s > cursor), sect_starts[0])
            elif k == 'BTAB':                      # back: this section's top, else previous section
                cur_start = max((s for s in sect_starts if s <= cursor), default=sect_starts[0])
                if cur_start < cursor:
                    cursor = cur_start
                else:
                    prevs = [s for s in sect_starts if s < cursor]
                    cursor = prevs[-1] if prevs else sect_starts[-1]
            elif k == 'ENTER':
                pending = ""
                if sel_row is not None:
                    ckey, label, note, fn = rows[sel_row][1]
                    if ckey == "q":
                        break
                    if fn:
                        run_cmd(fn); full = True
            elif k and len(k) == 1 and k.isprintable():
                # letter navigation with two-char-key support:
                #   combine with a fresh pending first letter, else start one.
                combo = (pending + k) if (pending and (now_m - pending_t) <= 0.6) else k
                pending = ""
                hit = _deck_find(combo)
                if hit is None and len(combo) == 2:
                    hit = _deck_find(k)            # 2nd char may start its own key
                if hit is None and k in multi_prefixes:
                    pending = k; pending_t = now_m  # wait for a possible 2nd char
                    # move the cursor to the first command under this prefix as a hint
                    pre = _deck_find(k)
                    if pre:
                        cursor = pre[0]
                elif hit is not None:
                    cursor = hit[0]
                    if hit[1] == "q":
                        raise KeyboardInterrupt
                    if hit[2]:
                        run_cmd(hit[2]); full = True
            elif k == '\x03':
                break
    except KeyboardInterrupt:
        pass
    except Exception:
        pass
    finally:
        snap.stop()
        try:
            state["settings"]["last_cmd_key"] = rows[nav[cursor]][1][0]   # remember cursor
        except Exception:
            pass
        termios.tcsetattr(fd, termios.TCSADRAIN, oldt)
        _vz_term_exit()
        sys.stdout.write("\033[2J\033[H")
        try:
            save_settings(state["settings"])
        except Exception:
            pass
    # honest exit change report (same as classic)
    changes = state.get("changes", [])
    banner()
    if changes:
        print(f"{C('warn')}What AEGIS changed on your machine this session:{RESET}")
        for c in changes:
            print(f"  · {c}")
    else:
        print(f"{C('ok')}No changes were made to your machine this session.{RESET}")
    print(f"\n{C('cy')}stay safe out there.{RESET}")


def main():
    global CUR_THEME
    settings = load_settings()
    CUR_THEME = settings.get("theme", "aegis")
    if CUR_THEME not in THEMES:
        CUR_THEME = "aegis"
    os.makedirs(settings.get("workdir", WORKDIR_DEFAULT), exist_ok=True)
    clear()
    banner()
    intro(settings)
    print(f"{C('dim')}probing hardware & posture (read-only)…{RESET}")
    caps = probe_capabilities()
    if not settings.get("home_subnet"):
        settings["home_subnet"] = caps.get("subnet", "")
    state = dict(settings=settings, caps=caps, changes=[])
    # DEFAULT: graphical canvas home (set ui=classic in settings for the text menu)
    if _TTY and settings.get("ui", "canvas") == "canvas" and \
       os.environ.get("COLORTERM", "") in ("truecolor", "24bit"):
        try:
            do_home_canvas(state)
            return
        except Exception:
            pass  # fall back to the classic text menu on any canvas failure
    # honest capability summary
    print(f"\n  interfaces : {', '.join(i['name'] for i in caps['ifaces']) or 'none'}")
    print(f"  wifi       : {', '.join(caps['wifi']) or 'none'}  "
          f"{C('dim')}(WiFi counters need: sudo){RESET}" if not caps['root'] else "")
    print(f"  bluetooth  : {'present' if caps['bt'] else 'none'}")
    print(f"  egress     : {caps.get('route_dev','?')} (gw {caps.get('gw','?')})")
    print(f"  privilege  : {'root' if caps['root'] else 'sudo' if caps['sudo'] else 'user (some harden needs sudo)'}")
    # quick startup posture read + top recommendation (read-only, fast)
    try:
        flat = []
        for _, fn in ALL_AUDITS:
            flat += fn(caps)
        sc = scorecard(flat)
        worst = sorted([f for f in flat if f["sev"] in ("HIGH", "MED")],
                       key=lambda f: -SEV_WEIGHT.get(f["sev"], 0))
        gcol = C("ok") if sc["grade"].startswith("A") else C("warn") if sc["grade"] in ("B", "C") else C("bad")
        print(f"\n  {C('hi')}posture{RESET}    {gcol}{sc['grade']}{RESET}  "
              f"{C('dim')}({sc['highs']}H/{sc['meds']}M/{sc['lows']}L){RESET}")
        if worst:
            print(f"  {C('hi')}fix first{RESET}  {sev_col(worst[0]['sev'])}{worst[0]['title']}{RESET}")
        print(f"  {C('dim')}→ press 1 for the full audit, 8 to LOCKDOWN.{RESET}")
    except Exception:
        pass
    time.sleep(0.8)
    try:
        panel_loop(state)
    except KeyboardInterrupt:
        print(f"\n{C('dim')}bye.{RESET}")


if __name__ == "__main__":
    if "--scan" in sys.argv:
        scheduled_scan()
        sys.exit(0)
    _watch = [a for a in sys.argv if a == "--watch" or a.startswith("--watch=")]
    if _watch:
        _iv = 300
        for _a in _watch:
            if "=" in _a:
                try:
                    _iv = int(_a.split("=", 1)[1])
                except Exception:
                    pass
        watch_mode(_iv)
        sys.exit(0)
    if "--selftest" in sys.argv:
        sys.exit(0 if selftest() else 1)
    main()
