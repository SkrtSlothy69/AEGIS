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
import subprocess
from datetime import datetime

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
    "x": "silent", "r": "silent", "p": "silent", "w": "silent",   # passive RX monitor
    "m": "silent", "g": "silent", "l": "silent", "h": "silent", "j": "silent",
    "f": "silent", "z": "silent", "u": "silent", "b": "silent",    # passive / read-only / offline
    "k": "silent", "a": "silent", "o": "silent",                   # passive monitor / config
    "v": "silent", "y": "silent", "t": "silent",                   # read-only / advisory
    "0": "probe",                                                   # omniview (monitor rx + BLE scan emits)
    "cn": "silent", "al": "silent", "bc": "silent", "dl": "silent", "vz": "silent",  # read-only / canvas
    "3": "probe", "4": "probe", "i": "probe",                      # BLE / ARP / port scan
    "5": "change", "6": "change", "7": "change", "d": "change",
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


# ---------------------------------------------------------------------------
# full audit flow
# ---------------------------------------------------------------------------
def do_full_audit(state):
    caps = state["caps"]
    clear()
    banner()
    _bar("FULL OPSEC AUDIT", "read-only · nothing changed")
    print()
    all_f = []
    for title, fn in ALL_AUDITS:
        try:
            fs = fn(caps)
        except Exception as e:  # noqa
            fs = [finding(title, "INFO", f"{title}: check failed", str(e))]
        print(f"{C('pu')}▸ {C('hi')}{title}{RESET}")
        for f in fs:
            print_finding(f)
        all_f.append((title, fs))
        print()
    flat = [f for _, fs in all_f for f in fs]
    sc = scorecard(flat)
    print(_line())
    print_scorecard(sc)
    state["last_audit"] = all_f
    state["last_score"] = sc
    record_history(state, sc)
    print()
    if confirm("save a report to your workdir?"):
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
        write_html_report(os.path.join(wd, f"aegis_audit_{ts}.html"), grouped, sc)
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


def write_html_report(path, grouped, sc):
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


def do_harden_firewall(state):
    clear(); banner()
    _bar("HARDEN · FIREWALL", "default-deny inbound")
    print("\n  AEGIS will enable a default-deny inbound firewall via nftables.")
    print(f"  {C('warn')}this blocks new inbound connections; outbound + established stay open.{RESET}")
    if not have("nft"):
        print(f"\n{C('bad')}nftables (nft) not installed.{RESET}"); ask("enter…"); return
    ruleset = (
        "table inet aegis {\n"
        "  chain input {\n"
        "    type filter hook input priority 0; policy drop;\n"
        "    ct state established,related accept\n"
        "    iif lo accept\n"
        "    ip protocol icmp accept\n"
        "    ip6 nexthdr icmpv6 accept\n"
        "    # add your own allowed ports here, e.g.:  tcp dport 22 accept\n"
        "  }\n"
        "}\n"
    )
    print(f"\n  ruleset to load:\n{C('dim')}" + "\n".join("    " + l for l in ruleset.splitlines()) + RESET)
    if not _TTY:
        print("non-interactive: not executed."); return
    print(f"\n  {C('warn')}make sure you have a local console — this could cut remote access "
          "if you're on SSH and don't allow your port.{RESET}")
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
        _machine_change(state, f"firewall: loaded nftables default-deny table 'aegis' (from {tmp})")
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


AEGIS_NFT_RULESET = (
    "table inet aegis {\n"
    "  chain input {\n"
    "    type filter hook input priority 0; policy drop;\n"
    "    ct state established,related accept\n"
    "    ct state invalid drop\n"
    "    iif lo accept\n"
    "    ip protocol icmp accept\n"
    "    ip6 nexthdr icmpv6 accept\n"
    "    # allow your own services by uncommenting, e.g.:  tcp dport 22 accept\n"
    "  }\n"
    "}\n"
)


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
                    f.write(AEGIS_NFT_RULESET)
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
    flat = []
    for _, fn in ALL_AUDITS:
        try:
            flat += fn(state["caps"])
        except Exception:
            pass
    sc = scorecard(flat)
    state["last_score"] = sc
    print()
    print_scorecard(sc)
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
               or ld.get("services_disabled") or ld.get("wifi_down")
               or ld.get("services_enabled") or ld.get("dns_dropins")
               or ld.get("resolv_backup"))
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
    if not confirm("GO DARK now?"):
        print("cancelled."); ask("enter…"); return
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
                f.write(AEGIS_NFT_RULESET)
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


def _iface_channel(iface):
    rc, out, _ = run(["iw", "dev", iface, "info"], timeout=5)
    match = re.search(r"\bchannel\s+(\d+)", out) if rc == 0 else None
    return int(match.group(1)) if match else None


def _parse_deauth_row(line):
    """Return (source, destination, BSSID, kind) from one tshark fields row."""
    parts = (line.rstrip("\n").split("\t") + ["", "", "", ""])[:4]
    source, destination, bssid, subtype = (part.strip() for part in parts)
    if not source:
        return None
    normalized = subtype.lower().replace("0x", "").lstrip("0") or "0"
    kind = "beacon" if normalized == "8" else "disassoc" if normalized == "a" else "deauth"
    if destination.lower() == "ff:ff:ff:ff:ff:ff":
        destination = "broadcast (all clients)"
    return source, destination or "unknown target", bssid, kind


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
    down_rc, _, down_err = run(["ip", "link", "set", iface, "down"], timeout=8)
    if down_rc != 0:
        return fail(f"could not bring interface down: {down_err.strip() or down_rc}")
    mode_rc, _, mode_err = run(["iw", "dev", iface, "set", "type", "monitor"], timeout=8)
    if mode_rc != 0:
        return fail(f"driver rejected monitor mode: {mode_err.strip() or mode_rc}")
    up_rc, _, up_err = run(["ip", "link", "set", iface, "up"], timeout=8)
    if up_rc != 0:
        return fail(f"could not bring monitor interface up: {up_err.strip() or up_rc}")
    return True, iface


def _stop_monitor(iface):
    original = _MONITOR_ORIGINAL_MODES.pop(iface, "managed")
    rfkill_id, was_blocked = _MONITOR_ORIGINAL_RFKILL.pop(iface, (None, False))
    if original == "?":
        original = "managed"
    run(["ip", "link", "set", iface, "down"], timeout=8)
    run(["iw", "dev", iface, "set", "type", original], timeout=8)
    run(["ip", "link", "set", iface, "up"], timeout=8)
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
    try:
        proc = subprocess.Popen(
            ["airodump-ng", "--write-interval", "1", "-w", prefix,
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
    if not alerts:
        print(f"  {C('ok')}No duplicate-ESSID / evil-twin patterns seen this scan.{RESET}")
    else:
        print(f"\n  {C('dim')}Note: duplicate ESSIDs can be legit (mesh, 2.4+5GHz). Confirm by "
              f"BSSID vendor + whether security/channel is inconsistent.{RESET}")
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
    print(f"\n  {C('warn')}IMPORTANT: a deauth only hits ONE channel. For a short ESP8266")
    print(f"  burst, enter the exact 2.4 GHz channel shown by the deauther (1–11).{RESET}")
    ch = ask("  target AP channel — blank = hop 1-11 (can miss short bursts): ").strip()
    pin = ch if ch.isdigit() and int(ch) in CHANNELS_24 else ""
    if ch and not pin:
        print(f"  {C('bad')}channel must be 1–11.{RESET}")
        ask("enter…")
        return
    print(f"\n  monitor on {iface}" + (f", pinned to channel {pin}" if pin else ", hopping 1-11") +
          f", listening {secs}s…")
    print(f"  {C('dim')}(this is exactly what LANCUT's deauth attack transmits){RESET}")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    import threading
    hop_stop = threading.Event()
    if pin:
        rc, _, tune_err = run(["iw", "dev", mon, "set", "channel", pin], timeout=5)
        actual = _iface_channel(mon)
        if rc != 0 or (actual is not None and actual != int(pin)):
            _stop_monitor(iface)
            detail = tune_err.strip() or f"adapter reported channel {actual or '?'}"
            print(f"  {C('bad')}could not tune {mon} to channel {pin}: {detail}{RESET}")
            ask("enter…")
            return
        verified = f"confirmed channel {actual}" if actual is not None else "tune command accepted"
        print(f"  {C('ok')}✓ {mon}: {verified}.{RESET}")
    else:
        def _hopper():
            i = 0
            while not hop_stop.is_set():
                channel = CHANNELS_24[i % len(CHANNELS_24)]
                run(["iw", "dev", mon, "set", "channel", str(channel)], timeout=3)
                i += 1
                hop_stop.wait(0.5)
        threading.Thread(target=_hopper, daemon=True).start()
    def _subhex(s):
        s = s.lower().replace("0x", "").lstrip("0") or "0"
        return s
    # attacker attribution: per source MAC -> {count, type set, targets set, bssids}
    attackers = {}
    total = 0
    beacons = 0  # radio-sanity: any AP beacons heard proves the capture works
    capture_error = ""
    try:
        # subtype 0x0c = deauth, 0x0a = disassoc, 0x08 = beacon (sanity)
        rc, o, e = run(["tshark", "-i", mon, "-a", f"duration:{secs}",
                        "-Y", "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a "
                              "|| wlan.fc.type_subtype==0x08",
                        "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da",
                        "-e", "wlan.bssid", "-e", "wlan.fc.type_subtype"],
                       timeout=secs + 15)
        if rc != 0:
            capture_error = e.strip() or f"tshark exited {rc}"
        for line in o.splitlines():
            parts = (line.split("\t") + ["", "", "", ""])[:4]
            sa, da, bssid, sub = (p.strip() for p in parts)
            h = _subhex(sub)
            if h == "8":          # beacon
                beacons += 1
                continue
            if not sa:
                continue
            total += 1
            a = attackers.setdefault(sa, dict(n=0, types=set(), targets=set(), bssids=set()))
            a["n"] += 1
            a["types"].add("disassoc" if h == "a" else "deauth")
            if da and da.lower() != "ff:ff:ff:ff:ff:ff":
                a["targets"].add(da)
            elif da:
                a["targets"].add("broadcast (all clients)")
            if bssid:
                a["bssids"].add(bssid)
    finally:
        hop_stop.set()
        _stop_monitor(iface)
    print("\n" + _line())
    if capture_error:
        print(f"  {C('bad')}capture failed: {capture_error}{RESET}")
        print(f"  {C('dim')}No detection verdict is possible until tshark can capture on {mon}.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}")
        return
    # radio-sanity verdict first — distinguishes "deaf" from "nothing on air"
    if beacons > 0:
        print(f"  {C('ok')}✓ radio check: heard {beacons} beacon frames — AEGIS's capture is WORKING.{RESET}")
    else:
        print(f"  {C('warn')}✗ radio check: heard 0 beacons — AEGIS isn't capturing anything.{RESET}")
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
        ask(f"\n{C('dim')}enter…{RESET}"); return
    worst = sorted(attackers.items(), key=lambda x: -x[1]["n"])
    flood = total > 50 or worst[0][1]["n"] > 20
    if flood:
        top = worst[0][0]
        notify(state, "⚠ AEGIS: deauth attack!",
               f"{total} frames — top source {top}", urgent=True)
    head = f"{C('bad')}⚠ UNDER ATTACK" if flood else f"{C('warn')}deauth/disassoc activity"
    print(f"  {head}{RESET}  —  {total} frames in {secs}s\n")
    print(f"  {C('hi')}{total} deauth/disassoc frames · {len(attackers)} source(s)  "
          f"{C('dim')}count ▪ from ━▶ to{RESET}")
    for sa, a in worst[:6]:
        vend = "SPOOFED" if is_randomized_mac(sa) else (oui_vendor(sa) or "?")
        tgt = ", ".join(list(a["targets"])[:2]) or "everyone (broadcast)"
        onap = next(iter(a["bssids"]), "") if a["bssids"] else ""
        print(_deauth_flow(sa, a["n"], vend, tgt, onap, rate=round(a["n"]/secs, 1)))
        _log_attack(state, "deauth", src=sa, src_vendor=vend, target=tgt,
                    bssid=onap, detail=f"{a['n']} frames in {secs}s")
    if flood:
        print(f"\n  {C('bad')}This is the signature of LANCUT's deauth attack — someone is forcing")
        print(f"  clients off (to grab a handshake, or just to disrupt you).{RESET}")
        print(f"  {C('ok')}defense: WPA3/PMF makes deauth impossible; else change channel / relocate")
        print(f"  the AP. The attacker MAC above may be spoofed, but the vendor + pattern are real.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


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
    if not seen:
        print(f"  {C('ok')}No WPS-enabled APs detected nearby.{RESET}")
    else:
        for r in seen.values():
            mine = known and r["essid"].lower() in known
            locked = r["locked"].lower().startswith("y")
            col = C("bad") if (mine and not locked) else C("warn")
            tag = "  (YOUR network!)" if mine else ""
            lk = "locked" if locked else f"{C('bad')}UNLOCKED — pixie/brute possible{RESET}"
            print(f"  {col}{r['essid'] or '(hidden)'}{RESET}{tag}  {r['bssid']}  "
                  f"WPSv{r['ver']}  {lk}")
        print(f"\n  {C('ok')}defense: disable WPS on your router admin page — it's the easiest "
              f"WiFi attack LANCUT has.{RESET}")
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
    raw_channel = ask("  target AP channel (1–11) — blank = best-effort hopping: ").strip()
    if raw_channel and (not raw_channel.isdigit() or int(raw_channel) not in CHANNELS_24):
        print(f"  {C('bad')}channel must be 1–11.{RESET}")
        ask("enter…")
        return
    pin = int(raw_channel) if raw_channel else None
    mode = f"pinned to channel {pin}" if pin else "hopping channels 1–11"
    print(f"\n  continuously watching {iface}, {mode}. {C('dim')}Ctrl-C stops.{RESET}")
    if pin:
        print(f"  {C('ok')}Pinned mode has no channel-hop gaps; every frame the radio receives is counted.{RESET}")
    else:
        print(f"  {C('warn')}Hopping is broad coverage, not complete coverage; short bursts can be missed.{RESET}")
    print(f"  {C('dim')}FROM is the address claimed in the frame and may be spoofed.{RESET}\n")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    import select
    import threading
    hop = threading.Event()
    proc = None
    capture_error = ""
    totals = {}       # (source, destination, BSSID) -> captured frame count
    source_totals = {}
    notified = set()
    beacons = 0
    started = time.monotonic()
    try:
        if pin:
            rc, _, tune_error = run(["iw", "dev", mon, "set", "channel", str(pin)], timeout=5)
            actual = _iface_channel(mon)
            if rc != 0 or (actual is not None and actual != pin):
                detail = tune_error.strip() or f"adapter reported channel {actual or '?'}"
                capture_error = f"could not tune {mon} to channel {pin}: {detail}"
            else:
                verified = f"confirmed channel {actual}" if actual is not None else "tune command accepted"
                print(f"  {C('ok')}✓ {mon}: {verified}.{RESET}")
        else:
            def _hopper():
                i = 0
                while not hop.is_set():
                    run(["iw", "dev", mon, "set", "channel",
                         str(CHANNELS_24[i % len(CHANNELS_24)])], timeout=3)
                    i += 1
                    hop.wait(0.5)
            threading.Thread(target=_hopper, daemon=True).start()

        if capture_error:
            print(f"  {C('bad')}{capture_error}{RESET}")
            ask("enter…")
            return

        proc = subprocess.Popen(
            ["tshark", "-n", "-l", "-i", mon,
             "-Y", "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a || "
                   "wlan.fc.type_subtype==0x08",
             "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.bssid",
             "-e", "wlan.fc.type_subtype"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        pending = {}
        output_buffer = b""
        next_report = time.monotonic() + 1
        while True:
            readable, _, _ = select.select([proc.stdout], [], [], 1)
            if readable:
                chunk = os.read(proc.stdout.fileno(), 65536)
                output_buffer += chunk
                lines = output_buffer.split(b"\n")
                output_buffer = lines.pop()
                for raw_line in lines:
                    row = _parse_deauth_row(raw_line.decode("utf-8", "replace"))
                    if not row:
                        continue
                    source, destination, bssid, kind = row
                    if kind == "beacon":
                        beacons += 1
                        continue
                    key = (source, destination, bssid)
                    item = pending.setdefault(key, {"n": 0, "kinds": set()})
                    item["n"] += 1
                    item["kinds"].add(kind)
                    totals[key] = totals.get(key, 0) + 1
                    source_totals[source] = source_totals.get(source, 0) + 1
            if proc.poll() is not None:
                raw_error = proc.stderr.read() if proc.stderr else b""
                capture_error = raw_error.decode("utf-8", "replace").strip() or \
                                f"tshark exited {proc.returncode}"
                break
            now = time.monotonic()
            if now < next_report:
                continue
            ts = datetime.now().strftime("%H:%M:%S")
            if pending:
                for (source, destination, bssid), item in sorted(
                        pending.items(), key=lambda entry: -entry[1]["n"]):
                    n = item["n"]
                    locally_admin = is_randomized_mac(source)
                    vendor = "LOCALLY ADMIN / MAY BE SPOOFED" if locally_admin else (oui_vendor(source) or "?")
                    if destination.startswith("broadcast"):
                        victim = destination
                    else:
                        victim_vendor = oui_vendor(destination)
                        victim = destination + (f" [{victim_vendor}]" if victim_vendor else "")
                    ap_context = ""
                    if bssid:
                        ap_vendor = oui_vendor(bssid)
                        ap_context = f"AP/BSSID {bssid}" + (f" [{ap_vendor}]" if ap_vendor else "")
                        if source.lower() == bssid.lower():
                            ap_context += " · source claims this AP identity"
                    kinds = "/".join(sorted(item["kinds"]))
                    first = source not in notified
                    if first:
                        notified.add(source)
                        notify(state, "⚠ AEGIS: deauth activity detected",
                               f"{source} → {destination} on {bssid or 'unknown AP'}", urgent=True)
                    label = "⚠ NEW SOURCE" if first else "live"
                    print(f"  {C('dim')}{ts}{RESET} {C('bad')}{label}: {n}× {kinds}{RESET}")
                    print(_deauth_flow(source, n, vendor, victim, ap_context,
                                       rate=round(n / max(1, now - (next_report - 1)), 1)))
                pending.clear()
            elif int(now - started) and int(now - started) % 10 == 0:
                print(f"  {C('dim')}{ts}  listening — 0 deauth/disassoc · "
                      f"{beacons} beacon sanity frames{RESET}")
            next_report = now + 1
    except KeyboardInterrupt:
        pass
    finally:
        hop.set()
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        _stop_monitor(iface)
    print("\n" + _line())
    if capture_error:
        print(f"  {C('bad')}capture failed: {capture_error}{RESET}")
        print(f"  {C('dim')}No detection verdict is possible until the capture succeeds.{RESET}")
    elif totals:
        print(f"  {C('bad')}summary: {sum(totals.values())} captured frames · "
              f"{len(source_totals)} claimed source(s) · {len(totals)} source→target flow(s).{RESET}")
        for (source, destination, bssid), n in sorted(totals.items(), key=lambda item: -item[1]):
            ap = f" on AP/BSSID {bssid}" if bssid else ""
            print(f"    {n}×  {source} → {destination}{ap}")
    else:
        qualification = f"on pinned channel {pin}" if pin else "during best-effort channel hopping"
        if beacons:
            print(f"  {C('ok')}No deauth/disassoc frames captured {qualification}.{RESET}")
            print(f"  {C('dim')}Radio sanity: {beacons} AP beacons received, so capture was active.{RESET}")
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
    secs = 20
    print(f"\n  watching ARP on {dev} for {secs}s — looking for one IP claimed by")
    print("  multiple MACs (the signature of ARP spoofing / a MITM).\n")
    ip2mac = {}
    rc, o, e = run(["tshark", "-i", dev, "-a", f"duration:{secs}", "-Y", "arp.opcode==2",
                    "-T", "fields", "-e", "arp.src.proto_ipv4", "-e", "arp.src.hw_mac"],
                   timeout=secs + 15)
    for line in o.splitlines():
        parts = (line.split("\t") + ["", ""])[:2]
        ip, mac = parts[0].strip(), parts[1].strip()
        if ip and mac:
            ip2mac.setdefault(ip, set()).add(mac)
    print(_line())
    conflicts = {ip: macs for ip, macs in ip2mac.items() if len(macs) > 1}
    gw = caps.get("gw", "")
    if conflicts:
        print(f"  {C('bad')}⚠ ARP CONFLICT — possible spoofing / MITM:{RESET}")
        for ip, macs in conflicts.items():
            star = "  ← YOUR GATEWAY" if ip == gw else ""
            print(f"    {C('hi')}{ip}{RESET}{C('bad')}{star}{RESET} claimed by {len(macs)} MACs:")
            for m in macs:
                print(f"        {m}  {C('dim')}{oui_vendor(m) or '?'}{RESET}")
        print(f"\n  {C('bad')}If your gateway IP shows 2 MACs, someone may be intercepting your")
        print(f"  traffic. Defense: static ARP for the gateway, or use your VPN.{RESET}")
    else:
        print(f"  {C('ok')}No ARP conflicts — no sign of ARP spoofing in this window "
              f"({len(ip2mac)} hosts seen).{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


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
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# AUDIT HISTORY / DIFF — track your posture over time
# ---------------------------------------------------------------------------
def _history_file(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "score_history.json")


def record_history(state, sc):
    try:
        hist = []
        try:
            with open(_history_file(state)) as f:
                hist = json.load(f)
        except Exception:
            pass
        hist.append(dict(ts=datetime.now().isoformat(timespec="seconds"),
                         grade=sc["grade"], score=sc["score"],
                         highs=sc["highs"], meds=sc["meds"], lows=sc["lows"]))
        hist = hist[-50:]
        with open(_history_file(state), "w") as f:
            json.dump(hist, f, indent=2)
    except Exception:
        pass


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


def do_dashboard(state):
    import select
    refresh = 5
    try:
        while True:
            caps = probe_capabilities()
            # live=True: skip the slow audits (checkupdates/SUID-find) so the
            # 5s refresh never stalls — the full audit menu still covers them.
            state["caps"] = caps
            sc, flat = _quick_grade(caps, live=True)
            clear(); banner()
            gcol = C("ok") if sc["grade"].startswith("A") else C("warn") if sc["grade"] in ("B", "C") else C("bad")
            bars = {"A": 1, "A-": 2, "B": 4, "C": 6, "D": 8, "F": 10}.get(sc["grade"], 5)
            meter = C("ok") + "█" * (10 - bars) + gcol + "█" * bars + RESET
            _bar("LIVE DASHBOARD", f"refresh {refresh}s · enter=exit", accent="ok")
            print(f"\n  OPSEC   {meter}  {gcol}{BOLD}{sc['grade']}{RESET}   "
                  f"{C('bad')}{sc['highs']}H {C('warn')}{sc['meds']}M {C('pu')}{sc['lows']}L{RESET}")
            # live badges
            tracked = trackable_interfaces(caps)
            exposed = any(not is_randomized_mac(i["mac"]) for i in tracked if i["mac"])
            mac_state = (C("bad") + "exposed" if exposed else
                         C("ok") + "randomized" if tracked else C("dim") + "no physical NIC")
            bt = caps.get("bt")
            fw = os.path.exists(_lockdown_file(state))
            print(f"  MAC     {mac_state}{RESET}    "
                  f"BT {C('ok')+'off' if bt and bt.get('powered','').lower()!='yes' else C('warn')+'on'}{RESET}    "
                  f"{C('ok')+'🛡 locked' if fw else C('dim')+'no lockdown'}{RESET}")
            # worst finding
            worst = sorted([f for f in flat if f["sev"] in ("HIGH", "MED")],
                           key=lambda f: -SEV_WEIGHT.get(f["sev"], 0))
            if worst:
                print(f"  TOP     {sev_col(worst[0]['sev'])}{worst[0]['title']}{RESET}")
            # LAN glance from snapshot
            try:
                with open(_snapshot_path(state)) as f:
                    hosts = json.load(f)
                print(f"  LAN     {len(hosts)} known hosts "
                      f"{C('dim')}(last New-device snapshot){RESET}")
            except Exception:
                pass
            # live connection posture (real, no root)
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
                parts = [f"{C('ok')}{len(wan)} out{RESET}"]
                if c2:
                    parts.append(f"{C('bad')}☠ {c2} C2-port{RESET}")
                if cleart:
                    parts.append(f"{C('bad')}⚠ {cleart} cleartext{RESET}")
                if newc:
                    parts.append(f"{C('warn')}◆ {newc} new{RESET}")
                print("  NET     " + f"{C('dim')} · {RESET}".join(parts))
            except Exception:
                pass
            # attack-log tally (over-the-air history)
            try:
                with open(_attacklog_path(state)) as f:
                    na = sum(1 for ln in f if ln.strip())
                if na:
                    print(f"  ATTACKS {C('bad')}{na} logged{RESET} "
                          f"{C('dim')}(al to review){RESET}")
            except Exception:
                pass
            print(_line())
            print(f"  {C('dim')}1 audit · cn connections · m threat monitor · 8 lockdown · e GO DARK · enter{RESET}")
            if not _TTY:
                return
            r, _, _ = select.select([sys.stdin], [], [], refresh)
            if r:
                sys.stdin.readline()
                return
    except (KeyboardInterrupt, Exception):
        return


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
    secs = 30
    print(f"\n  watching {dev} {secs}s for DHCP offers (sending a renew in another")
    print("  terminal speeds this up). Two servers = someone's poisoning your LAN.\n")
    rc, o, e = run(["tshark", "-i", dev, "-a", f"duration:{secs}",
                    "-Y", "dhcp.option.dhcp_message_type==2 || dhcp.option.dhcp_message_type==5",
                    "-T", "fields", "-e", "dhcp.option.dhcp_server_id", "-e", "eth.src"], timeout=secs + 15)
    servers = {}
    for line in o.splitlines():
        parts = (line.split("\t") + ["", ""])[:2]
        sid, mac = parts[0].strip(), parts[1].strip()
        if sid:
            servers.setdefault(sid, set()).add(mac)
    print(_line())
    gw = caps.get("gw", "")
    if len(servers) > 1:
        print(f"  {C('bad')}⚠ {len(servers)} DHCP servers answered — possible rogue DHCP / MITM:{RESET}")
        for sid, macs in servers.items():
            star = "  ← your real gateway" if sid == gw else f"  {C('bad')}← UNEXPECTED{RESET}"
            print(f"    server {C('hi')}{sid}{RESET}{star}  mac {', '.join(m for m in macs if m)}")
        notify(state, "⚠ AEGIS: rogue DHCP", f"{len(servers)} DHCP servers on your LAN")
        print(f"\n  {C('ok')}defense: find/disable the rogue; use static IP or DHCP snooping.{RESET}")
    elif servers:
        print(f"  {C('ok')}Single DHCP server ({list(servers)[0]}) — normal.{RESET}")
    else:
        print(f"  {C('dim')}No DHCP traffic captured — trigger a lease renewal and retry.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# BEACON-FLOOD detector (fake-AP swarm / mdk3-style)
# ---------------------------------------------------------------------------
def do_beacon_flood(state):
    clear(); banner()
    _bar("BEACON-FLOOD DETECTOR", "fake-AP swarm nearby?", accent="bad")
    wifis, err = _wifi_gate(state)
    if not wifis:
        print(f"\n  {C('warn')}{err}{RESET}"); ask(f"\n{C('dim')}enter…{RESET}"); return
    if not _TTY:
        print("non-interactive: not run."); return
    iface = _pick_wifi(state, wifis)
    print(f"\n  monitor + scan {iface} (~15s), counting unique APs. A sudden swarm of")
    print("  dozens of new SSIDs is a beacon-flood (noise / hiding a real attack).\n")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    try:
        aps = _airodump_scan(mon, 15, os.path.join(state["settings"]["workdir"], "aegis_scan"))
    finally:
        _stop_monitor(iface)
    bssids = {a["bssid"] for a in aps}
    essids = {a.get("essid", "") for a in aps if a.get("essid")}
    print(_line())
    print(f"  saw {C('hi')}{len(bssids)}{RESET} APs / {len(essids)} distinct SSIDs in 15s.")
    if len(bssids) > 80:
        print(f"\n  {C('bad')}⚠ unusually high AP count — possible beacon flood / fake-AP swarm.{RESET}")
        notify(state, "⚠ AEGIS: beacon flood", f"{len(bssids)} APs in 15s")
        print(f"  {C('ok')}defense: it's usually noise to mask another attack — also run the")
        print(f"  threat monitor (m) and rogue-AP (r) to see what it's hiding.{RESET}")
    else:
        print(f"  {C('ok')}Normal AP density — no beacon flood detected.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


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
    elif "Passphrase not in dictionary" in o or "KEY NOT FOUND" in o:
        print(f"  {C('ok')}✓ Not in the common-password list — good start.{RESET}")
        print(f"  {C('dim')}For a thorough test, re-run with a big wordlist in LANCUT. A strong")
        print(f"  passphrase + WPA3/PMF is the real defense.{RESET}")
    elif "No valid WPA handshakes" in o or "no networks" in o.lower():
        print(f"  {C('warn')}No usable WPA handshake in that file for the given BSSID.{RESET}")
        print(f"  {C('dim')}Make sure it's a capture WITH a 4-way handshake (verify in LANCUT).{RESET}")
    else:
        print(f"  {C('dim')}aircrack output inconclusive — try specifying the BSSID.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# DEVICE DOSSIER — everything AEGIS knows about one host
# ---------------------------------------------------------------------------
def do_beacon_monitor(state):
    """Watch for C2 'heartbeat' beaconing — a process opening repeated SEPARATE
    connections to the same remote at a steady cadence over a window. Honest
    heuristic: counts distinct local ports (= distinct connections) per
    process↔remote, and the regularity of when they appear."""
    import select
    window = int(state["settings"].get("beacon_window_secs", 90))
    interval = 3
    samples = max(4, window // interval)
    # track per key: list of sample indices it appeared in, set of local ports
    seen = {}   # key -> dict(name, idxs=set, lports=set, proc, host, port)
    clear(); banner()
    _bar("BEACON MONITOR", f"watching {window}s for C2 heartbeat · enter=stop early", accent="pu")
    print(f"\n  {C('dim')}sampling outbound connections every {interval}s…{RESET}")
    print(f"  {C('dim')}a beacon = same process reconnecting to the same host on a steady beat.{RESET}\n")
    collected = 0
    try:
        for i in range(samples):
            for c in _parse_connections():
                if c["kind"] != "wan":
                    continue
                nm = resolve_host(ip=c["rip"], lan=False, deep=False)["label"]
                host = nm or c["rip"]
                key = f"{c['proc']}|{host}"
                e = seen.setdefault(key, dict(proc=c["proc"], host=host,
                                              port=c["rport"], idxs=set(),
                                              lports=set(), newports=set()))
                e["idxs"].add(i)
                lp = f"{c['lip']}:{c['lport']}"
                # a port not seen in the previous sample = a fresh connection this tick
                if lp not in e["lports"]:
                    e["newports"].add((i, lp))
                e["lports"].add(lp)
            collected = i + 1
            done = int((i + 1) / samples * 24)
            sys.stdout.write(f"\r  {C('pu')}[{'█'*done}{'░'*(24-done)}]{RESET} "
                             f"{C('dim')}{i+1}/{samples} samples · {len(seen)} hosts seen{RESET}  ")
            sys.stdout.flush()
            if not _TTY:
                break
            r, _, _ = select.select([sys.stdin], [], [], interval)
            if r:
                sys.stdin.readline()
                break
    except (KeyboardInterrupt, Exception):
        pass
    print("\n")
    if collected < 3:
        print(f"  {C('warn')}inconclusive — only {collected} sample(s) collected.{RESET}")
        print(f"  {C('dim')}let it run the full window (don't press enter) to judge a beat.{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    # A beacon must RECUR over time with FRESH connections — not just hold many
    # parallel sockets at once (that's normal browser/CDN behaviour).
    cand = []
    for key, e in seen.items():
        reconnects = len(e["newports"])          # fresh connections opened over the window
        ticks = len(set(i for i, _ in e["newports"]))  # distinct samples a new conn appeared
        recur = len(e["idxs"])
        is_beacon = (ticks >= max(3, collected // 2) and reconnects >= 3)
        if is_beacon or e["port"] in _SUSP_PORTS:
            cand.append((reconnects + ticks, reconnects, ticks, recur, e))
    cand.sort(reverse=True)
    if not cand:
        print(f"  {C('ok')}no beaconing pattern — nothing re-pinged one host on a steady beat.{RESET}")
        print(f"  {C('dim')}({len(seen)} remote hosts seen; persistent single connections are normal.){RESET}")
    else:
        print(f"  {C('warn')}{len(cand)} possible beacon pattern(s){RESET} "
              f"{C('dim')}(repeated fresh connections to one host){RESET}\n")
        for score, reconnects, ticks, recur, e in cand[:8]:
            tag = (C("bad") + "☠ C2 PORT" + RESET) if e["port"] in _SUSP_PORTS else ""
            print(f"  {C('warn')}{e['proc']:<16}{RESET} → {C('txt')}{e['host']}{RESET}"
                  f"{C('dim')}:{e['port']}{RESET}  {tag}")
            print(f"    {C('dim')}{reconnects} fresh connection(s) across {ticks}/{collected} "
                  f"samples — steady re-contact{RESET}")
            if ticks >= collected // 2 or e["port"] in _SUSP_PORTS:
                notify(state, "AEGIS: possible beacon",
                       f"{e['proc']} re-connecting to {e['host']}:{e['port']}")
        print(f"\n  {C('dim')}note: a steady heartbeat to an unknown host is a classic implant "
              f"signature. A browser/updater polling a CDN can look similar — judge the host.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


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


def do_connections(state):
    """Live map of who YOUR machine is talking to — process, remote name, IP, port.
    Learns a baseline so first-seen phone-homes + C2 ports stand out."""
    import select
    refresh = 6
    baseline = _load_conn_baseline(state)
    first_run = not baseline
    notified = set()
    try:
        while True:
            conns = _parse_connections()
            wan = [c for c in conns if c["kind"] == "wan"]
            lan = [c for c in conns if c["kind"] == "lan"]
            loop = [c for c in conns if c["kind"] == "loopback"]
            clear(); banner()
            _bar("CONNECTION MAP", f"who you're talking to · refresh {refresh}s · enter=exit",
                 accent="cy")
            ncle = 0
            newhits, susphits = [], []
            print(f"\n  {C('hi')}↗ OUTBOUND / EXTERNAL{RESET}  "
                  f"{C('dim')}({len(wan)} live WAN connections){RESET}")
            if not wan:
                print(f"    {C('dim')}nothing talking to the internet right now.{RESET}")
            # strongest signal first: group by remote name
            seen = []
            for c in sorted(wan, key=lambda x: (x["proc"], x["rip"])):
                nm = resolve_host(ip=c["rip"], lan=False, deep=False)["label"]
                port = c["rport"]
                who = nm or c["rip"]
                # baseline key: process + stable remote identity (name or /24 of IP)
                rid = nm or (c["rip"].rsplit(".", 1)[0] if "." in c["rip"]
                             else ":".join(c["rip"].split(":")[:4]))
                bkey = f"{c['proc']}|{rid}"
                is_new = bkey not in baseline
                baseline.setdefault(bkey, datetime.now().isoformat(timespec="seconds"))
                clear_tag = ""
                if port in _SUSP_PORTS:
                    susphits.append((c["proc"], who, port))
                    clear_tag = f"  {C('bad')}☠ {_SUSP_PORTS[port]}{RESET}"
                elif port in _CLEARTEXT:
                    ncle += 1
                    clear_tag = f"  {C('bad')}⚠ {_CLEARTEXT[port]} CLEARTEXT{RESET}"
                elif port in _PORT_NOTE:
                    clear_tag = f"  {C('dim')}{_PORT_NOTE[port]}{RESET}"
                if who == c["rip"] and c["rip"].count(":") >= 2:
                    who = f"[{c['rip']}]"
                flag = ""
                if is_new and not first_run:
                    flag = f" {C('warn')}◆ NEW{RESET}"
                    newhits.append((c["proc"], nm or c["rip"], port))
                row = (f"    {C('ok')}{c['proc']:<16}{RESET} → "
                       f"{C('txt')}{who}{RESET}{C('dim')}:{port}{RESET}{flag}")
                if nm and nm != c["rip"]:
                    row += f"  {C('dim')}[{c['rip']}]{RESET}"
                print(row + clear_tag)
                seen.append(c["rip"])
            # anomaly callouts
            if susphits:
                print(f"\n  {C('bad')}{BOLD}☠ SUSPICIOUS PORT{RESET}  "
                      f"{C('dim')}(backdoor/C2/Tor signatures){RESET}")
                for pr, wh, po in susphits[:6]:
                    print(f"    {C('bad')}{pr} → {wh}:{po}  {_SUSP_PORTS.get(po,'')}{RESET}")
                    if (pr, po) not in notified:
                        notify(state, "☠ AEGIS: suspicious connection",
                               f"{pr} → {wh}:{po} ({_SUSP_PORTS.get(po,'')})", urgent=True)
                        notified.add((pr, po))
            if newhits:
                print(f"\n  {C('warn')}◆ FIRST-SEEN phone-home{RESET}  "
                      f"{C('dim')}(process talking somewhere new since last baseline){RESET}")
                for pr, wh, po in newhits[:6]:
                    print(f"    {C('warn')}{pr} → {wh}:{po}{RESET}")
                    if (pr, wh) not in notified:
                        notify(state, "◆ AEGIS: new outbound connection",
                               f"{pr} → {wh}:{po}")
                        notified.add((pr, wh))
            if lan:
                print(f"\n  {C('hi')}⇄ LOCAL NETWORK{RESET}  {C('dim')}({len(lan)} LAN connections){RESET}")
                for c in sorted(lan, key=lambda x: x["rip"]):
                    nm = resolve_host(ip=c["rip"], lan=True, deep=False)["label"]
                    who = nm or c["rip"]
                    if who == c["rip"] and c["rip"].count(":") >= 2:
                        who = f"[{c['rip']}]"
                    print(f"    {C('ok')}{c['proc']:<16}{RESET} ⇄ "
                          f"{C('txt')}{who}{RESET}{C('dim')}:{c['rport']}{RESET}")
            if loop:
                print(f"\n  {C('dim')}↺ {len(loop)} loopback (local IPC) — not leaving the box.{RESET}")
            print(_line())
            msg = f"  {C('dim')}{len(wan)} external · {len(lan)} LAN · {len(loop)} local"
            if ncle:
                msg = f"  {C('bad')}⚠ {ncle} CLEARTEXT connection(s) — unencrypted, snoopable{RESET}" + \
                      f"{C('dim')} · {len(wan)} external"
            print(msg + f"{RESET}")
            _save_conn_baseline(state, baseline)
            if first_run:
                print(f"  {C('dim')}baseline learned ({len(baseline)} process↔host pairs) — "
                      f"future first-seen phone-homes will flag ◆ NEW.{RESET}")
                first_run = False
            print(f"  {C('dim')}process → remote. ☠ = backdoor/C2 port · ⚠ = cleartext · ◆ = new. enter to exit.{RESET}")
            if not _TTY:
                return
            r, _, _ = select.select([sys.stdin], [], [], refresh)
            if r:
                sys.stdin.readline()
                return
    except (KeyboardInterrupt, Exception):
        return


# ---------------------------------------------------------------------------
# ATTACK LOG — persistent record of over-the-air attacks (who/when/target)
# ---------------------------------------------------------------------------
def _attacklog_path(state):
    return os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT),
                        "attacks.jsonl")


def _log_attack(state, kind, src="", src_vendor="", target="", bssid="",
                essid="", channel="", detail=""):
    """Append one attribution record. Real events only — callers pass live data."""
    try:
        rec = dict(ts=datetime.now().isoformat(timespec="seconds"), kind=kind,
                   src=src, src_vendor=src_vendor, target=target, bssid=bssid,
                   essid=essid, channel=str(channel), detail=detail)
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
    secs = 25
    print(f"\n  monitor on {iface}, {secs}s. A karma/MANA rogue answers probe requests")
    print("  for MANY different network names from ONE radio — to lure any device.\n")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    import threading
    hop = threading.Event()
    def _h():
        i = 0
        while not hop.is_set():
            run(["iw", "dev", mon, "set", "channel",
                 str(CHANNELS_24[i % len(CHANNELS_24)])], timeout=3)
            i += 1; hop.wait(0.75)
    threading.Thread(target=_h, daemon=True).start()
    bssid_ssids = {}
    try:
        # subtype 0x05 = probe response
        rc, o, e = run(["tshark", "-i", mon, "-a", f"duration:{secs}",
                        "-Y", "wlan.fc.type_subtype==0x05",
                        "-T", "fields", "-e", "wlan.sa", "-e", "wlan.ssid"], timeout=secs + 15)
        for line in o.splitlines():
            parts = (line.split("\t") + ["", ""])[:2]
            sa, ssid = parts[0].strip(), parts[1].strip()
            if sa and ssid:
                bssid_ssids.setdefault(sa, set()).add(ssid)
    finally:
        hop.set(); _stop_monitor(iface)
    print(_line())
    suspects = {b: s for b, s in bssid_ssids.items() if len(s) >= 5}
    if suspects:
        print(f"  {C('bad')}⚠ KARMA/MANA SUSPECTS — one radio answering for many SSIDs:{RESET}")
        for b, ssids in sorted(suspects.items(), key=lambda x: -len(x[1])):
            vend = oui_vendor(b) if not is_randomized_mac(b) else "SPOOFED"
            print(f"    {C('hi')}{b}{RESET} {C('dim')}[{vend}]{RESET} answered for "
                  f"{C('bad')}{len(ssids)}{RESET} networks: {C('txt')}{', '.join(list(ssids)[:6])}…{RESET}")
        notify(state, "⚠ AEGIS: karma/evil-twin AP", f"{len(suspects)} AP(s) impersonating many SSIDs", urgent=True)
        print(f"\n  {C('ok')}defense: don't auto-join open networks; this AP will pretend to be")
        print(f"  any network your device asks for. Forget saved open SSIDs.{RESET}")
    else:
        print(f"  {C('ok')}No karma/MANA pattern — no AP answering for many SSIDs.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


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
    print(f"\n  monitor on {iface}, {secs}s. Watches for EAPOL (4-way handshake) frames.")
    print("  A burst — especially right after deauths — means someone is forcing")
    print("  reconnects to capture a handshake to crack offline (LANCUT's play).\n")
    ok, mon = _start_monitor(iface)
    if not ok:
        print(f"  {C('bad')}monitor mode failed.{RESET}"); ask("enter…"); return
    eapol = 0; deauth = 0
    try:
        rc, o, e = run(["tshark", "-i", mon, "-a", f"duration:{secs}",
                        "-Y", "eapol || wlan.fc.type_subtype==0x0c",
                        "-T", "fields", "-e", "wlan.fc.type_subtype", "-e", "eapol.type"], timeout=secs + 15)
        for line in o.splitlines():
            if "\t" in line and line.split("\t")[1].strip():
                eapol += 1
            elif line.strip():
                deauth += 1
    finally:
        _stop_monitor(iface)
    print(_line())
    if eapol == 0:
        print(f"  {C('ok')}No EAPOL handshake frames seen — no capture activity this window.{RESET}")
    else:
        hot = eapol >= 8 or (eapol >= 4 and deauth >= 4)
        head = f"{C('bad')}⚠ HANDSHAKE CAPTURE LIKELY" if hot else f"{C('warn')}EAPOL activity"
        print(f"  {head}{RESET}: {eapol} EAPOL frames, {deauth} deauths in {secs}s")
        if hot:
            notify(state, "⚠ AEGIS: handshake capture", f"{eapol} EAPOL + {deauth} deauth frames", urgent=True)
            print(f"\n  {C('bad')}deauths + a burst of handshakes = active capture-to-crack.{RESET}")
            print(f"  {C('ok')}defense: WPA3/SAE (no capturable 4-way PSK) + a strong passphrase.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# SCHEDULED SCANS — nightly audit via cron (--scan mode)
# ---------------------------------------------------------------------------
def scheduled_scan():
    """Non-interactive audit used by cron/--scan: record history, notify on worse."""
    settings = load_settings()
    caps = probe_capabilities()
    state = dict(settings=settings, caps=caps, changes=[])
    grouped = [(t, fn(caps)) for t, fn in ALL_AUDITS]
    flat = [f for _, fs in grouped for f in fs]
    sc = scorecard(flat)
    # compare to previous before recording
    prev = None
    try:
        with open(_history_file(state)) as f:
            h = json.load(f)
            prev = h[-1]["score"] if h else None
    except Exception:
        pass
    record_history(state, sc)
    write_report(state, grouped, sc)
    if prev is not None and sc["score"] > prev:
        notify(state, "⚠ AEGIS: posture got worse",
               f"grade {sc['grade']} (score {sc['score']}, was {prev})")
    print(f"[aegis --scan] {datetime.now().isoformat(timespec='seconds')} "
          f"grade {sc['grade']} score {sc['score']} ({sc['highs']}H/{sc['meds']}M/{sc['lows']}L)")
    return sc


def do_schedule(state):
    clear(); banner()
    _bar("SCHEDULED SCANS", "nightly auto-audit", accent="ok")
    if not have("crontab"):
        print(f"\n  {C('warn')}crontab not available. You can instead run a systemd user timer")
        print(f"  calling: python3 {os.path.abspath(__file__)} --scan{RESET}")
        ask(f"\n{C('dim')}enter…{RESET}"); return
    rc, cur, _ = run(["crontab", "-l"], timeout=8)
    cur = cur if rc == 0 else ""
    installed = "# AEGIS" in cur
    print(f"\n  status: {C('ok')+'scheduled' if installed else C('dim')+'not scheduled'}{RESET}")
    print("\n  A nightly audit records your grade and desktop-alerts you if it gets")
    print("  worse — so posture drift never goes unnoticed.")
    print(f"\n  {C('cy')}[1]{RESET} schedule daily at 09:00   {C('cy')}[2]{RESET} remove   {C('cy')}[c]{RESET} cancel")
    if not _TTY:
        print("non-interactive."); return
    ch = ask("\n> ").strip().lower()
    path = os.path.abspath(__file__)
    log = os.path.join(state["settings"].get("workdir", WORKDIR_DEFAULT), "scheduled.log")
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
    ask(f"\n{C('dim')}enter…{RESET}")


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
    import select, threading, glob
    caps = state["caps"]
    if not _TTY:
        print("non-interactive: not run."); return
    have_air = bool(caps.get("wifi")) and bool(caps.get("root"))
    clear(); banner()
    _bar("OMNIVIEW · SEE EVERYTHING", "starting…", accent="bad")
    if caps.get("wifi") and not caps.get("root"):
        print(f"\n  {C('warn')}WiFi airspace + deauth attribution need sudo — will show BLE + LAN")
        print(f"  only. For the FULL picture: sudo python3 ~/CLAUDE/aegis.py{RESET}")
        time.sleep(1.5)
    stop = threading.Event()
    attackers = {}; atk_lock = threading.Lock()
    ble = {}; ble_lock = threading.Lock()
    procs = []; mon = None; iface = None
    prefix = os.path.join(state["settings"]["workdir"], "aegis_omni")
    if have_air:
        iface = _pick_wifi(state, caps["wifi"])
        print(f"\n  {C('dim')}putting {iface} in monitor mode…{RESET}")
        ok, mon = _start_monitor(iface)
        if ok:
            for f in glob.glob(prefix + "*"):
                try:
                    os.remove(f)
                except Exception:
                    pass
            procs.append(subprocess.Popen(
                ["airodump-ng", "--write-interval", "1", "-w", prefix, "--output-format", "csv", mon],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

            def _deauth_reader():
                try:
                    p = subprocess.Popen(
                        ["tshark", "-i", mon, "-l", "-Y",
                         "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a",
                         "-T", "fields", "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.bssid"],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                    procs.append(p)
                    for line in p.stdout:
                        if stop.is_set():
                            break
                        parts = (line.split("\t") + ["", "", ""])[:3]
                        sa, da, bssid = (x.strip() for x in parts)
                        if not sa:
                            continue
                        with atk_lock:
                            a = attackers.setdefault(sa, dict(n=0, targets=set(), bssids=set()))
                            a["n"] += 1
                            if da and da.lower() != "ff:ff:ff:ff:ff:ff":
                                a["targets"].add(da)
                            elif da:
                                a["targets"].add("broadcast")
                            if bssid:
                                a["bssids"].add(bssid)
                except Exception:
                    pass
            threading.Thread(target=_deauth_reader, daemon=True).start()
        else:
            have_air = False
    if caps.get("bt"):
        def _ble_reader():
            while not stop.is_set():
                try:
                    found = _ble_pass(6)
                    with ble_lock:
                        ble.clear(); ble.update(found)
                except Exception:
                    pass
                stop.wait(3)
        threading.Thread(target=_ble_reader, daemon=True).start()
    lan = _lan_hosts(caps)
    known = {s.lower() for s in state["settings"].get("known_ssids", [])}
    cyc = 0
    prev_counts = {}
    prev_t = time.time()
    REFRESH = 3
    try:
        while True:
            cyc += 1
            aps = []; clients = []
            if have_air:
                aps, clients = _parse_airodump_text(read_text(prefix + "-01.csv"))
            with atk_lock:
                atk = dict(attackers)
            with ble_lock:
                bl = dict(ble)
            if cyc % 6 == 0:
                lan = _lan_hosts(caps)
            bss2ess = {a["bssid"]: a["essid"] for a in aps if a.get("essid")}
            mac2ip = {m.lower(): ip for ip, m in lan.items()}
            # ---- render ----
            clear(); banner()
            n_atk = len(atk)
            head = f"{C('bad')}⚠ {n_atk} deauth src" if atk else f"{C('ok')}no deauth"
            _bar("OMNIVIEW · SEE EVERYTHING", "enter=exit", accent="bad")
            print(f"  {head}{RESET}  {C('dim')}·{RESET}  "
                  f"{C('cy')}{len(aps)} APs{RESET} {C('dim')}·{RESET} "
                  f"{C('cy')}{len(clients)} clients{RESET} {C('dim')}·{RESET} "
                  f"{C('pu')}{len(bl)} BLE{RESET} {C('dim')}·{RESET} "
                  f"{C('ok')}{len(lan)} LAN{RESET}")
            print(_line())
            # who's deauthing WHOM — any attacker/victim in range, not just you
            if atk:
                now = time.time()
                dt = max(0.5, now - prev_t)
                tot = sum(a["n"] for a in atk.values())
                rate_tot = round(sum(max(0, a["n"] - prev_counts.get(sa, 0)) for sa, a in atk.items()) / dt, 1)
                print(f"  {C('bad')}{BOLD}DEAUTH ATTACKS{RESET}  "
                      f"{C('dim')}{tot} pkts total · {C('bad')}{rate_tot}/s now{C('dim')} · "
                      f"{len(atk)} attacker(s){RESET}")
                mine_mac = {i["mac"].lower() for i in caps["ifaces"] if i["mac"]}
                for sa, a in sorted(atk.items(), key=lambda x: -x[1]["n"])[:6]:
                    vend = oui_vendor(sa) if not is_randomized_mac(sa) else "SPOOFED"
                    bss = next(iter(a["bssids"]), "")
                    apname = bss2ess.get(bss, "")
                    tgts = list(a["targets"])
                    at_you = any(t.lower() in mine_mac for t in tgts)
                    vmac = tgts[0] if tgts and tgts[0] != "broadcast" else ""
                    if at_you:
                        victim = "YOU"
                    elif vmac:
                        vip = mac2ip.get(vmac.lower(), "")
                        vv = oui_vendor(vmac) if not is_randomized_mac(vmac) else ""
                        extra = ", ".join(x for x in (vip, vv) if x)
                        victim = f"{vmac}" + (f" ({extra})" if extra else "")
                    elif apname:
                        victim = f"all clients of {apname}"
                    else:
                        victim = "everyone (broadcast)"
                    rate = round(max(0, a["n"] - prev_counts.get(sa, 0)) / dt, 1)
                    print(_deauth_flow(sa, a["n"], vend, victim, apname or bss, rate=rate))
                    if a["n"] - prev_counts.get(sa, 0) > 0:
                        _log_attack(state, "deauth", src=sa, src_vendor=vend,
                                    target=victim, bssid=bss, essid=apname,
                                    detail=f"omniview {a['n']} pkts")
                prev_counts = {sa: a["n"] for sa, a in atk.items()}
                prev_t = now
                print(_line())
            elif have_air:
                if aps:
                    print(f"  {C('ok')}radio OK — capturing (seeing {len(aps)} APs) · {C('dim')}0 deauth on air{RESET}")
                    print(f"  {C('dim')}OMNIVIEW hops across many channels and can miss a short burst.")
                    print(f"  Use [x] and pin the exact target channel for an ESP8266 test.{RESET}")
                else:
                    print(f"  {C('warn')}0 APs seen — this card isn't capturing (monitor failed, wrong")
                    print(f"  card, or it's the one LANCUT is using). Pick the other card.{RESET}")
                print(_line())
            def _ipcol(mac):
                ip = mac2ip.get((mac or "").lower(), "")
                return (f" {C('ok')}{ip:<15}{RESET}" if ip
                        else f" {C('dim')}off-LAN/enc    {RESET}")
            # top APs
            if aps:
                aps.sort(key=lambda a: int(a["power"]) if a["power"].lstrip("-").isdigit() else -99, reverse=True)
                print(f"  {C('cy')}AIRSPACE — access points  {C('dim')}(IP = if on your LAN){RESET}")
                for a in aps[:8]:
                    ess = (a["essid"] or "(hidden)")[:16]
                    mine = known and a["essid"].lower() in known
                    tag = f" {C('ok')}◄yours{RESET}" if mine else ""
                    sec = "WPA3" if "WPA3" in a["privacy"] else "WPA2" if "WPA2" in a["privacy"] else \
                          "WEP" if "WEP" in a["privacy"] else "OPN" if "OPN" in a["privacy"] else a["privacy"][:4]
                    print(f"    {_pwr_col(a['power'])}{a['power']:>4}{RESET} {C('dim')}{sec:<4}{RESET} "
                          f"{C('txt')}{ess:<16}{RESET}{_ipcol(a['bssid'])}{tag}")
            # clients
            if clients:
                print(f"  {C('pu')}CLIENTS — devices on the air  {C('dim')}(IP = if on your LAN){RESET}")
                for cl in sorted(clients, key=lambda x: int(x['power']) if x['power'].lstrip('-').isdigit() else -99, reverse=True)[:5]:
                    ap = cl["bssid"] if cl["bssid"] and cl["bssid"] != "(not associated)" else "roaming"
                    print(f"    {_pwr_col(cl['power'])}{cl['power']:>4}{RESET} {C('dim')}{cl['mac']}{RESET}"
                          f"{_ipcol(cl['mac'])} {C('dim')}→ {ap[:14]}{RESET}")
            # BLE
            if bl:
                print(f"  {C('pu')}BLUETOOTH — devices nearby  {C('dim')}(BLE has no IP){RESET}")
                for mac, d in sorted(bl.items(), key=lambda x: (x[1].get('rssi') or -99), reverse=True)[:5]:
                    nm = (d.get("name") or "")[:20]
                    rssi = d.get("rssi")
                    ipm = mac2ip.get(mac.lower(), "")
                    iptag = f" {C('ok')}{ipm}{RESET}" if ipm else f" {C('dim')}(no IP){RESET}"
                    print(f"    {_pwr_col(rssi if rssi is not None else -99)}{str(rssi or '?'):>4}{RESET} "
                          f"{C('dim')}{mac}{RESET} {C('txt')}{nm:<20}{RESET}{iptag}")
            # LAN
            if lan:
                print(f"  {C('ok')}LAN — hosts on your network{RESET}")
                for ip in sorted(lan, key=lambda x: tuple(int(p) for p in x.split('.')))[:6]:
                    print(f"    {C('hi')}{ip:<15}{RESET} {C('dim')}{lan[ip]}{RESET} "
                          f"{C('txt')}{oui_vendor(lan[ip]) or ''}{RESET}")
            print(_line())
            print(f"  {C('ok')}IP shown{RESET}{C('dim')} = device on YOUR LAN · "
                  f"{C('dim')}off-LAN/enc = other network (encrypted) · BLE has no IP{RESET}")
            print(f"  {C('dim')}refreshing… press enter to exit"
                  f"{'  ·  (BLE/LAN update every few seconds)' if not have_air else ''}{RESET}")
            r, _, _ = select.select([sys.stdin], [], [], REFRESH)
            if r:
                sys.stdin.readline()
                break
    except (KeyboardInterrupt, Exception):
        pass
    finally:
        stop.set()
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        if mon and iface:
            _stop_monitor(iface)
        for f in glob.glob(prefix + "*"):
            try:
                os.remove(f)
            except Exception:
                pass
    if atk:
        print(f"\n  {C('bad')}{len(atk)} deauth source(s) seen this session.{RESET}")
    ask(f"\n{C('dim')}enter…{RESET}")


# ---------------------------------------------------------------------------
# settings / help / companion
# ---------------------------------------------------------------------------
def do_settings(state):
    s = state["settings"]
    while True:
        clear(); banner()
        _bar("SETTINGS", "")
        print(f"\n  {C('cy')}[t]{RESET} theme ({len(THEME_ORDER)})     {C('dim')}{s['theme']}{RESET}")
        print(f"  {C('cy')}[y]{RESET} layout           {C('dim')}{s.get('layout','classic')}  ({'/'.join(LAYOUT_ORDER)}){RESET}")
        print(f"  {C('cy')}[w]{RESET} workdir          {C('dim')}{s['workdir']}{RESET}")
        print(f"  {C('cy')}[p]{RESET} BLE passes       {C('dim')}{s['ble_passes']}{RESET}")
        print(f"  {C('cy')}[s]{RESET} BLE scan secs    {C('dim')}{s['ble_scan_secs']}{RESET}")
        mo = f"{C('ok')}ON{RESET}" if s.get("max_opsec") else f"{C('dim')}off{RESET}"
        iw = f"{C('warn')}yes{RESET}" if s.get("lockdown_include_wired") else f"{C('dim')}no{RESET}"
        av = f"{C('ok')}on{RESET}" if s.get("animate", True) else f"{C('dim')}off{RESET}"
        ac = f"{C('ok')}on{RESET}" if s.get("show_activity", True) else f"{C('dim')}off{RESET}"
        print(f"  {C('cy')}[o]{RESET} max-OPSEC mode   {mo}  {C('dim')}(leave-no-trace: BT back off after sweeps){RESET}")
        print(f"  {C('cy')}[i]{RESET} lockdown wired   {iw}  {C('dim')}(also randomize wired uplink MAC){RESET}")
        nt = f"{C('ok')}on{RESET}" if s.get("notify", True) else f"{C('dim')}off{RESET}"
        print(f"  {C('cy')}[a]{RESET} boot animation   {av}     {C('cy')}[v]{RESET} activity dots  {ac}")
        print(f"  {C('cy')}[N]{RESET} desktop alerts   {nt}  {C('dim')}(notify-send on a detected attack){RESET}")
        ks = ", ".join(s.get("known_ssids", [])) or "(none)"
        print(f"  {C('cy')}[k]{RESET} my networks      {C('dim')}{ks}{RESET}")
        print(f"  {C('cy')}[0]{RESET} back")
        ch = ask("\n> ").strip().lower()
        global CUR_THEME
        if ch == "t":
            i = (THEME_ORDER.index(s["theme"]) + 1) % len(THEME_ORDER) if s["theme"] in THEME_ORDER else 0
            s["theme"] = THEME_ORDER[i]
            CUR_THEME = s["theme"]
        elif ch == "y":
            cur = s.get("layout", "classic")
            i = (LAYOUT_ORDER.index(cur) + 1) % len(LAYOUT_ORDER) if cur in LAYOUT_ORDER else 0
            s["layout"] = LAYOUT_ORDER[i]
        elif ch == "a":
            s["animate"] = not s.get("animate", True)
        elif ch == "v":
            s["show_activity"] = not s.get("show_activity", True)
        elif ch == "n":
            s["notify"] = not s.get("notify", True)
        elif ch == "w":
            v = ask("workdir path: ").strip()
            if v:
                s["workdir"] = os.path.expanduser(v)
        elif ch == "p":
            v = ask("passes (2-6): ").strip()
            if v.isdigit():
                s["ble_passes"] = max(2, min(6, int(v)))
        elif ch == "s":
            v = ask("seconds (4-20): ").strip()
            if v.isdigit():
                s["ble_scan_secs"] = max(4, min(20, int(v)))
        elif ch == "o":
            s["max_opsec"] = not s.get("max_opsec", False)
        elif ch == "i":
            s["lockdown_include_wired"] = not s.get("lockdown_include_wired", False)
        elif ch == "k":
            print(f"\n  current: {', '.join(s.get('known_ssids', [])) or '(none)'}")
            print("  enter your network names (comma-separated), or blank to keep:")
            v = ask("  SSIDs: ").strip()
            if v:
                s["known_ssids"] = [x.strip() for x in v.split(",") if x.strip()]
        elif ch in ("0", ""):
            break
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
          f"or enter to go back.{RESET}")
    k = ask("\n  detail for key: ").strip().lower()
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
    "7": ("Enable firewall", "Loads a default-deny inbound nftables ruleset (outbound/established stay open).",
          "sudo nft -f (table inet aegis).", "root/sudo", "blocks unsolicited inbound"),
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
    # attack-log feed
    feedrows = []
    try:
        with open(_attacklog_path(state)) as f:
            for lnx in list(f)[-6:]:
                lnx = lnx.strip()
                if lnx:
                    r = json.loads(lnx)
                    feedrows.append((r.get("ts", "")[11:19], r.get("kind", "?"),
                                     r.get("src", "?"), r.get("target", ""), r.get("essid", "")))
    except Exception:
        pass
    # radar blips: live BLE RSSI (+ wifi if root), else empty -> honest DEMO
    blips = _vz_radar_blips(state)
    return dict(grade=sc.get("grade", "?"), h=sc.get("highs", 0), m=sc.get("meds", 0),
                l=sc.get("lows", 0), meters=meters, wan=len(wan), cleart=cleart, c2=c2,
                topc=topc, lan=lan[:8], feed=feedrows, blips=blips)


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
             ("THREATS", P["bad"], [f"{k} {s[:10]}" for _, k, s, _, _ in D["feed"][:3]] or ["none logged"]),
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
    blips = live if live else [("Roku TV", -48, "BLE"), ("iPhone", -66, "BLE"),
                               ("Espressif", -39, "WIFI"), ("Unknown", -82, "WIFI")]
    tag = "LIVE RSSI" if live else "DEMO (power BT / sudo for live)"
    cv.text(3, cv.h-2, "● "+tag, P["ok"] if live else P["warn"], pan)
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
    import select as _s
    r, _, _ = _s.select([sys.stdin], [], [], timeout)
    if not r:
        return None
    ch = sys.stdin.read(1)
    if ch == '\x1b':
        seq = sys.stdin.read(2) if _s.select([sys.stdin], [], [], 0.001)[0] else ''
        return {'[A': 'UP', '[B': 'DOWN', '[C': 'RIGHT', '[D': 'LEFT'}.get(seq, 'ESC')
    if ch in ('\r', '\n'):
        return 'ENTER'
    if ch == ' ':
        return 'SPACE'
    return ch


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
    D = _vz_snapshot(state); last = time.time()
    try:
        tty.setraw(fd)
        t = 0.0
        while True:
            if time.time() - last > 3.0:
                D = _vz_snapshot(state); last = time.time()
            name, fn = VZ_DESIGNS[di]; P = VZ_PAL[VZ_PALETTES[pi]]
            cols, rows = shutil.get_terminal_size((100, 34)); W = min(cols, 240); H = min(rows, 64)
            cv = VZCanvas(W, H); cv.vgrad(P["bt"], P["bb"]); _vz_header(cv, P, VZ_PALETTES[pi])
            try:
                fn(cv, P, t, D)
            except Exception:
                pass
            _vz_draw_picker(cv, P, di, pi, open_)
            sys.stdout.write(cv.frame_abs()); sys.stdout.flush()
            k = _vz_readkey(0.07); t += 0.16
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
                D = _vz_snapshot(state); last = time.time()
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
    ("3", "Unwanted-tracker sweep", "AirTag/Tile/SmartTag following you", do_tracker_sweep, True),
    ("4", "New-device check", "who's on my network", do_newdev, True),
    ("m", "Threat monitor (live)", "continuous who's-attacking feed ★", do_threat_monitor, True),
    ("g", "ARP-spoof / MITM watch", "is someone intercepting you (sudo)", do_arp_watch, True),
    ("f", "Rogue-DHCP detector", "fake router handing out leases (sudo)", do_dhcp_watch, True),
    ("j", "Intrusion monitor", "failed SSH/sudo logins + fail2ban", do_login_monitor, True),
    ("i", "Device dossier", "profile one host (ports+vendor)", do_dossier, True),
    ("v", "USB / evil-maid watch", "new USB device = tampering?", do_usb_watch, True),
    ("y", "Camera / mic monitor", "is anything watching/listening?", do_av_check, True),
    ("sect", "HARDEN"),
    ("5", "Lock down Bluetooth", "power off / non-discoverable", do_harden_bt, True),
    ("6", "Randomize MAC", "stop hardware-MAC tracking (sudo)", do_harden_mac, True),
    ("7", "Enable firewall", "default-deny inbound (sudo)", do_harden_firewall, True),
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
              "aa:bb:cc:dd:ee:ff", "disassoc"))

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

    globals()["run"] = fake_ok
    globals()["_iface_mode"] = lambda iface: "managed"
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
    cv.panel(x0, fy, w, fh, P["pan"], P["bad"], "THREATS · attack log + LAN")
    rows = D["feed"] or [(("--:--:--"), "idle", "no attacks recorded", "", "")]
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
    # flatten MENU into rows + selectable nav
    rows = []
    nav = []
    for r in MENU:
        if r[0] == "sect":
            rows.append(("sect", r[1]))
        else:
            key, label, note, fn, lit = r
            rows.append(("cmd", (key, label, note, fn)))
            nav.append(len(rows)-1)
    cursor = 0
    pi = 0
    if state["settings"].get("vz_palette") in VZ_PALETTES:
        pi = VZ_PALETTES.index(state["settings"]["vz_palette"])
    import termios, tty
    fd = sys.stdin.fileno(); oldt = termios.tcgetattr(fd)
    D = _vz_snapshot(state); last = time.time()
    _vz_term_enter()

    def run_cmd(fn):
        nonlocal D, last
        termios.tcsetattr(fd, termios.TCSADRAIN, oldt)
        _vz_term_exit()
        try:
            fn(state)
        except KeyboardInterrupt:
            pass
        except Exception as e:  # noqa
            print(f"{C('bad')}error: {e}{RESET}"); ask("enter…")
        _vz_term_enter(); tty.setraw(fd)
        D = _vz_snapshot(state); last = time.time()

    try:
        tty.setraw(fd)
        t = 0.0
        while True:
            if time.time() - last > 3.0:
                D = _vz_snapshot(state); last = time.time()
            P = VZ_PAL[VZ_PALETTES[pi]]
            cols, rws = shutil.get_terminal_size((120, 40)); W = min(cols, 240); H = min(rws, 64)
            cv = VZCanvas(W, H); cv.vgrad(P["bt"], P["bb"])
            cv.gtext(2, 0, "▚▚ A E G I S", P["acc"], P["ok"])
            cv.text(16, 0, "DEFENSIVE OPS CONSOLE", P["dim"])
            cv.text(W-len(VZ_PALETTES[pi])-2, 0, VZ_PALETTES[pi], P["acc"])
            # ---- left command deck ----
            DW = 48
            cv.panel(2, 2, DW, H-4, P["pan"], P["acc"], "COMMAND DECK")
            vh = H-7
            sel_row = nav[cursor]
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
            for i in range(W):
                cv.cell(i, hb, ' ', P["bt"], _vz_lerp(P["pan"], P["acc"], 0.25))
            cur_cmd = rows[sel_row][1]
            cv.text(2, hb, f"↑↓ move · ⏎ run [{cur_cmd[0]}] {cur_cmd[1][:20]} · ◂▸ palette · q quit",
                    P["txt"], _vz_lerp(P["pan"], P["acc"], 0.25))
            sys.stdout.write(cv.frame_abs()); sys.stdout.flush()
            k = _vz_readkey(0.07); t += 0.16
            if k == 'UP':
                cursor = (cursor-1) % len(nav)
            elif k == 'DOWN':
                cursor = (cursor+1) % len(nav)
            elif k == 'LEFT':
                pi = (pi-1) % len(VZ_PALETTES); state["settings"]["vz_palette"] = VZ_PALETTES[pi]
            elif k == 'RIGHT':
                pi = (pi+1) % len(VZ_PALETTES); state["settings"]["vz_palette"] = VZ_PALETTES[pi]
            elif k == 'ENTER':
                key, label, note, fn = rows[nav[cursor]][1]
                if key == "q":
                    break
                if fn:
                    run_cmd(fn)
            elif k and len(k) == 1 and k.isprintable():
                # direct single-char shortcut
                for ni, ri in enumerate(nav):
                    if rows[ri][1][0] == k:
                        cursor = ni
                        kk, _, _, fn = rows[ri][1]
                        if kk == "q":
                            raise KeyboardInterrupt
                        if fn:
                            run_cmd(fn)
                        break
            elif k in ('\x03',):
                break
    except KeyboardInterrupt:
        pass
    except Exception:
        pass
    finally:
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
    if "--selftest" in sys.argv:
        sys.exit(0 if selftest() else 1)
    main()
