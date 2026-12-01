#!/usr/bin/env python3
"""
NetMon Pro - multi-site network + server monitor with a built-in web dashboard.

* Works fully OFFLINE on your LAN/VPN: dashboard has no CDN, no external fonts, no internet calls.
* Monitors firewalls, AD servers and any other server (ping, TCP ports, HTTP).
* Keeps history in a local SQLite file (netmon.db) for latency graphs and uptime %.
* Alerts: dashboard alarm sound, internal e-mail (SMTP), Telegram / ntfy (need internet),
  or your own command (SMS gateway etc).

Run:
    python netmon.py                 # start monitor + dashboard (http://<this-pc>:8080)
    python netmon.py --test-alert    # send a test alert and exit
    python netmon.py --once          # one check round, print table, exit
    python netmon.py -c other.json   # different config

Python 3.8+, standard library only.
"""
import argparse
import base64
import hmac
import json
import logging
import os
import platform
import re
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.cookies import SimpleCookie

from auth import Auth
import snmp_lib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler

FROZEN = bool(getattr(sys, "frozen", False))               # True when running as the packaged .exe
RES = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.abspath(__file__))   # bundled pages + default logo


def _data_dir():
    """Where NetMon keeps its own files (settings, users, history, logo, log).
    Script: next to netmon.py.  .exe: a 'NetMon-data' folder next to the .exe, or - if that
    folder is not writable (e.g. C:\\Program Files) - %LOCALAPPDATA%\\NetMon."""
    if not FROZEN:
        return RES
    for d in (os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "NetMon-data"),
              os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "NetMon")):
        try:
            os.makedirs(d, exist_ok=True)
            t = os.path.join(d, ".w")
            with open(t, "w") as f:
                f.write("x")
            os.remove(t)
            return d
        except OSError:
            continue
    return os.path.dirname(os.path.abspath(sys.executable))


BASE = _data_dir()
CFG_PATH = os.path.join(BASE, "config.json")
LOGO_FILE = os.path.join(BASE, "logo.png")                 # the company's own logo (set in the wizard)
IS_WIN = platform.system() == "Windows"
LOCK = threading.RLock()
log = logging.getLogger("netmon")

CFG = {}
DEVICES = []          # static device/sensor definitions
STATE = {}            # sensor id -> live state
DSTATE = {}           # device id -> live state
DB = None
CACHE = {"uptime": (0, None)}
WEBSITES = []         # websites to monitor (from config.json + added on the dashboard)
WSTATE = {}           # website id -> live state
WEB_FILE = os.path.join(BASE, "websites.json")
SETTINGS_FILE = os.path.join(BASE, "settings.json")
SETTINGS = {"global_alarm": True, "items": {}, "layout": {"sites": [], "devices": {}}}
ALARM_DEFAULT = {"alarm": True, "after": None, "service": True, "remind": 0, "interval": None}
AUTH = None
SNMP_FILE = os.path.join(BASE, "snmp.json")
SNMP_CFG = {}          # device id -> {"community", "port", "version"}
SNMP_RT = {}           # sensor id -> counters from the last check (for bandwidth)
SNMP_EXTRA = {}        # sensor id -> numbers from the latest check
WAKE = threading.Event()   # set to run a check round right now (e.g. after adding a device)

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 587: "SMTP-Sub", 636: "LDAPS", 993: "IMAPS",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5985: "WinRM", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


# ----------------------------------------------------------------------------
# Config -> devices
# ----------------------------------------------------------------------------
STARTER_CONFIG = {
    "interval_seconds": 30, "fail_threshold": 3, "timeout_seconds": 3, "latency_warn_ms": 150,
    "heartbeat_hours": 24, "retention_days": 30,
    "dashboard": {"title": "Network Monitor", "company": "",
                  "port": 8080, "bind": "0.0.0.0"},
    "head_office_internet_check": {"enabled": False, "hosts": ["1.1.1.1", "8.8.8.8"]},
    "alerts": {
        "telegram": {"enabled": False, "bot_token": "123456:ABC-TOKEN", "chat_id": "123456789"},
        "ntfy": {"enabled": False, "server": "https://ntfy.sh", "topic": "change-this-secret-topic"},
        "email": {"enabled": False, "smtp_host": "mail.yourcompany.local", "smtp_port": 25,
                  "starttls": False, "username": "", "password": "",
                  "from": "netmon@yourcompany.local", "to": ["you@yourcompany.local"]},
        "command": {"enabled": False, "run": "python send_sms.py"}},
    "ad_ports": [389, 53, 88],
    "website_timeout_seconds": 10, "website_slow_ms": 3000, "websites": [],
    "sites": []
}


def load_config(path):
    if not os.path.exists(path):
        # first run / file missing: write a starter config so NetMon can still start.
        with open(path, "w", encoding="utf-8") as f:
            json.dump(STARTER_CONFIG, f, indent=2)
        log.warning("config.json was missing - created a starter one at %s. "
                    "Add your devices from the dashboard (+ Add device) or edit that file.", path)
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.setdefault("sites", [])
    cfg.setdefault("interval_seconds", 30)
    cfg.setdefault("fail_threshold", 3)
    cfg.setdefault("timeout_seconds", 3)
    cfg.setdefault("latency_warn_ms", 150)
    cfg.setdefault("heartbeat_hours", 24)
    cfg.setdefault("retention_days", 30)
    cfg.setdefault("ad_ports", [389, 53, 88])
    cfg.setdefault("website_timeout_seconds", 10)
    cfg.setdefault("website_slow_ms", 3000)
    cfg.setdefault("websites", [])
    cfg.setdefault("dashboard", {})
    cfg["dashboard"].setdefault("port", 8080)
    cfg["dashboard"].setdefault("bind", "0.0.0.0")
    cfg["dashboard"].setdefault("title", "Network Monitor")
    cfg["dashboard"].setdefault("company", "")
    cfg["dashboard"].setdefault("developer", "")
    cfg.setdefault("head_office_internet_check", {"enabled": False,
                                                  "hosts": ["1.1.1.1", "8.8.8.8"]})
    cfg.setdefault("alerts", {})
    return cfg


def norm_port(p):
    if isinstance(p, dict):
        port = int(p["port"])
        return port, p.get("name", SERVICE_NAMES.get(port, "TCP"))
    port = int(p)
    return port, SERVICE_NAMES.get(port, "TCP")


def make_sensors(spec, default_ports=()):
    sensors = []
    if spec.get("ping", True):
        sensors.append({"name": "Ping", "type": "ping"})
    for p in spec.get("ports", default_ports):
        port, name = norm_port(p)
        sensors.append({"name": f"{name} {port}", "type": "tcp", "port": port})
    for u in spec.get("urls", []):
        label = u.split("//")[-1][:28]
        sensors.append({"name": f"HTTP {label}", "type": "http", "url": u})
    return sensors


def build_devices(cfg):
    devices = []

    def add(site, kind, spec, default_ports=()):
        d = {"id": f'{site}|{spec["name"]}', "site": site, "kind": kind,
             "name": spec["name"], "host": spec["host"], "builtin": True,
             "sensors": make_sensors(spec, default_ports)}
        for s in d["sensors"]:
            s["id"] = f'{d["id"]}|{s["name"]}'
        devices.append(d)

    for site in cfg["sites"]:
        sn = site["name"]
        if site.get("firewall"):
            fw = dict(site["firewall"])
            fw.setdefault("name", "Firewall")
            add(sn, "Firewall", fw)
        for ad in site.get("ad", []):
            add(sn, "AD", ad, cfg["ad_ports"])
        for sv in site.get("servers", []):
            add(sn, "Server", sv)
        for dv in site.get("devices", []):
            add(sn, dv.get("kind") if dv.get("kind") in KINDS else "Other", dv)
    return devices


def new_sensor_state():
    return {"status": "unknown", "fails": 0, "ms": None, "detail": "", "extra": None,
            "changed": int(time.time()), "checked": 0, "spark": deque(maxlen=40)}


def init_state(devices):
    for d in devices:
        DSTATE[d["id"]] = {"status": "unknown", "since": int(time.time()),
                           "alerted": None, "alert_since": None, "mute_until": 0,
                           "last_alert": 0, "next_due": 0}
        for s in d["sensors"]:
            STATE[s["id"]] = new_sensor_state()


# ----------------------------------------------------------------------------
# Alarm settings + layout (saved in settings.json)
# ----------------------------------------------------------------------------
def clean_options(spec):
    o = dict(ALARM_DEFAULT)
    if "alarm" in spec:
        o["alarm"] = bool(spec["alarm"])
    if "service" in spec:
        o["service"] = bool(spec["service"])
    a = spec.get("after")
    if a not in (None, "", 0):
        try:
            a = int(a)
        except (TypeError, ValueError):
            a = None
        o["after"] = a if a and 1 <= a <= 20 else None
    iv = spec.get("interval")
    if iv not in (None, "", 0):
        try:
            iv = int(iv)
        except (TypeError, ValueError):
            iv = None
        o["interval"] = iv if iv and 5 <= iv <= 86400 else None
    try:
        r = int(spec.get("remind") or 0)
    except (TypeError, ValueError):
        r = 0
    o["remind"] = r if 0 <= r <= 1440 else 0
    return o


def item_opts(key):
    return SETTINGS["items"].get(key) or ALARM_DEFAULT


def opts_view(key):
    o = item_opts(key)
    return {"alarm": o["alarm"], "after": o["after"], "service": o["service"], "remind": o["remind"],
            "interval": o["interval"]}


def load_settings():
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception:
        log.exception("could not read settings.json")
        return
    lay = data.get("layout", {}) if isinstance(data.get("layout"), dict) else {}
    with LOCK:
        SETTINGS["global_alarm"] = bool(data.get("global_alarm", True))
        SETTINGS["items"] = {str(k): clean_options(v) for k, v in data.get("items", {}).items()
                             if isinstance(v, dict)}
        SETTINGS["layout"] = {
            "sites": [str(x) for x in lay.get("sites", [])],
            "devices": {str(k): [str(i) for i in v] for k, v in lay.get("devices", {}).items()
                        if isinstance(v, list)}}


def save_settings():
    with LOCK:
        data = json.loads(json.dumps(SETTINGS))
    tmp = SETTINGS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, SETTINGS_FILE)


def item_exists(key):
    if key.startswith("dev:"):
        return any(d["id"] == key[4:] for d in DEVICES)
    if key.startswith("web:"):
        return any(w["id"] == key[4:] for w in WEBSITES)
    return False


def apply_settings(body):
    if "global_alarm" in body:
        with LOCK:
            SETTINGS["global_alarm"] = bool(body["global_alarm"])
        save_settings()
        return None
    key = str(body.get("key", ""))
    with LOCK:
        if not item_exists(key):
            return "Unknown device or website"
        cur = dict(item_opts(key))
        cur.update({k: body[k] for k in ("alarm", "after", "service", "remind", "interval") if k in body})
        SETTINGS["items"][key] = clean_options(cur)
    save_settings()
    return None


def set_layout(body):
    sites, devs = body.get("sites", []), body.get("devices", {})
    if not isinstance(sites, list) or not isinstance(devs, dict):
        return "Bad layout"
    with LOCK:
        names = {d["site"] for d in DEVICES}
        ids = {d["id"] for d in DEVICES}
        SETTINGS["layout"] = {
            "sites": [str(x) for x in sites if str(x) in names][:200],
            "devices": {str(k): [str(i) for i in v if str(i) in ids][:500]
                        for k, v in devs.items() if str(k) in names and isinstance(v, list)}}
    save_settings()
    return None


def sort_by_layout(sites):
    lay = SETTINGS["layout"]
    pos = {n: i for i, n in enumerate(lay["sites"])}
    sites.sort(key=lambda x: pos.get(x["name"], 10 ** 6))      # stable: unknown ones keep order
    for st in sites:
        order = {i: n for n, i in enumerate(lay["devices"].get(st["name"], []))}
        st["devices"].sort(key=lambda d: order.get(d["id"], 10 ** 6))


def enabled_channels(cfg):
    names = {"telegram": "Telegram", "ntfy": "ntfy", "email": "Email", "command": "Custom command"}
    return [n for k, n in names.items() if cfg["alerts"].get(k, {}).get("enabled")]


# ----------------------------------------------------------------------------
# Devices added from the dashboard (saved in devices.json)
# ----------------------------------------------------------------------------
DEV_FILE = os.path.join(BASE, "devices.json")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
KINDS = ("Firewall", "Server", "AD", "PC", "Switch", "Router", "AccessPoint", "Printer",
         "Camera", "NAS", "UPS", "Phone", "Other")


def clean_device(spec):
    name = str(spec.get("name", "")).strip()[:60]
    site = str(spec.get("site", "")).strip()[:60]
    host = str(spec.get("host", "")).strip()
    kind = spec.get("kind", "Server")
    if kind not in KINDS:
        kind = "Server"
    if not name or "|" in name:
        return None, "Enter a name (the | character is not allowed)"
    if not site or "|" in site:
        return None, "Choose a site or type a new site name (the | character is not allowed)"
    if not HOST_RE.match(host):
        return None, "Enter a valid IP address or hostname"
    raw = spec.get("ports") or []
    if isinstance(raw, str):
        raw = [x for x in re.split(r"[,\s]+", raw) if x]
    ports = []
    for p in raw[:20]:
        try:
            n = int(p)
        except (TypeError, ValueError):
            return None, "Ports must be numbers, e.g. 3389, 445"
        if not 1 <= n <= 65535:
            return None, "Ports must be between 1 and 65535"
        ports.append(n)
    ping = bool(spec.get("ping", True))
    if not ping and not ports and kind != "AD":
        return None, "Turn on ping or enter at least one port"
    return {"name": name, "site": site, "host": host, "kind": kind, "ping": ping, "ports": ports}, None


def make_device(spec, cfg, builtin):
    sp = {"ping": spec["ping"]}
    if spec["ports"]:
        sp["ports"] = spec["ports"]
    d = {"id": f'{spec["site"]}|{spec["name"]}', "site": spec["site"], "kind": spec["kind"],
         "name": spec["name"], "host": spec["host"], "builtin": builtin,
         "sensors": make_sensors(sp, cfg["ad_ports"] if spec["kind"] == "AD" else ())}
    for s in d["sensors"]:
        s["id"] = f'{d["id"]}|{s["name"]}'
    return d


def load_extra_devices(cfg):
    try:
        with open(DEV_FILE, "r", encoding="utf-8") as f:
            extra = json.load(f)
    except FileNotFoundError:
        return
    except Exception:
        log.exception("could not read devices.json")
        return
    for spec in extra:
        clean, err = clean_device(spec)
        if err:
            log.warning("devices.json entry skipped: %s", err)
            continue
        d = make_device(clean, cfg, False)
        if any(x["id"] == d["id"] for x in DEVICES):
            log.warning("devices.json: duplicate %s skipped", d["id"])
            continue
        DEVICES.append(d)


def save_devices():
    with LOCK:
        rows = [{"site": d["site"], "kind": d["kind"], "name": d["name"], "host": d["host"],
                 "ping": any(x["type"] == "ping" for x in d["sensors"]),
                 "ports": [x["port"] for x in d["sensors"] if x["type"] == "tcp"]}
                for d in DEVICES if not d["builtin"]]
    tmp = DEV_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    os.replace(tmp, DEV_FILE)


def add_device(spec):
    clean, err = clean_device(spec)
    if err:
        return None, err
    d = make_device(clean, CFG, False)
    with LOCK:
        if len(DEVICES) >= 300:
            return None, "Limit of 300 devices reached"
        if any(x["id"] == d["id"] for x in DEVICES):
            return None, "A device with this name already exists in that site"
        init_state([d])
        DEVICES.append(d)
        SETTINGS["items"]["dev:" + d["id"]] = clean_options(spec)
    save_devices()
    save_settings()
    WAKE.set()                       # check it right away
    return d, None


def update_device(did, spec):
    """Change address / type / ping / ports of a dashboard-added device (name and site stay)."""
    with LOCK:
        old = next((x for x in DEVICES if x["id"] == did), None)
        if not old:
            return None, "Device not found"
        if old["builtin"]:
            return None, "This device is defined in config.json - change it there"
    clean, err = clean_device({"name": old["name"], "site": old["site"], "host": spec.get("host"),
                               "kind": spec.get("kind"), "ping": spec.get("ping", True),
                               "ports": spec.get("ports")})
    if err:
        return None, err
    new = make_device(clean, CFG, False)
    new["sensors"] += [dict(x) for x in old["sensors"] if x["type"].startswith("snmp_")]   # keep SNMP monitors
    with LOCK:
        if old not in DEVICES:
            return None, "Device not found"
        i = DEVICES.index(old)
        mute = DSTATE.get(did, {}).get("mute_until", 0)
        for s in old["sensors"]:
            STATE.pop(s["id"], None)
        init_state([new])
        DSTATE[did]["mute_until"] = mute
        DEVICES[i] = new
    save_devices()
    WAKE.set()
    return new, None


def set_mute(did, minutes):
    """Pause alerts for a device (e.g. while you reboot it). 0 = resume. Not saved over restarts."""
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        return "Invalid time"
    if not 0 <= minutes <= 10080:
        return "Time must be between 0 and 10080 minutes"
    with LOCK:
        ds = DSTATE.get(did)
        if ds is None:
            return "Device not found"
        ds["mute_until"] = time.time() + minutes * 60 if minutes else 0
    return None


def remove_device(did):
    changed = False
    with LOCK:
        d = next((x for x in DEVICES if x["id"] == did), None)
        if not d:
            return "Device not found"
        if d["builtin"]:
            return "This device is defined in config.json - remove it there"
        DEVICES.remove(d)
        DSTATE.pop(did, None)
        SETTINGS["items"].pop("dev:" + did, None)
        had_snmp = SNMP_CFG.pop(did, None) is not None
        for s in d["sensors"]:
            STATE.pop(s["id"], None)
        for w in WEBSITES:               # websites that were linked to it become "not linked"
            if w["server"] == did:
                w["server"] = ""
                changed = True
    save_devices()
    save_settings()
    if had_snmp:
        save_snmp()
    if changed:
        save_websites()
    return None


# ----------------------------------------------------------------------------
# SNMP monitors (saved in snmp.json; community strings never go to the browser)
# ----------------------------------------------------------------------------
def _snmp_specs(d):
    return [{k: v for k, v in x.items() if k != "id"} for x in d["sensors"] if x["type"].startswith("snmp_")]


def save_snmp():
    with LOCK:
        data = {}
        for d in DEVICES:
            c = SNMP_CFG.get(d["id"])
            if c:
                data[d["id"]] = dict(c, sensors=_snmp_specs(d))
    tmp = SNMP_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, SNMP_FILE)
    try:
        os.chmod(SNMP_FILE, 0o600)
    except OSError:
        pass


def _attach_snmp(d, spec):
    """Add one validated SNMP monitor to a device (caller holds LOCK). Returns an error or None."""
    if any(x["name"] == spec["name"] for x in d["sensors"]):
        return 'There is already a monitor named "%s" on this device' % spec["name"]
    sn = dict(spec)
    sn["id"] = "%s|%s" % (d["id"], spec["name"])
    d["sensors"].append(sn)
    STATE.setdefault(sn["id"], new_sensor_state())
    return None


def load_snmp():
    try:
        with open(SNMP_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception:
        log.exception("could not read snmp.json")
        return
    for did, rec in data.items():
        d = next((x for x in DEVICES if x["id"] == did), None)
        if not d or not isinstance(rec, dict) or not rec.get("community"):
            continue
        SNMP_CFG[did] = {"community": str(rec["community"]), "port": int(rec.get("port", 161)),
                         "version": "1" if str(rec.get("version")) == "1" else "2c",
                         "host": str(rec.get("host") or "")}
        for sp in rec.get("sensors", []):
            clean, err = snmp_lib.clean_sensor(sp)
            err = err or _attach_snmp(d, clean)
            if err:
                log.warning("snmp.json: %s / %s skipped: %s", did, sp.get("name"), err)


def _snmp_device(body):
    did = str(body.get("id", ""))
    d = next((x for x in DEVICES if x["id"] == did), None)
    if not d:
        raise ValueError("Device not found")
    stored = SNMP_CFG.get(did, {})
    community = str(body.get("community") or stored.get("community") or "").strip()
    if not community:
        raise ValueError("Enter the SNMP community string")
    try:
        port = int(body.get("port") or stored.get("port") or 161)
    except (TypeError, ValueError):
        raise ValueError("Port must be a number")
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    version = "1" if str(body.get("version") or stored.get("version") or "2c") == "1" else "2c"
    host = str(body["host"] if "host" in body else stored.get("host", "")).strip()
    if host and not HOST_RE.match(host):
        raise ValueError("The SNMP address must be an IP address or a host name")
    return d, {"community": community, "port": port, "version": version, "host": host}


def snmp_test(body):
    d, cred = _snmp_device(body)
    return snmp_lib.system_info(cred["host"] or d["host"], cred)


def snmp_discover(body):
    d, cred = _snmp_device(body)
    target = cred["host"] or d["host"]
    out = {"info": snmp_lib.system_info(target, cred),
           "interfaces": snmp_lib.discover_interfaces(target, cred),
           "presets": snmp_lib.PRESETS, "sdwan": None, "have": [x["name"] for x in d["sensors"]]}
    try:
        t = snmp_lib.walk_table(target, cred, snmp_lib.SDWAN_DEFAULT["table"], max_rows=200)
        if t["rows"]:
            out["sdwan"] = dict(t, default=snmp_lib.SDWAN_DEFAULT)
    except snmp_lib.SnmpError:
        pass
    return out


def snmp_explore(body):
    d, cred = _snmp_device(body)
    oid = str(body.get("oid", "")).strip().strip(".")
    if not re.match(r"^\d+(\.\d+)*$", oid):
        raise ValueError("OID must be numbers and dots, e.g. 1.3.6.1.2.1.1")
    rows = snmp_lib.walk(cred["host"] or d["host"], cred["community"], oid, cred["port"], 3.0, 1, cred["version"],
                         max_rows=300, max_seconds=15)
    return {"rows": [[o, "" if v is None else str(v)] for o, v in rows]}


def snmp_add(body):
    d, cred = _snmp_device(body)
    specs = body.get("sensors") or []
    if not isinstance(specs, list) or not 0 < len(specs) <= 60:
        raise ValueError("Tick at least one thing to monitor")
    cleaned, names = [], set()
    for sp in specs:
        clean, err = snmp_lib.clean_sensor(sp if isinstance(sp, dict) else {})
        if err:
            raise ValueError("%s: %s" % (str(sp.get("name", "?"))[:40], err))
        if clean["name"] in names:
            raise ValueError('Two monitors are named "%s"' % clean["name"])
        names.add(clean["name"])
        cleaned.append(clean)
    with LOCK:
        for c in cleaned:
            if any(x["name"] == c["name"] for x in d["sensors"]):
                raise ValueError('There is already a monitor named "%s" on this device' % c["name"])
        SNMP_CFG[d["id"]] = cred
        for c in cleaned:
            _attach_snmp(d, c)
        if d["id"] in DSTATE:
            DSTATE[d["id"]]["next_due"] = 0
    save_snmp()
    WAKE.set()
    return {"added": len(cleaned)}


def snmp_remove(sensor_id):
    with LOCK:
        for d in DEVICES:
            sn = next((x for x in d["sensors"] if x["id"] == sensor_id), None)
            if sn:
                if not sn["type"].startswith("snmp_"):
                    return "Only SNMP monitors can be removed here"
                d["sensors"].remove(sn)
                STATE.pop(sensor_id, None)
                SNMP_RT.pop(sensor_id, None)
                SNMP_EXTRA.pop(sensor_id, None)
                break
        else:
            return "Monitor not found"
    save_snmp()
    return None


# ----------------------------------------------------------------------------
# Checks  ->  (ok, latency_ms, detail)
# ----------------------------------------------------------------------------
def ping_once(host, timeout):
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
        flags = 0
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout + 3, creationflags=flags)
    except Exception:
        return False, None, "ping error"
    out = r.stdout.lower()
    if r.returncode == 0 and "ttl=" in out:          # Windows: rc 0 even if unreachable
        m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out)
        ms = float(m.group(1)) if m else (time.time() - t0) * 1000
        return True, ms, "reply"
    return False, None, "no reply"


def tcp_once(host, port, timeout):
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True, (time.time() - t0) * 1000, "port open"
    except socket.timeout:
        return False, None, "timeout"
    except OSError:
        return False, None, "refused / unreachable"


def http_once(url, timeout):
    t0 = time.time()
    ctx = ssl._create_unverified_context()      # internal servers often use self-signed certs
    try:
        with urllib.request.urlopen(url, timeout=timeout + 2, context=ctx) as r:
            ok = r.status < 400
            return ok, (time.time() - t0) * 1000, f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return False, None, f"HTTP {e.code}"
    except Exception:
        return False, None, "no response"


def check_sensor(dev, s, timeout):
    if s["type"] == "ping":
        return ping_once(dev["host"], timeout)
    if s["type"] == "tcp":
        return tcp_once(dev["host"], s["port"], timeout)
    if s["type"] == "http":
        return http_once(s["url"], timeout)
    if s["type"].startswith("snmp_"):
        cred = SNMP_CFG.get(dev["id"])
        if not cred:
            return False, None, "SNMP is not set up for this device"
        try:
            ok, detail, extra = snmp_lib.check_sensor(cred.get("host") or dev["host"], cred, s,
                                                      SNMP_RT.setdefault(s["id"], {}), timeout + 1)
        except snmp_lib.SnmpError as e:
            SNMP_EXTRA[s["id"]] = {"v": None}
            return False, None, "SNMP: %s" % e
        SNMP_EXTRA[s["id"]] = extra or {"v": None}
        return ok, None, detail
    return False, None, "unknown sensor type"


def head_office_online(cfg):
    for h in cfg["head_office_internet_check"]["hosts"]:
        if tcp_once(h, 443, 3)[0] or ping_once(h, 3)[0]:
            return True
    return False


# ----------------------------------------------------------------------------
# Websites
# ----------------------------------------------------------------------------
def server_of(w):
    if not w.get("server"):
        return None
    return next((d for d in DEVICES if d["id"] == w["server"]), None)


def clean_website(spec):
    name = str(spec.get("name", "")).strip()[:60]
    url = str(spec.get("url", "")).strip()
    if not name:
        return None, "Name is required"
    if len(url) > 300 or not re.match(r"^https?://[^\s/]+", url, re.I):
        return None, "URL must start with http:// or https://"
    server = str(spec.get("server") or "")
    if server and not any(d["id"] == server for d in DEVICES):
        return None, "Unknown server"
    return {"name": name, "url": url, "server": server,
            "expect": str(spec.get("expect") or "").strip()[:100],
            "ssl_check": bool(spec.get("ssl_check", True))}, None


def init_wstate(w):
    WSTATE[w["id"]] = {"status": "unknown", "fails": 0, "ms": None, "code": None,
                       "detail": "", "note": "", "ssl_days": None, "ssl_note": "", "ip": "",
                       "meta_at": 0, "changed": int(time.time()), "checked": 0,
                       "spark": deque(maxlen=40), "alerted": None, "alert_since": None,
                       "last_alert": 0, "next_due": 0}


def load_websites(cfg):
    del WEBSITES[:]
    WSTATE.clear()
    for i, spec in enumerate(cfg.get("websites", [])):
        w, err = clean_website(spec)
        if err:
            log.warning("config.json website #%d skipped: %s", i + 1, err)
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", w["name"].lower()).strip("-") or str(i + 1)
        w.update(id="cfg-" + slug, builtin=True)
        WEBSITES.append(w)
    try:
        with open(WEB_FILE, "r", encoding="utf-8") as f:
            extra = json.load(f)
    except FileNotFoundError:
        extra = []
    except Exception:
        log.exception("could not read websites.json")
        extra = []
    for spec in extra:
        w, err = clean_website(spec)
        if err or not spec.get("id"):
            log.warning("websites.json entry skipped: %s", err or "no id")
            continue
        w.update(id=str(spec["id"])[:20], builtin=False)
        WEBSITES.append(w)
    for w in WEBSITES:
        init_wstate(w)


def save_websites():
    with LOCK:
        rows = [{k: w[k] for k in ("id", "name", "url", "server", "expect", "ssl_check")}
                for w in WEBSITES if not w["builtin"]]
    tmp = WEB_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    os.replace(tmp, WEB_FILE)


def add_website(spec):
    w, err = clean_website(spec)
    if err:
        return None, err
    with LOCK:
        if len(WEBSITES) >= 200:
            return None, "Limit of 200 websites reached"
        w.update(id="w" + uuid.uuid4().hex[:8], builtin=False)
        WEBSITES.append(w)
        init_wstate(w)
        SETTINGS["items"]["web:" + w["id"]] = clean_options(spec)
    save_websites()
    save_settings()
    threading.Thread(target=quick_check, args=(w,), daemon=True).start()
    return w, None


def remove_website(wid):
    with LOCK:
        w = next((x for x in WEBSITES if x["id"] == wid), None)
        if not w:
            return "Website not found"
        if w["builtin"]:
            return "This website is defined in config.json - remove it there"
        WEBSITES.remove(w)
        WSTATE.pop(wid, None)
        SETTINGS["items"].pop("web:" + wid, None)
    save_websites()
    save_settings()
    return None


def _reason(e):
    r = getattr(e, "reason", e)
    if isinstance(r, socket.gaierror):
        return "DNS lookup failed"
    if isinstance(r, socket.timeout) or "timed out" in str(r).lower():
        return "timeout"
    if isinstance(r, ConnectionRefusedError):
        return "connection refused"
    return "no response"


def check_website(w, cfg, meta_due):
    """GET the page. Up = HTTP < 400 (401/403 count as up: the server answered)."""
    timeout = cfg["website_timeout_seconds"]
    url = w["url"]
    res = {"ok": False, "code": None, "ms": None, "detail": "", "meta": None}
    code, body, t0 = None, b"", time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "NetMon/1.0"})
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ssl._create_unverified_context()) as r:
            code = r.status
            if w["expect"]:
                body = r.read(300000)
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:
        res["detail"] = _reason(e)
    if code is not None:
        res["code"] = code
        res["ms"] = (time.time() - t0) * 1000
        ok = code < 400 or code in (401, 403)
        res["detail"] = f"HTTP {code}"
        if ok and w["expect"] and w["expect"].lower() not in body.decode("utf-8", "ignore").lower():
            ok, res["detail"] = False, "expected text not found"
        res["ok"] = ok
    if meta_due:                                   # IP + SSL expiry, refreshed hourly
        p = urllib.parse.urlparse(url)
        host = p.hostname
        port = p.port or (443 if p.scheme == "https" else 80)
        ip, days, note = "", None, ""
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            pass
        if p.scheme == "https" and w["ssl_check"]:
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=timeout) as raw:
                    with ctx.wrap_socket(raw, server_hostname=host) as ss:
                        cert = ss.getpeercert()
                days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            except ssl.SSLCertVerificationError:
                note = "SSL certificate not trusted or expired"
            except Exception:
                pass
        res["meta"] = (ip, days, note)
    return res


def update_website(w, res, ts, cfg, allow_alert=True):
    """Update live state; return alert events. Call with LOCK held."""
    st = WSTATE.get(w["id"])
    if st is None:
        return []
    o = item_opts("web:" + w["id"])
    thr = o["after"] or cfg["fail_threshold"]
    st["checked"] = ts
    st["spark"].append(round(res["ms"], 1) if res["ok"] and res["ms"] is not None else None)
    st["code"], st["detail"] = res["code"], res["detail"]
    if res["meta"]:
        st["ip"], st["ssl_days"], st["ssl_note"] = res["meta"]
        st["meta_at"] = ts
    if res["ok"]:
        st["fails"], st["ms"] = 0, res["ms"]
        notes = []
        if res["ms"] > cfg["website_slow_ms"]:
            notes.append("slow response")
        d = st["ssl_days"]
        if d is not None and d < 14:
            notes.append(f"SSL certificate expires in {d} days")
        if st["ssl_note"]:
            notes.append(st["ssl_note"])
        st["note"] = "; ".join(notes)
        new = "warn" if notes else "up"
        if st["status"] != new:
            st["status"], st["changed"] = new, ts
    else:
        st["fails"] += 1
        st["ms"], st["note"] = None, ""
        if st["fails"] >= thr and st["status"] != "down":
            st["status"], st["changed"] = "down", ts
    events = []
    if allow_alert:
        active = o["alarm"] and SETTINGS["global_alarm"]
        if not active:
            if st["alerted"] and st["status"] != "down":     # recovered while muted: reset quietly
                st["alerted"], st["alert_since"] = None, None
        elif st["status"] == "down":
            if st["alerted"] != "down":
                st["alerted"], st["alert_since"], st["last_alert"] = "down", ts, ts
                events.append({"type": "DOWN", "w": w, "reason": st["detail"]})
            elif o["remind"] and ts - st["last_alert"] >= o["remind"] * 60:
                st["last_alert"] = ts
                events.append({"type": "REMIND", "w": w, "reason": st["detail"],
                               "for": fmt_dur(ts - st["alert_since"])})
        elif st["alerted"]:
            events.append({"type": "UP", "w": w, "downtime": fmt_dur(ts - st["alert_since"])})
            st["alerted"], st["alert_since"] = None, None
    return events


def quick_check(w):
    """Check a just-added website right away so the dashboard shows a result in seconds."""
    try:
        res = check_website(w, CFG, True)
        ts = int(time.time())
        with LOCK:
            update_website(w, res, ts, CFG, allow_alert=False)
        DB.add_samples([(ts, "web|" + w["id"], 1 if res["ok"] else 0, res["ms"])])
    except Exception:
        log.exception("quick check failed")


# ----------------------------------------------------------------------------
# History database
# ----------------------------------------------------------------------------
class Database:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.c.execute("PRAGMA journal_mode=WAL")
            self.c.executescript("""
                CREATE TABLE IF NOT EXISTS samples(ts INTEGER, sid TEXT, ok INTEGER, ms REAL);
                CREATE INDEX IF NOT EXISTS ix_samples ON samples(sid, ts);
                CREATE TABLE IF NOT EXISTS events(ts INTEGER, level TEXT, site TEXT,
                                                  device TEXT, msg TEXT);
                CREATE INDEX IF NOT EXISTS ix_events ON events(ts);
                CREATE TABLE IF NOT EXISTS metrics(ts INTEGER, sid TEXT, v1 REAL, v2 REAL, v3 REAL);
                CREATE INDEX IF NOT EXISTS ix_metrics ON metrics(sid, ts);
            """)
            self.c.commit()

    def add_metrics(self, rows):
        if not rows:
            return
        with self.lock:
            self.c.executemany("INSERT INTO metrics VALUES(?,?,?,?,?)", rows)
            self.c.commit()

    def metrics(self, sid, hours):
        since = int(time.time() - hours * 3600)
        bucket = max(30, int(hours * 3600 / 240))
        with self.lock:
            pts = self.c.execute(
                "SELECT (ts/?)*? AS b, AVG(v1), AVG(v2), AVG(v3) FROM metrics "
                "WHERE sid=? AND ts>=? GROUP BY b ORDER BY b", (bucket, bucket, sid, since)).fetchall()
        r = lambda v: None if v is None else round(v, 2)
        return [[p[0], r(p[1]), r(p[2]), r(p[3])] for p in pts]

    def add_samples(self, rows):
        if not rows:
            return
        with self.lock:
            self.c.executemany("INSERT INTO samples VALUES(?,?,?,?)", rows)
            self.c.commit()

    def add_events(self, rows):
        if not rows:
            return
        with self.lock:
            self.c.executemany("INSERT INTO events VALUES(?,?,?,?,?)", rows)
            self.c.commit()

    def history(self, sid, hours):
        since = int(time.time() - hours * 3600)
        bucket = max(30, int(hours * 3600 / 240))
        with self.lock:
            pts = self.c.execute(
                "SELECT (ts/?)*? AS b, AVG(CASE WHEN ok=1 THEN ms END), MIN(ok) "
                "FROM samples WHERE sid=? AND ts>=? GROUP BY b ORDER BY b",
                (bucket, bucket, sid, since)).fetchall()
        return [[p[0], None if p[1] is None else round(p[1], 1), p[2]] for p in pts]

    def uptime(self, sid, hours):
        since = int(time.time() - hours * 3600)
        with self.lock:
            r = self.c.execute("SELECT AVG(ok)*100.0, COUNT(*) FROM samples WHERE sid=? AND ts>=?",
                               (sid, since)).fetchone()
        return None if not r or not r[1] else round(r[0], 2)

    def uptime_all(self, hours):
        since = int(time.time() - hours * 3600)
        with self.lock:
            r = self.c.execute("SELECT AVG(ok)*100.0, COUNT(*) FROM samples WHERE ts>=?",
                               (since,)).fetchone()
        return None if not r or not r[1] else round(r[0], 2)

    def events(self, limit):
        with self.lock:
            rows = self.c.execute("SELECT ts,level,site,device,msg FROM events "
                                  "ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        return [{"ts": r[0], "level": r[1], "site": r[2], "device": r[3], "msg": r[4]}
                for r in rows]

    def prune(self, days):
        with self.lock:
            self.c.execute("DELETE FROM samples WHERE ts<?", (int(time.time() - days * 86400),))
            self.c.execute("DELETE FROM metrics WHERE ts<?", (int(time.time() - days * 86400),))
            self.c.execute("DELETE FROM events WHERE ts<?", (int(time.time() - 90 * 86400),))
            self.c.commit()


# ----------------------------------------------------------------------------
# Alert channels
# ----------------------------------------------------------------------------
def send_telegram(cfg, msg):
    t = cfg["alerts"].get("telegram", {})
    if not t.get("enabled"):
        return None
    url = f'https://api.telegram.org/bot{t["bot_token"]}/sendMessage'
    data = urllib.parse.urlencode({"chat_id": t["chat_id"], "text": msg}).encode()
    with urllib.request.urlopen(url, data=data, timeout=15) as r:
        return r.status == 200


def send_ntfy(cfg, msg):
    n = cfg["alerts"].get("ntfy", {})
    if not n.get("enabled"):
        return None
    server = n.get("server", "https://ntfy.sh").rstrip("/")
    req = urllib.request.Request(f'{server}/{n["topic"]}', data=msg.encode("utf-8"),
                                 headers={"Title": "NetMon Alert", "Priority": "high"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status == 200


def send_email(cfg, msg):
    e = cfg["alerts"].get("email", {})
    if not e.get("enabled"):
        return None
    m = EmailMessage()
    m["Subject"] = msg.splitlines()[0][:120]
    m["From"] = e["from"]
    m["To"] = ", ".join(e["to"]) if isinstance(e["to"], list) else e["to"]
    m.set_content(msg)
    with smtplib.SMTP(e["smtp_host"], e.get("smtp_port", 25), timeout=20) as s:
        if e.get("starttls", True):
            s.starttls()
        if e.get("username"):
            s.login(e["username"], e["password"])
        s.send_message(m)
    return True


def send_command(cfg, msg):
    c = cfg["alerts"].get("command", {})
    if not c.get("enabled"):
        return None
    env = dict(os.environ, NETMON_MESSAGE=msg)
    r = subprocess.run(c["run"], shell=True, env=env, timeout=30)
    return r.returncode == 0


def send_alert(cfg, msg):
    delivered = False
    configured = False
    for fn in (send_telegram, send_ntfy, send_email, send_command):
        try:
            res = fn(cfg, msg)
            if res is not None:
                configured = True
            if res:
                delivered = True
        except Exception as ex:
            configured = True
            log.warning("alert via %s failed: %s", fn.__name__, ex)
    return delivered or not configured       # nothing configured -> dashboard-only, don't queue


# ----------------------------------------------------------------------------
# Monitoring cycle
# ----------------------------------------------------------------------------
def fmt_dur(sec):
    sec = int(sec)
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def now_str():
    return datetime.now().strftime("%d-%b-%Y %H:%M:%S")


def device_status(statuses):
    if all(x == "down" for x in statuses):
        return "down"
    if any(x in ("down", "warn") for x in statuses):
        return "warn"
    if all(x == "unknown" for x in statuses):
        return "unknown"
    return "up"


def run_cycle(cfg, devices, db):
    with LOCK:
        devices = list(devices)
    timeout = cfg["timeout_seconds"]
    base_thr = cfg["fail_threshold"]
    with LOCK:
        t_now = time.time()
        # every device / website has its own check interval; only the ones that are due run now
        due_devs = [d for d in devices if d["id"] in DSTATE and t_now >= DSTATE[d["id"]]["next_due"]]
        for d in due_devs:
            iv = item_opts("dev:" + d["id"])["interval"] or cfg["interval_seconds"]
            DSTATE[d["id"]]["next_due"] = t_now + iv - 0.5
        webs = [w for w in WEBSITES if w["id"] in WSTATE and t_now >= WSTATE[w["id"]]["next_due"]]
        for w in webs:
            iv = item_opts("web:" + w["id"])["interval"] or cfg["interval_seconds"]
            WSTATE[w["id"]]["next_due"] = t_now + iv - 0.5
        due = {w["id"]: t_now - WSTATE[w["id"]]["meta_at"] > 3600 for w in webs}
    jobs = [(d, s) for d in due_devs for s in list(d["sensors"])]
    with ThreadPoolExecutor(max_workers=48) as pool:
        wfut = [pool.submit(check_website, w, cfg, due.get(w["id"], True)) for w in webs]
        results = list(pool.map(lambda j: check_sensor(j[0], j[1], timeout), jobs))
        wres = [f.result() for f in wfut]

    ts = int(time.time())
    rows, events, ev_rows, mrows = [], [], [], []
    with LOCK:
        for (d, s), (ok, ms, detail) in zip(jobs, results):
            st = STATE.get(s["id"])
            if st is None:                     # device removed while checking
                continue
            thr = item_opts("dev:" + d["id"])["after"] or base_thr
            ex = SNMP_EXTRA.pop(s["id"], None) if s["type"].startswith("snmp_") else None
            st["extra"] = ex
            spark_v = ms
            if ex is not None:
                v = ex.get("v")
                if v and any(x is not None for x in v):
                    mrows.append((ts, s["id"], v[0], v[1], v[2]))
                spark_v = v[0] if v and v[0] is not None else (0 if ok else None)
            rows.append((ts, s["id"], 1 if ok else 0, ms))
            st["checked"] = ts
            st["spark"].append(round(spark_v, 1) if ok and spark_v is not None else None)
            if ok:
                st["fails"] = 0
                st["ms"] = ms
                st["detail"] = detail
                new = "warn" if ((s["type"] == "ping" and ms is not None and ms > cfg["latency_warn_ms"])
                                 or (ex and ex.get("warn"))) else "up"
                if st["status"] != new:
                    st["status"], st["changed"] = new, ts
            else:
                st["fails"] += 1
                st["ms"] = None
                st["detail"] = detail
                if st["fails"] >= thr and st["status"] != "down":
                    st["status"], st["changed"] = "down", ts

        for d in devices:
            ds = DSTATE.get(d["id"])
            if ds is None:
                continue
            new = device_status([STATE[s["id"]]["status"] for s in d["sensors"]])
            if new != ds["status"]:
                ds["status"], ds["since"] = new, ts
            downs = [s["name"] for s in d["sensors"] if STATE[s["id"]]["status"] == "down"]
            o = item_opts("dev:" + d["id"])
            # alarm is ON for this device, alerts are not paused globally, and no snooze running
            active = o["alarm"] and SETTINGS["global_alarm"] and ts >= ds.get("mute_until", 0)
            want_warn = bool(downs) and o["service"]
            remind_due = bool(o["remind"]) and ts - ds["last_alert"] >= o["remind"] * 60
            if not active:
                if ds["alerted"] and new != "down" and not downs:    # recovered while muted
                    ds["alerted"], ds["alert_since"] = None, None
                continue
            if new == "down":
                if ds["alerted"] != "down":
                    ds["alert_since"] = ds["alert_since"] or ts
                    ds["alerted"], ds["last_alert"] = "down", ts
                    events.append({"type": "DOWN", "d": d, "sensors": downs})
                    ev_rows.append((ts, "DOWN", d["site"], d["name"],
                                    f'{d["name"]} ({d["host"]}) is DOWN'))
                elif remind_due:
                    ds["last_alert"] = ts
                    events.append({"type": "REMIND", "d": d, "sensors": downs, "state": "down",
                                   "for": fmt_dur(ts - ds["alert_since"])})
            elif want_warn:
                if ds["alerted"] != "warn":
                    ds["alert_since"] = ds["alert_since"] or ts
                    ds["alerted"], ds["last_alert"] = "warn", ts
                    events.append({"type": "WARN", "d": d, "sensors": downs})
                    ev_rows.append((ts, "WARN", d["site"], d["name"],
                                    f'{d["name"]}: service down - ' + ", ".join(downs)))
                elif remind_due:
                    ds["last_alert"] = ts
                    events.append({"type": "REMIND", "d": d, "sensors": downs, "state": "warn",
                                   "for": fmt_dur(ts - ds["alert_since"])})
            elif ds["alerted"]:
                dt = fmt_dur(ts - ds["alert_since"])
                events.append({"type": "UP", "d": d, "sensors": [], "downtime": dt})
                ev_rows.append((ts, "UP", d["site"], d["name"],
                                f'{d["name"]} recovered (problem lasted {dt})'))
                ds["alerted"], ds["alert_since"] = None, None

        for w, res in zip(webs, wres):
            if w["id"] not in WSTATE:          # removed while checking
                continue
            rows.append((ts, "web|" + w["id"], 1 if res["ok"] else 0, res["ms"]))
            srv = server_of(w)
            site = srv["site"] if srv else "Websites"
            for e in update_website(w, res, ts, cfg):
                events.append(e)
                if e["type"] == "DOWN":
                    ev_rows.append((ts, "DOWN", site, "Website: " + w["name"],
                                    f'Website {w["name"]} ({w["url"]}) is DOWN - {e["reason"]}'))
                elif e["type"] == "UP":
                    ev_rows.append((ts, "UP", site, "Website: " + w["name"],
                                    f'Website {w["name"]} recovered (problem lasted {e["downtime"]})'))

    db.add_samples(rows)
    db.add_metrics(mrows)
    db.add_events(ev_rows)
    for e in events:
        if "w" in e:
            log.info("WEBSITE %s %s", e["type"], e["w"]["name"])
        else:
            log.info("%s %s/%s %s", e["type"], e["d"]["site"], e["d"]["name"], e.get("sensors", ""))
    return events


def build_message(events):
    lines, sites = [], []
    for e in events:
        if "w" in e:
            w = e["w"]
            if e["type"] == "REMIND":
                lines.append(f'⏰ STILL DOWN ({e["for"]}): website {w["name"]}\n    {w["url"]} - {e["reason"]}')
            elif e["type"] == "DOWN":
                host = ""
                srv = server_of(w)
                if srv:
                    with LOCK:
                        also = DSTATE[srv["id"]]["status"] == "down"
                    host = f'\n    hosted on: {srv["site"]} / {srv["name"]}' + (" (that server is also DOWN)" if also else "")
                lines.append(f'🔴 WEBSITE DOWN: {w["name"]}\n    {w["url"]} - {e["reason"]}{host}')
            elif e["type"] == "UP":
                lines.append(f'🟢 WEBSITE RECOVERED: {w["name"]}\n    problem lasted {e["downtime"]}')
            continue
        d = e["d"]
        who = f'{d["site"]} - {d["name"]} ({d["host"]})'
        if e["type"] == "DOWN":
            lines.append(f"🔴 DOWN: {who}")
            sites.append(d["site"])
        elif e["type"] == "WARN":
            lines.append(f'🟠 SERVICE DOWN: {who}\n    {", ".join(e["sensors"])}')
        elif e["type"] == "REMIND":
            what = "DOWN" if e["state"] == "down" else "HAS A SERVICE DOWN"
            lines.append(f'⏰ STILL {what} ({e["for"]}): {who}' + (f'\n    {", ".join(e["sensors"])}' if e["state"] == "warn" else ""))
        else:
            lines.append(f'🟢 RECOVERED: {who}\n    problem lasted {e["downtime"]}')
    hints = []
    with LOCK:
        for site in dict.fromkeys(sites):
            members = [d for d in DEVICES if d["site"] == site]
            if len(members) > 1 and all(DSTATE[d["id"]]["status"] == "down" for d in members):
                hints.append(f"⚠️ {site}: EVERYTHING is down - internet/link at this office is likely down")
            elif any(d["kind"] == "Firewall" and DSTATE[d["id"]]["status"] == "down"
                     for d in members):
                hints.append(f"⚠️ {site}: firewall not reachable - check ISP / firewall")
    return "\n".join([f"NetMon alert - {now_str()}", ""] + hints + ([""] if hints else []) + lines)


def heartbeat_text():
    with LOCK:
        total = len(DSTATE)
        ok = sum(1 for d in DSTATE.values() if d["status"] == "up")
        bad = [k.replace("|", " / ") for k, d in DSTATE.items() if d["status"] in ("down", "warn")]
        wt = len(WSTATE)
        wok = sum(1 for d in WSTATE.values() if d["status"] == "up")
        wbad = [w["name"] for w in WEBSITES if WSTATE.get(w["id"], {}).get("status") == "down"]
    t = f"💚 NetMon heartbeat {now_str()}: {ok}/{total} devices OK"
    if wt:
        t += f", {wok}/{wt} websites OK"
    return t + ("\nProblems: " + ", ".join(bad + ["website " + n for n in wbad]) if bad or wbad else "")


def monitor_loop(cfg, devices, db):
    pending, last_beat, last_prune, offline_since = [], time.time(), 0, None
    tick = max(1, min(5, cfg["interval_seconds"]))       # how often we look for checks that are due
    ho = cfg["head_office_internet_check"]
    while True:
        t0 = time.time()
        try:
            if ho.get("enabled") and not head_office_online(cfg):
                if offline_since is None:
                    offline_since = time.time()
                    log.error("Head Office internet down - checks paused")
            else:
                if offline_since is not None:
                    pending.append("ℹ️ NetMon: Head Office internet was down for "
                                   + fmt_dur(time.time() - offline_since) + " (checks paused)")
                    offline_since = None
                events = run_cycle(cfg, devices, db)
                if events:
                    pending.append(build_message(events))
                hb = cfg["heartbeat_hours"]
                if hb and time.time() - last_beat >= hb * 3600:
                    pending.append(heartbeat_text())
                    last_beat = time.time()
                if time.time() - last_prune > 3600:
                    db.prune(cfg["retention_days"])
                    last_prune = time.time()
            pending = [m for m in pending if not send_alert(cfg, m)]
        except Exception:
            log.exception("cycle error")
        WAKE.wait(max(0.5, tick - (time.time() - t0)))
        WAKE.clear()


# ----------------------------------------------------------------------------
# Dashboard API
# ----------------------------------------------------------------------------
def snapshot():
    with LOCK:
        sites, order = [], []
        counts = {"up": 0, "warn": 0, "down": 0, "unknown": 0}
        scounts = {"up": 0, "warn": 0, "down": 0, "unknown": 0}
        wcounts = {"up": 0, "warn": 0, "down": 0, "unknown": 0}
        lat = []
        for d in DEVICES:
            if d["site"] not in order:
                order.append(d["site"])
                sites.append({"name": d["site"], "devices": []})
            site = sites[order.index(d["site"])]
            ds = DSTATE[d["id"]]
            sensors = []
            for s in d["sensors"]:
                st = STATE[s["id"]]
                scounts[st["status"]] += 1
                if s["type"] == "ping" and st["ms"] is not None:
                    lat.append(st["ms"])
                sensors.append({"id": s["id"], "name": s["name"], "status": st["status"],
                                "ms": None if st["ms"] is None else round(st["ms"], 1),
                                "detail": st["detail"], "fails": st["fails"], "type": s["type"],
                                "extra": st.get("extra"), "since": st["changed"], "spark": list(st["spark"])})
            first = STATE[d["sensors"][0]["id"]]
            counts[ds["status"]] += 1
            site["devices"].append({
                "id": d["id"], "name": d["name"], "kind": d["kind"], "host": d["host"],
                "builtin": d.get("builtin", True),
                "muted_until": ds["mute_until"] if ds["mute_until"] > time.time() else 0,
                "status": ds["status"], "since": ds["since"], "sensors": sensors,
                "ms": None if first["ms"] is None else round(first["ms"], 1),
                "spark": list(first["spark"]), "snmp": d["id"] in SNMP_CFG,
                **opts_view("dev:" + d["id"])})
        for site in sites:
            sts = [x["status"] for x in site["devices"]]
            site["status"] = ("down" if "down" in sts else "warn" if "warn" in sts
                              else "unknown" if all(x == "unknown" for x in sts) else "up")
        webs = []
        for w in WEBSITES:
            st = WSTATE.get(w["id"])
            if st is None:
                continue
            srv = server_of(w)
            wcounts[st["status"]] += 1
            webs.append({
                "id": w["id"], "name": w["name"], "url": w["url"], "builtin": w["builtin"],
                "expect": w["expect"], "status": st["status"], "since": st["changed"],
                "ms": None if st["ms"] is None else round(st["ms"], 1), "code": st["code"],
                "detail": st["detail"], "note": st["note"], "fails": st["fails"],
                "ssl_days": st["ssl_days"], "ssl_note": st["ssl_note"], "ip": st["ip"],
                "spark": list(st["spark"]), "server_id": w["server"],
                "server_name": srv["name"] if srv else "",
                "server_site": srv["site"] if srv else "",
                "server_status": DSTATE[srv["id"]]["status"] if srv else "",
                **opts_view("web:" + w["id"])})
        sort_by_layout(sites)
        galarm = SETTINGS["global_alarm"]
    t, val = CACHE["uptime"]
    if time.time() - t > 60:
        val = DB.uptime_all(24)
        CACHE["uptime"] = (time.time(), val)
    return {"now": int(time.time()), "title": CFG["dashboard"]["title"],
            "company": CFG["dashboard"]["company"], "developer": CFG["dashboard"]["developer"],
            "interval": CFG["interval_seconds"], "fail_threshold": CFG["fail_threshold"],
            "global_alarm": galarm, "channels": enabled_channels(CFG),
            "devices": counts, "sensors": scounts,
            "avg_ms": round(sum(lat) / len(lat), 1) if lat else None,
            "uptime24": val, "sites": sites, "websites": webs, "website_counts": wcounts}


def device_detail(dev_id):
    d = next((x for x in DEVICES if x["id"] == dev_id), None)
    if not d:
        return None
    out = []
    for s in d["sensors"]:
        with LOCK:
            st = STATE[s["id"]]
            row = {"id": s["id"], "name": s["name"], "status": st["status"],
                   "ms": None if st["ms"] is None else round(st["ms"], 1),
                   "detail": st["detail"], "since": st["changed"], "type": s["type"],
                   "extra": st.get("extra"),
                   "cfg": {k: v for k, v in s.items() if k not in ("id", "type", "name")}}
        row["up24"] = DB.uptime(s["id"], 24)
        row["up7"] = DB.uptime(s["id"], 24 * 7)
        out.append(row)
    return {"id": d["id"], "name": d["name"], "site": d["site"], "kind": d["kind"],
            "host": d["host"], "builtin": d.get("builtin", True),
            "ping": any(x["type"] == "ping" for x in d["sensors"]),
            "ports": [x["port"] for x in d["sensors"] if x["type"] == "tcp"],
            "muted_until": DSTATE[d["id"]]["mute_until"] if DSTATE[d["id"]]["mute_until"] > time.time() else 0,
            "status": DSTATE[d["id"]]["status"], "sensors": out,
            "snmp": ({"port": SNMP_CFG[d["id"]]["port"], "version": SNMP_CFG[d["id"]]["version"],
                      "host": SNMP_CFG[d["id"]].get("host", "")}
                     if d["id"] in SNMP_CFG else None), **opts_view("dev:" + d["id"])}


LOGO_MAX_BYTES = 600_000


def _decode_logo(data_url):
    """Accepts a data:image/png;base64,... string (the browser shrinks it to PNG). Returns bytes."""
    m = re.match(r"^data:image/png;base64,([A-Za-z0-9+/=\s]+)$", str(data_url or ""))
    if not m:
        raise ValueError("The logo must be a PNG picture.")
    raw = base64.b64decode(m.group(1))
    if len(raw) > LOGO_MAX_BYTES:
        raise ValueError("That logo is too big. Use a smaller picture.")
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("That is not a valid PNG picture.")
    return raw


def save_brand(body):
    """Company name + logo (administrators only). Returns an error text or None."""
    with LOCK:
        if "company" in body:
            name = re.sub(r"\s+", " ", str(body.get("company", ""))).strip()[:80]
            if len(name) < 2:
                return "Enter the company name."
            try:
                with open(CFG_PATH, "r", encoding="utf-8") as f:
                    raw = json.load(f)
            except Exception:
                raw = {}
            raw.setdefault("dashboard", {})["company"] = name
            tmp = CFG_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(raw, f, indent=2)
            os.replace(tmp, CFG_PATH)
            CFG["dashboard"]["company"] = name
        try:
            if body.get("logo"):
                raw_logo = _decode_logo(body["logo"])
                with open(LOGO_FILE, "wb") as f:
                    f.write(raw_logo)
            elif body.get("remove_logo") and os.path.exists(LOGO_FILE):
                os.remove(LOGO_FILE)
        except ValueError as e:
            return str(e)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if not (extra and "Cache-Control" in extra):
            self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    # ---- login sessions ----
    def _token(self):
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return c["nm_session"].value if "nm_session" in c else ""
        except Exception:
            return ""

    def _user(self):
        return AUTH.user_for(self._token())

    def _guard(self):
        """Changes need a signed-in session and a custom header (blocks cross-site forms)."""
        if not self._user():
            self._send(401, {"error": "Please sign in again."})
            return False
        if self.headers.get("X-NetMon") != "1":
            self._send(403, {"error": "missing header"})
            return False
        return True

    def _static(self, name, ctype):
        with open(os.path.join(RES, name), "rb") as f:
            body = f.read()
        extra = {"Cache-Control": "public, max-age=3600"} if ctype.startswith("image/") else None
        self._send(200, body, ctype, extra)

    def _logo(self):
        path = LOGO_FILE if os.path.exists(LOGO_FILE) else os.path.join(RES, "logo.png")
        try:
            with open(path, "rb") as f:
                self._send(200, f.read(), "image/png", {"Cache-Control": "no-cache"})
        except OSError:
            self._send(404, {"error": "no logo"})

    def _page(self, name):
        with open(os.path.join(RES, name), "rb") as f:
            self._send(200, f.read(), "text/html; charset=utf-8")

    def _redirect(self, where):
        self._send(302, "", "text/plain", {"Location": where})

    def _is_local(self):
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _admin(self):
        """True if the signed-in user is an administrator; otherwise sends 403."""
        if AUTH.role_of(self._user()) != "admin":
            self._send(403, {"error": "Your account is Monitor only. Ask an administrator."})
            return False
        return True

    def _login(self):
        if self.headers.get("X-NetMon") != "1":
            return self._send(403, {"error": "missing header"})
        body = self._json_body()
        token, err = AUTH.login(body.get("user", ""), body.get("password", ""), self.client_address[0])
        if err:
            return self._send(429 if err.startswith("Too many") else 401, {"error": err})
        cookie = f"nm_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={12 * 3600}"
        self._send(200, {"ok": True}, extra={"Set-Cookie": cookie})

    def _json_body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n > 1_000_000:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def _setup(self):
        """First-run wizard: company name, logo, administrator account. Works only once, and only
        from the PC that runs NetMon (nobody else on the network can claim an empty install)."""
        try:
            if self.headers.get("X-NetMon") != "1":
                return self._send(403, {"error": "missing header"})
            if not AUTH.needs_setup():
                return self._send(409, {"error": "NetMon is already set up. Please sign in."})
            if not self._is_local():
                return self._send(403, {"error": "Setup can only be done on the PC running NetMon."})
            b = self._json_body()
            if len(str(b.get("company", "")).strip()) < 2:
                return self._send(400, {"error": "Enter your company name."})
            if b.get("password2") is not None and b.get("password2") != b.get("password"):
                return self._send(400, {"error": "The two passwords are different."})
            if b.get("logo"):
                try:
                    _decode_logo(b["logo"])
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            err = AUTH.create_first_admin(b.get("user", ""), str(b.get("password", "")))
            if err:
                return self._send(400, {"error": err})
            err = save_brand({"company": b.get("company"), "logo": b.get("logo")})
            if err:
                log.warning("setup: branding not fully saved: %s", err)
            token = AUTH.start_session(AUTH._find(b.get("user", "")))
            cookie = f"nm_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={12 * 3600}"
            log.info("First-time setup completed for company %r", CFG["dashboard"]["company"])
            self._send(200, {"ok": True}, extra={"Set-Cookie": cookie})
        except Exception:
            log.exception("setup error")
            self._send(400, {"error": "Setup failed."})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/login":
            try:
                return self._login()
            except Exception:
                log.exception("login error")
                return self._send(400, {"error": "bad request"})
        if path == "/api/setup":
            return self._setup()
        if not self._guard():
            return
        if path not in ("/api/logout", "/api/password") and not self._admin():
            return
        try:
            if path == "/api/users":
                b = self._json_body()
                err = AUTH.add_user(b.get("user", ""), b.get("password", ""), b.get("role", "viewer"))
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if path == "/api/brand":
                err = save_brand(self._json_body())
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if path == "/api/logout":
                AUTH.logout(self._token())
                return self._send(200, {"ok": True},
                                  extra={"Set-Cookie": "nm_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            if path == "/api/password":
                b = self._json_body()
                err = AUTH.change_password(self._user(), str(b.get("old", "")), str(b.get("new", "")),
                                           keep_token=self._token())
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if path in ("/api/settings", "/api/layout"):
                body = self._json_body()
                err = apply_settings(body) if path == "/api/settings" else set_layout(body)
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if path.startswith("/api/snmp/"):
                body = self._json_body()
                try:
                    fn = {"/api/snmp/test": snmp_test, "/api/snmp/discover": snmp_discover,
                          "/api/snmp/walk": snmp_explore, "/api/snmp/add": snmp_add}.get(path)
                    if not fn:
                        return self._send(404, {"error": "not found"})
                    return self._send(200, fn(body))
                except (ValueError, snmp_lib.SnmpError) as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/devices/mute":
                body = self._json_body()
                err = set_mute(body.get("id"), body.get("minutes", 0))
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if path == "/api/devices":
                d, err = add_device(self._json_body())
                if err:
                    return self._send(400, {"error": err})
                return self._send(200, {"ok": True, "id": d["id"]})
            if path == "/api/websites":
                w, err = add_website(self._json_body())
                if err:
                    return self._send(400, {"error": err})
                return self._send(200, {"ok": True, "id": w["id"]})
            self._send(404, {"error": "not found"})
        except Exception:
            log.exception("http POST error")
            self._send(400, {"error": "bad request"})

    def do_PUT(self):
        if not self._guard() or not self._admin():
            return
        try:
            u = urllib.parse.urlparse(self.path)
            if u.path == "/api/users":
                who = urllib.parse.parse_qs(u.query).get("user", [""])[0]
                b = self._json_body()
                me = self._user()
                if "role" in b:
                    if AUTH._find(who) == me:
                        return self._send(400, {"error": "You cannot change your own access level."})
                    err = AUTH.set_role(who, b.get("role"))
                elif "password" in b:
                    if AUTH._find(who) == me:
                        return self._send(400, {"error": "Use \"Change password\" in the user menu for your own account."})
                    err = AUTH.reset_password(who, str(b.get("password")))
                else:
                    err = "Nothing to change."
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if u.path == "/api/devices":
                d, err = update_device(urllib.parse.parse_qs(u.query).get("id", [""])[0], self._json_body())
                if err:
                    return self._send(400, {"error": err})
                return self._send(200, {"ok": True})
            self._send(404, {"error": "not found"})
        except Exception:
            log.exception("http PUT error")
            self._send(400, {"error": "bad request"})

    def do_DELETE(self):
        if not self._guard() or not self._admin():
            return
        try:
            u = urllib.parse.urlparse(self.path)
            if u.path == "/api/users":
                who = urllib.parse.parse_qs(u.query).get("user", [""])[0]
                if AUTH._find(who) == self._user():
                    return self._send(400, {"error": "You cannot delete your own account."})
                err = AUTH.delete_user(who)
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if u.path == "/api/snmp/sensor":
                err = snmp_remove(urllib.parse.parse_qs(u.query).get("id", [""])[0])
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if u.path == "/api/devices":
                err = remove_device(urllib.parse.parse_qs(u.query).get("id", [""])[0])
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            if u.path == "/api/websites":
                err = remove_website(urllib.parse.parse_qs(u.query).get("id", [""])[0])
                return self._send(400 if err else 200, {"error": err} if err else {"ok": True})
            self._send(404, {"error": "not found"})
        except Exception:
            log.exception("http DELETE error")
            self._send(400, {"error": "bad request"})

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        try:
            # --- public: login page, logo, brand name ---
            if u.path == "/setup":
                if not AUTH.needs_setup():
                    return self._redirect("/login")
                if not self._is_local():
                    return self._send(403, "First-time setup can only be done on the PC where NetMon "
                                           "is running. Open http://localhost:%s there." % CFG["dashboard"]["port"],
                                      "text/plain; charset=utf-8")
                return self._page("welcome.html")
            if u.path == "/login":
                if AUTH.needs_setup():
                    return self._redirect("/setup")
                return self._page("login.html")
            if u.path == "/logo.png":
                return self._logo()
            if u.path == "/favicon.png":
                return self._static("favicon.png", "image/png")
            if u.path == "/api/brand":
                return self._send(200, {"company": CFG["dashboard"]["company"],
                                        "title": CFG["dashboard"]["title"],
                                        "developer": CFG["dashboard"]["developer"],
                                        "needs_setup": AUTH.needs_setup()})
            # --- everything else needs a signed-in session ---
            user = self._user()
            if not user:
                if u.path.startswith("/api/"):
                    return self._send(401, {"error": "Please sign in again."})
                if AUTH.needs_setup():
                    return self._redirect("/setup")
                nxt = urllib.parse.quote(u.path if u.path in ("/", "/map") else "/")
                return self._send(302, "", "text/plain", {"Location": "/login?next=" + nxt})
            if u.path == "/api/me":
                return self._send(200, {"user": user, "role": AUTH.role_of(user),
                                        "company": CFG["dashboard"]["company"],
                                        "title": CFG["dashboard"]["title"],
                                        "developer": CFG["dashboard"]["developer"]})
            if u.path in ("/", "/index.html"):
                return self._page("dashboard.html")
            if u.path == "/map":
                return self._page("dashboard-map.html")
            if u.path == "/api/status":
                return self._send(200, snapshot())
            if u.path == "/api/device":
                d = device_detail(q.get("id", [""])[0])
                return self._send(200 if d else 404, d or {"error": "not found"})
            if u.path == "/api/history":
                sid = q.get("sensor", [""])[0]
                hours = min(24 * 30, max(1, float(q.get("hours", ["24"])[0])))
                return self._send(200, {"points": DB.history(sid, hours),
                                        "uptime": DB.uptime(sid, hours)})
            if u.path == "/api/metrics":
                sid = q.get("sensor", [""])[0]
                hours = min(24 * 30, max(1, float(q.get("hours", ["24"])[0])))
                return self._send(200, {"points": DB.metrics(sid, hours)})
            if u.path == "/api/events":
                return self._send(200, DB.events(min(500, int(q.get("limit", ["100"])[0]))))
            if u.path == "/api/users":
                if not self._admin():
                    return
                return self._send(200, {"me": user, "users": AUTH.list_users()})
            self._send(404, {"error": "not found"})
        except Exception:
            log.exception("http error")
            self._send(500, {"error": "server error"})


def start_dashboard(cfg):
    try:
        srv = ThreadingHTTPServer((cfg["dashboard"]["bind"], cfg["dashboard"]["port"]), Handler)
    except OSError as e:
        raise SystemExit(
            "\nNetMon could not open port %s (%s).\n"
            "Most likely NetMon is already running - look for its window or open "
            "http://localhost:%s - or another program uses that port.\n"
            "You can pick another port: set \"port\" under \"dashboard\" in config.json.\n"
            % (cfg["dashboard"]["port"], e.strerror or e, cfg["dashboard"]["port"]))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.info("Dashboard: http://localhost:%s", cfg["dashboard"]["port"])


def _already_running(port):
    """True if a NetMon dashboard already answers on this port (so a second double-click just opens it)."""
    try:
        with urllib.request.urlopen("http://127.0.0.1:%s/api/brand" % port, timeout=2) as r:
            return "needs_setup" in json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return False


def open_dashboard(port):
    """Open the dashboard like an app window (Edge/Chrome --app), else the normal browser."""
    url = "http://localhost:%s" % port
    if IS_WIN:
        pf = [os.environ.get(k) for k in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData")]
        for root in [r for r in pf if r]:
            for rel in ("Microsoft\\Edge\\Application\\msedge.exe", "Google\\Chrome\\Application\\chrome.exe"):
                exe = os.path.join(root, rel)
                if os.path.exists(exe):
                    try:
                        subprocess.Popen([exe, "--app=" + url])
                        return
                    except OSError:
                        pass
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass


# ----------------------------------------------------------------------------
def main():
    global CFG, DEVICES, DB, AUTH
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default=CFG_PATH)
    ap.add_argument("--no-browser", action="store_true", help="do not open the dashboard window")
    ap.add_argument("--test-alert", action="store_true")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[RotatingFileHandler(os.path.join(BASE, "netmon.log"),
                                                      maxBytes=2_000_000, backupCount=5,
                                                      encoding="utf-8"),
                                  logging.StreamHandler(sys.stdout)])
    try:
        CFG = load_config(args.config)
    except json.JSONDecodeError as e:
        print(f"\nconfig.json has a typing mistake near line {e.lineno}, column {e.colno}: {e.msg}.\n"
              "Open it in Notepad and check for a missing comma, quote or bracket,\n"
              "or delete config.json and start again to get a fresh one.\n")
        sys.exit(2)

    if args.test_alert:
        ok = send_alert(CFG, f"✅ NetMon test alert - {now_str()}")
        print("Delivered (or no channel configured)." if ok else "FAILED - see netmon.log")
        return

    if not args.once and _already_running(CFG["dashboard"]["port"]):
        print("NetMon is already running - opening the dashboard.")
        if not args.no_browser:
            open_dashboard(CFG["dashboard"]["port"])
        return

    DEVICES = build_devices(CFG)
    load_extra_devices(CFG)
    load_snmp()
    init_state(DEVICES)
    load_websites(CFG)
    load_settings()
    DB = Database(os.path.join(BASE, "netmon.db"))

    if args.once:
        CFG["fail_threshold"] = 1
        run_cycle(CFG, DEVICES, DB)
        for d in DEVICES:
            for s in d["sensors"]:
                st = STATE[s["id"]]
                ms = "-" if st["ms"] is None else f'{st["ms"]:.0f} ms'
                print(f'{d["site"]:14} {d["name"]:14} {s["name"]:14} {st["status"].upper():8} {ms:>8}  {st["detail"]}')
        for w in WEBSITES:
            st = WSTATE[w["id"]]
            ms = "-" if st["ms"] is None else f'{st["ms"]:.0f} ms'
            print(f'{"Website":14} {w["name"][:14]:14} {"HTTP":14} {st["status"].upper():8} {ms:>8}  {st["detail"]} {st["note"]}')
        return

    nsens = sum(len(d["sensors"]) for d in DEVICES)
    log.info("NetMon Pro started: %d devices, %d sensors, %d sites, %d websites",
             len(DEVICES), nsens, len(CFG["sites"]), len(WEBSITES))
    AUTH = Auth(os.path.join(BASE, "users.json"))
    start_dashboard(CFG)
    if AUTH.needs_setup():
        log.info("No administrator yet - the first-time setup page will open.")
    if not args.no_browser:
        threading.Timer(1.5, open_dashboard, (CFG["dashboard"]["port"],)).start()
    send_alert(CFG, f"▶️ NetMon started {now_str()} - {len(DEVICES)} devices, {nsens} sensors")
    try:
        monitor_loop(CFG, DEVICES, DB)
    except KeyboardInterrupt:
        log.info("Stopped")


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        if FROZEN and e.code not in (None, 0):          # double-clicked .exe: keep the message readable
            if isinstance(e.code, str):
                print(e.code)
            try:
                input("\nPress Enter to close this window...")
            except Exception:
                pass
        raise
