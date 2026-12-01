"""
Minimal SNMP v1 / v2c client and NetMon SNMP sensors. Pure Python - nothing to install.

Sensors:
  snmp_if     bandwidth of one interface (download / upload, % of link speed, link up/down)
  snmp_gauge  any number from the device (CPU %, memory %, sessions, temperature ...)
  snmp_sdwan  one SD-WAN health-check member of a firewall (alive/dead, latency, jitter, loss)

Note: SNMP v2c sends the community string unencrypted. Allow SNMP on the firewall only
from the NetMon PC (trusted host) and use a long, random community string.
"""
import random
import re
import socket
import time


class SnmpError(Exception):
    pass


NOSUCH = None          # value for noSuchObject / noSuchInstance / NULL
ENDMIB = Ellipsis      # value for endOfMibView

ERRORS = {1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr", 6: "noAccess",
          7: "wrongType", 8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue", 11: "noCreation",
          12: "inconsistentValue", 13: "resourceUnavailable", 14: "commitFailed", 15: "undoFailed",
          16: "authorizationError", 17: "notWritable", 18: "inconsistentName"}


# ----------------------------------------------------------------------------
# BER encoding / decoding
# ----------------------------------------------------------------------------
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def _int(v):
    if v == 0:
        body = b"\x00"
    else:
        body = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True)
        while len(body) > 1 and ((body[0] == 0 and body[1] < 0x80) or (body[0] == 0xFF and body[1] >= 0x80)):
            body = body[1:]
    return _tlv(0x02, body)


def _oid(s):
    parts = [int(x) for x in s.strip(".").split(".")]
    if len(parts) < 2:
        raise SnmpError("bad OID: " + s)
    subids = [parts[0] * 40 + parts[1]] + parts[2:]       # first two arcs share one number
    body = bytearray()
    for p in subids:
        if p < 0x80:
            body.append(p)
        else:
            chunk = []
            while p:
                chunk.append(p & 0x7F)
                p >>= 7
            chunk.reverse()
            for k in range(len(chunk) - 1):
                chunk[k] |= 0x80
            body += bytes(chunk)
    return _tlv(0x06, bytes(body))


def _read(buf, i):
    """Read one TLV header at i -> (tag, body_start, body_end)."""
    if i + 2 > len(buf):
        raise ValueError("truncated")
    tag, l = buf[i], buf[i + 1]
    i += 2
    if l & 0x80:
        n = l & 0x7F
        if n == 0 or i + n > len(buf):
            raise ValueError("bad length")
        l = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + l > len(buf):
        raise ValueError("truncated")
    return tag, i, i + l


def _decode_oid(body):
    if not body:
        return ""
    arcs, v = [], 0
    for b in body:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(v)
            v = 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(x) for x in head + arcs[1:])


def _text(body):
    try:
        t = body.decode("utf-8")
        if all(c.isprintable() or c in "\r\n\t" for c in t):
            return t
    except UnicodeDecodeError:
        pass
    return "0x" + body.hex()


def _value(tag, body):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):               # Counter32, Gauge32, TimeTicks, Counter64
        return int.from_bytes(body, "big")
    if tag == 0x04:
        return _text(body)
    if tag == 0x06:
        return _decode_oid(body)
    if tag == 0x40:                                    # IpAddress
        return ".".join(str(b) for b in body)
    if tag == 0x44:
        return body.hex()
    if tag in (0x80, 0x81):
        return NOSUCH
    if tag == 0x82:
        return ENDMIB
    return None


def build_request(pdu_tag, community, req_id, oids, version=1, nonrep=0, maxrep=0):
    vbs = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    head = _int(req_id) + (_int(nonrep) + _int(maxrep) if pdu_tag == 0xA5 else _int(0) + _int(0))
    pdu = _tlv(pdu_tag, head + _tlv(0x30, vbs))
    return _tlv(0x30, _int(version) + _tlv(0x04, community.encode("utf-8")) + pdu)


def parse_response(data):
    tag, i, e = _read(data, 0)
    if tag != 0x30:
        raise ValueError("not an SNMP message")
    _, a, b = _read(data, i)                            # version
    _, a, b = _read(data, b)                            # community
    tag, a, end = _read(data, b)                        # PDU
    if tag != 0xA2:
        raise ValueError("not a response")
    _, x, y = _read(data, a)
    rid = int.from_bytes(data[x:y], "big", signed=True)
    _, x, y = _read(data, y)
    status = int.from_bytes(data[x:y], "big", signed=True)
    _, x, y = _read(data, y)
    index = int.from_bytes(data[x:y], "big", signed=True)
    tag, x, vend = _read(data, y)
    out = []
    while x < vend:
        _, vb, ve = _read(data, x)
        t, o1, o2 = _read(data, vb)
        oid = _decode_oid(data[o1:o2])
        t2, v1, v2 = _read(data, o2)
        out.append((oid, _value(t2, data[v1:v2])))
        x = ve
    return rid, status, index, out


# ----------------------------------------------------------------------------
# transport
# ----------------------------------------------------------------------------
def _exchange(host, port, make_packet, timeout, retries):
    try:
        fam, typ, _, _, addr = socket.getaddrinfo(host, int(port), 0, socket.SOCK_DGRAM)[0]
    except socket.gaierror:
        raise SnmpError("cannot find host " + str(host))
    for _ in range(retries + 1):
        req_id = random.randint(1, 0x7FFFFFFF)
        sock = socket.socket(fam, typ)
        try:
            sock.sendto(make_packet(req_id), addr)
            end = time.time() + timeout
            while True:
                left = end - time.time()
                if left <= 0:
                    break
                sock.settimeout(left)
                try:
                    data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    break
                except OSError:
                    break
                try:
                    rid, status, index, vbs = parse_response(data)
                except Exception:
                    continue
                if rid != req_id:
                    continue
                if status:
                    raise SnmpError(ERRORS.get(status, "error %d" % status) +
                                    (" (wrong community, or SNMP not allowed from this PC)" if status in (6, 16) else ""))
                return vbs
        finally:
            sock.close()
    raise SnmpError("no answer (timeout) - check the IP, community string and that SNMP is allowed from this PC")


def _ver(version):
    return 0 if str(version) == "1" else 1


def get(host, community, oids, port=161, timeout=2.0, retries=1, version="2c"):
    """GET several OIDs -> {oid: value}. Missing ones give None."""
    oids = [o.strip(".") for o in oids]
    vbs = _exchange(host, port, lambda rid: build_request(0xA0, community, rid, oids, _ver(version)),
                    timeout, retries)
    res = {o: None for o in oids}
    for oid, val in vbs:
        res[oid] = None if val is ENDMIB else val
    return res


def walk(host, community, base, port=161, timeout=2.0, retries=1, version="2c", max_rows=3000, max_seconds=25):
    """Walk everything below `base` -> [(oid, value)]."""
    base = base.strip(".")
    prefix = base + "."
    out, last = [], base
    deadline = time.time() + max_seconds
    v1 = str(version) == "1"
    while len(out) < max_rows and time.time() < deadline:
        if v1:
            vbs = _exchange(host, port, lambda rid: build_request(0xA1, community, rid, [last], 0), timeout, retries)
        else:
            vbs = _exchange(host, port, lambda rid: build_request(0xA5, community, rid, [last], 1, 0, 25),
                            timeout, retries)
        progressed = False
        for oid, val in vbs:
            if val is ENDMIB or not oid.startswith(prefix):
                return out
            if val is NOSUCH:
                continue
            out.append((oid, val))
            last = oid
            progressed = True
        if not progressed:
            break
    return out


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
IF = "1.3.6.1.2.1.2.2.1"
IFX = "1.3.6.1.2.1.31.1.1.1"
OPER = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}


def fmt_bps(v):
    if v is None:
        return "-"
    for unit, div in (("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if v >= div:
            return "%.1f %s" % (v / div, unit)
    return "%.0f bps" % v


def to_float(v):
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        m = re.search(r"-?\d+(?:\.\d+)?", v)
        if m:
            return float(m.group(0))
    return None


def _cred(c):
    return {"port": int(c.get("port", 161)), "version": str(c.get("version", "2c")), "community": c["community"]}


def system_info(host, cred, timeout=3.0):
    c = _cred(cred)
    r = get(host, c["community"], ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"],
            c["port"], timeout, 1, c["version"])
    up = r.get("1.3.6.1.2.1.1.3.0")
    return {"descr": r.get("1.3.6.1.2.1.1.1.0") or "", "name": r.get("1.3.6.1.2.1.1.5.0") or "",
            "uptime_days": None if up is None else round(up / 100 / 86400, 1)}


def discover_interfaces(host, cred, timeout=3.0):
    c = _cred(cred)
    kw = dict(port=c["port"], timeout=timeout, retries=1, version=c["version"])

    def col(base, tail):
        out = {}
        try:
            for oid, v in walk(host, c["community"], base + "." + tail, **kw):
                out[oid.rsplit(".", 1)[1]] = v
        except SnmpError:
            if base == IF:
                raise
        return out

    descr, oper, typ, speed = col(IF, "2"), col(IF, "8"), col(IF, "3"), col(IF, "5")
    name, alias, hs = col(IFX, "1"), col(IFX, "18"), col(IFX, "15")
    rows = []
    for idx in sorted(descr, key=lambda x: int(x)):
        mbps = hs.get(idx) or ((speed.get(idx) or 0) / 1e6)
        rows.append({"index": idx, "name": name.get(idx) or descr[idx], "descr": descr[idx],
                     "alias": alias.get(idx) or "", "oper": OPER.get(oper.get(idx), "unknown"),
                     "type": typ.get(idx), "speed_mbps": mbps})
    return rows


def walk_table(host, cred, entry_oid, timeout=3.0, max_rows=600):
    """Read an SNMP table -> {"cols": [...], "rows": [{"index":..., "cols": {col: value}}]}."""
    c = _cred(cred)
    entry = entry_oid.strip(".")
    rows, cols = {}, set()
    for oid, v in walk(host, c["community"], entry, c["port"], timeout, 1, c["version"], max_rows=max_rows):
        parts = oid[len(entry) + 1:].split(".")
        col, idx = parts[0], ".".join(parts[1:]) or "0"
        rows.setdefault(idx, {})[col] = v
        cols.add(col)
    ordered = sorted(cols, key=lambda x: int(x))
    return {"cols": ordered, "rows": [{"index": i, "cols": rows[i]} for i in sorted(rows, key=lambda x: [int(p) for p in x.split(".")])]}


# ----------------------------------------------------------------------------
# presets (FortiGate OIDs from Fortinet's MIB - verify with the SNMP Explorer on your model)
# ----------------------------------------------------------------------------
PRESETS = [
    {"key": "fg_cpu", "label": "FortiGate CPU usage", "name": "CPU", "oid": "1.3.6.1.4.1.12356.101.4.1.3.0",
     "unit": "%", "scale": 1, "warn": 80, "crit": 95, "mode": "get"},
    {"key": "fg_mem", "label": "FortiGate memory usage", "name": "Memory", "oid": "1.3.6.1.4.1.12356.101.4.1.4.0",
     "unit": "%", "scale": 1, "warn": 80, "crit": 92, "mode": "get"},
    {"key": "fg_ses", "label": "FortiGate sessions (connections)", "name": "Sessions", "oid": "1.3.6.1.4.1.12356.101.4.1.8.0",
     "unit": "", "scale": 1, "warn": None, "crit": None, "mode": "get"},
    {"key": "hr_cpu", "label": "CPU load (Windows / Linux servers)", "name": "CPU load", "oid": "1.3.6.1.2.1.25.3.3.1.2",
     "unit": "%", "scale": 1, "warn": 80, "crit": 95, "mode": "walk_avg"},
]
SDWAN_DEFAULT = {"table": "1.3.6.1.4.1.12356.101.4.9.2.1",
                 "map": {"name": "2", "state": "3", "latency": "4", "jitter": "5", "loss": ""},
                 "alive": [0]}


# ----------------------------------------------------------------------------
# sensor definitions (validated before saving)
# ----------------------------------------------------------------------------
_OID_RE = re.compile(r"^\d+(\.\d+){2,}$")


def _num(v, lo=None, hi=None, default=None):
    if v in (None, ""):
        return default
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise ValueError("Numbers only, please")
    if (lo is not None and f < lo) or (hi is not None and f > hi):
        raise ValueError("Number out of range")
    return f


def clean_sensor(spec):
    """-> (clean_sensor_dict, error)"""
    try:
        t = spec.get("type")
        name = str(spec.get("name", "")).strip()[:60]
        if not name or "|" in name:
            return None, "Each SNMP monitor needs a name (the | character is not allowed)"
        if t == "snmp_if":
            idx = str(spec.get("ifindex", "")).strip()
            if not idx.isdigit():
                return None, "Bad interface number"
            return {"type": t, "name": name, "ifindex": idx,
                    "speed_mbps": _num(spec.get("speed_mbps"), 0, 1e7, 0),
                    "warn_pct": _num(spec.get("warn_pct"), 1, 100, 80)}, None
        if t == "snmp_gauge":
            oid = str(spec.get("oid", "")).strip().strip(".")
            if not _OID_RE.match(oid):
                return None, "OID must look like 1.3.6.1.4.1.x.y.0"
            mode = spec.get("mode") if spec.get("mode") in ("get", "walk_avg") else "get"
            return {"type": t, "name": name, "oid": oid, "mode": mode,
                    "unit": str(spec.get("unit", ""))[:10], "scale": _num(spec.get("scale"), -1e9, 1e9, 1),
                    "warn": _num(spec.get("warn")), "crit": _num(spec.get("crit"))}, None
        if t == "snmp_sdwan":
            table = str(spec.get("table", "")).strip().strip(".")
            row = str(spec.get("row", "")).strip()
            if not _OID_RE.match(table) or not re.match(r"^\d+(\.\d+)*$", row):
                return None, "Bad SD-WAN table or row"
            mp = {}
            for k in ("name", "state", "latency", "jitter", "loss"):
                v = str((spec.get("map") or {}).get(k, "")).strip()
                if v and not v.isdigit():
                    return None, "Column numbers only"
                mp[k] = v
            if not mp["state"]:
                return None, "Choose which column is the link state"
            alive = [str(a).strip() for a in (spec.get("alive") or [0])][:5]
            return {"type": t, "name": name, "table": table, "row": row, "map": mp, "alive": alive,
                    "warn_latency": _num(spec.get("warn_latency"), 0, 1e6, 150),
                    "warn_jitter": _num(spec.get("warn_jitter"), 0, 1e6),
                    "warn_loss": _num(spec.get("warn_loss"), 0, 100, 2)}, None
    except ValueError as e:
        return None, str(e)
    return None, "Unknown SNMP monitor type"


# ----------------------------------------------------------------------------
# the checks themselves -> (ok, detail, extra)   extra = {"v": [..3 numbers..], "warn": bool, ...}
# ----------------------------------------------------------------------------
def check_if(host, cred, s, rt, timeout):
    c, idx = _cred(cred), str(s["ifindex"])
    o_op, o_hi, o_ho = "%s.8.%s" % (IF, idx), "%s.6.%s" % (IFX, idx), "%s.10.%s" % (IFX, idx)
    o_ci, o_co = "%s.10.%s" % (IF, idx), "%s.16.%s" % (IF, idx)
    r = get(host, c["community"], [o_op, o_hi, o_ho, o_ci, o_co], c["port"], timeout, 1, c["version"])
    oper = r.get(o_op)
    if oper is None:
        return False, "interface not found (its number may have changed after a reboot)", {"v": None}
    if oper != 1:
        return False, "link " + OPER.get(oper, str(oper)), {"v": None, "oper": OPER.get(oper, str(oper))}
    use64 = r.get(o_hi) is not None and r.get(o_ho) is not None
    cin, cout = (r[o_hi], r[o_ho]) if use64 else (r.get(o_ci), r.get(o_co))
    if cin is None or cout is None:
        return False, "device does not give traffic counters", {"v": None}
    bits, now, prev = (64 if use64 else 32), time.time(), rt.get("prev")
    rt["prev"] = (now, cin, cout, bits)
    if not prev or prev[3] != bits or now - prev[0] < 0.5:
        return True, "measuring...", {"v": None, "oper": "up"}
    dt, mod = now - prev[0], 1 << bits
    din, dout = cin - prev[1], cout - prev[2]
    if din < 0 or dout < 0:
        if bits == 64:
            return True, "counters reset (device restarted?)", {"v": None, "oper": "up"}
        din, dout = din % mod, dout % mod
    rin, rout = din * 8 / dt, dout * 8 / dt
    speed = float(s.get("speed_mbps") or 0) * 1e6
    util = max(rin, rout) / speed * 100 if speed > 0 else None
    warn = util is not None and util >= float(s.get("warn_pct") or 80)
    detail = "down %s / up %s" % (fmt_bps(rin), fmt_bps(rout)) + (" (%.0f%% of link)" % util if util is not None else "")
    return True, detail, {"v": [rin, rout, None], "util": util, "warn": warn, "oper": "up"}


def check_gauge(host, cred, s, rt, timeout):
    c = _cred(cred)
    if s.get("mode") == "walk_avg":
        vals = [to_float(v) for _, v in walk(host, c["community"], s["oid"], c["port"], timeout, 1, c["version"], max_rows=256)]
        vals = [v for v in vals if v is not None]
        raw = sum(vals) / len(vals) if vals else None
    else:
        raw = to_float(get(host, c["community"], [s["oid"]], c["port"], timeout, 1, c["version"]).get(s["oid"]))
    if raw is None:
        return False, "the device has no value at this OID", {"v": None}
    v = raw * float(s.get("scale") or 1)
    crit, warn = s.get("crit"), s.get("warn")
    ok = crit is None or v < float(crit)
    unit = s.get("unit") or ""
    detail = "%g%s" % (round(v, 2), unit) + ("" if ok else " (limit %g%s)" % (crit, unit))
    return ok, detail, {"v": [v, None, None], "warn": warn is not None and v >= float(warn), "unit": unit}


def check_sdwan(host, cred, s, rt, timeout):
    c, base, row, m = _cred(cred), s["table"], s["row"], s["map"]
    oids = {k: "%s.%s.%s" % (base, col, row) for k, col in m.items() if col}
    r = get(host, c["community"], list(oids.values()), c["port"], timeout, 1, c["version"])
    state = r.get(oids["state"])
    if state is None:
        return False, "SD-WAN health-check not found", {"v": None}
    lat = to_float(r.get(oids.get("latency"))) if "latency" in oids else None
    jit = to_float(r.get(oids.get("jitter"))) if "jitter" in oids else None
    loss = to_float(r.get(oids.get("loss"))) if "loss" in oids else None
    parts = []
    if lat is not None:
        parts.append("latency %.1f ms" % lat)
    if jit is not None:
        parts.append("jitter %.1f ms" % jit)
    if loss is not None:
        parts.append("loss %.1f%%" % loss)
    alive = str(state) in [str(a) for a in s.get("alive", [0])]
    if not alive:
        return False, "link DEAD (state %s)" % state, {"v": [lat, loss, jit], "dead": True}
    wl, wj, wp = s.get("warn_latency"), s.get("warn_jitter"), s.get("warn_loss")
    warn = (lat is not None and wl is not None and lat > wl) or (jit is not None and wj is not None and jit > wj) \
        or (loss is not None and wp is not None and loss > wp)
    return True, "alive, " + ", ".join(parts) if parts else "alive", {"v": [lat, loss, jit], "warn": warn}


def check_sensor(host, cred, s, rt, timeout=3.0):
    t = s["type"]
    if t == "snmp_if":
        return check_if(host, cred, s, rt, timeout)
    if t == "snmp_gauge":
        return check_gauge(host, cred, s, rt, timeout)
    if t == "snmp_sdwan":
        return check_sdwan(host, cred, s, rt, timeout)
    return False, "unknown SNMP monitor", {"v": None}
