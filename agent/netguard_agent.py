#!/usr/bin/env python3
"""
NetGuard AI agent: runs on the machine you want to protect.

  * measures real traffic (packets/s), open connections and listening ports
  * optional packet sniffer (Linux, root) for per-source rates, SYN counts and port-scan detection
  * tails the SSH / login log for failed logins (Linux)
  * reports everything to your NetGuard server and receives the list of IPs to block
  * with --enforce, drops traffic from those IPs in the OS firewall (iptables / Windows Firewall)

Needs: Python 3.8+ and psutil  (pip install psutil).  Enforcement needs root / Administrator.
Safe by default: without --enforce the agent only monitors and never touches your firewall.
"""
import argparse, collections, ipaddress, json, os, platform, re, shutil, signal, socket, struct
import hashlib, select, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from urllib.parse import urlparse

try:
    import psutil
except ImportError:
    sys.exit("psutil is required:  pip install psutil")

VERSION = "2.2"
CHAIN = "NETGUARD"
RULE_PREFIX = "NetGuard Block "
SYSTEM = platform.system()


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def valid_ip(s):
    try:
        return str(ipaddress.ip_address(s.strip()))
    except Exception:
        return None


# ----------------------------------------------------------------------------- host facts
def own_ips():
    ips = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                ip = valid_ip(a.address.split("%")[0])
                if ip:
                    ips.add(ip)
    return ips


def gateways_and_dns():
    out = set()
    try:
        if SYSTEM == "Linux":
            txt = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3).stdout
            out |= set(re.findall(r"via\s+([0-9a-fA-F:.]+)", txt))
            if os.path.exists("/etc/resolv.conf"):
                out |= set(re.findall(r"^nameserver\s+(\S+)", open("/etc/resolv.conf").read(), re.M))
        elif SYSTEM == "Darwin":
            txt = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3).stdout
            out |= set(re.findall(r"gateway:\s+(\S+)", txt))
        elif SYSTEM == "Windows":
            txt = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5).stdout
            out |= set(re.findall(r"(?:Default Gateway|DNS Servers)[ .]*:\s*([0-9a-fA-F:.]+)", txt))
    except Exception:
        pass
    return {valid_ip(x) for x in out if valid_ip(x)}


# ----------------------------------------------------------------------------- counters / sockets
class Counters:
    def __init__(self):
        c = psutil.net_io_counters()
        self.last = (c.packets_recv + c.packets_sent, time.time())
        self.bytes = (c.bytes_sent, c.bytes_recv)
        self.tx_bps = self.rx_bps = 0.0  # bytes/second sent (upload) and received (download), kept apart to spot data theft

    def pps(self):
        c = psutil.net_io_counters()
        total, t = c.packets_recv + c.packets_sent, time.time()
        dt = max(t - self.last[1], 0.001)
        rate = max(0.0, (total - self.last[0]) / dt)
        self.tx_bps = max(0.0, (c.bytes_sent - self.bytes[0]) / dt)
        self.rx_bps = max(0.0, (c.bytes_recv - self.bytes[1]) / dt)
        self.bytes = (c.bytes_sent, c.bytes_recv)
        self.last = (total, t)
        return rate


TRUSTED_DNS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}
PROBE_STATES = {"SYN_RECV", "TIME_WAIT", "CLOSE_WAIT"}
SCAN_WINDOW = 30.0


def build_trusted(mine, extra=()):
    """Never treat these as attackers: this host, loopback, gateway, DNS resolvers."""
    t = set(mine) | set(extra) | TRUSTED_DNS | {"127.0.0.1", "::1"}
    return {x for x in t if x}


class ScanTracker:
    """Sliding 30 s window of distinct LOCAL ports each remote IP touched in a probing TCP state."""

    def __init__(self):
        self.seen = collections.defaultdict(dict)  # ip -> {port: last_seen}

    def add(self, ip, port, now):
        self.seen[ip][port] = now

    def report(self, now, threshold):
        out = {}
        for ip in list(self.seen):
            m = self.seen[ip]
            for p in [p for p, t in m.items() if now - t > SCAN_WINDOW]:
                del m[p]
            if not m:
                del self.seen[ip]
            elif len(m) >= threshold:
                out[ip] = sorted(m)[:300]
        return out


_PN, _PN_T = {}, [0.0]


def pname(pid):
    """Program name behind a connection (cached for a minute; PIDs get reused)."""
    if not pid:
        return ""
    if time.time() - _PN_T[0] > 60 or len(_PN) > 3000:
        _PN.clear()
        _PN_T[0] = time.time()
    if pid not in _PN:
        try:
            _PN[pid] = psutil.Process(pid).name()[:40]
        except Exception:
            _PN[pid] = ""
    return _PN[pid]


# ---- ghost shell: programs that should never phone a stranger, even over ports 80/443
GHOST_PROCS = {"powershell": "shell", "pwsh": "shell", "cmd": "shell", "wscript": "script", "cscript": "script", "mshta": "script", "certutil": "script",
               "winword": "office", "excel": "office", "powerpnt": "office", "nc": "netcat", "ncat": "netcat", "netcat": "netcat", "socat": "netcat"}
SHELLS = {"bash", "sh", "dash", "zsh"}
SERVER_PARENTS = ("nginx", "apache2", "httpd", "w3wp", "php", "mysqld", "mariadbd", "postgres", "mongod", "redis-server", "tomcat", "catalina")


def ghost_kind(name, parent):
    """Returns "shell" / "script" / "office" / "netcat" / "webshell" or "" for a process that opened an outside connection."""
    n = (name or "").lower()
    n = n[:-4] if n.endswith(".exe") else n
    par = (parent or "").lower()
    par = par[:-4] if par.endswith(".exe") else par
    if n in SHELLS and par.startswith(SERVER_PARENTS):
        return "webshell"
    return GHOST_PROCS.get(n, "")


def parent_name(pid):
    try:
        return (psutil.Process(pid).parent().name() or "")[:40]
    except Exception:
        return ""


def sockets(trusted, scans=None, ghosts=None, outp=None):
    """Returns (connections, listening, syn_recv_per_ip). Trusted peers and the user's own
    outbound web traffic (ESTABLISHED to remote port 80/443) are excluded, so streaming and
    downloads can never look like a flood or a scan."""
    conns, listening, syn = [], [], collections.Counter()
    now = time.time()
    try:
        listen_ports = {c.laddr.port for c in psutil.net_connections(kind="inet") if c.status == "LISTEN" and c.laddr}
        for c in psutil.net_connections(kind="inet"):
            if c.status == "LISTEN" and c.laddr:
                listening.append({"port": c.laddr.port, "addr": c.laddr.ip, "proc": pname(c.pid)})
            elif c.raddr and c.laddr:
                ip = valid_ip(c.raddr.ip)
                if not ip or ip in trusted or ipaddress.ip_address(ip).is_loopback:
                    continue
                if c.status == "ESTABLISHED" and c.pid and ipaddress.ip_address(ip).is_global and c.laddr.port not in listen_ports:
                    nm = pname(c.pid)
                    if outp is not None and nm:
                        outp[nm] += 1
                    if ghosts is not None and nm:
                        kind = ghost_kind(nm, parent_name(c.pid))
                        if kind and len(ghosts) < 20:
                            ghosts.append({"proc": nm, "parent": parent_name(c.pid), "kind": kind, "ip": ip, "port": c.raddr.port})
                if c.raddr.port in (80, 443) and c.laddr.port not in listen_ports:
                    continue  # our own browser/app talking to a website or CDN (any state, incl. TIME_WAIT / CLOSE_WAIT)
                if c.status == "SYN_RECV":
                    syn[ip] += 1
                # probing evidence: inbound peer in a half-open/closing state against one of OUR ports
                # ports >= 49152 are Windows/Linux dynamic ports (RPC etc.): touching them is normal traffic, not scanning
                if scans is not None and c.status in PROBE_STATES and (c.status == "SYN_RECV" or (c.laddr.port in listen_ports and c.laddr.port < 49152)):
                    scans.add(ip, c.laddr.port, now)
                conns.append({"ip": ip, "lport": c.laddr.port, "state": c.status, "proc": pname(c.pid)})
    except (psutil.AccessDenied, PermissionError):
        pass
    return conns[:3000], listening[:500], dict(syn)


# ----------------------------------------------------------------------------- packet sniffer
class Sniffer(threading.Thread):
    """Linux AF_PACKET sniffer (IPv4 TCP/UDP). Needs root. Aggregates per source IP."""

    def __init__(self, mine, include_loopback=False):
        super().__init__(daemon=True)
        self.mine, self.lo, self.lock = mine, include_loopback, threading.Lock()
        self.data = collections.defaultdict(lambda: {"pkts": 0, "syns": 0, "ports": set()})
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))

    def run(self):
        while True:
            try:
                buf, addr = self.sock.recvfrom(65535)
                if addr[2] == socket.PACKET_OUTGOING:
                    continue
                if not self.lo and addr[0] == "lo":
                    continue
                if len(buf) < 34 or struct.unpack("!H", buf[12:14])[0] != 0x0800:
                    continue  # not IPv4 (all captured frames carry a 14-byte Ethernet header, lo included)
                ip = buf[14:]
                if len(ip) < 20 or ip[0] >> 4 != 4:
                    continue
                ihl = (ip[0] & 0x0F) * 4
                proto, src, dst = ip[9], socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
                if src in self.mine and not self.lo:
                    continue
                dport, syn = 0, False
                if proto in (6, 17) and len(ip) >= ihl + 4:
                    dport = struct.unpack("!H", ip[ihl + 2:ihl + 4])[0]
                    if proto == 6 and len(ip) >= ihl + 14:
                        flags = ip[ihl + 13]
                        syn = bool(flags & 0x02) and not (flags & 0x10)
                with self.lock:
                    d = self.data[src]
                    d["pkts"] += 1
                    d["syns"] += 1 if syn else 0
                    # only a pure SYN is a new connection attempt; return traffic to our ephemeral client ports is never scan evidence
                    if syn and dport and len(d["ports"]) < 300:
                        d["ports"].add(dport)
            except Exception:
                time.sleep(0.01)

    def flush(self, dt):
        with self.lock:
            snap, self.data = self.data, collections.defaultdict(lambda: {"pkts": 0, "syns": 0, "ports": set()})
        out = [{"ip": ip, "pkts": d["pkts"] / dt, "syns": d["syns"] / dt, "ports": sorted(d["ports"])}
               for ip, d in snap.items()]
        out.sort(key=lambda s: -s["pkts"])
        return out[:100]


# ----------------------------------------------------------------------------- auth log tail
class AuthTail:
    PATTERNS = [re.compile(r"Failed (?:password|publickey) for .* from ([0-9a-fA-F:.]+)"),
                re.compile(r"Invalid user .* from ([0-9a-fA-F:.]+)"),
                re.compile(r"authentication failure;.*rhost=([0-9a-fA-F:.]+)")]

    def __init__(self):
        self.path = next((p for p in ("/var/log/auth.log", "/var/log/secure") if os.path.exists(p)), None)
        self.f = None
        if self.path:
            try:
                self.f = open(self.path, "r", errors="replace")
                self.f.seek(0, os.SEEK_END)
            except Exception as e:
                log(f"cannot read {self.path}: {e} (login monitoring off)")
                self.f = None

    def poll(self):
        out = collections.Counter()
        if not self.f:
            return {}
        try:
            for line in self.f.readlines():
                for pat in self.PATTERNS:
                    m = pat.search(line)
                    if m and valid_ip(m.group(1)):
                        out[valid_ip(m.group(1))] += 1
                        break
        except Exception:
            pass
        return dict(out)


class WinAuth:
    """Windows Security log, Event ID 4625 (failed logon). Needs an elevated (Administrator) prompt."""
    CMD = ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4625)]]", "/f:text", "/c:20", "/rd:true"]
    ADDR = re.compile(r"Source Network Address:\s*([0-9a-fA-F:.]+)")
    DATE = re.compile(r"Date:\s*(\S+)")

    def __init__(self):
        self.seen = set()
        self.ok = True
        self.poll(first=True)

    def poll(self, first=False):
        out = collections.Counter()
        try:
            txt = subprocess.run(self.CMD, capture_output=True, text=True, timeout=8).stdout
            if not txt and not first:
                return {}
            for block in txt.split("Event[")[1:]:
                key = (self.DATE.search(block) or [None, block[:60]])[1] + block[:40]
                m = self.ADDR.search(block)
                if key in self.seen:
                    continue
                self.seen.add(key)
                if first:
                    continue  # history before the agent started is ignored
                ip = valid_ip(m.group(1)) if m else None
                if ip:
                    out[ip] += 1
            if len(self.seen) > 2000:
                self.seen = set(list(self.seen)[-500:])
        except Exception:
            self.ok = False
        return dict(out)


class BackgroundPoll:
    """Runs a slow poller (wevtutil) in its own thread so it can never stall the 2-second telemetry loop."""
    def __init__(self, inner, every=5.0):
        self.inner, self.every = inner, every
        self.lock, self.acc = threading.Lock(), collections.Counter()
        threading.Thread(target=self._run, daemon=True).start()

    @property
    def ok(self):
        return self.inner.ok

    def _run(self):
        while True:
            time.sleep(self.every)
            try:
                got = self.inner.poll()
                with self.lock:
                    self.acc.update(got or {})
            except Exception:
                pass

    def poll(self):
        with self.lock:
            out, self.acc = dict(self.acc), collections.Counter()
        return out


class JournalAuth:
    """Linux without auth.log: follow `journalctl -u ssh`/`sshd` for failed logins."""
    def __init__(self):
        self.last = time.time()
        self.ok = bool(shutil.which("journalctl"))

    def poll(self):
        out = collections.Counter()
        if not self.ok:
            return {}
        since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.last))
        self.last = time.time()
        for unit in ("ssh", "sshd"):
            try:
                txt = subprocess.run(["journalctl", "-u", unit, "--since", since, "--no-pager", "-o", "cat"],
                                     capture_output=True, text=True, timeout=5).stdout
            except Exception:
                continue
            for line in txt.splitlines():
                for pat in AuthTail.PATTERNS:
                    m = pat.search(line)
                    if m and valid_ip(m.group(1)):
                        out[valid_ip(m.group(1))] += 1
                        break
        return dict(out)


# ----------------------------------------------------------------------------- firewall
# Industrial / OT protocols: an outside address touching one of these is suspicious on its own.
OT_PORTS = {502: "Modbus/TCP", 102: "S7comm", 20000: "DNP3", 4840: "OPC-UA"}
# Private LAN ranges (RFC 1918). Spoofed packets could make us "block" the router or a LAN server, so these are never blocked by default.
LAN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def is_lan(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and any(a in n for n in LAN_NETS)
    except ValueError:
        return False


class Anomaly:
    """Statistical baseline: exponential moving average + rolling variance of a rate.
    After `learn` samples, a rate is an anomaly only when BOTH z = (rate - mean) / std > z_limit
    AND the rate is above an absolute floor, so ordinary bursts on a quiet host do not alert."""

    def __init__(self, floor, learn=30, alpha=0.05, z_limit=3.5):
        self.floor, self.learn, self.alpha, self.z_limit = floor, learn, alpha, z_limit
        self.n, self.mean, self.var = 0, 0.0, 0.0

    def feed(self, rate):
        """Returns None, or a dict describing the anomaly."""
        if self.n < self.learn:
            self.n += 1
            d = rate - self.mean
            self.mean += d / self.n
            self.var += (d * (rate - self.mean) - self.var) / self.n  # running variance while learning
            return None
        std = max(self.var ** 0.5, 0.05 * self.mean, 1.0)
        z = (rate - self.mean) / std
        hit = z > self.z_limit and rate > self.floor
        if not hit:  # an attack must not teach the baseline that attacks are normal
            d = rate - self.mean
            self.mean += self.alpha * d
            self.var = (1 - self.alpha) * (self.var + self.alpha * d * d)
        return {"rate": round(rate, 1), "mean": round(self.mean, 1), "std": round(std, 1), "z": round(z, 2)} if hit else None


class Firewall:
    """Reconciles OS firewall rules to the server's list. Only ever touches rules it created."""

    def __init__(self, enabled, protected, allow_lan=False):
        self.enabled, self.protected, self.applied, self.allow_lan = enabled, set(protected), set(), allow_lan
        self.kind = None
        if not enabled:
            return
        if SYSTEM == "Linux" and shutil.which("iptables"):
            self.kind = "iptables"
            self._ipt_setup()
        elif SYSTEM == "Windows":
            self.kind = "netsh"
        else:
            log(f"WARNING: enforcement is not supported on {SYSTEM} without iptables; running monitor-only")
            self.enabled = False

    def _run(self, *cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10)

    def _bin(self, ip):
        return "ip6tables" if ":" in ip else "iptables"

    def _ipt_setup(self):
        for b in ("iptables", "ip6tables"):
            if not shutil.which(b):
                continue
            self._run(b, "-N", CHAIN)
            self._run(b, "-F", CHAIN)
            if self._run(b, "-C", "INPUT", "-j", CHAIN).returncode != 0:
                r = self._run(b, "-I", "INPUT", "1", "-j", CHAIN)
                if r.returncode != 0:
                    log(f"cannot install {b} chain (need root?): {r.stderr.strip()}")
                    self.enabled = False

    def _add(self, ip):
        if self.kind == "iptables":
            b = self._bin(ip)
            if self._run(b, "-C", CHAIN, "-s", ip, "-j", "DROP").returncode != 0:
                r = self._run(b, "-A", CHAIN, "-s", ip, "-j", "DROP")
                return r.returncode == 0
            return True
        if self.kind == "netsh":
            if self._run("netsh", "advfirewall", "firewall", "show", "rule", f"name={RULE_PREFIX}{ip}").returncode == 0:
                return True  # rule already exists (e.g. after an agent restart): never add duplicates
            r = self._run("netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_PREFIX}{ip}",
                          "dir=in", "action=block", f"remoteip={ip}")
            return r.returncode == 0
        return False

    def _del(self, ip):
        if self.kind == "iptables":
            self._run(self._bin(ip), "-D", CHAIN, "-s", ip, "-j", "DROP")
        elif self.kind == "netsh":
            self._run("netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_PREFIX}{ip}")

    def sync(self, desired):
        if not self.enabled:
            return
        want = set()
        for raw in desired:
            ip = valid_ip(raw)
            if not ip:
                continue
            a = ipaddress.ip_address(ip)
            if ip in self.protected or a.is_loopback or a.is_unspecified or a.is_multicast:
                log(f"refusing to block protected address {ip}")
                continue
            if is_lan(ip) and not self.allow_lan:
                log(f"refusing to block private LAN address {ip} (use --allow-lan-block to override)")
                continue
            want.add(ip)
        for ip in want - self.applied:
            if self._add(ip):
                self.applied.add(ip)
                log(f"BLOCKED {ip}")
            else:
                log(f"failed to block {ip}")
        for ip in self.applied - want:
            self._del(ip)
            self.applied.discard(ip)
            log(f"unblocked {ip}")

    def intact(self):
        """False when our iptables chain was removed from INPUT behind our back (someone flushed the firewall)."""
        if self.kind != "iptables" or not shutil.which("iptables"):
            return True
        return self._run("iptables", "-C", "INPUT", "-j", CHAIN).returncode == 0

    def repair(self):
        self._ipt_setup()
        self.applied.clear()

    def cleanup(self, keep):
        if not self.enabled or keep:
            return
        for ip in list(self.applied):
            self._del(ip)
        if self.kind == "iptables":
            for b in ("iptables", "ip6tables"):
                if shutil.which(b):
                    self._run(b, "-D", "INPUT", "-j", CHAIN)
                    self._run(b, "-F", CHAIN)
                    self._run(b, "-X", CHAIN)


# ----------------------------------------------------------------------------- decoys (tripwires)
DECOY_PORTS = (2323, 3390, 5901)  # fake telnet / RDP / VNC: nothing real should ever connect to these
DECOY_NAMES = ("!_Passwords_Backup.docx", "!_Budget_2026.xlsx", "!_Client_List.pdf")
DECOY_BODY = (b"NetGuard AI decoy file. Do not open, edit, rename or delete.\n"
              b"If this file changes, a program on this computer is modifying files (possibly ransomware).\n") * 6


class DecoyPorts(threading.Thread):
    """Fake services. Accepts a connection, records who it was and hangs up. Never sends or reads data."""

    def __init__(self, ports, trusted):
        super().__init__(daemon=True)
        self.trusted, self.hits, self.lock, self.socks = trusted, [], threading.Lock(), []
        for port in ports:
            try:
                sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sk.bind(("0.0.0.0", port))
                sk.listen(16)
                self.socks.append(sk)
            except OSError:
                pass  # port in use or not allowed: skip it quietly

    def run(self):
        while self.socks:
            try:
                ready, _, _ = select.select(self.socks, [], [], 1.0)
                for sk in ready:
                    conn, addr = sk.accept()
                    conn.close()
                    ip = valid_ip(addr[0])
                    if ip and ip not in self.trusted and not ipaddress.ip_address(ip).is_loopback:
                        with self.lock:
                            if len(self.hits) < 100:
                                self.hits.append({"ip": ip, "port": sk.getsockname()[1]})
            except Exception:
                time.sleep(0.5)

    def flush(self):
        with self.lock:
            out, self.hits = self.hits, []
        seen, uniq = set(), []
        for h in out:
            if (h["ip"], h["port"]) not in seen:
                seen.add((h["ip"], h["port"]))
                uniq.append(h)
        return uniq[:50]


class DecoyFiles:
    """Bait files in document folders. Ransomware encrypts, renames or deletes everything it finds, so a changed bait file is an early warning."""

    def __init__(self, dirs):
        self.paths = []
        for d in dirs:
            try:
                folder = os.path.join(d, "!NetGuard_Decoy")
                os.makedirs(folder, exist_ok=True)
                for n in DECOY_NAMES:
                    f = os.path.join(folder, n)
                    if not os.path.exists(f):
                        with open(f, "wb") as fh:
                            fh.write(DECOY_BODY)
                    self.paths.append(f)
            except OSError:
                continue

    @staticmethod
    def default_dirs():
        out = []
        try:
            if SYSTEM == "Windows":
                base = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
                for u in sorted(os.listdir(base)):
                    if u.lower() in ("public", "default", "default user", "all users"):
                        continue
                    d = os.path.join(base, u, "Documents")
                    if os.path.isdir(d):
                        out.append(d)
            else:
                for d in [os.path.expanduser("~/Documents")] + [os.path.join("/home", u, "Documents") for u in sorted(os.listdir("/home"))]:
                    if os.path.isdir(d) and d not in out:
                        out.append(d)
        except OSError:
            pass
        return out[:5] or [os.path.join(os.environ.get("ProgramData", "/var/tmp") if SYSTEM == "Windows" else "/var/tmp", "netguard-decoy")]

    def check(self):
        """Returns the bait files that were changed, renamed or deleted, then puts them back so the next change is noticed too."""
        changed = []
        for f in self.paths:
            try:
                with open(f, "rb") as fh:
                    ok = fh.read(8192) == DECOY_BODY
            except OSError:
                ok = False
            if not ok:
                changed.append(os.path.basename(f))
                try:
                    with open(f, "wb") as fh:
                        fh.write(DECOY_BODY)
                except OSError:
                    pass
        return changed


# ----------------------------------------------------------------------------- host isolation
ISO_IN, ISO_OUT = "NETGUARD_ISO_IN", "NETGUARD_ISO_OUT"
ISO_FLAG = os.path.join(tempfile.gettempdir(), "netguard_isolated.flag")


def isolate_host(on, allow):
    """Cut this machine off from everything except the NetGuard server (and DNS/gateway, so the server name can be found).
    Returns "on", "off" or "unsupported". Needs administrator / root. Loopback stays open."""
    run = lambda *c: subprocess.run(c, capture_output=True, text=True, timeout=15)
    allow = sorted({valid_ip(x) for x in allow if valid_ip(x)})
    try:
        if SYSTEM == "Linux" and shutil.which("iptables"):
            for b in ("iptables", "ip6tables"):
                if not shutil.which(b):
                    continue
                for hook, chain in (("INPUT", ISO_IN), ("OUTPUT", ISO_OUT)):
                    while run(b, "-D", hook, "-j", chain).returncode == 0:
                        pass
                    run(b, "-F", chain)
                    run(b, "-X", chain)
                if not on:
                    continue
                fam = [ip for ip in allow if (":" in ip) == (b == "ip6tables")]
                run(b, "-N", ISO_OUT)
                run(b, "-A", ISO_OUT, "-o", "lo", "-j", "ACCEPT")
                for ip in fam:
                    run(b, "-A", ISO_OUT, "-d", ip, "-j", "ACCEPT")
                run(b, "-A", ISO_OUT, "-j", "DROP")
                run(b, "-N", ISO_IN)
                run(b, "-A", ISO_IN, "-i", "lo", "-j", "ACCEPT")
                for ip in fam:
                    r = run(b, "-A", ISO_IN, "-s", ip, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
                    if r.returncode != 0:
                        run(b, "-A", ISO_IN, "-s", ip, "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT")
                run(b, "-A", ISO_IN, "-j", "DROP")
                run(b, "-I", "OUTPUT", "1", "-j", ISO_OUT)
                run(b, "-I", "INPUT", "1", "-j", ISO_IN)
        elif SYSTEM == "Windows":
            names = [f"NetGuard Isolation {ip}" for ip in allow]
            for n in names:
                run("netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}")
            if on:
                for ip, n in zip(allow, names):
                    for d in ("in", "out"):
                        run("netsh", "advfirewall", "firewall", "add", "rule", f"name={n}", f"dir={d}", "action=allow", f"remoteip={ip}")
                run("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound")
            else:
                run("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound")
        else:
            return "unsupported"
    except Exception as e:
        log(f"isolation change failed: {e}")
        return "unsupported"
    try:
        if on:
            open(ISO_FLAG, "w").write("1")
        elif os.path.exists(ISO_FLAG):
            os.remove(ISO_FLAG)
    except OSError:
        pass
    return "on" if on else "off"


# ----------------------------------------------------------------------------- port cloaking
CLOAK_CHAIN = "NETGUARD_CLOAK"


def complement_ranges(allowed):
    """IPv4 ranges covering everything EXCEPT the allowed addresses (Windows block rules beat allow rules, so we block the rest)."""
    import ipaddress
    pts = sorted({int(ipaddress.IPv4Address(x)) for x in allowed if valid_ip(x) and ":" not in x})
    out, start = [], 0
    for p in pts:
        if p > start:
            out.append((start, p - 1))
        start = p + 1
    if start <= 0xFFFFFFFF:
        out.append((start, 0xFFFFFFFF))
    return [f"{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}" for a, b in out]


def cloak_host(ports, allow):
    """Close `ports` to everybody except the unlocked addresses in `allow`. Returns "on", "off" or "unsupported"."""
    run = lambda *c: subprocess.run(c, capture_output=True, text=True, timeout=15)
    ports = sorted({int(p) for p in ports if str(p).isdigit() and 0 < int(p) < 65536})[:20]
    allow = sorted({x for x in allow if valid_ip(x)})
    try:
        if SYSTEM == "Linux" and shutil.which("iptables"):
            for b in ("iptables", "ip6tables"):
                if not shutil.which(b):
                    continue
                while run(b, "-D", "INPUT", "-j", CLOAK_CHAIN).returncode == 0:
                    pass
                run(b, "-F", CLOAK_CHAIN)
                run(b, "-X", CLOAK_CHAIN)
                if not ports:
                    continue
                fam = [ip for ip in allow if (":" in ip) == (b == "ip6tables")]
                run(b, "-N", CLOAK_CHAIN)
                run(b, "-A", CLOAK_CHAIN, "-i", "lo", "-j", "RETURN")
                for port in ports:
                    for ip in fam:
                        run(b, "-A", CLOAK_CHAIN, "-p", "tcp", "--dport", str(port), "-s", ip, "-j", "RETURN")
                    run(b, "-A", CLOAK_CHAIN, "-p", "tcp", "--dport", str(port), "-j", "DROP")
                run(b, "-I", "INPUT", "1", "-j", CLOAK_CHAIN)
        elif SYSTEM == "Windows":
            run("netsh", "advfirewall", "firewall", "delete", "rule", "name=NetGuard Cloak")
            if ports:
                rng = complement_ranges(allow)
                for i in range(0, len(rng), 40):
                    run("netsh", "advfirewall", "firewall", "add", "rule", "name=NetGuard Cloak", "dir=in", "action=block", "protocol=TCP",
                        "localport=" + ",".join(map(str, ports)), "remoteip=" + ",".join(rng[i:i + 40]))
        else:
            return "unsupported"
    except Exception as e:
        log(f"cloak change failed: {e}")
        return "unsupported"
    return "on" if ports else "off"


# ----------------------------------------------------------------------------- persistence watcher
class PersistWatch:
    """Remembers the places a backdoor would hide (cron, systemd, SSH keys; Windows Run keys and scheduled tasks) and reports anything new or changed."""

    def __init__(self):
        self.base = self.snapshot()

    @staticmethod
    def _file(path, out, key=None):
        try:
            with open(path, "rb") as fh:
                out[key or path] = hashlib.sha256(fh.read(262144)).hexdigest()[:16]
        except OSError:
            pass

    def snapshot(self):
        out = {}
        try:
            if SYSTEM == "Linux":
                self._file("/etc/crontab", out)
                for d in ("/etc/cron.d", "/etc/systemd/system"):
                    for root, dirs, files in os.walk(d):
                        if root[len(d):].count(os.sep) > 1:
                            dirs[:] = []
                        for f in files:
                            fp = os.path.join(root, f)
                            if "netguard" not in fp.lower() and not os.path.islink(fp):
                                self._file(fp, out)
                import glob
                for fp in ["/root/.ssh/authorized_keys"] + glob.glob("/home/*/.ssh/authorized_keys"):
                    self._file(fp, out)
            elif SYSTEM == "Windows":
                import winreg
                for hive, hn in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
                    for sub in ("Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"):
                        try:
                            with winreg.OpenKey(hive, sub) as k:
                                i = 0
                                while True:
                                    name, val, _ = winreg.EnumValue(k, i)
                                    i += 1
                                    if "netguard" not in (name + str(val)).lower():
                                        out[f"{hn}\\{sub}\\{name}"] = hashlib.sha256(str(val).encode()).hexdigest()[:16]
                        except OSError:
                            pass
                r = subprocess.run(["schtasks", "/query", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=20)
                for line in r.stdout.splitlines():
                    name = line.split('","')[0].strip('"')
                    if name and "netguard" not in name.lower():
                        out["task:" + name] = "1"
        except Exception as e:
            log(f"persistence scan problem: {e}")
        return out

    def changes(self):
        now = self.snapshot()
        out = [{"where": k[:200], "change": "new" if k not in self.base else "modified"} for k, v in now.items() if self.base.get(k) != v]
        self.base = now  # report each change once
        return out[:20]


def post_event(server, key, ev, timeout=2):
    """Fast one-off event (tamper alarms): tells the server in about a second instead of waiting for the 3-minute dead-man timer."""
    try:
        post(server, key, "/api/agent/event", ev, timeout=timeout)
    except Exception:
        pass


# ----------------------------------------------------------------------------- server link
def post(server, key, path, payload, timeout=6):
    req = urllib.request.Request(server + path, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + key,
                                          "User-Agent": "netguard-agent/" + VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def service_plan(a, script):
    """What --install-service will write and run. The API key goes into a private file, never onto a command line."""
    args = ["--interval", f"{a.interval:g}"]
    for flag, on in (("--enforce", a.enforce), ("--sniff", a.sniff), ("--no-lan-block", not a.allow_lan_block)):
        if on:
            args.append(flag)
    if SYSTEM == "Linux":
        env = "/etc/netguard-agent.env"
        unit = "/etc/systemd/system/netguard-agent.service"
        text = ("[Unit]\nDescription=NetGuard AI agent\nAfter=network-online.target\nWants=network-online.target\n\n"
                f"[Service]\nType=simple\nEnvironmentFile={env}\nExecStart={sys.executable} {script} {' '.join(args)}\n"
                "Restart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n")
        return {"os": "Linux", "files": [(env, f"NETGUARD_SERVER={a.server}\nNETGUARD_KEY={a.key}\n", 0o600), (unit, text, 0o644)],
                "commands": [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", "netguard-agent.service"]]}
    if SYSTEM == "Windows":
        folder = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "NetGuard")
        cmd = os.path.join(folder, "agent.cmd")
        # self-healing: if Python ever exits or crashes, restart it after 3 s
        body = (f"@echo off\r\n:loop\r\nset NETGUARD_SERVER={a.server}\r\nset NETGUARD_KEY={a.key}\r\n"
                f'"{sys.executable}" "{script}" {" ".join(args)}\r\n'
                "timeout /t 3 /nobreak >nul\r\ngoto loop\r\n")
        return {"os": "Windows", "files": [(cmd, body, 0o600)],
                "commands": [["icacls", folder, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F"],
                             ["schtasks", "/create", "/tn", "NetGuardAgent", "/sc", "onstart", "/ru", "SYSTEM", "/rl", "HIGHEST", "/f", "/tr", f'"{cmd}"'],
                             ["schtasks", "/run", "/tn", "NetGuardAgent"]]}
    return None


def install_service(a):
    plan = service_plan(a, os.path.abspath(__file__))
    if not plan:
        sys.exit(f"--install-service is not supported on {SYSTEM}")
    if a.dry_run:
        print(f"[dry run] would install the NetGuard agent as a {plan['os']} startup service")
        for path, text, _ in plan["files"]:
            print("  write", path, "(contains the API key, private)" if "NETGUARD_KEY" in text else "")
        for c in plan["commands"]:
            print("  run  ", " ".join(c))
        return
    try:
        for path, text, mode in plan["files"]:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "w") as f:
                f.write(text)
            os.chmod(path, mode)
            log(f"wrote {path}")
        for c in plan["commands"]:
            r = subprocess.run(c, capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                sys.exit(f"command failed: {' '.join(c)}\n{r.stderr.strip() or r.stdout.strip()}\nRun as root / Administrator.")
    except PermissionError:
        sys.exit("Permission denied. Run with sudo (Linux) or as Administrator (Windows).")
    log("service installed: the agent now starts at boot and restarts if it stops")


def main():
    ap = argparse.ArgumentParser(description="NetGuard AI agent")
    ap.add_argument("--server", default=os.environ.get("NETGUARD_SERVER"), help="e.g. https://netguard.example.com")
    ap.add_argument("--key", default=os.environ.get("NETGUARD_KEY"), help="device API key (ng_...)")
    ap.add_argument("--interval", type=float, default=2.0, help="seconds between samples (default 2)")
    ap.add_argument("--enforce", action="store_true", help="actually block attacker IPs in the OS firewall")
    ap.add_argument("--sniff", action="store_true", help="packet sniffer for per-source stats (Linux, root)")
    ap.add_argument("--include-loopback", action="store_true", help="sniff loopback too (testing only)")
    ap.add_argument("--scan-ports", type=int, default=4, help="distinct local ports one remote IP must probe within 30 s to be reported as a port scan")
    ap.add_argument("--keep-rules", action="store_true", help="leave firewall rules in place on exit")
    ap.add_argument("--once", action="store_true", help="send one sample, print the reply and exit")
    ap.add_argument("--allow-lan-block", dest="allow_lan_block", action="store_true", default=True, help="allow blocking rogue private LAN addresses (default ON). This host, gateways, DNS servers and the NetGuard server are always protected")
    ap.add_argument("--no-lan-block", dest="allow_lan_block", action="store_false", help="never block private LAN addresses (10/8, 172.16/12, 192.168/16)")
    ap.add_argument("--no-tamper-alert", action="store_true", help="do not send a tamper alarm when the agent is stopped with SIGTERM (use for planned maintenance)")
    ap.add_argument("--no-persist-watch", action="store_true", help="do not watch cron / systemd / SSH keys / Run keys / scheduled tasks for new backdoors")
    ap.add_argument("--no-decoys", action="store_true", help="do not open fake decoy ports or create decoy bait files")
    ap.add_argument("--decoy-ports", default=",".join(map(str, DECOY_PORTS)), help="fake service ports to open (default 2323,3390,5901)")
    ap.add_argument("--decoy-dir", action="append", default=[], help="folder to place bait files in (repeatable; default: user Documents folders)")
    ap.add_argument("--install-service", action="store_true", help="install as a startup service (systemd on Linux, Scheduled Task on Windows) and exit")
    ap.add_argument("--dry-run", action="store_true", help="with --install-service: show what would be written and run, change nothing")
    ap.add_argument("--anomaly-floor", type=float, default=300.0, help="packets/s below which a statistical anomaly is never reported (default 300)")
    ap.add_argument("--anomaly-floor-conn", type=float, default=150.0, help="connection count below which a statistical anomaly is never reported (default 150)")
    a = ap.parse_args()
    if not a.server or not a.key:
        ap.error("--server and --key are required (or NETGUARD_SERVER / NETGUARD_KEY)")
    server = a.server.rstrip("/")
    if a.install_service:
        a.server = server
        return install_service(a)
    if not server.startswith(("http://", "https://")):
        ap.error("--server must start with http:// or https://")
    if server.startswith("http://") and urlparse(server).hostname not in ("localhost", "127.0.0.1"):
        log("WARNING: plain http sends your API key unencrypted. Use https in production.")

    mine = own_ips()
    protected = mine | gateways_and_dns()
    try:  # never block the NetGuard server itself
        for info in socket.getaddrinfo(urlparse(server).hostname, None):
            ip = valid_ip(info[4][0])
            if ip:
                protected.add(ip)
    except Exception:
        pass

    fw = Firewall(a.enforce, protected, a.allow_lan_block)
    if a.enforce and fw.enabled:
        log(f"enforcement ON ({fw.kind}). Blocks from the server will be applied to this machine.")
    else:
        log("monitor-only mode (add --enforce to block attackers automatically)")
    sniffer = None
    if a.sniff:
        try:
            sniffer = Sniffer(mine, a.include_loopback)
            sniffer.start()
            log("packet sniffer ON")
        except Exception as e:
            log(f"sniffer unavailable ({e}); continuing without it (needs Linux + root)")
    auth_tail = None
    if SYSTEM == "Linux":
        auth_tail = AuthTail()
        if auth_tail.f:
            log(f"watching {auth_tail.path} for failed logins")
        else:
            auth_tail = JournalAuth()
            if auth_tail.ok:
                log("watching journalctl (ssh) for failed logins")
            else:
                auth_tail = None
    elif SYSTEM == "Windows":
        auth_tail = BackgroundPoll(WinAuth())
        log("watching Windows Security log (Event ID 4625) for failed logons" if auth_tail.ok else "cannot read the Security log: run as Administrator for login monitoring")
    trusted = build_trusted(protected)
    decoy_ports, decoy_files = None, None
    if not a.no_decoys:
        try:
            ports = [int(x) for x in str(a.decoy_ports).split(",") if x.strip().isdigit() and 0 < int(x) < 65536]
            decoy_ports = DecoyPorts(ports, trusted)
            if decoy_ports.socks:
                decoy_ports.start()
                log("decoy ports ON: " + ", ".join(str(sk.getsockname()[1]) for sk in decoy_ports.socks))
            else:
                decoy_ports = None
            decoy_files = DecoyFiles(a.decoy_dir or DecoyFiles.default_dirs())
            log(f"decoy bait files ON ({len(decoy_files.paths)} files)")
        except Exception as e:
            log(f"decoys unavailable ({e}); continuing without them")
    iso_state, last_ok = "off", time.time()
    if os.path.exists(ISO_FLAG) and fw.enabled:
        iso_state = isolate_host(False, set())  # a leftover isolation from a crash: release it, the server will re-apply if still wanted
    cloak_state, cloak_ports, cloak_until, cloak_applied = "off", [], {}, None
    if fw.enabled and SYSTEM in ("Linux", "Windows"):
        cloak_host([], [])  # clear a leftover cloak from a crash; the server re-sends the list on the first reply
    server_ips = set()

    def resolve_server():
        out = set()
        try:
            for info in socket.getaddrinfo(urlparse(server).hostname, None):
                ip = valid_ip(info[4][0])
                if ip:
                    out.add(ip)
        except Exception:
            pass
        return out
    server_ips = resolve_server()
    scans = ScanTracker()
    det_pps, det_conn = Anomaly(a.anomaly_floor), Anomaly(a.anomaly_floor_conn)

    stop = threading.Event()
    def on_term(*_):
        if not a.no_tamper_alert and not stop.is_set():  # last breath: tell the server now, before the process is gone
            post_event(server, a.key, {"type": "tamper_attempt", "severity": "critical", "title": f"NetGuard agent on {hostname_} was killed (SIGTERM). If this was not planned, someone may be switching off protection.",
                                       "detail": {"signal": "SIGTERM"}, "sensor": "agent-self"})
        stop.set()
    hostname_ = socket.gethostname()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, on_term)

    counters = Counters()
    persist = None if a.no_persist_watch else PersistWatch()
    persist_at = last_tamper = 0.0
    persist_pending = []
    hostname, osname = socket.gethostname(), f"{SYSTEM} {platform.release()}"
    last, backoff = time.time(), 0
    log(f"reporting to {server} every {a.interval:g}s")

    while not stop.is_set():
        stop.wait(a.interval)
        t = time.time()
        dt = max(t - last, 0.001)
        if fw.enabled:  # cloak: reconcile every cycle, so a 10-minute unlock closes on time even if the server cannot be reached
            now_m = time.monotonic()
            for ip in [k for k, v in cloak_until.items() if v <= now_m]:
                del cloak_until[ip]
            want = (tuple(sorted(cloak_ports)), tuple(sorted(cloak_until)))
            if want != cloak_applied:
                cloak_state = cloak_host(cloak_ports, cloak_until.keys())
                cloak_applied = want
                log(f"port cloak: {len(cloak_ports)} port(s) closed, {len(cloak_until)} address(es) unlocked" if cloak_ports else "port cloak off")
        last = t
        try:
            ghosts, outp = [], collections.Counter()
            conns, listening, syn_recv = sockets(trusted, scans, ghosts, outp)
        except Exception as e:  # a transient OS socket error must never kill the agent
            log(f"warning: socket scan failed ({e}); retrying next interval")
            continue
        pps_now = counters.pps()
        if fw.enabled and t - last_tamper > 60 and not fw.intact():  # the NETGUARD chain was removed: raise the alarm, then put it back
            last_tamper = t
            post_event(server, a.key, {"type": "tamper_attempt", "severity": "critical", "title": f"Firewall rules on {hostname_} were removed while NetGuard enforcement was on. Rules were restored.",
                                       "detail": {"chain": CHAIN}, "sensor": "agent-self"})
            fw.repair()
            log("TAMPER: firewall chain was removed; restored")
        try:
            ot_hits = collections.defaultdict(set)
            for c in conns:  # outside addresses touching Modbus / S7 / DNP3 / OPC-UA ports
                if c["lport"] in OT_PORTS and c["ip"] not in trusted:
                    ot_hits[c["ip"]].add(c["lport"])
            hits = [(m, d) for m, d in (("pps", det_pps.feed(pps_now)), ("conn", det_conn.feed(float(len(conns))))) if d]
            anomaly = max(hits, key=lambda h: h[1]["z"]) if hits else None
            payload = {
                "pps": pps_now, "hostname": hostname, "os": osname, "agent_version": VERSION,
                "enforce": fw.enabled, "interval": a.interval, "own_ips": sorted(protected),
                "connections": conns, "listening": listening, "enforced": sorted(fw.applied),
                "sources": sniffer.flush(dt) if sniffer else [],
                "auth_failures": auth_tail.poll() if auth_tail else {},
                "syn_recv": syn_recv, "scans": scans.report(t, a.scan_ports),
                "ot_hits": {ip: sorted(ps) for ip, ps in ot_hits.items()},
                "isolated": iso_state if fw.enabled else "unsupported",
                "cloak_state": cloak_state if fw.enabled else "unsupported",
            }
            payload["tx_bps"], payload["rx_bps"], payload["local_hour"] = round(counters.tx_bps), round(counters.rx_bps), time.localtime().tm_hour
            if outp:
                payload["top_out"] = outp.most_common(1)[0][0]
            if ghosts:
                payload["ghosts"] = ghosts
            if persist and t - persist_at > 30:
                persist_at = t
                ch = persist.changes()
                persist_pending.extend(ch)
            if persist_pending:
                payload["persist"] = persist_pending[:20]
            if decoy_ports:
                payload["decoy_hits"] = decoy_ports.flush()
            if decoy_files:
                bait = decoy_files.check()
                if bait:
                    payload["decoy_files"] = {"changed": bait, "dir": os.path.dirname(decoy_files.paths[0]) if decoy_files.paths else ""}
            if anomaly:
                payload["anomaly"] = {"metric": anomaly[0], **anomaly[1]}
        except Exception as e:
            log(f"warning: could not collect telemetry ({e}); retrying next interval")
            continue
        try:
            reply = post(server, a.key, "/api/agent/telemetry", payload)
            backoff = 0
            persist_pending.clear()
            last_ok = time.time()
            fw.sync(reply.get("blocks", []))
            if fw.enabled:
                cl = reply.get("cloak") or {}
                cl_ports = [p for p in cl.get("ports", []) if isinstance(p, int)]
                now_m = time.monotonic()
                for u in cl.get("allow", []):
                    if valid_ip(u.get("ip")):
                        cloak_until[u["ip"]] = now_m + float(u.get("secs", 0))
                for ip in [k for k, v in cloak_until.items() if v <= now_m]:
                    del cloak_until[ip]
                cloak_ports = cl_ports
            want_iso = bool(reply.get("isolate")) and fw.enabled
            if want_iso:
                server_ips = resolve_server() or server_ips
            if want_iso and iso_state != "on":
                iso_state = isolate_host(True, server_ips | gateways_and_dns())
                log("HOST ISOLATED: only the NetGuard server stays reachable")
            elif not want_iso and iso_state == "on":
                iso_state = isolate_host(False, set())
                log("host isolation released")
            if a.once:
                print(json.dumps(reply))
                break
        except urllib.error.HTTPError as e:
            if e.code == 401:
                log("server rejected the API key. Check --key. Exiting.")
                break
            log(f"server error {e.code}")
            backoff = min(30, backoff * 2 or 2)
        except Exception as e:
            log(f"cannot reach server: {e}")
            backoff = min(30, backoff * 2 or 2)  # keep the last firewall rules while offline
        if backoff:
            stop.wait(backoff)
            if iso_state == "on" and time.time() - last_ok > 1800:  # fail-open: never leave a machine locked out for good if the server is gone
                iso_state = isolate_host(False, set())
                log("server unreachable for 30 min: isolation released so the machine is not locked out")

    if fw.enabled and cloak_applied and cloak_applied[0] and not a.keep_rules:
        cloak_host([], [])
    if iso_state == "on":
        isolate_host(False, set())  # a stopped agent can no longer be told to release the isolation
    fw.cleanup(a.keep_rules)
    log("agent stopped" + (" (firewall rules kept)" if a.keep_rules else ""))


if __name__ == "__main__":
    main()
