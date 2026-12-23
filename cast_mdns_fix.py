#!/usr/bin/env python3
"""Keep Google Cast group names stable for Roon Server.

A Cast group announces itself on mDNS as
    Google-Cast-Group-<uuid>._googlecast._tcp.local
When the group moves to another speaker, the new host often loses the name
probe and renames to "...-<uuid>-1". Roon keys Cast devices on that instance
name, so each rename makes a new zone with a new zone id and can leave the old
one behind as a duplicate.

This strips the "-N" suffix from incoming mDNS packets before Roon reads them.
Modes:

  log          sniff mDNS on a network interface (read-only), run the rewrite
               on a copy and log what it would have changed. Nothing is sent
               or modified.
  passthrough  take incoming mDNS from the netfilter queue and do everything
               rewrite does, but deliver every packet unchanged. Proves the
               queue path without changing traffic.
  rewrite      as passthrough, but deliver the rewritten packet when two
               independent parsers agree on it. Anything else, including every
               error, passes unchanged.

A goodbye (TTL 0) is different while the group is still announced under another
name or by another speaker: under the plain name it would tell Roon that the group that is still there
has gone. So a suffixed name keeps its suffix then, and the plain name gets "-0".
Roon knows neither. After a restart, the names in use have to be heard again first.

  --selftest FILE  run the rewrite over recorded packets, offline.
"""

import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

EXIT_MISSING_PACKAGE = 3      # the service file knows it: no use restarting

try:
    from dnslib import version as dnslib_version
    from dnslib import DNSRecord, DNSLabel, QTYPE
except ImportError as e:
    print(f"Cannot use the dnslib package: {e}", file=sys.stderr)
    sys.exit(EXIT_MISSING_PACKAGE)

MDNS_PORT = 5353
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
NFQUEUE_NUM = 53                    # must match roon-cast-mdns.nft
MARKER = b"Google-Cast-Group-"      # cheap pre-filter: anything else passes untouched

# Instance label of a group, with or without a conflict suffix
GROUP = re.compile(r"^Google-Cast-Group-([0-9a-f]{32})(?:-\d+)?$")
UNKNOWN_FORM = re.compile(MARKER + rb"(?![0-9a-f]{32})")
GROUP_IN_NAME = re.compile(r"(Google-Cast-Group-([0-9a-f]{32}))(-\d+)?(?=\._googlecast)")

VERSION = "0.9"
MAX_PAYLOAD, MAX_RECORDS = 1500, 100     # more than any real device sends; such packets pass
                              # unparsed, because parsing them could take seconds
LIVE_WINDOW = 600             # s: a name not seen for this long no longer counts as live
MAX_GROUPS, MAX_ENTRIES, MAX_LIMITS = 64, 16, 1000     # bounds on what the LAN can make us remember
BUDGET = 0.2                  # s of work per second; beyond that packets pass unparsed
LOG_BYTES = 5_000_000         # per log file; one older copy (.1) is kept
RULE_CHECK_INTERVAL = 30      # s: how often the nft rule is checked

CONCURRENT_WINDOW = 120       # s: two names or two speakers seen within this = concurrent
REWRITE_LOG_INTERVAL = 300    # s: rate limit for repeated log lines

_log_file = None
_pkt_file = None
_quiet = False


def missing(package, error):
    print(f"Cannot use the {package} package: {error}", file=sys.stderr)
    sys.exit(EXIT_MISSING_PACKAGE)


class CappedFile:
    """Append-only log that moves itself to "<path>.1" when full. A failed write
    (disk full) is ignored: logging must never decide what gets delivered."""

    def __init__(self, path):
        self.path = path

    def write(self, line):
        try:
            if os.path.exists(self.path) and os.path.getsize(self.path) > LOG_BYTES:
                os.replace(self.path, self.path + ".1")
            with open(self.path, "a") as f:
                f.write(line + "\n")
        except OSError:
            pass


def log(event, **fields):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = " ".join([ts, event] + [f"{k}={v}" for k, v in fields.items()])
    if _log_file:
        _log_file.write(line)
    # With a log file, only what matters for the service goes to the journal too
    if not _quiet and (not _log_file or event in ("start", "error", "stalled", "rule_restored", "rule_failed", "overloaded")):
        try:
            print(line, flush=True)
        except OSError:
            pass


def save_packet(event, src, mac, payload):
    """Raw packet behind a failure, so it can be read byte by byte."""
    if _pkt_file:
        _pkt_file.write(json.dumps({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event,
                                    "src": src, "mac": mac, "hex": payload.hex()}))


def allowed(rl, key):
    """Rate limit: (log now?, how often seen since the last time)."""
    now = time.monotonic()
    if key not in rl and len(rl) >= MAX_LIMITS:
        rl.clear()
    last, count = rl.get(key, (None, 0))
    if last is not None and now - last < REWRITE_LOG_INTERVAL:
        rl[key] = (last, count + 1)
        return False, count + 1
    rl[key] = (now, 0)
    return True, count + 1


def note(rl, key, event, payload, src, mac, **fields):
    """Log an event: always the first time a key is seen, then at most once per
    REWRITE_LOG_INTERVAL with a count. Packets nobody could read are saved too."""
    ok, seen = allowed(rl, key)
    if ok:
        log(event, src=src, seen=seen, **fields)
        if event in ("parse_fail", "unknown_name"):
            save_packet(event, src, mac, payload)


def group_match(label):
    """DNSLabel -> match of its instance part if it names a Cast group, else None."""
    parts = label.label
    if len(parts) < 2 or parts[1] != b"_googlecast":
        return None
    return GROUP.match(parts[0].decode("utf-8", "replace"))


def group_names(rec, ttl=None):
    """Cast group instance labels anywhere in the record sections (owner names and PTR
    targets), or only in records with the given TTL."""
    out = set()
    for rr in rec.rr + rec.auth + rec.ar:
        if ttl is not None and rr.ttl != ttl:
            continue
        lbls = [rr.rname] + ([rr.rdata.label] if rr.rtype == QTYPE.PTR else [])
        out.update(m.group(0) for m in map(group_match, lbls) if m)
    return out


# ---------------------------------------------------------------- rewrite

# `held`: groups whose goodbyes must not reach Roon under the plain name (see the docstring).

def strip_suffix(label, ttl, held):
    """DNSLabel -> (DNSLabel, changed). Only the first (instance) label is touched."""
    m = group_match(label)
    if not m:
        return label, False
    parts, name = list(label.label), m.group(0)
    plain = "Google-Cast-Group-" + m.group(1)
    new = plain
    if ttl == 0 and m.group(1) in held:
        new = plain + "-0" if name == plain else name
    parts[0] = new.encode()
    return DNSLabel(parts), new != name


def rewrite(rec, held=()):
    """Fix the Cast group names in place. Returns list of (old, new) names.
    Questions are left alone: a probe asks for the name the device wants to use."""
    changes = []
    for rr in rec.rr + rec.auth + rec.ar:
        if rr.rtype == QTYPE.OPT:                       # its "TTL" holds flags
            continue
        new, ch = strip_suffix(rr.rname, rr.ttl, held)
        if ch:
            changes.append((str(rr.rname), str(new)))
            rr.rname = new
        if rr.rtype == QTYPE.PTR:
            new, ch = strip_suffix(rr.rdata.label, rr.ttl, held)
            if ch:
                changes.append((str(rr.rdata.label), str(new)))
                rr.rdata.label = new
    return changes


def fix_name(s, ttl, held):
    def sub(m):
        if ttl == 0 and m.group(2) in held:
            return m.group(1) + (m.group(3) or "-0")
        return m.group(1)
    return GROUP_IN_NAME.sub(sub, s)


def rr_signature(rr):
    return (str(rr.rname), rr.rtype, rr.rclass, rr.ttl, rr.rdata.toZone() if hasattr(rr.rdata, "toZone") else repr(rr.rdata))


def expected_signature(rr, held):
    """What the record should look like after the rewrite, computed textually."""
    name, rtype, rclass, ttl, rdata = rr_signature(rr)
    name = fix_name(name, ttl, held)
    if rtype == QTYPE.PTR:
        rdata = fix_name(rdata, ttl, held)
    return (name, rtype, rclass, ttl, rdata)


def verify(original_bytes, rewritten_bytes, held=()):
    """Re-parse both and check that every record matches the textual expectation and
    that the header flags and the questions are the same."""
    a = DNSRecord.parse(original_bytes)
    b = DNSRecord.parse(rewritten_bytes)
    if (a.header.id, a.header.bitmap) != (b.header.id, b.header.bitmap):
        return "header differs"
    if a.questions != b.questions:
        return "questions differ"
    for sec in ("rr", "auth", "ar"):
        ra, rb = getattr(a, sec), getattr(b, sec)
        if len(ra) != len(rb):
            return f"{sec} count {len(ra)} != {len(rb)}"
        for x, y in zip(ra, rb):
            if expected_signature(x, held) != rr_signature(y):
                return f"{sec} record differs: {expected_signature(x, held)} vs {rr_signature(y)}"
    return None


# Second, independent check: the zeroconf package has its own DNS parser
# (python-zeroconf, the one Home Assistant uses). A dnslib round-trip bug would
# pass dnslib's own re-parse; it won't also pass this one. If zeroconf is
# missing or its private parser moved, nothing is rewritten.
try:
    from zeroconf import __version__ as zeroconf_version
    from zeroconf._protocol.incoming import DNSIncoming
    from zeroconf import DNSPointer, DNSService, DNSText, DNSAddress, DNSHinfo, DNSNsec
except Exception as e:                                  # noqa: BLE001
    DNSIncoming, zeroconf_version = None, None
    _zc_import_error = repr(e)


def zc_records(data):
    msg = DNSIncoming(data)
    if not msg.valid:
        raise ValueError("zeroconf: message invalid")
    recs = msg.answers()
    n = msg.num_answers + msg.num_authorities + msg.num_additionals
    n -= sum(rr.rtype == QTYPE.OPT for rr in DNSRecord.parse(data).ar)     # EDNS, not a record
    if len(recs) != n:                                  # it skips types it can't parse
        raise ValueError(f"zeroconf parsed {len(recs)} of {n} records")
    return recs


def zc_key(r, fix=lambda s, ttl: s):
    base = (type(r).__name__, fix(r.name, r.ttl), r.type, r.class_, r.unique, r.ttl)
    if isinstance(r, DNSPointer):
        return base + (fix(r.alias, r.ttl),)
    if isinstance(r, DNSService):
        return base + (r.server, r.port, r.priority, r.weight)
    if isinstance(r, DNSText):
        return base + (r.text,)
    if isinstance(r, DNSAddress):
        return base + (r.address,)
    if isinstance(r, DNSHinfo):
        return base + (r.cpu, r.os)
    if isinstance(r, DNSNsec):
        return base + (r.next_name, tuple(r.rdtypes))
    raise ValueError(f"zeroconf: unhandled record {type(r).__name__}")


def zc_verify(original_bytes, rewritten_bytes, held=()):
    def fix(s, ttl):
        return fix_name(s, ttl, held)

    if DNSIncoming is None:
        return f"zeroconf unavailable: {_zc_import_error}"
    a, b = zc_records(original_bytes), zc_records(rewritten_bytes)
    if len(a) != len(b):
        return f"zeroconf count {len(a)} != {len(b)}"
    for x, y in zip(a, b):
        if zc_key(x, fix) != zc_key(y):
            return f"zeroconf record differs: {zc_key(x, fix)} vs {zc_key(y)}"
    return None


# ---------------------------------------------------------------- packet parsing

def parse_frame(frame):
    """Ethernet frame -> (src_mac, src_ip, dst_ip, sport, dport, payload) for UDP, else None."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    off = 14
    if ethertype == 0x8100 and len(frame) >= 18:   # single VLAN tag
        ethertype = struct.unpack("!H", frame[16:18])[0]
        off = 18
    if ethertype == 0x0800:
        ihl = (frame[off] & 0x0F) * 4
        if frame[off + 9] != 17:
            return None
        src = socket.inet_ntop(socket.AF_INET, frame[off + 12:off + 16])
        dst = socket.inet_ntop(socket.AF_INET, frame[off + 16:off + 20])
        udp = off + ihl
    elif ethertype == 0x86DD:
        if frame[off + 6] != 17:            # no extension-header walk; mDNS doesn't use them
            return None
        src = socket.inet_ntop(socket.AF_INET6, frame[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, frame[off + 24:off + 40])
        udp = off + 40
    else:
        return None
    if len(frame) < udp + 8:
        return None
    sport, dport, ulen = struct.unpack("!HHH", frame[udp:udp + 6])
    mac = frame[6:12].hex(":")
    return mac, src, dst, sport, dport, frame[udp + 8:udp + ulen]


def split_ip(ip):
    """IP packet (as NFQUEUE hands it over) -> (version, header_len, src, dst, sport,
    dport, udp_payload) for a whole UDP datagram, else None (fragments, extension
    headers, anything odd: the caller passes those unchanged)."""
    if len(ip) < 28:
        return None
    v = ip[0] >> 4
    if v == 4:
        hl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        if hl < 20 or ip[9] != 17 or total > len(ip):
            return None
        if ip[6] & 0x20 or ((ip[6] & 0x1F) << 8 | ip[7]):
            return None                                 # fragment
        src = socket.inet_ntop(socket.AF_INET, ip[12:16])
        dst = socket.inet_ntop(socket.AF_INET, ip[16:20])
    elif v == 6:
        hl = 40
        if len(ip) < 48 or ip[6] != 17:
            return None
        total = 40 + struct.unpack("!H", ip[4:6])[0]
        if total > len(ip):
            return None
        src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
    else:
        return None
    sport, dport, ulen = struct.unpack("!HHH", ip[hl:hl + 6])
    if ulen < 8 or hl + ulen > total:
        return None
    return v, hl, src, dst, sport, dport, ip[hl + 8:hl + ulen]


def ones_sum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def csum(data):
    return ~ones_sum(data) & 0xFFFF


def udp_checksum(ip, v, udp_with_zero_csum):
    ulen = len(udp_with_zero_csum)
    if v == 4:
        pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, ulen)
    else:
        pseudo = ip[8:40] + struct.pack("!I", ulen) + b"\0\0\0\x11"
    return csum(pseudo + udp_with_zero_csum) or 0xFFFF


def checksum_ok(ip, v, hl, payload):
    """Is the sender's UDP checksum right? None = not used (IPv4 only)."""
    sent = ip[hl + 6:hl + 8]
    if v == 4 and sent == b"\0\0":
        return None
    udp = ip[hl:hl + 6] + b"\0\0" + payload
    return udp_checksum(ip, v, udp) == struct.unpack("!H", sent)[0]


def build_ip(ip, v, hl, payload):
    """Original IP packet + new UDP payload -> new IP packet, lengths and checksums redone."""
    ulen = 8 + len(payload)
    if hl + ulen > 0xFFFF:
        raise ValueError("rewritten packet too large")
    hdr = bytearray(ip[:hl])
    udp = bytearray(ip[hl:hl + 8])
    udp[4:6] = struct.pack("!H", ulen)
    udp[6:8] = b"\0\0"
    if v == 4:
        hdr[2:4] = struct.pack("!H", hl + ulen)
        hdr[10:12] = b"\0\0"
        hdr[10:12] = struct.pack("!H", csum(bytes(hdr)))
    else:
        hdr[4:6] = struct.pack("!H", ulen)
    udp[6:8] = struct.pack("!H", udp_checksum(ip, v, bytes(udp) + payload))
    return bytes(hdr) + bytes(udp) + payload


# ---------------------------------------------------------------- state tracking

class GroupState:
    """Per group uuid: (instance name, speaker's MAC) -> {ip, last_seen, live}.

    Speakers are told apart by MAC, because one answers over both IPv4 and IPv6.
    """

    def __init__(self):
        self.groups = {}
        self.concurrent_flagged = {}

    def make_room(self, uuid, key):
        """Forget the least recently seen entries, so made-up names can't pile up."""
        if uuid not in self.groups and len(self.groups) >= MAX_GROUPS:
            oldest = min(self.groups, key=lambda u: max(s["last_seen"] for s in self.groups[u].values()))
            del self.groups[oldest]
            self.concurrent_flagged.pop(oldest, None)
        g = self.groups.get(uuid, {})
        if key not in g and len(g) >= MAX_ENTRIES:
            del g[min(g, key=lambda k: g[k]["last_seen"])]

    def held(self, rec, mac):
        """Groups in this packet that say goodbye, but not all of whose announcements it
        takes back: another name, or the same name from another speaker, is still live."""
        now, out = time.monotonic(), set()
        for name in group_names(rec, ttl=0):
            uuid = GROUP.match(name).group(1)
            if any(k != (name, mac) and s["live"] and now - s["last_seen"] < LIVE_WINDOW
                   for k, s in self.groups.get(uuid, {}).items()):
                out.add(uuid)
        return out

    def observe(self, uuid, name, mac, ip, ttl):
        now = time.monotonic()
        key = (name, mac)
        prev = self.groups.get(uuid, {}).get(key)
        if ttl == 0:                            # a goodbye for an unknown name leaves no trace
            if prev and prev["live"]:
                log("goodbye", group=uuid[:8], name=short(name), src=ip)
            if prev:
                prev["live"] = False
                prev["last_seen"] = now
            return
        self.make_room(uuid, key)
        g = self.groups.setdefault(uuid, {})
        if prev is None or not prev["live"] or now - prev["last_seen"] > LIVE_WINDOW:
            others = [f"{short(n)}@{s['ip']}" for (n, m), s in g.items()
                      if (n, m) != key and s["live"] and now - s["last_seen"] < LIVE_WINDOW]
            log("name_seen", group=uuid[:8], name=short(name), src=ip,
                other_live=",".join(others) or "-")
        if ":" in ip and prev:
            ip = prev["ip"]                     # keep showing the speaker's IPv4
        g[key] = {"ip": ip, "last_seen": now, "live": True}

        # Worth knowing: is the group announced by two speakers or names at once?
        live = {k: s for k, s in g.items()
                if s["live"] and now - s["last_seen"] < CONCURRENT_WINDOW}
        if len(live) > 1:
            if now - self.concurrent_flagged.get(uuid, -LIVE_WINDOW) >= LIVE_WINDOW:
                self.concurrent_flagged[uuid] = now
                log("concurrent", group=uuid[:8],
                    names=",".join(f"{short(n)}@{s['ip']}" for (n, _), s in sorted(live.items())))


def short(name):
    m = re.match(r"Google-Cast-Group-([0-9a-f]{32})(-\d+)?", name)
    return (m.group(1)[:8] + (m.group(2) or "")) if m else name


# ---------------------------------------------------------------- per-packet logic

def handle(payload, mac, src, dst, dport, state, rl, mode="log"):
    """Observe one mDNS packet. Returns the rewritten payload when mode is
    "rewrite" and both checks pass, else None (= deliver the original).

    Queries are rewritten too: a probe carries the names a device is about to
    claim (authority section) and a query can list known answers. Roon
    seems to learn names from those too."""
    if len(payload) > MAX_PAYLOAD or len(payload) < 12 or sum(struct.unpack("!4H", payload[4:12])) > MAX_RECORDS:
        return None
    try:
        rec = DNSRecord.parse(payload)
    except Exception as e:
        if MARKER in payload:
            note(rl, ("parse_fail", src), "parse_fail", payload, src, mac,
                 size=len(payload), problem=repr(e)[:120])
        return None

    if UNKNOWN_FORM.search(payload):
        note(rl, ("unknown", src), "unknown_name", payload, src, mac, effect="not_changed")
    if rec.header.qr != 1:
        names = group_names(rec)
        if names:
            kind = "probe" if rec.auth else "known_answers" if rec.rr else "other"
            note(rl, ("query", tuple(sorted(names)), src, kind), "query_names", payload, src, mac,
                 names=",".join(sorted(short(n) for n in names)), kind=kind)
        return finish(rec, payload, mac, src, dst, dport, state, rl, mode, "q")

    # Track every Cast group announced in this answer.
    for rr in rec.rr + rec.auth + rec.ar:
        if rr.rtype in (QTYPE.SRV, QTYPE.TXT, QTYPE.PTR):
            for lbl in [rr.rname] + ([rr.rdata.label] if rr.rtype == QTYPE.PTR else []):
                m = group_match(lbl)
                if m:
                    state.observe(m.group(1), m.group(0), mac, src, rr.ttl)
    return finish(rec, payload, mac, src, dst, dport, state, rl, mode, "")


def finish(rec, payload, mac, src, dst, dport, state, rl, mode, tag):
    """Rewrite, verify, log (rate-limited); return the payload to deliver or None."""
    held = state.held(rec, mac)
    if held:
        note(rl, ("held", tuple(sorted(held)), src), "goodbye_held", payload, src, mac,
             groups=",".join(sorted(u[:8] for u in held)))
    changes = rewrite(rec, held)
    if not changes:
        return None
    try:
        out = bytes(rec.pack())                         # pack() gives a bytearray
        problem = verify(payload, out, held) or zc_verify(payload, out, held)
    except Exception as e:
        problem = f"pack/parse error: {e!r}"
        out = b""
    if dst.startswith("224.") or dst.startswith("ff02"):
        dkind = "mcast"
    else:
        dkind = f"ucast:{dport}"
    applied = mode == "rewrite" and problem is None
    event = "verify_fail" if problem else ("rewrite" if applied else "would_rewrite")

    names = sorted({f"{short(o)}->{short(n)}" for o, n in changes})
    key = (tuple(names), src, dkind, problem is None, tag)
    ok, seen = allowed(rl, key)
    if ok:
        log(event + ("_query" if tag else ""), names=",".join(names), src=src, dst=dkind, records=len(changes),
            size=f"{len(payload)}->{len(out)}", seen=seen,
            **({"problem": problem[:300]} if problem else {}))
        if problem:
            save_packet("verify_fail", src, mac, payload)
    return out if applied else None


def process_ip(ip, mac, state, rl, mode):
    """Whole IP packet in, packet to deliver out (None = deliver the original)."""
    if MARKER not in ip:
        return None
    parts = split_ip(ip)
    if not parts:
        return None
    v, hl, src, dst, sport, dport, payload = parts
    if sport != MDNS_PORT:
        return None
    if checksum_ok(ip, v, hl, payload) is False:
        return None                                     # for the kernel to drop; a rewrite would repair it
    out = handle(payload, mac, src, dst, dport, state, rl, mode)
    if out is None:
        return None
    return build_ip(ip, v, hl, out)


# ---------------------------------------------------------------- netfilter queue

def sd_notify(msg):
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(addr)
            s.sendall(msg.encode())
    except OSError:
        pass


class Watchdog(threading.Thread):
    """Heartbeat for systemd (WatchdogSec). Withheld while one packet has been in
    processing for longer than STALL seconds, so a hung callback gets the process
    restarted. The library releases the GIL while it waits for packets, so an idle
    queue still beats."""

    STALL = 5.0
    INTERVAL = 5.0

    def __init__(self):
        super().__init__(daemon=True)
        self.busy_since = None
        self.reported = False

    def run(self):
        while True:
            time.sleep(self.INTERVAL)
            b = self.busy_since
            if b is None:
                self.reported = False
            if b is not None and time.monotonic() - b > self.STALL:
                if not self.reported:
                    self.reported = True
                    log("stalled", seconds=f"{time.monotonic() - b:.0f}")
                continue
            sd_notify("WATCHDOG=1")


class Budget:
    """Limits the work done per second, so crafted packets can't hold up all mDNS."""

    def __init__(self):
        self.second, self.used, self.logged = 0, 0.0, -REWRITE_LOG_INTERVAL

    def left(self, now):
        if int(now) != self.second:
            self.second, self.used = int(now), 0.0
        if self.used < BUDGET:
            return True
        if now - self.logged >= REWRITE_LOG_INTERVAL:
            self.logged = now
            log("overloaded", effect="some packets pass unparsed")
        return False


class RuleKeeper(threading.Thread):
    """Loads the nft rule, and loads it again when something removed it: reloading
    nftables flushes all tables, and the service would silently do nothing."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.path = path

    @staticmethod
    def nft(*args):
        return subprocess.run(["nft", *args], capture_output=True, text=True, timeout=20)

    def load(self):
        res = self.nft("-f", self.path)
        return res.stderr.strip()[:200] if res.returncode else None

    def run(self):
        while True:
            time.sleep(RULE_CHECK_INTERVAL)
            try:
                if "queue" in self.nft("list", "chain", "inet", "roon_cast_mdns", "input").stdout:
                    continue
                problem = self.load()
            except (OSError, subprocess.SubprocessError) as e:
                problem = repr(e)[:200]
            log("rule_failed" if problem else "rule_restored", **({"problem": problem} if problem else {}))


def run_queue(mode, rules):
    try:
        from netfilterqueue import NetfilterQueue
    except ImportError as e:
        missing("netfilterqueue", e)
    if DNSIncoming is None:                             # rather than run and do nothing
        missing("zeroconf", _zc_import_error)
    state, rl = GroupState(), {}
    wd = Watchdog()
    err = {"last": -60.0}
    budget = Budget()

    def callback(pkt):
        wd.busy_since = time.monotonic()
        try:
            ip = pkt.get_payload()
            if MARKER not in ip or not budget.left(wd.busy_since):
                return
            hw = pkt.get_hw()
            mac = hw[:6].hex(":") if hw else "?"
            new = process_ip(ip, mac, state, rl, mode)
            if new is not None:
                pkt.set_payload(new)
        except Exception as e:                          # noqa: BLE001
            now = time.monotonic()
            if now - err["last"] > 60:
                err["last"] = now
                log("error", problem=repr(e)[:200])
        finally:
            budget.used += time.monotonic() - wd.busy_since
            wd.busy_since = None
            pkt.accept()                                # original, or the rewritten copy

    q = NetfilterQueue()
    q.bind(NFQUEUE_NUM, callback, max_len=512)
    keeper = RuleKeeper(rules)                          # only now: the queue has a reader
    problem = keeper.load()
    if problem:
        sys.exit(f"nft: {problem}")
    keeper.start()
    wd.start()
    log("start", version=VERSION, mode=mode, queue=NFQUEUE_NUM, dnslib=dnslib_version, zeroconf=zeroconf_version)
    sd_notify("READY=1")
    try:
        q.run()
    finally:
        q.unbind()


# ---------------------------------------------------------------- log mode: sniff

def run_sniff(iface):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        sock.bind((iface, 0))
    except OSError as e:
        sys.exit(f"{iface}: {e.strerror}. \"ip -br addr\" lists the network interfaces.")
    log("start", version=VERSION, mode="log", iface=iface)

    state = GroupState()
    rl = {}
    while True:
        frame, addr = sock.recvfrom(65535)
        if addr[2] == PACKET_OUTGOING:
            continue
        try:
            p = parse_frame(frame)
            if p and p[3] == MDNS_PORT:
                mac, src, dst, _, dport, payload = p
                handle(payload, mac, src, dst, dport, state, rl, "log")
        except Exception as e:                          # noqa: BLE001
            log("error", problem=repr(e)[:200])


# ---------------------------------------------------------------- offline self-test

def selftest(path):
    """A packet file (jsonl: v, mac, ip hex) through the rewrite pipeline.
    Checks: rewritten packets have valid IPv4 header and UDP checksums and keep their
    record count; the checksum code reproduces the senders' own checksums; and where
    a line has "want" (the UDP payload to expect, as made by tests/make_packets.py),
    exactly that comes out."""
    global _quiet
    _quiet = True
    state, rl = GroupState(), {}
    stats = {"packets": 0, "rewritten": 0, "unchanged": 0, "orig_csum_ok": 0,
             "orig_csum_bad": 0, "orig_csum_none": 0}
    failures = []
    for n, line in enumerate(open(path)):
        d = json.loads(line)
        ip = bytes.fromhex(d["ip"])
        stats["packets"] += 1
        parts = split_ip(ip)
        if parts:                                       # our checksum vs the sender's
            ok = checksum_ok(ip, parts[0], parts[1], parts[6])
            stats[{None: "orig_csum_none", True: "orig_csum_ok", False: "orig_csum_bad"}[ok]] += 1
        try:
            new = process_ip(ip, d["mac"], state, rl, "rewrite")
        except Exception as e:                          # noqa: BLE001
            failures.append(f"#{n}: exception {e!r}")
            continue
        if "want" in d and split_ip(new or ip)[6].hex() != d["want"]:
            failures.append(f"#{n}: not the expected packet")
        if new is None:
            stats["unchanged"] += 1
            continue
        stats["rewritten"] += 1
        v, hl, src, dst, sport, dport, payload = split_ip(new)
        if v == 4 and ones_sum(new[:hl]) != 0xFFFF:
            failures.append(f"#{n}: IPv4 header checksum")
        if ones_sum((new[12:20] + struct.pack("!BBH", 0, 17, 8 + len(payload)) if v == 4 else
                     new[8:40] + struct.pack("!I", 8 + len(payload)) + b"\0\0\0\x11")
                    + new[hl:hl + 8 + len(payload)]) != 0xFFFF:
            failures.append(f"#{n}: UDP checksum")
        recs = zc_records(payload)
        if len(recs) != len(zc_records(split_ip(ip)[6])):
            failures.append(f"#{n}: record count changed")
    _quiet = False
    print(json.dumps(stats))
    for f in failures:
        print("FAIL", f)
    print("OK" if not failures and stats["orig_csum_bad"] == 0 else "FAILED")
    return 0 if not failures and stats["orig_csum_bad"] == 0 else 1


def main():
    global _log_file, _pkt_file
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["log", "passthrough", "rewrite"], default="log")
    ap.add_argument("--iface", help="network interface to listen on (log mode)")
    ap.add_argument("--log-dir", metavar="DIR", help="also write events.log and packets.log here;"
                    " packets.log holds raw packets that could not be handled")
    ap.add_argument("--rules", metavar="FILE", help="nft rules to load and keep loaded"
                    " (passthrough and rewrite)")
    ap.add_argument("--selftest", metavar="FILE", help="offline test over a packet file")
    args = ap.parse_args()

    if args.selftest:
        if DNSIncoming is None:
            missing("zeroconf", _zc_import_error)
        sys.exit(selftest(args.selftest))
    if args.mode == "log" and not args.iface:
        ap.error("log mode needs --iface")
    if args.mode != "log" and not args.rules:
        ap.error("passthrough and rewrite need --rules")
    if args.log_dir:
        _log_file = CappedFile(os.path.join(args.log_dir, "events.log"))
        _pkt_file = CappedFile(os.path.join(args.log_dir, "packets.log"))
    if args.mode == "log":
        run_sniff(args.iface)
    else:
        run_queue(args.mode, args.rules)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
