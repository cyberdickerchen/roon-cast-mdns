#!/usr/bin/env python3
"""End-to-end test in two throwaway network namespaces.

    mdns-a (sender) ──veth── mdns-b (nft queue rule + cast_mdns_fix.py + receiver)

Replays the UDP payloads of prepared mDNS packets from port 5353 to a socket in
mdns-b, over IPv4 and IPv6, through the real nft rule and NFQUEUE. Live traffic
is not touched: the namespaces have their own stack, firewall and queues.

Checks: every packet arrives (the kernel drops a bad UDP checksum before the
socket sees it) and is byte for byte what the packet file wants in rewrite mode,
or the original in the other modes. In rewrite mode the nft rules are flushed
first, as "systemctl reload nftables" does, to see them come back. Needs root.
Usage: test_netns.py PACKETS.jsonl [rewrite|passthrough|bypass]
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(HERE, "roon-cast-mdns.nft")
sys.path.insert(0, HERE)
import cast_mdns_fix as c                               # noqa: E402

A4, B4, A6, B6 = "10.99.0.1", "10.99.0.2", "fd00:99::1", "fd00:99::2"


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def ns(name, *cmd, check=True):
    return sh("ip", "netns", "exec", name, *cmd, check=check)


def teardown():
    for n in ("mdns-a", "mdns-b"):
        sh("ip", "netns", "del", n, check=False)


def setup():
    teardown()
    sh("ip", "netns", "add", "mdns-a")
    sh("ip", "netns", "add", "mdns-b")
    sh("ip", "link", "add", "mdtest-a", "type", "veth", "peer", "name", "mdtest-b")
    sh("ip", "link", "set", "mdtest-a", "netns", "mdns-a")
    sh("ip", "link", "set", "mdtest-b", "netns", "mdns-b")
    for n, dev, a4, a6 in (("mdns-a", "mdtest-a", A4, A6), ("mdns-b", "mdtest-b", B4, B6)):
        ns(n, "ip", "link", "set", "lo", "up")
        ns(n, "ip", "addr", "add", a4 + "/24", "dev", dev)
        ns(n, "ip", "-6", "addr", "add", a6 + "/64", "dev", dev, "nodad")
        ns(n, "ip", "link", "set", dev, "up")


def load(path):
    out = []
    for line in open(path):
        d = json.loads(line)
        ip = bytes.fromhex(d["ip"])
        p = c.split_ip(ip)
        if p:
            out.append((d["v"], p[6], bytes.fromhex(d["want"])))
    return out


def role_receiver(outfile, n_expected):
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s4.bind((B4, 5353))
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.bind((B6, 5353))
    import selectors
    sel = selectors.DefaultSelector()
    sel.register(s4, selectors.EVENT_READ, 4)
    sel.register(s6, selectors.EVENT_READ, 6)
    got = []
    print("ready", flush=True)
    while len(got) < n_expected:
        ev = sel.select(timeout=5)
        if not ev:
            break
        for key, _ in ev:
            data, _addr = key.fileobj.recvfrom(65535)
            got.append({"v": key.data, "hex": data.hex()})
    json.dump(got, open(outfile, "w"))


def role_sender(path):
    pk = load(path)
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s4.bind((A4, 5353))
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.bind((A6, 5353))
    for v, payload, _ in pk:
        if v == 4:
            s4.sendto(payload, (B4, 5353))
        else:
            s6.sendto(payload, (B6, 5353))
        time.sleep(0.002)


def main():
    if sys.argv[1] == "--receiver":
        return role_receiver(sys.argv[2], int(sys.argv[3]))
    if sys.argv[1] == "--sender":
        return role_sender(sys.argv[2])

    capture = os.path.abspath(sys.argv[1])
    mode = sys.argv[2] if len(sys.argv) > 2 else "rewrite"
    packets = load(capture)
    tmp = tempfile.TemporaryDirectory()
    outfile = os.path.join(tmp.name, "received.json")
    me = os.path.abspath(__file__)
    procs = []
    try:
        setup()
        # mode "bypass": rule loaded, no process on the queue -> must pass unchanged
        fixer_cmd = (["sleep", "120"] if mode == "bypass" else
                     [sys.executable, "-c", "import cast_mdns_fix as c; c.RULE_CHECK_INTERVAL = 1; c.main()",
                      "--mode", mode, "--rules", RULES])
        if mode == "bypass":
            ns("mdns-b", "nft", "-f", RULES)
        fixer = subprocess.Popen(["ip", "netns", "exec", "mdns-b", *fixer_cmd],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                 env={**os.environ, "PYTHONPATH": HERE})
        procs.append(fixer)
        if mode != "bypass" and "start" not in fixer.stdout.readline():
            raise SystemExit("fixer did not start")
        if mode == "rewrite":
            for flush in (("ruleset",), ("table", "inet", "roon_cast_mdns")):
                ns("mdns-b", "nft", "flush", *flush)
                if "rule_restored" not in fixer.stdout.readline():
                    raise SystemExit(f"rules were not restored after flush {flush[0]}")
        recv = subprocess.Popen(["ip", "netns", "exec", "mdns-b", sys.executable, me,
                                 "--receiver", outfile, str(len(packets))],
                                stdout=subprocess.PIPE, text=True)
        procs.append(recv)
        recv.stdout.readline()
        ns("mdns-a", sys.executable, me, "--sender", capture)
        recv.wait(timeout=60)
        got = json.load(open(outfile))
    finally:
        for p in procs:
            p.kill()
        fixer_log = procs[0].stdout.read() if procs else ""
        teardown()

    fails = []
    if len(got) != len(packets):
        fails.append(f"sent {len(packets)}, received {len(got)}")
    rewritten = identical = 0
    # Two sockets: IPv4 and IPv6 can interleave differently after the queue,
    # so compare each family in its own order.
    pairs = []
    for fam in (4, 6):
        s_f = [(i, p, want) for i, (v, p, want) in enumerate(packets) if v == fam]
        g_f = [g for g in got if g["v"] == fam]
        if len(s_f) != len(g_f):
            fails.append(f"IPv{fam}: sent {len(s_f)}, received {len(g_f)}")
        pairs += [(i, fam, p, want, g) for (i, p, want), g in zip(s_f, g_f)]
    for i, v, sent, want, g in pairs:
        rcv = bytes.fromhex(g["hex"])
        exp = want if mode == "rewrite" else sent
        if rcv != exp:
            fails.append(f"#{i} v{v}: received {len(rcv)} bytes, expected {len(exp)} "
                         f"({'rewrite' if exp != sent else 'unchanged'})")
            continue
        if rcv != sent:
            rewritten += 1
        else:
            identical += 1
    print(json.dumps({"mode": mode, "sent": len(packets), "received": len(got),
                      "rewritten": rewritten, "identical": identical}))
    for line in fixer_log.splitlines():
        if any(w in line for w in ("verify_fail", "error", "stalled")):
            fails.append("fixer: " + line)
    for f in fails[:20]:
        print("FAIL", f)
    print("OK" if not fails else "FAILED")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main() or 0)
