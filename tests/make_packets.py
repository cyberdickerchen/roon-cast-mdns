#!/usr/bin/env python3
"""Write synthetic mDNS packets for the tests (made-up devices and addresses).

Each line has the packet and "want", the UDP payload that must come out in rewrite
mode. It is built from the name it should contain, without using the rewrite code.
The order matters: what happens to a goodbye depends on what was announced before.

Usage: make_packets.py > packets.jsonl
"""

import json
import os
import socket
import struct
import sys

from dnslib import A, AAAA, EDNS0, DNSHeader, DNSLabel, DNSQuestion, DNSRecord, PTR, QTYPE, RR, SRV, TXT

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cast_mdns_fix import build_ip  # noqa: E402

CAST = "_googlecast._tcp.local"
UUID = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"
THIRD = "00112233445566778899aabbccddeeff"
FOURTH = "ffeeddccbbaa99887766554433221100"
SPEAKERS = {1: "192.0.2.11", 2: "192.0.2.12"}
CLASS_FLUSH = 0x8001


def ip_packet(v, host, payload):
    udp = struct.pack("!HHHH", 5353, 5353, 0, 0)
    if v == 4:
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 0, 0x4000, 255, 17, 0,
                           socket.inet_aton(SPEAKERS[host]), socket.inet_aton("224.0.0.251"))
    else:
        head = struct.pack("!IHBB16s16s", 0x60000000, 0, 17, 255,
                           socket.inet_pton(socket.AF_INET6, f"2001:db8::{host}"),
                           socket.inet_pton(socket.AF_INET6, "ff02::fb"))
    return build_ip(head + udp, v, len(head), payload)


def emit(host, rec, want=None):
    payload = bytes(rec.pack())
    for v in (4, 6):
        print(json.dumps({"v": v, "mac": f"02:00:00:00:00:{host:02x}", "want": bytes((want or rec).pack()).hex(),
                          "ip": ip_packet(v, host, payload).hex()}))


def service(instance, host, port, ttl=120):
    name, target = f"{instance}.{CAST}", f"speaker{host}.local"
    return [
        RR(CAST, QTYPE.PTR, rdata=PTR(name), ttl=ttl),
        RR(name, QTYPE.SRV, CLASS_FLUSH, ttl, SRV(0, 0, port, target)),
        RR(name, QTYPE.TXT, CLASS_FLUSH, ttl, TXT([b"id=1", b"fn=Kitchen", b"md=Group"])),
    ], [
        RR(target, QTYPE.A, CLASS_FLUSH, ttl, A(SPEAKERS[host])),
        RR(target, QTYPE.AAAA, CLASS_FLUSH, ttl, AAAA(f"2001:db8::{host}")),
    ]


def response(*args, **kw):
    return combined(service(*args, **kw))


def combined(*services):
    rec = DNSRecord(DNSHeader(id=0, qr=1, aa=1))
    for rr, _ in services:
        rec.add_answer(*rr)
    for _, ar in services:
        rec.add_ar(*ar)
    return rec


def known_answer(name, edns=False):
    rec = DNSRecord(DNSHeader(id=0, qr=0), questions=[DNSQuestion(CAST, QTYPE.PTR)])
    rec.add_answer(RR(CAST, QTYPE.PTR, rdata=PTR(f"{name}.{CAST}"), ttl=60))
    if edns:
        rec.add_ar(EDNS0(udp_len=1440))
    return rec


def probe(asked, claimed, host):
    rec = DNSRecord(DNSHeader(id=0, qr=0), questions=[DNSQuestion(f"{asked}.{CAST}", QTYPE.ANY)])
    rec.add_auth(service(claimed, host, 32000)[0][1])
    return rec


def main():
    for uuid in (UUID, OTHER):
        name = f"Google-Cast-Group-{uuid}"
        for suffix, host in (("", 1), ("-1", 2), ("-2", 1), ("-17", 2)):
            old = name + suffix
            emit(host, response(old, host, 32000), response(name, host, 32000))
            # The only name in use says goodbye: Roon should hear that
            emit(host, response(old, host, 32000, ttl=0), response(name, host, 32000, ttl=0))
            for edns in (False, True):
                emit(host, known_answer(old, edns), known_answer(name, edns))
            emit(host, probe(old, old, host), probe(old, name, host))

    # A second speaker takes the name with a suffix and gives it up again, while
    # the first one still has the plain name: that goodbye must not be rewritten.
    name = f"Google-Cast-Group-{THIRD}"
    emit(1, response(name, 1, 32000))
    emit(2, response(name + "-1", 2, 32000), response(name, 2, 32000))
    emit(2, response(name + "-1", 2, 32000, ttl=0))
    emit(1, response(name, 1, 32000, ttl=0))

    # The other way round: the plain name goes, the suffixed one stays. Roon knows
    # the group by the plain name, so it must not hear this goodbye under it.
    name = f"Google-Cast-Group-{FOURTH}"
    emit(1, response(name, 1, 32000))
    emit(2, response(name + "-1", 2, 32000), response(name, 2, 32000))
    emit(1, response(name, 1, 32000, ttl=0), response(name + "-0", 1, 32000, ttl=0))
    emit(2, response(name + "-1", 2, 32000, ttl=0), response(name, 2, 32000, ttl=0))
    # Both in one packet: a speaker renames itself
    for old, new in ((name, name + "-1"), (name + "-1", name + "-2")):
        gone = name + "-0" if old == name else old
        emit(1, combined(service(old, 1, 32000, ttl=0), service(new, 1, 32000)),
             combined(service(gone, 1, 32000, ttl=0), service(name, 1, 32000)))

    # Never to be touched: speakers, near misses, another service
    for name in ("Google-Home-" + UUID, "Google-Home-" + UUID + "-1", "Google-Cast-Group-1234-1",
                 f"Google-Cast-Group-{UUID}-x"):
        emit(1, response(name, 1, 8009))
    other = DNSRecord(DNSHeader(id=0, qr=1, aa=1))
    label = DNSLabel([b"Office printer-1", b"_ipp", b"_tcp", b"local"])
    other.add_answer(RR("_ipp._tcp.local", QTYPE.PTR, rdata=PTR(label), ttl=60))
    emit(2, other)


if __name__ == "__main__":
    main()
