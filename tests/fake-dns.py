#!/usr/bin/env python3
"""Stands in for a DNS resolver in the tests (UDP only). Records come from /tmp/dns.json:
{"shop.example": {"NS": ["a.ns.cloudflare.com"], "MX": ["mail.shop.example"], "TXT": ["v=spf1 mx -all"], "DS": ["2371 13 2 ABCD"]}}"""
import json, socket, struct, sys

TYPES = {1: "A", 2: "NS", 15: "MX", 16: "TXT", 28: "AAAA", 43: "DS"}


def name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.rstrip(".").split(".")) + b"\0"


def rdata(t, v):
    if t == "A":
        return socket.inet_aton(v)
    if t == "NS":
        return name(v)
    if t == "MX":
        return struct.pack(">H", 10) + name(v)
    if t == "TXT":
        b = v.encode()
        return b"".join(bytes([len(b[i:i + 255])]) + b[i:i + 255] for i in range(0, len(b), 255))
    if t == "DS":
        tag, alg, dt, digest = v.split()
        return struct.pack(">HBB", int(tag), int(alg), int(dt)) + bytes.fromhex(digest)
    return b""


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8053))
while True:
    q, addr = s.recvfrom(4096)
    try:
        table = json.load(open("/tmp/dns.json"))
        off, labels = 12, []
        while q[off]:
            labels.append(q[off + 1:off + 1 + q[off]].decode())
            off += 1 + q[off]
        qtype = struct.unpack(">H", q[off + 1:off + 3])[0]
        question = q[12:off + 5]
        entry = table.get(".".join(labels).lower(), {})
        # "FAIL": ["DS"] makes the resolver fail on that type, the way some do; asked as an authority (no recursion) it answers
        if TYPES.get(qtype, "") in entry.get("FAIL", []) and q[2] & 1:
            s.sendto(q[:2] + struct.pack(">HHHHH", 0x8182, 1, 0, 0, 0) + question, addr)
            continue
        answers = entry.get(TYPES.get(qtype, ""), [])
        body = b""
        for a in answers:
            rd = rdata(TYPES[qtype], a)
            body += b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(rd)) + rd
        s.sendto(q[:2] + struct.pack(">HHHHH", 0x8180, 1, len(answers), 0, 0) + question + body, addr)
    except Exception:
        pass
