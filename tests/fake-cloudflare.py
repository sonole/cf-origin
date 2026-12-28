#!/usr/bin/env python3
"""Stands in for Cloudflare's API in the tests. State lives in /tmp/cfapi/state.json, every changing call is
written to /tmp/cfapi/calls. Certificates are signed with the test CA in /tmp (ca.pem, ca.key)."""
import json, os, subprocess, sys, tempfile, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

DIR = "/tmp/cfapi"
os.makedirs(DIR, exist_ok=True)
STATE = DIR + "/state.json"
if not os.path.exists(STATE):
    json.dump({"ssl": "flexible", "always_use_https": "off", "min_tls_version": "1.0", "tls_1_3": "off",
               "automatic_https_rewrites": "on", "tls_client_auth": "off",
               "security_header": {"strict_transport_security": {"enabled": False, "max_age": 0}},
               "dnssec": "disabled"}, open(STATE, "w"))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, result=None, errors=None):
        body = json.dumps({"success": errors is None, "errors": errors or [], "result": result}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self, method):
        auth = self.headers.get("Authorization", "")
        if auth not in ("Bearer good-token-0123456789", "Bearer readonly-token-0123456789"):
            return self.send(401, errors=[{"code": 1000, "message": "Invalid API Token"}])
        readonly = "readonly" in auth
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        u = urllib.parse.urlparse(self.path)
        path, q = u.path, urllib.parse.parse_qs(u.query)
        st = json.load(open(STATE))
        if method != "GET":
            open(DIR + "/calls", "a").write("%s %s %s\n" % (method, path, json.dumps(body.get("value", body.get("status", "")))))
            if readonly:
                return self.send(403, errors=[{"code": 9109, "message": "Unauthorized to access requested resource"}])
        if path == "/user/tokens/verify":
            return self.send(200, {"id": "t1", "status": "active"})
        if path == "/zones":
            name = q.get("name", [""])[0]
            return self.send(200, [{"id": "z1", "name": name, "status": "active"}] if name == "shop.example" else [])
        if path == "/zones/z1/dns_records":
            recs = [{"name": "shop.example", "type": "A", "content": "173.245.48.10", "proxied": True},
                    {"name": "mail.shop.example", "type": "A", "content": "203.0.113.5", "proxied": False},
                    {"name": "old.shop.example", "type": "A", "content": "203.0.113.5", "proxied": False}]
            return self.send(200, recs if q.get("page", ["1"])[0] == "1" else [])
        if path == "/zones/z1/dnssec":
            if method == "PATCH":
                st["dnssec"] = "pending" if body.get("status") == "active" else "disabled"
                json.dump(st, open(STATE, "w"))
            ds = "shop.example. 3600 IN DS 2371 13 2 0123ABCD" if st["dnssec"] != "disabled" else ""
            return self.send(200, {"status": st["dnssec"], "ds": ds})
        if path.startswith("/zones/z1/settings/"):
            sid = path.rsplit("/", 1)[1]
            if sid not in st:
                return self.send(404, errors=[{"code": 1001, "message": "unknown setting"}])
            if method == "PATCH":
                st[sid] = body["value"]
                json.dump(st, open(STATE, "w"))
            return self.send(200, {"id": sid, "value": st[sid]})
        if path.startswith("/zones/z1/firewall/access_rules/rules"):
            if os.path.exists(DIR + "/no-firewall"):
                return self.send(403, errors=[{"code": 10000, "message": "Authentication error"}])
            rules = st.setdefault("rules", [])
            if method == "POST":
                v = body["configuration"]["value"]
                if (":" in v) != (body["configuration"]["target"] == "ip6"):
                    return self.send(400, errors=[{"code": 10009, "message": "wrong target for this address"}])
                if any(r["configuration"]["value"] == v for r in rules):
                    return self.send(400, errors=[{"code": 10009, "message": "firewallaccessrules.api.duplicate_of_existing"}])
                st["seq"] = st.get("seq", 0) + 1
                rule = {"id": "r%d" % st["seq"], "mode": body["mode"], "notes": body.get("notes", ""), "configuration": body["configuration"]}
                rules.append(rule)
                json.dump(st, open(STATE, "w"))
                return self.send(200, rule)
            if method == "DELETE":
                rid = path.rsplit("/", 1)[1]
                st["rules"] = [r for r in rules if r["id"] != rid]
                json.dump(st, open(STATE, "w"))
                return self.send(200, {"id": rid})
            note = q.get("notes", [""])[0].lower()
            hit = [r for r in rules if note in r["notes"].lower()]
            per, page = int(q.get("per_page", ["20"])[0]), int(q.get("page", ["1"])[0])
            return self.send(200, hit[(page - 1) * per:page * per])
        if path.startswith("/zones/z1/origin_tls_client_auth"):
            certs = st.setdefault("zcerts", {})
            def show():  # what "Cloudflare's edge" presents: the newest certificate, once zone-level AOP is on
                if st.get("zaop") and certs and not os.path.exists(DIR + "/zone-stuck"):
                    cid = sorted(certs, key=lambda c: int(c[2:]))[-1]
                    open("/tmp/edge-client.pem", "w").write(certs[cid]["certificate"])
                    open("/tmp/edge-client.key", "w").write(certs[cid]["private_key"])
                    subprocess.run(["nginx", "-s", "reload"], capture_output=True)
            if path.endswith("/settings"):
                if method == "PUT":
                    st["zaop"] = bool(body.get("enabled"))
                    json.dump(st, open(STATE, "w"))
                    show()
                return self.send(200, {"enabled": bool(st.get("zaop"))})
            if method == "POST":
                if "BEGIN CERTIFICATE" not in body.get("certificate", "") or "PRIVATE KEY" not in body.get("private_key", ""):
                    return self.send(400, errors=[{"code": 1405, "message": "missing leaf certificate"}])
                st["seq"] = st.get("seq", 0) + 1
                cid = "zc%d" % st["seq"]
                certs[cid] = {"certificate": body["certificate"], "private_key": body["private_key"], "polls": 0}
                json.dump(st, open(STATE, "w"))
                show()
                return self.send(200, {"id": cid, "status": "pending_deployment"})
            cid = path.rsplit("/", 1)[1]
            if cid not in certs:
                return self.send(404, errors=[{"code": 1406, "message": "certificate not found"}])
            if method == "DELETE":
                del certs[cid]
                json.dump(st, open(STATE, "w"))
                return self.send(200, {"id": cid, "status": "pending_deletion"})
            certs[cid]["polls"] += 1
            json.dump(st, open(STATE, "w"))
            return self.send(200, {"id": cid, "status": "active" if certs[cid]["polls"] > 1 else "pending_deployment"})
        if path == "/certificates" and method == "POST":
            if os.path.exists(DIR + "/no-certs"):
                return self.send(400, errors=[{"code": 1010, "message": "certificate quota reached"}])
            with tempfile.TemporaryDirectory() as d:
                open(d + "/req.csr", "w").write(body["csr"])
                open(d + "/ext", "w").write("subjectAltName=" + ",".join("DNS:" + h for h in body["hostnames"]))
                r = subprocess.run(["openssl", "x509", "-req", "-in", d + "/req.csr", "-CA", "/tmp/ca.pem", "-CAkey", "/tmp/ca.key",
                                    "-CAcreateserial", "-out", d + "/out.pem", "-days", str(body.get("requested_validity", 5475)),
                                    "-extfile", d + "/ext"], capture_output=True)
                if r.returncode != 0:
                    return self.send(400, errors=[{"code": 1011, "message": "bad csr"}])
                return self.send(200, {"id": "c1", "certificate": open(d + "/out.pem").read(), "hostnames": body["hostnames"]})
        return self.send(404, errors=[{"code": 7003, "message": "no route for " + path}])

    def do_GET(self):
        self.handle_any("GET")

    def do_PATCH(self):
        self.handle_any("PATCH")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_DELETE(self):
        self.handle_any("DELETE")


HTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8098), H).serve_forever()
