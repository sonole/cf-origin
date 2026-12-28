#!/usr/bin/env python3
"""Stands in for Cloudflare's edge in the Apache tests: HTTPS on 127.0.0.1:8443, every request passed on to
the origin on 127.0.0.1:443 under the name in the Host header. While /tmp/edge-with exists it shows the client
certificate in /tmp/edge-both.pem, as Cloudflare does with Authenticated Origin Pulls on. An origin that ends
the TLS connection gets what Cloudflare answers then: 525."""
import http.server, os, socket, ssl, sys


class Edge(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "localhost").split(":")[0]
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        if os.path.exists("/tmp/edge-with"):
            ctx.load_cert_chain("/tmp/edge-both.pem")
        try:
            raw = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 443), 10), server_hostname=host)
            raw.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (self.path, host)).encode())
            data = b""
            while True:
                chunk = raw.recv(65536)
                if not chunk:
                    break
                data += chunk
            raw.close()
            status = int(data.split(b" ", 2)[1])
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
        except (ssl.SSLError, OSError, ValueError, IndexError):
            status, body = 525, b"error code: 525\n"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), Edge)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
