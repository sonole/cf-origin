package lock

import "testing"

// The form Plesk writes: quoted address and names, several server_name lines, and a second block for port 80.
const pleskConf = `server {
    listen "203.0.113.7:443" ssl;
    http2 on;
    server_name "example.com";
    server_name "www.example.com";
    location / { proxy_pass https://203.0.113.7:7081; proxy_ssl_server_name on; }
    include "/var/www/vhosts/system/example.com/conf/vhost_nginx.conf";
}
server {
    listen "203.0.113.7:80";
    server_name "example.com";
    location / { return 301 https://$host$request_uri; }
}
server { listen 443 ssl; server_name other.example; include /etc/nginx/cf-origin-lock-site.inc; }
`

func TestHTTPSBlocks(t *testing.T) {
	if n := len(serverBlocks(pleskConf)); n != 3 {
		t.Fatalf("server blocks: %d, want 3", n)
	}
	for site, want := range map[string]int{"example.com": 1, "www.example.com": 1, "other.example": 1, "nosuch.example": 0, "ample.com": 0} {
		if got := len(httpsBlocks(pleskConf, site)); got != want {
			t.Errorf("%s: %d HTTPS blocks, want %d", site, got, want)
		}
	}
	if !included(pleskConf, "other.example") {
		t.Error("other.example includes the lock's file directly")
	}
	if included(pleskConf, "nosuch.example") {
		t.Error("a site without a block cannot be included")
	}
}
