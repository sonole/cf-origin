package checks

import (
	"os"
	"path/filepath"
	"testing"
)

func site(t *testing.T, files map[string]string) string {
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name       string
		files      map[string]string
		app, level string
	}{
		{"laravel star", map[string]string{"artisan": "", "bootstrap/app.php": "$middleware->trustProxies(at: '*');"}, "Laravel", "warn"},
		{"laravel old star", map[string]string{"artisan": "", "bootstrap/app.php": "", "app/Http/Middleware/TrustProxies.php": "protected $proxies = '*';"}, "Laravel", "warn"},
		{"laravel commented star", map[string]string{"artisan": "", "bootstrap/app.php": "// $middleware->trustProxies(at: '*');"}, "Laravel", "ok"},
		{"laravel named", map[string]string{"artisan": "", "bootstrap/app.php": "$middleware->trustProxies(at: '127.0.0.1');"}, "Laravel", "ok"},
		{"wordpress plain", map[string]string{"wp-config.php": "<?php define('DB_NAME','x');"}, "WordPress", "ok"},
		{"wordpress header", map[string]string{"wp-config.php": "$_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_CF_CONNECTING_IP'];"}, "WordPress", "warn"},
		{"symfony all", map[string]string{"bin/console": "", "config/packages/framework.yaml": "framework:\n    trusted_proxies: '0.0.0.0/0'\n"}, "Symfony", "warn"},
		{"symfony local", map[string]string{"bin/console": "", "config/packages/framework.yaml": "framework:\n    trusted_proxies: '127.0.0.1'\n"}, "Symfony", "ok"},
		{"drupal open", map[string]string{"core/x": "", "sites/default/settings.php": "$settings['reverse_proxy'] = TRUE;"}, "Drupal", "warn"},
		{"django", map[string]string{"manage.py": "", "proj/settings.py": "USE_X_FORWARDED_HOST = True\n"}, "Django", "info"},
		{"express true", map[string]string{"package.json": `{"dependencies":{"express":"4"}}`, "app.js": "app.set('trust proxy', true)"}, "Node (Express)", "warn"},
		{"express loopback", map[string]string{"package.json": `{"dependencies":{"express":"4"}}`, "app.js": "app.set('trust proxy', 'loopback')"}, "Node (Express)", "ok"},
		{"next", map[string]string{"package.json": `{"dependencies":{"next":"15","react":"19"}}`}, "Next.js", "info"},
		{"react", map[string]string{"package.json": `{"dependencies":{"react":"19"}}`}, "JavaScript front end (React, Vue, Angular, Svelte)", "ok"},
		{"fastapi star", map[string]string{"requirements.txt": "fastapi\nuvicorn\n", "Procfile": "web: uvicorn main:app --forwarded-allow-ips='*'"}, "FastAPI", "warn"},
		{"flask", map[string]string{"requirements.txt": "Flask==3\n", "app.py": "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)"}, "Flask", "info"},
		{"rails all", map[string]string{"Gemfile": "", "config/application.rb": "config.action_dispatch.trusted_proxies = [IPAddr.new('0.0.0.0/0')]"}, "Rails", "warn"},
		{"nextcloud", map[string]string{"occ": "", "config/config.php": "'instanceid' => 'x',"}, "Nextcloud", "ok"},
	}
	for _, c := range cases {
		f := detect(site(t, c.files))
		if f == nil || f.app != c.app || f.level != c.level {
			t.Errorf("%s: got %+v, want %s %s", c.name, f, c.app, c.level)
		}
	}
	if f := detect(site(t, map[string]string{"index.html": "hello"})); f != nil {
		t.Errorf("plain files: got %+v", f)
	}
}

func TestStatic(t *testing.T) {
	if f := static(site(t, map[string]string{"index.html": "", "main.dart.js": ""})); f == nil || f.app != "Flutter web" {
		t.Errorf("flutter: got %+v", f)
	}
	if f := static(site(t, map[string]string{"index.html": ""})); f == nil || f.app != "Static files" {
		t.Errorf("plain files: got %+v", f)
	}
	if f := static(site(t, map[string]string{"index.html": "", "contact.php": ""})); f != nil {
		t.Errorf("files with code next to them: got %+v", f)
	}
	if f := static(site(t, map[string]string{"readme.txt": ""})); f != nil {
		t.Errorf("no index: got %+v", f)
	}
}

func TestForwards(t *testing.T) {
	conf := `
server {
	listen 443 ssl;
	server_name "api.example.com";
	location ~ ^/(.*) { proxy_pass https://127.0.0.1:7081; proxy_set_header X-Real-IP $remote_addr; }
	location ^~ /v1/ {
		proxy_pass http://127.0.0.1:8788;
		proxy_set_header Host $host;
		proxy_set_header X-Real-IP $http_cf_connecting_ip;
	}
	location /ok/ {
		proxy_pass http://localhost:9000/;
		proxy_set_header X-Real-IP $remote_addr;
	}
	location /bare/ { proxy_pass http://127.0.0.1:9001; }
}
server {
	server_name other.example.com;
	proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
	location / { proxy_pass http://127.0.0.1:3000; }
	location /out/ { proxy_pass https://backend.example.net; }
}`
	got := forwards(conf, "api.example.com", "7080", "7081")
	if len(got) != 3 {
		t.Fatalf("api: got %+v", got)
	}
	want := map[string]string{"/v1/": "warn", "/ok/": "ok", "/bare/": "info"}
	for _, f := range got {
		if level, text := f.judge(); level != want[f.path] {
			t.Errorf("%s: got %s (%s)", f.path, level, text)
		}
	}
	// the header set for the whole server reaches the location that sets none; another machine is no local program
	other := forwards(conf, "other.example.com")
	if len(other) != 1 || other[0].target != "127.0.0.1:3000" {
		t.Fatalf("other: got %+v", other)
	}
	if level, text := other[0].judge(); level != "ok" || text != "handed to a program on 127.0.0.1:3000; nginx passes it X-Forwarded-For $proxy_add_x_forwarded_for, where the last address is the visitor's" {
		t.Errorf("other: got %s (%s)", level, text)
	}
	if f := forwards(conf, "none.example.com"); len(f) != 0 {
		t.Errorf("unknown site: got %+v", f)
	}
}

// "nginx -T" prints an included file by itself; the location in it belongs to the server block that includes it.
func TestInlined(t *testing.T) {
	conf := `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/nginx.conf:
http {
	include mime.types;
	include /etc/nginx/conf.d/*.conf;
}

# configuration file /etc/nginx/mime.types:
types { text/html html; }

# configuration file /etc/nginx/conf.d/site.conf:
server {
	server_name api.example.com;
	include "/srv/system/api.example.com/conf/vhost_nginx.conf";
}
server {
	server_name www.example.com;
	root /srv/www;
}

# configuration file /srv/system/api.example.com/conf/vhost_nginx.conf:
location ^~ /v1/ {
	proxy_pass http://127.0.0.1:8788;
	proxy_set_header X-Real-IP $remote_addr;
}
`
	if f := forwards(conf, "api.example.com"); len(f) != 0 {
		t.Fatalf("before inlining the location is outside the server block: got %+v", f)
	}
	full := inlined(conf)
	got := forwards(full, "api.example.com")
	if len(got) != 1 || got[0].path != "/v1/" || got[0].target != "127.0.0.1:8788" {
		t.Fatalf("api: got %+v", got)
	}
	if level, _ := got[0].judge(); level != "ok" {
		t.Errorf("api: got %s", level)
	}
	if f := forwards(full, "www.example.com"); len(f) != 0 {
		t.Errorf("www: got %+v", f)
	}
	if plain := "server { server_name a.example.com; }"; inlined(plain) != plain {
		t.Errorf("text without file marks has to come back as it is")
	}
}
