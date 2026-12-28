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
