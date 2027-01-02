package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSiteRoutesAndSecurity(t *testing.T) {
	var proxied string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = r.URL.RequestURI()
		w.Header().Set("X-From-API", "1")
		_, _ = w.Write([]byte("api-ok:" + r.URL.RequestURI()))
	}))
	defer api.Close()

	h := routes("templates", "assets", api.URL)

	pages := []struct {
		path string
		want string
	}{
		{"/", "台灣人自己的社群"},
		{"/", "驗證過的台灣人"},
		{"/", "違規處置紀錄"},
		{"/", "App Store 下載"},
		{"/", `href="https://apps.apple.com/tw/app/id6817022374"`},
		{"/", `href="/hot"`},
		{"/about", "關於台社"},
		{"/about", "打造一個「真實」的網路社群"},
		{"/about", "你的注意力不會變成商品"},
		{"/about", "公開平台的開發與運作"},
		{"/about", "<h3>台社版</h3>"},
		{"/about", "在社群裡，你依然保有隱私"},
		{"/verify", "驗證台灣人"},
		{"/verify", "「零成本開新帳號」是網路社群失去信任的源頭"},
		{"/verify", "護照驗證到底做了什麼？"},
		{"/verify/details", "護照驗證完整技術說明"},
		{"/verify/details", "已註銷護照號碼"},
		{"/rules", "社群規範"},
		{"/rules", "公共空間裡應該遵守的底線"},
		{"/rules", "初犯警告起跳"},
		{"/rules", "初犯禁言 30 天起跳"},
		{"/rules", "初犯永久停權"},
		{"/rules", "15. 禁止帳號交易"},
		{"/rules", "規則怎麼執行"},
		{"/guide", "台社使用說明"},
		{"/guide", `class="side-nav"`},
		{"/guide", "註冊與護照驗證"},
		{"/guide", "登入、通行密鑰與帳號取回"},
		{"/guide", "發文、留言與圖片"},
		{"/guide", "日本旅遊"},
		{"/guide", "資料匯出與刪除帳號"},
		{"/terms", "台社服務條款"},
		{"/terms", "contact@taishe.tw"},
		{"/privacy", "台社隱私政策"},
		{"/privacy", "v1.0.1"},
		{"/privacy", `href="/privacy/v1.0"`},
		{"/privacy", "AWS KMS HSM"},
		{"/privacy", "contact@taishe.tw"},
		{"/contact", "聯絡我們"},
		{"/contact", "mailto:contact@taishe.tw"},
	}
	for _, p := range pages {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "https://xn--kpr018f.tw"+p.path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", p.path, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, p.want) {
			t.Fatalf("GET %s missing %q", p.path, p.want)
		}
		if !strings.Contains(body, `property="og:image"`) {
			t.Fatalf("GET %s missing og:image", p.path)
		}
		if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s missing security headers", p.path)
		}
		if strings.Contains(body, "<footer>") || strings.Contains(body, `class="has-toc"`) || strings.Contains(body, `class="toc"`) {
			t.Fatalf("GET %s should not contain footer or side toc", p.path)
		}
		navOrder := []string{
			`<header class="topbar">`,
			`class="top-link" href="/about"`,
			`popovertarget="nav-menu"`,
			`id="nav-menu"`,
			`href="/verify"`,
			`href="/guide"`,
			`href="/open"`,
			`href="/cases"`,
			`href="/rules"`,
			`href="/terms"`,
			`href="/privacy"`,
			`class="top-link wide-only" href="/contact"`,
		}
		last := -1
		for _, want := range navOrder {
			idx := strings.Index(body, want)
			if idx < 0 {
				t.Fatalf("GET %s missing nav item %s", p.path, want)
			}
			if idx < last {
				t.Fatalf("GET %s nav item %s out of order", p.path, want)
			}
			last = idx
		}
	}

	// 凍結舊版隱私政策存檔頁：須帶 noindex 並完整保留 v1.0 原文與最新版連結
	recOld := httptest.NewRecorder()
	h.ServeHTTP(recOld, httptest.NewRequest("GET", "https://xn--kpr018f.tw/privacy/v1.0", nil))
	if recOld.Code != http.StatusOK {
		t.Fatalf("GET /privacy/v1.0 = %d, want 200", recOld.Code)
	}
	oldBody := recOld.Body.String()
	for _, want := range []string{`name="robots" content="noindex"`, "歷史存檔版本（v1.0）", "運作中的現行資料庫與金鑰位於同一台主機環境", `href="/privacy"`} {
		if !strings.Contains(oldBody, want) {
			t.Fatalf("GET /privacy/v1.0 missing %q", want)
		}
	}

	// 靜態目錄不得列出清單，且不存在路徑回自訂 HTML 404
	for _, p := range []string{"/sky/", "/fonts/", "/values", "/does-not-exist"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "https://xn--kpr018f.tw"+p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", p, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "找不到這個頁面") || !strings.Contains(rec.Body.String(), `href="/hot"`) {
			t.Fatalf("GET %s missing custom 404 page", p)
		}
	}

	// 必要靜態檔、健康檢查與 SEO 檔
	for _, tc := range []struct {
		path  string
		cache string
	}{
		{"/health", ""},
		{"/robots.txt", "max-age=86400"},
		{"/sitemap.xml", "max-age=86400"},
		{"/favicon.ico", "max-age=604800"},
		{"/og.jpg", "max-age=604800"},
		{"/sense.webp", "max-age=604800"},
		{"/screens/hot.webp", "max-age=604800"},
		{"/screens/welcome.webp", "max-age=604800"},
		{"/screens/verify.webp", "max-age=604800"},
		{"/screens/verify-steps.webp", "max-age=604800"},
		{"/screens/verify-steps-mobile.webp", "max-age=604800"},
		{"/screens/security.webp", "max-age=604800"},
		{"/screens/compose.webp", "max-age=604800"},
		{"/screens/notify.webp", "max-age=604800"},
		{"/screens/report.webp", "max-age=604800"},
		{"/site.css", "must-revalidate"},
		{"/open.js", "must-revalidate"},
		{"/vendor/chart.4.6.3.umd.min.js", "immutable"},
		{"/fonts/noto-serif-tc-600-000.woff2", "immutable"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "https://xn--kpr018f.tw"+tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
		}
		if tc.cache != "" && !strings.Contains(rec.Header().Get("Cache-Control"), tc.cache) {
			t.Fatalf("GET %s Cache-Control = %q, want %q", tc.path, rec.Header().Get("Cache-Control"), tc.cache)
		}
		if tc.path == "/robots.txt" {
			body := rec.Body.String()
			if !strings.Contains(body, "User-agent: GPTBot") || !strings.Contains(body, "User-agent: facebookexternalhit") || !strings.Contains(body, "User-agent: Line") || !strings.Contains(body, "Disallow: /p/") || !strings.Contains(body, "Sitemap:") {
				t.Fatalf("robots.txt unexpected content: %s", body)
			}
		}
		if tc.path == "/sitemap.xml" {
			body := rec.Body.String()
			if !strings.Contains(body, "/about</loc>") || strings.Contains(body, "/values</loc>") || !strings.Contains(body, "/guide</loc>") || !strings.Contains(body, "/cases</loc>") || !strings.Contains(body, "/open</loc>") || !strings.Contains(body, "/contact</loc>") {
				t.Fatalf("sitemap unexpected entries: %s", body)
			}
		}
	}

	// 本機開發靜態圖檔每次重新驗證，避免換截圖時瀏覽器卡 7 天快取
	recLocal := httptest.NewRecorder()
	h.ServeHTTP(recLocal, httptest.NewRequest("GET", "http://localhost:8090/screens/hot.webp", nil))
	if recLocal.Code != http.StatusOK || !strings.Contains(recLocal.Header().Get("Cache-Control"), "must-revalidate") {
		t.Fatalf("local /screens/hot.webp = %d cache=%q", recLocal.Code, recLocal.Header().Get("Cache-Control"))
	}

	// 本機開發：動態路由同源代理到 API，不套用官網 CSP
	for _, path := range []string{"/hot", "/b/taishe", "/p/abcd1234", "/@yuting", "/cases?case=2026-0001", "/open", "/api/media/a.jpg"} {
		proxied = ""
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost:8090"+path, nil))
		if rec.Code != http.StatusOK || proxied != path || rec.Header().Get("X-From-API") != "1" {
			t.Fatalf("local proxy %s = %d proxied=%q", path, rec.Code, proxied)
		}
		if rec.Header().Get("Content-Security-Policy") != "" {
			t.Fatalf("local proxy %s should not override API CSP", path)
		}
	}

	// 正式網域不啟用本機代理（正式環境由 Caddy 直接分流）
	proxied = ""
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "https://xn--kpr018f.tw/hot", nil))
	if rec.Code != http.StatusNotFound || proxied != "" {
		t.Fatalf("prod host should not proxy to local API: %d %q", rec.Code, proxied)
	}
}
