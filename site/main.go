package main

import (
	"cmp"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	siteOrigin  = "https://xn--kpr018f.tw"
	appStoreURL = "https://apps.apple.com/tw/app/id6817022374"
)

// 跟 API 分成兩顆：API 是信任面、改動謹慎，官網的字常改、隨時可重啟
func main() {
	addr := cmp.Or(os.Getenv("SITE_ADDR"), "127.0.0.1:"+cmp.Or(os.Getenv("PORT"), "8090"))
	apiBackend := cmp.Or(os.Getenv("TAISHE_API"), "http://127.0.0.1:8091")
	srv := &http.Server{
		Addr:              addr,
		Handler:           routes("templates", "assets", apiBackend),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("台社.tw listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}

type page struct {
	Title       string
	Description string
	Style       string
	Path        string
	Canonical   string
	OGImage     string
	Current     string
	AppStoreURL string
	NoIndex     bool
}

func routes(tplDir, assetDir, apiBackend string) http.Handler {
	layoutPath := filepath.Join(tplDir, "layout.html")
	load := func(name string) *template.Template {
		return template.Must(template.ParseFiles(layoutPath, filepath.Join(tplDir, name)))
	}

	index := load("index.html")
	about := load("about.html")
	verify := load("verify.html")
	verifyDetails := load("verify-details.html")
	rules := load("rules.html")
	guide := load("guide.html")
	terms := load("terms.html")
	privacy := load("privacy.html")
	privacyV10 := load("privacy-v1.0.html")
	contact := load("contact.html")
	notFound := load("404.html")

	var apiProxy *httputil.ReverseProxy
	if u, err := url.Parse(apiBackend); err == nil && u.Scheme != "" && u.Host != "" {
		apiProxy = httputil.NewSingleHostReverseProxy(u)
	}

	render := func(w http.ResponseWriter, r *http.Request, tpl *template.Template, status int, p page) {
		p.AppStoreURL = appStoreURL
		if p.Path != "" {
			p.Canonical = siteOrigin + p.Path
		}
		p.OGImage = siteOrigin + "/og.jpg"
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if status != http.StatusOK {
			w.WriteHeader(status)
		}
		if err := tpl.ExecuteTemplate(w, "layout", p); err != nil {
			log.Printf("render %s: %v", r.URL.Path, err)
		}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, index, http.StatusOK, page{
			Title:       "台社｜台灣人自己的社群",
			Description: "台社是台灣人的公開社群，以中華民國護照晶片驗證台灣人身分，沒有廣告、沒有猜你喜歡的演算法。",
			Style:       "/site.css",
			Path:        "/",
			Current:     "home",
		})
	})

	mux.HandleFunc("GET /about", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, about, http.StatusOK, page{
			Title:       "關於台社｜台社",
			Description: "台社是屬於台灣人的公開社群。這頁說明我們如何透過護照驗證、不賣注意力、匿名愛心、公開運作與隱私底線，打造真實的討論空間。",
			Style:       "/page.css",
			Path:        "/about",
			Current:     "about",
		})
	})
	mux.HandleFunc("GET /about/{$}", redirect("/about"))

	mux.HandleFunc("GET /verify", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, verify, http.StatusOK, page{
			Title:       "驗證台灣人｜台社",
			Description: "台社為什麼要驗證台灣人、為什麼選用中華民國護照晶片而不用門號或其他證件，以及感應護照時實際讀取與不儲存的資料。",
			Style:       "/page.css",
			Path:        "/verify",
			Current:     "verify",
		})
	})
	mux.HandleFunc("GET /verify/{$}", redirect("/verify"))

	mux.HandleFunc("GET /verify/details", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, verifyDetails, http.StatusOK, page{
			Title:       "護照驗證完整技術說明｜台社",
			Description: "詳細說明台社如何靠外交部 CSCA 公鑰驗章、已註銷護照離線比對、晶片保護鎖（PACE 或 BAC）與加密代碼計算原理、官方指紋核對來源，以及護照驗證的物理與技術限制。",
			Style:       "/page.css",
			Path:        "/verify/details",
			Current:     "verify",
		})
	})
	mux.HandleFunc("GET /verify/details/{$}", redirect("/verify/details"))

	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, rules, http.StatusOK, page{
			Title:       "社群規範｜台社",
			Description: "台社社群規範，說明全站統一遵守的十五條規則與違規處置方式。",
			Style:       "/page.css",
			Path:        "/rules",
			Current:     "rules",
		})
	})
	mux.HandleFunc("GET /rules/{$}", redirect("/rules"))

	mux.HandleFunc("GET /guide", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, guide, http.StatusOK, page{
			Title:       "使用說明｜台社",
			Description: "台社完整功能與使用規則，包含註冊與護照驗證、通行密鑰登入與取回、社群排序、發文圖片與編輯刪除、通知、封鎖檢舉與資料匯出。",
			Style:       "/page.css",
			Path:        "/guide",
			Current:     "guide",
		})
	})
	mux.HandleFunc("GET /guide/{$}", redirect("/guide"))

	mux.HandleFunc("GET /terms", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, terms, http.StatusOK, page{
			Title:       "服務條款｜台社",
			Description: "台社服務條款，說明台社對使用者的核心承諾、護照驗證與帳號規則、內容授權、檢舉存證與申訴、著作權通知取下及司法調取原則。",
			Style:       "/page.css",
			Path:        "/terms",
			Current:     "terms",
		})
	})
	mux.HandleFunc("GET /terms/{$}", redirect("/terms"))

	mux.HandleFunc("GET /privacy", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, privacy, http.StatusOK, page{
			Title:       "隱私政策｜台社",
			Description: "台社隱私政策，依台灣個人資料保護法第 8 條完整說明蒐集項目、不儲存的護照個資、加密代碼、圖片即時掃描、保存期限、刪除與資料匯出權利。",
			Style:       "/page.css",
			Path:        "/privacy",
			Current:     "privacy",
		})
	})
	mux.HandleFunc("GET /privacy/{$}", redirect("/privacy"))

	mux.HandleFunc("GET /privacy/v1.0", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, privacyV10, http.StatusOK, page{
			Title:       "隱私政策（v1.0 歷史存檔）｜台社",
			Description: "台社隱私政策 v1.0（2027 年 1 月 1 日正式上線初版）歷史存檔全文。",
			Style:       "/page.css",
			Path:        "/privacy/v1.0",
			Current:     "privacy",
			NoIndex:     true,
		})
	})
	mux.HandleFunc("GET /privacy/v1.0/{$}", redirect("/privacy/v1.0"))

	mux.HandleFunc("GET /contact", func(w http.ResponseWriter, r *http.Request) {
		render(w, r, contact, http.StatusOK, page{
			Title:       "聯絡我們｜台社",
			Description: "台社正式聯絡信箱，歡迎使用回饋、疑問與問題回報，也受理緊急違法通報、檢舉申訴、個資權利、著作權與依法通知及安全漏洞回報。",
			Style:       "/page.css",
			Path:        "/contact",
			Current:     "contact",
		})
	})
	mux.HandleFunc("GET /contact/{$}", redirect("/contact"))

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})

	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = io.WriteString(w, strings.Join([]string{
			"User-agent: GPTBot",
			"User-agent: ChatGPT-User",
			"User-agent: CCBot",
			"User-agent: ClaudeBot",
			"User-agent: anthropic-ai",
			"User-agent: Google-Extended",
			"User-agent: Bytespider",
			"User-agent: Meta-ExternalAgent",
			"User-agent: Applebot-Extended",
			"User-agent: PerplexityBot",
			"User-agent: Amazonbot",
			"User-agent: Omgilibot",
			"Disallow: /",
			"",
			// 放行通訊軟體與社群平台的連結預覽爬蟲，同時維持搜尋引擎不收錄（noindex）與 AI 訓練爬蟲封鎖
			"User-agent: facebookexternalhit",
			"User-agent: Facebot",
			"User-agent: Meta-ExternalFetcher",
			"User-agent: Twitterbot",
			"User-agent: Slackbot",
			"User-agent: Slack-ImgProxy",
			"User-agent: Discordbot",
			"User-agent: TelegramBot",
			"User-agent: WhatsApp",
			"User-agent: Line",
			"User-agent: LinkedInBot",
			"Allow: /",
			"",
			"User-agent: *",
			"Allow: /",
			"Disallow: /hot",
			"Disallow: /b/",
			"Disallow: /p/",
			"Disallow: /@",
			"Disallow: /api/",
			"Sitemap: " + siteOrigin + "/sitemap.xml",
			"",
		}, "\n"))
	})

	mux.HandleFunc("GET /sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+
			`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`+"\n"+
			`  <url><loc>`+siteOrigin+`/</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/about</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/verify</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/verify/details</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/rules</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/guide</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/terms</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/privacy</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/cases</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/open</loc></url>`+"\n"+
			`  <url><loc>`+siteOrigin+`/contact</loc></url>`+"\n"+
			`</urlset>`+"\n")
	})

	assets := os.DirFS(assetDir)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "." || strings.HasPrefix(name, "..") {
			render(w, r, notFound, http.StatusNotFound, page{
				Title:       "找不到這個頁面｜台社",
				Description: "這個網址可能已變更，或頁面不存在。",
				Style:       "/page.css",
				NoIndex:     true,
			})
			return
		}
		f, err := assets.Open(name)
		if err != nil {
			render(w, r, notFound, http.StatusNotFound, page{
				Title:       "找不到這個頁面｜台社",
				Description: "這個網址可能已變更，或頁面不存在。",
				Style:       "/page.css",
				NoIndex:     true,
			})
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			render(w, r, notFound, http.StatusNotFound, page{
				Title:       "找不到這個頁面｜台社",
				Description: "這個網址可能已變更，或頁面不存在。",
				Style:       "/page.css",
				NoIndex:     true,
			})
			return
		}
		rs, ok := f.(io.ReadSeeker)
		if !ok {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		switch {
		case isLocalHost(r.Host) && !strings.HasPrefix(name, "fonts/"):
			w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
		case strings.HasPrefix(name, "fonts/"), strings.HasPrefix(name, "vendor/"):
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		case strings.HasPrefix(name, "sky/"), strings.HasPrefix(name, "screens/"), name == "icon.png", name == "favicon.ico", name == "og.jpg", name == "sense.webp":
			w.Header().Set("Cache-Control", "public, max-age=604800")
		case strings.HasSuffix(name, ".css"), strings.HasSuffix(name, ".js"):
			w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
		default:
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		if ext := path.Ext(name); ext == ".ico" {
			w.Header().Set("Content-Type", "image/x-icon")
		} else if ext == ".webp" {
			w.Header().Set("Content-Type", "image/webp")
		} else if ext == ".woff2" {
			w.Header().Set("Content-Type", "font/woff2")
		} else if ct := mime.TypeByExtension(ext); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		http.ServeContent(w, r, info.Name(), info.ModTime(), rs)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 本機開發無 Caddy：動態路由代理到本機 API，正式環境由 Caddy 直接分流
		if apiProxy != nil && isLocalHost(r.Host) && isAppPath(r.URL.Path) {
			apiProxy.ServeHTTP(w, r)
		} else {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			w.Header().Set("X-Frame-Options", "DENY")
			// 官網零外部追蹤：不載入任何第三方追蹤、分析、CDN 腳本或外部字型（除 S3 圖片轉址外全站同源）
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
			mux.ServeHTTP(w, r)
		}
	})
}

func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".local")
}

func isAppPath(p string) bool {
	return p == "/hot" || p == "/hot/" ||
		p == "/cases" || p == "/cases/" ||
		p == "/open" || p == "/open/" ||
		strings.HasPrefix(p, "/b/") ||
		strings.HasPrefix(p, "/p/") ||
		strings.HasPrefix(p, "/@") ||
		strings.HasPrefix(p, "/api/media/")
}

func redirect(target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	}
}
