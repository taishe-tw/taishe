package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"embed"
	"encoding/asn1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"io/fs"
	"log"
	"maps"
	"math"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		runAdminCLI(os.Args[2:])
		return
	}
	verifyKey, err := loadVerifyKey()
	if err != nil {
		log.Fatal(err)
	}
	_ = os.Unsetenv("TAISHE_VERIFY_KEY")
	dbPath := envOr("TAISHE_DB", "taishe.db")
	db := openDB(dbPath)
	defer db.Close()
	if err := verifyDBKey(db, verifyKey); err != nil {
		log.Fatal(err)
	}
	revoked := newRevokedStore(revokedCachePath(dbPath))
	if err := revoked.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("載入已註銷護照快取失敗，將重新同步：%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// 預設聽所有介面，真機才連得到 Mac；正式環境設成只聽本機
	addr := envOr("TAISHE_ADDR", ":8091")
	log.Printf("台社 server listening on %s", addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           logging(routes(ctx, db, defaultCaps, verifyKey, revoked)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}
}

const (
	dedupSchemeV1   = "1"
	dedupCheckLabel = "\x00taishe/dedup-check/v1"
)

func loadVerifyKey() ([]byte, error) {
	var raw, source string
	found := false
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		path := filepath.Join(dir, "verify-key")
		b, err := os.ReadFile(path)
		if err == nil {
			raw, source, found = string(b), path, true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("無法讀取驗證金鑰 %s：%w", path, err)
		}
	}
	if !found {
		if path := os.Getenv("TAISHE_VERIFY_KEY_FILE"); path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("無法讀取驗證金鑰檔 %s：%w", path, err)
			}
			raw, source, found = string(b), path, true
		} else if v, ok := os.LookupEnv("TAISHE_VERIFY_KEY"); ok && v != "" {
			raw, source, found = v, "TAISHE_VERIFY_KEY", true
		}
	}
	if !found {
		return nil, errors.New("缺少驗證金鑰（請透過 systemd LoadCredential=verify-key、TAISHE_VERIFY_KEY_FILE 或 TAISHE_VERIFY_KEY 提供 64 碼十六進位金鑰）")
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 64 {
		return nil, fmt.Errorf("驗證金鑰（%s）長度必須為 64 個十六進位字元（32 bytes），目前為 %d 個字元", source, len(trimmed))
	}
	key, err := hex.DecodeString(trimmed)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("驗證金鑰（%s）不是有效的 64 碼十六進位字串", source)
	}
	return key, nil
}

func dedupMAC(key []byte, raw string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(raw))
	return mac.Sum(nil)
}

func dedupCheckHex(key []byte) string {
	return hex.EncodeToString(dedupMAC(key, dedupCheckLabel))
}

func verifyDBKey(db *sql.DB, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("驗證金鑰長度必須為 32 bytes，目前為 %d bytes", len(key))
	}
	var scheme, stored string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_scheme'`).Scan(&scheme); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("資料庫尚未初始化金鑰校驗值（缺少 meta.dedup_scheme）；請確認金鑰無誤後執行 taishe-api admin keycheck init")
		}
		return fmt.Errorf("讀取 meta.dedup_scheme 失敗：%w", err)
	}
	if scheme != dedupSchemeV1 {
		return fmt.Errorf("資料庫的 dedup_scheme=%q 與此版本支援的 %q 不符", scheme, dedupSchemeV1)
	}
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&stored); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("資料庫尚未初始化金鑰校驗值（缺少 meta.dedup_check）；請確認金鑰無誤後執行 taishe-api admin keycheck init")
		}
		return fmt.Errorf("讀取 meta.dedup_check 失敗：%w", err)
	}
	want := dedupCheckHex(key)
	if subtle.ConstantTimeCompare([]byte(stored), []byte(want)) != 1 {
		return errors.New("載入的驗證金鑰與資料庫綁定的校驗值不符，拒絕啟動以防污染去重資料")
	}
	return nil
}

type server struct {
	db             *sql.DB
	verifyKey      []byte
	caps           caps
	logins         *throttle
	passkeyLogins  *throttle
	confirms       *throttle
	passports      *throttle
	lookups        *throttle
	guestLookups   *throttle
	guestReads     *throttle
	guestMedia     *throttle
	postDaily      *throttle
	postBoardHr    *throttle
	replyDaily     *throttle
	replyBurst     *throttle
	edits          *throttle
	likeBurst      *throttle
	uploadBurst    *throttle
	uploadAttempts *throttle
	tickets        *tickets
	challenges     *challenges
	appealTokens       *appealTokens
	wa                 *webauthn.WebAuthn
	webauthnUserPrefix string
	uploads            chan struct{}
	uploadUsersMu      sync.Mutex
	uploadUsers        map[int64]bool
	revoked            *revokedStore
	media              *bucket
	apns               *apns
	openMu             sync.Mutex
	openAt             time.Time
	openCached         webOpenStats
	publicCache        *publicCache
	reportAlertMu      sync.Mutex
	reportAlertAt      time.Time
}

func routes(ctx context.Context, db *sql.DB, c caps, verifyKey []byte, revoked *revokedStore) http.Handler {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "台社",
		RPOrigins:     []string{rpOrigin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		log.Fatalf("webauthn: %v", err)
	}
	s := &server{
		db:                 db,
		verifyKey:          bytes.Clone(verifyKey),
		caps:               c,
		logins:             newThrottle(),
		passkeyLogins:      newThrottle(),
		confirms:           newThrottle(),
		passports:          newThrottle(),
		lookups:            newThrottle(),
		guestLookups:       newThrottle(),
		guestReads:         newThrottle(),
		guestMedia:         newThrottle(),
		postDaily:          newThrottle(),
		postBoardHr:        newThrottle(),
		replyDaily:         newThrottle(),
		replyBurst:         newThrottle(),
		edits:              newThrottle(),
		likeBurst:          newThrottle(),
		uploadBurst:        newThrottle(),
		uploadAttempts:     newThrottle(),
		tickets:            &tickets{open: map[string]passportTicket{}, done: map[string]completedTicket{}},
		challenges:         &challenges{open: map[string]challenge{}},
		appealTokens:       &appealTokens{open: map[string]appealToken{}},
		wa:                 wa,
		webauthnUserPrefix: os.Getenv("TAISHE_WEBAUTHN_USER_PREFIX"),
		uploads:            make(chan struct{}, 4),
		uploadUsers:        map[int64]bool{},
		revoked:            revoked,
		media:              newBucket(),
		apns:               newAPNs(),
		publicCache:        newPublicCache(c.publicCacheTTL),
	}
	go s.sweep(ctx)
	if s.apns != nil {
		go s.flushPush(ctx)
	}
	if s.revoked != nil {
		if s.revoked.alert == nil {
			s.revoked.alert = s.publishAlert
		}
		if s.revoked.primaryURL != "" {
			go s.revoked.runSync(ctx)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("POST /api/passport/verify", s.verifyPassport)
	mux.HandleFunc("POST /api/accounts", s.createAccount)
	mux.HandleFunc("POST /api/accounts/reclaim", s.reclaimAccount)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/login/passkey/options", s.passkeyLoginOptions)
	mux.HandleFunc("POST /api/login/passkey", s.passkeyLogin)
	mux.HandleFunc("GET /api/me", s.authed(s.me))
	mux.HandleFunc("PATCH /api/me", s.authed(s.updateMe))
	mux.HandleFunc("PUT /api/me/handle", s.authed(s.resetHandle))
	mux.HandleFunc("POST /api/me/avatar", s.authed(s.setAvatar))
	mux.HandleFunc("GET /api/me/export", s.exportMe)
	mux.HandleFunc("DELETE /api/me", s.authed(s.deleteAccount))
	mux.HandleFunc("POST /api/me/confirm", s.authed(s.confirmOptions))
	mux.HandleFunc("POST /api/me/recovery", s.authed(s.rotateRecovery))
	mux.HandleFunc("POST /api/me/logout-others", s.authed(s.logoutOthers))
	mux.HandleFunc("GET /api/me/passkeys", s.authed(s.listPasskeys))
	mux.HandleFunc("POST /api/me/passkeys/options", s.authed(s.passkeyOptions))
	mux.HandleFunc("POST /api/me/passkeys", s.authed(s.addPasskey))
	mux.HandleFunc("DELETE /api/me/passkeys/{id}", s.authed(s.deletePasskey))
	mux.HandleFunc("POST /api/logout", s.authed(s.logout))
	mux.HandleFunc("PUT /api/me/devices/{token}", s.authed(s.addDevice))
	mux.HandleFunc("DELETE /api/me/devices/{token}", s.authed(s.removeDevice))
	mux.HandleFunc("GET /api/me/appeals", s.authed(s.myAppeals))
	mux.HandleFunc("GET /api/appeals/status", s.appealStatus)
	mux.HandleFunc("POST /api/appeals", s.submitAppeal)
	mux.HandleFunc("GET /api/mentions", s.authed(s.findMentions))
	mux.HandleFunc("GET /api/users/{handle}", s.open(s.userProfile))
	mux.HandleFunc("GET /api/users/{handle}/posts", s.open(s.userPosts))
	mux.HandleFunc("GET /api/users/{handle}/replies", s.open(s.userReplies))
	mux.HandleFunc("GET /api/blocks", s.authed(s.blockList))
	mux.HandleFunc("PUT /api/blocks/{user}", s.authed(s.blockUser))
	mux.HandleFunc("DELETE /api/blocks/{user}", s.authed(s.unblockUser))
	mux.HandleFunc("GET /api/forum/boards", s.open(s.forumBoards))
	mux.HandleFunc("GET /api/forum/boards/{id}/posts", s.open(s.forumBoardPosts))
	mux.HandleFunc("PUT /api/forum/boards/{id}/subscription", s.authed(s.forumSubscribe))
	mux.HandleFunc("DELETE /api/forum/boards/{id}/subscription", s.authed(s.forumSubscribe))
	mux.HandleFunc("POST /api/forum/boards/{id}/visit", s.authed(s.forumBoardVisit))
	mux.HandleFunc("PUT /api/forum/boards/{id}/hidden", s.authed(s.forumHideBoard))
	mux.HandleFunc("DELETE /api/forum/boards/{id}/hidden", s.authed(s.forumHideBoard))
	mux.HandleFunc("GET /api/forum/hot", s.open(s.forumHot))
	mux.HandleFunc("POST /api/forum/posts", s.authed(s.forumWrite))
	mux.HandleFunc("GET /api/forum/posts/{id}", s.open(s.forumPost))
	mux.HandleFunc("PATCH /api/forum/posts/{id}", s.authed(s.forumEdit))
	mux.HandleFunc("GET /api/forum/posts/{id}/edits", s.open(s.forumEdits))
	mux.HandleFunc("DELETE /api/forum/posts/{id}", s.authed(s.forumDelete))
	mux.HandleFunc("GET /api/forum/posts/{id}/replies", s.open(s.forumReplies))
	mux.HandleFunc("POST /api/forum/posts/{id}/replies", s.authed(s.forumWrite))
	mux.HandleFunc("PUT /api/forum/posts/{id}/like", s.authed(s.forumLike))
	mux.HandleFunc("DELETE /api/forum/posts/{id}/like", s.authed(s.forumLike))
	mux.HandleFunc("PUT /api/forum/posts/{id}/save", s.authed(s.forumSave))
	mux.HandleFunc("DELETE /api/forum/posts/{id}/save", s.authed(s.forumSave))
	mux.HandleFunc("PUT /api/forum/posts/{id}/mute", s.authed(s.forumMute))
	mux.HandleFunc("DELETE /api/forum/posts/{id}/mute", s.authed(s.forumMute))
	mux.HandleFunc("GET /api/forum/saved", s.authed(s.forumSaved))
	mux.HandleFunc("GET /api/forum/liked", s.authed(s.forumLiked))
	mux.HandleFunc("GET /api/notifications", s.authed(s.listNotifications))
	mux.HandleFunc("POST /api/notifications/read", s.authed(s.readNotifications))
	mux.HandleFunc("POST /api/reports", s.authed(s.report))
	mux.HandleFunc("POST /api/media", s.authed(s.uploadMedia))
	mux.HandleFunc("GET /api/media/{name}", s.openMedia(s.serveMedia))
	mux.HandleFunc("GET /hot", s.webHome)
	mux.HandleFunc("GET /hot/{$}", webTrimSlash)
	mux.HandleFunc("GET /b/icon/{name}", webIcon)
	mux.HandleFunc("GET /b/{id}", s.webBoard)
	mux.HandleFunc("GET /b/{id}/{$}", webTrimSlash)
	mux.HandleFunc("GET /p/{id}", s.webPost)
	mux.HandleFunc("GET /p/{id}/{$}", webTrimSlash)
	mux.HandleFunc("GET /cases", s.webCases)
	mux.HandleFunc("GET /cases/{$}", webTrimSlash)
	mux.HandleFunc("GET /open", s.webOpen)
	mux.HandleFunc("GET /open/{$}", webTrimSlash)
	mux.HandleFunc("GET /{name}", s.webUser)
	mux.HandleFunc("GET /{name}/{$}", s.webUserSlash)
	mux.HandleFunc("GET /{name}/{rest...}", s.webCatchAll)
	return mux
}

type caps struct {
	lookupsPerHour    int
	guestLookupsPerHr int
	guestReadsPerMin  int
	guestMediaPerMin  int
	loginsPerIP       int
	confirmsPer5Min   int
	passportsPerHour  int
	uploadsPerDay     int
	reportsPerDay     int
	postsPerDay       int
	postsPerBoardHr   int
	postGap           time.Duration
	repliesPerDay     int
	repliesPerMin     int
	editsPerHour      int
	likesPerMin       int
	editGrace         time.Duration
	deleteCooldown    time.Duration
	appealWindow      time.Duration
	legalHoldDays     int
	writeIPDays       int
	publicCacheTTL    time.Duration
}

var defaultCaps = caps{
	lookupsPerHour:    300,
	guestLookupsPerHr: 60,
	guestReadsPerMin:  120,
	guestMediaPerMin:  600,
	loginsPerIP:       30,
	confirmsPer5Min:   20,
	passportsPerHour:  30,
	uploadsPerDay:     30,
	reportsPerDay:     20,
	postsPerDay:       5,
	postsPerBoardHr:   2,
	postGap:           60 * time.Second,
	repliesPerDay:     100,
	repliesPerMin:     5,
	editsPerHour:      20,
	likesPerMin:       30,
	editGrace:         5 * time.Minute,
	deleteCooldown:    30 * 24 * time.Hour,
	appealWindow:      14 * 24 * time.Hour,
	legalHoldDays:     180,
	writeIPDays:       7,
	publicCacheTTL:    15 * time.Second,
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	var one int
	var disk syscall.Statfs_t
	if err := s.db.QueryRow(`SELECT 1`).Scan(&one); err != nil {
		log.Printf("health: %v", err)
		writeError(w, http.StatusServiceUnavailable, "資料庫沒有回應。")
	} else if syscall.Statfs(".", &disk) == nil && disk.Bavail*10 < disk.Blocks {
		writeError(w, http.StatusServiceUnavailable, "硬碟剩不到一成。")
	} else {
		w.Write([]byte("ok\n"))
	}
}

type account struct {
	ID                  int64  `json:"id"`
	Handle              string `json:"handle"`
	DisplayName         string `json:"display_name"`
	Bio                 string `json:"bio"`
	Avatar              string `json:"avatar"`
	Verified            bool   `json:"verified"`
	VerifiedAs          string `json:"verified_as,omitempty"`
	CreatedAt           string `json:"created_at,omitempty"`
	MutedUntil          string `json:"muted_until,omitempty"`
	HandleResetRequired bool   `json:"handle_reset_required,omitempty"`
	AllowMentions       bool   `json:"allow_mentions"`
	NotifyReply         bool   `json:"notify_reply"`
	NotifyMention       bool   `json:"notify_mention"`
	NotifyLike          bool   `json:"notify_like"`
	NotifyReport        bool   `json:"notify_report"`
}

var (
	handleRe        = regexp.MustCompile(`^[a-z0-9_]{3,20}$`)
	reservedHandles = map[string]bool{
		"admin": true, "administrator": true, "taishe": true, "official": true,
		"support": true, "system": true, "security": true, "staff": true,
		"root": true, "moderator": true, "mod": true, "help": true,
		"contact": true, "privacy": true, "terms": true, "rules": true,
		"guide": true, "about": true, "verify": true, "open": true,
		"log": true, "hot": true, "api": true, "webmaster": true, "postmaster": true,
	}
	urlRe     = regexp.MustCompile(`(?i)(https?://|www\.|[a-z0-9-]+\.(com|tw|net|org|io|app|me|co|gov|edu|cc|ly|gg|ai|dev|info|biz|tv|be|jp|cn|hk|us|uk)(/|\b))`)
	mentionRe = regexp.MustCompile(`(^|[^a-zA-Z0-9_])@([a-zA-Z0-9_]{3,20})\b`)
)

func cleanDisplayName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if utf8.RuneCountInString(name) > 20 {
		return "", false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || (unicode.Is(unicode.Cf, r) && r != '\u200D') {
			return "", false
		}
	}
	return name, true
}

func cleanBio(raw string) (string, string) {
	bio := strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n"))
	if utf8.RuneCountInString(bio) > 150 {
		return "", "自我介紹最多 150 個字。"
	}
	if strings.Count(bio, "\n") > 3 {
		return "", "自我介紹最多 4 行。"
	}
	for _, r := range bio {
		if r != '\n' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029') {
			return "", "自我介紹包含無效字元。"
		}
	}
	if urlRe.MatchString(bio) {
		return "", "自我介紹不能放網址連結。"
	}
	return bio, ""
}

func cleanTitle(raw string) (string, string) {
	title := strings.TrimSpace(raw)
	if title == "" {
		return "", "請輸入貼文標題。"
	}
	if utf8.RuneCountInString(title) > 100 {
		return "", "貼文標題最多 100 個字。"
	}
	for _, r := range title {
		if r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' || unicode.IsControl(r) {
			return "", "貼文標題不能換行。"
		}
	}
	if urlRe.MatchString(title) {
		return "", "貼文標題不能放網址連結。"
	}
	return title, ""
}

func extractMentions(texts ...string) []string {
	var out []string
	for _, t := range texts {
		cleaned := webURLPattern.ReplaceAllString(t, " ")
		for _, m := range mentionRe.FindAllStringSubmatch(cleaned, -1) {
			h := strings.ToLower(m[2])
			if !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out
}

const (
	maxTickets      = 4096
	maxAppealTokens = 4096
	maxChallenges   = 4096
	maxThrottleKeys = 65536
)

type tickets struct {
	mu       sync.Mutex
	open     map[string]passportTicket
	done     map[string]completedTicket
	calls    int
	openPeak int
	donePeak int
}

type completedTicket struct {
	userID       int64
	handle       string
	recoveryHash string
	expires      time.Time
}

type passportTicket struct {
	dedup             []byte
	verifiedAs        string
	expiry            string
	replaces          int64
	guardianConsented bool
	expires           time.Time
	tries             int
}

func (t *tickets) issue(dedup []byte, verifiedAs, expiry string, replaces int64, guardianConsented bool) string {
	id := randomHex(32)
	t.mu.Lock()
	defer t.mu.Unlock()
	at := time.Now()
	t.calls++
	if t.calls%1024 == 0 || len(t.open) >= maxTickets {
		for k, v := range t.open {
			if !v.expires.After(at) {
				delete(t.open, k)
			}
		}
		for k, v := range t.done {
			if !v.expires.After(at) {
				delete(t.done, k)
			}
		}
	}
	for k, v := range t.open {
		if bytes.Equal(v.dedup, dedup) {
			delete(t.open, k)
		}
	}
	for len(t.open) >= maxTickets {
		var oldest string
		var oldestExp time.Time
		for k, v := range t.open {
			if oldest == "" || v.expires.Before(oldestExp) {
				oldest, oldestExp = k, v.expires
			}
		}
		delete(t.open, oldest)
	}
	t.open[id] = passportTicket{
		dedup:             bytes.Clone(dedup),
		verifiedAs:        verifiedAs,
		expiry:            expiry,
		replaces:          replaces,
		guardianConsented: guardianConsented,
		expires:           at.Add(15 * time.Minute),
	}
	t.openPeak = max(t.openPeak, len(t.open))
	return id
}

const maxTicketTries = 20

func (t *tickets) check(id string) (valid, exhausted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.open[id]
	if !ok || !v.expires.After(time.Now()) {
		delete(t.open, id)
		return false, false
	}
	if v.tries >= maxTicketTries {
		return true, true
	}
	v.tries++
	t.open[id] = v
	return true, false
}

func (t *tickets) consume(id string) (passportTicket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.open[id]
	delete(t.open, id)
	return v, ok && v.expires.After(time.Now())
}

func (t *tickets) restore(id string, v passportTicket) {
	if !v.expires.After(time.Now()) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.open[id] = v
	t.openPeak = max(t.openPeak, len(t.open))
}

func (t *tickets) complete(id string, c completedTicket) {
	if !c.expires.After(time.Now()) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done == nil {
		t.done = map[string]completedTicket{}
	}
	if len(t.done) >= maxTickets {
		at := time.Now()
		for k, v := range t.done {
			if !v.expires.After(at) {
				delete(t.done, k)
			}
		}
		for len(t.done) >= maxTickets {
			var oldest string
			var oldestExp time.Time
			for k, v := range t.done {
				if oldest == "" || v.expires.Before(oldestExp) {
					oldest, oldestExp = k, v.expires
				}
			}
			delete(t.done, oldest)
		}
	}
	t.done[id] = c
	t.donePeak = max(t.donePeak, len(t.done))
}

func (t *tickets) completed(id string) (completedTicket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.done[id]
	if !ok || !v.expires.After(time.Now()) {
		delete(t.done, id)
		return completedTicket{}, false
	}
	return v, true
}

func (t *tickets) invalidateUser(userID int64) {
	if t == nil || userID == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range t.done {
		if v.userID == userID {
			delete(t.done, k)
		}
	}
}

func (t *tickets) prune() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	at := time.Now()
	for k, v := range t.open {
		if !v.expires.After(at) {
			delete(t.open, k)
		}
	}
	if len(t.open) == 0 && t.openPeak > 0 {
		t.open = map[string]passportTicket{}
		t.openPeak = 0
	} else if t.openPeak > 1024 && len(t.open) < t.openPeak/4 {
		fresh := make(map[string]passportTicket, len(t.open))
		maps.Copy(fresh, t.open)
		t.open = fresh
		t.openPeak = len(fresh)
	}
	for k, v := range t.done {
		if !v.expires.After(at) {
			delete(t.done, k)
		}
	}
	if len(t.done) == 0 && t.donePeak > 0 {
		t.done = map[string]completedTicket{}
		t.donePeak = 0
	} else if t.donePeak > 1024 && len(t.done) < t.donePeak/4 {
		fresh := make(map[string]completedTicket, len(t.done))
		maps.Copy(fresh, t.done)
		t.done = fresh
		t.donePeak = len(fresh)
	}
}

type appealTokens struct {
	mu    sync.Mutex
	open  map[string]appealToken
	calls int
	peak  int
}

type appealToken struct {
	userID  int64
	expires time.Time
}

func (a *appealTokens) issue(userID int64) string {
	tok := randomHex(32)
	a.mu.Lock()
	defer a.mu.Unlock()
	at := time.Now()
	a.calls++
	if a.calls%1024 == 0 || len(a.open) >= maxAppealTokens {
		for k, v := range a.open {
			if !v.expires.After(at) {
				delete(a.open, k)
			}
		}
	}
	for len(a.open) >= maxAppealTokens {
		var oldest string
		var oldestExp time.Time
		for k, v := range a.open {
			if oldest == "" || v.expires.Before(oldestExp) {
				oldest, oldestExp = k, v.expires
			}
		}
		delete(a.open, oldest)
	}
	a.open[tok] = appealToken{userID: userID, expires: at.Add(time.Hour)}
	a.peak = max(a.peak, len(a.open))
	return tok
}

func (a *appealTokens) lookup(tok string) (int64, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.open[tok]
	if !ok || !v.expires.After(time.Now()) {
		delete(a.open, tok)
		return 0, false
	}
	return v.userID, true
}

func (a *appealTokens) prune() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	at := time.Now()
	for k, v := range a.open {
		if !v.expires.After(at) {
			delete(a.open, k)
		}
	}
	if len(a.open) == 0 && a.peak > 0 {
		a.open = map[string]appealToken{}
		a.peak = 0
	} else if a.peak > 1024 && len(a.open) < a.peak/4 {
		fresh := make(map[string]appealToken, len(a.open))
		maps.Copy(fresh, a.open)
		a.open = fresh
		a.peak = len(fresh)
	}
}

func (s *server) recordAttempt(result string, owner any) {
	if _, err := s.db.Exec(`INSERT INTO passport_attempts (result, owner, at) VALUES (?, ?, ?)`, result, owner, now()); err != nil {
		log.Printf("record passport attempt: %v", err)
	}
}

func (s *server) readPassport(w http.ResponseWriter, r *http.Request) ([]byte, string, bool, bool) {
	if len(s.verifyKey) != 32 {
		writeError(w, http.StatusServiceUnavailable, "驗證功能尚未開放。")
		return nil, "", false, false
	}
	if !s.passports.allow(throttleIP(r), s.caps.passportsPerHour, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "這個網路每小時的驗證次數已達上限，請稍後再試。")
		return nil, "", false, false
	}
	var in struct {
		DG1             []byte `json:"dg1"`
		SOD             []byte `json:"sod"`
		AcceptedTerms   bool   `json:"accepted_terms"`
		GuardianConsent bool   `json:"guardian_consent"`
	}
	if !readJSON(w, r, &in) {
		return nil, "", false, false
	}
	if !in.AcceptedTerms {
		writeError(w, http.StatusBadRequest, "請先閱讀並同意服務條款與隱私政策。")
		return nil, "", false, false
	}
	id, doc, expiry, minor, err := passportID(in.DG1, in.SOD)
	if err != nil {
		log.Printf("verify passport: %v", err)
		if errors.Is(err, errForeign) {
			s.recordAttempt("foreign", nil)
			writeError(w, http.StatusUnprocessableEntity, "目前只接受中華民國護照。")
		} else if errors.Is(err, errNotOrdinary) {
			s.recordAttempt("not_ordinary", nil)
			writeError(w, http.StatusUnprocessableEntity, "目前只接受中華民國普通護照，請改用普通護照驗證。")
		} else if errors.Is(err, errUnderage) {
			s.recordAttempt("underage", nil)
			writeError(w, http.StatusUnprocessableEntity, "未滿 13 歲無法建立台社帳號。")
		} else {
			s.recordAttempt("invalid", nil)
			writeError(w, http.StatusUnprocessableEntity, "無法驗證這本護照的資料，請再讀取一次。")
		}
		return nil, "", false, false
	}
	if minor && !in.GuardianConsent {
		s.recordAttempt("minor_no_guardian", nil)
		writeError(w, http.StatusBadRequest, "未滿 18 歲須先由法定代理人閱讀並同意服務條款與隱私政策。")
		return nil, "", false, false
	}
	if !time.Now().Before(expiry.AddDate(0, 0, 1)) {
		s.recordAttempt("expired", nil)
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": "這本護照已經過期，請使用仍在效期內的護照。",
			"code":  "expired",
		})
		return nil, "", false, false
	}
	// 先檢查註銷名單再查去重表，同時堵住掛失新照奪帳與探測帳號存在
	revoked, ready := s.revoked.check(doc)
	if !ready {
		s.recordAttempt("revoked_unavailable", nil)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": "暫時無法確認護照註銷狀態，請稍後再試。",
			"code":  "revoked_unavailable",
		})
		return nil, "", false, false
	}
	if revoked {
		s.recordAttempt("revoked", nil)
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": "這本護照已註銷，請使用有效的新護照。",
			"code":  "revoked",
		})
		return nil, "", false, false
	}
	return dedupMAC(s.verifyKey, id), expiry.Format("2006-01-02"), minor && in.GuardianConsent, true
}

func taipeiDate(rfc3339 string) string {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return rfc3339
	}
	return t.In(time.FixedZone("Asia/Taipei", 8*60*60)).Format("2006 年 1 月 2 日")
}

func taipeiDateTime(rfc3339 string) string {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return rfc3339
	}
	return t.In(time.FixedZone("Asia/Taipei", 8*60*60)).Format("2006 年 1 月 2 日 15:04")
}

func (s *server) verifyPassport(w http.ResponseWriter, r *http.Request) {
	dedup, expStr, guardianConsented, ok := s.readPassport(w, r)
	if !ok {
		return
	}
	var banned int
	if err := s.db.QueryRow(`SELECT count(*) FROM banned_identities WHERE dedup_key = ?`, dedup).Scan(&banned); err != nil {
		log.Printf("check banned identity: %v", err)
		writeError(w, http.StatusInternalServerError, "無法驗證護照，請稍後再試。")
		return
	}
	if banned > 0 {
		s.recordAttempt("banned", nil)
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "這個身分已遭永久停權，無法建立帳號。",
			"code":  "banned",
		})
		return
	}
	at := now()
	_, _ = s.db.Exec(`DELETE FROM passport_cooldowns WHERE until <= ?`, at)
	var until string
	if err := s.db.QueryRow(`SELECT until FROM passport_cooldowns WHERE dedup_key = ? AND until > ?`, dedup, at).Scan(&until); err == nil {
		s.recordAttempt("cooldown", nil)
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("這本護照先前刪除的帳號仍在冷卻期內，請於 %s 後再重新建立帳號。", taipeiDate(until)),
			"code":  "cooldown",
			"until": until,
		})
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		log.Printf("check cooldown: %v", err)
		writeError(w, http.StatusInternalServerError, "無法驗證護照，請稍後再試。")
		return
	}
	var owner int64
	var storedExpiry string
	var suspended, muted sql.NullString
	err := s.db.QueryRow(`SELECT id, passport_expiry, suspended_at, muted_until FROM users WHERE dedup_key = ?`, dedup).
		Scan(&owner, &storedExpiry, &suspended, &muted)
	if err == nil {
		// 現行中華民國護照晶片無硬體防複製（無 DG14/DG15），絕不開放單憑同本護照重登；僅非停權且效期嚴格更新的新換發護照可覆蓋舊本（禁言期間僅能接手，不可作廢重開）
		if !suspended.Valid && storedExpiry != "" && expStr > storedExpiry {
			isMuted := muted.Valid && muted.String > at
			s.recordAttempt("replace_ok", owner)
			writeJSON(w, http.StatusOK, map[string]any{
				"ticket":   s.tickets.issue(dedup, "national", expStr, owner, guardianConsented),
				"replaces": true,
				"muted":    isMuted,
			})
			return
		}
		s.recordAttempt("taken", owner)
		if !suspended.Valid {
			dayAgo := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
			var recent int
			_ = s.db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'security' AND title = '帳號安全提醒' AND created_at > ?`, owner, dayAgo).Scan(&recent)
			if recent == 0 {
				s.addNotification(owner, "security", 0, "帳號安全提醒", "有人試著用你的護照驗證另一個帳號，你的護照晶片資料可能被複製了。", 0, true, true, map[string]any{"tab": "profile", "kind": "security"})
			}
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "這本護照已經驗證過其他帳號。",
			"code":  "taken",
		})
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		log.Printf("check dedup: %v", err)
		writeError(w, http.StatusInternalServerError, "無法驗證護照，請稍後再試。")
		return
	}
	s.recordAttempt("ok", nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":   s.tickets.issue(dedup, "national", expStr, 0, guardianConsented),
		"replaces": false,
	})
}

func (s *server) createAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ticket        string `json:"ticket"`
		Handle        string `json:"handle"`
		DisplayName   string `json:"display_name"`
		Recovery      string `json:"recovery"`
		AcceptedTerms bool   `json:"accepted_terms"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.AcceptedTerms {
		writeError(w, http.StatusBadRequest, "請先閱讀並同意服務條款與隱私政策。")
		return
	}
	handle := strings.ToLower(strings.TrimSpace(in.Handle))
	if !handleRe.MatchString(handle) {
		writeError(w, http.StatusBadRequest, "帳號長度為 3 到 20 個字元，只能使用小寫英文字母、數字和底線。")
		return
	}
	if reservedHandles[handle] {
		writeError(w, http.StatusConflict, "@"+handle+" 為系統保留名稱，請換一個。")
		return
	}
	displayName, ok := cleanDisplayName(in.DisplayName)
	if !ok {
		writeError(w, http.StatusBadRequest, "顯示名稱最多 20 個字，且不能換行。")
		return
	}
	var code, hash string
	if strings.TrimSpace(in.Recovery) != "" {
		code, hash, ok = parseClientRecovery(in.Recovery)
		if !ok {
			writeError(w, http.StatusBadRequest, "備用碼格式不正確。")
			return
		}
		// 網路斷線重試冪等：同一張驗證票與同一組客戶端備用碼已建完帳號時直接補發 session，若備用碼已重換則失效
		if done, exists := s.tickets.completed(in.Ticket); exists && done.handle == handle && done.recoveryHash == hash {
			a, err := s.scanAccount(s.db.QueryRow(accountSelect+` FROM users WHERE id = ? AND suspended_at IS NULL AND recovery_hash = ?`, done.userID, hash))
			if err == nil {
				if token, serr := createSession(s.db, a.ID); serr == nil {
					writeJSON(w, http.StatusCreated, map[string]any{"token": token, "recovery": code, "account": a})
					return
				}
			}
		}
	}
	valid, exhausted := s.tickets.check(in.Ticket)
	if !valid {
		writeError(w, http.StatusForbidden, "請先使用護照驗證台灣人身分。")
		return
	}
	if exhausted {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error": "嘗試太多次帳號名稱，請重新驗證護照。",
			"code":  "ticket_exhausted",
		})
		return
	}
	var buried int
	_ = s.db.QueryRow(`SELECT count(*) FROM tombstones WHERE handle = ?`, handle).Scan(&buried)
	if buried > 0 {
		writeError(w, http.StatusConflict, "@"+handle+" 無法再使用，請換一個。")
		return
	}
	var taken int
	_ = s.db.QueryRow(`SELECT count(*) FROM users WHERE handle = ?`, handle).Scan(&taken)
	if taken > 0 {
		writeError(w, http.StatusConflict, "@"+handle+" 已經有人使用了，請換一個。")
		return
	}
	tk, ok := s.tickets.consume(in.Ticket)
	if !ok {
		writeError(w, http.StatusForbidden, "請先使用護照驗證台灣人身分。")
		return
	}
	if code == "" {
		code, hash = newRecovery()
	}
	tx, err := s.db.Begin()
	var id int64
	var token string
	var cooldownUntil string
	var removable []string
	var replacedOldID int64
	var oldDevices []pushDevice
	at := now()
	if err == nil {
		defer tx.Rollback()
		var buriedTx int
		_ = tx.QueryRow(`SELECT count(*) FROM tombstones WHERE handle = ?`, handle).Scan(&buriedTx)
		if buriedTx > 0 {
			s.tickets.restore(in.Ticket, tk)
			writeError(w, http.StatusConflict, "@"+handle+" 無法再使用，請換一個。")
			return
		}
		var bannedTx int
		if berr := tx.QueryRow(`SELECT count(*) FROM banned_identities WHERE dedup_key = ?`, tk.dedup).Scan(&bannedTx); berr != nil {
			err = berr
		} else if bannedTx > 0 {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "這個身分已遭永久停權，無法建立帳號。",
				"code":  "banned",
			})
			return
		}
		if err == nil {
			if cerr := tx.QueryRow(`SELECT until FROM passport_cooldowns WHERE dedup_key = ? AND until > ?`, tk.dedup, at).Scan(&cooldownUntil); cerr == nil {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error": fmt.Sprintf("這本護照先前刪除的帳號仍在冷卻期內，請於 %s 後再重新建立帳號。", taipeiDate(cooldownUntil)),
					"code":  "cooldown",
					"until": cooldownUntil,
				})
				return
			} else if !errors.Is(cerr, sql.ErrNoRows) {
				err = cerr
			}
		}
		if err == nil {
			var oldID int64
			var oldHandle, oldExpiry string
			var oldSuspended, oldMuted sql.NullString
			oerr := tx.QueryRow(`SELECT id, handle, passport_expiry, suspended_at, muted_until FROM users WHERE dedup_key = ?`, tk.dedup).
				Scan(&oldID, &oldHandle, &oldExpiry, &oldSuspended, &oldMuted)
			if oerr == nil {
				if oldMuted.Valid && oldMuted.String > at {
					s.tickets.restore(in.Ticket, tk)
					writeJSON(w, http.StatusConflict, map[string]any{
						"error": "這本護照對應的帳號目前處於禁言期間，無法作廢改開新帳號，但可以使用新護照直接接手原本的帳號。",
						"code":  "muted",
					})
					return
				}
				if tk.replaces == 0 || oldSuspended.Valid || oldExpiry == "" || tk.expiry <= oldExpiry {
					writeError(w, http.StatusConflict, "這本護照已經驗證過其他帳號。")
					return
				}
				if drows, derr := tx.Query(`SELECT token, sandbox, key FROM devices WHERE user_id = ?`, oldID); derr == nil {
					for drows.Next() {
						var d pushDevice
						if drows.Scan(&d.token, &d.sandbox, &d.key) == nil {
							oldDevices = append(oldDevices, d)
						}
					}
					drows.Close()
				}
				removable, err = purgeUser(tx, oldID, oldHandle, at)
				replacedOldID = oldID
			} else if !errors.Is(oerr, sql.ErrNoRows) {
				err = oerr
			}
		}
		var res sql.Result
		if err == nil {
			guardianFlag := 0
			if tk.guardianConsented {
				guardianFlag = 1
			}
			res, err = tx.Exec(`INSERT INTO users (handle, display_name, recovery_hash, created_at, dedup_key, passport_expiry, verified_as, terms_version, guardian_consented) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				handle, displayName, hash, at, tk.dedup, tk.expiry, tk.verifiedAs, currentTermsVersion, guardianFlag)
		}
		if err == nil {
			id, _ = res.LastInsertId()
			// 新帳號只預設訂閱「台社」版
			_, err = tx.Exec(`INSERT INTO forum_subscriptions (user_id, board_id, last_visited_at) VALUES (?, ?, ?)`, id, boardTaishe, at)
		}
		if err == nil {
			token, err = createSession(tx, id)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "users.handle") {
			s.tickets.restore(in.Ticket, tk)
			writeError(w, http.StatusConflict, "@"+handle+" 已經有人使用了，請換一個。")
		} else if strings.Contains(err.Error(), "users.dedup_key") {
			writeError(w, http.StatusConflict, "這本護照已經驗證過其他帳號。")
		} else {
			s.tickets.restore(in.Ticket, tk)
			log.Printf("insert user: %v", err)
			writeError(w, http.StatusInternalServerError, "無法建立帳號，請稍後再試。")
		}
		return
	}
	s.tickets.complete(in.Ticket, completedTicket{userID: id, handle: handle, recoveryHash: hash, expires: tk.expires})
	if len(removable) > 0 {
		s.removeMedia(removable)
	}
	if replacedOldID != 0 {
		s.publicCache.clear()
		s.recordAttempt("replaced", id)
		if len(oldDevices) > 0 {
			s.notifyDevices(oldDevices, replacedOldID, notice{Title: "台社安全提醒", Body: "有人使用效期更新的新換發護照取代了原本的帳號，舊帳號已停用並登出。", To: map[string]any{"tab": "profile"}})
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":    token,
		"recovery": code,
		"account": account{
			ID: id, Handle: handle, DisplayName: displayName, Verified: true, VerifiedAs: tk.verifiedAs, CreatedAt: at,
			AllowMentions: true, NotifyReply: true, NotifyMention: true, NotifyLike: true, NotifyReport: false,
		},
	})
}

func (s *server) reclaimAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ticket        string `json:"ticket"`
		Recovery      string `json:"recovery"`
		AcceptedTerms bool   `json:"accepted_terms"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.AcceptedTerms {
		writeError(w, http.StatusBadRequest, "請先閱讀並同意服務條款與隱私政策。")
		return
	}
	var code, nextHash string
	if strings.TrimSpace(in.Recovery) != "" {
		var ok bool
		code, nextHash, ok = parseClientRecovery(in.Recovery)
		if !ok {
			writeError(w, http.StatusBadRequest, "備用碼格式不正確。")
			return
		}
		if done, exists := s.tickets.completed(in.Ticket); exists && done.handle == "" && done.recoveryHash == nextHash {
			a, err := s.scanAccount(s.db.QueryRow(accountSelect+` FROM users WHERE id = ? AND suspended_at IS NULL AND recovery_hash = ?`, done.userID, nextHash))
			if err == nil {
				if token, serr := createSession(s.db, a.ID); serr == nil {
					writeJSON(w, http.StatusOK, map[string]any{"token": token, "recovery": code, "account": a})
					return
				}
			}
		}
	}
	valid, exhausted := s.tickets.check(in.Ticket)
	if !valid {
		writeError(w, http.StatusForbidden, "請先使用效期更新的新換發護照驗證台灣人身分。")
		return
	}
	if exhausted {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error": "護照驗證已逾時，請重新驗證護照。",
			"code":  "ticket_exhausted",
		})
		return
	}
	tk, ok := s.tickets.consume(in.Ticket)
	if !ok {
		writeError(w, http.StatusForbidden, "請先使用效期更新的新換發護照驗證台灣人身分。")
		return
	}
	if tk.replaces == 0 {
		writeError(w, http.StatusConflict, "這本護照尚未建立台社帳號。")
		return
	}
	if code == "" {
		code, nextHash = newRecovery()
	}
	var a account
	var token string
	var oldDevices []pushDevice
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		var bannedTx int
		if berr := tx.QueryRow(`SELECT count(*) FROM banned_identities WHERE dedup_key = ?`, tk.dedup).Scan(&bannedTx); berr != nil {
			err = berr
		} else if bannedTx > 0 {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "這個身分已遭永久停權，無法建立帳號。",
				"code":  "banned",
			})
			return
		}
		var oldExpiry string
		var suspended sql.NullString
		if err == nil {
			a, err = s.scanAccount(tx.QueryRow(accountSelect+`, passport_expiry, suspended_at FROM users WHERE dedup_key = ?`, tk.dedup),
				&oldExpiry, &suspended)
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "這本護照尚未建立台社帳號。")
			return
		}
		if err == nil && (suspended.Valid || oldExpiry == "" || tk.expiry <= oldExpiry) {
			writeError(w, http.StatusConflict, "無法使用這本護照接手帳號。")
			return
		}
		if err == nil {
			if drows, derr := tx.Query(`SELECT token, sandbox, key FROM devices WHERE user_id = ?`, a.ID); derr == nil {
				for drows.Next() {
					var d pushDevice
					if drows.Scan(&d.token, &d.sandbox, &d.key) == nil {
						oldDevices = append(oldDevices, d)
					}
				}
				drows.Close()
			}
		}
		for _, q := range []string{
			`DELETE FROM sessions WHERE user_id = ?`,
			`DELETE FROM devices WHERE user_id = ?`,
			`DELETE FROM passkeys WHERE user_id = ?`,
		} {
			if err == nil {
				_, err = tx.Exec(q, a.ID)
			}
		}
		if err == nil {
			guardianFlag := 0
			if tk.guardianConsented {
				guardianFlag = 1
			}
			_, err = tx.Exec(`UPDATE users SET recovery_hash = ?, passport_expiry = ?, terms_version = ?, guardian_consented = CASE WHEN ? = 1 THEN 1 ELSE guardian_consented END WHERE id = ?`, nextHash, tk.expiry, currentTermsVersion, guardianFlag, a.ID)
		}
		if err == nil {
			token, err = createSession(tx, a.ID)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("reclaim account: %v", err)
		writeError(w, http.StatusInternalServerError, "無法接手帳號，請稍後再試。")
		return
	}
	s.tickets.complete(in.Ticket, completedTicket{userID: a.ID, recoveryHash: nextHash, expires: tk.expires})
	s.recordAttempt("reclaimed", a.ID)
	s.recordNotification(a.ID, "security", 0, "帳號安全提醒", "你的帳號已使用效期更新的新換發護照接手，所有舊的登入憑證與通行密鑰均已失效。", 0, true, true)
	if len(oldDevices) > 0 {
		s.notifyDevices(oldDevices, a.ID, notice{Title: "台社安全提醒", Body: "你的帳號已使用效期更新的新換發護照接手，所有舊的登入憑證與通行密鑰均已失效。", To: map[string]any{"tab": "profile", "kind": "security"}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "recovery": code, "account": a})
}

type suspendedInfo struct {
	Token          string      `json:"token,omitempty"`
	Handle         string      `json:"handle"`
	SuspendedAt    string      `json:"suspended_at"`
	Rule           string      `json:"rule"`
	Reason         string      `json:"reason"`
	LogID          int64       `json:"log_id,omitempty"`
	CaseCode       string      `json:"case_code,omitempty"`
	AppealDeadline string      `json:"appeal_deadline"`
	CanAppeal      bool        `json:"can_appeal"`
	Appeal         *appealInfo `json:"appeal,omitempty"`
}

type appealInfo struct {
	ID        int64  `json:"id"`
	LogID     int64  `json:"log_id"`
	Reason    string `json:"reason"`
	Status    string `json:"status"`
	Decision  string `json:"decision"`
	CreatedAt string `json:"created_at"`
	DecidedAt string `json:"decided_at,omitempty"`
}

const currentTermsVersion = "v1.0"

func (s *server) loadSuspendedInfo(userID int64, includeToken bool) suspendedInfo {
	var info suspendedInfo
	var logID sql.NullInt64
	_ = s.db.QueryRow(`SELECT handle, COALESCE(suspended_at, ''), suspend_rule, suspend_reason, suspend_log_id FROM users WHERE id = ?`, userID).
		Scan(&info.Handle, &info.SuspendedAt, &info.Rule, &info.Reason, &logID)
	var logAppealStatus string
	if logID.Valid {
		info.LogID = logID.Int64
		_ = s.db.QueryRow(`SELECT case_code, COALESCE(appeal_status, '') FROM moderation_logs WHERE id = ?`, logID.Int64).Scan(&info.CaseCode, &logAppealStatus)
	}
	deadline := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339, info.SuspendedAt); err == nil {
		deadline = t.Add(s.caps.appealWindow)
	}
	info.AppealDeadline = deadline.Format(time.RFC3339)
	if info.LogID > 0 {
		var ap appealInfo
		var decided sql.NullString
		err := s.db.QueryRow(`SELECT id, log_id, reason, status, decision, created_at, decided_at FROM appeals WHERE log_id = ? AND user_id = ?`, info.LogID, userID).
			Scan(&ap.ID, &ap.LogID, &ap.Reason, &ap.Status, &ap.Decision, &ap.CreatedAt, &decided)
		if err == nil {
			ap.DecidedAt = decided.String
			info.Appeal = &ap
		} else if logAppealStatus == "" {
			info.CanAppeal = time.Now().UTC().Before(deadline)
		}
	}
	if includeToken {
		info.Token = s.appealTokens.issue(userID)
	}
	return info
}

func (s *server) scanAccount(row interface{ Scan(...any) error }, extra ...any) (account, error) {
	var a account
	var muted sql.NullString
	dest := append([]any{&a.ID, &a.Handle, &a.DisplayName, &a.Bio, &a.Avatar, &a.VerifiedAs, &a.CreatedAt, &muted, &a.HandleResetRequired,
		&a.AllowMentions, &a.NotifyReply, &a.NotifyMention, &a.NotifyLike, &a.NotifyReport}, extra...)
	err := row.Scan(dest...)
	a.Verified = true
	if muted.Valid && muted.String > now() {
		a.MutedUntil = muted.String
	}
	return a, err
}

const accountSelect = `SELECT id, handle, display_name, bio, avatar, verified_as, created_at, muted_until, handle_reset_required, allow_mentions, notify_reply, notify_mention, notify_like, notify_report`

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Handle   string `json:"handle"`
		Recovery string `json:"recovery"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	handle := strings.ToLower(strings.TrimSpace(in.Handle))
	if !s.logins.allow(throttleIP(r), s.caps.loginsPerIP, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "嘗試次數太多，請稍後再試。")
		return
	}
	var hash string
	var suspended sql.NullString
	// 被平台收回帳號名稱但尚未完成重設時，仍允許以原本的舊帳號搭配備用碼登入
	a, err := s.scanAccount(s.db.QueryRow(accountSelect+`, recovery_hash, suspended_at FROM users WHERE handle = ?1 OR (handle_reset_required = 1 AND handle_reset_from = ?1)`, handle), &hash, &suspended)
	if err != nil {
		hash = recoveryHash("")
	}
	match := subtle.ConstantTimeCompare([]byte(hash), []byte(recoveryHash(in.Recovery))) == 1
	if err != nil || !match {
		writeError(w, http.StatusUnauthorized, "帳號或備用碼不正確。")
		return
	}
	if suspended.Valid {
		// 永久停權不消耗備用碼，但回傳停權狀態與專屬申訴權杖供進入停權狀態頁
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":     "這個帳號已被永久停權。",
			"code":      "suspended",
			"suspended": s.loadSuspendedInfo(a.ID, true),
		})
		return
	}
	oldDevices := s.devicesOf(a.ID)
	code, next := newRecovery()
	var token string
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		var res sql.Result
		res, err = tx.Exec(`UPDATE users SET recovery_hash = ? WHERE id = ? AND recovery_hash = ?`, next, a.ID, hash)
		if err == nil {
			if n, _ := res.RowsAffected(); n != 1 {
				writeError(w, http.StatusUnauthorized, "帳號或備用碼不正確。")
				return
			}
			_, err = tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, a.ID)
		}
		if err == nil {
			_, err = tx.Exec(`DELETE FROM devices WHERE user_id = ?`, a.ID)
		}
		if err == nil {
			token, err = createSession(tx, a.ID)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("recovery login: %v", err)
		writeError(w, http.StatusInternalServerError, "無法登入，請稍後再試。")
		return
	}
	s.recordNotification(a.ID, "security", 0, "帳號安全提醒", "你的帳號剛用備用碼在另一支手機登入。不是你的話，你的備用碼可能外洩了。", 0, true, true)
	s.notifyDevices(oldDevices, a.ID, notice{Title: "台社安全提醒", Body: "你的帳號剛用備用碼在另一支手機登入。不是你的話，你的備用碼可能外洩了。", To: map[string]any{"tab": "profile", "kind": "security"}})
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "recovery": code, "account": a})
}

const (
	rpID     = "taishe.tw"
	rpOrigin = "https://taishe.tw"
)

type webauthnUser struct {
	acct       account
	userPrefix string
	suspended  bool
	creds      []webauthn.Credential
}

func (u webauthnUser) WebAuthnID() []byte {
	return []byte(u.userPrefix + strconv.FormatInt(u.acct.ID, 10))
}
func (u webauthnUser) WebAuthnName() string                       { return u.acct.Handle }
func (u webauthnUser) WebAuthnDisplayName() string                { return cmp.Or(u.acct.DisplayName, u.acct.Handle) }
func (u webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *server) loadWebAuthnUser(userID int64) (webauthnUser, error) {
	var wu webauthnUser
	var suspended sql.NullString
	a, err := s.scanAccount(s.db.QueryRow(accountSelect+`, suspended_at FROM users WHERE id = ?`, userID), &suspended)
	if err != nil {
		return wu, err
	}
	wu.acct = a
	wu.userPrefix = s.webauthnUserPrefix
	wu.suspended = suspended.Valid
	rows, err := s.db.Query(`SELECT credential FROM passkeys WHERE user_id = ?`, userID)
	if err != nil {
		return wu, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var c webauthn.Credential
		if rows.Scan(&raw) == nil && json.Unmarshal(raw, &c) == nil && len(c.ID) > 0 {
			wu.creds = append(wu.creds, c)
		}
	}
	return wu, rows.Err()
}

// 存完整 webauthn.Credential JSON：go-webauthn 驗證同步通行密鑰時會比對 BE/BS 旗標。
func (s *server) saveCredential(cred *webauthn.Credential) {
	if raw, err := json.Marshal(cred); err == nil {
		_, _ = s.db.Exec(`UPDATE passkeys SET credential = ?, last_used_at = ? WHERE id = ?`, raw, now(), cred.ID)
	}
}

func parseAssertion(id, userID, clientData, authData, sig []byte) (*protocol.ParsedCredentialAssertionData, error) {
	if len(id) == 0 {
		return nil, errors.New("missing credential id")
	}
	payload, err := json.Marshal(protocol.CredentialAssertionResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{
			Credential: protocol.Credential{ID: base64.RawURLEncoding.EncodeToString(id), Type: "public-key"},
			RawID:      id,
		},
		AssertionResponse: protocol.AuthenticatorAssertionResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: clientData},
			AuthenticatorData:     authData,
			Signature:             sig,
			UserHandle:            userID,
		},
	})
	if err != nil {
		return nil, err
	}
	return protocol.ParseCredentialRequestResponseBytes(payload)
}

func (s *server) passkeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyLogins.allow(throttleIP(r), s.caps.loginsPerIP, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "嘗試次數太多，請稍後再試。")
		return
	}
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		log.Printf("passkey login options: %v", err)
		writeError(w, http.StatusInternalServerError, "無法建立登入挑戰，請稍後再試。")
		return
	}
	s.challenges.save(0, "login", *session)
	writeJSON(w, http.StatusOK, map[string]any{"challenge": []byte(assertion.Response.Challenge)})
}

func (s *server) passkeyLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID                []byte `json:"id"`
		UserID            []byte `json:"user_id"`
		ClientData        []byte `json:"client_data"`
		AuthenticatorData []byte `json:"authenticator_data"`
		Signature         []byte `json:"signature"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	parsed, err := parseAssertion(in.ID, in.UserID, in.ClientData, in.AuthenticatorData, in.Signature)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "通行密鑰驗證失敗，請再試一次。")
		return
	}
	ch, fresh := s.challenges.take(parsed.Response.CollectedClientData.Challenge)
	if !fresh || ch.user != 0 || ch.kind != "login" {
		writeError(w, http.StatusUnauthorized, "通行密鑰驗證失敗，請再試一次。")
		return
	}
	u, cred, err := s.wa.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		var uid int64
		if err := s.db.QueryRow(`SELECT user_id FROM passkeys WHERE id = ?`, rawID).Scan(&uid); err != nil {
			return nil, err
		}
		if string(userHandle) != s.webauthnUserPrefix+strconv.FormatInt(uid, 10) {
			return nil, errors.New("user handle mismatch")
		}
		return s.loadWebAuthnUser(uid)
	}, ch.session, parsed)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "通行密鑰驗證失敗，請再試一次。")
		return
	}
	wu := u.(webauthnUser)
	if wu.suspended {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":     "這個帳號已被永久停權。",
			"code":      "suspended",
			"suspended": s.loadSuspendedInfo(wu.acct.ID, true),
		})
		return
	}
	s.saveCredential(cred)
	token, err := createSession(s.db, wu.acct.ID)
	if err != nil {
		log.Printf("create session: %v", err)
		writeError(w, http.StatusInternalServerError, "無法登入，請稍後再試。")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "account": wu.acct})
}

func (s *server) passkeyOptions(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.confirmed(w, r, user) {
		return
	}
	wu, err := s.loadWebAuthnUser(user)
	if err != nil {
		log.Printf("load account: %v", err)
		writeError(w, http.StatusInternalServerError, "無法建立通行密鑰，請稍後再試。")
		return
	}
	creation, session, err := s.wa.BeginRegistration(wu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		log.Printf("begin registration: %v", err)
		writeError(w, http.StatusInternalServerError, "無法建立通行密鑰，請稍後再試。")
		return
	}
	s.challenges.save(user, "register", *session)
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": []byte(creation.Response.Challenge),
		"user_id":   wu.WebAuthnID(),
		"name":      wu.acct.Handle,
	})
}

func (s *server) addPasskey(w http.ResponseWriter, r *http.Request, user int64) {
	var in struct {
		ID          []byte `json:"id"`
		ClientData  []byte `json:"client_data"`
		Attestation []byte `json:"attestation"`
		Label       string `json:"label"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.ID) == 0 {
		writeError(w, http.StatusBadRequest, "通行密鑰的格式不正確。")
		return
	}
	// 只存裝置型別，不存可能含真實姓名的自訂裝置名稱
	var label string
	switch strings.ToLower(strings.TrimSpace(in.Label)) {
	case "iphone":
		label = "iPhone"
	case "ipad":
		label = "iPad"
	case "mac", "macos":
		label = "Mac"
	case "android":
		label = "Android"
	case "web", "browser":
		label = "Web"
	default:
		label = "裝置"
	}
	payload, err := json.Marshal(protocol.CredentialCreationResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{
			Credential: protocol.Credential{ID: base64.RawURLEncoding.EncodeToString(in.ID), Type: "public-key"},
			RawID:      in.ID,
		},
		AttestationResponse: protocol.AuthenticatorAttestationResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: in.ClientData},
			AttestationObject:     in.Attestation,
		},
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "通行密鑰的格式不正確。")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, "通行密鑰的格式不正確。")
		return
	}
	ch, fresh := s.challenges.take(parsed.Response.CollectedClientData.Challenge)
	if !fresh || ch.user != user || ch.kind != "register" {
		writeError(w, http.StatusBadRequest, "通行密鑰驗證失敗，請再試一次。")
		return
	}
	wu, err := s.loadWebAuthnUser(user)
	if err != nil {
		log.Printf("load account: %v", err)
		writeError(w, http.StatusInternalServerError, "無法建立通行密鑰，請稍後再試。")
		return
	}
	cred, err := s.wa.CreateCredential(wu, ch.session, parsed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "通行密鑰驗證失敗，請再試一次。")
		return
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		log.Printf("marshal passkey: %v", err)
		writeError(w, http.StatusInternalServerError, "無法建立通行密鑰，請稍後再試。")
		return
	}
	if _, err := s.db.Exec(`INSERT INTO passkeys (id, user_id, credential, label, created_at) VALUES (?, ?, ?, ?, ?)`, cred.ID, user, raw, label, now()); err != nil {
		if strings.Contains(err.Error(), "passkeys.id") {
			writeError(w, http.StatusConflict, "這個通行密鑰已經登記過了。")
		} else {
			log.Printf("insert passkey: %v", err)
			writeError(w, http.StatusInternalServerError, "無法建立通行密鑰，請稍後再試。")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) listPasskeys(w http.ResponseWriter, r *http.Request, user int64) {
	rows, err := s.db.Query(`SELECT id, label, created_at, COALESCE(last_used_at, '') FROM passkeys WHERE user_id = ? ORDER BY created_at DESC`, user)
	if err != nil {
		log.Printf("list passkeys: %v", err)
		writeError(w, http.StatusInternalServerError, "無法讀取通行密鑰清單，請稍後再試。")
		return
	}
	defer rows.Close()
	type item struct {
		ID         string `json:"id"`
		Label      string `json:"label"`
		CreatedAt  string `json:"created_at"`
		LastUsedAt string `json:"last_used_at,omitempty"`
	}
	list := []item{}
	for rows.Next() {
		var rawID []byte
		var it item
		if err := rows.Scan(&rawID, &it.Label, &it.CreatedAt, &it.LastUsedAt); err != nil {
			log.Printf("scan passkey: %v", err)
			writeError(w, http.StatusInternalServerError, "無法讀取通行密鑰清單，請稍後再試。")
			return
		}
		it.ID = base64.RawURLEncoding.EncodeToString(rawID)
		list = append(list, it)
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *server) deletePasskey(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.confirmed(w, r, user) {
		return
	}
	rawID, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil || len(rawID) == 0 {
		writeError(w, http.StatusBadRequest, "通行密鑰代碼不正確。")
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("delete passkey: %v", err)
		writeError(w, http.StatusInternalServerError, "無法移除通行密鑰，請稍後再試。")
		return
	}
	defer tx.Rollback()
	var exists, total int
	if err := tx.QueryRow(`SELECT count(*) FROM passkeys WHERE id = ? AND user_id = ?`, rawID, user).Scan(&exists); err != nil {
		log.Printf("delete passkey: %v", err)
		writeError(w, http.StatusInternalServerError, "無法移除通行密鑰，請稍後再試。")
		return
	}
	if exists == 0 {
		writeError(w, http.StatusNotFound, "找不到這把通行密鑰。")
		return
	}
	if err := tx.QueryRow(`SELECT count(*) FROM passkeys WHERE user_id = ?`, user).Scan(&total); err != nil {
		log.Printf("delete passkey: %v", err)
		writeError(w, http.StatusInternalServerError, "無法移除通行密鑰，請稍後再試。")
		return
	}
	if total <= 1 {
		writeError(w, http.StatusConflict, "至少須保留一把通行密鑰，請先新增其他通行密鑰再移除。")
		return
	}
	if _, err := tx.Exec(`DELETE FROM passkeys WHERE id = ? AND user_id = ?`, rawID, user); err != nil {
		log.Printf("delete passkey: %v", err)
		writeError(w, http.StatusInternalServerError, "無法移除通行密鑰，請稍後再試。")
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("delete passkey: %v", err)
		writeError(w, http.StatusInternalServerError, "無法移除通行密鑰，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type challenges struct {
	mu    sync.Mutex
	open  map[string]challenge
	calls int
	peak  int
}

type challenge struct {
	user    int64
	kind    string
	session webauthn.SessionData
	expires time.Time
}

func (c *challenges) save(user int64, kind string, session webauthn.SessionData) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := time.Now()
	c.calls++
	if c.calls%4096 == 0 || len(c.open) >= maxChallenges {
		for k, ch := range c.open {
			if !ch.expires.After(at) {
				delete(c.open, k)
			}
		}
	}
	if user != 0 {
		for k, ch := range c.open {
			if ch.user == user {
				delete(c.open, k)
			}
		}
	}
	for len(c.open) >= maxChallenges {
		var victim, anonVictim string
		var victimExp, anonExp time.Time
		for k, ch := range c.open {
			if ch.user == 0 && (anonVictim == "" || ch.expires.Before(anonExp)) {
				anonVictim, anonExp = k, ch.expires
			}
			if victim == "" || ch.expires.Before(victimExp) {
				victim, victimExp = k, ch.expires
			}
		}
		if anonVictim != "" {
			delete(c.open, anonVictim)
		} else {
			delete(c.open, victim)
		}
	}
	c.open[session.Challenge] = challenge{user: user, kind: kind, session: session, expires: at.Add(5 * time.Minute)}
	c.peak = max(c.peak, len(c.open))
}

func (c *challenges) take(key string) (challenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.open[key]
	delete(c.open, key)
	return ch, ok && ch.expires.After(time.Now())
}

func (c *challenges) prune() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at := time.Now()
	for k, ch := range c.open {
		if !ch.expires.After(at) {
			delete(c.open, k)
		}
	}
	if len(c.open) == 0 && c.peak > 0 {
		c.open = map[string]challenge{}
		c.peak = 0
	} else if c.peak > 1024 && len(c.open) < c.peak/4 {
		fresh := make(map[string]challenge, len(c.open))
		maps.Copy(fresh, c.open)
		c.open = fresh
		c.peak = len(fresh)
	}
}

func (s *server) me(w http.ResponseWriter, r *http.Request, user int64) {
	var passkeys, others, unread int
	at := now()
	a, err := s.scanAccount(s.db.QueryRow(accountSelect+`,
		(SELECT count(*) FROM passkeys WHERE user_id = users.id),
		(SELECT count(*) FROM sessions WHERE user_id = users.id AND expires_at > ?2) - 1,
		(SELECT count(*) FROM notifications WHERE user_id = users.id AND read_at IS NULL AND counted = 1)
		FROM users WHERE id = ?1`, user, at), &passkeys, &others, &unread)
	if err != nil {
		log.Printf("load account: %v", err)
		writeError(w, http.StatusInternalServerError, "無法讀取帳號資料，請稍後再試。")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		account
		Passkeys            int `json:"passkeys"`
		Others              int `json:"others"`
		UnreadNotifications int `json:"unread_notifications"`
	}{a, passkeys, max(others, 0), unread})
}

func (s *server) checkNotMuted(w http.ResponseWriter, user int64) bool {
	var muted sql.NullString
	var resetRequired bool
	_ = s.db.QueryRow(`SELECT muted_until, handle_reset_required FROM users WHERE id = ?`, user).Scan(&muted, &resetRequired)
	if resetRequired {
		writeError(w, http.StatusForbidden, "你的帳號名稱已遭收回，請先重新設定帳號。")
		return false
	}
	if muted.Valid && muted.String > now() {
		writeError(w, http.StatusForbidden, fmt.Sprintf("你的帳號目前處於禁言期間（至 %s），暫時無法執行這項操作。", taipeiDate(muted.String)))
		return false
	}
	return true
}

func (s *server) resetHandle(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.edits.allow("handle:"+fmt.Sprint(user), 20, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "嘗試次數太多，請稍後再試。")
		return
	}
	var in struct {
		Handle string `json:"handle"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	handle := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(in.Handle), "@"))
	if !handleRe.MatchString(handle) {
		writeError(w, http.StatusBadRequest, "帳號長度為 3 到 20 個字元，只能使用小寫英文字母、數字和底線。")
		return
	}
	if reservedHandles[handle] {
		writeError(w, http.StatusConflict, "@"+handle+" 為系統保留名稱，請換一個。")
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("reset handle begin: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更新帳號，請稍後再試。")
		return
	}
	defer tx.Rollback()
	var required bool
	if err := tx.QueryRow(`SELECT handle_reset_required FROM users WHERE id = ?`, user).Scan(&required); err != nil {
		writeError(w, http.StatusInternalServerError, "無法更新帳號，請稍後再試。")
		return
	}
	if !required {
		writeError(w, http.StatusForbidden, "帳號建立後無法自行更改。")
		return
	}
	var buried int
	_ = tx.QueryRow(`SELECT count(*) FROM tombstones WHERE handle = ?`, handle).Scan(&buried)
	if buried > 0 {
		writeError(w, http.StatusConflict, "@"+handle+" 無法再使用，請換一個。")
		return
	}
	var taken int
	_ = tx.QueryRow(`SELECT count(*) FROM users WHERE handle = ? AND id != ?`, handle, user).Scan(&taken)
	if taken > 0 {
		writeError(w, http.StatusConflict, "@"+handle+" 已經有人使用了，請換一個。")
		return
	}
	if _, err := tx.Exec(`UPDATE users SET handle = ?, handle_reset_required = 0, handle_reset_from = '' WHERE id = ?`, handle, user); err != nil {
		if strings.Contains(err.Error(), "users.handle") {
			writeError(w, http.StatusConflict, "@"+handle+" 已經有人使用了，請換一個。")
			return
		}
		log.Printf("reset handle update: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更新帳號，請稍後再試。")
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("reset handle commit: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更新帳號，請稍後再試。")
		return
	}
	s.me(w, r, user)
}

func (s *server) updateMe(w http.ResponseWriter, r *http.Request, user int64) {
	var in struct {
		DisplayName   *string `json:"display_name"`
		Bio           *string `json:"bio"`
		AllowMentions *bool   `json:"allow_mentions"`
		NotifyReply   *bool   `json:"notify_reply"`
		NotifyMention *bool   `json:"notify_mention"`
		NotifyLike    *bool   `json:"notify_like"`
		NotifyReport  *bool   `json:"notify_report"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.DisplayName == nil && in.Bio == nil && in.AllowMentions == nil && in.NotifyReply == nil && in.NotifyMention == nil && in.NotifyLike == nil && in.NotifyReport == nil {
		writeError(w, http.StatusBadRequest, "請提供要修改的欄位。")
		return
	}
	if (in.DisplayName != nil || in.Bio != nil) && !s.checkNotMuted(w, user) {
		return
	}
	if in.DisplayName != nil {
		name, ok := cleanDisplayName(*in.DisplayName)
		if !ok {
			writeError(w, http.StatusBadRequest, "顯示名稱最多 20 個字，且不能換行。")
			return
		}
		if _, err := s.db.Exec(`UPDATE users SET display_name = ? WHERE id = ?`, name, user); err != nil {
			log.Printf("update display name: %v", err)
			writeError(w, http.StatusInternalServerError, "無法儲存設定，請稍後再試。")
			return
		}
	}
	if in.Bio != nil {
		bio, msg := cleanBio(*in.Bio)
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		if _, err := s.db.Exec(`UPDATE users SET bio = ? WHERE id = ?`, bio, user); err != nil {
			log.Printf("update bio: %v", err)
			writeError(w, http.StatusInternalServerError, "無法儲存設定，請稍後再試。")
			return
		}
	}
	if in.AllowMentions != nil {
		_, _ = s.db.Exec(`UPDATE users SET allow_mentions = ? WHERE id = ?`, *in.AllowMentions, user)
	}
	if in.NotifyReply != nil {
		_, _ = s.db.Exec(`UPDATE users SET notify_reply = ? WHERE id = ?`, *in.NotifyReply, user)
	}
	if in.NotifyMention != nil {
		_, _ = s.db.Exec(`UPDATE users SET notify_mention = ? WHERE id = ?`, *in.NotifyMention, user)
	}
	if in.NotifyLike != nil {
		_, _ = s.db.Exec(`UPDATE users SET notify_like = ? WHERE id = ?`, *in.NotifyLike, user)
	}
	if in.NotifyReport != nil {
		_, _ = s.db.Exec(`UPDATE users SET notify_report = ? WHERE id = ?`, *in.NotifyReport, user)
	}
	s.me(w, r, user)
}

func (s *server) setAvatar(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.checkNotMuted(w, user) {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		if in.Name != "" {
			var n int
			err = tx.QueryRow(`SELECT count(*) FROM media WHERE name = ? AND owner_id = ? AND post_id IS NULL AND held_until IS NULL`, in.Name, user).Scan(&n)
			if err == nil && n != 1 {
				writeError(w, http.StatusBadRequest, "請先上傳圖片。")
				return
			}
		}
		if err == nil {
			_, err = tx.Exec(`UPDATE users SET avatar = ? WHERE id = ?`, in.Name, user)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("set avatar: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更換大頭貼，請稍後再試。")
		return
	}
	s.me(w, r, user)
}

func (s *server) exportMe(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		writeError(w, http.StatusUnauthorized, "登入已失效，請重新登入。")
		return
	}
	var user int64
	if uid, valid := s.appealTokens.lookup(token); valid {
		user = uid
	} else if err := s.db.QueryRow(`SELECT s.user_id FROM sessions s JOIN users u ON u.id = s.user_id AND u.suspended_at IS NULL WHERE s.token_hash = ? AND s.expires_at > ?`,
		hashHex(token), now()).Scan(&user); err != nil {
		writeError(w, http.StatusUnauthorized, "登入已失效，請重新登入。")
		return
	}
	if !s.lookups.allow(fmt.Sprint("user:", user), s.caps.lookupsPerHour, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "操作太頻繁，請稍後再試。")
		return
	}
	type exportAccount struct {
		Handle              string `json:"handle"`
		DisplayName         string `json:"display_name"`
		Bio                 string `json:"bio"`
		Avatar              string `json:"avatar"`
		VerifiedAs          string `json:"verified_as"`
		CreatedAt           string `json:"created_at"`
		TermsVersion        string `json:"terms_version,omitempty"`
		GuardianConsented   bool   `json:"guardian_consented,omitempty"`
		PassportExpiry      string `json:"passport_expiry,omitempty"`
		MutedUntil          string `json:"muted_until,omitempty"`
		SuspendedAt         string `json:"suspended_at,omitempty"`
		SuspendRule         string `json:"suspend_rule,omitempty"`
		SuspendReason       string `json:"suspend_reason,omitempty"`
		ViolationLevel      int    `json:"violation_level,omitempty"`
		LastViolationAt     string `json:"last_violation_at,omitempty"`
		HandleResetRequired bool   `json:"handle_reset_required,omitempty"`
		HandleResetFrom     string `json:"handle_reset_from,omitempty"`
		AllowMentions       bool   `json:"allow_mentions"`
		NotifyReply         bool   `json:"notify_reply"`
		NotifyMention       bool   `json:"notify_mention"`
		NotifyLike          bool   `json:"notify_like"`
		NotifyReport        bool   `json:"notify_report"`
	}
	var acct exportAccount
	if err := s.db.QueryRow(`SELECT handle, display_name, bio, avatar, verified_as, created_at, terms_version, guardian_consented, passport_expiry,
		COALESCE(muted_until, ''), COALESCE(suspended_at, ''), suspend_rule, suspend_reason, violation_level, COALESCE(last_violation_at, ''),
		handle_reset_required, handle_reset_from, allow_mentions, notify_reply, notify_mention, notify_like, notify_report
		FROM users WHERE id = ?`, user).
		Scan(&acct.Handle, &acct.DisplayName, &acct.Bio, &acct.Avatar, &acct.VerifiedAs, &acct.CreatedAt, &acct.TermsVersion, &acct.GuardianConsented, &acct.PassportExpiry,
			&acct.MutedUntil, &acct.SuspendedAt, &acct.SuspendRule, &acct.SuspendReason, &acct.ViolationLevel, &acct.LastViolationAt,
			&acct.HandleResetRequired, &acct.HandleResetFrom, &acct.AllowMentions, &acct.NotifyReply, &acct.NotifyMention, &acct.NotifyLike, &acct.NotifyReport); err != nil {
		log.Printf("export account: %v", err)
		writeError(w, http.StatusInternalServerError, "無法匯出資料，請稍後再試。")
		return
	}
	type exportPasskey struct {
		Label      string `json:"label"`
		CreatedAt  string `json:"created_at"`
		LastUsedAt string `json:"last_used_at,omitempty"`
	}
	passkeys := []exportPasskey{}
	if rows, err := s.db.Query(`SELECT label, created_at, COALESCE(last_used_at, '') FROM passkeys WHERE user_id = ? ORDER BY created_at DESC`, user); err == nil {
		for rows.Next() {
			var pk exportPasskey
			if rows.Scan(&pk.Label, &pk.CreatedAt, &pk.LastUsedAt) == nil {
				passkeys = append(passkeys, pk)
			}
		}
		rows.Close()
	}
	type exportAttempt struct {
		Result string `json:"result"`
		At     string `json:"at"`
	}
	attempts := []exportAttempt{}
	if rows, err := s.db.Query(`SELECT result, at FROM passport_attempts WHERE owner = ? ORDER BY rowid DESC`, user); err == nil {
		for rows.Next() {
			var att exportAttempt
			if rows.Scan(&att.Result, &att.At) == nil {
				attempts = append(attempts, att)
			}
		}
		rows.Close()
	}
	subs := []string{}
	if rows, err := s.db.Query(`SELECT b.name FROM forum_subscriptions f JOIN forum_boards b ON b.id = f.board_id WHERE f.user_id = ? ORDER BY b.sort_order`, user); err == nil {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil {
				subs = append(subs, name)
			}
		}
		rows.Close()
	}
	hidden := []string{}
	if rows, err := s.db.Query(`SELECT b.name FROM hidden_boards h JOIN forum_boards b ON b.id = h.board_id WHERE h.user_id = ? ORDER BY b.sort_order`, user); err == nil {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil {
				hidden = append(hidden, name)
			}
		}
		rows.Close()
	}
	blocked := []string{}
	if rows, err := s.db.Query(`SELECT u.handle FROM blocks b JOIN users u ON u.id = b.target_id WHERE b.user_id = ? ORDER BY b.created_at DESC`, user); err == nil {
		for rows.Next() {
			var handle string
			if rows.Scan(&handle) == nil {
				blocked = append(blocked, handle)
			}
		}
		rows.Close()
	}
	mutedPosts := []int64{}
	if rows, err := s.db.Query(`SELECT post_id FROM post_mutes WHERE user_id = ? ORDER BY post_id DESC`, user); err == nil {
		for rows.Next() {
			var pid int64
			if rows.Scan(&pid) == nil {
				mutedPosts = append(mutedPosts, pid)
			}
		}
		rows.Close()
	}
	mediaByPost := map[int64][]string{}
	if rows, err := s.db.Query(`SELECT post_id, name FROM media WHERE owner_id = ? AND post_id IS NOT NULL ORDER BY post_id, position`, user); err == nil {
		for rows.Next() {
			var pid int64
			var name string
			if rows.Scan(&pid, &name) == nil {
				mediaByPost[pid] = append(mediaByPost[pid], name)
			}
		}
		rows.Close()
	}
	type exportEdit struct {
		Title        string `json:"title,omitempty"`
		Text         string `json:"text"`
		MediaChanged bool   `json:"media_changed,omitempty"`
		EditedAt     string `json:"edited_at"`
	}
	editsByPost := map[int64][]exportEdit{}
	if rows, err := s.db.Query(`SELECT e.post_id, e.title, e.text, e.media_changed, e.edited_at
		FROM forum_edits e JOIN forum_posts p ON p.id = e.post_id
		WHERE p.author_id = ? AND p.deleted_at IS NULL AND p.removed_at IS NULL ORDER BY e.post_id, e.id`, user); err == nil {
		for rows.Next() {
			var pid int64
			var ed exportEdit
			if rows.Scan(&pid, &ed.Title, &ed.Text, &ed.MediaChanged, &ed.EditedAt) == nil {
				editsByPost[pid] = append(editsByPost[pid], ed)
			}
		}
		rows.Close()
	}
	type exportPost struct {
		ID        int64        `json:"id"`
		ParentID  int64        `json:"parent_id,omitempty"`
		Board     string       `json:"board"`
		Title     string       `json:"title,omitempty"`
		Text      string       `json:"text"`
		Photos    []string     `json:"photos,omitempty"`
		Edits     []exportEdit `json:"edits,omitempty"`
		CreatedAt string       `json:"created_at"`
		EditedAt  string       `json:"edited_at,omitempty"`
		Likes     int          `json:"likes"`
		Replies   int          `json:"replies"`
	}
	posts, replies := []exportPost{}, []exportPost{}
	if rows, err := s.db.Query(`SELECT p.id, COALESCE(p.parent_id, 0), COALESCE(b.name, ''), p.title, p.text, p.created_at, COALESCE(p.edited_at, ''), p.likes, p.replies
		FROM forum_posts p LEFT JOIN forum_boards b ON b.id = p.board_id
		WHERE p.author_id = ? AND p.deleted_at IS NULL AND p.removed_at IS NULL ORDER BY p.id`, user); err == nil {
		for rows.Next() {
			var p exportPost
			if rows.Scan(&p.ID, &p.ParentID, &p.Board, &p.Title, &p.Text, &p.CreatedAt, &p.EditedAt, &p.Likes, &p.Replies) == nil {
				p.Photos = mediaByPost[p.ID]
				p.Edits = editsByPost[p.ID]
				if p.ParentID == 0 {
					posts = append(posts, p)
				} else {
					replies = append(replies, p)
				}
			}
		}
		rows.Close()
	}
	type exportRef struct {
		PostID    int64  `json:"post_id"`
		ParentID  int64  `json:"parent_id,omitempty"`
		Board     string `json:"board"`
		Author    string `json:"author"`
		Title     string `json:"title,omitempty"`
		Text      string `json:"text"`
		CreatedAt string `json:"created_at"`
	}
	saved := []exportRef{}
	if rows, err := s.db.Query(`SELECT p.id, COALESCE(p.parent_id, 0), COALESCE(b.name, ''), COALESCE(u.handle, ''), p.title, p.text, p.created_at
		FROM forum_saves sv JOIN forum_posts p ON p.id = sv.post_id
		LEFT JOIN forum_boards b ON b.id = p.board_id
		LEFT JOIN users u ON u.id = p.author_id
		WHERE sv.user_id = ? AND u.suspended_at IS NULL AND p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL ORDER BY sv.id DESC`, user); err == nil {
		for rows.Next() {
			var sv exportRef
			if rows.Scan(&sv.PostID, &sv.ParentID, &sv.Board, &sv.Author, &sv.Title, &sv.Text, &sv.CreatedAt) == nil {
				saved = append(saved, sv)
			}
		}
		rows.Close()
	}
	likes := []exportRef{}
	if rows, err := s.db.Query(`SELECT p.id, COALESCE(p.parent_id, 0), COALESCE(b.name, ''), COALESCE(u.handle, ''), p.title, p.text, p.created_at
		FROM forum_likes l JOIN forum_posts p ON p.id = l.post_id
		LEFT JOIN forum_boards b ON b.id = p.board_id
		LEFT JOIN users u ON u.id = p.author_id
		WHERE l.user_id = ? AND u.suspended_at IS NULL AND p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL ORDER BY l.id DESC`, user); err == nil {
		for rows.Next() {
			var lk exportRef
			if rows.Scan(&lk.PostID, &lk.ParentID, &lk.Board, &lk.Author, &lk.Title, &lk.Text, &lk.CreatedAt) == nil {
				likes = append(likes, lk)
			}
		}
		rows.Close()
	}
	type exportNotification struct {
		Kind      string `json:"kind"`
		PostID    int64  `json:"post_id,omitempty"`
		Title     string `json:"title"`
		Body      string `json:"body"`
		LogID     int64  `json:"log_id,omitempty"`
		Pinned    bool   `json:"pinned,omitempty"`
		ReadAt    string `json:"read_at,omitempty"`
		CreatedAt string `json:"created_at"`
	}
	notifications := []exportNotification{}
	if rows, err := s.db.Query(`SELECT kind, COALESCE(post_id, 0), title, body, COALESCE(log_id, 0), pinned, COALESCE(read_at, ''), created_at
		FROM notifications WHERE user_id = ? ORDER BY id DESC`, user); err == nil {
		for rows.Next() {
			var n exportNotification
			if rows.Scan(&n.Kind, &n.PostID, &n.Title, &n.Body, &n.LogID, &n.Pinned, &n.ReadAt, &n.CreatedAt) == nil {
				notifications = append(notifications, n)
			}
		}
		rows.Close()
	}
	// 只匯出本人送出的檢舉，絕不匯出他人對本人的檢舉以保護檢舉人
	type exportReport struct {
		Kind       string `json:"kind"`
		TargetID   int64  `json:"target_id"`
		Reason     string `json:"reason"`
		Note       string `json:"note,omitempty"`
		CreatedAt  string `json:"created_at"`
		ResolvedAt string `json:"resolved_at,omitempty"`
		Outcome    string `json:"outcome,omitempty"`
	}
	reports := []exportReport{}
	if rows, err := s.db.Query(`SELECT kind, target_id, reason, note, created_at, COALESCE(resolved_at, ''), outcome
		FROM reports WHERE reporter_id = ? ORDER BY id DESC`, user); err == nil {
		for rows.Next() {
			var rp exportReport
			if rows.Scan(&rp.Kind, &rp.TargetID, &rp.Reason, &rp.Note, &rp.CreatedAt, &rp.ResolvedAt, &rp.Outcome) == nil {
				reports = append(reports, rp)
			}
		}
		rows.Close()
	}
	type exportAppeal struct {
		Reason    string `json:"reason"`
		Status    string `json:"status"`
		Decision  string `json:"decision,omitempty"`
		CreatedAt string `json:"created_at"`
		DecidedAt string `json:"decided_at,omitempty"`
	}
	type exportModeration struct {
		CaseCode     string        `json:"case_code"`
		TargetPostID int64         `json:"target_post_id,omitempty"`
		BoardName    string        `json:"board_name,omitempty"`
		Rule         string        `json:"rule"`
		Action       string        `json:"action"`
		Summary      string        `json:"summary"`
		AppealStatus string        `json:"appeal_status,omitempty"`
		CreatedAt    string        `json:"created_at"`
		Appeal       *exportAppeal `json:"appeal,omitempty"`
	}
	moderation := []exportModeration{}
	if rows, err := s.db.Query(`SELECT ml.case_code, COALESCE(ml.target_post_id, 0), ml.board_name, ml.rule, ml.action, ml.summary, ml.appeal_status, ml.created_at,
		COALESCE(a.id, 0), COALESCE(a.reason, ''), COALESCE(a.status, ''), COALESCE(a.decision, ''), COALESCE(a.created_at, ''), COALESCE(a.decided_at, '')
		FROM moderation_logs ml LEFT JOIN appeals a ON a.log_id = ml.id AND a.user_id = ml.target_user_id
		WHERE ml.target_user_id = ? ORDER BY ml.id DESC`, user); err == nil {
		for rows.Next() {
			var m exportModeration
			var aid int64
			var ap exportAppeal
			if rows.Scan(&m.CaseCode, &m.TargetPostID, &m.BoardName, &m.Rule, &m.Action, &m.Summary, &m.AppealStatus, &m.CreatedAt,
				&aid, &ap.Reason, &ap.Status, &ap.Decision, &ap.CreatedAt, &ap.DecidedAt) == nil {
				if aid > 0 {
					m.Appeal = &ap
				}
				moderation = append(moderation, m)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exported_at":       now(),
		"account":           acct,
		"passkeys":          passkeys,
		"passport_attempts": attempts,
		"subscriptions":     subs,
		"hidden_boards":     hidden,
		"blocked":           blocked,
		"muted_posts":       mutedPosts,
		"posts":             posts,
		"replies":           replies,
		"saved":             saved,
		"likes":             likes,
		"notifications":     notifications,
		"reports":           reports,
		"moderation":        moderation,
	})
}

type proof struct {
	ID                []byte `json:"id"`
	UserID            []byte `json:"user_id"`
	ClientData        []byte `json:"client_data"`
	AuthenticatorData []byte `json:"authenticator_data"`
	Signature         []byte `json:"signature"`
	Recovery          string `json:"recovery"`
}

func (s *server) confirmOptions(w http.ResponseWriter, r *http.Request, user int64) {
	wu, err := s.loadWebAuthnUser(user)
	if err != nil {
		log.Printf("confirm options: %v", err)
		writeError(w, http.StatusInternalServerError, "無法建立驗證挑戰，請稍後再試。")
		return
	}
	ids := [][]byte{}
	for _, c := range wu.creds {
		ids = append(ids, c.ID)
	}
	if len(wu.creds) > 0 {
		assertion, session, err := s.wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			log.Printf("begin confirm: %v", err)
			writeError(w, http.StatusInternalServerError, "無法建立驗證挑戰，請稍後再試。")
			return
		}
		s.challenges.save(user, "confirm", *session)
		writeJSON(w, http.StatusOK, map[string]any{"challenge": []byte(assertion.Response.Challenge), "credentials": ids})
	} else {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		writeJSON(w, http.StatusOK, map[string]any{"challenge": b, "credentials": ids})
	}
}

func (s *server) confirmed(w http.ResponseWriter, r *http.Request, user int64) bool {
	if !s.confirms.allow(fmt.Sprint("user:", user), s.caps.confirmsPer5Min, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "嘗試次數太多，請稍後再試。")
		return false
	}
	var p proof
	if !readJSON(w, r, &p) {
		return false
	}
	ok := false
	if p.Recovery != "" {
		var hash string
		_ = s.db.QueryRow(`SELECT recovery_hash FROM users WHERE id = ?`, user).Scan(&hash)
		ok = subtle.ConstantTimeCompare([]byte(hash), []byte(recoveryHash(p.Recovery))) == 1
	} else if parsed, err := parseAssertion(p.ID, p.UserID, p.ClientData, p.AuthenticatorData, p.Signature); err == nil {
		ch, fresh := s.challenges.take(parsed.Response.CollectedClientData.Challenge)
		if fresh && ch.user == user && ch.kind == "confirm" {
			if wu, err := s.loadWebAuthnUser(user); err == nil {
				if cred, err := s.wa.ValidateLogin(wu, ch.session, parsed); err == nil {
					s.saveCredential(cred)
					ok = true
				}
			}
		}
	}
	if !ok {
		writeError(w, http.StatusForbidden, "無法確認是你本人，請再試一次。")
	}
	return ok
}

func (s *server) rotateRecovery(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.confirmed(w, r, user) {
		return
	}
	code, hash := newRecovery()
	if _, err := s.db.Exec(`UPDATE users SET recovery_hash = ? WHERE id = ?`, hash, user); err != nil {
		log.Printf("rotate recovery: %v", err)
		writeError(w, http.StatusInternalServerError, "無法產生新的備用碼，請稍後再試。")
		return
	}
	s.tickets.invalidateUser(user)
	writeJSON(w, http.StatusOK, map[string]string{"recovery": code})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, user int64) {
	var in struct {
		Device string `json:"device"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	_ = json.NewDecoder(r.Body).Decode(&in)
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashHex(token))
	if in.Device != "" {
		_, _ = s.db.Exec(`DELETE FROM devices WHERE token = ? AND user_id = ?`, in.Device, user)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) logoutOthers(w http.ResponseWriter, r *http.Request, user int64) {
	var in struct {
		Device string `json:"device"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	_ = json.NewDecoder(r.Body).Decode(&in)
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, user, hashHex(token))
	_, _ = s.db.Exec(`DELETE FROM devices WHERE user_id = ? AND token != ?`, user, in.Device)
	s.tickets.invalidateUser(user)
	w.WriteHeader(http.StatusNoContent)
}

func pruneEmptyAncestors(tx *sql.Tx, parentID int64) error {
	for cur := parentID; cur > 0; {
		if _, err := tx.Exec(`UPDATE forum_posts SET replies = max(0, replies - 1) WHERE id = ?`, cur); err != nil {
			return err
		}
		var nextParent sql.NullInt64
		var deletedAt, removedAt, hiddenAt sql.NullString
		var replies int
		if err := tx.QueryRow(`SELECT parent_id, deleted_at, removed_at, hidden_at, replies FROM forum_posts WHERE id = ?`, cur).
			Scan(&nextParent, &deletedAt, &removedAt, &hiddenAt, &replies); err != nil {
			return nil
		}
		if deletedAt.Valid && !removedAt.Valid && !hiddenAt.Valid && replies == 0 && nextParent.Valid {
			cur = nextParent.Int64
		} else {
			break
		}
	}
	return nil
}

// 帳號自行刪除與新換發護照覆蓋舊本共用：保留 180 天存證凍結圖檔、清空公開文為空殼並寫入墓碑
func purgeUser(tx *sql.Tx, user int64, handle, at string) ([]string, error) {
	var removable []string
	var leafParents []int64
	if rows, err := tx.Query(`SELECT parent_id FROM forum_posts WHERE author_id = ? AND parent_id IS NOT NULL AND deleted_at IS NULL AND removed_at IS NULL AND replies = 0`, user); err == nil {
		for rows.Next() {
			var pid int64
			if rows.Scan(&pid) == nil {
				leafParents = append(leafParents, pid)
			}
		}
		rows.Close()
	}
	// 處於 180 天存證凍結中的圖片不得刪除，其餘在交易內鎖定刪除並取回檔名
	if _, err := tx.Exec(`UPDATE media SET post_id = NULL WHERE owner_id = ?1 AND held_until IS NOT NULL AND held_until > ?2`, user, at); err != nil {
		return nil, err
	}
	rows, err := tx.Query(`DELETE FROM media WHERE owner_id = ?1 AND (held_until IS NULL OR held_until <= ?2) RETURNING name`, user, at)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			removable = append(removable, name)
		}
	}
	rows.Close()
	for _, q := range []string{
		`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1) OR post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1))`,
		`DELETE FROM forum_edits WHERE post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1)`,
		`UPDATE forum_posts SET likes = max(0, likes - 1) WHERE id IN (SELECT post_id FROM forum_likes WHERE user_id = ?1)`,
		`DELETE FROM forum_likes WHERE user_id = ?1`,
		`DELETE FROM forum_saves WHERE user_id = ?1`,
		`UPDATE moderation_logs SET appeal_status = '' WHERE target_user_id = ?1 AND appeal_status = 'pending'`,
		`UPDATE forum_posts SET author_id = NULL, title = '', text = '', deleted_at = COALESCE(deleted_at, ?2), hidden_at = NULL, edited_at = NULL WHERE author_id = ?1`,
		`DELETE FROM users WHERE id = ?1`,
	} {
		if _, err := tx.Exec(q, user, at); err != nil {
			return nil, err
		}
	}
	for _, pid := range leafParents {
		if err := pruneEmptyAncestors(tx, pid); err != nil {
			return nil, err
		}
	}
	if handle != "" && !strings.HasPrefix(handle, "r_") {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO tombstones (handle) VALUES (?)`, handle); err != nil {
			return nil, err
		}
	}
	return removable, nil
}

func (s *server) deleteAccount(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.confirmed(w, r, user) {
		return
	}
	at := now()
	var removable []string
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		var handle string
		var dedup []byte
		var mutedUntil sql.NullString
		err = tx.QueryRow(`SELECT handle, dedup_key, muted_until FROM users WHERE id = ?`, user).Scan(&handle, &dedup, &mutedUntil)
		if err == nil {
			removable, err = purgeUser(tx, user, handle, at)
		}
		// 刪帳號後進 30 天冷卻期；若處於禁言期間刪帳號，冷卻期改為「禁言期滿日＋30 天」，並取整到日尾避免與刪帳時間精確到秒對回
		if err == nil && len(dedup) > 0 && s.caps.deleteCooldown > 0 {
			base := time.Now().UTC()
			if mutedUntil.Valid {
				if t, perr := time.Parse(time.RFC3339, mutedUntil.String); perr == nil && t.After(base) {
					base = t
				}
			}
			end := base.Add(s.caps.deleteCooldown).UTC()
			until := time.Date(end.Year(), end.Month(), end.Day(), 23, 59, 59, 0, time.UTC).Format(time.RFC3339)
			_, err = tx.Exec(`INSERT INTO passport_cooldowns (dedup_key, until) VALUES (?, ?)
				ON CONFLICT (dedup_key) DO UPDATE SET until = excluded.until`, dedup, until)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("delete account: %v", err)
		writeError(w, http.StatusInternalServerError, "無法刪除帳號，請稍後再試。")
		return
	}
	s.publicCache.clear()
	s.removeMedia(removable)
	w.WriteHeader(http.StatusNoContent)
}

//go:embed csca.pem
var cscaPEM []byte

var (
	errForeign           = errors.New("不是台灣的護照")
	errNotOrdinary       = errors.New("不是普通護照")
	errUnderage          = errors.New("未滿 13 歲")
	oidLDSSecurityObject = asn1.ObjectIdentifier{2, 23, 136, 1, 1, 1}
	oidMessageDigest     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidRSAPSS            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	digests              = map[string]crypto.Hash{
		"2.16.840.1.101.3.4.2.1": crypto.SHA256,
		"2.16.840.1.101.3.4.2.2": crypto.SHA384,
		"2.16.840.1.101.3.4.2.3": crypto.SHA512,
		"2.16.840.1.101.3.4.2.4": crypto.SHA224,
	}
	idRe  = regexp.MustCompile(`^[A-Z][1289][0-9]{8}$`)
	docRe = regexp.MustCompile(`^[A-Z0-9]{6,9}$`)
)

const maxDERDepth = 32

func passportID(dg1, sod []byte) (string, string, time.Time, bool, error) {
	var none time.Time
	roots := cscaPEM
	if path := os.Getenv("TAISHE_CSCA"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", "", none, false, err
		}
		roots = b
	}
	if len(dg1) > 4<<10 || len(sod) > 16<<10 {
		return "", "", none, false, errors.New("護照資料太大")
	}
	// 先解析 DG1 確認發照國，否則真實外國護照會先在領務局 CSCA 驗章失敗，永遠拿不到外國護照專屬錯誤
	dg1DER, _, err := der(dg1, 0)
	if err != nil {
		return "", "", none, false, fmt.Errorf("DG1 不是 BER：%w", err)
	}
	var outer, inner asn1.RawValue
	if _, err := asn1.Unmarshal(dg1DER, &outer); err != nil || outer.Tag != 1 {
		return "", "", none, false, errors.New("DG1 的外層不對")
	}
	if _, err := asn1.Unmarshal(outer.Bytes, &inner); err != nil || inner.Tag != 31 || len(inner.Bytes) != 88 {
		return "", "", none, false, errors.New("DG1 不是護照的 MRZ")
	}
	mrz := string(inner.Bytes)
	line := mrz[44:]
	if mrz[0] != 'P' || mrz[2:5] != "TWN" || line[10:13] != "TWN" {
		return "", "", none, false, errForeign
	}
	// 領事事務局已註銷護照名單（資料集 138746）僅收錄國人普通護照，拒絕外交（PD）與公務（PO）護照以免繞過註銷比對
	if mrz[1] != '<' {
		return "", "", none, false, errNotOrdinary
	}
	sod, _, err = der(sod, 0)
	if err != nil {
		return "", "", none, false, fmt.Errorf("SOD 不是 BER：%w", err)
	}
	var wrap asn1.RawValue
	if _, err := asn1.Unmarshal(sod, &wrap); err != nil || wrap.Class != asn1.ClassApplication || wrap.Tag != 23 {
		return "", "", none, false, errors.New("SOD 的外層不對")
	}
	var info struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(wrap.Bytes, &info); err != nil {
		return "", "", none, false, fmt.Errorf("SOD 的 ContentInfo：%w", err)
	}
	var signed struct {
		Version int
		Digests asn1.RawValue
		Encap   struct {
			Type    asn1.ObjectIdentifier
			Content []byte `asn1:"explicit,tag:0"`
		}
		Certs   asn1.RawValue `asn1:"optional,tag:0"`
		CRLs    asn1.RawValue `asn1:"optional,tag:1"`
		Signers []struct {
			Version   int
			SID       asn1.RawValue
			Digest    pkix.AlgorithmIdentifier
			Attrs     asn1.RawValue `asn1:"tag:0"`
			Algorithm pkix.AlgorithmIdentifier
			Signature []byte
			Unsigned  asn1.RawValue `asn1:"optional,tag:1"`
		} `asn1:"set"`
	}
	if _, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil {
		return "", "", none, false, fmt.Errorf("SOD 的 SignedData：%w", err)
	}
	if len(signed.Signers) != 1 || !signed.Encap.Type.Equal(oidLDSSecurityObject) {
		return "", "", none, false, errors.New("SOD 簽的不是一個簽署人的 LDSSecurityObject")
	}
	certs, err := x509.ParseCertificates(signed.Certs.Bytes)
	if err != nil || len(certs) == 0 {
		return "", "", none, false, fmt.Errorf("SOD 裡的 DS 憑證讀不了：%v", err)
	}
	var cscas []*x509.Certificate
	for rest := roots; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			cscas = append(cscas, c)
		}
	}
	signer := signed.Signers[0]
	var sidIssuer []byte
	var sidSerial *big.Int
	var sidSKI []byte
	if signer.SID.Class == asn1.ClassContextSpecific && signer.SID.Tag == 0 {
		sidSKI = signer.SID.Bytes
	} else {
		var ias struct {
			Issuer asn1.RawValue
			Serial *big.Int
		}
		if _, perr := asn1.Unmarshal(signer.SID.FullBytes, &ias); perr == nil && ias.Serial != nil {
			sidIssuer, sidSerial = ias.Issuer.FullBytes, ias.Serial
		}
	}
	var ds, fallbackDS *x509.Certificate
	for _, cert := range certs {
		if cert.IsCA {
			continue
		}
		if !slices.ContainsFunc(cscas, func(c *x509.Certificate) bool { return cert.CheckSignatureFrom(c) == nil }) {
			continue
		}
		if len(sidSKI) > 0 && bytes.Equal(cert.SubjectKeyId, sidSKI) {
			ds = cert
			break
		}
		if sidSerial != nil && bytes.Equal(cert.RawIssuer, sidIssuer) && cert.SerialNumber.Cmp(sidSerial) == 0 {
			ds = cert
			break
		}
		if fallbackDS == nil {
			fallbackDS = cert
		}
	}
	if ds == nil {
		ds = fallbackDS
	}
	if ds == nil {
		return "", "", none, false, errors.New("DS 憑證不是領事事務局的 CSCA 簽的")
	}
	nowTime := time.Now()
	if nowTime.Before(ds.NotBefore) || nowTime.After(ds.NotAfter) {
		return "", "", none, false, errors.New("DS 憑證不在效期內")
	}
	hash, ok := digests[signer.Digest.Algorithm.String()]
	if !ok {
		return "", "", none, false, fmt.Errorf("SOD 用的雜湊 %v 不收", signer.Digest.Algorithm)
	}
	attrs := slices.Clone(signer.Attrs.FullBytes)
	attrs[0] = 0x31
	var list []struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue `asn1:"set"`
	}
	if _, err := asn1.UnmarshalWithParams(attrs, &list, "set"); err != nil {
		return "", "", none, false, errors.New("SOD 的 signed attributes 不對")
	}
	var digest []byte
	for _, a := range list {
		if a.Type.Equal(oidMessageDigest) {
			_, _ = asn1.Unmarshal(a.Values.Bytes, &digest)
		}
	}
	h := hash.New()
	h.Write(signed.Encap.Content)
	if !bytes.Equal(digest, h.Sum(nil)) {
		return "", "", none, false, errors.New("SOD 的 messageDigest 對不上")
	}
	h = hash.New()
	h.Write(attrs)
	sum := h.Sum(nil)
	switch pub := ds.PublicKey.(type) {
	case *rsa.PublicKey:
		if signer.Algorithm.Algorithm.Equal(oidRSAPSS) {
			err = rsa.VerifyPSS(pub, hash, sum, signer.Signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hash})
		} else {
			err = rsa.VerifyPKCS1v15(pub, hash, sum, signer.Signature)
		}
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, sum, signer.Signature) {
			err = errors.New("ECDSA")
		}
	default:
		err = errors.New("不認得的公鑰")
	}
	if err != nil {
		return "", "", none, false, fmt.Errorf("SOD 的簽章驗不過：%w", err)
	}
	var lds struct {
		Version int
		Hash    pkix.AlgorithmIdentifier
		Groups  []struct {
			Number int
			Hash   []byte
		}
		Info asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(signed.Encap.Content, &lds); err != nil {
		return "", "", none, false, errors.New("LDSSecurityObject 不對")
	}
	groupHash, ok := digests[lds.Hash.Algorithm.String()]
	if !ok {
		return "", "", none, false, fmt.Errorf("資料群用的雜湊 %v 不收", lds.Hash.Algorithm)
	}
	h = groupHash.New()
	h.Write(dg1)
	matched := false
	for _, g := range lds.Groups {
		matched = matched || g.Number == 1 && bytes.Equal(g.Hash, h.Sum(nil))
	}
	if !matched {
		return "", "", none, false, errors.New("DG1 的雜湊對不上 SOD")
	}
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	birth, err := time.ParseInLocation("060102", line[13:19], loc)
	if err != nil {
		return "", "", none, false, errors.New("MRZ 的出生日期不對")
	}
	nowTaipei := time.Now().In(loc)
	// MRZ 出生年只有兩位數，落在未來時回推一百年（滿 100 歲以上受限於 MRZ 格式無法與幼童區分）
	if birth.After(nowTaipei) {
		birth = birth.AddDate(-100, 0, 0)
	}
	todayTaipei := time.Date(nowTaipei.Year(), nowTaipei.Month(), nowTaipei.Day(), 0, 0, 0, 0, loc)
	if birth.AddDate(13, 0, 0).After(todayTaipei) {
		return "", "", none, false, errUnderage
	}
	minor := birth.AddDate(18, 0, 0).After(todayTaipei)
	expiry, err := time.ParseInLocation("060102", line[21:27], loc)
	if err != nil {
		return "", "", none, false, errors.New("MRZ 的效期不對")
	}
	doc := strings.TrimRight(line[0:9], "<")
	if !docRe.MatchString(doc) {
		return "", "", none, false, errors.New("MRZ 的護照號碼不對")
	}
	// 新式統一證號刻意不讀標示來源地的第 3 碼；無戶籍國民選用欄為空時改用護照號碼（依規範推論，待借實體護照補測）
	id := strings.TrimRight(line[28:42], "<")
	if id == "" {
		return "pno:" + doc, doc, expiry, minor, nil
	}
	if !idRe.MatchString(id) {
		return "", "", none, false, errors.New("MRZ 的選用欄不是證號")
	}
	return id, doc, expiry, minor, nil
}

func der(b []byte, depth int) ([]byte, []byte, error) {
	if depth > maxDERDepth {
		return nil, nil, errors.New("巢狀層數過深")
	}
	if len(b) < 2 {
		return nil, nil, errors.New("太短")
	}
	n := 1
	if b[0]&0x1f == 0x1f {
		for n < len(b) && b[n]&0x80 != 0 {
			n++
		}
		n++
	}
	if n >= len(b) {
		return nil, nil, errors.New("標籤沒完")
	}
	tag, compound := b[:n], b[0]&0x20 != 0
	size, body := int(b[n]), b[n+1:]
	switch {
	case size == 0x80:
		if !compound {
			return nil, nil, errors.New("primitive 的長度不定")
		}
		size = -1
	case size > 0x80:
		k := size & 0x7f
		if k > 4 || k > len(body) {
			return nil, nil, errors.New("長度太長")
		}
		size = 0
		for _, c := range body[:k] {
			size = size<<8 | int(c)
		}
		body = body[k:]
	}
	var content, rest []byte
	if compound {
		inner := body
		if size >= 0 {
			if size > len(body) {
				return nil, nil, errors.New("長度超過資料")
			}
			inner, rest = body[:size], body[size:]
		}
		for {
			if size < 0 && len(inner) >= 2 && inner[0] == 0 && inner[1] == 0 {
				rest = inner[2:]
				break
			}
			if size >= 0 && len(inner) == 0 {
				break
			}
			child, more, err := der(inner, depth+1)
			if err != nil {
				return nil, nil, err
			}
			if b[0] == 0x24 {
				if child[0] != 0x04 {
					return nil, nil, errors.New("分段的 OCTET STRING 裡有別的東西")
				}
				header := 2
				if child[1] > 0x80 {
					header += int(child[1] & 0x7f)
				}
				content = append(content, child[header:]...)
			} else {
				content = append(content, child...)
			}
			inner = more
		}
	} else {
		if size > len(body) {
			return nil, nil, errors.New("長度超過資料")
		}
		content, rest = body[:size], body[size:]
	}
	if b[0] == 0x24 {
		tag = []byte{0x04}
	}
	out := append([]byte{}, tag...)
	if len(content) < 0x80 {
		out = append(out, byte(len(content)))
	} else {
		var digits []byte
		for l := len(content); l > 0; l >>= 8 {
			digits = append([]byte{byte(l)}, digits...)
		}
		out = append(append(out, 0x80|byte(len(digits))), digits...)
	}
	return append(out, content...), rest, nil
}

const (
	defaultRevokedURL     = "https://www.boca.gov.tw/dl-2562-dd0fead6dc2440f680a84df1c492b62a.html"
	defaultRevokedMetaURL = "https://data.gov.tw/api/v2/rest/dataset/138746"
	revokedCacheMagic     = "TSRVK01\n"
	revokedHeaderLen      = 8 + 10 + 8 + 4
	maxRevokedTarBytes    = 128 << 20
	maxRevokedXMLBytes    = 128 << 20
	maxRevokedSumBytes    = 4 << 10
	maxRevokedMetaBytes   = 1 << 20
	minRevokedPassports   = 100_000
	maxRevokedPassports   = 10_000_000
	revokedFetchAlertAge  = 24 * time.Hour
	revokedDataStaleDays  = 14 // 涵蓋春節最長 9 天連假，避免領務局休假停更誤報
	revokedAlertCooldown  = 24 * time.Hour
)

var errRevokedURLMoved = errors.New("領事事務局下載連結已失效或非 tar 檔案")

type revokedSnapshot struct {
	updateDate string
	fetchedAt  time.Time
	entries    [][9]byte
}

func (s *revokedSnapshot) has(doc string) bool {
	key, ok := packPassportNumber(doc)
	if !ok {
		return false
	}
	_, found := slices.BinarySearchFunc(s.entries, key, func(a, b [9]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	return found
}

// 只於驗證入口比對，不回頭清查既有帳號（清單無註銷原因且大多為正常換照，並守只驗一次承諾）；亦不自動同步領務局 CSCA CRL（實測為空且無固定 API）
type revokedStore struct {
	cachePath  string
	primaryURL string
	metaURL    string
	minCount   int
	client     *http.Client
	metaClient *http.Client
	now        func() time.Time
	alert      func(subject, msg string)
	current    atomic.Pointer[revokedSnapshot]

	mu               sync.Mutex
	discoveredURL    string
	firstFailAt      time.Time
	lastFailAlertAt  time.Time
	lastStaleAlertAt time.Time
}

func revokedCachePath(dbPath string) string {
	if p := strings.TrimSpace(os.Getenv("TAISHE_REVOKED_CACHE")); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(dbPath), "revoked-passports.bin")
}

func newRevokedStore(cachePath string) *revokedStore {
	primary := envOr("TAISHE_REVOKED_URL", defaultRevokedURL)
	meta := envOr("TAISHE_REVOKED_META_URL", defaultRevokedMetaURL)
	return newRevokedStoreWithURLs(cachePath, primary, meta, minRevokedPassports)
}

func newRevokedStoreWithURLs(cachePath, primaryURL, metaURL string, minCount int) *revokedStore {
	return &revokedStore{
		cachePath:  cachePath,
		primaryURL: primaryURL,
		metaURL:    metaURL,
		minCount:   minCount,
		client: &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("重新導向次數過多")
				}
				if !isAllowedRevokedURL(req.URL.String(), primaryURL) {
					return fmt.Errorf("拒絕跨站重新導向至 %s", req.URL.Host)
				}
				return nil
			},
		},
		metaClient: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("重新導向次數過多")
				}
				if !isAllowedMetaURL(req.URL.String(), metaURL) {
					return fmt.Errorf("拒絕中繼資料跨站重新導向至 %s", req.URL.Host)
				}
				return nil
			},
		},
		now: time.Now,
	}
}

func newStaticRevokedStore(passnos ...string) *revokedStore {
	entries := make([][9]byte, 0, len(passnos))
	for _, p := range passnos {
		if k, ok := packPassportNumber(p); ok {
			entries = append(entries, k)
		}
	}
	slices.SortFunc(entries, func(a, b [9]byte) int { return bytes.Compare(a[:], b[:]) })
	entries = slices.Compact(entries)
	now := time.Now().UTC()
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	r := &revokedStore{minCount: 0, now: time.Now}
	r.current.Store(&revokedSnapshot{
		updateDate: now.In(loc).Format("2006-01-02"),
		fetchedAt:  now,
		entries:    entries,
	})
	return r
}

func (r *revokedStore) check(doc string) (revoked, ready bool) {
	if r == nil {
		return false, false
	}
	snap := r.current.Load()
	if snap == nil {
		return false, false
	}
	return snap.has(doc), true
}

func (r *revokedStore) snapshot() *revokedSnapshot {
	if r == nil {
		return nil
	}
	return r.current.Load()
}

func (r *revokedStore) load() error {
	if r == nil || r.cachePath == "" {
		return os.ErrNotExist
	}
	snap, err := loadRevokedCache(r.cachePath, r.minCount)
	if err != nil {
		return err
	}
	r.current.Store(snap)
	return nil
}

func (r *revokedStore) runSync(ctx context.Context) {
	now := r.now()
	cur := r.current.Load()
	if cur != nil {
		r.checkStaleAlert(now)
	}
	consecutiveFails := 0
	if shouldSyncRevokedNow(now, cur) {
		if snap, err := r.sync(ctx); err != nil {
			log.Printf("revoked passports sync: %v", err)
			consecutiveFails++
		} else {
			log.Printf("revoked passports synced: %d entries (update_date=%s)", len(snap.entries), snap.updateDate)
		}
	}
	for {
		delay := nextRevokedSyncDelay(r.now(), r.current.Load(), consecutiveFails)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
		}
		if snap, err := r.sync(ctx); err != nil {
			log.Printf("revoked passports sync: %v", err)
			consecutiveFails++
		} else {
			log.Printf("revoked passports synced: %d entries (update_date=%s)", len(snap.entries), snap.updateDate)
			consecutiveFails = 0
		}
	}
}

func (r *revokedStore) checkStaleAlert(now time.Time) {
	r.mu.Lock()
	alerts := r.collectAlertsLocked(now, nil)
	alertFn := r.alert
	r.mu.Unlock()
	if alertFn != nil {
		for _, a := range alerts {
			alertFn(a.subject, a.msg)
		}
	}
}

type revokedAlert struct {
	subject string
	msg     string
}

func (r *revokedStore) sync(ctx context.Context) (*revokedSnapshot, error) {
	r.mu.Lock()
	now := r.now()
	targetURL := r.primaryURL
	if r.discoveredURL != "" {
		targetURL = r.discoveredURL
	}
	snap, err := r.downloadAndParse(ctx, targetURL, now)
	if err != nil && errors.Is(err, errRevokedURLMoved) && r.metaURL != "" {
		if discovered, derr := r.discoverURL(ctx); derr == nil && discovered != "" && discovered != targetURL {
			if snap2, err2 := r.downloadAndParse(ctx, discovered, now); err2 == nil {
				log.Printf("revoked passports: discovered new BOCA URL %s", discovered)
				r.discoveredURL = discovered
				snap, err = snap2, nil
			} else {
				err = fmt.Errorf("原始網址失效（%v），自動查詢新網址 %s 也失敗：%w", err, discovered, err2)
			}
		} else if derr != nil {
			err = fmt.Errorf("原始網址失效（%v），且查詢政府資料開放平臺失敗：%w", err, derr)
		}
	}
	var saveErr error
	if err == nil {
		cur := r.current.Load()
		if cur != nil && snap.updateDate < cur.updateDate {
			err = fmt.Errorf("領事事務局名單日期倒退（新=%s 舊=%s）", snap.updateDate, cur.updateDate)
		} else {
			if r.cachePath != "" {
				saveErr = saveRevokedCache(r.cachePath, snap)
			}
			r.current.Store(snap)
			if saveErr == nil {
				r.firstFailAt = time.Time{}
			}
		}
	}
	reportErr := err
	if reportErr == nil {
		reportErr = saveErr
	}
	if reportErr != nil && r.firstFailAt.IsZero() {
		r.firstFailAt = now
	}
	alerts := r.collectAlertsLocked(now, reportErr)
	alertFn := r.alert
	r.mu.Unlock()
	if alertFn != nil {
		for _, a := range alerts {
			alertFn(a.subject, a.msg)
		}
	}
	if reportErr != nil {
		return snap, reportErr
	}
	return snap, nil
}

func (r *revokedStore) collectAlertsLocked(now time.Time, syncErr error) []revokedAlert {
	var alerts []revokedAlert
	cur := r.current.Load()
	if cur == nil {
		if syncErr != nil && (r.lastFailAlertAt.IsZero() || now.Sub(r.lastFailAlertAt) >= revokedAlertCooldown) {
			r.lastFailAlertAt = now
			alerts = append(alerts, revokedAlert{
				subject: "[Taishe Revoked List] Unavailable",
				msg: fmt.Sprintf("台社尚未載入領事事務局已註銷護照名單，目前護照驗證已自動暫停（503）。\n錯誤：%v\n手動同步並重載：sudo -u taishe /usr/local/bin/taishe-api admin --db /var/lib/taishe/taishe.db revoked-passports sync && sudo systemctl restart taishe-api",
					syncErr),
			})
		}
		return alerts
	}
	if syncErr != nil && !r.firstFailAt.IsZero() && now.Sub(r.firstFailAt) >= revokedFetchAlertAge {
		if r.lastFailAlertAt.IsZero() || now.Sub(r.lastFailAlertAt) >= revokedAlertCooldown {
			r.lastFailAlertAt = now
			alerts = append(alerts, revokedAlert{
				subject: "[Taishe Revoked List] Sync Failing >24h",
				msg: fmt.Sprintf("已註銷護照名單連續更新失敗超過 24 小時，目前仍沿用舊快取（更新日期 %s，共 %d 筆）。\n最新錯誤：%v\n手動檢查：sudo -u taishe /usr/local/bin/taishe-api admin --db /var/lib/taishe/taishe.db revoked-passports status",
					cur.updateDate, len(cur.entries), syncErr),
			})
		}
	}
	if age := revokedDateAgeDays(now, cur.updateDate); age >= revokedDataStaleDays {
		if r.lastStaleAlertAt.IsZero() || now.Sub(r.lastStaleAlertAt) >= revokedAlertCooldown {
			r.lastStaleAlertAt = now
			alerts = append(alerts, revokedAlert{
				subject: "[Taishe Revoked List] Data Stale >14d",
				msg: fmt.Sprintf("領事事務局已註銷護照名單的資料日期（%s）已停滯 %d 天未更新，目前仍沿用現有快取（共 %d 筆）。\n請確認領事事務局開放資料是否改版或停更：sudo -u taishe /usr/local/bin/taishe-api admin --db /var/lib/taishe/taishe.db revoked-passports status",
					cur.updateDate, age, len(cur.entries)),
			})
		}
	}
	return alerts
}

func (r *revokedStore) downloadAndParse(ctx context.Context, targetURL string, now time.Time) (*revokedSnapshot, error) {
	if !isAllowedRevokedURL(targetURL, r.primaryURL) {
		return nil, fmt.Errorf("不允許的下載網址：%s", targetURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "taishe-api")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, fmt.Errorf("%w（HTTP %d）", errRevokedURLMoved, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下載領事事務局名單失敗（HTTP %d）", resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.HasPrefix(ct, "text/html") {
		return nil, fmt.Errorf("%w（回應為 HTML：%s）", errRevokedURLMoved, ct)
	}
	snap, err := parseRevokedTar(resp.Body, now, r.minCount)
	if err != nil {
		if errors.Is(err, tar.ErrHeader) {
			return nil, fmt.Errorf("%w：%v", errRevokedURLMoved, err)
		}
		return nil, err
	}
	return snap, nil
}

func (r *revokedStore) discoverURL(ctx context.Context) (string, error) {
	if !isAllowedMetaURL(r.metaURL, r.metaURL) {
		return "", fmt.Errorf("不允許的中繼資料網址：%s", r.metaURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.metaURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "taishe-api")
	resp, err := r.metaClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("政府資料開放平臺回應 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRevokedMetaBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxRevokedMetaBytes {
		return "", errors.New("政府資料開放平臺回應超過大小上限")
	}
	var meta struct {
		Success bool `json:"success"`
		Result  struct {
			Distribution []struct {
				Format string `json:"resourceFormat"`
				URL    string `json:"resourceDownloadUrl"`
			} `json:"distribution"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return "", fmt.Errorf("解析政府資料開放平臺 JSON 失敗：%w", err)
	}
	if !meta.Success {
		return "", errors.New("政府資料開放平臺回報查詢失敗")
	}
	var fallback string
	for _, d := range meta.Result.Distribution {
		u := strings.TrimSpace(d.URL)
		if !isAllowedRevokedURL(u, r.primaryURL) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(d.Format), "TAR") {
			return u, nil
		}
		if fallback == "" {
			fallback = u
		}
	}
	if fallback == "" {
		return "", errors.New("找不到符合領事事務局網域的下載網址")
	}
	return fallback, nil
}

func parseRevokedTar(r io.Reader, now time.Time, minCount int) (*revokedSnapshot, error) {
	tarLimit := &io.LimitedReader{R: r, N: maxRevokedTarBytes + 1}
	tr := tar.NewReader(tarLimit)
	var (
		hasXML     bool
		hasSum     bool
		gotSum     []byte
		wantSum    []byte
		updateDate string
		entries    [][9]byte
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("讀取 tar 檔頭失敗：%w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		base := path.Base(strings.ReplaceAll(hdr.Name, "\\", "/"))
		switch base {
		case "revoke_passno.xml":
			if hasXML {
				return nil, errors.New("tar 內出現重複的 revoke_passno.xml")
			}
			if hdr.Size > maxRevokedXMLBytes {
				return nil, fmt.Errorf("revoke_passno.xml 大小 %d 超過上限", hdr.Size)
			}
			hasXML = true
			h := sha256.New()
			xmlLimit := &io.LimitedReader{R: io.TeeReader(tr, h), N: maxRevokedXMLBytes + 1}
			dec := xml.NewDecoder(xmlLimit)
			// 領事事務局 XML 宣告 ANSI_X3.4-1968（即 US-ASCII），Go 標準庫預設只認 UTF-8
			dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
				switch strings.ToLower(strings.TrimSpace(charset)) {
				case "ansi_x3.4-1968", "us-ascii", "ascii", "utf-8", "utf8":
					return input, nil
				default:
					return nil, fmt.Errorf("不支援的 XML 編碼：%s", charset)
				}
			}
			initCap := min(max(minCount, 0), 1_000_000)
			entries = make([][9]byte, 0, initCap)
			seenRoot := false
			for {
				tok, terr := dec.Token()
				if errors.Is(terr, io.EOF) {
					break
				}
				if terr != nil {
					return nil, fmt.Errorf("解析 revoke_passno.xml 失敗：%w", terr)
				}
				se, ok := tok.(xml.StartElement)
				if !ok {
					continue
				}
				switch se.Name.Local {
				case "RevokePassnoList":
					if seenRoot {
						return nil, errors.New("revoke_passno.xml 出現重複根節點")
					}
					seenRoot = true
					for _, attr := range se.Attr {
						if attr.Name.Local == "update_date" {
							d, derr := parseRevokedDate(attr.Value, now)
							if derr != nil {
								return nil, derr
							}
							updateDate = d
						}
					}
				case "revoke":
					if !seenRoot {
						return nil, errors.New("revoke_passno.xml 缺少根節點 RevokePassnoList")
					}
					var raw string
					for _, attr := range se.Attr {
						if attr.Name.Local == "passno" {
							raw = attr.Value
							break
						}
					}
					key, ok := packPassportNumber(raw)
					if !ok {
						return nil, fmt.Errorf("revoke_passno.xml 含無效護照號碼：%q", raw)
					}
					if len(entries) >= maxRevokedPassports {
						return nil, fmt.Errorf("已註銷護照筆數超過上限 %d", maxRevokedPassports)
					}
					entries = append(entries, key)
				}
			}
			if _, err := io.Copy(io.Discard, xmlLimit); err != nil {
				return nil, err
			}
			if xmlLimit.N == 0 {
				return nil, errors.New("revoke_passno.xml 超過大小上限")
			}
			gotSum = h.Sum(nil)
		case "sha256sum.txt":
			if hasSum {
				return nil, errors.New("tar 內出現重複的 sha256sum.txt")
			}
			if hdr.Size > maxRevokedSumBytes {
				return nil, errors.New("sha256sum.txt 超過大小上限")
			}
			hasSum = true
			raw, err := io.ReadAll(io.LimitReader(tr, maxRevokedSumBytes+1))
			if err != nil {
				return nil, err
			}
			if len(raw) > maxRevokedSumBytes {
				return nil, errors.New("sha256sum.txt 超過大小上限")
			}
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				name := path.Base(strings.TrimPrefix(fields[1], "*"))
				if name == "revoke_passno.xml" {
					sum, derr := hex.DecodeString(fields[0])
					if derr != nil || len(sum) != sha256.Size {
						return nil, errors.New("sha256sum.txt 內的雜湊格式不對")
					}
					wantSum = sum
					break
				}
			}
		}
	}
	if tarLimit.N == 0 {
		return nil, errors.New("tar 檔案超過大小上限")
	}
	if !hasXML {
		return nil, errors.New("tar 內缺少 revoke_passno.xml")
	}
	if !hasSum || len(wantSum) != sha256.Size {
		return nil, errors.New("tar 內缺少有效的 sha256sum.txt")
	}
	if subtle.ConstantTimeCompare(gotSum, wantSum) != 1 {
		return nil, errors.New("revoke_passno.xml 的 SHA-256 與 sha256sum.txt 不符")
	}
	if updateDate == "" {
		return nil, errors.New("revoke_passno.xml 缺少 update_date")
	}
	slices.SortFunc(entries, func(a, b [9]byte) int { return bytes.Compare(a[:], b[:]) })
	entries = slices.Compact(entries)
	if len(entries) < minCount {
		return nil, fmt.Errorf("已註銷護照筆數 %d 低於下限 %d", len(entries), minCount)
	}
	if len(entries) > maxRevokedPassports {
		return nil, fmt.Errorf("已註銷護照筆數 %d 超過上限 %d", len(entries), maxRevokedPassports)
	}
	return &revokedSnapshot{
		updateDate: updateDate,
		fetchedAt:  now.UTC(),
		entries:    entries,
	}, nil
}

func saveRevokedCache(cachePath string, snap *revokedSnapshot) error {
	if len(snap.updateDate) != 10 {
		return fmt.Errorf("無效的更新日期：%q", snap.updateDate)
	}
	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".revoked-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	bw := bufio.NewWriterSize(tmp, 64<<10)
	h := sha256.New()
	mw := io.MultiWriter(bw, h)
	var header [revokedHeaderLen]byte
	copy(header[0:8], revokedCacheMagic)
	copy(header[8:18], snap.updateDate)
	binary.BigEndian.PutUint64(header[18:26], uint64(snap.fetchedAt.UTC().Unix()))
	binary.BigEndian.PutUint32(header[26:30], uint32(len(snap.entries)))
	if _, err := mw.Write(header[:]); err != nil {
		return err
	}
	for i := range snap.entries {
		if _, err := mw.Write(snap.entries[i][:]); err != nil {
			return err
		}
	}
	if _, err := bw.Write(h.Sum(nil)); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, cachePath); err != nil {
		return err
	}
	ok = true
	return nil
}

func loadRevokedCache(cachePath string, minCount int) (*revokedSnapshot, error) {
	info, err := os.Stat(cachePath)
	if err != nil {
		return nil, err
	}
	maxBytes := int64(revokedHeaderLen) + int64(maxRevokedPassports)*9 + sha256.Size
	if info.Size() < revokedHeaderLen+sha256.Size || info.Size() > maxBytes {
		return nil, fmt.Errorf("快取檔大小異常（%d bytes）", info.Size())
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, err
	}
	if len(raw) < revokedHeaderLen+sha256.Size || string(raw[:8]) != revokedCacheMagic {
		return nil, errors.New("快取檔格式標頭不符")
	}
	body, tail := raw[:len(raw)-sha256.Size], raw[len(raw)-sha256.Size:]
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(sum[:], tail) != 1 {
		return nil, errors.New("快取檔 SHA-256 校驗失敗")
	}
	updateDate := string(body[8:18])
	if _, err := time.Parse("2006-01-02", updateDate); err != nil {
		return nil, fmt.Errorf("快取檔日期無效：%q", updateDate)
	}
	fetchedAt := time.Unix(int64(binary.BigEndian.Uint64(body[18:26])), 0).UTC()
	count := int(binary.BigEndian.Uint32(body[26:30]))
	if count < minCount || count > maxRevokedPassports {
		return nil, fmt.Errorf("快取檔筆數 %d 超出合理範圍", count)
	}
	payload := body[revokedHeaderLen:]
	if len(payload) != count*9 {
		return nil, errors.New("快取檔長度與筆數不符")
	}
	entries := make([][9]byte, count)
	for i := range count {
		copy(entries[i][:], payload[i*9:(i+1)*9])
		if i > 0 && bytes.Compare(entries[i-1][:], entries[i][:]) >= 0 {
			return nil, errors.New("快取檔內容未嚴格排序")
		}
	}
	return &revokedSnapshot{
		updateDate: updateDate,
		fetchedAt:  fetchedAt,
		entries:    entries,
	}, nil
}

func packPassportNumber(raw string) ([9]byte, bool) {
	var out [9]byte
	s := strings.ToUpper(strings.TrimSpace(raw))
	if !docRe.MatchString(s) {
		return out, false
	}
	copy(out[:], s)
	return out, true
}

func parseRevokedDate(raw string, now time.Time) (string, error) {
	s := strings.TrimSpace(raw)
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	var parsed time.Time
	var err error
	for _, layout := range []string{"01/02/2006", "1/2/2006", "2006-01-02", "2006/01/02"} {
		parsed, err = time.ParseInLocation(layout, s, loc)
		if err == nil {
			break
		}
	}
	if err != nil {
		return "", fmt.Errorf("無法解析 update_date：%q", raw)
	}
	if parsed.Year() < 2020 {
		return "", fmt.Errorf("update_date 過早：%s", parsed.Format("2006-01-02"))
	}
	// 拒絕過遠的未來日期，防止異常日期經由防回滾機制卡死後續所有更新
	nowTP := now.In(loc)
	limit := time.Date(nowTP.Year(), nowTP.Month(), nowTP.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, 2)
	if parsed.After(limit) {
		return "", fmt.Errorf("update_date 落在未來：%s", parsed.Format("2006-01-02"))
	}
	return parsed.Format("2006-01-02"), nil
}

func revokedDateAgeDays(now time.Time, updateDate string) int {
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	d, err := time.ParseInLocation("2006-01-02", updateDate, loc)
	if err != nil {
		return 0
	}
	nowTP := now.In(loc)
	today := time.Date(nowTP.Year(), nowTP.Month(), nowTP.Day(), 0, 0, 0, 0, loc)
	if !today.After(d) {
		return 0
	}
	return int(today.Sub(d) / (24 * time.Hour))
}

func shouldSyncRevokedNow(now time.Time, snap *revokedSnapshot) bool {
	if snap == nil {
		return true
	}
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	nowTP := now.In(loc)
	todayTP := nowTP.Format("2006-01-02")
	if snap.updateDate >= todayTP {
		return false
	}
	today1015 := time.Date(nowTP.Year(), nowTP.Month(), nowTP.Day(), 10, 15, 0, 0, loc)
	return !nowTP.Before(today1015) && now.Sub(snap.fetchedAt) >= time.Hour
}

func nextRevokedSyncDelay(now time.Time, snap *revokedSnapshot, consecutiveFails int) time.Duration {
	if snap == nil {
		switch consecutiveFails {
		case 0, 1:
			return time.Minute
		case 2:
			return 5 * time.Minute
		case 3:
			return 15 * time.Minute
		default:
			return time.Hour
		}
	}
	if consecutiveFails > 0 {
		switch consecutiveFails {
		case 1:
			return 15 * time.Minute
		case 2:
			return time.Hour
		default:
			return 6 * time.Hour
		}
	}
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	nowTP := now.In(loc)
	todayTP := nowTP.Format("2006-01-02")
	today1015 := time.Date(nowTP.Year(), nowTP.Month(), nowTP.Day(), 10, 15, 0, 0, loc)
	today1815 := time.Date(nowTP.Year(), nowTP.Month(), nowTP.Day(), 18, 15, 0, 0, loc)
	tomorrow1015 := today1015.AddDate(0, 0, 1)
	if snap.updateDate >= todayTP {
		return max(tomorrow1015.Sub(nowTP), time.Hour)
	}
	if nowTP.Before(today1015) {
		return max(today1015.Sub(nowTP), time.Minute)
	}
	if nowTP.Before(today1815) {
		return time.Hour
	}
	return max(tomorrow1015.Sub(nowTP), time.Hour)
}

func isAllowedRevokedURL(candidate, primary string) bool {
	cu, err := url.Parse(strings.TrimSpace(candidate))
	if err != nil || cu.Host == "" || cu.User != nil {
		return false
	}
	pu, err := url.Parse(strings.TrimSpace(primary))
	if err != nil || pu.Host == "" {
		return false
	}
	if pu.Scheme == "https" {
		if cu.Scheme != "https" {
			return false
		}
		host := strings.ToLower(cu.Hostname())
		primaryHost := strings.ToLower(pu.Hostname())
		return host == primaryHost || strings.HasSuffix(host, "."+primaryHost) || host == "boca.gov.tw" || strings.HasSuffix(host, ".boca.gov.tw")
	}
	return cu.Scheme == pu.Scheme && cu.Host == pu.Host
}

func isAllowedMetaURL(candidate, base string) bool {
	cu, err := url.Parse(strings.TrimSpace(candidate))
	if err != nil || cu.Host == "" || cu.User != nil {
		return false
	}
	bu, err := url.Parse(strings.TrimSpace(base))
	if err != nil || bu.Host == "" {
		return false
	}
	if bu.Scheme == "https" {
		if cu.Scheme != "https" {
			return false
		}
		host := strings.ToLower(cu.Hostname())
		baseHost := strings.ToLower(bu.Hostname())
		return host == baseHost || strings.HasSuffix(host, "."+baseHost)
	}
	return cu.Scheme == bu.Scheme && cu.Host == bu.Host
}

const sessionLifetime = 90 * 24 * time.Hour

func createSession(exec interface {
	Exec(string, ...any) (sql.Result, error)
}, user int64) (string, error) {
	_, _ = exec.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, now())
	token := randomHex(32)
	_, err := exec.Exec(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`,
		hashHex(token), user, time.Now().UTC().Add(sessionLifetime).Format(time.RFC3339))
	return token, err
}

func (s *server) authed(h func(http.ResponseWriter, *http.Request, int64)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var user int64
		if ok {
			err := s.db.QueryRow(`SELECT s.user_id FROM sessions s
				JOIN users u ON u.id = s.user_id AND u.suspended_at IS NULL
				WHERE s.token_hash = ? AND s.expires_at > ?`, hashHex(token), now()).Scan(&user)
			ok = err == nil
		}
		if ok {
			h(w, r, user)
		} else {
			writeError(w, http.StatusUnauthorized, "登入已失效，請重新登入。")
		}
	}
}

func (s *server) open(h func(http.ResponseWriter, *http.Request, int64)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Authorization")
		if r.Header.Get("Authorization") == "" {
			if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) {
				writeError(w, http.StatusTooManyRequests, "讀取太頻繁，請稍後再試。")
				return
			}
			h(w, r, 0)
		} else {
			s.authed(h)(w, r)
		}
	}
}

func (s *server) openMedia(h func(http.ResponseWriter, *http.Request, int64)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			if !s.guestMedia.allow(throttleIP(r), s.caps.guestMediaPerMin, time.Minute) {
				writeError(w, http.StatusTooManyRequests, "讀取太頻繁，請稍後再試。")
				return
			}
			h(w, r, 0)
		} else {
			s.authed(h)(w, r)
		}
	}
}

func (s *server) findMentions(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.lookups.allow(fmt.Sprint("user:", user), s.caps.lookupsPerHour, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "查詢太頻繁，請稍後再試。")
		return
	}
	q := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))), "@")
	postID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("post_id")), 10, 64)
	var rootID int64
	if postID > 0 {
		var rID int64
		if err := s.db.QueryRow(`SELECT COALESCE(root_id, 0) FROM forum_posts WHERE id = ?`, postID).Scan(&rID); err == nil {
			if rID == 0 {
				rootID = postID
			} else {
				rootID = rID
			}
		}
	}
	type hit struct {
		ID          int64  `json:"id"`
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
		Avatar      string `json:"avatar"`
	}
	found := []hit{}
	var rows *sql.Rows
	var err error
	if q != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		prefix := escaped + "%"
		contains := "%" + escaped + "%"
		rows, err = s.db.Query(`WITH thread_authors(author_id) AS (
				SELECT DISTINCT author_id FROM forum_posts
				WHERE ?5 > 0 AND (id = ?5 OR root_id = ?5) AND author_id IS NOT NULL
					AND deleted_at IS NULL AND removed_at IS NULL AND hidden_at IS NULL
			)
			SELECT u.id, u.handle, u.display_name, u.avatar FROM users u
			WHERE u.suspended_at IS NULL AND u.allow_mentions = 1 AND u.id != ?1
				AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = ?1 AND b.target_id = u.id)
				AND (u.handle LIKE ?2 ESCAPE '\' OR lower(u.display_name) LIKE ?2 ESCAPE '\')
			ORDER BY u.handle = ?3 DESC,
				(u.id IN (SELECT author_id FROM thread_authors)) DESC,
				(u.handle LIKE ?4 ESCAPE '\' OR lower(u.display_name) LIKE ?4 ESCAPE '\') DESC,
				u.handle
			LIMIT 8`, user, contains, q, prefix, rootID)
	} else if rootID > 0 {
		rows, err = s.db.Query(`SELECT u.id, u.handle, u.display_name, u.avatar
			FROM forum_posts fp
			JOIN users u ON u.id = fp.author_id
			WHERE (fp.id = ?2 OR fp.root_id = ?2)
				AND fp.deleted_at IS NULL AND fp.removed_at IS NULL AND fp.hidden_at IS NULL
				AND u.suspended_at IS NULL AND u.allow_mentions = 1 AND u.id != ?1
				AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = ?1 AND b.target_id = u.id)
			GROUP BY u.id
			ORDER BY MAX(CASE WHEN fp.id = ?3 THEN 2 WHEN fp.id = ?2 THEN 1 ELSE 0 END) DESC,
				MAX(fp.id) DESC
			LIMIT 8`, user, rootID, postID)
	}
	if err != nil {
		log.Printf("find mentions: %v", err)
		writeError(w, http.StatusInternalServerError, "無法搜尋帳號，請稍後再試。")
		return
	}
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var h hit
			if rows.Scan(&h.ID, &h.Handle, &h.DisplayName, &h.Avatar) == nil {
				found = append(found, h)
			}
		}
	}
	writeJSON(w, http.StatusOK, found)
}

func (s *server) checkLookupLimit(w http.ResponseWriter, r *http.Request, viewer int64) bool {
	if viewer == 0 {
		if !s.guestLookups.allow(throttleIP(r), s.caps.guestLookupsPerHr, time.Hour) {
			writeError(w, http.StatusTooManyRequests, "查詢太頻繁，請稍後再試。")
			return false
		}
		return true
	}
	if !s.lookups.allow(fmt.Sprint("user:", viewer), s.caps.lookupsPerHour, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "查詢太頻繁，請稍後再試。")
		return false
	}
	return true
}

func (s *server) userProfile(w http.ResponseWriter, r *http.Request, viewer int64) {
	if !s.checkLookupLimit(w, r, viewer) {
		return
	}
	handle := strings.ToLower(r.PathValue("handle"))
	key := ""
	if viewer == 0 && handleRe.MatchString(handle) {
		key = "api:user:" + handle
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var id int64
		var h, displayName, bio, avatar, createdAt string
		var blocked bool
		err := s.db.QueryRow(`SELECT u.id, u.handle, u.display_name, u.bio, u.avatar, u.created_at,
			EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = ?1 AND b.target_id = u.id)
			FROM users u WHERE u.handle = ?2 AND u.suspended_at IS NULL`, viewer, handle).
			Scan(&id, &h, &displayName, &bio, &avatar, &createdAt, &blocked)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到這個帳號。")
			return
		}
		if err != nil {
			log.Printf("user profile: %v", err)
			writeError(w, http.StatusInternalServerError, "無法載入個人頁面，請稍後再試。")
			return
		}
		if blocked {
			writeJSON(w, http.StatusOK, map[string]any{
				"id":           id,
				"handle":       h,
				"display_name": displayName,
				"blocked":      true,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":           id,
			"handle":       h,
			"display_name": displayName,
			"bio":          bio,
			"avatar":       avatar,
			"created_at":   createdAt,
			"verified":     true,
			"blocked":      false,
		})
	})
}

func (s *server) userPosts(w http.ResponseWriter, r *http.Request, viewer int64) {
	if !s.checkLookupLimit(w, r, viewer) {
		return
	}
	handle := strings.ToLower(r.PathValue("handle"))
	key := ""
	if viewer == 0 && handleRe.MatchString(handle) {
		if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
			key = "api:user_posts:" + handle + ":" + after
		}
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var uid int64
		var blocked bool
		err := s.db.QueryRow(`SELECT u.id, EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = ?1 AND b.target_id = u.id)
			FROM users u WHERE u.handle = ?2 AND u.suspended_at IS NULL`, viewer, handle).Scan(&uid, &blocked)
		if err != nil {
			writeError(w, http.StatusNotFound, "找不到這個帳號。")
			return
		}
		if blocked {
			writeJSON(w, http.StatusOK, map[string]any{"posts": []forumPost{}, "next": ""})
			return
		}
		s.forumList(w, r, forumColumns+`, p.id`+forumFrom+` WHERE p.author_id = ?4 AND p.parent_id IS NULL AND `+forumActive+` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`, math.MaxInt64, viewer, uid)
	})
}

func (s *server) userReplies(w http.ResponseWriter, r *http.Request, viewer int64) {
	if !s.checkLookupLimit(w, r, viewer) {
		return
	}
	handle := strings.ToLower(r.PathValue("handle"))
	key := ""
	if viewer == 0 && handleRe.MatchString(handle) {
		if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
			key = "api:user_replies:" + handle + ":" + after
		}
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var uid int64
		var blocked bool
		err := s.db.QueryRow(`SELECT u.id, EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = ?1 AND b.target_id = u.id)
			FROM users u WHERE u.handle = ?2 AND u.suspended_at IS NULL`, viewer, handle).Scan(&uid, &blocked)
		if err != nil {
			writeError(w, http.StatusNotFound, "找不到這個帳號。")
			return
		}
		if blocked {
			writeJSON(w, http.StatusOK, map[string]any{"posts": []forumPost{}, "next": ""})
			return
		}
		s.forumList(w, r, forumColumns+`, p.id`+forumFrom+` WHERE p.author_id = ?4 AND p.parent_id IS NOT NULL AND `+forumActive+` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`, math.MaxInt64, viewer, uid)
	})
}

func (s *server) blockList(w http.ResponseWriter, r *http.Request, user int64) {
	rows, err := s.db.Query(`SELECT u.id, u.handle, u.display_name, u.avatar FROM blocks b JOIN users u ON u.id = b.target_id WHERE b.user_id = ? ORDER BY b.created_at DESC`, user)
	if err != nil {
		log.Printf("block list: %v", err)
		writeError(w, http.StatusInternalServerError, "無法讀取封鎖名單，請稍後再試。")
		return
	}
	defer rows.Close()
	type item struct {
		ID          int64  `json:"id"`
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
		Avatar      string `json:"avatar"`
	}
	list := []item{}
	for rows.Next() {
		var it item
		if rows.Scan(&it.ID, &it.Handle, &it.DisplayName, &it.Avatar) == nil {
			list = append(list, it)
		}
	}
	writeJSON(w, http.StatusOK, list)
}

// 單向封鎖刻意不禁止對方在公開討論串發言，防止封鎖淪為消音異議或揭弊者
func (s *server) blockUser(w http.ResponseWriter, r *http.Request, user int64) {
	target, _ := strconv.ParseInt(r.PathValue("user"), 10, 64)
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM users WHERE id = ? AND id != ?`, target, user).Scan(&n)
	if n == 0 {
		writeError(w, http.StatusNotFound, "找不到這個帳號。")
		return
	}
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO blocks (user_id, target_id, created_at) VALUES (?, ?, ?)`, user, target, now()); err != nil {
		log.Printf("block user: %v", err)
		writeError(w, http.StatusInternalServerError, "無法封鎖這個帳號，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) unblockUser(w http.ResponseWriter, r *http.Request, user int64) {
	target, _ := strconv.ParseInt(r.PathValue("user"), 10, 64)
	if _, err := s.db.Exec(`DELETE FROM blocks WHERE user_id = ? AND target_id = ?`, user, target); err != nil {
		log.Printf("unblock user: %v", err)
		writeError(w, http.StatusInternalServerError, "無法解除封鎖，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const (
	boardTaishe    = 1
	boardChat      = 3
	maxPostRunes   = 10000
	maxReplyRunes  = 2000
	maxPostPhotos  = 9
	maxReplyPhotos = 1
	maxMentions    = 5
	maxPostEdits   = 50
	forumPage      = 30
)

type forumPhoto struct {
	Name   string `json:"name"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

type forumPost struct {
	ID              int64        `json:"id"`
	Code            string       `json:"code"`
	ParentID        int64        `json:"parent_id"`
	RootID          int64        `json:"root_id"`
	RootCode        string       `json:"root_code,omitempty"`
	BoardID         int64        `json:"board_id"`
	Author          *string      `json:"author"`
	AuthorName      string       `json:"author_name"`
	AuthorID        int64        `json:"author_id"`
	Avatar          string       `json:"avatar"`
	Title           string       `json:"title"`
	Text            string       `json:"text"`
	RootTitle       string       `json:"root_title,omitempty"`
	Photos          []forumPhoto `json:"photos"`
	Mentions        []string     `json:"mentions,omitempty"`
	CreatedAt       string       `json:"created_at"`
	EditedAt        *string      `json:"edited_at,omitempty"`
	State           string       `json:"state"`
	RemovedRule     string       `json:"removed_rule,omitempty"`
	RemovedCode     string       `json:"removed_code,omitempty"`
	RootRemovedRule string       `json:"root_removed_rule,omitempty"`
	DisputeNote     string       `json:"dispute_note,omitempty"`
	ThreadLocked    bool         `json:"thread_locked,omitempty"`
	Likes           int          `json:"likes"`
	Replies         int          `json:"replies"`
	Commenters      int          `json:"commenters,omitempty"`
	Liked           bool         `json:"liked"`
	Saved           bool         `json:"saved"`
	Muted           bool         `json:"muted,omitempty"`
	IsAuthor        bool         `json:"is_author,omitempty"`
	AuthorReply     *forumPost   `json:"author_reply,omitempty"`
	Ancestors       []forumPost  `json:"ancestors,omitempty"`
}

type forumBoard struct {
	ID          int64  `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Subscribed  bool   `json:"subscribed"`
	Hidden      bool   `json:"hidden"`
	HasNew      bool   `json:"has_new"`
}

const (
	forumActive    = `(p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL AND u.id IS NOT NULL AND u.suspended_at IS NULL)`
	forumUnblocked = `NOT EXISTS (SELECT 1 FROM blocks blk WHERE blk.user_id = ?1 AND blk.target_id = p.author_id)`
	forumStateExpr = `CASE
		WHEN p.removed_at IS NOT NULL THEN 'removed'
		WHEN p.hidden_at IS NOT NULL THEN 'hidden'
		WHEN p.deleted_at IS NOT NULL OR p.author_id IS NULL THEN 'deleted'
		WHEN u.suspended_at IS NOT NULL THEN 'suspended'
		WHEN EXISTS (SELECT 1 FROM blocks blk WHERE blk.user_id = ?1 AND blk.target_id = p.author_id) THEN 'blocked'
		ELSE 'active' END`
	forumVisibleExpr = `(` + forumActive + ` AND ` + forumUnblocked + `)`
	forumCommenters = `CASE WHEN p.parent_id IS NOT NULL OR p.replies = 0 THEN 0 ELSE (SELECT count(DISTINCT c.author_id) FROM forum_posts c JOIN users cu ON cu.id = c.author_id
		WHERE c.root_id = p.id AND c.author_id IS NOT NULL AND c.author_id != p.author_id
			AND c.deleted_at IS NULL AND c.removed_at IS NULL AND c.hidden_at IS NULL AND cu.suspended_at IS NULL) END`
)

const forumColumns = `SELECT p.id, COALESCE(p.code, ''), COALESCE(p.parent_id, 0), p.root_id, COALESCE(rp.code, ''), p.board_id,
	CASE WHEN ` + forumVisibleExpr + ` THEN u.handle END,
	COALESCE(CASE WHEN ` + forumVisibleExpr + ` THEN u.display_name END, ''),
	COALESCE(CASE WHEN ` + forumVisibleExpr + ` THEN u.id END, 0),
	COALESCE(CASE WHEN ` + forumVisibleExpr + ` THEN u.avatar END, ''),
	CASE WHEN ` + forumVisibleExpr + ` THEN p.title ELSE '' END,
	CASE WHEN ` + forumVisibleExpr + ` THEN p.text ELSE '' END,
	COALESCE(CASE WHEN rp.deleted_at IS NULL AND rp.removed_at IS NULL AND rp.hidden_at IS NULL AND ru.id IS NOT NULL AND ru.suspended_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM blocks rblk WHERE rblk.user_id = ?1 AND rblk.target_id = rp.author_id) THEN rp.title END, ''),
	p.created_at,
	CASE WHEN ` + forumVisibleExpr + ` THEN p.edited_at END,
	` + forumStateExpr + `,
	COALESCE(CASE WHEN p.removed_at IS NOT NULL THEN p.removed_rule END, ''),
	COALESCE(CASE WHEN p.removed_at IS NOT NULL THEN ml.case_code END, ''),
	COALESCE(CASE WHEN p.root_id != 0 AND rp.removed_at IS NOT NULL THEN COALESCE(NULLIF(rp.removed_rule, ''), '社群規範') END, ''),
	CASE WHEN ` + forumVisibleExpr + ` THEN p.dispute_note ELSE '' END,
	(p.removed_at IS NOT NULL OR p.hidden_at IS NOT NULL OR (p.root_id != 0 AND (rp.removed_at IS NOT NULL OR rp.hidden_at IS NOT NULL))),
	p.likes, p.replies, ` + forumCommenters + ` AS commenters,
	l.user_id IS NOT NULL, sv.user_id IS NOT NULL, pm.user_id IS NOT NULL,
	(p.parent_id IS NOT NULL AND p.author_id IS NOT NULL AND p.author_id = rp.author_id AND ` + forumVisibleExpr + `
		AND rp.deleted_at IS NULL AND rp.removed_at IS NULL AND rp.hidden_at IS NULL AND ru.id IS NOT NULL AND ru.suspended_at IS NULL)`

const forumFrom = ` FROM forum_posts p
	LEFT JOIN users u ON u.id = p.author_id
	LEFT JOIN forum_posts rp ON rp.id = p.root_id
	LEFT JOIN users ru ON ru.id = rp.author_id
	LEFT JOIN moderation_logs ml ON ml.id = p.removed_log_id
	LEFT JOIN forum_likes l ON l.post_id = p.id AND l.user_id = ?1
	LEFT JOIN forum_saves sv ON sv.post_id = p.id AND sv.user_id = ?1
	LEFT JOIN post_mutes pm ON pm.post_id = CASE WHEN p.root_id = 0 THEN p.id ELSE p.root_id END AND pm.user_id = ?1`

func scanForum(row interface{ Scan(...any) error }, extra ...any) (forumPost, error) {
	var p forumPost
	dest := append([]any{&p.ID, &p.Code, &p.ParentID, &p.RootID, &p.RootCode, &p.BoardID,
		&p.Author, &p.AuthorName, &p.AuthorID, &p.Avatar,
		&p.Title, &p.Text, &p.RootTitle, &p.CreatedAt, &p.EditedAt,
		&p.State, &p.RemovedRule, &p.RemovedCode, &p.RootRemovedRule, &p.DisputeNote, &p.ThreadLocked,
		&p.Likes, &p.Replies, &p.Commenters,
		&p.Liked, &p.Saved, &p.Muted, &p.IsAuthor}, extra...)
	err := row.Scan(dest...)
	p.Photos = []forumPhoto{}
	return p, err
}

func (s *server) fillForum(posts []forumPost) {
	if len(posts) == 0 {
		return
	}
	var ids []any
	var marks []string
	byID := map[int64]*forumPost{}
	var allHandles []string
	for i := range posts {
		posts[i].Photos = []forumPhoto{}
		if posts[i].State != "active" {
			continue
		}
		byID[posts[i].ID] = &posts[i]
		ids = append(ids, posts[i].ID)
		marks = append(marks, "?")
		for _, h := range extractMentions(posts[i].Title, posts[i].Text) {
			if !slices.Contains(allHandles, h) {
				allHandles = append(allHandles, h)
			}
		}
	}
	if len(ids) > 0 {
		in := "(" + strings.Join(marks, ",") + ")"
		if rows, err := s.db.Query(`SELECT post_id, name, width, height FROM media WHERE post_id IN `+in+` ORDER BY post_id, position`, ids...); err == nil {
			for rows.Next() {
				var pid int64
				var ph forumPhoto
				if rows.Scan(&pid, &ph.Name, &ph.Width, &ph.Height) == nil {
					if p, ok := byID[pid]; ok {
						p.Photos = append(p.Photos, ph)
					}
				}
			}
			rows.Close()
		}
	}
	if len(allHandles) > 0 {
		hMarks := make([]string, len(allHandles))
		hArgs := make([]any, len(allHandles))
		for i, h := range allHandles {
			hMarks[i] = "?"
			hArgs[i] = h
		}
		allowed := map[string]bool{}
		if rows, err := s.db.Query(`SELECT handle FROM users WHERE handle IN (`+strings.Join(hMarks, ",")+`) AND suspended_at IS NULL AND allow_mentions = 1`, hArgs...); err == nil {
			for rows.Next() {
				var h string
				if rows.Scan(&h) == nil {
					allowed[h] = true
				}
			}
			rows.Close()
		}
		for _, p := range byID {
			var valid []string
			for _, h := range extractMentions(p.Title, p.Text) {
				if allowed[h] {
					valid = append(valid, h)
				}
			}
			p.Mentions = valid
		}
	}
}

func (s *server) fillAuthorReplies(posts []forumPost, viewer, rootID, rootAuthorID int64) {
	if rootAuthorID == 0 || len(posts) == 0 {
		return
	}
	var parentIDs []any
	var marks []string
	idxByID := map[int64]int{}
	for i, p := range posts {
		if p.Replies > 0 && p.ParentID == rootID {
			idxByID[p.ID] = i
			parentIDs = append(parentIDs, p.ID)
			marks = append(marks, "?")
		}
	}
	if len(parentIDs) == 0 {
		return
	}
	args := append([]any{viewer, rootAuthorID}, parentIDs...)
	q := forumColumns + forumFrom + ` WHERE p.author_id = ?2 AND ` + forumVisibleExpr + ` AND p.parent_id IN (` + strings.Join(marks, ",") + `) ORDER BY p.parent_id, p.id ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return
	}
	defer rows.Close()
	var answers []forumPost
	seen := map[int64]bool{}
	for rows.Next() {
		ans, err := scanForum(rows)
		if err != nil {
			continue
		}
		if !seen[ans.ParentID] {
			seen[ans.ParentID] = true
			answers = append(answers, ans)
		}
	}
	s.fillForum(answers)
	for i := range answers {
		if idx, ok := idxByID[answers[i].ParentID]; ok {
			cp := answers[i]
			posts[idx].AuthorReply = &cp
		}
	}
}

func (s *server) forumList(w http.ResponseWriter, r *http.Request, query string, start, viewer int64, more ...any) {
	posts, next, err := s.forumRead(r, query, start, viewer, more...)
	if err != nil {
		log.Printf("forum list: %v", err)
		writeError(w, http.StatusInternalServerError, "無法讀取貼文，請稍後再試。")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"posts": posts, "next": next})
}

func (s *server) forumRead(r *http.Request, query string, start, viewer int64, more ...any) ([]forumPost, string, error) {
	after := start
	if v := r.URL.Query().Get("after"); v != "" {
		after, _ = strconv.ParseInt(v, 10, 64)
	}
	rows, err := s.db.Query(query, append([]any{viewer, after, forumPage + 1}, more...)...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	posts := []forumPost{}
	var cursors []int64
	for rows.Next() {
		var cursor int64
		p, err := scanForum(rows, &cursor)
		if err != nil {
			return nil, "", err
		}
		posts = append(posts, p)
		cursors = append(cursors, cursor)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(posts) > forumPage {
		next = strconv.FormatInt(cursors[forumPage-1], 10)
		posts = posts[:forumPage]
	}
	s.fillForum(posts)
	return posts, next, nil
}

func cleanHotWindow(win string) string {
	switch win {
	case "7d", "30d":
		return win
	default:
		return "24h"
	}
}

func cleanWindow(win string) string {
	switch win {
	case "24h", "7d", "30d", "all":
		return win
	default:
		return "7d"
	}
}

func windowCutoff(win string) string {
	switch win {
	case "7d":
		return time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	case "30d":
		return time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	case "all":
		return ""
	default:
		return time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	}
}

func (s *server) readRankedPosts(r *http.Request, viewer, boardID int64, sortBy, win string) ([]forumPost, string, error) {
	cutoff := windowCutoff(win)
	afterScore, afterID := int64(math.MaxInt64), int64(math.MaxInt64)
	if v := r.URL.Query().Get("after"); v != "" {
		_, _ = fmt.Sscanf(v, "%d:%d", &afterScore, &afterID)
	}
	where := `p.parent_id IS NULL AND ` + forumActive
	if viewer > 0 {
		where = `p.parent_id IS NULL AND ` + forumVisibleExpr
	}
	args := []any{viewer}
	if boardID > 0 {
		args = append(args, boardID)
		where += fmt.Sprintf(` AND p.board_id = ?%d`, len(args))
	} else if viewer > 0 {
		where += ` AND NOT EXISTS (SELECT 1 FROM hidden_boards hb WHERE hb.user_id = ?1 AND hb.board_id = p.board_id)`
	}
	if cutoff != "" {
		args = append(args, cutoff)
		where += fmt.Sprintf(` AND p.created_at >= ?%d`, len(args))
	}
	sIdx := len(args) + 1
	args = append(args, afterScore, afterID, forumPage+1)
	var query string
	if sortBy == "discussed" {
		// 先在最精簡的主文表計算留言人數並取前 31 篇，最後再組完整欄位，避免排序前展開所有關聯表
		query = `WITH scored AS (
			SELECT p.id, ` + forumCommenters + ` AS score
			FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id
			WHERE ` + where + `
		), top_ids AS (
			SELECT id, score FROM scored
			WHERE score < ?` + strconv.Itoa(sIdx) + ` OR (score = ?` + strconv.Itoa(sIdx) + ` AND id < ?` + strconv.Itoa(sIdx+1) + `)
			ORDER BY score DESC, id DESC LIMIT ?` + strconv.Itoa(sIdx+2) + `
		) ` + forumColumns + `, top_ids.score` + forumFrom + ` JOIN top_ids ON top_ids.id = p.id
		ORDER BY top_ids.score DESC, p.id DESC`
	} else {
		// 按愛心排序先取前 31 篇 ID，最後才對勝出列算 commenters 與其餘欄位
		query = `WITH top_ids AS (
			SELECT p.id, p.likes AS score
			FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id
			WHERE ` + where + ` AND (p.likes < ?` + strconv.Itoa(sIdx) + ` OR (p.likes = ?` + strconv.Itoa(sIdx) + ` AND p.id < ?` + strconv.Itoa(sIdx+1) + `))
			ORDER BY p.likes DESC, p.id DESC LIMIT ?` + strconv.Itoa(sIdx+2) + `
		) ` + forumColumns + `, top_ids.score` + forumFrom + ` JOIN top_ids ON top_ids.id = p.id
		ORDER BY top_ids.score DESC, p.id DESC`
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	posts := []forumPost{}
	var scores []int64
	for rows.Next() {
		var score int64
		p, err := scanForum(rows, &score)
		if err != nil {
			return nil, "", err
		}
		posts = append(posts, p)
		scores = append(scores, score)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(posts) > forumPage {
		next = fmt.Sprintf("%d:%d", scores[forumPage-1], posts[forumPage-1].ID)
		posts = posts[:forumPage]
	}
	s.fillForum(posts)
	return posts, next, nil
}

func (s *server) forumHot(w http.ResponseWriter, r *http.Request, viewer int64) {
	sortBy := cmp.Or(r.URL.Query().Get("sort"), "likes")
	if sortBy != "likes" && sortBy != "discussed" {
		sortBy = "likes"
	}
	win := cleanHotWindow(r.URL.Query().Get("window"))
	key := ""
	if viewer == 0 {
		if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
			key = "api:hot:" + sortBy + ":" + win + ":" + after
		}
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		posts, next, err := s.readRankedPosts(r, viewer, 0, sortBy, win)
		if err != nil {
			log.Printf("forum hot: %v", err)
			writeError(w, http.StatusInternalServerError, "無法讀取熱門貼文，請稍後再試。")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"posts": posts, "next": next})
	})
}

func (s *server) forumBoards(w http.ResponseWriter, r *http.Request, viewer int64) {
	key := ""
	if viewer == 0 {
		key = "api:boards"
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		rows, err := s.db.Query(`SELECT b.id, b.slug, b.name, b.description,
			f.user_id IS NOT NULL,
			h.user_id IS NOT NULL,
			CASE WHEN ?1 != 0 AND f.user_id IS NOT NULL THEN EXISTS (
				SELECT 1 FROM forum_posts p JOIN users u ON u.id = p.author_id
				WHERE p.board_id = b.id AND p.parent_id IS NULL AND `+forumActive+` AND `+forumUnblocked+`
					AND p.author_id != ?1 AND p.created_at > f.last_visited_at
			) ELSE 0 END
			FROM forum_boards b
			LEFT JOIN forum_subscriptions f ON f.board_id = b.id AND f.user_id = ?1
			LEFT JOIN hidden_boards h ON h.board_id = b.id AND h.user_id = ?1
			ORDER BY b.sort_order, b.id`, viewer)
		if err != nil {
			log.Printf("forum boards: %v", err)
			writeError(w, http.StatusInternalServerError, "無法讀取社群，請稍後再試。")
			return
		}
		defer rows.Close()
		boards := []forumBoard{}
		for rows.Next() {
			var b forumBoard
			if err := rows.Scan(&b.ID, &b.Slug, &b.Name, &b.Description, &b.Subscribed, &b.Hidden, &b.HasNew); err != nil {
				log.Printf("forum boards: %v", err)
				writeError(w, http.StatusInternalServerError, "無法讀取社群，請稍後再試。")
				return
			}
			boards = append(boards, b)
		}
		writeJSON(w, http.StatusOK, map[string]any{"boards": boards})
	})
}

func (s *server) forumBoardPosts(w http.ResponseWriter, r *http.Request, viewer int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sortBy := cmp.Or(r.URL.Query().Get("sort"), "latest")
	win := ""
	if sortBy == "likes" || sortBy == "discussed" {
		win = cleanWindow(r.URL.Query().Get("window"))
	} else {
		sortBy = "latest"
	}
	key := ""
	if viewer == 0 && id > 0 {
		if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
			key = "api:board:" + strconv.FormatInt(id, 10) + ":" + sortBy + ":" + win + ":" + after
		}
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var there bool
		_ = s.db.QueryRow(`SELECT 1 FROM forum_boards WHERE id = ?`, id).Scan(&there)
		if !there {
			writeError(w, http.StatusNotFound, "找不到這個社群。")
			return
		}
		if viewer > 0 && r.URL.Query().Get("after") == "" {
			_, _ = s.db.Exec(`UPDATE forum_subscriptions SET last_visited_at = ? WHERE user_id = ? AND board_id = ?`, now(), viewer, id)
		}
		if sortBy == "likes" || sortBy == "discussed" {
			posts, next, err := s.readRankedPosts(r, viewer, id, sortBy, win)
			if err != nil {
				log.Printf("forum board ranked: %v", err)
				writeError(w, http.StatusInternalServerError, "無法讀取貼文，請稍後再試。")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"posts": posts, "next": next})
			return
		}
		const q = forumColumns + `, p.id` + forumFrom + ` WHERE p.board_id = ?4 AND p.parent_id IS NULL AND ` + forumVisibleExpr + ` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`
		s.forumList(w, r, q, math.MaxInt64, viewer, id)
	})
}

func (s *server) forumSubscribe(w http.ResponseWriter, r *http.Request, user int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var err error
	if r.Method == http.MethodPut {
		var there bool
		_ = s.db.QueryRow(`SELECT 1 FROM forum_boards WHERE id = ?`, id).Scan(&there)
		if !there {
			writeError(w, http.StatusNotFound, "找不到這個社群。")
			return
		}
		_, err = s.db.Exec(`INSERT OR IGNORE INTO forum_subscriptions (user_id, board_id, last_visited_at) VALUES (?, ?, ?)`, user, id, now())
	} else {
		_, err = s.db.Exec(`DELETE FROM forum_subscriptions WHERE user_id = ? AND board_id = ?`, user, id)
	}
	if err != nil {
		log.Printf("forum subscribe: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更新訂閱狀態，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) forumBoardVisit(w http.ResponseWriter, r *http.Request, user int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	_, _ = s.db.Exec(`UPDATE forum_subscriptions SET last_visited_at = ? WHERE user_id = ? AND board_id = ?`, now(), user, id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) forumHideBoard(w http.ResponseWriter, r *http.Request, user int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var err error
	if r.Method == http.MethodPut {
		var there bool
		_ = s.db.QueryRow(`SELECT 1 FROM forum_boards WHERE id = ?`, id).Scan(&there)
		if !there {
			writeError(w, http.StatusNotFound, "找不到這個社群。")
			return
		}
		_, err = s.db.Exec(`INSERT OR IGNORE INTO hidden_boards (user_id, board_id) VALUES (?, ?)`, user, id)
	} else {
		_, err = s.db.Exec(`DELETE FROM hidden_boards WHERE user_id = ? AND board_id = ?`, user, id)
	}
	if err != nil {
		log.Printf("forum hide board: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更新設定，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var postCodeRe = regexp.MustCompile(`^[a-z0-9]{4,16}$`)

func (s *server) readAncestors(viewer, postID, rootID int64) []forumPost {
	const q = `WITH RECURSIVE chain(id, depth) AS (
		SELECT parent_id, 1 FROM forum_posts WHERE id = ?2 AND parent_id IS NOT NULL
		UNION ALL
		SELECT f.parent_id, c.depth + 1 FROM chain c JOIN forum_posts f ON f.id = c.id
		WHERE f.parent_id IS NOT NULL AND c.depth < 100
	) ` + forumColumns + forumFrom + ` JOIN chain c ON c.id = p.id ORDER BY c.depth DESC`
	rows, err := s.db.Query(q, viewer, postID)
	if err != nil {
		log.Printf("read ancestors: %v", err)
		return nil
	}
	defer rows.Close()
	var list []forumPost
	for rows.Next() {
		if a, err := scanForum(rows); err == nil {
			list = append(list, a)
		}
	}
	if len(list) > 0 && list[0].ParentID != 0 && rootID != 0 && list[0].ID != rootID {
		if root, err := scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.id = ?2`, viewer, rootID)); err == nil {
			list = append([]forumPost{root}, list...)
		}
	}
	return list
}

func (s *server) forumPost(w http.ResponseWriter, r *http.Request, viewer int64) {
	raw := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	key := ""
	if viewer == 0 && len(raw) <= 20 && raw != "" {
		key = "api:post:" + raw
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var p forumPost
		var err error
		byInt := false
		if id, perr := strconv.ParseInt(raw, 10, 64); perr == nil && id > 0 {
			byInt = true
			p, err = scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.id = ?2`, viewer, id))
		} else if postCodeRe.MatchString(raw) {
			p, err = scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.code = ?2`, viewer, raw))
		} else {
			err = sql.ErrNoRows
		}
		if err != nil {
			writeError(w, http.StatusNotFound, "找不到這篇貼文。")
			return
		}
		// 未登入訪客不可靠循序整數 ID 掃描已刪除或停權的孤兒空殼，須經分享短碼讀取；已下架或暫時隱藏的處置空殼不含作者資訊，允許開啟顯示透明紀錄
		if byInt && viewer == 0 && p.State != "active" && p.State != "removed" && p.State != "hidden" && p.Replies == 0 {
			writeError(w, http.StatusNotFound, "找不到這篇貼文。")
			return
		}
		var ancestors []forumPost
		if p.ParentID != 0 {
			ancestors = s.readAncestors(viewer, p.ID, p.RootID)
		}
		all := make([]forumPost, 0, 1+len(ancestors))
		all = append(all, p)
		all = append(all, ancestors...)
		s.fillForum(all)
		p = all[0]
		if len(all) > 1 {
			p.Ancestors = all[1:]
		}
		writeJSON(w, http.StatusOK, p)
	})
}

// 底下無子回覆的已刪、停權或已封鎖留言直接隱藏；遭平台下架、暫時隱藏或底下還有回覆的空殼保留
const replyKeepExpr = `(` + forumVisibleExpr + ` OR p.removed_at IS NOT NULL OR p.hidden_at IS NOT NULL OR p.replies > 0)`

func (s *server) readReplies(r *http.Request, viewer, targetID int64, sortBy string) ([]forumPost, string, error) {
	var parentID sql.NullInt64
	var rootID, authorID int64
	var rootActive bool
	if err := s.db.QueryRow(`SELECT p.parent_id, p.root_id, COALESCE(p.author_id, 0), `+forumActive+`
		FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id WHERE p.id = ?`, targetID).
		Scan(&parentID, &rootID, &authorID, &rootActive); err != nil {
		return nil, "", err
	}
	isRoot := !parentID.Valid
	if sortBy == "" {
		if isRoot {
			sortBy = "likes"
		} else {
			sortBy = "oldest"
		}
	}
	var posts []forumPost
	var next string
	var err error
	if sortBy == "likes" {
		afterLikes, afterID := int64(math.MaxInt64), int64(0)
		if v := r.URL.Query().Get("after"); v != "" {
			_, _ = fmt.Sscanf(v, "%d:%d", &afterLikes, &afterID)
		}
		q := forumColumns + forumFrom + ` WHERE p.parent_id = ?2 AND ` + replyKeepExpr + `
			AND (p.likes < ?3 OR (p.likes = ?3 AND p.id > ?4)) ORDER BY p.likes DESC, p.id ASC LIMIT ?5`
		rows, qerr := s.db.Query(q, viewer, targetID, afterLikes, afterID, forumPage+1)
		if qerr != nil {
			return nil, "", qerr
		}
		defer rows.Close()
		for rows.Next() {
			p, serr := scanForum(rows)
			if serr != nil {
				return nil, "", serr
			}
			posts = append(posts, p)
		}
		if err = rows.Err(); err != nil {
			return nil, "", err
		}
		if len(posts) > forumPage {
			last := posts[forumPage-1]
			next = fmt.Sprintf("%d:%d", last.Likes, last.ID)
			posts = posts[:forumPage]
		}
		s.fillForum(posts)
	} else if sortBy == "newest" {
		q := forumColumns + `, p.id` + forumFrom + ` WHERE p.parent_id = ?4 AND ` + replyKeepExpr + ` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`
		posts, next, err = s.forumRead(r, q, math.MaxInt64, viewer, targetID)
	} else {
		q := forumColumns + `, p.id` + forumFrom + ` WHERE p.parent_id = ?4 AND ` + replyKeepExpr + ` AND p.id > ?2 ORDER BY p.id ASC LIMIT ?3`
		posts, next, err = s.forumRead(r, q, 0, viewer, targetID)
	}
	if err != nil {
		return nil, "", err
	}
	if posts == nil {
		posts = []forumPost{}
	}
	if isRoot && rootActive && authorID != 0 {
		s.fillAuthorReplies(posts, viewer, targetID, authorID)
	}
	return posts, next, nil
}

func (s *server) forumReplies(w http.ResponseWriter, r *http.Request, viewer int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sortBy := r.URL.Query().Get("sort")
	if sortBy != "likes" && sortBy != "oldest" && sortBy != "newest" {
		sortBy = ""
	}
	key := ""
	if viewer == 0 && id > 0 {
		if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
			key = "api:replies:" + strconv.FormatInt(id, 10) + ":" + sortBy + ":" + after
		}
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		if viewer == 0 {
			var replies int
			var viewable bool
			if err := s.db.QueryRow(`SELECT p.replies, (`+forumActive+` OR p.removed_at IS NOT NULL OR p.hidden_at IS NOT NULL) FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id WHERE p.id = ?`, id).
				Scan(&replies, &viewable); err != nil || (!viewable && replies == 0) {
				writeError(w, http.StatusNotFound, "找不到這篇貼文。")
				return
			}
		}
		posts, next, err := s.readReplies(r, viewer, id, sortBy)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到這篇貼文。")
			return
		}
		if err != nil {
			log.Printf("forum replies: %v", err)
			writeError(w, http.StatusInternalServerError, "無法讀取留言，請稍後再試。")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"posts": posts, "next": next})
	})
}

func (s *server) forumSaved(w http.ResponseWriter, r *http.Request, user int64) {
	q := forumColumns + `, sv.id FROM forum_saves sv JOIN forum_posts p ON p.id = sv.post_id
		LEFT JOIN users u ON u.id = p.author_id
		LEFT JOIN forum_posts rp ON rp.id = p.root_id
		LEFT JOIN users ru ON ru.id = rp.author_id
		LEFT JOIN moderation_logs ml ON ml.id = p.removed_log_id
		LEFT JOIN forum_likes l ON l.post_id = p.id AND l.user_id = ?1
		LEFT JOIN post_mutes pm ON pm.post_id = CASE WHEN p.root_id = 0 THEN p.id ELSE p.root_id END AND pm.user_id = ?1
		WHERE sv.user_id = ?1 AND ` + forumUnblocked + ` AND sv.id < ?2 ORDER BY sv.id DESC LIMIT ?3`
	s.forumList(w, r, q, math.MaxInt64, user)
}

func (s *server) forumLiked(w http.ResponseWriter, r *http.Request, user int64) {
	q := forumColumns + `, l.id FROM forum_likes l JOIN forum_posts p ON p.id = l.post_id
		LEFT JOIN users u ON u.id = p.author_id
		LEFT JOIN forum_posts rp ON rp.id = p.root_id
		LEFT JOIN users ru ON ru.id = rp.author_id
		LEFT JOIN moderation_logs ml ON ml.id = p.removed_log_id
		LEFT JOIN forum_saves sv ON sv.post_id = p.id AND sv.user_id = ?1
		LEFT JOIN post_mutes pm ON pm.post_id = CASE WHEN p.root_id = 0 THEN p.id ELSE p.root_id END AND pm.user_id = ?1
		WHERE l.user_id = ?1 AND ` + forumActive + ` AND ` + forumUnblocked + ` AND l.id < ?2 ORDER BY l.id DESC LIMIT ?3`
	s.forumList(w, r, q, math.MaxInt64, user)
}

func attachMedia(tx *sql.Tx, postID, user int64, names []string) bool {
	for i, name := range names {
		res, err := tx.Exec(`UPDATE media SET post_id = ?, position = ?
			WHERE name = ? AND owner_id = ? AND post_id IS NULL AND held_until IS NULL AND name NOT IN (SELECT avatar FROM users WHERE id = ?)`,
			postID, i, name, user, user)
		if err != nil {
			return false
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false
		}
	}
	return true
}

func (s *server) canAttachMedia(user int64, names []string) bool {
	if len(names) == 0 {
		return true
	}
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			return false
		}
		seen[name] = true
		var ok int
		_ = s.db.QueryRow(`SELECT count(*) FROM media
			WHERE name = ? AND owner_id = ? AND post_id IS NULL AND held_until IS NULL AND name NOT IN (SELECT avatar FROM users WHERE id = ?)`,
			name, user, user).Scan(&ok)
		if ok != 1 {
			return false
		}
	}
	return true
}

func validateForumBody(isReply bool, rawTitle, rawText string, photos []string) (title, text string, mentions []string, errMsg string) {
	text = strings.TrimRight(rawText, " \t\r\n")
	if isReply {
		if utf8.RuneCountInString(text) > maxReplyRunes {
			return "", "", nil, fmt.Sprintf("留言最多 %d 個字。", maxReplyRunes)
		}
		if len(photos) > maxReplyPhotos {
			return "", "", nil, "每則留言最多只能附 1 張圖片。"
		}
		if strings.TrimSpace(text) == "" && len(photos) == 0 {
			return "", "", nil, "請輸入留言內容或附加圖片。"
		}
	} else {
		var msg string
		title, msg = cleanTitle(rawTitle)
		if msg != "" {
			return "", "", nil, msg
		}
		if utf8.RuneCountInString(text) > maxPostRunes {
			return "", "", nil, fmt.Sprintf("貼文內容最多 %d 個字。", maxPostRunes)
		}
		if len(photos) > maxPostPhotos {
			return "", "", nil, fmt.Sprintf("每篇貼文最多只能附 %d 張圖片。", maxPostPhotos)
		}
	}
	mentions = extractMentions(title, text)
	if len(mentions) > maxMentions {
		return "", "", nil, fmt.Sprintf("每則內容最多只能提到 %d 個帳號。", maxMentions)
	}
	return title, text, mentions, ""
}

func (s *server) mediaNamesForPost(postID int64) []string {
	rows, err := s.db.Query(`SELECT name FROM media WHERE post_id = ? ORDER BY position`, postID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			names = append(names, name)
		}
	}
	return names
}

func (s *server) forumWrite(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.checkNotMuted(w, user) {
		return
	}
	var in struct {
		Board  int64    `json:"board_id"`
		Title  string   `json:"title"`
		Text   string   `json:"text"`
		Photos []string `json:"photos"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	isReply := r.PathValue("id") != ""
	title, text, mentions, errMsg := validateForumBody(isReply, in.Title, in.Text, in.Photos)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, errMsg)
		return
	}
	if !s.canAttachMedia(user, in.Photos) {
		writeError(w, http.StatusBadRequest, "圖片要先上傳，而且每張只能用在一則內容。")
		return
	}
	var parent *int64
	var rootID, board, parentAuthorID int64
	if isReply {
		pid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		var pRoot int64
		var pAuthor sql.NullInt64
		var pDel, pRem, pHid, pSusp, rRem, rHid sql.NullString
		var pRemRule, rRemRule string
		err := s.db.QueryRow(`SELECT p.board_id, p.root_id, p.author_id, p.deleted_at, p.removed_at, p.hidden_at, p.removed_rule, u.suspended_at, rp.removed_at, rp.hidden_at, COALESCE(rp.removed_rule, '')
			FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id LEFT JOIN forum_posts rp ON rp.id = p.root_id
			WHERE p.id = ?`, pid).Scan(&board, &pRoot, &pAuthor, &pDel, &pRem, &pHid, &pRemRule, &pSusp, &rRem, &rHid, &rRemRule)
		if err != nil {
			writeError(w, http.StatusNotFound, "找不到要回覆的內容。")
			return
		}
		if pRem.Valid || rRem.Valid {
			if (pRem.Valid && pRemRule == "發錯主題版") || (rRem.Valid && rRemRule == "發錯主題版") {
				writeError(w, http.StatusForbidden, "此貼文因發錯主題版已移除，這串討論已鎖定，無法新增留言。")
			} else {
				writeError(w, http.StatusForbidden, "此內容因違反社群規範已移除並鎖定，無法新增留言。")
			}
			return
		}
		if pHid.Valid || rHid.Valid {
			writeError(w, http.StatusForbidden, "此內容目前暫時隱藏審核中，暫時無法新增留言。")
			return
		}
		if pDel.Valid || !pAuthor.Valid || pSusp.Valid {
			writeError(w, http.StatusForbidden, "這則內容已刪除或隱藏，無法直接回覆。")
			return
		}
		parent = &pid
		if pRoot == 0 {
			rootID = pid
		} else {
			rootID = pRoot
		}
		parentAuthorID = pAuthor.Int64
		if !s.replyBurst.allow(fmt.Sprint("user:", user), s.caps.repliesPerMin, time.Minute) {
			writeError(w, http.StatusTooManyRequests, "留言速度太快了，請稍後再試。")
			return
		}
		var today int
		since := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
		if err := s.db.QueryRow(`SELECT count(*) FROM forum_posts WHERE author_id = ? AND parent_id IS NOT NULL AND created_at > ?`, user, since).Scan(&today); err != nil || today >= s.caps.repliesPerDay || !s.replyDaily.allow(fmt.Sprint("user:", user), s.caps.repliesPerDay, 24*time.Hour) {
			writeError(w, http.StatusTooManyRequests, "今天留言太多了，請明天再試。")
			return
		}
	} else {
		board = cmp.Or(in.Board, boardChat)
		var there bool
		_ = s.db.QueryRow(`SELECT 1 FROM forum_boards WHERE id = ?`, board).Scan(&there)
		if !there {
			writeError(w, http.StatusNotFound, "找不到這個社群。")
			return
		}
		sinceDay := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
		var today int
		if err := s.db.QueryRow(`SELECT count(*) FROM forum_posts WHERE author_id = ? AND parent_id IS NULL AND created_at > ?`, user, sinceDay).Scan(&today); err != nil || today >= s.caps.postsPerDay {
			writeError(w, http.StatusTooManyRequests, "今天發的貼文太多了，請明天再試。")
			return
		}
		sinceHr := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
		var boardHr int
		if err := s.db.QueryRow(`SELECT count(*) FROM forum_posts WHERE author_id = ? AND board_id = ? AND parent_id IS NULL AND created_at > ?`, user, board, sinceHr).Scan(&boardHr); err != nil || boardHr >= s.caps.postsPerBoardHr {
			writeError(w, http.StatusTooManyRequests, "這個社群近一小時內的發文已達上限，請稍後再試。")
			return
		}
		if s.caps.postGap > 0 {
			var lastAt string
			if err := s.db.QueryRow(`SELECT created_at FROM forum_posts WHERE author_id = ? AND parent_id IS NULL ORDER BY id DESC LIMIT 1`, user).Scan(&lastAt); err == nil {
				if t, perr := time.Parse(time.RFC3339, lastAt); perr == nil && time.Since(t) < s.caps.postGap {
					writeError(w, http.StatusTooManyRequests, "兩篇貼文需間隔 60 秒，請稍後再試。")
					return
				}
			}
		}
		if !s.postBoardHr.allow(fmt.Sprintf("user:%d:%d", user, board), s.caps.postsPerBoardHr, time.Hour) {
			writeError(w, http.StatusTooManyRequests, "這個社群近一小時內的發文已達上限，請稍後再試。")
			return
		}
		if !s.postDaily.allow(fmt.Sprint("user:", user), s.caps.postsPerDay, 24*time.Hour) {
			writeError(w, http.StatusTooManyRequests, "今天發的貼文太多了，請明天再試。")
			return
		}
	}
	at := now()
	tx, err := s.db.Begin()
	var id int64
	if err == nil {
		defer tx.Rollback()
		if isReply {
			var pAuthor sql.NullInt64
			var pDel, pRem, pHid, pSusp, rRem, rHid sql.NullString
			var pRemRule, rRemRule string
			qerr := tx.QueryRow(`SELECT p.author_id, p.deleted_at, p.removed_at, p.hidden_at, p.removed_rule, u.suspended_at, rp.removed_at, rp.hidden_at, COALESCE(rp.removed_rule, '')
				FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id LEFT JOIN forum_posts rp ON rp.id = p.root_id
				WHERE p.id = ?`, *parent).Scan(&pAuthor, &pDel, &pRem, &pHid, &pRemRule, &pSusp, &rRem, &rHid, &rRemRule)
			if qerr != nil {
				writeError(w, http.StatusNotFound, "找不到要回覆的內容。")
				return
			}
			if pRem.Valid || rRem.Valid {
				if (pRem.Valid && pRemRule == "發錯主題版") || (rRem.Valid && rRemRule == "發錯主題版") {
					writeError(w, http.StatusForbidden, "此貼文因發錯主題版已移除，這串討論已鎖定，無法新增留言。")
				} else {
					writeError(w, http.StatusForbidden, "此內容因違反社群規範已移除並鎖定，無法新增留言。")
				}
				return
			}
			if pHid.Valid || rHid.Valid {
				writeError(w, http.StatusForbidden, "此內容目前暫時隱藏審核中，暫時無法新增留言。")
				return
			}
			if pDel.Valid || !pAuthor.Valid || pSusp.Valid {
				writeError(w, http.StatusForbidden, "這則內容已刪除或隱藏，無法直接回覆。")
				return
			}
		} else if s.caps.postGap > 0 {
			var lastAt string
			if tx.QueryRow(`SELECT created_at FROM forum_posts WHERE author_id = ? AND parent_id IS NULL ORDER BY id DESC LIMIT 1`, user).Scan(&lastAt) == nil {
				if t, perr := time.Parse(time.RFC3339, lastAt); perr == nil && time.Since(t) < s.caps.postGap {
					s.postBoardHr.refund(fmt.Sprintf("user:%d:%d", user, board))
					s.postDaily.refund(fmt.Sprint("user:", user))
					writeError(w, http.StatusTooManyRequests, "兩篇貼文需間隔 60 秒，請稍後再試。")
					return
				}
			}
		}
		var res sql.Result
		for range 5 {
			res, err = tx.Exec(`INSERT INTO forum_posts (code, author_id, parent_id, root_id, board_id, title, text, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				randomCode(), user, parent, rootID, board, title, text, at)
			if err == nil || !strings.Contains(err.Error(), "forum_posts.code") {
				break
			}
		}
		if err == nil {
			id, _ = res.LastInsertId()
			writeKind := "post"
			if parent != nil {
				writeKind = "reply"
				_, err = tx.Exec(`UPDATE forum_posts SET replies = replies + 1 WHERE id = ?`, *parent)
			}
			if err == nil {
				_, err = tx.Exec(`INSERT INTO write_ips (kind, target_id, user_id, ip, created_at) VALUES (?, ?, ?, ?, ?)`,
					writeKind, strconv.FormatInt(id, 10), user, clientIP(r), at)
			}
		}
		if err == nil && len(in.Photos) > 0 && !attachMedia(tx, id, user, in.Photos) {
			writeError(w, http.StatusBadRequest, "圖片要先上傳，而且每張只能用在一則內容。")
			return
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("forum write: %v", err)
		writeError(w, http.StatusInternalServerError, "無法發布，請稍後再試。")
		return
	}
	p, err := scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.id = ?2`, user, id))
	if err != nil {
		log.Printf("forum write scan: %v", err)
	}
	list := []forumPost{p}
	s.fillForum(list)
	var actorHandle string
	_ = s.db.QueryRow(`SELECT handle FROM users WHERE id = ?`, user).Scan(&actorHandle)
	notified := map[int64]bool{user: true}
	if isReply && parentAuthorID != 0 && parentAuthorID != user {
		notified[parentAuthorID] = true
		s.notifyReply(parentAuthorID, user, actorHandle, id, *parent, rootID, text)
	}
	targetRoot := rootID
	if targetRoot == 0 {
		targetRoot = id
	}
	for _, h := range mentions {
		var tid int64
		var allowM, pushM bool
		if err := s.db.QueryRow(`SELECT id, allow_mentions, notify_mention FROM users WHERE handle = ? AND suspended_at IS NULL`, h).Scan(&tid, &allowM, &pushM); err == nil && allowM && !notified[tid] {
			notified[tid] = true
			if !s.isBlockedOrMuted(tid, user, targetRoot) {
				preview := cmp.Or(title, text)
				if r := []rune(preview); len(r) > 60 {
					preview = string(r[:60]) + "…"
				}
				body := "@" + actorHandle + " 提到了你"
				if preview != "" {
					body += "：" + preview
				}
				s.addNotificationWithSource(tid, "mention", id, id, "有人提到你", body, 0, false, pushM, map[string]any{"tab": "notifications", "post_id": id, "kind": "mention"})
			}
		}
	}
	writeJSON(w, http.StatusCreated, list[0])
}

func (s *server) forumEdit(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.checkNotMuted(w, user) {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var authorID int64
	var parentID sql.NullInt64
	var oldTitle, oldText, createdAt string
	var editedAt, deletedAt, removedAt, hiddenAt, rootRemovedAt, rootHiddenAt sql.NullString
	err := s.db.QueryRow(`SELECT COALESCE(p.author_id, 0), p.parent_id, p.title, p.text, p.created_at, p.edited_at, p.deleted_at, p.removed_at, p.hidden_at, rp.removed_at, rp.hidden_at
		FROM forum_posts p LEFT JOIN forum_posts rp ON rp.id = p.root_id WHERE p.id = ?`, id).
		Scan(&authorID, &parentID, &oldTitle, &oldText, &createdAt, &editedAt, &deletedAt, &removedAt, &hiddenAt, &rootRemovedAt, &rootHiddenAt)
	if err != nil {
		writeError(w, http.StatusNotFound, "找不到這篇貼文。")
		return
	}
	if authorID != user {
		writeError(w, http.StatusForbidden, "只有作者本人能編輯這則內容。")
		return
	}
	if deletedAt.Valid || removedAt.Valid || hiddenAt.Valid || rootRemovedAt.Valid || rootHiddenAt.Valid {
		writeError(w, http.StatusForbidden, "已刪除、已移除或鎖定中的內容無法編輯。")
		return
	}
	var in struct {
		Title  string    `json:"title"`
		Text   string    `json:"text"`
		Photos *[]string `json:"photos"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	oldPhotos := s.mediaNamesForPost(id)
	photos := oldPhotos
	if in.Photos != nil {
		photos = *in.Photos
	}
	title, text, _, errMsg := validateForumBody(parentID.Valid, in.Title, in.Text, photos)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, errMsg)
		return
	}
	mediaChanged := in.Photos != nil && !slices.Equal(oldPhotos, photos)
	if title == oldTitle && text == oldText && !mediaChanged {
		p, _ := scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.id = ?2`, user, id))
		list := []forumPost{p}
		s.fillForum(list)
		writeJSON(w, http.StatusOK, list[0])
		return
	}
	var editCount int
	_ = s.db.QueryRow(`SELECT count(*) FROM forum_edits WHERE post_id = ?`, id).Scan(&editCount)
	if editCount >= maxPostEdits {
		writeError(w, http.StatusForbidden, fmt.Sprintf("每則內容最多只能編輯 %d 次。", maxPostEdits))
		return
	}
	if !s.edits.allow(fmt.Sprint("user:", user), s.caps.editsPerHour, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "編輯太頻繁，請稍後再試。")
		return
	}
	at := now()
	var dropped []string
	var unchanged bool
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		var curAuthor int64
		var curTitle, curText string
		var curEd, curDel, curRem, curHid, curRRem, curRHid sql.NullString
		var likes, replies int
		err = tx.QueryRow(`SELECT COALESCE(p.author_id, 0), p.title, p.text, p.edited_at, p.deleted_at, p.removed_at, p.hidden_at, p.likes, p.replies, rp.removed_at, rp.hidden_at
			FROM forum_posts p LEFT JOIN forum_posts rp ON rp.id = p.root_id WHERE p.id = ?`, id).
			Scan(&curAuthor, &curTitle, &curText, &curEd, &curDel, &curRem, &curHid, &likes, &replies, &curRRem, &curRHid)
		if err == nil && (curAuthor != user || curDel.Valid || curRem.Valid || curHid.Valid || curRRem.Valid || curRHid.Valid) {
			writeError(w, http.StatusForbidden, "已刪除、已移除或鎖定中的內容無法編輯。")
			return
		}
		// 在交易內重新讀取目前附圖，避免並發編輯造成 media_changed 與刪除清單錯位
		var txOldPhotos []string
		if err == nil {
			if prows, perr := tx.Query(`SELECT name FROM media WHERE post_id = ? ORDER BY position`, id); perr == nil {
				for prows.Next() {
					var name string
					if prows.Scan(&name) == nil {
						txOldPhotos = append(txOldPhotos, name)
					}
				}
				prows.Close()
			} else {
				err = perr
			}
		}
		txMediaChanged := in.Photos != nil && !slices.Equal(txOldPhotos, photos)
		if err == nil && title == curTitle && text == curText && !txMediaChanged {
			unchanged = true
		}
		if err == nil && !unchanged {
			var curEditCount int
			if qerr := tx.QueryRow(`SELECT count(*) FROM forum_edits WHERE post_id = ?`, id).Scan(&curEditCount); qerr == nil && curEditCount >= maxPostEdits {
				writeError(w, http.StatusForbidden, fmt.Sprintf("每則內容最多只能編輯 %d 次。", maxPostEdits))
				return
			}
		}
		// 5 分鐘內且從未留下編輯紀錄、0 愛心、0 留言改錯字不留紀錄也不標示「已編輯」
		inGrace := false
		if err == nil && !unchanged && !curEd.Valid && likes == 0 && replies == 0 {
			if t, perr := time.Parse(time.RFC3339, createdAt); perr == nil && time.Since(t) <= s.caps.editGrace {
				inGrace = true
			}
		}
		if err == nil && !unchanged && !inGrace {
			_, err = tx.Exec(`INSERT INTO forum_edits (post_id, title, text, media_changed, edited_at) VALUES (?, ?, ?, ?, ?)`,
				id, curTitle, curText, txMediaChanged, at)
		}
		if err == nil && !unchanged {
			if inGrace {
				_, err = tx.Exec(`UPDATE forum_posts SET title = ?, text = ? WHERE id = ?`, title, text, id)
			} else {
				_, err = tx.Exec(`UPDATE forum_posts SET title = ?, text = ?, edited_at = ? WHERE id = ?`, title, text, at, id)
			}
			if err == nil {
				_, err = tx.Exec(`INSERT INTO write_ips (kind, target_id, user_id, ip, created_at) VALUES ('edit', ?, ?, ?, ?)`,
					strconv.FormatInt(id, 10), user, clientIP(r), at)
			}
		}
		if err == nil && !unchanged && in.Photos != nil {
			// 原先就附在這則內容上的圖片（即使進入 180 天存證）編輯時仍可保留，只阻擋新附外來存證圖
			seen := map[string]bool{}
			for _, name := range photos {
				if seen[name] {
					writeError(w, http.StatusBadRequest, "圖片要先上傳，而且每張只能用在一則內容。")
					return
				}
				seen[name] = true
			}
			for _, name := range txOldPhotos {
				if !seen[name] {
					if _, err = tx.Exec(`UPDATE media SET post_id = NULL WHERE name = ? AND post_id = ?`, name, id); err != nil {
						break
					}
					var delName string
					if qerr := tx.QueryRow(`DELETE FROM media WHERE name = ? AND post_id IS NULL AND (held_until IS NULL OR held_until <= ?) RETURNING name`, name, at).Scan(&delName); qerr == nil {
						dropped = append(dropped, delName)
					} else if !errors.Is(qerr, sql.ErrNoRows) {
						err = qerr
						break
					}
				}
			}
			if err == nil {
				for i, name := range photos {
					var res sql.Result
					if slices.Contains(txOldPhotos, name) {
						res, err = tx.Exec(`UPDATE media SET position = ? WHERE name = ? AND post_id = ? AND owner_id = ?`, i, name, id, user)
					} else {
						res, err = tx.Exec(`UPDATE media SET post_id = ?, position = ?
							WHERE name = ? AND owner_id = ? AND post_id IS NULL AND held_until IS NULL AND name NOT IN (SELECT avatar FROM users WHERE id = ?)`,
							id, i, name, user, user)
					}
					if err != nil {
						break
					}
					if n, _ := res.RowsAffected(); n != 1 {
						writeError(w, http.StatusBadRequest, "圖片要先上傳，而且每張只能用在一則內容。")
						return
					}
				}
			}
		}
		if err == nil && !unchanged {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("forum edit: %v", err)
		writeError(w, http.StatusInternalServerError, "無法儲存編輯，請稍後再試。")
		return
	}
	s.removeMedia(dropped)
	p, _ := scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.id = ?2`, user, id))
	list := []forumPost{p}
	s.fillForum(list)
	writeJSON(w, http.StatusOK, list[0])
}

type forumEditRecord struct {
	ID           int64  `json:"id"`
	Title        string `json:"title"`
	Text         string `json:"text"`
	MediaChanged bool   `json:"media_changed"`
	EditedAt     string `json:"edited_at"`
}

func (s *server) forumEdits(w http.ResponseWriter, r *http.Request, viewer int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	key := ""
	if viewer == 0 && id > 0 {
		key = "api:edits:" + strconv.FormatInt(id, 10)
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var ok bool
		_ = s.db.QueryRow(`SELECT 1 FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id WHERE p.id = ?2 AND `+forumVisibleExpr, viewer, id).Scan(&ok)
		if !ok {
			writeError(w, http.StatusNotFound, "找不到這篇貼文。")
			return
		}
		rows, err := s.db.Query(`SELECT id, title, text, media_changed, edited_at FROM forum_edits WHERE post_id = ? ORDER BY id DESC LIMIT 100`, id)
		if err != nil {
			log.Printf("forum edits: %v", err)
			writeError(w, http.StatusInternalServerError, "無法讀取編輯紀錄，請稍後再試。")
			return
		}
		defer rows.Close()
		list := []forumEditRecord{}
		for rows.Next() {
			var e forumEditRecord
			if rows.Scan(&e.ID, &e.Title, &e.Text, &e.MediaChanged, &e.EditedAt) == nil {
				list = append(list, e)
			}
		}
		writeJSON(w, http.StatusOK, list)
	})
}

func (s *server) forumDelete(w http.ResponseWriter, r *http.Request, user int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	at := now()
	var removable []string
	tx, err := s.db.Begin()
	var n int64
	if err == nil {
		defer tx.Rollback()
		var parentID sql.NullInt64
		var replies int
		qerr := tx.QueryRow(`SELECT parent_id, replies FROM forum_posts WHERE id = ? AND author_id = ? AND deleted_at IS NULL AND removed_at IS NULL`, id, user).
			Scan(&parentID, &replies)
		if errors.Is(qerr, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到這篇貼文。")
			return
		}
		err = qerr
		var res sql.Result
		if err == nil {
			res, err = tx.Exec(`UPDATE forum_posts SET author_id = NULL, title = '', text = '', deleted_at = ?, hidden_at = NULL, edited_at = NULL WHERE id = ? AND author_id = ? AND deleted_at IS NULL AND removed_at IS NULL`, at, id, user)
		}
		if err == nil {
			n, _ = res.RowsAffected()
		}
		if err == nil && n > 0 {
			_, err = tx.Exec(`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id = ?1 OR post_id = ?1)`, id)
		}
		if err == nil && n > 0 {
			_, err = tx.Exec(`DELETE FROM forum_edits WHERE post_id = ?`, id)
		}
		if err == nil && n > 0 {
			_, err = tx.Exec(`UPDATE media SET post_id = NULL WHERE post_id = ? AND held_until IS NOT NULL AND held_until > ?`, id, at)
		}
		if err == nil && n > 0 {
			if rows, rerr := tx.Query(`DELETE FROM media WHERE post_id = ? AND (held_until IS NULL OR held_until <= ?) RETURNING name`, id, at); rerr == nil {
				for rows.Next() {
					var name string
					if rows.Scan(&name) == nil {
						removable = append(removable, name)
					}
				}
				rows.Close()
			} else {
				err = rerr
			}
		}
		if err == nil && n > 0 && parentID.Valid && replies == 0 {
			err = pruneEmptyAncestors(tx, parentID.Int64)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("forum delete: %v", err)
		writeError(w, http.StatusInternalServerError, "無法刪除，請稍後再試。")
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "找不到這篇貼文。")
		return
	}
	s.publicCache.clear()
	s.removeMedia(removable)
	w.WriteHeader(http.StatusNoContent)
}

var likeMilestones = []int{1, 5, 10, 25, 50, 100, 250, 500, 1000}

func (s *server) forumLike(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.checkNotMuted(w, user) {
		return
	}
	if !s.likeBurst.allow(fmt.Sprint("user:", user), s.caps.likesPerMin, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "操作太頻繁，請稍後再試。")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	liked := r.Method == http.MethodPut
	var authorID, rootID int64
	var title, text string
	var lastMilestone, likes int
	var changed int64
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		var active, locked bool
		qerr := tx.QueryRow(`SELECT COALESCE(p.author_id, 0), p.root_id, p.title, p.text, p.last_like_milestone, `+forumActive+`,
			(p.removed_at IS NOT NULL OR p.hidden_at IS NOT NULL OR (p.root_id != 0 AND (rp.removed_at IS NOT NULL OR rp.hidden_at IS NOT NULL)))
			FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id LEFT JOIN forum_posts rp ON rp.id = p.root_id WHERE p.id = ?`, id).
			Scan(&authorID, &rootID, &title, &text, &lastMilestone, &active, &locked)
		if errors.Is(qerr, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到這篇貼文。")
			return
		}
		if qerr != nil {
			log.Printf("forum like lookup: %v", qerr)
			writeError(w, http.StatusInternalServerError, "無法更新愛心，請稍後再試。")
			return
		}
		if locked {
			writeError(w, http.StatusForbidden, "這串討論已鎖定，無法更新愛心。")
			return
		}
		if !active && liked {
			writeError(w, http.StatusForbidden, "已刪除或已移除的內容無法按愛心。")
			return
		}
		var res sql.Result
		step := 1
		if liked {
			res, err = tx.Exec(`INSERT OR IGNORE INTO forum_likes (post_id, user_id) VALUES (?, ?)`, id, user)
		} else {
			step = -1
			res, err = tx.Exec(`DELETE FROM forum_likes WHERE user_id = ? AND post_id = ?`, user, id)
		}
		if err == nil {
			changed, _ = res.RowsAffected()
			if changed == 1 {
				_, err = tx.Exec(`UPDATE forum_posts SET likes = max(0, likes + ?) WHERE id = ?`, step, id)
			}
		}
		if err == nil {
			err = tx.QueryRow(`SELECT likes FROM forum_posts WHERE id = ?`, id).Scan(&likes)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("forum like: %v", err)
		writeError(w, http.StatusInternalServerError, "無法更新愛心，請稍後再試。")
		return
	}
	// 對數里程碑（1、5、10、25、50、100…），每檔只觸發一次，收回重按不重推
	if liked && changed == 1 && authorID != 0 && authorID != user {
		hit := 0
		for _, m := range likeMilestones {
			if likes >= m && m > lastMilestone {
				hit = m
			}
		}
		if hit > 0 {
			res, _ := s.db.Exec(`UPDATE forum_posts SET last_like_milestone = ? WHERE id = ? AND last_like_milestone < ?`, hit, id, hit)
			if n, _ := res.RowsAffected(); n == 1 {
				targetRoot := rootID
				if targetRoot == 0 {
					targetRoot = id
				}
				var pushLike bool
				_ = s.db.QueryRow(`SELECT notify_like FROM users WHERE id = ?`, authorID).Scan(&pushLike)
				if !s.isPostMuted(authorID, targetRoot) {
					preview := cmp.Or(title, text)
					if r := []rune(preview); len(r) > 40 {
						preview = string(r[:40]) + "…"
					}
					body := fmt.Sprintf("你的內容已收到 %d 顆愛心", hit)
					if preview != "" {
						body += "：「" + preview + "」"
					}
					s.addNotification(authorID, "like", id, "收到愛心", body, 0, false, pushLike, map[string]any{"tab": "notifications", "post_id": id, "kind": "like"})
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"likes": likes, "liked": liked})
}

func (s *server) forumSave(w http.ResponseWriter, r *http.Request, user int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var err error
	if r.Method == http.MethodPut {
		var ok bool
		_ = s.db.QueryRow(`SELECT `+forumActive+` FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id WHERE p.id = ?`, id).Scan(&ok)
		if !ok {
			writeError(w, http.StatusNotFound, "找不到這篇內容。")
			return
		}
		_, err = s.db.Exec(`INSERT OR IGNORE INTO forum_saves (user_id, post_id) VALUES (?, ?)`, user, id)
	} else {
		_, err = s.db.Exec(`DELETE FROM forum_saves WHERE user_id = ? AND post_id = ?`, user, id)
	}
	if err != nil {
		log.Printf("forum save: %v", err)
		writeError(w, http.StatusInternalServerError, "無法儲存，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) forumMute(w http.ResponseWriter, r *http.Request, user int64) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var rootID int64
	if err := s.db.QueryRow(`SELECT CASE WHEN root_id = 0 THEN id ELSE root_id END FROM forum_posts WHERE id = ?`, id).Scan(&rootID); err != nil {
		writeError(w, http.StatusNotFound, "找不到這篇貼文。")
		return
	}
	if r.Method == http.MethodPut {
		_, _ = s.db.Exec(`INSERT OR IGNORE INTO post_mutes (user_id, post_id) VALUES (?, ?)`, user, rootID)
	} else {
		_, _ = s.db.Exec(`DELETE FROM post_mutes WHERE user_id = ? AND post_id = ?`, user, rootID)
	}
	w.WriteHeader(http.StatusNoContent)
}

type notificationItem struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	PostID    int64  `json:"post_id,omitempty"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	LogID     int64  `json:"log_id,omitempty"`
	CaseCode  string `json:"case_code,omitempty"`
	Pinned    bool   `json:"pinned"`
	Counted   bool   `json:"counted"`
	Read      bool   `json:"read"`
	CreatedAt string `json:"created_at"`
}

func (s *server) isPostMuted(userID, rootID int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM post_mutes WHERE user_id = ? AND post_id = ?`, userID, rootID).Scan(&n)
	return n > 0
}

func (s *server) isBlockedOrMuted(recipientID, actorID, rootID int64) bool {
	if s.isPostMuted(recipientID, rootID) {
		return true
	}
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM blocks WHERE user_id = ? AND target_id = ?`, recipientID, actorID).Scan(&n)
	return n > 0
}

func (s *server) recordNotification(userID int64, kind string, postID int64, title, body string, logID int64, pinned, counted bool) {
	s.recordNotificationWithSource(userID, kind, postID, 0, title, body, logID, pinned, counted)
}

func (s *server) recordNotificationWithSource(userID int64, kind string, postID, sourcePostID int64, title, body string, logID int64, pinned, counted bool) {
	var pid, spid, lid any
	if postID > 0 {
		pid = postID
	}
	if sourcePostID > 0 {
		spid = sourcePostID
	}
	if logID > 0 {
		lid = logID
	}
	_, _ = s.db.Exec(`INSERT INTO notifications (user_id, kind, post_id, source_post_id, title, body, log_id, pinned, counted, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, kind, pid, spid, title, body, lid, pinned, counted, now())
	// 一般通知最多保留最近 200 則，安全與處置通知長期保留
	if !pinned {
		_, _ = s.db.Exec(`DELETE FROM notifications WHERE user_id = ? AND pinned = 0 AND id NOT IN (
			SELECT id FROM notifications WHERE user_id = ? AND pinned = 0 ORDER BY id DESC LIMIT 200
		)`, userID, userID)
	}
}

func (s *server) addNotification(userID int64, kind string, postID int64, title, body string, logID int64, pinned, push bool, to map[string]any) {
	s.addNotificationWithSource(userID, kind, postID, 0, title, body, logID, pinned, push, to)
}

func (s *server) addNotificationWithSource(userID int64, kind string, postID, sourcePostID int64, title, body string, logID int64, pinned, push bool, to map[string]any) {
	counted := kind == "security" || kind == "moderation" || kind == "reply" || kind == "mention" || kind == "system"
	s.recordNotificationWithSource(userID, kind, postID, sourcePostID, title, body, logID, pinned, counted)
	if push {
		s.notify(userID, notice{Title: title, Body: body, To: to})
	}
}

func (s *server) notifyReply(recipientID, actorID int64, actorHandle string, replyID, parentID, rootID int64, text string) {
	if s.isBlockedOrMuted(recipientID, actorID, rootID) {
		return
	}
	var pushReply bool
	_ = s.db.QueryRow(`SELECT notify_reply FROM users WHERE id = ? AND suspended_at IS NULL`, recipientID).Scan(&pushReply)
	preview := strings.TrimSpace(text)
	if preview == "" {
		preview = "[圖片]"
	} else if r := []rune(preview); len(r) > 60 {
		preview = string(r[:60]) + "…"
	}
	// 短時間大量回覆合併節流（10 分鐘內同一目標有未讀回覆通知則合併更新，不重覆轟炸推播）
	tenMinAgo := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
	var existingID int64
	var existingBody string
	if err := s.db.QueryRow(`SELECT id, body FROM notifications WHERE user_id = ? AND kind = 'reply' AND post_id = ? AND read_at IS NULL AND created_at >= ? ORDER BY id DESC LIMIT 1`,
		recipientID, parentID, tenMinAgo).Scan(&existingID, &existingBody); err == nil {
		if strings.HasPrefix(existingBody, "@"+actorHandle+" 回覆了你：") || strings.HasPrefix(existingBody, "@"+actorHandle+" 連續回覆了你：") {
			// 同作者連發時保留原 source_post_id，刪最新一則不抹通知，帳號遭停權時也能整批清掉
			body := "@" + actorHandle + " 連續回覆了你：" + preview
			_, _ = s.db.Exec(`UPDATE notifications SET body = ? WHERE id = ?`, body, existingID)
		} else {
			// 多位作者合併時清空 source_post_id，避免其中一人刪留言抹掉其他人的未讀通知
			body := "@" + actorHandle + " 等人回覆了你：" + preview
			_, _ = s.db.Exec(`UPDATE notifications SET body = ?, source_post_id = NULL WHERE id = ?`, body, existingID)
		}
		return
	}
	body := "@" + actorHandle + " 回覆了你：" + preview
	s.addNotificationWithSource(recipientID, "reply", parentID, replyID, "新回覆", body, 0, false, pushReply, map[string]any{"tab": "notifications", "post_id": parentID, "kind": "reply"})
}

func (s *server) listNotifications(w http.ResponseWriter, r *http.Request, user int64) {
	cutoff := time.Now().UTC().Add(-90 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = s.db.Exec(`DELETE FROM notifications WHERE user_id = ? AND pinned = 0 AND created_at < ?`, user, cutoff)
	rows, err := s.db.Query(`SELECT n.id, n.kind, COALESCE(n.post_id, 0), n.title, n.body, COALESCE(n.log_id, 0), COALESCE(ml.case_code, ''), n.pinned, n.counted, n.read_at IS NOT NULL, n.created_at
		FROM notifications n LEFT JOIN moderation_logs ml ON ml.id = n.log_id
		WHERE n.user_id = ? ORDER BY n.pinned DESC, n.id DESC LIMIT 200`, user)
	if err != nil {
		log.Printf("list notifications: %v", err)
		writeError(w, http.StatusInternalServerError, "無法讀取通知，請稍後再試。")
		return
	}
	defer rows.Close()
	list := []notificationItem{}
	unread := 0
	for rows.Next() {
		var it notificationItem
		if rows.Scan(&it.ID, &it.Kind, &it.PostID, &it.Title, &it.Body, &it.LogID, &it.CaseCode, &it.Pinned, &it.Counted, &it.Read, &it.CreatedAt) == nil {
			if !it.Read && it.Counted {
				unread++
			}
			list = append(list, it)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"notifications": list, "unread_count": unread})
}

func (s *server) readNotifications(w http.ResponseWriter, r *http.Request, user int64) {
	var in struct {
		ID int64 `json:"id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	_ = json.NewDecoder(r.Body).Decode(&in)
	at := now()
	if in.ID > 0 {
		_, _ = s.db.Exec(`UPDATE notifications SET read_at = ? WHERE id = ? AND user_id = ? AND read_at IS NULL`, at, in.ID, user)
	} else {
		_, _ = s.db.Exec(`UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL`, at, user)
	}
	w.WriteHeader(http.StatusNoContent)
}

// 對齊 site/templates/rules.html 十五條規範的段落 ID 與「發錯主題版」
var reportReasons = map[string]bool{
	"spam":           true,
	"copyright":      true,
	"attack":         true,
	"harassment":     true,
	"privacy":        true,
	"impersonation":  true,
	"manipulation":   true,
	"unlawful-trade": true,
	"explicit":       true,
	"intimate-media": true,
	"csae":           true,
	"violence":       true,
	"self-harm":      true,
	"illegal":        true,
	"account-abuse":  true,
	"wrong_board":    true,
}

func (s *server) createLegalHold(tx *sql.Tx, triggerKind string, triggerID int64, targetKind string, targetID, authorID int64, authorHandle string, snapshot any, mediaNames []string, dedupKey []byte) error {
	raw, _ := json.Marshal(snapshot)
	at := time.Now().UTC()
	expires := at.Add(time.Duration(s.caps.legalHoldDays) * 24 * time.Hour).Format(time.RFC3339)
	var dedupArg any
	if len(dedupKey) > 0 {
		dedupArg = dedupKey
	}
	if _, err := tx.Exec(`INSERT INTO legal_holds (trigger_kind, trigger_id, target_kind, target_id, author_id, author_handle, snapshot_json, dedup_key, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		triggerKind, triggerID, targetKind, targetID, authorID, authorHandle, string(raw), dedupArg, at.Format(time.RFC3339), expires); err != nil {
		return err
	}
	for _, name := range mediaNames {
		if name == "" {
			continue
		}
		if _, err := tx.Exec(`UPDATE media SET held_until = CASE WHEN held_until IS NULL OR held_until < ?1 THEN ?1 ELSE held_until END WHERE name = ?2`, expires, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) report(w http.ResponseWriter, r *http.Request, user int64) {
	var in struct {
		Kind   string `json:"kind"`
		ID     int64  `json:"id"`
		Reason string `json:"reason"`
		Note   string `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if _, ok := reportReasons[in.Reason]; !ok {
		writeError(w, http.StatusBadRequest, "請選擇有效的檢舉項目。")
		return
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > 200 {
		writeError(w, http.StatusBadRequest, "補充說明最多 200 個字。")
		return
	}
	var today int
	since := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	_ = s.db.QueryRow(`SELECT count(*) FROM reports WHERE reporter_id = ? AND created_at > ?`, user, since).Scan(&today)
	if today >= s.caps.reportsPerDay {
		writeError(w, http.StatusTooManyRequests, "今天檢舉太多次了，請明天再試。")
		return
	}
	var author int64
	var authorHandle, snapshotText string
	var holdObj map[string]any
	var holdMedia []string
	switch in.Kind {
	case "post", "reply":
		var parentID sql.NullInt64
		var boardID int64
		var title, text, createdAt string
		var editedAt sql.NullString
		err := s.db.QueryRow(`SELECT p.author_id, u.handle, p.parent_id, p.board_id, p.title, p.text, p.created_at, p.edited_at
			FROM forum_posts p JOIN users u ON u.id = p.author_id WHERE p.id = ? AND `+forumActive, in.ID).
			Scan(&author, &authorHandle, &parentID, &boardID, &title, &text, &createdAt, &editedAt)
		if err != nil {
			writeError(w, http.StatusNotFound, "找不到要檢舉的內容。")
			return
		}
		if in.Reason == "wrong_board" && parentID.Valid {
			writeError(w, http.StatusBadRequest, "「發錯主題版」只適用於主貼文。")
			return
		}
		if parentID.Valid {
			in.Kind = "reply"
		} else {
			in.Kind = "post"
		}
		holdMedia = s.mediaNamesForPost(in.ID)
		var edits []forumEditRecord
		if erows, eerr := s.db.Query(`SELECT id, title, text, media_changed, edited_at FROM forum_edits WHERE post_id = ? ORDER BY id ASC LIMIT 100`, in.ID); eerr == nil {
			for erows.Next() {
				var e forumEditRecord
				if erows.Scan(&e.ID, &e.Title, &e.Text, &e.MediaChanged, &e.EditedAt) == nil {
					edits = append(edits, e)
				}
			}
			erows.Close()
		}
		snapshotText = cmp.Or(strings.TrimSpace(title+"\n"+text), text)
		holdObj = map[string]any{"board_id": boardID, "parent_id": parentID.Int64, "title": title, "text": text, "photos": holdMedia, "edits": edits, "created_at": createdAt, "edited_at": editedAt.String, "reason": in.Reason, "note": note}
	case "user":
		if in.Reason == "wrong_board" {
			writeError(w, http.StatusBadRequest, "個人檔案不適用「發錯主題版」。")
			return
		}
		var displayName, bio, avatar string
		err := s.db.QueryRow(`SELECT id, handle, display_name, bio, avatar FROM users WHERE id = ? AND suspended_at IS NULL`, in.ID).
			Scan(&author, &authorHandle, &displayName, &bio, &avatar)
		if err != nil {
			writeError(w, http.StatusNotFound, "找不到要檢舉的帳號。")
			return
		}
		if avatar != "" {
			holdMedia = []string{avatar}
		}
		snapshotText = "@" + authorHandle + " " + displayName + "\n" + bio
		holdObj = map[string]any{"handle": authorHandle, "display_name": displayName, "bio": bio, "avatar": avatar, "reason": in.Reason, "note": note}
	default:
		writeError(w, http.StatusBadRequest, "檢舉類型不正確。")
		return
	}
	if author == user {
		writeError(w, http.StatusBadRequest, "無法檢舉自己。")
		return
	}
	var dup int
	_ = s.db.QueryRow(`SELECT count(*) FROM reports WHERE reporter_id = ? AND kind = ? AND target_id = ? AND resolved_at IS NULL`, user, in.Kind, in.ID).Scan(&dup)
	if dup > 0 {
		writeError(w, http.StatusConflict, "你已經檢舉過這則內容，我們正在審核中。")
		return
	}
	tx, err := s.db.Begin()
	var rid int64
	urgent := urgentReportReasons[in.Reason]
	canAutoHide := autoHideReasons[in.Reason]
	autoHidden := false
	const autoHideTitle = "內容暫時隱藏審核中"
	const autoHideBody = "你的內容因多人回報重大安全疑慮，系統已先暫時隱藏並交由人工優先檢視（不計入違規次數）。經確認無違規將立即恢復公開，如有說明可寄信至 contact@taishe.tw。"
	at := now()
	if err == nil {
		defer tx.Rollback()
		var todayTx, dupTx int
		if err = tx.QueryRow(`SELECT count(*) FROM reports WHERE reporter_id = ? AND created_at > ?`, user, since).Scan(&todayTx); err == nil && todayTx >= s.caps.reportsPerDay {
			writeError(w, http.StatusTooManyRequests, "今天檢舉太多次了，請明天再試。")
			return
		}
		if err == nil {
			if err = tx.QueryRow(`SELECT count(*) FROM reports WHERE reporter_id = ? AND kind = ? AND target_id = ? AND resolved_at IS NULL`, user, in.Kind, in.ID).Scan(&dupTx); err == nil && dupTx > 0 {
				writeError(w, http.StatusConflict, "你已經檢舉過這則內容，我們正在審核中。")
				return
			}
		}
		var res sql.Result
		if err == nil {
			res, err = tx.Exec(`INSERT INTO reports (reporter_id, kind, target_id, author_id, reason, note, snapshot, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				user, in.Kind, in.ID, author, in.Reason, note, strings.TrimSpace(snapshotText), at)
		}
		if err == nil {
			rid, _ = res.LastInsertId()
		}
		// 發錯主題版不涉違規或法律爭議，不建 180 天存證凍結
		if err == nil && in.Reason != "wrong_board" {
			var holdDedup []byte
			// 六類重大安全與違法檢舉（兒少、私密影像、暴力、自殘、肉搜、詐騙與違法管制商品）一併凍結推播位址、加密代碼與 7 天內寫入 IP 供檢警依法調取
			if urgent {
				dedupKey, devTokens, writeIPs := seriousEvidenceTx(tx, author, in.Kind, in.ID, holdMedia)
				holdDedup = dedupKey
				if len(devTokens) > 0 {
					holdObj["device_tokens"] = devTokens
				}
				if len(writeIPs) > 0 {
					holdObj["write_ips"] = writeIPs
				}
			}
			// 檢舉觸發當下即依分流保留原則凍結原文、圖片與紀錄存證 180 天
			err = s.createLegalHold(tx, "report", rid, in.Kind, in.ID, author, authorHandle, holdObj, holdMedia, holdDedup)
		}
		// 僅五類人身安全緊急檢舉觸發 3 人自動暫時隱藏（人工放行免疫後的貼文不再重複觸發）
		if err == nil && canAutoHide && (in.Kind == "post" || in.Kind == "reply") {
			var urgentReporters int
			if qerr := tx.QueryRow(`SELECT count(DISTINCT reporter_id) FROM reports
				WHERE kind = ? AND target_id = ? AND resolved_at IS NULL
				  AND reason IN ('csae', 'intimate-media', 'violence', 'self-harm', 'privacy')`, in.Kind, in.ID).
				Scan(&urgentReporters); qerr == nil && urgentReporters >= 3 {
				if hres, herr := tx.Exec(`UPDATE forum_posts SET hidden_at = ? WHERE id = ? AND hidden_at IS NULL AND removed_at IS NULL AND deleted_at IS NULL AND auto_hide_exempt = 0`, at, in.ID); herr != nil {
					err = herr
				} else if n, _ := hres.RowsAffected(); n > 0 {
					autoHidden = true
					_, err = tx.Exec(`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id = ?1 OR post_id = ?1)`, in.ID)
					if err == nil {
						_, err = tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
							VALUES (?, 'moderation', ?, ?, ?, 1, 1, ?)`, author, in.ID, autoHideTitle, autoHideBody, at)
					}
				}
			}
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("report: %v", err)
		writeError(w, http.StatusInternalServerError, "無法送出檢舉，請稍後再試。")
		return
	}
	if autoHidden {
		s.notify(author, notice{Title: autoHideTitle, Body: autoHideBody, To: map[string]any{"tab": "notifications", "kind": "moderation"}})
	}
	if urgent {
		go s.alertUrgentReport(rid, in.Kind, in.ID, in.Reason, autoHidden)
	} else if s.takeNormalReportAlert() {
		go s.alertReport(rid, in.Kind, in.ID, in.Reason)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) myAppeals(w http.ResponseWriter, r *http.Request, user int64) {
	rows, err := s.db.Query(`SELECT ml.id, ml.case_code, ml.target_kind, ml.rule, ml.action, ml.basis, ml.summary, ml.created_at, COALESCE(ml.appeal_status, ''), ml.resolution,
		COALESCE(a.id, 0), COALESCE(a.reason, ''), COALESCE(a.status, ''), COALESCE(a.decision, ''), COALESCE(a.created_at, ''), COALESCE(a.decided_at, '')
		FROM moderation_logs ml LEFT JOIN appeals a ON a.log_id = ml.id
		WHERE ml.target_user_id = ? ORDER BY ml.id DESC LIMIT 50`, user)
	if err != nil {
		log.Printf("my appeals: %v", err)
		writeError(w, http.StatusInternalServerError, "無法讀取處置紀錄，請稍後再試。")
		return
	}
	defer rows.Close()
	type item struct {
		LogID          int64       `json:"log_id"`
		CaseCode       string      `json:"case_code"`
		TargetKind     string      `json:"target_kind,omitempty"`
		Rule           string      `json:"rule"`
		Action         string      `json:"action"`
		Basis          string      `json:"basis,omitempty"`
		Summary        string      `json:"summary"`
		CreatedAt      string      `json:"created_at"`
		AppealStatus   string      `json:"appeal_status,omitempty"`
		Resolution     string      `json:"resolution,omitempty"`
		AppealDeadline string      `json:"appeal_deadline"`
		CanAppeal      bool        `json:"can_appeal"`
		Appeal         *appealInfo `json:"appeal,omitempty"`
	}
	list := []item{}
	for rows.Next() {
		var it item
		var ap appealInfo
		if rows.Scan(&it.LogID, &it.CaseCode, &it.TargetKind, &it.Rule, &it.Action, &it.Basis, &it.Summary, &it.CreatedAt, &it.AppealStatus, &it.Resolution,
			&ap.ID, &ap.Reason, &ap.Status, &ap.Decision, &ap.CreatedAt, &ap.DecidedAt) == nil {
			deadline := time.Now().UTC()
			if t, perr := time.Parse(time.RFC3339, it.CreatedAt); perr == nil {
				deadline = t.Add(s.caps.appealWindow)
			}
			it.AppealDeadline = deadline.Format(time.RFC3339)
			if ap.ID > 0 {
				ap.LogID = it.LogID
				it.Appeal = &ap
			} else if it.AppealStatus == "" {
				it.CanAppeal = time.Now().UTC().Before(deadline)
			}
			list = append(list, it)
		}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *server) appealStatus(w http.ResponseWriter, r *http.Request) {
	if !s.logins.allow(throttleIP(r), s.caps.loginsPerIP, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "嘗試次數太多，請稍後再試。")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	userID, valid := s.appealTokens.lookup(token)
	if !ok || !valid {
		writeError(w, http.StatusUnauthorized, "登入已失效，請重新驗證。")
		return
	}
	writeJSON(w, http.StatusOK, s.loadSuspendedInfo(userID, false))
}

func (s *server) submitAppeal(w http.ResponseWriter, r *http.Request) {
	if !s.logins.allow(throttleIP(r), s.caps.loginsPerIP, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "嘗試次數太多，請稍後再試。")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		writeError(w, http.StatusUnauthorized, "登入已失效，請重新登入。")
		return
	}
	var user int64
	if uid, valid := s.appealTokens.lookup(token); valid {
		user = uid
	} else if err := s.db.QueryRow(`SELECT s.user_id FROM sessions s JOIN users u ON u.id = s.user_id AND u.suspended_at IS NULL WHERE s.token_hash = ? AND s.expires_at > ?`,
		hashHex(token), now()).Scan(&user); err != nil {
		writeError(w, http.StatusUnauthorized, "登入已失效，請重新登入。")
		return
	}
	var in struct {
		LogID  int64  `json:"log_id"`
		Reason string `json:"reason"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if n := utf8.RuneCountInString(reason); n < 1 || n > 1000 {
		writeError(w, http.StatusBadRequest, "申訴理由需為 1 到 1000 個字。")
		return
	}
	var targetUser int64
	var logCreated, mlStatus string
	err := s.db.QueryRow(`SELECT COALESCE(target_user_id, 0), created_at, COALESCE(appeal_status, '') FROM moderation_logs WHERE id = ?`, in.LogID).Scan(&targetUser, &logCreated, &mlStatus)
	if err != nil || targetUser != user {
		writeError(w, http.StatusNotFound, "找不到這筆處置紀錄。")
		return
	}
	if mlStatus == "overturned" || mlStatus == "revoked" {
		writeError(w, http.StatusConflict, "這筆處置已撤銷，無須再提出申訴。")
		return
	}
	if mlStatus != "" {
		writeError(w, http.StatusConflict, "這筆處置已經提出過申訴，每筆處置限申訴一次。")
		return
	}
	if t, perr := time.Parse(time.RFC3339, logCreated); perr == nil && time.Since(t) > s.caps.appealWindow {
		writeError(w, http.StatusGone, "已超過 14 天申訴期限。")
		return
	}
	at := now()
	tx, err := s.db.Begin()
	var ap appealInfo
	if err == nil {
		defer tx.Rollback()
		var curStatus string
		if err = tx.QueryRow(`SELECT COALESCE(appeal_status, '') FROM moderation_logs WHERE id = ?`, in.LogID).Scan(&curStatus); err == nil && curStatus != "" {
			if curStatus == "overturned" || curStatus == "revoked" {
				writeError(w, http.StatusConflict, "這筆處置已撤銷，無須再提出申訴。")
			} else {
				writeError(w, http.StatusConflict, "這筆處置已經提出過申訴，每筆處置限申訴一次。")
			}
			return
		}
		var res sql.Result
		if err == nil {
			res, err = tx.Exec(`INSERT INTO appeals (log_id, user_id, reason, status, created_at) VALUES (?, ?, ?, 'pending', ?)`, in.LogID, user, reason, at)
		}
		if err == nil {
			ap.ID, _ = res.LastInsertId()
			_, err = tx.Exec(`UPDATE moderation_logs SET appeal_status = 'pending' WHERE id = ? AND COALESCE(appeal_status, '') = ''`, in.LogID)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "appeals.log_id") {
			writeError(w, http.StatusConflict, "這筆處置已經提出過申訴，每筆處置限申訴一次。")
		} else {
			log.Printf("submit appeal: %v", err)
			writeError(w, http.StatusInternalServerError, "無法送出申訴，請稍後再試。")
		}
		return
	}
	ap.LogID, ap.Reason, ap.Status, ap.CreatedAt = in.LogID, reason, "pending", at
	go s.alertAppeal(ap.ID, in.LogID)
	writeJSON(w, http.StatusCreated, ap)
}

const maxImageBytes = 4 << 20

var mediaName = regexp.MustCompile(`^[a-f0-9]{32}\.(jpg|png)$`)

func mediaDir() string {
	return envOr("TAISHE_MEDIA", "media")
}

func (s *server) uploadMedia(w http.ResponseWriter, r *http.Request, user int64) {
	if !s.checkNotMuted(w, user) {
		return
	}
	if !s.uploadBurst.allow(fmt.Sprint("user:", user), max(s.caps.uploadsPerDay, 10), 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "操作太頻繁，請稍後再試。")
		return
	}
	// 每帳號同時限一筆上傳，避免單一帳號開 4 個慢速連線佔滿全站 uploads 佇列
	s.uploadUsersMu.Lock()
	busy := s.uploadUsers[user]
	if !busy {
		s.uploadUsers[user] = true
	}
	s.uploadUsersMu.Unlock()
	if busy {
		writeError(w, http.StatusTooManyRequests, "上一張圖片還在處理中，請稍後再試。")
		return
	}
	defer func() {
		s.uploadUsersMu.Lock()
		delete(s.uploadUsers, user)
		s.uploadUsersMu.Unlock()
	}()
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	case <-r.Context().Done():
		return
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(".", &fs) == nil && fs.Bavail*uint64(fs.Bsize) < 1<<30 {
		log.Printf("upload refused: disk almost full")
		writeError(w, http.StatusInsufficientStorage, "伺服器的空間不夠了，請稍後再試。")
		return
	}
	var today int
	since := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	if err := s.db.QueryRow(`SELECT count(*) FROM media WHERE owner_id = ? AND created_at > ?`, user, since).Scan(&today); err != nil || today >= s.caps.uploadsPerDay {
		writeError(w, http.StatusTooManyRequests, "今天上傳的圖片太多了，請明天再試。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxImageBytes+64<<10)
	mr, err := r.MultipartReader()
	var part *multipart.Part
	if err == nil {
		part, err = mr.NextPart()
	}
	if err != nil || part.FormName() != "file" {
		writeError(w, http.StatusBadRequest, "上傳格式不正確，圖片上限為 4MB。")
		return
	}
	buf, err := io.ReadAll(part)
	if err != nil || len(buf) > maxImageBytes {
		writeError(w, http.StatusBadRequest, "圖片太大了，上限為 4MB。")
		return
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(buf))
	if err != nil || (format != "jpeg" && format != "png") {
		writeError(w, http.StatusBadRequest, "只支援 JPEG 或 PNG 格式的圖片。")
		return
	}
	if format == "png" && isAnimatedPNG(buf) {
		writeError(w, http.StatusBadRequest, "只支援靜態圖片，不支援動態圖片。")
		return
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 1600 || cfg.Height > 4096 || cfg.Width*cfg.Height > 8_000_000 {
		writeError(w, http.StatusBadRequest, "圖片尺寸太大了。")
		return
	}
	if format == "jpeg" {
		var ok bool
		buf, ok = stripJPEGMetadata(buf)
		if !ok {
			writeError(w, http.StatusBadRequest, "圖片檔案格式受損，請重新選擇圖片。")
			return
		}
	} else {
		var ok bool
		buf, ok = stripPNGMetadata(buf)
		if !ok {
			writeError(w, http.StatusBadRequest, "圖片檔案格式受損，請重新選擇圖片。")
			return
		}
	}
	if _, _, err := image.Decode(bytes.NewReader(buf)); err != nil {
		writeError(w, http.StatusBadRequest, "圖片檔案格式受損，請重新選擇圖片。")
		return
	}
	if !s.uploadAttempts.allow(fmt.Sprint("user:", user), s.caps.uploadsPerDay, 24*time.Hour) {
		writeError(w, http.StatusTooManyRequests, "今天上傳的圖片太多了，請明天再試。")
		return
	}
	bad, err := s.scanMedia(buf)
	if err != nil {
		log.Printf("scan media: %v", err)
		var awsErr *awsHTTPError
		if errors.As(err, &awsErr) && awsErr.status >= 400 && awsErr.status < 500 && awsErr.status != http.StatusTooManyRequests {
			writeError(w, http.StatusBadRequest, "圖片無法處理，請改用其他圖片。")
		} else {
			s.uploadAttempts.refund(fmt.Sprint("user:", user))
			writeError(w, http.StatusServiceUnavailable, "目前無法檢查圖片，請稍後再試。")
		}
		return
	}
	if bad {
		writeError(w, http.StatusUnprocessableEntity, "這張圖片不符合台社的社群規範，無法上傳。")
		return
	}
	ext := "png"
	if format == "jpeg" {
		ext = "jpg"
	}
	name := randomHex(16) + "." + ext
	if s.media == nil {
		err = os.MkdirAll(mediaDir(), 0o755)
		if err == nil {
			err = os.WriteFile(filepath.Join(mediaDir(), name), buf, 0o644)
		}
	} else {
		err = s.media.send("PUT", name, "image/"+format, buf)
	}
	stored := err == nil
	at := now()
	if err == nil {
		_, err = s.db.Exec(`INSERT INTO media (name, owner_id, width, height, created_at) VALUES (?, ?, ?, ?, ?)`, name, user, cfg.Width, cfg.Height, at)
	}
	if err == nil {
		_, _ = s.db.Exec(`INSERT INTO write_ips (kind, target_id, user_id, ip, created_at) VALUES ('media', ?, ?, ?, ?)`, name, user, clientIP(r), at)
	}
	if err != nil {
		if stored {
			s.removeMedia([]string{name})
		}
		log.Printf("store media: %v", err)
		writeError(w, http.StatusInternalServerError, "無法儲存圖片，請稍後再試。")
		return
	}
	var orphans []string
	if rows, err := s.db.Query(`DELETE FROM media WHERE post_id IS NULL AND created_at < ?1
		AND (held_until IS NULL OR held_until <= ?2) AND name NOT IN (SELECT avatar FROM users) RETURNING name`, since, at); err == nil {
		for rows.Next() {
			var orphan string
			if rows.Scan(&orphan) == nil {
				orphans = append(orphans, orphan)
			}
		}
		rows.Close()
	}
	for _, orphan := range orphans {
		_, _ = s.db.Exec(`DELETE FROM write_ips WHERE kind = 'media' AND target_id = ?`, orphan)
	}
	s.removeMedia(orphans)
	writeJSON(w, http.StatusCreated, map[string]any{"name": name, "width": cfg.Width, "height": cfg.Height})
}

func (s *server) serveMedia(w http.ResponseWriter, r *http.Request, user int64) {
	name := r.PathValue("name")
	var postID, ownerID sql.NullInt64
	var heldUntil sql.NullString
	var isAvatar, postVisible bool
	if !mediaName.MatchString(name) || s.db.QueryRow(`SELECT m.post_id, m.owner_id, m.held_until,
		EXISTS (SELECT 1 FROM users u WHERE u.avatar = m.name AND u.suspended_at IS NULL),
		EXISTS (SELECT 1 FROM forum_posts p JOIN users u ON u.id = p.author_id WHERE p.id = m.post_id AND `+forumActive+`)
		FROM media m WHERE m.name = ?`, name).Scan(&postID, &ownerID, &heldUntil, &isAvatar, &postVisible) != nil {
		writeError(w, http.StatusNotFound, "找不到這張圖片。")
		return
	}
	// 只開放公開大頭貼、公開正常顯示的貼文附圖，或剛上傳尚未發出且未遭存證凍結的本人預覽
	isOwnDraft := user > 0 && !postID.Valid && !heldUntil.Valid && ownerID.Valid && ownerID.Int64 == user
	if !isAvatar && !postVisible && !isOwnDraft {
		writeError(w, http.StatusNotFound, "找不到這張圖片。")
		return
	}
	if s.media == nil {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		http.ServeFile(w, r, filepath.Join(mediaDir(), name))
	} else {
		link, err := s.media.link(r.Method, name, 5*time.Minute)
		if err != nil {
			log.Printf("sign media link: %v", err)
			writeError(w, http.StatusInternalServerError, "無法讀取這張圖片，請稍後再試。")
			return
		}
		http.Redirect(w, r, link, http.StatusFound)
	}
}

func (s *server) removeMedia(names []string) {
	for _, name := range names {
		if s.media == nil {
			_ = os.Remove(filepath.Join(mediaDir(), name))
		} else if err := s.media.send("DELETE", name, "", nil); err != nil {
			log.Printf("remove media %s: %v", name, err)
		}
	}
}

type bucket struct {
	region, endpoint         string
	scanRegion, scanEndpoint string
	alertTopic               string
	snsRegion, snsEndpoint   string
	mu                       sync.Mutex
	keys                     awsKeys
}

type awsKeys struct {
	id, secret, token string
	expires           time.Time
}

func newBucket() *bucket {
	name := os.Getenv("TAISHE_BUCKET")
	if name == "" {
		return nil
	}
	region := envOr("TAISHE_REGION", "ap-east-2")
	scanRegion := envOr("TAISHE_SCAN_REGION", "ap-northeast-1")
	alertTopic := strings.TrimSpace(os.Getenv("TAISHE_ALERT_TOPIC_ARN"))
	snsRegion := "us-east-1"
	if parts := strings.Split(alertTopic, ":"); len(parts) >= 4 && parts[3] != "" {
		snsRegion = parts[3]
	}
	return &bucket{
		region:       region,
		endpoint:     envOr("TAISHE_S3", "https://"+name+".s3."+region+".amazonaws.com"),
		scanRegion:   scanRegion,
		scanEndpoint: envOr("TAISHE_REKOGNITION", "https://rekognition."+scanRegion+".amazonaws.com"),
		alertTopic:   alertTopic,
		snsRegion:    snsRegion,
		snsEndpoint:  envOr("TAISHE_SNS", "https://sns."+snsRegion+".amazonaws.com"),
	}
}

var awsClient = &http.Client{Timeout: 30 * time.Second}

func (b *bucket) request(service, region, method, target string, header map[string]string, body []byte) ([]byte, error) {
	keys, err := b.credentials()
	if err != nil {
		return nil, err
	}
	at := time.Now().UTC()
	sum := sha256.Sum256(body)
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Amz-Date", at.Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	if keys.token != "" {
		req.Header.Set("X-Amz-Security-Token", keys.token)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	signed := []string{"host"}
	for k := range req.Header {
		if k := strings.ToLower(k); strings.HasPrefix(k, "x-amz-") {
			signed = append(signed, k)
		}
	}
	slices.Sort(signed)
	var headers strings.Builder
	for _, k := range signed {
		v := req.Host
		if k != "host" {
			v = req.Header.Get(k)
		}
		headers.WriteString(k + ":" + strings.TrimSpace(v) + "\n")
	}
	canonical := method + "\n" + req.URL.Path + "\n\n" + headers.String() + "\n" + strings.Join(signed, ";") + "\n" + hex.EncodeToString(sum[:])
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keys.id+"/"+at.Format("20060102")+"/"+region+"/"+service+"/aws4_request, SignedHeaders="+strings.Join(signed, ";")+", Signature="+signature(keys, at, region, service, canonical))
	res, err := awsClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err == nil && res.StatusCode/100 != 2 {
		err = &awsHTTPError{service: service, method: method, path: req.URL.Path, status: res.StatusCode, body: out}
	}
	return out, err
}

type awsHTTPError struct {
	service, method, path string
	status                int
	body                  []byte
}

func (e *awsHTTPError) Error() string {
	return fmt.Sprintf("%s %s %s: %d %.512s", e.service, e.method, e.path, e.status, e.body)
}

func (b *bucket) send(method, name, contentType string, body []byte) error {
	header := map[string]string{}
	if contentType != "" {
		header["Content-Type"] = contentType
	}
	_, err := b.request("s3", b.region, method, b.endpoint+"/media/"+name, header, body)
	return err
}

func (b *bucket) get(name string) ([]byte, error) {
	target, err := b.link(http.MethodGet, name, time.Minute)
	if err != nil {
		return nil, err
	}
	res, err := awsClient.Get(target)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, maxImageBytes+1))
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("s3 GET /media/%s: %d %.512s", name, res.StatusCode, out)
	}
	if len(out) > maxImageBytes {
		return nil, fmt.Errorf("s3 GET /media/%s: 檔案超過大小上限", name)
	}
	return out, nil
}

const normalReportAlertCooldown = 10 * time.Minute

func (s *server) takeNormalReportAlert() bool {
	s.reportAlertMu.Lock()
	defer s.reportAlertMu.Unlock()
	if !s.reportAlertAt.IsZero() && time.Since(s.reportAlertAt) < normalReportAlertCooldown {
		return false
	}
	s.reportAlertAt = time.Now()
	return true
}

// 一般檢舉發送節流提醒（每 10 分鐘最多一封，不含內文與帳號，確保不漏 24 小時人工審核）
func (s *server) alertReport(reportID int64, kind string, targetID int64, reason string) {
	subject := fmt.Sprintf("[Taishe Report] #%d (%s)", reportID, reason)
	msg := fmt.Sprintf("收到一般檢舉 #%d（%s #%d｜類別：%s），請於 24 小時內審核。\n10 分鐘內若有其他一般檢舉不再重複寄信。\n查看詳情：go run ./server admin report %d",
		reportID, kind, targetID, reason, reportID)
	s.publishAlert(subject, msg)
}

// 重大安全檢舉即時發送 AWS SNS 告警（僅含檢舉編號與類別，絕不經由郵件通道傳送貼文內容或帳號個資）
func (s *server) alertUrgentReport(reportID int64, kind string, targetID int64, reason string, autoHidden bool) {
	status := "待人工優先檢視"
	if autoHidden {
		status = "已達 3 人檢舉自動暫時隱藏審核中"
	}
	// AWS SNS Subject 欄位依規範只接受 ASCII
	subject := fmt.Sprintf("[Taishe Urgent Report] #%d (%s)", reportID, reason)
	msg := fmt.Sprintf("收到緊急檢舉 #%d（%s #%d｜類別：%s）。\n狀態：%s。\n查看詳情：go run ./server admin report %d",
		reportID, kind, targetID, reason, status, reportID)
	s.publishAlert(subject, msg)
}

func (s *server) alertAppeal(appealID, logID int64) {
	subject := fmt.Sprintf("[Taishe Appeal] #%d (log #%d)", appealID, logID)
	msg := fmt.Sprintf("收到新的處置申訴 #%d（對應處置 #%d）。\n查看詳情：go run ./server admin appeal %d",
		appealID, logID, appealID)
	s.publishAlert(subject, msg)
}

func (s *server) publishAlert(subject, msg string) {
	if s.media == nil || s.media.alertTopic == "" {
		return
	}
	form := url.Values{
		"Action":   {"Publish"},
		"Version":  {"2010-03-31"},
		"TopicArn": {s.media.alertTopic},
		"Subject":  {subject},
		"Message":  {msg},
	}
	if _, err := s.media.request("sns", s.media.snsRegion, "POST", s.media.snsEndpoint+"/",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode())); err != nil {
		log.Printf("alert sns (%s): %v", subject, err)
	}
}

// 露骨色情與高信心度血腥暴力一律同步拒收；本機沒有 AWS 時用整張洋紅假規則供測試拒絕路徑
func (s *server) scanMedia(buf []byte) (bool, error) {
	if s.media == nil {
		img, _, err := image.Decode(bytes.NewReader(buf))
		if err != nil {
			return false, err
		}
		box := img.Bounds()
		step := max(min(box.Dx(), box.Dy())/32, 1)
		var magenta, all int
		for y := box.Min.Y; y < box.Max.Y; y += step {
			for x := box.Min.X; x < box.Max.X; x += step {
				r, g, b, _ := img.At(x, y).RGBA()
				all++
				if r > 0xc000 && g < 0x5000 && b > 0xc000 {
					magenta++
				}
			}
		}
		return magenta*10 > all*9, nil
	}
	body, _ := json.Marshal(map[string]any{"Image": map[string]any{"Bytes": buf}})
	out, err := s.media.request("rekognition", s.media.scanRegion, "POST", s.media.scanEndpoint+"/",
		map[string]string{"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "RekognitionService.DetectModerationLabels"}, body)
	if err != nil {
		return false, err
	}
	var found struct {
		ModerationLabels []struct {
			Name       string
			ParentName string
			Confidence float64
		}
	}
	if err := json.Unmarshal(out, &found); err != nil {
		return false, err
	}
	for _, label := range found.ModerationLabels {
		if label.Name == "Explicit" || label.ParentName == "Explicit" ||
			label.Name == "Explicit Nudity" || label.ParentName == "Explicit Nudity" ||
			label.Name == "Explicit Sexual Activity" || label.ParentName == "Explicit Sexual Activity" {
			return true, nil
		}
		// 高信心度血腥暴力同步拒收（涵蓋 Rekognition v7.0 與 v6.1 標籤名，排除 v7.0 的一般車禍空難）
		if label.Confidence == 0 || label.Confidence >= 80 {
			switch label.Name {
			case "Graphic Violence", "Blood & Gore", "Graphic Violence Or Gore",
				"Death and Emaciation", "Corpses", "Emaciated Bodies", "Hanging",
				"Self-Harm", "Self Injury":
				return true, nil
			}
			switch label.ParentName {
			case "Graphic Violence", "Death and Emaciation", "Self-Harm":
				return true, nil
			}
		}
	}
	return false, nil
}

func isAnimatedPNG(b []byte) bool {
	if len(b) < 8 || !bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return false
	}
	for i := 8; i+8 <= len(b); {
		n := int(b[i])<<24 | int(b[i+1])<<16 | int(b[i+2])<<8 | int(b[i+3])
		kind := string(b[i+4 : i+8])
		if kind == "acTL" {
			return true
		}
		if kind == "IDAT" || kind == "IEND" || n < 0 || i+12+n > len(b) {
			return false
		}
		i += 12 + n
	}
	return false
}

// 剝除 JPEG EXIF／GPS／XMP／MPF／註解區段與 EOI 尾端夾帶資料（含漸進式多掃描之間），結構異常時直接拒收
func stripJPEGMetadata(b []byte) ([]byte, bool) {
	if len(b) < 4 || b[0] != 0xff || b[1] != 0xd8 {
		return nil, false
	}
	out := make([]byte, 0, len(b))
	out = append(out, 0xff, 0xd8)
	for i := 2; i < len(b); {
		if b[i] != 0xff {
			return nil, false
		}
		for i < len(b) && b[i] == 0xff {
			i++
		}
		if i >= len(b) {
			return nil, false
		}
		m := b[i]
		i++
		if m == 0xd9 {
			return append(out, 0xff, 0xd9), true
		}
		if m == 0x00 || m == 0xd8 {
			return nil, false
		}
		if (m >= 0xd0 && m <= 0xd7) || m == 0x01 {
			out = append(out, 0xff, m)
			continue
		}
		if i+2 > len(b) {
			return nil, false
		}
		segLen := int(b[i])<<8 | int(b[i+1])
		if segLen < 2 || i+segLen > len(b) {
			return nil, false
		}
		seg := b[i : i+segLen]
		i += segLen
		if m == 0xda {
			out = append(out, 0xff, m)
			out = append(out, seg...)
			scanStart := i
			foundMarker := false
			for i < len(b) {
				if b[i] != 0xff {
					i++
					continue
				}
				ffPos := i
				for i < len(b) && b[i] == 0xff {
					i++
				}
				if i >= len(b) {
					return nil, false
				}
				next := b[i]
				if next == 0x00 || (next >= 0xd0 && next <= 0xd7) {
					i++
					continue
				}
				out = append(out, b[scanStart:ffPos]...)
				i = ffPos
				foundMarker = true
				break
			}
			if !foundMarker {
				return nil, false
			}
			continue
		}
		keep := m != 0xe1 && (m < 0xe3 || m > 0xef) && m != 0xfe
		if m == 0xe2 {
			// APP2 僅保留色彩設定檔（ICC_PROFILE），剝除 MPF 等夾帶副圖索引
			keep = bytes.HasPrefix(seg[2:], []byte("ICC_PROFILE\x00"))
		}
		if keep {
			out = append(out, 0xff, m)
			out = append(out, seg...)
		}
	}
	return nil, false
}

// 剝除 PNG 內嵌 EXIF、文字與時間區段，結構異常時拒收
func stripPNGMetadata(b []byte) ([]byte, bool) {
	if len(b) < 8 || !bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return nil, false
	}
	out := make([]byte, 0, len(b))
	out = append(out, b[:8]...)
	for i := 8; i < len(b); {
		if i+12 > len(b) {
			return nil, false
		}
		n := int(b[i])<<24 | int(b[i+1])<<16 | int(b[i+2])<<8 | int(b[i+3])
		if n < 0 || i+12+n > len(b) {
			return nil, false
		}
		kind := string(b[i+4 : i+8])
		switch kind {
		case "eXIf", "tEXt", "iTXt", "zTXt", "tIME":
		default:
			out = append(out, b[i:i+12+n]...)
		}
		i += 12 + n
		if kind == "IEND" {
			return out, true
		}
	}
	return nil, false
}

func (b *bucket) link(method, name string, ttl time.Duration) (string, error) {
	if method != http.MethodHead {
		method = http.MethodGet
	}
	keys, err := b.credentials()
	if err != nil {
		return "", err
	}
	at := time.Now().UTC()
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", keys.id+"/"+at.Format("20060102")+"/"+b.region+"/s3/aws4_request")
	q.Set("X-Amz-Date", at.Format("20060102T150405Z"))
	q.Set("X-Amz-Expires", strconv.Itoa(int(ttl.Seconds())))
	q.Set("X-Amz-SignedHeaders", "host")
	if keys.token != "" {
		q.Set("X-Amz-Security-Token", keys.token)
	}
	query := q.Encode()
	endpoint, err := url.Parse(b.endpoint)
	if err != nil {
		return "", err
	}
	canonical := method + "\n/media/" + name + "\n" + query + "\nhost:" + endpoint.Host + "\n\nhost\nUNSIGNED-PAYLOAD"
	return b.endpoint + "/media/" + name + "?" + query + "&X-Amz-Signature=" + signature(keys, at, b.region, "s3", canonical), nil
}

func signature(keys awsKeys, at time.Time, region, service, canonical string) string {
	mac := func(key []byte, data string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(data))
		return m.Sum(nil)
	}
	day := at.Format("20060102")
	signing := mac(mac(mac(mac([]byte("AWS4"+keys.secret), day), region), service), "aws4_request")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(mac(signing, "AWS4-HMAC-SHA256\n"+at.Format("20060102T150405Z")+"\n"+day+"/"+region+"/"+service+"/aws4_request\n"+hex.EncodeToString(sum[:])))
}

func (b *bucket) credentials() (awsKeys, error) {
	if id := os.Getenv("AWS_ACCESS_KEY_ID"); id != "" {
		return awsKeys{id: id, secret: os.Getenv("AWS_SECRET_ACCESS_KEY"), token: os.Getenv("AWS_SESSION_TOKEN")}, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if time.Until(b.keys.expires) > 15*time.Minute {
		return b.keys, nil
	}
	const imds = "http://169.254.169.254/latest"
	client := &http.Client{Timeout: 2 * time.Second}
	req, _ := http.NewRequest("PUT", imds+"/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	res, err := client.Do(req)
	if err != nil {
		return awsKeys{}, fmt.Errorf("imds token: %w", err)
	}
	token, _ := io.ReadAll(res.Body)
	res.Body.Close()
	get := func(path string) ([]byte, error) {
		req, _ := http.NewRequest("GET", imds+path, nil)
		req.Header.Set("X-aws-ec2-metadata-token", string(token))
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("imds %s: %d", path, res.StatusCode)
		}
		return io.ReadAll(res.Body)
	}
	role, err := get("/meta-data/iam/security-credentials/")
	if err != nil {
		return awsKeys{}, err
	}
	body, err := get("/meta-data/iam/security-credentials/" + strings.TrimSpace(string(role)))
	if err != nil {
		return awsKeys{}, err
	}
	var c struct {
		AccessKeyId, SecretAccessKey, Token string
		Expiration                          time.Time
	}
	if err := json.Unmarshal(body, &c); err != nil {
		return awsKeys{}, err
	}
	b.keys = awsKeys{id: c.AccessKeyId, secret: c.SecretAccessKey, token: c.Token, expires: c.Expiration}
	return b.keys, nil
}

func (s *server) addDevice(w http.ResponseWriter, r *http.Request, user int64) {
	token := r.PathValue("token")
	var in struct {
		Sandbox bool   `json:"sandbox"`
		Key     []byte `json:"key"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if _, err := hex.DecodeString(token); err != nil || len(token) < 32 || len(token) > 200 || len(in.Key) != 32 {
		writeError(w, http.StatusBadRequest, "推播位址或金鑰的格式不正確。")
		return
	}
	if _, err := s.db.Exec(`INSERT INTO devices (token, user_id, sandbox, key, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (token) DO UPDATE SET user_id = excluded.user_id, sandbox = excluded.sandbox, key = excluded.key, updated_at = excluded.updated_at`,
		token, user, in.Sandbox, in.Key, now()); err != nil {
		log.Printf("add device: %v", err)
		writeError(w, http.StatusInternalServerError, "無法登記推播，請稍後再試。")
		return
	}
	_, _ = s.db.Exec(`DELETE FROM devices WHERE user_id = ? AND token NOT IN (SELECT token FROM devices WHERE user_id = ? ORDER BY updated_at DESC LIMIT 20)`, user, user)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) removeDevice(w http.ResponseWriter, r *http.Request, user int64) {
	if _, err := s.db.Exec(`DELETE FROM devices WHERE token = ? AND user_id = ?`, r.PathValue("token"), user); err != nil {
		log.Printf("remove device: %v", err)
		writeError(w, http.StatusInternalServerError, "無法取消推播，請稍後再試。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type notice struct {
	Title string         `json:"title"`
	Body  string         `json:"body"`
	To    map[string]any `json:"to"`
}

type pushDevice struct {
	token   string
	sandbox bool
	key     []byte
}

func (s *server) devicesOf(user int64) []pushDevice {
	var devices []pushDevice
	rows, err := s.db.Query(`SELECT token, sandbox, key FROM devices WHERE user_id = ?`, user)
	if err != nil {
		log.Printf("notify devices: %v", err)
		return nil
	}
	for rows.Next() {
		var d pushDevice
		if rows.Scan(&d.token, &d.sandbox, &d.key) == nil {
			devices = append(devices, d)
		}
	}
	rows.Close()
	return devices
}

func (s *server) notify(user int64, n notice) {
	if s.apns == nil {
		return
	}
	s.notifyDevices(s.devicesOf(user), user, n)
}

func (s *server) notifyDevices(devices []pushDevice, user int64, n notice) {
	if s.apns == nil || len(devices) == 0 {
		return
	}
	badge := s.badge(user)
	plain, _ := json.Marshal(n)
	go func() {
		for _, d := range devices {
			block, err := aes.NewCipher(d.key)
			if err != nil {
				continue
			}
			gcm, _ := cipher.NewGCM(block)
			nonce := make([]byte, gcm.NonceSize())
			_, _ = rand.Read(nonce)
			payload, _ := json.Marshal(map[string]any{
				"aps": map[string]any{"alert": map[string]string{"title": "台社", "body": "你有一則新通知"}, "badge": badge, "sound": "default", "mutable-content": 1},
				"p":   gcm.Seal(nonce, nonce, plain, nil),
			})
			if gone := s.apns.send(d.token, d.sandbox, payload); gone {
				_, _ = s.db.Exec(`DELETE FROM devices WHERE token = ?`, d.token)
			}
		}
	}()
}

func (s *server) flushPush(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		s.flushPushOnce()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// 讀取 taishe-api admin 寫入的推播佇列並送出 APNs，維持「API 不開管理後門」同時不漏發處置與檢舉通知
func (s *server) flushPushOnce() {
	if s.apns == nil {
		return
	}
	rows, err := s.db.Query(`DELETE FROM push_outbox WHERE id IN (SELECT id FROM push_outbox ORDER BY id LIMIT 50)
		RETURNING user_id, token, sandbox, key, payload`)
	if err != nil {
		return
	}
	type job struct {
		userID  int64
		device  pushDevice
		payload string
	}
	var jobs []job
	for rows.Next() {
		var j job
		if rows.Scan(&j.userID, &j.device.token, &j.device.sandbox, &j.device.key, &j.payload) == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	for _, j := range jobs {
		var n notice
		if json.Unmarshal([]byte(j.payload), &n) == nil {
			s.notifyDevices([]pushDevice{j.device}, j.userID, n)
		}
	}
}

func (s *server) badge(user int64) int {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND read_at IS NULL AND counted = 1`, user).Scan(&n)
	return n
}

type apns struct {
	keyID, team, topic, sandboxTopic string
	key                              *ecdsa.PrivateKey
	live, sandbox                    string
	mu                               sync.Mutex
	jwt                              string
	signed                           time.Time
}

var apnsClient = &http.Client{Timeout: 15 * time.Second}

func newAPNs() *apns {
	raw, id := os.Getenv("TAISHE_APNS_KEY"), os.Getenv("TAISHE_APNS_KEY_ID")
	if raw == "" || id == "" {
		return nil
	}
	var body strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\\n", "\n"), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "-----") {
			body.WriteString(strings.TrimSpace(line))
		}
	}
	derBytes, err := base64.StdEncoding.DecodeString(body.String())
	var key any
	if err == nil {
		key, err = x509.ParsePKCS8PrivateKey(derBytes)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		log.Printf("apns key: not a P-256 PKCS#8 key (%v); push is off", err)
		return nil
	}
	log.Printf("apns: push on, key %s", id)
	return &apns{
		keyID:        id,
		team:         envOr("TAISHE_APNS_TEAM", "A566GKMFCS"),
		topic:        envOr("TAISHE_APNS_TOPIC", "tw.taishe.app"),
		sandboxTopic: envOr("TAISHE_APNS_SANDBOX_TOPIC", "tw.taishe.beta"),
		key:          ec,
		live:         envOr("TAISHE_APNS", "https://api.push.apple.com"),
		sandbox:      envOr("TAISHE_APNS_SANDBOX", "https://api.sandbox.push.apple.com"),
	}
}

func (a *apns) token() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.signed) < 40*time.Minute {
		return a.jwt
	}
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString([]byte(`{"alg":"ES256","kid":"`+a.keyID+`"}`)) + "." + enc.EncodeToString([]byte(fmt.Sprintf(`{"iss":"%s","iat":%d}`, a.team, time.Now().Unix())))
	sum := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, sum[:])
	if err != nil {
		log.Printf("apns sign: %v", err)
		return ""
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.jwt, a.signed = unsigned+"."+enc.EncodeToString(sig), time.Now()
	return a.jwt
}

func (a *apns) send(token string, sandbox bool, payload []byte) bool {
	var host, topic string
	if sandbox {
		host, topic = a.sandbox, a.sandboxTopic
	} else {
		host, topic = a.live, a.topic
	}
	req, err := http.NewRequest("POST", host+"/3/device/"+token, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "bearer "+a.token())
	req.Header.Set("Apns-Topic", topic)
	req.Header.Set("Apns-Push-Type", "alert")
	req.Header.Set("Apns-Priority", "10")
	res, err := apnsClient.Do(req)
	if err != nil {
		log.Printf("apns: %v", err)
		return false
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return false
	}
	var reason struct{ Reason string }
	_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&reason)
	log.Printf("apns %d %s", res.StatusCode, reason.Reason)
	return res.StatusCode == http.StatusGone || reason.Reason == "BadDeviceToken" || reason.Reason == "Unregistered" || reason.Reason == "DeviceTokenNotForTopic"
}

//go:embed templates
var templates embed.FS

var (
	webList      = webPage("list.html")
	webPost      = webPage("post.html")
	webUser      = webPage("user.html")
	webCases     = sitePage("cases.html")
	webOpen      = sitePage("open.html")
	webSiteError = sitePage("site-error.html")
	webError     = webPage("error.html")
)

const siteOrigin = "https://xn--kpr018f.tw"

var webFuncs = template.FuncMap{
	"row":            webRowOf,
	"ago":             ago,
	"actionLabel":     actionLabel,
	"targetKindLabel": targetKindLabel,
	"appealLabel":     appealLabel,
	"taipeiDate":     taipeiDate,
	"taipeiDateTime": taipeiDateTime,
	"linkify":        linkify,
	"hasIcon":        hasWebIcon,
	"comma":          formatComma,
	"sub":            func(a, b int) int { return a - b },
}

func formatComma(n int) string {
	neg := n < 0
	s := strconv.Itoa(n)
	if neg {
		s = s[1:]
	}
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func webPage(file string) *template.Template {
	return template.Must(template.New("").Funcs(webFuncs).ParseFS(templates, "templates/layout.html", "templates/"+file))
}

func sitePage(file string) *template.Template {
	return template.Must(template.New("").Funcs(webFuncs).ParseFS(templates, "templates/site.html", "templates/"+file))
}

type webLogEntry struct {
	CaseCode     string
	Date         string
	Board        string
	TargetKind   string
	Rule         string
	Action       string
	Basis        string
	Summary      string
	AppealStatus string
	Resolution   string
}

type webUserProfile struct {
	Handle      string
	DisplayName string
	Bio         string
	Avatar      string
	Joined      string
}

type webView struct {
	Title          string
	Description    string
	AppStoreURL    string
	OGType         string
	OGTitle        string
	MetaDesc       string
	OGImage        string
	OGImageWidth   int
	OGImageHeight  int
	OGImageType    string
	Canonical      string
	Boards         []forumBoard
	BoardNames     map[int64]string
	BoardSlugs     map[int64]string
	BoardName      string
	BoardSlug      string
	Here           int64
	Sort           string
	Window         string
	BasePath       string
	Post           forumPost
	Ancestors      []forumPost
	AncestorRoot   *forumPost
	AncestorsMid   []forumPost
	AncestorParent *forumPost
	Edits          []forumEditRecord
	Posts          []forumPost
	User           *webUserProfile
	UserTab        string
	Logs           []webLogEntry
	LogTotal       int
	LogOverturn    int
	CaseFilter     string
	Open           *webOpenStats
	Next           string
	FirstPage      bool
	Empty          string
	Message        string
	NoticeScript   template.JS
}

const webNoticeScript = `try{if(!localStorage.getItem("notice")){localStorage.setItem("notice","1");document.documentElement.classList.add("notice")}}catch{}addEventListener("click",function(e){if(e.target.closest&&e.target.closest("[data-close-notice]"))document.documentElement.classList.remove("notice")})`

var webNoticeScriptHash = func() string {
	sum := sha256.Sum256([]byte(webNoticeScript))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

type webRow struct {
	forumPost
	Board           string
	BoardSlug       string
	ShowRootContext bool
}

func webRowOf(v webView, p forumPost) webRow {
	showCtx := v.User != nil && v.UserTab == "replies"
	if p.ParentID != 0 || p.BoardID == v.Here {
		return webRow{p, "", "", showCtx}
	}
	return webRow{p, v.BoardNames[p.BoardID], v.BoardSlugs[p.BoardID], showCtx}
}

var webURLPattern = regexp.MustCompile(`https?://[^\s<>"'「」『』【】《》〈〉，。、；：！？（）［］｛｝…—～]+`)

func linkifyMentions(b *strings.Builder, text string, allowed map[string]bool) {
	if len(allowed) == 0 || !strings.Contains(text, "@") {
		b.WriteString(template.HTMLEscapeString(text))
		return
	}
	locs := mentionRe.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		b.WriteString(template.HTMLEscapeString(text))
		return
	}
	last := 0
	for _, loc := range locs {
		hStart, hEnd := loc[4], loc[5]
		handle := strings.ToLower(text[hStart:hEnd])
		if !allowed[handle] {
			continue
		}
		atPos := hStart - 1
		b.WriteString(template.HTMLEscapeString(text[last:atPos]))
		b.WriteString(`<a class="link" href="/@`)
		b.WriteString(template.HTMLEscapeString(handle))
		b.WriteString(`">`)
		b.WriteString(template.HTMLEscapeString(text[atPos:hEnd]))
		b.WriteString(`</a>`)
		last = hEnd
	}
	b.WriteString(template.HTMLEscapeString(text[last:]))
}

func linkify(text string, mentions ...[]string) template.HTML {
	allowed := map[string]bool{}
	for _, list := range mentions {
		for _, h := range list {
			allowed[strings.ToLower(h)] = true
		}
	}
	locs := webURLPattern.FindAllStringIndex(text, -1)
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		raw := text[start:end]
		trimmed := trimURLTail(raw)
		end = start + len(trimmed)
		linkifyMentions(&b, text[last:start], allowed)
		u, err := url.Parse(trimmed)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			b.WriteString(template.HTMLEscapeString(trimmed))
		} else {
			escaped := template.HTMLEscapeString(trimmed)
			if href, ok := internalLink(u); ok {
				b.WriteString(`<a class="link" href="`)
				b.WriteString(template.HTMLEscapeString(href))
				b.WriteString(`">`)
				b.WriteString(escaped)
				b.WriteString(`</a>`)
			} else {
				b.WriteString(`<a class="link" href="`)
				b.WriteString(escaped)
				b.WriteString(`" target="_blank" rel="noopener noreferrer nofollow ugc">`)
				b.WriteString(escaped)
				b.WriteString(`</a>`)
			}
		}
		last = end
	}
	linkifyMentions(&b, text[last:], allowed)
	return template.HTML(b.String())
}

func trimURLTail(s string) string {
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		switch r {
		case '.', ',', ';', ':', '!', '?', '。', '，', '、', '；', '：', '！', '？':
			s = s[:len(s)-size]
		case ')':
			if strings.Count(s, "(") < strings.Count(s, ")") {
				s = s[:len(s)-size]
			} else {
				return s
			}
		case '）':
			if strings.Count(s, "（") < strings.Count(s, "）") {
				s = s[:len(s)-size]
			} else {
				return s
			}
		case ']':
			if strings.Count(s, "[") < strings.Count(s, "]") {
				s = s[:len(s)-size]
			} else {
				return s
			}
		default:
			return s
		}
	}
	return s
}

func trimSnippet(s string, maxRunes int) string {
	clean := strings.Join(strings.Fields(s), " ")
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean
	}
	return string(runes[:maxRunes]) + "…"
}

func internalLink(u *url.URL) (string, bool) {
	host := strings.ToLower(u.Hostname())
	isASCII := host == "taishe.tw" || host == "www.taishe.tw"
	isIDN := host == "xn--kpr018f.tw" || host == "台社.tw" || host == "xn--fizv2p.tw" || host == "臺社.tw"
	if !isASCII && !isIDN {
		return "", false
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	var href string
	switch {
	case p == "/" && isASCII:
		href = "/hot"
		if u.RawQuery != "" {
			href += "?" + u.RawQuery
		}
	case p == "/" && isIDN,
		p == "/about", p == "/guide",
		p == "/hot", p == "/cases", p == "/open",
		p == "/verify", p == "/verify/details",
		p == "/rules", p == "/terms", p == "/privacy", p == "/contact",
		strings.HasPrefix(p, "/p/"), strings.HasPrefix(p, "/b/"), strings.HasPrefix(p, "/@"):
		href = u.RequestURI()
	default:
		return "", false
	}
	if u.Fragment != "" {
		href += "#" + u.Fragment
	}
	return href, true
}

func webTrimSlash(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSuffix(r.URL.Path, "/")
	if target == "" {
		target = "/"
	}
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

func (s *server) webCatchAll(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "b" || name == "p" || strings.HasPrefix(name, "@") {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這個頁面", Message: "這個網址不存在，或已經搬移。"})
		return
	}
	http.NotFound(w, r)
}

func hasWebIcon(name string) bool {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		return false
	}
	_, err := fs.Stat(templates, "templates/icons/"+name+".webp")
	return err == nil
}

func webIcon(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !strings.HasSuffix(name, ".webp") || strings.Contains(name, "/") || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := templates.ReadFile("templates/icons/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/webp")
	w.Header().Set("Cache-Control", "public, max-age=604800")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

func actionLabel(code string) string {
	switch code {
	case "wrong_board":
		return "發錯主題版移除（不記違規）"
	case "remove_notice":
		return "移除內容（不記違規）"
	case "remove_post":
		return "移除內容"
	case "reset_profile":
		return "重設違規個人檔案"
	case "reset_handle":
		return "收回違規帳號名稱"
	case "warn":
		return "警告"
	case "mute_1d":
		return "禁言 1 天"
	case "mute_7d":
		return "禁言 7 天"
	case "mute_30d":
		return "禁言 30 天"
	case "mute_90d":
		return "禁言 90 天"
	case "mute_180d":
		return "禁言 180 天"
	case "suspend":
		return "永久停權"
	case "suspend_deleted":
		return "永久停權（刪帳後追認）"
	default:
		return code
	}
}

func targetKindLabel(kind string) string {
	switch kind {
	case "post":
		return "主貼文"
	case "reply":
		return "留言"
	case "profile":
		return "個人檔案"
	case "handle":
		return "@帳號"
	case "account":
		return "帳號"
	default:
		return ""
	}
}

func appealLabel(status string) string {
	switch status {
	case "pending":
		return "申訴審核中"
	case "upheld":
		return "申訴駁回，維持原處置"
	case "overturned":
		return "申訴成立，已撤銷處置"
	case "revoked":
		return "台社主動複查，已撤銷處置"
	default:
		return "無申訴"
	}
}

func ago(at string) string {
	t, _ := time.Parse(time.RFC3339, at)
	d := max(time.Since(t), 0)
	days := int(d.Hours() / 24)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d秒前", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d分鐘前", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d小時前", int(d.Hours()))
	case days < 7:
		return fmt.Sprintf("%d天前", days)
	case days < 30:
		return fmt.Sprintf("%d週前", days/7)
	case days < 365:
		return fmt.Sprintf("%d個月前", days/30)
	default:
		return fmt.Sprintf("%d年前", days/365)
	}
}

func (s *server) webHome(w http.ResponseWriter, r *http.Request) {
	if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) {
		s.render(w, r, webError, http.StatusTooManyRequests, webView{Title: "讀取太頻繁", Message: "請稍等一會兒再重新整理。"})
		return
	}
	sortBy := cmp.Or(r.URL.Query().Get("sort"), "likes")
	if sortBy != "likes" && sortBy != "discussed" {
		sortBy = "likes"
	}
	win := cleanHotWindow(r.URL.Query().Get("window"))
	key := ""
	if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
		key = "web:hot:" + sortBy + ":" + win + ":" + after
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		posts, next, err := s.readRankedPosts(r, 0, 0, sortBy, win)
		if err != nil {
			log.Printf("web home: %v", err)
			s.render(w, r, webError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取貼文，請稍後再試。"})
			return
		}
		s.render(w, r, webList, http.StatusOK, webView{
			Title:     "熱門",
			OGTitle:   "台社熱門｜台灣人自己的社群",
			MetaDesc:  "台灣人的公開社群，驗證台灣人身分，沒有廣告、沒有猜你喜歡的演算法。",
			Sort:      sortBy,
			Window:    win,
			BasePath:  "/hot",
			Posts:     posts,
			Next:      next,
			FirstPage: r.URL.Query().Get("after") == "",
			Empty:     "這段時間還沒有熱門貼文",
		})
	})
}

func (s *server) webBoard(w http.ResponseWriter, r *http.Request) {
	if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) {
		s.render(w, r, webError, http.StatusTooManyRequests, webView{Title: "讀取太頻繁", Message: "請稍等一會兒再重新整理。"})
		return
	}
	raw := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	sortBy := cmp.Or(r.URL.Query().Get("sort"), "latest")
	win := ""
	if sortBy == "likes" || sortBy == "discussed" {
		win = cleanWindow(r.URL.Query().Get("window"))
	} else {
		sortBy = "latest"
	}
	key := ""
	if raw != "" && len(raw) <= 40 {
		if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
			key = "web:board:" + raw + ":" + sortBy + ":" + win + ":" + after
		}
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		var id int64
		var slug, name, desc string
		err := s.db.QueryRow(`SELECT id, slug, name, description FROM forum_boards WHERE slug = ?`, raw).Scan(&id, &slug, &name, &desc)
		if err != nil {
			if num, perr := strconv.ParseInt(raw, 10, 64); perr == nil && num > 0 {
				if s.db.QueryRow(`SELECT slug FROM forum_boards WHERE id = ?`, num).Scan(&slug) == nil && slug != "" {
					target := "/b/" + slug
					if r.URL.RawQuery != "" {
						target += "?" + r.URL.RawQuery
					}
					http.Redirect(w, r, target, http.StatusMovedPermanently)
					return
				}
			}
			s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這個社群", Message: "這個社群不存在，或名稱有誤。"})
			return
		}
		var posts []forumPost
		var next string
		if sortBy == "likes" || sortBy == "discussed" {
			posts, next, err = s.readRankedPosts(r, 0, id, sortBy, win)
		} else {
			const q = forumColumns + `, p.id` + forumFrom + ` WHERE p.board_id = ?4 AND p.parent_id IS NULL AND ` + forumVisibleExpr + ` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`
			posts, next, err = s.forumRead(r, q, math.MaxInt64, 0, id)
		}
		if err != nil {
			log.Printf("web board: %v", err)
			s.render(w, r, webError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取貼文，請稍後再試。"})
			return
		}
		empty := "這個社群還沒有貼文"
		if sortBy != "latest" && win != "all" {
			empty = "這個區間還沒有貼文"
		}
		s.render(w, r, webList, http.StatusOK, webView{
			Title:       name,
			Description: desc,
			OGTitle:     name + "｜台社",
			MetaDesc:    cmp.Or(desc, "台社「"+name+"」主題空間公開討論。"),
			BoardSlug:   slug,
			Here:        id,
			Sort:        sortBy,
			Window:      win,
			BasePath:    "/b/" + slug,
			Posts:       posts,
			Next:        next,
			FirstPage:   r.URL.Query().Get("after") == "",
			Empty:       empty,
		})
	})
}

func (s *server) webPost(w http.ResponseWriter, r *http.Request) {
	if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) {
		s.render(w, r, webError, http.StatusTooManyRequests, webView{Title: "讀取太頻繁", Message: "請稍等一會兒再重新整理。"})
		return
	}
	code := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !postCodeRe.MatchString(code) {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這篇貼文", Message: "這篇貼文不存在，或已經刪除。"})
		return
	}
	reqSort := r.URL.Query().Get("sort")
	if reqSort != "likes" && reqSort != "oldest" && reqSort != "newest" {
		reqSort = ""
	}
	key := ""
	if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
		key = "web:post:" + code + ":" + reqSort + ":" + after
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		s.renderWebPost(w, r, code, reqSort)
	})
}

func (s *server) renderWebPost(w http.ResponseWriter, r *http.Request, code, reqSort string) {
	p, err := scanForum(s.db.QueryRow(forumColumns+forumFrom+` WHERE p.code = ?2`, 0, code))
	if err != nil {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這篇貼文", Message: "這篇貼文不存在，或已經刪除。"})
		return
	}
	id := p.ID
	var ancestors []forumPost
	if p.ParentID != 0 {
		ancestors = s.readAncestors(0, id, p.RootID)
	}
	all := make([]forumPost, 0, 1+len(ancestors))
	all = append(all, p)
	all = append(all, ancestors...)
	s.fillForum(all)
	p = all[0]
	ancestors = all[1:]
	var boardName, boardSlug string
	_ = s.db.QueryRow(`SELECT name, slug FROM forum_boards WHERE id = ?`, p.BoardID).Scan(&boardName, &boardSlug)

	v := webView{
		Post:      p,
		BoardName: boardName,
		BoardSlug: boardSlug,
		OGType:    "article",
		BasePath:  "/p/" + p.Code,
	}
	if p.ParentID != 0 {
		v.Title = "回覆串"
		if len(ancestors) > 3 {
			v.AncestorRoot = &ancestors[0]
			v.AncestorsMid = ancestors[1 : len(ancestors)-1]
			v.AncestorParent = &ancestors[len(ancestors)-1]
		} else {
			v.Ancestors = ancestors
		}
	}
	if p.State == "active" {
		if p.Title != "" {
			v.Title = p.Title
			v.OGTitle = p.Title + "｜台社"
		} else if p.Text != "" {
			snippet := trimSnippet(p.Text, 60)
			if v.Title == "" {
				v.Title = snippet
			}
			v.OGTitle = snippet + "｜台社"
		} else {
			v.Title = cmp.Or(v.Title, "貼文")
			v.OGTitle = "台社討論"
		}
		if p.Text != "" {
			v.MetaDesc = trimSnippet(p.Text, 140)
		} else if boardName != "" {
			v.MetaDesc = "台社「" + boardName + "」主題空間公開討論。"
		} else {
			v.MetaDesc = "台社公開討論。"
		}
		// 通訊軟體預覽圖有最小尺寸門檻（Meta 為 200x200），過小時退回公版圖
		for _, ph := range p.Photos {
			if ph.Width >= 200 && ph.Height >= 200 {
				v.OGImage = siteOrigin + "/api/media/" + ph.Name
				v.OGImageWidth = ph.Width
				v.OGImageHeight = ph.Height
				if strings.HasSuffix(ph.Name, ".png") {
					v.OGImageType = "image/png"
				} else {
					v.OGImageType = "image/jpeg"
				}
				break
			}
		}
		if p.EditedAt != nil {
			if rows, err := s.db.Query(`SELECT id, title, text, media_changed, edited_at FROM forum_edits WHERE post_id = ? ORDER BY id DESC LIMIT 100`, id); err == nil {
				for rows.Next() {
					var e forumEditRecord
					if rows.Scan(&e.ID, &e.Title, &e.Text, &e.MediaChanged, &e.EditedAt) == nil {
						v.Edits = append(v.Edits, e)
					}
				}
				rows.Close()
			}
		}
	} else if p.State == "removed" {
		v.Title = "此內容已移除"
		v.OGTitle = "此內容已移除｜台社"
		if p.RemovedRule == "發錯主題版" {
			v.MetaDesc = "此貼文因發錯主題版已移除。"
		} else {
			v.MetaDesc = "此內容因違反社群規範已移除。"
		}
	} else if p.State == "hidden" {
		v.Title = "此內容暫時隱藏審核中"
		v.OGTitle = "此內容暫時隱藏審核中｜台社"
		v.MetaDesc = "此內容目前暫時隱藏審核中。"
	} else if p.State == "suspended" {
		v.Title = "此內容已隱藏"
		v.OGTitle = "此內容已隱藏｜台社"
		v.MetaDesc = "此帳號已停權，內容已隱藏。"
	} else {
		v.Title = "此內容已刪除"
		v.OGTitle = "此內容已刪除｜台社"
		v.MetaDesc = "原發文者已刪除這則內容。"
	}

	sortBy := reqSort
	if sortBy == "" {
		if p.ParentID == 0 {
			sortBy = "likes"
		} else {
			sortBy = "oldest"
		}
	}
	v.Sort = sortBy
	v.Posts, v.Next, err = s.readReplies(r, 0, id, sortBy)
	if err != nil {
		log.Printf("web post: %v", err)
		s.render(w, r, webError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取貼文，請稍後再試。"})
		return
	}
	s.render(w, r, webPost, http.StatusOK, v)
}

func (s *server) webCases(w http.ResponseWriter, r *http.Request) {
	if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) {
		s.renderSite(w, r, webSiteError, http.StatusTooManyRequests, webView{Title: "讀取太頻繁", Message: "讀取太頻繁，請稍後再試。", BasePath: "/cases"})
		return
	}
	const pageSize = 100
	caseCode := strings.TrimSpace(r.URL.Query().Get("case"))
	afterStr := strings.TrimSpace(r.URL.Query().Get("after"))
	key := ""
	if len(caseCode) <= 20 && len(afterStr) <= 20 {
		key = "web:cases:" + strings.ToUpper(caseCode) + ":" + afterStr
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		v := webView{
			Title:      "違規處置紀錄",
			OGTitle:    "違規處置紀錄｜台社",
			MetaDesc:   "公開處置紀錄是為了約束台社的執法權力、建立可預測的判例，而非公開羞辱個人。全站所有處置與申訴撤銷一律去識別化公開。",
			BasePath:   "/cases",
			CaseFilter: caseCode,
		}
		_ = s.db.QueryRow(`SELECT count(*), count(CASE WHEN appeal_status IN ('overturned', 'revoked') THEN 1 END) FROM moderation_logs WHERE action NOT IN ('wrong_board', 'remove_notice', 'reset_handle')`).Scan(&v.LogTotal, &v.LogOverturn)
		var rows *sql.Rows
		var err error
		if caseCode != "" {
			rows, err = s.db.Query(`SELECT id, case_code, created_at, board_name, target_kind, rule, action, basis, summary, appeal_status, resolution FROM moderation_logs WHERE UPPER(case_code) = UPPER(?)`, caseCode)
		} else {
			after := int64(math.MaxInt64)
			if afterStr != "" {
				if n, perr := strconv.ParseInt(afterStr, 10, 64); perr == nil && n > 0 {
					after = n
				}
			}
			rows, err = s.db.Query(`SELECT id, case_code, created_at, board_name, target_kind, rule, action, basis, summary, appeal_status, resolution FROM moderation_logs WHERE id < ? ORDER BY id DESC LIMIT ?`, after, pageSize+1)
		}
		if err != nil {
			log.Printf("web cases: %v", err)
			s.renderSite(w, r, webSiteError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取處置紀錄，請稍後再試。", BasePath: "/cases"})
			return
		}
		defer rows.Close()
		var ids []int64
		for rows.Next() {
			var id int64
			var e webLogEntry
			if rows.Scan(&id, &e.CaseCode, &e.Date, &e.Board, &e.TargetKind, &e.Rule, &e.Action, &e.Basis, &e.Summary, &e.AppealStatus, &e.Resolution) == nil {
				ids = append(ids, id)
				v.Logs = append(v.Logs, e)
			}
		}
		if caseCode == "" && len(v.Logs) > pageSize {
			v.Next = strconv.FormatInt(ids[pageSize-1], 10)
			v.Logs = v.Logs[:pageSize]
		}
		s.renderSite(w, r, webCases, http.StatusOK, v)
	})
}

type webOpenPoint struct {
	Label    string `json:"label"`
	Tip      string `json:"tip"`
	NewUsers int    `json:"newUsers"`
	CumUsers int    `json:"cumUsers"`
	Posts    int    `json:"posts"`
	Replies  int    `json:"replies"`
}

type webOpenRange struct {
	Granularity  string         `json:"granularity"`
	UsersAdded   int            `json:"usersAdded"`
	PostsAdded   int            `json:"postsAdded"`
	RepliesAdded int            `json:"repliesAdded"`
	Points       []webOpenPoint `json:"points"`
}

func buildOpenSeries(start, end time.Time, usersByDay, postsByDay, repliesByDay map[string]int) webOpenRange {
	if start.After(end) {
		start = end
	}
	startKey := start.Format("2006-01-02")
	cum := 0
	for k, n := range usersByDay {
		if k < startKey {
			cum += n
		}
	}
	span := int(end.Sub(start)/(24*time.Hour)) + 1
	var gran string
	if span <= 45 {
		gran = "day"
	} else if span <= 180 {
		gran = "week"
	} else {
		gran = "month"
	}
	out := webOpenRange{Granularity: gran, Points: []webOpenPoint{}}
	var bStart, bEnd time.Time
	var bNew, bPosts, bReplies int
	hasBucket := false
	flush := func() {
		if !hasBucket {
			return
		}
		var label, tip string
		if gran == "day" {
			label = bStart.Format("1/2")
			tip = fmt.Sprintf("%d 年 %d 月 %d 日", bStart.Year(), int(bStart.Month()), bStart.Day())
		} else if gran == "week" {
			label = bStart.Format("1/2")
			if bStart.Equal(bEnd) {
				tip = fmt.Sprintf("%d 年 %d 月 %d 日", bStart.Year(), int(bStart.Month()), bStart.Day())
			} else if bStart.Year() != bEnd.Year() {
				tip = fmt.Sprintf("%d 年 %d 月 %d 日至 %d 年 %d 月 %d 日", bStart.Year(), int(bStart.Month()), bStart.Day(), bEnd.Year(), int(bEnd.Month()), bEnd.Day())
			} else if bStart.Month() != bEnd.Month() {
				tip = fmt.Sprintf("%d 年 %d 月 %d 日至 %d 月 %d 日", bStart.Year(), int(bStart.Month()), bStart.Day(), int(bEnd.Month()), bEnd.Day())
			} else {
				tip = fmt.Sprintf("%d 年 %d 月 %d 日至 %d 日", bStart.Year(), int(bStart.Month()), bStart.Day(), bEnd.Day())
			}
		} else {
			label = fmt.Sprintf("%d/%d", bStart.Year(), int(bStart.Month()))
			tip = fmt.Sprintf("%d 年 %d 月", bStart.Year(), int(bStart.Month()))
		}
		out.Points = append(out.Points, webOpenPoint{
			Label:    label,
			Tip:      tip,
			NewUsers: bNew,
			CumUsers: cum,
			Posts:    bPosts,
			Replies:  bReplies,
		})
		bNew, bPosts, bReplies = 0, 0, 0
		hasBucket = false
	}
	for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
		split := false
		if hasBucket {
			if gran == "day" {
				split = true
			} else if gran == "week" {
				split = d.Weekday() == time.Monday
			} else {
				split = d.Year() != bStart.Year() || d.Month() != bStart.Month()
			}
		}
		if split {
			flush()
		}
		if !hasBucket {
			bStart = d
			hasBucket = true
		}
		bEnd = d
		key := d.Format("2006-01-02")
		nu := usersByDay[key]
		p := postsByDay[key]
		r := repliesByDay[key]
		cum += nu
		bNew += nu
		bPosts += p
		bReplies += r
		out.UsersAdded += nu
		out.PostsAdded += p
		out.RepliesAdded += r
	}
	flush()
	return out
}

type webGovMonth struct {
	Month     string
	Total     int
	Disclosed int
	Rejected  int
}

type webOpenStats struct {
	UpdatedAt    string
	TotalUsers   int
	Users30d     int
	TotalPosts   int
	TotalReplies int
	Posts30d     int
	Replies30d   int
	DaysJSON     template.JS
	GovTotal     int
	GovDisclosed int
	GovMonths    []webGovMonth
}

func (s *server) loadOpenStats() (webOpenStats, error) {
	s.openMu.Lock()
	if !s.openAt.IsZero() && time.Since(s.openAt) < 5*time.Minute {
		cached := s.openCached
		s.openMu.Unlock()
		return cached, nil
	}
	s.openMu.Unlock()

	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	nowT := time.Now().In(loc)
	today := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)
	todayKey := today.Format("2006-01-02")

	var stats webOpenStats
	stats.UpdatedAt = nowT.Format("2006 年 1 月 2 日 15:04")

	usersByDay := map[string]int{}
	postsByDay := map[string]int{}
	repliesByDay := map[string]int{}
	firstKey := ""
	noteDay := func(day string) {
		if day != "" && (firstKey == "" || day < firstKey) {
			firstKey = day
		}
	}

	rows, err := s.db.Query(`SELECT date(created_at, '+8 hours'), count(*) FROM users WHERE suspended_at IS NULL GROUP BY 1`)
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var day string
		var n int
		if rows.Scan(&day, &n) == nil && day != "" {
			usersByDay[day] = n
			stats.TotalUsers += n
			noteDay(day)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return stats, err
	}

	prows, err := s.db.Query(`SELECT date(p.created_at, '+8 hours'),
		count(CASE WHEN p.parent_id IS NULL THEN 1 END),
		count(CASE WHEN p.parent_id IS NOT NULL THEN 1 END)
		FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id
		WHERE ` + forumActive + ` GROUP BY 1`)
	if err != nil {
		return stats, err
	}
	for prows.Next() {
		var day string
		var p, r int
		if prows.Scan(&day, &p, &r) == nil && day != "" {
			postsByDay[day] = p
			repliesByDay[day] = r
			stats.TotalPosts += p
			stats.TotalReplies += r
			noteDay(day)
		}
	}
	prows.Close()
	if err := prows.Err(); err != nil {
		return stats, err
	}

	allStart := today
	if firstKey != "" && firstKey < todayKey {
		if parsed, perr := time.ParseInLocation("2006-01-02", firstKey, loc); perr == nil {
			allStart = parsed
		}
	}

	r30d := buildOpenSeries(today.AddDate(0, 0, -29), today, usersByDay, postsByDay, repliesByDay)
	r3m := buildOpenSeries(today.AddDate(0, -3, 1), today, usersByDay, postsByDay, repliesByDay)
	r1y := buildOpenSeries(today.AddDate(-1, 0, 1), today, usersByDay, postsByDay, repliesByDay)
	rAll := buildOpenSeries(allStart, today, usersByDay, postsByDay, repliesByDay)

	stats.Users30d = r30d.UsersAdded
	stats.Posts30d = r30d.PostsAdded
	stats.Replies30d = r30d.RepliesAdded

	raw, err := json.Marshal(map[string]webOpenRange{
		"30d": r30d,
		"3m":  r3m,
		"1y":  r1y,
		"all": rAll,
	})
	if err != nil {
		return stats, err
	}
	stats.DaysJSON = template.JS(raw)

	if err := s.db.QueryRow(`SELECT count(*), coalesce(sum(disclosed), 0) FROM government_requests`).Scan(&stats.GovTotal, &stats.GovDisclosed); err != nil {
		return stats, err
	}
	grows, err := s.db.Query(`SELECT substr(received_at, 1, 7) AS month, count(*), sum(disclosed),
		sum(CASE WHEN disclosed = 0 AND lower(trim(outcome)) NOT IN ('pending', 'processing', '處理中') THEN 1 ELSE 0 END)
		FROM government_requests GROUP BY month ORDER BY month DESC LIMIT 24`)
	if err != nil {
		return stats, err
	}
	for grows.Next() {
		var m webGovMonth
		if grows.Scan(&m.Month, &m.Total, &m.Disclosed, &m.Rejected) == nil {
			stats.GovMonths = append(stats.GovMonths, m)
		}
	}
	grows.Close()
	if err := grows.Err(); err != nil {
		return stats, err
	}

	s.openMu.Lock()
	s.openCached = stats
	s.openAt = time.Now()
	s.openMu.Unlock()
	return stats, nil
}

func (s *server) webOpen(w http.ResponseWriter, r *http.Request) {
	if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) {
		s.renderSite(w, r, webSiteError, http.StatusTooManyRequests, webView{Title: "讀取太頻繁", Message: "讀取太頻繁，請稍後再試。", BasePath: "/open"})
		return
	}
	s.publicCache.serve(w, r, "web:open", func(w http.ResponseWriter) {
		stats, err := s.loadOpenStats()
		if err != nil {
			log.Printf("web open: %v", err)
			s.renderSite(w, r, webSiteError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取公開數據，請稍後再試。", BasePath: "/open"})
			return
		}
		s.renderSite(w, r, webOpen, http.StatusOK, webView{
			Title:    "公開數據",
			OGTitle:  "公開數據｜台社",
			MetaDesc: "公開台社有效已驗證帳號數、每日貼文與留言趨勢、政府與司法機關依法調取統計、財務收支與開源程式碼。",
			BasePath: "/open",
			Open:     &stats,
		})
	})
}

func (s *server) webUserSlash(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.PathValue("name"), "@") {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這個頁面", Message: "這個網址不存在，或已經搬移。"})
		return
	}
	webTrimSlash(w, r)
}

func (s *server) webUser(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("name")
	if !strings.HasPrefix(raw, "@") {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這個頁面", Message: "這個網址不存在，或已經搬移。"})
		return
	}
	if !s.guestReads.allow(throttleIP(r), s.caps.guestReadsPerMin, time.Minute) || !s.guestLookups.allow(throttleIP(r), s.caps.guestLookupsPerHr, time.Hour) {
		s.render(w, r, webError, http.StatusTooManyRequests, webView{Title: "讀取太頻繁", Message: "請稍等一會兒再重新整理。"})
		return
	}
	orig := strings.TrimPrefix(raw, "@")
	handle := strings.ToLower(orig)
	if !handleRe.MatchString(handle) {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這個帳號", Message: "這個帳號不存在，或已經更名、刪除。"})
		return
	}
	if orig != handle {
		target := "/@" + handle
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}
	tab := r.URL.Query().Get("tab")
	if tab != "replies" {
		tab = "posts"
	}
	key := ""
	if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) <= 40 {
		key = "web:user:" + handle + ":" + tab + ":" + after
	}
	s.publicCache.serve(w, r, key, func(w http.ResponseWriter) {
		s.renderWebUser(w, r, handle, tab)
	})
}

func (s *server) renderWebUser(w http.ResponseWriter, r *http.Request, handle, tab string) {
	var uid int64
	var displayName, bio, avatar, createdAt string
	err := s.db.QueryRow(`SELECT id, display_name, bio, avatar, created_at FROM users WHERE handle = ? AND suspended_at IS NULL`, handle).
		Scan(&uid, &displayName, &bio, &avatar, &createdAt)
	if err != nil {
		s.render(w, r, webError, http.StatusNotFound, webView{Title: "找不到這個帳號", Message: "這個帳號不存在，或已經更名、刪除。"})
		return
	}
	var posts []forumPost
	var next string
	if tab == "replies" {
		const q = forumColumns + `, p.id` + forumFrom + ` WHERE p.author_id = ?4 AND p.parent_id IS NOT NULL AND ` + forumActive + ` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`
		posts, next, err = s.forumRead(r, q, math.MaxInt64, 0, uid)
	} else {
		const q = forumColumns + `, p.id` + forumFrom + ` WHERE p.author_id = ?4 AND p.parent_id IS NULL AND ` + forumActive + ` AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3`
		posts, next, err = s.forumRead(r, q, math.MaxInt64, 0, uid)
	}
	if err != nil {
		log.Printf("web user: %v", err)
		s.render(w, r, webError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取個人頁，請稍後再試。"})
		return
	}
	joined := ""
	if t, perr := time.Parse(time.RFC3339, createdAt); perr == nil {
		joined = t.In(time.FixedZone("Asia/Taipei", 8*60*60)).Format("2006 年 1 月加入")
	}
	title := "@" + handle
	if displayName != "" {
		title = displayName + "（@" + handle + "）"
	}
	metaDesc := trimSnippet(bio, 140)
	if metaDesc == "" {
		metaDesc = title + " 在台社的公開發言紀錄。"
	}
	var ogImg, ogType string
	var ogW, ogH int
	if avatar != "" {
		var w, h int
		if s.db.QueryRow(`SELECT width, height FROM media WHERE name = ?`, avatar).Scan(&w, &h) == nil && w >= 200 && h >= 200 {
			ogImg = siteOrigin + "/api/media/" + avatar
			ogW, ogH = w, h
			if strings.HasSuffix(avatar, ".png") {
				ogType = "image/png"
			} else {
				ogType = "image/jpeg"
			}
		}
	}
	empty := "還沒有發表過貼文"
	if tab == "replies" {
		empty = "還沒有留言紀錄"
	}
	s.render(w, r, webUser, http.StatusOK, webView{
		Title:         title,
		OGType:        "profile",
		OGTitle:       title + "｜台社",
		MetaDesc:      metaDesc,
		OGImage:       ogImg,
		OGImageWidth:  ogW,
		OGImageHeight: ogH,
		OGImageType:   ogType,
		BasePath: "/@" + handle,
		User: &webUserProfile{
			Handle:      handle,
			DisplayName: displayName,
			Bio:         bio,
			Avatar:      avatar,
			Joined:      joined,
		},
		UserTab: tab,
		Posts:   posts,
		Next:    next,
		Empty:   empty,
	})
}

const appStoreURL = "https://apps.apple.com/tw/app/id6817022374"

func (s *server) renderSite(w http.ResponseWriter, r *http.Request, page *template.Template, code int, v webView) {
	if v.OGTitle == "" {
		v.OGTitle = v.Title + "｜台社"
	}
	if v.MetaDesc == "" {
		v.MetaDesc = cmp.Or(v.Message, "台社是台灣人的公開社群，沒有廣告、沒有猜你喜歡的演算法。")
	}
	if v.OGImage == "" {
		v.OGImage = siteOrigin + "/og.jpg"
	}
	if code == http.StatusOK && v.BasePath != "" {
		v.Canonical = siteOrigin + v.BasePath
	}
	csp := "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	if v.Open != nil {
		csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	if code != http.StatusOK {
		w.Header().Set("X-Robots-Tag", "noindex")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := page.ExecuteTemplate(w, "layout", v); err != nil {
		log.Printf("site render: %v", err)
	}
}

func (s *server) render(w http.ResponseWriter, r *http.Request, page *template.Template, code int, v webView) {
	v.AppStoreURL = cmp.Or(appStoreURL, "/#download")
	if v.OGType == "" {
		v.OGType = "website"
	}
	if v.OGTitle == "" {
		if v.Title != "" {
			v.OGTitle = v.Title + "｜台社"
		} else {
			v.OGTitle = "台社"
		}
	}
	if v.MetaDesc == "" {
		v.MetaDesc = "台社是台灣人的公開社群，沒有廣告、沒有猜你喜歡的演算法。"
	}
	if v.OGImage == "" {
		v.OGImage = siteOrigin + "/og.jpg"
		v.OGImageWidth = 1200
		v.OGImageHeight = 630
		v.OGImageType = "image/jpeg"
	}
	if code == http.StatusOK && v.BasePath != "" {
		v.Canonical = siteOrigin + v.BasePath
	}
	v.BoardNames = map[int64]string{}
	v.BoardSlugs = map[int64]string{}
	rows, err := s.db.Query(`SELECT id, slug, name, description FROM forum_boards ORDER BY sort_order, id`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var b forumBoard
			if err = rows.Scan(&b.ID, &b.Slug, &b.Name, &b.Description); err != nil {
				break
			}
			v.Boards = append(v.Boards, b)
			v.BoardNames[b.ID] = b.Name
			v.BoardSlugs[b.ID] = b.Slug
		}
	}
	if err != nil {
		log.Printf("web boards: %v", err)
		page, code, v = webError, http.StatusInternalServerError, webView{Title: "暫時無法讀取", Message: "無法讀取社群，請稍後再試。", AppStoreURL: v.AppStoreURL}
	}
	// /api/media/* 在正式環境會 302 轉址到 S3 簽名網址，CSP 必須放行同源與 S3 網域
	imgSrc := "'self' data:"
	if s.media != nil {
		if u, uerr := url.Parse(s.media.endpoint); uerr == nil && u.Scheme != "" && u.Host != "" {
			imgSrc += " " + u.Scheme + "://" + u.Host
		}
	}
	csp := "default-src 'none'; style-src 'unsafe-inline'; img-src " + imgSrc + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	if code == http.StatusOK {
		v.NoticeScript = template.JS(webNoticeScript)
		csp = "default-src 'none'; script-src " + webNoticeScriptHash + "; style-src 'unsafe-inline'; img-src " + imgSrc + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Robots-Tag", "noindex")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := page.ExecuteTemplate(w, "layout", v); err != nil {
		log.Printf("web render: %v", err)
	}
}

func (s *server) sweep(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		s.sweepOnce()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *server) sweepOnce() {
	at := now()
	dayAgo := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	writeIPDays := s.caps.writeIPDays
	if writeIPDays <= 0 {
		writeIPDays = 7
	}
	ipCutoff := time.Now().UTC().Add(-time.Duration(writeIPDays) * 24 * time.Hour).Format(time.RFC3339)
	holdCutoff := time.Now().UTC().Add(-time.Duration(s.caps.legalHoldDays) * 24 * time.Hour).Format(time.RFC3339)
	notifCutoff := time.Now().UTC().Add(-90 * 24 * time.Hour).Format(time.RFC3339)
	sweepExec := func(label, q string, args ...any) {
		if _, err := s.db.Exec(q, args...); err != nil {
			log.Printf("sweep %s: %v", label, err)
		}
	}
	sweepExec("passport_cooldowns", `DELETE FROM passport_cooldowns WHERE until <= ?`, at)
	sweepExec("passport_attempts", `DELETE FROM passport_attempts WHERE at <= ?`, holdCutoff)
	sweepExec("write_ips", `DELETE FROM write_ips WHERE created_at <= ?`, ipCutoff)
	sweepExec("legal_holds", `DELETE FROM legal_holds WHERE expires_at <= ?`, at)
	sweepExec("reports_snapshot", `UPDATE reports SET snapshot = '', note = '' WHERE (snapshot != '' OR note != '') AND resolved_at IS NOT NULL AND created_at <= ?`, holdCutoff)
	sweepExec("sessions", `DELETE FROM sessions WHERE expires_at <= ?`, at)
	sweepExec("notifications", `DELETE FROM notifications WHERE pinned = 0 AND created_at < ?`, notifCutoff)
	sweepExec("push_outbox", `DELETE FROM push_outbox WHERE created_at < ?`, dayAgo)

	// 超過 180 天、無進行中申訴且無未到期存證凍結的下架貼文／留言自動抹除原文、編輯史與圖片關聯
	if rows, err := s.db.Query(`SELECT id FROM forum_posts p
		WHERE p.removed_at IS NOT NULL AND p.removed_at <= ?1
			AND (p.author_id IS NOT NULL OR p.title != '' OR p.text != ''
				OR EXISTS (SELECT 1 FROM forum_edits fe WHERE fe.post_id = p.id)
				OR EXISTS (SELECT 1 FROM media m WHERE m.post_id = p.id))
			AND NOT EXISTS (SELECT 1 FROM legal_holds h WHERE h.target_kind IN ('post', 'reply') AND h.target_id = p.id AND h.expires_at > ?2)
			AND NOT EXISTS (SELECT 1 FROM appeals a WHERE a.log_id = p.removed_log_id AND a.status = 'pending')`, holdCutoff, at); err != nil {
		log.Printf("sweep query removed posts: %v", err)
	} else {
		var purgeIDs []int64
		for rows.Next() {
			var pid int64
			if rows.Scan(&pid) == nil {
				purgeIDs = append(purgeIDs, pid)
			}
		}
		rows.Close()
		for _, pid := range purgeIDs {
			tx, err := s.db.Begin()
			if err != nil {
				log.Printf("sweep purge post %d begin: %v", pid, err)
				continue
			}
			for _, st := range []struct {
				q    string
				args []any
			}{
				{`UPDATE forum_posts SET author_id = NULL, title = '', text = '', edited_at = NULL WHERE id = ?`, []any{pid}},
				{`DELETE FROM forum_edits WHERE post_id = ?`, []any{pid}},
				{`UPDATE media SET post_id = NULL WHERE post_id = ? AND (held_until IS NULL OR held_until <= ?)`, []any{pid, at}},
			} {
				if err == nil {
					_, err = tx.Exec(st.q, st.args...)
				}
			}
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
			if err != nil {
				log.Printf("sweep purge post %d: %v", pid, err)
			}
		}
	}

	// 超過 180 天、無進行中申訴且無未到期存證凍結的永久停權帳號：保留帳號名稱、dedup_key、登入停權頁憑證與處置紀錄，抹除其餘個人資料與互動紀錄
	if rows, err := s.db.Query(`SELECT id FROM users u
		WHERE u.suspended_at IS NOT NULL AND u.suspended_at <= ?1
			AND (u.display_name != '' OR u.bio != '' OR u.avatar != ''
				OR EXISTS (SELECT 1 FROM forum_posts p WHERE p.author_id = u.id AND (p.title != '' OR p.text != ''))
				OR EXISTS (SELECT 1 FROM forum_edits fe JOIN forum_posts p ON p.id = fe.post_id WHERE p.author_id = u.id)
				OR EXISTS (SELECT 1 FROM media m WHERE m.owner_id = u.id AND m.post_id IS NOT NULL)
				OR EXISTS (SELECT 1 FROM forum_likes fl WHERE fl.user_id = u.id)
				OR EXISTS (SELECT 1 FROM forum_saves fs WHERE fs.user_id = u.id)
				OR EXISTS (SELECT 1 FROM forum_subscriptions fsub WHERE fsub.user_id = u.id)
				OR EXISTS (SELECT 1 FROM hidden_boards hb WHERE hb.user_id = u.id)
				OR EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = u.id)
				OR EXISTS (SELECT 1 FROM post_mutes pm WHERE pm.user_id = u.id)
				OR EXISTS (SELECT 1 FROM notifications n WHERE n.user_id = u.id))
			AND NOT EXISTS (SELECT 1 FROM legal_holds h WHERE h.author_id = u.id AND h.expires_at > ?2)
			AND NOT EXISTS (SELECT 1 FROM appeals a WHERE a.user_id = u.id AND a.status = 'pending')`, holdCutoff, at); err != nil {
		log.Printf("sweep query suspended users: %v", err)
	} else {
		var suspIDs []int64
		for rows.Next() {
			var uid int64
			if rows.Scan(&uid) == nil {
				suspIDs = append(suspIDs, uid)
			}
		}
		rows.Close()
		for _, uid := range suspIDs {
			tx, err := s.db.Begin()
			if err != nil {
				log.Printf("sweep purge suspended %d begin: %v", uid, err)
				continue
			}
			for _, st := range []struct {
				q    string
				args []any
			}{
				{`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1) OR post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1))`, []any{uid}},
				{`UPDATE users SET display_name = '', bio = '', avatar = '' WHERE id = ?`, []any{uid}},
				{`DELETE FROM forum_edits WHERE post_id IN (SELECT id FROM forum_posts WHERE author_id = ?)`, []any{uid}},
				{`UPDATE forum_posts SET title = '', text = '', edited_at = NULL WHERE author_id = ?`, []any{uid}},
				{`UPDATE media SET post_id = NULL WHERE owner_id = ? AND (held_until IS NULL OR held_until <= ?)`, []any{uid, at}},
				{`UPDATE forum_posts SET likes = max(0, likes - 1) WHERE id IN (SELECT post_id FROM forum_likes WHERE user_id = ?)`, []any{uid}},
				{`DELETE FROM forum_likes WHERE user_id = ?`, []any{uid}},
				{`DELETE FROM forum_saves WHERE user_id = ?`, []any{uid}},
				{`DELETE FROM forum_subscriptions WHERE user_id = ?`, []any{uid}},
				{`DELETE FROM hidden_boards WHERE user_id = ?`, []any{uid}},
				{`DELETE FROM blocks WHERE user_id = ?`, []any{uid}},
				{`DELETE FROM post_mutes WHERE user_id = ?`, []any{uid}},
				{`DELETE FROM notifications WHERE user_id = ?`, []any{uid}},
			} {
				if err == nil {
					_, err = tx.Exec(st.q, st.args...)
				}
			}
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
			if err != nil {
				log.Printf("sweep purge suspended %d: %v", uid, err)
			}
		}
	}

	var expired []string
	if rows, err := s.db.Query(`DELETE FROM media WHERE post_id IS NULL
		AND ((held_until IS NOT NULL AND held_until <= ?1) OR (held_until IS NULL AND created_at < ?2))
		AND name NOT IN (SELECT avatar FROM users) RETURNING name`, at, dayAgo); err != nil {
		log.Printf("sweep expired media: %v", err)
	} else {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil {
				expired = append(expired, name)
			}
		}
		rows.Close()
	}
	for _, name := range expired {
		_, _ = s.db.Exec(`DELETE FROM write_ips WHERE kind = 'media' AND target_id = ?`, name)
	}
	s.removeMedia(expired)

	s.tickets.prune()
	s.challenges.prune()
	s.appealTokens.prune()
	s.publicCache.prune()
	for _, th := range []*throttle{
		s.logins, s.passkeyLogins, s.confirms, s.passports, s.lookups,
		s.guestLookups, s.guestReads, s.guestMedia, s.postDaily,
		s.postBoardHr, s.replyDaily, s.replyBurst, s.edits, s.likeBurst, s.uploadBurst, s.uploadAttempts,
	} {
		th.prune()
	}
}

func newRecovery() (code, hash string) {
	b := make([]byte, 15)
	_, _ = rand.Read(b)
	raw := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	var parts []string
	for i := 0; i < len(raw); i += 4 {
		parts = append(parts, raw[i:i+4])
	}
	code = strings.Join(parts, "-")
	return code, recoveryHash(code)
}

func parseClientRecovery(raw string) (code, hash string, ok bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if r == '-' || r == ' ' {
			continue
		}
		if !(r >= 'A' && r <= 'Z' || r >= '2' && r <= '7') {
			return "", "", false
		}
		b.WriteRune(r)
	}
	clean := b.String()
	if len(clean) != 24 {
		return "", "", false
	}
	var parts []string
	for i := 0; i < len(clean); i += 4 {
		parts = append(parts, clean[i:i+4])
	}
	code = strings.Join(parts, "-")
	return code, hashHex(clean), true
}

func recoveryHash(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if r >= 'A' && r <= 'Z' || r >= '2' && r <= '7' {
			b.WriteRune(r)
		}
	}
	return hashHex(b.String())
}

const (
	maxPublicCacheEntries = 2048
	maxPublicCacheBody    = 512 << 10
	maxPublicCacheBytes   = 32 << 20
)

type cachedResponse struct {
	header  http.Header
	body    []byte
	expires time.Time
}

type cacheFlight struct {
	done chan struct{}
	res  *cachedResponse
}

// 僅供未登入公開頁與公開 API 短暫快取（含同網址請求合併防驚群），已登入請求絕不經過此快取
type publicCache struct {
	mu           sync.Mutex
	ttl          time.Duration
	cacheControl string
	entries      map[string]*cachedResponse
	flights      map[string]*cacheFlight
	bytes        int
	gen          uint64
}

func newPublicCache(ttl time.Duration) *publicCache {
	if ttl <= 0 {
		return nil
	}
	sec := max(int(ttl/time.Second), 1)
	return &publicCache{
		ttl:          ttl,
		cacheControl: fmt.Sprintf("public, max-age=%d", sec),
		entries:      map[string]*cachedResponse{},
		flights:      map[string]*cacheFlight{},
	}
}

func (c *publicCache) serve(w http.ResponseWriter, r *http.Request, key string, render func(http.ResponseWriter)) {
	if c == nil || key == "" {
		render(w)
		return
	}
	writeCached := func(res *cachedResponse) {
		dst := w.Header()
		for k, vs := range res.header {
			dst[k] = slices.Clone(vs)
		}
		dst.Set("Cache-Control", c.cacheControl)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.body)
	}

	c.mu.Lock()
	at := time.Now()
	if e := c.entries[key]; e != nil {
		if e.expires.After(at) {
			c.mu.Unlock()
			writeCached(e)
			return
		}
		delete(c.entries, key)
		c.bytes -= len(e.body)
	}
	if fl := c.flights[key]; fl != nil {
		c.mu.Unlock()
		select {
		case <-fl.done:
			if fl.res != nil {
				writeCached(fl.res)
				return
			}
			render(w)
		case <-r.Context().Done():
		}
		return
	}
	fl := &cacheFlight{done: make(chan struct{})}
	c.flights[key] = fl
	gen := c.gen
	c.mu.Unlock()

	bw := &bufferWriter{header: http.Header{}}
	defer func() {
		c.mu.Lock()
		if c.flights[key] == fl {
			delete(c.flights, key)
		}
		c.mu.Unlock()
		close(fl.done)
	}()
	render(bw)
	code := bw.code
	if code == 0 {
		code = http.StatusOK
	}
	if code == http.StatusOK && bw.body.Len() <= maxPublicCacheBody {
		res := &cachedResponse{
			header:  bw.header.Clone(),
			body:    bytes.Clone(bw.body.Bytes()),
			expires: time.Now().Add(c.ttl),
		}
		c.mu.Lock()
		if c.gen == gen {
			c.storeLocked(key, res, time.Now())
			fl.res = res
		}
		c.mu.Unlock()
		writeCached(res)
	} else {
		dst := w.Header()
		for k, vs := range bw.header {
			dst[k] = slices.Clone(vs)
		}
		w.WriteHeader(code)
		_, _ = w.Write(bw.body.Bytes())
	}
}

func (c *publicCache) storeLocked(key string, res *cachedResponse, at time.Time) {
	if old := c.entries[key]; old != nil {
		c.bytes -= len(old.body)
		delete(c.entries, key)
	}
	if len(c.entries) >= maxPublicCacheEntries || c.bytes+len(res.body) > maxPublicCacheBytes {
		for k, e := range c.entries {
			if !e.expires.After(at) {
				c.bytes -= len(e.body)
				delete(c.entries, k)
			}
		}
		for len(c.entries) >= maxPublicCacheEntries || (len(c.entries) > 0 && c.bytes+len(res.body) > maxPublicCacheBytes) {
			var oldest string
			var oldestExp time.Time
			for k, e := range c.entries {
				if oldest == "" || e.expires.Before(oldestExp) {
					oldest, oldestExp = k, e.expires
				}
			}
			c.bytes -= len(c.entries[oldest].body)
			delete(c.entries, oldest)
		}
	}
	c.entries[key] = res
	c.bytes += len(res.body)
}

func (c *publicCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen++
	c.entries = map[string]*cachedResponse{}
	c.bytes = 0
	c.mu.Unlock()
}

func (c *publicCache) prune() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at := time.Now()
	for k, e := range c.entries {
		if !e.expires.After(at) {
			c.bytes -= len(e.body)
			delete(c.entries, k)
		}
	}
	if len(c.entries) == 0 {
		c.entries = map[string]*cachedResponse{}
		c.bytes = 0
	}
}

type bufferWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (b *bufferWriter) Header() http.Header { return b.header }

func (b *bufferWriter) WriteHeader(code int) {
	if b.code == 0 {
		b.code = code
	}
}

func (b *bufferWriter) Write(p []byte) (int, error) {
	if b.code == 0 {
		b.code = http.StatusOK
	}
	return b.body.Write(p)
}

type throttle struct {
	mu        sync.Mutex
	hits      map[string][]time.Time
	calls     int
	peak      int
	lastSweep time.Time
}

func newThrottle() *throttle {
	return &throttle{hits: map[string][]time.Time{}}
}

func (t *throttle) allow(key string, limit int, window time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	at := time.Now()
	t.calls++
	if t.calls%4096 == 0 {
		for k, hs := range t.hits {
			if len(hs) == 0 || !hs[len(hs)-1].After(at) {
				delete(t.hits, k)
			}
		}
		t.lastSweep = at
	}
	existing, exists := t.hits[key]
	if !exists && len(t.hits) >= maxThrottleKeys {
		if t.lastSweep.IsZero() || at.Sub(t.lastSweep) >= 10*time.Second {
			for k, hs := range t.hits {
				if len(hs) == 0 || !hs[len(hs)-1].After(at) {
					delete(t.hits, k)
				}
			}
			t.lastSweep = at
		}
		if len(t.hits) >= maxThrottleKeys {
			// 表滿時隨機抽樣淘汰未觸頂且最早到期的鍵，避免單次掃描鎖死全站同時保住已觸頂封鎖
			var victim string
			var victimExp time.Time
			sampled := 0
			for k, hs := range t.hits {
				sampled++
				if len(hs) == 0 || !hs[len(hs)-1].After(at) {
					victim = k
					break
				}
				exp := hs[len(hs)-1]
				if len(hs) < limit && (victim == "" || exp.Before(victimExp)) {
					victim, victimExp = k, exp
				}
				if sampled >= 64 {
					break
				}
			}
			if victim != "" {
				delete(t.hits, victim)
			} else {
				return false
			}
		}
	}
	var kept []time.Time
	for _, expiry := range existing {
		if expiry.After(at) {
			kept = append(kept, expiry)
		}
	}
	if len(kept) >= limit {
		t.hits[key] = kept
		return false
	}
	t.hits[key] = append(kept, at.Add(window))
	t.peak = max(t.peak, len(t.hits))
	return true
}

func (t *throttle) refund(key string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if hs := t.hits[key]; len(hs) > 0 {
		t.hits[key] = hs[:len(hs)-1]
	}
}

func (t *throttle) prune() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	at := time.Now()
	for k, hs := range t.hits {
		if len(hs) == 0 || !hs[len(hs)-1].After(at) {
			delete(t.hits, k)
		}
	}
	if len(t.hits) == 0 && t.peak > 0 {
		t.hits = map[string][]time.Time{}
		t.peak = 0
	} else if t.peak > 4096 && len(t.hits) < t.peak/4 {
		fresh := make(map[string][]time.Time, len(t.hits))
		maps.Copy(fresh, t.hits)
		t.hits = fresh
		t.peak = len(fresh)
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "127.0.0.1" || host == "::1" {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// Caddy 直連時僅寫入單一 IP；取最右側合法 IP 可避免日後加掛前置代理時遭偽造最左端標頭
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if addr, err := netip.ParseAddr(strings.TrimSpace(parts[i])); err == nil {
					return addr.Unmap().String()
				}
			}
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

// 限流鍵把 IPv6 歸戶到 /64，防止單一家庭連線用海量位址繞過限速或灌爆節流表；存證用的 write_ips 仍留完整位址
func throttleIP(r *http.Request) string {
	raw := clientIP(r)
	if addr, err := netip.ParseAddr(raw); err == nil && addr.Is6() {
		return "ip:" + netip.PrefixFrom(addr, 64).Masked().String()
	}
	return "ip:" + raw
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "請求的格式不正確。")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.Pattern != "GET /api/health" {
			route := r.Pattern
			if route == "" {
				route = r.Method + " ?"
			}
			log.Printf("%s %d %dms", route, rec.code, time.Since(start).Milliseconds())
		}
	})
}

type recorder struct {
	http.ResponseWriter
	code int
}

func (r *recorder) WriteHeader(code int) {
	r.code = code
	r.ResponseWriter.WriteHeader(code)
}

// 上線前乾淨的 v1 初始 schema；開站後凍結並只往後加新步驟
var migrations = []string{`
CREATE TABLE users (
	id                INTEGER PRIMARY KEY AUTOINCREMENT,
	handle            TEXT NOT NULL UNIQUE,
	display_name      TEXT NOT NULL DEFAULT '',
	bio               TEXT NOT NULL DEFAULT '',
	avatar            TEXT NOT NULL DEFAULT '',
	recovery_hash     TEXT NOT NULL,
	created_at        TEXT NOT NULL,
	dedup_key         BLOB NOT NULL,
	passport_expiry   TEXT NOT NULL DEFAULT '',
	verified_as       TEXT NOT NULL DEFAULT 'national',
	terms_version     TEXT NOT NULL DEFAULT '',
	muted_until       TEXT,
	suspended_at      TEXT,
	suspend_reason    TEXT NOT NULL DEFAULT '',
	suspend_rule      TEXT NOT NULL DEFAULT '',
	suspend_log_id    INTEGER,
	violation_level       INTEGER NOT NULL DEFAULT 0,
	last_violation_at     TEXT,
	handle_reset_required INTEGER NOT NULL DEFAULT 0,
	handle_reset_from     TEXT NOT NULL DEFAULT '',
	allow_mentions    INTEGER NOT NULL DEFAULT 1,
	notify_reply      INTEGER NOT NULL DEFAULT 1,
	notify_mention    INTEGER NOT NULL DEFAULT 1,
	notify_like       INTEGER NOT NULL DEFAULT 1,
	notify_report     INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX users_dedup_key ON users(dedup_key);
CREATE INDEX users_avatar ON users(avatar) WHERE avatar != '';

CREATE TABLE tombstones (
	handle TEXT PRIMARY KEY
);

CREATE TABLE passport_attempts (
	result TEXT NOT NULL,
	owner  INTEGER REFERENCES users(id) ON DELETE SET NULL,
	at     TEXT NOT NULL
);
CREATE INDEX passport_attempts_owner ON passport_attempts(owner, at);

CREATE TABLE passport_cooldowns (
	dedup_key BLOB PRIMARY KEY,
	until     TEXT NOT NULL
);
CREATE INDEX passport_cooldowns_until ON passport_cooldowns(until);

CREATE TABLE passkeys (
	id           BLOB PRIMARY KEY,
	user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	credential   BLOB NOT NULL,
	label        TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL,
	last_used_at TEXT
);
CREATE INDEX passkeys_user ON passkeys(user_id);

CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at TEXT NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE devices (
	token      TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	sandbox    INTEGER NOT NULL,
	key        BLOB NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX devices_user ON devices(user_id);

CREATE TABLE blocks (
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	target_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	PRIMARY KEY (user_id, target_id)
);

CREATE TABLE forum_boards (
	id          INTEGER PRIMARY KEY,
	slug        TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	sort_order  INTEGER NOT NULL DEFAULT 0
);
INSERT INTO forum_boards (id, slug, name, description, sort_order) VALUES
	(1, 'taishe', '台社', '平台公告、規範修訂公開提案、開版提議、問題回報與站務討論', 1),
	(3, 'chat', '閒聊', '日常生活、美食、旅遊、工作、感情、娛樂、科技與各類尚未拆出專門版的話題', 2),
	(4, 'news', '新聞', '台灣社會民生、國際與公共政治新聞討論', 3);

CREATE TABLE forum_subscriptions (
	user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	board_id        INTEGER NOT NULL REFERENCES forum_boards(id),
	last_visited_at TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (user_id, board_id)
) WITHOUT ROWID;

CREATE TABLE hidden_boards (
	user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	board_id INTEGER NOT NULL REFERENCES forum_boards(id),
	PRIMARY KEY (user_id, board_id)
) WITHOUT ROWID;

CREATE TABLE forum_posts (
	id                  INTEGER PRIMARY KEY,
	code                TEXT NOT NULL UNIQUE,
	author_id           INTEGER REFERENCES users(id) ON DELETE SET NULL,
	parent_id           INTEGER REFERENCES forum_posts(id),
	root_id             INTEGER NOT NULL DEFAULT 0,
	board_id            INTEGER NOT NULL REFERENCES forum_boards(id),
	title               TEXT NOT NULL DEFAULT '',
	text                TEXT NOT NULL DEFAULT '',
	created_at          TEXT NOT NULL,
	edited_at           TEXT,
	deleted_at          TEXT,
	removed_at          TEXT,
	removed_rule        TEXT NOT NULL DEFAULT '',
	removed_log_id      INTEGER,
	hidden_at           TEXT,
	dispute_note        TEXT NOT NULL DEFAULT '',
	likes               INTEGER NOT NULL DEFAULT 0,
	replies             INTEGER NOT NULL DEFAULT 0,
	last_like_milestone INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX forum_posts_parent ON forum_posts(parent_id, id);
CREATE INDEX forum_posts_root ON forum_posts(root_id, id);
CREATE INDEX forum_posts_board ON forum_posts(board_id, parent_id, id);
CREATE INDEX forum_posts_author ON forum_posts(author_id, created_at);
CREATE INDEX forum_posts_hot ON forum_posts(parent_id, created_at);

CREATE TABLE forum_edits (
	id            INTEGER PRIMARY KEY,
	post_id       INTEGER NOT NULL REFERENCES forum_posts(id) ON DELETE CASCADE,
	title         TEXT NOT NULL DEFAULT '',
	text          TEXT NOT NULL DEFAULT '',
	media_changed INTEGER NOT NULL DEFAULT 0,
	edited_at     TEXT NOT NULL
);
CREATE INDEX forum_edits_post ON forum_edits(post_id, id);

CREATE TABLE media (
	name       TEXT PRIMARY KEY,
	owner_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
	width      INTEGER NOT NULL,
	height     INTEGER NOT NULL,
	post_id    INTEGER REFERENCES forum_posts(id) ON DELETE SET NULL,
	position   INTEGER NOT NULL DEFAULT 0,
	held_until TEXT,
	created_at TEXT NOT NULL
);
CREATE INDEX media_post ON media(post_id, position);
CREATE INDEX media_owner ON media(owner_id, created_at);

CREATE TABLE forum_likes (
	id      INTEGER PRIMARY KEY,
	post_id INTEGER NOT NULL REFERENCES forum_posts(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	UNIQUE (post_id, user_id)
);
CREATE INDEX forum_likes_user ON forum_likes(user_id, id DESC);

CREATE TABLE forum_saves (
	id      INTEGER PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	post_id INTEGER NOT NULL REFERENCES forum_posts(id) ON DELETE CASCADE,
	UNIQUE (user_id, post_id)
);

CREATE TABLE post_mutes (
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	post_id INTEGER NOT NULL REFERENCES forum_posts(id) ON DELETE CASCADE,
	PRIMARY KEY (user_id, post_id)
) WITHOUT ROWID;

CREATE TABLE notifications (
	id         INTEGER PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	kind       TEXT NOT NULL,
	post_id    INTEGER,
	title      TEXT NOT NULL DEFAULT '',
	body       TEXT NOT NULL DEFAULT '',
	log_id     INTEGER,
	pinned     INTEGER NOT NULL DEFAULT 0,
	counted    INTEGER NOT NULL DEFAULT 1,
	read_at    TEXT,
	created_at TEXT NOT NULL
);
CREATE INDEX notifications_user ON notifications(user_id, pinned DESC, id DESC);
CREATE INDEX notifications_unread ON notifications(user_id, read_at, counted);

CREATE TABLE reports (
	id          INTEGER PRIMARY KEY,
	reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
	kind        TEXT NOT NULL,
	target_id   INTEGER NOT NULL,
	author_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
	reason      TEXT NOT NULL,
	note        TEXT NOT NULL DEFAULT '',
	snapshot    TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	resolved_at TEXT,
	outcome     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX reports_reporter ON reports(reporter_id, created_at);
CREATE INDEX reports_open ON reports(resolved_at, id);

CREATE TABLE legal_holds (
	id            INTEGER PRIMARY KEY,
	trigger_kind  TEXT NOT NULL,
	trigger_id    INTEGER,
	target_kind   TEXT NOT NULL,
	target_id     INTEGER NOT NULL,
	author_id     INTEGER,
	author_handle TEXT NOT NULL DEFAULT '',
	snapshot_json TEXT NOT NULL,
	created_at    TEXT NOT NULL,
	expires_at    TEXT NOT NULL
);
CREATE INDEX legal_holds_expires ON legal_holds(expires_at);

CREATE TABLE moderation_logs (
	id                     INTEGER PRIMARY KEY,
	case_code              TEXT NOT NULL UNIQUE,
	target_user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
	target_post_id         INTEGER,
	board_name             TEXT NOT NULL DEFAULT '',
	rule                   TEXT NOT NULL,
	action                 TEXT NOT NULL,
	summary                TEXT NOT NULL,
	appeal_status          TEXT NOT NULL DEFAULT '',
	created_at             TEXT NOT NULL
);
CREATE INDEX moderation_logs_created ON moderation_logs(id DESC);

CREATE TABLE appeals (
	id         INTEGER PRIMARY KEY,
	log_id     INTEGER NOT NULL UNIQUE REFERENCES moderation_logs(id),
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	reason     TEXT NOT NULL,
	status     TEXT NOT NULL DEFAULT 'pending',
	decision   TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	decided_at TEXT
);
CREATE INDEX appeals_status ON appeals(status, id);

CREATE TABLE government_requests (
	id          INTEGER PRIMARY KEY,
	received_at TEXT NOT NULL,
	agency      TEXT NOT NULL,
	doc_ref     TEXT NOT NULL DEFAULT '',
	scope       TEXT NOT NULL,
	outcome     TEXT NOT NULL,
	disclosed   INTEGER NOT NULL DEFAULT 0,
	note        TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL
);

CREATE TABLE push_outbox (
	id         INTEGER PRIMARY KEY,
	user_id    INTEGER NOT NULL,
	token      TEXT NOT NULL,
	sandbox    INTEGER NOT NULL,
	key        BLOB NOT NULL,
	payload    TEXT NOT NULL,
	created_at TEXT NOT NULL
);
`, `
CREATE TABLE IF NOT EXISTS write_ips (
	id         INTEGER PRIMARY KEY,
	kind       TEXT NOT NULL,
	target_id  TEXT NOT NULL,
	user_id    INTEGER NOT NULL,
	ip         TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS write_ips_created ON write_ips(created_at);
CREATE INDEX IF NOT EXISTS write_ips_target ON write_ips(kind, target_id);
CREATE INDEX IF NOT EXISTS write_ips_user ON write_ips(user_id, created_at);
`, `
ALTER TABLE notifications ADD COLUMN source_post_id INTEGER;
CREATE INDEX IF NOT EXISTS notifications_source_post ON notifications(source_post_id) WHERE source_post_id IS NOT NULL;
`, `
ALTER TABLE users ADD COLUMN guardian_consented INTEGER NOT NULL DEFAULT 0;
ALTER TABLE forum_posts ADD COLUMN auto_hide_exempt INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS banned_identities (
	dedup_key  BLOB PRIMARY KEY,
	case_code  TEXT NOT NULL,
	rule       TEXT NOT NULL,
	created_at TEXT NOT NULL
);
`, `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
ALTER TABLE legal_holds ADD COLUMN dedup_key BLOB;
`, `
INSERT OR IGNORE INTO forum_boards (id, slug, name, description, sort_order) VALUES
	(5, 'japan-travel', '日本旅遊', '日本自由行、深度旅遊與短暫移居，四季賞楓、滑雪、登山、露營、溫泉、祭典與活動討論', 4);
`, `
ALTER TABLE moderation_logs ADD COLUMN target_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE moderation_logs ADD COLUMN basis TEXT NOT NULL DEFAULT '';
ALTER TABLE moderation_logs ADD COLUMN resolution TEXT NOT NULL DEFAULT '';
UPDATE moderation_logs SET target_kind = CASE
	WHEN action = 'wrong_board' THEN 'post'
	WHEN action = 'reset_handle' THEN 'handle'
	WHEN action = 'reset_profile' THEN 'profile'
	WHEN target_post_id IS NOT NULL THEN COALESCE(
		(SELECT CASE WHEN fp.parent_id IS NULL THEN 'post' ELSE 'reply' END FROM forum_posts fp WHERE fp.id = moderation_logs.target_post_id),
		'post'
	)
	ELSE 'account'
END WHERE target_kind = '';
UPDATE moderation_logs SET resolution = COALESCE(
	(SELECT a.decision FROM appeals a WHERE a.log_id = moderation_logs.id AND a.status IN ('overturned', 'upheld') AND a.decision != ''),
	''
) WHERE resolution = '' AND appeal_status IN ('overturned', 'upheld');
`, `
CREATE INDEX IF NOT EXISTS forum_posts_author_parent ON forum_posts(author_id, parent_id, id);
CREATE INDEX IF NOT EXISTS forum_posts_board_created ON forum_posts(board_id, parent_id, created_at);
`}

func openDB(path string) *sql.DB {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		log.Fatalf("read schema version: %v", err)
	}
	for i := version; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			log.Fatalf("migration %d: %v", i+1, err)
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			log.Fatalf("migration %d: %v", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			log.Fatalf("migration %d: %v", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			log.Fatalf("migration %d: %v", i+1, err)
		}
	}
	return db
}

const postCodeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

func randomCode() string {
	var raw, out [8]byte
	for {
		_, _ = rand.Read(raw[:])
		hasLetter := false
		for i, b := range raw {
			c := postCodeAlphabet[b&31]
			if c > '9' {
				hasLetter = true
			}
			out[i] = c
		}
		if hasLetter {
			return string(out[:])
		}
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func now() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
