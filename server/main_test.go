package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var loose = caps{
	lookupsPerHour:    1000,
	guestLookupsPerHr: 1000,
	guestReadsPerMin:  1000,
	guestMediaPerMin:  1000,
	loginsPerIP:       1000,
	confirmsPer5Min:   1000,
	passportsPerHour:  1000,
	uploadsPerDay:     1000,
	reportsPerDay:     1000,
	postsPerDay:       1000,
	postsPerBoardHr:   1000,
	postGap:           0,
	repliesPerDay:     1000,
	repliesPerMin:     1000,
	editsPerHour:      1000,
	likesPerMin:       1000,
	editGrace:         5 * time.Minute,
	deleteCooldown:    30 * 24 * time.Hour,
	appealWindow:      14 * 24 * time.Hour,
	legalHoldDays:     180,
}

var (
	testCSCAOnce sync.Once
	testCSCA     *x509.Certificate
	testCSCAKey  *rsa.PrivateKey
	testDSKey    *rsa.PrivateKey
	testCSCAPath string
	testIDSeq    atomic.Int64
)

func sharedCSCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, string) {
	t.Helper()
	testCSCAOnce.Do(func() {
		testCSCA, testCSCAKey = csca(t)
		testDSKey, _ = rsa.GenerateKey(rand.Reader, 2048)
		f, err := os.CreateTemp("", "taishe-test-csca-*.pem")
		if err != nil {
			panic(err)
		}
		_, _ = f.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testCSCA.Raw}))
		_ = f.Close()
		testCSCAPath = f.Name()
	})
	return testCSCA, testCSCAKey, testCSCAPath
}

func testServer(t *testing.T, c caps) (*httptest.Server, *sql.DB) {
	t.Helper()
	_, _, cscaPath := sharedCSCA(t)
	verifyKey := bytes.Repeat([]byte{7}, 32)
	t.Setenv("TAISHE_CSCA", cscaPath)
	t.Setenv("TAISHE_VERIFY_KEY", hex.EncodeToString(verifyKey))
	t.Setenv("TAISHE_MEDIA", t.TempDir())
	db := openDB(filepath.Join(t.TempDir(), "test.db"))
	srv := httptest.NewServer(routes(t.Context(), db, c, newLocalVerifier(verifyKey), newStaticRevokedStore()))
	t.Cleanup(func() { srv.Close(); db.Close() })
	return srv, db
}

func nextTaiwanID() string {
	return fmt.Sprintf("A1%08d", testIDSeq.Add(1))
}

func passportTicketFor(t *testing.T, srv *httptest.Server, id string) string {
	t.Helper()
	root, rootKey, _ := sharedCSCA(t)
	dg1, sod := fakePassport(t, root, rootKey, id, time.Now().AddDate(5, 0, 0))
	code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("verify passport %s: %d %v", id, code, out)
	}
	return out["ticket"].(string)
}

func request(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		r = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, url, r)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func requestList(t *testing.T, method, url, token string) (int, []map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer res.Body.Close()
	var out []map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func get(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return res
}

func signUp(t *testing.T, srv *httptest.Server, handle string) (token, recovery string) {
	t.Helper()
	ticket := passportTicketFor(t, srv, nextTaiwanID())
	code, out := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": ticket, "handle": handle, "accepted_terms": true})
	if code != 201 {
		t.Fatalf("sign up %s: %d %v", handle, code, out)
	}
	return out["token"].(string), out["recovery"].(string)
}

func login(t *testing.T, srv *httptest.Server, handle, recovery string) (int, map[string]any) {
	t.Helper()
	return request(t, "POST", srv.URL+"/api/login", "", map[string]string{"handle": handle, "recovery": recovery})
}

func userID(t *testing.T, srv *httptest.Server, token string) int64 {
	t.Helper()
	code, me := request(t, "GET", srv.URL+"/api/me", token, nil)
	if code != 200 {
		t.Fatalf("me: %d %v", code, me)
	}
	return int64(me["id"].(float64))
}

func coloredPNG(t *testing.T, c color.Color) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	draw.Draw(img, img.Bounds(), &image.Uniform{c}, image.Point{}, draw.Src)
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func upload(t *testing.T, srv *httptest.Server, token string, file []byte) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	w, _ := mw.CreateFormFile("file", "photo.png")
	_, _ = w.Write(file)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/api/media", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func csca(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CSCA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(15, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(derBytes)
	return cert, key
}

func fakePassport(t *testing.T, root *x509.Certificate, rootKey *rsa.PrivateKey, id string, expiry time.Time) (dg1, sod []byte) {
	t.Helper()
	return fakePassportBorn(t, root, rootKey, id, "900101", expiry)
}

func fakePassportBorn(t *testing.T, root *x509.Certificate, rootKey *rsa.PrivateKey, id, birthYYMMDD string, expiry time.Time) (dg1, sod []byte) {
	t.Helper()
	return fakePassportDoc(t, root, rootKey, "A12345678", id, birthYYMMDD, expiry)
}

func fakePassportDoc(t *testing.T, root *x509.Certificate, rootKey *rsa.PrivateKey, doc, id, birthYYMMDD string, expiry time.Time) (dg1, sod []byte) {
	t.Helper()
	must := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := testDSKey
	if key == nil {
		key, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "DS"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(11, 0, 0)}
	derBytes := must(x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey))
	ds, _ := x509.ParseCertificate(derBytes)
	line1 := fmt.Sprintf("%-44s", "P<TWNHSU<<YU<TING")
	line2 := fmt.Sprintf("%-44s", fmt.Sprintf("%-9s", doc)+"0TWN"+birthYYMMDD+"0M"+expiry.Format("060102")+"0"+fmt.Sprintf("%-14s", id)+"00")
	mrz := strings.ReplaceAll(line1+line2, " ", "<")
	dg1 = must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 1, IsCompound: true,
		Bytes: must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 31, Bytes: []byte(mrz)}))}))
	sha := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}
	type group struct {
		Number int
		Hash   []byte
	}
	h := sha256.Sum256(dg1)
	lds := must(asn1.Marshal(struct {
		Version int
		Hash    pkix.AlgorithmIdentifier
		Groups  []group
	}{0, sha, []group{{1, h[:]}}}))
	set := func(b []byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: b}
	}
	type attribute struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}
	h = sha256.Sum256(lds)
	attrs := must(asn1.MarshalWithParams([]attribute{
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, set(must(asn1.Marshal(oidLDSSecurityObject)))},
		{oidMessageDigest, set(must(asn1.Marshal(h[:])))},
	}, "set"))
	h = sha256.Sum256(attrs)
	sig := must(rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:]))
	implicit := bytes.Clone(attrs)
	implicit[0] = 0xA0
	type signer struct {
		Version   int
		SID       asn1.RawValue
		Digest    pkix.AlgorithmIdentifier
		Attrs     asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature []byte
	}
	sid := must(asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: ds.RawIssuer}, ds.SerialNumber}))
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	end := []byte{0, 0}
	half := len(lds) / 2
	encap := join([]byte{0x30, 0x80}, must(asn1.Marshal(oidLDSSecurityObject)),
		[]byte{0xA0, 0x80, 0x24, 0x80}, must(asn1.Marshal(lds[:half])), must(asn1.Marshal(lds[half:])), end, end, end)
	signed := must(asn1.Marshal(struct {
		Version int
		Digests []pkix.AlgorithmIdentifier `asn1:"set"`
		Encap   asn1.RawValue
		Certs   asn1.RawValue
		Signers []signer `asn1:"set"`
	}{3, []pkix.AlgorithmIdentifier{sha}, asn1.RawValue{FullBytes: encap},
		asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: derBytes},
		[]signer{{1, asn1.RawValue{FullBytes: sid}, sha, asn1.RawValue{FullBytes: implicit}, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}}, sig}}}))
	header := 2
	if signed[1] > 0x80 {
		header += int(signed[1] & 0x7f)
	}
	info := join([]byte{0x30, 0x80}, must(asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})),
		[]byte{0xA0, 0x80, 0x30, 0x80}, signed[header:], end, end, end)
	sod = must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 23, IsCompound: true, Bytes: info}))
	return dg1, sod
}

func challengeFrom(t *testing.T, url, token string, body any) []byte {
	t.Helper()
	code, out := request(t, "POST", url, token, body)
	if code != 200 {
		t.Fatalf("options: %d %v", code, out)
	}
	b, err := base64.StdEncoding.DecodeString(out["challenge"].(string))
	if err != nil || len(b) != 32 {
		t.Fatalf("challenge %v: %v", out["challenge"], err)
	}
	return b
}

func clientData(kind string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]string{"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin})
	return b
}

func authHead(rp string, flags byte) []byte {
	h := sha256.Sum256([]byte(rp))
	return append(h[:], flags, 0, 0, 0, 0)
}

func attestation(key *ecdsa.PrivateKey, id, head []byte) []byte {
	pub, _ := key.PublicKey.Bytes()
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, pub[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), pub[33:]...)
	data := append(append(bytes.Clone(head), make([]byte, 16)...), byte(len(id)>>8), byte(len(id)))
	data = append(append(data, id...), cose...)
	obj := append([]byte{0xa3, 0x63}, "fmt"...)
	obj = append(append(obj, 0x64), "none"...)
	obj = append(append(obj, 0x67), "attStmt"...)
	obj = append(append(obj, 0xa0, 0x68), "authData"...)
	obj = append(obj, 0x59, byte(len(data)>>8), byte(len(data)))
	return append(obj, data...)
}

func assertion(key *ecdsa.PrivateKey, id, uid, challenge []byte, origin, rp string, flags byte) map[string]any {
	cd := clientData("webauthn.get", challenge, origin)
	head := authHead(rp, flags)
	c := sha256.Sum256(cd)
	signed := sha256.Sum256(append(bytes.Clone(head), c[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, signed[:])
	return map[string]any{"id": id, "user_id": uid, "client_data": cd, "authenticator_data": head, "signature": sig}
}

func TestSignupAndDefaultSubscription(t *testing.T) {
	srv, _ := testServer(t, loose)
	ticket := passportTicketFor(t, srv, nextTaiwanID())
	if code, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": ticket, "handle": "yuting", "accepted_terms": false}); code != 400 {
		t.Fatalf("without terms: want 400, got %d", code)
	}
	code, out := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": ticket, "handle": " Yuting ", "display_name": "許煜廷", "accepted_terms": true})
	if code != 201 {
		t.Fatalf("signup: %d %v", code, out)
	}
	token, rec := out["token"].(string), out["recovery"].(string)
	if !regexp.MustCompile(`^([A-Z2-7]{4}-){5}[A-Z2-7]{4}$`).MatchString(rec) {
		t.Fatalf("recovery format: %q", rec)
	}
	// 新帳號只預設訂閱「台社」一個版
	_, bOut := request(t, "GET", srv.URL+"/api/forum/boards", token, nil)
	boards := bOut["boards"].([]any)
	if len(boards) != 4 {
		t.Fatalf("want 4 boards, got %d", len(boards))
	}
	subCount := 0
	for _, raw := range boards {
		b := raw.(map[string]any)
		if b["subscribed"].(bool) {
			subCount++
			if b["id"].(float64) != 1 {
				t.Errorf("unexpected default sub: %v", b)
			}
		}
		if b["description"].(string) == "" {
			t.Errorf("board missing description: %v", b)
		}
	}
	if subCount != 1 {
		t.Errorf("want 1 default subscription, got %d", subCount)
	}
	// 確認舊圈圈與私訊端點已徹底刪除
	if code, _ := request(t, "GET", srv.URL+"/api/circles", token, nil); code != 404 {
		t.Errorf("legacy circles endpoint still alive: %d", code)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/messages", token, nil); code != 404 {
		t.Errorf("legacy messages endpoint still alive: %d", code)
	}
}

func TestPasskeyAndLogin(t *testing.T) {
	srv, _ := testServer(t, loose)
	token, rec := signUp(t, srv, "pk_user")
	uid := []byte(strconv.FormatInt(userID(t, srv, token), 10))
	proof := map[string]string{"recovery": rec}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := []byte("pk_cred_00000001")
	ch := challengeFrom(t, srv.URL+"/api/me/passkeys/options", token, proof)
	if code, out := request(t, "POST", srv.URL+"/api/me/passkeys", token, map[string]any{
		"id": id, "client_data": clientData("webauthn.create", ch, "https://taishe.tw"), "attestation": attestation(key, id, authHead("taishe.tw", 0x5d)), "label": "iPhone",
	}); code != 204 {
		t.Fatalf("add passkey: %d %v", code, out)
	}
	loginCh := challengeFrom(t, srv.URL+"/api/login/passkey/options", "", nil)
	code, in := request(t, "POST", srv.URL+"/api/login/passkey", "", assertion(key, id, uid, loginCh, "https://taishe.tw", "taishe.tw", 0x1d))
	if code != 200 || in["token"] == "" {
		t.Fatalf("passkey login: %d %v", code, in)
	}
	// 用備用碼登入應保留通行密鑰並登出舊裝置
	code, recIn := login(t, srv, "pk_user", rec)
	if code != 200 || recIn["recovery"] == rec {
		t.Fatalf("recovery login: %d %v", code, recIn)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/me", token, nil); code != 401 {
		t.Errorf("old token should be revoked: %d", code)
	}
	newTok, newRec := recIn["token"].(string), recIn["recovery"].(string)
	_, list := requestList(t, "GET", srv.URL+"/api/me/passkeys", newTok)
	if len(list) != 1 || list[0]["label"] != "iPhone" {
		t.Fatalf("passkeys after recovery login: %v", list)
	}
	delURL := srv.URL + "/api/me/passkeys/" + base64.RawURLEncoding.EncodeToString(id)
	if code, _ := request(t, "DELETE", delURL, newTok, map[string]string{"recovery": newRec}); code != 409 {
		t.Fatalf("delete sole passkey should fail 409, got %d", code)
	}
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id2 := []byte("pk_cred_00000002")
	ch2 := challengeFrom(t, srv.URL+"/api/me/passkeys/options", newTok, map[string]string{"recovery": newRec})
	if code, out := request(t, "POST", srv.URL+"/api/me/passkeys", newTok, map[string]any{
		"id": id2, "client_data": clientData("webauthn.create", ch2, "https://taishe.tw"), "attestation": attestation(key2, id2, authHead("taishe.tw", 0x5d)), "label": "Mac",
	}); code != 204 {
		t.Fatalf("add second passkey: %d %v", code, out)
	}
	if code, _ := request(t, "DELETE", delURL, newTok, map[string]string{"recovery": newRec}); code != 204 {
		t.Fatalf("delete first passkey with backup present: %d", code)
	}
	_, remain := requestList(t, "GET", srv.URL+"/api/me/passkeys", newTok)
	if len(remain) != 1 || remain[0]["label"] != "Mac" {
		t.Fatalf("remaining passkeys: %v", remain)
	}
}

func TestPassportNWOHRAndDERDepth(t *testing.T) {
	srv, _ := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)
	dg1, sod := fakePassport(t, root, rootKey, "", time.Now().AddDate(5, 0, 0))
	code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 200 || out["ticket"] == "" {
		t.Fatalf("nwohr verify: %d %v", code, out)
	}
	// 深層巢狀 BER 必須立刻擋掉，不可造成平方級資源消耗
	var deep bytes.Buffer
	for range 100 {
		deep.Write([]byte{0x30, 0x80})
	}
	for range 100 {
		deep.Write([]byte{0x00, 0x00})
	}
	if _, _, err := der(deep.Bytes(), 0); err == nil {
		t.Fatal("deep nested BER should be rejected")
	}
}

func TestDeleteAccountCooldownAndMuteBonus(t *testing.T) {
	srv, db := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)
	dg1, sod := fakePassport(t, root, rootKey, "D123456789", time.Now().AddDate(5, 0, 0))
	_, v := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	_, created := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": v["ticket"], "handle": "cool_user", "accepted_terms": true})
	tok, rec := created["token"].(string), created["recovery"].(string)
	// 上傳一張圖並檢舉觸發 180 天凍結，驗證刪帳號不會抹掉凍結中的證據圖
	_, pic := upload(t, srv, tok, coloredPNG(t, color.RGBA{80, 120, 160, 255}))
	picName := pic["name"].(string)
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", tok, map[string]any{"board_id": 3, "title": "有附圖的貼文", "photos": []string{picName}})
	postID := int64(p["id"].(float64))
	reporter, _ := signUp(t, srv, "rep_user")
	if code, _ := request(t, "POST", srv.URL+"/api/reports", reporter, map[string]any{"kind": "post", "id": postID, "reason": "privacy", "note": "測試存證"}); code != 204 {
		t.Fatalf("report: %d", code)
	}
	// 禁言 14 天期間刪帳號 -> 冷卻期須為「禁言期滿日＋30 天」（共約 44 天）
	muteEnd := time.Now().UTC().Add(14 * 24 * time.Hour)
	_, _ = db.Exec(`UPDATE users SET muted_until = ? WHERE handle = 'cool_user'`, muteEnd.Format(time.RFC3339))
	if code, _ := request(t, "DELETE", srv.URL+"/api/me", tok, map[string]string{"recovery": rec}); code != 204 {
		t.Fatalf("delete account: %d", code)
	}
	code, blocked := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 409 || blocked["code"] != "cooldown" {
		t.Fatalf("want 409 cooldown, got %d %v", code, blocked)
	}
	until, err := time.Parse(time.RFC3339, blocked["until"].(string))
	if err != nil || until.Before(muteEnd.Add(29*24*time.Hour)) {
		t.Fatalf("cooldown should be muted_until + 30d: got %v, muteEnd %v", until, muteEnd)
	}
	// 凍結中的圖片檔必須仍留在硬碟上
	if _, err := os.Stat(filepath.Join(mediaDir(), picName)); err != nil {
		t.Errorf("held evidence media was deleted on account deletion: %v", err)
	}
}

func TestBoardsHotHiddenAndHasNew(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, _ := signUp(t, srv, "hot_amy")
	ben, _ := signUp(t, srv, "hot_ben")
	cat, _ := signUp(t, srv, "hot_cat")
	// ben 訂閱新聞版（4），amy 發文後 ben 應看見 has_new = true，進版後歸零
	request(t, "PUT", srv.URL+"/api/forum/boards/4/subscription", ben, nil)
	time.Sleep(1100 * time.Millisecond)
	_, p1 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 4, "title": "新聞熱門討論", "text": "內文"})
	p1ID := int64(p1["id"].(float64))
	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "閒聊高愛心"})
	p2ID := int64(p2["id"].(float64))
	// p2 有 2 顆愛心但沒人討論；p1 有 0 愛心但有 ben、cat 兩個不重複留言者（amy 自己回不算）
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, p2ID), ben, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, p2ID), cat, nil)
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p1ID), ben, map[string]any{"text": "第一則"})
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p1ID), ben, map[string]any{"text": "同一人再留不算第二個"})
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p1ID), amy, map[string]any{"text": "原 PO 自己回不算"})
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p1ID), cat, map[string]any{"text": "第二位真人"})

	// 驗證 has_new 小圓點與進版消點
	_, bOut := request(t, "GET", srv.URL+"/api/forum/boards", ben, nil)
	foundNew := false
	for _, raw := range bOut["boards"].([]any) {
		b := raw.(map[string]any)
		if b["id"].(float64) == 4 && b["has_new"].(bool) {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("expected has_new=true on board 4 for ben: %v", bOut)
	}
	request(t, "GET", srv.URL+"/api/forum/boards/4/posts", ben, nil)
	_, bOut2 := request(t, "GET", srv.URL+"/api/forum/boards", ben, nil)
	for _, raw := range bOut2["boards"].([]any) {
		b := raw.(map[string]any)
		if b["id"].(float64) == 4 && b["has_new"].(bool) {
			t.Errorf("expected has_new cleared after visiting board 4")
		}
	}

	// 熱門「最多愛心」p2 在前；「最多人討論」p1 在前且 commenters == 2
	_, hotLikes := request(t, "GET", srv.URL+"/api/forum/hot?sort=likes&window=24h", "", nil)
	if int64(hotLikes["posts"].([]any)[0].(map[string]any)["id"].(float64)) != p2ID {
		t.Fatalf("hot likes order wrong: %v", hotLikes)
	}
	_, hotDisc := request(t, "GET", srv.URL+"/api/forum/hot?sort=discussed&window=24h", "", nil)
	first := hotDisc["posts"].([]any)[0].(map[string]any)
	if int64(first["id"].(float64)) != p1ID || first["commenters"].(float64) != 2 {
		t.Fatalf("hot discussed order or commenters wrong: %v", first)
	}
	// 從熱門頁隱藏閒聊版（3）後，ben 看熱門不出現 p2
	request(t, "PUT", srv.URL+"/api/forum/boards/3/hidden", ben, nil)
	_, hotHidden := request(t, "GET", srv.URL+"/api/forum/hot?sort=likes&window=24h", ben, nil)
	for _, raw := range hotHidden["posts"].([]any) {
		if int64(raw.(map[string]any)["board_id"].(float64)) == 3 {
			t.Errorf("hidden board 3 leaked into hot feed")
		}
	}

	// 熱門頁不提供「全部」時間窗（傳 window=all 退回 24h），單一主題版保留「全部」
	_, oldPost := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "四十五天前舊文"})
	oldID := int64(oldPost["id"].(float64))
	oldTime := time.Now().UTC().Add(-45 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE forum_posts SET created_at = ? WHERE id = ?`, oldTime, oldID)

	_, hotAll := request(t, "GET", srv.URL+"/api/forum/hot?sort=likes&window=all", "", nil)
	for _, raw := range hotAll["posts"].([]any) {
		if int64(raw.(map[string]any)["id"].(float64)) == oldID {
			t.Errorf("hot feed should not accept window=all")
		}
	}
	_, boardAll := request(t, "GET", srv.URL+"/api/forum/boards/3/posts?sort=likes&window=all", "", nil)
	foundOld := false
	for _, raw := range boardAll["posts"].([]any) {
		if int64(raw.(map[string]any)["id"].(float64)) == oldID {
			foundOld = true
		}
	}
	if !foundOld {
		t.Errorf("board feed should still support window=all")
	}

	getHTML := func(path string) string {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	homeHTML := getHTML("/hot?sort=likes&window=all")
	if strings.Contains(homeHTML, "window=all") || strings.Contains(homeHTML, "四十五天前舊文") {
		t.Errorf("web hot page should hide window=all and exclude old posts")
	}
	boardHTML := getHTML("/b/3?sort=likes&window=all")
	if !strings.Contains(boardHTML, "window=all") || !strings.Contains(boardHTML, "四十五天前舊文") {
		t.Errorf("web board page should keep window=all and include old posts")
	}
}

func TestPostValidationEditsShellsAndDualReplySort(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, _ := signUp(t, srv, "ed_amy")
	ben, _ := signUp(t, srv, "ed_ben")
	cat, _ := signUp(t, srv, "ed_cat")

	// 主句不可空、不可換行、不可放網址
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": ""}); code != 400 {
		t.Errorf("empty title: want 400, got %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "看 https://example.com"}); code != 400 {
		t.Errorf("url in title: want 400, got %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "第一行\n第二行"}); code != 400 {
		t.Errorf("newline in title: want 400, got %d", code)
	}

	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "初始錯字標題", "text": "補充"})
	pid := int64(p["id"].(float64))
	// 5 分鐘內且 0 愛心 0 留言改錯字：不留紀錄也不標 edited_at
	code, ed1 := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, map[string]any{"title": "修正標題", "text": "補充"})
	if code != 200 || ed1["edited_at"] != nil {
		t.Fatalf("grace edit should not set edited_at: %d %v", code, ed1)
	}
	// 收到 1 顆愛心後再編輯 -> 標 edited_at 並寫入公開編輯史
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	code, ed2 := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, map[string]any{"title": "再次修改標題", "text": "新內文"})
	if code != 200 || ed2["edited_at"] == nil {
		t.Fatalf("post-grace edit should set edited_at: %d %v", code, ed2)
	}
	_, edits := requestList(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/edits", srv.URL, pid), "")
	if len(edits) != 1 || edits[0]["title"] != "修正標題" {
		t.Fatalf("edit history mismatch: %v", edits)
	}

	// 雙預設排序＋原 PO 回覆展開＋葉子已刪留言隱藏
	_, r1 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), ben, map[string]any{"text": "第一則留言"})
	r1ID := int64(r1["id"].(float64))
	_, r2 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), cat, map[string]any{"text": "高愛心留言"})
	r2ID := int64(r2["id"].(float64))
	_, rLeaf := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), ben, map[string]any{"text": "要刪的葉子留言"})
	rLeafID := int64(rLeaf["id"].(float64))
	// r2 得 2 顆愛心，原 PO 回了 r2，刪除無子回覆的 rLeaf
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, r2ID), amy, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, r2ID), ben, nil)
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, r2ID), amy, map[string]any{"text": "謝謝支持，我是原 PO"})
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, rLeafID), ben, nil)

	// 第一層預設排「最多愛心」：r2 在 r1 前、r2 附帶 author_reply、rLeaf 直接隱藏
	_, repOut := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), "", nil)
	reps := repOut["posts"].([]any)
	if len(reps) != 2 {
		t.Fatalf("want 2 visible replies (leaf deleted hidden), got %d", len(reps))
	}
	first := reps[0].(map[string]any)
	if int64(first["id"].(float64)) != r2ID || first["author_reply"] == nil {
		t.Fatalf("layer-1 default sort or author_reply failed: %v", first)
	}
	// 空殼禁止按愛心與回覆
	if code, _ := request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, rLeafID), amy, nil); code != 403 {
		t.Errorf("liking deleted shell: want 403, got %d", code)
	}
	if code, _ := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, rLeafID), amy, map[string]any{"text": "回空殼"}); code != 403 {
		t.Errorf("replying to deleted shell: want 403, got %d", code)
	}
	// 主貼文遭平台違規下架 -> 整串鎖定，連原本正常的子留言都不能再回
	_, _ = db.Exec(`UPDATE forum_posts SET removed_at = ? WHERE id = ?`, now(), pid)
	if code, _ := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, r1ID), cat, map[string]any{"text": "嘗試偷回下架串"}); code != 403 {
		t.Errorf("replying under removed root thread: want 403, got %d", code)
	}
}

func TestMentionsNotificationsBlocksAndMute(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, _ := signUp(t, srv, "nt_amy")
	ben, _ := signUp(t, srv, "nt_ben")
	cat, _ := signUp(t, srv, "nt_cat")
	// 關閉 cat 的 @ 提到功能
	request(t, "PATCH", srv.URL+"/api/me", cat, map[string]any{"allow_mentions": false})
	// 超過 5 個 @ 提到拒收
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{
		"board_id": 3, "title": "超量提到", "text": "@u11 @u22 @u33 @u44 @u55 @u66",
	}); code != 400 {
		t.Errorf("over 5 mentions: want 400, got %d", code)
	}
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{
		"board_id": 3, "title": "測試通知", "text": "叫 @nt_ben 和 @nt_cat 來看",
	})
	pid := int64(p["id"].(float64))
	// mentions 只應含開啟的 nt_ben，不含關閉的 nt_cat
	if mentions, ok := p["mentions"].([]any); !ok || len(mentions) != 1 || mentions[0] != "nt_ben" {
		t.Fatalf("unexpected mentions list: %v", p["mentions"])
	}
	_, benN := request(t, "GET", srv.URL+"/api/notifications", ben, nil)
	if benN["unread_count"].(float64) != 1 {
		t.Fatalf("ben should have 1 mention notification: %v", benN)
	}
	_, catN := request(t, "GET", srv.URL+"/api/notifications", cat, nil)
	if len(catN["notifications"].([]any)) != 0 {
		t.Fatalf("cat opted out of mentions, got: %v", catN)
	}
	// 愛心里程碑（1 顆）：觸發一次但不計入紅點（counted=0），收回重按不重複觸發
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	_, amyN := request(t, "GET", srv.URL+"/api/notifications", amy, nil)
	if amyN["unread_count"].(float64) != 0 || len(amyN["notifications"].([]any)) != 1 {
		t.Fatalf("like milestone should create 1 uncounted notification: %v", amyN)
	}

	// 封鎖方案 A：cat 封鎖 ben，但 amy 回覆了 ben 的留言 -> cat 看到的串裡 ben 變折疊 blocked 空殼，不隱藏無辜的 amy
	_, benR := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), ben, map[string]any{"text": "ben 留言"})
	benRID := int64(benR["id"].(float64))
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, benRID), amy, map[string]any{"text": "amy 回 ben"})
	request(t, "PUT", fmt.Sprintf("%s/api/blocks/%d", srv.URL, userID(t, srv, ben)), cat, nil)
	_, catReps := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), cat, nil)
	if len(catReps["posts"].([]any)) != 1 || catReps["posts"].([]any)[0].(map[string]any)["state"] != "blocked" {
		t.Fatalf("expected folded blocked shell with child reply: %v", catReps)
	}

	// 禁言執行：ben 被禁言期間無法發文、留言、按愛心、改名、改自介
	_, _ = db.Exec(`UPDATE users SET muted_until = ? WHERE handle = 'nt_ben'`, time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339))
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", ben, map[string]any{"board_id": 3, "title": "禁言硬發"}); code != 403 {
		t.Errorf("muted post: want 403, got %d", code)
	}
	if code, _ := request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil); code != 403 {
		t.Errorf("muted like: want 403, got %d", code)
	}
	if code, _ := request(t, "PATCH", srv.URL+"/api/me", ben, map[string]any{"bio": "偷改自介"}); code != 403 {
		t.Errorf("muted bio update: want 403, got %d", code)
	}
}

func TestRekognitionSyncRejectionAndAppeals(t *testing.T) {
	var labels []map[string]any
	awsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") == "RekognitionService.DetectModerationLabels" {
			_ = json.NewEncoder(w).Encode(map[string]any{"ModerationLabels": labels})
			return
		}
		w.WriteHeader(200)
	}))
	defer awsMock.Close()
	t.Setenv("TAISHE_BUCKET", "test-bucket")
	t.Setenv("TAISHE_S3", awsMock.URL)
	t.Setenv("TAISHE_REKOGNITION", awsMock.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	srv, db := testServer(t, loose)
	amy, amyRec := signUp(t, srv, "mod_amy")
	amyID := userID(t, srv, amy)
	pic := coloredPNG(t, color.RGBA{100, 140, 180, 255})

	// 高信心度血腥暴力直接同步拒收
	labels = []map[string]any{{"Name": "Graphic Violence Or Gore", "ParentName": "Violence", "Confidence": 92.5}}
	if code, _ := upload(t, srv, amy, pic); code != 422 {
		t.Fatalf("high-confidence gore: want 422, got %d", code)
	}
	// 低信心度非露骨標籤放行
	labels = []map[string]any{{"Name": "Graphic Violence Or Gore", "ParentName": "Violence", "Confidence": 55.0}}
	if code, _ := upload(t, srv, amy, pic); code != 201 {
		t.Fatalf("low-confidence label: want 201, got %d", code)
	}

	// 永久停權帳號 14 天專屬申訴流程
	res, _ := db.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, board_name, rule, action, summary, created_at) VALUES ('2026-0001', ?, '閒聊', '規則 6', 'suspend', '重大違規測試', ?)`, amyID, now())
	logID, _ := res.LastInsertId()
	_, _ = db.Exec(`UPDATE users SET suspended_at = ?, suspend_rule = '規則 6', suspend_reason = '重大違規測試', suspend_log_id = ? WHERE id = ?`, now(), logID, amyID)
	_, _ = db.Exec(`DELETE FROM sessions WHERE user_id = ?`, amyID)

	code, suspOut := login(t, srv, "mod_amy", amyRec)
	if code != 403 || suspOut["code"] != "suspended" {
		t.Fatalf("suspended login: want 403 suspended, got %d %v", code, suspOut)
	}
	susp := suspOut["suspended"].(map[string]any)
	appealTok := susp["token"].(string)
	// 申訴專用權杖不能呼叫一般 API 或刪帳號
	if code, _ := request(t, "GET", srv.URL+"/api/me", appealTok, nil); code != 401 {
		t.Errorf("appeal token must not access /api/me: %d", code)
	}
	if code, _ := request(t, "DELETE", srv.URL+"/api/me", appealTok, map[string]string{"recovery": amyRec}); code != 401 {
		t.Errorf("appeal token must not delete account: %d", code)
	}
	// 可以提交一次申訴，重複提交回 409
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", appealTok, map[string]any{"log_id": logID, "reason": "這是誤判，請複核。"}); code != 201 {
		t.Fatalf("submit appeal: want 201, got %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", appealTok, map[string]any{"log_id": logID, "reason": "再送一次"}); code != 409 {
		t.Errorf("duplicate appeal: want 409, got %d", code)
	}
}

func TestAntiSpamAndWebLog(t *testing.T) {
	c := loose
	c.postsPerDay = 2
	c.guestReadsPerMin = 30
	srv, db := testServer(t, c)
	amy, _ := signUp(t, srv, "web_amy")
	ben, _ := signUp(t, srv, "web_ben")
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 1, "title": "站務公告 <script>", "text": "測試內容給 @web_ben https://example.com/news?a=1&b=<x> 與 https://taishe.tw/b/taishe。"})
	pid := int64(p["id"].(float64))
	pcode := p["code"].(string)
	if len(pcode) != 8 {
		t.Fatalf("post code length: want 8, got %q", pcode)
	}
	_, reply := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), ben, map[string]any{"text": "這是一則用來測自動捲動的留言。"})
	rcode := reply["code"].(string)
	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "第二篇要刪掉的標題", "text": "敏感原文不可外洩"})
	if p2["id"] == nil {
		t.Fatal("second post failed")
	}
	pid2 := int64(p2["id"].(float64))
	pcode2 := p2["code"].(string)
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 4, "title": "第三篇應被擋"}); code != 429 {
		t.Fatalf("postsPerDay cap: want 429, got %d", code)
	}
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid2), amy, nil)
	_, _ = db.Exec(`INSERT INTO moderation_logs (case_code, board_name, target_kind, rule, action, basis, summary, appeal_status, resolution, created_at) VALUES ('2026-0099', '閒聊', 'reply', '規則 4', 'mute_1d', '近 12 個月第 2 次有效違規，依累計階梯進至第 2 階', '重複洗版廣告', 'overturned', '經重新檢視討論串，確認非商業廣告，撤銷處置。', ?)`, now())

	// 未登入訪客不可用純數字 ID 掃出已刪除孤兒空殼，但可透過分享短碼讀取空殼
	if code, _ := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid2), "", nil); code != 404 {
		t.Fatalf("guest numeric deleted orphan: want 404, got %d", code)
	}
	if code, shell := request(t, "GET", srv.URL+"/api/forum/posts/"+pcode2, "", nil); code != 200 || shell["state"] != "deleted" {
		t.Fatalf("guest code deleted shell: want 200 deleted, got %d %v", code, shell)
	}
	// 網頁 /p/{int} 不得開放循序掃描
	if res := get(t, fmt.Sprintf("%s/p/%d", srv.URL, pid), ""); res.StatusCode != 404 {
		res.Body.Close()
		t.Fatalf("GET /p/%d: want 404, got %d", pid, res.StatusCode)
	} else {
		res.Body.Close()
	}

	checkPage := func(path string) string {
		res := get(t, srv.URL+path, "")
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("GET %s: %d", path, res.StatusCode)
		}
		csp := res.Header.Get("Content-Security-Policy")
		if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("X-Robots-Tag") != "noindex" || !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "script-src") {
			t.Fatalf("GET %s missing security/robots/CSP headers: csp=%q", path, csp)
		}
		return string(b)
	}
	checkPublicPage := func(path string) string {
		res := get(t, srv.URL+path, "")
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("GET %s: %d", path, res.StatusCode)
		}
		if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("X-Robots-Tag") != "" {
			t.Fatalf("GET %s unexpected headers: nosniff=%q robots=%q", path, res.Header.Get("X-Content-Type-Options"), res.Header.Get("X-Robots-Tag"))
		}
		body := string(b)
		if !strings.Contains(body, `href="/page.css"`) || !strings.Contains(body, `href="/fonts.css"`) {
			t.Fatalf("GET %s missing shared site stylesheets", path)
		}
		return body
	}
	home := checkPage("/hot")
	if strings.Contains(home, "站務公告 <script>") || !strings.Contains(home, "&lt;script&gt;") || strings.Contains(home, `class="web-notice"`) || !strings.Contains(home, `class="about"`) || !strings.Contains(home, `class="page"`) || strings.Contains(home, "top-cta-hint") || !strings.Contains(home, `popovertarget="range-menu"`) || !strings.Contains(home, `aria-label="愛心"`) || !strings.Contains(home, `/b/taishe`) || !strings.Contains(home, `/b/icon/taishe.webp`) || !strings.Contains(home, `/p/`+pcode) || !strings.Contains(home, `https://xn--kpr018f.tw/hot`) || !strings.Contains(home, `name="apple-itunes-app" content="app-id=6817022374, app-argument=https://taishe.tw/hot"`) || !strings.Contains(home, `property="og:image:width" content="1200"`) || !strings.Contains(home, `property="og:image:height" content="630"`) || !strings.Contains(home, `property="og:image:type" content="image/jpeg"`) || !strings.Contains(home, `popovertarget="nav-menu"`) || !strings.Contains(home, `class="like" popovertarget="get-app"`) || !strings.Contains(home, `class="top-link" href="/about"`) || !strings.Contains(home, `href="/guide"`) || !strings.Contains(home, `<a href="/rules">`) || !strings.Contains(home, `<a href="/open">`) || !strings.Contains(home, `class="top-link wide-only" href="/contact"`) || !strings.Contains(home, `class="app-cta"`) || strings.Contains(home, "<footer>") {
		t.Fatalf("web home check failed")
	}
	boardFiltered := checkPage("/b/taishe?sort=likes&window=24h")
	if !strings.Contains(boardFiltered, "查看全部時間") || strings.Contains(boardFiltered, `class="end"`) || strings.Contains(boardFiltered, `class="desc"`) || !strings.Contains(boardFiltered, `popovertarget="range-menu"`) || !strings.Contains(boardFiltered, `app-argument=https://taishe.tw/b/taishe`) {
		t.Fatalf("web board filtered check failed")
	}
	boardEmptyFiltered := checkPage("/b/chat?sort=likes&window=24h")
	if !strings.Contains(boardEmptyFiltered, "這個區間還沒有貼文") {
		t.Fatalf("web board filtered empty message wrong")
	}
	postPage := checkPage("/p/" + pcode)
	if !strings.Contains(postPage, "站務公告") || !strings.Contains(postPage, `property="og:type" content="article"`) || !strings.Contains(postPage, `https://xn--kpr018f.tw/p/`+pcode) || !strings.Contains(postPage, `app-argument=https://taishe.tw/p/`+pcode) || strings.Contains(postPage, `class="focus-pane"`) || strings.Contains(postPage, `/p/focus.js`) || !strings.Contains(postPage, `property="og:image" content="https://xn--kpr018f.tw/og.jpg"`) || !strings.Contains(postPage, `property="og:image:width" content="1200"`) {
		t.Fatalf("web post missing title, banner or og metadata")
	}
	replyRes := get(t, srv.URL+"/p/"+rcode, "")
	replyBodyBytes, _ := io.ReadAll(replyRes.Body)
	replyRes.Body.Close()
	replyPage := string(replyBodyBytes)
	replyCSP := replyRes.Header.Get("Content-Security-Policy")
	if replyRes.StatusCode != 200 || !strings.Contains(replyCSP, "script-src 'self'") || strings.Contains(replyCSP, "'unsafe-inline'") && strings.Index(replyCSP, "script-src") < strings.Index(replyCSP, "style-src") && strings.Contains(replyCSP[:strings.Index(replyCSP, "style-src")], "'unsafe-inline'") || !strings.Contains(replyPage, `class="focus-pane"`) || !strings.Contains(replyPage, `<article class="post" id="focus">`) || !strings.Contains(replyPage, `<script src="/p/focus.js" defer></script>`) || !strings.Contains(replyPage, `app-argument=https://taishe.tw/p/`+rcode) {
		t.Fatalf("web reply focus check failed: status=%d csp=%q", replyRes.StatusCode, replyCSP)
	}
	focusJSRes := get(t, srv.URL+"/p/focus.js", "")
	focusJSBody, _ := io.ReadAll(focusJSRes.Body)
	focusJSRes.Body.Close()
	if focusJSRes.StatusCode != 200 || !strings.Contains(focusJSRes.Header.Get("Content-Type"), "javascript") || focusJSRes.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(string(focusJSBody), "scrollIntoView") {
		t.Fatalf("GET /p/focus.js failed: status=%d ct=%q", focusJSRes.StatusCode, focusJSRes.Header.Get("Content-Type"))
	}
	// 過小的附圖應退回公版圖，達 200x200 以上則輸出該附圖與實際尺寸
	if _, err := db.Exec(`INSERT INTO media (name, owner_id, post_id, position, width, height, created_at) VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png', 1, ?, 0, 100, 100, ?)`, pid, now()); err != nil {
		t.Fatalf("insert tiny media: %v", err)
	}
	tinyPhotoPage := checkPage("/p/" + pcode)
	if !strings.Contains(tinyPhotoPage, `property="og:image" content="https://xn--kpr018f.tw/og.jpg"`) {
		t.Fatalf("tiny photo should fall back to og.jpg")
	}
	if _, err := db.Exec(`INSERT INTO media (name, owner_id, post_id, position, width, height, created_at) VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.png', 1, ?, 1, 800, 600, ?)`, pid, now()); err != nil {
		t.Fatalf("insert media: %v", err)
	}
	photoPostPage := checkPage("/p/" + pcode)
	if !strings.Contains(photoPostPage, `property="og:image" content="https://xn--kpr018f.tw/api/media/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.png"`) || !strings.Contains(photoPostPage, `property="og:image:width" content="800"`) || !strings.Contains(photoPostPage, `property="og:image:height" content="600"`) || !strings.Contains(photoPostPage, `property="og:image:type" content="image/png"`) {
		t.Fatalf("photo post missing media og:image metadata")
	}
	_, _ = db.Exec(`DELETE FROM media WHERE post_id = ?`, pid)
	if !strings.Contains(postPage, `href="https://example.com/news?a=1&amp;b="`) || !strings.Contains(postPage, `href="/b/taishe"`) || !strings.Contains(postPage, `href="/@web_ben">@web_ben</a>`) || strings.Contains(postPage, `<x>`) {
		t.Fatalf("web post linkify failed")
	}
	delPage := checkPage("/p/" + pcode2)
	if strings.Contains(delPage, "第二篇要刪掉的標題") || strings.Contains(delPage, "敏感原文不可外洩") || !strings.Contains(delPage, "此內容已刪除") {
		t.Fatalf("deleted post leaked content in web/OG")
	}
	// 公開個人頁 /@web_amy（貼文與留言分頁）
	userPage := checkPage("/@web_amy")
	if !strings.Contains(userPage, "@web_amy") || !strings.Contains(userPage, "站務公告") || !strings.Contains(userPage, "已驗證台灣人身分") {
		t.Fatalf("web user page failed")
	}
	_ = checkPage("/@web_amy?tab=replies")
	// 發錯主題版移除的鎖定提示不應寫成「違反社群規範」
	_, _ = db.Exec(`UPDATE forum_posts SET removed_at = ?, removed_rule = '發錯主題版' WHERE id = ?`, now(), pid)
	wrongBoardPage := checkPage("/p/" + pcode)
	if !strings.Contains(wrongBoardPage, "發錯主題版已移除，這串討論已鎖定") || strings.Contains(wrongBoardPage, "違反社群規範已移除並鎖定") {
		t.Fatalf("wrong_board lock banner wrong")
	}
	casesPage := checkPublicPage("/cases")
	if !strings.Contains(casesPage, "2026-0099") || !strings.Contains(casesPage, "留言") || !strings.Contains(casesPage, "量刑依據：近 12 個月第 2 次有效違規") || !strings.Contains(casesPage, "禁言 1 天") || !strings.Contains(casesPage, "申訴成立，已撤銷處置") || !strings.Contains(casesPage, "經重新檢視討論串，確認非商業廣告") || !strings.Contains(casesPage, "約束台社的執法權力") || !strings.Contains(casesPage, `href="/b/taishe"`) || strings.Contains(casesPage, "web_amy") || !strings.Contains(casesPage, `https://xn--kpr018f.tw/cases`) || strings.Contains(casesPage, "<footer>") {
		t.Fatalf("web cases check failed: %s", casesPage)
	}
	casePage := checkPublicPage("/cases?case=2026-0099")
	if !strings.Contains(casePage, "目前篩選案件編號") || !strings.Contains(casePage, "2026-0099") {
		t.Fatalf("web cases filter failed")
	}
	openPage := checkPublicPage("/open")
	if !strings.Contains(openPage, "有效已驗證帳號數") || !strings.Contains(openPage, "公開貼文與留言數") || !strings.Contains(openPage, `id="chart-users"`) || !strings.Contains(openPage, `id="chart-activity"`) || !strings.Contains(openPage, `id="open-data"`) || !strings.Contains(openPage, `id="gov"`) || !strings.Contains(openPage, `id="finance"`) || !strings.Contains(openPage, `id="code"`) || !strings.Contains(openPage, `https://github.com/taishe-tw/taishe`) || !strings.Contains(openPage, "累計收到 <strong>0</strong> 件") || !strings.Contains(openPage, `/vendor/chart.4.6.3.umd.min.js`) || !strings.Contains(openPage, `/open.js`) || strings.Contains(openPage, "<table") || strings.Contains(openPage, `class="boards"`) || strings.Contains(openPage, "web_amy") || strings.Contains(openPage, "<footer>") || strings.Contains(openPage, "查看執法透明度") || !strings.Contains(openPage, `https://xn--kpr018f.tw/open`) {
		t.Fatalf("web open check failed")
	}
	govSrv, govDB := testServer(t, loose)
	for _, r := range []struct {
		at, outcome string
		disclosed   int
	}{
		{"2026-12-05", "依法提供", 1},
		{"2026-12-18", "未附強制文書拒絕", 0},
	} {
		if _, err := govDB.Exec(`INSERT INTO government_requests (received_at, agency, doc_ref, scope, outcome, disclosed, note, created_at) VALUES (?, '測試機關', '', '帳號', ?, ?, '', '2026-12-20T00:00:00Z')`, r.at, r.outcome, r.disclosed); err != nil {
			t.Fatalf("insert government_requests: %v", err)
		}
	}
	govRes := get(t, govSrv.URL+"/open", "")
	govBody, _ := io.ReadAll(govRes.Body)
	govRes.Body.Close()
	if govRes.StatusCode != 200 || !strings.Contains(string(govBody), "累計收到 <strong>2</strong> 件") || !strings.Contains(string(govBody), "依法提供資料 <strong>1</strong> 件") || !strings.Contains(string(govBody), `<th scope="row">2026-12</th>`) {
		t.Fatalf("web open gov stats check failed: status=%d", govRes.StatusCode)
	}
	openRes := get(t, srv.URL+"/open", "")
	openRes.Body.Close()
	if !strings.Contains(openRes.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("/open CSP missing script-src 'self': %q", openRes.Header.Get("Content-Security-Policy"))
	}
	// /open 與 /cases 即使發生錯誤（例如限速 429）也不應帶出網頁版社群側欄
	tight := loose
	tight.guestReadsPerMin = 1
	limitSrv, _ := testServer(t, tight)
	res1 := get(t, limitSrv.URL+"/open", "")
	res1.Body.Close()
	res2 := get(t, limitSrv.URL+"/open", "")
	errBody, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if res2.StatusCode != http.StatusTooManyRequests || res2.Header.Get("X-Robots-Tag") != "noindex" || strings.Contains(string(errBody), `class="boards"`) || !strings.Contains(string(errBody), `href="/page.css"`) {
		t.Fatalf("/open 429 should use site layout without app sidebar: status=%d robots=%q", res2.StatusCode, res2.Header.Get("X-Robots-Tag"))
	}
	for _, asset := range []string{"/b/icon/taishe.webp", "/b/icon/chat.webp", "/b/icon/chat-dark.webp", "/b/icon/news.webp", "/b/icon/news-dark.webp", "/b/icon/japan-travel.webp", "/b/icon/japan-travel-dark.webp", "/b/icon/verified.webp", "/b/icon/verified-dark.webp"} {
		res := get(t, srv.URL+asset, "")
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("GET %s = %d, want 200", asset, res.StatusCode)
		}
	}
	for _, bad := range []string{"/b/icon/missing.webp", "/b/taishe/extra", "/p/abc/extra", "/@web_amy/extra"} {
		res := get(t, srv.URL+bad, "")
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 404 {
			t.Fatalf("GET %s = %d, want 404", bad, res.StatusCode)
		}
		if bad != "/b/icon/missing.webp" && (!strings.Contains(string(body), "找不到這個頁面") || !strings.Contains(string(body), "這個網址不存在") || strings.Contains(string(body), "<script>") || strings.Contains(string(body), "apple-itunes-app") || res.Header.Get("X-Robots-Tag") != "noindex") {
			t.Fatalf("GET %s should render styled HTML 404 with noindex and no script", bad)
		}
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range [][2]string{
		{"/hot/", "/hot"},
		{"/cases/", "/cases"},
		{"/open/", "/open"},
		{"/b/1", "/b/taishe"},
		{"/b/3?sort=likes", "/b/chat?sort=likes"},
		{"/b/5", "/b/japan-travel"},
		{"/@WEB_AMY", "/@web_amy"},
		{"/@web_amy/", "/@web_amy"},
	} {
		if res, err := noFollow.Get(srv.URL + tc[0]); err != nil || res.StatusCode != http.StatusMovedPermanently || res.Header.Get("Location") != tc[1] {
			t.Fatalf("GET %s redirect = %v, want 301 %s", tc[0], err, tc[1])
		} else {
			res.Body.Close()
		}
	}
}

func TestPasskeyLoginCountsOnce(t *testing.T) {
	c := loose
	c.loginsPerIP = 1
	srv, _ := testServer(t, c)
	token, rec := signUp(t, srv, "pklimit")
	uid := []byte(strconv.FormatInt(userID(t, srv, token), 10))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("pk_cred_limit001")
	ch := challengeFrom(t, srv.URL+"/api/me/passkeys/options", token, map[string]string{"recovery": rec})
	if code, out := request(t, "POST", srv.URL+"/api/me/passkeys", token, map[string]any{
		"id": credID, "client_data": clientData("webauthn.create", ch, "https://taishe.tw"), "attestation": attestation(key, credID, authHead("taishe.tw", 0x5d)), "label": "iPhone",
	}); code != 204 {
		t.Fatalf("add passkey: %d %v", code, out)
	}

	loginCh := challengeFrom(t, srv.URL+"/api/login/passkey/options", "", nil)
	code, _ := request(t, "POST", srv.URL+"/api/login/passkey", "", assertion(key, credID, uid, loginCh, "https://taishe.tw", "taishe.tw", 0x1d))
	if code != 200 {
		t.Fatalf("first passkey login should succeed with loginsPerIP=1, got %d", code)
	}
	code2, _ := request(t, "POST", srv.URL+"/api/login/passkey/options", "", nil)
	if code2 != http.StatusTooManyRequests {
		t.Fatalf("second passkey login options should hit 429, got %d", code2)
	}
}

func TestProfileBioAndExport(t *testing.T) {
	srv, _ := testServer(t, loose)
	amy, _ := signUp(t, srv, "pro_amy")
	bob, _ := signUp(t, srv, "pro_bob")
	if code, _ := request(t, "PATCH", srv.URL+"/api/me", amy, map[string]any{"bio": "點 https://example.com"}); code != 400 {
		t.Errorf("url in bio: want 400, got %d", code)
	}
	if code, _ := request(t, "PATCH", srv.URL+"/api/me", amy, map[string]any{"bio": "一\n二\n三\n四\n五"}); code != 400 {
		t.Errorf("5 lines bio: want 400, got %d", code)
	}
	if code, me := request(t, "PATCH", srv.URL+"/api/me", amy, map[string]any{"bio": "台北人\n愛爬山"}); code != 200 || me["bio"] != "台北人\n愛爬山" {
		t.Fatalf("valid bio: %d %v", code, me)
	}
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "我的主貼文", "text": "內文"})
	pid := int64(p["id"].(float64))
	request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), amy, map[string]any{"text": "我的留言"})
	// 訪客與他人皆可看公開個人頁、貼文與附帶 root_title 的留言
	code, prof := request(t, "GET", srv.URL+"/api/users/pro_amy", "", nil)
	if code != 200 || prof["bio"] != "台北人\n愛爬山" {
		t.Fatalf("guest profile: %d %v", code, prof)
	}
	_, reps := request(t, "GET", srv.URL+"/api/users/pro_amy/replies", bob, nil)
	if reps["posts"].([]any)[0].(map[string]any)["root_title"] != "我的主貼文" {
		t.Fatalf("profile reply missing root_title: %v", reps)
	}
	code, exp := request(t, "GET", srv.URL+"/api/me/export", amy, nil)
	if code != 200 || len(exp["posts"].([]any)) != 1 || len(exp["replies"].([]any)) != 1 {
		t.Fatalf("export: %d %v", code, exp)
	}
}

func TestForeignPassportAndPasskeyLabel(t *testing.T) {
	srv, db := testServer(t, loose)
	// 真實外國護照由別國 CSCA 簽發，必須拿到外國護照專屬錯誤而非 CSCA 損毀錯誤
	foreignRoot, foreignKey := csca(t)
	dg1, sod := fakePassport(t, foreignRoot, foreignKey, "A123456789", time.Now().AddDate(5, 0, 0))
	dg1 = bytes.Replace(dg1, []byte("P<TWN"), []byte("P<JPN"), 1)
	code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 422 || out["error"] != "目前只接受中華民國護照。" {
		t.Fatalf("foreign passport: want 422 foreign error, got %d %v", code, out)
	}
	var lastResult string
	_ = db.QueryRow(`SELECT result FROM passport_attempts ORDER BY rowid DESC LIMIT 1`).Scan(&lastResult)
	if lastResult != "foreign" {
		t.Fatalf("foreign passport attempt result: want foreign, got %q", lastResult)
	}

	// 通行密鑰 label 白名單過濾，防寫入真實姓名
	tok, rec := signUp(t, srv, "label_user")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := []byte("pk_label_0000001")
	ch := challengeFrom(t, srv.URL+"/api/me/passkeys/options", tok, map[string]string{"recovery": rec})
	if code, out := request(t, "POST", srv.URL+"/api/me/passkeys", tok, map[string]any{
		"id": id, "client_data": clientData("webauthn.create", ch, "https://taishe.tw"), "attestation": attestation(key, id, authHead("taishe.tw", 0x5d)), "label": "許煜廷的 iPhone",
	}); code != 204 {
		t.Fatalf("add passkey: %d %v", code, out)
	}
	_, list := requestList(t, "GET", srv.URL+"/api/me/passkeys", tok)
	if len(list) != 1 || list[0]["label"] != "裝置" {
		t.Fatalf("passkey label should be sanitized to 裝置, got %v", list)
	}
}

func TestPassportExpiryGenerationReplace(t *testing.T) {
	srv, db := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)
	exp1 := time.Now().AddDate(3, 0, 0)
	exp2 := time.Now().AddDate(8, 0, 0)
	exp0 := time.Now().AddDate(1, 0, 0)
	dg1Old, sodOld := fakePassport(t, root, rootKey, "G123456789", exp1)
	dg1New, sodNew := fakePassport(t, root, rootKey, "G123456789", exp2)
	dg1Older, sodOlder := fakePassport(t, root, rootKey, "G123456789", exp0)

	// 1. 舊本先建立帳號
	code, v1 := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Old, "sod": sodOld, "accepted_terms": true})
	if code != 200 || v1["replaces"] != false {
		t.Fatalf("first verify: %d %v", code, v1)
	}
	code, c1 := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": v1["ticket"], "handle": "gen_old", "accepted_terms": true})
	if code != 201 {
		t.Fatalf("create old: %d %v", code, c1)
	}
	oldTok := c1["token"].(string)
	request(t, "POST", srv.URL+"/api/forum/posts", oldTok, map[string]any{"board_id": 3, "title": "舊帳號貼文", "text": "內文"})

	// 2. 同效期與更舊效期護照不可取代，並回 409 taken
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Old, "sod": sodOld, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("same expiry should fail taken: %d %v", code, out)
	}
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Older, "sod": sodOlder, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("older expiry should fail taken: %d %v", code, out)
	}

	// 3. 禁言期間不可靠新護照作廢改開新帳號，但可以直接接手原帳號且保留禁言期限
	muteEnd := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE users SET muted_until = ? WHERE handle = 'gen_old'`, muteEnd)
	code, vMuted := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1New, "sod": sodNew, "accepted_terms": true})
	if code != 200 || vMuted["replaces"] != true || vMuted["muted"] != true {
		t.Fatalf("muted newer passport verify: want 200 replaces+muted, got %d %v", code, vMuted)
	}
	if code, out := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": vMuted["ticket"], "handle": "gen_dodge", "accepted_terms": true}); code != 409 || out["code"] != "muted" {
		t.Fatalf("muted account should block recreate: %d %v", code, out)
	}
	// 同一張票證保留下來，可直接用來接手原帳號（舊 session 失效、原 handle 與禁言期限完整保留）
	code, reclaimed := request(t, "POST", srv.URL+"/api/accounts/reclaim", "", map[string]any{"ticket": vMuted["ticket"], "accepted_terms": true})
	if code != 200 || reclaimed["account"].(map[string]any)["handle"] != "gen_old" || reclaimed["account"].(map[string]any)["muted_until"] != muteEnd {
		t.Fatalf("reclaim muted account: %d %v", code, reclaimed)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/me", oldTok, nil); code != 401 {
		t.Fatalf("old session should expire after reclaim: %d", code)
	}
	reclaimedTok := reclaimed["token"].(string)
	// 接手後護照效期已更新為 exp2，舊護照與同效期 exp2 都不能再取代或重開
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Old, "sod": sodOld, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("old passport after reclaim should fail taken: %d %v", code, out)
	}
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1New, "sod": sodNew, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("same exp2 passport after reclaim should fail taken: %d %v", code, out)
	}
	_, _ = db.Exec(`UPDATE users SET muted_until = NULL WHERE handle = 'gen_old'`)

	// 4. 永久停權帳號不可靠更新的護照接手或重開
	exp3 := time.Now().AddDate(9, 0, 0)
	dg1Newer, sodNewer := fakePassport(t, root, rootKey, "G123456789", exp3)
	_, _ = db.Exec(`UPDATE users SET suspended_at = ? WHERE handle = 'gen_old'`, time.Now().UTC().Format(time.RFC3339))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Newer, "sod": sodNewer, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("suspended account should block replace: %d %v", code, out)
	}
	_, _ = db.Exec(`UPDATE users SET suspended_at = NULL WHERE handle = 'gen_old'`)

	// 5. 效期嚴格更新的新護照可取得 replaces 票證；未送出建帳前舊帳號仍存活
	code, v2 := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Newer, "sod": sodNewer, "accepted_terms": true})
	if code != 200 || v2["replaces"] != true || v2["muted"] != false {
		t.Fatalf("newer expiry verify: %d %v", code, v2)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/me", reclaimedTok, nil); code != 200 {
		t.Fatalf("old account should remain alive before createAccount: %d", code)
	}

	// 不可重複使用舊帳號名稱
	if code, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": v2["ticket"], "handle": "gen_old", "accepted_terms": true}); code != 409 {
		t.Fatalf("reusing old handle should return 409: %d", code)
	}

	// 正式作廢建帳後：舊帳號立即失效且寫入墓碑，新帳號建立成功
	code, c2 := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": v2["ticket"], "handle": "gen_new", "accepted_terms": true})
	if code != 201 {
		t.Fatalf("create replacement: %d %v", code, c2)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/me", reclaimedTok, nil); code != 401 {
		t.Fatalf("old session should be invalidated after replacement: %d", code)
	}
	var buried int
	_ = db.QueryRow(`SELECT count(*) FROM tombstones WHERE handle = 'gen_old'`).Scan(&buried)
	if buried != 1 {
		t.Fatalf("old handle should be tombstoned, got %d", buried)
	}

	// 6. 覆蓋後舊護照再次嘗試應回 409 taken
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1New, "sod": sodNew, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("old passport after replacement should fail taken: %d %v", code, out)
	}
}

func TestDeletedRootAuthorLeakRepliesPruneAndGraceEdit(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, _ := signUp(t, srv, "leak_amy")
	ben, _ := signUp(t, srv, "leak_ben")

	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "等一下會刪的主文", "text": "原內文"})
	pid := int64(p["id"].(float64))
	// 5 分鐘內先拿愛心編輯一次 → 收回愛心 → 再編輯一次仍必須寫進編輯史
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, map[string]any{"title": "第一次改", "text": "改一"})
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), ben, nil)
	request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, map[string]any{"title": "第二次改", "text": "改二"})
	_, edits := requestList(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/edits", srv.URL, pid), "")
	if len(edits) != 2 {
		t.Fatalf("second edit after prior edited_at should not enter grace period: got %d edits", len(edits))
	}

	// ben 留言 r1，amy（原 PO）回覆 r1 成 r2，之後 amy 刪除主文 pid
	_, r1 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), ben, map[string]any{"text": "ben 留言"})
	r1ID := int64(r1["id"].(float64))
	_, r2 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, r1ID), amy, map[string]any{"text": "原 PO 回覆"})
	r2ID := int64(r2["id"].(float64))
	if code, _ := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, nil); code != 204 {
		t.Fatalf("delete root: %d", code)
	}
	// 主文 author_id 必須清空，底下留言不可再亮「作者」或展開 author_reply
	var authorID sql.NullInt64
	_ = db.QueryRow(`SELECT author_id FROM forum_posts WHERE id = ?`, pid).Scan(&authorID)
	if authorID.Valid {
		t.Fatalf("deleted root post still has author_id = %d", authorID.Int64)
	}
	_, r1List := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), "", nil)
	if r1List["posts"].([]any)[0].(map[string]any)["author_reply"] != nil {
		t.Fatalf("deleted root leaked author via author_reply")
	}
	_, r2Out := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r2ID), "", nil)
	if r2Out["is_author"] == true {
		t.Fatalf("deleted root leaked author via is_author pill")
	}

	// 刪掉葉子留言 r2 後，父層 r1 的 replies 應減回 0；再刪 r1 後整串應隱藏無幽靈空殼
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r2ID), amy, nil)
	_, r1After := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r1ID), "", nil)
	if r1After["replies"].(float64) != 0 {
		t.Fatalf("parent replies should decrement to 0 after leaf delete, got %v", r1After["replies"])
	}
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r1ID), ben, nil)
	if code, _ := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), "", nil); code != 404 {
		t.Fatalf("guest numeric deleted orphan replies should 404, got %d", code)
	}
	_, pidReplies := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), ben, nil)
	if len(pidReplies["posts"].([]any)) != 0 {
		t.Fatalf("deleted empty reply should disappear, got %v", pidReplies)
	}
}

func TestMediaAPNGHeightEXIFAndRekognitionV7(t *testing.T) {
	var labels []map[string]any
	var scanCalls atomic.Int32
	awsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") == "RekognitionService.DetectModerationLabels" {
			scanCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"ModerationLabels": labels})
			return
		}
		w.WriteHeader(200)
	}))
	defer awsMock.Close()
	t.Setenv("TAISHE_BUCKET", "test-bucket")
	t.Setenv("TAISHE_S3", awsMock.URL)
	t.Setenv("TAISHE_REKOGNITION", awsMock.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	c := loose
	c.uploadsPerDay = 3
	srv, _ := testServer(t, c)
	amy, _ := signUp(t, srv, "media_amy")

	// APNG（在 IDAT 前插入 acTL chunk）必拒收
	basePNG := coloredPNG(t, color.RGBA{50, 90, 120, 255})
	idatIdx := bytes.Index(basePNG, []byte("IDAT")) - 4
	acTL := []byte{0, 0, 0, 8, 'a', 'c', 'T', 'L', 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0}
	apng := append(append(bytes.Clone(basePNG[:idatIdx]), acTL...), basePNG[idatIdx:]...)
	if code, _ := upload(t, srv, amy, apng); code != 400 {
		t.Fatalf("APNG upload: want 400, got %d", code)
	}

	// 超高炸圖（1x5000）必拒收
	tallImg := image.NewRGBA(image.Rect(0, 0, 1, 5000))
	var tallBuf bytes.Buffer
	_ = png.Encode(&tallBuf, tallImg)
	if code, _ := upload(t, srv, amy, tallBuf.Bytes()); code != 400 {
		t.Fatalf("tall image: want 400, got %d", code)
	}

	// 驗證 JPEG EXIF（APP1）剝除
	var jpgBuf bytes.Buffer
	_ = jpeg.Encode(&jpgBuf, image.NewRGBA(image.Rect(0, 0, 16, 16)), nil)
	rawJPG := jpgBuf.Bytes()
	exifSeg := []byte{0xff, 0xe1, 0x00, 0x0e, 'E', 'x', 'i', 'f', 0, 0, 'G', 'P', 'S', '1', '2', '3'}
	withExif := append(append([]byte{0xff, 0xd8}, exifSeg...), rawJPG[2:]...)
	stripped, ok := stripJPEGMetadata(withExif)
	if !ok || bytes.Contains(stripped, []byte("Exif")) || bytes.Contains(stripped, []byte("GPS123")) {
		t.Fatalf("EXIF/GPS segment was not stripped")
	}
	if _, format, err := image.DecodeConfig(bytes.NewReader(stripped)); err != nil || format != "jpeg" {
		t.Fatalf("stripped JPEG invalid: %v %q", err, format)
	}
	if _, ok := stripJPEGMetadata([]byte{0xff, 0xd8, 0xff, 0xe1, 0x00, 0x20, 0x00}); ok {
		t.Fatalf("malformed truncated JPEG should be rejected")
	}

	// Rekognition v7.0：Blood & Gore（≥80）拒收；Visually Disturbing/Air Crash 放行；重複 422 仍計入每日 3 次額度
	labels = []map[string]any{{"Name": "Blood & Gore", "ParentName": "Graphic Violence", "Confidence": 91.0}}
	if code, _ := upload(t, srv, amy, basePNG); code != 422 {
		t.Fatalf("v7 Blood & Gore: want 422, got %d", code)
	}
	labels = []map[string]any{{"Name": "Air Crash", "ParentName": "Crashes", "Confidence": 95.0}}
	if code, _ := upload(t, srv, amy, basePNG); code != 201 {
		t.Fatalf("v7 Air Crash should be allowed: want 201, got %d", code)
	}
	// 上傳第 3 次（剩 1 次）後，第 4 次應 429 擋在掃描前
	labels = []map[string]any{{"Name": "Death and Emaciation", "ParentName": "Visually Disturbing", "Confidence": 88.0}}
	if code, _ := upload(t, srv, amy, basePNG); code != 422 {
		t.Fatalf("v7 Death and Emaciation: want 422, got %d", code)
	}
	beforeCalls := scanCalls.Load()
	if code, _ := upload(t, srv, amy, basePNG); code != 429 {
		t.Fatalf("pre-scan daily upload cap: want 429, got %d", code)
	}
	if scanCalls.Load() != beforeCalls {
		t.Fatalf("429 upload still called Rekognition")
	}
}

func TestGuestLookupLimitDuplicateReportMentionsAndSweep(t *testing.T) {
	c := loose
	c.guestLookupsPerHr = 2
	srv, db := testServer(t, c)
	amy, _ := signUp(t, srv, "lim_amy")
	ben, _ := signUp(t, srv, "lim_ben")

	// 訪客防列舉限速
	if code, _ := request(t, "GET", srv.URL+"/api/users/lim_amy", "", nil); code != 200 {
		t.Fatalf("guest lookup 1: %d", code)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/users/lim_ben", "", nil); code != 200 {
		t.Fatalf("guest lookup 2: %d", code)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/users/lim_amy", "", nil); code != 429 {
		t.Fatalf("guest lookup 3: want 429, got %d", code)
	}

	// 單向封鎖不可從 @ 自動補全洩漏（amy 封鎖 ben 後，ben 搜尋 @ 仍看得到 amy）
	request(t, "PUT", fmt.Sprintf("%s/api/blocks/%d", srv.URL, userID(t, srv, ben)), amy, nil)
	_, hits := requestList(t, "GET", srv.URL+"/api/mentions?q=lim_amy", ben)
	if len(hits) != 1 || hits[0]["handle"] != "lim_amy" {
		t.Fatalf("one-way block leaked in mention autocomplete: %v", hits)
	}

	// 重複檢舉回 409，且 sweepOnce 清除超過 180 天的已結案檢舉快照
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "測試檢舉貼文"})
	pid := int64(p["id"].(float64))
	if code, _ := request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pid, "reason": "privacy"}); code != 204 {
		t.Fatalf("first report: %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pid, "reason": "privacy"}); code != 409 {
		t.Fatalf("duplicate report: want 409, got %d", code)
	}
	old := time.Now().UTC().Add(-185 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE reports SET created_at = ?, resolved_at = ?`, old, old)
	s := &server{db: db, caps: c}
	s.sweepOnce()
	var snap string
	_ = db.QueryRow(`SELECT snapshot FROM reports LIMIT 1`).Scan(&snap)
	if snap != "" {
		t.Fatalf("expired resolved report snapshot was not purged: %q", snap)
	}
}

func TestAdminScriptSnapshotsAndPushOutbox(t *testing.T) {
	// 啟動模擬 APNs 驗證 admin 寫入 push_outbox 後由伺服器送出推播
	var apnsHits atomic.Int32
	apnsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apnsHits.Add(1)
		w.WriteHeader(200)
	}))
	defer apnsMock.Close()
	apnsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	derKey, _ := x509.MarshalPKCS8PrivateKey(apnsKey)
	t.Setenv("TAISHE_APNS_KEY", base64.StdEncoding.EncodeToString(derKey))
	t.Setenv("TAISHE_APNS_KEY_ID", "TESTKEY123")
	t.Setenv("TAISHE_APNS", apnsMock.URL)
	t.Setenv("TAISHE_APNS_SANDBOX", apnsMock.URL)

	_, _, cscaPath := sharedCSCA(t)
	verifyKey := bytes.Repeat([]byte{7}, 32)
	t.Setenv("TAISHE_CSCA", cscaPath)
	t.Setenv("TAISHE_VERIFY_KEY", hex.EncodeToString(verifyKey))
	t.Setenv("TAISHE_MEDIA", t.TempDir())
	dbPath := filepath.Join(t.TempDir(), "admin.db")
	db := openDB(dbPath)
	defer db.Close()
	srv := httptest.NewServer(routes(t.Context(), db, loose, newLocalVerifier(verifyKey), newStaticRevokedStore()))
	defer srv.Close()

	amy, _ := signUp(t, srv, "adm_amy")
	ben, _ := signUp(t, srv, "adm_ben")
	request(t, "PATCH", srv.URL+"/api/me", amy, map[string]any{"display_name": "違規舊名", "bio": "違規舊自介"})
	request(t, "PATCH", srv.URL+"/api/me", ben, map[string]any{"notify_report": true})
	// 替兩人註冊推播裝置
	devKey := bytes.Repeat([]byte{1}, 32)
	request(t, "PUT", srv.URL+"/api/me/devices/"+strings.Repeat("aa", 32), amy, map[string]any{"sandbox": true, "key": devKey})
	request(t, "PUT", srv.URL+"/api/me/devices/"+strings.Repeat("bb", 32), ben, map[string]any{"sandbox": true, "key": devKey})
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "涉案貼文標題", "text": "涉案內文"})
	pid := int64(p["id"].(float64))
	request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pid, "reason": "harassment"})

	runAdmin := func(args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		if err := runAdminDB(db, args, &buf); err != nil {
			t.Fatalf("admin %v failed: %v\n%s", args, err, buf.String())
		}
		return buf.String()
	}
	// 驗證 stats 可輸出儀表板 JSON，且 reports 會將兒少／私密影像等緊急檢舉排在最前面
	var statsObj map[string]any
	if err := json.Unmarshal([]byte(runAdmin("stats")), &statsObj); err != nil || statsObj["users"] == nil {
		t.Fatalf("admin stats invalid json: %v %v", err, statsObj)
	}
	_, pUrgent := request(t, "POST", srv.URL+"/api/forum/posts", ben, map[string]any{"board_id": 3, "title": "緊急檢舉排序測試"})
	pUrgentID := int64(pUrgent["id"].(float64))
	request(t, "POST", srv.URL+"/api/reports", amy, map[string]any{"kind": "post", "id": pUrgentID, "reason": "intimate-media"})
	repList := runAdmin("reports")
	if !strings.HasPrefix(repList, "priority = 緊急") || strings.Index(repList, "intimate-media") > strings.Index(repList, "harassment") {
		t.Fatalf("urgent report should sort first with priority tag, got:\n%s", repList)
	}
	var urgentRepID int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE kind = 'post' AND target_id = ?`, pUrgentID).Scan(&urgentRepID)
	runAdmin("dismiss", strconv.FormatInt(urgentRepID, 10))

	// 主動跳階處置並重設檔案：必須在清空前備份原文與原檔案，絕不可寫入 dedup_hex，且寫入 push_outbox（當事人 + 開啟 notify_report 的檢舉人）
	runAdmin("action", "adm_amy", "規則 3", "mute_30d", "嚴重騷擾", "--post", strconv.FormatInt(pid, 10), "--report", "1", "--reset-profile")
	var snapJSON string
	_ = db.QueryRow(`SELECT snapshot_json FROM legal_holds WHERE trigger_kind = 'moderation' ORDER BY id DESC LIMIT 1`).Scan(&snapJSON)
	if !strings.Contains(snapJSON, "涉案貼文標題") || !strings.Contains(snapJSON, "違規舊自介") {
		t.Fatalf("admin action legal hold missing full content/profile snapshot: %s", snapJSON)
	}
	if strings.Contains(snapJSON, "dedup_hex") || strings.Contains(snapJSON, "dedup_key") {
		t.Fatalf("admin action legal hold must NOT store dedup_hex/dedup_key: %s", snapJSON)
	}
	var level int
	_ = db.QueryRow(`SELECT violation_level FROM users WHERE handle = 'adm_amy'`).Scan(&level)
	if level != 4 {
		t.Fatalf("jump-tier mute_30d should advance violation_level to 4, got %d", level)
	}
	var queued int
	_ = db.QueryRow(`SELECT count(*) FROM push_outbox`).Scan(&queued)
	if queued < 2 {
		t.Fatalf("expected >= 2 queued pushes (moderated user + reporter), got %d", queued)
	}

	// amy 提出申訴並由 admin overturn：應還原 violation_level 回 0 且從存證還原被重設的顯示名稱與自介
	var modLogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs ORDER BY id DESC LIMIT 1`).Scan(&modLogID)
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", amy, map[string]any{"log_id": modLogID, "reason": "請複核"}); code != 201 {
		t.Fatalf("submit appeal for overturn test: %d", code)
	}
	runAdmin("overturn", "1", "查無違規，撤銷處置")
	var restoredName, restoredBio string
	var restoredLevel int
	_ = db.QueryRow(`SELECT display_name, bio, violation_level FROM users WHERE handle = 'adm_amy'`).Scan(&restoredName, &restoredBio, &restoredLevel)
	if restoredName != "違規舊名" || restoredBio != "違規舊自介" || restoredLevel != 0 {
		t.Fatalf("overturn failed to restore profile/level: name=%q bio=%q level=%d", restoredName, restoredBio, restoredLevel)
	}

	// 只累計最近 12 個月內的違規：366 天前的舊違規不計入，auto 應依序由 warn 進到 mute_1d
	oldAt := time.Now().UTC().Add(-366 * 24 * time.Hour).Format(time.RFC3339)
	amyID := userID(t, srv, amy)
	if _, err := db.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, board_name, rule, action, summary, created_at) VALUES ('2025-0001', ?, '閒聊', '規則 3', 'mute_30d', '超過一年舊紀錄', ?)`, amyID, oldAt); err != nil {
		t.Fatalf("insert old moderation_log: %v", err)
	}
	if out := runAdmin("action", "adm_amy", "規則 1", "auto", "首次洗版"); !strings.Contains(out, "警告") {
		t.Fatalf("expected auto after expired record to warn, got: %s", out)
	}
	if out := runAdmin("action", "adm_amy", "規則 1", "auto", "再次洗版"); !strings.Contains(out, "禁言 1 天") {
		t.Fatalf("expected second auto within 12m to mute_1d, got: %s", out)
	}
	if out := runAdmin("action", "adm_amy", "規則 6", "auto", "蓄意冒充"); !strings.Contains(out, "禁言 30 天") {
		t.Fatalf("expected Rule 4-9 auto to jump to mute_30d, got: %s", out)
	}
	if out := runAdmin("action", "adm_amy", "規則 3", "auto", "30 天後 12 個月內再犯"); !strings.Contains(out, "禁言 90 天") {
		t.Fatalf("expected auto after mute_30d to advance to mute_90d, got: %s", out)
	}
	_, _ = signUp(t, srv, "adm_dog")
	if out := runAdmin("action", "adm_dog", "規則 10", "auto", "私密影像初犯測試"); !strings.Contains(out, "永久停權") {
		t.Fatalf("expected Rule 10-15 auto to suspend immediately, got: %s", out)
	}

	// 測試 109 台上 1015 爭議流程（hide / unhide / dispute 預設通知作者，--silent 可靜默）、延長存證與政府調取統計
	var notifsBefore int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ?`, amyID).Scan(&notifsBefore)
	runAdmin("hide", strconv.FormatInt(pid, 10), "名譽爭議暫時隱藏審核")
	_, hidPost := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, nil)
	if hidPost["state"] != "hidden" || hidPost["thread_locked"] != true {
		t.Fatalf("hidden post state wrong: %v", hidPost)
	}
	runAdmin("unhide", strconv.FormatInt(pid, 10))
	runAdmin("dispute", strconv.FormatInt(pid, 10), "本貼文涉及當事人爭議，請讀者自行查證。")
	_, dispPost := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, nil)
	if dispPost["state"] != "active" || dispPost["dispute_note"] != "本貼文涉及當事人爭議，請讀者自行查證。" {
		t.Fatalf("dispute note mismatch: %v", dispPost)
	}
	var notifsAfter int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ?`, amyID).Scan(&notifsAfter)
	if notifsAfter != notifsBefore+3 {
		t.Fatalf("hide/unhide/dispute should notify author (expected +3 notifications, got +%d)", notifsAfter-notifsBefore)
	}
	runAdmin("dispute", strconv.FormatInt(pid, 10), "靜默更新註記", "--silent")
	var notifsAfterSilent int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ?`, amyID).Scan(&notifsAfterSilent)
	if notifsAfterSilent != notifsAfter {
		t.Fatalf("dispute --silent should not notify author, got +%d", notifsAfterSilent-notifsAfter)
	}
	runAdmin("dispute", strconv.FormatInt(pid, 10), "")

	// 手動建檢警 180 天存證並延長 90 天、登記機關調取與查詢帳號狀態
	runAdmin("hold", "user", strconv.FormatInt(userID(t, srv, ben), 10), "檢警公文字號 123")
	var lastHoldID int64
	var expBefore string
	_ = db.QueryRow(`SELECT id, expires_at FROM legal_holds ORDER BY id DESC LIMIT 1`).Scan(&lastHoldID, &expBefore)
	runAdmin("extend-hold", strconv.FormatInt(lastHoldID, 10), "90")
	var expAfter string
	_ = db.QueryRow(`SELECT expires_at FROM legal_holds WHERE id = ?`, lastHoldID).Scan(&expAfter)
	if expAfter <= expBefore {
		t.Fatalf("extend-hold did not extend expires_at: before=%s after=%s", expBefore, expAfter)
	}
	runAdmin("gov-request", "台北地檢署", "北檢字第123號", "帳號註冊時間", "已提供", "--disclosed")
	if out := runAdmin("gov-stats"); !strings.Contains(out, "disclosed_count = 1") {
		t.Fatalf("gov-stats unexpected: %s", out)
	}
	if out := runAdmin("user", "adm_amy"); !strings.Contains(out, "violation_level") {
		t.Fatalf("admin user output unexpected: %s", out)
	}

	// 驗證 remove_notice 不計違規次數，且兩筆禁言中只撤銷其中一筆時，保留另一筆尚在期限內的禁言
	_, pNotice := request(t, "POST", srv.URL+"/api/forum/posts", ben, map[string]any{"board_id": 3, "title": "無心誤觸貼文"})
	pNoticeID := int64(pNotice["id"].(float64))
	runAdmin("action", "adm_ben", "規則 7", "remove_notice", "分享自身作品疏忽未標明身分，僅移除不記違規", "--post", strconv.FormatInt(pNoticeID, 10))
	var benLevel int
	_ = db.QueryRow(`SELECT violation_level FROM users WHERE handle = 'adm_ben'`).Scan(&benLevel)
	if benLevel != 0 {
		t.Fatalf("remove_notice should not increment violation_level, got %d", benLevel)
	}
	// 驗證同一貼文有多人檢舉時，處置會一次結案並通知所有檢舉人
	cat, _ := signUp(t, srv, "adm_cat")
	_, pMulti := request(t, "POST", srv.URL+"/api/forum/posts", ben, map[string]any{"board_id": 3, "title": "多人檢舉測試文"})
	pMultiID := int64(pMulti["id"].(float64))
	if code, _ := request(t, "POST", srv.URL+"/api/reports", amy, map[string]any{"kind": "post", "id": pMultiID, "reason": "spam"}); code != 204 {
		t.Fatalf("amy report multi: %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/reports", cat, map[string]any{"kind": "post", "id": pMultiID, "reason": "spam"}); code != 204 {
		t.Fatalf("cat report multi: %d", code)
	}
	var firstMultiRepID int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE kind = 'post' AND target_id = ? ORDER BY id LIMIT 1`, pMultiID).Scan(&firstMultiRepID)
	runAdmin("action", "adm_ben", "規則 1", "remove_post", "多人檢舉洗版移除", "--post", strconv.FormatInt(pMultiID, 10), "--report", strconv.FormatInt(firstMultiRepID, 10))
	var openMultiReps, catReportNotifs int
	_ = db.QueryRow(`SELECT count(*) FROM reports WHERE kind = 'post' AND target_id = ? AND resolved_at IS NULL`, pMultiID).Scan(&openMultiReps)
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'report' AND post_id = ?`, userID(t, srv, cat), pMultiID).Scan(&catReportNotifs)
	if openMultiReps != 0 || catReportNotifs != 1 {
		t.Fatalf("multi-report action should resolve all and notify second reporter: open=%d catNotifs=%d", openMultiReps, catReportNotifs)
	}
	runAdmin("action", "adm_ben", "規則 3", "mute_7d", "第一筆禁言")
	runAdmin("action", "adm_ben", "規則 4", "mute_30d", "第二筆禁言")
	var mute30LogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE target_user_id = ? AND action = 'mute_30d' ORDER BY id DESC LIMIT 1`, userID(t, srv, ben)).Scan(&mute30LogID)
	if code, ap := request(t, "POST", srv.URL+"/api/appeals", ben, map[string]any{"log_id": mute30LogID, "reason": "僅就第二筆申訴"}); code != 201 {
		t.Fatalf("submit appeal for mute_30d: %d", code)
	} else {
		runAdmin("overturn", strconv.FormatInt(int64(ap["id"].(float64)), 10), "撤銷第二筆，保留第一筆 7 天禁言")
	}
	var benMuted sql.NullString
	_ = db.QueryRow(`SELECT muted_until FROM users WHERE handle = 'adm_ben'`).Scan(&benMuted)
	if !benMuted.Valid || benMuted.String <= now() {
		t.Fatalf("overturning second mute should preserve earlier active 7d mute, got %v", benMuted)
	}

	// 呼叫 flushPushOnce 驗證 APNs 真實送出
	s := &server{db: db, apns: newAPNs()}
	s.flushPushOnce()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && apnsHits.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	if apnsHits.Load() < 2 {
		t.Fatalf("expected >= 2 APNs deliveries from push_outbox, got %d", apnsHits.Load())
	}
}

func TestLikedListAndSaveReplies(t *testing.T) {
	srv, _ := testServer(t, loose)
	amy, _ := signUp(t, srv, "like_amy")
	ben, _ := signUp(t, srv, "like_ben")

	// 訪客無法讀私人愛心清單
	if code, _ := request(t, "GET", srv.URL+"/api/forum/liked", "", nil); code != 401 {
		t.Fatalf("guest liked list: want 401, got %d", code)
	}

	_, p1 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "第一篇主文"})
	p1ID := int64(p1["id"].(float64))
	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "第二篇主文"})
	p2ID := int64(p2["id"].(float64))
	_, r1 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p1ID), amy, map[string]any{"text": "值得收藏的留言"})
	r1ID := int64(r1["id"].(float64))

	// ben 依序對 p2、r1、p1 按愛心：清單應依最近按愛心排序為 [p1, r1, p2]，且 r1 帶原貼文主句
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, p2ID), ben, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, r1ID), ben, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, p1ID), ben, nil)

	code, liked := request(t, "GET", srv.URL+"/api/forum/liked", ben, nil)
	if code != 200 {
		t.Fatalf("get liked: %d", code)
	}
	posts := liked["posts"].([]any)
	if len(posts) != 3 {
		t.Fatalf("liked count: want 3, got %d", len(posts))
	}
	gotIDs := []int64{
		int64(posts[0].(map[string]any)["id"].(float64)),
		int64(posts[1].(map[string]any)["id"].(float64)),
		int64(posts[2].(map[string]any)["id"].(float64)),
	}
	if gotIDs[0] != p1ID || gotIDs[1] != r1ID || gotIDs[2] != p2ID {
		t.Fatalf("liked order: want [%d %d %d], got %v", p1ID, r1ID, p2ID, gotIDs)
	}
	if posts[1].(map[string]any)["root_title"] != "第一篇主文" {
		t.Fatalf("liked reply missing root_title: %v", posts[1])
	}

	// amy 看不到 ben 的愛心（amy 自己清單應為空）
	_, amyLiked := request(t, "GET", srv.URL+"/api/forum/liked", amy, nil)
	if len(amyLiked["posts"].([]any)) != 0 {
		t.Fatalf("amy saw ben's likes: %v", amyLiked)
	}

	// ben 收回 p1 愛心後應從清單移除
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, p1ID), ben, nil)
	_, liked = request(t, "GET", srv.URL+"/api/forum/liked", ben, nil)
	if len(liked["posts"].([]any)) != 2 {
		t.Fatalf("after unlike want 2, got %d", len(liked["posts"].([]any)))
	}

	// ben 可以儲存留言與主貼文，且已儲存清單包含原貼文主句
	if code, _ := request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/save", srv.URL, r1ID), ben, nil); code != 204 {
		t.Fatalf("save reply: want 204, got %d", code)
	}
	if code, _ := request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/save", srv.URL, p2ID), ben, nil); code != 204 {
		t.Fatalf("save post: want 204, got %d", code)
	}
	_, saved := request(t, "GET", srv.URL+"/api/forum/saved", ben, nil)
	savedPosts := saved["posts"].([]any)
	if len(savedPosts) != 2 {
		t.Fatalf("saved count: want 2, got %d", len(savedPosts))
	}
	if int64(savedPosts[0].(map[string]any)["id"].(float64)) != p2ID ||
		int64(savedPosts[1].(map[string]any)["id"].(float64)) != r1ID ||
		savedPosts[1].(map[string]any)["root_title"] != "第一篇主文" {
		t.Fatalf("saved items unexpected: %v", savedPosts)
	}

	// 刪掉 r1 後，它應從愛心清單隱藏
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r1ID), amy, nil)
	_, liked = request(t, "GET", srv.URL+"/api/forum/liked", ben, nil)
	if len(liked["posts"].([]any)) != 1 || int64(liked["posts"].([]any)[0].(map[string]any)["id"].(float64)) != p2ID {
		t.Fatalf("deleted reply should disappear from liked list: %v", liked)
	}
}

func TestPassportUnderageAndAgeBoundary(t *testing.T) {
	srv, db := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	nowTaipei := time.Now().In(loc)

	// 12 歲（未滿 13 歲）必拒收並記為 underage
	born12 := nowTaipei.AddDate(-12, 0, -1).Format("060102")
	dg1, sod := fakePassportBorn(t, root, rootKey, "G123456789", born12, time.Now().AddDate(5, 0, 0))
	code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 422 || out["error"] != "未滿 13 歲無法建立台社帳號。" {
		t.Fatalf("underage 12: want 422 underage, got %d %v", code, out)
	}
	var lastResult string
	_ = db.QueryRow(`SELECT result FROM passport_attempts ORDER BY rowid DESC LIMIT 1`).Scan(&lastResult)
	if lastResult != "underage" {
		t.Fatalf("underage attempt result: want underage, got %q", lastResult)
	}

	// 剛好滿 13 歲未勾法定代理人同意須擋下（400），勾選後放行並寫入 guardian_consented = 1
	born13 := nowTaipei.AddDate(-13, 0, 0).Format("060102")
	dg1Minor, sodMinor := fakePassportBorn(t, root, rootKey, "H123456789", born13, time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Minor, "sod": sodMinor, "accepted_terms": true}); code != 400 {
		t.Fatalf("minor without guardian consent: want 400, got %d %v", code, out)
	}
	_ = db.QueryRow(`SELECT result FROM passport_attempts ORDER BY rowid DESC LIMIT 1`).Scan(&lastResult)
	if lastResult != "minor_no_guardian" {
		t.Fatalf("minor_no_guardian attempt: got %q", lastResult)
	}
	codeMinor, outMinor := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Minor, "sod": sodMinor, "accepted_terms": true, "guardian_consent": true})
	if codeMinor != 200 || outMinor["ticket"] == "" {
		t.Fatalf("minor with guardian consent: want 200 ticket, got %d %v", codeMinor, outMinor)
	}
	if code, out := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": outMinor["ticket"], "handle": "minor_ok", "accepted_terms": true}); code != 201 {
		t.Fatalf("minor signup: want 201, got %d %v", code, out)
	}
	var guardianFlag int
	_ = db.QueryRow(`SELECT guardian_consented FROM users WHERE handle = 'minor_ok'`).Scan(&guardianFlag)
	if guardianFlag != 1 {
		t.Fatalf("minor signup must record guardian_consented = 1, got %d", guardianFlag)
	}

	// 1968 年出生（兩位數年分 68，大於今年）成人不需 guardian_consent 也必須正確判成 1968 年放行
	dg1Adult, sodAdult := fakePassportBorn(t, root, rootKey, "J123456789", "680520", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Adult, "sod": sodAdult, "accepted_terms": true}); code != 200 || out["ticket"] == "" {
		t.Fatalf("birth 680520: want 200 ticket, got %d %v", code, out)
	}
}

func TestSweep180DayPurgeAndSuspendedExport(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, amyRec := signUp(t, srv, "swp_amy")
	ben, _ := signUp(t, srv, "swp_ben")
	amyID := userID(t, srv, amy)

	// amy 上傳兩張圖並發文、編輯，一篇下架滿 180 天無存證、另一篇下架滿 180 天但有進行中申訴
	_, pic1 := upload(t, srv, amy, coloredPNG(t, color.RGBA{40, 80, 120, 255}))
	pic1Name := pic1["name"].(string)
	_, p1 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "到期應抹除主文", "text": "敏感原文", "photos": []string{pic1Name}})
	p1ID := int64(p1["id"].(float64))
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, p1ID), ben, nil)
	request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, p1ID), amy, map[string]any{"title": "修改後主文", "text": "修改後原文"})

	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "待申訴保留主文", "text": "待申訴原文"})
	p2ID := int64(p2["id"].(float64))
	_, pKeep := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "正常主文"})

	// 檢舉 p1 並把 legal_holds 設成已過期；p2 建 pending 申訴；停權 amy 測試匯出個人資料
	resLog, _ := db.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, target_post_id, board_name, rule, action, summary, created_at) VALUES ('2026-0701', ?, ?, '閒聊', '規則 2', 'remove_post', '測試下架', ?)`, amyID, p2ID, now())
	logID2, _ := resLog.LastInsertId()
	resSusp, _ := db.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, board_name, rule, action, summary, created_at) VALUES ('2026-0702', ?, '閒聊', '規則 6', 'suspend', '永久停權測試', ?)`, amyID, now())
	suspLogID, _ := resSusp.LastInsertId()
	_, _ = db.Exec(`UPDATE users SET display_name = '舊名字', bio = '舊自介', suspended_at = ?, suspend_rule = '規則 6', suspend_reason = '永久停權測試', suspend_log_id = ? WHERE id = ?`, now(), suspLogID, amyID)
	_, _ = db.Exec(`DELETE FROM sessions WHERE user_id = ?`, amyID)

	// 永久停權帳號應可透過 appealToken 呼叫 GET /api/me/export 匯出個人資料
	code, suspOut := login(t, srv, "swp_amy", amyRec)
	if code != 403 || suspOut["code"] != "suspended" {
		t.Fatalf("suspended login: %d %v", code, suspOut)
	}
	appealTok := suspOut["suspended"].(map[string]any)["token"].(string)
	code, exp := request(t, "GET", srv.URL+"/api/me/export", appealTok, nil)
	if code != 200 || exp["account"].(map[string]any)["handle"] != "swp_amy" || len(exp["posts"].([]any)) != 3 {
		t.Fatalf("suspended export failed: %d %v", code, exp)
	}

	// 將 p1、p2 設為 185 天前下架，且給 p2 加上 pending 申訴；執行 sweepOnce
	old := time.Now().UTC().Add(-185 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE forum_posts SET removed_at = ? WHERE id = ?`, old, p1ID)
	_, _ = db.Exec(`UPDATE media SET created_at = ? WHERE name = ?`, old, pic1Name)
	_, _ = db.Exec(`UPDATE forum_posts SET removed_at = ?, removed_log_id = ? WHERE id = ?`, old, logID2, p2ID)
	_, _ = db.Exec(`INSERT INTO appeals (log_id, user_id, reason, status, created_at) VALUES (?, ?, '審核中', 'pending', ?)`, logID2, amyID, now())

	s := &server{db: db, caps: loose}
	s.sweepOnce()

	// p1 超過 180 天且無凍結／申訴 -> 原文、編輯史、圖片均已抹除
	var t1, body1 string
	var edits1 int
	_ = db.QueryRow(`SELECT title, text FROM forum_posts WHERE id = ?`, p1ID).Scan(&t1, &body1)
	_ = db.QueryRow(`SELECT count(*) FROM forum_edits WHERE post_id = ?`, p1ID).Scan(&edits1)
	if t1 != "" || body1 != "" || edits1 != 0 {
		t.Fatalf("p1 was not purged after 180d: title=%q text=%q edits=%d", t1, body1, edits1)
	}
	if _, err := os.Stat(filepath.Join(mediaDir(), pic1Name)); !os.IsNotExist(err) {
		t.Fatalf("p1 unheld media file should be removed after 180d")
	}
	// p2 有 pending 申訴 -> 不可抹除
	var t2 string
	_ = db.QueryRow(`SELECT title FROM forum_posts WHERE id = ?`, p2ID).Scan(&t2)
	if t2 != "待申訴保留主文" {
		t.Fatalf("p2 with pending appeal should not be purged: %q", t2)
	}

	// 結案申訴並將 amy 停權時間推回 185 天前 -> sweepOnce 應清空其公開檔案與剩餘貼文原文，但保留帳號墓碑與 dedup_key
	_, _ = db.Exec(`UPDATE appeals SET status = 'upheld' WHERE log_id = ?`, logID2)
	_, _ = db.Exec(`UPDATE users SET suspended_at = ? WHERE id = ?`, old, amyID)
	s.sweepOnce()

	var dname, bio, keepTitle string
	var dedup []byte
	_ = db.QueryRow(`SELECT display_name, bio, dedup_key FROM users WHERE id = ?`, amyID).Scan(&dname, &bio, &dedup)
	_ = db.QueryRow(`SELECT title FROM forum_posts WHERE id = ?`, int64(pKeep["id"].(float64))).Scan(&keepTitle)
	if dname != "" || bio != "" || keepTitle != "" || len(dedup) == 0 {
		t.Fatalf("suspended 180d purge mismatch: name=%q bio=%q post=%q dedupLen=%d", dname, bio, keepTitle, len(dedup))
	}
}

func TestSecurityGuardsEditsHeldMediaPNGAndMentions(t *testing.T) {
	c := loose
	c.editsPerHour = 3
	srv, db := testServer(t, c)
	amy, amyRec := signUp(t, srv, "sec_amy")
	ben, _ := signUp(t, srv, "sec_ben")

	// randomCode 絕不產生純數字短碼
	for range 200 {
		rc := randomCode()
		if _, err := strconv.ParseInt(rc, 10, 64); err == nil {
			t.Fatalf("randomCode returned pure integer: %q", rc)
		}
	}

	// 網址裡的 @user 不得被抽出為提及
	if ms := extractMentions("看 https://medium.com/@sec_ben/post 與 @sec_amy"); len(ms) != 1 || ms[0] != "sec_amy" {
		t.Fatalf("extractMentions leaked URL @handle: %v", ms)
	}

	// PNG metadata（tEXt）剝除與受損 PNG 拒收
	basePNG := coloredPNG(t, color.RGBA{20, 100, 180, 255})
	textData := []byte("Comment\x00GPS:25.03,121.56")
	tEXt := make([]byte, 12+len(textData))
	tEXt[3] = byte(len(textData))
	copy(tEXt[4:8], "tEXt")
	copy(tEXt[8:8+len(textData)], textData)
	idatIdx := bytes.Index(basePNG, []byte("IDAT")) - 4
	withText := append(append(bytes.Clone(basePNG[:idatIdx]), tEXt...), basePNG[idatIdx:]...)
	strippedPNG, ok := stripPNGMetadata(withText)
	if !ok || bytes.Contains(strippedPNG, []byte("GPS:25.03")) {
		t.Fatalf("PNG metadata was not stripped cleanly")
	}
	if _, format, err := image.DecodeConfig(bytes.NewReader(strippedPNG)); err != nil || format != "png" {
		t.Fatalf("stripped PNG invalid: %v %q", err, format)
	}

	// 凍結中存證圖片不得被重新附到新貼文或設為大頭貼
	_, pic := upload(t, srv, amy, basePNG)
	picName := pic["name"].(string)
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "存證貼文", "photos": []string{picName}})
	pid := int64(p["id"].(float64))
	request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pid, "reason": "privacy"})
	// 貼文遭檢舉進入存證後，作者編輯文字並保留原附圖必須成功（不該因為存證標記擋住原本附圖）
	if code, _ := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, map[string]any{"title": "存證貼文改標題", "photos": []string{picName}}); code != 200 {
		t.Fatalf("editing reported post keeping its own held photo: want 200, got %d", code)
	}
	request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), amy, nil)
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "偷重用存證圖", "photos": []string{picName}}); code != 400 {
		t.Fatalf("re-attaching held media: want 400, got %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/me/avatar", amy, map[string]string{"name": picName}); code != 400 {
		t.Fatalf("setting held media as avatar: want 400, got %d", code)
	}
	// 訪客透過純數字 ID 查已刪除孤兒貼文的 /replies 必須回 404 防列舉
	if code, _ := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, pid), "", nil); code != 404 {
		t.Fatalf("guest numeric deleted orphan replies: want 404, got %d", code)
	}

	// 編輯節流（3 次／小時，前文已用 1 次）＋鎖定討論串禁止編輯與按愛心
	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "主文二"})
	p2ID := int64(p2["id"].(float64))
	_, r1 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p2ID), ben, map[string]any{"text": "正常留言"})
	r1ID := int64(r1["id"].(float64))
	r1Code := r1["code"].(string)
	if code, _ := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, p2ID), amy, map[string]any{"title": "編輯 1"}); code != 200 {
		t.Fatalf("edit 1: %d", code)
	}
	if code, _ := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, p2ID), amy, map[string]any{"title": "編輯 2"}); code != 200 {
		t.Fatalf("edit 2: %d", code)
	}
	if code, _ := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, p2ID), amy, map[string]any{"title": "編輯 3 應被擋"}); code != 429 {
		t.Fatalf("edit 3 throttle: want 429, got %d", code)
	}
	// wrong_board 檢舉不建 legal_holds；主文因發錯主題版下架後，正常留言頁須顯示發錯版鎖定提示且禁止編輯
	if code, _ := request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": p2ID, "reason": "wrong_board"}); code != 204 {
		t.Fatalf("wrong_board report: %d", code)
	}
	var wbHolds int
	_ = db.QueryRow(`SELECT count(*) FROM legal_holds WHERE target_id = ?`, p2ID).Scan(&wbHolds)
	if wbHolds != 0 {
		t.Fatalf("wrong_board report should not create legal_holds, got %d", wbHolds)
	}
	_, _ = db.Exec(`UPDATE forum_posts SET removed_at = ?, removed_rule = '發錯主題版' WHERE id = ?`, now(), p2ID)
	if code, _ := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r1ID), ben, map[string]any{"text": "偷改鎖定串留言"}); code != 403 {
		t.Fatalf("editing reply under removed root: want 403, got %d", code)
	}
	if code, _ := request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, r1ID), amy, nil); code != 403 {
		t.Fatalf("liking reply under locked root: want 403, got %d", code)
	}
	res := get(t, srv.URL+"/p/"+r1Code, "")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "這串討論因主貼文發錯主題版已鎖定") || strings.Contains(string(body), "違反社群規範") {
		t.Fatalf("active reply under wrong_board root showed wrong lock banner: %s", body)
	}

	// confirmed() 通行密鑰驗證、rotateRecovery、logout-others
	uid := []byte(strconv.FormatInt(userID(t, srv, amy), 10))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("sec_confirm_cred1")
	regCh := challengeFrom(t, srv.URL+"/api/me/passkeys/options", amy, map[string]string{"recovery": amyRec})
	if code, _ := request(t, "POST", srv.URL+"/api/me/passkeys", amy, map[string]any{
		"id": credID, "client_data": clientData("webauthn.create", regCh, "https://taishe.tw"), "attestation": attestation(key, credID, authHead("taishe.tw", 0x5d)), "label": "iPhone",
	}); code != 204 {
		t.Fatalf("register passkey for confirm test: %d", code)
	}
	confCh := challengeFrom(t, srv.URL+"/api/me/confirm", amy, nil)
	code, rot := request(t, "POST", srv.URL+"/api/me/recovery", amy, assertion(key, credID, uid, confCh, "https://taishe.tw", "taishe.tw", 0x1d))
	if code != 200 || rot["recovery"] == "" || rot["recovery"] == amyRec {
		t.Fatalf("rotateRecovery via passkey confirm: %d %v", code, rot)
	}
	// 驗證 logout-others 只登出別的 session
	loginCh := challengeFrom(t, srv.URL+"/api/login/passkey/options", "", nil)
	_, in2 := request(t, "POST", srv.URL+"/api/login/passkey", "", assertion(key, credID, uid, loginCh, "https://taishe.tw", "taishe.tw", 0x1d))
	tok2 := in2["token"].(string)
	if code, _ := request(t, "POST", srv.URL+"/api/me/logout-others", tok2, map[string]string{"device": ""}); code != 204 {
		t.Fatalf("logout-others: %d", code)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/me", amy, nil); code != 401 {
		t.Fatalf("other session should be logged out: %d", code)
	}
	if code, _ := request(t, "GET", srv.URL+"/api/me", tok2, nil); code != 200 {
		t.Fatalf("current session should stay valid: %d", code)
	}

	// 驗證 S3 presigned link 簽章格式（含 GET 與 HEAD 分開簽名）與 APNs AES-GCM 解密往返
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-key")
	b := &bucket{region: "ap-east-2", endpoint: "https://taishe-media.s3.ap-east-2.amazonaws.com"}
	signedGet, err := b.link(http.MethodGet, "0123456789abcdef0123456789abcdef.jpg", 5*time.Minute)
	if err != nil || !strings.Contains(signedGet, "X-Amz-Signature=") || !strings.Contains(signedGet, "/media/0123456789abcdef0123456789abcdef.jpg?") {
		t.Fatalf("s3 GET presign failed: %v %q", err, signedGet)
	}
	signedHead, err := b.link(http.MethodHead, "0123456789abcdef0123456789abcdef.jpg", 5*time.Minute)
	if err != nil || !strings.Contains(signedHead, "X-Amz-Signature=") || signedHead == signedGet {
		t.Fatalf("s3 HEAD presign failed or reused GET signature: %v %q", err, signedHead)
	}
	type apnsReq struct {
		topic string
		body  []byte
	}
	apnsReqs := make(chan apnsReq, 2)
	apnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(200)
		apnsReqs <- apnsReq{topic: r.Header.Get("Apns-Topic"), body: body}
	}))
	defer apnsSrv.Close()
	apnsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	derKey, _ := x509.MarshalPKCS8PrivateKey(apnsKey)
	t.Setenv("TAISHE_APNS_KEY", base64.StdEncoding.EncodeToString(derKey))
	t.Setenv("TAISHE_APNS_KEY_ID", "KEY123")
	t.Setenv("TAISHE_APNS", apnsSrv.URL)
	t.Setenv("TAISHE_APNS_SANDBOX", apnsSrv.URL)
	devKey := bytes.Repeat([]byte{9}, 32)
	s := &server{db: db, apns: newAPNs()}
	uid2 := userID(t, srv, tok2)
	s.notifyDevices([]pushDevice{{token: strings.Repeat("cc", 32), sandbox: true, key: devKey}}, uid2, notice{Title: "測試推播", Body: "加密內文", To: map[string]any{"tab": "profile"}})
	var got apnsReq
	select {
	case got = <-apnsReqs:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for APNs payload")
	}
	if got.topic != "tw.taishe.beta" {
		t.Fatalf("sandbox APNs topic = %q, want tw.taishe.beta", got.topic)
	}
	var env struct {
		P []byte `json:"p"`
	}
	if err := json.Unmarshal(got.body, &env); err != nil || len(env.P) < 28 {
		t.Fatalf("bad APNs envelope: %v", err)
	}
	blk, _ := aes.NewCipher(devKey)
	gcm, _ := cipher.NewGCM(blk)
	plain, err := gcm.Open(nil, env.P[:gcm.NonceSize()], env.P[gcm.NonceSize():], nil)
	if err != nil || !strings.Contains(string(plain), "加密內文") {
		t.Fatalf("APNs decrypt failed: %v %q", err, plain)
	}
	s.notifyDevices([]pushDevice{{token: strings.Repeat("dd", 32), sandbox: false, key: devKey}}, uid2, notice{Title: "正式推播", Body: "正式內文", To: map[string]any{"tab": "profile"}})
	select {
	case got = <-apnsReqs:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live APNs payload")
	}
	if got.topic != "tw.taishe.app" {
		t.Fatalf("live APNs topic = %q, want tw.taishe.app", got.topic)
	}
}

func TestPlatformResetHandle(t *testing.T) {
	_, _, cscaPath := sharedCSCA(t)
	verifyKey := bytes.Repeat([]byte{7}, 32)
	t.Setenv("TAISHE_CSCA", cscaPath)
	t.Setenv("TAISHE_VERIFY_KEY", hex.EncodeToString(verifyKey))
	t.Setenv("TAISHE_MEDIA", t.TempDir())
	dbPath := filepath.Join(t.TempDir(), "reset_handle.db")
	db := openDB(dbPath)
	t.Cleanup(func() { db.Close() })
	srv := httptest.NewServer(routes(t.Context(), db, loose, newLocalVerifier(verifyKey), newStaticRevokedStore()))
	t.Cleanup(srv.Close)

	// 建立假冒帳號與另一正常帳號
	tokA, recA := signUp(t, srv, "fake_official")
	tokB, _ := signUp(t, srv, "other_user")

	// 平常一般使用者絕不能自行修改帳號名稱
	if code, _ := request(t, "PUT", srv.URL+"/api/me/handle", tokA, map[string]any{"handle": "my_new_name"}); code != 403 {
		t.Fatalf("normal user reset handle should be 403, got %d", code)
	}

	runAdmin := func(args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		if err := runAdminDB(db, args, &buf); err != nil {
			t.Fatalf("admin %v failed: %v\n%s", args, err, buf.String())
		}
		return buf.String()
	}

	// 1. 平台發起蓄意假冒處置（禁言 30 天並收回原帳號名稱）
	out := runAdmin("action", "fake_official", "規則 2", "mute_30d", "蓄意冒充官方帳號名稱", "--reset-handle")
	if !strings.Contains(out, "原帳號 @fake_official 已封存") {
		t.Fatalf("unexpected admin output: %s", out)
	}

	// 既有登入工作階段不受影響，且 /api/me 顯示 handle_reset_required=true 與系統暫時帳號
	code, me := request(t, "GET", srv.URL+"/api/me", tokA, nil)
	if code != 200 || me["handle_reset_required"] != true || !strings.HasPrefix(me["handle"].(string), "r_") {
		t.Fatalf("me after reset-handle unexpected: %d %v", code, me)
	}

	// 尚未重新設定帳號前，不能發文，也不能用原本被封存的違規名或別人的名字
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", tokA, map[string]any{"board_id": 3, "title": "測試"}); code != 403 {
		t.Fatalf("post before resetting handle should be 403, got %d", code)
	}
	if code, _ := request(t, "PUT", srv.URL+"/api/me/handle", tokA, map[string]any{"handle": "fake_official"}); code != 409 {
		t.Fatalf("reusing tombstoned handle should be 409, got %d", code)
	}
	if code, _ := request(t, "PUT", srv.URL+"/api/me/handle", tokA, map[string]any{"handle": "other_user"}); code != 409 {
		t.Fatalf("taking other user handle should be 409, got %d", code)
	}

	// 即使登出後以「被收回前的舊帳號名 + 備用碼」登入仍完全不受影響
	code, loginResp := request(t, "POST", srv.URL+"/api/login", "", map[string]any{"handle": "fake_official", "recovery": recA})
	if code != 200 {
		t.Fatalf("recovery login with old handle before rename failed: %d %v", code, loginResp)
	}
	tokA = loginResp["token"].(string)
	recA = loginResp["recovery"].(string)

	// 禁言 30 天期間仍可於 App 內重新設定新帳號，改完後再度鎖定不可二次修改，且舊登入狀態維持有效
	code, renamed := request(t, "PUT", srv.URL+"/api/me/handle", tokA, map[string]any{"handle": "clean_member"})
	if code != 200 || renamed["handle"] != "clean_member" || renamed["handle_reset_required"] != nil {
		t.Fatalf("reset handle failed: %d %v", code, renamed)
	}
	if code, _ := request(t, "PUT", srv.URL+"/api/me/handle", tokA, map[string]any{"handle": "another_try"}); code != 403 {
		t.Fatalf("second handle change should be 403, got %d", code)
	}
	// 既有 token 持續有效且顯示新帳號名
	if code, me2 := request(t, "GET", srv.URL+"/api/me", tokA, nil); code != 200 || me2["handle"] != "clean_member" {
		t.Fatalf("session after handle reset broken: %d %v", code, me2)
	}
	// 被收回的原名已被封存，連他自己完成改名後也不再用舊名登入備用碼
	if code, _ := request(t, "POST", srv.URL+"/api/login", "", map[string]any{"handle": "fake_official", "recovery": recA}); code != 401 {
		t.Fatalf("old handle should no longer work for login after rename: %d", code)
	}

	// 2. 平台發起單純無惡意撞名收回（reset_handle，不記違規點數）並測申訴撤銷還原原帳號
	runAdmin("action", "other_user", "規則 2", "reset_handle", "帳號名稱與既有機構過於相近")
	var otherLevel int
	_ = db.QueryRow(`SELECT violation_level FROM users WHERE handle LIKE 'r_%'`).Scan(&otherLevel)
	if otherLevel != 0 {
		t.Fatalf("standalone reset_handle should not add violation_level, got %d", otherLevel)
	}
	var resetLogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE action = 'reset_handle' ORDER BY id DESC LIMIT 1`).Scan(&resetLogID)
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", tokB, map[string]any{"log_id": resetLogID, "reason": "這是本人原本常用暱稱"}); code != 201 {
		t.Fatalf("submit appeal for reset_handle failed: %d", code)
	}
	var appealID int64
	_ = db.QueryRow(`SELECT id FROM appeals WHERE log_id = ?`, resetLogID).Scan(&appealID)
	runAdmin("overturn", strconv.FormatInt(appealID, 10), "經核對非假冒，撤銷收回並還原原帳號名稱")
	if code, meB := request(t, "GET", srv.URL+"/api/me", tokB, nil); code != 200 || meB["handle"] != "other_user" || meB["handle_reset_required"] != nil {
		t.Fatalf("overturn failed to restore original handle: %d %v", code, meB)
	}
	var stillBuried int
	_ = db.QueryRow(`SELECT count(*) FROM tombstones WHERE handle = 'other_user'`).Scan(&stillBuried)
	if stillBuried != 0 {
		t.Fatalf("overturn should remove restored handle from tombstones, got %d", stillBuried)
	}
}

func TestUrgentSafetyControlsWriteIPAndFrozenMedia(t *testing.T) {
	var snsMu sync.Mutex
	var snsMsgs []url.Values
	awsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") == "RekognitionService.DetectModerationLabels" {
			_ = json.NewEncoder(w).Encode(map[string]any{"ModerationLabels": []any{}})
			return
		}
		if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			_ = r.ParseForm()
			snsMu.Lock()
			snsMsgs = append(snsMsgs, r.PostForm)
			snsMu.Unlock()
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`<PublishResponse></PublishResponse>`))
			return
		}
		w.WriteHeader(200)
	}))
	defer awsMock.Close()
	t.Setenv("TAISHE_BUCKET", "test-bucket")
	t.Setenv("TAISHE_S3", awsMock.URL)
	t.Setenv("TAISHE_REKOGNITION", awsMock.URL)
	t.Setenv("TAISHE_SNS", awsMock.URL)
	t.Setenv("TAISHE_ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:taishe-alarm")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	srv, db := testServer(t, loose)
	bad, _ := signUp(t, srv, "urg_bad")
	r1, _ := signUp(t, srv, "urg_r1")
	r2, _ := signUp(t, srv, "urg_r2")
	r3, _ := signUp(t, srv, "urg_r3")
	r4, _ := signUp(t, srv, "urg_r4")

	// 替 bad 登記推播裝置
	devTok := strings.Repeat("cc", 32)
	request(t, "PUT", srv.URL+"/api/me/devices/"+devTok, bad, map[string]any{"sandbox": true, "key": bytes.Repeat([]byte{2}, 32)})

	// 1. 寫入與傳圖記錄 write_ips；閱讀與按愛心絕不記錄 write_ips
	pic := coloredPNG(t, color.RGBA{100, 140, 180, 255})
	code, up := upload(t, srv, bad, pic)
	if code != 201 {
		t.Fatalf("upload pic: %d", code)
	}
	photo := up["name"].(string)
	code, post := request(t, "POST", srv.URL+"/api/forum/posts", bad, map[string]any{"board_id": 3, "title": "涉案重大貼文", "text": "敏感原文不可進告警", "photos": []string{photo}})
	if code != 201 {
		t.Fatalf("create post: %d", code)
	}
	pid := int64(post["id"].(float64))
	var ipCountBefore int
	_ = db.QueryRow(`SELECT count(*) FROM write_ips`).Scan(&ipCountBefore)
	if ipCountBefore != 2 {
		t.Fatalf("expected 2 write_ips rows (media + post), got %d", ipCountBefore)
	}
	request(t, "GET", srv.URL+"/api/forum/hot", r1, nil)
	request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), r1, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pid), r1, nil)
	var ipCountAfterRead int
	_ = db.QueryRow(`SELECT count(*) FROM write_ips`).Scan(&ipCountAfterRead)
	if ipCountAfterRead != ipCountBefore {
		t.Fatalf("reads and likes must never write write_ips: before=%d after=%d", ipCountBefore, ipCountAfterRead)
	}

	// 2. 一般檢舉（spam）不凍結 dedup_hex / device_tokens / write_ips；發送節流 SNS 提醒（10 分鐘內第 2 則一般檢舉不重複寄信）
	_, normalPost := request(t, "POST", srv.URL+"/api/forum/posts", bad, map[string]any{"board_id": 3, "title": "一般洗版文"})
	normalPID := int64(normalPost["id"].(float64))
	if code, _ := request(t, "POST", srv.URL+"/api/reports", r1, map[string]any{"kind": "post", "id": normalPID, "reason": "spam"}); code != 204 {
		t.Fatalf("normal report: %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/reports", r2, map[string]any{"kind": "post", "id": normalPID, "reason": "wrong_board"}); code != 204 {
		t.Fatalf("second normal report: %d", code)
	}
	var normalSnap string
	var normalDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE target_id = ? ORDER BY id DESC LIMIT 1`, normalPID).Scan(&normalSnap, &normalDedup)
	if len(normalDedup) != 0 || strings.Contains(normalSnap, "dedup_hex") || strings.Contains(normalSnap, "device_tokens") || strings.Contains(normalSnap, "write_ips") {
		t.Fatalf("normal report must NOT freeze dedup_key/device_tokens/write_ips: dedupLen=%d snap=%s", len(normalDedup), normalSnap)
	}
	deadlineNormal := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineNormal) {
		snsMu.Lock()
		n := len(snsMsgs)
		snsMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)
	snsMu.Lock()
	normalSNSCount := len(snsMsgs)
	snsMu.Unlock()
	if normalSNSCount != 1 {
		t.Fatalf("expected exactly 1 throttled SNS alert for 2 normal reports, got %d", normalSNSCount)
	}

	// 3. 重大安全檢舉（第 1、2 人不自動隱藏；第 3 人自動暫時隱藏審核中並通知作者；第 4 人不重複發通知），且發送不含內文與帳號的 SNS 告警
	if code, _ := request(t, "POST", srv.URL+"/api/reports", r1, map[string]any{"kind": "post", "id": pid, "reason": "intimate-media"}); code != 204 {
		t.Fatalf("urgent report 1: %d", code)
	}
	var urgentSnap string
	var urgentDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE target_id = ? ORDER BY id DESC LIMIT 1`, pid).Scan(&urgentSnap, &urgentDedup)
	if len(urgentDedup) != 32 || strings.Contains(urgentSnap, "dedup_hex") || !strings.Contains(urgentSnap, devTok) || !strings.Contains(urgentSnap, "write_ips") || !strings.Contains(urgentSnap, photo) {
		t.Fatalf("urgent report hold must store 32-byte dedup_key column (not JSON dedup_hex), device_tokens and write_ips: dedupLen=%d snap=%s", len(urgentDedup), urgentSnap)
	}
	_, pAfter1 := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), r2, nil)
	if pAfter1["state"] != "active" {
		t.Fatalf("post should stay active after 1 urgent report, got %v", pAfter1["state"])
	}
	request(t, "POST", srv.URL+"/api/reports", r2, map[string]any{"kind": "post", "id": pid, "reason": "privacy"})
	_, pAfter2 := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), r3, nil)
	if pAfter2["state"] != "active" {
		t.Fatalf("post should stay active after 2 urgent reports, got %v", pAfter2["state"])
	}
	request(t, "POST", srv.URL+"/api/reports", r3, map[string]any{"kind": "post", "id": pid, "reason": "csae"})
	_, pAfter3 := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), r4, nil)
	if pAfter3["state"] != "hidden" || pAfter3["thread_locked"] != true {
		t.Fatalf("post should auto-hide after 3 distinct urgent reports, got state=%v locked=%v", pAfter3["state"], pAfter3["thread_locked"])
	}
	var hideNotifs int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND post_id = ? AND title = '內容暫時隱藏審核中'`, userID(t, srv, bad), pid).Scan(&hideNotifs)
	if hideNotifs != 1 {
		t.Fatalf("expected 1 auto-hide notification to author, got %d", hideNotifs)
	}
	// 等待 1 則一般檢舉＋3 則緊急檢舉 SNS 告警送達並確認主旨為純 ASCII、內文不洩漏原文與帳號
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snsMu.Lock()
		n := len(snsMsgs)
		snsMu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	snsMu.Lock()
	gotSNS := slices.Clone(snsMsgs)
	snsMu.Unlock()
	if len(gotSNS) != 4 {
		t.Fatalf("expected 4 SNS alerts (1 throttled normal + 3 urgent), got %d", len(gotSNS))
	}
	foundAutoHideAlert := false
	for _, form := range gotSNS {
		subj := form.Get("Subject")
		msg := form.Get("Message")
		for _, ch := range subj {
			if ch > 127 {
				t.Fatalf("SNS Subject must be ASCII, got %q", subj)
			}
		}
		if strings.Contains(msg, "敏感原文不可進告警") || strings.Contains(msg, "urg_bad") {
			t.Fatalf("SNS alert leaked post text or handle: %s", msg)
		}
		if strings.Contains(msg, "自動暫時隱藏審核中") {
			foundAutoHideAlert = true
		}
	}
	if !foundAutoHideAlert {
		t.Fatalf("expected 3rd SNS alert to mention auto-hide")
	}

	// 4. serveMedia 漏洞驗證：貼文凍結後作者刪文，作者本人也不能再下載這張已凍結的圖片
	if code, _ := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), bad, nil); code != 204 {
		t.Fatalf("author delete hidden post: %d", code)
	}
	reqMedia, _ := http.NewRequest("GET", srv.URL+"/api/media/"+photo, nil)
	reqMedia.Header.Set("Authorization", "Bearer "+bad)
	respMedia, err := http.DefaultClient.Do(reqMedia)
	if err != nil {
		t.Fatalf("get held media: %v", err)
	}
	respMedia.Body.Close()
	if respMedia.StatusCode != 404 {
		t.Fatalf("author must NOT download held photo after deleting post: want 404, got %d", respMedia.StatusCode)
	}

	// 5. suspend 與 authority hold 必須凍結 dedup_hex / device_tokens / write_ips，且 sweepOnce 滿 7 天自動清除舊 write_ips
	badID := userID(t, srv, bad)
	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"hold", "user", strconv.FormatInt(badID, 10), "法院公文"}, &buf); err != nil {
		t.Fatalf("authority hold failed: %v", err)
	}
	var authHoldSnap string
	var authHoldDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'authority' ORDER BY id DESC LIMIT 1`).Scan(&authHoldSnap, &authHoldDedup)
	if len(authHoldDedup) != 32 || strings.Contains(authHoldSnap, "dedup_hex") || !strings.Contains(authHoldSnap, devTok) || !strings.Contains(authHoldSnap, "write_ips") {
		t.Fatalf("authority hold missing serious evidence: dedupLen=%d snap=%s", len(authHoldDedup), authHoldSnap)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"action", "urg_bad", "規則 10", "suspend", "私密影像永久停權"}, &buf); err != nil {
		t.Fatalf("suspend failed: %v", err)
	}
	var suspSnap string
	var suspDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'moderation' ORDER BY id DESC LIMIT 1`).Scan(&suspSnap, &suspDedup)
	if len(suspDedup) != 32 || strings.Contains(suspSnap, "dedup_hex") || !strings.Contains(suspSnap, devTok) || !strings.Contains(suspSnap, "write_ips") {
		t.Fatalf("suspend hold missing serious evidence captured before deleting devices: dedupLen=%d snap=%s", len(suspDedup), suspSnap)
	}
	var devLeft int
	_ = db.QueryRow(`SELECT count(*) FROM devices WHERE user_id = ?`, badID).Scan(&devLeft)
	if devLeft != 0 {
		t.Fatalf("suspend should still delete live devices, got %d", devLeft)
	}

	// 8 天前的 write_ips 應由 sweepOnce 自動清除，近期的保留
	oldIPAt := time.Now().UTC().Add(-8 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`INSERT INTO write_ips (kind, target_id, user_id, ip, created_at) VALUES ('post', '99999', 1, '198.51.100.1', ?)`, oldIPAt)
	(&server{db: db, caps: defaultCaps}).sweepOnce()
	var oldLeft, recentLeft int
	_ = db.QueryRow(`SELECT count(*) FROM write_ips WHERE target_id = '99999'`).Scan(&oldLeft)
	_ = db.QueryRow(`SELECT count(*) FROM write_ips WHERE target_id != '99999'`).Scan(&recentLeft)
	if oldLeft != 0 || recentLeft == 0 {
		t.Fatalf("sweepOnce should purge 8d write_ips and keep recent: old=%d recent=%d", oldLeft, recentLeft)
	}
}

func TestTermsAndPrivacyHardening(t *testing.T) {
	srv, db := testServer(t, loose)

	// 1. 護照驗證未勾選同意必須於驗章前擋下，且不留 passport_attempts 紀錄
	root, rootKey, _ := sharedCSCA(t)
	dg1, sod := fakePassport(t, root, rootKey, nextTaiwanID(), time.Now().AddDate(5, 0, 0))
	if code, _ := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod}); code != 400 {
		t.Fatalf("verifyPassport without accepted_terms: got %d, want 400", code)
	}
	var attemptCount int
	_ = db.QueryRow(`SELECT count(*) FROM passport_attempts`).Scan(&attemptCount)
	if attemptCount != 0 {
		t.Fatalf("verifyPassport without consent should not parse/record attempt, got %d", attemptCount)
	}

	// 2. 系統保留名稱（含 taishe_ 前綴）不可註冊，非官方網站路徑字不擋
	code, v := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("verifyPassport with consent: %d", code)
	}
	for _, reserved := range []string{"admin", "taishe", "taishe_official", "taishe_tw", "support", "verify"} {
		if c, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
			"ticket": v["ticket"], "handle": reserved, "accepted_terms": true,
		}); c != 409 {
			t.Fatalf("reserved handle %s: got %d, want 409", reserved, c)
		}
	}
	if c, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": v["ticket"], "handle": "hot", "accepted_terms": true,
	}); c != 201 {
		t.Fatalf("non-reserved handle hot: got %d, want 201", c)
	}

	// 3. 刪除留言與刪除帳號不可在對方通知殘留文字
	alice, _ := signUp(t, srv, "priv_alice")
	bob, bobRec := signUp(t, srv, "priv_bob")
	_, post := request(t, "POST", srv.URL+"/api/forum/posts", alice, map[string]any{"board_id": 3, "title": "通知清理測試"})
	pid := int64(post["id"].(float64))
	_, reply := request(t, "POST", srv.URL+"/api/forum/posts/"+strconv.FormatInt(pid, 10)+"/replies", bob, map[string]any{"text": "這句私密回覆等一下要刪掉"})
	rid := int64(reply["id"].(float64))
	_, mentionPost := request(t, "POST", srv.URL+"/api/forum/posts", bob, map[string]any{"board_id": 3, "title": "呼叫 @priv_alice", "text": "提到你的私密內文"})
	_ = mentionPost

	aliceID := userID(t, srv, alice)
	bobID := userID(t, srv, bob)
	var beforeDel int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind IN ('reply', 'mention')`, aliceID).Scan(&beforeDel)
	if beforeDel != 2 {
		t.Fatalf("expected 2 reply/mention notifications, got %d", beforeDel)
	}
	// bob 刪掉單則回覆，reply 通知立即消失，mention 仍在
	if c, _ := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, rid), bob, nil); c != 204 {
		t.Fatalf("delete reply: %d", c)
	}
	var afterReplyDel int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'reply'`, aliceID).Scan(&afterReplyDel)
	if afterReplyDel != 0 {
		t.Fatalf("reply notification should be deleted when reply is deleted, got %d", afterReplyDel)
	}
	// bob 刪帳號，mention 通知也一併消失
	if c, _ := request(t, "DELETE", srv.URL+"/api/me", bob, map[string]any{"recovery": bobRec}); c != 204 {
		t.Fatalf("delete bob account: %d", c)
	}
	var afterAcctDel int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'mention'`, aliceID).Scan(&afterAcctDel)
	if afterAcctDel != 0 {
		t.Fatalf("mention notification should be deleted when author deletes account, got %d", afterAcctDel)
	}
	_ = bobID

	// 4. 檢舉判定未違規（dismiss）應立即解除該筆檢舉存證與圖片凍結
	carol, _ := signUp(t, srv, "priv_carol")
	upCode, up := upload(t, srv, alice, coloredPNG(t, color.RGBA{255, 0, 0, 255}))
	if upCode != 201 && upCode != 200 {
		t.Fatalf("upload photo: %d %v", upCode, up)
	}
	photo := up["name"].(string)
	_, pPhoto := request(t, "POST", srv.URL+"/api/forum/posts", alice, map[string]any{"board_id": 3, "title": "附圖檢舉測試", "photos": []string{photo}})
	pPhotoID := int64(pPhoto["id"].(float64))
	if c, _ := request(t, "POST", srv.URL+"/api/reports", carol, map[string]any{"kind": "post", "id": pPhotoID, "reason": "spam", "note": "誤檢舉補充說明"}); c != 204 {
		t.Fatalf("report photo post: %d", c)
	}
	var reportID int64
	_ = db.QueryRow(`SELECT id FROM reports ORDER BY id DESC LIMIT 1`).Scan(&reportID)
	var heldBefore sql.NullString
	_ = db.QueryRow(`SELECT held_until FROM media WHERE name = ?`, photo).Scan(&heldBefore)
	if !heldBefore.Valid {
		t.Fatalf("expected photo to be held after report")
	}
	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"dismiss", strconv.FormatInt(reportID, 10)}, &buf); err != nil {
		t.Fatalf("admin dismiss: %v", err)
	}
	var holdsLeft int
	_ = db.QueryRow(`SELECT count(*) FROM legal_holds WHERE trigger_kind = 'report' AND trigger_id = ?`, reportID).Scan(&holdsLeft)
	var heldAfter sql.NullString
	_ = db.QueryRow(`SELECT held_until FROM media WHERE name = ?`, photo).Scan(&heldAfter)
	if holdsLeft != 0 || heldAfter.Valid {
		t.Fatalf("dismiss must release report legal_hold and media held_until: holds=%d held=%v", holdsLeft, heldAfter)
	}

	// 5. notify / broadcast / revoke 指令測試（含禁言中帳號仍可收 notify）
	if err := runAdminDB(db, []string{"action", "priv_carol", "規則 4", "mute_30d", "測試禁言"}, &buf); err != nil {
		t.Fatalf("mute carol: %v", err)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"notify", "priv_carol", "個資核對驗證碼", "驗證碼：123456", "--pinned"}, &buf); err != nil {
		t.Fatalf("admin notify: %v", err)
	}
	carolID := userID(t, srv, carol)
	var sysNotif int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'system' AND pinned = 1 AND body LIKE '%123456%'`, carolID).Scan(&sysNotif)
	if sysNotif != 1 {
		t.Fatalf("muted user should receive system notify, got %d", sysNotif)
	}
	// 停權 dave 後跑 broadcast，應只發給未停權帳號（alice + carol），並測試 revoke 直接撤銷停權
	dave, _ := signUp(t, srv, "priv_dave")
	daveID := userID(t, srv, dave)
	if err := runAdminDB(db, []string{"action", "priv_dave", "規則 10", "suspend", "測試直接撤銷"}, &buf); err != nil {
		t.Fatalf("suspend dave: %v", err)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"broadcast", "條款修訂預告", "新版條款將於 15 天後生效。", "--pinned"}, &buf); err != nil {
		t.Fatalf("admin broadcast: %v", err)
	}
	var bcastActive, bcastSusp int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id IN (?, ?) AND title = '條款修訂預告'`, aliceID, carolID).Scan(&bcastActive)
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND title = '條款修訂預告'`, daveID).Scan(&bcastSusp)
	if bcastActive != 2 || bcastSusp != 0 {
		t.Fatalf("broadcast counts wrong: active=%d suspended=%d", bcastActive, bcastSusp)
	}
	var daveLogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE target_user_id = ? ORDER BY id DESC LIMIT 1`, daveID).Scan(&daveLogID)
	buf.Reset()
	if err := runAdminDB(db, []string{"revoke", strconv.FormatInt(daveLogID, 10), "經查為護照遭冒用誤停權"}, &buf); err != nil {
		t.Fatalf("admin revoke: %v", err)
	}
	var daveSusp sql.NullString
	_ = db.QueryRow(`SELECT suspended_at FROM users WHERE id = ?`, daveID).Scan(&daveSusp)
	if daveSusp.Valid {
		t.Fatalf("revoke should unsuspend dave")
	}

	// 6. sweepOnce：清 180 天護照嘗試、清結案檢舉 note、完整清除永久停權超過 180 天的所有無關個資
	eve, _ := signUp(t, srv, "priv_eve")
	eveID := userID(t, srv, eve)
	_, _ = request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, pPhotoID), eve, nil)
	_, _ = request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/save", srv.URL, pPhotoID), eve, nil)
	_, _ = request(t, "PUT", fmt.Sprintf("%s/api/blocks/%d", srv.URL, aliceID), eve, nil)
	_, _ = request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/mute", srv.URL, pPhotoID), eve, nil)
	_, _ = request(t, "PUT", srv.URL+"/api/forum/boards/2/hidden", eve, nil)
	_, _ = db.Exec(`INSERT INTO passkeys (id, user_id, credential, label, created_at) VALUES (X'0102', ?, X'7B7D', 'iPhone', ?)`, eveID, now())
	if err := runAdminDB(db, []string{"action", "priv_eve", "規則 11", "suspend", "停權 180 天全清測試"}, &buf); err != nil {
		t.Fatalf("suspend eve: %v", err)
	}
	oldAt := time.Now().UTC().Add(-200 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE users SET suspended_at = ? WHERE id = ?`, oldAt, eveID)
	_, _ = db.Exec(`UPDATE legal_holds SET expires_at = ? WHERE author_id = ?`, oldAt, eveID)
	_, _ = db.Exec(`INSERT INTO passport_attempts (result, owner, at) VALUES ('ok', NULL, ?)`, oldAt)
	_, _ = db.Exec(`UPDATE reports SET created_at = ? WHERE id = ?`, oldAt, reportID)
	(&server{db: db, caps: defaultCaps}).sweepOnce()

	for _, tbl := range []string{"forum_likes", "forum_saves", "forum_subscriptions", "hidden_boards", "blocks", "post_mutes", "notifications"} {
		var left int
		_ = db.QueryRow(`SELECT count(*) FROM `+tbl+` WHERE user_id = ?`, eveID).Scan(&left)
		if left != 0 {
			t.Fatalf("suspended >180d purge should clear %s, still has %d", tbl, left)
		}
	}
	var passkeysLeft int
	_ = db.QueryRow(`SELECT count(*) FROM passkeys WHERE user_id = ?`, eveID).Scan(&passkeysLeft)
	if passkeysLeft != 1 {
		t.Fatalf("suspended >180d purge should keep passkey for status/export page login, got %d", passkeysLeft)
	}
	var oldAttempts int
	_ = db.QueryRow(`SELECT count(*) FROM passport_attempts WHERE at = ?`, oldAt).Scan(&oldAttempts)
	if oldAttempts != 0 {
		t.Fatalf("sweepOnce should purge >180d passport_attempts, got %d", oldAttempts)
	}
	var reportNote string
	_ = db.QueryRow(`SELECT note FROM reports WHERE id = ?`, reportID).Scan(&reportNote)
	if reportNote != "" {
		t.Fatalf("sweepOnce should clear >180d resolved report note, got %q", reportNote)
	}

	// 7. /open 政府調取統計：處理中案件計入總數，不計入未提供或拒絕
	_, _ = db.Exec(`INSERT INTO government_requests (received_at, agency, doc_ref, scope, outcome, disclosed, created_at)
		VALUES ('2026-12-20', '台北地檢署', '字第1號', '測試', '處理中', 0, ?),
		       ('2026-12-21', '警政機關', '字第2號', '測試', '已拒絕', 0, ?)`, now(), now())
	stats, err := (&server{db: db, caps: defaultCaps}).loadOpenStats()
	if err != nil {
		t.Fatalf("loadOpenStats: %v", err)
	}
	if len(stats.GovMonths) == 0 || stats.GovMonths[0].Total != 2 || stats.GovMonths[0].Disclosed != 0 || stats.GovMonths[0].Rejected != 1 {
		t.Fatalf("pending gov request should not be counted as rejected: %+v", stats.GovMonths)
	}
}

func TestProductionHardeningFixes(t *testing.T) {
	var snsMu sync.Mutex
	var snsMsgs []url.Values
	awsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			_ = r.ParseForm()
			snsMu.Lock()
			snsMsgs = append(snsMsgs, r.PostForm)
			snsMu.Unlock()
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`<PublishResponse></PublishResponse>`))
			return
		}
		w.WriteHeader(200)
	}))
	defer awsMock.Close()
	t.Setenv("TAISHE_BUCKET", "test-bucket")
	t.Setenv("TAISHE_S3", awsMock.URL)
	t.Setenv("TAISHE_REKOGNITION", awsMock.URL)
	t.Setenv("TAISHE_SNS", awsMock.URL)
	t.Setenv("TAISHE_ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:taishe-alarm")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	srv, db := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)

	// 1. users.id AUTOINCREMENT：刪除最新帳號後不重複使用同一個 ID
	tok1, rec1 := signUp(t, srv, "autoinc_one")
	id1 := userID(t, srv, tok1)
	if code, _ := request(t, "DELETE", srv.URL+"/api/me", tok1, map[string]any{"recovery": rec1}); code != 204 {
		t.Fatalf("delete autoinc_one: %d", code)
	}
	tok2, _ := signUp(t, srv, "autoinc_two")
	id2 := userID(t, srv, tok2)
	if id2 <= id1 {
		t.Fatalf("users.id should not reuse deleted newest id: first=%d second=%d", id1, id2)
	}

	// 2. 客戶端預先產生備用碼 + 斷線重試冪等（createAccount 與 reclaimAccount）
	exp1 := time.Now().AddDate(3, 0, 0)
	exp2 := time.Now().AddDate(8, 0, 0)
	dg1a, soda := fakePassport(t, root, rootKey, "H123456789", exp1)
	dg1b, sodb := fakePassport(t, root, rootKey, "H123456789", exp2)
	_, v1 := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1a, "sod": soda, "accepted_terms": true})
	t1 := v1["ticket"].(string)
	// 格式錯誤的備用碼應拒收
	if code, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": t1, "handle": "idem_user", "recovery": "NOT-VALID", "accepted_terms": true,
	}); code != 400 {
		t.Fatalf("invalid client recovery should fail 400, got %d", code)
	}
	clientCode, _ := newRecovery()
	code, c1 := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": t1, "handle": "idem_user", "recovery": clientCode, "accepted_terms": true,
	})
	if code != 201 || c1["recovery"] != clientCode {
		t.Fatalf("create with client recovery: %d %v", code, c1)
	}
	// 模擬回應遺失後以同 ticket + 同 recovery 重試，應回 201 並發新 token
	code, cRetry := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": t1, "handle": "idem_user", "recovery": clientCode, "accepted_terms": true,
	})
	if code != 201 || cRetry["recovery"] != clientCode || cRetry["token"] == "" {
		t.Fatalf("idempotent createAccount retry failed: %d %v", code, cRetry)
	}
	// 錯誤的 recovery 重試不可通過
	if code, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": t1, "handle": "idem_user", "recovery": "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", "accepted_terms": true,
	}); code != 403 {
		t.Fatalf("retry with wrong recovery should fail 403, got %d", code)
	}
	// 新護照接手 reclaimAccount 也支援同 ticket + 同 recovery 冪等重試
	_, v2 := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1b, "sod": sodb, "accepted_terms": true})
	t2 := v2["ticket"].(string)
	reclaimCode, _ := newRecovery()
	code, r1 := request(t, "POST", srv.URL+"/api/accounts/reclaim", "", map[string]any{
		"ticket": t2, "recovery": reclaimCode, "accepted_terms": true,
	})
	if code != 200 || r1["recovery"] != reclaimCode {
		t.Fatalf("reclaim with client recovery: %d %v", code, r1)
	}
	code, rRetry := request(t, "POST", srv.URL+"/api/accounts/reclaim", "", map[string]any{
		"ticket": t2, "recovery": reclaimCode, "accepted_terms": true,
	})
	if code != 200 || rRetry["recovery"] != reclaimCode || rRetry["token"] == "" {
		t.Fatalf("idempotent reclaimAccount retry failed: %d %v", code, rRetry)
	}
	idemTok := rRetry["token"].(string)

	// 3. cleanDisplayName 擋零寬與雙向控制字元（unicode.Cf），允許 ZWJ 複合表情符號
	if code, _ := request(t, "PATCH", srv.URL+"/api/me", idemTok, map[string]any{"display_name": "好人\u200B假名"}); code != 400 {
		t.Fatalf("ZWSP in display_name should fail 400, got %d", code)
	}
	if code, _ := request(t, "PATCH", srv.URL+"/api/me", idemTok, map[string]any{"display_name": "\u202E反轉攻擊"}); code != 400 {
		t.Fatalf("RLO in display_name should fail 400, got %d", code)
	}
	if code, _ := request(t, "PATCH", srv.URL+"/api/me", idemTok, map[string]any{"display_name": "台灣家庭 👨‍👩‍👧"}); code != 200 {
		t.Fatalf("ZWJ emoji in display_name should pass 200, got %d", code)
	}

	// 4. taken 安全通知同日最多 1 則，且 /api/me 不再回傳永久 contested 欄位
	for range 3 {
		if code, _ := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1b, "sod": sodb, "accepted_terms": true}); code != 409 {
			t.Fatalf("repeated same-passport verify should return 409, got %d", code)
		}
	}
	var secNotifs int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'security' AND title = '帳號安全提醒' AND body LIKE '%護照%'`, userID(t, srv, idemTok)).Scan(&secNotifs)
	if secNotifs != 1 {
		t.Fatalf("taken security alert should be rate-limited to 1/day, got %d", secNotifs)
	}
	_, meObj := request(t, "GET", srv.URL+"/api/me", idemTok, nil)
	if _, hasContested := meObj["contested"]; hasContested {
		t.Fatalf("/api/me should no longer return contested field: %v", meObj)
	}

	// 5. adminAction 防呆：auto 規則打錯拒收、--report 不吻合拒收、重複下架同一篇拒收、下架時清掉互動通知
	otherTok, _ := signUp(t, srv, "guard_other")
	_, p := request(t, "POST", srv.URL+"/api/forum/posts", idemTok, map[string]any{"board_id": 3, "title": "提到了 @guard_other", "text": "內文"})
	pid := int64(p["id"].(float64))
	request(t, "POST", srv.URL+"/api/reports", otherTok, map[string]any{"kind": "post", "id": pid, "reason": "harassment"})
	var repID int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE kind = 'post' AND target_id = ?`, pid).Scan(&repID)

	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"action", "idem_user", "亂寫條款", "auto", "打錯規則名"}, &buf); err == nil {
		t.Fatalf("admin action auto with unparseable rule should fail")
	}
	if err := runAdminDB(db, []string{"action", "guard_other", "規則 3", "warn", "檢舉對象錯置", "--report", strconv.FormatInt(repID, 10)}, &buf); err == nil {
		t.Fatalf("admin action with mismatched --report author should fail")
	}
	if err := runAdminDB(db, []string{"action", "idem_user", "規則 3", "warn", "正確移除", "--post", strconv.FormatInt(pid, 10), "--report", strconv.FormatInt(repID, 10)}, &buf); err != nil {
		t.Fatalf("valid admin action failed: %v", err)
	}
	var mentionLeft int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'mention' AND source_post_id = ?`, userID(t, srv, otherTok), pid).Scan(&mentionLeft)
	if mentionLeft != 0 {
		t.Fatalf("adminAction removing post should delete mention notifications, still has %d", mentionLeft)
	}
	if err := runAdminDB(db, []string{"action", "idem_user", "規則 3", "warn", "重複移除同一篇", "--post", strconv.FormatInt(pid, 10)}, &buf); err == nil {
		t.Fatalf("admin action on already-removed post should fail")
	}

	// 6. 申訴觸發不含個資與理由的 SNS 告警
	var modLogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE target_post_id = ?`, pid).Scan(&modLogID)
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", idemTok, map[string]any{"log_id": modLogID, "reason": "私密申訴內容不可外洩"}); code != 201 {
		t.Fatalf("submit appeal: %d", code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snsMu.Lock()
		n := len(snsMsgs)
		snsMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	snsMu.Lock()
	gotSNS := slices.Clone(snsMsgs)
	snsMu.Unlock()
	if len(gotSNS) == 0 {
		t.Fatalf("submitAppeal should send SNS alert")
	}
	if strings.Contains(gotSNS[0].Get("Message"), "私密申訴內容不可外洩") || strings.Contains(gotSNS[0].Get("Message"), "idem_user") {
		t.Fatalf("appeal SNS alert leaked content or handle: %s", gotSNS[0].Get("Message"))
	}

	// 7. admin check-legacy 與 admin backup（不觸發 migrations、0600 權限、可讀取快照）
	srcPath := filepath.Join(t.TempDir(), "src.db")
	srcDB := openDB(srcPath)
	_, _ = srcDB.Exec(`INSERT INTO tombstones (handle) VALUES ('backup_marker')`)
	srcDB.Close()

	buf.Reset()
	if err := adminCheckLegacy(srcPath, &buf); err != nil {
		t.Fatalf("adminCheckLegacy on clean db failed: %v", err)
	}
	bakPath := filepath.Join(t.TempDir(), "bak.db")
	buf.Reset()
	if err := adminBackup(srcPath, bakPath, &buf); err != nil {
		t.Fatalf("adminBackup failed: %v", err)
	}
	fi, err := os.Stat(bakPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup file mode = %v err = %v, want 0600", fi.Mode().Perm(), err)
	}
	bakDB, err := sql.Open("sqlite", "file:"+bakPath+"?mode=ro")
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer bakDB.Close()
	var marker int
	if err := bakDB.QueryRow(`SELECT count(*) FROM tombstones WHERE handle = 'backup_marker'`).Scan(&marker); err != nil || marker != 1 {
		t.Fatalf("backup missing expected row: marker=%d err=%v", marker, err)
	}

	legacyPath := filepath.Join(t.TempDir(), "legacy.db")
	legDB, _ := sql.Open("sqlite", "file:"+legacyPath)
	_, _ = legDB.Exec(`CREATE TABLE circles (id INTEGER PRIMARY KEY)`)
	legDB.Close()
	if err := adminCheckLegacy(legacyPath, &buf); err == nil {
		t.Fatalf("adminCheckLegacy should reject legacy circles db")
	}
}

func TestLegalGovernanceFixesAndBanDeleted(t *testing.T) {
	srv, db := testServer(t, loose)
	author, _ := signUp(t, srv, "gov_author")
	r1, _ := signUp(t, srv, "gov_rep1")
	r2, _ := signUp(t, srv, "gov_rep2")
	r3, _ := signUp(t, srv, "gov_rep3")

	// 1. 先暫時隱藏、再正式移除，申訴撤銷後必須真的恢復公開（清掉 hidden_at）
	_, p1 := request(t, "POST", srv.URL+"/api/forum/posts", author, map[string]any{"board_id": 3, "title": "隱藏後移除再申訴"})
	pid1 := int64(p1["id"].(float64))
	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"hide", strconv.FormatInt(pid1, 10), "名譽爭議審核"}, &buf); err != nil {
		t.Fatalf("admin hide: %v", err)
	}
	// hidden 指令必須列出該篇
	buf.Reset()
	if err := runAdminDB(db, []string{"hidden"}, &buf); err != nil || !strings.Contains(buf.String(), "隱藏後移除再申訴") {
		t.Fatalf("admin hidden: err=%v out=%s", err, buf.String())
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"action", "gov_author", "規則 3", "warn", "人身攻擊移除", "--post", strconv.FormatInt(pid1, 10)}, &buf); err != nil {
		t.Fatalf("admin action: %v", err)
	}
	var logID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE target_post_id = ?`, pid1).Scan(&logID)
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", author, map[string]any{"log_id": logID, "reason": "這是誤判"}); code != 201 {
		t.Fatalf("submit appeal: %d", code)
	}
	var appealID int64
	_ = db.QueryRow(`SELECT id FROM appeals WHERE log_id = ?`, logID).Scan(&appealID)
	buf.Reset()
	if err := runAdminDB(db, []string{"overturn", strconv.FormatInt(appealID, 10), "複核確認無違規"}, &buf); err != nil {
		t.Fatalf("overturn: %v", err)
	}
	var hiddenAfter, removedAfter sql.NullString
	_ = db.QueryRow(`SELECT hidden_at, removed_at FROM forum_posts WHERE id = ?`, pid1).Scan(&hiddenAfter, &removedAfter)
	if hiddenAfter.Valid || removedAfter.Valid {
		t.Fatalf("overturned post must be fully visible: hidden_at=%v removed_at=%v", hiddenAfter, removedAfter)
	}

	// 2. 人工 unhide 後應取得自動隱藏免疫（auto_hide_exempt = 1），3 人再檢舉不再自動隱藏
	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", author, map[string]any{"board_id": 3, "title": "放行後免疫測試"})
	pid2 := int64(p2["id"].(float64))
	buf.Reset()
	if err := runAdminDB(db, []string{"hide", strconv.FormatInt(pid2, 10), "先藏後放"}, &buf); err != nil {
		t.Fatalf("hide p2: %v", err)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"unhide", strconv.FormatInt(pid2, 10)}, &buf); err != nil {
		t.Fatalf("unhide p2: %v", err)
	}
	for _, rep := range []string{r1, r2, r3} {
		if code, _ := request(t, "POST", srv.URL+"/api/reports", rep, map[string]any{"kind": "post", "id": pid2, "reason": "privacy"}); code != 204 {
			t.Fatalf("report p2: %d", code)
		}
	}
	var p2Hidden sql.NullString
	_ = db.QueryRow(`SELECT hidden_at FROM forum_posts WHERE id = ?`, pid2).Scan(&p2Hidden)
	if p2Hidden.Valid {
		t.Fatalf("unhidden post must be exempt from 3-reporter auto-hide")
	}

	// 3. 改判為非重大違規（規則 1）時，須剝除檢舉存證裡的三項識別資料
	var repID int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE kind = 'post' AND target_id = ? AND resolved_at IS NULL LIMIT 1`, pid2).Scan(&repID)
	buf.Reset()
	if err := runAdminDB(db, []string{"action", "gov_author", "規則 1", "warn", "改判洗版", "--post", strconv.FormatInt(pid2, 10), "--report", strconv.FormatInt(repID, 10)}, &buf); err != nil {
		t.Fatalf("downgrade action: %v", err)
	}
	rows, _ := db.Query(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'report' AND target_id = ?`, pid2)
	for rows.Next() {
		var snap string
		var dk []byte
		_ = rows.Scan(&snap, &dk)
		if len(dk) != 0 || strings.Contains(snap, "dedup_hex") || strings.Contains(snap, "device_tokens") || strings.Contains(snap, "write_ips") {
			t.Fatalf("downgraded report hold must strip 3 identification fields: dedupLen=%d snap=%s", len(dk), snap)
		}
	}
	rows.Close()

	// 4. 規則 14（illegal）檢舉凍結三項識別資料，但 3 人檢舉不自動暫時隱藏
	_, p3 := request(t, "POST", srv.URL+"/api/forum/posts", author, map[string]any{"board_id": 3, "title": "詐騙檢舉不自動隱藏"})
	pid3 := int64(p3["id"].(float64))
	for _, rep := range []string{r1, r2, r3} {
		if code, _ := request(t, "POST", srv.URL+"/api/reports", rep, map[string]any{"kind": "post", "id": pid3, "reason": "illegal"}); code != 204 {
			t.Fatalf("report illegal: %d", code)
		}
	}
	var p3Hidden sql.NullString
	_ = db.QueryRow(`SELECT hidden_at FROM forum_posts WHERE id = ?`, pid3).Scan(&p3Hidden)
	if p3Hidden.Valid {
		t.Fatalf("illegal report must NOT trigger 3-reporter auto-hide")
	}
	var illSnap string
	var illDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'report' AND target_id = ? ORDER BY id DESC LIMIT 1`, pid3).Scan(&illSnap, &illDedup)
	if len(illDedup) != 32 || strings.Contains(illSnap, "dedup_hex") || !strings.Contains(illSnap, "write_ips") {
		t.Fatalf("illegal report must freeze dedup_key column and write_ips: dedupLen=%d snap=%s", len(illDedup), illSnap)
	}

	// 5. hold --trigger dispute 不凍結三項；election 預設 185 天並凍結三項；extend-hold 超過 180 天拒收
	buf.Reset()
	if err := runAdminDB(db, []string{"hold", "post", strconv.FormatInt(pid3, 10), "名譽爭議僅凍結", "--trigger", "dispute"}, &buf); err != nil {
		t.Fatalf("dispute hold: %v", err)
	}
	var dispSnap string
	var dispDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'dispute' ORDER BY id DESC LIMIT 1`).Scan(&dispSnap, &dispDedup)
	if len(dispDedup) != 0 || strings.Contains(dispSnap, "dedup_hex") || strings.Contains(dispSnap, "write_ips") {
		t.Fatalf("dispute hold must NOT freeze identification fields: dedupLen=%d snap=%s", len(dispDedup), dispSnap)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"hold", "post", strconv.FormatInt(pid3, 10), "選罷法深偽請求", "--trigger", "election"}, &buf); err != nil {
		t.Fatalf("election hold: %v", err)
	}
	var elecID int64
	var elecSnap, elecCreated, elecExp string
	var elecDedup []byte
	_ = db.QueryRow(`SELECT id, snapshot_json, dedup_key, created_at, expires_at FROM legal_holds WHERE trigger_kind = 'election' ORDER BY id DESC LIMIT 1`).Scan(&elecID, &elecSnap, &elecDedup, &elecCreated, &elecExp)
	tC, _ := time.Parse(time.RFC3339, elecCreated)
	tE, _ := time.Parse(time.RFC3339, elecExp)
	if tE.Sub(tC) < 184*24*time.Hour || len(elecDedup) != 32 || strings.Contains(elecSnap, "dedup_hex") {
		t.Fatalf("election hold want >=185d + 32-byte dedup_key column, got diff=%v dedupLen=%d snap=%s", tE.Sub(tC), len(elecDedup), elecSnap)
	}
	if err := runAdminDB(db, []string{"extend-hold", strconv.FormatInt(elecID, 10), "181"}, &buf); err == nil {
		t.Fatalf("extend-hold > 180 days must fail")
	}

	// 6. 規則 15 永久停權不凍結三項識別資料
	r15Tok, _ := signUp(t, srv, "multi_acct")
	_ = r15Tok
	buf.Reset()
	if err := runAdminDB(db, []string{"action", "multi_acct", "規則 15", "suspend", "多開分身永久停權"}, &buf); err != nil {
		t.Fatalf("rule 15 suspend: %v", err)
	}
	var r15Snap string
	var r15Dedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'moderation' AND author_handle = 'multi_acct' ORDER BY id DESC LIMIT 1`).Scan(&r15Snap, &r15Dedup)
	if len(r15Dedup) != 0 || strings.Contains(r15Snap, "dedup_hex") || strings.Contains(r15Snap, "write_ips") {
		t.Fatalf("rule 15 suspend must NOT freeze 3 identification fields: dedupLen=%d snap=%s", len(r15Dedup), r15Snap)
	}

	// 7. 刪帳冷卻取整到日（23:59:59Z）、未發布草稿圖清圖同步刪 write_ips、ban-deleted 永久封鎖刪帳規避者並可 revoke
	root, rootKey, _ := sharedCSCA(t)
	dg1, sod := fakePassport(t, root, rootKey, "K123456789", time.Now().AddDate(5, 0, 0))
	_, v := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	_, created := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": v["ticket"], "handle": "evade_bad", "accepted_terms": true})
	badTok, badRec := created["token"].(string), created["recovery"].(string)
	// 上傳一張未發布草稿圖，確認 24h 後 sweepOnce 同步刪除其 write_ips
	_, draftPic := upload(t, srv, badTok, coloredPNG(t, color.RGBA{40, 90, 140, 255}))
	draftName := draftPic["name"].(string)
	oldDraft := time.Now().UTC().Add(-25 * time.Hour).Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE media SET created_at = ? WHERE name = ?`, oldDraft, draftName)
	(&server{db: db, caps: defaultCaps}).sweepOnce()
	var draftIPLeft int
	_ = db.QueryRow(`SELECT count(*) FROM write_ips WHERE kind = 'media' AND target_id = ?`, draftName).Scan(&draftIPLeft)
	if draftIPLeft != 0 {
		t.Fatalf("expired unpublished draft image must delete its write_ips row, got %d", draftIPLeft)
	}
	// 發文後遭兒少檢舉，加害人立刻刪帳企圖規避永停
	_, badPost := request(t, "POST", srv.URL+"/api/forum/posts", badTok, map[string]any{"board_id": 3, "title": "違法貼文"})
	badPID := int64(badPost["id"].(float64))
	if code, _ := request(t, "POST", srv.URL+"/api/reports", r1, map[string]any{"kind": "post", "id": badPID, "reason": "csae"}); code != 204 {
		t.Fatalf("report csae: %d", code)
	}
	var csaeHoldID int64
	_ = db.QueryRow(`SELECT id FROM legal_holds WHERE trigger_kind = 'report' AND target_id = ? ORDER BY id DESC LIMIT 1`, badPID).Scan(&csaeHoldID)
	if code, _ := request(t, "DELETE", srv.URL+"/api/me", badTok, map[string]string{"recovery": badRec}); code != 204 {
		t.Fatalf("evade delete: %d", code)
	}
	// 驗證冷卻到期日取整到 UTC 日尾 23:59:59Z
	var cdUntil string
	_ = db.QueryRow(`SELECT until FROM passport_cooldowns ORDER BY rowid DESC LIMIT 1`).Scan(&cdUntil)
	if !strings.HasSuffix(cdUntil, "T23:59:59Z") {
		t.Fatalf("cooldown until must round to end of day (T23:59:59Z), got %q", cdUntil)
	}
	// 執行 ban-deleted 後，同一本護照驗證須回 403 banned，/cases 須公開記錄，且 revoke 可撤銷
	buf.Reset()
	if err := runAdminDB(db, []string{"ban-deleted", strconv.FormatInt(csaeHoldID, 10), "規則 11", "兒少違規刪帳後追認永久停權"}, &buf); err != nil {
		t.Fatalf("ban-deleted: %v", err)
	}
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true}); code != 403 || out["code"] != "banned" {
		t.Fatalf("banned identity verify: want 403 banned, got %d %v", code, out)
	}
	var banLogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE action = 'suspend_deleted' ORDER BY id DESC LIMIT 1`).Scan(&banLogID)
	if banLogID == 0 {
		t.Fatalf("ban-deleted must insert moderation_logs row")
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"revoke", strconv.FormatInt(banLogID, 10), "誤判撤銷"}, &buf); err != nil {
		t.Fatalf("revoke ban-deleted: %v", err)
	}
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true}); code != 200 {
		t.Fatalf("revoked ban-deleted should allow verify again, got %d %v", code, out)
	}
}

func TestMentionSearchAndThreadAncestors(t *testing.T) {
	srv, db := testServer(t, loose)
	opTok, _ := signUp(t, srv, "anc_op")
	aTok, _ := signUp(t, srv, "anc_mid_a")
	bTok, _ := signUp(t, srv, "anc_mid_b")
	cTok, _ := signUp(t, srv, "anc_leaf")
	outTok, _ := signUp(t, srv, "anc_out")
	optOutTok, _ := signUp(t, srv, "anc_optout")
	_ = outTok

	request(t, "PATCH", srv.URL+"/api/me", opTok, map[string]any{"display_name": "許煜廷"})
	request(t, "PATCH", srv.URL+"/api/me", aTok, map[string]any{"display_name": "林小明"})
	request(t, "PATCH", srv.URL+"/api/me", bTok, map[string]any{"display_name": "王大明"})
	request(t, "PATCH", srv.URL+"/api/me", outTok, map[string]any{"display_name": "陳小明"})
	request(t, "PATCH", srv.URL+"/api/me", optOutTok, map[string]any{"display_name": "隱形光光", "allow_mentions": false})

	// 1. 建五層討論串：root -> r1 -> r2 -> r3 -> r4，並讓 optOut 也在串裡留言
	_, root := request(t, "POST", srv.URL+"/api/forum/posts", opTok, map[string]any{"board_id": 3, "title": "源頭主貼文", "text": "第一層內容"})
	rootID := int64(root["id"].(float64))
	_, r1 := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", rootID), aTok, map[string]any{"text": "第二層回覆"})
	r1ID := int64(r1["id"].(float64))
	_, _ = request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", rootID), optOutTok, map[string]any{"text": "不給提到的人"})
	_, r2 := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", r1ID), bTok, map[string]any{"text": "第三層回覆"})
	r2ID := int64(r2["id"].(float64))
	_, r3 := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", r2ID), opTok, map[string]any{"text": "第四層作者回覆"})
	r3ID := int64(r3["id"].(float64))
	_, r4 := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", r3ID), cTok, map[string]any{"text": "第五層葉子回覆"})
	r4ID := int64(r4["id"].(float64))
	r4Code := r4["code"].(string)
	r2Code := r2["code"].(string)

	// 2. 新貼文空查詢不可列舉全站用戶
	if code, hits := requestList(t, "GET", srv.URL+"/api/mentions?q=", cTok); code != 200 || len(hits) != 0 {
		t.Fatalf("empty mention query without post_id: want [], got %d %v", code, hits)
	}

	// 3. 回覆 r2 時空查詢優先列直接回覆對象 (b) -> 原貼文作者 (op) -> 其餘成員 (a)，不含自己與 allow_mentions=0
	_, threadHits := requestList(t, "GET", fmt.Sprintf("%s/api/mentions?q=&post_id=%d", srv.URL, r2ID), cTok)
	if len(threadHits) != 3 ||
		threadHits[0]["handle"] != "anc_mid_b" ||
		threadHits[1]["handle"] != "anc_op" ||
		threadHits[2]["handle"] != "anc_mid_a" {
		t.Fatalf("thread mention priority mismatch: %v", threadHits)
	}

	// 3b. 同串空查詢尊重單向封鎖：c 封鎖 a 後不見 a，b 封鎖 c 後 c 仍看得到 b
	aID := userID(t, srv, aTok)
	cID := userID(t, srv, cTok)
	request(t, "PUT", fmt.Sprintf("%s/api/blocks/%d", srv.URL, aID), cTok, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/blocks/%d", srv.URL, cID), bTok, nil)
	_, blockedThreadHits := requestList(t, "GET", fmt.Sprintf("%s/api/mentions?q=&post_id=%d", srv.URL, r2ID), cTok)
	if len(blockedThreadHits) != 2 || blockedThreadHits[0]["handle"] != "anc_mid_b" || blockedThreadHits[1]["handle"] != "anc_op" {
		t.Fatalf("thread mention one-way block mismatch: %v", blockedThreadHits)
	}

	// 4. 中間字包含比對：中文「煜廷」搜到「許煜廷」；關閉 @ 的「隱形光光」搜「光光」仍不可出現；「小明」同串優先
	_, cnHits := requestList(t, "GET", srv.URL+"/api/mentions?q="+url.QueryEscape("煜廷"), cTok)
	if len(cnHits) != 1 || cnHits[0]["handle"] != "anc_op" {
		t.Fatalf("substring Chinese display name search failed: %v", cnHits)
	}
	if _, optOutHits := requestList(t, "GET", srv.URL+"/api/mentions?q="+url.QueryEscape("光光"), cTok); len(optOutHits) != 0 {
		t.Fatalf("allow_mentions=0 leaked in substring search: %v", optOutHits)
	}
	// 解除 c 對 a 的封鎖後驗證同串排序優先於站外陳小明
	request(t, "DELETE", fmt.Sprintf("%s/api/blocks/%d", srv.URL, aID), cTok, nil)
	_, boostHits := requestList(t, "GET", fmt.Sprintf("%s/api/mentions?q=%s&post_id=%d", srv.URL, url.QueryEscape("小明"), r2ID), cTok)
	if len(boostHits) < 2 || boostHits[0]["handle"] != "anc_mid_a" || boostHits[1]["handle"] != "anc_out" {
		t.Fatalf("thread participant boost failed: %v", boostHits)
	}

	// 5. 祖先鏈 API：主貼文無 ancestors；第 5 層完整依序回傳 [root, r1, r2, r3]
	_, gotRoot := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, rootID), cTok, nil)
	if _, has := gotRoot["ancestors"]; has {
		t.Fatalf("root post should omit ancestors: %v", gotRoot["ancestors"])
	}
	_, gotR4 := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r4ID), cTok, nil)
	ancs, ok := gotR4["ancestors"].([]any)
	if !ok || len(ancs) != 4 {
		t.Fatalf("r4 want 4 ancestors, got: %v", gotR4["ancestors"])
	}
	wantIDs := []int64{rootID, r1ID, r2ID, r3ID}
	for i, want := range wantIDs {
		gotID := int64(ancs[i].(map[string]any)["id"].(float64))
		if gotID != want {
			t.Fatalf("ancestor[%d]: want %d, got %d", i, want, gotID)
		}
	}

	// 6. 網頁版 /p/{code}：2 個祖先全展開、4 個祖先摺疊中間 2 則回覆，不再顯示「查看原貼文」
	resp2, err := http.Get(srv.URL + "/p/" + r2Code)
	if err != nil {
		t.Fatalf("web r2: %v", err)
	}
	body2Bytes, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	body2 := string(body2Bytes)
	if strings.Contains(body2, "查看原貼文") || !strings.Contains(body2, "源頭主貼文") || !strings.Contains(body2, "第二層回覆") || strings.Contains(body2, `<details class="up-more">`) {
		t.Fatalf("web r2 ancestor chain unexpected: %s", body2)
	}

	resp4, err := http.Get(srv.URL + "/p/" + r4Code)
	if err != nil {
		t.Fatalf("web r4: %v", err)
	}
	body4Bytes, _ := io.ReadAll(resp4.Body)
	resp4.Body.Close()
	body4 := string(body4Bytes)
	if strings.Contains(body4, "查看原貼文") || !strings.Contains(body4, "展開中間 2 則回覆") || !strings.Contains(body4, "源頭主貼文") || !strings.Contains(body4, "第四層作者回覆") {
		t.Fatalf("web r4 collapsed ancestor chain unexpected: %s", body4)
	}

	// 7. 刪除、封鎖、下架、暫時隱藏、停權祖先皆保留空殼並清空原文與作者
	request(t, "PUT", fmt.Sprintf("%s/api/blocks/%d", srv.URL, aID), cTok, nil)
	if code, _ := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r2ID), bTok, nil); code != 204 {
		t.Fatalf("delete r2: %d", code)
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	_, _ = db.Exec(`UPDATE forum_posts SET hidden_at = ? WHERE id = ?`, ts, r3ID)
	_, gotR4Shells := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r4ID), cTok, nil)
	shells := gotR4Shells["ancestors"].([]any)
	wantStates := []string{"active", "blocked", "deleted", "hidden"}
	for i, wantSt := range wantStates {
		item := shells[i].(map[string]any)
		if item["state"] != wantSt {
			t.Fatalf("shell[%d] state: want %s, got %v", i, wantSt, item["state"])
		}
		if wantSt != "active" && (item["text"] != "" || item["author"] != nil) {
			t.Fatalf("shell[%d] leaked text or author: %v", i, item)
		}
	}
	// 下架與停權祖先亦清空
	_, _ = db.Exec(`UPDATE forum_posts SET hidden_at = NULL, removed_at = ?, removed_rule = '規則 1' WHERE id = ?`, ts, r3ID)
	_, _ = db.Exec(`UPDATE users SET suspended_at = ? WHERE id = ?`, ts, aID)
	_, gotR4Mod := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, r4ID), cTok, nil)
	modShells := gotR4Mod["ancestors"].([]any)
	if modShells[1].(map[string]any)["state"] != "suspended" || modShells[1].(map[string]any)["text"] != "" || modShells[1].(map[string]any)["author"] != nil {
		t.Fatalf("suspended ancestor shell mismatch: %v", modShells[1])
	}
	if modShells[3].(map[string]any)["state"] != "removed" || modShells[3].(map[string]any)["text"] != "" || modShells[3].(map[string]any)["author"] != nil {
		t.Fatalf("removed ancestor shell mismatch: %v", modShells[3])
	}

	// 8. 超過 100 層仍保底將主貼文置於 ancestors[0]
	_, deepRoot := request(t, "POST", srv.URL+"/api/forum/posts", opTok, map[string]any{"board_id": 3, "title": "超深串源頭", "text": "開始"})
	deepRootID := int64(deepRoot["id"].(float64))
	prevID := deepRootID
	opID := userID(t, srv, opTok)
	for i := 1; i <= 105; i++ {
		res, err := db.Exec(`INSERT INTO forum_posts (code, board_id, parent_id, root_id, author_id, text, created_at) VALUES (?, 3, ?, ?, ?, ?, ?)`,
			fmt.Sprintf("dp%06d", i), prevID, deepRootID, opID, fmt.Sprintf("第 %d 層", i), ts)
		if err != nil {
			t.Fatalf("insert deep %d: %v", i, err)
		}
		prevID, _ = res.LastInsertId()
	}
	_, gotDeep := request(t, "GET", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, prevID), cTok, nil)
	deepAncs := gotDeep["ancestors"].([]any)
	if len(deepAncs) != 101 || int64(deepAncs[0].(map[string]any)["id"].(float64)) != deepRootID {
		t.Fatalf("deep >100 ancestors: want len 101 starting at root %d, got len %d first=%v", deepRootID, len(deepAncs), deepAncs[0])
	}
}

func TestAdminInboxInspectAndMedia(t *testing.T) {
	srv, db := testServer(t, loose)
	mediaRoot := os.Getenv("TAISHE_MEDIA")
	authorTok, _ := signUp(t, srv, "insp_author")
	rep1Tok, _ := signUp(t, srv, "insp_rep1")
	rep2Tok, _ := signUp(t, srv, "insp_rep2")

	pic := coloredPNG(t, color.RGBA{40, 120, 200, 255})
	code, up := upload(t, srv, authorTok, pic)
	if code != 201 {
		t.Fatalf("upload: %d", code)
	}
	photo := up["name"].(string)

	_, post := request(t, "POST", srv.URL+"/api/forum/posts", authorTok, map[string]any{
		"board_id": 3, "title": "測試待審文", "text": "附圖內容", "photos": []string{photo},
	})
	pid := int64(post["id"].(float64))

	if code, _ := request(t, "POST", srv.URL+"/api/reports", rep1Tok, map[string]any{"kind": "post", "id": pid, "reason": "csae", "note": "緊急舉報"}); code != 204 {
		t.Fatalf("report 1: %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/reports", rep2Tok, map[string]any{"kind": "post", "id": pid, "reason": "spam", "note": "第二人檢舉"}); code != 204 {
		t.Fatalf("report 2: %d", code)
	}

	// 作者事後刪文，存證照片仍須出現在 inspect-report 的 media 清單中
	if code, _ := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, pid), authorTok, nil); code != 204 {
		t.Fatalf("delete post: %d", code)
	}

	// 1. admin inbox 應列出兩則檢舉且緊急優先、open_count = 2
	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"inbox"}, &buf); err != nil {
		t.Fatalf("admin inbox: %v", err)
	}
	var inbox struct {
		Reports []adminInboxReport `json:"reports"`
		Appeals []adminInboxAppeal `json:"appeals"`
		Hidden  []adminInboxHidden `json:"hidden"`
	}
	if err := json.Unmarshal(buf.Bytes(), &inbox); err != nil {
		t.Fatalf("decode inbox: %v", err)
	}
	if len(inbox.Reports) != 2 || !inbox.Reports[0].Urgent || inbox.Reports[0].OpenCount != 2 {
		t.Fatalf("unexpected inbox reports: %+v", inbox.Reports)
	}
	firstRepID := inbox.Reports[0].ID

	// 2. admin inspect-report 含 co_reports、auto 預覽、檢舉人統計與凍結附圖
	buf.Reset()
	if err := runAdminDB(db, []string{"inspect-report", strconv.FormatInt(firstRepID, 10)}, &buf); err != nil {
		t.Fatalf("inspect-report: %v", err)
	}
	var repView struct {
		CoReports []map[string]any   `json:"co_reports"`
		Author    adminAuthorInspect `json:"author"`
		Reporter  map[string]any     `json:"reporter"`
		Media     []string           `json:"media"`
		Holds     []map[string]any   `json:"holds"`
	}
	if err := json.Unmarshal(buf.Bytes(), &repView); err != nil {
		t.Fatalf("decode inspect-report: %v", err)
	}
	if len(repView.CoReports) != 1 || repView.Author.AutoRule1To3 != "warn" || repView.Author.AutoRule4To9 != "mute_30d" || repView.Author.AutoRule10To15 != "suspend" {
		t.Fatalf("unexpected inspect-report view: %+v", repView)
	}
	if len(repView.Media) != 1 || repView.Media[0] != photo {
		t.Fatalf("expected frozen photo %s in inspect-report media, got %v", photo, repView.Media)
	}
	hasDedupHold := false
	for _, h := range repView.Holds {
		if h["has_dedup"] == true {
			hasDedupHold = true
		}
	}
	if !hasDedupHold {
		t.Fatalf("expected hold with has_dedup=true, got %v", repView.Holds)
	}

	// 3. 執行處置並提出申訴後，inspect-appeal 應含快照與附圖且不洩漏 dedup_hex
	buf.Reset()
	if err := runAdminDB(db, []string{"action", "insp_author", "規則 3", "warn", "測試警告", "--report", strconv.FormatInt(firstRepID, 10)}, &buf); err != nil {
		t.Fatalf("admin action: %v", err)
	}
	var logID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs ORDER BY id DESC LIMIT 1`).Scan(&logID)
	code, apRes := request(t, "POST", srv.URL+"/api/appeals", authorTok, map[string]any{"log_id": logID, "reason": "請複核"})
	if code != 201 {
		t.Fatalf("submit appeal: %d", code)
	}
	aid := int64(apRes["id"].(float64))
	buf.Reset()
	if err := runAdminDB(db, []string{"inspect-appeal", strconv.FormatInt(aid, 10)}, &buf); err != nil {
		t.Fatalf("inspect-appeal: %v", err)
	}
	if strings.Contains(buf.String(), "dedup_hex") {
		t.Fatalf("inspect-appeal must not expose dedup_hex: %s", buf.String())
	}

	// 4. admin inspect-user
	buf.Reset()
	if err := runAdminDB(db, []string{"inspect-user", "@insp_author"}, &buf); err != nil {
		t.Fatalf("inspect-user: %v", err)
	}
	var uView adminAuthorInspect
	if err := json.Unmarshal(buf.Bytes(), &uView); err != nil || uView.Handle != "insp_author" || len(uView.Logs) != 1 {
		t.Fatalf("unexpected inspect-user: %v %+v", err, uView)
	}

	// 5. admin media：正常檔名讀回原始位元組，非法路徑一律拒收
	buf.Reset()
	if err := adminMedia([]string{photo, "--dir", mediaRoot}, &buf); err != nil {
		t.Fatalf("admin media local: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatalf("expected non-empty media bytes")
	}
	if err := adminMedia([]string{"../secret.png", "--dir", mediaRoot}, &buf); err == nil {
		t.Fatalf("expected path traversal rejection")
	}

	// 6. admin media S3 路徑
	s3Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/media/"+photo {
			w.Write(pic)
			return
		}
		w.WriteHeader(404)
	}))
	defer s3Mock.Close()
	t.Setenv("TAISHE_S3", s3Mock.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	buf.Reset()
	if err := adminMedia([]string{photo, "--bucket", "test-bucket"}, &buf); err != nil {
		t.Fatalf("admin media s3: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), pic) {
		t.Fatalf("admin media s3 bytes mismatch")
	}
}

func TestVerifyKeyAndKeycheck(t *testing.T) {
	keyA := bytes.Repeat([]byte{7}, 32)
	keyAHex := hex.EncodeToString(keyA)
	keyB := bytes.Repeat([]byte{9}, 32)
	keyBHex := hex.EncodeToString(keyB)

	// 1. 固定已知答案測試向量：釘死 32-byte 解碼金鑰與 MRZ 證號／無戶籍國民正規化（此行為上線後永不可變）
	const (
		wantCheckHex   = "a7c6aa8c34962676e6d2fd6270f9a7286f8919841aa741c3071be8cc3ed8c114"
		wantCitizenHex = "e573189102f6b1aa23455103723481a3e0b1b058070f357127e6744ba26ef8f2"
		wantNWOHRHex   = "b15c80d5c036bb9ae75b513bef3358a2ca3dcec13cef661092eb4554e3cf33d5"
	)
	if got := dedupCheckHex(keyA); got != wantCheckHex {
		t.Fatalf("dedupCheckHex drift: got %s want %s", got, wantCheckHex)
	}
	srv, db := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)
	dg1Cit, sodCit := fakePassport(t, root, rootKey, "A123456789", time.Now().AddDate(5, 0, 0))
	code, vCit := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Cit, "sod": sodCit, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("verify citizen: %d %v", code, vCit)
	}
	code, _ = request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": vCit["ticket"], "handle": "kat_citizen", "accepted_terms": true})
	if code != 201 {
		t.Fatalf("create citizen: %d", code)
	}
	var storedCit []byte
	if err := db.QueryRow(`SELECT dedup_key FROM users WHERE handle = 'kat_citizen'`).Scan(&storedCit); err != nil {
		t.Fatalf("scan citizen dedup_key: %v", err)
	}
	if hex.EncodeToString(storedCit) != wantCitizenHex {
		t.Fatalf("citizen dedup_key vector mismatch: got %s want %s", hex.EncodeToString(storedCit), wantCitizenHex)
	}
	dg1NWOHR, sodNWOHR := fakePassport(t, root, rootKey, "", time.Now().AddDate(5, 0, 0))
	code, vNWOHR := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1NWOHR, "sod": sodNWOHR, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("verify nwohr: %d %v", code, vNWOHR)
	}
	code, _ = request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": vNWOHR["ticket"], "handle": "kat_nwohr", "accepted_terms": true})
	if code != 201 {
		t.Fatalf("create nwohr: %d", code)
	}
	var storedNWOHR []byte
	if err := db.QueryRow(`SELECT dedup_key FROM users WHERE handle = 'kat_nwohr'`).Scan(&storedNWOHR); err != nil {
		t.Fatalf("scan nwohr dedup_key: %v", err)
	}
	if hex.EncodeToString(storedNWOHR) != wantNWOHRHex {
		t.Fatalf("nwohr dedup_key vector mismatch: got %s want %s", hex.EncodeToString(storedNWOHR), wantNWOHRHex)
	}

	// 2. loadVerifyKey 優先順序與嚴格格式驗證（拒絕缺少、過短、過長、非 hex、空 credential 檔不回退）
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("TAISHE_VERIFY_KEY_FILE", "")
	t.Setenv("TAISHE_VERIFY_KEY", "")
	if _, err := loadVerifyKey(); err == nil {
		t.Fatalf("expected error on missing verify key")
	}
	for _, bad := range []string{"abcd", strings.Repeat("7", 63), strings.Repeat("7", 65), strings.Repeat("z", 64)} {
		t.Setenv("TAISHE_VERIFY_KEY", bad)
		if _, err := loadVerifyKey(); err == nil {
			t.Fatalf("expected error for invalid verify key len=%d", len(bad))
		}
	}
	t.Setenv("TAISHE_VERIFY_KEY", keyAHex+"\n")
	if got, err := loadVerifyKey(); err != nil || !bytes.Equal(got, keyA) {
		t.Fatalf("env verify key load failed: %v", err)
	}
	keyFile := filepath.Join(t.TempDir(), "verify.key")
	if err := os.WriteFile(keyFile, []byte(keyBHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TAISHE_VERIFY_KEY_FILE", keyFile)
	if got, err := loadVerifyKey(); err != nil || !bytes.Equal(got, keyB) {
		t.Fatalf("file verify key should override env: %v", err)
	}
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "verify-key"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	if _, err := loadVerifyKey(); err == nil {
		t.Fatalf("empty CREDENTIALS_DIRECTORY/verify-key must fail closed, not fall back")
	}
	if err := os.WriteFile(filepath.Join(credDir, "verify-key"), []byte(keyAHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadVerifyKey(); err != nil || !bytes.Equal(got, keyA) {
		t.Fatalf("CREDENTIALS_DIRECTORY/verify-key should take highest priority: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("TAISHE_VERIFY_KEY_FILE", "")

	// 3. keycheck init / verify / db 與開機 fail-closed
	freshPath := filepath.Join(t.TempDir(), "fresh.db")
	freshDB := openDB(freshPath)
	defer freshDB.Close()

	// 未初始化前：verifyDBKey 必敗，adminKeycheckDB 唯讀回空
	if err := verifyDBKey(t.Context(), freshDB, newLocalVerifier(keyA)); err == nil {
		t.Fatalf("uninitialized DB must fail verifyDBKey")
	}
	var buf bytes.Buffer
	if err := adminKeycheckDB(freshPath, &buf); err != nil || buf.Len() != 0 {
		t.Fatalf("adminKeycheckDB on uninitialized DB: err=%v out=%q", err, buf.String())
	}

	// 空庫 init 成功且可重複冪等執行
	t.Setenv("TAISHE_VERIFY_KEY", keyAHex)
	buf.Reset()
	if err := runAdminDB(freshDB, []string{"keycheck", "init"}, &buf); err != nil {
		t.Fatalf("keycheck init empty DB: %v", err)
	}
	if strings.TrimSpace(buf.String()) != wantCheckHex {
		t.Fatalf("keycheck init output mismatch: %q", buf.String())
	}
	buf.Reset()
	if err := runAdminDB(freshDB, []string{"keycheck", "init"}, &buf); err != nil {
		t.Fatalf("idempotent keycheck init failed: %v", err)
	}
	buf.Reset()
	if err := adminKeycheckDB(freshPath, &buf); err != nil || strings.TrimSpace(buf.String()) != wantCheckHex {
		t.Fatalf("adminKeycheckDB after init: err=%v out=%q", err, buf.String())
	}
	if err := verifyDBKey(t.Context(), freshDB, newLocalVerifier(keyA)); err != nil {
		t.Fatalf("verifyDBKey with matching key failed: %v", err)
	}

	// 錯誤金鑰：verifyDBKey 必敗，即使加 --force 也絕不覆寫既有 meta.dedup_check
	if err := verifyDBKey(t.Context(), freshDB, newLocalVerifier(keyB)); err == nil {
		t.Fatalf("verifyDBKey with wrong key must fail")
	}
	t.Setenv("TAISHE_VERIFY_KEY", keyBHex)
	buf.Reset()
	if err := runAdminDB(freshDB, []string{"keycheck", "init", "--force"}, &buf); err == nil {
		t.Fatalf("keycheck init --force must refuse to overwrite mismatched meta.dedup_check")
	}

	// 非空庫初次初始化：沒加 --force 必拒，加了 --force 才寫入
	t.Setenv("TAISHE_VERIFY_KEY", keyAHex)
	buf.Reset()
	if err := runAdminDB(db, []string{"keycheck", "init"}, &buf); err == nil {
		t.Fatalf("keycheck init on non-empty DB without --force must fail")
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"keycheck", "init", "--force"}, &buf); err != nil {
		t.Fatalf("keycheck init --force on non-empty DB failed: %v", err)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"keycheck", "verify"}, &buf); err != nil {
		t.Fatalf("keycheck verify after init failed: %v", err)
	}
}

func TestWebAuthnUserPrefix(t *testing.T) {
	t.Setenv("TAISHE_WEBAUTHN_USER_PREFIX", "dev:")
	srv, _ := testServer(t, loose)
	token, rec := signUp(t, srv, "dev_pk_user")
	rawUID := strconv.FormatInt(userID(t, srv, token), 10)
	wantUID := "dev:" + rawUID

	code, opts := request(t, "POST", srv.URL+"/api/me/passkeys/options", token, map[string]string{"recovery": rec})
	if code != 200 {
		t.Fatalf("passkeys options: %d %v", code, opts)
	}
	gotUID, err := base64.StdEncoding.DecodeString(opts["user_id"].(string))
	if err != nil || string(gotUID) != wantUID {
		t.Fatalf("options user_id = %q (%v), want %q", string(gotUID), err, wantUID)
	}
	ch, _ := base64.StdEncoding.DecodeString(opts["challenge"].(string))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("dev_pk_cred_0001")
	if code, out := request(t, "POST", srv.URL+"/api/me/passkeys", token, map[string]any{
		"id": credID, "client_data": clientData("webauthn.create", ch, "https://taishe.tw"), "attestation": attestation(key, credID, authHead("taishe.tw", 0x5d)), "label": "iPhone",
	}); code != 204 {
		t.Fatalf("add passkey: %d %v", code, out)
	}

	// 不帶前綴的 userHandle 應被拒絕，帶 dev: 前綴才可登入與二次確認
	badCh := challengeFrom(t, srv.URL+"/api/login/passkey/options", "", nil)
	if code, _ := request(t, "POST", srv.URL+"/api/login/passkey", "", assertion(key, credID, []byte(rawUID), badCh, "https://taishe.tw", "taishe.tw", 0x1d)); code != 401 {
		t.Fatalf("unprefixed userHandle should fail 401, got %d", code)
	}
	okCh := challengeFrom(t, srv.URL+"/api/login/passkey/options", "", nil)
	code, in := request(t, "POST", srv.URL+"/api/login/passkey", "", assertion(key, credID, []byte(wantUID), okCh, "https://taishe.tw", "taishe.tw", 0x1d))
	if code != 200 || in["token"] == "" {
		t.Fatalf("prefixed passkey login: %d %v", code, in)
	}
	confirmCh := challengeFrom(t, srv.URL+"/api/me/confirm", in["token"].(string), nil)
	if code, out := request(t, "POST", srv.URL+"/api/me/recovery", in["token"].(string), assertion(key, credID, []byte(wantUID), confirmCh, "https://taishe.tw", "taishe.tw", 0x1d)); code != 200 || out["recovery"] == "" {
		t.Fatalf("prefixed confirm recovery: %d %v", code, out)
	}
}

func makeRevokedTar(t *testing.T, updateDate string, passnos []string, corruptSHA bool) []byte {
	t.Helper()
	var xmlBuf strings.Builder
	xmlBuf.WriteString("<?xml version=\"1.0\" encoding=\"ANSI_X3.4-1968\"?>\r\n")
	fmt.Fprintf(&xmlBuf, "    <RevokePassnoList update_date=\"%s\">\r\n", updateDate)
	for _, p := range passnos {
		fmt.Fprintf(&xmlBuf, "    <revoke passno=\"%s\"/>\r\n", p)
	}
	xmlBuf.WriteString("</RevokePassnoList>\r\n")
	xmlBytes := []byte(xmlBuf.String())
	sum := sha256.Sum256(xmlBytes)
	sumHex := hex.EncodeToString(sum[:])
	if corruptSHA {
		sumHex = strings.Repeat("0", 64)
	}
	sumBytes := []byte(sumHex + "  revoke_passno.xml\n")

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	writeEntry := func(name string, body []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry("revoke_passno.xml", xmlBytes)
	writeEntry("sha256sum.txt", sumBytes)
	writeEntry("manifest.csv", []byte("name,schema,description\nrevoke_passno.xml,schema-revoke_passno.csv,revoke\n"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return tarBuf.Bytes()
}

func TestRevokedPassportsEnforcement(t *testing.T) {
	root, rootKey, cscaPath := sharedCSCA(t)
	verifyKey := bytes.Repeat([]byte{7}, 32)
	t.Setenv("TAISHE_CSCA", cscaPath)
	t.Setenv("TAISHE_VERIFY_KEY", hex.EncodeToString(verifyKey))
	t.Setenv("TAISHE_MEDIA", t.TempDir())

	// 1. 尚未載入名單（或 nil）一律 fail-closed 回 503，不放行
	coldDB := openDB(filepath.Join(t.TempDir(), "cold.db"))
	defer coldDB.Close()
	coldSrv := httptest.NewServer(routes(t.Context(), coldDB, loose, newLocalVerifier(verifyKey), nil))
	defer coldSrv.Close()
	dg1Cold, sodCold := fakePassportDoc(t, root, rootKey, "309999999", nextTaiwanID(), "900101", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", coldSrv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Cold, "sod": sodCold, "accepted_terms": true}); code != 503 || out["code"] != "revoked_unavailable" {
		t.Fatalf("cold start should return 503 revoked_unavailable, got %d %v", code, out)
	}
	var unavailCount int
	_ = coldDB.QueryRow(`SELECT count(*) FROM passport_attempts WHERE result = 'revoked_unavailable'`).Scan(&unavailCount)
	if unavailCount != 1 {
		t.Fatalf("want 1 revoked_unavailable attempt, got %d", unavailCount)
	}

	// 2. 正常運作：擋掉已註銷新註冊、已註銷掛失新照奪帳、已註銷無戶籍國民護照
	revoked := newStaticRevokedStore("301234567", "302222222", "308888888", "D88888888")
	db := openDB(filepath.Join(t.TempDir(), "revoked.db"))
	defer db.Close()
	srv := httptest.NewServer(routes(t.Context(), db, loose, newLocalVerifier(verifyKey), revoked))
	defer srv.Close()

	// 已註銷普通護照不能註冊
	dg1Rev, sodRev := fakePassportDoc(t, root, rootKey, "301234567", nextTaiwanID(), "900101", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Rev, "sod": sodRev, "accepted_terms": true}); code != 422 || out["code"] != "revoked" {
		t.Fatalf("revoked passport should fail 422 revoked, got %d %v", code, out)
	}

	// 已過期且也在註銷名單的護照，優先回 expired
	dg1Exp, sodExp := fakePassportDoc(t, root, rootKey, "301234567", nextTaiwanID(), "900101", time.Now().AddDate(0, 0, -2))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Exp, "sod": sodExp, "accepted_terms": true}); code != 422 || out["code"] != "expired" {
		t.Fatalf("expired passport should return 422 expired, got %d %v", code, out)
	}

	// 外交／公務護照未在名單可通過，在名單一樣會被擋
	dg1DipOK, sodDipOK := fakePassportDoc(t, root, rootKey, "D12345678", nextTaiwanID(), "900101", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1DipOK, "sod": sodDipOK, "accepted_terms": true}); code != 200 || out["ticket"] == "" {
		t.Fatalf("valid diplomatic passport should pass, got %d %v", code, out)
	}
	dg1DipRev, sodDipRev := fakePassportDoc(t, root, rootKey, "D88888888", nextTaiwanID(), "900101", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1DipRev, "sod": sodDipRev, "accepted_terms": true}); code != 422 || out["code"] != "revoked" {
		t.Fatalf("revoked diplomatic passport should fail 422 revoked, got %d %v", code, out)
	}

	// 無戶籍國民已註銷護照也不能註冊
	dg1NWOHR, sodNWOHR := fakePassportDoc(t, root, rootKey, "308888888", "", "900101", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1NWOHR, "sod": sodNWOHR, "accepted_terms": true}); code != 422 || out["code"] != "revoked" {
		t.Fatalf("revoked NWOHR passport should fail 422 revoked, got %d %v", code, out)
	}

	// 掛失新護照（效期較新）絕不能用來奪帳（replace_ok），也不應觸發原帳號安全通知
	victimID := nextTaiwanID()
	dg1Orig, sodOrig := fakePassportDoc(t, root, rootKey, "301111111", victimID, "900101", time.Now().AddDate(2, 0, 0))
	code, vOrig := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Orig, "sod": sodOrig, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("orig verify: %d %v", code, vOrig)
	}
	code, created := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{"ticket": vOrig["ticket"], "handle": "rev_victim", "display_name": "原主", "accepted_terms": true})
	if code != 201 {
		t.Fatalf("create victim: %d %v", code, created)
	}
	dg1StolenNewer, sodStolenNewer := fakePassportDoc(t, root, rootKey, "302222222", victimID, "900101", time.Now().AddDate(6, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1StolenNewer, "sod": sodStolenNewer, "accepted_terms": true}); code != 422 || out["code"] != "revoked" {
		t.Fatalf("revoked newer passport must be blocked before replace_ok, got %d %v", code, out)
	}
	var secNotifs int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE kind = 'security'`).Scan(&secNotifs)
	if secNotifs != 0 {
		t.Fatalf("revoked passport should not trigger security notification oracle, got %d", secNotifs)
	}
	// 真正有效的新護照仍可正常換照覆蓋
	dg1ValidNewer, sodValidNewer := fakePassportDoc(t, root, rootKey, "303333333", victimID, "900101", time.Now().AddDate(7, 0, 0))
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1ValidNewer, "sod": sodValidNewer, "accepted_terms": true}); code != 200 || out["replaces"] != true {
		t.Fatalf("valid newer passport should replace, got %d %v", code, out)
	}

	var revCount int
	_ = db.QueryRow(`SELECT count(*) FROM passport_attempts WHERE result = 'revoked'`).Scan(&revCount)
	if revCount != 4 {
		t.Fatalf("want 4 revoked attempts, got %d", revCount)
	}
}

func TestRevokedPassportsSyncAndSecurity(t *testing.T) {
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	nowFixed := time.Date(2026, 12, 28, 10, 30, 0, 0, loc)

	var (
		mu          sync.Mutex
		primaryMode = "ok"
		tarPayload  = makeRevokedTar(t, "12/28/2026", []string{"309999999", "301111111", "301111111", "305555555"}, false)
		metaTarget  = ""
	)
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(makeRevokedTar(t, "12/28/2026", []string{"301111111", "305555555", "309999999"}, false))
	}))
	defer evilSrv.Close()

	var mockSrv *httptest.Server
	mockSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mode, payload, target := primaryMode, tarPayload, metaTarget
		mu.Unlock()
		switch r.URL.Path {
		case "/dl-old.html":
			switch mode {
			case "ok":
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(payload)
			case "404":
				http.NotFound(w, r)
			case "html":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Write([]byte("<html><body>File Not Found</body></html>"))
			case "redirect-evil":
				http.Redirect(w, r, evilSrv.URL+"/dl.tar", http.StatusFound)
			}
		case "/dl-new.html":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(payload)
		case "/meta":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"distribution": []map[string]any{
						{"resourceFormat": "TAR", "resourceDownloadUrl": target},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockSrv.Close()

	// 1. 正常同步、寫入二進位快取、重載、去重排序查詢
	cachePath := filepath.Join(t.TempDir(), "revoked-passports.bin")
	store := newRevokedStoreWithURLs(cachePath, mockSrv.URL+"/dl-old.html", mockSrv.URL+"/meta", 3)
	store.now = func() time.Time { return nowFixed }
	snap, err := store.sync(context.Background())
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if snap.updateDate != "2026-12-28" || len(snap.entries) != 3 {
		t.Fatalf("want 2026-12-28 with 3 unique entries, got %s (%d)", snap.updateDate, len(snap.entries))
	}
	if rev, ready := store.check("305555555"); !ready || !rev {
		t.Fatalf("expected 305555555 revoked, got rev=%v ready=%v", rev, ready)
	}
	if rev, ready := store.check("300000000"); !ready || rev {
		t.Fatalf("expected 300000000 clean, got rev=%v ready=%v", rev, ready)
	}

	// 重新從磁碟載入快取
	reloaded := newRevokedStoreWithURLs(cachePath, mockSrv.URL+"/dl-old.html", mockSrv.URL+"/meta", 3)
	if err := reloaded.load(); err != nil {
		t.Fatalf("reload cache: %v", err)
	}
	if rev, ready := reloaded.check("309999999"); !ready || !rev {
		t.Fatalf("reloaded cache missed 309999999")
	}

	// 2. 快取檔遭竄改 1 bit 必須被 SHA-256 揪出
	rawCache, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	badCache := filepath.Join(t.TempDir(), "corrupt.bin")
	rawCache[len(rawCache)/2] ^= 0xff
	if err := os.WriteFile(badCache, rawCache, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRevokedCache(badCache, 3); err == nil {
		t.Fatal("corrupted cache should fail SHA-256 verification")
	}

	// 3. 各種防投毒檢查：錯誤 SHA-256、筆數低於下限、無效號碼、未來日期、日期倒退
	cases := []struct {
		name string
		tar  []byte
	}{
		{"bad-sha256", makeRevokedTar(t, "12/28/2026", []string{"301111111", "302222222", "303333333"}, true)},
		{"too-few", makeRevokedTar(t, "12/28/2026", []string{"301111111", "302222222"}, false)},
		{"bad-passno", makeRevokedTar(t, "12/28/2026", []string{"301111111", "BAD!12345", "303333333"}, false)},
		{"future-date", makeRevokedTar(t, "01/15/2027", []string{"301111111", "302222222", "303333333"}, false)},
		{"rollback-date", makeRevokedTar(t, "12/27/2026", []string{"301111111", "302222222", "303333333"}, false)},
	}
	for _, tc := range cases {
		mu.Lock()
		primaryMode = "ok"
		tarPayload = tc.tar
		mu.Unlock()
		if _, err := store.sync(context.Background()); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
		if cur := store.snapshot(); cur == nil || cur.updateDate != "2026-12-28" || len(cur.entries) != 3 {
			t.Fatalf("%s: existing valid snapshot should remain intact", tc.name)
		}
	}

	// 4. 跨站重新導向必須被拒絕（防 SSRF）
	mu.Lock()
	primaryMode = "redirect-evil"
	mu.Unlock()
	if _, err := store.sync(context.Background()); err == nil {
		t.Fatal("cross-host redirect should be rejected")
	}

	// 5. 原始網址 404 且中繼資料指向惡意外部主機必須被拒絕
	mu.Lock()
	primaryMode = "404"
	metaTarget = evilSrv.URL + "/dl.tar"
	mu.Unlock()
	if _, err := store.sync(context.Background()); err == nil {
		t.Fatal("evil host from metadata API should be rejected")
	}

	// 6. 原始網址 404 或回傳 HTML 錯誤頁時，自動向開放平臺查到合法新網址自癒
	for _, brokenMode := range []string{"404", "html"} {
		healStore := newRevokedStoreWithURLs(filepath.Join(t.TempDir(), brokenMode+".bin"), mockSrv.URL+"/dl-old.html", mockSrv.URL+"/meta", 3)
		healStore.now = func() time.Time { return nowFixed }
		mu.Lock()
		primaryMode = brokenMode
		metaTarget = mockSrv.URL + "/dl-new.html"
		tarPayload = makeRevokedTar(t, "12/28/2026", []string{"301111111", "304444444", "307777777"}, false)
		mu.Unlock()
		healed, err := healStore.sync(context.Background())
		if err != nil {
			t.Fatalf("self-heal from %s failed: %v", brokenMode, err)
		}
		if !healed.has("307777777") {
			t.Fatalf("self-heal from %s missing entry", brokenMode)
		}
	}

	// 7. 驗證正式環境 HTTPS 主機白名單規則
	prodPrimary := defaultRevokedURL
	for _, tc := range []struct {
		u    string
		want bool
	}{
		{"https://www.boca.gov.tw/dl-9999.html", true},
		{"https://opendata.boca.gov.tw/revoke.tar", true},
		{"https://boca.gov.tw/revoke.tar", true},
		{"http://www.boca.gov.tw/dl-9999.html", false},
		{"https://evil-boca.gov.tw/revoke.tar", false},
		{"https://169.254.169.254/latest/meta-data", false},
		{"https://user@www.boca.gov.tw/dl-9999.html", false},
	} {
		if got := isAllowedRevokedURL(tc.u, prodPrimary); got != tc.want {
			t.Fatalf("isAllowedRevokedURL(%q) = %v, want %v", tc.u, got, tc.want)
		}
	}
}

func TestRevokedPassportsAlertsScheduleAndAdminCLI(t *testing.T) {
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	curTime := time.Date(2026, 12, 28, 10, 30, 0, 0, loc)

	var failHTTP atomic.Bool
	failHTTP.Store(true)
	var serveDate atomic.Value
	serveDate.Store("12/28/2026")

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failHTTP.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(makeRevokedTar(t, serveDate.Load().(string), []string{"301111111", "302222222", "303333333"}, false))
	}))
	defer mockSrv.Close()

	var alerts []revokedAlert
	cachePath := filepath.Join(t.TempDir(), "alerts.bin")
	store := newRevokedStoreWithURLs(cachePath, mockSrv.URL+"/dl.tar", "", 3)
	store.now = func() time.Time { return curTime }
	store.alert = func(subject, msg string) {
		alerts = append(alerts, revokedAlert{subject: subject, msg: msg})
	}

	// 冷啟動失敗應立即告警一次，冷卻期內不重複洗版
	if _, err := store.sync(context.Background()); err == nil {
		t.Fatal("expected cold-start sync error")
	}
	if len(alerts) != 1 || alerts[0].subject != "[Taishe Revoked List] Unavailable" {
		t.Fatalf("expected immediate Unavailable alert, got %+v", alerts)
	}
	curTime = curTime.Add(time.Hour)
	_, _ = store.sync(context.Background())
	if len(alerts) != 1 {
		t.Fatalf("cooldown should suppress repeat alert, got %d", len(alerts))
	}

	// 恢復正常載入名單，之後再遇暫時斷線 23 小時不應告警，滿 24 小時才告警
	failHTTP.Store(false)
	if _, err := store.sync(context.Background()); err != nil {
		t.Fatalf("recovery sync failed: %v", err)
	}
	alerts = nil
	failHTTP.Store(true)
	curTime = curTime.Add(24 * time.Hour)
	_, _ = store.sync(context.Background()) // firstFailAt
	curTime = curTime.Add(23 * time.Hour)
	_, _ = store.sync(context.Background())
	if len(alerts) != 0 {
		t.Fatalf("should not alert before 24h continuous failure, got %+v", alerts)
	}
	curTime = curTime.Add(2 * time.Hour) // 滿 25 小時
	_, _ = store.sync(context.Background())
	if len(alerts) != 1 || alerts[0].subject != "[Taishe Revoked List] Sync Failing >24h" {
		t.Fatalf("expected Sync Failing >24h alert, got %+v", alerts)
	}

	// 連假測試：名單日期停在 9 天前（春節連假）不告警，滿 14 天才發 Data Stale >14d
	failHTTP.Store(false)
	alerts = nil
	curTime = time.Date(2027, 1, 6, 10, 30, 0, 0, loc) // 距 2026-12-28 滿 9 天
	if _, err := store.sync(context.Background()); err != nil {
		t.Fatalf("holiday sync failed: %v", err)
	}
	if len(alerts) != 0 {
		t.Fatalf("9-day holiday lag should not alert, got %+v", alerts)
	}
	curTime = time.Date(2027, 1, 11, 10, 30, 0, 0, loc) // 距 2026-12-28 滿 14 天
	if _, err := store.sync(context.Background()); err != nil {
		t.Fatalf("stale sync failed: %v", err)
	}
	if len(alerts) != 1 || alerts[0].subject != "[Taishe Revoked List] Data Stale >14d" {
		t.Fatalf("expected Data Stale >14d alert, got %+v", alerts)
	}

	// 排程判斷驗證
	snapToday := &revokedSnapshot{updateDate: "2026-12-28", fetchedAt: time.Date(2026, 12, 28, 10, 20, 0, 0, loc)}
	t1030 := time.Date(2026, 12, 28, 10, 30, 0, 0, loc)
	if shouldSyncRevokedNow(t1030, snapToday) {
		t.Fatal("already has today's list, should not sync immediately")
	}
	if d := nextRevokedSyncDelay(t1030, snapToday, 0); d < 23*time.Hour || d > 24*time.Hour {
		t.Fatalf("want ~23h45m until tomorrow 10:15, got %v", d)
	}
	snapYesterday := &revokedSnapshot{updateDate: "2026-12-27", fetchedAt: time.Date(2026, 12, 27, 10, 20, 0, 0, loc)}
	if !shouldSyncRevokedNow(t1030, snapYesterday) {
		t.Fatal("past 10:15 with yesterday's list should sync immediately")
	}
	if d := nextRevokedSyncDelay(t1030, snapYesterday, 0); d != time.Hour {
		t.Fatalf("same-day late BOCA publish should retry in 1h, got %v", d)
	}

	// admin revoked-passports status / check CLI 驗證
	dbPath := filepath.Join(t.TempDir(), "cli.db")
	cliCache := revokedCachePath(dbPath)
	if err := saveRevokedCache(cliCache, &revokedSnapshot{
		updateDate: "2026-12-28",
		fetchedAt:  t1030.UTC(),
		entries:    [][9]byte{{'3', '0', '1', '1', '1', '1', '1', '1', '1'}},
	}); err != nil {
		t.Fatal(err)
	}
	// adminRevokedPassports 使用 minRevokedPassports，先造一份滿 100,000 筆的快取驗 CLI 完整流程
	fullEntries := make([][9]byte, minRevokedPassports)
	for i := range minRevokedPassports {
		k, _ := packPassportNumber(fmt.Sprintf("%09d", 300000000+i))
		fullEntries[i] = k
	}
	if err := saveRevokedCache(cliCache, &revokedSnapshot{
		updateDate: "2026-12-28",
		fetchedAt:  t1030.UTC(),
		entries:    fullEntries,
	}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := adminRevokedPassports(dbPath, []string{"status"}, &out); err != nil {
		t.Fatalf("admin status: %v", err)
	}
	if !strings.Contains(out.String(), "資料日期：2026-12-28") || !strings.Contains(out.String(), "筆數：100000") {
		t.Fatalf("unexpected status output: %s", out.String())
	}
	out.Reset()
	if err := adminRevokedPassports(dbPath, []string{"check", "300000042"}, &out); err != nil {
		t.Fatalf("admin check hit: %v", err)
	}
	if !strings.Contains(out.String(), "已註銷") {
		t.Fatalf("expected hit output, got %s", out.String())
	}
	out.Reset()
	if err := adminRevokedPassports(dbPath, []string{"check", "399999999"}, &out); err != nil {
		t.Fatalf("admin check miss: %v", err)
	}
	if !strings.Contains(out.String(), "未在註銷名單中") {
		t.Fatalf("expected miss output, got %s", out.String())
	}
}

func TestAuditFixesModerationAndEvidence(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, amyRec := signUp(t, srv, "aud_amy")
	ben, _ := signUp(t, srv, "aud_ben")
	cat, _ := signUp(t, srv, "aud_cat")

	// 1. Critical：admin dismiss 不可解除同圖片上其他 authority／moderation 存證的 held_until
	code, up := upload(t, srv, amy, coloredPNG(t, color.RGBA{200, 50, 50, 255}))
	if code != 201 {
		t.Fatalf("upload: %d %v", code, up)
	}
	photoName := up["name"].(string)
	code, postOut := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{
		"board_id": boardChat, "title": "附圖存證貼文", "text": "內文", "photos": []string{photoName},
	})
	if code != 201 {
		t.Fatalf("create post: %d %v", code, postOut)
	}
	pid := int64(postOut["id"].(float64))
	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"hold", "post", strconv.FormatInt(pid, 10), "警方函調", "--trigger", "authority"}, &buf); err != nil {
		t.Fatalf("admin hold authority: %v", err)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pid, "reason": "spam"}); code != 204 {
		t.Fatalf("report post: %d", code)
	}
	var rid int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE target_id = ? ORDER BY id DESC LIMIT 1`, pid).Scan(&rid)
	if err := runAdminDB(db, []string{"dismiss", strconv.FormatInt(rid, 10)}, &buf); err != nil {
		t.Fatalf("admin dismiss: %v", err)
	}
	var heldUntil sql.NullString
	_ = db.QueryRow(`SELECT held_until FROM media WHERE name = ?`, photoName).Scan(&heldUntil)
	if !heldUntil.Valid || heldUntil.String == "" {
		t.Fatalf("authority legal hold on media %s was wiped by admin dismiss", photoName)
	}

	// 2. High：admin revoke 主動撤銷的案件不可再申訴
	if err := runAdminDB(db, []string{"action", "aud_amy", "規則 1", "warn", "測試警告"}, &buf); err != nil {
		t.Fatalf("admin warn: %v", err)
	}
	var warnLogID int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE action = 'warn' ORDER BY id DESC LIMIT 1`).Scan(&warnLogID)
	if err := runAdminDB(db, []string{"revoke", strconv.FormatInt(warnLogID, 10), "主動撤銷"}, &buf); err != nil {
		t.Fatalf("admin revoke warn: %v", err)
	}
	_, appealItems := requestList(t, "GET", srv.URL+"/api/me/appeals", amy)
	for _, it := range appealItems {
		if int64(it["log_id"].(float64)) == warnLogID && it["can_appeal"].(bool) {
			t.Fatalf("revoked log must not be appealable: %v", it)
		}
	}
	if code, _ := request(t, "POST", srv.URL+"/api/appeals", amy, map[string]any{"log_id": warnLogID, "reason": "想重送申訴"}); code != 409 {
		t.Fatalf("appealing revoked log: want 409, got %d", code)
	}
	var mlStatus, mlResolution string
	_ = db.QueryRow(`SELECT appeal_status, resolution FROM moderation_logs WHERE id = ?`, warnLogID).Scan(&mlStatus, &mlResolution)
	if mlStatus != "revoked" || mlResolution != "主動撤銷" {
		t.Fatalf("moderation_logs after revoke: status=%q resolution=%q", mlStatus, mlResolution)
	}

	// 3. High：刪除「暫時隱藏中」的留言須清掉 hidden_at 並讓父貼文 replies 歸零、不留幽靈隱藏殼
	code, repOut := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pid), ben, map[string]any{"text": "暫時隱藏留言"})
	if code != 201 {
		t.Fatalf("create reply: %d %v", code, repOut)
	}
	repID := int64(repOut["id"].(float64))
	if err := runAdminDB(db, []string{"hide", strconv.FormatInt(repID, 10), "人工暫隱"}, &buf); err != nil {
		t.Fatalf("admin hide: %v", err)
	}
	if code, _ := request(t, "DELETE", srv.URL+fmt.Sprintf("/api/forum/posts/%d", repID), ben, nil); code != 204 {
		t.Fatalf("delete hidden reply: want 204, got %d", code)
	}
	var hidAt sql.NullString
	var pReplies int
	_ = db.QueryRow(`SELECT hidden_at FROM forum_posts WHERE id = ?`, repID).Scan(&hidAt)
	_ = db.QueryRow(`SELECT replies FROM forum_posts WHERE id = ?`, pid).Scan(&pReplies)
	if hidAt.Valid || pReplies != 0 {
		t.Fatalf("deleted hidden reply left dirty state: hidden_at=%v parent.replies=%d", hidAt, pReplies)
	}
	_, repsAfter := request(t, "GET", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pid), "", nil)
	if posts, _ := repsAfter["posts"].([]any); len(posts) != 0 {
		t.Fatalf("deleted hidden reply still visible as ghost: %v", posts)
	}

	// 4. 合併回覆通知後刪除最新回覆，不可抹掉先前他人的未讀通知
	code, r1Out := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pid), ben, map[string]any{"text": "第一則回覆"})
	if code != 201 {
		t.Fatalf("r1: %d", code)
	}
	code, r2Out := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pid), cat, map[string]any{"text": "第二則回覆"})
	if code != 201 {
		t.Fatalf("r2: %d", code)
	}
	r2ID := int64(r2Out["id"].(float64))
	_ = r1Out
	if code, _ := request(t, "DELETE", srv.URL+fmt.Sprintf("/api/forum/posts/%d", r2ID), cat, nil); code != 204 {
		t.Fatalf("delete r2: %d", code)
	}
	var replyNotifs int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'reply' AND post_id = ?`, userID(t, srv, amy), pid).Scan(&replyNotifs)
	if replyNotifs != 1 {
		t.Fatalf("deleting latest merged reply erased earlier reply notification: count=%d", replyNotifs)
	}

	// 5. 未登入訪客用整數 ID 開啟「已移除且 0 回覆」的貼文與留言端點須回 200（支援 Universal Link），已刪除孤兒仍回 404
	code, pRemOut := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": boardChat, "title": "發錯版貼文", "text": "內文"})
	if code != 201 {
		t.Fatalf("create wrong-board post: %d", code)
	}
	pRemID := int64(pRemOut["id"].(float64))
	// 先建一則重大檢舉（抓三項存證），再用 wrong-board 處理：應剝除該檢舉存證的 dedup_key 與 write_ips
	if code, _ := request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pRemID, "reason": "violence"}); code != 204 {
		t.Fatalf("urgent report on wrong-board post: %d", code)
	}
	var wbRid int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE target_id = ? ORDER BY id DESC LIMIT 1`, pRemID).Scan(&wbRid)
	if err := runAdminDB(db, []string{"wrong-board", strconv.FormatInt(wbRid, 10)}, &buf); err != nil {
		t.Fatalf("admin wrong-board: %v", err)
	}
	var wbSnap string
	var wbDedup []byte
	_ = db.QueryRow(`SELECT snapshot_json, dedup_key FROM legal_holds WHERE trigger_kind = 'report' AND target_id = ? ORDER BY id DESC LIMIT 1`, pRemID).Scan(&wbSnap, &wbDedup)
	if len(wbDedup) != 0 || strings.Contains(wbSnap, "write_ips") {
		t.Fatalf("wrong-board did not strip serious evidence: dedupLen=%d snap=%s", len(wbDedup), wbSnap)
	}
	if code, shell := request(t, "GET", srv.URL+fmt.Sprintf("/api/forum/posts/%d", pRemID), "", nil); code != 200 || shell["state"] != "removed" {
		t.Fatalf("guest numeric removed post: want 200 removed, got %d %v", code, shell)
	}
	if code, _ := request(t, "GET", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pRemID), "", nil); code != 200 {
		t.Fatalf("guest numeric removed post replies: want 200, got %d", code)
	}

	// wrong-board 不可對已刪除貼文執行
	code, pDelOut := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": boardChat, "title": "先被檢舉後刪除", "text": "內文"})
	if code != 201 {
		t.Fatalf("create del post: %d", code)
	}
	pDelID := int64(pDelOut["id"].(float64))
	if code, _ := request(t, "POST", srv.URL+"/api/reports", ben, map[string]any{"kind": "post", "id": pDelID, "reason": "wrong_board"}); code != 204 {
		t.Fatalf("report del post: %d", code)
	}
	var delRid int64
	_ = db.QueryRow(`SELECT id FROM reports WHERE target_id = ? ORDER BY id DESC LIMIT 1`, pDelID).Scan(&delRid)
	if code, _ := request(t, "DELETE", srv.URL+fmt.Sprintf("/api/forum/posts/%d", pDelID), amy, nil); code != 204 {
		t.Fatalf("delete pDel: %d", code)
	}
	if err := runAdminDB(db, []string{"wrong-board", strconv.FormatInt(delRid, 10)}, &buf); err == nil {
		t.Fatalf("wrong-board on deleted post should fail")
	}

	// 6. 永久停權立即清除該帳號送出的回覆（含連發合併通知）；雙重停權只撤銷一筆仍維持停權
	code, pSuspOut := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": boardChat, "title": "測試停權清通知", "text": "內文"})
	if code != 201 {
		t.Fatalf("create pSusp: %d", code)
	}
	pSuspID := int64(pSuspOut["id"].(float64))
	if code, _ := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pSuspID), ben, map[string]any{"text": "騷擾一"}); code != 201 {
		t.Fatalf("ben reply 1: %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+fmt.Sprintf("/api/forum/posts/%d/replies", pSuspID), ben, map[string]any{"text": "騷擾二"}); code != 201 {
		t.Fatalf("ben reply 2: %d", code)
	}
	if err := runAdminDB(db, []string{"action", "aud_ben", "規則 12", "suspend", "第一次停權"}, &buf); err != nil {
		t.Fatalf("first suspend: %v", err)
	}
	var amyNotifsAfterSusp int
	_ = db.QueryRow(`SELECT count(*) FROM notifications WHERE user_id = ? AND kind = 'reply' AND post_id = ?`, userID(t, srv, amy), pSuspID).Scan(&amyNotifsAfterSusp)
	if amyNotifsAfterSusp != 0 {
		t.Fatalf("suspending author did not purge victim's reply notifications: %d", amyNotifsAfterSusp)
	}
	var suspLog1 int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE action = 'suspend' ORDER BY id DESC LIMIT 1`).Scan(&suspLog1)
	if err := runAdminDB(db, []string{"action", "aud_ben", "規則 11", "suspend", "第二次停權"}, &buf); err != nil {
		t.Fatalf("second suspend: %v", err)
	}
	var suspLog2 int64
	_ = db.QueryRow(`SELECT id FROM moderation_logs WHERE action = 'suspend' ORDER BY id DESC LIMIT 1`).Scan(&suspLog2)
	if err := runAdminDB(db, []string{"revoke", strconv.FormatInt(suspLog2, 10), "撤銷第二筆"}, &buf); err != nil {
		t.Fatalf("revoke second suspend: %v", err)
	}
	var stillSusp sql.NullString
	var curSuspLog sql.NullInt64
	_ = db.QueryRow(`SELECT suspended_at, suspend_log_id FROM users WHERE handle = 'aud_ben'`).Scan(&stillSusp, &curSuspLog)
	if !stillSusp.Valid || !curSuspLog.Valid || curSuspLog.Int64 != suspLog1 {
		t.Fatalf("revoking second suspend wrongly unsuspended user with standing first suspend: susp=%v log=%v want=%d", stillSusp, curSuspLog, suspLog1)
	}
	if err := runAdminDB(db, []string{"revoke", strconv.FormatInt(suspLog1, 10), "撤銷第一筆"}, &buf); err != nil {
		t.Fatalf("revoke first suspend: %v", err)
	}
	_ = db.QueryRow(`SELECT suspended_at FROM users WHERE handle = 'aud_ben'`).Scan(&stillSusp)
	if stillSusp.Valid {
		t.Fatalf("revoking all suspends should unsuspend user")
	}

	// 7. ban-deleted 拒絕仍在 users 裡的帳號，刪帳後會自動結案未處理檢舉並拒絕重複 ban-deleted
	if code, _ := request(t, "POST", srv.URL+"/api/reports", cat, map[string]any{"kind": "post", "id": pid, "reason": "csae"}); code != 204 {
		t.Fatalf("csae report: %d", code)
	}
	var csaeHold int64
	_ = db.QueryRow(`SELECT id FROM legal_holds WHERE trigger_kind = 'report' AND target_id = ? AND dedup_key IS NOT NULL ORDER BY id DESC LIMIT 1`, pid).Scan(&csaeHold)
	if err := runAdminDB(db, []string{"ban-deleted", strconv.FormatInt(csaeHold, 10), "規則 11", "帳號還在就呼叫"}, &buf); err == nil {
		t.Fatalf("ban-deleted should fail while user still exists")
	}
	if code, _ := request(t, "DELETE", srv.URL+"/api/me", amy, map[string]any{"recovery": amyRec}); code != 204 {
		t.Fatalf("delete amy: %d", code)
	}
	if err := runAdminDB(db, []string{"ban-deleted", strconv.FormatInt(csaeHold, 10), "規則 11", "刪帳追認"}, &buf); err != nil {
		t.Fatalf("ban-deleted after account delete: %v", err)
	}
	var openAfterBan int
	_ = db.QueryRow(`SELECT count(*) FROM reports WHERE target_id = ? AND resolved_at IS NULL`, pid).Scan(&openAfterBan)
	if openAfterBan != 0 {
		t.Fatalf("ban-deleted did not resolve open reports: %d", openAfterBan)
	}
	if err := runAdminDB(db, []string{"ban-deleted", strconv.FormatInt(csaeHold, 10), "規則 11", "重複追認"}, &buf); err == nil {
		t.Fatalf("duplicate ban-deleted should fail instead of overwriting case_code")
	}
}

func TestAuditFixesSecurityAndParsing(t *testing.T) {
	// 1. High：stripJPEGMetadata 須清除漸進式掃描之間的 APP1、非 ICC 的 APP2（MPF）以及 EOI 尾端夾帶檔，同時保留 ICC_PROFILE
	var jpgBuf bytes.Buffer
	_ = jpeg.Encode(&jpgBuf, image.NewRGBA(image.Rect(0, 0, 16, 16)), nil)
	baseJPG := jpgBuf.Bytes()
	if len(baseJPG) < 4 || baseJPG[len(baseJPG)-2] != 0xff || baseJPG[len(baseJPG)-1] != 0xd9 {
		t.Fatalf("unexpected encoded JPEG shape")
	}
	iccPayload := append([]byte("ICC_PROFILE\x00"), []byte{1, 1, 'P', '3'}...)
	iccSeg := append([]byte{0xff, 0xe2, byte((len(iccPayload) + 2) >> 8), byte(len(iccPayload) + 2)}, iccPayload...)
	mpfPayload := []byte("MPF\x00TRAILER_PTR")
	mpfSeg := append([]byte{0xff, 0xe2, byte((len(mpfPayload) + 2) >> 8), byte(len(mpfPayload) + 2)}, mpfPayload...)
	midExifPayload := []byte("Exif\x00\x00GPS_MID_SCAN")
	midExifSeg := append([]byte{0xff, 0xe1, byte((len(midExifPayload) + 2) >> 8), byte(len(midExifPayload) + 2)}, midExifPayload...)
	trailingMPF := append([]byte{0xff, 0xd8, 0xff, 0xe1, 0x00, 0x10}, []byte("Exif\x00\x00GPS_END!!")...)

	crafted := make([]byte, 0, len(baseJPG)+128)
	crafted = append(crafted, 0xff, 0xd8)
	crafted = append(crafted, iccSeg...)
	crafted = append(crafted, mpfSeg...)
	crafted = append(crafted, baseJPG[2:len(baseJPG)-2]...) // 含 SOS 與掃描資料，到 EOI 前
	crafted = append(crafted, midExifSeg...)                // 模擬多掃描區段之間或 EOI 前夾帶 EXIF
	crafted = append(crafted, 0xff, 0xd9)                   // EOI
	crafted = append(crafted, trailingMPF...)               // 模擬 Ultra HDR／MPF 尾端副圖

	cleaned, ok := stripJPEGMetadata(crafted)
	if !ok {
		t.Fatalf("stripJPEGMetadata rejected valid crafted JPEG")
	}
	if !bytes.Contains(cleaned, []byte("ICC_PROFILE\x00")) {
		t.Fatalf("ICC_PROFILE should be preserved")
	}
	for _, forbidden := range []string{"MPF", "GPS_MID_SCAN", "GPS_END!!"} {
		if bytes.Contains(cleaned, []byte(forbidden)) {
			t.Fatalf("stripJPEGMetadata leaked %q", forbidden)
		}
	}
	if _, format, err := image.DecodeConfig(bytes.NewReader(cleaned)); err != nil || format != "jpeg" {
		t.Fatalf("cleaned JPEG failed DecodeConfig: %v %q", err, format)
	}
	// 缺少 EOI 的截斷 JPEG 必須拒收
	if _, ok := stripJPEGMetadata(baseJPG[:len(baseJPG)-2]); ok {
		t.Fatalf("truncated JPEG without EOI should be rejected")
	}

	// 2. Medium：webURLPattern 不可吃掉全形標點後的中文字與 @mention，同時保留網址中的中文路徑
	sample := "詳見https://www.cna.com.tw/news/123，請問@alice怎麼看？"
	if ms := extractMentions(sample); len(ms) != 1 || ms[0] != "alice" {
		t.Fatalf("extractMentions lost @alice after full-width comma: %v", ms)
	}
	htmlOut := string(linkify(sample, []string{"alice"}))
	if !strings.Contains(htmlOut, `href="https://www.cna.com.tw/news/123"`) || !strings.Contains(htmlOut, `href="/@alice">@alice</a>`) {
		t.Fatalf("linkify mishandled URL + full-width punctuation + mention: %s", htmlOut)
	}
	wikiHTML := string(linkify("參考 https://zh.wikipedia.org/wiki/台灣！"))
	if !strings.Contains(wikiHTML, `href="https://zh.wikipedia.org/wiki/台灣"`) {
		t.Fatalf("linkify broke Unicode URL path: %s", wikiHTML)
	}

	// 3. Medium：clientIP 取最右側合法 IP，拒收偽造字串
	r1 := httptest.NewRequest("GET", "/", nil)
	r1.RemoteAddr = "127.0.0.1:54321"
	r1.Header.Set("X-Forwarded-For", "spoofed-junk, 203.0.113.5")
	if got := clientIP(r1); got != "203.0.113.5" {
		t.Fatalf("clientIP rightmost valid: want 203.0.113.5, got %q", got)
	}
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.RemoteAddr = "127.0.0.1:54321"
	r2.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9")
	if got := clientIP(r2); got != "203.0.113.9" {
		t.Fatalf("clientIP two IPs: want 203.0.113.9, got %q", got)
	}
	r3 := httptest.NewRequest("GET", "/", nil)
	r3.RemoteAddr = "127.0.0.1:54321"
	r3.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := clientIP(r3); got != "127.0.0.1" {
		t.Fatalf("clientIP invalid xff fallback: want 127.0.0.1, got %q", got)
	}

	// 4. Medium：createAccount 重試快取在重換備用碼後立即失效
	srv, _ := testServer(t, loose)
	tk := passportTicketFor(t, srv, nextTaiwanID())
	clientRec, _ := newRecovery()
	code, created := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": tk, "handle": "idem_user", "recovery": clientRec, "accepted_terms": true,
	})
	if code != 201 {
		t.Fatalf("create with client recovery: %d %v", code, created)
	}
	tok := created["token"].(string)
	// 重試同組 (ticket, recovery) 應成功（斷線冪等）
	if code, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": tk, "handle": "idem_user", "recovery": clientRec, "accepted_terms": true,
	}); code != 201 {
		t.Fatalf("idempotent retry before rotation: want 201, got %d", code)
	}
	// 重換備用碼後，舊 (ticket, old_recovery) 不可再換發 session
	if code, _ := request(t, "POST", srv.URL+"/api/me/recovery", tok, map[string]any{"recovery": clientRec}); code != 200 {
		t.Fatalf("rotate recovery: %d", code)
	}
	if code, _ := request(t, "POST", srv.URL+"/api/accounts", "", map[string]any{
		"ticket": tk, "handle": "idem_user", "recovery": clientRec, "accepted_terms": true,
	}); code != 403 {
		t.Fatalf("replay after rotateRecovery should fail 403, got %d", code)
	}

	// 5. High：throttle 上限保護與 prune 回收
	th := newThrottle()
	for i := range maxThrottleKeys {
		if !th.allow(fmt.Sprintf("ip:%d", i), 1, time.Hour) {
			t.Fatalf("throttle rejected before cap at %d", i)
		}
	}
	if th.allow("ip:overflow", 1, time.Hour) {
		t.Fatalf("throttle should fail closed when saturated at maxThrottleKeys")
	}
	th.mu.Lock()
	past := time.Now().Add(-time.Minute)
	for k := range th.hits {
		th.hits[k] = []time.Time{past}
	}
	th.mu.Unlock()
	th.prune()
	if len(th.hits) != 0 || th.peak != 0 {
		t.Fatalf("throttle prune did not compact map: len=%d peak=%d", len(th.hits), th.peak)
	}
}

func TestExportMeFullAndPrivacyBoundary(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, amyRec := signUp(t, srv, "exp_amy")
	bob, _ := signUp(t, srv, "exp_bob")

	// Amy 新增通行密鑰、調整偏好設定
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkID := []byte("pk_export_00001")
	ch := challengeFrom(t, srv.URL+"/api/me/passkeys/options", amy, map[string]string{"recovery": amyRec})
	if code, out := request(t, "POST", srv.URL+"/api/me/passkeys", amy, map[string]any{
		"id": pkID, "client_data": clientData("webauthn.create", ch, "https://taishe.tw"), "attestation": attestation(key, pkID, authHead("taishe.tw", 0x5d)), "label": "iPhone",
	}); code != 204 {
		t.Fatalf("add passkey: %d %v", code, out)
	}
	if code, out := request(t, "PATCH", srv.URL+"/api/me", amy, map[string]any{"notify_like": false}); code != 200 {
		t.Fatalf("update prefs: %d %v", code, out)
	}

	// Amy 發文，Bob 按愛心後 Amy 編輯一次（跳過 5 分鐘無互動寬限期，留下公開編輯紀錄）
	_, pAmy := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "初版標題", "text": "初版內文"})
	amyPostID := int64(pAmy["id"].(float64))
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, amyPostID), bob, nil)
	if code, out := request(t, "PATCH", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, amyPostID), amy, map[string]any{"title": "二版標題", "text": "二版內文"}); code != 200 {
		t.Fatalf("edit post: %d %v", code, out)
	}

	// Bob 發兩篇文：Amy 都按愛心並靜音第一篇；第二篇隨後由 Bob 刪除（不得出現在 Amy 匯出裡）
	_, pBob1 := request(t, "POST", srv.URL+"/api/forum/posts", bob, map[string]any{"board_id": 3, "title": "Bob 公開文", "text": "保留公開"})
	bobPost1 := int64(pBob1["id"].(float64))
	_, pBob2 := request(t, "POST", srv.URL+"/api/forum/posts", bob, map[string]any{"board_id": 3, "title": "Bob 已刪文", "text": "不該外洩的已刪內容"})
	bobPost2 := int64(pBob2["id"].(float64))
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, bobPost1), amy, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/like", srv.URL, bobPost2), amy, nil)
	request(t, "PUT", fmt.Sprintf("%s/api/forum/posts/%d/mute", srv.URL, bobPost1), amy, nil)
	if code, out := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, bobPost2), bob, nil); code != 204 {
		t.Fatalf("delete bob post2: %d %v", code, out)
	}

	// Amy 檢舉 Bob，Bob 也反過來檢舉 Amy（Amy 匯出只能看到自己送出的檢舉，絕不可看到 Bob 檢舉自己）
	if code, out := request(t, "POST", srv.URL+"/api/reports", amy, map[string]any{"kind": "post", "id": bobPost1, "reason": "wrong_board", "note": "Amy 的檢舉備註"}); code != 204 {
		t.Fatalf("amy report: %d %v", code, out)
	}
	if code, out := request(t, "POST", srv.URL+"/api/reports", bob, map[string]any{"kind": "post", "id": amyPostID, "reason": "harassment", "note": "Bob 秘密檢舉 Amy"}); code != 204 {
		t.Fatalf("bob report: %d %v", code, out)
	}

	// 寫入一筆 Amy 的處置紀錄、申訴與系統通知
	var amyID int64
	_ = db.QueryRow(`SELECT id FROM users WHERE handle = 'exp_amy'`).Scan(&amyID)
	resLog, err := db.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, target_post_id, board_name, rule, action, summary, appeal_status, created_at) VALUES ('2026-9901', ?, ?, '閒聊', '規則 3', 'warn', '匯出測試警告', 'pending', ?)`, amyID, amyPostID, now())
	if err != nil {
		t.Fatalf("insert moderation log: %v", err)
	}
	logID, _ := resLog.LastInsertId()
	if _, err := db.Exec(`INSERT INTO appeals (log_id, user_id, reason, status, created_at) VALUES (?, ?, '我認為沒有違規', 'pending', ?)`, logID, amyID, now()); err != nil {
		t.Fatalf("insert appeal: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO notifications (user_id, kind, title, body, pinned, counted, created_at) VALUES (?, 'system', '站務通知', '匯出通知內文', 1, 1, ?)`, amyID, now()); err != nil {
		t.Fatalf("insert notification: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO passport_attempts (result, owner, at) VALUES ('taken', ?, ?)`, amyID, now()); err != nil {
		t.Fatalf("insert passport attempt: %v", err)
	}

	code, exp := request(t, "GET", srv.URL+"/api/me/export", amy, nil)
	if code != 200 {
		t.Fatalf("export status: %d %v", code, exp)
	}

	acct := exp["account"].(map[string]any)
	if acct["notify_like"] != false || acct["passport_expiry"] == "" || acct["terms_version"] == "" {
		t.Fatalf("account metadata missing: %v", acct)
	}
	if passkeys := exp["passkeys"].([]any); len(passkeys) != 1 || passkeys[0].(map[string]any)["label"] != "iPhone" {
		t.Fatalf("passkeys mismatch: %v", passkeys)
	}
	if attempts := exp["passport_attempts"].([]any); len(attempts) != 1 || attempts[0].(map[string]any)["result"] != "taken" {
		t.Fatalf("passport_attempts mismatch: %v", attempts)
	}
	if muted := exp["muted_posts"].([]any); len(muted) != 1 || int64(muted[0].(float64)) != bobPost1 {
		t.Fatalf("muted_posts mismatch: %v", muted)
	}
	posts := exp["posts"].([]any)
	if len(posts) != 1 || len(posts[0].(map[string]any)["edits"].([]any)) != 1 {
		t.Fatalf("posts edits mismatch: %v", posts)
	}
	likes := exp["likes"].([]any)
	if len(likes) != 1 || int64(likes[0].(map[string]any)["post_id"].(float64)) != bobPost1 {
		t.Fatalf("likes should only include active post: %v", likes)
	}
	reports := exp["reports"].([]any)
	if len(reports) != 1 || reports[0].(map[string]any)["note"] != "Amy 的檢舉備註" {
		t.Fatalf("reports should only include user's own reports: %v", reports)
	}
	mods := exp["moderation"].([]any)
	if len(mods) != 1 || mods[0].(map[string]any)["case_code"] != "2026-9901" || mods[0].(map[string]any)["appeal"].(map[string]any)["reason"] != "我認為沒有違規" {
		t.Fatalf("moderation/appeal mismatch: %v", mods)
	}
	notifs := exp["notifications"].([]any)
	if len(notifs) == 0 {
		t.Fatalf("notifications should not be empty")
	}

	raw, _ := json.Marshal(exp)
	text := string(raw)
	for _, forbidden := range []string{"Bob 秘密檢舉 Amy", "不該外洩的已刪內容", "dedup_key", "recovery_hash", "credential", "token_hash"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("export leaked forbidden string %q", forbidden)
		}
	}
}

func TestOpenStatsRanges(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, _ := signUp(t, srv, "open_amy")
	bob, _ := signUp(t, srv, "open_bob")
	_, _ = signUp(t, srv, "open_cat")

	// 將三位使用者與貼文分散在 400 天前、60 天前與今天（含跨台北午夜 16:30Z）
	loc := time.FixedZone("Asia/Taipei", 8*60*60)
	nowTP := time.Now().In(loc)
	todayTP := time.Date(nowTP.Year(), nowTP.Month(), nowTP.Day(), 0, 30, 0, 0, loc) // UTC 前一天 16:30Z
	d400 := todayTP.AddDate(0, 0, -400).UTC().Format(time.RFC3339)
	d60 := todayTP.AddDate(0, 0, -60).UTC().Format(time.RFC3339)
	dToday := todayTP.UTC().Format(time.RFC3339)

	_, _ = db.Exec(`UPDATE users SET created_at = ? WHERE handle = 'open_amy'`, d400)
	_, _ = db.Exec(`UPDATE users SET created_at = ? WHERE handle = 'open_bob'`, d60)
	_, _ = db.Exec(`UPDATE users SET created_at = ? WHERE handle = 'open_cat'`, dToday)

	_, p1 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "一年前貼文", "text": "內文"})
	_, p2 := request(t, "POST", srv.URL+"/api/forum/posts", bob, map[string]any{"board_id": 3, "title": "兩個月前貼文", "text": "內文"})
	p1ID := int64(p1["id"].(float64))
	p2ID := int64(p2["id"].(float64))
	_, r1 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, p2ID), amy, map[string]any{"text": "今天留言"})
	r1ID := int64(r1["id"].(float64))
	_, _ = db.Exec(`UPDATE forum_posts SET created_at = ? WHERE id = ?`, d400, p1ID)
	_, _ = db.Exec(`UPDATE forum_posts SET created_at = ? WHERE id = ?`, d60, p2ID)
	_, _ = db.Exec(`UPDATE forum_posts SET created_at = ? WHERE id = ?`, dToday, r1ID)

	s := &server{db: db, caps: loose}
	stats, err := s.loadOpenStats()
	if err != nil {
		t.Fatalf("loadOpenStats: %v", err)
	}
	if stats.TotalUsers != 3 || stats.Users30d != 1 || stats.TotalPosts != 2 || stats.TotalReplies != 1 || stats.Posts30d != 0 || stats.Replies30d != 1 {
		t.Fatalf("open summary mismatch: %+v", stats)
	}
	var ranges map[string]webOpenRange
	if err := json.Unmarshal([]byte(stats.DaysJSON), &ranges); err != nil {
		t.Fatalf("unmarshal DaysJSON: %v", err)
	}
	r30 := ranges["30d"]
	if r30.Granularity != "day" || len(r30.Points) != 30 || r30.Points[0].CumUsers != 2 || r30.Points[len(r30.Points)-1].CumUsers != 3 {
		t.Fatalf("30d mismatch: gran=%s len=%d first=%+v last=%+v", r30.Granularity, len(r30.Points), r30.Points[0], r30.Points[len(r30.Points)-1])
	}
	r3m := ranges["3m"]
	if r3m.Granularity != "week" || r3m.UsersAdded != 2 || r3m.PostsAdded != 1 || r3m.RepliesAdded != 1 || r3m.Points[len(r3m.Points)-1].CumUsers != 3 {
		t.Fatalf("3m mismatch: %+v", r3m)
	}
	r1y := ranges["1y"]
	if r1y.Granularity != "month" || r1y.UsersAdded != 2 || r1y.PostsAdded != 1 || r1y.RepliesAdded != 1 || r1y.Points[len(r1y.Points)-1].CumUsers != 3 {
		t.Fatalf("1y mismatch: %+v", r1y)
	}
	rAll := ranges["all"]
	if rAll.Granularity != "month" || rAll.UsersAdded != 3 || rAll.PostsAdded != 2 || rAll.RepliesAdded != 1 || rAll.Points[len(rAll.Points)-1].CumUsers != 3 {
		t.Fatalf("all mismatch: %+v", rAll)
	}
}

func TestModerationCasesTransparencyAndMutedAppeal(t *testing.T) {
	srv, db := testServer(t, loose)
	amy, _ := signUp(t, srv, "case_amy")
	bob, _ := signUp(t, srv, "case_bob")

	_, post := request(t, "POST", srv.URL+"/api/forum/posts", bob, map[string]any{"board_id": 4, "title": "公共議題討論", "text": "正文內容"})
	postID := int64(post["id"].(float64))
	_, rep := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, postID), amy, map[string]any{"text": "第一則留言"})
	repID := int64(rep["id"].(float64))
	_, rep2 := request(t, "POST", fmt.Sprintf("%s/api/forum/posts/%d/replies", srv.URL, postID), amy, map[string]any{"text": "第二則留言"})
	rep2ID := int64(rep2["id"].(float64))

	var buf bytes.Buffer
	// 第 1 次：規則 3 初犯警告（留言）
	if err := runAdminDB(db, []string{"action", "case_amy", "規則 3：人身攻擊", "auto", "於討論串以辱罵字眼羞辱他人", "--post", strconv.FormatInt(repID, 10)}, &buf); err != nil {
		t.Fatalf("first warn: %v", err)
	}
	var log1ID int64
	var code1, kind1, basis1 string
	if err := db.QueryRow(`SELECT id, case_code, target_kind, basis FROM moderation_logs ORDER BY id DESC LIMIT 1`).Scan(&log1ID, &code1, &kind1, &basis1); err != nil {
		t.Fatalf("query log1: %v", err)
	}
	taipeiYear := time.Now().UTC().Add(8 * time.Hour).Year()
	if code1 != fmt.Sprintf("%d-0001", taipeiYear) || kind1 != "reply" || basis1 != "初犯，依條款起點（第 1 階）" {
		t.Fatalf("log1 mismatch: code=%q kind=%q basis=%q", code1, kind1, basis1)
	}

	// 第 2 次：規則 3 再犯 → 依階梯禁言 1 天（第 2 階）
	buf.Reset()
	if err := runAdminDB(db, []string{"action", "case_amy", "規則 3：人身攻擊", "auto", "再次針對特定個人惡意羞辱", "--post", strconv.FormatInt(rep2ID, 10)}, &buf); err != nil {
		t.Fatalf("second mute_1d: %v", err)
	}
	var log2ID int64
	var code2, basis2 string
	if err := db.QueryRow(`SELECT id, case_code, basis FROM moderation_logs ORDER BY id DESC LIMIT 1`).Scan(&log2ID, &code2, &basis2); err != nil {
		t.Fatalf("query log2: %v", err)
	}
	if code2 != fmt.Sprintf("%d-0002", taipeiYear) || basis2 != "近 12 個月第 2 次有效違規，依累計階梯進至第 2 階" {
		t.Fatalf("log2 mismatch: code=%q basis=%q", code2, basis2)
	}

	// 禁言期間應無法發文，但仍可在 App 內查詢處置紀錄並送出申訴
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "禁言應擋"}); code != 403 {
		t.Fatalf("muted user post: want 403, got %d", code)
	}
	code, apOut := request(t, "POST", srv.URL+"/api/appeals", amy, map[string]any{"log_id": log2ID, "reason": "這是針對公共政策批評，並非人身攻擊"})
	if code != 201 {
		t.Fatalf("muted user appeal: want 201, got %d %v", code, apOut)
	}
	appealID := int64(apOut["id"].(float64))

	// 管理者複核駁回並寫入公開覆核理由
	buf.Reset()
	if err := runAdminDB(db, []string{"uphold", strconv.FormatInt(appealID, 10), "經覆核確認留言含針對特定個人外貌之辱罵，已超出公共評論範圍，維持原處置。"}, &buf); err != nil {
		t.Fatalf("uphold appeal: %v", err)
	}

	// inspect-case 應完整回傳案件與申訴資料
	buf.Reset()
	if err := runAdminDB(db, []string{"inspect-case", code2}, &buf); err != nil {
		t.Fatalf("inspect-case: %v", err)
	}
	var inspected map[string]any
	if err := json.Unmarshal(buf.Bytes(), &inspected); err != nil {
		t.Fatalf("inspect-case json: %v", err)
	}
	cObj := inspected["case"].(map[string]any)
	if cObj["case_code"] != code2 || cObj["target_kind"] != "reply" || cObj["basis"] != basis2 || cObj["appeal_status"] != "upheld" {
		t.Fatalf("inspect-case mismatch: %v", cObj)
	}
	if inspected["appeal"] == nil {
		t.Fatalf("inspect-case missing appeal")
	}

	// /cases 公開頁須完整呈現標的類型、量刑依據與公開覆核理由，且不得洩漏 @帳號
	res := get(t, srv.URL+"/cases", "")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	page := string(body)
	if res.StatusCode != 200 || !strings.Contains(page, code2) || !strings.Contains(page, "留言") || !strings.Contains(page, basis2) || !strings.Contains(page, "申訴駁回，維持原處置") || !strings.Contains(page, "經覆核確認留言含針對特定個人外貌之辱罵") || strings.Contains(page, "case_amy") {
		t.Fatalf("/cases missing expected fields or leaked handle: status=%d", res.StatusCode)
	}

	// 主動撤銷 log1 後，/api/me/appeals 須回傳 revoked 與公開理由
	buf.Reset()
	if err := runAdminDB(db, []string{"revoke", strconv.FormatInt(log1ID, 10), "經台社主動複查前後文，確認未逾越規範，撤銷警告。"}, &buf); err != nil {
		t.Fatalf("revoke log1: %v", err)
	}
	_, myList := requestList(t, "GET", srv.URL+"/api/me/appeals", amy)
	foundRevoked := false
	for _, it := range myList {
		if int64(it["log_id"].(float64)) == log1ID {
			if it["appeal_status"] != "revoked" || it["resolution"] != "經台社主動複查前後文，確認未逾越規範，撤銷警告。" || it["basis"] != basis1 || it["target_kind"] != "reply" {
				t.Fatalf("myAppeals revoked item mismatch: %v", it)
			}
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Fatalf("revoked log1 missing from /api/me/appeals")
	}
}

func TestPassportOrdinaryAndNationalityCheck(t *testing.T) {
	srv, db := testServer(t, loose)
	root, rootKey, _ := sharedCSCA(t)
	exp := time.Now().AddDate(5, 0, 0)

	// 外交護照（PD）與公務護照（PO）不在領務局普通護照註銷名單內，必須拒絕並回普通護照專屬錯誤
	for _, prefix := range []string{"PDTWN", "POTWN"} {
		dg1, sod := fakePassport(t, root, rootKey, "A123456789", exp)
		dg1 = bytes.Replace(dg1, []byte("P<TWN"), []byte(prefix), 1)
		code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
		if code != 422 || out["error"] != "目前只接受中華民國普通護照，請改用普通護照驗證。" {
			t.Fatalf("%s passport: want 422 ordinary error, got %d %v", prefix, code, out)
		}
		var lastResult string
		_ = db.QueryRow(`SELECT result FROM passport_attempts ORDER BY rowid DESC LIMIT 1`).Scan(&lastResult)
		if lastResult != "not_ordinary" {
			t.Fatalf("%s attempt result: want not_ordinary, got %q", prefix, lastResult)
		}
	}

	// 發照國雖為 TWN 但國籍欄非 TWN 時須拒收為外國證件
	dg1, sod := fakePassport(t, root, rootKey, "A123456789", exp)
	dg1 = bytes.Replace(dg1, []byte("0TWN"), []byte("0JPN"), 1)
	code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1, "sod": sod, "accepted_terms": true})
	if code != 422 || out["error"] != "目前只接受中華民國護照。" {
		t.Fatalf("non-TWN nationality: want 422 foreign error, got %d %v", code, out)
	}
	var lastResult string
	_ = db.QueryRow(`SELECT result FROM passport_attempts ORDER BY rowid DESC LIMIT 1`).Scan(&lastResult)
	if lastResult != "foreign" {
		t.Fatalf("non-TWN nationality attempt result: want foreign, got %q", lastResult)
	}

	// 正常普通護照（P<TWN 且國籍 TWN）應通過驗證
	dg1OK, sodOK := fakePassport(t, root, rootKey, "A123456789", exp)
	if code, out := request(t, "POST", srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1OK, "sod": sodOK, "accepted_terms": true}); code != 200 || out["ticket"] == "" {
		t.Fatalf("ordinary TWN passport: want 200, got %d %v", code, out)
	}
}

func TestUploadConcurrencyCorruptDecodeAnd4xxCap(t *testing.T) {
	var scanStatus atomic.Int32
	scanStatus.Store(200)
	var scanCalls atomic.Int32
	var holdScan atomic.Bool
	scanStarted := make(chan struct{}, 1)
	releaseScan := make(chan struct{})

	awsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") == "RekognitionService.DetectModerationLabels" {
			scanCalls.Add(1)
			if holdScan.Load() {
				select {
				case scanStarted <- struct{}{}:
				default:
				}
				<-releaseScan
			}
			st := int(scanStatus.Load())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			if st == 200 {
				_, _ = w.Write([]byte(`{"ModerationLabels":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"__type":"InvalidImageFormatException"}`))
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer awsMock.Close()
	t.Setenv("TAISHE_BUCKET", "test-bucket")
	t.Setenv("TAISHE_S3", awsMock.URL)
	t.Setenv("TAISHE_REKOGNITION", awsMock.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	c := loose
	c.uploadsPerDay = 2
	srv, _ := testServer(t, c)
	amy, _ := signUp(t, srv, "up_amy")
	bob, _ := signUp(t, srv, "up_bob")
	basePNG := coloredPNG(t, color.RGBA{50, 90, 120, 255})

	// 1. 檔頭合法（過 DecodeConfig 與 stripJPEGMetadata）但熵資料損毀的 JPEG 須在呼叫 Rekognition 前被 image.Decode 擋掉
	var jpgBuf bytes.Buffer
	_ = jpeg.Encode(&jpgBuf, image.NewRGBA(image.Rect(0, 0, 16, 16)), nil)
	rawJPG := jpgBuf.Bytes()
	sos := bytes.Index(rawJPG, []byte{0xff, 0xda})
	if sos < 0 {
		t.Fatalf("missing SOS in test JPEG")
	}
	sosLen := int(rawJPG[sos+2])<<8 | int(rawJPG[sos+3])
	corruptJPG := append(bytes.Clone(rawJPG[:sos+2+sosLen]), 0x00, 0x01, 0x02, 0xff, 0xd9)
	if code, _ := upload(t, srv, amy, corruptJPG); code != 400 {
		t.Fatalf("corrupt JPEG should be rejected 400, got %d", code)
	}
	if scanCalls.Load() != 0 {
		t.Fatalf("corrupt JPEG should not reach Rekognition, calls=%d", scanCalls.Load())
	}

	// 2. 單一帳號並發上傳第二張須立刻回 429，不影響其他帳號同時上傳
	holdScan.Store(true)
	firstDone := make(chan int, 1)
	go func() {
		code, _ := upload(t, srv, amy, basePNG)
		firstDone <- code
	}()
	<-scanStarted
	if code, _ := upload(t, srv, amy, basePNG); code != 429 {
		t.Fatalf("same-user concurrent upload: want 429, got %d", code)
	}
	holdScan.Store(false)
	if code, _ := upload(t, srv, bob, basePNG); code != 201 {
		t.Fatalf("other user upload during amy in-flight: want 201, got %d", code)
	}
	close(releaseScan)
	if code := <-firstDone; code != 201 {
		t.Fatalf("amy first upload: want 201, got %d", code)
	}

	// 3. Rekognition 4xx 回 400 且不退還 uploadAttempts；5xx 回 503 且退還每日額度
	bob2, _ := signUp(t, srv, "up_bob2")
	scanStatus.Store(500)
	if code, _ := upload(t, srv, bob2, basePNG); code != 503 {
		t.Fatalf("rekognition 500: want 503, got %d", code)
	}
	scanStatus.Store(400)
	if code, _ := upload(t, srv, bob2, basePNG); code != 400 {
		t.Fatalf("rekognition 400 #1: want 400, got %d", code)
	}
	if code, _ := upload(t, srv, bob2, basePNG); code != 400 {
		t.Fatalf("rekognition 400 #2: want 400, got %d", code)
	}
	callsBefore := scanCalls.Load()
	if code, _ := upload(t, srv, bob2, basePNG); code != 429 {
		t.Fatalf("rekognition 400 should consume daily cap and trigger 429: got %d", code)
	}
	if scanCalls.Load() != callsBefore {
		t.Fatalf("429 after 4xx cap still called Rekognition")
	}
}

func TestThrottleIPv6EvictionAndLoginSplit(t *testing.T) {
	// 1. IPv6 限流鍵歸戶到 /64，IPv4 維持精確位址
	reqWithIP := func(ip string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("X-Forwarded-For", ip)
		return r
	}
	k1 := throttleIP(reqWithIP("2001:db8:1:2::1"))
	k2 := throttleIP(reqWithIP("2001:db8:1:2:abcd:ef01:2345:6789"))
	k3 := throttleIP(reqWithIP("2001:db8:1:3::1"))
	if k1 != "ip:2001:db8:1:2::/64" || k1 != k2 || k1 == k3 {
		t.Fatalf("IPv6 /64 grouping mismatch: k1=%q k2=%q k3=%q", k1, k2, k3)
	}
	if got := throttleIP(reqWithIP("203.0.113.5")); got != "ip:203.0.113.5" {
		t.Fatalf("IPv4 throttleIP: want ip:203.0.113.5, got %q", got)
	}

	// 2. 節流表被單次掃描（未觸頂）填滿時須淘汰未觸頂鍵放行新用戶，同時保住已觸頂封鎖與上限
	th := newThrottle()
	for range 30 {
		if !th.allow("ip:blocked", 30, time.Hour) {
			t.Fatalf("blocked IP rejected before limit")
		}
	}
	for i := range maxThrottleKeys - 1 {
		if !th.allow(fmt.Sprintf("ip:scan:%d", i), 30, time.Hour) {
			t.Fatalf("scan IP rejected before cap at %d", i)
		}
	}
	if !th.allow("ip:legit", 30, time.Hour) {
		t.Fatalf("legit IP should not be locked out by 1-shot scan saturation")
	}
	if th.allow("ip:blocked", 30, time.Hour) {
		t.Fatalf("saturated blocked IP should stay blocked")
	}
	if len(th.hits) > maxThrottleKeys {
		t.Fatalf("throttle exceeded maxThrottleKeys: %d", len(th.hits))
	}

	// 3. 刷爆備用碼登入（/api/login）不可連坐封鎖 Passkey 登入選項（/api/login/passkey/options）
	c := loose
	c.loginsPerIP = 2
	srv, _ := testServer(t, c)
	for range 2 {
		code, _ := request(t, "POST", srv.URL+"/api/login", "", map[string]any{"handle": "nobody", "recovery": "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"})
		if code != 401 {
			t.Fatalf("login attempt: want 401, got %d", code)
		}
	}
	if code, _ := request(t, "POST", srv.URL+"/api/login", "", map[string]any{"handle": "nobody", "recovery": "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"}); code != 429 {
		t.Fatalf("login 3rd attempt: want 429, got %d", code)
	}
	if code, out := request(t, "POST", srv.URL+"/api/login/passkey/options", "", nil); code != 200 || out["challenge"] == nil {
		t.Fatalf("passkey login options should stay isolated from /api/login throttle: %d %v", code, out)
	}
}

func TestPublicCacheHeadersCoalescingAuthIsolationAndDeleteClear(t *testing.T) {
	c := loose
	c.publicCacheTTL = 15 * time.Second
	srv, _ := testServer(t, c)
	amy, _ := signUp(t, srv, "cache_amy")

	// 1. 先發文並由訪客抓 /hot 與 /api/forum/hot（建立快取）
	code, p1 := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "快取首篇", "text": "內文"})
	if code != 201 {
		t.Fatalf("post 1: %d %v", code, p1)
	}
	p1ID := int64(p1["id"].(float64))
	p1Code := p1["code"].(string)

	res := get(t, srv.URL+"/hot?fbclid=aaa", "")
	body1, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body1), "快取首篇") || res.Header.Get("Cache-Control") != "public, max-age=15" {
		t.Fatalf("guest /hot: status=%d cc=%q", res.StatusCode, res.Header.Get("Cache-Control"))
	}

	resAPI := get(t, srv.URL+"/api/forum/hot?utm_source=threads", "")
	apiBody1, _ := io.ReadAll(resAPI.Body)
	resAPI.Body.Close()
	if resAPI.StatusCode != 200 || resAPI.Header.Get("Cache-Control") != "public, max-age=15" || !strings.Contains(resAPI.Header.Get("Vary"), "Authorization") {
		t.Fatalf("guest /api/forum/hot headers: status=%d cc=%q vary=%q", resAPI.StatusCode, resAPI.Header.Get("Cache-Control"), resAPI.Header.Get("Vary"))
	}

	// 2. Amy 再發一篇新文：帶不同追蹤參數的訪客仍命中原快取（防 ?fbclid 繞過），但已登入用戶完全不走快取、立刻看到新文
	if code, _ := request(t, "POST", srv.URL+"/api/forum/posts", amy, map[string]any{"board_id": 3, "title": "快取二篇", "text": "新文"}); code != 201 {
		t.Fatalf("post 2: %d", code)
	}
	resHit := get(t, srv.URL+"/hot?fbclid=bbb&utm_medium=social", "")
	bodyHit, _ := io.ReadAll(resHit.Body)
	resHit.Body.Close()
	if strings.Contains(string(bodyHit), "快取二篇") {
		t.Fatalf("tracking query params busted /hot cache")
	}
	resAPIHit := get(t, srv.URL+"/api/forum/hot?fbclid=ccc", "")
	apiBodyHit, _ := io.ReadAll(resAPIHit.Body)
	resAPIHit.Body.Close()
	if !bytes.Equal(apiBody1, apiBodyHit) {
		t.Fatalf("guest /api/forum/hot did not hit cache")
	}

	resAuthed := get(t, srv.URL+"/api/forum/hot", amy)
	authedBody, _ := io.ReadAll(resAuthed.Body)
	resAuthed.Body.Close()
	if !strings.Contains(string(authedBody), "快取二篇") || resAuthed.Header.Get("Cache-Control") != "" || !strings.Contains(resAuthed.Header.Get("Vary"), "Authorization") {
		t.Fatalf("authed /api/forum/hot leaked cache or missing new post: cc=%q vary=%q", resAuthed.Header.Get("Cache-Control"), resAuthed.Header.Get("Vary"))
	}

	// 3. 訪客先快取單篇貼文，作者刪文後必須立即清快取、不可殘留已刪原文
	resPost := get(t, srv.URL+"/p/"+p1Code, "")
	postBody, _ := io.ReadAll(resPost.Body)
	resPost.Body.Close()
	if resPost.StatusCode != 200 || !strings.Contains(string(postBody), "快取首篇") {
		t.Fatalf("guest /p/%s before delete: status=%d", p1Code, resPost.StatusCode)
	}
	if code, _ := request(t, "DELETE", fmt.Sprintf("%s/api/forum/posts/%d", srv.URL, p1ID), amy, nil); code != 204 {
		t.Fatalf("delete post: %d", code)
	}
	resAfterDel := get(t, srv.URL+"/p/"+p1Code, "")
	afterDelBody, _ := io.ReadAll(resAfterDel.Body)
	resAfterDel.Body.Close()
	if strings.Contains(string(afterDelBody), "快取首篇") {
		t.Fatalf("deleted post remained visible in publicCache")
	}

	// 4. 404 回應絕不可快取
	res404 := get(t, srv.URL+"/p/zzzz9999", "")
	res404.Body.Close()
	if res404.StatusCode != 404 || res404.Header.Get("Cache-Control") != "" {
		t.Fatalf("404 should not be cached: status=%d cc=%q", res404.StatusCode, res404.Header.Get("Cache-Control"))
	}

	// 5. 同網址併發請求合併（防驚群）：20 個並發請求只執行一次 render
	pc := newPublicCache(15 * time.Second)
	var renders atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/hot", nil)
			pc.serve(rec, req, "web:hot:likes:24h:", func(w http.ResponseWriter) {
				if renders.Add(1) == 1 {
					close(started)
				}
				<-release
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("hello"))
			})
			if rec.Code != 200 || rec.Body.String() != "hello" || rec.Header().Get("Cache-Control") != "public, max-age=15" {
				t.Errorf("coalesced response mismatch: %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
			}
		}()
	}
	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if renders.Load() != 1 {
		t.Fatalf("expected 1 coalesced render, got %d", renders.Load())
	}

	// 6. 飛行中發生 clear() 時，不可把舊資料寫回快取
	pc2 := newPublicCache(15 * time.Second)
	inFlight := make(chan struct{})
	finish := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		rec := httptest.NewRecorder()
		pc2.serve(rec, httptest.NewRequest("GET", "/hot", nil), "web:hot:race", func(w http.ResponseWriter) {
			close(inFlight)
			<-finish
			_, _ = w.Write([]byte("stale"))
		})
	}()
	<-inFlight
	pc2.clear()
	close(finish)
	<-done
	pc2.mu.Lock()
	remaining := len(pc2.entries)
	pc2.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("stale in-flight entry should not be stored after clear: len=%d", remaining)
	}
}

func TestRankedPostsQueryPlanAndAuthorIndex(t *testing.T) {
	_, db := testServer(t, loose)

	explain := func(q string, args ...any) string {
		rows, err := db.Query("EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatalf("explain: %v", err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err == nil {
				lines = append(lines, detail)
			}
		}
		return strings.Join(lines, "\n")
	}

	// 1. 個人頁貼文必須走 forum_posts_author_parent 複合索引，不再全站掃主文索引
	const maxID = int64(1 << 62)
	userPlan := explain(`SELECT p.id FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id
		WHERE p.author_id = ? AND p.parent_id IS NULL AND p.id < ? ORDER BY p.id DESC LIMIT 31`, 1, maxID)
	if !strings.Contains(userPlan, "forum_posts_author_parent") {
		t.Fatalf("user posts query did not use forum_posts_author_parent:\n%s", userPlan)
	}

	// 2. 版內區間排行必須走 forum_posts_board_created 索引，且訪客排序的 top_ids 內完全沒有關聯子查詢
	boardPlan := explain(`WITH top_ids AS (
		SELECT p.id, p.likes AS score
		FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id
		WHERE p.parent_id IS NULL AND `+forumActive+` AND p.board_id = ?2 AND p.created_at >= ?3
			AND (p.likes < ?4 OR (p.likes = ?4 AND p.id < ?5))
		ORDER BY p.likes DESC, p.id DESC LIMIT ?6
	) SELECT id, score FROM top_ids`, 0, 3, "2026-01-01T00:00:00Z", maxID, maxID, 31)
	if !strings.Contains(boardPlan, "forum_posts_board_created") || strings.Contains(boardPlan, "CORRELATED SCALAR SUBQUERY") {
		t.Fatalf("board ranked top_ids plan unexpected:\n%s", boardPlan)
	}
}

func TestRemoteVerifierAndMigrateDedupV2(t *testing.T) {
	// 1. SigV4 CanonicalURI：S3 單次編碼，Lambda 等非 S3 服務二次編碼（: -> %3A -> %253A）
	arn := "arn:aws:lambda:ap-east-2:123456789012:function:taishe-passport-verifier:prod"
	lambdaURL, err := url.Parse("https://lambda.ap-east-2.amazonaws.com/2015-03-31/functions/" + awsURIEscape(arn, false) + "/invocations")
	if err != nil {
		t.Fatal(err)
	}
	wantLambdaCanonical := "/2015-03-31/functions/arn%253Aaws%253Alambda%253Aap-east-2%253A123456789012%253Afunction%253Ataishe-passport-verifier%253Aprod/invocations"
	if got := sigV4CanonicalURI("lambda", lambdaURL); got != wantLambdaCanonical {
		t.Fatalf("lambda canonical URI mismatch:\ngot:  %s\nwant: %s", got, wantLambdaCanonical)
	}
	s3URL, _ := url.Parse("https://bucket.s3.ap-east-2.amazonaws.com/media/abc%201.jpg")
	if got := sigV4CanonicalURI("s3", s3URL); got != "/media/abc%201.jpg" {
		t.Fatalf("s3 canonical URI mismatch: %s", got)
	}

	// 2. loadDedupVerifier fail-closed：必須帶固定別名/版本且嚴禁同時留有本機明文金鑰
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("TAISHE_VERIFY_KEY_FILE", "")
	t.Setenv("TAISHE_VERIFY_KEY", "")
	for _, badARN := range []string{
		"taishe-passport-verifier",
		"arn:aws:lambda:ap-east-2:123456789012:function:taishe-passport-verifier",
		"arn:aws:lambda:ap-east-2:123456789012:function:taishe-passport-verifier:$LATEST",
	} {
		t.Setenv("TAISHE_VERIFIER_ARN", badARN)
		if _, err := loadDedupVerifier(); err == nil {
			t.Fatalf("expected loadDedupVerifier to reject unqualified/$LATEST ARN %q", badARN)
		}
	}
	t.Setenv("TAISHE_VERIFIER_ARN", arn)
	t.Setenv("TAISHE_VERIFY_KEY", strings.Repeat("7", 64))
	if _, err := loadDedupVerifier(); err == nil {
		t.Fatalf("must refuse startup when TAISHE_VERIFIER_ARN and TAISHE_VERIFY_KEY coexist")
	}
	t.Setenv("TAISHE_VERIFY_KEY", "")
	credDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(credDir, "verify-key"), []byte(strings.Repeat("7", 64)), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	if _, err := loadDedupVerifier(); err == nil {
		t.Fatalf("must refuse startup when TAISHE_VERIFIER_ARN and CREDENTIALS_DIRECTORY/verify-key coexist")
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")

	// 3. 準備 mock KMS（雙層金鑰）與 mock Lambda 驗證器，跑完 v1 -> v2 原地遷移並實測端對端護照驗證
	root, rootKey, cscaPath := sharedCSCA(t)
	t.Setenv("TAISHE_CSCA", cscaPath)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIATESTACCESSKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "testsecretkeyforlocalmock")
	t.Setenv("AWS_SESSION_TOKEN", "testsessiontoken")

	keyInner := bytes.Repeat([]byte{7}, 32)
	keyOuter := bytes.Repeat([]byte{11}, 32)
	keyWrong := bytes.Repeat([]byte{13}, 32)
	const (
		innerARN = "arn:aws:kms:ap-east-2:123456789012:key/11111111-1111-1111-1111-111111111111"
		outerARN = "arn:aws:kms:ap-east-2:123456789012:key/22222222-2222-2222-2222-222222222222"
		wrongARN = "arn:aws:kms:ap-east-2:123456789012:key/33333333-3333-3333-3333-333333333333"
	)
	kmsKeys := map[string][]byte{innerARN: keyInner, outerARN: keyOuter, wrongARN: keyWrong}
	var kmsCalls atomic.Int64
	kmsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") != "TrentService.GenerateMac" {
			http.Error(w, "bad target", 400)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4", 403)
			return
		}
		var in struct {
			KeyId        string `json:"KeyId"`
			MacAlgorithm string `json:"MacAlgorithm"`
			Message      string `json:"Message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.MacAlgorithm != "HMAC_SHA_256" {
			http.Error(w, "bad payload", 400)
			return
		}
		k, ok := kmsKeys[in.KeyId]
		if !ok {
			http.Error(w, "unknown key", 404)
			return
		}
		msg, err := base64.StdEncoding.DecodeString(in.Message)
		if err != nil {
			http.Error(w, "bad message", 400)
			return
		}
		kmsCalls.Add(1)
		mac := dedupMAC(k, string(msg))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"KeyId":        in.KeyId,
			"Mac":          base64.StdEncoding.EncodeToString(mac),
			"MacAlgorithm": "HMAC_SHA_256",
		})
	}))
	defer kmsMock.Close()

	kv := &kmsVerifier{
		innerKeyID: innerARN,
		outerKeyID: outerARN,
		region:     "ap-east-2",
		endpoint:   kmsMock.URL,
		creds:      &awsCreds{},
	}

	// 直接測驗證器在驗章失敗與過期時絕不呼叫 KMS
	beforeBad := kmsCalls.Load()
	dg1Exp, sodExp := fakePassport(t, root, rootKey, "A123456789", time.Now().AddDate(0, 0, -2))
	if resp := kv.handle(t.Context(), verifierRequest{Action: "verify", DG1: dg1Exp, SOD: sodExp}); resp.Code != "expired" {
		t.Fatalf("verifier should reject expired passport, got %+v", resp)
	}
	if resp := kv.handle(t.Context(), verifierRequest{Action: "verify", DG1: []byte("bad"), SOD: []byte("bad")}); resp.Code != "invalid" {
		t.Fatalf("verifier should reject forged passport, got %+v", resp)
	}
	if resp := kv.handle(t.Context(), verifierRequest{Action: "unknown"}); resp.Code != "bad_action" {
		t.Fatalf("verifier should reject unknown action, got %+v", resp)
	}
	if kmsCalls.Load() != beforeBad {
		t.Fatalf("verifier must never call KMS when passport verification fails")
	}

	lambdaMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantPath := "/2015-03-31/functions/" + awsURIEscape(arn, false) + "/invocations"
		if r.URL.EscapedPath() != wantPath {
			http.Error(w, "bad path: "+r.URL.EscapedPath(), 404)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4", 403)
			return
		}
		var req verifierRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(kv.handle(r.Context(), req))
	}))
	defer lambdaMock.Close()

	// 建立含四張去重資料表的 v1 正式模擬庫
	dbPath := filepath.Join(t.TempDir(), "prod-v1.db")
	db := openDB(dbPath)
	defer db.Close()
	t.Setenv("TAISHE_VERIFIER_ARN", "")
	t.Setenv("TAISHE_VERIFY_KEY", hex.EncodeToString(keyInner))
	var buf bytes.Buffer
	if err := runAdminDB(db, []string{"keycheck", "init"}, &buf); err != nil {
		t.Fatalf("init v1 db: %v", err)
	}

	v1Srv := httptest.NewServer(routes(t.Context(), db, loose, newLocalVerifier(keyInner), newStaticRevokedStore()))
	dg1Cit, sodCit := fakePassport(t, root, rootKey, "A123456789", time.Now().AddDate(3, 0, 0))
	code, vCit := request(t, "POST", v1Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Cit, "sod": sodCit, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("v1 verify citizen: %d %v", code, vCit)
	}
	if code, _ := request(t, "POST", v1Srv.URL+"/api/accounts", "", map[string]any{"ticket": vCit["ticket"], "handle": "v1_citizen", "accepted_terms": true}); code != 201 {
		t.Fatalf("v1 create citizen: %d", code)
	}
	dg1NWOHR, sodNWOHR := fakePassportDoc(t, root, rootKey, "301111111", "", "900101", time.Now().AddDate(4, 0, 0))
	code, vNWOHR := request(t, "POST", v1Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1NWOHR, "sod": sodNWOHR, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("v1 verify nwohr: %d %v", code, vNWOHR)
	}
	if code, _ := request(t, "POST", v1Srv.URL+"/api/accounts", "", map[string]any{"ticket": vNWOHR["ticket"], "handle": "v1_nwohr", "accepted_terms": true}); code != 201 {
		t.Fatalf("v1 create nwohr: %d", code)
	}
	v1Srv.Close()

	// 補入 cooldown、banned_identities、帶 dedup_key 與 NULL dedup_key 的 legal_holds
	coolV1 := dedupMAC(keyInner, "B123456789")
	banV1 := dedupMAC(keyInner, "C123456789")
	citV1 := dedupMAC(keyInner, "A123456789")
	futureUntil := time.Now().UTC().AddDate(0, 1, 0).Format(time.RFC3339)
	if _, err := db.Exec(`INSERT INTO passport_cooldowns (dedup_key, until) VALUES (?, ?)`, coolV1, futureUntil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO banned_identities (dedup_key, case_code, rule, created_at) VALUES (?, 'TS-2027-0001', '規則 14', ?)`, banV1, now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO legal_holds (trigger_kind, target_kind, target_id, author_handle, snapshot_json, dedup_key, created_at, expires_at) VALUES ('report', 'post', 1, 'v1_citizen', '{}', ?, ?, ?)`, citV1, now(), futureUntil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO legal_holds (trigger_kind, target_kind, target_id, author_handle, snapshot_json, dedup_key, created_at, expires_at) VALUES ('dispute', 'post', 2, 'v1_nwohr', '{}', NULL, ?, ?)`, now(), futureUntil); err != nil {
		t.Fatal(err)
	}

	// 4. 外層 KMS 金鑰錯誤時，交叉檢查必須在動庫前攔截
	t.Setenv("TAISHE_VERIFY_KEY", "")
	t.Setenv("TAISHE_VERIFIER_ARN", arn)
	t.Setenv("TAISHE_LAMBDA", lambdaMock.URL)
	t.Setenv("TAISHE_KMS", kmsMock.URL)
	t.Setenv("TAISHE_KMS_OUTER_KEY_ID", wrongARN)
	buf.Reset()
	if err := runAdminDB(db, []string{"migrate-dedup-v2"}, &buf); err == nil {
		t.Fatalf("migrate-dedup-v2 must abort when outer KMS key mismatches Lambda")
	}

	// 5. dry-run 不得更動資料庫
	t.Setenv("TAISHE_KMS_OUTER_KEY_ID", outerARN)
	buf.Reset()
	if err := runAdminDB(db, []string{"migrate-dedup-v2", "--dry-run"}, &buf); err != nil {
		t.Fatalf("migrate-dedup-v2 --dry-run failed: %v", err)
	}
	var schemeAfterDry string
	_ = db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_scheme'`).Scan(&schemeAfterDry)
	if schemeAfterDry != dedupSchemeV1 {
		t.Fatalf("dry-run modified dedup_scheme to %q", schemeAfterDry)
	}

	// 6. 正式遷移並驗證 v2 固定答案向量與四張表完整性
	buf.Reset()
	if err := runAdminDB(db, []string{"migrate-dedup-v2"}, &buf); err != nil {
		t.Fatalf("migrate-dedup-v2 failed: %v", err)
	}
	wantCheckV2 := hex.EncodeToString(dedupMAC(keyOuter, string(dedupMAC(keyInner, dedupCheckLabel))))
	wantCitV2 := dedupMAC(keyOuter, string(citV1))
	wantNWOHRV2 := dedupMAC(keyOuter, string(dedupMAC(keyInner, "pno:301111111")))
	wantCoolV2 := dedupMAC(keyOuter, string(coolV1))
	wantBanV2 := dedupMAC(keyOuter, string(banV1))

	var gotScheme, gotCheck string
	_ = db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_scheme'`).Scan(&gotScheme)
	_ = db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&gotCheck)
	if gotScheme != dedupSchemeV2 || gotCheck != wantCheckV2 {
		t.Fatalf("meta after migrate: scheme=%q check=%q want=%q", gotScheme, gotCheck, wantCheckV2)
	}
	var gotCit, gotNWOHR, gotCool, gotBan, gotHold []byte
	_ = db.QueryRow(`SELECT dedup_key FROM users WHERE handle = 'v1_citizen'`).Scan(&gotCit)
	_ = db.QueryRow(`SELECT dedup_key FROM users WHERE handle = 'v1_nwohr'`).Scan(&gotNWOHR)
	_ = db.QueryRow(`SELECT dedup_key FROM passport_cooldowns`).Scan(&gotCool)
	_ = db.QueryRow(`SELECT dedup_key FROM banned_identities`).Scan(&gotBan)
	_ = db.QueryRow(`SELECT dedup_key FROM legal_holds WHERE target_id = 1`).Scan(&gotHold)
	if !bytes.Equal(gotCit, wantCitV2) || !bytes.Equal(gotNWOHR, wantNWOHRV2) || !bytes.Equal(gotCool, wantCoolV2) || !bytes.Equal(gotBan, wantBanV2) || !bytes.Equal(gotHold, wantCitV2) {
		t.Fatalf("migrated dedup_key mismatch across tables")
	}
	var nullHoldCount int
	_ = db.QueryRow(`SELECT count(*) FROM legal_holds WHERE target_id = 2 AND dedup_key IS NULL`).Scan(&nullHoldCount)
	if nullHoldCount != 1 {
		t.Fatalf("NULL legal_hold dedup_key should stay NULL")
	}

	// 重複遷移必須拒絕
	if err := runAdminDB(db, []string{"migrate-dedup-v2"}, &buf); err == nil {
		t.Fatalf("duplicate migrate-dedup-v2 must fail")
	}

	// 7. 切到純遠端驗證器模式（主機零明文金鑰）啟動 API，驗證舊帳號、換新照、封鎖、冷卻與全新註冊全數正常
	remoteV, err := loadDedupVerifier()
	if err != nil {
		t.Fatalf("loadDedupVerifier remote: %v", err)
	}
	if err := verifyDBKey(t.Context(), db, remoteV); err != nil {
		t.Fatalf("verifyDBKey remote v2 failed: %v", err)
	}
	buf.Reset()
	if err := runAdminDB(db, []string{"keycheck", "verify"}, &buf); err != nil || !strings.Contains(buf.String(), wantCheckV2) {
		t.Fatalf("admin keycheck verify remote failed: err=%v out=%q", err, buf.String())
	}

	v2Srv := httptest.NewServer(routes(t.Context(), db, loose, remoteV, newStaticRevokedStore()))
	defer v2Srv.Close()

	// 舊帳號刷原護照：必回 409 taken
	if code, out := request(t, "POST", v2Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Cit, "sod": sodCit, "accepted_terms": true}); code != 409 || out["code"] != "taken" {
		t.Fatalf("existing v1 citizen under v2 verifier should return 409 taken, got %d %v", code, out)
	}
	// 舊帳號刷效期更新的新護照：必回 200 replaces=true
	dg1CitNew, sodCitNew := fakePassport(t, root, rootKey, "A123456789", time.Now().AddDate(8, 0, 0))
	if code, out := request(t, "POST", v2Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1CitNew, "sod": sodCitNew, "accepted_terms": true}); code != 200 || out["replaces"] != true {
		t.Fatalf("existing v1 citizen newer passport should return replaces=true, got %d %v", code, out)
	}
	// 既有永久停權身分：必回 403 banned
	dg1Ban, sodBan := fakePassport(t, root, rootKey, "C123456789", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", v2Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Ban, "sod": sodBan, "accepted_terms": true}); code != 403 || out["code"] != "banned" {
		t.Fatalf("migrated banned identity should return 403 banned, got %d %v", code, out)
	}
	// 既有冷卻期身分：必回 409 cooldown
	dg1Cool, sodCool := fakePassport(t, root, rootKey, "B123456789", time.Now().AddDate(5, 0, 0))
	if code, out := request(t, "POST", v2Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Cool, "sod": sodCool, "accepted_terms": true}); code != 409 || out["code"] != "cooldown" {
		t.Fatalf("migrated cooldown identity should return 409 cooldown, got %d %v", code, out)
	}
	// 全新身分在 v2 模式下建帳：寫入精確雙層 HMAC
	dg1Fresh, sodFresh := fakePassport(t, root, rootKey, "D123456789", time.Now().AddDate(5, 0, 0))
	code, vFresh := request(t, "POST", v2Srv.URL+"/api/passport/verify", "", map[string]any{"dg1": dg1Fresh, "sod": sodFresh, "accepted_terms": true})
	if code != 200 {
		t.Fatalf("v2 fresh verify: %d %v", code, vFresh)
	}
	if code, _ := request(t, "POST", v2Srv.URL+"/api/accounts", "", map[string]any{"ticket": vFresh["ticket"], "handle": "v2_fresh", "accepted_terms": true}); code != 201 {
		t.Fatalf("v2 create fresh: %d", code)
	}
	var storedFresh []byte
	_ = db.QueryRow(`SELECT dedup_key FROM users WHERE handle = 'v2_fresh'`).Scan(&storedFresh)
	wantFreshV2 := dedupMAC(keyOuter, string(dedupMAC(keyInner, "D123456789")))
	if !bytes.Equal(storedFresh, wantFreshV2) {
		t.Fatalf("v2 fresh dedup_key mismatch")
	}
}
