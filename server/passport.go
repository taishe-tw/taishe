package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed csca.pem
var cscaPEM []byte

const (
	dedupSchemeV1   = "1"
	dedupSchemeV2   = "2"
	dedupCheckLabel = "\x00taishe/dedup-check/v1"
	maxDERDepth     = 32
)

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

type awsKeys struct {
	id, secret, token string
	expires           time.Time
}

type awsCreds struct {
	mu   sync.Mutex
	keys awsKeys
}

var awsClient = &http.Client{Timeout: 30 * time.Second}

func (c *awsCreds) load() (awsKeys, error) {
	if id := os.Getenv("AWS_ACCESS_KEY_ID"); id != "" {
		return awsKeys{id: id, secret: os.Getenv("AWS_SECRET_ACCESS_KEY"), token: os.Getenv("AWS_SESSION_TOKEN")}, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Until(c.keys.expires) > 15*time.Minute {
		return c.keys, nil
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
	if res.StatusCode != http.StatusOK {
		return awsKeys{}, fmt.Errorf("imds token: %d", res.StatusCode)
	}
	get := func(p string) ([]byte, error) {
		req, _ := http.NewRequest("GET", imds+p, nil)
		req.Header.Set("X-aws-ec2-metadata-token", string(token))
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("imds %s: %d", p, res.StatusCode)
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
	var raw struct {
		AccessKeyId, SecretAccessKey, Token string
		Expiration                          time.Time
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return awsKeys{}, err
	}
	c.keys = awsKeys{id: raw.AccessKeyId, secret: raw.SecretAccessKey, token: raw.Token, expires: raw.Expiration}
	return c.keys, nil
}

type awsHTTPError struct {
	service, method, path string
	status                int
	body                  []byte
}

func (e *awsHTTPError) Error() string {
	return fmt.Sprintf("%s %s %s: %d %.512s", e.service, e.method, e.path, e.status, e.body)
}

// RFC 3986 嚴格編碼（Go 內建 url.PathEscape 不編碼 ':'，會讓 AWS Lambda ARN 簽章失敗）
func awsURIEscape(s string, keepSlash bool) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' || (keepSlash && ch == '/') {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

// 非 S3 的 AWS 服務依 SigV4 規範須對 URI 路徑段做二次編碼（例如 Lambda ARN 中的 : 先編成 %3A，簽章時再編成 %253A）
func sigV4CanonicalURI(service string, u *url.URL) string {
	escaped := u.EscapedPath()
	if escaped == "" {
		return "/"
	}
	if service == "s3" {
		return escaped
	}
	return awsURIEscape(escaped, true)
}

func sigV4Request(ctx context.Context, creds *awsCreds, service, region, method, target string, header map[string]string, body []byte) ([]byte, http.Header, error) {
	keys, err := creds.load()
	if err != nil {
		return nil, nil, err
	}
	at := time.Now().UTC()
	sum := sha256.Sum256(body)
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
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
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-amz-") {
			signed = append(signed, lk)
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
	canonical := method + "\n" + sigV4CanonicalURI(service, req.URL) + "\n" + req.URL.RawQuery + "\n" + headers.String() + "\n" + strings.Join(signed, ";") + "\n" + hex.EncodeToString(sum[:])
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keys.id+"/"+at.Format("20060102")+"/"+region+"/"+service+"/aws4_request, SignedHeaders="+strings.Join(signed, ";")+", Signature="+signature(keys, at, region, service, canonical))
	res, err := awsClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err == nil && res.StatusCode/100 != 2 {
		err = &awsHTTPError{service: service, method: method, path: req.URL.Path, status: res.StatusCode, body: out}
	}
	return out, res.Header, err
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

func kmsGenerateMac(ctx context.Context, creds *awsCreds, endpoint, region, keyID string, msg []byte) ([]byte, error) {
	if endpoint == "" {
		endpoint = "https://kms." + region + ".amazonaws.com"
	}
	body, err := json.Marshal(struct {
		KeyId        string `json:"KeyId"`
		MacAlgorithm string `json:"MacAlgorithm"`
		Message      string `json:"Message"`
	}{
		KeyId:        keyID,
		MacAlgorithm: "HMAC_SHA_256",
		Message:      base64.StdEncoding.EncodeToString(msg),
	})
	if err != nil {
		return nil, err
	}
	out, _, err := sigV4Request(ctx, creds, "kms", region, http.MethodPost, strings.TrimRight(endpoint, "/")+"/",
		map[string]string{
			"Content-Type": "application/x-amz-json-1.1",
			"X-Amz-Target": "TrentService.GenerateMac",
		}, body)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Mac string `json:"Mac"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("kms GenerateMac 回應格式錯誤：%w", err)
	}
	mac, err := base64.StdEncoding.DecodeString(resp.Mac)
	if err != nil || len(mac) != 32 {
		return nil, errors.New("kms GenerateMac 回傳非 32-byte 雜湊")
	}
	return mac, nil
}
