package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type verifierRequest struct {
	Action string `json:"action"`
	DG1    []byte `json:"dg1,omitempty"`
	SOD    []byte `json:"sod,omitempty"`
}

type verifierResponse struct {
	Scheme string `json:"scheme,omitempty"`
	Check  string `json:"check,omitempty"`
	Dedup  []byte `json:"dedup,omitempty"`
	Expiry string `json:"expiry,omitempty"`
	Minor  bool   `json:"minor,omitempty"`
	Code   string `json:"code,omitempty"`
	Error  string `json:"error,omitempty"`
}

// kmsVerifier 跑在獨立隔離的 AWS Lambda 內：無資料庫、只收 (DG1, SOD)，驗過外交部簽章才呼叫 KMS HSM
type kmsVerifier struct {
	innerKeyID string
	outerKeyID string
	region     string
	endpoint   string
	creds      *awsCreds
	now        func() time.Time
}

func (v *kmsVerifier) handle(ctx context.Context, req verifierRequest) verifierResponse {
	nowFn := v.now
	if nowFn == nil {
		nowFn = time.Now
	}
	switch req.Action {
	case "keycheck":
		inner, err := kmsGenerateMac(ctx, v.creds, v.endpoint, v.region, v.innerKeyID, []byte(dedupCheckLabel))
		if err != nil {
			return verifierResponse{Code: "kms_error", Error: "KMS 內層校驗失敗"}
		}
		outer, err := kmsGenerateMac(ctx, v.creds, v.endpoint, v.region, v.outerKeyID, inner)
		if err != nil {
			return verifierResponse{Code: "kms_error", Error: "KMS 外層校驗失敗"}
		}
		return verifierResponse{Scheme: dedupSchemeV2, Check: hex.EncodeToString(outer)}
	case "verify":
		id, _, expiry, minor, err := passportID(req.DG1, req.SOD)
		if err != nil {
			if errors.Is(err, errForeign) {
				return verifierResponse{Code: "foreign", Error: "目前只接受中華民國護照。"}
			}
			if errors.Is(err, errNotOrdinary) {
				return verifierResponse{Code: "not_ordinary", Error: "目前只接受中華民國普通護照。"}
			}
			if errors.Is(err, errUnderage) {
				return verifierResponse{Code: "underage", Error: "未滿 13 歲無法建立台社帳號。"}
			}
			return verifierResponse{Code: "invalid", Error: "無法驗證這本護照的資料。"}
		}
		if !nowFn().Before(expiry.AddDate(0, 0, 1)) {
			return verifierResponse{Code: "expired", Error: "這本護照已經過期。"}
		}
		inner, err := kmsGenerateMac(ctx, v.creds, v.endpoint, v.region, v.innerKeyID, []byte(id))
		if err != nil {
			return verifierResponse{Code: "kms_error", Error: "驗證服務暫時異常"}
		}
		outer, err := kmsGenerateMac(ctx, v.creds, v.endpoint, v.region, v.outerKeyID, inner)
		if err != nil {
			return verifierResponse{Code: "kms_error", Error: "驗證服務暫時異常"}
		}
		return verifierResponse{
			Dedup:  outer,
			Expiry: expiry.Format("2006-01-02"),
			Minor:  minor,
		}
	default:
		return verifierResponse{Code: "bad_action", Error: "不支援的操作"}
	}
}

// dedupVerifier 抽象主機計算去重碼的兩種來源：本機開發金鑰（scheme 1）或正式跨帳號驗證器 Lambda（scheme 2）
type dedupVerifier struct {
	localKey       []byte
	lambdaARN      string
	lambdaRegion   string
	lambdaEndpoint string
	creds          *awsCreds
}

func newLocalVerifier(key []byte) *dedupVerifier {
	if len(key) == 0 {
		return nil
	}
	return &dedupVerifier{localKey: bytes.Clone(key)}
}

func newRemoteVerifier(arn, region, endpoint string) (*dedupVerifier, error) {
	arn = strings.TrimSpace(arn)
	// 正式環境強制鎖定帶版本或別名（例如 :prod）的完整 Lambda ARN，避免指向可變的 $LATEST
	parts := strings.Split(arn, ":")
	if len(parts) != 8 || parts[0] != "arn" || parts[1] != "aws" || parts[2] != "lambda" || parts[5] != "function" || parts[6] == "" || parts[7] == "" || parts[7] == "$LATEST" {
		return nil, fmt.Errorf("TAISHE_VERIFIER_ARN 必須是鎖定版本或別名的完整 Lambda ARN（不可為 $LATEST），目前為 %q", arn)
	}
	if region == "" {
		region = parts[3]
	}
	if endpoint == "" {
		endpoint = "https://lambda." + region + ".amazonaws.com"
	}
	return &dedupVerifier{
		lambdaARN:      arn,
		lambdaRegion:   region,
		lambdaEndpoint: strings.TrimRight(endpoint, "/"),
		creds:          &awsCreds{},
	}, nil
}

func (d *dedupVerifier) isRemote() bool {
	return d != nil && d.lambdaARN != ""
}

func (d *dedupVerifier) invoke(ctx context.Context, req verifierRequest) (verifierResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return verifierResponse{}, err
	}
	target := d.lambdaEndpoint + "/2015-03-31/functions/" + awsURIEscape(d.lambdaARN, false) + "/invocations"
	out, hdr, err := sigV4Request(ctx, d.creds, "lambda", d.lambdaRegion, http.MethodPost, target,
		map[string]string{"Content-Type": "application/json"}, body)
	if err != nil {
		return verifierResponse{}, err
	}
	if fnErr := hdr.Get("X-Amz-Function-Error"); fnErr != "" {
		return verifierResponse{}, fmt.Errorf("verifier lambda error (%s): %.256s", fnErr, out)
	}
	var resp verifierResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return verifierResponse{}, fmt.Errorf("verifier lambda 回應格式錯誤：%w", err)
	}
	return resp, nil
}

func (d *dedupVerifier) keycheck(ctx context.Context) (string, string, error) {
	if d == nil {
		return "", "", errors.New("缺少驗證金鑰設定")
	}
	if !d.isRemote() {
		if len(d.localKey) != 32 {
			return "", "", fmt.Errorf("驗證金鑰長度必須為 32 bytes，目前為 %d bytes", len(d.localKey))
		}
		return dedupSchemeV1, dedupCheckHex(d.localKey), nil
	}
	resp, err := d.invoke(ctx, verifierRequest{Action: "keycheck"})
	if err != nil {
		return "", "", fmt.Errorf("呼叫遠端驗證器 keycheck 失敗：%w", err)
	}
	if resp.Code != "" {
		return "", "", fmt.Errorf("遠端驗證器 keycheck 失敗（%s）：%s", resp.Code, resp.Error)
	}
	if resp.Scheme != dedupSchemeV2 {
		return "", "", fmt.Errorf("遠端驗證器回傳非預期的 dedup_scheme=%q", resp.Scheme)
	}
	if len(resp.Check) != 64 {
		return "", "", fmt.Errorf("遠端驗證器回傳無效校驗值長度 %d", len(resp.Check))
	}
	if _, err := hex.DecodeString(resp.Check); err != nil {
		return "", "", errors.New("遠端驗證器回傳非十六進位校驗值")
	}
	return resp.Scheme, resp.Check, nil
}

func (d *dedupVerifier) dedup(ctx context.Context, dg1, sod []byte, localID, wantExpiry string, wantMinor bool) ([]byte, error) {
	if d == nil {
		return nil, errors.New("驗證器未初始化")
	}
	if !d.isRemote() {
		if len(d.localKey) != 32 {
			return nil, errors.New("本機驗證金鑰長度錯誤")
		}
		return dedupMAC(d.localKey, localID), nil
	}
	resp, err := d.invoke(ctx, verifierRequest{Action: "verify", DG1: dg1, SOD: sod})
	if err != nil {
		return nil, err
	}
	if resp.Code != "" {
		return nil, fmt.Errorf("遠端驗證器拒絕（%s）：%s", resp.Code, resp.Error)
	}
	if len(resp.Dedup) != 32 {
		return nil, errors.New("遠端驗證器回傳非 32-byte 加密代碼")
	}
	if resp.Expiry != wantExpiry || resp.Minor != wantMinor {
		return nil, errors.New("遠端驗證器解析結果與本機不一致")
	}
	return resp.Dedup, nil
}

func dedupMAC(key []byte, raw string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(raw))
	return mac.Sum(nil)
}

func dedupCheckHex(key []byte) string {
	return hex.EncodeToString(dedupMAC(key, dedupCheckLabel))
}

func arnRegion(arn, fallback string) string {
	if parts := strings.Split(strings.TrimSpace(arn), ":"); len(parts) >= 4 && parts[0] == "arn" && parts[3] != "" {
		return parts[3]
	}
	if v := strings.TrimSpace(os.Getenv("AWS_REGION")); v != "" {
		return v
	}
	return fallback
}
