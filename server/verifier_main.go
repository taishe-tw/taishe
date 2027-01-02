//go:build verifier

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	runtimeAPI := strings.TrimSpace(os.Getenv("AWS_LAMBDA_RUNTIME_API"))
	if runtimeAPI == "" {
		log.Fatal("缺少 AWS_LAMBDA_RUNTIME_API")
	}
	baseURL := "http://" + runtimeAPI + "/2018-06-01/runtime"
	innerKey := strings.TrimSpace(os.Getenv("TAISHE_KMS_INNER_KEY_ID"))
	outerKey := strings.TrimSpace(os.Getenv("TAISHE_KMS_OUTER_KEY_ID"))
	if innerKey == "" || outerKey == "" || innerKey == outerKey {
		postLambdaError(baseURL+"/init/error", "ConfigError", "必須設定兩把不同的 TAISHE_KMS_INNER_KEY_ID 與 TAISHE_KMS_OUTER_KEY_ID")
		os.Exit(1)
	}
	region := strings.TrimSpace(os.Getenv("TAISHE_KMS_REGION"))
	if region == "" {
		region = arnRegion(outerKey, "ap-east-2")
	}
	kv := &kmsVerifier{
		innerKeyID: innerKey,
		outerKeyID: outerKey,
		region:     region,
		endpoint:   strings.TrimSpace(os.Getenv("TAISHE_KMS")),
		creds:      &awsCreds{},
	}
	// Lambda /next 為長輪詢，不可設固定 Timeout
	pollClient := &http.Client{}
	for {
		res, err := pollClient.Get(baseURL + "/invocation/next")
		if err != nil {
			log.Printf("lambda next: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		reqID := res.Header.Get("Lambda-Runtime-Aws-Request-Id")
		deadlineStr := res.Header.Get("Lambda-Runtime-Deadline-Ms")
		payload, readErr := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		res.Body.Close()
		if reqID == "" {
			continue
		}
		if readErr != nil {
			postLambdaError(baseURL+"/invocation/"+reqID+"/error", "ReadError", "無法讀取請求內容")
			continue
		}
		ctx := context.Background()
		cancel := func() {}
		if ms, err := strconv.ParseInt(deadlineStr, 10, 64); err == nil && ms > 0 {
			ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(ms).Add(-500*time.Millisecond))
		}
		var req verifierRequest
		var resp verifierResponse
		if err := json.Unmarshal(payload, &req); err != nil {
			resp = verifierResponse{Code: "bad_request", Error: "請求 JSON 格式錯誤"}
		} else {
			resp = kv.handle(ctx, req)
		}
		cancel()
		out, _ := json.Marshal(resp)
		postReq, _ := http.NewRequest(http.MethodPost, baseURL+"/invocation/"+reqID+"/response", bytes.NewReader(out))
		postReq.Header.Set("Content-Type", "application/json")
		postRes, err := awsClient.Do(postReq)
		if err != nil {
			log.Printf("lambda response %s: %v", reqID, err)
			continue
		}
		_, _ = io.Copy(io.Discard, postRes.Body)
		postRes.Body.Close()
	}
}

func postLambdaError(endpoint, errType, msg string) {
	body, _ := json.Marshal(struct {
		ErrorMessage string `json:"errorMessage"`
		ErrorType    string `json:"errorType"`
	}{ErrorMessage: msg, ErrorType: errType})
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Lambda-Runtime-Function-Error-Type", errType)
	res, err := awsClient.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
}
