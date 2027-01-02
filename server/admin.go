//go:build !verifier

package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	prodDBPath     = "/var/lib/taishe/taishe.db"
	prodBinaryPath = "/usr/local/bin/taishe-api"
)

type ladderStep struct {
	action string
	days   int
}

var violationLadder = []ladderStep{
	{"warn", 0},
	{"mute_1d", 1},
	{"mute_7d", 7},
	{"mute_30d", 30},
	{"mute_90d", 90},
	{"mute_180d", 180},
}

// 五類立即人身安全檢舉：除即時告警與凍結三項識別資料外，達 3 人檢舉會自動暫時隱藏
var autoHideReasons = map[string]bool{
	"csae":           true,
	"intimate-media": true,
	"violence":       true,
	"self-harm":      true,
	"privacy":        true,
}

// 六類重大安全與違法檢舉（含規則 14 詐騙與違法管制商品）：檢舉當下凍結三項識別資料並發送即時告警
var urgentReportReasons = map[string]bool{
	"csae":           true,
	"intimate-media": true,
	"violence":       true,
	"self-harm":      true,
	"privacy":        true,
	"illegal":        true,
}

// 涉及刑案被害人或人身安全的重大規則：只有這些條款在永久停權或檢舉改判時保留三項識別資料
func isSeriousRule(rule string) bool {
	if m := ruleNumPattern.FindStringSubmatch(rule); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n == 5 || (n >= 10 && n <= 14)
	}
	return false
}

var ruleNumPattern = regexp.MustCompile(`規則\s*(\d+)`)

func runAdminCLI(args []string) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printAdminUsage(os.Stdout)
		return
	}
	if len(args) == 2 && args[0] == "keycheck" && args[1] == "print" {
		v, err := loadDedupVerifier()
		if err != nil {
			fatalAdmin(err.Error())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, check, err := v.keycheck(ctx)
		cancel()
		if err != nil {
			fatalAdmin(err.Error())
		}
		fmt.Fprintln(os.Stdout, check)
		return
	}
	var dbPath string
	if args[0] == "--db" || args[0] == "--local" {
		if len(args) < 3 {
			fatalAdmin("缺少資料庫路徑或子命令。")
		}
		dbPath = args[1]
		args = args[2:]
	}
	if dbPath == "" {
		dbPath = os.Getenv("TAISHE_DB")
	}
	if dbPath == "" {
		if _, err := os.Stat(prodDBPath); err == nil {
			dbPath = prodDBPath
		}
	}
	if args[0] == "media" {
		if err := adminMedia(args[1:], os.Stdout); err != nil {
			fatalAdmin(err.Error())
		}
		return
	}
	if args[0] == "revoked-passports" && (dbPath != "" || strings.TrimSpace(os.Getenv("TAISHE_REVOKED_CACHE")) != "") {
		if err := adminRevokedPassports(dbPath, args[1:], os.Stdout); err != nil {
			fatalAdmin(err.Error())
		}
		return
	}
	if dbPath == "" {
		if err := forwardAdminSSH(args); err != nil {
			fatalAdmin(err.Error())
		}
		return
	}
	if args[0] == "check-legacy" {
		if err := adminCheckLegacy(dbPath, os.Stdout); err != nil {
			fatalAdmin(err.Error())
		}
		return
	}
	if args[0] == "backup" {
		if len(args) != 2 {
			fatalAdmin("用法：backup DST")
		}
		if err := adminBackup(dbPath, args[1], os.Stdout); err != nil {
			fatalAdmin(err.Error())
		}
		return
	}
	if len(args) == 2 && args[0] == "keycheck" && args[1] == "db" {
		if err := adminKeycheckDB(dbPath, os.Stdout); err != nil {
			fatalAdmin(err.Error())
		}
		return
	}
	db := openDB(dbPath)
	defer db.Close()
	if err := runAdminDB(db, args, os.Stdout); err != nil {
		fatalAdmin(err.Error())
	}
}

// 唯讀讀取 meta.dedup_check（不跑遷移，供部署腳本在替換執行檔前驗證）
func adminKeycheckDB(dbPath string, out io.Writer) error {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)&mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var hasMeta int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='meta'`).Scan(&hasMeta); err != nil {
		return err
	}
	if hasMeta == 0 {
		return nil
	}
	var stored string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&stored); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	fmt.Fprintln(out, stored)
	return nil
}

func adminKeycheck(db *sql.DB, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("用法：keycheck print | db | verify | init [--force]")
	}
	switch args[0] {
	case "print":
		if len(args) != 1 {
			return errors.New("用法：keycheck print")
		}
		v, err := loadDedupVerifier()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, check, err := v.keycheck(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, check)
		return nil
	case "db":
		if len(args) != 1 {
			return errors.New("用法：keycheck db")
		}
		var stored string
		if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&stored); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		fmt.Fprintln(out, stored)
		return nil
	case "verify":
		if len(args) != 1 {
			return errors.New("用法：keycheck verify")
		}
		v, err := loadDedupVerifier()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := verifyDBKey(ctx, db, v); err != nil {
			return err
		}
		_, check, _ := v.keycheck(ctx)
		fmt.Fprintf(out, "ok %s\n", check)
		return nil
	case "init":
		force := false
		if len(args) == 2 && args[1] == "--force" {
			force = true
		} else if len(args) != 1 {
			return errors.New("用法：keycheck init [--force]")
		}
		v, err := loadDedupVerifier()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		wantScheme, want, err := v.keycheck(ctx)
		if err != nil {
			return err
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()

		var existingCheck, existingScheme string
		errCheck := tx.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&existingCheck)
		if errCheck == nil {
			_ = tx.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_scheme'`).Scan(&existingScheme)
			if existingCheck == want && existingScheme == wantScheme {
				fmt.Fprintf(out, "金鑰校驗值已初始化且相符：%s\n", want)
				return nil
			}
			return errors.New("資料庫已綁定另一組金鑰校驗值（meta.dedup_check 不符），拒絕覆寫。")
		}
		if !errors.Is(errCheck, sql.ErrNoRows) {
			return errCheck
		}

		var total int
		for _, q := range []string{
			`SELECT count(*) FROM users`,
			`SELECT count(*) FROM passport_cooldowns`,
			`SELECT count(*) FROM banned_identities`,
			`SELECT count(*) FROM legal_holds WHERE dedup_key IS NOT NULL`,
		} {
			var n int
			if err := tx.QueryRow(q).Scan(&n); err != nil {
				return err
			}
			total += n
		}
		if total > 0 && !force {
			return fmt.Errorf("資料庫已有 %d 筆去重紀錄，請確認載入的是原正式金鑰後，再加 --force 執行一次初始化。", total)
		}
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('dedup_scheme', ?), ('dedup_check', ?)`, wantScheme, want); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		fmt.Fprintln(out, want)
		return nil
	default:
		return errors.New("用法：keycheck print | db | verify | init [--force]")
	}
}

func adminMigrateDedupV2(db *sql.DB, args []string, out io.Writer) error {
	dryRun := false
	if len(args) == 1 && args[0] == "--dry-run" {
		dryRun = true
	} else if len(args) != 0 {
		return errors.New("用法：migrate-dedup-v2 [--dry-run]")
	}
	outerKeyID := strings.TrimSpace(os.Getenv("TAISHE_KMS_OUTER_KEY_ID"))
	if outerKeyID == "" {
		return errors.New("缺少 TAISHE_KMS_OUTER_KEY_ID（外層 KMS HMAC_256 金鑰 ARN）")
	}
	verifierARN := strings.TrimSpace(os.Getenv("TAISHE_VERIFIER_ARN"))
	if verifierARN == "" {
		return errors.New("缺少 TAISHE_VERIFIER_ARN（用於遷移前交叉確認內外兩把金鑰一致）")
	}
	verifier, err := newRemoteVerifier(verifierARN, strings.TrimSpace(os.Getenv("TAISHE_VERIFIER_REGION")), strings.TrimSpace(os.Getenv("TAISHE_LAMBDA")))
	if err != nil {
		return err
	}
	kmsRegion := strings.TrimSpace(os.Getenv("TAISHE_KMS_REGION"))
	if kmsRegion == "" {
		kmsRegion = arnRegion(outerKeyID, "ap-east-2")
	}
	kmsEndpoint := strings.TrimSpace(os.Getenv("TAISHE_KMS"))
	creds := &awsCreds{}

	var scheme, checkV1Hex string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_scheme'`).Scan(&scheme); err != nil {
		return fmt.Errorf("讀取 meta.dedup_scheme 失敗：%w", err)
	}
	if scheme == dedupSchemeV2 {
		return errors.New("資料庫已經是 dedup_scheme=2，不可重複遷移")
	}
	if scheme != dedupSchemeV1 {
		return fmt.Errorf("只支援從 dedup_scheme=1 遷移，目前為 %q", scheme)
	}
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&checkV1Hex); err != nil {
		return fmt.Errorf("讀取 meta.dedup_check 失敗：%w", err)
	}
	checkV1Bytes, err := hex.DecodeString(checkV1Hex)
	if err != nil || len(checkV1Bytes) != 32 {
		return errors.New("資料庫 meta.dedup_check 格式不正確")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// 先用外層 KMS 對舊校驗值疊加，再和線上驗證器 Lambda 的雙層 keycheck 交叉核對，確保內外兩把金鑰完全正確才動庫
	wantCheckV2Bytes, err := kmsGenerateMac(ctx, creds, kmsEndpoint, kmsRegion, outerKeyID, checkV1Bytes)
	if err != nil {
		return fmt.Errorf("呼叫外層 KMS 計算 v2 校驗值失敗：%w", err)
	}
	wantCheckV2Hex := hex.EncodeToString(wantCheckV2Bytes)
	lambdaScheme, lambdaCheck, err := verifier.keycheck(ctx)
	if err != nil {
		return fmt.Errorf("呼叫驗證器 Lambda 交叉驗證失敗：%w", err)
	}
	if lambdaScheme != dedupSchemeV2 || subtle.ConstantTimeCompare([]byte(lambdaCheck), []byte(wantCheckV2Hex)) != 1 {
		return fmt.Errorf("外層 KMS 校驗值與驗證器 Lambda 回傳不一致（KMS=%s Lambda=%s），中止遷移", wantCheckV2Hex, lambdaCheck)
	}

	type userRow struct {
		id  int64
		key []byte
	}
	type cooldownRow struct {
		key   []byte
		until string
	}
	type bannedRow struct {
		key       []byte
		caseCode  string
		rule      string
		createdAt string
	}
	type holdRow struct {
		id  int64
		key []byte
	}

	var users []userRow
	uRows, err := db.Query(`SELECT id, dedup_key FROM users ORDER BY id`)
	if err != nil {
		return err
	}
	for uRows.Next() {
		var r userRow
		if err := uRows.Scan(&r.id, &r.key); err != nil {
			uRows.Close()
			return err
		}
		if len(r.key) != 32 {
			uRows.Close()
			return fmt.Errorf("users #%d 的 dedup_key 長度非 32 bytes（%d）", r.id, len(r.key))
		}
		users = append(users, r)
	}
	uRows.Close()
	if err := uRows.Err(); err != nil {
		return err
	}

	var cooldowns []cooldownRow
	cRows, err := db.Query(`SELECT dedup_key, until FROM passport_cooldowns`)
	if err != nil {
		return err
	}
	for cRows.Next() {
		var r cooldownRow
		if err := cRows.Scan(&r.key, &r.until); err != nil {
			cRows.Close()
			return err
		}
		if len(r.key) != 32 {
			cRows.Close()
			return fmt.Errorf("passport_cooldowns 的 dedup_key 長度非 32 bytes（%d）", len(r.key))
		}
		cooldowns = append(cooldowns, r)
	}
	cRows.Close()
	if err := cRows.Err(); err != nil {
		return err
	}

	var bans []bannedRow
	bRows, err := db.Query(`SELECT dedup_key, case_code, rule, created_at FROM banned_identities`)
	if err != nil {
		return err
	}
	for bRows.Next() {
		var r bannedRow
		if err := bRows.Scan(&r.key, &r.caseCode, &r.rule, &r.createdAt); err != nil {
			bRows.Close()
			return err
		}
		if len(r.key) != 32 {
			bRows.Close()
			return fmt.Errorf("banned_identities 的 dedup_key 長度非 32 bytes（%d）", len(r.key))
		}
		bans = append(bans, r)
	}
	bRows.Close()
	if err := bRows.Err(); err != nil {
		return err
	}

	var holds []holdRow
	hRows, err := db.Query(`SELECT id, dedup_key FROM legal_holds WHERE dedup_key IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	for hRows.Next() {
		var r holdRow
		if err := hRows.Scan(&r.id, &r.key); err != nil {
			hRows.Close()
			return err
		}
		if len(r.key) != 32 {
			hRows.Close()
			return fmt.Errorf("legal_holds #%d 的 dedup_key 長度非 32 bytes（%d）", r.id, len(r.key))
		}
		holds = append(holds, r)
	}
	hRows.Close()
	if err := hRows.Err(); err != nil {
		return err
	}

	// 去重呼叫 KMS，同一個舊 dedup_key 跨表只算一次
	mapped := map[string][]byte{}
	oldSet := map[string]bool{}
	collect := func(k []byte) error {
		s := string(k)
		oldSet[s] = true
		if _, ok := mapped[s]; ok {
			return nil
		}
		v2, err := kmsGenerateMac(ctx, creds, kmsEndpoint, kmsRegion, outerKeyID, k)
		if err != nil {
			return fmt.Errorf("外層 KMS 計算失敗：%w", err)
		}
		mapped[s] = v2
		return nil
	}
	for _, r := range users {
		if err := collect(r.key); err != nil {
			return err
		}
	}
	for _, r := range cooldowns {
		if err := collect(r.key); err != nil {
			return err
		}
	}
	for _, r := range bans {
		if err := collect(r.key); err != nil {
			return err
		}
	}
	for _, r := range holds {
		if err := collect(r.key); err != nil {
			return err
		}
	}
	seenV2 := map[string]bool{}
	for _, v2 := range mapped {
		s := string(v2)
		if seenV2[s] {
			return errors.New("偵測到 v2 加密代碼碰撞，中止遷移")
		}
		if oldSet[s] {
			return errors.New("偵測到新舊加密代碼重疊，中止遷移")
		}
		seenV2[s] = true
	}

	if dryRun {
		fmt.Fprintf(out, "dry-run ok: users=%d cooldowns=%d banned=%d legal_holds=%d unique_keys=%d check=%s\n",
			len(users), len(cooldowns), len(bans), len(holds), len(mapped), wantCheckV2Hex)
		return nil
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var liveScheme, liveCheck string
	if err := conn.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'dedup_scheme'`).Scan(&liveScheme); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'dedup_check'`).Scan(&liveCheck); err != nil {
		return err
	}
	if liveScheme != dedupSchemeV1 || liveCheck != checkV1Hex {
		return errors.New("遷移期間資料庫狀態已變動，中止遷移")
	}

	var liveUsers, liveCooldowns, liveBans, liveHolds int
	_ = conn.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&liveUsers)
	_ = conn.QueryRowContext(ctx, `SELECT count(*) FROM passport_cooldowns`).Scan(&liveCooldowns)
	_ = conn.QueryRowContext(ctx, `SELECT count(*) FROM banned_identities`).Scan(&liveBans)
	_ = conn.QueryRowContext(ctx, `SELECT count(*) FROM legal_holds WHERE dedup_key IS NOT NULL`).Scan(&liveHolds)
	if liveUsers != len(users) || liveCooldowns != len(cooldowns) || liveBans != len(bans) || liveHolds != len(holds) {
		return errors.New("遷移期間筆數已變動（請確認已停止 taishe-api），中止遷移")
	}

	for _, r := range users {
		res, err := conn.ExecContext(ctx, `UPDATE users SET dedup_key = ? WHERE id = ?`, mapped[string(r.key)], r.id)
		if err != nil {
			return fmt.Errorf("更新 users #%d 失敗：%w", r.id, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("更新 users #%d 影響筆數異常：%d", r.id, n)
		}
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM passport_cooldowns`); err != nil {
		return err
	}
	for _, r := range cooldowns {
		if _, err := conn.ExecContext(ctx, `INSERT INTO passport_cooldowns (dedup_key, until) VALUES (?, ?)`, mapped[string(r.key)], r.until); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM banned_identities`); err != nil {
		return err
	}
	for _, r := range bans {
		if _, err := conn.ExecContext(ctx, `INSERT INTO banned_identities (dedup_key, case_code, rule, created_at) VALUES (?, ?, ?, ?)`,
			mapped[string(r.key)], r.caseCode, r.rule, r.createdAt); err != nil {
			return err
		}
	}
	for _, r := range holds {
		res, err := conn.ExecContext(ctx, `UPDATE legal_holds SET dedup_key = ? WHERE id = ?`, mapped[string(r.key)], r.id)
		if err != nil {
			return fmt.Errorf("更新 legal_holds #%d 失敗：%w", r.id, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("更新 legal_holds #%d 影響筆數異常：%d", r.id, n)
		}
	}
	if _, err := conn.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'dedup_scheme'`, dedupSchemeV2); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'dedup_check'`, wantCheckV2Hex); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true

	var integrity string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		return fmt.Errorf("遷移後資料庫完整性檢查異常：%q (%v)", integrity, err)
	}
	fmt.Fprintf(out, "migrated v1->v2: users=%d cooldowns=%d banned=%d legal_holds=%d unique_keys=%d check=%s\n",
		len(users), len(cooldowns), len(bans), len(holds), len(mapped), wantCheckV2Hex)
	return nil
}

// 不跑 migrations：供部署前檢查舊測試庫與建立一致快照，完全取代主機上過舊的系統 sqlite3
func adminCheckLegacy(dbPath string, out io.Writer) error {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)&mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var legacy int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='circles'`).Scan(&legacy); err != nil {
		return err
	}
	if legacy > 0 {
		return errors.New("正式資料庫仍為舊測試版 schema（含 circles 表）。請先停用 taishe-api 與 litestream、清除舊測試庫與 S3 db/ 後再部署。")
	}
	fmt.Fprintln(out, "ok")
	return nil
}

func adminBackup(dbPath, dst string, out io.Writer) error {
	if strings.TrimSpace(dst) == "" {
		return errors.New("請指定備份目標路徑。")
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, dst); err != nil {
		return err
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "已備份資料庫至 %s。\n", dst)
	return nil
}

func fatalAdmin(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func printAdminUsage(w io.Writer) {
	fmt.Fprint(w, `台社治理與維運工具（透過 SSH 操作正式機資料庫，API 本身不開管理後門）

用法（本機在 ~/taishe 執行 go run ./server admin ...，正式機執行 sudo -u taishe /usr/local/bin/taishe-api admin ...）：
  stats
      輸出儀表板統計 JSON（不含檢舉內文、檢舉人與被檢舉帳號）
  inbox
      輸出待辦收件匣 JSON（含統計、待處理檢舉、待複核申訴、暫時隱藏內容與近期處置）
  inspect-report ID
      輸出單則檢舉審核脈絡 JSON（含標的現況、作者累犯與 auto 預覽、檢舉人紀錄與附圖清單）
  inspect-appeal ID
      輸出單筆申訴審核脈絡 JSON（含原處置快照、作者紀錄與附圖清單）
  inspect-case CODE_OR_ID
      輸出單筆公開案件的完整內部脈絡 JSON（含對象帳號、標的、存證快照與申訴詳情）
  inspect-user HANDLE
      輸出單一帳號詳情與歷史處置 JSON
  media NAME [--bucket BUCKET] [--dir DIR]
      驗證檔名後將單張圖片原始位元組寫至標準輸出（本機工作台不落地預覽用）
  reports
      列出待處理檢舉（六類重大安全與違法檢舉優先置頂）
  report ID
      查看單則檢舉詳情與凍結快照（僅印於終端機、不存檔）
  dismiss ID
      標記檢舉未違規、解除該筆檢舉建立的存證凍結，並單向通知檢舉人
  wrong-board REPORT_ID
      發錯主題版：移除主貼文、不記違規點數，記錄於 /cases 並通知作者與所有檢舉人
  action HANDLE RULE LEVEL SUMMARY [--post ID] [--report ID] [--reset-profile] [--reset-handle]
      執行違規處置：LEVEL 為 auto / warn / mute_1d / mute_7d / mute_30d / mute_90d / mute_180d / suspend / remove_post / remove_notice / reset_profile / reset_handle
      （auto 依條款起點與近 12 個月累計推算：規則 1–3 警告起跳、規則 4–9 禁言 30 天起跳、規則 10–15 永久停權）
  ban-deleted HOLD_ID RULE SUMMARY
      針對處置前自行刪帳的重大違規者，依存證副本中的加密代碼永久禁止再註冊並公開於 /cases
  revoke LOG_ID REASON [--public PUBLIC_NOTE]
      不待使用者申訴，由管理者直接撤銷一筆處置、還原內容與權限、更新 /cases 並通知當事人
  notify HANDLE TITLE BODY [--pinned]
      對單一帳號發送站內通知與推播（禁言中亦適用，供個資核對驗證碼與個人通知使用）
  broadcast TITLE BODY [--pinned]
      對全站未停權帳號發送站內通知與推播（供條款修訂預告、主體移轉、結束營運與外洩公告使用）
  user HANDLE
      查詢單一帳號的狀態、累犯階數與歷史處置紀錄
  holds
      列出目前生效中的存證紀錄
  hold KIND ID NOTE [--trigger authority|victim|election|dispute] [--days N]
      手動建立凍結存證（KIND 為 post / reply / user；election 預設 185 天，dispute 不凍結三項識別資料）
  extend-hold HOLD_ID DAYS
      延長存證凍結天數（每次最多 180 天，同步延長關聯圖片的 held_until）
  hidden
      列出目前處於暫時隱藏審核中的貼文與留言及隱藏天數（提醒 14 天上限）
  hide POST_ID NOTE
      暫時隱藏爭議內容審核（建 180 天存證、不記違規，一律發站內通知與推播給作者）
  unhide POST_ID
      解除暫時隱藏恢復公開並免除後續自動隱藏（一律通知作者）
  dispute POST_ID NOTE [--silent]
      在爭議內容加上中立註記（傳空字串 "" 清除；加上時預設通知作者）
  gov-request AGENCY DOC_REF SCOPE OUTCOME [--disclosed] [--note NOTE] [--received YYYY-MM-DD]
      登記政府或司法機關調取紀錄
  gov-stats
      彙總政府與司法機關調取統計
  appeals
      列出待複核申訴
  appeal ID
      查看單筆申訴詳情
  overturn APPEAL_ID DECISION [--public PUBLIC_NOTE]
      申訴成立：撤銷處置、還原內容與檔案、更新 /cases（含公開覆核理由）並通知當事人
  uphold APPEAL_ID DECISION [--public PUBLIC_NOTE]
      申訴駁回：維持原處置、更新 /cases（含公開覆核理由）並通知當事人
  check-legacy
      不跑遷移檢查資料庫是否仍為舊測試版（含 circles 表），供部署腳本使用
  backup DST
      不跑遷移以內建 SQLite 3.53 透過 VACUUM INTO 建立一致快照，供部署腳本使用
  keycheck print | db | verify | init [--force]
      輸出目前金鑰的公開校驗指紋、唯讀查詢資料庫校驗值、驗證吻合，或執行一次性初始化
  migrate-dedup-v2 [--dry-run]
      以雙層 KMS 外層疊加把資料庫從 dedup_scheme=1 原地遷移至 dedup_scheme=2（遷移前自動交叉驗證）
  revoked-passports status | sync | check PASSNO
      查看領事事務局已註銷護照離線快取狀態、立即同步更新，或查詢單一護照號碼是否已註銷
`)
}

func adminRevokedPassports(dbPath string, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("用法：revoked-passports status | sync | check PASSNO")
	}
	cachePath := revokedCachePath(dbPath)
	store := newRevokedStore(cachePath)
	switch args[0] {
	case "status":
		if len(args) != 1 {
			return errors.New("用法：revoked-passports status")
		}
		if err := store.load(); err != nil {
			return fmt.Errorf("讀取已註銷護照快取失敗（%s）：%w", cachePath, err)
		}
		snap := store.snapshot()
		info, err := os.Stat(cachePath)
		if err != nil {
			return err
		}
		age := revokedDateAgeDays(time.Now(), snap.updateDate)
		fmt.Fprintf(out, "路徑：%s\n資料日期：%s（距今 %d 天）\n同步時間：%s\n筆數：%d\n檔案大小：%d bytes\n",
			cachePath, snap.updateDate, age, taipeiDateTime(snap.fetchedAt.Format(time.RFC3339)), len(snap.entries), info.Size())
		return nil
	case "sync":
		// 只更新磁碟快取；線上 taishe-api 若需立即生效須重啟以載入記憶體
		if len(args) != 1 {
			return errors.New("用法：revoked-passports sync")
		}
		if err := store.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(out, "提醒：舊快取無法讀取，將重新建立（%v）\n", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		snap, err := store.sync(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已同步已註銷護照名單：%d 筆（資料日期 %s）→ %s\n", len(snap.entries), snap.updateDate, cachePath)
		return nil
	case "check":
		if len(args) != 2 {
			return errors.New("用法：revoked-passports check PASSNO")
		}
		doc := strings.ToUpper(strings.TrimSpace(args[1]))
		if !docRe.MatchString(doc) {
			return fmt.Errorf("護照號碼格式不對：%q", args[1])
		}
		if err := store.load(); err != nil {
			return fmt.Errorf("讀取已註銷護照快取失敗（%s）：%w", cachePath, err)
		}
		snap := store.snapshot()
		if snap.has(doc) {
			fmt.Fprintf(out, "%s：已註銷（資料日期 %s）\n", doc, snap.updateDate)
		} else {
			fmt.Fprintf(out, "%s：未在註銷名單中（資料日期 %s）\n", doc, snap.updateDate)
		}
		return nil
	default:
		return fmt.Errorf("未知的 revoked-passports 子命令：%s（支援 status | sync | check）", args[0])
	}
}

func forwardAdminSSH(args []string) error {
	quoted := make([]string, 0, len(args)+4)
	quoted = append(quoted, "sudo", "-u", "taishe", prodBinaryPath, "admin")
	for _, a := range args {
		quoted = append(quoted, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	cmd := exec.Command("ssh", "taishe.tw", strings.Join(quoted, " "))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func runAdminDB(db *sql.DB, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("缺少子命令。")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "stats":
		return adminStats(db, out)
	case "inbox":
		return adminInbox(db, out)
	case "inspect-report":
		id, err := parseSingleID(rest, "用法：inspect-report ID")
		if err != nil {
			return err
		}
		return adminInspectReport(db, id, out)
	case "inspect-appeal":
		id, err := parseSingleID(rest, "用法：inspect-appeal ID")
		if err != nil {
			return err
		}
		return adminInspectAppeal(db, id, out)
	case "inspect-case":
		if len(rest) != 1 {
			return errors.New("用法：inspect-case CODE_OR_ID")
		}
		return adminInspectCase(db, rest[0], out)
	case "inspect-user":
		if len(rest) != 1 {
			return errors.New("用法：inspect-user HANDLE")
		}
		return adminInspectUser(db, rest[0], out)
	case "reports":
		return adminReports(db, out)
	case "report":
		id, err := parseSingleID(rest, "用法：report ID")
		if err != nil {
			return err
		}
		return adminReportDetail(db, id, out)
	case "dismiss":
		id, err := parseSingleID(rest, "用法：dismiss ID")
		if err != nil {
			return err
		}
		return adminDismiss(db, id, out)
	case "wrong-board":
		id, err := parseSingleID(rest, "用法：wrong-board REPORT_ID")
		if err != nil {
			return err
		}
		return adminWrongBoard(db, id, out)
	case "action":
		return adminAction(db, rest, out)
	case "ban-deleted":
		return adminBanDeleted(db, rest, out)
	case "revoke":
		return adminRevoke(db, rest, out)
	case "notify":
		return adminNotify(db, rest, out)
	case "broadcast":
		return adminBroadcast(db, rest, out)
	case "user":
		if len(rest) != 1 {
			return errors.New("用法：user HANDLE")
		}
		return adminUser(db, rest[0], out)
	case "holds":
		return adminHolds(db, out)
	case "hold":
		return adminHold(db, rest, out)
	case "extend-hold":
		return adminExtendHold(db, rest, out)
	case "hidden":
		return adminHidden(db, out)
	case "hide":
		return adminHide(db, rest, out)
	case "unhide":
		return adminUnhide(db, rest, out)
	case "dispute":
		return adminDispute(db, rest, out)
	case "gov-request":
		return adminGovRequest(db, rest, out)
	case "gov-stats":
		return adminGovStats(db, out)
	case "appeals":
		return adminAppeals(db, out)
	case "appeal":
		id, err := parseSingleID(rest, "用法：appeal ID")
		if err != nil {
			return err
		}
		return adminAppealDetail(db, id, out)
	case "overturn":
		return adminDecideAppeal(db, rest, true, out)
	case "uphold":
		return adminDecideAppeal(db, rest, false, out)
	case "keycheck":
		return adminKeycheck(db, rest, out)
	case "migrate-dedup-v2":
		return adminMigrateDedupV2(db, rest, out)
	default:
		return fmt.Errorf("未知子命令：%s", cmd)
	}
}

const adminStatsSQL = `SELECT json_object(
  'users', (SELECT count(*) FROM users WHERE suspended_at IS NULL),
  'muted', (SELECT count(*) FROM users WHERE suspended_at IS NULL AND muted_until IS NOT NULL AND muted_until > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  'suspended', (SELECT count(*) FROM users WHERE suspended_at IS NOT NULL),
  'posts', (SELECT count(*) FROM forum_posts p JOIN users u ON u.id = p.author_id WHERE p.parent_id IS NULL AND p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL AND u.suspended_at IS NULL),
  'replies', (SELECT count(*) FROM forum_posts p JOIN users u ON u.id = p.author_id WHERE p.parent_id IS NOT NULL AND p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL AND u.suspended_at IS NULL),
  'devices', (SELECT count(*) FROM devices),
  'legal_holds', (SELECT count(*) FROM legal_holds WHERE expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  'authority_holds', (SELECT count(*) FROM legal_holds WHERE trigger_kind IN ('authority', 'victim', 'election') AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  'hidden_posts', (SELECT count(*) FROM forum_posts WHERE hidden_at IS NOT NULL AND removed_at IS NULL AND deleted_at IS NULL),
  'open_appeals', (SELECT count(*) FROM appeals WHERE status = 'pending'),
  'db_bytes', (SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()),
  'days', json((WITH RECURSIVE d(day) AS (SELECT date('now', '-13 days') UNION ALL SELECT date(day, '+1 day') FROM d WHERE day < date('now'))
    SELECT json_group_array(json_object('day', day,
      'signups', (SELECT count(*) FROM users WHERE suspended_at IS NULL AND substr(created_at, 1, 10) = day),
      'posts', (SELECT count(*) FROM forum_posts p JOIN users u ON u.id = p.author_id WHERE p.parent_id IS NULL AND substr(p.created_at, 1, 10) = day AND p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL AND u.suspended_at IS NULL),
      'replies', (SELECT count(*) FROM forum_posts p JOIN users u ON u.id = p.author_id WHERE p.parent_id IS NOT NULL AND substr(p.created_at, 1, 10) = day AND p.deleted_at IS NULL AND p.removed_at IS NULL AND p.hidden_at IS NULL AND u.suspended_at IS NULL))) FROM d)),
  'reports', json((SELECT json_group_array(json_object('id', r.id, 'kind', r.kind, 'reason', r.reason, 'at', r.created_at))
    FROM (SELECT * FROM reports WHERE resolved_at IS NULL ORDER BY CASE WHEN reason IN ('csae', 'intimate-media', 'violence', 'self-harm', 'privacy', 'illegal') THEN 0 ELSE 1 END, id) r)),
  'passports', json((SELECT json_group_object(result, n) FROM
    (SELECT result, count(*) AS n FROM passport_attempts WHERE at >= date('now', '-13 days') GROUP BY result)))
);`

func adminStats(db *sql.DB, out io.Writer) error {
	var raw string
	if err := db.QueryRow(adminStatsSQL).Scan(&raw); err != nil {
		return err
	}
	fmt.Fprintln(out, raw)
	return nil
}

func adminReports(db *sql.DB, out io.Writer) error {
	rows, err := db.Query(`SELECT r.id, r.kind, r.target_id, r.reason, COALESCE(u.handle, ''), r.created_at
		FROM reports r LEFT JOIN users u ON u.id = r.author_id
		WHERE r.resolved_at IS NULL
		ORDER BY CASE WHEN r.reason IN ('csae', 'intimate-media', 'violence', 'self-harm', 'privacy', 'illegal') THEN 0 ELSE 1 END, r.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, targetID int64
		var kind, reason, author, createdAt string
		if err := rows.Scan(&id, &kind, &targetID, &reason, &author, &createdAt); err != nil {
			return err
		}
		if n > 0 {
			fmt.Fprintln(out)
		}
		n++
		if urgentReportReasons[reason] {
			fmt.Fprintln(out, "priority = 緊急")
		}
		fmt.Fprintf(out, "      id = %d\n    kind = %s\ntarget_id = %d\n  reason = %s\n  author = %s\ncreated_at = %s\n",
			id, kind, targetID, reason, author, createdAt)
	}
	if n == 0 {
		fmt.Fprintln(out, "沒有待處理檢舉。")
	}
	return nil
}

func adminReportDetail(db *sql.DB, id int64, out io.Writer) error {
	var kind, reason, note, createdAt, outcome, author, reporter, snapshot string
	var targetID int64
	var resolvedAt sql.NullString
	err := db.QueryRow(`SELECT r.kind, r.target_id, r.reason, r.note, r.created_at, r.resolved_at, r.outcome,
		COALESCE(u.handle, ''), COALESCE(x.handle, ''), r.snapshot
		FROM reports r
		LEFT JOIN users u ON u.id = r.author_id
		LEFT JOIN users x ON x.id = r.reporter_id
		WHERE r.id = ?`, id).
		Scan(&kind, &targetID, &reason, &note, &createdAt, &resolvedAt, &outcome, &author, &reporter, &snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		fmt.Fprintln(out, "沒有這則檢舉。")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "        id = %d\n      kind = %s\n target_id = %d\n    reason = %s\n      note = %s\ncreated_at = %s\nresolved_at = %s\n   outcome = %s\n    author = %s\n  reporter = %s\n  snapshot = %s\n",
		id, kind, targetID, reason, note, createdAt, resolvedAt.String, outcome, author, reporter, snapshot)
	return nil
}

func adminDismiss(db *sql.DB, id int64, out io.Writer) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kind string
	var targetID int64
	var reporterID sql.NullInt64
	err = tx.QueryRow(`SELECT kind, reporter_id, target_id FROM reports WHERE id = ? AND resolved_at IS NULL`, id).
		Scan(&kind, &reporterID, &targetID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("沒有這則未處理的檢舉。")
	}
	if err != nil {
		return err
	}
	at := now()
	if _, err := tx.Exec(`UPDATE reports SET resolved_at = ?, outcome = 'dismissed', snapshot = '' WHERE id = ?`, at, id); err != nil {
		return err
	}
	// 檢舉判定未違規：立即解除這筆檢舉建立的 180 天存證，並重算關聯圖片是否仍有其他生效存證
	var holdMedia []string
	if hrows, err := tx.Query(`SELECT snapshot_json FROM legal_holds WHERE trigger_kind = 'report' AND trigger_id = ?`, id); err == nil {
		for hrows.Next() {
			var snapRaw string
			if hrows.Scan(&snapRaw) == nil {
				var snap map[string]any
				if json.Unmarshal([]byte(snapRaw), &snap) == nil {
					holdMedia = append(holdMedia, extractSnapMedia(snap)...)
				}
			}
		}
		hrows.Close()
	}
	if _, err := tx.Exec(`DELETE FROM legal_holds WHERE trigger_kind = 'report' AND trigger_id = ?`, id); err != nil {
		return err
	}
	if err := recomputeMediaHoldsTx(tx, holdMedia, at); err != nil {
		return err
	}
	var stillHidden bool
	if kind != "user" {
		var hid sql.NullString
		if tx.QueryRow(`SELECT hidden_at FROM forum_posts WHERE id = ?`, targetID).Scan(&hid) == nil && hid.Valid {
			stillHidden = true
		}
	}
	if reporterID.Valid && reporterID.Int64 > 0 {
		var postID any
		to := map[string]any{"tab": "notifications", "kind": "report"}
		if kind != "user" {
			postID = targetID
			to["post_id"] = targetID
		}
		body := "經審核，你檢舉的內容未違反台社社群規範。"
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
			VALUES (?, 'report', ?, '檢舉處理結果', ?, 0, 0, ?)`, reporterID.Int64, postID, body, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, reporterID.Int64, "檢舉處理結果", body, to, at, true); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if stillHidden {
		fmt.Fprintf(out, "檢舉 #%d 已標記未違規、解除檢舉存證並通知檢舉人（注意：內容 #%d 目前仍為暫時隱藏狀態，確認無其他待審案件後請執行 unhide %d）。\n", id, targetID, targetID)
	} else {
		fmt.Fprintf(out, "檢舉 #%d 已標記未違規、解除檢舉存證並通知檢舉人。\n", id)
	}
	return nil
}

func adminWrongBoard(db *sql.DB, rid int64, out io.Writer) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kind, boardName string
	var targetID int64
	var authorID, parentID, postExists sql.NullInt64
	var removedAt, deletedAt sql.NullString
	err = tx.QueryRow(`SELECT r.kind, r.target_id, r.author_id, p.id, p.parent_id, p.removed_at, p.deleted_at, COALESCE(b.name, '')
		FROM reports r
		LEFT JOIN forum_posts p ON p.id = r.target_id
		LEFT JOIN forum_boards b ON b.id = p.board_id
		WHERE r.id = ? AND r.resolved_at IS NULL`, rid).
		Scan(&kind, &targetID, &authorID, &postExists, &parentID, &removedAt, &deletedAt, &boardName)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("沒有這則未處理的檢舉。")
	}
	if err != nil {
		return err
	}
	if kind != "post" || parentID.Valid {
		return errors.New("「發錯主題版」只適用於主貼文。")
	}
	if !postExists.Valid || deletedAt.Valid {
		return fmt.Errorf("貼文 #%d 已刪除，無須執行「發錯主題版」移除。", targetID)
	}
	if removedAt.Valid {
		return fmt.Errorf("貼文 #%d 已經移除過。", targetID)
	}
	reporters, err := openReportersTx(tx, "post", targetID)
	if err != nil {
		return err
	}
	at := now()
	code, err := nextCaseCodeTx(tx, time.Now().UTC())
	if err != nil {
		return err
	}
	var authorArg any
	if authorID.Valid {
		authorArg = authorID.Int64
	}
	res, err := tx.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, target_post_id, board_name, target_kind, rule, action, basis, summary, created_at)
		VALUES (?, ?, ?, ?, 'post', '發錯主題版', 'wrong_board', '發錯主題版，不計入違規次數', '貼文主題與該版定位不符，僅移除貼文、不記違規紀錄。', ?)`,
		code, authorArg, targetID, boardName, at)
	if err != nil {
		return err
	}
	logID, _ := res.LastInsertId()
	if _, err := tx.Exec(`UPDATE forum_posts SET removed_at = ?, removed_rule = '發錯主題版', removed_log_id = ?, hidden_at = NULL WHERE id = ?`, at, logID, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id = ?1 OR post_id = ?1)`, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE reports SET resolved_at = ?, outcome = 'wrong_board' WHERE kind = 'post' AND target_id = ? AND resolved_at IS NULL`, at, targetID); err != nil {
		return err
	}
	if err := stripReportSeriousEvidenceTx(tx, "post", targetID); err != nil {
		return err
	}
	if authorID.Valid && authorID.Int64 > 0 {
		authorBody := "你的貼文與該主題版定位不符，已移除且不計入違規紀錄，請改發至合適的主題版。如有異議，可於 14 天內在 App 內提出申訴。"
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, log_id, pinned, counted, created_at)
			VALUES (?, 'moderation', ?, '貼文已移除（發錯主題版）', ?, ?, 1, 1, ?)`,
			authorID.Int64, targetID, authorBody, logID, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, authorID.Int64, "貼文已移除（發錯主題版）", authorBody, map[string]any{"tab": "notifications", "kind": "moderation"}, at, false); err != nil {
			return err
		}
	}
	repBody := "你回報發錯主題版的貼文已移除。"
	repTo := map[string]any{"tab": "notifications", "post_id": targetID, "kind": "report"}
	for _, repUID := range reporters {
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
			VALUES (?, 'report', ?, '檢舉處理結果', ?, 0, 0, ?)`, repUID, targetID, repBody, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, repUID, "檢舉處理結果", repBody, repTo, at, true); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已依發錯主題版移除貼文 #%d（紀錄 %s，不記違規點數）。\n", targetID, code)
	return nil
}

func adminAction(db *sql.DB, args []string, out io.Writer) error {
	pos, vals, bools, err := parseFlexArgs(args, map[string]bool{"--post": true, "--report": true}, map[string]bool{"--reset-profile": true, "--reset-handle": true})
	if err != nil {
		return err
	}
	if len(pos) != 4 {
		return errors.New("用法：action HANDLE RULE LEVEL SUMMARY [--post ID] [--report ID] [--reset-profile] [--reset-handle]")
	}
	handle := strings.ToLower(strings.TrimPrefix(pos[0], "@"))
	rule, level, summary := pos[1], pos[2], pos[3]
	var postID, reportID int64
	if s := vals["--post"]; s != "" {
		postID, err = strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("--post 必須為整數：%s", s)
		}
	}
	if s := vals["--report"]; s != "" {
		reportID, err = strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("--report 必須為整數：%s", s)
		}
	}
	resetProfile := bools["--reset-profile"]
	resetHandleFlag := bools["--reset-handle"]

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var uid int64
	var currentHandle string
	var mutedUntil sql.NullString
	var handleResetReq int
	err = tx.QueryRow(`SELECT id, handle, muted_until, handle_reset_required
		FROM users WHERE handle = ? OR (handle_reset_required = 1 AND handle_reset_from = ?)`, handle, handle).
		Scan(&uid, &currentHandle, &mutedUntil, &handleResetReq)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到 @%s。", handle)
	}
	if err != nil {
		return err
	}

	nowTime := time.Now().UTC()
	at := nowTime.Format(time.RFC3339)
	levelIdx, prevCount, _, err := recentViolationStateTx(tx, uid, nowTime, 0)
	if err != nil {
		return err
	}

	action := level
	if action == "auto" {
		ruleNum := 0
		if m := ruleNumPattern.FindStringSubmatch(rule); m != nil {
			ruleNum, _ = strconv.Atoi(m[1])
		}
		if ruleNum < 1 || ruleNum > 15 {
			return fmt.Errorf("無法從條款「%s」辨識規則編號（請填「規則 1」到「規則 15」），或明確指定處置等級。", rule)
		}
		if ruleNum >= 10 && ruleNum <= 15 {
			action = "suspend"
		} else {
			minIdx := 0
			if ruleNum >= 4 && ruleNum <= 9 {
				minIdx = 3
			}
			idx := min(max(levelIdx, minIdx), len(violationLadder)-1)
			action = violationLadder[idx].action
		}
	}
	if action == "wrong_board" {
		return errors.New("發錯主題版請改用 wrong-board REPORT_ID。")
	}
	if !validAdminAction(action) {
		return fmt.Errorf("不支援的處置等級：%s", action)
	}
	if (action == "remove_post" || action == "remove_notice") && postID == 0 {
		return fmt.Errorf("%s 必須指定 --post ID。", action)
	}
	doResetHandle := resetHandleFlag || action == "reset_handle"
	if doResetHandle && handleResetReq != 0 {
		return fmt.Errorf("@%s 目前已在等待重新設定帳號中。", currentHandle)
	}

	boardName := "個人檔案"
	targetKind := "user"
	snapshot := map[string]any{"rule": rule, "action": action, "summary": summary}
	var holdMedia []string
	if postID > 0 {
		postSnap, postPhotos, postAuthor, isReply, err := snapshotPostTx(tx, postID)
		if err != nil {
			return err
		}
		if postSnap == nil {
			return fmt.Errorf("找不到貼文或留言 #%d。", postID)
		}
		if postAuthor != uid {
			return fmt.Errorf("內容 #%d 的作者不是 @%s。", postID, currentHandle)
		}
		var existingRemoved sql.NullString
		if err := tx.QueryRow(`SELECT removed_at FROM forum_posts WHERE id = ?`, postID).Scan(&existingRemoved); err != nil {
			return err
		}
		if existingRemoved.Valid {
			return fmt.Errorf("內容 #%d 已經移除過，請勿重複處置。", postID)
		}
		if isReply {
			targetKind = "reply"
		} else {
			targetKind = "post"
		}
		var bName string
		if tx.QueryRow(`SELECT COALESCE(b.name, '') FROM forum_posts p LEFT JOIN forum_boards b ON b.id = p.board_id WHERE p.id = ?`, postID).Scan(&bName) == nil && bName != "" {
			boardName = bName
		}
		snapshot["post"] = postSnap
		holdMedia = append(holdMedia, postPhotos...)
	}
	if resetProfile || doResetHandle || action == "reset_profile" || action == "suspend" || postID == 0 {
		userSnap, userPhotos, err := snapshotUserTx(tx, uid)
		if err != nil {
			return err
		}
		if userSnap != nil {
			snapshot["user"] = userSnap
			snapshot["profile_reset"] = resetProfile || action == "reset_profile"
			if doResetHandle {
				snapshot["handle_reset"] = true
				snapshot["old_handle"] = currentHandle
			}
		}
		holdMedia = append(holdMedia, userPhotos...)
	}

	var repKind string
	var repTarget int64
	var repAuthor sql.NullInt64
	if reportID > 0 {
		err := tx.QueryRow(`SELECT kind, target_id, author_id FROM reports WHERE id = ? AND resolved_at IS NULL`, reportID).
			Scan(&repKind, &repTarget, &repAuthor)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("找不到未處理的檢舉 #%d。", reportID)
		}
		if err != nil {
			return err
		}
		if repKind == "user" {
			if repTarget != uid {
				return fmt.Errorf("檢舉 #%d 的對象不是 @%s。", reportID, currentHandle)
			}
		} else {
			if repAuthor.Valid && repAuthor.Int64 != uid {
				return fmt.Errorf("檢舉 #%d 的內容作者不是 @%s。", reportID, currentHandle)
			}
			if postID > 0 && repTarget != postID {
				return fmt.Errorf("檢舉 #%d 的對象是內容 #%d，與 --post %d 不符。", reportID, repTarget, postID)
			}
		}
	}

	var tempHandle string
	if doResetHandle {
		tempHandle, err = allocTempHandleTx(tx)
		if err != nil {
			return err
		}
	}
	code, err := nextCaseCodeTx(tx, nowTime)
	if err != nil {
		return err
	}
	holdExp := nowTime.Add(180 * 24 * time.Hour).Format(time.RFC3339)

	var postArg any
	if postID > 0 {
		postArg = postID
	}
	logTargetKind := "account"
	if postID > 0 {
		logTargetKind = targetKind
	} else if doResetHandle {
		logTargetKind = "handle"
	} else if resetProfile || action == "reset_profile" {
		logTargetKind = "profile"
	}
	basis := moderationBasis(rule, action, prevCount, levelIdx)
	res, err := tx.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, target_post_id, board_name, target_kind, rule, action, basis, summary, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		code, uid, postArg, boardName, logTargetKind, rule, action, basis, summary, at)
	if err != nil {
		return err
	}
	logID, _ := res.LastInsertId()

	holdTarget := uid
	if postID > 0 {
		holdTarget = postID
	}
	var holdDedup any
	// 僅在涉及重大刑案或人身安全規則的永久停權時，一併凍結推播位址、加密代碼與 7 天內寫入 IP 供檢警依法調取（於刪除 devices 前擷取）
	if action == "suspend" && isSeriousRule(rule) {
		dedupKey, devTokens, writeIPs := seriousEvidenceTx(tx, uid, targetKind, holdTarget, holdMedia)
		if len(dedupKey) > 0 {
			holdDedup = dedupKey
		}
		if len(devTokens) > 0 {
			snapshot["device_tokens"] = devTokens
		}
		if len(writeIPs) > 0 {
			snapshot["write_ips"] = writeIPs
		}
	}
	snapBytes, _ := json.Marshal(snapshot)
	if _, err := tx.Exec(`INSERT INTO legal_holds (trigger_kind, trigger_id, target_kind, target_id, author_id, author_handle, snapshot_json, dedup_key, created_at, expires_at)
		VALUES ('moderation', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		logID, targetKind, holdTarget, uid, currentHandle, string(snapBytes), holdDedup, at, holdExp); err != nil {
		return err
	}
	if err := holdMediaTx(tx, holdMedia, holdExp); err != nil {
		return err
	}
	if postID > 0 {
		// 正式移除同時清掉先前的暫時隱藏狀態，確保日後申訴成立撤銷移除時內容真的恢復公開
		if _, err := tx.Exec(`UPDATE forum_posts SET removed_at = ?, removed_rule = ?, removed_log_id = ?, hidden_at = NULL WHERE id = ?`, at, rule, logID, postID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id = ?1 OR post_id = ?1)`, postID); err != nil {
			return err
		}
	}
	if resetProfile || action == "reset_profile" {
		if _, err := tx.Exec(`UPDATE users SET display_name = '', bio = '', avatar = '' WHERE id = ?`, uid); err != nil {
			return err
		}
	}
	if doResetHandle {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO tombstones (handle) VALUES (?)`, currentHandle); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE users SET handle = ?, handle_reset_required = 1, handle_reset_from = ? WHERE id = ?`, tempHandle, currentHandle, uid); err != nil {
			return err
		}
	}

	nextLevel := levelIdx
	if action != "reset_handle" && action != "remove_notice" {
		posIdx, found := ladderIndex(action)
		if found {
			nextLevel = min(len(violationLadder), max(levelIdx+1, posIdx+1))
		} else {
			nextLevel = min(len(violationLadder), levelIdx+1)
		}
	}
	muteDays := ladderDays(action)

	var body string
	if doResetHandle && action == "reset_handle" {
		body = fmt.Sprintf("依%s收回原本的帳號名稱（@%s）：%s。請在 App 內重新設定新帳號，原本的通行密鑰與備用碼不受影響，本次不計入違規次數。如有異議，可於 14 天內在 App 內提出申訴。", rule, currentHandle, summary)
	} else if action == "remove_notice" {
		body = fmt.Sprintf("依%s移除內容：%s。本次僅移除內容、不計入違規次數。如有異議，可於 14 天內在 App 內提出申訴。", rule, summary)
	} else if doResetHandle {
		body = fmt.Sprintf("依%s執行「%s」並收回原帳號名稱（@%s）：%s。請在 App 內重新設定新帳號（原本的通行密鑰與備用碼不受影響）。如有異議，可於 14 天內在 App 內提出申訴。", rule, actionLabel(action), currentHandle, summary)
	} else {
		body = fmt.Sprintf("依%s執行「%s」：%s。如有異議，可於 14 天內在 App 內提出申訴。", rule, actionLabel(action), summary)
	}
	if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, log_id, pinned, counted, created_at)
		VALUES (?, 'moderation', ?, '社群處置通知', ?, ?, 1, 1, ?)`, uid, postArg, body, logID, at); err != nil {
		return err
	}
	// 停權刪除裝置前先寫入推播佇列，確保當事人手機一定收到處置與 14 天申訴通知
	pushTo := map[string]any{"tab": "notifications", "kind": "moderation"}
	if action == "suspend" {
		pushTo = map[string]any{"tab": "profile", "kind": "suspended"}
	} else if doResetHandle {
		pushTo = map[string]any{"tab": "profile", "kind": "reset_handle"}
	}
	if err := enqueuePushTx(tx, uid, "社群處置通知", body, pushTo, at, false); err != nil {
		return err
	}

	if action == "suspend" {
		if _, err := tx.Exec(`UPDATE users SET suspended_at = ?, suspend_rule = ?, suspend_reason = ?, suspend_log_id = ?, violation_level = ?, last_violation_at = ? WHERE id = ?`,
			at, rule, summary, logID, nextLevel, at, uid); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1) OR post_id IN (SELECT id FROM forum_posts WHERE author_id = ?1))`, uid); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, uid); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM devices WHERE user_id = ?`, uid); err != nil {
			return err
		}
	} else if muteDays > 0 {
		until := nowTime.Add(time.Duration(muteDays) * 24 * time.Hour).Format(time.RFC3339)
		if mutedUntil.Valid && mutedUntil.String > until {
			until = mutedUntil.String
		}
		if _, err := tx.Exec(`UPDATE users SET muted_until = ?, violation_level = ?, last_violation_at = ? WHERE id = ?`, until, nextLevel, at, uid); err != nil {
			return err
		}
	} else if action != "reset_handle" && action != "remove_notice" {
		if _, err := tx.Exec(`UPDATE users SET violation_level = ?, last_violation_at = ? WHERE id = ?`, nextLevel, at, uid); err != nil {
			return err
		}
	}

	if reportID > 0 {
		reporters, err := openReportersTx(tx, repKind, repTarget)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE reports SET resolved_at = ?, outcome = ? WHERE kind = ? AND target_id = ? AND resolved_at IS NULL`,
			at, action, repKind, repTarget); err != nil {
			return err
		}
		// 若原以重大類別檢舉、但實際改判為非重大違規，立即從該標的之檢舉存證剝除三項識別資料
		if !isSeriousRule(rule) {
			if err := stripReportSeriousEvidenceTx(tx, repKind, repTarget); err != nil {
				return err
			}
		}
		var repPost any
		to := map[string]any{"tab": "notifications", "kind": "report"}
		if repKind != "user" {
			repPost = repTarget
			to["post_id"] = repTarget
		}
		verb := "處理"
		if postID > 0 || action == "remove_post" || action == "remove_notice" || action == "suspend" {
			verb = "移除"
		}
		repBody := fmt.Sprintf("你檢舉的內容已依%s%s。", rule, verb)
		for _, repUID := range reporters {
			if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
				VALUES (?, 'report', ?, '檢舉處理結果', ?, 0, 0, ?)`, repUID, repPost, repBody, at); err != nil {
				return err
			}
			if err := enqueuePushTx(tx, repUID, "檢舉處理結果", repBody, to, at, true); err != nil {
				return err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	extra := ""
	if doResetHandle {
		extra = fmt.Sprintf("｜原帳號 @%s 已封存，暫改 @%s", currentHandle, tempHandle)
	}
	fmt.Fprintf(out, "已完成處置 @%s（%s｜%s｜%s%s）。\n", currentHandle, code, rule, actionLabel(action), extra)
	return nil
}

func adminUser(db *sql.DB, rawHandle string, out io.Writer) error {
	h := strings.ToLower(strings.TrimPrefix(rawHandle, "@"))
	var id int64
	var handle, displayName, bio, createdAt, handleResetFrom string
	var mutedUntil, suspendedAt, lastViolationAt sql.NullString
	var violationLevel, handleResetReq int
	err := db.QueryRow(`SELECT id, handle, display_name, bio, created_at, muted_until, suspended_at, violation_level, last_violation_at, handle_reset_required, handle_reset_from
		FROM users WHERE handle = ? OR (handle_reset_required = 1 AND handle_reset_from = ?)`, h, h).
		Scan(&id, &handle, &displayName, &bio, &createdAt, &mutedUntil, &suspendedAt, &violationLevel, &lastViolationAt, &handleResetReq, &handleResetFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到 @%s。", h)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "                   id = %d\n               handle = %s\n         display_name = %s\n                  bio = %s\n           created_at = %s\n          muted_until = %s\n         suspended_at = %s\n      violation_level = %d\n    last_violation_at = %s\nhandle_reset_required = %d\n    handle_reset_from = %s\n",
		id, handle, displayName, bio, createdAt, mutedUntil.String, suspendedAt.String, violationLevel, lastViolationAt.String, handleResetReq, handleResetFrom)

	tx, err := db.Begin()
	if err == nil {
		recentLvl, _, _, _ := recentViolationStateTx(tx, id, time.Now().UTC(), 0)
		_ = tx.Rollback()
		fmt.Fprintf(out, "recent_12m_level = %d\n", recentLvl)
	}

	rows, err := db.Query(`SELECT id, case_code, rule, action, appeal_status, created_at, summary
		FROM moderation_logs WHERE target_user_id = ? ORDER BY id DESC LIMIT 20`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	first := true
	for rows.Next() {
		var lid int64
		var caseCode, rule, action, appealStatus, created, summary string
		if err := rows.Scan(&lid, &caseCode, &rule, &action, &appealStatus, &created, &summary); err != nil {
			return err
		}
		if first {
			fmt.Fprintln(out, "\n--- 歷史處置紀錄 ---")
			first = false
		} else {
			fmt.Fprintln(out)
		}
		fmt.Fprintf(out, "           id = %d\n    case_code = %s\n         rule = %s\n       action = %s\nappeal_status = %s\n   created_at = %s\n      summary = %s\n",
			lid, caseCode, rule, action, appealStatus, created, summary)
	}
	return nil
}

func adminHolds(db *sql.DB, out io.Writer) error {
	rows, err := db.Query(`SELECT id, trigger_kind, target_kind, target_id, author_handle, created_at, expires_at
		FROM legal_holds WHERE expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now') ORDER BY id DESC LIMIT 50`)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, targetID int64
		var triggerKind, targetKind, authorHandle, createdAt, expiresAt string
		if err := rows.Scan(&id, &triggerKind, &targetKind, &targetID, &authorHandle, &createdAt, &expiresAt); err != nil {
			return err
		}
		if n > 0 {
			fmt.Fprintln(out)
		}
		n++
		fmt.Fprintf(out, "           id = %d\n trigger_kind = %s\n  target_kind = %s\n    target_id = %d\nauthor_handle = %s\n   created_at = %s\n   expires_at = %s\n",
			id, triggerKind, targetKind, targetID, authorHandle, createdAt, expiresAt)
	}
	if n == 0 {
		fmt.Fprintln(out, "沒有生效中的存證紀錄。")
	}
	return nil
}

func adminHold(db *sql.DB, args []string, out io.Writer) error {
	pos, vals, _, err := parseFlexArgs(args, map[string]bool{"--trigger": true, "--days": true}, nil)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return errors.New("用法：hold KIND ID NOTE [--trigger authority|victim|election|dispute] [--days N]")
	}
	kind, note := pos[0], pos[2]
	if kind != "post" && kind != "reply" && kind != "user" {
		return errors.New("KIND 只能是 post、reply 或 user。")
	}
	id, err := strconv.ParseInt(pos[1], 10, 64)
	if err != nil {
		return fmt.Errorf("ID 必須為整數：%s", pos[1])
	}
	trigger := vals["--trigger"]
	if trigger == "" {
		trigger = "authority"
	}
	if trigger != "authority" && trigger != "victim" && trigger != "election" && trigger != "dispute" {
		return fmt.Errorf("--trigger 只能是 authority、victim、election 或 dispute：%s", trigger)
	}
	days := 180
	if trigger == "election" {
		// 選罷法 6 個月涵蓋 181 至 184 天，預設 185 天確保不短少
		days = 185
	}
	if s := vals["--days"]; s != "" {
		days, err = strconv.Atoi(s)
		if err != nil || days < 1 {
			return errors.New("--days 必須為正整數。")
		}
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var snap map[string]any
	var media []string
	var authorID int64
	var authorHandle string
	if kind == "user" {
		snap, media, err = snapshotUserTx(tx, id)
		if err != nil {
			return err
		}
		if snap != nil {
			authorID = id
			authorHandle, _ = snap["handle"].(string)
		}
	} else {
		snap, media, authorID, _, err = snapshotPostTx(tx, id)
		if err != nil {
			return err
		}
		if snap != nil {
			authorHandle, _ = snap["handle"].(string)
		}
	}
	if snap == nil {
		return fmt.Errorf("找不到 %s #%d。", kind, id)
	}
	nowTime := time.Now().UTC()
	at := nowTime.Format(time.RFC3339)
	exp := nowTime.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	payload := map[string]any{"note": note, "target": snap}
	var holdDedup any
	freezeIDs := trigger != "dispute"
	if freezeIDs {
		dedupKey, devTokens, writeIPs := seriousEvidenceTx(tx, authorID, kind, id, media)
		if len(dedupKey) > 0 {
			holdDedup = dedupKey
		}
		if len(devTokens) > 0 {
			payload["device_tokens"] = devTokens
		}
		if len(writeIPs) > 0 {
			payload["write_ips"] = writeIPs
		}
	}
	raw, _ := json.Marshal(payload)
	var authorArg any
	if authorID > 0 {
		authorArg = authorID
	}
	if _, err := tx.Exec(`INSERT INTO legal_holds (trigger_kind, target_kind, target_id, author_id, author_handle, snapshot_json, dedup_key, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, trigger, kind, id, authorArg, authorHandle, string(raw), holdDedup, at, exp); err != nil {
		return err
	}
	if err := holdMediaTx(tx, media, exp); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	scopeLabel := "僅內容快照"
	if freezeIDs {
		scopeLabel = "含三項識別資料"
	}
	fmt.Fprintf(out, "已建立 %d 天存證（%s｜%s｜%s #%d，到期 %s）。\n", days, trigger, scopeLabel, kind, id, exp)
	return nil
}

func adminExtendHold(db *sql.DB, args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("用法：extend-hold HOLD_ID DAYS")
	}
	holdID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("HOLD_ID 必須為整數：%s", args[0])
	}
	days, err := strconv.Atoi(args[1])
	if err != nil || days < 1 || days > 180 {
		return errors.New("DAYS 必須介於 1 至 180 天之間。")
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var snapJSON, expiresAt string
	err = tx.QueryRow(`SELECT snapshot_json, expires_at FROM legal_holds WHERE id = ?`, holdID).Scan(&snapJSON, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到存證 #%d。", holdID)
	}
	if err != nil {
		return err
	}
	nowTime := time.Now().UTC()
	base, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil || base.Before(nowTime) {
		base = nowTime
	}
	newExp := base.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)

	var media []string
	var snap map[string]any
	if json.Unmarshal([]byte(snapJSON), &snap) == nil {
		media = extractSnapMedia(snap)
	}
	if _, err := tx.Exec(`UPDATE legal_holds SET expires_at = ? WHERE id = ?`, newExp, holdID); err != nil {
		return err
	}
	if err := holdMediaTx(tx, media, newExp); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "存證 #%d 已延長 %d 天，新到期日：%s。\n", holdID, days, newExp)
	return nil
}

func adminHide(db *sql.DB, args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("用法：hide POST_ID NOTE")
	}
	postID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("POST_ID 必須為整數：%s", args[0])
	}
	note := strings.TrimSpace(args[1])

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	snap, media, authorID, isReply, err := snapshotPostTx(tx, postID)
	if err != nil {
		return err
	}
	if snap == nil {
		return fmt.Errorf("找不到貼文或留言 #%d。", postID)
	}
	kind := "post"
	if isReply {
		kind = "reply"
	}
	nowTime := time.Now().UTC()
	at := nowTime.Format(time.RFC3339)
	exp := nowTime.Add(180 * 24 * time.Hour).Format(time.RFC3339)
	raw, _ := json.Marshal(map[string]any{"note": note, "target": snap})
	var authorArg any
	if authorID > 0 {
		authorArg = authorID
	}
	authorHandle, _ := snap["handle"].(string)
	if _, err := tx.Exec(`UPDATE forum_posts SET hidden_at = ? WHERE id = ?`, at, postID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM notifications WHERE kind IN ('reply', 'mention', 'like') AND (source_post_id = ?1 OR post_id = ?1)`, postID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO legal_holds (trigger_kind, target_kind, target_id, author_id, author_handle, snapshot_json, created_at, expires_at)
		VALUES ('dispute', ?, ?, ?, ?, ?, ?, ?)`, kind, postID, authorArg, authorHandle, string(raw), at, exp); err != nil {
		return err
	}
	if err := holdMediaTx(tx, media, exp); err != nil {
		return err
	}
	if authorID > 0 {
		body := fmt.Sprintf("你的內容因涉及權利或事實爭議暫時隱藏審核（不計入違規次數）：%s。如有說明或佐證資料，請寄信至 contact@taishe.tw。", note)
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
			VALUES (?, 'moderation', ?, '內容暫時隱藏審核中', ?, 1, 1, ?)`, authorID, postID, body, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, authorID, "內容暫時隱藏審核中", body, map[string]any{"tab": "notifications", "kind": "moderation"}, at, false); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已暫時隱藏內容 #%d 並建立 180 天存證（不記違規）。\n", postID)
	return nil
}

func adminUnhide(db *sql.DB, args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("用法：unhide POST_ID")
	}
	postID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("POST_ID 必須為整數：%s", args[0])
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var authorID sql.NullInt64
	err = tx.QueryRow(`SELECT author_id FROM forum_posts WHERE id = ?`, postID).Scan(&authorID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到貼文或留言 #%d。", postID)
	}
	if err != nil {
		return err
	}
	// 人工審核恢復公開並標記免疫，避免相同內容再被 3 人檢舉重複自動暫時隱藏
	if _, err := tx.Exec(`UPDATE forum_posts SET hidden_at = NULL, auto_hide_exempt = 1 WHERE id = ?`, postID); err != nil {
		return err
	}
	if authorID.Valid && authorID.Int64 > 0 {
		at := now()
		body := "你先前暫時隱藏審核的內容已完成檢視並恢復公開。"
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
			VALUES (?, 'moderation', ?, '內容已恢復公開', ?, 1, 1, ?)`, authorID.Int64, postID, body, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, authorID.Int64, "內容已恢復公開", body, map[string]any{"tab": "notifications", "kind": "moderation"}, at, false); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已恢復公開內容 #%d。\n", postID)
	return nil
}

func adminDispute(db *sql.DB, args []string, out io.Writer) error {
	pos, _, bools, err := parseFlexArgs(args, nil, map[string]bool{"--silent": true})
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("用法：dispute POST_ID NOTE [--silent]")
	}
	postID, err := strconv.ParseInt(pos[0], 10, 64)
	if err != nil {
		return fmt.Errorf("POST_ID 必須為整數：%s", pos[0])
	}
	note := strings.TrimSpace(pos[1])
	silent := bools["--silent"]

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var authorID sql.NullInt64
	err = tx.QueryRow(`SELECT author_id FROM forum_posts WHERE id = ?`, postID).Scan(&authorID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到貼文或留言 #%d。", postID)
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE forum_posts SET dispute_note = ? WHERE id = ?`, note, postID); err != nil {
		return err
	}
	if note != "" && !silent && authorID.Valid && authorID.Int64 > 0 {
		at := now()
		body := fmt.Sprintf("你的內容因涉及當事人爭議已加上中立註記（不計入違規次數）：%s。如有說明或佐證資料，請寄信至 contact@taishe.tw。", note)
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, pinned, counted, created_at)
			VALUES (?, 'moderation', ?, '內容已加上爭議註記', ?, 1, 1, ?)`, authorID.Int64, postID, body, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, authorID.Int64, "內容已加上爭議註記", body, map[string]any{"tab": "notifications", "kind": "moderation"}, at, false); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if note != "" {
		fmt.Fprintf(out, "已為內容 #%d 加上爭議註記。\n", postID)
	} else {
		fmt.Fprintf(out, "已清除內容 #%d 的爭議註記。\n", postID)
	}
	return nil
}

func adminGovRequest(db *sql.DB, args []string, out io.Writer) error {
	pos, vals, bools, err := parseFlexArgs(args, map[string]bool{"--note": true, "--received": true}, map[string]bool{"--disclosed": true})
	if err != nil {
		return err
	}
	if len(pos) != 4 {
		return errors.New("用法：gov-request AGENCY DOC_REF SCOPE OUTCOME [--disclosed] [--note NOTE] [--received YYYY-MM-DD]")
	}
	at := now()
	received := vals["--received"]
	if received == "" {
		received = at[:10]
	}
	disclosed := 0
	if bools["--disclosed"] {
		disclosed = 1
	}
	if _, err := db.Exec(`INSERT INTO government_requests (received_at, agency, doc_ref, scope, outcome, disclosed, note, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, received, pos[0], pos[1], pos[2], pos[3], disclosed, vals["--note"], at); err != nil {
		return err
	}
	fmt.Fprintf(out, "已登記機關調取紀錄（%s｜%s｜%s）。\n", received, pos[0], pos[3])
	return nil
}

func adminGovStats(db *sql.DB, out io.Writer) error {
	rows, err := db.Query(`SELECT substr(received_at, 1, 7) AS month, count(*), sum(disclosed), count(*) - sum(disclosed)
		FROM government_requests GROUP BY month ORDER BY month DESC LIMIT 24`)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var month string
		var total, disclosed, rejected int
		if err := rows.Scan(&month, &total, &disclosed, &rejected); err != nil {
			return err
		}
		if n > 0 {
			fmt.Fprintln(out)
		}
		n++
		fmt.Fprintf(out, "           month = %s\n           total = %d\n disclosed_count = %d\nrejected_or_none = %d\n",
			month, total, disclosed, rejected)
	}
	if n == 0 {
		fmt.Fprintln(out, "目前沒有機關調取紀錄。")
	}
	return nil
}

func adminAppeals(db *sql.DB, out io.Writer) error {
	rows, err := db.Query(`SELECT a.id, ml.case_code, u.handle, ml.rule, ml.action, a.created_at
		FROM appeals a JOIN moderation_logs ml ON ml.id = a.log_id JOIN users u ON u.id = a.user_id
		WHERE a.status = 'pending' ORDER BY a.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id int64
		var caseCode, handle, rule, action, createdAt string
		if err := rows.Scan(&id, &caseCode, &handle, &rule, &action, &createdAt); err != nil {
			return err
		}
		if n > 0 {
			fmt.Fprintln(out)
		}
		n++
		fmt.Fprintf(out, "        id = %d\n case_code = %s\n    handle = %s\n      rule = %s\n    action = %s\ncreated_at = %s\n",
			id, caseCode, handle, rule, action, createdAt)
	}
	if n == 0 {
		fmt.Fprintln(out, "沒有待複核申訴。")
	}
	return nil
}

func adminAppealDetail(db *sql.DB, id int64, out io.Writer) error {
	var caseCode, handle, rule, action, summary, reason, status, decision, createdAt string
	var targetPostID sql.NullInt64
	var decidedAt sql.NullString
	err := db.QueryRow(`SELECT ml.case_code, u.handle, ml.rule, ml.action, ml.summary, ml.target_post_id,
		a.reason, a.status, a.decision, a.created_at, a.decided_at
		FROM appeals a JOIN moderation_logs ml ON ml.id = a.log_id JOIN users u ON u.id = a.user_id WHERE a.id = ?`, id).
		Scan(&caseCode, &handle, &rule, &action, &summary, &targetPostID, &reason, &status, &decision, &createdAt, &decidedAt)
	if errors.Is(err, sql.ErrNoRows) {
		fmt.Fprintln(out, "沒有這筆申訴。")
		return nil
	}
	if err != nil {
		return err
	}
	postStr := ""
	if targetPostID.Valid {
		postStr = strconv.FormatInt(targetPostID.Int64, 10)
	}
	fmt.Fprintf(out, "            id = %d\n     case_code = %s\n        handle = %s\n          rule = %s\n        action = %s\n       summary = %s\ntarget_post_id = %s\n        reason = %s\n        status = %s\n      decision = %s\n    created_at = %s\n    decided_at = %s\n",
		id, caseCode, handle, rule, action, summary, postStr, reason, status, decision, createdAt, decidedAt.String)
	return nil
}

func adminDecideAppeal(db *sql.DB, args []string, overturn bool, out io.Writer) error {
	pos, vals, _, err := parseFlexArgs(args, map[string]bool{"--public": true}, nil)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		if overturn {
			return errors.New("用法：overturn APPEAL_ID DECISION [--public PUBLIC_NOTE]")
		}
		return errors.New("用法：uphold APPEAL_ID DECISION [--public PUBLIC_NOTE]")
	}
	aid, err := strconv.ParseInt(pos[0], 10, 64)
	if err != nil {
		return fmt.Errorf("APPEAL_ID 必須為整數：%s", pos[0])
	}
	decision := strings.TrimSpace(pos[1])
	if decision == "" {
		return errors.New("請輸入複核說明。")
	}
	resolution := strings.TrimSpace(vals["--public"])
	if resolution == "" {
		resolution = decision
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var logID, userID int64
	var caseCode, action string
	var targetPostID sql.NullInt64
	err = tx.QueryRow(`SELECT a.log_id, a.user_id, ml.case_code, ml.target_post_id, ml.action
		FROM appeals a JOIN moderation_logs ml ON ml.id = a.log_id
		WHERE a.id = ? AND a.status = 'pending'`, aid).
		Scan(&logID, &userID, &caseCode, &targetPostID, &action)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("沒有這筆待複核申訴。")
	}
	if err != nil {
		return err
	}

	nowTime := time.Now().UTC()
	at := nowTime.Format(time.RFC3339)
	status := "upheld"
	if overturn {
		status = "overturned"
	}
	if _, err := tx.Exec(`UPDATE appeals SET status = ?, decision = ?, decided_at = ? WHERE id = ?`, status, decision, at, aid); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE moderation_logs SET appeal_status = ?, resolution = ? WHERE id = ?`, status, resolution, logID); err != nil {
		return err
	}

	var title, body string
	if overturn {
		if err := restoreModerationCaseTx(tx, logID, userID, targetPostID, action, nowTime); err != nil {
			return err
		}
		title = "申訴成立，處置已撤銷"
		body = fmt.Sprintf("案件 %s 複核成立，原處置已撤銷並恢復相關內容與權限：%s", caseCode, decision)
	} else {
		title = "申訴結果通知"
		body = fmt.Sprintf("案件 %s 經複核維持原處置：%s", caseCode, decision)
	}

	var postArg any
	if targetPostID.Valid {
		postArg = targetPostID.Int64
	}
	if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, log_id, pinned, counted, created_at)
		VALUES (?, 'moderation', ?, ?, ?, ?, 1, 1, ?)`, userID, postArg, title, body, logID, at); err != nil {
		return err
	}
	if err := enqueuePushTx(tx, userID, title, body, map[string]any{"tab": "notifications", "kind": "moderation"}, at, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "申訴 #%d（%s）已更新為 %s。\n", aid, caseCode, status)
	return nil
}

func restoreModerationCaseTx(tx *sql.Tx, logID, userID int64, targetPostID sql.NullInt64, action string, nowTime time.Time) error {
	if targetPostID.Valid {
		// 已刪除或超過 180 天已被清除原文的貼文不可還原成空白公開文
		if _, err := tx.Exec(`UPDATE forum_posts SET removed_at = NULL, removed_rule = '', removed_log_id = NULL, hidden_at = NULL WHERE id = ? AND deleted_at IS NULL AND author_id IS NOT NULL`, targetPostID.Int64); err != nil {
			return err
		}
	}
	newLvl, _, newLast, err := recentViolationStateTx(tx, userID, nowTime, logID)
	if err != nil {
		return err
	}
	if action == "suspend" {
		var otherID int64
		var otherRule, otherSummary, otherAt string
		qerr := tx.QueryRow(`SELECT id, rule, summary, created_at FROM moderation_logs
			WHERE target_user_id = ? AND id != ? AND action = 'suspend' AND COALESCE(appeal_status, '') NOT IN ('overturned', 'revoked')
			ORDER BY id DESC LIMIT 1`, userID, logID).Scan(&otherID, &otherRule, &otherSummary, &otherAt)
		if qerr == nil {
			if _, err := tx.Exec(`UPDATE users SET suspended_at = ?, suspend_rule = ?, suspend_reason = ?, suspend_log_id = ?, violation_level = ?, last_violation_at = ? WHERE id = ?`,
				otherAt, otherRule, otherSummary, otherID, newLvl, newLast, userID); err != nil {
				return err
			}
		} else if errors.Is(qerr, sql.ErrNoRows) {
			if _, err := tx.Exec(`UPDATE users SET suspended_at = NULL, suspend_rule = '', suspend_reason = '', suspend_log_id = NULL, violation_level = ?, last_violation_at = ? WHERE id = ?`,
				newLvl, newLast, userID); err != nil {
				return err
			}
		} else {
			return qerr
		}
	} else if strings.HasPrefix(action, "mute_") {
		restMute, err := remainingMuteUntilTx(tx, userID, nowTime, logID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE users SET muted_until = ?, violation_level = ?, last_violation_at = ? WHERE id = ?`,
			restMute, newLvl, newLast, userID); err != nil {
			return err
		}
	} else if action != "wrong_board" && action != "remove_notice" {
		if _, err := tx.Exec(`UPDATE users SET violation_level = ?, last_violation_at = ? WHERE id = ?`, newLvl, newLast, userID); err != nil {
			return err
		}
	}

	// 若原處置曾重設個人檔案或帳號名稱，從存證快照還原
	var snapJSON string
	if tx.QueryRow(`SELECT snapshot_json FROM legal_holds WHERE trigger_kind = 'moderation' AND trigger_id = ? ORDER BY id DESC LIMIT 1`, logID).Scan(&snapJSON) == nil {
		var snap map[string]any
		if json.Unmarshal([]byte(snapJSON), &snap) == nil {
			profReset, _ := snap["profile_reset"].(bool)
			if (action == "reset_profile" || profReset) && snap["user"] != nil {
				if uOld, ok := snap["user"].(map[string]any); ok {
					dn, _ := uOld["display_name"].(string)
					bio, _ := uOld["bio"].(string)
					av, _ := uOld["avatar"].(string)
					if _, err := tx.Exec(`UPDATE users SET display_name = ?, bio = ?, avatar = ? WHERE id = ?`, dn, bio, av, userID); err != nil {
						return err
					}
				}
			}
			handleReset, _ := snap["handle_reset"].(bool)
			if oldH, _ := snap["old_handle"].(string); (action == "reset_handle" || handleReset) && oldH != "" {
				var curHandle string
				_ = tx.QueryRow(`SELECT handle FROM users WHERE id = ?`, userID).Scan(&curHandle)
				if curHandle != "" && curHandle != oldH && !strings.HasPrefix(curHandle, "r_") {
					if _, err := tx.Exec(`INSERT OR IGNORE INTO tombstones (handle) VALUES (?)`, curHandle); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(`DELETE FROM tombstones WHERE handle = ?`, oldH); err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE users SET handle = ?, handle_reset_required = 0, handle_reset_from = '' WHERE id = ?`, oldH, userID); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func adminRevoke(db *sql.DB, args []string, out io.Writer) error {
	pos, vals, _, err := parseFlexArgs(args, map[string]bool{"--public": true}, nil)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("用法：revoke LOG_ID REASON [--public PUBLIC_NOTE]")
	}
	logID, err := strconv.ParseInt(pos[0], 10, 64)
	if err != nil {
		return fmt.Errorf("LOG_ID 必須為整數：%s", pos[0])
	}
	reason := strings.TrimSpace(pos[1])
	if reason == "" {
		return errors.New("請輸入撤銷理由。")
	}
	resolution := strings.TrimSpace(vals["--public"])
	if resolution == "" {
		resolution = reason
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var caseCode, action, appealStatus string
	var targetUserID, targetPostID sql.NullInt64
	err = tx.QueryRow(`SELECT case_code, target_user_id, target_post_id, action, appeal_status FROM moderation_logs WHERE id = ?`, logID).
		Scan(&caseCode, &targetUserID, &targetPostID, &action, &appealStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到處置紀錄 #%d。", logID)
	}
	if err != nil {
		return err
	}
	if appealStatus == "overturned" || appealStatus == "revoked" {
		return fmt.Errorf("案件 %s 已撤銷過。", caseCode)
	}

	nowTime := time.Now().UTC()
	at := nowTime.Format(time.RFC3339)
	res, err := tx.Exec(`UPDATE appeals SET status = 'overturned', decision = ?, decided_at = ? WHERE log_id = ? AND status = 'pending'`, reason, at, logID)
	if err != nil {
		return err
	}
	closedAppeal, _ := res.RowsAffected()
	nextStatus := "revoked"
	if closedAppeal > 0 {
		nextStatus = "overturned"
	}
	if _, err := tx.Exec(`UPDATE moderation_logs SET appeal_status = ?, resolution = ? WHERE id = ?`, nextStatus, resolution, logID); err != nil {
		return err
	}
	if action == "suspend_deleted" {
		if _, err := tx.Exec(`DELETE FROM banned_identities WHERE case_code = ?`, caseCode); err != nil {
			return err
		}
	} else if targetUserID.Valid && targetUserID.Int64 > 0 {
		if err := restoreModerationCaseTx(tx, logID, targetUserID.Int64, targetPostID, action, nowTime); err != nil {
			return err
		}
		var postArg any
		if targetPostID.Valid {
			postArg = targetPostID.Int64
		}
		title := "處置已主動撤銷"
		body := fmt.Sprintf("案件 %s 經台社複查已主動撤銷，原內容與權限已恢復：%s", caseCode, reason)
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, post_id, title, body, log_id, pinned, counted, created_at)
			VALUES (?, 'moderation', ?, ?, ?, ?, 1, 1, ?)`, targetUserID.Int64, postArg, title, body, logID, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, targetUserID.Int64, title, body, map[string]any{"tab": "notifications", "kind": "moderation"}, at, false); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已直接撤銷案件 %s（#%d）。\n", caseCode, logID)
	return nil
}

func adminNotify(db *sql.DB, args []string, out io.Writer) error {
	pos, _, bools, err := parseFlexArgs(args, nil, map[string]bool{"--pinned": true})
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return errors.New("用法：notify HANDLE TITLE BODY [--pinned]")
	}
	handle := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(pos[0]), "@"))
	title := strings.TrimSpace(pos[1])
	body := strings.TrimSpace(pos[2])
	if title == "" || body == "" {
		return errors.New("標題與內文不可為空。")
	}
	pinned := 0
	if bools["--pinned"] {
		pinned = 1
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var uid int64
	var currentHandle string
	err = tx.QueryRow(`SELECT id, handle FROM users WHERE handle = ? OR (handle_reset_required = 1 AND handle_reset_from = ?)`, handle, handle).
		Scan(&uid, &currentHandle)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到 @%s。", handle)
	}
	if err != nil {
		return err
	}
	at := now()
	if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, title, body, pinned, counted, created_at)
		VALUES (?, 'system', ?, ?, ?, 1, ?)`, uid, title, body, pinned, at); err != nil {
		return err
	}
	if err := enqueuePushTx(tx, uid, title, body, map[string]any{"tab": "notifications", "kind": "system"}, at, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已發送站內通知給 @%s。\n", currentHandle)
	return nil
}

func adminBroadcast(db *sql.DB, args []string, out io.Writer) error {
	pos, _, bools, err := parseFlexArgs(args, nil, map[string]bool{"--pinned": true})
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("用法：broadcast TITLE BODY [--pinned]")
	}
	title := strings.TrimSpace(pos[0])
	body := strings.TrimSpace(pos[1])
	if title == "" || body == "" {
		return errors.New("標題與內文不可為空。")
	}
	pinned := 0
	if bools["--pinned"] {
		pinned = 1
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id FROM users WHERE suspended_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	var uids []int64
	for rows.Next() {
		var uid int64
		if rows.Scan(&uid) == nil {
			uids = append(uids, uid)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	at := now()
	to := map[string]any{"tab": "notifications", "kind": "system"}
	for _, uid := range uids {
		if _, err := tx.Exec(`INSERT INTO notifications (user_id, kind, title, body, pinned, counted, created_at)
			VALUES (?, 'system', ?, ?, ?, 1, ?)`, uid, title, body, pinned, at); err != nil {
			return err
		}
		if err := enqueuePushTx(tx, uid, title, body, to, at, false); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已對全站 %d 位有效帳號發送站內通知。\n", len(uids))
	return nil
}

func recomputeMediaHoldsTx(tx *sql.Tx, names []string, at string) error {
	if len(names) == 0 {
		return nil
	}
	wanted := map[string]bool{}
	for _, n := range names {
		if n != "" {
			wanted[n] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	maxExp := map[string]string{}
	rows, err := tx.Query(`SELECT snapshot_json, expires_at FROM legal_holds WHERE expires_at > ?`, at)
	if err != nil {
		return err
	}
	for rows.Next() {
		var snapRaw, exp string
		if rows.Scan(&snapRaw, &exp) == nil {
			var snap map[string]any
			if json.Unmarshal([]byte(snapRaw), &snap) == nil {
				for _, m := range extractSnapMedia(snap) {
					if wanted[m] && exp > maxExp[m] {
						maxExp[m] = exp
					}
				}
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for name := range wanted {
		if exp, ok := maxExp[name]; ok {
			if _, err := tx.Exec(`UPDATE media SET held_until = ? WHERE name = ?`, exp, name); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`UPDATE media SET held_until = NULL WHERE name = ?`, name); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseSingleID(args []string, usage string) (int64, error) {
	if len(args) != 1 {
		return 0, errors.New(usage)
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("ID 必須為整數：%s", args[0])
	}
	return id, nil
}

func parseFlexArgs(args []string, valueFlags, boolFlags map[string]bool) ([]string, map[string]string, map[string]bool, error) {
	var pos []string
	vals := map[string]string{}
	bools := map[string]bool{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if boolFlags[a] {
			bools[a] = true
		} else if valueFlags[a] {
			if i+1 >= len(args) {
				return nil, nil, nil, fmt.Errorf("%s 缺少參數值。", a)
			}
			i++
			vals[a] = args[i]
		} else if name, val, ok := strings.Cut(a, "="); ok && valueFlags[name] {
			vals[name] = val
		} else if strings.HasPrefix(a, "--") {
			return nil, nil, nil, fmt.Errorf("未知選項：%s", a)
		} else {
			pos = append(pos, a)
		}
	}
	return pos, vals, bools, nil
}

func validAdminAction(code string) bool {
	return actionLabel(code) != code
}

func ladderIndex(code string) (int, bool) {
	for i, s := range violationLadder {
		if s.action == code {
			return i, true
		}
	}
	return 0, false
}

func ladderDays(code string) int {
	for _, s := range violationLadder {
		if s.action == code {
			return s.days
		}
	}
	return 0
}

func nextCaseCodeTx(tx *sql.Tx, nowTime time.Time) (string, error) {
	year := nowTime.Add(8 * time.Hour).Year()
	prefix := fmt.Sprintf("%d-%%", year)
	var maxN int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(CAST(substr(case_code, 6) AS INTEGER)), 0) FROM moderation_logs WHERE case_code LIKE ?`, prefix).Scan(&maxN); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%04d", year, maxN+1), nil
}

func recentViolationStateTx(tx *sql.Tx, uid int64, nowTime time.Time, excludeLogID int64) (int, int, sql.NullString, error) {
	cutoff := nowTime.Add(-365 * 24 * time.Hour).Format(time.RFC3339)
	rows, err := tx.Query(`SELECT action, created_at FROM moderation_logs
		WHERE target_user_id = ?
		  AND id != ?
		  AND created_at >= ?
		  AND action NOT IN ('wrong_board', 'remove_notice', 'reset_handle')
		  AND COALESCE(appeal_status, '') NOT IN ('overturned', 'revoked')
		ORDER BY id`, uid, excludeLogID, cutoff)
	if err != nil {
		return 0, 0, sql.NullString{}, err
	}
	defer rows.Close()
	level := 0
	count := 0
	var lastAt sql.NullString
	for rows.Next() {
		var act, created string
		if err := rows.Scan(&act, &created); err != nil {
			return 0, 0, sql.NullString{}, err
		}
		count++
		if pos, ok := ladderIndex(act); ok {
			level = min(len(violationLadder), max(level+1, pos+1))
		} else {
			level = min(len(violationLadder), level+1)
		}
		lastAt = sql.NullString{String: created, Valid: true}
	}
	return level, count, lastAt, nil
}

func moderationBasis(rule, action string, prevCount, levelIdx int) string {
	switch action {
	case "wrong_board":
		return "發錯主題版，不計入違規次數"
	case "remove_notice":
		return "無惡意疏忽，不計入違規次數"
	case "reset_handle":
		return "收回重設帳號名稱，不計入違規次數"
	case "suspend_deleted":
		return "重大違規審核期間刪帳，依規定追認永久停權"
	}
	ruleNum := 0
	if m := ruleNumPattern.FindStringSubmatch(rule); m != nil {
		ruleNum, _ = strconv.Atoi(m[1])
	}
	if action == "suspend" {
		if ruleNum >= 10 && ruleNum <= 15 {
			return "條款所定初犯永久停權"
		}
		return "依規範例外直接永久停權"
	}
	pos, ok := ladderIndex(action)
	if !ok {
		return ""
	}
	n := prevCount + 1
	step := pos + 1
	if ruleNum >= 1 && ruleNum <= 9 {
		minIdx := 0
		if ruleNum >= 4 {
			minIdx = 3
		}
		autoIdx := min(max(levelIdx, minIdx), len(violationLadder)-1)
		if pos == autoIdx {
			if prevCount == 0 {
				return fmt.Sprintf("初犯，依條款起點（第 %d 階）", step)
			}
			if minIdx > levelIdx {
				return fmt.Sprintf("近 12 個月第 %d 次有效違規，依條款起點跳至第 %d 階", n, step)
			}
			if levelIdx >= len(violationLadder)-1 {
				return fmt.Sprintf("近 12 個月第 %d 次有效違規，達第 6 階上限", n)
			}
			return fmt.Sprintf("近 12 個月第 %d 次有效違規，依累計階梯進至第 %d 階", n, step)
		}
	}
	if prevCount == 0 {
		return fmt.Sprintf("初犯，人工依情節裁定（第 %d 階）", step)
	}
	return fmt.Sprintf("近 12 個月第 %d 次有效違規，人工依情節裁定（第 %d 階）", n, step)
}

func remainingMuteUntilTx(tx *sql.Tx, uid int64, nowTime time.Time, excludeLogID int64) (sql.NullString, error) {
	rows, err := tx.Query(`SELECT action, created_at FROM moderation_logs
		WHERE target_user_id = ?
		  AND id != ?
		  AND action IN ('mute_1d', 'mute_7d', 'mute_30d', 'mute_90d', 'mute_180d')
		  AND COALESCE(appeal_status, '') NOT IN ('overturned', 'revoked')`, uid, excludeLogID)
	if err != nil {
		return sql.NullString{}, err
	}
	defer rows.Close()
	var latest time.Time
	for rows.Next() {
		var act, created string
		if err := rows.Scan(&act, &created); err != nil {
			return sql.NullString{}, err
		}
		days := ladderDays(act)
		t, err := time.Parse(time.RFC3339, created)
		if err != nil || days <= 0 {
			continue
		}
		end := t.Add(time.Duration(days) * 24 * time.Hour)
		if end.After(nowTime) && end.After(latest) {
			latest = end
		}
	}
	if latest.IsZero() {
		return sql.NullString{}, nil
	}
	return sql.NullString{String: latest.UTC().Format(time.RFC3339), Valid: true}, nil
}

func allocTempHandleTx(tx *sql.Tx) (string, error) {
	for range 20 {
		cand := "r_" + randomHex(4)
		var used int
		if err := tx.QueryRow(`SELECT (SELECT count(*) FROM users WHERE handle = ?) + (SELECT count(*) FROM tombstones WHERE handle = ?)`, cand, cand).Scan(&used); err != nil {
			return "", err
		}
		if used == 0 {
			return cand, nil
		}
	}
	return "", errors.New("無法產生暫時帳號名稱。")
}

func snapshotPostTx(tx *sql.Tx, postID int64) (map[string]any, []string, int64, bool, error) {
	var boardID, parentID int64
	var authorID sql.NullInt64
	var handle, title, text, createdAt string
	var editedAt sql.NullString
	err := tx.QueryRow(`SELECT p.board_id, COALESCE(p.parent_id, 0), p.author_id, COALESCE(u.handle, ''), p.title, p.text, p.created_at, p.edited_at
		FROM forum_posts p LEFT JOIN users u ON u.id = p.author_id WHERE p.id = ?`, postID).
		Scan(&boardID, &parentID, &authorID, &handle, &title, &text, &createdAt, &editedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, 0, false, nil
	}
	if err != nil {
		return nil, nil, 0, false, err
	}
	var photos []string
	prows, err := tx.Query(`SELECT name FROM media WHERE post_id = ? ORDER BY position`, postID)
	if err != nil {
		return nil, nil, 0, false, err
	}
	for prows.Next() {
		var name string
		if prows.Scan(&name) == nil {
			photos = append(photos, name)
		}
	}
	prows.Close()
	if photos == nil {
		photos = []string{}
	}
	var edits []forumEditRecord
	erows, err := tx.Query(`SELECT id, title, text, media_changed, edited_at FROM forum_edits WHERE post_id = ? ORDER BY id`, postID)
	if err != nil {
		return nil, nil, 0, false, err
	}
	for erows.Next() {
		var e forumEditRecord
		if erows.Scan(&e.ID, &e.Title, &e.Text, &e.MediaChanged, &e.EditedAt) == nil {
			edits = append(edits, e)
		}
	}
	erows.Close()
	if edits == nil {
		edits = []forumEditRecord{}
	}
	snap := map[string]any{
		"id":         postID,
		"board_id":   boardID,
		"parent_id":  parentID,
		"author_id":  authorID.Int64,
		"handle":     handle,
		"title":      title,
		"text":       text,
		"created_at": createdAt,
		"edited_at":  editedAt.String,
		"photos":     photos,
		"edits":      edits,
	}
	return snap, photos, authorID.Int64, parentID != 0, nil
}

// 刻意不納入 dedup_key，守住刪除帳號即切斷 @帳號 與護照假名代碼關聯的隱私邊界
func snapshotUserTx(tx *sql.Tx, userID int64) (map[string]any, []string, error) {
	var handle, displayName, bio, avatar, createdAt string
	err := tx.QueryRow(`SELECT handle, display_name, bio, avatar, created_at FROM users WHERE id = ?`, userID).
		Scan(&handle, &displayName, &bio, &avatar, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var media []string
	if avatar != "" {
		media = []string{avatar}
	}
	snap := map[string]any{
		"id":           userID,
		"handle":       handle,
		"display_name": displayName,
		"bio":          bio,
		"avatar":       avatar,
		"created_at":   createdAt,
	}
	return snap, media, nil
}

func holdMediaTx(tx *sql.Tx, names []string, expiresAt string) error {
	seen := map[string]bool{}
	for _, name := range names {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if _, err := tx.Exec(`UPDATE media SET held_until = ? WHERE name = ? AND (held_until IS NULL OR held_until < ?)`, expiresAt, name, expiresAt); err != nil {
			return err
		}
	}
	return nil
}

func openReportersTx(tx *sql.Tx, kind string, targetID int64) ([]int64, error) {
	rows, err := tx.Query(`SELECT DISTINCT reporter_id FROM reports WHERE kind = ? AND target_id = ? AND resolved_at IS NULL AND reporter_id IS NOT NULL ORDER BY id`, kind, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var uid int64
		if rows.Scan(&uid) == nil && uid > 0 {
			ids = append(ids, uid)
		}
	}
	return ids, nil
}

func enqueuePushTx(tx *sql.Tx, userID int64, title, body string, to map[string]any, at string, respectReportPref bool) error {
	payload, _ := json.Marshal(notice{Title: title, Body: body, To: to})
	if respectReportPref {
		_, err := tx.Exec(`INSERT INTO push_outbox (user_id, token, sandbox, key, payload, created_at)
			SELECT user_id, token, sandbox, key, ?, ? FROM devices
			WHERE user_id = ? AND EXISTS (SELECT 1 FROM users WHERE id = ? AND notify_report = 1)`,
			string(payload), at, userID, userID)
		return err
	}
	_, err := tx.Exec(`INSERT INTO push_outbox (user_id, token, sandbox, key, payload, created_at)
		SELECT user_id, token, sandbox, key, ?, ? FROM devices WHERE user_id = ?`,
		string(payload), at, userID)
	return err
}

type writeIPRecord struct {
	Kind      string `json:"kind"`
	TargetID  string `json:"target_id"`
	IP        string `json:"ip"`
	CreatedAt string `json:"created_at"`
}

// 僅用於六類重大檢舉、機關調取存證與重大永久停權：擷取假名代碼、推播位址與尚在 7 天內的寫入 IP
func seriousEvidenceTx(tx *sql.Tx, userID int64, targetKind string, targetID int64, mediaNames []string) ([]byte, []string, []writeIPRecord) {
	var dedupKey []byte
	var tokens []string
	if userID > 0 {
		_ = tx.QueryRow(`SELECT dedup_key FROM users WHERE id = ?`, userID).Scan(&dedupKey)
		if rows, err := tx.Query(`SELECT token FROM devices WHERE user_id = ? ORDER BY updated_at DESC`, userID); err == nil {
			for rows.Next() {
				var tok string
				if rows.Scan(&tok) == nil && tok != "" {
					tokens = append(tokens, tok)
				}
			}
			rows.Close()
		}
	}
	var ips []writeIPRecord
	seen := map[string]bool{}
	addIP := func(r writeIPRecord) {
		key := r.Kind + "|" + r.TargetID + "|" + r.IP + "|" + r.CreatedAt
		if r.IP != "" && !seen[key] {
			seen[key] = true
			ips = append(ips, r)
		}
	}
	if targetKind == "post" || targetKind == "reply" {
		tid := strconv.FormatInt(targetID, 10)
		if rows, err := tx.Query(`SELECT kind, target_id, ip, created_at FROM write_ips WHERE kind IN ('post', 'reply', 'edit') AND target_id = ? ORDER BY id`, tid); err == nil {
			for rows.Next() {
				var r writeIPRecord
				if rows.Scan(&r.Kind, &r.TargetID, &r.IP, &r.CreatedAt) == nil {
					addIP(r)
				}
			}
			rows.Close()
		}
		for _, m := range mediaNames {
			if m == "" {
				continue
			}
			if rows, err := tx.Query(`SELECT kind, target_id, ip, created_at FROM write_ips WHERE kind = 'media' AND target_id = ? ORDER BY id`, m); err == nil {
				for rows.Next() {
					var r writeIPRecord
					if rows.Scan(&r.Kind, &r.TargetID, &r.IP, &r.CreatedAt) == nil {
						addIP(r)
					}
				}
				rows.Close()
			}
		}
	} else if userID > 0 {
		if rows, err := tx.Query(`SELECT kind, target_id, ip, created_at FROM write_ips WHERE user_id = ? ORDER BY id`, userID); err == nil {
			for rows.Next() {
				var r writeIPRecord
				if rows.Scan(&r.Kind, &r.TargetID, &r.IP, &r.CreatedAt) == nil {
					addIP(r)
				}
			}
			rows.Close()
		}
	}
	return dedupKey, tokens, ips
}

func extractSnapMedia(obj map[string]any) []string {
	var out []string
	collect := func(m map[string]any) {
		if photos, ok := m["photos"].([]any); ok {
			for _, p := range photos {
				if s, ok := p.(string); ok && s != "" {
					out = append(out, s)
				}
			}
		}
		if av, ok := m["avatar"].(string); ok && av != "" {
			out = append(out, av)
		}
	}
	collect(obj)
	// moderation／authority／dispute 存證把圖片包在 post、target 或 user 之下，全部一起收集以免誤清存證鎖
	for _, k := range []string{"post", "target", "user"} {
		if sub, ok := obj[k].(map[string]any); ok {
			collect(sub)
		}
	}
	return out
}

func stripReportSeriousEvidenceTx(tx *sql.Tx, targetKind string, targetID int64) error {
	rows, err := tx.Query(`SELECT id, snapshot_json, length(COALESCE(dedup_key, X'')) > 0 FROM legal_holds WHERE trigger_kind = 'report' AND target_kind = ? AND target_id = ?`, targetKind, targetID)
	if err != nil {
		return err
	}
	type pair struct {
		id       int64
		raw      string
		hasDedup bool
	}
	var holds []pair
	for rows.Next() {
		var p pair
		if rows.Scan(&p.id, &p.raw, &p.hasDedup) == nil {
			holds = append(holds, p)
		}
	}
	rows.Close()
	for _, h := range holds {
		var obj map[string]any
		if json.Unmarshal([]byte(h.raw), &obj) != nil {
			if h.hasDedup {
				if _, err := tx.Exec(`UPDATE legal_holds SET dedup_key = NULL WHERE id = ?`, h.id); err != nil {
					return err
				}
			}
			continue
		}
		_, hasD := obj["dedup_hex"]
		_, hasT := obj["device_tokens"]
		_, hasI := obj["write_ips"]
		if !h.hasDedup && !hasD && !hasT && !hasI {
			continue
		}
		delete(obj, "dedup_hex")
		delete(obj, "device_tokens")
		delete(obj, "write_ips")
		updated, err := json.Marshal(obj)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE legal_holds SET snapshot_json = ?, dedup_key = NULL WHERE id = ?`, string(updated), h.id); err != nil {
			return err
		}
	}
	return nil
}

func adminHidden(db *sql.DB, out io.Writer) error {
	rows, err := db.Query(`SELECT p.id, CASE WHEN p.parent_id IS NULL THEN 'post' ELSE 'reply' END, COALESCE(u.handle, ''), COALESCE(b.name, ''), p.hidden_at, p.title
		FROM forum_posts p
		LEFT JOIN users u ON u.id = p.author_id
		LEFT JOIN forum_boards b ON b.id = p.board_id
		WHERE p.hidden_at IS NOT NULL AND p.removed_at IS NULL AND p.deleted_at IS NULL
		ORDER BY p.hidden_at ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	nowTime := time.Now().UTC()
	n := 0
	for rows.Next() {
		var id int64
		var kind, handle, board, hiddenAt, title string
		if err := rows.Scan(&id, &kind, &handle, &board, &hiddenAt, &title); err != nil {
			return err
		}
		if n > 0 {
			fmt.Fprintln(out)
		}
		n++
		ageDays := 0
		if t, perr := time.Parse(time.RFC3339, hiddenAt); perr == nil {
			ageDays = int(nowTime.Sub(t).Hours() / 24)
		}
		flag := ""
		if ageDays >= 14 {
			flag = "（已達 14 天審核上限）"
		}
		fmt.Fprintf(out, "      id = %d\n    kind = %s\n   board = %s\n  author = %s\nhidden_at = %s（已隱藏 %d 天%s）\n   title = %s\n",
			id, kind, board, handle, hiddenAt, ageDays, flag, title)
	}
	if n == 0 {
		fmt.Fprintln(out, "目前沒有暫時隱藏審核中的內容。")
	}
	return nil
}

// 針對處置完成前即自行刪帳的重大違規者，從生效存證取出加密代碼永久禁止再註冊
func adminBanDeleted(db *sql.DB, args []string, out io.Writer) error {
	if len(args) != 3 {
		return errors.New("用法：ban-deleted HOLD_ID RULE SUMMARY")
	}
	holdID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("HOLD_ID 必須為整數：%s", args[0])
	}
	rule, summary := strings.TrimSpace(args[1]), strings.TrimSpace(args[2])
	if !isSeriousRule(rule) {
		return errors.New("ban-deleted 僅適用於涉及重大違規的初犯永久停權規則（規則 5、10 至 14）。")
	}
	if summary == "" {
		return errors.New("請填寫去識別化公開處置摘要。")
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var targetKind string
	var targetID int64
	var dedupKey []byte
	err = tx.QueryRow(`SELECT target_kind, target_id, dedup_key FROM legal_holds WHERE id = ?`, holdID).
		Scan(&targetKind, &targetID, &dedupKey)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到存證 #%d。", holdID)
	}
	if err != nil {
		return err
	}
	if len(dedupKey) == 0 {
		return fmt.Errorf("存證 #%d 不含加密代碼，無法執行刪帳後永久停權。", holdID)
	}
	var aliveHandle string
	if tx.QueryRow(`SELECT handle FROM users WHERE dedup_key = ? LIMIT 1`, dedupKey).Scan(&aliveHandle) == nil {
		return fmt.Errorf("該身分仍有現存帳號 @%s，請改用 action 執行永久停權。", aliveHandle)
	}
	var existingCode string
	if tx.QueryRow(`SELECT case_code FROM banned_identities WHERE dedup_key = ?`, dedupKey).Scan(&existingCode) == nil {
		return fmt.Errorf("該身分已由案件 %s 永久停權，請勿重複執行。", existingCode)
	}
	boardName := "已刪除帳號"
	if targetKind == "post" || targetKind == "reply" {
		var bName string
		if tx.QueryRow(`SELECT COALESCE(b.name, '') FROM forum_posts p LEFT JOIN forum_boards b ON b.id = p.board_id WHERE p.id = ?`, targetID).Scan(&bName) == nil && bName != "" {
			boardName = bName
		}
	}
	nowTime := time.Now().UTC()
	at := nowTime.Format(time.RFC3339)
	code, err := nextCaseCodeTx(tx, nowTime)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO banned_identities (dedup_key, case_code, rule, created_at) VALUES (?, ?, ?, ?)`,
		dedupKey, code, rule, at); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM passport_cooldowns WHERE dedup_key = ?`, dedupKey); err != nil {
		return err
	}
	var postArg any
	logTargetKind := "account"
	if targetKind == "post" || targetKind == "reply" {
		postArg = targetID
		logTargetKind = targetKind
	}
	if _, err := tx.Exec(`INSERT INTO moderation_logs (case_code, target_user_id, target_post_id, board_name, target_kind, rule, action, basis, summary, created_at)
		VALUES (?, NULL, ?, ?, ?, ?, 'suspend_deleted', '重大違規審核期間刪帳，依規定追認永久停權', ?, ?)`,
		code, postArg, boardName, logTargetKind, rule, summary, at); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE reports SET resolved_at = ?, outcome = 'suspend_deleted' WHERE kind = ? AND target_id = ? AND resolved_at IS NULL`, at, targetKind, targetID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "已依 %s 追認永久禁止該身分再註冊（案件 %s，存證 #%d）。\n", rule, code, holdID)
	return nil
}

// 供本機審核工作台不落地讀取圖片：有設 bucket 就從 S3 讀，否則讀本機媒體資料夾
func adminMedia(args []string, out io.Writer) error {
	pos, vals, _, err := parseFlexArgs(args, map[string]bool{"--bucket": true, "--dir": true}, nil)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("用法：media NAME [--bucket BUCKET] [--dir DIR]")
	}
	name := pos[0]
	if !mediaName.MatchString(name) {
		return fmt.Errorf("無效圖片檔名：%s", name)
	}
	bucketName := vals["--bucket"]
	if bucketName == "" {
		bucketName = os.Getenv("TAISHE_BUCKET")
	}
	var raw []byte
	if bucketName != "" {
		b := &bucket{
			region:   envOr("TAISHE_REGION", "ap-east-2"),
			endpoint: envOr("TAISHE_S3", "https://"+bucketName+".s3."+envOr("TAISHE_REGION", "ap-east-2")+".amazonaws.com"),
		}
		raw, err = b.get(name)
	} else {
		dir := vals["--dir"]
		if dir == "" {
			dir = mediaDir()
		}
		raw, err = os.ReadFile(filepath.Join(dir, name))
	}
	if err != nil {
		return err
	}
	_, err = out.Write(raw)
	return err
}

type adminInboxReport struct {
	ID             int64  `json:"id"`
	Kind           string `json:"kind"`
	TargetID       int64  `json:"target_id"`
	Reason         string `json:"reason"`
	Urgent         bool   `json:"urgent"`
	Note           string `json:"note"`
	AuthorHandle   string `json:"author_handle"`
	ReporterHandle string `json:"reporter_handle"`
	OpenCount      int    `json:"open_count"`
	CreatedAt      string `json:"created_at"`
}

type adminInboxAppeal struct {
	ID           int64  `json:"id"`
	LogID        int64  `json:"log_id"`
	CaseCode     string `json:"case_code"`
	Handle       string `json:"handle"`
	Rule         string `json:"rule"`
	Action       string `json:"action"`
	Summary      string `json:"summary"`
	Reason       string `json:"reason"`
	TargetPostID int64  `json:"target_post_id"`
	CreatedAt    string `json:"created_at"`
}

type adminInboxHidden struct {
	ID          int64    `json:"id"`
	Kind        string   `json:"kind"`
	Board       string   `json:"board"`
	Author      string   `json:"author"`
	HiddenAt    string   `json:"hidden_at"`
	AgeDays     int      `json:"age_days"`
	Overdue     bool     `json:"overdue"`
	Title       string   `json:"title"`
	Body        string   `json:"body"`
	DisputeNote string   `json:"dispute_note"`
	Photos      []string `json:"photos"`
}

type adminLogItem struct {
	ID           int64  `json:"id"`
	CaseCode     string `json:"case_code"`
	Handle       string `json:"handle"`
	TargetPostID int64  `json:"target_post_id"`
	BoardName    string `json:"board_name"`
	TargetKind   string `json:"target_kind"`
	Rule         string `json:"rule"`
	Action       string `json:"action"`
	Basis        string `json:"basis"`
	Summary      string `json:"summary"`
	AppealID     int64  `json:"appeal_id"`
	AppealStatus string `json:"appeal_status"`
	Resolution   string `json:"resolution"`
	CreatedAt    string `json:"created_at"`
}

func adminInbox(db *sql.DB, out io.Writer) error {
	var statsRaw string
	if err := db.QueryRow(adminStatsSQL).Scan(&statsRaw); err != nil {
		return err
	}

	reports := []adminInboxReport{}
	rows, err := db.Query(`SELECT r.id, r.kind, r.target_id, r.reason, r.note,
		COALESCE(u.handle, ''), COALESCE(x.handle, ''),
		(SELECT count(*) FROM reports r2 WHERE r2.kind = r.kind AND r2.target_id = r.target_id AND r2.resolved_at IS NULL),
		r.created_at
		FROM reports r
		LEFT JOIN users u ON u.id = r.author_id
		LEFT JOIN users x ON x.id = r.reporter_id
		WHERE r.resolved_at IS NULL
		ORDER BY CASE WHEN r.reason IN ('csae', 'intimate-media', 'violence', 'self-harm', 'privacy', 'illegal') THEN 0 ELSE 1 END, r.id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var r adminInboxReport
		if err := rows.Scan(&r.ID, &r.Kind, &r.TargetID, &r.Reason, &r.Note, &r.AuthorHandle, &r.ReporterHandle, &r.OpenCount, &r.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		r.Urgent = urgentReportReasons[r.Reason]
		reports = append(reports, r)
	}
	rows.Close()

	appeals := []adminInboxAppeal{}
	rows, err = db.Query(`SELECT a.id, a.log_id, ml.case_code, u.handle, ml.rule, ml.action, ml.summary, a.reason, COALESCE(ml.target_post_id, 0), a.created_at
		FROM appeals a JOIN moderation_logs ml ON ml.id = a.log_id JOIN users u ON u.id = a.user_id
		WHERE a.status = 'pending' ORDER BY a.id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var a adminInboxAppeal
		if err := rows.Scan(&a.ID, &a.LogID, &a.CaseCode, &a.Handle, &a.Rule, &a.Action, &a.Summary, &a.Reason, &a.TargetPostID, &a.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		appeals = append(appeals, a)
	}
	rows.Close()

	hidden := []adminInboxHidden{}
	nowTime := time.Now().UTC()
	rows, err = db.Query(`SELECT p.id, CASE WHEN p.parent_id IS NULL THEN 'post' ELSE 'reply' END, COALESCE(b.name, ''), COALESCE(u.handle, ''), p.hidden_at, p.title, p.text, p.dispute_note
		FROM forum_posts p
		LEFT JOIN forum_boards b ON b.id = p.board_id
		LEFT JOIN users u ON u.id = p.author_id
		WHERE p.hidden_at IS NOT NULL AND p.removed_at IS NULL AND p.deleted_at IS NULL
		ORDER BY p.hidden_at ASC`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h adminInboxHidden
		if err := rows.Scan(&h.ID, &h.Kind, &h.Board, &h.Author, &h.HiddenAt, &h.Title, &h.Body, &h.DisputeNote); err != nil {
			rows.Close()
			return err
		}
		if t, perr := time.Parse(time.RFC3339, h.HiddenAt); perr == nil {
			h.AgeDays = int(nowTime.Sub(t).Hours() / 24)
			h.Overdue = h.AgeDays >= 14
		}
		h.Photos = postMediaList(db, h.ID)
		hidden = append(hidden, h)
	}
	rows.Close()

	logs := []adminLogItem{}
	rows, err = db.Query(`SELECT ml.id, ml.case_code, COALESCE(u.handle, ''), COALESCE(ml.target_post_id, 0), ml.board_name, ml.target_kind, ml.rule, ml.action, ml.basis, ml.summary, COALESCE(a.id, 0), ml.appeal_status, ml.resolution, ml.created_at
		FROM moderation_logs ml
		LEFT JOIN users u ON u.id = ml.target_user_id
		LEFT JOIN appeals a ON a.log_id = ml.id
		ORDER BY ml.id DESC LIMIT 50`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var l adminLogItem
		if err := rows.Scan(&l.ID, &l.CaseCode, &l.Handle, &l.TargetPostID, &l.BoardName, &l.TargetKind, &l.Rule, &l.Action, &l.Basis, &l.Summary, &l.AppealID, &l.AppealStatus, &l.Resolution, &l.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		logs = append(logs, l)
	}
	rows.Close()

	return json.NewEncoder(out).Encode(struct {
		Stats      json.RawMessage    `json:"stats"`
		Reports    []adminInboxReport `json:"reports"`
		Appeals    []adminInboxAppeal `json:"appeals"`
		Hidden     []adminInboxHidden `json:"hidden"`
		RecentLogs []adminLogItem     `json:"recent_logs"`
	}{
		Stats:      json.RawMessage(statsRaw),
		Reports:    reports,
		Appeals:    appeals,
		Hidden:     hidden,
		RecentLogs: logs,
	})
}

type adminAuthorInspect struct {
	ID                  int64          `json:"id"`
	Handle              string         `json:"handle"`
	DisplayName         string         `json:"display_name"`
	Bio                 string         `json:"bio"`
	Avatar              string         `json:"avatar"`
	CreatedAt           string         `json:"created_at"`
	MutedUntil          string         `json:"muted_until"`
	SuspendedAt         string         `json:"suspended_at"`
	HandleResetRequired bool           `json:"handle_reset_required"`
	HandleResetFrom     string         `json:"handle_reset_from"`
	Recent12mLevel      int            `json:"recent_12m_level"`
	AutoRule1To3        string         `json:"auto_rule_1_3"`
	AutoRule4To9        string         `json:"auto_rule_4_9"`
	AutoRule10To15      string         `json:"auto_rule_10_15"`
	Logs                []adminLogItem `json:"logs"`
}

func loadAuthorInspect(db *sql.DB, uid int64) (*adminAuthorInspect, error) {
	if uid <= 0 {
		return nil, nil
	}
	var a adminAuthorInspect
	var muted, suspended sql.NullString
	var resetReq int
	err := db.QueryRow(`SELECT id, handle, display_name, bio, avatar, created_at, muted_until, suspended_at, handle_reset_required, handle_reset_from
		FROM users WHERE id = ?`, uid).
		Scan(&a.ID, &a.Handle, &a.DisplayName, &a.Bio, &a.Avatar, &a.CreatedAt, &muted, &suspended, &resetReq, &a.HandleResetFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.MutedUntil = muted.String
	a.SuspendedAt = suspended.String
	a.HandleResetRequired = resetReq != 0

	tx, err := db.Begin()
	if err == nil {
		lvl, _, _, _ := recentViolationStateTx(tx, uid, time.Now().UTC(), 0)
		_ = tx.Rollback()
		a.Recent12mLevel = lvl
	}
	a.AutoRule1To3 = violationLadder[min(max(a.Recent12mLevel, 0), len(violationLadder)-1)].action
	a.AutoRule4To9 = violationLadder[min(max(a.Recent12mLevel, 3), len(violationLadder)-1)].action
	a.AutoRule10To15 = "suspend"

	a.Logs = []adminLogItem{}
	rows, err := db.Query(`SELECT ml.id, ml.case_code, COALESCE(ml.target_post_id, 0), ml.board_name, ml.target_kind, ml.rule, ml.action, ml.basis, ml.summary, COALESCE(a.id, 0), ml.appeal_status, ml.resolution, ml.created_at
		FROM moderation_logs ml LEFT JOIN appeals a ON a.log_id = ml.id
		WHERE ml.target_user_id = ? ORDER BY ml.id DESC LIMIT 15`, uid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var l adminLogItem
		l.Handle = a.Handle
		if err := rows.Scan(&l.ID, &l.CaseCode, &l.TargetPostID, &l.BoardName, &l.TargetKind, &l.Rule, &l.Action, &l.Basis, &l.Summary, &l.AppealID, &l.AppealStatus, &l.Resolution, &l.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		a.Logs = append(a.Logs, l)
	}
	rows.Close()
	return &a, nil
}

type adminPostTarget struct {
	Exists         bool     `json:"exists"`
	ID             int64    `json:"id"`
	ParentID       int64    `json:"parent_id"`
	ParentTitle    string   `json:"parent_title"`
	Board          string   `json:"board"`
	Title          string   `json:"title"`
	Body           string   `json:"body"`
	Photos         []string `json:"photos"`
	CreatedAt      string   `json:"created_at"`
	EditedAt       string   `json:"edited_at"`
	HiddenAt       string   `json:"hidden_at"`
	RemovedAt      string   `json:"removed_at"`
	DeletedAt      string   `json:"deleted_at"`
	DisputeNote    string   `json:"dispute_note"`
	AutoHideExempt bool     `json:"auto_hide_exempt"`
}

func loadPostTarget(db *sql.DB, postID int64) (*adminPostTarget, error) {
	if postID <= 0 {
		return nil, nil
	}
	var p adminPostTarget
	var edited, hidden, removed, deleted sql.NullString
	var exempt int
	err := db.QueryRow(`SELECT p.id, COALESCE(p.parent_id, 0), COALESCE(b.name, ''), p.title, p.text, p.created_at, p.edited_at, p.hidden_at, p.removed_at, p.deleted_at, p.dispute_note, p.auto_hide_exempt
		FROM forum_posts p LEFT JOIN forum_boards b ON b.id = p.board_id WHERE p.id = ?`, postID).
		Scan(&p.ID, &p.ParentID, &p.Board, &p.Title, &p.Body, &p.CreatedAt, &edited, &hidden, &removed, &deleted, &p.DisputeNote, &exempt)
	if errors.Is(err, sql.ErrNoRows) {
		return &adminPostTarget{Exists: false, ID: postID, Photos: []string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	p.Exists = true
	p.EditedAt = edited.String
	p.HiddenAt = hidden.String
	p.RemovedAt = removed.String
	p.DeletedAt = deleted.String
	p.AutoHideExempt = exempt != 0
	p.Photos = postMediaList(db, postID)
	if p.ParentID > 0 {
		_ = db.QueryRow(`SELECT title FROM forum_posts WHERE id = ?`, p.ParentID).Scan(&p.ParentTitle)
	}
	return &p, nil
}

func postMediaList(db *sql.DB, postID int64) []string {
	out := []string{}
	rows, err := db.Query(`SELECT name FROM media WHERE post_id = ? ORDER BY position`, postID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil && name != "" {
			out = append(out, name)
		}
	}
	return out
}

func collectHoldMedia(raw string, add func(string)) {
	var snap map[string]any
	if json.Unmarshal([]byte(raw), &snap) != nil {
		return
	}
	for _, m := range extractSnapMedia(snap) {
		add(m)
	}
}

func adminInspectReport(db *sql.DB, id int64, out io.Writer) error {
	var kind, reason, note, snapshot, createdAt, outcome, authorHandle, reporterHandle string
	var targetID int64
	var authorID, reporterID sql.NullInt64
	var resolvedAt sql.NullString
	err := db.QueryRow(`SELECT r.kind, r.target_id, r.reason, r.note, r.snapshot, r.created_at, r.resolved_at, r.outcome,
		r.author_id, r.reporter_id, COALESCE(u.handle, ''), COALESCE(x.handle, '')
		FROM reports r
		LEFT JOIN users u ON u.id = r.author_id
		LEFT JOIN users x ON x.id = r.reporter_id
		WHERE r.id = ?`, id).
		Scan(&kind, &targetID, &reason, &note, &snapshot, &createdAt, &resolvedAt, &outcome, &authorID, &reporterID, &authorHandle, &reporterHandle)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到檢舉 #%d。", id)
	}
	if err != nil {
		return err
	}

	type coReport struct {
		ID             int64  `json:"id"`
		ReporterHandle string `json:"reporter_handle"`
		Reason         string `json:"reason"`
		Urgent         bool   `json:"urgent"`
		Note           string `json:"note"`
		CreatedAt      string `json:"created_at"`
		ResolvedAt     string `json:"resolved_at"`
		Outcome        string `json:"outcome"`
	}
	coReports := []coReport{}
	rows, err := db.Query(`SELECT r.id, COALESCE(x.handle, ''), r.reason, r.note, r.created_at, r.resolved_at, r.outcome
		FROM reports r LEFT JOIN users x ON x.id = r.reporter_id
		WHERE r.kind = ? AND r.target_id = ? AND r.id != ? ORDER BY r.id`, kind, targetID, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var c coReport
		var res sql.NullString
		if err := rows.Scan(&c.ID, &c.ReporterHandle, &c.Reason, &c.Note, &c.CreatedAt, &res, &c.Outcome); err != nil {
			rows.Close()
			return err
		}
		c.Urgent = urgentReportReasons[c.Reason]
		c.ResolvedAt = res.String
		coReports = append(coReports, c)
	}
	rows.Close()

	media := []string{}
	seenMedia := map[string]bool{}
	addMedia := func(name string) {
		if mediaName.MatchString(name) && !seenMedia[name] {
			seenMedia[name] = true
			media = append(media, name)
		}
	}

	var postTarget *adminPostTarget
	if kind == "post" || kind == "reply" {
		postTarget, err = loadPostTarget(db, targetID)
		if err != nil {
			return err
		}
		if postTarget != nil {
			for _, m := range postTarget.Photos {
				addMedia(m)
			}
		}
	}

	author, err := loadAuthorInspect(db, authorID.Int64)
	if err != nil {
		return err
	}
	if author != nil && kind == "user" {
		addMedia(author.Avatar)
	}

	type reporterStats struct {
		Handle    string `json:"handle"`
		Total     int    `json:"total"`
		Dismissed int    `json:"dismissed"`
		Acted     int    `json:"acted"`
		Open      int    `json:"open"`
	}
	var reporter *reporterStats
	if reporterID.Valid && reporterID.Int64 > 0 {
		rs := &reporterStats{Handle: reporterHandle}
		_ = db.QueryRow(`SELECT
			count(*),
			COALESCE(sum(CASE WHEN outcome = 'dismissed' THEN 1 ELSE 0 END), 0),
			COALESCE(sum(CASE WHEN resolved_at IS NOT NULL AND outcome != 'dismissed' THEN 1 ELSE 0 END), 0),
			COALESCE(sum(CASE WHEN resolved_at IS NULL THEN 1 ELSE 0 END), 0)
			FROM reports WHERE reporter_id = ?`, reporterID.Int64).
			Scan(&rs.Total, &rs.Dismissed, &rs.Acted, &rs.Open)
		reporter = rs
	}

	type holdItem struct {
		ID          int64  `json:"id"`
		TriggerKind string `json:"trigger_kind"`
		CreatedAt   string `json:"created_at"`
		ExpiresAt   string `json:"expires_at"`
		HasDedup    bool   `json:"has_dedup"`
	}
	holds := []holdItem{}
	hrows, err := db.Query(`SELECT id, trigger_kind, snapshot_json, created_at, expires_at, length(COALESCE(dedup_key, X'')) > 0
		FROM legal_holds WHERE target_kind = ? AND target_id = ? AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
		ORDER BY id DESC`, kind, targetID)
	if err != nil {
		return err
	}
	for hrows.Next() {
		var h holdItem
		var raw string
		if err := hrows.Scan(&h.ID, &h.TriggerKind, &raw, &h.CreatedAt, &h.ExpiresAt, &h.HasDedup); err != nil {
			hrows.Close()
			return err
		}
		collectHoldMedia(raw, addMedia)
		holds = append(holds, h)
	}
	hrows.Close()

	return json.NewEncoder(out).Encode(map[string]any{
		"report": map[string]any{
			"id":              id,
			"kind":            kind,
			"target_id":       targetID,
			"reason":          reason,
			"urgent":          urgentReportReasons[reason],
			"note":            note,
			"snapshot":        snapshot,
			"created_at":      createdAt,
			"resolved_at":     resolvedAt.String,
			"outcome":         outcome,
			"author_handle":   authorHandle,
			"reporter_handle": reporterHandle,
		},
		"co_reports": coReports,
		"target":     postTarget,
		"author":     author,
		"reporter":   reporter,
		"media":      media,
		"holds":      holds,
	})
}

func adminInspectAppeal(db *sql.DB, id int64, out io.Writer) error {
	var logID, userID int64
	var caseCode, handle, boardName, targetKind, rule, action, basis, summary, resolution, reason, status, decision, createdAt string
	var targetPostID sql.NullInt64
	var decidedAt sql.NullString
	err := db.QueryRow(`SELECT a.log_id, a.user_id, ml.case_code, u.handle, ml.board_name, ml.target_kind, ml.rule, ml.action, ml.basis, ml.summary, ml.resolution, ml.target_post_id,
		a.reason, a.status, a.decision, a.created_at, a.decided_at
		FROM appeals a JOIN moderation_logs ml ON ml.id = a.log_id JOIN users u ON u.id = a.user_id WHERE a.id = ?`, id).
		Scan(&logID, &userID, &caseCode, &handle, &boardName, &targetKind, &rule, &action, &basis, &summary, &resolution, &targetPostID, &reason, &status, &decision, &createdAt, &decidedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到申訴 #%d。", id)
	}
	if err != nil {
		return err
	}

	author, err := loadAuthorInspect(db, userID)
	if err != nil {
		return err
	}

	media := []string{}
	seenMedia := map[string]bool{}
	addMedia := func(name string) {
		if mediaName.MatchString(name) && !seenMedia[name] {
			seenMedia[name] = true
			media = append(media, name)
		}
	}

	var postTarget *adminPostTarget
	if targetPostID.Valid && targetPostID.Int64 > 0 {
		postTarget, err = loadPostTarget(db, targetPostID.Int64)
		if err != nil {
			return err
		}
		if postTarget != nil {
			for _, m := range postTarget.Photos {
				addMedia(m)
			}
		}
	}

	var holdSnap any
	var snapRaw string
	if db.QueryRow(`SELECT snapshot_json FROM legal_holds WHERE trigger_kind = 'moderation' AND trigger_id = ? ORDER BY id DESC LIMIT 1`, logID).Scan(&snapRaw) == nil && snapRaw != "" {
		collectHoldMedia(snapRaw, addMedia)
		var parsed map[string]any
		if json.Unmarshal([]byte(snapRaw), &parsed) == nil {
			// 移除敏感識別欄位，儀表板複核申訴不需要看到雜湊與 IP
			delete(parsed, "dedup_hex")
			delete(parsed, "device_tokens")
			delete(parsed, "write_ips")
			holdSnap = parsed
		}
	}

	return json.NewEncoder(out).Encode(map[string]any{
		"appeal": map[string]any{
			"id":             id,
			"log_id":         logID,
			"case_code":      caseCode,
			"handle":         handle,
			"board_name":     boardName,
			"target_kind":    targetKind,
			"rule":           rule,
			"action":         action,
			"basis":          basis,
			"summary":        summary,
			"resolution":     resolution,
			"target_post_id": targetPostID.Int64,
			"reason":         reason,
			"status":         status,
			"decision":       decision,
			"created_at":     createdAt,
			"decided_at":     decidedAt.String,
		},
		"author":   author,
		"target":   postTarget,
		"snapshot": holdSnap,
		"media":    media,
	})
}

func adminInspectCase(db *sql.DB, key string, out io.Writer) error {
	key = strings.TrimSpace(key)
	var l adminLogItem
	var targetUserID, targetPostID sql.NullInt64
	var query string
	var arg any
	if n, err := strconv.ParseInt(key, 10, 64); err == nil && n > 0 {
		query = `SELECT ml.id, ml.case_code, ml.target_user_id, COALESCE(u.handle, ''), ml.target_post_id, ml.board_name, ml.target_kind, ml.rule, ml.action, ml.basis, ml.summary, ml.appeal_status, ml.resolution, ml.created_at
			FROM moderation_logs ml LEFT JOIN users u ON u.id = ml.target_user_id WHERE ml.id = ?`
		arg = n
	} else {
		query = `SELECT ml.id, ml.case_code, ml.target_user_id, COALESCE(u.handle, ''), ml.target_post_id, ml.board_name, ml.target_kind, ml.rule, ml.action, ml.basis, ml.summary, ml.appeal_status, ml.resolution, ml.created_at
			FROM moderation_logs ml LEFT JOIN users u ON u.id = ml.target_user_id WHERE UPPER(ml.case_code) = UPPER(?)`
		arg = key
	}
	err := db.QueryRow(query, arg).Scan(&l.ID, &l.CaseCode, &targetUserID, &l.Handle, &targetPostID, &l.BoardName, &l.TargetKind, &l.Rule, &l.Action, &l.Basis, &l.Summary, &l.AppealStatus, &l.Resolution, &l.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到案件 %s。", key)
	}
	if err != nil {
		return err
	}
	l.TargetPostID = targetPostID.Int64

	var appeal map[string]any
	var aid int64
	var reason, status, decision, apCreated string
	var decidedAt sql.NullString
	if db.QueryRow(`SELECT id, reason, status, decision, created_at, decided_at FROM appeals WHERE log_id = ?`, l.ID).
		Scan(&aid, &reason, &status, &decision, &apCreated, &decidedAt) == nil {
		l.AppealID = aid
		appeal = map[string]any{
			"id":         aid,
			"reason":     reason,
			"status":     status,
			"decision":   decision,
			"created_at": apCreated,
			"decided_at": decidedAt.String,
		}
	}

	var author *adminAuthorInspect
	if targetUserID.Valid && targetUserID.Int64 > 0 {
		author, err = loadAuthorInspect(db, targetUserID.Int64)
		if err != nil {
			return err
		}
	}

	media := []string{}
	seenMedia := map[string]bool{}
	addMedia := func(name string) {
		if mediaName.MatchString(name) && !seenMedia[name] {
			seenMedia[name] = true
			media = append(media, name)
		}
	}

	var postTarget *adminPostTarget
	if targetPostID.Valid && targetPostID.Int64 > 0 {
		postTarget, err = loadPostTarget(db, targetPostID.Int64)
		if err != nil {
			return err
		}
		if postTarget != nil {
			for _, m := range postTarget.Photos {
				addMedia(m)
			}
		}
	}

	var holdSnap any
	var snapRaw string
	if db.QueryRow(`SELECT snapshot_json FROM legal_holds WHERE trigger_kind = 'moderation' AND trigger_id = ? ORDER BY id DESC LIMIT 1`, l.ID).Scan(&snapRaw) == nil && snapRaw != "" {
		collectHoldMedia(snapRaw, addMedia)
		var parsed map[string]any
		if json.Unmarshal([]byte(snapRaw), &parsed) == nil {
			delete(parsed, "dedup_hex")
			delete(parsed, "device_tokens")
			delete(parsed, "write_ips")
			holdSnap = parsed
		}
	}

	return json.NewEncoder(out).Encode(map[string]any{
		"case":     l,
		"appeal":   appeal,
		"author":   author,
		"target":   postTarget,
		"snapshot": holdSnap,
		"media":    media,
	})
}

func adminInspectUser(db *sql.DB, rawHandle string, out io.Writer) error {
	h := strings.ToLower(strings.TrimPrefix(rawHandle, "@"))
	var uid int64
	err := db.QueryRow(`SELECT id FROM users WHERE handle = ? OR (handle_reset_required = 1 AND handle_reset_from = ?)`, h, h).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("找不到 @%s。", h)
	}
	if err != nil {
		return err
	}
	author, err := loadAuthorInspect(db, uid)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(author)
}
