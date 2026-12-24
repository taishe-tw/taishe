# 台社（Taishe）

台社是台灣人的公開社群：以中華民國護照晶片離線驗章落實一人一帳號，不存姓名、照片或證件號碼，沒有廣告、沒有猜你喜歡的演算法，所有違規處置紀錄與成長數據對外公開。

正式網站：[台社.tw](https://xn--kpr018f.tw)

## 專案結構

- `server/`：Go API、SQLite 資料庫、公開唯讀社群網頁（`/hot`、`/b/*`、`/p/*`、`/log`、`/open`、`/@*`）與內建治理子命令（`taishe-api admin`）。
- `site/`：台社.tw 官網與公開說明文件（Go 標準庫 `html/template`，零外部請求）。
- `ios/`：原生 SwiftUI iOS App（含 `TaisheNotify` 推播解密擴充功能）、客製圖示產生器 `ios/icons/build.swift` 與天空算圖腳本 `ios/sky/`。
- `docs/`：對外公開的工程與設計規範文件。

## 文件

- **公開承諾與產品規則**（官網為唯一來源）：[關於台社](site/templates/about.html)（`/about`）、[驗證台灣人](site/templates/verify.html)（`/verify`、[技術說明](site/templates/verify-details.html)）、[社群規範](site/templates/rules.html)（`/rules`）、[隱私政策](site/templates/privacy.html)（`/privacy`）、[服務條款](site/templates/terms.html)（`/terms`）。
- **工程與設計規範**：[設計與視覺規範](docs/design.md)、[介面與對外用語規範](docs/wording.md)、[技術架構與開發筆記](docs/development.md)。

## 本機開發

### 1. 後端 API（預設聽 `:8091`）

```sh
cd server
TAISHE_VERIFY_KEY=$(openssl rand -hex 32) go run .
```

跑測試：

```sh
cd server && go test ./...
```

### 2. 官網（預設聽 `127.0.0.1:8090`，本機自動代理動態頁到 `127.0.0.1:8091`）

```sh
cd site
go run .
```

跑測試：

```sh
cd site && go test ./...
```

### 3. iOS App

用 Xcode 開啟 `ios/Taishe.xcodeproj`。模擬器 Debug 版預設連 `http://127.0.0.1:8091` 與 `http://127.0.0.1:8090`；真機 Debug 版可在 `ios/Local.xcconfig` 設定 `TAISHE_DEV_HOST = <你的 Mac.local>`（未設時改連正式站）。

## 授權

本專案程式碼採 [Apache License 2.0](LICENSE) 授權。台社商標、品牌字標與紙雕視覺素材之權利仍屬台社所有。
