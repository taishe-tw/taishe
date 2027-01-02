# 台社（Taishe）

台灣人的公開社群：[台社.tw](https://xn--kpr018f.tw)

- `server/`：Go API、SQLite、唯讀社群網頁，以及無資料庫的獨立護照驗證器 Lambda（`-tags verifier`）
- `site/`：台社.tw 官網與公開說明頁
- `ios/`：SwiftUI iOS App

## 本機執行

```sh
cd server && export TAISHE_VERIFY_KEY=$(openssl rand -hex 32)
go run . admin --db taishe.db keycheck init && go run .  # API (:8091)
cd site && go run .                                      # 官網 (127.0.0.1:8090)
```

iOS App 用 Xcode 開啟 `ios/Taishe.xcodeproj`（Debug 為「台社測試」，預設連本機 `:8091`）。

## 授權

程式碼採 [Apache License 2.0](LICENSE) 授權；台社商標、字標與紙雕視覺素材權利仍屬台社所有。
