# 台社（Taishe）

台灣人的公開社群：[台社.tw](https://xn--kpr018f.tw)

- `server/`：Go API、SQLite 與唯讀社群網頁
- `site/`：台社.tw 官網與公開說明頁
- `ios/`：SwiftUI iOS App
- `docs/`：[設計](docs/design.md)、[用語](docs/wording.md)與[開發筆記](docs/development.md)

## 本機執行

```sh
cd server && export TAISHE_VERIFY_KEY=$(openssl rand -hex 32)
go run . admin --db taishe.db keycheck init && go run .  # API (:8091)
cd site && go run .                                      # 官網 (127.0.0.1:8090)
```

iOS App 用 Xcode 開啟 `ios/Taishe.xcodeproj`；測試與設定見 [docs/development.md](docs/development.md)。

## 授權

程式碼採 [Apache License 2.0](LICENSE) 授權；台社商標、字標與紙雕視覺素材權利仍屬台社所有。
