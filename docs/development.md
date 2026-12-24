# 台社技術架構與開發筆記

這份文件記錄程式碼本身說不出來的架構選擇、iOS 專案設定、SwiftUI 實測踩坑紀錄、圖片與推播實作細節，以及資料庫遷移規矩。實際 API 端點、資料庫欄位與畫面結構請直接以 `server/`、`ios/` 與 `site/` 程式碼為準。

## 技術堆疊

- **iOS 端**：原生 Swift 與 SwiftUI（`ios/`），優先採用系統原生元件與 iOS 26 Liquid Glass 外觀，不隨意覆寫系統邊距與設定。
- **後端與資料庫**：Go 標準庫搭配 SQLite（`server/`）。API 刻意不引入 Web 框架以縮減信任面；身分認證與密碼學協定（例如 WebAuthn 使用 `github.com/go-webauthn/webauthn`）則採經審查的成熟套件，不手刻安全邊界。
- **S3 簽名**：只用 Go 標準庫自行實作 SigV4，簽名連結已逐字核對 AWS 官方範例。
- **SQLite 版本與連線設定**：採用 SQLite 3.53.4（純 Go 驅動 `modernc.org/sqlite` v1.60.1），留在 3.53 維護線暫不升到改動查詢規劃器的 3.54（v1.61 起）。版本不可低於 3.51.3，因 WAL-reset 資料庫損壞在該版才修復，而 Litestream 仰賴 WAL。連線開啟 `_pragma=secure_delete(1)`（確保刪除資料即時覆寫空白頁）並設 `db.SetMaxOpenConns(4)`，伺服器監聽 `SIGINT`／`SIGTERM` 優雅關閉背景排程與連線。
- **社群清單 API 慣例**：社群、回覆、已儲存三種清單端點都回傳 `{posts, next}`，前端把 `next` 原封不動帶入下一次 `?after=`。讀取端點開放訪客呼叫，但若攜帶無效權杖仍回 401。
- **官網**：獨立 Go 標準庫執行檔（`site/`），只用 `net/http` 與 `html/template`，本機開發時會將動態路徑（`/hot`、`/b/*`、`/p/*`、`/@*`、`/log`、`/open`、`/api/media/*`）同源代理至本機 API，正式網域不啟用。

## iOS 專案設定

- **專案檔結構**：`ios/Taishe.xcodeproj/project.pbxproj` 使用 `PBXFileSystemSynchronizedRootGroup` 對應 `ios/Taishe/`，新增 `.swift` 檔不需手動修改專案檔。
- **編譯設定與本機連線目標**：開啟 `SWIFT_UPCOMING_FEATURE_MEMBER_IMPORT_VISIBILITY`，有用到 `UIImage` 或 `UIPasteboard` 的檔案必須明寫 `import UIKit`。Debug 模擬器預設連 `http://127.0.0.1:8091`；真機 Debug 建置透過 `ios/Debug.xcconfig` 選用載入被 git 忽略的 `ios/Local.xcconfig`（寫入 `TAISHE_DEV_HOST = <主機.local>`）並由 `ios/Info-Debug.plist`（含 `NSAllowsLocalNetworking`）注入，未設時連正式站 `https://taishe.tw`。Release 建置使用 `ios/Info.plist`，維持嚴格 ATS。
- **語系固定正體中文**：`developmentRegion = zh-Hant` 且不設其他語系，確保系統內建字串與相對時間在任何裝置都顯示正體中文。
- **鑰匙圈群組隔離**：entitlements 的 `keychain-access-groups` 第一項是 App 專用群組（`$(AppIdentifierPrefix)$(CFBundleIdentifier)`），未指定群組的寫入都進這裡，確保權杖、帳號與備用碼不會被通知擴充讀到。共用群組 `tw.taishe.shared` 只放推播預覽解密金鑰（`pushKey` 明寫群組）。讀取和刪除未指定群組時會掃過所有有權限的群組，舊版留在共用群組的權杖會自動讀出並在下次寫入時搬移。

## SwiftUI 實測踩坑（iOS 26.5）

### 導覽、呈現與狀態生命週期

- **List 列內禁放 NavigationLink 加 bordered Button**：會造成 `StackLayout` 以 100% CPU 無窮重繪，畫面失去回應且無障礙樹為空。列裡改放普通 Button，透過環境的 `push` 推進頁面。
- **同一條 NavigationStack 只用值導覽（`Route`）**：每個分頁與會推頁的 sheet 各自維護一條 `[Route]`，按鈕叫 `push(...)`、`NavigationLink(value:)` 也寫入同一條。不要混用 `NavigationLink { View() }`（會重建頁面清掉狀態）或 `navigationDestination(item:)`（新頁會被推到它底下、返回還會連它一起退）。只有不再往下推的葉子頁才用 `isPresented`。
- **`.environment(session)` 掛在最外層且在 `.sheet` 之後**：否則 sheet 裡的畫面會因找不到 `Session` 崩潰。
- **Sheet 開著時下層不可觸發 `.alert`**：SwiftUI 把兩者視為互斥 presentation，下層跳 alert 會直接取代 sheet。透過 `session.sheets` 計數，sheet 開啟時下層保持安靜。
- **NavigationStack 首頁返回會重跑 `.task`**：清單應暫存在 `Session` 且只抓未載入過的；另需把目前帳號算進 `.task(id:)`，否則權杖 401 登出後 id 沒變會卡在轉圈。
- **狀態放 App struct 上會讓動畫失效**：`withAnimation` 傳不到畫面，狀態要放進 View（例如 `Root`）才會有轉場。另外用 `if` 動態插入的層只會在終點淡入，需要跟著移動的元件應常駐畫面、改透明度或位移。
- **側滑返回不可全域覆寫 `UINavigationController.viewDidLoad()`**：全域 extension 會影響系統彈窗與內建 Safari 導覽列；隱藏系統返回鍵改用自訂 `BackKey` 搭配局部 `InteractivePopEnabler`，只對該頁所屬 `UINavigationController` 啟用側滑返回。
- **隱藏底部分頁列改由外層 `NavigationStack` 依路徑控制**：把 `.toolbar(.hidden, for: .tabBar)` 掛在子頁上時，iOS 26 返回轉場結束後底部分頁列會延遲約 0.3 秒才跳出；改在各分頁 `NavigationStack` 外層依 `Route.hidesTabBar` 掛 `.toolbarVisibility(..., for: .tabBar)`，返回時會隨轉場即時顯示。
- **個人頁離線顯示**：看自己時直接讀 Keychain 裡的 `session.account`，離線也能開啟。

### 清單、捲動與效能

- **List 分隔線陷阱**：兩列共用一條線，對每列設 `.listRowSeparator(.hidden, edges: .top)` 會把列間分隔線全藏掉；藏整份清單最上、最下兩條線請用 `.listSectionSeparator`。要讓分隔線滿寬，需把列左右內距歸零、改在列內留白。
- **勿在 `List` 頂端放 0 高度空列當捲動錨點**：iOS 26 `List` 會對 `Color.clear.frame(height: 0)` 套用最小列高（約 52pt），在導覽列下方撐出空白；重按分頁捲回頂端改對清單第一筆資料 ID 呼叫 `proxy.scrollTo`。
- **plain List 的 Section 標題會黏在頂端**：想讓它跟著捲走，直接寫成普通一列。
- **ScrollGeometry 座標差一個導覽列高**：`contentOffset.y` 從螢幕頂算，`containerSize` 已扣掉上下列與鍵盤，可見上緣在內容裡是 `contentOffset.y + contentInsets.top`，`ScrollPosition.scrollTo(y:)` 吃的是這個值，兩者差約 116pt。
- **勿在需要程式捲動的 LazyVStack 加 `.scrollTargetLayout()`**：它會把 `scrollTo` 對齊到列造成誤差，還會讓套了 padding 的列整體橫偏 16pt（左右邊距應寫在每一列裡）。
- **LazyVStack 載入更多頁**：載入中元件用 `onAppear` 觸發載一頁；別用 `task(id: next)`，否則換完 `next` 元件還在畫面上會一口氣連抓到最舊一頁。
- **ForEach 內的效能**：避免在迴圈內呼叫會掃整個陣列的計算屬性，先在外部算完；`NSDataDetector` 建立成本高，建一次放在檔案層共用。
- **大頭貼時間線與橫滑照片**：列上下 `listRowInsets` 歸零並自行留 padding，線畫在列 background 才能上下相接；橫滑照片加 `.scrollClipDisabled()`，大頭貼加 `.zIndex(1)` 與系統底色圓底，讓照片從大頭貼背後滑過。

### 按鈕、表單與鍵盤

- **全寬與觸控區**：iOS 26 起用 `.buttonSizing(.flexible)` 讓 bordered 按鈕撐滿；無邊框或純文字鍵需在 label 補上 `.frame(maxWidth: .infinity, minHeight: 44)`。純圖示的 bordered 按鈕點擊區會縮到貼緊字形，列表列尾動作改放 `.swipeActions`。
- **Form 內元件**：膠囊主鍵放 Form 裡需加 `.listRowInsets(EdgeInsets())` 和 `.listRowBackground(Color.clear)`。同一列放多個按鈕時，每個按鈕各自給樣式，才不會點一顆觸發整列。
- **刪除前的確認**：`role: .destructive` 的 swipe action 會讓 List 提前把該列當成已刪除並拆掉確認框，改用普通按鈕加 `.tint(.red)`。`.confirmationDialog` 在 iOS 26 從附著的 view 彈出 popover，應掛在觸發按鈕上而非整個 Form。
- **鍵盤與焦點坑**：
  - `.safeAreaBar` 裡的 TextField 會讓 `@FocusState` 失效，改用 `.safeAreaInset(edge: .bottom, spacing: 0)` 並在欄位上加 `.glassEffect()`。
  - `navigationDestination` 推出來的頁若 `@FocusState` 宣告在父層，叫不出鍵盤，需拆成獨立 View 自行宣告 `@FocusState`。
  - 一般表單不在 `.keyboard` 工具列放收鍵盤鍵（iOS 26 浮動玻璃氣泡會遮住上方欄位），也不裝全域 `UIWindow` 點擊收鍵盤手勢；改用局部 `.dismissKeyboardOnTap()`（掛在該頁主捲動容器上，略過輸入框、控制項與含輸入框的列，不攔截點擊）搭配原生 `.submitLabel(.next/.done)` 與 `.scrollDismissesKeyboard(.interactively)`，表單主鍵直接放在最後一個 `Section`（非輸入頁才用 `.safeAreaInset(edge: .bottom)`）。撰寫與回覆頁於底部工具列右側另提供 `keyboard.chevron.compact.down` 收鍵盤。
  - 原生 compact `DatePicker` 點完日期不會自動收起，`.popover` 包月曆在小螢幕上易遭裁切；改用底部 `.sheet`（`.presentationDetents([.height(300)])`）包 `.datePickerStyle(.wheel)`，生日與效期三個滾輪直接轉，選完點「完成」收起。
  - 勿在 `onChange` 裡直接改 TextField 的 binding，打字過程會掉字，驗證應對副本計算。
- **無障礙標籤**：TextField 的 placeholder 輸入後不再被 VoiceOver 念出，改用 `LabeledContent("名稱") { TextField("", ...) }` 或補上 `.accessibilityLabel`。
- **Menu 裡的 Picker 與副標題**：同一 Picker 裡的 Section 會被攤平；要顯示分組小標題並讓點選排序與時間條件時不自動關閉選單，改把 `Toggle` 直接放進 `Section("標題")` 並加上 `.menuActionDismissBehavior(.disabled)`，且把 `.foregroundStyle` 設在 `Menu` label 的 `Image` 上（設在 `Menu` 上會染到選單內圖示）。iOS 26.5 淺色模式 Liquid Glass `Menu` 會把第二行副標題畫成近乎全白，選單項目維持單行文案即可。
- **App 內開啟網頁**：統一呼叫 iOS 26 原生 `openURL(url, prefersInApp: true)` 或 `OpenURLAction.Result.systemAction(url, prefersInApp: true)`，不自行包裝 `SFSafariViewController`。

### 文字、版面、外觀與系統整合

- **導覽列與灰字插值**：字串標題與 `navigationSubtitle` 會丟掉 `Text` 裡的圖片，改用 `ToolbarItem(placement: .title)` 或 `.subtitle`。灰字中插值亮字要寫 `Color.primary` 而不是 `.primary`。
- **其他排版細節**：VStack 裡兩個 Text 預設間距約 2pt，分段需放在有明確間距的那一層；`ContentUnavailableView` 沒有 `description` 時按鈕會黏在標題底下；自訂 `Layout` 用 `.unspecified` 測量時 Button 的 `Label` 會掉字且高度加倍，改用 HStack；`.background(alignment: .top)` 多層時須包顯式 `ZStack(alignment: .top)`；深色模式下 `Color.groupedPage` 與 `Color.page` 同為 `#121214`，卡片底改用 `Color(UIColor.secondarySystemBackground)`；深色模式停用的 `.borderedProminent` 主鍵不可寫死 `Color.onBrand`，停用時切回 `.secondary`；分頁列改色時 `.tint(nil)` 不會恢復系統藍，需在內容補 `.tint(.blue)`。
- **通行密鑰與 `go-webauthn`**：呼叫 `performRequests(_:options: .preferImmediatelyAvailableCredentials)` 時，沒通行密鑰會回 `.canceled` 且 `userInfo` 帶 `NSLocalizedFailureReason`，手動取消則沒有，靠此區分。後端 `go-webauthn` 驗證 Apple 同步通行密鑰時會比對 `BE/BS` 旗標，因此 `passkeys.credential` 保存完整 `webauthn.Credential` JSON，discoverable login 由 iOS 傳上 `passkey.userID`。
- **啟動畫面、寫檔與 Swift 6.4 編譯器**：`ios/Info.plist` 只寫護照 NFC 應用代碼，其餘由 `GENERATE_INFOPLIST_FILE` 產生；新裝 App 寫入 `applicationSupportDirectory` 前須先 `createDirectory`；Swift 6.4 對 `URLSessionTaskDelegate` 的 `async` 版 `willPerformHTTPRedirection` 會觸發 SILGen 編譯崩潰，需使用 `completionHandler` 版本。

### RealityKit 動畫（`Guide.swift`）

- **全 App 只能有一個 `ARView` 在搬**：任何 RealityKit 視圖（`RealityView` 或 `ARView`）一離開視窗，整個 App 的繪圖迴圈就停。每頁各放一個時，推到下一頁後新動畫會凍在第一格或整片空白，離開時拆掉也一樣。`Seat` 因此只留一個 `ARView`，搬到最後進畫面的那一頁，讓出的那一頁留一張定格；返回手勢滑到一半放掉時會搬回來。
- **擠出的倒角會加厚**：`MeshResource(extruding:)` 的 `chamferRadius` 會在正反兩面各多一層，貼在表面的圖會被埋住，深度要先扣掉兩倍倒角。
- **發光材質不要用 `OpacityComponent` 淡入淡出**：會整塊泛白，改用移出畫面或縮放。
- **透明底最下面一列像素會留殘影**：遮罩把底邊一起淡掉。
- **離螢幕算圖要標 Display P3**：`RealityRenderer` 輸出的顏色是 P3，當成 sRGB 存會比 App 裡灰（`ios/guide/render.swift`）。

## 圖片、推播與資料庫遷移

- **圖片處理與本機測試**：未設 `TAISHE_BUCKET` 時本機將圖存於硬碟，色情掃描改用假規則（整張近洋紅色即拒收）供測試拒絕路徑；設了 bucket 則走 AWS Rekognition。iOS 端先以 `ImageIO`（`CGImageSourceCreateThumbnailAtIndex`）直接降採樣再壓縮上傳（貼文長邊 1600px、大頭貼裁方 512px），並於首次傳圖或換大頭貼前以 `MediaScanConsentModifier` 取得掃描同意；圖片快取上限 120 張／64MB 並做並發去重。伺服器限制同時最多解碼 4 張並剝除 JPEG／PNG 中繼資料。
- **S3 轉址剝離權杖**：正式環境 `/api/media` 回 302 指向 S3 簽名連結，App 的 `WithoutToken`（`URLSessionTaskDelegate`）跟轉址時會移除 `Authorization` 表頭，避免權杖外洩給外部主機或遭 S3 拒絕。
- **推播點擊導頁**：`Session` 放在 `AppDelegate`（`@UIApplicationDelegateAdaptor`），點通知喚醒 App 時直接寫入 `session.jump`。
- **資料庫遷移規矩**：目前尚未對外開站，正式對外開站後凍結初始步驟，之後任何結構變動都只往後新增遷移步驟，絕不修改舊步驟。部署腳本以內建 SQLite 3.53 的 `taishe-api admin check-legacy` 與 `admin backup` 檢查與備份，不依賴主機系統過舊的 `sqlite3`。
