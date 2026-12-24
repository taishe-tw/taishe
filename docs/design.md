# 台社設計與視覺規範

這份文件記錄台社的品牌視覺來源、色彩與無障礙原則、iOS App 介面與向量符號規格、紙雕主題版與 App 圖示做法，以及官網的視覺與字型規範。介面文字規範見 [wording.md](wording.md)，iOS 與後端實作細節見 [development.md](development.md)。

## 品牌來源與主視覺

- **字標與色彩來源**：字標使用 jf 柑仔蜜字型寫成的「台社」（用「台」不用「臺」），色調靈感取自陳澄波 1927 年畫作《溫陵媽祖廟》。
- **主視覺方向**：呈現台灣的美與生命力，不走印章或招牌路線，也不把「驗證」當成主視覺意象。字標與 App 圖示統一採珊瑚色 `#E86A64` 柑仔蜜字配清晨天空底。
- **字標資產**：App 內橫排字標在 `ios/Taishe/wordmark.png`（透明底遮罩圖，顏色由程式指定）；網頁版橫排字標採 inline SVG（`viewBox="0 0 985.4 406.0"`，`currentColor` 上珊瑚 `#E86A64`）；僅方形 App 圖示與瀏覽器分頁圖示維持直排。

## 色彩、對比與原生介面原則

- **系統語意色與原生優先**：iOS App 預設使用系統語意色（`label`、`systemBackground` 等）、原生元件、Liquid Glass 與標準灰色下拉重整（`.refreshable` 與原生 `ProgressView()`）。首頁字標維持靜態珊瑚色，不做發光或拉動動畫，也不覆寫會破壞 VoiceOver 或系統外觀的基礎樣式。照片、大頭貼與字標皆標示 `accessibilityIgnoresInvertColors`。
- **對比與色覺邊界**：每種用途都分淺色與深色兩套色，主色另配「增加對比」（7:1）版本。文字對底色對比至少 4.5:1（盡量達 7:1），且主色與系統紅、正文色與天空底拉開距離（加權 CIEDE2000 ΔE ≥ 20，並通過一般視覺與紅綠藍色覺辨識模擬）。深色主色夠亮時，填滿主鍵上的文字改用深色（`onBrand`：淺色白、深色黑）。
- **關鍵色彩角色**：
  - **主色 `brand`**：採極簡中性主色（淺色深墨 `#23272E` 配白字、深色暖象牙白 `#EAE8E3` 配 `#121214` 深字），把色彩舞台留給字標、清晨雲彩與內容。
  - **互動強調色**：字標珊瑚色 `#E86A64`。
  - **驗證標示**：個人頁統一在 `@帳號` 旁並列小尺寸紙雕台灣輪廓（灰綠 `#799C78`，避開政黨鮮綠）配「已驗證台灣人身分」，下一行顯示加入年月。公開貼文與留言的帳號旁不重複掛章，因為台社所有發言帳號皆已完成驗證。
- **字級、行距與排版層級**：App 一律使用系統動態文字樣式（不寫死點數，下限 Caption 2）。列表頁將作者、版名與時間降階為安靜次要資訊（`.footnote`／`.caption`），主標題採 `.headline.weight(.bold)`（1.28 倍行高）與補充內文 `.subheadline` 次要灰（1.40 倍行高、最多 3 行）拉開層級。貼文內頁主貼文採滿寬排版（主標題 `.title3.bold()`、內文 `.body` 1.50 倍行高），與下方縮排留言區隔，並隱藏底部分頁列避免回覆欄重疊。按鈕沿用 iOS 26 原生膠囊外型，靠樣式分主次（主鍵 `.borderedProminent`、次鍵 `.bordered`、純文字鍵補到 44pt 高）。
- **熱門頁與社群頁列表頂端不另加狀態列**：熱門頁與單一社群頁不在導覽列下方多放常駐的一行排序或篩選列，貼文清單直接從導覽列下方開始。排序、時間範圍與列表顯示統一收在導覽列的 `sliders` 選單裡（熱門頁在左上、社群頁在右上），選單項目設 `.menuActionDismissBehavior(.disabled)` 讓使用者一次選完、點選單外面才收起。

## App 內統一客製幾何向量符號

- **單一來源與一致線寬**：全 App 介面圖示（分頁列、導覽列、貼文互動、個人頁、設定、通知與選單；僅保留系統鍵盤收起 `keyboard.chevron.compact.down`）統一由 `ios/icons/build.swift` 在同一 `24×24` 座標網格上以 CoreGraphics 產生原生 `.symbolset` 到 `ios/Taishe/Assets.xcassets/Icons/`。全組固定 `1.75` 線寬、圓頭圓角、純單色線條與同外框尺寸的實心變體。
- **核心意象與規格**：
  - **底部分頁列 4 格**：熱門用單輪廓火焰（`flame`／`flame.fill`）、所有社群用指南針（`compass`／`compass.fill`）、通知用鈴鐺（`bell`／`bell.fill`）、個人頁用頭肩人像（`person`／`person.fill`）。
  - **導覽與貼文互動**：發文用加號（`plus`），全站排序篩選統一用 `sliders`，貼文互動列（`heart`、`comment`、`bookmark`、`more`）皆使用原生 `.symbolset` 並收在同一水平基準線上。
  - **大小與間隔**：貼文互動列圖示用 `.title3`（20pt）、數字用 `.subheadline`、相距 6pt，按壓範圍至少 44pt。網頁版同一排為 22px 圖示、44px 圓形範圍，滑過有底色，愛心帶珊瑚色。
  - **三尺寸與切換**：`build.swift` 同步輸出 `Regular-S`、`Regular-M`、`Regular-L` 三組光學縮放尺寸（單位 `124.0 / 24`）。勾選符號命名為 `tick`（避開 `ImageResource` 與 `UIImage.checkmark` 衝突）。手動切換選中實心、未選中線條時，標籤圖示需加 `.environment(\.symbolVariants, .none)`。

## 註冊插圖與主題版紙雕圖示

- **註冊大門與流程動畫**：註冊大門不放功能清單圖示，把舞台留給珊瑚色字標與清晨雲彩。註冊與取回帳號的每一步各有一段即時立體動畫，全部在 `ios/Taishe/Guide.swift`，同一本護照、同一支手機演五幕：準備護照（`ready`）、翻到資料頁（`read`）、感應（`sense`）、通行密鑰（`key`）、備用碼（`keep`）。`read` 只出現護照、不出現手機，避免有人還沒填資料就拿去感應；資料頁上的紅框跟著正在填的欄位亮起，填好變綠勾。`sense` 裡護照從頭到尾不動，只有手機移過去，上緣前傾、碰到封面正中央停住感應，螢幕變成已驗證之後才立起來；碰到的是手機上緣，因為 iPhone 的感應天線在那裡。減少動態時每一幕停在最能說明的那一格。
- **護照封面**：封面原稿是 `ios/guide/passport-cover.svg`，照 2021 新版中華民國護照排列：「護照」在 TAIWAN 上面，晶片標誌是實心色塊、中間讓出一條線和圓環。
- **官網首頁播同一段**：首頁的感應動畫不另外畫，由 `ios/guide/render.sh` 把 `sense` 算成 `site/assets/sense.webp`（8 欄 6 列的連續畫面），用捲動推進。改了 `sense` 或封面就重跑這支，兩邊才會一致。
- **主題版紙雕圖示**：每個主題版配一個彩色實心、厚紙摺切立體感的「紙雕」物件圖示，圖上不放文字（台社版使用台社字標）。色盤收斂在清晨 7 色：天藍 `#B6D2E4`、天空藍 `#519ACA`、灰藍 `#537192`、粉 `#FFBDB3`、珊瑚 `#E86A64`、金 `#F1BE70`、奶油 `#FFEFCC`。切分為 256px 方圖存於 `ios/Taishe/Assets.xcassets/Boards/`；驗證標示（`verified.imageset`）沿用同風格並將珊瑚色轉成灰綠 `#799C78`。

## 主畫面 App 圖示

- **現行設計**：採 `ios/Taishe/AppIcon.icon` 由 iOS 衍生 6 種外觀。背景統一只用一張清晨淡粉藍天空（深色模式也不切換夜空），前景為平面直排珊瑚 `#E86A64`「台社」字標（不用玻璃效果，字高佔 69%）。字標拆成兩個 group，上層不透明度 `0.7`、下層設 `blend-mode: overlay`；單色版（`tinted`）隱藏下層並讓上層回到不透明。
- **產製與 `icon.json` 規則**：字標 SVG 由 `ios/sky/icon.swift` 輸出，清晨天空由 `ios/sky/render.swift` 輸出（算圖參數記於 `render.swift` 檔頭註解）。匯出外觀預覽使用 `Icon Composer.app/Contents/Executables/ictool`。`icon.json` 依外觀覆寫須寫成 `K-specializations` 陣列（首筆為預設值且不可同時留原鍵 `K`），單色版鍵名為 `tinted`，groups 最多 4 個可見，`blend-mode` 設在 group 上才有效。

## 官網視覺、天空與自架字型

- **首頁與內頁分工**：只有首頁（`/`）使用清晨到大白天的純 CSS `view-timeline` 捲動天空過場（不支援捲動時間軸的瀏覽器自動隱藏 `.gap` 過場段，降級為每段各自固定天色；減少動態時雲層不動、天色照換）。全頁底色另設對應漸層，確保圖片未載入或無障礙檢測時皆維持對比超過 5.5:1。其餘官網說明頁、透明頁與唯讀網頁社群共用 `site/assets/page.css` 閱讀系統，採統一頂列與零頁尾；一般說明頁維持置中單欄無側欄，長篇功能參考頁 `/guide` 另配桌機左側固定分層目錄（窄螢幕改為原生 `<details>` 折疊目錄，零 JavaScript）。
- **網頁版唯讀的去處**：愛心、貼文頁的留言、「提議開新社群」都是按鈕，共用 `server/templates/layout.html` 的 `#get-app` 彈出視窗指去下載 App，用原生 `popover`，沒有 JavaScript。
- **零外部請求與自架字型**：全站靜態資源同源提供、零外部請求；除 `/open` 的同源 Chart.js 4 圖表，以及唯讀網頁版以 SHA-256 CSP 放行的一次性提醒內嵌腳本外，全站無 JavaScript。標題與重點字型將 Noto Serif TC 600 與 700 完整 216 個 `.woff2` 切片連同 `OFL.txt` 自架於 `site/assets/fonts/`，透過 `/fonts.css` 的 `unicode-range` 按實際用字載入，字型堆疊為 `"Noto Serif TC","Songti TC","Hiragino Mincho ProN",PMingLiU,serif`。若要重抓字型，需以 Chrome UA 向 Google Fonts 取得 CSS2 後解析下載切片並改寫為本機路徑。
