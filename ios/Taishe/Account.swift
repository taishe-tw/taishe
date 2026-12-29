import SwiftUI
import AuthenticationServices

struct AccountSecurityView: View {
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @State private var passkeys: [PasskeyItem]?
    @State private var loadFailed = false
    @State private var others = 0
    @State private var rotating = false
    @State private var leavingOthers = false
    @State private var removing: PasskeyItem?
    @State private var pendingAction: Action?
    @State private var recoveryPromptMessage: String?
    @State private var recoveryInput = ""
    @State private var busy: Action?

    private enum Action: Equatable {
        case addPasskey
        case removePasskey(String)
        case rotateRecovery
        case logoutOthers
    }

    var body: some View {
        Form {
            if session.account?.handleResetRequired == true {
                Section {
                    NavigationLink(value: Route.resetHandle) {
                        Label("重新設定帳號", image: .alert)
                            .foregroundStyle(Color.coralText)
                    }
                } footer: {
                    Text("原本的帳號名稱已遭台社收回，請重新設定新的帳號。原本的通行密鑰與備用碼皆不受影響。")
                }
            }

            Section {
                if let passkeys {
                    ForEach(passkeys) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.label.isEmpty ? "通行密鑰" : item.label)
                                    .font(.body)
                                let created = item.createdAt.formatted(date: .numeric, time: .shortened)
                                if let used = item.lastUsedAt {
                                    Text("建立於 \(created)・上次使用 \(used.formatted(date: .numeric, time: .omitted))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("建立於 \(created)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if passkeys.count > 1 {
                                Button(busy == .removePasskey(item.id) ? "處理中…" : "移除", role: .destructive) {
                                    removing = item
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(busy != nil)
                                .confirmationDialog("移除這把通行密鑰？", isPresented: Binding(get: { removing?.id == item.id }, set: { if !$0 && removing?.id == item.id { removing = nil } }), titleVisibility: .visible) {
                                    Button("移除", role: .destructive) {
                                        removing = nil
                                        Task { await confirm(.removePasskey(item.id)) }
                                    }
                                } message: {
                                    Text("移除後，那把通行密鑰將無法再用來登入台社。")
                                }
                            }
                        }
                    }
                    Button {
                        Task { await confirm(.addPasskey) }
                    } label: {
                        Label(busy == .addPasskey ? "處理中…" : (passkeys.isEmpty ? "建立通行密鑰" : "新增通行密鑰"), image: .key)
                    }
                    .disabled(busy != nil)
                } else if loadFailed {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("無法讀取通行密鑰列表。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Button("重試") {
                            Task { await reload() }
                        }
                        .buttonStyle(.bordered)
                    }
                } else {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("讀取中…").foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("通行密鑰")
            } footer: {
                Text(passkeys?.isEmpty == true
                     ? "建立通行密鑰後，日後可直接用 Face ID、Touch ID 或裝置解鎖登入。"
                     : "帳號至少須保留一把通行密鑰，換機時請先新增再移除舊的。")
            }

            Section {
                Button {
                    rotating = true
                } label: {
                    Label(busy == .rotateRecovery ? "處理中…" : "重新產生備用碼", image: .key)
                }
                .disabled(busy != nil)
                .confirmationDialog("要產生新的備用碼嗎？", isPresented: $rotating, titleVisibility: .visible) {
                    Button("產生新的備用碼") {
                        Task { await confirm(.rotateRecovery) }
                    }
                } message: {
                    Text("原本的備用碼會立即失效，請務必保存新產生的一組。")
                }
            } header: {
                Text("備用碼")
            } footer: {
                Text("無法使用通行密鑰時可用備用碼登入。遺失或外洩請重新產生。")
            }

            if others > 0 {
                Section {
                    Button(busy == .logoutOthers ? "處理中…" : "登出其他 \(others) 個裝置", role: .destructive) {
                        leavingOthers = true
                    }
                    .disabled(busy != nil)
                    .confirmationDialog("登出其他 \(others) 個裝置？", isPresented: $leavingOthers, titleVisibility: .visible) {
                        Button("登出其他裝置", role: .destructive) {
                            Task { await run(.logoutOthers, proof: [:]) }
                        }
                    } message: {
                        Text("除了這支手機，其他登入台社的裝置都會立即登出，也不會再收到通知。")
                    }
                } header: {
                    Text("登入裝置")
                }
            }

            Section("帳號紀錄與資料") {
                NavigationLink(value: Route.appeals) {
                    Label("處置與申訴紀錄", image: .shield)
                }
                NavigationLink(value: Route.exportData) {
                    Label("匯出個人資料", image: .download)
                }
            }

            Section {
                NavigationLink(value: Route.deleteAccount) {
                    Text("刪除帳號")
                        .foregroundStyle(.red)
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("帳號與安全")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await reload() }
        .alert("輸入現在的備用碼", isPresented: Binding(get: { pendingAction != nil }, set: {
            if !$0 {
                recoveryInput = ""
                recoveryPromptMessage = nil
                pendingAction = nil
            }
        })) {
            TextField("XXXX-XXXX-...", text: $recoveryInput)
                .keyboardType(.asciiCapable)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
            Button("取消", role: .cancel) {
                recoveryInput = ""
                recoveryPromptMessage = nil
                pendingAction = nil
            }
            Button("驗證並繼續") {
                let code = recoveryInput.trimmingCharacters(in: .whitespacesAndNewlines)
                let action = pendingAction
                recoveryInput = ""
                recoveryPromptMessage = nil
                pendingAction = nil
                if let action, !code.isEmpty {
                    Task { await run(action, proof: ["recovery": code]) }
                }
            }
            .disabled(recoveryInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } message: {
            Text(recoveryPromptMessage ?? "這支手機上沒有可用的通行密鑰，請輸入現在的備用碼以確認是你本人。")
        }
        .task { await reload() }
    }

    private func reload() async {
        loadFailed = false
        await session.refresh()
        others = session.account?.others ?? 0
        if let fresh = await session.passkeys() {
            passkeys = fresh
        } else if passkeys == nil {
            loadFailed = true
        }
    }

    private func confirm(_ action: Action) async {
        busy = action
        let result = await session.proof(authorizationController)
        busy = nil
        switch result {
        case .proof(let proof):
            await run(action, proof: proof)
        case .fallbackToRecovery(let message):
            recoveryPromptMessage = message
            pendingAction = action
        case .cancelled:
            break
        }
    }

    private func run(_ action: Action, proof: [String: Any]) async {
        busy = action
        defer { busy = nil }
        switch action {
        case .addPasskey:
            if (try? await session.addPasskey(authorizationController, proof: proof)) != nil {
                await reload()
            }
        case .removePasskey(let id):
            if await session.deletePasskey(id, proof: proof) {
                await reload()
            }
        case .rotateRecovery:
            _ = await session.rotateRecovery(proof: proof)
        case .logoutOthers:
            if await session.logoutOthers() {
                others = 0
                await session.refresh()
            }
        }
    }
}

struct DeleteAccountView: View {
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @State private var confirmHandle = ""
    @State private var askingRecovery = false
    @State private var recoveryPromptMessage: String?
    @State private var recoveryInput = ""
    @State private var deleting = false
    @FocusState private var focused: Bool

    private var expectedHandle: String { session.account?.handle ?? "" }
    private var matched: Bool {
        stripLeadingAt(confirmHandle).lowercased() == expectedHandle && !expectedHandle.isEmpty
    }

    var body: some View {
        Form {
            Section {
                Text("刪除帳號立即生效，以下變更都無法復原：")
                    .font(.subheadline.weight(.semibold))
                Label("清除個人資料、大頭貼、通行密鑰、所有裝置登入狀態、儲存與封鎖名單，並收回你按過的愛心。", image: .trash)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Label("你發過的貼文與有回覆的留言會清空作者與內文並顯示「已刪除」，沒有回覆的留言會直接消失。", image: .comment)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Label("@\(expectedHandle) 會永久保留，連你本人在內都無法再次註冊。", image: .at)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Label("這本護照會進入 30 天冷卻期（禁言中為期滿日再加 30 天），期滿自動清除加密代碼後才能重新建立帳號。", image: .clock)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Label("尚在 180 天存證期內的紀錄，以及近 7 天內的公開寫入與傳圖連線 IP，會留至期滿自動清除。", image: .shield)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            Section {
                LabeledContent("輸入帳號") {
                    TextField("帳號", text: $confirmHandle, prompt: Text(expectedHandle))
                        .keyboardType(.asciiCapable)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .multilineTextAlignment(.trailing)
                        .focused($focused)
                        .onSubmit { focused = false }
                }
            }

            Button(role: .destructive) {
                focused = false
                Task {
                    deleting = true
                    let result = await session.proof(authorizationController)
                    switch result {
                    case .proof(let proof):
                        _ = await session.deleteAccount(proof: proof)
                    case .fallbackToRecovery(let message):
                        recoveryPromptMessage = message
                        askingRecovery = true
                    case .cancelled:
                        break
                    }
                    deleting = false
                }
            } label: {
                Text(deleting ? "刪除中…" : "永久刪除帳號")
                    .fontWeight(.semibold)
                    .foregroundStyle(matched && !deleting ? Color.white : .secondary)
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.large)
            .buttonSizing(.flexible)
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
            .disabled(!matched || deleting)
        }
        .scrollDismissesKeyboard(.interactively)
        .dismissKeyboardOnTap()
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("刪除帳號")
        .navigationBarTitleDisplayMode(.inline)
        .alert("輸入現在的備用碼", isPresented: Binding(get: { askingRecovery }, set: {
            askingRecovery = $0
            if !$0 {
                recoveryInput = ""
                recoveryPromptMessage = nil
            }
        })) {
            TextField("XXXX-XXXX-...", text: $recoveryInput)
                .keyboardType(.asciiCapable)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
            Button("取消", role: .cancel) {
                recoveryInput = ""
                recoveryPromptMessage = nil
            }
            Button("永久刪除", role: .destructive) {
                let code = recoveryInput.trimmingCharacters(in: .whitespacesAndNewlines)
                recoveryInput = ""
                recoveryPromptMessage = nil
                guard !code.isEmpty else { return }
                Task {
                    deleting = true
                    _ = await session.deleteAccount(proof: ["recovery": code])
                    deleting = false
                }
            }
            .disabled(recoveryInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } message: {
            Text(recoveryPromptMessage ?? "這支手機上沒有可用的通行密鑰，請輸入現在的備用碼以確認刪除帳號。")
        }
    }
}

struct ExportDataView: View {
    @Environment(Session.self) private var session
    @State private var fileURL: URL?
    @State private var fileSize = ""
    @State private var working = false

    var body: some View {
        Form {
            Section {
                if let fileURL {
                    ShareLink(item: fileURL) {
                        Label("儲存或分享匯出檔（\(fileSize)）", image: .share)
                            .fontWeight(.semibold)
                    }
                    Button {
                        Task { await makeExport() }
                    } label: {
                        Label(working ? "重新製作中…" : "重新製作最新匯出檔", image: .download)
                    }
                    .disabled(working)
                } else {
                    Button {
                        Task { await makeExport() }
                    } label: {
                        Label(working ? "製作中…" : "製作個人資料匯出檔", image: .download)
                    }
                    .disabled(working)
                }
            } footer: {
                Text("包含帳號、貼文、留言、儲存、訂閱、隱藏社群與封鎖名單（不含通行密鑰與備用碼）。")
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("匯出個人資料")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func makeExport() async {
        working = true
        defer { working = false }
        session.clearExportFiles()
        guard let raw = await session.exportData(), let handle = session.account?.handle else { return }
        if let result = writeExportFile(raw: raw, handle: handle) {
            fileURL = result.url
            fileSize = result.size
        } else {
            session.error = "無法寫入匯出檔案，請確認手機儲存空間後再試。"
        }
    }
}

private func writeExportFile(raw: Data, handle: String) -> (url: URL, size: String)? {
    let formatted: Data
    if let obj = try? JSONSerialization.jsonObject(with: raw),
       let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) {
        formatted = pretty
    } else {
        formatted = raw
    }
    let stamp = DateFormatter()
    stamp.calendar = Calendar(identifier: .gregorian)
    stamp.locale = Locale(identifier: "en_US_POSIX")
    stamp.dateFormat = "yyyyMMdd"
    let out = FileManager.default.temporaryDirectory.appending(path: "台社-\(handle)-\(stamp.string(from: .now)).json")
    do {
        try formatted.write(to: out, options: .atomic)
        let size = ByteCountFormatter.string(fromByteCount: Int64(formatted.count), countStyle: .file)
        return (out, size)
    } catch {
        return nil
    }
}

func actionLabel(_ raw: String) -> String {
    switch raw {
    case "wrong_board": "發錯主題版移除（不記違規）"
    case "remove_notice": "移除內容（不記違規）"
    case "remove_post", "remove": "移除內容"
    case "reset_profile": "重設違規個人檔案"
    case "reset_handle": "收回違規帳號名稱"
    case "warn": "警告"
    case "mute_1d": "禁言 1 天"
    case "mute_7d": "禁言 7 天"
    case "mute_30d": "禁言 30 天"
    case "mute_90d": "禁言 90 天"
    case "mute_180d": "禁言 180 天"
    case "suspend": "永久停權"
    default: raw
    }
}

func targetKindLabel(_ raw: String) -> String {
    switch raw {
    case "post": "主貼文"
    case "reply": "留言"
    case "profile": "個人檔案"
    case "handle": "@帳號"
    case "account": "帳號"
    default: ""
    }
}

func appealStatusLabel(_ raw: String) -> String {
    switch raw {
    case "pending": "申訴審核中"
    case "overturned": "申訴成立，已撤銷處置"
    case "revoked": "台社主動複查，已撤銷處置"
    case "upheld": "申訴駁回，維持原處置"
    default: raw
    }
}

struct SuspendedView: View {
    let info: SuspendedInfo
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL
    @State private var reason = ""
    @State private var sending = false
    @State private var discarding = false
    @State private var refreshing = false
    @State private var exporting = false
    @State private var exportURL: URL?
    @State private var exportSize = ""

    private var current: SuspendedInfo { session.suspended ?? info }
    private var isRestored: Bool {
        current.suspendedAt == nil || current.appeal?.status == "overturned"
    }
    private var hasDraft: Bool {
        !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && current.appeal == nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 10) {
                        Image(isRestored ? .check : .alert)
                            .font(.largeTitle)
                            .foregroundStyle(isRestored ? Color.verifiedInk : .red)
                            .accessibilityHidden(true)
                        Text(isRestored ? "@\(current.handle) 已恢復使用" : "@\(current.handle) 已被永久停權")
                            .font(.headline)
                        Text(isRestored
                             ? "申訴已成立並撤銷停權，請關閉此畫面後重新登入。"
                             : "這個帳號已無法登入或重新註冊，發過的內容也已隱藏。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
                .listRowBackground(Color.clear)

                if let suspendedAt = current.suspendedAt {
                    Section("處置說明") {
                        LabeledContent("停權時間", value: suspendedAt.formatted(date: .long, time: .shortened))
                        if !current.rule.isEmpty {
                            LabeledContent("違反條款", value: current.rule)
                        }
                        if !current.reason.isEmpty {
                            Text(current.reason)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        if let code = current.caseCode, !code.isEmpty {
                            Button("查看違規處置紀錄（\(code)）") {
                                openURL(session.casesURL(caseCode: code), prefersInApp: true)
                            }
                        }
                    }
                }

                if let appeal = current.appeal {
                    Section("申訴進度") {
                        LabeledContent("狀態", value: appealStatusLabel(appeal.status))
                        LabeledContent("送出時間", value: appeal.createdAt.formatted(date: .long, time: .shortened))
                        Text(appeal.reason)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        if !appeal.decision.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("審核回覆").font(.caption.weight(.semibold))
                                Text(appeal.decision).font(.footnote)
                            }
                        }
                        if !isRestored {
                            Button(refreshing ? "更新中…" : "重新整理審核狀態") {
                                Task {
                                    refreshing = true
                                    await session.refreshSuspendedStatus()
                                    refreshing = false
                                }
                            }
                            .disabled(refreshing)
                        }
                    }
                } else if current.canAppeal, let logId = current.logId {
                    let trimmedReason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
                    let reasonCount = trimmedReason.unicodeScalars.count
                    let canSubmit = !trimmedReason.isEmpty && reasonCount <= 1000 && !sending
                    Section {
                        TextField("說明你的申訴理由（最多 1,000 字）", text: $reason, axis: .vertical)
                            .lineLimit(4...8)
                            .accessibilityLabel("申訴理由")
                    } header: {
                        Text("提出誤判申訴")
                    } footer: {
                        if reasonCount > 1000 {
                            Text("申訴理由最多 1,000 字，超出 \(reasonCount - 1000) 字。").foregroundStyle(.red)
                        } else if let deadline = current.appealDeadline {
                            Text("每筆處置限申訴一次，請在 \(deadline.formatted(date: .long, time: .shortened)) 前送出。" + (reasonCount >= 800 ? "（\(reasonCount) / 1,000 字）" : ""))
                        } else {
                            Text("每筆處置限申訴一次。" + (reasonCount >= 800 ? "（\(reasonCount) / 1,000 字）" : ""))
                        }
                    }
                    Section {
                        Button {
                            Task {
                                sending = true
                                if await session.submitAppeal(logId: logId, reason: trimmedReason, appealToken: current.token) != nil {
                                    await session.refreshSuspendedStatus()
                                }
                                sending = false
                            }
                        } label: {
                            Text(sending ? "送出中…" : "送出誤判申訴")
                                .fontWeight(.semibold)
                                .foregroundStyle(canSubmit ? Color.onBrand : .secondary)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .buttonSizing(.flexible)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                        .disabled(!canSubmit)
                    }
                } else if !isRestored {
                    Section("申訴") {
                        Text(current.appealDeadline.map { $0 <= .now } == true
                             ? "這筆處置已超過 14 天申訴期限，無法再提出申訴。"
                             : "目前無法線上提出申訴，如有疑問請聯繫台社。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                if !isRestored, let tok = current.token {
                    Section {
                        if let exportURL {
                            ShareLink(item: exportURL) {
                                Label("儲存或分享個人資料（\(exportSize)）", image: .share)
                                    .fontWeight(.semibold)
                            }
                        } else {
                            Button {
                                Task {
                                    exporting = true
                                    session.clearExportFiles()
                                    if let raw = await session.exportData(appealToken: tok) {
                                        if let result = writeExportFile(raw: raw, handle: current.handle) {
                                            exportURL = result.url
                                            exportSize = result.size
                                        } else {
                                            session.error = "無法寫入匯出檔案，請確認手機儲存空間後再試。"
                                        }
                                    }
                                    exporting = false
                                }
                            } label: {
                                Label(exporting ? "製作中…" : "製作個人資料匯出檔", image: .download)
                            }
                            .disabled(exporting)
                        }
                    } header: {
                        Text("個人資料")
                    } footer: {
                        Text("停權期間仍可匯出帳號、貼文、留言、儲存、訂閱、隱藏社群與封鎖名單。")
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .dismissKeyboardOnTap()
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .navigationTitle("帳號停權狀態")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("關閉") {
                        if hasDraft {
                            discarding = true
                        } else {
                            session.suspended = nil
                        }
                    }
                    .disabled(sending)
                    .confirmationDialog("放棄這份申訴草稿？", isPresented: $discarding, titleVisibility: .visible) {
                        Button("放棄草稿", role: .destructive) { session.suspended = nil }
                    }
                }
            }
        }
        .interactiveDismissDisabled(hasDraft)
        .errorAlert(sheet: true)
    }
}

struct AppealsView: View {
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL
    @State private var records: [ModerationRecord]?
    @State private var loadFailed = false
    @State private var appealing: ModerationRecord?

    var body: some View {
        List {
            if session.account?.handleResetRequired == true {
                Section {
                    NavigationLink(value: Route.resetHandle) {
                        Label("重新設定帳號", image: .alert)
                            .foregroundStyle(Color.coralText)
                    }
                } footer: {
                    Text("原本的帳號名稱已遭台社收回，請重新設定新的帳號。原本的通行密鑰與備用碼皆不受影響。")
                }
            }

            if let records, !records.isEmpty {
                ForEach(records) { rec in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(actionLabel(rec.action))
                                .font(.headline)
                            Spacer()
                            Text(rec.createdAt.formatted(date: .numeric, time: .shortened))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if !rec.rule.isEmpty {
                            let kind = targetKindLabel(rec.targetKind)
                            Text(kind.isEmpty ? "條款：\(rec.rule)" : "條款：\(rec.rule)（\(kind)）")
                                .font(.footnote.weight(.medium))
                        }
                        if !rec.basis.isEmpty {
                            Text("量刑依據：\(rec.basis)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if !rec.summary.isEmpty {
                            Text(rec.summary)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        if !rec.caseCode.isEmpty {
                            Button("查看違規處置紀錄（\(rec.caseCode)）") {
                                openURL(session.casesURL(caseCode: rec.caseCode), prefersInApp: true)
                            }
                            .font(.footnote)
                            .buttonStyle(.borderless)
                            .tint(Color.skyInk)
                        }
                        Divider()
                        if let appeal = rec.appeal {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("申訴狀態：\(appealStatusLabel(appeal.status))")
                                    .font(.footnote.weight(.semibold))
                                if !appeal.decision.isEmpty {
                                    Text(appeal.decision)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        } else if rec.appealStatus == "revoked" || rec.appealStatus == "overturned" {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(appealStatusLabel(rec.appealStatus))
                                    .font(.footnote.weight(.semibold))
                                if !rec.resolution.isEmpty {
                                    Text(rec.resolution)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        } else if rec.canAppeal {
                            Button("提出申訴（期限 \(rec.appealDeadline.formatted(date: .numeric, time: .omitted))）") {
                                appealing = rec
                            }
                            .buttonStyle(.bordered)
                        } else {
                            Text("已超過 14 天申訴期限")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 6)
                }
            } else if loadFailed {
                VStack(spacing: 12) {
                    Text("無法讀取處置與申訴紀錄。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Button("重試") {
                        Task { await reload() }
                    }
                    .buttonStyle(.bordered)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 40)
                .listRowBackground(Color.clear)
            } else if records == nil {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("讀取中…").foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 24)
                .listRowBackground(Color.clear)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .overlay {
            if records?.isEmpty == true {
                ContentUnavailableView {
                    Label("沒有處置紀錄", image: .shield)
                }
            }
        }
        .navigationTitle("處置與申訴紀錄")
        .navigationBarTitleDisplayMode(.inline)
        .task { await reload() }
        .refreshable { await reload() }
        .sheet(item: $appealing) { rec in
            AppealSheet(record: rec) {
                Task { await reload() }
            }
        }
        .onChange(of: session.dismissSheetSignal) {
            appealing = nil
        }
    }

    private func reload() async {
        loadFailed = false
        await session.refresh()
        if let fresh = await session.myAppeals() {
            records = fresh
        } else if records == nil {
            loadFailed = true
        }
    }
}

struct AppealSheet: View {
    let record: ModerationRecord
    let submitted: () -> Void
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var reason = ""
    @State private var sending = false
    @State private var discarding = false

    private var trimmedReason: String { reason.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var reasonCount: Int { trimmedReason.unicodeScalars.count }

    var body: some View {
        NavigationStack {
            Form {
                Section("處置案件") {
                    LabeledContent("處置", value: actionLabel(record.action))
                    if !record.caseCode.isEmpty {
                        LabeledContent("案件編號", value: record.caseCode)
                    }
                    if !record.rule.isEmpty {
                        LabeledContent("條款", value: record.rule)
                    }
                }
                Section {
                    TextField("請說明你認為這筆處置有誤的原因（最多 1,000 字）", text: $reason, axis: .vertical)
                        .lineLimit(5...10)
                        .accessibilityLabel("申訴理由")
                } footer: {
                    if reasonCount > 1000 {
                        Text("申訴理由最多 1,000 字，超出 \(reasonCount - 1000) 字。").foregroundStyle(.red)
                    } else {
                        Text("每筆處置限申訴一次。複核結果與去識別化理由會同步更新於公開的違規處置紀錄（不揭露你的帳號與原文）。" + (reasonCount >= 800 ? "（\(reasonCount) / 1,000 字）" : ""))
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .dismissKeyboardOnTap()
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .navigationTitle("提出申訴")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        if trimmedReason.isEmpty {
                            dismiss()
                        } else {
                            discarding = true
                        }
                    }
                    .disabled(sending)
                    .confirmationDialog("放棄這份申訴草稿？", isPresented: $discarding, titleVisibility: .visible) {
                        Button("放棄草稿", role: .destructive) { dismiss() }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    GlassConfirmButton(title: "送出", ready: !trimmedReason.isEmpty && reasonCount <= 1000 && !sending, sending: sending) {
                        Task {
                            sending = true
                            if await session.submitAppeal(logId: record.logId, reason: trimmedReason) != nil {
                                submitted()
                                dismiss()
                            }
                            sending = false
                        }
                    }
                }
            }
        }
        .interactiveDismissDisabled(!trimmedReason.isEmpty)
        .trackDraft(!trimmedReason.isEmpty)
        .errorAlert(sheet: true)
        .onChange(of: session.expiredSignal) { dismiss() }
    }
}

struct ResetHandleView: View {
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var handle = ""
    @State private var touched = false
    @State private var sending = false
    @FocusState private var focused: Bool

    private var name: String { handle.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) }

    private var visibleProblem: String? {
        // 剛打第 1、2 個字還在輸入中時不提前跳紅字，離開欄位或超出規定字元才提示。
        if name.count < 3 && focused && !touched && name.allSatisfy(\.allowedInHandle) {
            nil
        } else {
            handleProblem(name)
        }
    }

    private var valid: Bool {
        !name.isEmpty && handleProblem(name) == nil && session.account?.handleResetRequired == true
    }

    var body: some View {
        Form {
            if session.account?.handleResetRequired == true {
                Section {
                    Text("原本的帳號名稱已遭台社收回並封存，請重新設定一個符合社群規範的帳號。原本的通行密鑰、備用碼與登入狀態皆不受影響。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineHeight(.multiple(factor: 1.45))
                }

                Section {
                    HStack(spacing: 4) {
                        Text("@")
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)
                        TextField("新帳號", text: $handle, prompt: Text("abc_123"))
                            .textContentType(.username)
                            .keyboardType(.asciiCapable)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.done)
                            .focused($focused)
                            .onSubmit {
                                focused = false
                                touched = true
                            }
                            .accessibilityLabel("新帳號")
                    }
                } header: {
                    Text("新帳號")
                } footer: {
                    if let visibleProblem {
                        Text(visibleProblem).foregroundStyle(.red)
                    } else {
                        Text("小寫英文、數字或底線（3 到 20 字元），\(Text("設定後將再度鎖定無法自行更改").bold().foregroundStyle(Color.primary))。")
                    }
                }

                Section {
                    Button {
                        focused = false
                        touched = true
                        Task {
                            sending = true
                            if await session.resetHandle(name) {
                                dismiss()
                            }
                            sending = false
                        }
                    } label: {
                        Text(sending ? "儲存中…" : "確認更換帳號")
                            .fontWeight(.semibold)
                            .foregroundStyle(valid && !sending ? Color.onBrand : .secondary)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .buttonSizing(.flexible)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                    .disabled(!valid || sending)
                }
            } else {
                Section {
                    Text("目前沒有待處理的帳號重設要求。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .listSectionSpacing(16)
        .scrollDismissesKeyboard(.interactively)
        .dismissKeyboardOnTap()
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .onChange(of: focused) { old, new in
            if old && !new && !name.isEmpty {
                touched = true
            }
        }
        .navigationTitle("重新設定帳號")
        .navigationBarTitleDisplayMode(.inline)
        .task { await session.refresh() }
    }
}
