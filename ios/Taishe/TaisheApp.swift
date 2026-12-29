import SwiftUI
import UIKit
import PhotosUI
import UserNotifications

@main
struct TaisheApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        WindowGroup {
            Root(session: delegate.session)
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    let session = Session()

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        let token = deviceToken.map { String(format: "%02x", $0) }.joined()
        Task { await session.register(device: token) }
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                            withCompletionHandler completionHandler: @escaping @Sendable (UNNotificationPresentationOptions) -> Void) {
        // 先立即回報系統顯示橫幅，不讓弱網卡住推播顯示。
        completionHandler([.banner, .list, .sound])
        Task { @MainActor in
            await session.refresh()
            await session.reloadNotifications()
        }
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                            withCompletionHandler completionHandler: @escaping @Sendable () -> Void) {
        let to = response.notification.request.content.userInfo["to"] as? [String: Any]
        let tab = to?["tab"] as? String
        let kind = to?["kind"] as? String
        let postId = (to?["post_id"] as? Int) ?? (to?["post"] as? Int)
        completionHandler()
        Task { @MainActor in
            if kind == "suspended" {
                session.jumpKind = "suspended"
                session.jumpTab = "profile"
                return
            }
            if kind == "reset_handle" {
                session.jumpKind = "reset_handle"
                session.jumpTab = "profile"
                await session.refresh()
                await session.reloadNotifications()
                return
            }
            if let tab {
                session.jumpTab = tab
            }
            if let postId, postId > 0 {
                session.jumpPostLatest = (kind == "reply")
                session.jumpPost = postId
            }
            await session.refresh()
            await session.reloadNotifications()
            if let postId, postId > 0 {
                await session.markNotificationsRead(forPost: postId)
            }
        }
    }
}

struct Root: View {
    @Bindable var session: Session
    @Environment(\.scenePhase) private var phase
    @State private var proposing = false

    private var hasSecurityAlert: Bool {
        session.account?.handleResetRequired == true
    }

    private var tabSelection: Binding<String> {
        Binding(
            get: { session.tab },
            set: { next in
                if next == session.tab {
                    // 再點一次目前分頁：退回第一層並觸發捲回頂端。
                    if !(session.paths[next] ?? []).isEmpty {
                        session.paths[next] = []
                    }
                    session.retapTab = next
                    session.retapCount += 1
                } else {
                    session.tab = next
                }
            }
        )
    }

    var body: some View {
        TabView(selection: tabSelection) {
            Tab(value: "hot") {
                stack("hot") {
                    HotView()
                }
            } label: {
                // 手動切換實心與線條客製符號須停用系統變體，避免 TabView 強制套用預設實心
                Image(session.tab == "hot" ? .flameFill : .flame)
                    .environment(\.symbolVariants, .none)
                    .accessibilityLabel("熱門")
            }

            Tab(value: "boards") {
                stack("boards") {
                    BoardList(retapTab: "boards", propose: {
                        if session.canWrite() {
                            proposing = true
                        }
                    }) { id in
                        session.path.append(.community(id))
                    } trailing: { board in
                        Button {
                            Task { await session.subscribe(board.id) }
                        } label: {
                            Image(board.subscribed ? .starFill : .star)
                                .font(.title3)
                                .foregroundStyle(board.subscribed ? Color.dawnGold : Color.secondary)
                                .frame(width: 44, height: 44)
                                .contentShape(.rect)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(board.subscribed ? "取消訂閱" : "訂閱社群")
                    }
                    .navigationTitle("所有社群")
                    .refreshable {
                        await session.reloadBoards()
                    }
                }
            } label: {
                Image(session.tab == "boards" ? .compassFill : .compass)
                    .environment(\.symbolVariants, .none)
                    .accessibilityLabel("所有社群")
            }

            if session.account != nil {
                Tab(value: "notifications") {
                    stack("notifications") {
                        NotificationsView()
                    }
                } label: {
                    Image(session.tab == "notifications" ? .bellFill : .bell)
                        .environment(\.symbolVariants, .none)
                        .accessibilityLabel("通知")
                }
                .badge(session.unreadNotifications)
            }

            Tab(value: "profile") {
                stack("profile") {
                    if session.account == nil {
                        LoginView()
                    } else {
                        ProfileView()
                    }
                }
            } label: {
                Image(session.tab == "profile" ? .personFill : .person)
                    .environment(\.symbolVariants, .none)
                    .accessibilityLabel("個人頁")
            }
            .badge(hasSecurityAlert ? Text("") : nil)
        }
        .tabBarMinimizeBehavior(.onScrollDown)
        .onChange(of: session.jumpTab, initial: true) { consumeJump() }
        .onChange(of: session.jumpPost, initial: true) { consumeJump() }
        .onChange(of: session.jumpKind, initial: true) { consumeJump() }
        .onOpenURL { url in
            guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
                  let host = url.host?.lowercased(), session.isTaisheHost(host) else {
                return
            }
            let parts = url.pathComponents.filter { $0 != "/" }
            runOrPromptDraft {
                session.composeRequest = nil
                proposing = false
                session.dismissSheetSignal += 1
                if (parts.isEmpty && session.isLegacyHotRootHost(host)) || (parts.count == 1 && parts[0] == "hot") {
                    session.tab = "hot"
                    session.paths["hot"] = []
                } else if parts.count >= 2, parts[0] == "p" {
                    let target = parts[1]
                    Task { await session.openPostLink(target, resetStack: true) }
                } else if parts.count >= 2, parts[0] == "b" {
                    let target = parts[1]
                    Task { await session.openBoardLink(target, resetStack: true) }
                } else if parts.count == 1, parts[0].hasPrefix("@") {
                    let handle = String(parts[0].dropFirst())
                    if !handle.isEmpty {
                        session.openUserLink(handle)
                    }
                }
            }
        }
        .onChange(of: phase) {
            if phase == .active {
                Task { await session.refreshForeground() }
            }
        }
        .onChange(of: session.account == nil) {
            if session.account == nil && session.lastExpiredUserId == nil {
                session.composeRequest = nil
                proposing = false
                session.dismissSheetSignal += 1
            }
            for tab in session.paths.keys {
                session.paths[tab]?.removeAll {
                    switch $0 {
                    case .login, .signup, .verifyPassport, .scanPassport, .replaceAccount, .createAccount, .recoveryLogin,
                         .settings, .about, .account, .deleteAccount, .exportData, .blocked,
                         .notificationSettings, .hiddenBoards, .appeals, .resetHandle:
                        true
                    default:
                        false
                    }
                }
            }
        }
        .task(id: session.account?.handle) {
            await session.refreshForeground(force: true)
        }
        .sheet(item: $session.composeRequest) { target in
            ListCompose(board: target.board)
        }
        .sheet(isPresented: $proposing) {
            BoardProposalView { post in
                session.open(post.id)
            }
        }
        .sheet(item: $session.restoredDraft) { snapshot in
            switch snapshot.kind {
            case .post(let board, let title, let text, let photos):
                ListCompose(board: board, initialTitle: title, initialText: text, initialPhotos: photos)
            case .reply(let target, let text, let photos):
                ComposeView(replyingTo: target, initialText: text, initialPhotos: photos) { _ in
                    session.posts[target.id]?.replies += 1
                    session.showToast("已發布留言")
                }
            case .edit(let post, let title, let text, let photos):
                EditPostView(post: post, initialTitle: title, initialText: text, initialPhotos: photos)
            case .proposal(let name, let reasons, let why, let scope):
                BoardProposalView(initialName: name, initialReasons: reasons, initialWhy: why, initialScope: scope) { post in
                    session.open(post.id)
                }
            }
        }
        .sheet(isPresented: Binding(get: { session.recovery != nil }, set: { _ in })) {
            RecoveryView(code: session.recovery ?? "")
        }
        .sheet(isPresented: Binding(get: { session.suspended != nil }, set: { if !$0 { session.suspended = nil } })) {
            if let info = session.suspended {
                SuspendedView(info: info)
            }
        }
        .errorAlert()
        // 掛在最外層且在全部 .sheet 之後，確保所有 sheet 都能讀到 session
        .environment(session)
    }

    private func runOrPromptDraft(_ action: @escaping () -> Void) {
        if session.hasUnsavedDraft {
            session.pendingInterrupt = action
        } else {
            action()
        }
    }

    private func consumeJump() {
        if session.jumpKind == "suspended" {
            session.jumpKind = nil
            session.jumpTab = nil
            session.jumpPost = nil
            session.jumpPostLatest = false
            session.composeRequest = nil
            proposing = false
            session.dismissSheetSignal += 1
            Task {
                if session.account != nil {
                    await session.logout()
                }
                session.tab = "profile"
                session.paths["profile"] = []
                session.error = "你的帳號已被永久停權，請使用通行密鑰或備用碼登入以查看處置原因或提出申訴。"
            }
            return
        }
        if session.jumpKind == "reset_handle" {
            session.jumpKind = nil
            session.jumpTab = nil
            session.jumpPost = nil
            session.jumpPostLatest = false
            session.composeRequest = nil
            proposing = false
            session.dismissSheetSignal += 1
            if session.account != nil {
                session.tab = "profile"
                session.paths["profile"] = [.resetHandle]
            }
            return
        }
        let tab = session.jumpTab
        let postId = session.jumpPost
        let latest = session.jumpPostLatest
        let kind = session.jumpKind
        guard tab != nil || postId != nil || kind != nil else { return }
        session.jumpTab = nil
        session.jumpPost = nil
        session.jumpPostLatest = false
        session.jumpKind = nil
        runOrPromptDraft {
            if kind == "security" {
                session.composeRequest = nil
                proposing = false
                session.dismissSheetSignal += 1
                session.tab = "profile"
                session.paths["profile"] = session.account == nil ? [] : [.account]
                return
            }
            if let tab {
                session.composeRequest = nil
                proposing = false
                session.dismissSheetSignal += 1
                let target = (tab == "notifications" && session.account == nil) ? "hot" : tab
                session.tab = target
                if target == "profile" || target == "notifications" {
                    session.paths[target] = []
                }
            }
            if let postId {
                session.composeRequest = nil
                proposing = false
                session.dismissSheetSignal += 1
                session.open(postId, latestFirst: latest)
            }
        }
    }

    private func stack(_ tab: String, @ViewBuilder root: () -> some View) -> some View {
        NavigationStack(path: Binding(get: { session.paths[tab] ?? [] }, set: { session.paths[tab] = $0 })) {
            root()
                .navigationDestination(for: Route.self) { route in
                    switch route {
                    case .login:
                        LoginView()
                    case .signup:
                        SignupIntroView()
                    case .verifyPassport:
                        VerifyView()
                    case .scanPassport(let passport):
                        ScanPassportView(passport: passport)
                    case .replaceAccount(let ticket, let muted):
                        ReplaceAccountView(ticket: ticket, muted: muted)
                    case .createAccount(let ticket, let replaces):
                        CreateAccountView(ticket: ticket, replaces: replaces)
                    case .recoveryLogin:
                        RecoveryLoginView()
                    case .settings:
                        SettingsView()
                    case .about:
                        AboutView()
                    case .account:
                        AccountSecurityView()
                    case .deleteAccount:
                        DeleteAccountView()
                    case .exportData:
                        ExportDataView()
                    case .blocked:
                        BlockedView()
                    case .resetHandle:
                        ResetHandleView()
                    case .notificationSettings:
                        NotificationSettingsView()
                    case .hiddenBoards:
                        HiddenBoardsView()
                    case .appeals:
                        AppealsView()
                    case .post(let id):
                        PostView(id: id)
                    case .postLatest(let id):
                        PostView(id: id, initialOrder: .newest)
                    case .community(let id):
                        CommunityView(id: id)
                    case .user(let handle):
                        ProfileView(handle: handle)
                    }
                }
        }
        // 隱藏分頁列由外層依 Route.hidesTabBar 控，掛在子頁上返回時會延遲跳出
        .toolbarVisibility((session.paths[tab]?.last?.hidesTabBar ?? false) ? .hidden : .visible, for: .tabBar)
        .overlay(alignment: .bottom) {
            switch session.paths[tab]?.last {
            case .post?, .postLatest?: EmptyView() // 貼文頁有回覆列，由它自己放
            default: Toast()
            }
        }
    }
}

struct Toast: View {
    @Environment(Session.self) private var session

    var body: some View {
        if let message = session.toast {
            Text(message)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color.onBrand)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(Color.brand, in: .capsule)
                .shadow(color: .black.opacity(0.14), radius: 8, y: 4)
                .padding(.bottom, 12)
                .transition(.opacity.combined(with: .move(edge: .bottom)))
                .allowsHitTesting(false)
        }
    }
}

struct Wordmark: View {
    var body: some View {
        Image(uiImage: UIImage(named: "wordmark") ?? UIImage())
            .renderingMode(.template)
            .resizable()
            .scaledToFit()
            .foregroundStyle(Color.coral)
            .frame(height: 22)
            .accessibilityIgnoresInvertColors()
            .accessibilityLabel("台社")
            .accessibilityAddTraits(.isHeader)
    }
}

struct EditProfileView: View {
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var bio: String
    @State private var sending = false
    @State private var discarding = false
    @State private var pickedPhoto: PhotosPickerItem?
    @State private var pickingPhoto = false
    @State private var askingScanConsent = false
    @State private var updatingAvatar = false
    @State private var removingAvatar = false
    @AppStorage("mediaScanConsent") private var mediaScanConsent = false
    @FocusState private var focused: Field?

    private enum Field { case name, bio }

    init(account: Account) {
        _name = State(initialValue: account.displayName)
        _bio = State(initialValue: account.bio)
    }

    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var normalizedBio: String { bio.replacingOccurrences(of: "\r\n", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines) }
    private var isWriteBlocked: Bool {
        if session.account?.handleResetRequired == true { return true }
        if let until = session.account?.mutedUntil, until > .now { return true }
        return false
    }
    private var hasChanges: Bool {
        trimmedName != (session.account?.displayName ?? "") || normalizedBio != (session.account?.bio ?? "")
    }
    private var nameProblem: String? {
        if trimmedName.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return "顯示名稱不能換行。"
        }
        if trimmedName.unicodeScalars.count > 20 {
            return "顯示名稱最多只能有 20 個字。"
        }
        return nil
    }
    private var bioProblem: String? {
        if normalizedBio.unicodeScalars.count > 150 {
            return "自我介紹最多 150 個字。"
        }
        if normalizedBio.filter({ $0 == "\n" }).count > 3 {
            return "自我介紹最多 4 行。"
        }
        if containsURL(normalizedBio) {
            return "自我介紹不能包含網址。"
        }
        return nil
    }
    private var canSave: Bool {
        hasChanges && nameProblem == nil && bioProblem == nil && !sending && !isWriteBlocked
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    let avatar = session.account?.avatar ?? ""
                    HStack(spacing: 14) {
                        Avatar(name: avatar, size: 64)
                            .overlay {
                                if updatingAvatar {
                                    Circle().fill(Color.black.opacity(0.45))
                                    ProgressView().tint(.white)
                                }
                            }
                        HStack(spacing: 12) {
                            Button {
                                if mediaScanConsent {
                                    pickingPhoto = true
                                } else {
                                    askingScanConsent = true
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Image(.camera)
                                        .accessibilityHidden(true)
                                    Text(updatingAvatar ? "上傳中…" : (avatar.isEmpty ? "選擇大頭貼" : "更換大頭貼"))
                                }
                                .font(.subheadline.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(updatingAvatar || isWriteBlocked)
                            .photosPicker(isPresented: $pickingPhoto, selection: $pickedPhoto, matching: .images)
                            .mediaScanConsent(isPresented: $askingScanConsent) {
                                pickingPhoto = true
                            }
                            if !avatar.isEmpty {
                                Button("移除", role: .destructive) {
                                    removingAvatar = true
                                }
                                .font(.subheadline)
                                .buttonStyle(.borderless)
                                .disabled(updatingAvatar || isWriteBlocked)
                                .confirmationDialog("移除大頭貼？", isPresented: $removingAvatar, titleVisibility: .visible) {
                                    Button("移除", role: .destructive) {
                                        Task {
                                            updatingAvatar = true
                                            _ = await session.removeAvatar()
                                            updatingAvatar = false
                                        }
                                    }
                                }
                            }
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(.vertical, 4)
                } header: {
                    Text("大頭貼")
                }

                Section {
                    LabeledContent("顯示名稱") {
                        TextField("顯示名稱", text: $name, prompt: Text("留空代表只顯示帳號"))
                            .submitLabel(.next)
                            .multilineTextAlignment(.trailing)
                            .focused($focused, equals: .name)
                            .onSubmit { focused = .bio }
                            .disabled(isWriteBlocked)
                    }
                } footer: {
                    if let nameProblem {
                        Text(nameProblem).foregroundStyle(.red)
                    }
                }

                Section {
                    TextField("自我介紹（選填）", text: $bio, axis: .vertical)
                        .lineLimit(4...6)
                        .focused($focused, equals: .bio)
                        .disabled(isWriteBlocked)
                        .accessibilityLabel("自我介紹")
                } header: {
                    Text("自我介紹")
                } footer: {
                    if let bioProblem {
                        Text(bioProblem).foregroundStyle(.red)
                    } else if normalizedBio.unicodeScalars.count >= 120 {
                        Text("\(normalizedBio.unicodeScalars.count) / 150 字")
                            .monospacedDigit()
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .dismissKeyboardOnTap()
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        if hasChanges {
                            discarding = true
                        } else {
                            dismiss()
                        }
                    }
                    .disabled(sending)
                    .confirmationDialog("放棄尚未儲存的修改？", isPresented: $discarding, titleVisibility: .visible) {
                        Button("放棄修改", role: .destructive) { dismiss() }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    GlassConfirmButton(title: "儲存", ready: canSave, sending: sending) {
                        focused = nil
                        Task {
                            sending = true
                            if await session.updateProfile(displayName: trimmedName, bio: normalizedBio) {
                                dismiss()
                            }
                            sending = false
                        }
                    }
                }
            }
            .navigationTitle("編輯個人檔案")
            .navigationBarTitleDisplayMode(.inline)
        }
        .interactiveDismissDisabled(hasChanges)
        .trackDraft(hasChanges)
        .errorAlert(sheet: true)
        .onChange(of: pickedPhoto) {
            guard let picked = pickedPhoto else { return }
            pickedPhoto = nil
            Task {
                updatingAvatar = true
                if let data = try? await picked.loadTransferable(type: Data.self) {
                    await session.setAvatar(data: data)
                } else {
                    session.error = "無法讀取這張圖片，請稍後再試。"
                }
                updatingAvatar = false
            }
        }
    }
}

struct NotificationSettingsView: View {
    @Environment(Session.self) private var session
    @Environment(\.scenePhase) private var phase
    @State private var pushStatus: UNAuthorizationStatus = .notDetermined

    private var pushEnabled: Bool {
        pushStatus == .authorized || pushStatus == .provisional || pushStatus == .ephemeral
    }

    var body: some View {
        Form {
            Section {
                if pushEnabled {
                    LabeledContent("系統推播權限", value: "已開啟")
                } else {
                    Button {
                        Task {
                            if pushStatus == .notDetermined {
                                _ = await session.requestPushPermission()
                                await loadPushStatus()
                            } else if let url = URL(string: UIApplication.openSettingsURLString) {
                                await UIApplication.shared.open(url)
                            }
                        }
                    } label: {
                        LabeledContent("系統推播權限", value: pushStatus == .denied ? "前往系統設定開啟" : "前往開啟")
                    }
                }
            } footer: {
                Text(pushStatus == .denied
                     ? "開啟系統推播後以下開關才會生效。帳號安全與處置通知無法關閉。"
                     : "帳號安全與處置通知無法關閉。")
            }

            if let account = session.account {
                Section {
                    Toggle("允許被其他人 @ 提到", isOn: Binding(
                        get: { account.allowMentions },
                        set: { v in Task { _ = await session.updatePreferences(allowMentions: v) } }
                    ))
                } footer: {
                    Text("關閉後別人提到你不會產生連結，也不會通知你。")
                }

                Section("互動與檢舉推播") {
                    Toggle("貼文與留言有新回覆", isOn: Binding(
                        get: { account.notifyReply },
                        set: { v in Task { _ = await session.updatePreferences(notifyReply: v) } }
                    ))
                    Toggle("被其他人 @ 提到", isOn: Binding(
                        get: { account.notifyMention },
                        set: { v in Task { _ = await session.updatePreferences(notifyMention: v) } }
                    ))
                    .disabled(!account.allowMentions)
                    Toggle("愛心累計里程碑", isOn: Binding(
                        get: { account.notifyLike },
                        set: { v in Task { _ = await session.updatePreferences(notifyLike: v) } }
                    ))
                    Toggle("檢舉處理結果", isOn: Binding(
                        get: { account.notifyReport },
                        set: { v in Task { _ = await session.updatePreferences(notifyReport: v) } }
                    ))
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("通知與 @ 提到")
        .navigationBarTitleDisplayMode(.inline)
        .task { await loadPushStatus() }
        .onChange(of: phase) {
            if phase == .active {
                Task { await loadPushStatus() }
            }
        }
    }

    private func loadPushStatus() async {
        pushStatus = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
        if pushStatus == .denied {
            await session.unregisterDevice()
        }
    }
}

struct HiddenBoardsView: View {
    @Environment(Session.self) private var session

    var body: some View {
        Form {
            if session.boards.isEmpty {
                Section {
                    if !session.boardsLoaded {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("載入社群中…").foregroundStyle(.secondary)
                        }
                    } else {
                        Button("重新載入社群清單") {
                            Task { await session.reloadBoards() }
                        }
                    }
                }
            } else {
                Section {
                    ForEach(session.boards) { board in
                        Toggle(isOn: Binding(
                            get: { !board.hidden },
                            set: { shown in Task { await session.hideBoard(board.id, hidden: !shown) } }
                        )) {
                            HStack(spacing: 12) {
                                Logo(board: board.id)
                                Text(board.name)
                            }
                        }
                    }
                } footer: {
                    Text("關閉後該社群的貼文不會出現在熱門頁，仍可從「所有社群」閱讀。")
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("熱門頁顯示的社群")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            if session.boards.isEmpty {
                await session.reloadBoards()
            }
        }
    }
}

struct SettingsView: View {
    @Environment(Session.self) private var session
    @State private var leaving = false

    private var appVersion: String {
        let ver = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
        return "台社 \(ver)（\(build)）"
    }

    var body: some View {
        Form {
            Section {
                NavigationLink(value: Route.notificationSettings) {
                    Label("通知與 @ 提到", image: .bell)
                }
                NavigationLink(value: Route.blocked) {
                    Label("已封鎖的帳號", image: .block)
                }
                NavigationLink(value: Route.hiddenBoards) {
                    Label("熱門頁顯示的社群", image: .eye)
                }
            }

            Section {
                NavigationLink(value: Route.account) {
                    Label("帳號與安全", image: .key)
                }
            }

            Section {
                NavigationLink(value: Route.community(1)) {
                    Label("問題回報與站務討論", image: .comment)
                }
                NavigationLink(value: Route.about) {
                    Label("關於台社", image: .post)
                }
            }

            Section {
                Button("登出", role: .destructive) {
                    leaving = true
                }
                .confirmationDialog("要登出嗎？", isPresented: $leaving, titleVisibility: .visible) {
                    Button("登出", role: .destructive) {
                        Task { await session.logout() }
                    }
                } message: {
                    Text((session.account?.passkeys ?? 1) == 0
                         ? "這個帳號目前沒有通行密鑰，登出後只能使用備用碼登入。"
                         : "登出後會清除這支手機上的登入狀態與本機快取，之後可使用通行密鑰或備用碼再次登入。")
                }
            } footer: {
                Text(appVersion)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 8)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("設定")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct AboutView: View {
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL

    private func externalRow(_ title: String, url: URL) -> some View {
        Button {
            openURL(url, prefersInApp: true)
        } label: {
            HStack {
                Text(title)
                    .foregroundStyle(Color.primary)
                Spacer()
                Image(.arrowUpRight)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
        }
    }

    var body: some View {
        Form {
            Section("公開與規範") {
                externalRow("社群規範", url: session.site.appending(path: LegalDocument.rules.rawValue))
                externalRow("違規處置紀錄", url: session.casesURL())
                externalRow("公開數據", url: session.site.appending(path: "open"))
                externalRow("開源程式碼", url: URL(string: "https://github.com/taishe-tw/taishe")!)
            }

            Section("條款與說明") {
                externalRow("關於台社", url: session.site.appending(path: LegalDocument.about.rawValue))
                externalRow("使用說明", url: session.site.appending(path: LegalDocument.guide.rawValue))
                externalRow("驗證台灣人", url: session.site.appending(path: LegalDocument.verify.rawValue))
                externalRow("服務條款", url: session.site.appending(path: LegalDocument.terms.rawValue))
                externalRow("隱私政策", url: session.site.appending(path: LegalDocument.privacy.rawValue))
            }

            Section("聯絡我們") {
                Link(destination: URL(string: "mailto:contact@taishe.tw")!) {
                    HStack {
                        Text("聯絡信箱")
                            .foregroundStyle(Color.primary)
                        Spacer()
                        Text("contact@taishe.tw")
                            .foregroundStyle(.secondary)
                    }
                }
                .contextMenu {
                    Button("拷貝信箱", image: .copy) {
                        UIPasteboard.general.string = "contact@taishe.tw"
                        session.showToast("已拷貝信箱")
                    }
                }
                externalRow("聯絡方式與說明", url: session.site.appending(path: "contact"))
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("關於台社")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct BlockedView: View {
    struct Blocked: Decodable, Identifiable {
        let id: Int
        let handle: String
        let displayName: String
        let avatar: String
    }

    @Environment(Session.self) private var session
    @State private var list: [Blocked]?
    @State private var failed = false
    @State private var unblocking: Set<Int> = []

    var body: some View {
        List {
            if let list {
                ForEach(list) { account in
                    HStack(spacing: 12) {
                        Avatar(name: account.avatar)
                        VStack(alignment: .leading, spacing: 2) {
                            if !account.displayName.isEmpty {
                                Text(account.displayName).font(.subheadline.weight(.semibold))
                            }
                            Text("@\(account.handle)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(unblocking.contains(account.id) ? "處理中…" : "解除封鎖") {
                            Task {
                                unblocking.insert(account.id)
                                if await session.unblock(account.id) {
                                    withAnimation { self.list?.removeAll { $0.id == account.id } }
                                }
                                unblocking.remove(account.id)
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(unblocking.contains(account.id))
                    }
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .overlay {
            if list == nil && !failed {
                ProgressView()
            } else if failed && list == nil {
                VStack(spacing: 12) {
                    Text("無法讀取封鎖名單。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Button("重試") {
                        Task { await load() }
                    }
                    .buttonStyle(.bordered)
                }
            } else if list?.isEmpty == true {
                ContentUnavailableView {
                    Label("沒有封鎖的帳號", image: .person)
                }
            }
        }
        .navigationTitle("已封鎖的帳號")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await load() }
        .task { await load() }
    }

    private func load() async {
        failed = false
        if let fresh: [Blocked] = try? await session.fetch("GET", "/api/blocks") {
            list = fresh
        } else if list == nil {
            failed = true
        }
    }
}

struct ErrorAlert: ViewModifier {
    let sheet: Bool
    @Environment(Session.self) private var session

    func body(content: Content) -> some View {
        content
            .onAppear { if sheet { session.sheets += 1 } }
            .onDisappear { if sheet { session.sheets -= 1 } }
            .alert(session.error ?? "", isPresented: Binding(get: { session.error != nil && (sheet || session.sheets == 0) }, set: { if !$0 { session.error = nil } })) {
            }
            .alert("離開目前草稿？", isPresented: Binding(
                get: { session.pendingInterrupt != nil && (sheet || session.sheets == 0) },
                set: { if !$0 { session.pendingInterrupt = nil } }
            )) {
                Button("留下繼續編輯", role: .cancel) {
                    session.pendingInterrupt = nil
                }
                Button("放棄草稿並前往", role: .destructive) {
                    let action = session.pendingInterrupt
                    session.pendingInterrupt = nil
                    action?()
                }
            } message: {
                Text("你有尚未送出的內容，前往新頁面會放棄目前草稿。")
            }
    }
}

struct DraftTracker: ViewModifier {
    let active: Bool
    @Environment(Session.self) private var session
    @State private var id = UUID()

    func body(content: Content) -> some View {
        content
            .onAppear { session.setDraft(id, active: active) }
            .onChange(of: active) { _, now in session.setDraft(id, active: now) }
            .onDisappear { session.setDraft(id, active: false) }
    }
}

// 掛在該頁主捲動容器上的點擊收鍵盤手勢：不攔截按鈕與輸入框，也不影響系統彈窗或底部的 @ 候選列。
private struct KeyboardDismissTapper: UIViewRepresentable {
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        weak var host: UIView?
        lazy var tap: UITapGestureRecognizer = {
            let g = UITapGestureRecognizer(target: self, action: #selector(dismiss))
            g.cancelsTouchesInView = false
            g.delaysTouchesBegan = false
            g.delaysTouchesEnded = false
            g.delegate = self
            return g
        }()

        func attach(to view: UIView) {
            if host === view { return }
            detach()
            host = view
            view.addGestureRecognizer(tap)
        }

        func detach() {
            host?.removeGestureRecognizer(tap)
            host = nil
        }

        @objc private func dismiss() {
            host?.endEditing(true)
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
            guard let host, hasFirstResponder(in: host) else { return false }
            var current = touch.view
            while let v = current, v !== host {
                if v is UITextField || v is UITextView || v is UIControl {
                    return false
                }
                if (v is UICollectionViewCell || v is UITableViewCell), containsTextInput(v) {
                    return false
                }
                current = v.superview
            }
            return true
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            true
        }

        private func hasFirstResponder(in view: UIView) -> Bool {
            if view.isFirstResponder { return true }
            return view.subviews.contains(where: hasFirstResponder)
        }

        private func containsTextInput(_ view: UIView) -> Bool {
            if view is UITextField || view is UITextView { return true }
            return view.subviews.contains(where: containsTextInput)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        DispatchQueue.main.async {
            if let host = primaryScrollView(from: uiView) {
                context.coordinator.attach(to: host)
            }
        }
    }

    static func dismantleUIView(_ uiView: UIView, coordinator: Coordinator) {
        coordinator.detach()
    }

    private func primaryScrollView(from view: UIView) -> UIView? {
        var responder: UIResponder? = view.next
        var root: UIView?
        while let r = responder {
            if let vc = r as? UIViewController {
                root = vc.view
                break
            }
            responder = r.next
        }
        guard let root else { return nil }
        var queue = [root]
        while !queue.isEmpty {
            let current = queue.removeFirst()
            if let scroll = current as? UIScrollView, scroll is UICollectionView || scroll.bounds.height >= 120 {
                return scroll
            }
            queue.append(contentsOf: current.subviews)
        }
        return root
    }
}

extension View {
    func errorAlert(sheet: Bool = false) -> some View {
        modifier(ErrorAlert(sheet: sheet))
    }

    func trackDraft(_ active: Bool) -> some View {
        modifier(DraftTracker(active: active))
    }

    func dismissKeyboardOnTap() -> some View {
        background(KeyboardDismissTapper())
    }
}
