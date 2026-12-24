import SwiftUI
import UIKit
import UniformTypeIdentifiers
import AuthenticationServices

struct LoginView: View {
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @Environment(\.openURL) private var openURL
    @State private var sending = false

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Image(uiImage: UIImage(named: "wordmark") ?? UIImage())
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .foregroundStyle(Color.coral)
                    .frame(height: 44)
                    .accessibilityIgnoresInvertColors()
                    .accessibilityHidden(true)

                VStack(spacing: 14) {
                    Text("加入台灣人自己的社群")
                        .font(.title2.bold())
                        .foregroundStyle(Color.primary)
                        .accessibilityLabel("台社，加入台灣人自己的社群")
                        .accessibilityAddTraits(.isHeader)

                    VStack(spacing: 12) {
                        Text("用手機感應一次護照就能加入，一人一帳號，不用公開真實姓名。")
                        Text("台社不會儲存你的姓名、照片或證件號碼。")
                    }
                    .font(.callout)
                    .lineHeight(.multiple(factor: 1.5))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: 320)
                }
                .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 24)
            .padding(.vertical, 28)
        }
        .defaultScrollAnchor(.center, for: .alignment)
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                VStack(spacing: 10) {
                    Button {
                        session.path.append(.signup)
                    } label: {
                        Text("使用護照建立帳號")
                            .fontWeight(.semibold)
                            .foregroundStyle(sending ? .secondary : Color.onBrand)
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        Task {
                            sending = true
                            try? await session.loginWithPasskey(authorizationController)
                            sending = false
                        }
                    } label: {
                        if sending {
                            HStack(spacing: 6) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("登入中…")
                                    .foregroundStyle(.secondary)
                            }
                        } else {
                            Text("使用通行密鑰登入")
                                .fontWeight(.semibold)
                                .foregroundStyle(Color.brand)
                        }
                    }
                    .buttonStyle(.bordered)
                }
                .controlSize(.large)
                .buttonSizing(.flexible)
                .padding(.bottom, 6)

                Button {
                    session.path.append(.recoveryLogin)
                } label: {
                    Text("使用備用碼登入")
                        .font(.subheadline)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)

                Button {
                    openURL(session.site.appending(path: LegalDocument.verify.rawValue), prefersInApp: true)
                } label: {
                    HStack(spacing: 4) {
                        Text("為什麼用護照？")
                        Image(.arrowUpRight)
                            .accessibilityHidden(true)
                    }
                    .font(.subheadline)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            }
            .disabled(sending)
            .padding(.horizontal, 24)
            .padding(.top, 10)
            .padding(.bottom, 6)
            .background(Color.page, ignoresSafeAreaEdges: .bottom)
        }
        .background { Dawn() }
        .toolbarBackground(.hidden, for: .navigationBar)
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// 登入頁和註冊大門頁共用同一片底，推頁時顏色才不會跳。
struct Dawn: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack(alignment: .top) {
            Color.page
            // 沿用 App 圖示與官網同一片清晨雲彩，從螢幕最頂端淡入底色；深色模式壓低亮度確保白字清晰。
            Image(.dawn)
                .resizable()
                .scaledToFill()
                .frame(height: 290)
                .frame(maxWidth: .infinity)
                .clipped()
                .opacity(scheme == .dark ? 0.18 : 0.95)
                .mask {
                    LinearGradient(stops: [
                        .init(color: .black, location: 0),
                        .init(color: .black.opacity(0.6), location: 0.55),
                        .init(color: .clear, location: 1),
                    ], startPoint: .top, endPoint: .bottom)
                }
                .accessibilityHidden(true)
                .accessibilityIgnoresInvertColors()
        }
        .ignoresSafeArea()
    }
}

struct ReplaceAccountView: View {
    let ticket: String
    let muted: Bool
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @State private var reclaiming = false
    @State private var ticketExpired = false

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    GuideView(act: .key)
                        .frame(height: 148)
                    VStack(spacing: 4) {
                        Text("已驗證台灣人身分")
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(Color.verifiedInk)
                        Text("這組身分先前已建立過台社帳號")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color.primary)
                        Text("你使用效期更新的新換發護照通過驗證，請選擇接下來要怎麼處理原本的帳號。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineHeight(.multiple(factor: 1.45))
                            .padding(.top, 2)
                    }
                    .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .accessibilityElement(children: .combine)
            }
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())

            Section {
                Button {
                    Task {
                        reclaiming = true
                        do {
                            try await session.reclaimAccount(ticket: ticket, authorizationController)
                        } catch let err as APIError {
                            if err.status == 403 || err.code == "ticket_exhausted" {
                                ticketExpired = true
                            }
                        } catch {}
                        reclaiming = false
                    }
                } label: {
                    Text(reclaiming ? "接手中…" : "接手原本的帳號")
                        .fontWeight(.semibold)
                        .foregroundStyle(!reclaiming ? Color.onBrand : .secondary)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
                .disabled(reclaiming)
            } footer: {
                Text("保留原本的帳號、貼文與儲存，立即登出舊裝置並作廢所有舊的通行密鑰與備用碼，替這支手機重新建立通行密鑰與備用碼。")
            }

            Section {
                Button {
                    session.path.append(.createAccount(ticket, replaces: true))
                } label: {
                    Text("作廢舊帳號並建立新帳號")
                        .fontWeight(.semibold)
                        .foregroundStyle(!muted && !reclaiming ? Color.brand : .secondary)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
                .disabled(muted || reclaiming)
            } footer: {
                Text(muted
                     ? "原本的帳號目前處於禁言期間，暫時無法作廢改開新帳號，但可以直接接手原本的帳號。"
                     : "萬一先前的帳號遭舊護照副本搶先註冊，或你想徹底重來，可立即刪除並作廢原本的帳號，改建立一個全新的帳號。")
            }

            if ticketExpired {
                Section {
                    Button {
                        if let idx = session.path.lastIndex(of: .replaceAccount(ticket, muted: muted)) {
                            session.path.replaceSubrange(idx..., with: [.verifyPassport])
                        } else {
                            session.path.append(.verifyPassport)
                        }
                    } label: {
                        Text("護照驗證已逾時，重新驗證護照")
                            .fontWeight(.semibold)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .buttonSizing(.flexible)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            Section {
                Button {
                    session.returnToLogin()
                } label: {
                    Text("改用通行密鑰或備用碼登入")
                        .font(.footnote)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .listRowBackground(Color.clear)
                .disabled(reclaiming)
            }
        }
        .listSectionSpacing(16)
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("選擇處理方式")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct CreateAccountView: View {
    let ticket: String
    var replaces = false
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @State private var handle = ""
    @State private var displayName = ""
    @State private var sending = false
    @State private var handleTouched = false
    @State private var ticketExpired = false
    @FocusState private var focused: Field?

    private enum Field {
        case handle, displayName
    }

    // 驗證用小寫的副本，不改欄位裡的字：打字中改 binding 會掉字。
    private var name: String { handle.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedDisplayName: String { displayName.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var visibleHandleProblem: String? {
        // 剛打第 1、2 個字還在輸入中時不提前跳紅字，離開欄位或超出規定字元才提示。
        if name.count < 3 && focused == .handle && !handleTouched && name.allSatisfy(\.allowedInHandle) {
            nil
        } else {
            handleProblem(name)
        }
    }

    private var displayNameProblem: String? {
        if trimmedDisplayName.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return "顯示名稱不能換行。"
        } else if trimmedDisplayName.unicodeScalars.count > 20 {
            return "顯示名稱最多只能有 20 個字。"
        }
        return nil
    }

    private var valid: Bool { !name.isEmpty && handleProblem(name) == nil && displayNameProblem == nil }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    GuideView(act: .key)
                        .frame(height: 148)
                    VStack(spacing: 4) {
                        Text("已驗證台灣人身分")
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(Color.verifiedInk)
                        Text("設定你的帳號與顯示名稱")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color.primary)
                    }
                    .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .accessibilityElement(children: .combine)
            }
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())

            if replaces {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("將取代先前綁定的帳號", image: .alert)
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(Color.amberInk)
                        Text("這組身分先前已建立過台社帳號。完成建立新帳號後，原本的帳號與登入狀態會立即作廢並刪除，無法復原。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineHeight(.multiple(factor: 1.45))
                        Button {
                            session.returnToLogin()
                        } label: {
                            Text("改用通行密鑰或備用碼登入")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(Color.brand)
                                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                                .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }

            Section {
                HStack(spacing: 4) {
                    Text("@")
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    TextField("帳號", text: $handle, prompt: Text("abc_123"))
                        .textContentType(.username)
                        .keyboardType(.asciiCapable)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focused, equals: .handle)
                        .onSubmit { focused = .displayName }
                        .accessibilityLabel("帳號")
                }
            } header: {
                Text("帳號")
            } footer: {
                if let problem = visibleHandleProblem {
                    Text(problem).foregroundStyle(.red)
                } else {
                    Text("3 到 20 字元，限小寫英文、數字或底線，\(Text("建立後無法更改").bold().foregroundStyle(Color.primary))。")
                }
            }

            Section {
                TextField("顯示名稱", text: $displayName, prompt: Text("選填，隨時可改"))
                    .submitLabel(.done)
                    .focused($focused, equals: .displayName)
                    .onSubmit { focused = nil }
                    .accessibilityLabel("顯示名稱")
            } header: {
                Text("顯示名稱")
            } footer: {
                if let displayNameProblem {
                    Text(displayNameProblem).foregroundStyle(.red)
                }
            }

            if ticketExpired {
                Section {
                    Button {
                        if let idx = session.path.lastIndex(of: .createAccount(ticket, replaces: replaces)) {
                            session.path.replaceSubrange(idx..., with: [.verifyPassport])
                        } else {
                            session.path.append(.verifyPassport)
                        }
                    } label: {
                        Text("護照驗證已逾時，重新驗證護照")
                            .fontWeight(.semibold)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .buttonSizing(.flexible)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            Section {
                Button {
                    focused = nil
                    handleTouched = true
                    Task {
                        sending = true
                        do {
                            try await session.createAccount(ticket: ticket, handle: name, displayName: trimmedDisplayName, authorizationController)
                        } catch let err as APIError {
                            if err.status == 403 || err.code == "ticket_exhausted" {
                                ticketExpired = true
                            }
                        } catch {}
                        sending = false
                    }
                } label: {
                    Text(sending ? "建立中…" : (replaces ? "取代舊帳號並建立新帳號" : "建立帳號並設定通行密鑰"))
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
        }
        .listSectionSpacing(16)
        .contentMargins(.top, 6, for: .scrollContent)
        .scrollDismissesKeyboard(.interactively)
        .dismissKeyboardOnTap()
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .onChange(of: focused) { old, new in
            if old == .handle && new != .handle && !name.isEmpty {
                handleTouched = true
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            SignupProgress(step: 3)
                .background(Color.groupedPage)
        }
        .navigationTitle("建立你的帳號")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// 帳號格式跟伺服器同一條規則，改了要一起改。
extension Character {
    var allowedInHandle: Bool { isASCII && (isLowercase || isNumber || self == "_") }
}

func handleProblem(_ name: String) -> String? {
    let bad = name.filter { !$0.allowedInHandle }
    if name.isEmpty {
        return nil
    } else if name.contains(where: \.isWhitespace) {
        return "帳號不能包含空格。"
    } else if !bad.isEmpty {
        return "帳號不能包含「\(String(bad.prefix(5)))」，只能使用小寫英文字母、數字和底線。"
    } else if name.count < 3 {
        return "帳號至少需要 3 個字元，還差 \(3 - name.count) 個。"
    } else if name.count > 20 {
        return "帳號最多只能有 20 個字元。"
    } else {
        return nil
    }
}

enum LegalDocument: String, Identifiable {
    case about, guide, terms, privacy, rules, verify
    var id: String { rawValue }
}

struct RecoveryLoginView: View {
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @State private var handle = ""
    @State private var recovery = ""
    @State private var sending = false
    @FocusState private var focused: Field?

    private enum Field {
        case handle, recovery
    }

    var body: some View {
        let trimmedHandle = stripLeadingAt(handle)
        let trimmedRecovery = recovery.trimmingCharacters(in: .whitespacesAndNewlines)
        let canLogin = !trimmedHandle.isEmpty && !trimmedRecovery.isEmpty && !sending
        Form {
            // 欄位名寫在欄位旁邊，不當佔位字：打了字之後，讀螢幕的人也還知道這格是什麼。
            Section {
                HStack(spacing: 4) {
                    Text("@")
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    TextField("帳號", text: $handle, prompt: Text("abc_123"))
                        .textContentType(.username)
                        .keyboardType(.asciiCapable)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focused, equals: .handle)
                        .onSubmit { focused = .recovery }
                        .accessibilityLabel("帳號")
                }
            } header: {
                Text("帳號")
            }

            Section {
                TextField("備用碼", text: $recovery, prompt: Text("XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"))
                    .font(.body.monospaced())
                    .keyboardType(.asciiCapable)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .focused($focused, equals: .recovery)
                    .onSubmit { focused = nil }
                    .accessibilityLabel("備用碼")
            } header: {
                Text("備用碼")
            } footer: {
                Text("登入後會登出其他裝置，並重新產生一組新的備用碼。")
            }

            Section {
                // 送出後鎖住：連點的第二個請求會拿到 401，把剛登入的 session 清掉。
                Button {
                    focused = nil
                    Task {
                        sending = true
                        try? await session.login(trimmedHandle, trimmedRecovery, authorizationController)
                        sending = false
                    }
                } label: {
                    Text(sending ? "登入中…" : "使用備用碼登入")
                        .fontWeight(.semibold)
                        .foregroundStyle(canLogin ? Color.onBrand : .secondary)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
                .disabled(!canLogin)
            }

            Section {
                Button {
                    focused = nil
                    session.path.append(.verifyPassport)
                } label: {
                    Text("備用碼也遺失了？改用新換發護照取回")
                        .font(.footnote)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .listRowBackground(Color.clear)
            }
        }
        .listSectionSpacing(16)
        .scrollDismissesKeyboard(.interactively)
        .dismissKeyboardOnTap()
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .navigationTitle("使用備用碼登入")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct RecoveryView: View {
    let code: String
    @Environment(Session.self) private var session
    @Environment(\.authorizationController) private var authorizationController
    @State private var copied = false
    @State private var saved = false
    @State private var addingPasskey = false

    private var formattedCode: String {
        // 自己分兩行：讓系統換行會拆在一組中間，抄的人會抄錯。
        let groups = code.split(separator: "-")
        return groups.count == 6 ? "\(groups[..<3].joined(separator: "-"))\n\(groups[3...].joined(separator: "-"))" : code
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 8) {
                        GuideView(act: .keep)
                            .frame(height: 148)
                        if session.passkeyAdded {
                            VStack(spacing: 4) {
                                Text("這組備用碼只會顯示一次")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color.primary)
                                    .multilineTextAlignment(.center)
                                Text("遺失裝置時要用它取回帳號，請妥善保存。")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        } else {
                            VStack(spacing: 4) {
                                Text("這組備用碼只會顯示一次")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color.primary)
                                    .multilineTextAlignment(.center)
                                Text(session.passkeySetupError ?? "這支手機尚未建立通行密鑰，請先保存備用碼或再試一次。")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Button {
                                Task {
                                    addingPasskey = true
                                    if (try? await session.addPasskey(authorizationController, proof: ["recovery": code])) != nil {
                                        session.passkeyAdded = true
                                        session.passkeySetupError = nil
                                        await session.refresh()
                                    }
                                    addingPasskey = false
                                }
                            } label: {
                                Text(addingPasskey ? "設定中…" : "再試一次建立通行密鑰")
                                    .font(.subheadline.weight(.semibold))
                            }
                            .buttonStyle(.bordered)
                            .disabled(addingPasskey)
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())

                Section {
                    VStack(spacing: 14) {
                        Text(formattedCode)
                            .font(.title3.monospaced().weight(.semibold))
                            .multilineTextAlignment(.center)
                            .textSelection(.enabled)
                            .speechSpellsOutCharacters(true)
                        // 備用碼不跟著通用剪貼簿跑到別台，也不一直躺在剪貼簿裡。
                        Button {
                            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: code]],
                                                          options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(120)])
                            copied = true
                        } label: {
                            Label(copied ? "已拷貝（2 分鐘後自動清除）" : "拷貝備用碼", image: copied ? .tick : .copy)
                                .labelIconToTitleSpacing(6)
                                .font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.bordered)
                        .sensoryFeedback(.success, trigger: copied) { _, now in now }
                        .task(id: copied) {
                            if copied {
                                try? await Task.sleep(for: .seconds(2))
                                copied = false
                            }
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                Section {
                    Toggle("我已經存好這組備用碼", isOn: $saved)
                }
            }
            .listSectionSpacing(16)
            .contentMargins(.top, 6, for: .scrollContent)
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .safeAreaInset(edge: .top, spacing: 0) {
                if session.signingUp {
                    SignupProgress(step: 4)
                        .background(Color.groupedPage)
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                let canFinish = saved && !addingPasskey
                Button {
                    session.recovery = nil
                } label: {
                    Text(session.signingUp ? "完成並進入台社" : "完成")
                        .fontWeight(.semibold)
                        .foregroundStyle(canFinish ? Color.onBrand : .secondary)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .disabled(!canFinish)
                .padding(.horizontal, 20)
                .padding(.top, 10)
                .padding(.bottom, 12)
                .frame(maxWidth: .infinity)
                .background(Color.groupedPage, ignoresSafeAreaEdges: .bottom)
            }
            .navigationTitle("保存你的備用碼")
            .navigationBarTitleDisplayMode(.inline)
        }
        .errorAlert(sheet: true)
        .interactiveDismissDisabled()
    }
}
