import SwiftUI

// 建立帳號前的總覽與準備頁：由上到下以四步驟流程圖交代整體順序，資料處理細節則以按鈕連至官網。
struct SignupIntroView: View {
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL
    @ScaledMetric(relativeTo: .subheadline) private var badge = 28.0

    private static let steps: [(title: String, detail: String)] = [
        ("輸入護照資料", "填寫護照號碼、出生日期與效期，不用拍照。"),
        ("感應護照晶片", "把護照貼在手機背面，保持不動。"),
        ("設定帳號與通行密鑰", "取一個 @帳號，日後直接用手機解鎖登入。"),
        ("保存備用碼", "換機或遺失裝置時，用來取回帳號。"),
    ]

    private var verifyPrivacyURL: URL {
        var comps = URLComponents(url: session.site.appending(path: "verify"), resolvingAgainstBaseURL: true)
        comps?.fragment = "privacy"
        return comps?.url ?? session.site.appending(path: "verify")
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VStack(spacing: 6) {
                    Text("使用護照建立帳號")
                        .font(.title.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text("請先準備有效的中華民國護照（須年滿 13 歲）")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    GuideView(act: .ready)
                        .frame(height: 196)
                        .padding(.horizontal, -24)
                }
                .multilineTextAlignment(.center)
                .padding(.top, 4)

                VStack(spacing: 4) {
                    ForEach(Self.steps.indices, id: \.self) { index in
                        let step = Self.steps[index]
                        HStack(alignment: .top, spacing: 16) {
                            VStack(spacing: 4) {
                                Text("\(index + 1)")
                                    .font(.subheadline.bold())
                                    .foregroundStyle(Color.primary)
                                    .frame(width: badge, height: badge)
                                    .background { Circle().fill(Color(UIColor.secondarySystemFill)) }
                                if index < Self.steps.count - 1 {
                                    Capsule()
                                        .fill(Color(UIColor.separator))
                                        .frame(width: 1.5)
                                }
                            }
                            VStack(alignment: .leading, spacing: 3) {
                                Text(step.title)
                                    .font(.body.weight(.semibold))
                                    .foregroundStyle(Color.primary)
                                Text(step.detail)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.top, 3)
                            .padding(.bottom, 14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        // 高度由文字決定，左邊的細線才會剛好拉到下一步。
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("第 \(index + 1) 步，\(step.title)。\(step.detail)")
                    }
                }
            }
            .padding(.horizontal, 24)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background { Dawn() }
        .toolbarBackground(.hidden, for: .navigationBar)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 4) {
                Button {
                    session.path.append(.verifyPassport)
                } label: {
                    Text("我準備好護照了")
                        .fontWeight(.semibold)
                        .foregroundStyle(Color.onBrand)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)

                Button {
                    openURL(verifyPrivacyURL, prefersInApp: true)
                } label: {
                    HStack(spacing: 4) {
                        Text("護照資料怎麼驗證與處理")
                        Image(.arrowUpRight)
                            .accessibilityHidden(true)
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 24)
            .padding(.top, 10)
            .padding(.bottom, 6)
            .frame(maxWidth: .infinity)
            .background(Color.page, ignoresSafeAreaEdges: .bottom)
        }
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// 步驟 1 / 4：先輸入護照資料頁三項資訊解開晶片鎖，動畫只演翻開的護照，不出現手機，避免未填表就拿護照貼手機。
struct VerifyView: View {
    @Environment(Session.self) private var session
    @State private var passport = Passport()
    @State private var picking: Passport.Field?
    @FocusState private var numberFocused: Bool

    var body: some View {
        let canContinue = passport.isComplete
        Form {
            Section {
                VStack(spacing: 8) {
                    GuideView(act: .read(looking: numberFocused ? .number : picking, filled: passport.filled))
                        .frame(height: 212)
                    Text("輸入這三項資訊，解開護照晶片鎖")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.primary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
            }
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())

            Section {
                PassportFields(passport: $passport, picking: $picking, numberFocused: $numberFocused)
            } footer: {
                if let problem = passport.numberProblem {
                    Text(problem).foregroundStyle(.red)
                } else if let problem = passport.ageProblem {
                    Text(problem).foregroundStyle(.red)
                } else if passport.isMinor {
                    Text("未滿 18 歲須於下一步由法定代理人閱讀並同意服務條款與隱私政策。")
                }
            }

            Section {
                Button {
                    numberFocused = false
                    session.path.append(.scanPassport(passport))
                } label: {
                    Text("下一步：感應護照")
                        .fontWeight(.semibold)
                        .foregroundStyle(canContinue ? Color.onBrand : .secondary)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
                .disabled(!canContinue)
            }
        }
        .listSectionSpacing(16)
        .contentMargins(.top, 6, for: .scrollContent)
        .scrollDismissesKeyboard(.interactively)
        .dismissKeyboardOnTap()
        .scrollContentBackground(.hidden)
        .background(Color.groupedPage)
        .safeAreaInset(edge: .top, spacing: 0) {
            SignupProgress(step: 1)
                .background(Color.groupedPage)
        }
        .navigationTitle("解開護照晶片鎖")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// 步驟 2 / 4：先確認同意服務條款與隱私政策再感應晶片，確保個資法告知與同意嚴格早於護照資料傳輸。
struct ScanPassportView: View {
    let passport: Passport
    @Environment(Session.self) private var session
    @State private var step = Step.form
    @State private var agreed = false
    @State private var guardianAgreed = false

    var body: some View {
        let reading = step == .reading
        let canScan = agreed && (!passport.isMinor || guardianAgreed) && !reading
        ScrollView {
            VStack(spacing: 4) {
                GuideView(act: .sense)
                    .frame(height: 330)
                    .padding(.horizontal, -20)

                Text("按下按鈕後，把護照封底貼在手機背面上方。")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)

                Text("若感應不到，請先取下厚殼或磁吸卡夾。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)

                if case .done(let verdict) = step {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(verdict.sentence)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.red)
                            .lineHeight(.multiple(factor: 1.45))
                            .fixedSize(horizontal: false, vertical: true)
                        if verdict == .taken {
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
                        } else if verdict == .unreadable || verdict == .expired || verdict == .revoked {
                            Button {
                                if !session.path.isEmpty {
                                    session.path.removeLast()
                                }
                            } label: {
                                Text("返回修改護照資訊")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(Color.brand)
                                    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                                    .contentShape(.rect)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(Color.red.opacity(0.08), in: .rect(cornerRadius: 14))
                    .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Color.red.opacity(0.24), lineWidth: 1))
                    .padding(.top, 14)
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 16)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background(Color.groupedPage.ignoresSafeArea())
        .safeAreaInset(edge: .top, spacing: 0) {
            SignupProgress(step: 2)
                .background(Color.groupedPage)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 4) {
                VStack(spacing: 4) {
                    Toggle(isOn: $agreed) { Text(agreement) }
                        .frame(minHeight: 44)
                    if passport.isMinor {
                        Toggle("我的法定代理人已閱讀並同意上述條款與政策", isOn: $guardianAgreed)
                            .frame(minHeight: 44)
                    }
                }
                .font(.subheadline)
                .padding(.bottom, 6)
                .environment(\.openURL, OpenURLAction { .systemAction($0, prefersInApp: true) })

                Button {
                    guard let birth = passport.birth, let expiry = passport.expiry else { return }
                    Task {
                        step = .reading
                        let verdict = await session.verifyPassport(
                            number: passport.cleanedNumber,
                            birth: birth,
                            expiry: expiry,
                            guardianConsent: passport.isMinor && guardianAgreed
                        )
                        if case .verified(let ticket, let replaces, let muted) = verdict {
                            step = .form
                            let next: Route = replaces ? .replaceAccount(ticket, muted: muted) : .createAccount(ticket)
                            if let idx = session.path.lastIndex(of: .verifyPassport) {
                                session.path.replaceSubrange(idx..., with: [next])
                            } else {
                                session.path.append(next)
                            }
                        } else {
                            step = verdict == .cancelled ? .form : .done(verdict)
                        }
                    }
                } label: {
                    Text(reading ? "讀取中…" : "開始感應護照")
                        .fontWeight(.semibold)
                        .foregroundStyle(canScan ? Color.onBrand : .secondary)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .disabled(!canScan)
            }
            .padding(.horizontal, 20)
            .padding(.top, 4)
            .padding(.bottom, 12)
            .frame(maxWidth: .infinity)
            .background(Color.groupedPage, ignoresSafeAreaEdges: .bottom)
        }
        .navigationTitle("感應護照晶片")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var agreement: AttributedString {
        var text = AttributedString("我同意服務條款與隱私政策")
        for (name, page) in [("服務條款", LegalDocument.terms), ("隱私政策", LegalDocument.privacy)] {
            if let range = text.range(of: name) {
                text[range].link = session.site.appending(path: page.rawValue)
                text[range].foregroundColor = Color.skyInk
            }
        }
        return text
    }
}

// 註冊流程頂部的四段進度條，讓使用者每一頁都清楚自己走到哪裡。
struct SignupProgress: View {
    let step: Int

    var body: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                ForEach(1...4, id: \.self) { index in
                    Capsule()
                        .fill(index <= step ? Color.brand : Color.brand.opacity(0.14))
                        .frame(height: 4)
                }
            }
            Text("步驟 \(step) / 4")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .fixedSize()
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 8)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("第 \(step) 步，共 4 步")
    }
}

// 驗證頁走到哪一步。
enum Step: Equatable {
    case form, reading
    case done(Verdict)
}

// 三項資料是晶片的鑰匙，照護照資料頁上的填；日期未選前為空，避免漏改就去感應。
struct Passport: Equatable, Hashable {
    enum Field: Identifiable {
        case number, birth, expiry

        var id: Self { self }
        var label: String {
            switch self {
            case .number: "護照號碼"
            case .birth: "出生日期"
            case .expiry: "效期截止日期"
            }
        }
    }

    static let taipeiCalendar: Calendar = {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "Asia/Taipei") ?? .current
        return cal
    }()

    var number = ""
    var birth: Date?
    var expiry: Date?

    var cleanedNumber: String {
        number.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
    }

    var numberProblem: String? {
        guard !cleanedNumber.isEmpty else { return nil }
        if !cleanedNumber.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) {
            return "護照號碼只能包含英文字母與數字。"
        }
        if cleanedNumber.count > 9 {
            return "護照號碼最多 9 碼，請確認資料頁右上角號碼。"
        }
        return nil
    }

    private func isUnderAge(_ years: Int) -> Bool {
        guard let birth else { return false }
        let cal = Self.taipeiCalendar
        let birthDay = cal.startOfDay(for: birth)
        let today = cal.startOfDay(for: .now)
        guard let threshold = cal.date(byAdding: .year, value: years, to: birthDay) else { return false }
        return threshold > today
    }

    var isUnder13: Bool { isUnderAge(13) }
    var isMinor: Bool { !isUnder13 && isUnderAge(18) }
    var ageProblem: String? { isUnder13 ? "未滿 13 歲無法建立台社帳號。" : nil }

    var filled: Set<Field> {
        var fields: Set<Field> = []
        if cleanedNumber.count >= 6 && numberProblem == nil { fields.insert(.number) }
        if birth != nil { fields.insert(.birth) }
        if expiry != nil { fields.insert(.expiry) }
        return fields
    }

    var isComplete: Bool { filled.count == 3 && !isUnder13 }
}

struct PassportFields: View {
    @Environment(Session.self) private var session
    @Binding var passport: Passport
    @Binding var picking: Passport.Field?
    var numberFocused: FocusState<Bool>.Binding
    private static let taiwanLocale = Locale(identifier: "zh_Hant_TW")
    private static let gregorian = Passport.taipeiCalendar
    private static let defaultBirth = gregorian.date(from: DateComponents(year: 1995, month: 1, day: 1)) ?? .now
    private static let defaultExpiry = gregorian.date(byAdding: .year, value: 5, to: .now) ?? .now
    private static let earliestBirth = gregorian.date(from: DateComponents(year: 1900, month: 1, day: 1)) ?? .distantPast
    private static let latestExpiry = gregorian.date(from: DateComponents(year: 2060, month: 12, day: 31)) ?? .distantFuture
    private static let dateLabel: DateFormatter = {
        let f = DateFormatter()
        f.calendar = gregorian
        f.timeZone = gregorian.timeZone
        f.locale = taiwanLocale
        f.dateStyle = .long
        f.timeStyle = .none
        return f
    }()

    var body: some View {
        LabeledContent(Passport.Field.number.label) {
            TextField(Passport.Field.number.label, text: $passport.number, prompt: Text("資料頁右上角 9 碼"))
                .keyboardType(.asciiCapableNumberPad)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .submitLabel(passport.birth == nil ? .next : .done)
                .multilineTextAlignment(.trailing)
                .focused(numberFocused)
                .onSubmit {
                    if passport.birth == nil {
                        openPicker(.birth)
                    } else {
                        numberFocused.wrappedValue = false
                    }
                }
        }
        dateRow(.birth, date: passport.birth)
        dateRow(.expiry, date: passport.expiry)
            .sheet(item: $picking) { field in
                DatePickerSheet(
                    title: "選擇\(field.label)",
                    initial: field == .birth ? (passport.birth ?? Self.defaultBirth) : (passport.expiry ?? Self.defaultExpiry),
                    range: field == .birth
                        ? Self.earliestBirth ... .now
                        : Self.gregorian.startOfDay(for: .now) ... Self.latestExpiry
                ) { chosen in
                    if field == .birth {
                        passport.birth = chosen
                        // 接著選下一個還空著的日期，不用再點一次。
                        picking = passport.expiry == nil ? .expiry : nil
                    } else {
                        passport.expiry = chosen
                        picking = nil
                    }
                }
                .presentationDetents([.height(300)])
                .presentationDragIndicator(.visible)
                .onAppear { session.sheets += 1 }
                .onDisappear { session.sheets -= 1 }
            }
    }

    private func dateRow(_ field: Passport.Field, date: Date?) -> some View {
        Button {
            openPicker(field)
        } label: {
            LabeledContent {
                Text(date.map { Self.dateLabel.string(from: $0) } ?? "請選擇")
                    .foregroundStyle(picking == field ? Color.accentColor : (date == nil ? Color.secondary : Color.primary))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Color(UIColor.tertiarySystemFill), in: .capsule)
            } label: {
                Text(field.label)
                    .foregroundStyle(Color.primary)
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }

    // 鍵盤開著時先收鍵盤再開表單，避免動畫打架。
    private func openPicker(_ field: Passport.Field) {
        if numberFocused.wrappedValue {
            numberFocused.wrappedValue = false
            Task {
                try? await Task.sleep(for: .milliseconds(180))
                picking = field
            }
        } else {
            picking = field
        }
    }
}

private struct DatePickerSheet: View {
    let title: String
    let range: ClosedRange<Date>
    let commit: (Date) -> Void
    @State private var draft: Date

    init(title: String, initial: Date, range: ClosedRange<Date>, commit: @escaping (Date) -> Void) {
        self.title = title
        self.range = range
        self.commit = commit
        _draft = State(initialValue: min(max(initial, range.lowerBound), range.upperBound))
    }

    var body: some View {
        NavigationStack {
            // 生日常要往回跳幾十年，年月日三個滾輪比月曆少切換一層。
            DatePicker("", selection: $draft, in: range, displayedComponents: .date)
                .datePickerStyle(.wheel)
                .labelsHidden()
                .environment(\.locale, Locale(identifier: "zh_Hant_TW"))
                .environment(\.calendar, Calendar(identifier: .gregorian))
                .environment(\.timeZone, TimeZone(identifier: "Asia/Taipei") ?? .current)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        GlassConfirmButton(title: "完成", ready: true, sending: false) {
                            commit(draft)
                        }
                    }
                }
        }
    }
}

// 失敗的字跟伺服器回的同一句（server/main.go 的 verifyPassport），改了要一起改。
extension Verdict {
    var title: String {
        switch self {
        case .verified: "已驗證台灣人身分"
        case .taken: "這本護照已經驗證過其他帳號"
        case .expired: "這本護照已經過期"
        case .revoked: "這本護照已註銷"
        case .unsupported: "這台裝置不支援讀取護照晶片"
        case .unreadable: "無法讀取晶片"
        case .cancelled: ""
        case .limited: "這個網路每小時的驗證次數已達上限"
        case .failed(let message):
            (message.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix("。") || message.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix("."))
                ? String(message.trimmingCharacters(in: .whitespacesAndNewlines).dropLast())
                : message.trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    var detail: String? {
        switch self {
        case .verified: "台社不會儲存你的姓名、照片或證件號碼。"
        case .expired: "請使用仍在效期內的護照。"
        case .revoked: "請使用有效的新護照。"
        case .unsupported: "請改用支援 NFC 的 iPhone 完成驗證。"
        case .unreadable: "請確認三項資料和護照資料頁上的相同，再把護照封底貼緊手機背面上方，重新試一次。"
        case .limited: "請稍後再試。"
        case .taken, .cancelled, .failed: nil
        }
    }

    // 寫在欄位底下的一段。
    var sentence: String {
        [title + "。", detail].compactMap(\.self).joined()
    }
}
