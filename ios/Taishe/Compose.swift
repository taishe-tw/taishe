import SwiftUI
import UIKit
import PhotosUI
import UniformTypeIdentifiers

extension Session {
    func publish(board: Int, title: String, text: String, photos: [String]) async -> Post? {
        guard let post: Post = try? await fetch("POST", "/api/forum/posts", [
            "board_id": board,
            "title": title,
            "text": text,
            "photos": photos,
        ]) else { return nil }
        posts[post.id] = post
        lists[Feed.board(board, sort: .latest, window: .day)]?.ids.insert(post.id, at: 0)
        // 清掉已快取的熱門與其他排序清單，讓新發文切回熱門頁立刻看得到。
        for key in lists.keys where key.hasPrefix("/api/forum/hot") || (key.hasPrefix("/api/forum/boards/\(board)/") && !key.contains("sort=latest")) {
            lists.removeValue(forKey: key)
        }
        if let me = account?.handle {
            lists[Feed.userPosts(me)]?.ids.insert(post.id, at: 0)
        }
        Task { await promptPushAfterWriting() }
        return post
    }

    func editPost(_ id: Int, title: String, text: String, photos: [String]) async -> Post? {
        let existingReply = posts[id]?.authorReply
        guard var fresh: Post = try? await fetch("PATCH", "/api/forum/posts/\(id)", [
            "title": title,
            "text": text,
            "photos": photos,
        ]) else { return nil }
        if fresh.authorReply == nil {
            fresh.authorReply = existingReply
        }
        posts[id] = fresh
        return fresh
    }

    func fetchMentions(_ query: String, postId: Int? = nil) async -> [MentionCandidate] {
        if query.isEmpty && (postId ?? 0) <= 0 { return [] }
        var comps = URLComponents()
        comps.path = "/api/mentions"
        var items = [URLQueryItem(name: "q", value: query)]
        if let postId, postId > 0 {
            items.append(URLQueryItem(name: "post_id", value: String(postId)))
        }
        comps.queryItems = items
        guard let path = comps.string else { return [] }
        return (try? await fetchQuiet("GET", path)) ?? []
    }
}

struct MediaScanConsentModifier: ViewModifier {
    @Binding var isPresented: Bool
    var confirmTitle = "同意並選擇圖片"
    let onAgree: () -> Void
    @AppStorage("mediaScanConsent") private var agreed = false

    func body(content: Content) -> some View {
        content.alert("圖片安全掃描說明", isPresented: $isPresented) {
            Button("不同意", role: .cancel) {}
            Button(confirmTitle) {
                agreed = true
                onAgree()
            }
        } message: {
            Text("為防範色情、裸露與血腥暴力，上傳的圖片與大頭貼會即時送往日本東京 AWS Rekognition 掃描。依 AWS 文件，即時掃描不保存圖片，台社也已設定不授權訓練模型。")
        }
    }
}

extension View {
    func mediaScanConsent(isPresented: Binding<Bool>, confirmTitle: String = "同意並選擇圖片", onAgree: @escaping () -> Void) -> some View {
        modifier(MediaScanConsentModifier(isPresented: isPresented, confirmTitle: confirmTitle, onAgree: onAgree))
    }
}

private func mentionCursor(in text: String, selection: TextSelection?) -> String.Index? {
    guard let selection else { return text.endIndex }
    switch selection.indices {
    case .selection(let range):
        guard range.lowerBound == range.upperBound else { return nil }
        let idx = range.lowerBound
        guard idx >= text.startIndex && idx <= text.endIndex else { return text.endIndex }
        return idx == text.endIndex ? text.endIndex : (idx.samePosition(in: text) ?? text.endIndex)
    case .multiSelection:
        return nil
    @unknown default:
        return text.endIndex
    }
}

private func insertCursor(in text: String, selection: TextSelection?) -> String.Index {
    guard let selection else { return text.endIndex }
    switch selection.indices {
    case .selection(let range):
        let idx = range.upperBound
        guard idx >= text.startIndex && idx <= text.endIndex else { return text.endIndex }
        return idx == text.endIndex ? text.endIndex : (idx.samePosition(in: text) ?? text.endIndex)
    case .multiSelection:
        return text.endIndex
    @unknown default:
        return text.endIndex
    }
}

private let mentionStopChars = Set("，。！？、；：（）「」『』,.!?;:()")

// 支援中文緊接 @（如「謝謝@小美」）、游標中段插入與只打 @ 展開清單，只在 @ 前緊貼英數底線時略過（避免誤判 email）。
private func activeMentionRange(in text: String, selection: TextSelection?) -> Range<String.Index>? {
    guard let cursor = mentionCursor(in: text, selection: selection) else { return nil }
    let prefix = text[..<cursor]
    guard let at = prefix.lastIndex(of: "@") else { return nil }
    if at > text.startIndex {
        let prev = text[text.index(before: at)]
        if prev.isASCII && (prev.isLetter || prev.isNumber || prev == "_") {
            return nil
        }
    }
    let afterAt = text.index(after: at)
    let query = text[afterAt..<cursor]
    guard query.unicodeScalars.count <= 20 else { return nil }
    guard !query.contains(where: { $0.isWhitespace || $0 == "@" || mentionStopChars.contains($0) }) else { return nil }
    return at..<cursor
}

private func activeMentionToken(in text: String, selection: TextSelection?) -> String? {
    guard let range = activeMentionRange(in: text, selection: selection) else { return nil }
    return String(text[text.index(after: range.lowerBound)..<range.upperBound])
}

func insertMentionTrigger(text: inout String, selection: inout TextSelection?) {
    if activeMentionRange(in: text, selection: selection) != nil { return }
    let cursor = insertCursor(in: text, selection: selection)
    let needsSpace: Bool
    if cursor > text.startIndex {
        let prev = text[text.index(before: cursor)]
        needsSpace = prev.isASCII && (prev.isLetter || prev.isNumber || prev == "_")
    } else {
        needsSpace = false
    }
    let inserted = needsSpace ? " @" : "@"
    let offset = text.distance(from: text.startIndex, to: cursor)
    text.insert(contentsOf: inserted, at: cursor)
    let nextCursor = text.index(text.startIndex, offsetBy: offset + inserted.count)
    selection = TextSelection(insertionPoint: nextCursor)
}

private func applyMention(_ handle: String, text: inout String, selection: inout TextSelection?) {
    guard let range = activeMentionRange(in: text, selection: selection) else { return }
    // 游標停在既有英文帳號中間時，一併取代緊接在後的帳號字元，避免留下殘字。
    var replaceEnd = range.upperBound
    while replaceEnd < text.endIndex {
        let ch = text[replaceEnd]
        if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "_") {
            replaceEnd = text.index(after: replaceEnd)
        } else {
            break
        }
    }
    let hasTrailingSpace = replaceEnd < text.endIndex && text[replaceEnd] == " "
    let replacement = hasTrailingSpace ? "@\(handle)" : "@\(handle) "
    let startOffset = text.distance(from: text.startIndex, to: range.lowerBound)
    text.replaceSubrange(range.lowerBound..<replaceEnd, with: replacement)
    let advance = replacement.count + (hasTrailingSpace ? 1 : 0)
    let nextCursor = text.index(text.startIndex, offsetBy: min(startOffset + advance, text.count))
    selection = TextSelection(insertionPoint: nextCursor)
}

struct MentionBar: View {
    @Binding var text: String
    @Binding var selection: TextSelection?
    var postId: Int? = nil
    var active: Bool = true
    @Environment(Session.self) private var session
    @State private var candidates: [MentionCandidate] = []
    @State private var loading = false
    @State private var settled = false

    private var token: String? {
        active ? activeMentionToken(in: text, selection: selection) : nil
    }

    private var taskKey: String? {
        token.map { "\(postId ?? 0)|\($0)" }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let token, !candidates.isEmpty || (token.isEmpty && (loading || settled)) {
                VStack(spacing: 0) {
                    if !candidates.isEmpty {
                        if token.isEmpty {
                            Text("這串討論的成員")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 16)
                                .padding(.top, 8)
                                .padding(.bottom, 4)
                        }
                        if candidates.count <= 4 {
                            candidateList
                        } else {
                            ScrollView {
                                candidateList
                            }
                            .scrollDismissesKeyboard(.never)
                            .frame(height: 216)
                        }
                    } else if loading {
                        HStack(spacing: 8) {
                            ProgressView()
                                .controlSize(.small)
                            Text("搜尋帳號中…")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 44)
                    } else if settled {
                        HStack(spacing: 8) {
                            Image(.at)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            Text("輸入帳號或顯示名稱搜尋")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 44)
                    }
                }
                .background(.bar)
                .overlay(alignment: .top) { Divider() }
            }
        }
        .task(id: taskKey) {
            guard let token else {
                candidates = []
                loading = false
                settled = false
                return
            }
            if token.isEmpty && (postId ?? 0) <= 0 {
                candidates = []
                loading = false
                settled = true
                return
            }
            loading = true
            settled = false
            if !token.isEmpty {
                try? await Task.sleep(for: .milliseconds(200))
                guard !Task.isCancelled else { return }
            }
            let hits = await session.fetchMentions(token, postId: postId)
            guard !Task.isCancelled else { return }
            candidates = hits
            loading = false
            settled = true
        }
    }

    private var candidateList: some View {
        VStack(spacing: 0) {
            ForEach(Array(candidates.enumerated()), id: \.element.id) { idx, item in
                Button {
                    applyMention(item.handle, text: &text, selection: &selection)
                    candidates = []
                } label: {
                    HStack(spacing: 10) {
                        Avatar(name: item.avatar, size: 32)
                        VStack(alignment: .leading, spacing: 1) {
                            if !item.displayName.isEmpty {
                                Text(item.displayName)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color.ink)
                                    .lineLimit(1)
                                Text("@\(item.handle)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            } else {
                                Text("@\(item.handle)")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color.ink)
                                    .lineLimit(1)
                            }
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 48)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                if idx + 1 < candidates.count {
                    Divider()
                        .padding(.leading, 58)
                }
            }
        }
    }
}

struct ComposeHeader: View {
    let prefix: String
    let boardId: Int
    @Environment(Session.self) private var session

    var body: some View {
        let name = session.boards.first { $0.id == boardId }?.name ?? ""
        HStack(spacing: 5) {
            Text(prefix)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
                .fixedSize()
            if !name.isEmpty {
                Image(.chevronRight)
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
                Logo(board: boardId, size: 20)
                Text(name)
                    .font(.headline)
                    .foregroundStyle(Color.ink)
                    .lineLimit(1)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(name.isEmpty ? prefix : "\(prefix)，發布到\(name)")
    }
}

struct ComposePhotoStrip: View {
    @Binding var photos: [Photo]
    let uploading: Bool
    @Namespace private var zoom
    @State private var viewing = false
    @State private var current = ""

    var body: some View {
        if !photos.isEmpty || uploading {
            ScrollView(.horizontal) {
                HStack(spacing: 10) {
                    ForEach(Array(photos.enumerated()), id: \.element.id) { idx, ph in
                        ZStack(alignment: .topTrailing) {
                            Button {
                                current = ph.id
                                viewing = true
                            } label: {
                                RemotePhoto(name: ph.name, width: 104, height: 104)
                                    .clipShape(.rect(cornerRadius: 10))
                                    .overlay {
                                        RoundedRectangle(cornerRadius: 10)
                                            .strokeBorder(Color.photoBorder, lineWidth: 0.5)
                                    }
                                    .contentShape(.rect)
                            }
                            .buttonStyle(.plain)
                            .matchedTransitionSource(id: ph.id, in: zoom)
                            .accessibilityAddTraits(.isImage)
                            .accessibilityLabel("第 \(idx + 1) 張圖片，點一下預覽")
                            Button {
                                photos.removeAll { $0.name == ph.name }
                            } label: {
                                Image(.closeCircle)
                                    .font(.title3)
                                    .foregroundStyle(Color.black.opacity(0.75))
                                    .background(.white.opacity(0.95), in: .circle)
                                    .frame(width: 40, height: 40, alignment: .topTrailing)
                                    .padding(4)
                                    .contentShape(.rect)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("移除第 \(idx + 1) 張圖片")
                        }
                    }
                    if uploading {
                        RoundedRectangle(cornerRadius: 10)
                            .fill(Color(UIColor.secondarySystemBackground))
                            .frame(width: 104, height: 104)
                            .overlay { ProgressView() }
                            .accessibilityLabel("圖片上傳檢查中")
                    }
                }
            }
            .scrollIndicators(.hidden)
            .scrollClipDisabled()
            .fullScreenCover(isPresented: $viewing) {
                PhotoLightbox(photos: photos, current: $current)
                    .navigationTransition(.zoom(sourceID: current, in: zoom))
            }
        }
    }
}

struct GlassConfirmButton: View {
    let title: String
    let ready: Bool
    let sending: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            if sending {
                ProgressView()
            } else {
                Text(title)
                    .fontWeight(.semibold)
                    .foregroundStyle(ready ? Color.onBrand : .secondary)
            }
        }
        .buttonStyle(.glassProminent)
        .disabled(!ready)
    }
}

struct ComposePasteBatch: Equatable {
    let id = UUID()
    let providers: [NSItemProvider]

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.id == rhs.id }
}

// 讓輸入框（UITextView / UITextField）原生「貼上」選單與 ⌘V 也接受圖片，避免跳出剪貼簿權限提示。
private struct ImagePasteBridge: UIViewRepresentable {
    let onPaste: ([NSItemProvider]) -> Void

    final class Coordinator: NSObject, UITextPasteDelegate {
        var onPaste: ([NSItemProvider]) -> Void
        private let attached = NSHashTable<UIView>.weakObjects()
        private let originals = NSMapTable<UIView, AnyObject>.weakToWeakObjects()
        private let originalEditAttrs = NSMapTable<UITextView, NSNumber>.weakToStrongObjects()
        private var pending: [NSItemProvider] = []
        private var scheduled = false

        private static let acceptedTypes: [String] = {
            let config = UIPasteConfiguration(forAccepting: NSString.self)
            config.addTypeIdentifiers(forAccepting: UIImage.self)
            config.addAcceptableTypeIdentifiers([UTType.url.identifier, UTType.image.identifier])
            return config.acceptableTypeIdentifiers
        }()

        init(onPaste: @escaping ([NSItemProvider]) -> Void) {
            self.onPaste = onPaste
        }

        func attach(to control: UIView & UITextPasteConfigurationSupporting) {
            if !attached.contains(control) {
                attached.add(control)
                if let existing = control.pasteDelegate, existing !== self {
                    originals.setObject(existing, forKey: control)
                }
                if let tv = control as? UITextView {
                    originalEditAttrs.setObject(NSNumber(value: tv.allowsEditingTextAttributes), forKey: tv)
                }
            }
            // UITextView 在 allowsEditingTextAttributes 為 false 時不會在原生選單開放貼上圖片；
            // 開啟後由 pasteDelegate 攔截圖片轉成附圖，文字則一律以純文字寫入。
            if let tv = control as? UITextView, !tv.allowsEditingTextAttributes {
                tv.allowsEditingTextAttributes = true
            }
            if control.pasteConfiguration?.acceptableTypeIdentifiers != Self.acceptedTypes {
                control.pasteConfiguration = UIPasteConfiguration(acceptableTypeIdentifiers: Self.acceptedTypes)
            }
            if control.pasteDelegate !== self {
                control.pasteDelegate = self
            }
        }

        func detach() {
            for view in attached.allObjects {
                if let control = view as? (UIView & UITextPasteConfigurationSupporting), control.pasteDelegate === self {
                    control.pasteDelegate = originals.object(forKey: view) as? UITextPasteDelegate
                    control.pasteConfiguration = nil
                }
                if let tv = view as? UITextView, let was = originalEditAttrs.object(forKey: tv) {
                    tv.allowsEditingTextAttributes = was.boolValue
                }
            }
            attached.removeAllObjects()
            originals.removeAllObjects()
            originalEditAttrs.removeAllObjects()
        }

        func textPasteConfigurationSupporting(
            _ textPasteConfigurationSupporting: any UITextPasteConfigurationSupporting,
            transform item: any UITextPasteItem
        ) {
            if item.itemProvider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
                item.setNoResult()
                pending.append(item.itemProvider)
                if !scheduled {
                    scheduled = true
                    DispatchQueue.main.async { [weak self] in
                        guard let self else { return }
                        self.scheduled = false
                        let batch = self.pending
                        self.pending = []
                        if !batch.isEmpty {
                            self.onPaste(batch)
                        }
                    }
                }
            } else if item.itemProvider.canLoadObject(ofClass: NSString.self) {
                item.itemProvider.loadObject(ofClass: NSString.self) { object, _ in
                    if let text = object as? String {
                        item.setResult(string: text)
                    } else {
                        item.setDefaultResult()
                    }
                }
            } else {
                item.setDefaultResult()
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(onPaste: onPaste) }

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.onPaste = onPaste
        DispatchQueue.main.async {
            attachAll(from: uiView, coordinator: context.coordinator)
        }
    }

    static func dismantleUIView(_ uiView: UIView, coordinator: Coordinator) {
        coordinator.detach()
    }

    private func attachAll(from view: UIView, coordinator: Coordinator) {
        var responder: UIResponder? = view.next
        var root: UIView?
        while let r = responder {
            if let vc = r as? UIViewController {
                root = vc.view
                break
            }
            responder = r.next
        }
        guard let root else { return }
        var queue = [root]
        while !queue.isEmpty {
            let current = queue.removeFirst()
            if let tv = current as? UITextView, tv.isEditable {
                coordinator.attach(to: tv)
            } else if let tf = current as? UITextField {
                coordinator.attach(to: tf)
            }
            queue.append(contentsOf: current.subviews)
        }
    }
}

// 使用原生 UIPasteControl：系統授權直接讀取剪貼簿圖片，不會跳出「想要從 XXX 貼上」確認框，
// 且明確指定淺／深色前景與背景以符合台社的中性介面色票。
private struct ClipboardPasteControl: UIViewRepresentable {
    let dark: Bool
    let onPaste: ([NSItemProvider]) -> Void

    final class Target: UIView {
        var onPaste: ([NSItemProvider]) -> Void
        let control: UIPasteControl

        init(dark: Bool, onPaste: @escaping ([NSItemProvider]) -> Void) {
            self.onPaste = onPaste
            let config = UIPasteControl.Configuration()
            config.displayMode = .iconAndLabel
            config.cornerStyle = .capsule
            config.baseForegroundColor = dark
                ? UIColor(red: 0xEA / 255, green: 0xEA / 255, blue: 0xEE / 255, alpha: 1)
                : .label
            config.baseBackgroundColor = dark
                ? UIColor(red: 0x26 / 255, green: 0x26 / 255, blue: 0x2A / 255, alpha: 1)
                : .secondarySystemBackground
            control = UIPasteControl(configuration: config)
            super.init(frame: .zero)
            let pasteConfig = UIPasteConfiguration(forAccepting: UIImage.self)
            pasteConfig.addAcceptableTypeIdentifiers([UTType.image.identifier])
            self.pasteConfiguration = pasteConfig
            control.target = self
            control.accessibilityLabel = "貼上剪貼簿圖片"
            control.translatesAutoresizingMaskIntoConstraints = false
            addSubview(control)
            NSLayoutConstraint.activate([
                control.topAnchor.constraint(equalTo: topAnchor),
                control.bottomAnchor.constraint(equalTo: bottomAnchor),
                control.leadingAnchor.constraint(equalTo: leadingAnchor),
                control.trailingAnchor.constraint(equalTo: trailingAnchor),
            ])
        }

        required init?(coder: NSCoder) { fatalError() }

        override var intrinsicContentSize: CGSize {
            let size = control.intrinsicContentSize
            return CGSize(width: max(size.width + 8, 84), height: 44)
        }

        override func paste(itemProviders: [NSItemProvider]) {
            onPaste(itemProviders)
        }
    }

    func makeUIView(context: Context) -> Target {
        Target(dark: dark, onPaste: onPaste)
    }

    func updateUIView(_ uiView: Target, context: Context) {
        uiView.onPaste = onPaste
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: Target, context: Context) -> CGSize? {
        uiView.intrinsicContentSize
    }
}

extension View {
    func onImagePaste(_ action: @escaping ([NSItemProvider]) -> Void) -> some View {
        background(ImagePasteBridge(onPaste: action))
    }
}

private nonisolated func loadPastedImageData(from provider: NSItemProvider) async -> Data? {
    let preferred = [
        UTType.jpeg.identifier,
        UTType.png.identifier,
        UTType.heic.identifier,
        UTType.webP.identifier,
        UTType.tiff.identifier,
        UTType.gif.identifier,
    ]
    let registered = provider.registeredTypeIdentifiers
    let typeId = preferred.first(where: { registered.contains($0) })
        ?? registered.first(where: { UTType($0)?.conforms(to: .image) == true })
        ?? UTType.image.identifier
    if let data = await withCheckedContinuation({ (cont: CheckedContinuation<Data?, Never>) in
        provider.loadDataRepresentation(forTypeIdentifier: typeId) { data, _ in
            cont.resume(returning: data)
        }
    }), !data.isEmpty {
        return data
    }
    guard provider.canLoadObject(ofClass: UIImage.self) else { return nil }
    return await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
        provider.loadObject(ofClass: UIImage.self) { object, _ in
            cont.resume(returning: (object as? UIImage)?.pngData())
        }
    }
}

struct ComposeBar: View {
    let limit: Int
    @Binding var photos: [Photo]
    @Binding var uploading: Bool
    @Binding var pastedBatch: ComposePasteBatch?
    let keyboardVisible: Bool
    let dismissKeyboard: () -> Void
    let onMention: () -> Void
    @Environment(Session.self) private var session
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage("mediaScanConsent") private var mediaScanConsent = false
    @State private var picked: [PhotosPickerItem] = []
    @State private var picking = false
    @State private var askingScanConsent = false
    @State private var pendingPasteData: [Data] = []
    @State private var uploadTask: Task<Void, Never>?
    @State private var doneCount = 0
    @State private var totalCount = 0

    private var atLimit: Bool { photos.count >= limit }

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 4) {
                // 開放選取一般照片含原況照片，上傳時統一繪製為單張靜態 JPEG 並剝除 EXIF 與 GPS。
                Button {
                    if mediaScanConsent {
                        picking = true
                    } else {
                        pendingPasteData = []
                        askingScanConsent = true
                    }
                } label: {
                    Image(.photo)
                        .font(.title2)
                        .foregroundStyle(atLimit ? Color.secondary.opacity(0.45) : Color.ink)
                        .frame(width: 44, height: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .disabled(uploading || atLimit)
                .photosPicker(isPresented: $picking, selection: $picked, maxSelectionCount: max(1, limit - photos.count), matching: .images)
                .mediaScanConsent(
                    isPresented: $askingScanConsent,
                    confirmTitle: pendingPasteData.isEmpty ? "同意並選擇圖片" : "同意並上傳圖片"
                ) {
                    if pendingPasteData.isEmpty {
                        picking = true
                    } else {
                        let batch = pendingPasteData
                        pendingPasteData = []
                        startUpload(count: batch.count) { batch[$0] }
                    }
                }
                .accessibilityLabel("加入圖片")
                .accessibilityValue(photos.isEmpty ? "最多 \(limit) 張" : "已加入 \(photos.count) 張，上限 \(limit) 張")

                if uploading {
                    HStack(spacing: 6) {
                        ProgressView()
                            .controlSize(.small)
                        Text(totalCount > 1 ? "上傳中 \(doneCount)/\(totalCount)" : "上傳中…")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    .padding(.trailing, 14)
                } else if !photos.isEmpty {
                    Text("\(photos.count)/\(limit)")
                        .font(.footnote.weight(.medium))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .padding(.trailing, 14)
                }
            }
            .frame(minHeight: 44)
            .glassEffect(.regular.interactive(), in: .capsule)

            Button {
                onMention()
            } label: {
                Image(.at)
                    .font(.title2)
                    .foregroundStyle(Color.ink)
                    .frame(width: 44, height: 44)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .glassEffect(.regular.interactive(), in: .circle)
            .accessibilityLabel("提到他人")

            if !atLimit && !uploading {
                ClipboardPasteControl(dark: colorScheme == .dark) { providers in
                    handlePasted(providers)
                }
                .id(colorScheme)
            }

            Spacer(minLength: 0)

            if keyboardVisible {
                Button {
                    dismissKeyboard()
                } label: {
                    Image(systemName: "keyboard.chevron.compact.down")
                        .font(.title3)
                        .foregroundStyle(Color.ink)
                        .frame(width: 44, height: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .glassEffect(.regular.interactive(), in: .circle)
                .accessibilityLabel("收起鍵盤")
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .onChange(of: askingScanConsent) { _, shown in
            if !shown && !mediaScanConsent {
                pendingPasteData = []
            }
        }
        .onChange(of: pastedBatch) {
            guard let batch = pastedBatch else { return }
            pastedBatch = nil
            handlePasted(batch.providers)
        }
        .onDisappear {
            uploadTask?.cancel()
            uploadTask = nil
            uploading = false
            pendingPasteData = []
        }
        .onChange(of: picked) {
            let items = picked
            picked = []
            guard !items.isEmpty else { return }
            startUpload(count: items.count) { try? await items[$0].loadTransferable(type: Data.self) }
        }
    }

    private func handlePasted(_ providers: [NSItemProvider]) {
        guard !providers.isEmpty else { return }
        if uploading {
            session.error = "圖片正在上傳中，請稍候再試。"
            return
        }
        let remaining = limit - photos.count
        if remaining <= 0 {
            session.error = limit == 1 ? "每則留言最多只能附加 1 張圖片。" : "每篇貼文最多只能附加 \(limit) 張圖片。"
            return
        }
        let capped = Array(providers.prefix(remaining))
        if mediaScanConsent {
            startUpload(count: capped.count) { await loadPastedImageData(from: capped[$0]) }
        } else {
            // 同意提示會暫停操作，先在系統貼上授權有效期間把圖片位元組讀進記憶體，同意後才上傳。
            uploadTask?.cancel()
            uploadTask = Task {
                var loaded: [Data] = []
                for provider in capped {
                    if Task.isCancelled { return }
                    if let data = await loadPastedImageData(from: provider) {
                        loaded.append(data)
                    }
                }
                guard !Task.isCancelled else { return }
                if loaded.isEmpty {
                    session.error = "無法讀取剪貼簿中的圖片。"
                } else {
                    pendingPasteData = loaded
                    askingScanConsent = true
                }
            }
        }
    }

    private func startUpload(count: Int, load: @escaping (Int) async -> Data?) {
        uploadTask?.cancel()
        uploadTask = Task {
            uploading = true
            defer { uploading = false }
            totalCount = count
            doneCount = 0
            var failed = 0
            for i in 0..<count {
                if Task.isCancelled || photos.count >= limit { break }
                guard let data = await load(i) else {
                    failed += 1
                    doneCount += 1
                    continue
                }
                if Task.isCancelled { break }
                if let uploaded = await session.uploadImageData(data) {
                    photos.append(uploaded)
                } else {
                    failed += 1
                }
                doneCount += 1
            }
            if !Task.isCancelled && failed > 0 && session.error == nil {
                session.error = failed == 1 ? "有 1 張圖片無法讀取或未通過檢查。" : "有 \(failed) 張圖片無法讀取或未通過檢查。"
            }
        }
    }
}

struct ListCompose: View {
    let initialBoard: Int?
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var path: [Int] = []
    @State private var title: String
    @State private var text: String
    @State private var photos: [Photo]
    @State private var uploading = false
    @State private var sending = false
    @State private var discarding = false

    init(board: Int?, initialTitle: String = "", initialText: String = "", initialPhotos: [Photo] = []) {
        self.initialBoard = board
        _title = State(initialValue: initialTitle)
        _text = State(initialValue: initialText)
        _photos = State(initialValue: initialPhotos)
    }

    private var hasDraft: Bool {
        !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !photos.isEmpty
    }

    var body: some View {
        Group {
            if let initialBoard {
                NavigationStack {
                    ListWriter(
                        board: initialBoard,
                        title: $title,
                        text: $text,
                        photos: $photos,
                        uploading: $uploading,
                        sending: $sending,
                        close: { dismiss() }
                    )
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") {
                                if hasDraft || uploading {
                                    discarding = true
                                } else {
                                    dismiss()
                                }
                            }
                            .disabled(sending)
                            .confirmationDialog(uploading ? "圖片仍在上傳中，確定要取消？" : "放棄這篇貼文草稿？", isPresented: $discarding, titleVisibility: .visible) {
                                Button(uploading ? "停止上傳並放棄" : "放棄草稿", role: .destructive) { dismiss() }
                            }
                        }
                    }
                }
            } else {
                NavigationStack(path: $path) {
                    BoardList { picked in
                        path.append(picked)
                    }
                    .navigationTitle("選擇發文社群")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") {
                                if hasDraft || uploading {
                                    discarding = true
                                } else {
                                    dismiss()
                                }
                            }
                            .disabled(sending)
                            .confirmationDialog(uploading ? "圖片仍在上傳中，確定要取消？" : "放棄這篇貼文草稿？", isPresented: $discarding, titleVisibility: .visible) {
                                Button(uploading ? "停止上傳並放棄" : "放棄草稿", role: .destructive) { dismiss() }
                            }
                        }
                    }
                    .navigationDestination(for: Int.self) { picked in
                        ListWriter(
                            board: picked,
                            title: $title,
                            text: $text,
                            photos: $photos,
                            uploading: $uploading,
                            sending: $sending,
                            close: { dismiss() }
                        )
                    }
                }
            }
        }
        .interactiveDismissDisabled(hasDraft || uploading)
        .trackDraft(hasDraft)
        .errorAlert(sheet: true)
        .onChange(of: session.expiredSignal) {
            if hasDraft, let uid = session.lastExpiredUserId {
                session.savedDraft = (uid, Session.DraftSnapshot(kind: .post(board: initialBoard ?? path.last, title: title, text: text, photos: photos)))
                session.error = "登入已失效，草稿已暫存，重新登入後會自動還原。"
            }
            dismiss()
        }
    }
}

struct ListWriter: View {
    let board: Int
    @Binding var title: String
    @Binding var text: String
    @Binding var photos: [Photo]
    @Binding var uploading: Bool
    @Binding var sending: Bool
    let close: () -> Void
    @Environment(Session.self) private var session
    @FocusState private var focused: Field?
    @State private var titleSelection: TextSelection?
    @State private var textSelection: TextSelection?
    @State private var pastedBatch: ComposePasteBatch?

    private enum Field { case title, body }

    private var trimmedTitle: String { title.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var titleCount: Int { trimmedTitle.unicodeScalars.count }
    private var textCount: Int { text.unicodeScalars.count }
    private var mentionCount: Int { uniqueMentionCount(in: "\(trimmedTitle)\n\(text)") }

    private var titleProblem: String? {
        if trimmedTitle.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return "標題不能換行。"
        }
        if titleCount > 100 {
            return "標題最多 100 字，超出 \(titleCount - 100) 字。"
        }
        if containsURL(trimmedTitle) {
            return "標題不能包含網址，請放到內容。"
        }
        return nil
    }

    private var bodyProblem: String? {
        if textCount > 10000 {
            return "內容最多 10,000 字，超出 \(textCount - 10000) 字。"
        }
        if mentionCount > 5 {
            return "單篇貼文最多 @ 提到 5 個帳號（目前 \(mentionCount) 個）。"
        }
        return nil
    }

    private var canPublish: Bool {
        !trimmedTitle.isEmpty && titleProblem == nil && bodyProblem == nil && !sending && !uploading
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                TextField("標題", text: $title, selection: $titleSelection, axis: .vertical)
                    .font(.title3.bold())
                    .lineLimit(1...4)
                    .submitLabel(.next)
                    .focused($focused, equals: .title)
                    .onChange(of: title) { old, new in
                        guard new.contains(where: { $0 == "\n" || $0 == "\r" }) else { return }
                        let singleReturn = new.count == old.count + 1
                        titleSelection = nil
                        title = new
                            .replacingOccurrences(of: "\r\n", with: " ")
                            .replacingOccurrences(of: "\n", with: singleReturn ? "" : " ")
                            .replacingOccurrences(of: "\r", with: singleReturn ? "" : " ")
                        if singleReturn {
                            focused = .body
                        }
                    }
                if let titleProblem {
                    Text(titleProblem).font(.caption).foregroundStyle(.red)
                } else if titleCount >= 80 {
                    Text("\(titleCount) / 100 字")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                Divider().opacity(0.6)
                TextField("內容（選填，可用 @ 提到他人）", text: $text, selection: $textSelection, axis: .vertical)
                    .font(.body)
                    .focused($focused, equals: .body)
                    .accessibilityLabel("貼文內容")
                if let bodyProblem {
                    Text(bodyProblem).font(.caption).foregroundStyle(.red)
                } else if textCount >= 8000 {
                    Text("\(textCount) / 10,000 字")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                ComposePhotoStrip(photos: $photos, uploading: uploading)
                Color.clear
                    .frame(minHeight: 180)
                    .contentShape(.rect)
                    .onTapGesture {
                        if focused == nil { focused = .body }
                    }
            }
            .padding()
        }
        .scrollDismissesKeyboard(.interactively)
        .dismissKeyboardOnTap()
        .onImagePaste { pastedBatch = ComposePasteBatch(providers: $0) }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                if focused == .title {
                    MentionBar(text: $title, selection: $titleSelection, active: true)
                } else {
                    MentionBar(text: $text, selection: $textSelection, active: focused == .body)
                }
                ComposeBar(
                    limit: 9,
                    photos: $photos,
                    uploading: $uploading,
                    pastedBatch: $pastedBatch,
                    keyboardVisible: focused != nil,
                    dismissKeyboard: { focused = nil },
                    onMention: {
                        if focused == .title {
                            insertMentionTrigger(text: &title, selection: &titleSelection)
                        } else {
                            focused = .body
                            insertMentionTrigger(text: &text, selection: &textSelection)
                        }
                    }
                )
            }
        }
        .navigationTitle("新貼文")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                ComposeHeader(prefix: "新貼文", boardId: board)
            }
            ToolbarItem(placement: .confirmationAction) {
                GlassConfirmButton(title: "發布", ready: canPublish, sending: sending) {
                    Task {
                        sending = true
                        if await session.publish(board: board, title: trimmedTitle, text: text, photos: photos.map(\.name)) != nil {
                            close()
                        }
                        sending = false
                    }
                }
            }
        }
        .onAppear { focused = .title }
    }
}

struct EditPostView: View {
    let post: Post
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var title: String
    @State private var text: String
    @State private var photos: [Photo]
    @State private var sending = false
    @State private var uploading = false
    @State private var discarding = false
    @FocusState private var focused: Field?
    @State private var titleSelection: TextSelection?
    @State private var textSelection: TextSelection?
    @State private var pastedBatch: ComposePasteBatch?

    private enum Field { case title, body }

    init(post: Post, initialTitle: String? = nil, initialText: String? = nil, initialPhotos: [Photo]? = nil) {
        self.post = post
        _title = State(initialValue: initialTitle ?? post.title)
        _text = State(initialValue: initialText ?? post.text)
        _photos = State(initialValue: initialPhotos ?? post.photos)
    }

    private var isReply: Bool { post.parentId != 0 }
    private var trimmedTitle: String { title.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var titleCount: Int { trimmedTitle.unicodeScalars.count }
    private var textCount: Int { text.unicodeScalars.count }
    private var mentionCount: Int {
        uniqueMentionCount(in: isReply ? text : "\(trimmedTitle)\n\(text)")
    }
    private var hasChanges: Bool {
        title != post.title || text != post.text || photos.map(\.name) != post.photos.map(\.name)
    }

    private var titleProblem: String? {
        guard !isReply else { return nil }
        if trimmedTitle.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return "標題不能換行。"
        }
        if titleCount > 100 {
            return "標題最多 100 字，超出 \(titleCount - 100) 字。"
        }
        if containsURL(trimmedTitle) {
            return "標題不能包含網址，請放到內容。"
        }
        return nil
    }

    private var bodyProblem: String? {
        let maxText = isReply ? 2000 : 10000
        if textCount > maxText {
            return isReply ? "留言最多 2,000 字，超出 \(textCount - 2000) 字。" : "內容最多 10,000 字，超出 \(textCount - 10000) 字。"
        }
        if mentionCount > 5 {
            return "單則內容最多 @ 提到 5 個帳號（目前 \(mentionCount) 個）。"
        }
        return nil
    }

    private var canSave: Bool {
        if sending || uploading || !hasChanges || titleProblem != nil || bodyProblem != nil { return false }
        if isReply {
            return !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !photos.isEmpty
        }
        return !trimmedTitle.isEmpty
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Label("編輯紀錄會公開顯示，若不小心留下個人資料，請直接刪除重發。", image: .alert)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(UIColor.secondarySystemBackground), in: .rect(cornerRadius: 12))
                    if !isReply {
                        TextField("標題", text: $title, selection: $titleSelection, axis: .vertical)
                            .font(.title3.bold())
                            .lineLimit(1...4)
                            .submitLabel(.next)
                            .focused($focused, equals: .title)
                            .onChange(of: title) { old, new in
                                guard new.contains(where: { $0 == "\n" || $0 == "\r" }) else { return }
                                let singleReturn = new.count == old.count + 1
                                titleSelection = nil
                                title = new
                                    .replacingOccurrences(of: "\r\n", with: " ")
                                    .replacingOccurrences(of: "\n", with: singleReturn ? "" : " ")
                                    .replacingOccurrences(of: "\r", with: singleReturn ? "" : " ")
                                if singleReturn {
                                    focused = .body
                                }
                            }
                        if let titleProblem {
                            Text(titleProblem).font(.caption).foregroundStyle(.red)
                        } else if titleCount >= 80 {
                            Text("\(titleCount) / 100 字")
                                .font(.caption)
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        }
                        Divider().opacity(0.6)
                    } else if let parent = session.posts[post.parentId] {
                        Text("回覆：\(parent.parentId == 0 && !parent.title.isEmpty ? parent.title : parent.text)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    TextField(isReply ? "留言內容（可用 @ 提到他人）" : "內容（選填，可用 @ 提到他人）", text: $text, selection: $textSelection, axis: .vertical)
                        .font(.body)
                        .focused($focused, equals: .body)
                        .accessibilityLabel(isReply ? "留言內容" : "貼文內容")
                    if let bodyProblem {
                        Text(bodyProblem).font(.caption).foregroundStyle(.red)
                    } else if textCount >= (isReply ? 1600 : 8000) {
                        Text(isReply ? "\(textCount) / 2,000 字" : "\(textCount) / 10,000 字")
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    ComposePhotoStrip(photos: $photos, uploading: uploading)
                    Color.clear
                        .frame(minHeight: 160)
                        .contentShape(.rect)
                        .onTapGesture {
                            if focused == nil { focused = .body }
                        }
                }
                .padding()
            }
            .scrollDismissesKeyboard(.interactively)
            .dismissKeyboardOnTap()
            .onImagePaste { pastedBatch = ComposePasteBatch(providers: $0) }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                let mentionPostId = post.parentId != 0 ? post.parentId : post.id
                VStack(spacing: 0) {
                    if focused == .title && !isReply {
                        MentionBar(text: $title, selection: $titleSelection, postId: mentionPostId, active: true)
                    } else {
                        MentionBar(text: $text, selection: $textSelection, postId: mentionPostId, active: focused == .body)
                    }
                    ComposeBar(
                        limit: isReply ? 1 : 9,
                        photos: $photos,
                        uploading: $uploading,
                        pastedBatch: $pastedBatch,
                        keyboardVisible: focused != nil,
                        dismissKeyboard: { focused = nil },
                        onMention: {
                            if focused == .title && !isReply {
                                insertMentionTrigger(text: &title, selection: &titleSelection)
                            } else {
                                focused = .body
                                insertMentionTrigger(text: &text, selection: &textSelection)
                            }
                        }
                    )
                }
            }
            .navigationTitle(isReply ? "編輯留言" : "編輯貼文")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if !isReply {
                    ToolbarItem(placement: .principal) {
                        ComposeHeader(prefix: "編輯貼文", boardId: post.boardId)
                    }
                }
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        if hasChanges || uploading {
                            discarding = true
                        } else {
                            dismiss()
                        }
                    }
                    .disabled(sending)
                    .confirmationDialog(uploading ? "圖片仍在上傳中，確定要取消？" : "放棄尚未儲存的修改？", isPresented: $discarding, titleVisibility: .visible) {
                        Button(uploading ? "停止上傳並放棄" : "放棄修改", role: .destructive) { dismiss() }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    GlassConfirmButton(title: "儲存", ready: canSave, sending: sending) {
                        Task {
                            sending = true
                            if await session.editPost(post.id, title: trimmedTitle, text: text, photos: photos.map(\.name)) != nil {
                                dismiss()
                            }
                            sending = false
                        }
                    }
                }
            }
            .onAppear {
                focused = isReply ? .body : .title
            }
        }
        .interactiveDismissDisabled(hasChanges || uploading)
        .trackDraft(hasChanges)
        .errorAlert(sheet: true)
        .onChange(of: session.expiredSignal) {
            if hasChanges, let uid = session.lastExpiredUserId {
                session.savedDraft = (uid, Session.DraftSnapshot(kind: .edit(post: post, title: title, text: text, photos: photos)))
                session.error = "登入已失效，草稿已暫存，重新登入後會自動還原。"
            }
            dismiss()
        }
    }
}

struct BoardProposalView: View {
    let published: (Post) -> Void
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var reasons: Set<String>
    @State private var why: String
    @State private var scope: String
    @State private var sending = false
    @State private var discarding = false
    @FocusState private var focused: Field?

    init(initialName: String = "", initialReasons: Set<String> = [], initialWhy: String = "", initialScope: String = "", published: @escaping (Post) -> Void) {
        self.published = published
        _name = State(initialValue: initialName)
        _reasons = State(initialValue: initialReasons)
        _why = State(initialValue: initialWhy)
        _scope = State(initialValue: initialScope)
    }

    private enum Field { case name, why, scope }

    private static let reasonOptions = [
        "沒有適合發文的社群",
        "討論量已經夠大，需要從原本的社群獨立出來",
    ]

    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedWhy: String { why.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedScope: String { scope.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var hasDraft: Bool {
        !trimmedName.isEmpty || !reasons.isEmpty || !trimmedWhy.isEmpty || !trimmedScope.isEmpty
    }
    private var nameProblem: String? {
        if trimmedName.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return "社群名稱不能換行。"
        }
        if trimmedName.unicodeScalars.count > 15 {
            return "社群名稱最多 15 字。"
        }
        if containsURL(trimmedName) {
            return "社群名稱不能包含網址。"
        }
        return nil
    }
    private var canSubmit: Bool {
        !trimmedName.isEmpty && nameProblem == nil && (!reasons.isEmpty || !trimmedWhy.isEmpty) && !sending
    }

    private func buildBody() -> String {
        var sections: [String] = []
        if !trimmedScope.isEmpty {
            sections.append("討論內容：\n\(trimmedScope)")
        }
        var whyLines = Self.reasonOptions.filter { reasons.contains($0) }.map { "・\($0)" }
        if !trimmedWhy.isEmpty {
            whyLines.append(trimmedWhy)
        }
        sections.append("為什麼現有的社群滿足不了：\n" + whyLines.joined(separator: "\n"))
        return sections.joined(separator: "\n\n")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("例如：美食、職場、育兒", text: $name)
                        .submitLabel(.next)
                        .focused($focused, equals: .name)
                        .onSubmit { focused = .scope }
                } header: {
                    Text("社群名稱")
                } footer: {
                    if let nameProblem {
                        Text(nameProblem).foregroundStyle(.red)
                    } else {
                        Text("送出後會發布到「台社」，讓大家一起討論。")
                    }
                }

                Section {
                    TextField("主要會討論哪些話題（選填）", text: $scope, axis: .vertical)
                        .lineLimit(3...6)
                        .focused($focused, equals: .scope)
                        .accessibilityLabel("討論內容")
                } header: {
                    Text("討論內容")
                }

                Section {
                    ForEach(Self.reasonOptions, id: \.self) { option in
                        Toggle(option, isOn: Binding(
                            get: { reasons.contains(option) },
                            set: { on in
                                focused = nil
                                if on {
                                    reasons.insert(option)
                                } else {
                                    reasons.remove(option)
                                }
                            }
                        ))
                        .font(.subheadline)
                    }
                    TextField("其他理由或補充說明（選填）", text: $why, axis: .vertical)
                        .lineLimit(3...6)
                        .focused($focused, equals: .why)
                        .accessibilityLabel("開版理由補充說明")
                } header: {
                    Text("為什麼現有的社群滿足不了？")
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .dismissKeyboardOnTap()
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .navigationTitle("提議開新社群")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        if hasDraft {
                            discarding = true
                        } else {
                            dismiss()
                        }
                    }
                    .disabled(sending)
                    .confirmationDialog("放棄這份開版提案草稿？", isPresented: $discarding, titleVisibility: .visible) {
                        Button("放棄草稿", role: .destructive) { dismiss() }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    GlassConfirmButton(title: "發布", ready: canSubmit, sending: sending) {
                        focused = nil
                        Task {
                            sending = true
                            if let post = await session.publish(board: 1, title: "開版提議：\(trimmedName)", text: buildBody(), photos: []) {
                                published(post)
                                dismiss()
                            }
                            sending = false
                        }
                    }
                }
            }
            .onAppear { focused = .name }
        }
        .interactiveDismissDisabled(hasDraft)
        .trackDraft(hasDraft)
        .errorAlert(sheet: true)
        .onChange(of: session.expiredSignal) {
            if hasDraft, let uid = session.lastExpiredUserId {
                session.savedDraft = (uid, Session.DraftSnapshot(kind: .proposal(name: name, reasons: reasons, why: why, scope: scope)))
                session.error = "登入已失效，草稿已暫存，重新登入後會自動還原。"
            }
            dismiss()
        }
    }
}

struct BoardList<Trailing: View>: View {
    let retapTab: String?
    let pick: (Int) -> Void
    let propose: (() -> Void)?
    @ViewBuilder let trailing: (Board) -> Trailing
    @Environment(Session.self) private var session

    init(retapTab: String? = nil, propose: (() -> Void)? = nil, pick: @escaping (Int) -> Void, @ViewBuilder trailing: @escaping (Board) -> Trailing) {
        self.retapTab = retapTab
        self.propose = propose
        self.pick = pick
        self.trailing = trailing
    }

    var body: some View {
        let subscribed = session.boards.filter(\.subscribed)
        let rest = session.boards.filter { !$0.subscribed }
        ScrollViewReader { proxy in
            List {
                if session.boards.isEmpty {
                    Section {
                        if !session.boardsLoaded {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("載入社群中…").foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 24)
                        } else {
                            VStack(spacing: 12) {
                                Text("無法載入社群清單。")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button("重試") {
                                    Task { await session.reloadBoards() }
                                }
                                .buttonStyle(.bordered)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 24)
                        }
                    }
                    .listRowBackground(Color.clear)
                } else {
                    if !subscribed.isEmpty {
                        Section("已訂閱") {
                            ForEach(subscribed) { row($0, showDot: true).id($0.id) }
                        }
                    }
                    if !rest.isEmpty {
                        if subscribed.isEmpty {
                            Section {
                                ForEach(rest) { row($0, showDot: false).id($0.id) }
                            }
                        } else {
                            Section("其他社群") {
                                ForEach(rest) { row($0, showDot: false).id($0.id) }
                            }
                        }
                    }
                    if let propose {
                        Section {
                            Button("提議開新社群", image: .plusBubble, action: propose)
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .onChange(of: session.retapCount) {
                guard let retapTab, session.retapTab == retapTab, let first = subscribed.first?.id ?? rest.first?.id else { return }
                withAnimation(.easeOut(duration: 0.22)) {
                    proxy.scrollTo(first, anchor: .top)
                }
            }
            .task {
                if session.boards.isEmpty {
                    await session.reloadBoards()
                }
            }
        }
    }

    private func row(_ board: Board, showDot: Bool) -> some View {
        HStack(spacing: 12) {
            Button {
                pick(board.id)
            } label: {
                HStack(spacing: 12) {
                    Logo(board: board.id)
                    HStack(spacing: 6) {
                        Text(board.name)
                            .font(.body.weight(.semibold))
                        if showDot && board.hasNew {
                            Circle()
                                .fill(Color.coral)
                                .frame(width: 7, height: 7)
                                .accessibilityLabel("有新貼文")
                        }
                    }
                    Spacer()
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            trailing(board)
        }
    }
}

extension BoardList where Trailing == EmptyView {
    init(pick: @escaping (Int) -> Void) {
        self.init(propose: nil, pick: pick) { _ in EmptyView() }
    }
}
