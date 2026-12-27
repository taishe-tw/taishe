import UserNotifications
import CryptoKit
import Security

// 預覽在手機上解開：Apple 只看得到「你有一則新通知」。
final class NotificationService: UNNotificationServiceExtension {
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var fallbackContent: UNMutableNotificationContent?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        self.contentHandler = contentHandler
        guard let content = request.content.mutableCopy() as? UNMutableNotificationContent else {
            contentHandler(request.content)
            return
        }
        // 解密失敗或逾時也保留預設落點，點通知仍能切到通知頁。
        if content.userInfo["to"] == nil {
            content.userInfo["to"] = ["tab": "notifications"]
        }
        fallbackContent = content

        if let sealed = (request.content.userInfo["p"] as? String).flatMap({ Data(base64Encoded: $0) }),
           let key = pushKey(),
           let box = try? AES.GCM.SealedBox(combined: sealed),
           let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key)),
           let notice = (try? JSONSerialization.jsonObject(with: plain)) as? [String: Any] {
            content.title = notice["title"] as? String ?? content.title
            content.body = notice["body"] as? String ?? content.body
            if let thread = notice["thread"] as? String {
                content.threadIdentifier = thread
            }
            if let to = notice["to"] {
                content.userInfo["to"] = to
            }
        }
        contentHandler(content)
    }

    override func serviceExtensionTimeWillExpire() {
        if let contentHandler, let fallbackContent {
            contentHandler(fallbackContent)
        }
    }

    private func pushKey() -> Data? {
        let prefix = (Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String) ?? ""
        #if DEBUG
        let sharedGroup = "tw.taishe.beta.shared"
        #else
        let sharedGroup = "tw.taishe.shared"
        #endif
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "tw.taishe.pushkey",
            kSecReturnData as String: true,
        ]
        if !prefix.isEmpty {
            query[kSecAttrAccessGroup as String] = "\(prefix)\(sharedGroup)"
        }
        var item: AnyObject?
        return SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess ? item as? Data : nil
    }
}
