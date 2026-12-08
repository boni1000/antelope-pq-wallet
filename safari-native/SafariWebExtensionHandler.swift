// Native side of the Safari extension: keeps a copy of the sealed (password-encrypted) vault in the extension's own
// container, which Safari does not clear. Safari can drop an unsigned extension's storage.local when the extension is
// turned off and on again (after every Safari restart); the background worker then reads the copy back from here.
// scripts/safari.sh copies this file over the converter's template.
//
// Messages (browser.runtime.sendNativeMessage):
//   { cmd: "load" }                 -> { vault: <object> } or { vault: null }
//   { cmd: "save", vault: <object> } -> { ok: true }
// The file is ~/Library/Containers/io.github.boni1000.antelope-pq-wallet.Extension/Data/Library/Application Support/
// AntelopePQWallet/vault-<Safari profile>.json, mode 600. It holds only the sealed vault (scrypt + AES-GCM).

import SafariServices
import os.log

class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    func beginRequest(with context: NSExtensionContext) {
        let request = context.inputItems.first as? NSExtensionItem

        let profile: UUID?
        if #available(iOS 17.0, macOS 14.0, *) {
            profile = request?.userInfo?[SFExtensionProfileKey] as? UUID
        } else {
            profile = request?.userInfo?["profile"] as? UUID
        }

        let message: Any?
        if #available(iOS 15.0, macOS 11.0, *) {
            message = request?.userInfo?[SFExtensionMessageKey]
        } else {
            message = request?.userInfo?["message"]
        }

        let reply: [String: Any]
        do {
            reply = try handle(message as? [String: Any] ?? [:], profile: profile)
        } catch {
            os_log(.error, "vault backup: %@", String(describing: error))
            reply = ["error": String(describing: error)]
        }

        let response = NSExtensionItem()
        if #available(iOS 15.0, macOS 11.0, *) {
            response.userInfo = [SFExtensionMessageKey: reply]
        } else {
            response.userInfo = ["message": reply]
        }
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }

    private func handle(_ msg: [String: Any], profile: UUID?) throws -> [String: Any] {
        let file = try vaultFile(profile: profile)
        switch msg["cmd"] as? String {
        case "load":
            guard FileManager.default.fileExists(atPath: file.path) else { return ["vault": NSNull()] }
            let vault = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
            return ["vault": vault]
        case "save":
            guard let vault = msg["vault"], JSONSerialization.isValidJSONObject(vault) else {
                throw BackupError.badRequest("save needs a vault object")
            }
            let data = try JSONSerialization.data(withJSONObject: vault)
            try data.write(to: file, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            return ["ok": true]
        default:
            throw BackupError.badRequest("unknown cmd")
        }
    }

    private func vaultFile(profile: UUID?) throws -> URL {
        let dir = try FileManager.default
            .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent("AntelopePQWallet", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        return dir.appendingPathComponent("vault-\(profile?.uuidString ?? "default").json")
    }

    private enum BackupError: Error, CustomStringConvertible {
        case badRequest(String)
        var description: String {
            switch self { case .badRequest(let s): return s }
        }
    }
}
