// Native side of the Safari extension: keeps a copy of the sealed (password-encrypted) vault in the extension's own
// container, which Safari does not clear. Safari can drop an unsigned extension's storage.local when the extension is
// turned off and on again (after every Safari restart); the background worker then reads the copy back from here.
// scripts/safari.sh copies this file over the converter's template.
//
// It also unlocks with Touch ID: the wallet password is kept in the login keychain and handed back only after a
// fingerprint check. Adding or removing a fingerprint in System Settings voids it (the password is then needed once).
//
// Messages (browser.runtime.sendNativeMessage):
//   { cmd: "load" }                       -> { vault: <object> } or { vault: null }
//   { cmd: "save", vault: <object> }       -> { ok: true }
//   { cmd: "bioStatus" }                   -> { available: Bool, on: Bool }
//   { cmd: "bioSave", password: String }   -> { ok: true }        (asks for a fingerprint first)
//   { cmd: "bioUnlock" }                   -> { password: String } (asks for a fingerprint)
//   { cmd: "bioDelete" }                   -> { ok: true }
// The file is ~/Library/Containers/io.github.boni1000.antelope-pq-wallet.Extension/Data/Library/Application Support/
// AntelopePQWallet/vault-<Safari profile>.json, mode 600. It holds only the sealed vault (scrypt + AES-GCM).

import LocalAuthentication
import SafariServices
import Security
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

        let finish = { (reply: [String: Any]) in
            let response = NSExtensionItem()
            if #available(iOS 15.0, macOS 11.0, *) {
                response.userInfo = [SFExtensionMessageKey: reply]
            } else {
                response.userInfo = ["message": reply]
            }
            context.completeRequest(returningItems: [response], completionHandler: nil)
        }
        let msg = message as? [String: Any] ?? [:]
        let fail = { (error: Error) in
            os_log(.error, "wallet native: %@", String(describing: error))
            finish(["error": String(describing: error)])
        }

        switch msg["cmd"] as? String {
        case "bioSave":
            guard let password = msg["password"] as? String, !password.isEmpty else {
                return fail(NativeError.badRequest("bioSave needs a password"))
            }
            Biometry.check(reason: "turn on Touch ID for Antelope PQ Wallet") { result in
                do {
                    let state = try result.get()
                    try Biometry.store(password: password, domainState: state, profile: profile)
                    finish(["ok": true])
                } catch { fail(error) }
            }
        case "bioUnlock":
            Biometry.check(reason: "unlock Antelope PQ Wallet") { result in
                do {
                    let state = try result.get()
                    finish(["password": try Biometry.password(domainState: state, profile: profile)])
                } catch { fail(error) }
            }
        default:
            do { finish(try handle(msg, profile: profile)) } catch { fail(error) }
        }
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
                throw NativeError.badRequest("save needs a vault object")
            }
            let data = try JSONSerialization.data(withJSONObject: vault)
            try data.write(to: file, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            return ["ok": true]
        case "bioStatus":
            return ["available": Biometry.available(), "on": Biometry.isStored(profile: profile)]
        case "bioDelete":
            Biometry.delete(profile: profile)
            return ["ok": true]
        default:
            throw NativeError.badRequest("unknown cmd")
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

}

enum NativeError: Error, CustomStringConvertible {
    case badRequest(String)
    case keychain(OSStatus)
    case touchID(String)
    var description: String {
        switch self {
        case .badRequest(let s): return s
        case .keychain(let status):
            return "keychain: " + ((SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)")
        case .touchID(let s): return s
        }
    }
}

/// Touch ID gate over a keychain item holding the wallet password. The item also records the fingerprint set
/// (LAContext.evaluatedPolicyDomainState) it was saved under; a changed set voids it.
enum Biometry {
    static let service = "io.github.boni1000.antelope-pq-wallet.touchid"

    static func available() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// Asks for a fingerprint; gives the current fingerprint set on success.
    static func check(reason: String, done: @escaping (Result<Data, Error>) -> Void) {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = "" // no "use password" button: the wallet's own password field is the fallback
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            return done(.failure(NativeError.touchID("Touch ID is not available: \(err?.localizedDescription ?? "unknown")")))
        }
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
            if ok, let state = ctx.evaluatedPolicyDomainState {
                done(.success(state))
            } else {
                done(.failure(NativeError.touchID(error?.localizedDescription ?? "Touch ID failed")))
            }
        }
    }

    private static func account(_ profile: UUID?) -> String { profile?.uuidString ?? "default" }

    private static func query(_ profile: UUID?) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account(profile)]
    }

    static func store(password: String, domainState: Data, profile: UUID?) throws {
        let item = try JSONSerialization.data(withJSONObject: [
            "password": password, "domainState": domainState.base64EncodedString(),
        ])
        delete(profile: profile)
        var add = query(profile)
        add[kSecValueData as String] = item
        add[kSecAttrLabel as String] = "Antelope PQ Wallet (Touch ID unlock)"
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw NativeError.keychain(status) }
    }

    static func password(domainState: Data, profile: UUID?) throws -> String {
        var q = query(profile)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { throw NativeError.touchID("Touch ID is off for this wallet") }
        guard status == errSecSuccess, let data = out as? Data,
              let item = try JSONSerialization.jsonObject(with: data) as? [String: String],
              let password = item["password"], let saved = item["domainState"]
        else { throw NativeError.keychain(status) }
        guard Data(base64Encoded: saved) == domainState else {
            delete(profile: profile)
            throw NativeError.touchID("Fingerprints changed since Touch ID was turned on; unlock with the password and turn it on again")
        }
        return password
    }

    static func isStored(profile: UUID?) -> Bool {
        var q = query(profile)
        q[kSecReturnAttributes as String] = true // attributes only: no access prompt
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
    }

    static func delete(profile: UUID?) {
        SecItemDelete(query(profile) as CFDictionary)
    }
}
