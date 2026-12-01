import CryptoKit
import Foundation
import Security
import SwiftUI

/// Wakes a powered-off computer through an OpenWrt agent on its LAN. The
/// request is signed with a key shared only with that agent; the signaling
/// server relays it without being able to forge one.
struct WakeTarget: Codable, Equatable {
    var mac = ""
    var agentID = ""
    var key = ""

    static func normalizedMAC(_ text: String) -> String? {
        let digits = text.lowercased().filter { !":-. ".contains($0) }
        guard digits.count == 12, digits.allSatisfy(\.isHexDigit),
              digits.unicodeScalars.allSatisfy(\.isASCII) else { return nil }
        return stride(from: 0, to: 12, by: 2).map { offset -> String in
            let start = digits.index(digits.startIndex, offsetBy: offset)
            return String(digits[start..<digits.index(start, offsetBy: 2)])
        }.joined(separator: ":")
    }

    static func normalizedAgentID(_ text: String) -> String? {
        let digits = text.filter { !$0.isWhitespace }
        guard (1...32).contains(digits.count),
              digits.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return digits
    }

    func authentication(timestamp: Int64, nonce: String) -> String {
        let transcript = "crossdesk.wol.v1\n\(agentID)\n\(mac)\n\(timestamp)\n\(nonce)"
        let code = HMAC<SHA256>.authenticationCode(for: Data(transcript.utf8),
                                                   using: SymmetricKey(data: Data(key.utf8)))
        return code.map { String(format: "%02x", $0) }.joined()
    }

    func request(id: String, timestamp: Int64, nonce: String) -> Data? {
        try? JSONSerialization.data(withJSONObject: [
            "type": "wol_wake", "request_id": id, "agent_id": agentID, "mac": mac,
            "ts": timestamp, "nonce": nonce,
            "auth": authentication(timestamp: timestamp, nonce: nonce),
        ] as [String: Any])
    }

    static func nonce() -> String {
        var generator = SystemRandomNumberGenerator()
        return (0..<16).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &generator)) }.joined()
    }
}

/// The key authorizes powering on machines, so targets live in the Keychain.
enum WakeTargetStore {
    private static let service = "cn.crossdesk.mobile.wake-on-lan"

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func target(for account: String) -> WakeTarget? {
        var attributes = query(account)
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(attributes as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(WakeTarget.self, from: data)
    }

    @discardableResult
    static func save(_ target: WakeTarget, for account: String) -> Bool {
        guard let data = try? JSONEncoder().encode(target) else { return false }
        let value = [kSecValueData as String: data]
        let status = SecItemUpdate(query(account) as CFDictionary, value as CFDictionary)
        if status != errSecItemNotFound { return status == errSecSuccess }
        var attributes = query(account).merging(value) { _, new in new }
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess
    }

    static func remove(for account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}

enum WakeStatus: Equatable {
    case idle, sending, sent
    case failed(String)

    var message: String {
        switch self {
        case .idle: return ""
        case .sending: return NSLocalizedString("正在发送唤醒指令…", comment: "")
        case .sent: return NSLocalizedString("唤醒指令已发送，设备启动后会显示为在线", comment: "")
        case .failed(let message): return message
        }
    }

    static func failure(code: String) -> WakeStatus {
        switch code {
        case "AGENT_OFFLINE": return .failed(NSLocalizedString("唤醒器不在线", comment: ""))
        case "BAD_AUTH", "AGENT_NOT_CONFIGURED": return .failed(NSLocalizedString("唤醒密钥不正确", comment: ""))
        case "CLOCK_SKEW": return .failed(NSLocalizedString("本机时间与路由器时间相差过大", comment: ""))
        case "MAC_NOT_ALLOWED": return .failed(NSLocalizedString("唤醒器不允许唤醒该 MAC 地址", comment: ""))
        case "RATE_LIMITED": return .failed(NSLocalizedString("操作过于频繁，请稍后再试", comment: ""))
        case "NOT_CONNECTED": return .failed(NSLocalizedString("信令连接已关闭", comment: ""))
        case "NO_RESPONSE": return .failed(NSLocalizedString("服务器未响应，可能不支持网络唤醒", comment: ""))
        default:
            let safe = String(code.filter { $0.isASCII && ($0.isUppercase || $0.isNumber || $0 == "_") }.prefix(32))
            let text = NSLocalizedString("唤醒失败", comment: "")
            return .failed(safe.isEmpty ? text : "\(text) (\(safe))")
        }
    }
}

struct WakeOnLanSheet: View {
    let device: RecentConnection
    let status: WakeStatus
    /// Returns a validation error, or nil once the target is saved (and sent).
    let submit: (WakeTarget, Bool) -> String?
    @Environment(\.dismiss) private var dismiss
    @State private var target: WakeTarget
    @State private var keyVisible = false
    @State private var problem: String?

    init(device: RecentConnection, initial: WakeTarget, status: WakeStatus,
         submit: @escaping (WakeTarget, Bool) -> String?) {
        self.device = device
        self.status = status
        self.submit = submit
        _target = State(initialValue: initial)
    }

    private var failed: Bool {
        if problem != nil { return true }
        if case .failed = status { return true }
        return false
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("aa:bb:cc:dd:ee:ff", text: $target.mac)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                } header: { Text(NSLocalizedString("MAC 地址", comment: "")) }
                Section {
                    TextField(NSLocalizedString("唤醒器 ID", comment: ""), text: $target.agentID)
                        .keyboardType(.numberPad)
                    HStack {
                        Group {
                            if keyVisible {
                                TextField(NSLocalizedString("唤醒密钥", comment: ""), text: $target.key)
                            } else {
                                SecureField(NSLocalizedString("唤醒密钥", comment: ""), text: $target.key)
                            }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        Button { keyVisible.toggle() } label: {
                            Image(systemName: keyVisible ? "eye.slash" : "eye").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(keyVisible ? NSLocalizedString("隐藏密码", comment: "") : NSLocalizedString("显示密码", comment: ""))
                    }
                } footer: {
                    Text(NSLocalizedString("唤醒器 ID 和密钥显示在 OpenWrt 的 CrossDesk WOL 页面", comment: ""))
                }
                Section {
                    Button {
                        problem = submit(target, true)
                    } label: {
                        Text(NSLocalizedString("唤醒", comment: "")).frame(maxWidth: .infinity)
                    }
                    .disabled(status == .sending)
                } footer: {
                    Text(problem ?? status.message).foregroundStyle(failed ? Color.red : Color.secondary)
                }
            }
            .navigationTitle(device.displayName)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(NSLocalizedString("取消", comment: "")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(NSLocalizedString("保存", comment: "")) {
                        problem = submit(target, false)
                        if problem == nil { dismiss() }
                    }
                }
            }
        }
    }
}
