// FamilyGuard Parent (iOS / iPadOS) — Stage 1 Swift / SwiftUI CryptoKit & Bonjour Peer Module
// Stack: Swift 6, SwiftUI (Dark Theme), CryptoKit (Curve25519.Signing), Network.framework (NWBrowser + TLS 1.3 mTLS)
import Foundation
import CryptoKit
import Network

public struct SignedCommandEnvelope: Codable, Sendable {
    public let commandId: String
    public let issuerDeviceId: String
    public let targetDeviceId: String
    public let action: String
    public let payloadJson: String
    public let issuedAt: String
    public let nonce: String
    public let signatureHex: String
}

public final class ParentCommandSigner {
    private let privateKey: Curve25519.Signing.PrivateKey

    public init(privateKey: Curve25519.Signing.PrivateKey) {
        self.privateKey = privateKey
    }

    public var publicKeyHex: String {
        privateKey.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
    }

    public func signCommand(
        issuerDeviceId: String,
        targetDeviceId: String,
        action: String,
        canonicalPayloadJson: String
    ) throws -> SignedCommandEnvelope {
        let commandId = UUID().uuidString.lowercased()
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let issuedAt = ISO8601DateFormatter().string(from: Date())

        let canonical = """
        {"action":"\(action)","commandId":"\(commandId)","issuedAt":"\(issuedAt)","issuerDeviceId":"\(issuerDeviceId)","nonce":"\(nonce)","payload":\(canonicalPayloadJson),"targetDeviceId":"\(targetDeviceId)"}
        """
        let signature = try privateKey.signature(for: Data(canonical.utf8))
        let signatureHex = signature.map { String(format: "%02x", $0) }.joined()

        return SignedCommandEnvelope(
            commandId: commandId,
            issuerDeviceId: issuerDeviceId,
            targetDeviceId: targetDeviceId,
            action: action,
            payloadJson: canonicalPayloadJson,
            issuedAt: issuedAt,
            nonce: nonce,
            signatureHex: signatureHex
        )
    }
}

public final class BonjourWindowsDiscovery {
    private var browser: NWBrowser?

    public func start(onEndpointsChanged: @escaping ([NWBrowser.Result]) -> Void) {
        let descriptor = NWBrowser.Descriptor.bonjour(type: "_familyguard._tcp", domain: "local.")
        let params = NWParameters.tcp
        let browser = NWBrowser(for: descriptor, using: params)
        browser.browseResultsChangedHandler = { results, _ in
            onEndpointsChanged(Array(results))
        }
        browser.start(queue: .main)
        self.browser = browser
    }

    public func stop() {
        browser?.cancel()
        browser = nil
    }
}
