#if EXTERNAL_TUNNEL
import CellUseTunnel
import Darwin
import Foundation
import NetworkExtension
import PhoneProbeCore
import Security

/// Stands in for the embedded tunnel when a free Apple account signs the app and
/// Network Extensions are unavailable. The WireGuard app provides the local VPN;
/// its only peer is a relay that Skydive hosts on 127.0.0.1. Any other app that
/// reflects packets for the same peer also works.
@MainActor
final class ExternalTunnelController {
    enum Failure: LocalizedError {
        case notActive, keychain, bind, noTraffic, noReflection, noReturn

        var errorDescription: String? {
            switch self {
            case .notActive: "Check that Shadowrocket routes 10.7.0.1 through the VPN."
            case .keychain: "Unlock this iPhone and reopen Skydive to access its local keys."
            case .bind: "Skydive couldn’t open UDP port 51820. Close any other local relay and retry."
            case .noTraffic: "No packets reached Skydive. Check the Skydive-Loopback rule, node name, endpoint and UDP forwarding."
            case .noReflection: "Traffic arrived but no packets matched the relay. Reimport the current profile and check the interface address."
            case .noReturn: "The relay answered but the probe didn’t return. Shadowrocket may be rewriting the local connection. Try the profile in WireGuard to compare."
            }
        }
    }

    private var keys: WireGuardKeys?
    private var relay: WireGuardRelay?

    private var verified = false

    private var route: ConnectionRoute? {
        try? ConnectionRoute(mode: .localVPN, peer: TunnelConfiguration.standard.deviceAddress)
    }

    var status: NEVPNStatus {
        guard let route else { return .invalid }
        return verified && VPNRouteCheck.status(for: route) == .tunnel ? .connected : .disconnected
    }

    func connect(displayName: String) async throws {
        verified = false
        try startRelay()
        guard let relay, let route else { throw Failure.notActive }
        // WireGuard retries its handshake about every 5 seconds.
        for _ in 0..<4 {
            try Task.checkCancellation()
            if VPNRouteCheck.status(for: route) == .tunnel { break }
            try await Task.sleep(for: .milliseconds(500))
        }
        guard VPNRouteCheck.status(for: route) == .tunnel, let echo = EchoProbe() else { throw Failure.notActive }
        let before = relay.activity
        for _ in 0..<75 {
            echo.send()
            try await Task.sleep(for: .milliseconds(200))
            if echo.received(), relay.activity.reflected > before.reflected {
                verified = true
                return
            }
        }
        let after = relay.activity
        guard after.listening else { throw Failure.bind }
        guard after.received > before.received else { throw Failure.noTraffic }
        guard after.reflected > before.reflected else { throw Failure.noReflection }
        throw Failure.noReturn
    }

    /// WireGuard owns the VPN, so there is nothing to stop here.
    func disconnect() {
        verified = false
        relay = nil
    }

    /// Writes the profile to import into WireGuard. It contains a private key.
    func exportConfiguration() throws -> URL {
        try startRelay()
        guard let keys else { throw Failure.keychain }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Skydive-Loopback.conf")
        try Data(keys.clientConfiguration().utf8).write(to: url, options: [.atomic, .completeFileProtection])
        return url
    }

    private func startRelay() throws {
        if relay == nil {
            let keys = try Self.loadKeys()
            self.keys = keys
            relay = WireGuardRelay(keys: keys)
        }
        relay?.restart()
    }

    private static func loadKeys() throws -> WireGuardKeys {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "Skydive") + ".wireguard",
            kSecAttrAccount as String: "keys"]
        var item: CFTypeRef?
        let found = SecItemCopyMatching(query.merging([kSecReturnData as String: true]) { $1 } as CFDictionary, &item)
        if found == errSecSuccess, let data = item as? Data { return try WireGuardKeys(rawRepresentation: data) }
        // Never replace the keys just because the Keychain is locked.
        guard found == errSecItemNotFound else { throw Failure.keychain }
        let keys = WireGuardKeys()
        let added = SecItemAdd(query.merging([
            kSecValueData as String: keys.rawRepresentation,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]) { $1 } as CFDictionary, nil)
        guard added == errSecSuccess else { throw Failure.keychain }
        return keys
    }
}

/// Sends a datagram to the peer from and to the same port. A working tunnel
/// reflects it back to this socket, which checks the whole path.
private final class EchoProbe {
    private let descriptor: Int32
    private let challenge = UInt64.random(in: UInt64.min...UInt64.max)

    init?() {
        descriptor = socket(AF_INET, SOCK_DGRAM, 0)
        guard descriptor >= 0 else { return nil }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ready = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { raw in
                guard bind(descriptor, raw, length) == 0, getsockname(descriptor, raw, &length) == 0 else { return false }
                pointer.pointee.sin_addr.s_addr = inet_addr(TunnelConfiguration.standard.deviceAddress)
                return Darwin.connect(descriptor, raw, length) == 0
            }
        }
        // deinit closes the descriptor on failure.
        guard ready, fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else { return nil }
    }

    func send() {
        withUnsafeBytes(of: challenge) { bytes in
            _ = Darwin.send(descriptor, bytes.baseAddress, bytes.count, 0)
        }
    }
    func received() -> Bool {
        var reply: UInt64 = 0
        return recv(descriptor, &reply, MemoryLayout<UInt64>.size, 0) == MemoryLayout<UInt64>.size && reply == challenge
    }
    deinit { if descriptor >= 0 { close(descriptor) } }
}
#endif
