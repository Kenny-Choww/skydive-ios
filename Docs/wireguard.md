# Skydive SR with an external VPN

The embedded tunnel needs the Network Extensions capability, which free Apple
accounts cannot sign. The external build uses a WireGuard relay bound to
`127.0.0.1:51820` on the iPhone. This branch adapts
[PR 19](https://github.com/JuanQuenga/skydive-ios/pull/19). The relay is
experimental and has not received an independent security review.

## Build

In GitHub Actions, run **Build Skydive IPA** on the **shadowrocket** branch.
Extract the IPA from the artifact and sign it using iLoader. On a Mac, use
`bash Scripts/build-macos.sh --external-tunnel` with Xcode 27.

Apps signed by a free account expire after seven days.

## Use Shadowrocket with your regular server

1. In Skydive SR, open **Settings → Phone control**. Tap **Prepare Skydive-Loopback.conf**
   and then **Share local profile**. Use a local destination on this iPhone.
2. Import the profile as a WireGuard node in Shadowrocket. Name it exactly
   `Skydive-Loopback`. Use the profile's interface address `10.7.1.1/32`, endpoint
   `127.0.0.1:51820` and keys. Enable UDP for this node.
3. Leave your regular server selected. Use Config mode and check that the following
   rule takes precedence over any matching private-network, direct or catch-all rule.
   If you already enabled a module with this rule, avoid adding a duplicate.

   ```ini
   IP-CIDR,10.7.0.1/32,Skydive-Loopback,no-resolve
   ```

4. In Skydive SR, tap **Continue** or **Reconnect**. The check sends a random
   UDP probe and looks for both relay activity and the matching reply. Complete
   pairing and run **Settings → Test phone control**. Check ordinary traffic
   separately using your usual server. Keep the profile private.

Shadowrocket may translate connections in a way that prevents packet reflection.
A successful WireGuard handshake alone cannot establish compatibility. If the
relay answers but the probe fails, test the same profile with the
[WireGuard app](https://apps.apple.com/app/wireguard/id1441195209) to isolate
the problem. Activating that app's VPN replaces the active Shadowrocket VPN.

The profile contains a private key generated on the phone. Don’t share it, and
delete any saved copy after importing it. It routes only `10.7.0.1/32`. WireGuard
can show the tunnel as active while Skydive is closed, but nothing passes through
it until Skydive runs again.

## Relay

`WireGuardRelay` in `CellUseTunnel` implements the responder half of the protocol
with CryptoKit, plus BLAKE2s. It accepts one known peer, rejects replays, reflects
TCP and UDP packets for the configured addresses and discards everything else.
`bash Scripts/test-wireguard.sh` checks it against
[boringtun](https://github.com/cloudflare/boringtun), which is used only by that test.
