# X5 offline relay diagnostics — Windows

This is the next research step after an XQP2P LAN-discovery failure, not an independent streaming solution.

## Running the analyzer
1. Use an existing capture you obtained from your own X5 camera. Keep the capture private.
2. Download the experimental research asset X5ProtocolAudit-v0.7.0-win-x64.exe and the SHA256SUMS.txt beside it from the v0.7.0-audit.1 prerelease. Verify the file's SHA256 before running it.
3. In PowerShell, run:

    .\X5ProtocolAudit-v0.7.0-win-x64.exe -camera-ip 192.168.137.115 -capture "C:\path\to\X5-FullHandshake.pcapng"

4. Share only the printed aggregate packet counts and relay opcodes. Do not post your pcapng, full VUID, login password, vendor account token or footage publicly.

The parser reads the pcapng offline, supports Ethernet with optional VLAN and IPv4, filters the camera's traffic, counts camera UDP packets with VPTN signatures on 65530/65200, and reconstructs TCP/1444 length-prefixed relay headers across split or retransmitted segments. It drops partial headers across missing packets, handles no authentication, and does not store packet bodies or endpoints in its report.

## Interpreting outcomes
- VPTN and TCP/1444 frame counts: the captured session contains known cloud signaling, but does not identify the selected Vue990 SDK protocol or prove that no LAN method exists.
- No camera packets: verify adapter, camera address and whether the capture is from the hotspot-side interface.
- VPTN but zero relay headers: could be incomplete capture, NAT, a different relay/control dialect or a session that did not use that TCP route.
- XQP2P LAN discovery silence: proves only that this specific UDP/32108 handshake received no compatible reply, not that the password is wrong.

The researched Vue990 APK contains CS2/PPCS, XQP2P, HLP2P and VEEPAI routes. Determining the internal SDK ID(s) passed by the authorized Vue990 account mapping, then implementing the matching connection and testing live video with Vue990 closed, remains outstanding. Stable v0.6.2 and the draft experimental PR #7 are unchanged by this diagnostic executable.
