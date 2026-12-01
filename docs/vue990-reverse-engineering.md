# Vue990/X5 protocol reconstruction — source-grounded checkpoint

Analyzed the user-supplied **X5-FullHandshake.pcapng** and **x5-live.pcapng** locally, plus the authorized Vue990 Android APK. Neither captures, credentials, device IDs nor native vendor libraries are committed.

**Confirmed from the physical X5 captures**
- Camera-originated discovery/control UDP traffic to servers on port **65200**, often sourced from **65530**. A recurring payload contains the exact ASCII signature `VPTN` at offset 1 or 2. This is *not* standard ONVIF/RTSP discovery.
- Separate camera-originated TCP control connection to a server's port **1444**. Repeated frames begin with bytes `78 56 34 12` (little-endian integer 0x12345678), then a 16-bit opcode and a 16-bit payload length. Examples of frame lengths 32, 64, 80, 128, 176, 288 and 672 bytes were observed. The same framing pattern occurs in both captures. The 8-byte prefix can be in a different TCP segment from the body.
- Observed relay opcodes include **0, 1, 4, 9, 10, 11, 12 and 16**. Their meanings are NOT established. Do not assume the full payload is in the first TCP packet.
- Actual JPEGs have already been recovered from a separate camera-originated video connection (prior v0.6.2 proof). The camera's video traffic must not be conflated with login or control traffic.
- The app bundles `libOKSMARTPPCS.so`, exporting `HLP2P_Initialize`, `HLP2P_ConnectByServer`, `PPCS_Initialize`, `PPCS_ConnectByServer` and other protocol functions. This **does not establish** which variant or credential/region-server parameters the X5 uses. The Flutter executable also contains `app_vuid_client` signing logic and regional VUID hosts, but their request schema remains unverified.

The vendor app can use multiple P2P protocol variants. Public analysis distinguishes HLP2P, iLnk and CS2 implementations as incompatible: https://palant.info/2025/11/05/an-overview-of-the-pppp-protocol-for-iot-cameras/ . The observed headers and library exports are evidence, not proof of one universal protocol.

**Implemented now:** `cmd/x5-protocol-audit` reads an already authorized pcapng file, identifies those wire signatures and summarizes counts/opcodes **without recording any packet contents, account information, addresses, IDs or footage**. Its `readControl` / `writeControl` routines can emulate the observed TCP frame envelope locally for synthetic tests. It sends **no packets to devices or vendors** and does not emulate authentication.

Example (local analysis only):

```
go run ./cmd/x5-protocol-audit -camera-ip 192.168.137.115 -capture X5-FullHandshake.pcapng
```

**Next reverse-engineering milestone:** match the actual Flutter method-call sequence and account-signed VUID lookup to the 65200/1444 traffic; identify a legitimate session-start request using the camera owner's credentials; build a reconnecting Windows client from documented fields, not by replaying captured tokens. Confirm independently on the X5 with Vue990 closed before publishing a standalone viewer.

This branch deliberately leaves working v0.6.2 untouched.
