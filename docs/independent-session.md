# Independent camera connection milestone

v0.6.2 is the confirmed working original-frame viewer. Preserve it until app-only connection is verified.

First component: Windows hotspot discovery of enrolled camera MAC addresses, using the Windows neighbor table without a packet capture process. Only the enrolled devices are returned. No vendor credentials or specific physical device IDs are embedded. A cached neighbor entry may be stale; it is not authorization or a connection guarantee. An unseen device cannot be located by this passive lookup until Windows learns its neighbor entry.

Next required component: an authenticated session backend that uses a supported X5 connection method and produces original JPEG frames for the existing recorder. The native Windows SDK archive is under review; its X5 compatibility is unverified. Do not reuse captured authentication material or guess keys. No independent connection option or version bump until a backend is established.

Acceptance: two enrolled devices can be located after DHCP address changes; explicit authenticated sessions are opened, stopped and reconnected from Camera Vault itself; camera frames are obtained with Vue990, LDPlayer and Wireshark closed. Verify on physical X5 before publishing v0.7.0.

## X5 SDK compatibility correction, December 2026

The published Windows SDK preview (v0.7.0-preview.1) launched the legacy ActiveX control but never reached connected state on the physical X5, then mislabeled the failure as a frame timeout. The revised helper reports an explicit SDK connection failure instead of a misleading no-frame timeout.

The actual FCC ID 2A2NI-X5 manufacturer is Shenzhen Xuanyuanxing Electronic Technology Co., Ltd. The legacy SDK is from VStarcam and its older documented camera families. The supplied Vue990 APK, however, includes a newer Android ARM64 multi-protocol P2P SDK and per-region VUID services. Existing authorized packet captures include camera↔relay traffic and valid frames. There is no evidence that legacy ActiveX supports this device. The independent X5 connector therefore needs the actual Vue990-compatible P2P session establishment, using the user's authorized account. **Do not label the legacy SDK as an X5 solution, request arbitrary credentials, claim that connection succeeded, or publish additional test-only previews.**

Public manufacturer evidence: https://fccid.io/2A2NI-X5 . Keep v0.6.2 original-frame mode operational while an actual X5 session backend is developed.
