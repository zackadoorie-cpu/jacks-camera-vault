# Independent camera connection milestone

v0.6.2 is the confirmed working original-frame viewer. Preserve it until app-only connection is verified.

First component: Windows hotspot discovery of enrolled camera MAC addresses, using the Windows neighbor table without a packet capture process. Only the enrolled devices are returned. No vendor credentials or specific physical device IDs are embedded. A cached neighbor entry may be stale; it is not authorization or a connection guarantee. An unseen device cannot be located by this passive lookup until Windows learns its neighbor entry.

Next required component: an authenticated session backend that uses a supported X5 connection method and produces original JPEG frames for the existing recorder. The native Windows SDK archive is under review; its X5 compatibility is unverified. Do not reuse captured authentication material or guess keys. No independent connection option or version bump until a backend is established.

Acceptance: two enrolled devices can be located after DHCP address changes; explicit authenticated sessions are opened, stopped and reconnected from Camera Vault itself; camera frames are obtained with Vue990, LDPlayer and Wireshark closed. Verify on physical X5 before publishing v0.7.0.