# Corrected Vue990 cloud-routing analysis

The user's physical X5 did not respond to local XQP2P/iLnk UDP port 32108. This did not test credentials, and does not establish that any particular cloud protocol was selected.

The user-authorized captures show camera-side UDP communication with cloud servers on port 65200, plus TCP relay control to port 1444 using a 0x12345678 little-endian message header. The existing image decoder can recover video from a separate active session. These observations do not match the LAN-only iLnk handshake implemented for other X5 models.

Disassembly of the exact APK's libOKSMARTPPCS.so GetIface function at virtual address 0x45c04 reveals four supported SDK engines:
V2 XQP2P for prefixes VSTF QHSV VSTD ISRP.
V3 HLP2P for prefix VPHW.
V4 VEEPAI for prefixes VPTK VPGG TEGG TEST and any otherwise-unmatched internal device ID containing exactly eight digits.
V1 PPCS for other device IDs.

The first parameter to client_create is routed by GetIface. A second ID is independently initialized if it is exactly 17 bytes (client_create at 0x41ac0). The public VUID is set separately via client_setvuid at 0x421bc.

The displayed VUID is therefore NOT proof that the camera uses XQP2P. Our earlier claim that this protocol was confirmed was wrong. The actual SDK IDs passed through Vue990's cloud device mapping must be recovered before choosing the cloud transport. The XQP2P-specific UDP/32108 path may be entirely incompatible with this X5 firmware.

Code in sdk_router.go records these evidenced routing rules with synthetic test IDs. No real VUID, user credentials, firmware blobs, or camera captures are included. It does not establish an independent authenticated session.

Next: reverse the Vue990 VUID-to-SDK-ID lookup and account-authorized connection initiation; implement and physically validate the matched relay transport. Avoid further LAN-only preview releases.


## Live protocol evidence integration (research, no file hunt)

Option 3 already uses an authorized Vue990 camera session to decode original JPEG frames. It now also passively counts X5-sourced VPTN cloud UDP signatures, TCP/1444 relay headers (including TCP segmentation/retransmissions), and any legacy iLnk UDP/32108 discovery responses in the same stream. The dashboard provides a privacy-safe readout via its local authenticated `protocol/evidence` endpoint. No Wireshark save/export or `.pcapng` file is required; no user passwords, VUIDs, private IDs, capture payloads, addresses, screenshots, or recording data appear in the report.

**Limit:** Seeing TCP/1444 and UDP/65200 signals cloud transport *activity*, not which of the four Vue990 SDK engines was chosen. In particular the presence of VPTN does **not** establish a VEEPAI internal ID. A precise CS2/PPCS vs XQP2P vs HLP2P vs VEEPAI classification still depends on the internal IDs returned by the account-authorized mapping. Until then, the UI deliberately reports **SDK route: unresolved** and never initiates cloud login or guesses credentials.

The experimental option 4 remains a legacy iLnk LAN test, not the recommended connection path for this physical X5.
