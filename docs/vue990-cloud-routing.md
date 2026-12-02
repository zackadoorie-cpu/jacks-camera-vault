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

## December 1 physical-result decision: retire repeated legacy LAN probes

The user retried option 4 and got the same `No UDP/32108 LAN reply` after the broadcast correction. The legacy iLnk LAN experiment is **not verified on this camera** and cannot validate the supplied password because it never reached authentication. It is NOT proof that all possible LAN routes are impossible.

To stop wasting the user's time, the experiment now treats no-discovery as a terminal outcome. It stops automatic retries and browser frame polling; the UI directs the user to the existing option 3 only if an already-authorized Vue990 live session is available.

For protocol development, prioritize confirming Vue990's internal primary and optional secondary SDK IDs and its legitimate login/session fields before implementing another adapter. Do not silently substitute another third-party P2P implementation based on the shared “X5” marketing name.

External interoperability research lead (NOT a verified match for this X5): `sgaofen/okam-sdk` demonstrates PPCS native-library direct frame reads on a VE-series camera, but depends on its own device credentials, vendor binaries and rooted Android setup. The library export family alone does not establish route compatibility. Do not require the user to root devices or flash firmware.


## Installed-APK read-only inspection in LDPlayer bridge mode

An exact-library interoperability lead is `sgaofen/okam-sdk`, notably `docs/04-extract-credentials.md` and `docs/01-how-it-works.md`. On a **different VE-series camera**, it reports the JNI call order:
`create(uid,null)`, `clientSetVuid(vuid)`, `connect(type=126,server)`, `login(user,pwd)`, `connect(type=121,server)`, `livestream.cgi`. The type=121 step activates its video layer after the control session. This is a testable hypothesis only; it is **not verified to be Vue990/X5**. Neither that project's account examples nor its credentials belong in this repo.

The camera vault's existing option 2 now exposes a one-click **Inspect installed Vue990 SDK** tool. Using existing authorized LDPlayer ADB, it reads only the installed app's `pm path` APKs to private temporary files, scans binary ELF exports / allowlisted static code markers, then deletes the APK bytes. Only known SDK symbol names, library presence, and explicit 'route unresolved' conclusions are returned to the local UI. No raw APK, device ID, cloud token, credential, network payload, or camera image is printed or uploaded. This is read-only and never contacts the vendor.

The inspector is the preliminary static step toward finding the actual `client_create` primary/secondary internal ID and `client_setvuid` arguments. Its output cannot authenticate a camera or independently stream. A future dynamic trace must be opt-in, local, and redact ID/token contents; do not treat static export presence as proof of the selected SDK engine.
