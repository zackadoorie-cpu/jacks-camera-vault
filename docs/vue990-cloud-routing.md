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


## Live native SDK route trace: opt-in, no credentials exposed

The installed Vue990 inspection showed four APK parts including `libOKSMARTPPCS.so`, `libOKSMARTPLAY.so`, `libapp.so`, and `libflutter.so`; the library exports PPCS, HLP2P and XQP2P connection families, plus the JNI `client_create` and `client_setvuid` family. Multiple exports do NOT mean multiple active connections. These results match the user's in-app static report on the physical X5.

A new opt-in **Trace selected SDK route** action in LDPlayer bridge mode starts a bounded native trace against the **fixed Vue990 PID in the named LDPlayer emulator**. Its embedded Frida script reports only strict, hardcoded labels: a *candidate* V1/V2/V3/V4 family from the already-reviewed GetIface routing rules; possible 17-byte secondary SDK ID presence; VUID setter invocation; Java create/login/connect(126 or 121) invocation; and any PPCS/HLP2P/XQP2P ConnectByServer calls. The literal primary/secondary IDs, public VUID, password, server string, IP addresses, pointers, arbitrary native strings, APK bytes and packet contents are **never printed**. All output is revalidated by a Go allowlist before reaching the UI.

The trace only instruments a live, already-authorized Vue990 process after explicit ownership consent. It does not attempt a camera login, change firmware, install Frida, root LDPlayer, or execute vendor binaries on Windows. The Frida CLI and a matching Frida server inside LDPlayer are optional *existing* prerequisites. If unavailable, the UI explains the missing prerequisite and does not run a replacement LAN probe. The trace ends automatically and cleans up its temporary agent. The user must reopen the camera live view while tracing to trigger `client_create`. Actual independent authentication, chosen transport and video remain unverified until runtime evidence and physical testing establish them.

Warning: native instrumentation has an inherent risk of making the vendor app unstable. This is an advanced voluntary research operation only, not a stable Camera Vault capability.


## Route trace transport revision (Python Frida API, 2026-12-02)

Earlier preview builds used an interactive Frida CLI, parsed its console output, and discarded stderr. A failure to receive the marker "hooks-installed" was incorrectly presented as a Frida server problem, even though device enumeration was already verified. Enumeration does not prove process injection, and console parsing is a weak instrumentation channel.

The new experimental tracer uses the owner's existing Python installation and Frida Python API directly. It attaches only to the fixed authorized Vue990 PID in LDPlayer, loads the embedded read-only agent, receives structured messages from Frida, and detaches after a bounded session. It does not install dependencies, root the device, attempt camera login, or modify firmware.

The Python driver emits only strict X5STATE diagnostic enum codes and allowlisted X5ROUTE kind/value pairs. Neither arbitrary Frida errors, native pointers, user IDs, credentials, network addresses nor raw application data are returned. Go independently validates the returned events and distinguishes emulator reachability, process attachment, script loading, hook installation and timeout. Python unit tests exercise suppression of raw private fields and error messages.

This change is to the trace instrumentation only. The actual physical X5 SDK family, authenticated route, VE-series handshake applicability and independent video remain UNVERIFIED until a validated native trace and real-device test.


## LDPlayer Android 14 attach diagnostics

The installed Frida 17.30.0 client successfully listed Vue990 on emulator-5554 via frida-ps, but an initial direct Python API attachment failed before any JavaScript hooks loaded. This establishes that *device enumeration works*, not that ptrace injection works. A known upstream Frida issue (frida/frida#3814, October-November 2026) describes LDPlayer 14/Android 14/libhoudini translation problems, but its details do not establish the cause of this specific Vue990 failure.

The read-only trace driver now validates that the requested Vue990 PID still appears in Frida's device process list. It requests only the native Frida realm, and classifies attachment exceptions using an allowlist without revealing raw error strings: vanished/restarted PID, process access restrictions, injection timeout, native-bridge incompatibility, Frida transport loss, unsupported operation or unknown error. This does not weaken SELinux or ptrace policy, install a gadget, spawn a second app instance, access credentials or request camera network connections. Until the user reports a new classified result, the underlying attachment failure remains unresolved.


## Frida LDPlayer 14 native/emulated fallback and APK ABI inspection

On the user's installed LDPlayer Android 14, Vue990 native Frida attachment returned the sanitized NotSupportedError class. This establishes only that *native process attachment failed* in the current emulator, not that the camera's SDK protocol has been identified or that authentication was attempted.

Frida documents distinct native and emulated realms on x86_64 Android emulators with translated ARM libraries (Frida 14.2 release docs). The experimental trace driver therefore tries native once, and only if it is classified as unsupported or native-bridge-incompatible, tries Frida's emulated realm once for the same already-resolved authorized Vue990 PID. No spawn, reboot, root modification, alternate process, login, network request or firmware operation occurs. If both realms are rejected, it reports a final stop condition recommending alternate instrumentation environment or offline APK work, not repeated attempts.

The read-only Vue990 APK inspector now also shows allowlisted native library ABIs from standard APK lib/<ABI>/<name>.so paths for recognized SDK libraries. ABI entries contain no device IDs or credentials. An ARM-only library installed on the x86_64 emulator would support ARM translation as a relevant factor, but would not by itself prove why Frida attachment failed.


## Offline SDK research after native and emulated Frida attachment failed

In the owner's LDPlayer instance, both Frida native and emulated realm attachment modes were explicitly rejected. This is a stop condition for the same instrumented setup, not evidence of a camera-side connection failure. Do not repeat Frida installation or iLnk UDP port probes. The path forward in this emulator is read-only APK analysis; independent X5 authentication and video remain unresolved.

The APK inspector and runtime trace share a backend safety lock. Clicking both while one is active previously yielded the ambiguous "Another update or inspection is running" error; the research UI now disables both actions during either task, and disables subsequent Frida attempts after the known both-realm failure in the same session. The server error also explains the busy operation explicitly.

Offline ELF dynamic symbols are now differentiated by the ELF section index: an undefined symbol is an **import**, not an exported implementation. The old inspection report included all allowlisted dynamic symbols in "Verified ELF exports" even when some could have been undefined imports. Preview 8 reports the native-library source of allowlisted *defined* versus *imported* SDK functions, and the ABI names from APK paths. Exports indicate available SDK code but **not** the actual SDK family selected for the X5. No APK archive or raw symbols/IDs are uploaded.
