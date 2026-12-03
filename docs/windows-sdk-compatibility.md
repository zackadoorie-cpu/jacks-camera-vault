# X5 connection investigation

Verified on the user's LDPlayer: ARM64 SDK load, 7/7 exports, JNI initialization true. The first control attempt returned code 6 before authentication. The legacy VUID GET route returned HTTP 404; it must not be treated as a supported onboarding method.

Actual Vue990 APK inspection: Android AppP2PApiPlugin.client_connect forwards an SDK handle, connection type (default 126), a supplied server string, an optional integer P2P type (default 0), and the cached-address argument retrieved by DID. The app's client_create forwards a device ID plus an optional second argument. These signatures establish the shape, not the values or authentication required for this X5. Do not substitute guessed servers, keys or IDs, or read private application data.

Vendor development page: https://www.vstarcam.cn/development lists a Windows web SDK and a Flutter SDK. The Windows SDK archive link is https://doraemon.camera666.com/H5_SDK_PC.zip . The documentation page alone does not confirm Vue990/X5 interoperability. The inventory workflow retrieves only the public vendor archive, inventories candidate integration files, executes no downloaded code, and publishes only an inventory. Confirm actual supported onboarding and playback before any integration. Do not put device IDs, credentials, proprietary files or captures into this repository.

No new production release from this branch; existing recorder remains intact.
