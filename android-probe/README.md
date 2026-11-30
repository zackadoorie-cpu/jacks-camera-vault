# SDK load probe (development-only)

This is the first isolated test for issue #1, not a camera viewer or a v0.7 release. It uses the installed Vue990 application's public APK splits, copies only two ARM64 native libraries into the probe's own private storage, and tries to map them in an ARM64 process. No root, app-data access, Internet permission, vendor libraries in the repository, credentials, or camera commands. It checks symbol availability without calling the vendor APIs. JNI initialization, authentication and streaming are separate untested milestones. A successful build or successful dlopen alone does not prove camera compatibility.

Build with Android SDK 34, build-tools 35.0.0 and NDK 27.2.12479018 using `bash android-probe/build.sh` on Linux. CI provides a debug-signed APK artifact for the compatibility test. Signing keys are temporary and future test APKs may require uninstalling the old probe (not Vue990). The Android emulator's advertised ARM64 ABI does not guarantee this code will run; runtime testing is required. Do not merge or publish as a supported streaming solution until the scope is clearly distinguished.

The production Windows recorder is unchanged by this branch.
