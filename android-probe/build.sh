#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:?Android SDK required}}"
bt="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-34/android.jar"
clang="$sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android23-clang"
rm -rf build
mkdir -p build/classes build/dex build/stage/lib/arm64-v8a
javac -source 8 -target 8 -bootclasspath "$jar" -d build/classes src/com/cameravault/sdkprobe/ProbeActivity.java
jar cf build/classes.jar -C build/classes .
"$bt/d8" --lib "$jar" --min-api 23 --output build/dex build/classes.jar
"$clang" -Wall -Wextra -Werror -fPIC -shared -Wl,-z,max-page-size=16384 -o build/stage/lib/arm64-v8a/libcameravault_probe.so probe.c -ldl
cp build/dex/classes.dex build/stage/
"$bt/aapt" package -f -M AndroidManifest.xml -I "$jar" -F build/unsigned.apk
(cd build/stage && zip -q -0 ../unsigned.apk classes.dex lib/arm64-v8a/libcameravault_probe.so)
"$bt/zipalign" -P 16 -f 4 build/unsigned.apk build/aligned.apk
keytool -genkeypair -keystore build/debug.jks -storepass android -keypass android -alias androiddebugkey -dname 'CN=Camera Vault Test' -keyalg RSA -keysize 2048 -validity 3650 >/dev/null 2>&1
"$bt/apksigner" sign --ks build/debug.jks --ks-pass pass:android --key-pass pass:android --out build/CameraVault-SDK-Probe.apk build/aligned.apk
"$bt/apksigner" verify --verbose build/CameraVault-SDK-Probe.apk
"$bt/aapt" dump badging build/CameraVault-SDK-Probe.apk | grep -F "native-code: 'arm64-v8a'"
# Assert there are no vendor binaries or Internet permission in the artifact.
if unzip -Z1 build/CameraVault-SDK-Probe.apk | grep -E 'libOKSMART|libvp_log'; then exit 1; fi
if "$bt/aapt" dump permissions build/CameraVault-SDK-Probe.apk | grep -F android.permission.INTERNET; then exit 1; fi
