#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
: "${ANDROID_SDK_ROOT:?Set ANDROID_SDK_ROOT to the Android SDK.}"
export ANDROID_NDK_ROOT=${ANDROID_NDK_ROOT:-"$ANDROID_SDK_ROOT/ndk/27.2.12479018"}
tools="$ANDROID_SDK_ROOT/build-tools/36.1.0"
platform="$ANDROID_SDK_ROOT/platforms/android-36/android.jar"
case "$(uname -s)-$(uname -m)" in
  Darwin-*) ndk_host=darwin-x86_64 ;;
  Linux-x86_64) ndk_host=linux-x86_64 ;;
  *) exit 2 ;;
esac
ndk_bin="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$ndk_host/bin"
fixture=false
writer=false
if [[ ${1:-} == --fixture ]]; then fixture=true; shift; fi
if [[ ${1:-} == --writes ]]; then writer=true; shift; fi
[[ $# -eq 1 && ! -e $1 ]] || { printf '%s\n' 'Usage: build-android-app.sh [--fixture] [--writes] <new unsigned APK>' >&2; exit 2; }
output=$1
version_code=${CLAVIGER_ANDROID_VERSION_CODE-14}
version_name=${CLAVIGER_ANDROID_VERSION_NAME-1.0.10}
if [[ ! $version_code =~ ^[1-9][0-9]{0,9}$ ]] || (( version_code > 2147483647 )) || [[ -z $version_name ]]; then
    printf '%s\n' 'Use a positive Android version code and a nonempty version name.' >&2
    exit 2
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/claviger-android.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/classes" "$stage/lib/arm64-v8a"
archive=$(CLAVIGER_NATIVE_TARGET=aarch64-linux-android \
  CLAVIGER_RUST_TARGET_DIR="$root/.native-build/android" "$root/scripts/build-native-sdk.sh")
"$ndk_bin/aarch64-linux-android28-clang" \
  -shared -O2 -Wl,-z,max-page-size=16384 -Wl,--exclude-libs,ALL -I "$root/apps/apple/Support/include" "$root/apps/android/native/bridge.c" \
  "$archive" -ldl -llog -lm -o "$stage/lib/arm64-v8a/libclaviger.so"
"$ndk_bin/llvm-strip" --strip-debug "$stage/lib/arm64-v8a/libclaviger.so"
sources=()
cat > "$stage/VaultWriteMode.java" <<JAVA
package dev.claviger.android;
final class VaultWriteMode {
    static final boolean ENABLED = $writer;
}
JAVA
sources+=("$stage/VaultWriteMode.java")
for source in "$root/apps/android/src/dev/claviger/android/"*.java; do
  if $fixture && [[ $source == */VaultBuild.java ]]; then continue; fi
  sources+=("$source")
done
manifest="$root/apps/android/AndroidManifest.xml"
if $fixture; then
  sources+=("$root/apps/android/tests/dev/claviger/android/"*.java)
  manifest="$stage/AndroidManifest.xml"
  python3 - "$root/apps/android/AndroidManifest.xml" "$manifest" <<'PYXML'
from pathlib import Path
import sys
original = Path(sys.argv[1]).read_text()
fixture = original.replace('package="dev.claviger.android"', 'package="dev.claviger.android.fixture"')
fixture = fixture.replace('android:name=".VaultActivity"', 'android:name="dev.claviger.android.VaultActivity"')
fixture = fixture.replace('<application ', '<application android:debuggable="true" ')
fixture = fixture.replace('<application ', '<uses-permission android:name="android.permission.CREDENTIAL_MANAGER_SET_ORIGIN" />\n    <application ')
fixture = fixture.replace('</application>', '''    <activity android:name="dev.claviger.android.CredentialSelectorActivity" android:exported="false" />
    </application>''')
fixture = fixture.replace('</manifest>', '''    <instrumentation android:name="dev.claviger.android.VaultInstrumentation"
        android:targetPackage="dev.claviger.android.fixture" />
</manifest>''')
Path(sys.argv[2]).write_text(fixture)
PYXML
fi
classpath="$platform"
dex_inputs=("$stage/classes.jar")
if [[ -d "$root/apps/android/libs" ]]; then
  for lib in "$root/apps/android/libs/"*.jar; do
    [[ -f $lib ]] || continue
    classpath="$classpath:$lib"
    dex_inputs+=("$lib")
  done
fi
javac --release 11 -classpath "$classpath" -d "$stage/classes" "${sources[@]}"
jar cf "$stage/classes.jar" -C "$stage/classes" .
"$tools/d8" --min-api 28 --lib "$platform" --output "$stage" "${dex_inputs[@]}"
"$tools/aapt2" compile --dir "$root/apps/android/res" -o "$stage/resources.zip"
"$tools/aapt2" link --auto-add-overlay -I "$platform" --manifest "$manifest" \
  --version-code "$version_code" --version-name "$version_name" -R "$stage/resources.zip" -o "$stage/base.apk"
(
  cd "$stage"
  # Match aapt2's fixed ZIP timestamp and omit host-specific file metadata.
  export TZ=UTC
  touch -t 198001010000 classes.dex lib/arm64-v8a/libclaviger.so
  chmod 0644 classes.dex lib/arm64-v8a/libclaviger.so
  zip -X -q -0 base.apk classes.dex lib/arm64-v8a/libclaviger.so
)
"$tools/zipalign" -f -P 16 4 "$stage/base.apk" "$output"
printf '%s\n' "$output"
