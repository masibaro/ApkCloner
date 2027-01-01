#!/usr/bin/env bash
# Builds ApkCloner.apk without Gradle. Needs JDK 17 and Android Build Tools.
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME=${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}
export PATH="$JAVA_HOME/bin:$PATH"

ANDROID_JAR=tools/android-all.jar             # compile-time API 34 classes
LINK_JAR=${LINK_JAR:-/usr/lib/android-sdk/platforms/android-23/android.jar}
APKSIG_JAR=${APKSIG_JAR:-/usr/share/java/apksigner.jar}      # contains com.android.apksig
B=build
rm -rf $B && mkdir -p $B/classes $B/res

aapt2 compile --dir res -o $B/res
aapt2 link -I "$LINK_JAR" --manifest AndroidManifest.xml \
  --min-sdk-version 26 --target-sdk-version 34 --version-code 1 --version-name 1.0 \
  -o $B/base.apk $B/res/*.flat

javac --release 8 -encoding UTF-8 -Xlint:-options -cp "$ANDROID_JAR:$APKSIG_JAR" \
  -d $B/classes $(find src -name '*.java')

# only the apksig library is bundled, not the apksigner CLI
mkdir -p $B/apksig $B/dex
(cd $B/apksig && unzip -q -o "$APKSIG_JAR" 'com/android/apksig/*')
jar cf $B/program.jar -C $B/classes . -C $B/apksig .
# Desugar the bundled signer's Java lambdas along with the app code.
d8 --release --min-api 26 --lib "$LINK_JAR" --output $B/dex $B/program.jar

cp $B/base.apk $B/unsigned.apk
zip -q -j $B/unsigned.apk $B/dex/classes*.dex

if [ ! -f tools/debug.keystore ]; then
  keytool -genkeypair -keystore tools/debug.keystore -storepass android -keypass android \
    -alias debug -keyalg RSA -keysize 2048 -validity 36500 -dname "CN=ApkCloner Debug" >/dev/null
fi
apksigner sign --ks tools/debug.keystore --ks-pass pass:android --key-pass pass:android \
  --min-sdk-version 26 --out ApkCloner.apk $B/unsigned.apk
apksigner verify --min-sdk-version 26 ApkCloner.apk && echo "Built ApkCloner.apk"
