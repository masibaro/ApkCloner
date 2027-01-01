# APK 복제기 (ApkCloner)

APK(파일 또는 설치된 앱)를 고르면 패키지명·앱 이름을 바꾼 복제 APK 를 만들고 설치/저장해 줍니다.

- 처리: 바이너리 AndroidManifest 수정(package, label, 상대 클래스명 확장, provider authorities/permission/sharedUserId 충돌 방지), resources.arsc 패키지명, 재정렬 후 v2/v3 서명(Android Keystore 키)
- 요구: Android 8.0(API 26)+
- 한계: 분할 APK 미지원, 서명/패키지명 검사·소셜로그인·Firebase 앱은 동작하지 않을 수 있음

빌드: `bash build.sh` → `ApkCloner.apk` (JDK 17, Android Build Tools 35.0.0의 `aapt2`, `d8`, `apksigner` 필요). SDK를 사용한다면 `LINK_JAR`는 SDK 플랫폼의 `android.jar`, `APKSIG_JAR`는 Build Tools의 `lib/apksigner.jar`로 지정하세요.

`tools/android-all.jar`는 137MB로 GitHub 100MB 제한을 넘어 저장소에 포함하지 않습니다. `build.sh` 사용 전에 받아서 `tools/`에 넣으세요.

```sh
mkdir -p tools
curl -fsSL -o tools/android-all.jar https://repo1.maven.org/maven2/org/robolectric/android-all/14-robolectric-10818077/android-all-14-robolectric-10818077.jar
```

GitHub Actions 빌드는 이 파일을 자동으로 받아서 빌드합니다.
