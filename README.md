# APK 복제기 (ApkCloner)

APK(파일 또는 설치된 앱)를 고르면 패키지명·앱 이름을 바꾼 복제 APK 를 만들고 설치/저장해 줍니다.

- 처리: 바이너리 AndroidManifest 수정(package, label, 상대 클래스명 확장, provider authorities/permission/sharedUserId 충돌 방지), resources.arsc 패키지명, 재정렬 후 v2/v3 서명(Android Keystore 키)
- 요구: Android 8.0(API 26)+
- 한계: 분할 APK 미지원, 서명/패키지명 검사·소셜로그인·Firebase 앱은 동작하지 않을 수 있음

빌드: `./build.sh` → `ApkCloner.apk` (JDK17, aapt2, dalvik-exchange, apksigner 필요; tools/android-all.jar 는 Maven `org.robolectric:android-all:14-robolectric-10818077`)
