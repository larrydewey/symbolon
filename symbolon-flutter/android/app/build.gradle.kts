plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "dev.symbolon.symbolon_ui"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "dev.symbolon.app"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        // The agent binary exists for these two (tools/bundle-agent.sh).
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        // src/androidTest: autofill through the system (tools/autofill_e2e.sh).
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // Keep native libraries extracted on disk: the agent is executed, not loaded.
    packaging { jniLibs { useLegacyPackaging = true } }

    // Release builds are signed with the release key when the environment
    // names it (CI: ANDROID_KEYSTORE and friends, from repository secrets);
    // otherwise with the debug key, so `flutter run --release` works locally.
    // The release certificate is what the other app pins (Pylon <-> Symbolon,
    // SPEC 7.3), so a published APK must carry it.
    val releaseStore = System.getenv("ANDROID_KEYSTORE")?.takeIf { it.isNotEmpty() }
    signingConfigs {
        if (releaseStore != null) {
            create("release") {
                storeFile = file(releaseStore)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName(if (releaseStore != null) "release" else "debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    // The passkey provider (Android 14+ Credential Manager).
    implementation("androidx.credentials:credentials:1.6.0")
    // Importing from another app on this phone (Credential Exchange, CXF):
    // the other app hands its items over after the person confirms.
    implementation("androidx.credentials.providerevents:providerevents:1.0.0-beta01")
    implementation("androidx.credentials.providerevents:providerevents-play-services:1.0.0-beta01")
    // Fingerprint or face unlock (the PIN kept under a key it opens).
    implementation("androidx.biometric:biometric:1.1.0")
    // Household duress alerts, checked in the background (AlertWorker.kt).
    implementation("androidx.work:work-runtime-ktx:2.11.2")
    // The QR decoder (Apache-2.0, no dependencies), with the platform camera: QrScanner.kt.
    implementation("com.google.zxing:core:3.5.3")

    // src/androidTest: another app's screen, driven through the system UI.
    // The versions integration_test already puts in the debug app.
    androidTestImplementation("androidx.test:runner:1.3.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.2.0")
}
