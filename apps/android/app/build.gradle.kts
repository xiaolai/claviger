plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val repoRoot = rootProject.projectDir.parentFile.parentFile
val generatedJniLibsDir = layout.buildDirectory.dir("generated/jniLibs")
val generatedNativeLib = generatedJniLibsDir.map { it.file("arm64-v8a/libclaviger.so") }

android {
    namespace = "dev.claviger.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "pro.claviger.android"
        minSdk = 28
        targetSdk = 36
        versionCode = 14
        versionName = "1.0.10"

        val gitSha = runCatching {
            val proc = ProcessBuilder("git", "-C", repoRoot.absolutePath, "rev-parse", "--short", "HEAD")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText().trim()
            if (proc.waitFor() == 0 && out.matches(Regex("^[0-9a-fA-F]{6,12}$"))) out else ""
        }.getOrDefault("")
        buildConfigField("String", "GIT_SHA", "\"$gitSha\"")

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("github") {
            dimension = "distribution"
            buildConfigField("boolean", "ENABLE_SELF_UPDATE", "true")
        }
        create("play") {
            dimension = "distribution"
            buildConfigField("boolean", "ENABLE_SELF_UPDATE", "false")
        }
    }

    val releaseKeystorePath = System.getenv("CLAVIGER_ANDROID_KEYSTORE")
    val releaseKeystorePassword = System.getenv("CLAVIGER_ANDROID_KEYSTORE_PASSWORD")
    val releaseKeyAlias = System.getenv("CLAVIGER_ANDROID_KEY_ALIAS")
    val releaseKeyPassword = System.getenv("CLAVIGER_ANDROID_KEY_PASSWORD")
    val hasReleaseSigning = !releaseKeystorePath.isNullOrBlank() &&
        !releaseKeystorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() &&
        !releaseKeyPassword.isNullOrBlank()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    sourceSets {
        getByName("main") {
            manifest.srcFile("../AndroidManifest.xml")
            res.srcDirs("../res")
            java.srcDirs("../src", "../generated", "src/main/kotlin")
            jniLibs.srcDir(generatedJniLibsDir)
        }
        getByName("test") {
            java.srcDirs("src/test/kotlin")
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

val buildNativeJniLibs by tasks.registering(Exec::class) {
    description = "Builds and links libclaviger.so (arm64-v8a, 16KB page aligned) for Android packaging."
    group = "build"

    inputs.file(repoRoot.resolve("scripts/build-android-native-lib.sh"))
    inputs.file(repoRoot.resolve("scripts/build-native-sdk.sh"))
    inputs.file(repoRoot.resolve("apps/android/native/bridge.c"))
    inputs.file(repoRoot.resolve("apps/apple/Support/include/ClavigerNativeSDK.h"))
    inputs.dir(repoRoot.resolve("core/native-sdk"))
    outputs.file(generatedNativeLib)

    commandLine(
        "bash",
        repoRoot.resolve("scripts/build-android-native-lib.sh").absolutePath,
        generatedNativeLib.get().asFile.absolutePath,
    )
}

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }.configureEach {
    dependsOn(buildNativeJniLibs)
}

// Opt in to tests that load the real desktop build of the Android JNI bridge.
val hostNativeLibDir = providers.environmentVariable("CLAVIGER_TEST_NATIVE_LIB_DIR")
tasks.withType<Test>().configureEach {
    hostNativeLibDir.orNull?.takeIf { it.isNotBlank() }?.let {
        systemProperty("java.library.path", it)
        inputs.dir(it)
    }
}

tasks.withType<JavaCompile>().configureEach {
    exclude("**/VaultActivity.java")
}

// Keep SpinaKernelBridge.generated.kt on disk for `spina gen --check`, but do not compile
// its 7 unimplemented external JNI stubs until Phase 3B wires the Android native bridge.
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    exclude("**/SpinaKernelBridge.generated.kt")
}

dependencies {
    implementation(libs.zxing.core)

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons.extended)

    // Material 3 Adaptive (OEM-unified foldables & large screens)
    implementation(libs.compose.material3.adaptive)
    implementation(libs.compose.material3.adaptive.layout)
    implementation(libs.compose.material3.adaptive.navigation)
    implementation(libs.compose.material3.adaptive.navigation.suite)

    // Jetpack WindowManager (FoldingFeature / WindowInfoTracker)
    implementation(libs.androidx.window)

    // Activity Compose & Lifecycle / ViewModel
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.fragment)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.process)

    // BiometricPrompt (Fingerprint / Biometric Unlock)
    implementation(libs.androidx.biometric)

    // AndroidX Autofill InlinePresentation (Android 11+ IME keyboard strip)
    implementation(libs.androidx.autofill)

    testImplementation(libs.junit)
    testImplementation("org.json:json:20240303")
}
