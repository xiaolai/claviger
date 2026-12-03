plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "dev.claviger.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "pro.claviger.android"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "0.3.0"
    }

    buildFeatures {
        compose = true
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
            java.srcDirs("../src", "src/main/kotlin")
        }
        getByName("test") {
            java.srcDirs("src/test/kotlin")
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

tasks.withType<JavaCompile>().configureEach {
    exclude("**/VaultActivity.java")
}

dependencies {
    implementation(files("../libs/zxing-core.jar"))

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
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.process)

    // BiometricPrompt (Fingerprint / Biometric Unlock)
    implementation(libs.androidx.biometric)

    testImplementation(libs.junit)
}
