package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class NativeSdkPackagingTest {

    private fun appDir(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        return if (File(cwd, "build.gradle.kts").exists() && cwd.name == "app") {
            cwd
        } else {
            File(cwd, "app")
        }
    }

    private fun repoRoot(): File = appDir().parentFile.parentFile.parentFile

    @Test
    fun gradleBuildPackagesNativeClavigerLibrary() {
        val buildGradle = File(appDir(), "build.gradle.kts")
        assertTrue("Expected android/app/build.gradle.kts to exist", buildGradle.isFile)
        val content = buildGradle.readText()

        assertTrue(
            "build.gradle.kts must wire generated jniLibs into main sourceSet",
            content.contains("jniLibs.srcDir(generatedJniLibsDir)"),
        )
        assertTrue(
            "build.gradle.kts must register buildNativeJniLibs task",
            content.contains("val buildNativeJniLibs by tasks.registering"),
        )
        assertTrue(
            "build.gradle.kts must depend merge*JniLibFolders on buildNativeJniLibs",
            content.contains("JniLibFolders") && content.contains("dependsOn(buildNativeJniLibs)"),
        )
        assertTrue(
            "build.gradle.kts must filter ABIs to arm64-v8a so libclaviger.so matches packaged libs",
            content.contains("abiFilters") && content.contains("\"arm64-v8a\""),
        )
    }

    @Test
    fun nativeBuildScriptIsExecutableAnd16KbPageAligned() {
        val script = File(repoRoot(), "scripts/build-android-native-lib.sh")
        assertTrue("Expected scripts/build-android-native-lib.sh to exist", script.isFile)
        assertTrue("scripts/build-android-native-lib.sh must be executable", script.canExecute())

        val content = script.readText()
        assertTrue(
            "libclaviger.so must be linked with 16KB page alignment for Android 15/16 devices",
            content.contains("-Wl,-z,max-page-size=16384"),
        )
        assertTrue(
            "libclaviger.so must be stripped with --strip-unneeded to shrink APK/AAB while preserving JNI exports",
            content.contains("--strip-unneeded"),
        )
    }

    @Test
    fun nativeBridgeMatchesNativeSdkJniMethods() {
        val nativeSdk = File(repoRoot(), "apps/android/src/dev/claviger/android/NativeSdk.java").readText()
        assertTrue(
            "NativeSdk must load libclaviger.so via System.loadLibrary(\"claviger\")",
            nativeSdk.contains("System.loadLibrary(\"claviger\")"),
        )

        val bridge = File(repoRoot(), "apps/android/native/bridge.c").readText()
        val expectedExports = listOf(
            "Java_dev_claviger_android_NativeSdk_invoke",
            "Java_dev_claviger_android_NativeSdk_open",
            "Java_dev_claviger_android_NativeSdk_close",
            "Java_dev_claviger_android_NativeSdk_decryptAttachment",
            "Java_dev_claviger_android_NativeSdk_encryptAttachment",
            "Java_dev_claviger_android_NativeSdk_importPreview",
            "Java_dev_claviger_android_NativeSdk_importParse",
            "Java_dev_claviger_android_NativeSdk_importRequest",
        )
        for (symbol in expectedExports) {
            assertTrue("Expected JNI symbol $symbol in android/native/bridge.c", bridge.contains(symbol))
        }
    }

    @Test
    fun generatedNativeLibraryWhenBuiltIsValidAarch64Elf() {
        val builtSo = File(appDir(), "build/generated/jniLibs/arm64-v8a/libclaviger.so")
        if (!builtSo.isFile) return

        val header = builtSo.inputStream().use { stream ->
            val buf = ByteArray(20)
            val read = stream.read(buf)
            assertEquals("Expected at least 20 bytes in ELF header", 20, read)
            buf
        }
        // ELF magic: 0x7F 'E' 'L' 'F'
        assertEquals(0x7F.toByte(), header[0])
        assertEquals('E'.code.toByte(), header[1])
        assertEquals('L'.code.toByte(), header[2])
        assertEquals('F'.code.toByte(), header[3])
        // EI_CLASS = 2 (64-bit)
        assertEquals(2.toByte(), header[4])
        // e_machine (little-endian at offset 18..19) = 183 (0xB7, EM_AARCH64)
        val eMachine = (header[18].toInt() and 0xFF) or ((header[19].toInt() and 0xFF) shl 8)
        assertEquals("Expected EM_AARCH64 (183) shared library", 183, eMachine)
    }
}
