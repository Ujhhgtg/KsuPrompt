plugins {
    kotlin("jvm") version "2.1.20" apply false
}

val androidSdkDir: File = run {
    val fromEnv = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
    val candidate = if (!fromEnv.isNullOrBlank()) File(fromEnv) else File(System.getProperty("user.home"), "android-sdk")
    require(candidate.isDirectory) { "Android SDK directory not found at $candidate" }
    candidate
}

val androidJar: File = File(androidSdkDir, "platforms")
    .listFiles()
    ?.filter { it.isDirectory && File(it, "android.jar").isFile }
    ?.sortedByDescending { dir ->
        dir.name.removePrefix("android-").substringBefore('.').toIntOrNull() ?: 0
    }
    ?.map { File(it, "android.jar") }
    ?.firstOrNull()
    ?: error("No android.jar found under ${File(androidSdkDir, "platforms")}")

val d8Tool: File = File(androidSdkDir, "build-tools")
    .listFiles()
    ?.filter { it.isDirectory && File(it, "d8").isFile }
    ?.sortedByDescending { it.name }
    ?.map { File(it, "d8") }
    ?.firstOrNull()
    ?: error("No d8 tool found under ${File(androidSdkDir, "build-tools")}")

extra["androidJar"] = androidJar
extra["d8Tool"] = d8Tool
