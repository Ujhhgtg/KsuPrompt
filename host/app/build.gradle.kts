import org.gradle.api.tasks.Exec
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    kotlin("jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<KotlinCompile>().configureEach {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

val androidJar = rootProject.extra["androidJar"] as File
val d8Tool = rootProject.extra["d8Tool"] as File

dependencies {
    compileOnly(files(androidJar))
    compileOnly(project(":hiddenapi-stubs"))
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}

tasks.register<Exec>("buildDex") {
    dependsOn(tasks.named("jar"))
    val outDir = layout.buildDirectory.dir("dex").get().asFile
    val jarFile = tasks.named<Jar>("jar").flatMap { it.archiveFile }
    val runtimeJars = configurations.runtimeClasspath
    val isDebug = (findProperty("ksupromptDebug")?.toString() ?: "false").toBoolean()
    inputs.file(jarFile)
    inputs.files(runtimeJars)
    inputs.property("isDebug", isDebug)
    outputs.file(File(outDir, "host.dex"))
    doFirst {
        outDir.mkdirs()
        val inputs = mutableListOf(jarFile.get().asFile.absolutePath)
        runtimeJars.get().files.forEach { f ->
            if (f.extension == "jar") {
                inputs.add(f.absolutePath)
            }
        }
        val modeFlag = if (isDebug) "--debug" else "--release"
        commandLine(
            listOf(
                d8Tool.absolutePath,
                modeFlag,
                "--min-api", "30",
                "--lib", androidJar.absolutePath,
                "--output", outDir.absolutePath,
            ) + inputs
        )
    }
    doLast {
        val classesDex = File(outDir, "classes.dex")
        val targetDex = File(outDir, "host.dex")
        if (classesDex.exists()) {
            classesDex.renameTo(targetDex)
        }
        require(targetDex.isFile) { "d8 did not produce ${targetDex.absolutePath}" }
    }
}
