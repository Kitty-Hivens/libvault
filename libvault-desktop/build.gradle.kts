@file:OptIn(ExperimentalAbiValidation::class)

import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation

plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-library`
    alias(libs.plugins.dokka)
    // vanniktech: applies maven-publish + signing, targets the new Central
    // Portal. Shared configuration lives in the root build.
    alias(libs.plugins.mavenPublish)
    signing
}

// The smoke harness lives in the test source set, so it never reaches the
// published jar. In main it shipped in every release up to 0.3.0 as a public
// `main` nobody was meant to call. The test runtime classpath already carries
// the slf4j-simple binding the harness logs through.
tasks.register<JavaExec>("runSmoke") {
    group = "verification"
    description = "Store/retrieve/delete a secret against the live OS keyring and print the chosen tier. Ctrl-C to exit."
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("dev.hivens.libvault.desktop.SmokeMainKt")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    // Surface backend diagnostics (selected tier, D-Bus session path, keyring
    // lock state). Default slf4j-simple level is INFO already, but the system
    // property makes the intent explicit and future-proofs against the default
    // flipping in a newer release.
    systemProperty("org.slf4j.simpleLogger.defaultLogLevel", "info")
    systemProperty("org.slf4j.simpleLogger.showDateTime", "true")
    systemProperty("org.slf4j.simpleLogger.dateTimeFormat", "HH:mm:ss.SSS")
    standardInput = System.`in`
    isIgnoreExitValue = true
}

// GraalVM native-image check: the check program built as a native image against
// the library jar, then run. This is what a consumer's native build sees, so a
// missing foreign downcall, an unregistered service provider or a packaging
// mistake fails here instead of in their application. The jar's own metadata is
// the only metadata the image gets. Needs GraalVM: GRAALVM_HOME, or a GraalVM
// JAVA_HOME. Not part of check, since an image takes a few minutes to build.
val nativeCheckMain = "dev.hivens.libvault.desktop.NativeCheckMainKt"
// The JVM running Gradle comes last: a workstation whose `java` is a GraalVM
// then needs no variable set at all, and GRAALVM_HOME still wins where the two
// differ.
val graalHome = providers.environmentVariable("GRAALVM_HOME")
    .orElse(providers.environmentVariable("JAVA_HOME"))
    .orElse(providers.systemProperty("java.home"))
val windows = System.getProperty("os.name").lowercase().contains("win")
val nativeCheckImage = layout.buildDirectory.file(
    if (windows) "native-check/libvault-check.exe" else "native-check/libvault-check",
)

// What the check program runs on, without the test frameworks, whose jars may
// carry native-image metadata of their own.
val nativeCheckRuntime: Configuration = configurations.create("nativeCheckRuntime") {
    extendsFrom(configurations.runtimeClasspath.get())
}

dependencies {
    nativeCheckRuntime(libs.slf4j.simple)
}

val nativeCheckBuild = tasks.register<Exec>("nativeCheckBuild") {
    group = "verification"
    description = "Build the check program as a GraalVM native image."
    dependsOn(tasks.testClasses)
    // Locals, not script-level vals: the configuration cache cannot carry
    // references to the build script object into a task action.
    val classpath = files(tasks.jar, sourceSets.test.get().output, nativeCheckRuntime)
    val image = nativeCheckImage
    val home = graalHome
    val onWindows = windows
    val main = nativeCheckMain
    inputs.files(classpath)
    inputs.property("graalvmHome", home.orElse(""))
    outputs.dir(layout.buildDirectory.dir("native-check"))
    doFirst {
        val nativeImage = File(home.get(), if (onWindows) "bin/native-image.cmd" else "bin/native-image")
        check(nativeImage.exists()) { "no native-image at $nativeImage, point GRAALVM_HOME at a GraalVM" }
        (this as Exec).commandLine(
            nativeImage.absolutePath,
            "--enable-native-access=ALL-UNNAMED",
            "-cp", classpath.asPath,
            "-o", image.get().asFile.absolutePath.removeSuffix(".exe"),
            main,
        )
    }
}

tasks.register<Exec>("nativeCheck") {
    group = "verification"
    description = "Run the check program as a GraalVM native image."
    dependsOn(nativeCheckBuild)
    val image = nativeCheckImage
    doFirst {
        (this as Exec).commandLine(image.get().asFile.absolutePath)
    }
}

// The same check program on the JVM under the GraalVM tracing agent, writing
// what it observed to build/native-agent. The JDK entries differ per platform,
// and this is how they are recorded on each one. Run with a GraalVM as the
// Gradle JVM.
tasks.register<JavaExec>("nativeAgentRun") {
    group = "verification"
    description = "Run the check program on the JVM under the native-image agent."
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set(nativeCheckMain)
    val output = layout.buildDirectory.dir("native-agent").get().asFile.absolutePath
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-agentlib:native-image-agent=config-output-dir=$output")
    systemProperty("org.slf4j.simpleLogger.defaultLogLevel", "info")
}

// The same check program on a plain JVM, which is how a failing native run is
// told apart from a library fault: this one has no metadata in the way.
tasks.register<JavaExec>("nativeCheckOnJvm") {
    group = "verification"
    description = "Run the check program on the JVM, as the baseline for the native run."
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set(nativeCheckMain)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty("org.slf4j.simpleLogger.defaultLogLevel", "info")
}

java {
    // Source / target Java 22 -- Project Panama (java.lang.foreign) finalized
    // as JEP 454. Compiles with any JDK >= 22 in the build environment.
    sourceCompatibility = JavaVersion.toVersion(libs.versions.javaTarget.get())
    targetCompatibility = JavaVersion.toVersion(libs.versions.javaTarget.get())
    // No withSourcesJar()/withJavadocJar() here -- the vanniktech plugin builds
    // and publishes the sources + javadoc jars itself; declaring them again
    // would double-register the artifacts.
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.fromTarget(libs.versions.javaTarget.get()))
        freeCompilerArgs.addAll(
            "-jvm-default=enable", // Generate Java 8+ default methods for interface APIs.
            // The backends build on core's shared plumbing, which is what the
            // marker fences off from everybody else.
            "-opt-in=dev.hivens.libvault.internal.InternalLibvaultApi",
        )
    }
    // Explicit API mode: every public symbol must declare its visibility and
    // carry an explicit return type. Keeps the published surface deliberate.
    explicitApi()
    // The public API as a committed text dump (api/), as in core. Every type a
    // consumer uses lives in core and the backends are internal, so this one is
    // empty, and a declaration that turns up in it was published by mistake.
    abiValidation()
}

tasks.named("check") {
    dependsOn("checkKotlinAbi")
}

dependencies {
    // `api`: every type a consumer compiles against (SecretVault, VaultConfig,
    // the capabilities) lives in core, so it has to reach their classpath.
    api(project(":libvault-core"))
    // Opens libdbus on Linux, also where dlopen by name finds nothing, as on NixOS.
    implementation(libs.solibfinder)

    testImplementation(platform("org.junit:junit-bom:${libs.versions.junit.get()}"))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
    testRuntimeOnly(libs.slf4j.simple)
    testImplementation(libs.kotest.assertions)
}

// Every type a consumer of this artifact compiles against lives in core, and the
// backends here are internal, so its javadoc jar documents core. On its own it
// would hold no page at all. Named for the artifact rather than the directory,
// like the jar.
dokka {
    moduleName.set("libvault")
    dokkaSourceSets.configureEach {
        sourceRoots.from(rootProject.layout.projectDirectory.dir("libvault-core/src/main/kotlin"))
    }
}

tasks.test {
    // The OS-keyring backends reach Panama; the file/memory/selection tests
    // don't, but the flag is harmless on those.
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.withType<Jar>().configureEach {
    // The artifact is `libvault`, whatever the directory is called.
    manifest { attributes("Implementation-Title" to "libvault") }
}

mavenPublishing {
    // The coordinate consumers already depend on. The directory is named for
    // what is in it, the artifact keeps its name.
    coordinates("dev.hivens", "libvault", project.version.toString())
    pom {
        name.set("libvault")
        description.set("Cross-platform secret storage -- OS keyring with an encrypted-file fallback -- for JVM 22+ via Project Panama.")
    }
}
