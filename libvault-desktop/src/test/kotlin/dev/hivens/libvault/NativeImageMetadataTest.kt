package dev.hivens.libvault

import dev.hivens.libvault.linux.DBusBindings
import dev.hivens.libvault.macos.SecurityBindings
import dev.hivens.libvault.windows.Win32Bindings
import io.kotest.matchers.shouldBe
import org.junit.jupiter.api.Test
import java.io.File
import java.lang.foreign.AddressLayout
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.MemoryLayout
import java.lang.foreign.ValueLayout

/**
 * Keeps the GraalVM native-image metadata shipped in the jar in step with the
 * code. A native image makes only the foreign calls and the reflective lookups
 * registered at build time, so a call shape added without updating the file
 * would fail in a consumer's native build and nowhere else. Linux is the only
 * platform CI builds an image on, which leaves the Windows and macOS shapes
 * with nothing but this test behind them.
 *
 * It renders the file from the descriptor maps the backends bind from and from
 * the service registrations in the resources, and fails when the committed file
 * differs.
 *
 * To regenerate: `LIBVAULT_WRITE_NATIVE_METADATA=1 ./gradlew :libvault-desktop:test --tests '*NativeImageMetadataTest'`.
 */
class NativeImageMetadataTest {

    @Test
    fun `shipped native-image metadata matches the code`() {
        val expected = render()
        val file = File(METADATA_PATH)
        if (System.getenv("LIBVAULT_WRITE_NATIVE_METADATA") == "1") {
            file.parentFile.mkdirs()
            file.writeText(expected)
        }
        check(file.exists()) { "$METADATA_PATH is missing, regenerate it (see the class KDoc)" }
        // A Windows checkout may turn the file's line endings into CRLF.
        file.readText().replace("\r\n", "\n") shouldBe expected
    }

    @Test
    fun `downcall handles are bound in one place only`() {
        // Everything the rendered file knows about comes from the descriptor
        // maps Foreign.kt binds. A handle bound anywhere else would be missing
        // from it, and an upcall stub needs a section this renderer does not
        // write yet.
        val sources = File(SOURCE_ROOT).walkTopDown().filter { it.extension == "kt" }
        val binders = sources.filter { ".downcallHandle(" in it.readText() }.map { it.name }.toSet()
        binders shouldBe setOf("Foreign.kt")
        val upcallers = sources.filter { ".upcallStub(" in it.readText() }.map { it.name }.toList()
        upcallers shouldBe emptyList()
    }

    private fun render(): String {
        val downcalls = (
            DBusBindings.DOWNCALLS.values +
                SecurityBindings.SECURITY_DOWNCALLS.values +
                SecurityBindings.CORE_FOUNDATION_DOWNCALLS.values +
                Win32Bindings.DOWNCALLS.values
            ).map(::signature).distinct().sorted()

        // Each provider is instantiated reflectively by the ServiceLoader call
        // in core's Vault, from a file that has to survive into the image.
        val services = File(SERVICES_DIR).listFiles().orEmpty().sortedBy { it.name }
        val reflection = services.flatMap { file -> providersIn(file).map { """{ "type": "$it" }""" } }
        val resources = services.map { """{ "glob": "META-INF/services/${it.name}" }""" }

        return buildString {
            append("{\n")
            append("  \"reflection\": [\n").append(reflection.joinToString(",\n") { "    $it" }).append("\n  ],\n")
            append("  \"resources\": [\n").append(resources.joinToString(",\n") { "    $it" }).append("\n  ],\n")
            append("  \"foreign\": {\n")
            append("    \"downcalls\": [\n").append(downcalls.joinToString(",\n") { "      $it" }).append("\n    ]\n")
            append("  }\n")
            append("}\n")
        }
    }

    /** The provider class names in a `META-INF/services` file, comments and blanks left out. */
    private fun providersIn(file: File): List<String> =
        file.readLines().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }

    private fun signature(descriptor: FunctionDescriptor): String {
        val returnType = descriptor.returnLayout().map(::typeName).orElse("void")
        val parameters = descriptor.argumentLayouts().joinToString(", ") { "\"${typeName(it)}\"" }
        return """{ "returnType": "$returnType", "parameterTypes": [$parameters] }"""
    }

    private fun typeName(layout: MemoryLayout): String = when {
        layout is AddressLayout -> "void*"
        layout is ValueLayout -> when (layout.carrier()) {
            Int::class.javaPrimitiveType -> "jint"
            Long::class.javaPrimitiveType -> "jlong"
            Double::class.javaPrimitiveType -> "jdouble"
            Float::class.javaPrimitiveType -> "jfloat"
            Boolean::class.javaPrimitiveType -> "jboolean"
            Byte::class.javaPrimitiveType -> "jbyte"
            Short::class.javaPrimitiveType -> "jshort"
            Char::class.javaPrimitiveType -> "jchar"
            else -> error("no native-image name for $layout")
        }
        else -> error("a struct or sequence layout in a call needs its own metadata entry: $layout")
    }

    private companion object {
        const val SOURCE_ROOT = "src/main/kotlin"
        const val SERVICES_DIR = "src/main/resources/META-INF/services"
        const val METADATA_PATH = "src/main/resources/META-INF/native-image/dev.hivens/libvault/reachability-metadata.json"
    }
}
