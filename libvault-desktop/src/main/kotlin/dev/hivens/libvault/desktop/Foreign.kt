package dev.hivens.libvault.desktop

import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.SymbolLookup
import java.lang.invoke.MethodHandle

/**
 * The one place a Panama downcall handle is bound. Each backend declares the
 * symbols it needs as a name-to-descriptor map and binds them here, so the set
 * of call shapes the library makes is a value the build can read: the shipped
 * GraalVM metadata is rendered from those maps, and a test fails on a handle
 * bound anywhere else, which would be missing from it.
 */

/** A descriptor returning [ret]. */
internal fun call(ret: MemoryLayout, vararg args: MemoryLayout): FunctionDescriptor =
    FunctionDescriptor.of(ret, *args)

/** A descriptor returning nothing. */
internal fun voidCall(vararg args: MemoryLayout): FunctionDescriptor = FunctionDescriptor.ofVoid(*args)

/**
 * Bind every symbol in [downcalls] from this library. Null when one of them is
 * missing, which each backend turns into "this keyring is unavailable" rather
 * than a failure: the library it was built against may be older than the
 * machine it runs on.
 */
internal fun SymbolLookup.bindAll(downcalls: Map<String, FunctionDescriptor>): Map<String, MethodHandle>? {
    val linker = Linker.nativeLinker()
    val handles = HashMap<String, MethodHandle>(downcalls.size * 2)
    for ((name, descriptor) in downcalls) {
        val symbol = find(name).orElse(null) ?: return null
        handles[name] = linker.downcallHandle(symbol, descriptor)
    }
    return handles
}
