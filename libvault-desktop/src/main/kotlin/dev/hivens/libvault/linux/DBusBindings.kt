package dev.hivens.libvault.linux

import dev.hivens.libvault.desktop.bindAll
import dev.hivens.libvault.desktop.call
import dev.hivens.libvault.desktop.voidCall
import dev.hivens.solibfinder.SoLibFinder
import dev.hivens.solibfinder.SystemLibrary
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.foreign.ValueLayout.ADDRESS
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.invoke.MethodHandle

/**
 * Panama bindings to `libdbus-1` -- the reference D-Bus client shipped on every
 * desktop Linux. Loaded once via [load]; the result holds the client-subset
 * handles the Secret Service backend uses. No dbus-java, no runtime libsecret,
 * no GLib: just the wire protocol over libdbus, the same approach libtray and
 * libnotify take.
 *
 * Constant values and struct shapes track `dbus/dbus.h` upstream.
 */
internal class DBusBindings private constructor(
    val arena: Arena,
    private val handles: Map<String, MethodHandle>,
) {
    fun handle(name: String): MethodHandle =
        handles[name] ?: error("DBus handle not loaded: $name. Add it to DOWNCALLS in DBusBindings.")

    companion object {
        /** Bus types from dbus/dbus-shared.h. */
        const val DBUS_BUS_SESSION: Int = 0

        /** Message type from dbus/dbus-protocol.h. */
        const val DBUS_MESSAGE_TYPE_SIGNAL: Int = 4

        /** Type signatures from dbus/dbus-protocol.h. Single-byte ASCII. */
        const val DBUS_TYPE_INVALID: Byte = 0
        const val DBUS_TYPE_BYTE: Byte = 'y'.code.toByte()
        const val DBUS_TYPE_BOOLEAN: Byte = 'b'.code.toByte()
        const val DBUS_TYPE_UINT64: Byte = 't'.code.toByte()
        const val DBUS_TYPE_STRING: Byte = 's'.code.toByte()
        const val DBUS_TYPE_OBJECT_PATH: Byte = 'o'.code.toByte()
        const val DBUS_TYPE_ARRAY: Byte = 'a'.code.toByte()
        const val DBUS_TYPE_VARIANT: Byte = 'v'.code.toByte()
        const val DBUS_TYPE_STRUCT: Byte = 'r'.code.toByte()  // also '(' ')'
        const val DBUS_TYPE_DICT_ENTRY: Byte = 'e'.code.toByte()  // also '{' '}'

        /**
         * Every libdbus symbol this backend binds, with the descriptor it is
         * bound under. The shipped native-image metadata is rendered from this
         * map, so a call added here reaches the metadata on its own, and a
         * handle bound anywhere else fails the test that renders the file.
         */
        internal val DOWNCALLS: Map<String, FunctionDescriptor> = linkedMapOf(
            // Connection lifecycle
            //
            // PRIVATE connection (dbus_bus_get_private), not the process-shared
            // dbus_bus_get one: this backend drains the bus with its own
            // pop_message loop, and a shared connection's single incoming queue
            // would let another libdbus user in the process (a tray or
            // notification library, say) pop -- and drop -- messages meant for
            // us. A private connection is ours alone.
            "dbus_bus_get_private" to call(ADDRESS, JAVA_INT, ADDRESS),
            // A private connection must be closed before the final unref.
            "dbus_connection_close" to voidCall(ADDRESS),
            "dbus_connection_unref" to voidCall(ADDRESS),
            // exit_on_disconnect defaults TRUE -- a bus restart would call
            // _exit(). We turn it off; a credentials library must not take the
            // host process down with the session bus.
            "dbus_connection_set_exit_on_disconnect" to voidCall(ADDRESS, JAVA_INT),
            "dbus_connection_flush" to voidCall(ADDRESS),
            "dbus_connection_send_with_reply_and_block" to call(ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS),
            // Signal subscription + non-blocking receive (watch + unlock pump)
            "dbus_bus_add_match" to voidCall(ADDRESS, ADDRESS, ADDRESS),
            "dbus_connection_read_write" to call(JAVA_INT, ADDRESS, JAVA_INT),
            "dbus_connection_pop_message" to call(ADDRESS, ADDRESS),

            // Message construction / teardown / inspection
            "dbus_message_new_method_call" to call(ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS),
            "dbus_message_unref" to voidCall(ADDRESS),
            "dbus_message_get_type" to call(JAVA_INT, ADDRESS),
            "dbus_message_get_member" to call(ADDRESS, ADDRESS),
            "dbus_message_get_interface" to call(ADDRESS, ADDRESS),
            "dbus_message_get_path" to call(ADDRESS, ADDRESS),

            // Iterator API
            "dbus_message_iter_init" to call(JAVA_INT, ADDRESS, ADDRESS),
            "dbus_message_iter_init_append" to voidCall(ADDRESS, ADDRESS),
            "dbus_message_iter_append_basic" to call(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS),
            "dbus_message_iter_open_container" to call(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS),
            "dbus_message_iter_close_container" to call(JAVA_INT, ADDRESS, ADDRESS),
            "dbus_message_iter_recurse" to voidCall(ADDRESS, ADDRESS),
            "dbus_message_iter_next" to call(JAVA_INT, ADDRESS),
            "dbus_message_iter_get_arg_type" to call(JAVA_INT, ADDRESS),
            "dbus_message_iter_get_basic" to voidCall(ADDRESS, ADDRESS),
            // Secret values cross as one block, so no per-byte scratch copy of
            // the plaintext is left behind in native memory or on the heap.
            "dbus_message_iter_append_fixed_array" to call(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT),
            "dbus_message_iter_get_fixed_array" to voidCall(ADDRESS, ADDRESS, ADDRESS),

            // Error API
            "dbus_error_init" to voidCall(ADDRESS),
            "dbus_error_is_set" to call(JAVA_INT, ADDRESS),
            "dbus_error_free" to voidCall(ADDRESS),
        )

        /**
         * Load libdbus and bind every symbol in [DOWNCALLS]. Returns null when
         * the library is absent or any symbol is missing -- the Linux backend
         * then reports unavailable and selection degrades to the file fallback.
         *
         * The dynamic linker finds libdbus by name on most systems. Where it
         * does not, as on NixOS, [SoLibFinder] looks further, and logs what
         * to set when nothing is found.
         */
        fun load(): DBusBindings? {
            val arena = Arena.ofShared()
            val lookup = SoLibFinder.open(SystemLibrary.DBUS, arena) ?: run {
                arena.close()
                return null
            }
            val handles = lookup.bindAll(DOWNCALLS) ?: run {
                arena.close()
                return null
            }
            return DBusBindings(arena, handles)
        }
    }

    /** `DBusError` -- allocate-and-forget; we never read fields, only is_set. 32 bytes. */
    val errorLayout: MemoryLayout = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("name"),
        ValueLayout.ADDRESS.withName("message"),
        ValueLayout.JAVA_INT.withName("flags"),
        MemoryLayout.paddingLayout(4),
        ValueLayout.ADDRESS.withName("padding1"),
    )

    /**
     * `DBusMessageIter` -- a stack cursor libdbus declares "small" but never
     * sizes in the public ABI. Real struct is 72 bytes on x86_64 / aarch64; a
     * 64-byte buffer let libdbus write 8 bytes past it on every iter call.
     * Reserve 80.
     *
     * Backed by JAVA_LONG, not JAVA_BYTE: the struct holds pointers and must be
     * 8-byte aligned. A `sequenceLayout(80, JAVA_BYTE)` has byteAlignment() == 1,
     * so `Arena.allocate` would only guarantee 1-byte alignment -- it happens to
     * survive on x86_64 glibc (malloc returns 16-byte-aligned) but is undefined
     * on strict-alignment aarch64. 10 longs = 80 bytes, alignment 8.
     */
    val messageIterLayout: MemoryLayout = MemoryLayout.sequenceLayout(10, ValueLayout.JAVA_LONG)
}

/** Allocate a UTF-8 NUL-terminated string in this arena. */
internal fun Arena.allocateUtf8(s: String): MemorySegment {
    val bytes = s.toByteArray(Charsets.UTF_8)
    val segment = allocate((bytes.size + 1).toLong())
    if (bytes.isNotEmpty()) {
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.size)
    }
    segment.set(ValueLayout.JAVA_BYTE, bytes.size.toLong(), 0)
    return segment
}
