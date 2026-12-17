package dev.hivens.libvault.desktop

/**
 * Run [block] and swallow whatever it throws, [Throwable] included, as
 * `runCatching` does.
 *
 * For teardown and native-release paths: there is nothing left to recover
 * there, and a throw would only stop the caller finishing the rest of the
 * teardown. Named rather than written as a `runCatching` whose `Result` the
 * caller drops, because the compiler is right that a dropped `Result` usually
 * hides an error, and the intent belongs in the name instead of in a
 * suppression.
 */
internal inline fun bestEffort(block: () -> Unit) {
    try {
        block()
    } catch (_: Throwable) {
        // Deliberately nothing: see above.
    }
}
