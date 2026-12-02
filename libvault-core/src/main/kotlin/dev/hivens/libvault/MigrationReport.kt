package dev.hivens.libvault

/**
 * Outcome of a [MigratableVault.migrateTo]. [copied] keys are now in the target;
 * [deleted] were removed from the source (only when `deleteAfter` was set);
 * [failures] lists keys that could not be read or written.
 */
public data class MigrationReport(
    /** How many keys the source listed, each of which the migration tried to copy. */
    public val attempted: Int,
    /** How many keys the target confirmed storing. */
    public val copied: Int,
    /** How many copied keys were then removed from the source. Zero unless `deleteAfter` was set. */
    public val deleted: Int,
    /** Keys that could not be read from the source or that the target did not confirm. They stay in the source. */
    public val failures: List<String>,
) {
    /** True when every attempted key copied and nothing failed. */
    public val complete: Boolean get() = failures.isEmpty() && copied == attempted
}
