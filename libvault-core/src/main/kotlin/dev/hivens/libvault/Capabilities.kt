package dev.hivens.libvault

/** This vault as an [EnumerableVault], or null when it cannot list its keys. Every tier but [VaultTier.None] can. */
public fun SecretVault.asEnumerable(): EnumerableVault? = this as? EnumerableVault

/** This vault as a [DescribableVault], or null when it keeps no metadata for its entries. Every tier but [VaultTier.None] does. */
public fun SecretVault.asDescribable(): DescribableVault? = this as? DescribableVault

/** This vault as a [LabeledVault], or null when it cannot store a label with an entry. Every tier but [VaultTier.None] can. */
public fun SecretVault.asLabeled(): LabeledVault? = this as? LabeledVault

/**
 * This vault as an [UnlockableVault], or null when its store has no lock. Only
 * OS keyrings have one, and of those only Secret Service ever reports itself
 * locked.
 */
public fun SecretVault.asUnlockable(): UnlockableVault? = this as? UnlockableVault

/** This vault as a [MigratableVault], or null when it cannot move its secrets elsewhere. Every tier but [VaultTier.None] can. */
public fun SecretVault.asMigratable(): MigratableVault? = this as? MigratableVault

/**
 * This vault as a [WatchableVault], or null when it offers no change feed. OS
 * keyrings return one, and only Secret Service delivers events through it.
 */
public fun SecretVault.asWatchable(): WatchableVault? = this as? WatchableVault
