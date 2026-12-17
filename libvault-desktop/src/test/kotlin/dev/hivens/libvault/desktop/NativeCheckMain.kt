package dev.hivens.libvault.desktop

import dev.hivens.libvault.KeyDerivation
import dev.hivens.libvault.SecretVault
import dev.hivens.libvault.Vault
import dev.hivens.libvault.VaultConfig
import dev.hivens.libvault.VaultTier
import dev.hivens.libvault.asDescribable
import dev.hivens.libvault.asEnumerable
import dev.hivens.libvault.asLabeled
import dev.hivens.libvault.asUnlockable
import dev.hivens.libvault.asWatchable
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess

/**
 * Non-interactive check of every tier, built as a GraalVM native image by
 * `nativeCheckBuild` and run by `nativeCheck`. What a consumer's native build
 * sees: a missing foreign downcall, an unregistered service provider or a
 * packaging mistake fails here rather than in their application.
 *
 * A program rather than a test, because a native image of the test framework
 * would carry metadata of its own and say nothing about the library's.
 *
 * Exits non-zero on the first failed step. The OS keyring is required: the
 * whole point is to drive the Panama bindings, so a run without a reachable
 * keyring is no check at all. Set `LIBVAULT_NATIVE_CHECK_KEYRING=skip` where
 * there is deliberately none (a headless box with no Secret Service).
 */
public fun main() {
    val log = LoggerFactory.getLogger("libvault.NativeCheck")
    val failures = mutableListOf<String>()

    fun check(what: String, ok: Boolean) {
        if (ok) log.info("ok: {}", what) else failures += what
    }

    val namespace = "dev.hivens.libvault.nativecheck"

    // 1. Probing every tier, which opens and closes the keyring backend once.
    val statuses = Vault.probe(
        VaultConfig(
            namespace = namespace,
            preferredTiers = listOf(VaultTier.OsKeyring, VaultTier.SoftwareFile, VaultTier.Memory, VaultTier.None),
        ),
    )
    statuses.forEach { log.info("probe: tier={} backend={} availability={}", it.tier, it.backend, it.availability) }
    check("probe reports every tier", statuses.size == 4)

    // The collection listing, which on Linux is a second round of D-Bus calls.
    log.info("collections: {}", Vault.collections(VaultConfig(namespace = namespace)))

    // 2. The OS keyring, through the ServiceLoader registration and the
    //    platform's native bindings.
    val keyringSkipped = System.getenv("LIBVAULT_NATIVE_CHECK_KEYRING") == "skip"
    Vault.open(VaultConfig(namespace = namespace, preferredTiers = listOf(VaultTier.OsKeyring))).use { vault ->
        log.info("keyring open: tier={} backend={} secure={}", vault.tier, vault.backend, vault.secure)
        if (vault.tier != VaultTier.OsKeyring) {
            if (keyringSkipped) {
                log.warn("no OS keyring here and LIBVAULT_NATIVE_CHECK_KEYRING=skip, the native bindings went untested")
            } else {
                failures += "the OS keyring tier opened as ${vault.tier}"
            }
        } else {
            vault.asUnlockable()?.let { log.info("isLocked: {}", it.isLocked()) }
            // A watch registration, which on Linux adds a signal match rule.
            vault.asWatchable()?.onWatch { log.info("watch: {}", it) }?.use {
                roundTrip(vault, "keyring", ::check)
            } ?: roundTrip(vault, "keyring", ::check)
            check("keyring clear removes what the check stored", (vault.asEnumerable()?.clear() ?: -1) >= 0)
        }
    }

    // 3. The encrypted-file tier under both derivations: PBKDF2-HMAC-SHA256
    //    and AES-GCM from the JDK, Argon2id from BouncyCastle.
    val dir = Files.createTempDirectory("libvault-native-check")
    try {
        fileTier(dir.resolve("machine.bin"), KeyDerivation.MachineBound, "machine-bound", ::check)
        fileTier(dir.resolve("pass.bin"), KeyDerivation.Passphrase("native-check".toCharArray()), "passphrase", ::check)
    } finally {
        Files.walk(dir).sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
    }

    // 4. The tiers with no backend of their own.
    Vault.open(VaultConfig(namespace = namespace, preferredTiers = listOf(VaultTier.Memory))).use { vault ->
        check("memory tier opens", vault.tier == VaultTier.Memory)
        roundTrip(vault, "memory", ::check)
    }
    Vault.open(VaultConfig(namespace = namespace, preferredTiers = listOf(VaultTier.None))).use { vault ->
        check("none tier opens", vault.tier == VaultTier.None)
        check("none tier stores nothing", !vault.store("key", byteArrayOf(1)))
    }

    if (failures.isEmpty()) {
        log.info("native check passed")
    } else {
        failures.forEach { log.error("FAILED: {}", it) }
        exitProcess(1)
    }
}

private fun fileTier(
    path: Path,
    derivation: KeyDerivation,
    name: String,
    check: (String, Boolean) -> Unit,
) {
    val log = LoggerFactory.getLogger("libvault.NativeCheck")
    val config = VaultConfig(
        namespace = "dev.hivens.libvault.nativecheck",
        preferredTiers = listOf(VaultTier.SoftwareFile),
        softwareFilePath = path,
        keyDerivation = derivation,
    )
    Vault.open(config).use { vault ->
        log.info("file tier open: backend={} derivation={}", vault.backend, name)
        check("$name file tier opens", vault.tier == VaultTier.SoftwareFile)
        roundTrip(vault, "$name file", check)
    }
    // Reopened, so the key is re-derived from the salt on disk and the entry
    // the round-trip left behind decrypts under it.
    Vault.open(config).use { vault ->
        check("$name file tier reads back what the first open wrote", vault.retrieve("labeled") != null)
    }
}

/** Store, read back, describe, list and delete one entry. */
private fun roundTrip(vault: SecretVault, where: String, check: (String, Boolean) -> Unit) {
    val secret = "native-check-secret".toByteArray()
    check("$where store", vault.store("round-trip", secret))
    check("$where retrieve returns the stored bytes", vault.retrieve("round-trip").contentEquals(secret))
    check("$where contains", vault.contains("round-trip"))

    vault.asLabeled()?.let {
        check("$where labeled store", it.store("labeled", secret, "Native check", mapOf("kind" to "check")))
    }
    vault.asDescribable()?.let {
        check("$where describe returns metadata", it.describe("labeled") != null)
    }
    vault.asEnumerable()?.let {
        check("$where list holds the stored keys", it.list().containsAll(listOf("round-trip", "labeled")))
    }

    check("$where delete", vault.delete("round-trip"))
    check("$where retrieve after delete is null", vault.retrieve("round-trip") == null)
}
