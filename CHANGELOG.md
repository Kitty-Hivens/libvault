# Changelog

All notable changes to libvault are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Each release is a
`vX.Y.Z` tag, and its GitHub release carries that version's section below.

## [0.4.2] - 2026-12-23

### Fixed
- Linux: a plain jar or a jlinked runtime on NixOS, or any JDK from nixpkgs,
  found no libdbus, so the Secret Service backend was unavailable and secrets
  fell to the file tier. libdbus is now loaded through `dev.hivens:solibfinder`
  0.1.2, a new dependency of `libvault` that arrives with it, which also looks
  at `-Ddev.hivens.libdbus`, `java.library.path`, `NIX_LD_LIBRARY_PATH` and the
  copy other processes of the same user have open, when nobody else can write
  to it.

## [0.4.1] - 2026-12-18

### Changed

- The native-image metadata the jar ships is rendered from the descriptor maps
  the backends bind their calls from, by a test that fails when the committed
  file drifts from the code, and that refuses a downcall handle bound outside
  those maps. The file says what 0.4.0's said, with its entries in a different
  order, so a native image built against either behaves the same. What changes
  is that a call shape added to a backend can no longer ship without reaching
  the metadata, where before it would have failed in a consumer's native build
  and nowhere else. Linux is the only platform CI builds an image on, which
  left the Windows and macOS shapes with nothing behind them.
- Dependencies: Kotlin 2.5.0 and the Android Gradle Plugin 9.5.3. Builds with
  Gradle 9.9.4. Kotlin 2.5.0 reports a dropped `Result` and a `when` over a
  platform type, both of which this release spells out instead: the teardown
  paths say `bestEffort` where they said `runCatching` and dropped what it
  returned, and the two backends that read a setup result off a `Future`
  declare its type. No behaviour changes with either.

## [0.4.0] - 2026-12-17

Ships the reachability metadata a GraalVM native image needs, so an application
builds one against the jar as it is. The javadoc jars carry the KDoc, and the
smoke harness is out of the published jar.

### Added

- GraalVM native-image metadata in the `libvault` jar, under
  `META-INF/native-image/dev.hivens/libvault/`: every foreign call shape the
  Secret Service, Credential Manager and Keychain bindings use, and the keyring
  service registration `Vault` loads. An application that builds a native image
  needs nothing of its own for libvault beyond
  `--enable-native-access=ALL-UNNAMED`. The jar's `native-image.properties`
  enables `SharedArenaSupport`, which closing a vault needs: the backends bind
  their calls in a shared arena and a native image closes one only with that
  option. The encrypted-file tier needs no metadata: its AES-GCM, PBKDF2 and
  SecureRandom come from the JDK, which native-image registers from the
  reachable `getInstance` calls, and Argon2id is plain Java.
- A check program that drives every tier without user input,
  `./gradlew :libvault-desktop:nativeCheck` as a native image and
  `nativeCheckOnJvm` as the JVM baseline, with `nativeAgentRun` recording what
  a run reaches. CI builds and runs the image on Linux against the published
  jar and its metadata.

### Removed

- The smoke harness is no longer in the published `libvault` jar. It shipped
  in every release from 0.1.0 as `dev.hivens.libvault.SmokeMainKt`, and in
  0.3.0 as `dev.hivens.libvault.desktop.SmokeMainKt`: an interactive harness
  with a public `main`, never API. `./gradlew :libvault-desktop:runSmoke` runs
  it as before.

### Fixed

- The javadoc jar of every artifact held a manifest and not one page. It now
  carries the KDoc, rendered by Dokka. The `libvault` and `libvault-android`
  jars include core's API next to their own, so each documents everything its
  consumers compile against. Every public symbol outside the internal package
  is documented, and the build fails on one that is not.

## [0.3.0] - 2026-10-30

Adds an Android backend and splits the library into three artifacts. Desktop
consumers keep `dev.hivens:libvault` and need no change to their code. Fixes
in the file tier and every desktop backend, two of which could lose secrets.

### Added

- **Android.** `dev.hivens:libvault-android` and `AndroidVault.open(context, config)`.
  The OS keyring tier on Android encrypts secrets with AES-256-GCM under a
  non-exportable Android Keystore key and keeps only the ciphertext, in the
  app's no-backup directory. Same API, tiers, timeouts and failure model as
  the desktop library. A collection gets its own key and file. minSdk 26.
- **`dev.hivens:libvault-core`.** The API, the file, memory and none tiers and
  the backend selection, built for Java 17 with no Panama in it. Both
  `libvault` and `libvault-android` depend on it, so a desktop consumer's
  dependency and imports stay as they were.

### Changed

- The software file tier rereads the file when it changed on disk, and writes
  under an exclusive lock on a sibling `.lock` file. `opTimeoutMs` bounds the
  wait for that lock.
- Linux: the dispatch thread waits 100 ms instead of 25 ms between bus pumps
  when idle. Calls made through the library were never delayed by it, only
  the delivery of incoming signals.
- `Vault` lives in `libvault-core` and finds the desktop keyrings through a
  `ServiceLoader` registration in `libvault`, so the two jars share no package
  and still run on the module path, as module `libvault`. A fat jar has to keep
  `META-INF/services/dev.hivens.libvault.internal.KeyringBackend`.
- Dependencies: BouncyCastle 1.86, SLF4J 2.0.20, and Kotlin 2.4.21, whose
  standard library consumers receive with the library.
- Builds with Gradle 9.7.1.

### Fixed

- The software file tier silently replaced a file it could not open (a
  mistyped passphrase, a changed machine id, hostname or home directory, a
  corrupt or newer file) on the first store, losing every secret in it. Such
  a file is now moved to `<name>.unreadable-<UTC time>` and a new one started.
- Two vaults on one file, in one process or in several, dropped each other's
  records on every write. Writes now reread the file under the lock.
- Windows: a vault without a collection listed every collection's entries as
  its own keys, and `clear()` deleted them. Entries now record their scope in
  the credential's UserName. Entries written before carry none: operations on
  one exact key use them as they always did and a store claims them, while
  `list()` and `clear()` attribute them by name, a slash after the namespace
  meaning a collection.
- Windows: a store refuses to overwrite a target that belongs to another
  scope instead of destroying its secret.
- Linux: the collection's lock state was checked once, at open. A collection
  that locked afterwards (an idle timeout, a screen lock) took every store as
  a success while gnome-keyring kept the item in memory only, and every read
  came back empty. Each store, retrieve, contains, delete and clear now
  checks the collection first, unlocking it where the service does that
  without a prompt, and fails without prompting otherwise. A store also reads
  the secret back before it reports success.
- macOS: storing an existing key with a new label kept the old label.
- Linux: `close()` could tear the D-Bus connection down while the dispatch
  thread was still inside a blocking call on it. Only the dispatch thread
  releases the connection now, and ops still queued at close return their
  default value at once.
- Linux, Windows and macOS: secret values no longer leave unzeroed plaintext
  copies in scratch buffers on the way to and from the keyring. PBKDF2's copy
  of the machine seed is cleared as well.
- `Vault.open` threw when the software file tier could not even be set up, for
  a namespace that is no valid path on the platform. That tier is now skipped
  like any other that did not open.

## [0.2.1] - 2026-06-19

### Fixed

- Linux: the Secret Service backend opens a private D-Bus connection
  (`dbus_bus_get_private`) instead of the process-shared `dbus_bus_get`
  one. A shared connection has a single incoming-message queue, so another
  libdbus user in the same process that runs its own
  `dbus_connection_pop_message` loop (a tray or notification library)
  could pop, and drop, messages destined for this backend, and vice
  versa. A private connection is drained solely by our own dispatch
  thread. `teardown()` now closes the private connection before the
  final unref. (`exit_on_disconnect` was already disabled.)

## [0.2.0] - 2026-06-17

A comprehensive capability pass. Everything is additive: 0.1.0 callers compile
and behave unchanged. The new features live on opt-in sub-interfaces discovered
via `as?` (`vault.asEnumerable()`, `asUnlockable()`, ...), so the five-method
`SecretVault` base stays the same.

### Added

- **Diagnostics.** `Vault.probe(config): List<VaultStatus>` classifies each
  tier without opening a live vault, distinguishing a *locked* keyring
  (`VaultAvailability.Locked`, offer an unlock) from an *absent* one
  (`ServiceUnavailable`, don't). Non-interactive.
- **Enumeration.** `EnumerableVault { list(); clear() }`.
- **Metadata.** `DescribableVault { describe(key): EntryMetadata? }`
  (label / created / modified / attributes).
- **Labels + attributes on store.** `LabeledVault.store(key, secret, label, attributes)`.
- **Interactive unlock / lock** (opt-in). `UnlockableVault { isLocked(); unlock(); lock() }`
  and `VaultConfig.unlockPolicy = IfLocked` / `unlockTimeoutMs`. Linux surfaces
  the Secret Service prompt and waits for `Completed`. Windows/macOS unlock with
  the login session (no-op). Default `Vault.open` never prompts.
- **Change-watch.** `WatchableVault.onWatch(cb)` delivering `VaultChange` from
  Secret Service item signals on Linux (inert on Windows/macOS).
- **Tier migration.** `MigratableVault.migrateTo(target, deleteAfter): MigrationReport`.
- **Custom collections.** `VaultConfig.collection` + `Vault.collections(config)`.
  A real named collection on Linux, a logical key prefix on Windows/macOS.
- **macOS accessibility.** `VaultConfig.accessibility` (`kSecAttrAccessible*`).

### Changed

- Software-file format bumped to **v2** (per-record timestamps + label +
  attributes). v1 files are still read.
- The Linux backend now runs a single dispatch-loop thread (bounded ops +
  persistent watch + transient unlock pump on one connection-safe thread).

### Out of scope (deferred)

- Hardware tier (TPM / Secure Enclave), async/coroutine API, iCloud sync.

## [0.1.0] - 2026-06-17

### Added

- Initial library: `Vault.open(VaultConfig)` returning a tiered `SecretVault`.
- OS-keyring backends over pure Project Panama:
  - Linux/BSD: Freedesktop Secret Service over `libdbus-1` (no runtime
    libsecret, no dbus-java).
  - Windows: Credential Manager / DPAPI over `Advapi32`.
  - macOS: Keychain Services over `Security.framework`.
- AES-256-GCM software-file fallback: versioned header, per-record nonce,
  key-bound AAD, verifier block, atomic writes. MachineBound (PBKDF2) and
  Passphrase (Argon2id) key derivation.
- Memory and None tiers.
- Per-operation and backend-selection timeouts. A locked or wedged keyring
  degrades instead of blocking. On a locked collection the backend declines to
  prompt and falls back.
- `storeString` / `retrieveString` that keep text secrets out of interned
  `String`s.
