# PLAN.md — OpenSSL 3.x on ESP-IDF with a PSA Crypto provider

## Mission

Build a small, reproducible proof of concept that runs **upstream OpenSSL `libcrypto`** on an ESP32 target under ESP-IDF, while delegating selected cryptographic operations to the **native TF-PSA-Crypto / ESP-IDF PSA Crypto implementation** through an OpenSSL 3 provider.

The first milestone is not a TLS port and not a replacement for ESP-IDF's Mbed TLS integration. It is an experiment in reusing OpenSSL's higher-level `libcrypto` facilities (initially EVP and, later, X.509 / ASN.1 / PKCS) while retaining PSA Crypto as the cryptographic implementation and hardware-abstraction boundary.

Treat the supplied repositories and toolchain as the source of truth:

- OpenSSL source repository (upstream checkout supplied by the user).
- ESP-IDF checkout, including its TF-PSA-Crypto / PSA Crypto component and target-specific drivers.
- ESP-IDF-provided cross-compilation toolchain and build environment.

Do not assume Linux, POSIX, dynamic loading, filesystem access, or a conventional OS exists on the target.

## Guiding architecture

```text
Application
    |
    | OpenSSL EVP / libcrypto APIs
    v
OpenSSL 3.x libcrypto
    |
    | statically registered PSA provider
    v
OpenSSL PSA provider (this project)
    |
    | PSA Crypto API
    v
ESP-IDF TF-PSA-Crypto
    |
    +-- software implementations
    +-- ESP-IDF crypto drivers / hardware acceleration
    +-- ESP-IDF entropy integration
```

The provider is the integration boundary. Keep it as portable as practical: it should depend on OpenSSL's public provider interfaces and the PSA Crypto API, not on ESP-IDF internals. ESP-IDF-specific configuration, entropy, drivers, and build glue should remain outside the provider wherever possible.

The first implementation should be statically linked and statically registered with OpenSSL. Do not rely on loading a provider `.so`/`.dll`/`.dylib` or on OpenSSL configuration files stored on a filesystem.

## Non-goals for the initial milestone

- Do not port `libssl` or implement TLS.
- Do not replace ESP-IDF's existing Mbed TLS or PSA Crypto components.
- Do not fork or modify OpenSSL algorithm implementations to call PSA directly.
- Do not implement every OpenSSL provider operation.
- Do not introduce a custom cryptographic API for applications.
- Do not claim FIPS validation or security certification.
- Do not make performance claims before measuring on hardware.
- Do not add PQC algorithms in the first milestone; preserve a design that does not prevent adding them later.

## Repository reconnaissance — do this before coding

Inspect the supplied checkouts and report findings before making architectural changes.

### OpenSSL

1. Record the exact OpenSSL version, commit, and supported target/build configuration.
2. Read the provider documentation and inspect the in-tree provider examples and implementations.
3. Identify the public provider dispatch interfaces needed for:
   - digest,
   - MAC,
   - cipher / AEAD,
   - signature,
   - key management,
   - key exchange,
   - random generation.
4. Identify which provider operations are required for the proposed EVP use cases, and which can be deferred.
5. Inspect OpenSSL's static provider registration mechanisms. Determine the smallest supported way to register a built-in provider without dynamic module loading.
6. Identify OpenSSL platform dependencies that remain when building static `libcrypto` for a bare-metal / ESP-IDF environment:
   - allocator and memory functions,
   - threading / locking,
   - time,
   - entropy and RAND,
   - file and directory operations,
   - sockets,
   - dynamic loading,
   - stdio and diagnostics,
   - atomics and compiler/runtime support.
7. Prefer supported OpenSSL configuration options and public APIs. Avoid patching OpenSSL internals unless a concrete blocker is demonstrated.

### ESP-IDF and TF-PSA-Crypto

1. Record ESP-IDF version/commit, target chip, toolchain version, and TF-PSA-Crypto version/commit.
2. Identify the exact PSA Crypto headers, component name, Kconfig options, configuration headers, and build integration used by this ESP-IDF checkout.
3. Confirm which PSA algorithms and key types are enabled for the selected target.
4. Determine how PSA Crypto is initialized and how entropy is supplied. Do not invent a separate RNG path if ESP-IDF already configures one.
5. Identify which PSA operations are backed by hardware drivers on the selected target.
6. Inspect existing ESP-IDF examples and tests using PSA Crypto.
7. Establish the correct way for an ESP-IDF component to depend on and link against the native PSA Crypto implementation. Do not copy TF-PSA-Crypto into this project if ESP-IDF already supplies it.

### Reconnaissance deliverable

Create a short `docs/reconnaissance.md` containing:

- versions and commits,
- target and toolchain,
- relevant OpenSSL provider interfaces,
- relevant PSA API availability,
- build/configuration dependencies,
- known gaps and risks,
- proposed minimal build strategy.

Do not proceed to a large implementation if the reconnaissance shows that the chosen OpenSSL revision cannot be built or statically registered in the supplied environment without invasive changes. Report the blocker and propose the smallest alternative.

## Proposed project layout

Adapt this layout to the existing repository conventions; do not create unnecessary wrappers or duplicate upstream source.

```text
project/
├── PLAN.md
├── CMakeLists.txt
├── components/
│   └── openssl_psa_provider/
│       ├── CMakeLists.txt
│       ├── include/
│       └── src/
│           ├── provider.c
│           ├── digest.c
│           ├── signature.c
│           ├── keymgmt.c
│           └── ...
├── main/
│   ├── CMakeLists.txt
│   └── app_main.c
├── config/
│   ├── openssl_config.h
│   └── ...
├── scripts/
│   └── ...
└── docs/
    ├── reconnaissance.md
    ├── architecture.md
    └── measurements.md
```

OpenSSL itself and ESP-IDF should remain external supplied checkouts, unless the user explicitly asks for a workspace/manifest that pins them. Do not silently vendor large repositories or modify their tracked files.

## Implementation phases

### Phase 0 — Establish a clean baseline

1. Create a minimal ESP-IDF application for the supplied target.
2. Build, flash, and run a baseline application using the supplied ESP-IDF toolchain.
3. Add a PSA Crypto smoke test using the native ESP-IDF component:
   - initialize PSA as required by this ESP-IDF version,
   - obtain random bytes,
   - compute a SHA-256 hash,
   - perform one symmetric operation if enabled.
4. Record baseline flash, static RAM, heap, and stack information where the tooling supports it.
5. Keep the baseline build reproducible using documented commands.

**Acceptance criteria**

- The unmodified ESP-IDF toolchain builds the baseline.
- The firmware runs on the selected hardware.
- PSA Crypto calls work without OpenSSL.
- The exact target and build commands are documented.

### Phase 1 — Build upstream OpenSSL `libcrypto` for the target

1. Start with the smallest OpenSSL configuration that can produce a static `libcrypto` for the ESP-IDF target.
2. Prefer OpenSSL's supported `Configure` options and a dedicated target configuration over an ad-hoc collection of source-file exclusions.
3. Disable features that are demonstrably unnecessary or unavailable on the target, such as:
   - shared libraries,
   - dynamic engines / dynamic providers,
   - unnecessary command-line applications and tests,
   - sockets and networking,
   - unnecessary filesystem functionality,
   - threading only if the resulting OpenSSL build and application are genuinely single-threaded or use a supported locking strategy.
4. Do not blindly copy `no-threads`, `no-dso`, `no-sock`, or other options from another port. Verify each option against the chosen OpenSSL version and inspect the resulting configuration.
5. Determine how OpenSSL will obtain entropy. For the first bring-up, use a clearly documented, supported RAND integration that ultimately obtains entropy from ESP-IDF's configured PSA / hardware RNG path. Never use a deterministic or weak fallback.
6. Resolve platform dependencies in a small, isolated adaptation layer. Keep patches minimal and document every one.
7. Link a tiny firmware that calls an OpenSSL `libcrypto` API (initially a digest operation) without registering the PSA provider yet.

**Acceptance criteria**

- A static upstream OpenSSL `libcrypto` is linked into an ESP-IDF application.
- The firmware boots and calls at least one OpenSSL API successfully.
- No Linux, POSIX OS, dynamic loader, or filesystem is required at runtime.
- The build records the exact OpenSSL configuration and any local patches.
- No weak entropy fallback or silent error suppression is present.

**Important design check**

A digest-only smoke test does not prove that OpenSSL's default provider or RAND subsystem is correctly integrated. Record which provider supplies the digest and which entropy implementation is active. The eventual application must not accidentally use OpenSSL's default software algorithms when the intention is to test PSA delegation.

### Phase 2 — Implement a statically registered PSA provider

Create a minimal OpenSSL 3 provider that is compiled into the firmware and registered through a supported static/built-in provider mechanism.

1. Implement provider initialization and teardown.
2. Implement provider query-operation handling.
3. Advertise only algorithms that are actually implemented and enabled in PSA.
4. Add a clear provider identity/version string for diagnostics.
5. Make provider registration deterministic and independent of filesystem configuration.
6. Add tests proving that an EVP operation explicitly fetches the implementation from the PSA provider.
7. Do not advertise an algorithm merely because PSA defines its identifier. Check target configuration and operation support.

**First algorithm: SHA-256**

Implement the OpenSSL digest dispatch using PSA hash operations:

- context allocation and destruction,
- initialization,
- update,
- finalization,
- one-shot digest if required by the OpenSSL dispatch contract,
- parameter reporting,
- correct error mapping,
- correct cleanup after partial failure.

Use PSA multipart hash operations where appropriate. Ensure the provider context owns and correctly manages its PSA operation state.

**Acceptance criteria**

- OpenSSL can fetch SHA-256 from the custom provider.
- The fetched digest is demonstrably implemented through `psa_hash_*`.
- Known-answer tests pass.
- Incremental and one-shot behavior are tested where supported.
- Invalid call sequences and PSA failures return errors rather than fabricated output.
- A negative test confirms that disabling the PSA SHA-256 capability makes the provider stop advertising it.

### Phase 3 — Add asymmetric signing and PSA-backed key management

This phase is deliberately split into operation support and key representation. Do not start by attempting a universal `EVP_PKEY` bridge.

#### 3A. Signature operations

Start with ECDSA using a supported curve and hash configuration.

- Map OpenSSL signature parameters to PSA algorithm identifiers.
- Use PSA signing and verification operations.
- Handle message-digest versus pre-hashed signing semantics correctly.
- Respect PSA key policies and permitted algorithms.
- Handle signature encoding differences explicitly. OpenSSL commonly expects ASN.1 DER-encoded ECDSA signatures, while PSA's signature representation may be fixed-width `r || s`. Implement and test conversion at the provider boundary if required.
- Test malformed signatures and mismatched keys.

Add RSA-PSS only after ECDSA works and the target's PSA configuration supports the required key type and algorithm.

#### 3B. Key management

Design a provider key representation that can express both:

- imported public key material, and
- a reference to a PSA-managed private key that is not exportable.

The PSA key reference must preserve at least the key identifier, key type, bit size, permitted usage, and algorithm policy as needed by the OpenSSL provider operations.

Important constraints:

- Do not export private key material just to satisfy an OpenSSL abstraction.
- Do not assume a PSA key identifier is globally persistent or portable across firmware boots.
- Define ownership and lifetime rules for PSA key handles.
- Define what happens when a referenced key is destroyed or becomes unavailable.
- Ensure key duplication and export operations do not accidentally expose non-exportable private keys.
- Use public OpenSSL provider interfaces; do not depend on private `EVP_PKEY` internals.

**Acceptance criteria**

- An EVP signing operation uses a PSA-managed private key without exporting its private material.
- Verification works with a public key.
- OpenSSL and PSA signature formats are correctly translated.
- Key policy violations fail closed.
- The supported key import/export/duplication semantics are documented and tested.

### Phase 4 — Add the minimum supporting primitives

Only add algorithms needed by a concrete higher-level use case.

Suggested order:

1. HMAC through `psa_mac_*`.
2. AES-GCM through `psa_aead_*`.
3. HKDF if required by the chosen application.
4. ECDH through `psa_raw_key_agreement()`.
5. Random generation through a carefully designed RAND integration, if OpenSSL's own RAND path cannot already be safely and correctly connected to ESP-IDF entropy.

For each algorithm:

- implement only the required EVP/provider operations,
- check parameter semantics and tag handling,
- test zero-length and boundary inputs,
- test authentication failure,
- check in-place and out-of-place buffer behavior where relevant,
- verify that no unsupported mode is advertised.

Do not implement low-level OpenSSL legacy APIs unless a specific higher-level component requires them.

### Phase 5 — Demonstrate higher-level OpenSSL functionality

The first end-to-end demonstration should prove the original architectural rationale: OpenSSL handles higher-level objects and workflows, while PSA performs the cryptographic operations.

Recommended first demonstration:

1. Parse an X.509 certificate using OpenSSL.
2. Parse or construct the corresponding public key.
3. Verify a certificate signature using an EVP operation fetched from the PSA provider.
4. Verify a short certificate chain if the required OpenSSL X.509 functionality works in the constrained build.

Then investigate, in separate steps:

- PEM parsing (which may introduce BIO and I/O dependencies),
- DER-only certificate input to avoid filesystem and BIO assumptions,
- PKCS#8 key parsing,
- CMS / PKCS#7,
- certificate request parsing and verification.

Be precise about what is delegated to PSA. ASN.1 parsing and certificate policy processing remain OpenSSL work; signature verification should be traceably delegated to PSA.

**Acceptance criteria**

- A DER-encoded certificate is parsed by OpenSSL on the MCU.
- Its signature is verified through the PSA provider.
- A test with a modified certificate fails.
- The firmware does not need a filesystem or command-line environment.
- The exact OpenSSL and PSA code paths are documented.

## Testing strategy

Use host and target tests; neither is sufficient alone.

### Host-side provider tests

Where practical, build the provider as a normal OpenSSL provider on the host and connect it to TF-PSA-Crypto. This enables faster iteration and use of OpenSSL's test utilities.

Host testing must not replace target testing: differences in PSA configuration, drivers, integer sizes, alignment, toolchain, and memory constraints can expose target-only defects.

### Target tests

Run tests on physical hardware for:

- provider registration and algorithm fetch,
- known-answer tests,
- sign/verify,
- key policy failures,
- entropy/RAND operation,
- certificate signature verification,
- memory and stack behavior.

### Cross-checks

For each supported algorithm, compare outputs against an independent known-good implementation or published test vectors. Do not use only OpenSSL on both sides of a test.

### Negative and robustness tests

Include:

- invalid parameters,
- truncated input,
- malformed DER,
- unsupported algorithm identifiers,
- PSA errors,
- invalid key IDs,
- revoked/destroyed keys,
- signature tampering,
- AEAD tag failure,
- repeated init/update/final/free cycles,
- allocation failure where practical.

## Resource and performance measurements

Record measurements separately for the baseline ESP-IDF application, OpenSSL without the PSA provider, and OpenSSL with the PSA provider.

At minimum record:

- firmware flash size,
- static RAM,
- heap before and after initialization,
- peak heap during each operation,
- stack high-water mark for each operation,
- execution time,
- provider and algorithm initialization overhead,
- number and size of allocations where measurable.

Measure at least:

- SHA-256,
- ECDSA sign and verify,
- RSA-PSS if implemented,
- AES-GCM if implemented,
- DER certificate parsing,
- certificate signature verification.

Do not compare unlike configurations. Record compiler optimization, logging level, clock configuration, target revision, OpenSSL configuration, PSA configuration, and whether hardware acceleration was active.

Store results in `docs/measurements.md`.

## Security and correctness requirements

- Never implement cryptographic algorithms in the provider when PSA already supplies the required operation.
- Never silently fall back from the PSA provider to OpenSSL's default provider for an algorithm intended to be PSA-backed.
- Tests must explicitly fetch algorithms by provider or otherwise verify the selected provider.
- Do not log secrets, private key material, entropy, or sensitive intermediate buffers.
- Preserve PSA key policies and non-exportability.
- Handle all allocation and PSA operation failures.
- Clear sensitive temporary buffers using appropriate secure-cleansing APIs.
- Do not claim constant-time behavior unless it is provided and documented by the underlying PSA implementation.
- Do not claim FIPS compliance or certification.
- Keep the cryptographic boundary explicit in documentation and tests.

## Build and maintenance requirements

- Keep OpenSSL and ESP-IDF source checkouts unmodified whenever possible.
- Keep local OpenSSL patches small, version-specific, and documented.
- Do not copy OpenSSL source files into the project merely to bypass its build system.
- Make the build reproducible from the supplied repository revisions and ESP-IDF environment.
- Document required environment setup and exact commands.
- Prefer ESP-IDF component dependencies and CMake integration over custom build-system replacement.
- Avoid network downloads during the firmware build. Dependencies should come from the supplied checkouts.
- Do not add a package manager, submodule, or vendored dependency without a clear need and explicit documentation.

## Codex working instructions

Work incrementally. At the start of each phase:

1. Inspect the current repository state and existing changes.
2. Read the relevant upstream headers, implementation, and documentation from the supplied checkouts.
3. State the proposed change and the files it will touch.
4. Implement the smallest vertical slice.
5. Build and run the relevant tests before proceeding.
6. Summarize what was proven, what remains unproven, and any deviations from this plan.

Do not assume an API exists based on memory or online examples. Confirm signatures and semantics in the exact checked-out versions.

Do not make broad changes to OpenSSL or ESP-IDF. If a necessary upstream modification appears unavoidable, first explain why a public API or build configuration is insufficient and isolate the smallest patch.

Do not silently skip failed tests. Report toolchain, build, flash, or hardware limitations explicitly.

At the end of each phase, update:

- this plan's status checklist,
- `docs/reconnaissance.md` or `docs/architecture.md` as appropriate,
- build and test instructions,
- known limitations.

## Initial status checklist

- [x] Phase 0: ESP-IDF baseline and native PSA smoke test (Linux + ESP32-P4)
- [x] Reconnaissance: OpenSSL / ESP-IDF / TF-PSA versions and build constraints
- [x] Phase 1: Static upstream OpenSSL `libcrypto` linked into firmware (Linux + ESP32-P4)
- [x] Phase 2: Statically registered provider with PSA-backed SHA-256 (Linux 33 tests; P4 33 tests; `SMOLSSL_FORCE_NO_SHA256` negative check)
- [x] Phase 3A: PSA-backed ECDSA signature operations (P-256; DER ↔ r‖s; sign+verify)
- [x] Phase 3B: PSA-backed opaque key management (non-exportable key ids)
- [x] Phase 4: AES-GCM, ECDH, HMAC-SHA256 via PSA (TLS-oriented)
- [x] Phase 5: OpenSSL X.509 parsing and PSA-backed certificate signature verification
- [x] Measurements and reproducible documentation (MCU heap/stack/timing recorded; HW-accel attribution still indirect)

### Current PoC slice status (2026-12-18)

- Linux: `RESULT: PASS (74 tests)` after Phase 3B+4 (SHA-256, ECDSA, X.509,
  opaque keys, AES-GCM, ECDH, HMAC-SHA256).
- Negative capability: `./scripts/check_sha256_disabled.sh` → provider stops
  advertising SHA-256 (`RESULT: PASS (13 tests)`).
- On P4 rev v1.0, PSA ECDSA uses software (driver logs that the ECDSA
  peripheral is unsupported on this revision).
- TLS-over-PPP prefers `?provider=psa` for algorithms the PSA provider
  implements (AES-GCM TLS AAD mode, ECDH ephemeral keygen default, SHA-256,
  HMAC); default provider remains loaded for PEM/decoders and gaps.
- Opaque keys: `smolssl_ec_pkey_from_psa_id()`, `psa-key-id` / `psa-purpose`
  params; private material never exported from the provider.
- Next: deepen TLS key import into opaque PSA ids; optional HKDF/RAND provider.

## Definition of success for the initial proof of concept

The initial proof of concept is successful when an ESP-IDF firmware running on the selected ESP32 target:

1. links upstream OpenSSL `libcrypto` statically,
2. registers the custom PSA provider without dynamic loading,
3. fetches SHA-256 explicitly from that provider,
4. performs the hash through the native ESP-IDF PSA Crypto implementation,
5. demonstrates at least one higher-level OpenSSL operation (preferably X.509 certificate signature verification) whose cryptographic verification is delegated to PSA,
6. reports reproducible flash, RAM, heap, stack, and timing measurements.

The first milestone should stop there. Expand into more algorithms and higher-level formats only after the architecture and resource costs are demonstrated.
