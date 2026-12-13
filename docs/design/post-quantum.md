# Post-quantum signatures in the V5 laboratory

13 December 2026 · Development only · No real funds

This experiment asks whether Time can keep an account safe if an attacker learns how to forge one family of signatures. On a new laboratory chain a payment needs the existing Ed25519 authorization **and** ML-DSA-87 **and** SLH-DSA-SHA2-256s. The latter two use different mathematical assumptions, lattice problems in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and hash functions in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). Every participating node must enforce the same rule. This is an experimental combination. Neither the integration nor the two RustCrypto PQ implementations have an independent audit we can rely on here.

The [5 December joint disclosure](https://www.anthropic.com/news/joint-statement-cryptography) says its findings do not affect NIST's PQ standards and are separate from the lattice papers. It withholds the methods. It does not establish whether Time's Ed25519 implementation is affected. [NIST's assessment](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) supports continuing migration. No test can certify immunity to future AI discoveries. An attacker controlling the signing process, a malicious verifier update or a flaw shared across algorithms can still defeat this design.

The dependency updates apply to ordinary builds too. They include curve25519-dalek 5.1.0 for a reported [AVX-512 arithmetic bug](https://rustsec.org/advisories/RUSTSEC-2026-0620) and serde_json 1.0.157 for [input validation](https://rustsec.org/advisories/RUSTSEC-2026-0649), [stack exhaustion](https://rustsec.org/advisories/RUSTSEC-2026-0650) and [error handling](https://rustsec.org/advisories/RUSTSEC-2026-0659). These are implementation advisories. Their presence in a lockfile does not establish that a specific deployment was affected.

## Reproduce the experiment

Use the repository's Rust toolchain, Node 26 with native support for both schemes, and the checked-in wallet verifier. Run from the repository root.

```sh
cargo test --locked --manifest-path v5/Cargo.toml --features pqc-lab --lib --bin time-node-v5 --test protected_registration --test safety_unchanged
node --test client-v4/pqc-lab.test.mjs client-v4/pqc-login.test.mjs client-v4/pqc-checkpoint.test.mjs
```

[The integration tests](../../v5/tests/protected_registration/pqc_lab.rs) create disposable signers, use the node application, restart it, rotate keys and verify an account proof with the wallet's WebAssembly verifier. The signer keeps keys in memory. Terminating it loses the keys. Never use these fixtures as real accounts.

1. Build V5 with `--features pqc-lab`. Check for `pqc-lab=1` in the version output. Keep this binary out of release kits.
2. For each account generate an independent pair with `generatePqKeys()` in [the Node helper](../../client-v4/pqc-lab.mjs). Record `pqPin(keys)` through a trusted channel. Keep private keys out of genesis, RPC and logs.
3. Create a fresh Laboratory genesis with `protected_registration` true. Append `pqc_lab_v1`, an array of objects with `id` as a decimal string and `pin` as 128 lowercase hex characters, one per ledger account in ledger order. Pins must be nonzero and distinct. The list changes the network ID. Verify the genesis and ID independently before signing. An RPC status flag alone proves nothing.
4. Sign with `signPqAction(action, edKey, keys, expectedPin)`. For an external signer, independently check the inner action, authority and network before using `countersignPqAction`. Keep the exact bytes for retries because signatures can vary. `verifyPqAction` checks wire signatures and network identity. Only the ledger determines authority, nonce, epoch and permissions.

Omitting the genesis field preserves ordinary rules, even on a feature build. The standard build rejects a lab genesis containing the field. Never send wrapped payments on an ordinary chain. Someone could discard the outer signatures and submit the Ed25519 action there.

## What nodes enforce

[The fixed trailer](../../v5/src/pqc.rs) contains `TCPQ1`, both public keys (2,592 and 64 bytes), then both signatures (4,627 and 29,792 bytes). Both sign the action domain, both public keys in order and the full Ed25519-signed message. The SHA-512 pin commits to a separate domain and both keys. A cache hit never replaces checking the current account pin against ledger state. The public Bitcoin header submission (kind 40) conveys no account spending authority.

- **Enrollment.** For sponsored registration, use `pqRegistrationCommitment(protectedCommitment, pin)` in the sponsor consent and kind 44 commitment. The sponsor signs with its current pair. The applicant signs the protected reveal (45) with the committed pair. Legacy reveal (2) is disabled. Generate fresh keys for every registration. Genesis uniqueness checks do not enforce global uniqueness later.
- **Rotation.** Adopt account security first (70) if necessary. Build `pqRotationOperation({networkId, accountId, version, currentPin}, newKeys, newPin)` for a root action (73). Both replacement keys prove possession. The existing root quorum, including the spending key, and the current pair must approve. Resolve any freeze or pending recovery first. Installation changes the pin and advances the security version, authorization epoch and nonce. **Losing the current pair can permanently lock the account.** There is no Ed25519-only reset. The pair is shared at the account policy level. Individual role signatures remain classical.
- **Login.** Configure `createLoginService` with a trusted synchronous `pqLoginPin` lookup scoped to origin, network, account, public key and epoch. Use separate login keys. Add `proof.pq = signPqLogin(TimeSDK.loginBytes(proof.message), loginKeys, expectedPin)` to the usual proof. Missing or invalid proofs fail when policy is enabled. Changing policy pins invalidates sessions on recheck. Existing deployments have no such policy by default.
- **Checkpoints.** Supply `createPqLightClient` with the installed verifier, 1–16 distinct locally trusted `witnessPins` and `fetchAttestations`. Require strictly more than two thirds on top of existing light-client checks, including restored checkpoints. Independent witnesses must verify finality before calling `signPqCheckpoint` and never endorse conflicts. Fetch a `/v4/state` proof with `include_security` true. Use `verifyPqAccount(proof, accountId)` to authenticate the exact pin under the witnessed state root. Witnesses add a trust and availability dependency. They cannot replace validator consensus.

## Cost and remaining launch requirements

The trailer adds 37,080 bytes. A 203-byte payment became 37,283 bytes, at most 112 per 4 MiB before other overhead. A local Windows x64 sample with Node 26.13.0 measured median signing around 1.26 seconds (5 runs) and verification around 3.26 ms (21 runs). These figures describe a single process. Benchmark block propagation, replay, mobile signing, denial-of-service limits and recovery under load before proposing deployment.

1. Extend validator votes, evidence, admission, rotation, light-client trust and release/bootstrap authentication together. Review consensus compatibility independently. The current CometBFT network remains classical.
2. Implement isolated keys per role, offline backup and tested recovery, plus native support in the browser wallet, indexer and merchant flows. Protect endpoints and require human review of signing intent. Independent key generation in a single process gives no isolation from compromise of that process.
3. Protect transport and stored messages separately. Plan reviewed hybrid key establishment with [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and a forward-secure messaging protocol. Existing Curve25519/OpenPGP conversations and recorded traffic gain no retroactive confidentiality from signatures.
4. Before classical authorization becomes suspect, test an explicit migration with old and new proofs, precommitted recovery, a cutover height and rejection of downgrades. Decide how inactive accounts are treated before cutover. No existing balance is migrated here.
5. Track NIST, provider and RustSec advisories. On a credible break, suspend affected signing, preserve the last independently verified checkpoint and identify exposed keys and versions. Rotate compromised keys while remaining authorizations are trustworthy. A broken algorithm needs a reviewed, versioned protocol upgrade and fresh independent keys. Never silently skip a failed check. Rehearse this procedure and obtain an external audit before considering real value.
