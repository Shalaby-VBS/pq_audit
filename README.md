<p align="center">
  <img src="https://raw.githubusercontent.com/Shalaby-VBS/pq_audit/assets/banner.png" alt="pq_audit: Cryptography Bill of Materials for Dart and Flutter apps" width="100%">
</p>

<p align="center">
  <a href="https://pub.dev/packages/pq_audit"><img src="https://img.shields.io/pub/v/pq_audit?label=pub.dev&color=0175C2&logo=dart" alt="pub version"></a>
  <a href="https://pub.dev/packages/pq_audit/score"><img src="https://img.shields.io/pub/points/pq_audit?color=0175C2" alt="pub points"></a>
  <a href="https://github.com/Shalaby-VBS/pq_audit/actions/workflows/ci.yml"><img src="https://github.com/Shalaby-VBS/pq_audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue" alt="License: BSD-3-Clause"></a>
  <img src="https://img.shields.io/badge/CycloneDX-1.6-7C3AED" alt="CycloneDX 1.6">
  <img src="https://img.shields.io/badge/SARIF-2.1.0-22D3EE" alt="SARIF 2.1.0">
</p>

<p align="center">
  <b>Find every place your Dart or Flutter app relies on quantum-vulnerable cryptography,<br>
  before you migrate to ML-KEM and ML-DSA.</b>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-detects">What it detects</a> ·
  <a href="#rules-and-scores">Rules</a> ·
  <a href="#verdict">Verdict</a> ·
  <a href="#use-it-in-ci">CI</a> ·
  <a href="#security-guarantees">Guarantees</a> ·
  <a href="#limits">Limits</a>
</p>

---

## Why

A migration to post-quantum cryptography starts with an inventory: you cannot
replace what you have not found. In a Flutter app that crypto is spread over
Dart code, Kotlin and Swift sources, network security configs and the
packages in `pubspec.lock`.

`pq_audit` scans all of them in one pass and writes:

| Output | For |
|---|---|
| **CycloneDX 1.6 CBOM** | A Cryptography Bill of Materials you can archive, diff and share. Validated against the official schema in CI. |
| **SARIF 2.1.0** | GitHub code scanning alerts on the exact line, with a severity per finding. |
| **Terminal report** | A ranked summary with a quantum-risk score per finding and one overall [verdict](#verdict). |

## Quick start

```sh
dart pub add --dev pq_audit
dart run pq_audit --cbom cbom.cdx.json --sarif pq_audit.sarif
```

Or install it globally and point it at any project:

```sh
dart pub global activate pq_audit
pq_audit path/to/flutter_app
```

<details>
<summary><b>Example output</b></summary>

```text
pq_audit: sample_app (7 files scanned)

CRITICAL (4)
  android/app/src/main/kotlin/com/example/KeyStore.kt:11:17  PQA001 RSA  [Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")]
  android/app/src/main/kotlin/com/example/KeyStore.kt:12:18  PQA001 X25519  [KeyAgreement.getInstance("XDH")]
  ios/Runner/Keys.swift:7:14  PQA001 X25519  [Curve25519.KeyAgreement]
  lib/crypto_service.dart:10:14  PQA001 X25519  [cryptography X25519]

HIGH (12)
  android/app/src/main/kotlin/com/example/KeyStore.kt:10:19  PQA002 ECDSA  [Signature.getInstance("SHA256withECDSA")]
  ios/Runner/Keys.swift:12:16  PQA004 MD5  [Insecure.MD5]
  lib/crypto_service.dart:13:70  PQA002 RSA signature (PKCS#1 v1.5 / PSS)  [JWT algorithm RS256]
  ...

LOW (2)
  android/app/src/main/res/xml/network_security_config.xml:6:9  PQA005 Certificate or public-key pinning  [pinning config <pin-set]
  ...

Post-quantum / hybrid in use: ML-DSA-65, ML-KEM-768, X-Wing (ML-KEM-768 + X25519)
Crypto packages: pointycastle 3.9.1, cryptography 2.7.0, pqcrypto 0.4.0 (PQ)

Verdict: VULNERABLE
Max severity: critical. Static analysis finds direct API use only; see README "Limits".
```

</details>

### Options

```text
pq_audit [project-dir] [options]   project-dir defaults to the current directory

--cbom <file>          Write a CycloneDX 1.6 CBOM.
--sarif <file>         Write a SARIF 2.1.0 log.
--fail-on <severity>   Exit 1 when a finding reaches this severity.
                       [none (default), low, medium, high, critical]
--require-pq-ready     Exit 1 unless the verdict is PQ-READY.
--max-files <n>        File count limit (default 100000).
-q, --quiet            No text report.
--version              Print the version.
-h, --help             Show usage.
```

| Exit code | Meaning |
|:-:|---|
| `0` | Clean, or every finding is below `--fail-on`. |
| `1` | A finding reached `--fail-on`, or `--require-pq-ready` was given and the verdict is not `PQ-READY`. |
| `2` | Usage or I/O error. |

## What it detects

| Where | What |
|---|---|
| **Dart** | `pointycastle`, `cryptography`, `webcrypto`, `encrypt`, `fast_rsa`, `basic_utils`, `crypto` (MD5/SHA-1); JWT/JOSE `alg` values (`RS256`, `ES256`, `EdDSA`, `RSA-OAEP`, `ECDH-ES`…); TLS trust hooks and pinning packages; post-quantum names (`ML-KEM-*`, `ML-DSA-*`, `SLH-DSA`, X-Wing, Kyber, Dilithium) as inventory |
| **Kotlin / Java** | JCA `getInstance` for `KeyPairGenerator`, `Signature`, `KeyAgreement`, `Cipher`, `KeyFactory`, `KeyGenerator`, `MessageDigest`; Android Keystore `KeyProperties`; OkHttp `CertificatePinner` |
| **Swift / Obj-C** | CryptoKit (`P256/P384/P521`, `Curve25519`, `Insecure`, HPKE suites, `SecureEnclave`, `MLKEM*`, `MLDSA*`, X-Wing); Security.framework `kSecAttrKeyType*` and `kSecKeyAlgorithm*`; CommonCrypto; Alamofire/TrustKit pinning |
| **Config** | `res/xml/*` `<pin-set>`; `Info.plist` `NSPinnedDomains` |
| **`pubspec.lock`** | Crypto packages, with version, purl and the pub archive SHA-256 |

Post-quantum and hybrid use is recorded in the CBOM as inventory and never
raises an alert.

## Rules and scores

Scores use the 0–10 scale GitHub reads from `security-severity`.

| Rule | Meaning | Score |
|---|---|:-:|
| `PQA001` | Quantum-vulnerable key exchange / encryption (RSA-OAEP, ECDH, X25519, DH) | **9.0** critical |
| `PQA004` | Classically broken (MD5, SHA-1, DES/3DES, RC4) | **7.5** high |
| `PQA002` | Quantum-vulnerable signature (RSA, ECDSA, Ed25519, DSA) | **7.0** high |
| `PQA003` | RSA / EC key whose use could not be determined | **6.0** medium |
| `PQA005` | Certificate / public-key pin to rotate during migration | **3.0** low |

> [!NOTE]
> Key exchange scores above signatures because of **harvest-now-decrypt-later**:
> traffic recorded today can be decrypted once a quantum computer exists,
> while a signature only has to resist forgery until it is verified.

## Verdict

Every scan ends with one verdict, also written to the SARIF run
(`properties.pqAuditVerdict`) and the CBOM (`metadata.properties`,
`pq_audit:verdict`):

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | Classical or broken cryptography was found (`PQA001`–`PQA004`). A certificate pin (`PQA005`) alone does not make a scan vulnerable. |
| `UNVERIFIED` | Nothing classical was found, but readiness cannot be shown: no post-quantum use detected, the scan was incomplete, a classical package sits in `pubspec.lock` with no traced use, or certificate pins must be rotated before a post-quantum certificate migration. The reasons are listed. |
| `PQ-READY` | Post-quantum use found, nothing classical, complete scan, no untraced classical package. |

> [!IMPORTANT]
> An empty result is `UNVERIFIED`, never safe. `PQ-READY` is the strongest
> claim a static scan can make. It does **not** cover TLS inside dependencies
> and the OS, algorithms chosen at runtime, or the server side (see
> [Limits](#limits)).

## Use it in CI

```sh
dart run pq_audit --sarif pq_audit.sarif --fail-on critical
dart run pq_audit --require-pq-ready   # gate on the verdict
```

A complete GitHub Actions workflow, with every action pinned to a commit SHA,
that uploads the SARIF to code scanning and keeps the CBOM as a build
artifact:

```yaml
name: pq_audit
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  cbom:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF only
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: dart-lang/setup-dart@2286a0c042b44434fe26d292bbce8d34f7ec662b # v1.8.2
      - run: dart pub global activate pq_audit 0.1.1
      - run: >-
          dart pub global run pq_audit
          --cbom cbom.cdx.json --sarif pq_audit.sarif --fail-on critical
      - if: always()
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: pq_audit.sarif
          category: pq_audit
      - if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: cbom
          path: cbom.cdx.json
```

The same file is in [`example/github_workflow.yml`](example/github_workflow.yml).

> [!WARNING]
> On pull requests from forks, install the tool with
> `dart pub global activate pq_audit <version>` instead of `dart run`.
> `dart run` resolves the PR's own `pubspec.yaml`, which the PR author can
> point at a package they control.

## Security guarantees

`pq_audit` is built to run in CI on code you do not trust.

- **Read-only and offline.** It never runs `pub get`, never executes or
  compiles project code, and makes no network requests.
- **No source text in reports.** Findings carry a path, line, column and the
  name of the matched API. Values taken from string literals are included only
  when they look like an algorithm name (`[A-Za-z0-9_./+-]{1,40}`), otherwise
  they are `<redacted>`. A SARIF upload cannot leak a secret from a line it
  flagged.
- **Stays inside the project.** Symlinks (files and directories, including
  `pubspec.yaml`) are never followed, so a link cannot pull files from outside
  the root into a report.
- **Bounded.** Files over 2 MiB are skipped and the walk stops after
  `--max-files` (default 100 000); both are reported as warnings, so an
  incomplete scan is never shown as a clean one.
- **Safe report writes.** `--cbom` / `--sarif` refuse a symlinked target or
  a symlinked directory inside the working directory, and write atomically.
  A repository cannot redirect the report onto another file.
- **Terminal-safe.** Control characters in file names and package names are
  stripped from terminal output; SARIF URIs are percent-encoded.
- **Few dependencies.** Only `analyzer`, `args`, `path` and `yaml`, all
  published by the Dart team.

## Limits

A report without findings means *no direct use of a known API was found*,
and its verdict is `UNVERIFIED`. Even `PQ-READY` does not mean the app is
quantum-safe.

- **Static, syntactic matching.** Dart is parsed with the analyzer (comments
  and strings are told apart from code), but types are not resolved. Kotlin,
  Java, Swift and Objective-C use pattern rules after comments are removed.
  An algorithm chosen at runtime, built by string concatenation, or passed
  through a constant defined elsewhere is missed.
- **Direct use only.** Crypto inside dependencies (including the TLS stack of
  `dart:io`, `http`, `dio`, OkHttp, URLSession) is not traced. Packages are
  listed from `pubspec.lock`; their internals are not scanned.
- **Generic names are gated.** `X25519`, `Ecdh`, `RSA` and similar are reported
  only when the file, or the library a `part` file belongs to, imports the
  library that defines them. Code that re-exports those classes through its
  own library is missed, and so is a part declared with
  `part of some.library.name;` instead of a URI.
- **Symmetric primitives are not inventoried** in this version (AES, SHA-2,
  HMAC), except the classically broken ones.
- **Not a substitute** for a cryptographic review, a TLS configuration test
  or a dynamic analysis.

## Programmatic use

```dart
import 'dart:convert';

import 'package:pq_audit/pq_audit.dart';

void main() {
  final result = const ProjectScanner().scan('path/to/app');

  print(result.verdict.label); // VULNERABLE, UNVERIFIED or PQ-READY
  print(buildText(result));

  final cbom = jsonEncode(buildCbom(result));
  final sarif = jsonEncode(buildSarif(result));
}
```

## Roadmap

- [ ] Resolved-type analysis for Dart (catches re-exports and aliases).
- [ ] Symmetric-algorithm inventory and key sizes.
- [ ] `analysis_server_plugin` lint rules (for example: new RSA use needs an ADR).
- [ ] Baseline file to suppress accepted findings.

## Contributing

Issues and pull requests are welcome. A detection gap listed under
[Limits](#limits) is a normal issue; a missed API that this README says is
detected is a bug. Before opening a pull request:

```sh
dart format .
dart analyze --fatal-infos
dart test
```

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md). Do not open a public issue.

## License

[BSD 3-Clause](LICENSE) © 2026 Ahmed Shalaby
