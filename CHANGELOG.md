## 0.1.2

- A certificate pin (`PQA005`) alone no longer makes the verdict
  `VULNERABLE`. It is still reported in every output, and it is listed as a
  reason the verdict is `UNVERIFIED` rather than `PQ-READY`.
- Bump the `test` dev dependency to 1.34.0.

## 0.1.1

- Add `issue_tracker` to the pubspec, linking pub.dev to GitHub issues.

## 0.1.0

- Initial release: Dart, Kotlin/Java, Swift/Objective-C, network security
  config, `Info.plist` and `pubspec.lock` scanners.
- CycloneDX 1.6 CBOM, SARIF 2.1.0 and terminal output.
- Rules `PQA001`–`PQA005` with per-finding quantum-risk scores.
- Scan verdict: `VULNERABLE`, `UNVERIFIED` or `PQ-READY`, in the terminal
  report, SARIF run properties and CBOM metadata. An empty result is
  `UNVERIFIED`, never safe.
- `--require-pq-ready`: exit 1 unless the verdict is `PQ-READY`.
