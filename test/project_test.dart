import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:pq_audit/pq_audit.dart';
import 'package:test/test.dart';

const fixture = 'test/fixtures/sample_app';

void main() {
  late ScanResult result;
  setUpAll(() => result = const ProjectScanner().scan(fixture));

  group('ProjectScanner', () {
    test('reads project metadata and excludes build/', () {
      expect(result.projectName, 'sample_app');
      expect(result.projectVersion, '1.2.3');
      expect(
        result.findings.where((f) => f.path.startsWith('build/')),
        isEmpty,
      );
      expect(result.filesScanned, 7);
      expect(result.warnings, isEmpty);
      expect(result.maxSeverity, Severity.critical);
      expect(result.verdict, Verdict.vulnerable);
    });

    test('findings are sorted and paths are relative posix', () {
      final keys = [
        for (final f in result.findings) (f.path, f.line, f.column),
      ];
      final sorted = [...keys]
        ..sort((a, b) {
          final c = a.$1.compareTo(b.$1);
          if (c != 0) return c;
          final l = a.$2.compareTo(b.$2);
          return l != 0 ? l : a.$3.compareTo(b.$3);
        });
      expect(keys, sorted);
      expect(result.findings.every((f) => !p.isAbsolute(f.path)), isTrue);
    });

    group('hostile trees', () {
      late Directory tmp;
      setUp(() => tmp = Directory.systemTemp.createTempSync('pq_audit_'));
      tearDown(() => tmp.deleteSync(recursive: true));

      void write(String rel, String content) => (File(
        p.join(tmp.path, rel),
      )..createSync(recursive: true)).writeAsStringSync(content);

      test('symlinks are never followed', () {
        final outside = Directory.systemTemp.createTempSync('pq_outside_');
        addTearDown(() => outside.deleteSync(recursive: true));
        File(p.join(outside.path, 'secret.dart'))
            .writeAsStringSync('final s = RSASigner;');
        Directory(p.join(tmp.path, 'lib')).createSync();
        Link(p.join(tmp.path, 'lib', 'out')).createSync(outside.path);
        Link(p.join(tmp.path, 'lib', 'f.dart'))
            .createSync(p.join(outside.path, 'secret.dart'));
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.findings, isEmpty);
        expect(r.filesScanned, 0);
      });

      test('oversized files are skipped with a warning', () {
        write('lib/big.dart', 'final s = RSASigner;${' ' * 2000}');
        final r = const ProjectScanner(maxFileBytes: 1000).scan(tmp.path);
        expect(r.findings, isEmpty);
        expect(r.warnings.single, contains('lib/big.dart'));
      });

      test('file count limit stops with a warning', () {
        for (var i = 0; i < 5; i++) {
          write('lib/f$i.dart', 'final s = RSASigner;');
        }
        final r = const ProjectScanner(maxFiles: 2).scan(tmp.path);
        expect(r.filesScanned, 2);
        expect(r.warnings.single, contains('stopped after 2'));
      });

      test('part files inherit their library imports', () {
        write(
          'lib/main.dart',
          "import 'package:cryptography/cryptography.dart';\n"
              "part 'src/keys.dart';",
        );
        write(
          'lib/src/keys.dart',
          "part of '../main.dart';\nfinal a = X25519();",
        );
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.findings.single.algorithm, Algorithms.x25519);
        expect(r.findings.single.path, 'lib/src/keys.dart');
      });

      test('identical calls in one file get distinct SARIF fingerprints', () {
        write(
          'lib/s.dart',
          "import 'package:pointycastle/export.dart';\n"
              'final a = RSASigner;\nfinal b = RSASigner;',
        );
        final run =
            (buildSarif(const ProjectScanner().scan(tmp.path))['runs'] as List)
                    .single
                as Map;
        final prints = [
          for (final r in run['results'] as List)
            ((r as Map)['partialFingerprints'] as Map)['pqAudit/v1'],
        ];
        expect(prints, hasLength(2));
        expect(prints.toSet(), hasLength(2));
      });

      test('verdict: empty project is UNVERIFIED, never safe', () {
        write('lib/a.dart', 'void main() {}');
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.verdict, Verdict.unverified);
        expect(r.gaps, ['no post-quantum use detected']);
        expect(buildText(r), contains('Verdict: UNVERIFIED'));
      });

      test('verdict: PQ use only is PQ-READY', () {
        write('lib/a.dart', "final alg = 'ML-KEM-768';");
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.issues, isEmpty);
        expect(r.verdict, Verdict.pqReady);
        final run = (buildSarif(r)['runs'] as List).single as Map;
        expect((run['properties'] as Map)['pqAuditVerdict'], 'PQ-READY');
        final meta = buildCbom(r)['metadata'] as Map;
        expect(meta['properties'], [
          {'name': 'pq_audit:verdict', 'value': 'PQ-READY'},
        ]);
      });

      test('verdict: PQ use with an incomplete scan is UNVERIFIED', () {
        write('lib/a.dart', "final alg = 'ML-KEM-768';");
        write('lib/big.dart', 'x' * 2000);
        final r = const ProjectScanner(maxFileBytes: 1000).scan(tmp.path);
        expect(r.verdict, Verdict.unverified);
        expect(r.gaps, ['scan incomplete (see warnings)']);
      });

      test(
        'verdict: a certificate pin alone is UNVERIFIED, not VULNERABLE',
        () {
          write(
            'lib/a.dart',
            "import 'dart:io';\n"
                'void pin(List<int> roots) =>\n'
                '    SecurityContext().setTrustedCertificatesBytes(roots);',
          );
          final r = const ProjectScanner().scan(tmp.path);
          expect(r.issues.single.effectiveRule, Rule.certificatePinning);
          expect(r.vulnerableIssues, isEmpty);
          expect(r.verdict, Verdict.unverified);
          expect(r.gaps, [
            'no post-quantum use detected',
            'certificate pins to rotate before a post-quantum certificate '
                'migration',
          ]);
          expect(buildText(r), contains('Verdict: UNVERIFIED'));
        },
      );

      test('verdict: PQ use with a certificate pin is UNVERIFIED', () {
        write('lib/a.dart', "final alg = 'ML-KEM-768';");
        write(
          'android/app/src/main/res/xml/network_security_config.xml',
          '<network-security-config>\n'
              '  <domain-config><pin-set><pin digest="SHA-256">x</pin>'
              '</pin-set></domain-config>\n'
              '</network-security-config>',
        );
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.verdict, Verdict.unverified);
        expect(r.gaps, [
          'certificate pins to rotate before a post-quantum certificate '
              'migration',
        ]);
      });

      test('verdict: classical use beats PQ use', () {
        write(
          'lib/a.dart',
          "import 'package:pointycastle/export.dart';\n"
              "final s = RSASigner;\nfinal alg = 'ML-KEM-768';",
        );
        expect(
          const ProjectScanner().scan(tmp.path).verdict,
          Verdict.vulnerable,
        );
      });

      test('broken lockfile is a warning, not a crash', () {
        write('pubspec.lock', 'packages: [');
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.warnings.single, contains('pubspec.lock'));
      });

      test(
        'hostile file names cannot inject terminal escapes',
        () {
          write(
            'lib/\x1b[2Jevil.dart',
            "import 'package:pointycastle/export.dart';\nfinal s = RSASigner;",
          );
          final r = const ProjectScanner().scan(tmp.path);
          expect(r.findings, hasLength(1));
          expect(buildText(r), isNot(contains('\x1b')));
          final sarif = jsonEncode(buildSarif(r));
          expect(sarif, contains('%1B%5B2Jevil.dart'));
        },
        skip: Platform.isWindows
            ? 'Windows forbids control characters in file names'
            : false,
      );

      test('string literals that match rules are redacted, not echoed', () {
        write('lib/a.dart', '''
final a = 'SHA-256/RSA';
final b = 'mlkem768';
final c = 'ML-KEM is used with password hunter2';
''');
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.findings.map((f) => f.line), [
          1,
          2,
        ], reason: 'prose mentioning ML-KEM is not a finding');
        expect(jsonEncode(buildCbom(r)), isNot(contains('hunter2')));
      });

      test('native getInstance arguments are redacted, not echoed', () {
        write(
          'android/app/src/main/kotlin/A.kt',
          'val s = Signature.getInstance("SHA256withRSA token=hunter2")\n',
        );
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.findings, hasLength(1));
        expect(jsonEncode(buildSarif(r)), isNot(contains('hunter2')));
        expect(jsonEncode(buildCbom(r)), isNot(contains('hunter2')));
      });

      test('quoteSafe', () {
        expect(quoteSafe('SHA256withRSA'), '"SHA256withRSA"');
        expect(
          quoteSafe('RSA/ECB/OAEPWithSHA-256AndMGF1Padding'),
          '"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"',
        );
        expect(quoteSafe('key=abc def'), '<redacted>');
        expect(quoteSafe('x' * 41), '<redacted>');
      });

      test('symlinked pubspec.yaml is not read', () {
        final outside = Directory.systemTemp.createTempSync('pq_outside_');
        addTearDown(() => outside.deleteSync(recursive: true));
        final data = File(p.join(outside.path, 'data.json'))
          ..writeAsStringSync('{"name":"OUTSIDE_NAME","version":"9.9.9"}');
        Link(p.join(tmp.path, 'pubspec.yaml')).createSync(data.path);
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.projectName, p.basename(tmp.path));
        expect(r.projectVersion, isNull);
        expect(jsonEncode(buildCbom(r)), isNot(contains('OUTSIDE_NAME')));
      });

      test('oversized pubspec.yaml is not read', () {
        write('pubspec.yaml', 'name: big_app\n${'#' * 2000}');
        final r = const ProjectScanner(maxFileBytes: 1000).scan(tmp.path);
        expect(r.projectName, isNot('big_app'));
      });

      test('parse errors are reported without the source line', () {
        write('pubspec.lock', 'packages:\n  password: "S3cr3tP4ss" : [\n');
        final r = const ProjectScanner().scan(tmp.path);
        expect(r.warnings.single, matches(RegExp(r'invalid YAML at \d+:\d+')));
        expect(buildText(r), isNot(contains('S3cr3tP4ss')));
      });

      test('non-directory root is rejected', () {
        write('x.dart', '');
        expect(
          () => const ProjectScanner().scan(p.join(tmp.path, 'x.dart')),
          throwsArgumentError,
        );
      });
    });
  });

  group('CBOM', () {
    late Map<String, Object?> bom;
    setUpAll(() => bom = buildCbom(result, now: DateTime.utc(2026)));

    test('CycloneDX 1.6 envelope', () {
      expect(bom['bomFormat'], 'CycloneDX');
      expect(bom['specVersion'], '1.6');
      expect(
        bom['serialNumber'],
        matches(
          RegExp(
            r'^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
          ),
        ),
      );
      expect((bom['metadata'] as Map)['timestamp'], '2026-01-01T00:00:00.000Z');
    });

    test('one asset per algorithm with occurrences and quantum level', () {
      final assets = (bom['components'] as List)
          .cast<Map<String, Object?>>()
          .where((c) => c['type'] == 'cryptographic-asset')
          .toList();
      final refs = assets.map((c) => c['bom-ref']).toList();
      expect(refs.toSet().length, refs.length);
      final mlkem = assets.firstWhere(
        (c) => c['bom-ref'] == 'crypto:algorithm:ml-kem-768',
      );
      final props = (mlkem['cryptoProperties'] as Map)['algorithmProperties'];
      expect(props, containsPair('nistQuantumSecurityLevel', 3));
      expect(props, containsPair('primitive', 'kem'));
    });

    test('libraries link only to algorithms actually found', () {
      final deps = (bom['dependencies'] as List).cast<Map<String, Object?>>();
      final pc = deps.firstWhere(
        (d) => d['ref'] == 'lib:pkg:pub/pointycastle@3.9.1',
      )['provides'];
      expect(pc, contains('crypto:algorithm:rsa-signature'));
      expect(pc, isNot(contains('crypto:algorithm:des')));
    });
  });

  group('SARIF', () {
    late Map<String, Object?> sarif;
    setUpAll(() => sarif = buildSarif(result));

    test('one result per issue, rule indices consistent', () {
      final run = (sarif['runs'] as List).single as Map;
      final rules = ((run['tool'] as Map)['driver'] as Map)['rules'] as List;
      final results = (run['results'] as List).cast<Map<String, Object?>>();
      expect(results, hasLength(result.issues.length));
      for (final r in results) {
        expect((rules[r['ruleIndex'] as int] as Map)['id'], r['ruleId']);
      }
      for (final rule in rules.cast<Map<String, Object?>>()) {
        expect(
          double.parse(
            (rule['properties'] as Map)['security-severity'] as String,
          ),
          inInclusiveRange(0, 10),
        );
      }
    });

    test('post-quantum use is inventory, not an alert', () {
      final run = (sarif['runs'] as List).single as Map;
      final results = jsonEncode(run['results']);
      expect(results, isNot(contains('ML-KEM')));
      expect(results, isNot(contains('X-Wing')));
    });
  });

  test('reports never contain source text (no secret leakage)', () {
    // Values that exist only inside fixture source lines.
    const secrets = [
      '7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=',
      '0609608648016503040201',
      'example.com',
      'we use RSASigner here',
    ];
    final all =
        jsonEncode(buildCbom(result)) +
        jsonEncode(buildSarif(result)) +
        buildText(result);
    for (final s in secrets) {
      expect(all, isNot(contains(s)), reason: s);
    }
  });
}
