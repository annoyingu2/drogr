// ─────────────────────────────────────────────────────────────────────────────
// DRØGR — Final Guard Audit Script
//
// A static analysis tool that scans the DRØGR codebase for security
// anti-patterns that must NEVER ship to production:
//
//   1. print() / debugPrint() statements (leak to system logs)
//   2. String-typed key material (immutable, not securely erasable)
//   3. Persistent storage imports (SharedPreferences, sqflite, File I/O)
//   4. Hardcoded URLs or credentials
//   5. TODO items that indicate incomplete security features
//   6. dart:developer imports (profiling/logging leaks)
//
// Usage:
//   dart run tool/final_guard_audit.dart
//   dart run tool/final_guard_audit.dart --strict   # Fail on warnings too
//
// Exit codes:
//   0 — All checks passed
//   1 — Critical violations found
//   2 — Warnings found (--strict mode)
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:io';

// ═════════════════════════════════════════════════════════════════════════════
// CONFIGURATION
// ═════════════════════════════════════════════════════════════════════════════

/// Directories to scan.
const List<String> _scanDirs = ['lib', 'test'];

/// File extensions to scan.
const List<String> _extensions = ['.dart'];

/// Critical violations — these MUST be fixed before release.
final List<AuditRule> _criticalRules = [
  AuditRule(
    id: 'PRINT_LEAK',
    description: 'print() or debugPrint() statement found — leaks to syslog',
    pattern: RegExp(r'''(?<!//\s*)(?<!///\s*)\bprint\s*\('''),
    severity: Severity.critical,
    exclude: [
      'final_guard_audit.dart', // Self-reference is OK
    ],
  ),
  AuditRule(
    id: 'STDOUT_WRITE',
    description: 'stdout.write() found — leaks to syslog',
    pattern: RegExp(r'stdout\.write'),
    severity: Severity.critical,
    exclude: ['final_guard_audit.dart'],
  ),
  AuditRule(
    id: 'PERSISTENT_STORAGE',
    description: 'Persistent storage import detected — RAM-only policy',
    pattern: RegExp(
      r'''import\s+['"].*(?:shared_preferences|sqflite|drift|hive|isar|'''
      r'''path_provider|getApplicationDocumentsDirectory)''',
    ),
    severity: Severity.critical,
  ),
  AuditRule(
    id: 'FILE_WRITE',
    description: 'File write operation detected — RAM-only policy',
    pattern: RegExp(
      r'''(?:File\s*\(|\.writeAsBytes|\.writeAsString|\.openWrite|'''
      r'''IOSink|RandomAccessFile)''',
    ),
    severity: Severity.critical,
    exclude: ['final_guard_audit.dart'],
  ),
  AuditRule(
    id: 'STRING_KEY_LEAK',
    description: 'Key material stored as String (not SecureBytes)',
    pattern: RegExp(
      r'''String\s+(?:key|secret|password|credential|token|privateKey|'''
      r'''symmetricKey|rootKey|chainKey)\b''',
      caseSensitive: false,
    ),
    severity: Severity.critical,
    exclude: [
      'test_helpers.dart', // Mock objects may use String
      'final_guard_audit.dart',
    ],
  ),
  AuditRule(
    id: 'DART_DEVELOPER',
    description: 'dart:developer import — profiling/logging leak vector',
    pattern: RegExp(r'''import\s+['"]dart:developer['"]'''),
    severity: Severity.critical,
  ),
  AuditRule(
    id: 'HARDCODED_CRED',
    description: 'Hardcoded credential or API key detected',
    pattern: RegExp(
      r'''(?:api[_-]?key|auth[_-]?token|bearer)\s*[:=]\s*['"][^'"]{8,}['"]''',
      caseSensitive: false,
    ),
    severity: Severity.critical,
  ),
];

/// Warnings — should be reviewed but may be acceptable.
final List<AuditRule> _warningRules = [
  AuditRule(
    id: 'TODO_SECURITY',
    description: 'Security-related TODO found — review before release',
    pattern: RegExp(r'TODO.*(?:security|crypto|key|encrypt|auth)', caseSensitive: false),
    severity: Severity.warning,
  ),
  AuditRule(
    id: 'ASSERT_ONLY',
    description: 'assert() used for security check — bypassed in release mode',
    pattern: RegExp(r'\bassert\s*\(.*(?:key|secret|auth|encrypt)', caseSensitive: false),
    severity: Severity.warning,
  ),
  AuditRule(
    id: 'EXAMPLE_URL',
    description: 'Example/placeholder URL found — replace before deployment',
    pattern: RegExp(r'example\.com|placeholder|localhost:\d+'),
    severity: Severity.warning,
    exclude: ['final_guard_audit.dart'],
  ),
  AuditRule(
    id: 'KDEBUGMODE_GATE',
    description: 'kDebugMode check found — verify it gates dev-only code',
    pattern: RegExp(r'kDebugMode|kReleaseMode|kProfileMode'),
    severity: Severity.warning,
  ),
];

// ═════════════════════════════════════════════════════════════════════════════
// TYPES
// ═════════════════════════════════════════════════════════════════════════════

enum Severity { critical, warning }

class AuditRule {
  final String id;
  final String description;
  final RegExp pattern;
  final Severity severity;
  final List<String> exclude;

  const AuditRule({
    required this.id,
    required this.description,
    required this.pattern,
    required this.severity,
    this.exclude = const [],
  });
}

class Violation {
  final AuditRule rule;
  final String filePath;
  final int lineNumber;
  final String lineContent;

  const Violation({
    required this.rule,
    required this.filePath,
    required this.lineNumber,
    required this.lineContent,
  });
}

// ═════════════════════════════════════════════════════════════════════════════
// SCANNER
// ═════════════════════════════════════════════════════════════════════════════

class FinalGuardAuditor {
  final List<Violation> _violations = [];
  int _filesScanned = 0;
  int _linesScanned = 0;

  /// Run the full audit.
  Future<int> run({bool strict = false}) async {
    _printHeader();

    // Collect all Dart files.
    final files = <File>[];
    for (final dir in _scanDirs) {
      final directory = Directory(dir);
      if (!directory.existsSync()) continue;
      await for (final entity in directory.list(recursive: true)) {
        if (entity is File &&
            _extensions.any((ext) => entity.path.endsWith(ext))) {
          files.add(entity);
        }
      }
    }

    // Scan each file.
    for (final file in files) {
      await _scanFile(file);
    }

    // Report results.
    _printResults(strict);

    // Determine exit code.
    final criticalCount = _violations
        .where((v) => v.rule.severity == Severity.critical)
        .length;
    final warningCount = _violations
        .where((v) => v.rule.severity == Severity.warning)
        .length;

    if (criticalCount > 0) return 1;
    if (strict && warningCount > 0) return 2;
    return 0;
  }

  Future<void> _scanFile(File file) async {
    _filesScanned++;
    final lines = await file.readAsLines();
    final allRules = [..._criticalRules, ..._warningRules];

    for (var i = 0; i < lines.length; i++) {
      _linesScanned++;
      final line = lines[i];

      // Skip pure comment lines for some rules.
      final trimmed = line.trimLeft();
      final isComment = trimmed.startsWith('//') || trimmed.startsWith('///');

      for (final rule in allRules) {
        // Skip excluded files.
        if (rule.exclude.any((ex) => file.path.contains(ex))) continue;

        // For PRINT_LEAK and STRING_KEY_LEAK, skip comments.
        if (isComment &&
            (rule.id == 'PRINT_LEAK' ||
             rule.id == 'STDOUT_WRITE' ||
             rule.id == 'STRING_KEY_LEAK')) {
          continue;
        }

        if (rule.pattern.hasMatch(line)) {
          _violations.add(Violation(
            rule: rule,
            filePath: file.path,
            lineNumber: i + 1,
            lineContent: line.trim(),
          ));
        }
      }
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // OUTPUT
  // ═══════════════════════════════════════════════════════════════════════════

  void _printHeader() {
    stderr.writeln('');
    stderr.writeln('╔══════════════════════════════════════════════════════════════╗');
    stderr.writeln('║           DRØGR — Final Guard Security Audit                ║');
    stderr.writeln('║           Scanning for production anti-patterns…            ║');
    stderr.writeln('╚══════════════════════════════════════════════════════════════╝');
    stderr.writeln('');
  }

  void _printResults(bool strict) {
    stderr.writeln('');
    stderr.writeln('── Scan Summary ────────────────────────────────────────────────');
    stderr.writeln('   Files scanned:  $_filesScanned');
    stderr.writeln('   Lines scanned:  $_linesScanned');
    stderr.writeln('');

    final criticals = _violations
        .where((v) => v.rule.severity == Severity.critical)
        .toList();
    final warnings = _violations
        .where((v) => v.rule.severity == Severity.warning)
        .toList();

    if (criticals.isNotEmpty) {
      stderr.writeln('── CRITICAL VIOLATIONS (${criticals.length}) ──────────────────────────');
      stderr.writeln('');
      for (final v in criticals) {
        stderr.writeln('  ✗ [${v.rule.id}] ${v.rule.description}');
        stderr.writeln('    ${v.filePath}:${v.lineNumber}');
        stderr.writeln('    │ ${v.lineContent}');
        stderr.writeln('');
      }
    }

    if (warnings.isNotEmpty) {
      stderr.writeln('── WARNINGS (${warnings.length}) ──────────────────────────────────────');
      stderr.writeln('');
      for (final v in warnings) {
        stderr.writeln('  ⚠ [${v.rule.id}] ${v.rule.description}');
        stderr.writeln('    ${v.filePath}:${v.lineNumber}');
        stderr.writeln('    │ ${v.lineContent}');
        stderr.writeln('');
      }
    }

    stderr.writeln('── Verdict ─────────────────────────────────────────────────────');
    if (criticals.isEmpty && warnings.isEmpty) {
      stderr.writeln('  ✓ ALL CHECKS PASSED — Codebase is clean.');
    } else if (criticals.isEmpty) {
      stderr.writeln('  ◐ ${warnings.length} warning(s) found — review recommended.');
      if (strict) {
        stderr.writeln('    (--strict mode: treating warnings as failures)');
      }
    } else {
      stderr.writeln('  ✗ ${criticals.length} CRITICAL violation(s) — DO NOT SHIP.');
    }
    stderr.writeln('');
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// ENTRY POINT
// ═════════════════════════════════════════════════════════════════════════════

Future<void> main(List<String> args) async {
  final strict = args.contains('--strict');
  final auditor = FinalGuardAuditor();
  final exitCode = await auditor.run(strict: strict);
  exit(exitCode);
}
