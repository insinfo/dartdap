import 'dart:convert';
import 'dart:typed_data';

import '../core/modification.dart';
import 'ldap_entry.dart';

/// Thrown when an LDIF document can not be parsed.
class LdifException implements Exception {
  final String message;

  /// 1-based line number where the problem was found.
  final int line;
  LdifException(this.message, this.line);

  @override
  String toString() => 'LdifException(line $line): $message';
}

/// A record of an LDIF document (RFC 2849).
sealed class LdifRecord {
  /// The DN of the record.
  String get dn;
}

/// A content record (no `changetype`) or a `changetype: add` record.
class LdifAddRecord extends LdifRecord {
  final LdapEntry entry;

  /// True if the record had an explicit `changetype: add`.
  final bool isChangeRecord;
  LdifAddRecord(this.entry, {this.isChangeRecord = false});

  @override
  String get dn => entry.dn;
}

/// A `changetype: delete` record.
class LdifDeleteRecord extends LdifRecord {
  @override
  final String dn;
  LdifDeleteRecord(this.dn);
}

/// A `changetype: modify` record. Values of the modifications are
/// `Uint8List`.
class LdifModifyRecord extends LdifRecord {
  @override
  final String dn;
  final List<Modification> modifications;
  LdifModifyRecord(this.dn, this.modifications);
}

/// A `changetype: modrdn` / `moddn` record.
class LdifModDnRecord extends LdifRecord {
  @override
  final String dn;
  final String newRdn;
  final bool deleteOldRdn;
  final String? newSuperior;
  LdifModDnRecord(this.dn, this.newRdn, this.deleteOldRdn, this.newSuperior);
}

/// Parses LDIF (RFC 2849).
///
/// Supports: comments, `version:`, folded (continued) lines, base64 values
/// (`attr:: dmFsdWU=`), raw UTF-8 values (not strictly RFC 2849, but common),
/// content records, and `changetype` add / delete / modify / modrdn / moddn.
/// URL values (`attr:< file://...`) are not supported.
class LdifReader {
  /// Parses all records of [text].
  static List<LdifRecord> parse(String text) {
    var records = <LdifRecord>[];
    for (var block in _blocks(text)) {
      var r = _record(block);
      if (r != null) records.add(r);
    }
    return records;
  }

  /// Parses [text] and returns the entries of its content / add records.
  /// Throws [LdifException] if it contains other change records.
  static List<LdapEntry> parseEntries(String text) => parse(text).map((r) {
        if (r is LdifAddRecord) return r.entry;
        throw LdifException('not an entry record: ${r.dn}', 0);
      }).toList();

  // Splits the text into records: lists of (line number, unfolded line).
  static List<List<(int, String)>> _blocks(String text) {
    var blocks = <List<(int, String)>>[];
    var current = <(int, String)>[];
    var lines = const LineSplitter().convert(text);
    for (var n = 0; n < lines.length; ++n) {
      var line = lines[n];
      if (line.startsWith(' ')) {
        // continuation of the previous line (comments included)
        if (current.isEmpty) {
          if (blocks.isNotEmpty && line.trim().isEmpty) continue;
          throw LdifException('continuation line without a previous line', n + 1);
        }
        var (ln, prev) = current.removeLast();
        current.add((ln, prev + line.substring(1)));
        continue;
      }
      if (line.trim().isEmpty) {
        if (current.isNotEmpty) {
          blocks.add(current);
          current = [];
        }
        continue;
      }
      current.add((n + 1, line));
    }
    if (current.isNotEmpty) blocks.add(current);
    // drop comment lines (after unfolding, so folded comments are dropped too)
    return blocks
        .map((b) => b.where((l) => !l.$2.startsWith('#')).toList())
        .where((b) => b.isNotEmpty)
        .toList();
  }

  // Splits "name: value", "name:: base64" into (name, bytes).
  static (String, Uint8List) _attrValue((int, String) l) {
    var (ln, line) = l;
    var idx = line.indexOf(':');
    if (idx <= 0) throw LdifException('missing ":" in "$line"', ln);
    var name = line.substring(0, idx);
    var rest = line.substring(idx + 1);
    if (rest.startsWith(':')) {
      try {
        return (name, base64.decode(rest.substring(1).trim()));
      } on FormatException {
        throw LdifException('bad base64 value for $name', ln);
      }
    }
    if (rest.startsWith('<')) {
      throw LdifException('URL values are not supported ($name)', ln);
    }
    if (rest.startsWith(' ')) rest = rest.substring(1);
    return (name, utf8.encode(rest));
  }

  static String _str(Uint8List b) => utf8.decode(b, allowMalformed: true);

  static LdifRecord? _record(List<(int, String)> lines) {
    var i = 0;
    var (first, firstValue) = _attrValue(lines[0]);
    if (first.toLowerCase() == 'version') {
      if (lines.length == 1) return null;
      i = 1;
      (first, firstValue) = _attrValue(lines[1]);
    }
    if (first.toLowerCase() != 'dn') {
      throw LdifException('record must start with "dn:"', lines[i].$1);
    }
    var dn = _str(firstValue);
    i++;
    // optional controls are skipped
    while (i < lines.length && lines[i].$2.toLowerCase().startsWith('control:')) {
      i++;
    }
    String? changeType;
    if (i < lines.length && lines[i].$2.toLowerCase().startsWith('changetype:')) {
      changeType = _str(_attrValue(lines[i]).$2).trim().toLowerCase();
      i++;
    }
    switch (changeType) {
      case null:
      case 'add':
        var e = LdapEntry(dn);
        for (; i < lines.length; ++i) {
          var (name, value) = _attrValue(lines[i]);
          e.addValues(name, [value]);
        }
        return LdifAddRecord(e, isChangeRecord: changeType != null);
      case 'delete':
        return LdifDeleteRecord(dn);
      case 'modrdn':
      case 'moddn':
        String? newRdn;
        var deleteOld = true;
        String? newSuperior;
        for (; i < lines.length; ++i) {
          var (name, value) = _attrValue(lines[i]);
          switch (name.toLowerCase()) {
            case 'newrdn':
              newRdn = _str(value);
              break;
            case 'deleteoldrdn':
              deleteOld = _str(value).trim() == '1';
              break;
            case 'newsuperior':
              newSuperior = _str(value);
              break;
          }
        }
        if (newRdn == null) throw LdifException('missing newrdn', lines[0].$1);
        return LdifModDnRecord(dn, newRdn, deleteOld, newSuperior);
      case 'modify':
        var mods = <Modification>[];
        while (i < lines.length) {
          var (op, attr) = _attrValue(lines[i]);
          var attrName = _str(attr).trim();
          i++;
          var values = <Uint8List>[];
          while (i < lines.length && lines[i].$2 != '-') {
            var (name, value) = _attrValue(lines[i]);
            if (name.toLowerCase() != attrName.toLowerCase()) {
              throw LdifException('expected $attrName, got $name', lines[i].$1);
            }
            values.add(value);
            i++;
          }
          i++; // skip '-'
          var code = switch (op.toLowerCase()) {
            'add' => Modification.ADD,
            'delete' => Modification.DELETE,
            'replace' => Modification.REPLACE,
            'increment' => Modification.INCREMENT,
            _ => throw LdifException('unknown modify operation "$op"', lines[0].$1),
          };
          mods.add(Modification(code, attrName, values));
        }
        return LdifModifyRecord(dn, mods);
      default:
        throw LdifException('unknown changetype "$changeType"', lines[0].$1);
    }
  }
}

/// Writes LDIF (RFC 2849). Values that are not "safe strings" (non ASCII,
/// control characters, leading space / colon / `<`, trailing space) are
/// written in base64. Lines are folded at [lineWidth] characters (0 disables
/// folding).
class LdifWriter {
  final int lineWidth;
  const LdifWriter({this.lineWidth = 76});

  /// Writes [entries] as content records separated by blank lines.
  String writeEntries(Iterable<LdapEntry> entries) =>
      entries.map(writeEntry).join('\n');

  /// Writes one entry as a content record (ends with a newline).
  String writeEntry(LdapEntry entry) {
    var b = StringBuffer();
    _line(b, 'dn', utf8.encode(entry.dn));
    for (var a in entry.attributes) {
      for (var v in a.values) {
        _line(b, a.name, v);
      }
    }
    return b.toString();
  }

  void _line(StringBuffer b, String name, List<int> value) {
    var line = isSafeString(value)
        ? '$name: ${ascii.decode(value)}'
        : '$name:: ${base64.encode(value)}';
    if (lineWidth <= 0 || line.length <= lineWidth) {
      b.writeln(line);
      return;
    }
    b.writeln(line.substring(0, lineWidth));
    for (var i = lineWidth; i < line.length; i += lineWidth - 1) {
      var end = i + lineWidth - 1;
      b.writeln(' ${line.substring(i, end > line.length ? line.length : end)}');
    }
  }

  /// True if [value] can be written without base64 (RFC 2849 SAFE-STRING).
  static bool isSafeString(List<int> value) {
    if (value.isEmpty) return true;
    var f = value.first;
    if (f == 0x20 || f == 0x3a || f == 0x3c) return false;
    if (value.last == 0x20) return false;
    for (var c in value) {
      if (c == 0 || c == 0x0a || c == 0x0d || c > 0x7f) return false;
    }
    return true;
  }
}
