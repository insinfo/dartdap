import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'distinguished_name.dart';
import 'ldap_entry.dart';
import 'ldif.dart';

/// The new state of one entry after a directory operation: [entry] is null
/// when the entry was removed. [key] is the normalized DN.
class DirectoryChange {
  final String key;
  final LdapEntry? entry;
  const DirectoryChange(this.key, this.entry);

  bool get isRemoval => entry == null;
}

/// Where an [InMemoryDirectory] keeps its entries.
///
/// The directory always serves reads from memory; the backend makes writes
/// durable. Every directory operation (an add, a modify, a subtree delete,
/// a rename with the references it rewrites, ...) reaches the backend as one
/// [commit] with the final state of each entry it touched, so a backend
/// can apply it atomically. If [commit] throws, the directory undoes the
/// operation in memory and reports it as failed.
///
/// * [MemoryDirectoryBackend] (default): nothing is persisted.
/// * [FileDirectoryBackend]: an LDIF snapshot plus an append-only journal,
///   safe against crashes.
abstract class DirectoryBackend {
  const DirectoryBackend();

  /// True if the entries survive a restart.
  bool get isPersistent;

  /// The stored entries, read when the directory is created. Parents come
  /// before their children.
  Iterable<LdapEntry> load();

  /// Makes the [changes] of one operation durable, atomically. [entries]
  /// gives all current entries (parents first), for backends that compact.
  void commit(List<DirectoryChange> changes, Iterable<LdapEntry> Function() entries);

  /// Rewrites the storage from [entries] (e.g. a snapshot replacing the
  /// journal). Optional.
  void compact(Iterable<LdapEntry> entries) {}

  /// Releases files and locks. The directory must not be used afterwards.
  void close() {}
}

/// The default backend: entries live only in memory.
class MemoryDirectoryBackend extends DirectoryBackend {
  const MemoryDirectoryBackend();

  @override
  bool get isPersistent => false;

  @override
  Iterable<LdapEntry> load() => const [];

  @override
  void commit(List<DirectoryChange> changes, Iterable<LdapEntry> Function() entries) {}
}

/// Persists the directory in a folder, safely against crashes and power
/// loss:
///
/// * `snapshot.ldif`: all entries at some point (LDIF, parents first), with
///   a generation number in its header;
/// * `journal.<generation>.log`: one line per committed operation after that
///   snapshot: the final state of the touched entries (JSON) protected by a
///   CRC-32. A line is written and flushed to disk ([sync]) before the
///   operation succeeds;
/// * `lock`: held while the folder is open, so that two processes do not
///   share it.
///
/// Opening replays the journal over the snapshot. A torn last line (a crash
/// in the middle of a write) fails its checksum and is discarded: the
/// operation it held had not been acknowledged. When the journal grows past
/// [compactAfterBytes] a new snapshot is written to a temporary file,
/// flushed and renamed over the old one (an atomic replace), and a new,
/// empty journal starts; a crash at any point leaves either the old
/// snapshot with its journal or the new snapshot.
///
/// ```dart
/// var directory = InMemoryDirectory(
///     baseDns: ['dc=example,dc=com'], backend: FileDirectoryBackend('data/ldap'));
/// ...
/// directory.close();
/// ```
class FileDirectoryBackend extends DirectoryBackend {
  /// The folder holding the files (created if missing).
  final String path;

  /// Flush every journal record to the disk before acknowledging the
  /// operation (fsync). Without it the operating system decides when data
  /// reach the disk: faster, but the last operations may be lost on power
  /// failure (never on a process crash).
  final bool sync;

  /// Journal size after which a new snapshot is written (default 64 MiB;
  /// 0 = only on [compact] / [close]).
  final int compactAfterBytes;

  int _generation = 0;
  int _sequence = 0;
  RandomAccessFile? _journal;
  RandomAccessFile? _lock;
  int _journalBytes = 0;
  int _discarded = 0;

  FileDirectoryBackend(this.path, {this.sync = true, this.compactAfterBytes = 64 << 20});

  @override
  bool get isPersistent => true;

  /// The snapshot generation.
  int get generation => _generation;

  /// Records in the current journal.
  int get journalRecords => _sequence;

  /// Size of the current journal in bytes.
  int get journalBytes => _journalBytes;

  /// Damaged trailing journal records discarded when the folder was opened.
  int get discardedRecords => _discarded;

  File get _snapshotFile => File('$path${Platform.pathSeparator}snapshot.ldif');
  File _journalFile(int generation) => File('$path${Platform.pathSeparator}journal.$generation.log');

  // the folders open in this process (an OS advisory lock is not enough:
  // on POSIX it does not block another handle in the same process)
  static final Set<String> _openPaths = {};
  String? _openKey;

  @override
  Iterable<LdapEntry> load() {
    var dir = Directory(path);
    if (!dir.existsSync()) dir.createSync(recursive: true);
    var key = dir.absolute.path;
    if (!_openPaths.add(key)) throw StateError('$path is in use by another directory');
    _openKey = key;
    try {
      _lock = File('$path${Platform.pathSeparator}lock').openSync(mode: FileMode.append);
      _lock!.lockSync(FileLock.exclusive);
    } on FileSystemException {
      _lock?.closeSync();
      _lock = null;
      _openPaths.remove(key);
      _openKey = null;
      throw StateError('$path is in use by another directory');
    }
    // leftovers of an interrupted compaction
    var tmp = File('${_snapshotFile.path}.tmp');
    if (tmp.existsSync()) tmp.deleteSync();

    var entries = <String, LdapEntry>{};
    if (_snapshotFile.existsSync()) {
      var text = _snapshotFile.readAsStringSync();
      var header = RegExp(r'^# dartdap_plus snapshot generation=(\d+)').firstMatch(text);
      _generation = header == null ? 0 : int.parse(header.group(1)!);
      for (var e in LdifReader.parseEntries(text)) {
        entries[e.parsedDn.normalized] = e;
      }
    }
    // journals of older generations are obsolete (the snapshot includes them)
    for (var f in dir.listSync().whereType<File>()) {
      var m = RegExp(r'journal\.(\d+)\.log$').firstMatch(f.path);
      if (m != null && int.parse(m.group(1)!) != _generation) f.deleteSync();
    }
    var journal = _journalFile(_generation);
    var valid = 0;
    if (journal.existsSync()) {
      var bytes = journal.readAsBytesSync();
      var start = 0;
      while (start < bytes.length) {
        var end = bytes.indexOf(0x0A, start);
        if (end < 0) break; // torn line without terminator
        var record = _decodeRecord(bytes.sublist(start, end));
        if (record == null) break;
        for (var c in record) {
          if (c.entry == null) {
            entries.remove(c.key);
          } else {
            entries[c.key] = c.entry!;
          }
        }
        _sequence++;
        start = end + 1;
        valid = start;
      }
      _discarded = start < bytes.length ? 1 : 0;
    }
    _journal = journal.openSync(mode: FileMode.append);
    if (_journal!.lengthSync() != valid) _journal!.truncateSync(valid);
    _journal!.setPositionSync(valid);
    _journalBytes = valid;
    return _parentsFirst(entries.values);
  }

  static List<LdapEntry> _parentsFirst(Iterable<LdapEntry> entries) =>
      entries.toList()..sort((a, b) => a.parsedDn.rdns.length - b.parsedDn.rdns.length);

  @override
  void commit(List<DirectoryChange> changes, Iterable<LdapEntry> Function() entries) {
    if (changes.isEmpty) return;
    var journal = _journal;
    if (journal == null) throw StateError('FileDirectoryBackend is not open');
    var line = _encodeRecord(changes);
    journal.writeFromSync(line);
    if (sync) journal.flushSync();
    _journalBytes += line.length;
    _sequence++;
    if (compactAfterBytes > 0 && _journalBytes >= compactAfterBytes) compact(entries());
  }

  @override
  void compact(Iterable<LdapEntry> entries) {
    var journal = _journal;
    if (journal == null) throw StateError('FileDirectoryBackend is not open');
    var next = _generation + 1;
    var tmp = File('${_snapshotFile.path}.tmp');
    var raf = tmp.openSync(mode: FileMode.write);
    try {
      raf.writeStringSync('# dartdap_plus snapshot generation=$next\n'
          '# written ${DateTime.now().toUtc().toIso8601String()}\n\n');
      const writer = LdifWriter();
      for (var e in _parentsFirst(entries)) {
        raf.writeStringSync(writer.writeEntry(e));
        raf.writeStringSync('\n');
      }
      raf.flushSync();
    } finally {
      raf.closeSync();
    }
    // the new, empty journal exists before the snapshot that refers to it
    var newJournal = _journalFile(next).openSync(mode: FileMode.write);
    if (sync) newJournal.flushSync();
    tmp.renameSync(_snapshotFile.path); // atomic replace
    journal.closeSync();
    _journalFile(_generation).deleteSync();
    _generation = next;
    _journal = newJournal;
    _journalBytes = 0;
    _sequence = 0;
  }

  @override
  void close() {
    _journal?.closeSync();
    _journal = null;
    if (_lock != null) {
      try {
        _lock!.unlockSync();
      } on FileSystemException {
        // already released
      }
      _lock!.closeSync();
      _lock = null;
    }
    if (_openKey != null) {
      _openPaths.remove(_openKey);
      _openKey = null;
    }
  }

  // ------------------------------------------------------------ records

  static Uint8List _encodeRecord(List<DirectoryChange> changes) {
    var ops = [
      for (var c in changes)
        c.entry == null
            ? {'del': c.key}
            : {
                'dn': c.entry!.dn,
                'a': [
                  for (var a in c.entry!.attributes) [a.name, for (var v in a.values) base64.encode(v)]
                ],
              }
    ];
    var body = jsonEncode(ops);
    var crc = crc32(utf8.encode(body)).toRadixString(16).padLeft(8, '0');
    return utf8.encode('$crc $body\n');
  }

  static List<DirectoryChange>? _decodeRecord(List<int> line) {
    try {
      var text = utf8.decode(line);
      if (text.length < 10 || text[8] != ' ') return null;
      var body = text.substring(9);
      if (crc32(utf8.encode(body)).toRadixString(16).padLeft(8, '0') != text.substring(0, 8)) return null;
      var out = <DirectoryChange>[];
      for (var op in jsonDecode(body) as List) {
        var m = op as Map<String, dynamic>;
        if (m.containsKey('del')) {
          out.add(DirectoryChange(m['del'] as String, null));
          continue;
        }
        var e = LdapEntry(m['dn'] as String);
        for (var a in m['a'] as List) {
          var parts = (a as List).cast<String>();
          e.putAttribute(LdapAttribute(parts.first, [for (var v in parts.skip(1)) base64.decode(v)]));
        }
        out.add(DirectoryChange(DistinguishedName.normalize(e.dn), e));
      }
      return out;
    } on Object {
      return null;
    }
  }

  static final List<int> _crcTable = List<int>.generate(256, (n) {
    var c = n;
    for (var k = 0; k < 8; k++) {
      c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
    }
    return c;
  });

  /// CRC-32 (IEEE 802.3) of [data].
  static int crc32(List<int> data) {
    var c = 0xFFFFFFFF;
    for (var b in data) {
      c = _crcTable[(c ^ b) & 0xFF] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFF;
  }
}
