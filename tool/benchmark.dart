// A reproducible benchmark of the in-memory directory and the server.
//
//   dart run tool/benchmark.dart [users] [--data <dir>]
//
// Prints a Markdown table. Numbers depend on the machine; run it yourself.
import 'dart:io';

import 'package:dartdap_plus/server.dart';

const _base = 'dc=example,dc=com';

Future<void> main(List<String> args) async {
  var count = args.isNotEmpty && int.tryParse(args.first) != null ? int.parse(args.first) : 10000;
  String? dataDir;
  for (var i = 0; i < args.length; i++) {
    if (args[i] == '--data' && i + 1 < args.length) dataDir = args[i + 1];
  }

  var rows = <List<String>>[];
  void row(String name, int ops, Duration d) {
    var perSecond = d.inMicroseconds == 0 ? 0 : ops * 1000000 ~/ d.inMicroseconds;
    rows.add([name, '$ops', '${d.inMilliseconds} ms', '$perSecond/s']);
  }

  // ---- bulk add (no index) ----
  var directory = InMemoryDirectory(baseDns: [_base]);
  directory.add(LdapEntry(_base, {'objectClass': ['top', 'domain'], 'dc': 'example'}));
  directory.add(LdapEntry('ou=people,$_base', {'objectClass': 'organizationalUnit', 'ou': 'people'}));
  directory.add(LdapEntry('ou=groups,$_base', {'objectClass': 'organizationalUnit', 'ou': 'groups'}));

  var sw = Stopwatch()..start();
  for (var i = 0; i < count; i++) {
    directory.add(LdapEntry('uid=user$i,ou=people,$_base', {
      'objectClass': ['top', 'inetOrgPerson'],
      'uid': 'user$i',
      'cn': 'User $i',
      'sn': 'Number$i',
      'mail': 'user$i@example.com',
    }));
  }
  sw.stop();
  row('bulk add (no index)', count, sw.elapsed);

  // nested groups: each group contains the previous group and some users
  for (var g = 0; g < 50; g++) {
    directory.add(LdapEntry('cn=group$g,ou=groups,$_base', {
      'objectClass': ['top', 'groupOfNames'],
      'cn': 'group$g',
      'member': [
        'uid=user${g * 10},ou=people,$_base',
        if (g > 0) 'cn=group${g - 1},ou=groups,$_base' else 'uid=user1,ou=people,$_base',
      ],
    }));
  }

  // ---- equality search without an index (full scan) ----
  sw
    ..reset()
    ..start();
  var target = count ~/ 2;
  for (var i = 0; i < 200; i++) {
    directory.search(_base, filter: '(uid=user$target)');
  }
  sw.stop();
  row('equality search, no index (scan)', 200, sw.elapsed);

  // substring search without an index
  sw
    ..reset()
    ..start();
  for (var i = 0; i < 50; i++) {
    directory.search(_base, filter: '(cn=*User $target*)');
  }
  sw.stop();
  row('substring search, no index (scan)', 50, sw.elapsed);

  // ---- with indexes ----
  directory.addIndex('uid');
  directory.addIndex('mail');
  directory.addIndex('cn', substring: true);

  sw
    ..reset()
    ..start();
  for (var i = 0; i < 200; i++) {
    directory.search(_base, filter: '(uid=user$target)');
  }
  sw.stop();
  row('equality search, indexed', 200, sw.elapsed);

  sw
    ..reset()
    ..start();
  for (var i = 0; i < 200; i++) {
    directory.search(_base, filter: '(cn=*User $target*)');
  }
  sw.stop();
  row('substring search, indexed', 200, sw.elapsed);

  // ---- in-chain (nested membership) ----
  directory.matchingRules; // ensure evaluator ready
  sw
    ..reset()
    ..start();
  for (var i = 0; i < 100; i++) {
    directory.search(_base,
        filter: '(memberOf:1.2.840.113556.1.4.1941:=cn=group49,ou=groups,$_base)');
  }
  sw.stop();
  row('in-chain membership (depth 50)', 100, sw.elapsed);

  // ---- over the wire: bind + search ----
  var server = LdapServer(directory, additionalBindCredentials: {'cn=admin,$_base': 'secret'});
  var port = await server.listen(port: 0);
  sw
    ..reset()
    ..start();
  const wire = 500;
  for (var i = 0; i < wire; i++) {
    var c = LdapConnection(host: 'localhost', port: port);
    await c.open();
    await c.bind(dn: DN('cn=admin,$_base'), password: 'secret');
    var r = await c.search(DN(_base), Filter.equals('uid', 'user$target'), ['cn', 'mail'], scope: SearchScope.SUB_LEVEL);
    await r.stream.toList();
    await c.close();
  }
  sw.stop();
  row('over the wire bind+search', wire, sw.elapsed);
  await server.close();

  // ---- file backend ----
  if (dataDir != null) {
    var dir = Directory(dataDir);
    if (dir.existsSync()) dir.deleteSync(recursive: true);
    var backend = FileDirectoryBackend(dataDir);
    var persistent = InMemoryDirectory(baseDns: [_base], backend: backend);
    persistent.add(LdapEntry(_base, {'objectClass': ['top', 'domain'], 'dc': 'example'}));
    const n = 5000;
    sw
      ..reset()
      ..start();
    for (var i = 0; i < n; i++) {
      persistent.add(LdapEntry('uid=p$i,$_base', {'objectClass': 'inetOrgPerson', 'uid': 'p$i', 'cn': 'P $i', 'sn': 'S'}));
    }
    sw.stop();
    row('file backend add (fsync each)', n, sw.elapsed);
    persistent.close();

    var reopenBackend = FileDirectoryBackend(dataDir);
    sw
      ..reset()
      ..start();
    var reopened = InMemoryDirectory(baseDns: [_base], backend: reopenBackend);
    sw.stop();
    row('file backend recovery (replay)', reopened.entryCount, sw.elapsed);
    sw
      ..reset()
      ..start();
    reopened.compact();
    sw.stop();
    row('file backend compaction', reopened.entryCount, sw.elapsed);
    reopened.close();
    Directory(dataDir).deleteSync(recursive: true);
  }

  // print the table
  var header = ['operation', 'count', 'time', 'throughput'];
  var widths = [for (var i = 0; i < header.length; i++) header[i].length];
  for (var r in rows) {
    for (var i = 0; i < r.length; i++) {
      if (r[i].length > widths[i]) widths[i] = r[i].length;
    }
  }
  String fmt(List<String> cells) =>
      '| ${[for (var i = 0; i < cells.length; i++) cells[i].padRight(widths[i])].join(' | ')} |';
  stdout.writeln('');
  stdout.writeln('Entries: ${directory.entryCount}  (Dart ${Platform.version.split(' ').first})');
  stdout.writeln(fmt(header));
  stdout.writeln('| ${[for (var w in widths) '-' * w].join(' | ')} |');
  for (var r in rows) {
    stdout.writeln(fmt(r));
  }
}
