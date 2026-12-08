// A command line LDAP / Active Directory server built on dartdap_plus.
//
//   dart run dartdap_plus:ldap_server --base dc=example,dc=com --ldif data.ldif
//   dart run dartdap_plus:ldap_server --ad --domain corp.example.com --ldaps
//   dart run dartdap_plus:ldap_server --config server.json
//
// See --help for all options. Arguments are parsed without extra
// dependencies.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dartdap_plus/active_directory.dart';
import 'package:logging/logging.dart';

const _usage = '''
dartdap_plus LDAP / Active Directory server.

Usage: ldap_server [options]

Listeners:
  --host <addr>            Bind address (default 127.0.0.1; 0.0.0.0 for all).
  --ldap[=<port>]          Plain LDAP listener (default port 389, 0 = free).
  --ldaps[=<port>]         LDAPS listener (default 636). Needs --cert/--key or
                           uses a generated self-signed certificate.
  --starttls               Offer StartTLS on the plain listener.
  --cert <file> --key <file>   PEM certificate and private key for TLS.

Directory:
  --base <dn>              A naming context (repeatable). Default dc=example,dc=com
                           unless --ad.
  --schema <std|ad|none>   Schema to enforce (default: std; ad implies --ad).
  --ldif <file>            Load an LDIF file (repeatable).
  --data <dir>             Persist to a folder (durable file backend).
  --index <attr>           Keep an index on <attr> (repeatable).
  --admin-dn <dn> --admin-password <pw>   An administrator bind (bypasses ACLs).
  --acl <file>             JSON access control rules (see AccessControl).

Active Directory (--ad):
  --ad                     Emulate Active Directory.
  --domain <dns>           AD DNS domain (default corp.example.com).
  --netbios <name>         NetBIOS name (default: first label, upper case).
  --admin-password <pw>    Administrator password (default generated).
  --import-ldif <file>     Import an ldifde export into the AD (repeatable).
  --no-ntlm                Disable NTLM binds.

Limits and operations:
  --max-connections <n>            Maximum simultaneous connections.
  --max-connections-per-ip <n>     Maximum per client address.
  --idle-timeout <seconds>         Disconnect idle connections.
  --log-level <level>              OFF, SEVERE, WARNING, INFO, FINE, ALL.
  --events                         Print an audit line per operation.

  --config <file>          Read options from a JSON file (command line wins).
  --help                   Show this help.
''';

Future<void> main(List<String> args) async {
  Map<String, Object?> opts;
  try {
    opts = _parse(args);
  } on FormatException catch (e) {
    stderr.writeln('error: ${e.message}');
    stderr.writeln(_usage);
    exitCode = 64;
    return;
  }
  if (opts['help'] == true) {
    stdout.writeln(_usage);
    return;
  }
  if (opts['config'] != null) {
    var config = jsonDecode(File(opts['config']! as String).readAsStringSync()) as Map<String, dynamic>;
    for (var e in config.entries) {
      opts.putIfAbsent(e.key, () => e.value);
    }
  }

  _configureLogging(opts['log-level'] as String?);

  var isAd = opts['ad'] == true || opts['schema'] == 'ad';
  var runner = isAd ? await _buildAd(opts) : await _buildGeneric(opts);
  var server = runner.server;

  if (opts['events'] == true) {
    server.events.listen((e) => stdout.writeln(e));
  }

  var host = (opts['host'] as String?) ?? '127.0.0.1';
  var started = <String>[];
  if (opts.containsKey('ldap') || (!opts.containsKey('ldaps'))) {
    var port = _port(opts['ldap'], isAd ? 389 : 389);
    var p = await server.listen(address: host, port: port);
    started.add('ldap://$host:$p');
  }
  if (opts.containsKey('ldaps')) {
    var context = await _tlsContext(opts, runner.commonName);
    var port = _port(opts['ldaps'], 636);
    var p = await server.listenSecure(context, address: host, port: port);
    started.add('ldaps://$host:$p');
  }

  stdout.writeln('dartdap_plus server listening:');
  for (var u in started) {
    stdout.writeln('  $u');
  }
  stdout.writeln('  entries: ${server.directory.entryCount}');
  if (runner.adminNote != null) stdout.writeln('  ${runner.adminNote}');
  stdout.writeln('Press Ctrl+C to stop.');

  var done = Completer<void>();
  late StreamSubscription<ProcessSignal> sigint;
  sigint = ProcessSignal.sigint.watch().listen((_) async {
    stdout.writeln('\nShutting down...');
    await sigint.cancel();
    var busy = await server.shutdown();
    runner.server.directory.close();
    if (busy > 0) stdout.writeln('$busy operations did not finish in time.');
    done.complete();
  });
  await done.future;
}

class _Runner {
  final LdapServer server;
  final String commonName;
  final String? adminNote;
  _Runner(this.server, this.commonName, this.adminNote);
}

Future<_Runner> _buildGeneric(Map<String, Object?> opts) async {
  var bases = (opts['base'] as List?)?.cast<String>() ?? const ['dc=example,dc=com'];
  var schema = opts['schema'] == 'none'
      ? null
      : opts['schema'] == 'ad'
          ? Schema.activeDirectory()
          : Schema.standard();
  DirectoryBackend? backend;
  if (opts['data'] != null) backend = FileDirectoryBackend(opts['data']! as String);
  var directory = InMemoryDirectory(baseDns: bases, schema: schema, backend: backend);
  for (var attr in (opts['index'] as List?)?.cast<String>() ?? const <String>[]) {
    directory.addIndex(attr, substring: true);
  }
  if (directory.entryCount == 0) {
    for (var dn in bases) {
      _ensureBase(directory, dn);
    }
  }
  for (var f in (opts['ldif'] as List?)?.cast<String>() ?? const <String>[]) {
    directory.importLdif(File(f).readAsStringSync());
  }
  var credentials = <String, String>{};
  if (opts['admin-dn'] != null && opts['admin-password'] != null) {
    credentials[opts['admin-dn']! as String] = opts['admin-password']! as String;
  }
  var server = LdapServer(directory,
      additionalBindCredentials: credentials,
      maxConnections: _int(opts['max-connections']) ?? 0,
      maxConnectionsPerAddress: _int(opts['max-connections-per-ip']) ?? 0,
      idleTimeout: _int(opts['idle-timeout']) == null ? null : Duration(seconds: _int(opts['idle-timeout'])!));
  if (opts['acl'] != null) {
    server.interceptors.add(AccessControl.fromJson(File(opts['acl']! as String).readAsStringSync()));
  }
  var cn = bases.first.split(',').first.split('=').last;
  return _Runner(server, cn, credentials.isEmpty ? null : 'admin: ${credentials.keys.first}');
}

Future<_Runner> _buildAd(Map<String, Object?> opts) async {
  var domain = (opts['domain'] as String?) ?? 'corp.example.com';
  DirectoryBackend? backend;
  if (opts['data'] != null) backend = FileDirectoryBackend(opts['data']! as String);
  var adminPassword = (opts['admin-password'] as String?) ?? _generatedPassword();
  var ad = ActiveDirectoryEmulator(
    domain: domain,
    netbiosName: opts['netbios'] as String?,
    administratorPassword: adminPassword,
    ntlm: opts['no-ntlm'] != true,
    backend: backend,
  );
  for (var f in (opts['import-ldif'] as List?)?.cast<String>() ?? const <String>[]) {
    var result = AdLdifImporter(ad).import(File(f).readAsStringSync());
    stdout.writeln('imported $f: $result');
  }
  for (var f in (opts['ldif'] as List?)?.cast<String>() ?? const <String>[]) {
    ad.importLdif(File(f).readAsStringSync());
  }
  var server = ad.createServer();
  server
    ..maxConnections = _int(opts['max-connections']) ?? 0
    ..maxConnectionsPerAddress = _int(opts['max-connections-per-ip']) ?? 0
    ..idleTimeout = _int(opts['idle-timeout']) == null ? null : Duration(seconds: _int(opts['idle-timeout'])!);
  return _Runner(server, ad.dcName, 'Administrator password: $adminPassword');
}

void _ensureBase(InMemoryDirectory directory, String dn) {
  if (directory.entryExists(dn)) return;
  var first = dn.split(',').first;
  var type = first.split('=').first.trim().toLowerCase();
  var value = first.split('=').last.trim();
  // try a few objectClass sets so the base entry fits whatever schema is
  // enforced (or none)
  var candidates = type == 'dc'
      ? [
          ['top', 'domain'],
          ['top', 'dcObject', 'organization'],
          ['top', 'domainDNS'],
        ]
      : type == 'o'
          ? [
              ['top', 'organization']
            ]
          : [
              ['top', 'organizationalUnit']
            ];
  for (var classes in candidates) {
    try {
      directory.add(LdapEntry(dn, {'objectClass': classes, type: value}));
      return;
    } on Object {
      // try the next objectClass set
    }
  }
}

Future<SecurityContext> _tlsContext(Map<String, Object?> opts, String commonName) async {
  if (opts['cert'] != null && opts['key'] != null) {
    return SecurityContext()
      ..useCertificateChain(opts['cert']! as String)
      ..usePrivateKey(opts['key']! as String);
  }
  var cert = SelfSignedCertificate.generate(commonName: commonName);
  return cert.securityContext();
}

Map<String, Object?> _parse(List<String> args) {
  var opts = <String, Object?>{};
  const flags = {'help', 'ad', 'starttls', 'events', 'no-ntlm'};
  const multi = {'base', 'ldif', 'index', 'import-ldif'};
  for (var i = 0; i < args.length; i++) {
    var arg = args[i];
    if (!arg.startsWith('--')) throw FormatException('unexpected argument "$arg"');
    var name = arg.substring(2);
    String? inline;
    var eq = name.indexOf('=');
    if (eq >= 0) {
      inline = name.substring(eq + 1);
      name = name.substring(0, eq);
    }
    if (flags.contains(name) && inline == null) {
      opts[name] = true;
      continue;
    }
    // --ldap and --ldaps may be bare flags with a default port
    if ((name == 'ldap' || name == 'ldaps') && inline == null) {
      opts[name] = true;
      continue;
    }
    var value = inline ?? (i + 1 < args.length ? args[++i] : throw FormatException('--$name needs a value'));
    if (multi.contains(name)) {
      var list = opts[name] as List?;
      if (list == null) {
        opts[name] = <String>[value];
      } else {
        list.add(value);
      }
    } else {
      opts[name] = value;
    }
  }
  return opts;
}

int _port(Object? value, int fallback) {
  if (value == true || value == null) return fallback;
  return int.tryParse('$value') ?? fallback;
}

int? _int(Object? value) => value == null ? null : int.tryParse('$value');

void _configureLogging(String? level) {
  Logger.root.level = Level.LEVELS.firstWhere(
      (l) => l.name == (level ?? 'INFO').toUpperCase(),
      orElse: () => Level.INFO);
  Logger.root.onRecord.listen((r) => stderr.writeln('${r.level.name} ${r.loggerName}: ${r.message}'));
}

String _generatedPassword() {
  const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789@#';
  var now = DateTime.now().microsecondsSinceEpoch;
  var out = StringBuffer();
  for (var i = 0; i < 16; i++) {
    now = (now * 1103515245 + 12345) & 0x7fffffff;
    out.write(chars[now % chars.length]);
  }
  return out.toString();
}
