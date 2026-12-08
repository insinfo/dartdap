import 'dart:io';

import 'package:dartdap_plus/server.dart';

/// A durable, indexed directory with connection limits, graceful shutdown
/// and an audit stream, plus a configurable access control list.
Future<void> main() async {
  var dataDir = Directory.systemTemp.createTempSync('dartdap_example');

  // A crash-safe file backend: an LDIF snapshot plus a journal.
  var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com'], backend: FileDirectoryBackend(dataDir.path));
  if (directory.entryCount == 0) {
    directory.add(LdapEntry('dc=example,dc=com', {'objectClass': ['top', 'domain'], 'dc': 'example'}));
    directory.add(LdapEntry('ou=people,dc=example,dc=com', {'objectClass': 'organizationalUnit', 'ou': 'people'}));
    directory.add(LdapEntry('uid=ana,ou=people,dc=example,dc=com',
        {'objectClass': 'inetOrgPerson', 'uid': 'ana', 'cn': 'Ana', 'sn': 'Silva', 'userPassword': 'ana-secret'}));
  }

  // Indexes make equality and substring searches avoid a full scan.
  directory.addIndex('uid');
  directory.addIndex('cn', substring: true);

  var server = LdapServer(directory,
      additionalBindCredentials: {'cn=admin,dc=example,dc=com': 'admin-secret'},
      maxConnections: 100,
      maxConnectionsPerAddress: 10,
      idleTimeout: const Duration(minutes: 5));

  // Access control: anyone may read, only self may write, nobody reads
  // userPassword.
  server.interceptors.add(AccessControl([
    AccessRule(
        base: 'dc=example,dc=com',
        effect: AccessEffect.deny,
        rights: {AccessRight.read, AccessRight.search, AccessRight.compare},
        subjects: [AccessSubject.anyone],
        attributes: ['userPassword']),
    AccessRule(base: 'dc=example,dc=com', rights: {AccessRight.write}, subjects: [AccessSubject.self]),
    AccessRule(
        base: 'dc=example,dc=com',
        rights: {AccessRight.read, AccessRight.search, AccessRight.compare},
        subjects: [AccessSubject.anyone]),
  ]));

  // Audit / metrics: one line per operation, no passwords.
  server.events.listen((e) {
    if (e.type == LdapServerEventType.operation) print(e);
  });

  var port = await server.listen();
  print('ldap://127.0.0.1:$port  data in ${dataDir.path}');
  print('entries: ${directory.entryCount}');

  // ... serve requests ...

  // Graceful shutdown: stop accepting, drain in-flight operations, notify
  // clients, then close. The backend is flushed on close.
  var unfinished = await server.shutdown(timeout: const Duration(seconds: 5));
  directory.close();
  print('stopped ($unfinished operations unfinished); metrics: ${server.metrics.toJson()}');
  dataDir.deleteSync(recursive: true);
}
