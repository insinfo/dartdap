# dartdap_plus

> **Unofficial fork of [dartdap](https://github.com/wstrange/dartdap)**
> (by Warren Strange and contributors), maintained for the Jubarte project.
> It is based on dartdap 0.11.3 and adds extensible match filters, request
> controls on every LDAP operation, an in-memory LDAP server with LDAP schemas and an
> Active Directory emulator for tests. All credit for the original library goes
> to the dartdap authors (see [AUTHORS](AUTHORS) and [LICENSE](LICENSE)).
> Source: https://github.com/insinfo/dartdap

```yaml
dependencies:
  dartdap_plus: ^0.16.1
```

```dart
import 'package:dartdap_plus/dartdap_plus.dart';
```

The legacy library `package:dartdap_plus/dartdap.dart` exports the same API,
to ease migration from `package:dartdap/dartdap.dart`.

## What this fork adds

### Extensible match filter (RFC 4511 section 4.5.1)

```dart
static Filter Filter.extensible({String? matchingRule, String? attributeName,
    required Object value, bool dnAttributes = false});
```

* `value` may be a `String` (UTF-8), `DN`, `ASN1OctetString` or `List<int>`;
  it is sent as-is (not escaped).
* At least one of `matchingRule` / `attributeName` is required.
* `ExtensibleMatchFilter.LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`),
  `LDAP_MATCHING_RULE_BIT_AND`, `LDAP_MATCHING_RULE_BIT_OR`.
* The string filter parser (`Ldap.query`, `parseQuery`) understands
  `(member:1.2.840.113556.1.4.1941:=CN=John,OU=Users,DC=example,DC=com)`,
  `(cn:dn:2.4.6.8.10:=value)` and `(:dn:2.4.6.8.10:=value)`.

```dart
// All groups a user belongs to, including nested groups (Active Directory)
var sr = await ldap.search(baseDn,
    Filter.extensible(
        attributeName: 'member',
        matchingRule: ExtensibleMatchFilter.LDAP_MATCHING_RULE_IN_CHAIN,
        value: userDn.toString()),
    ['cn']);
```

### Request controls on every operation

`add`, `bind`, `compare`, `delete`, `modify` and `modifyDN` accept an optional
`{List<Control> controls = const <Control>[]}` (in `Ldap`, `LdapConnection`
and `LdapConnectionPool`), sent in the LDAPMessage `controls [0]` field, as
`search` already did.

* `Control.raw(String oid, {bool critical = false, List<int>? value})` /
  `GenericControl(String oid, {bool isCritical = false, List<int>? value})`
  for any control.
* `PolicyHintsControl({bool enforce = true, bool isCritical = true})`:
  Active Directory LDAP_SERVER_POLICY_HINTS (`1.2.840.113556.1.4.2239`,
  value `SEQUENCE { INTEGER 1 }`). `PolicyHintsControl.deprecated()` uses the
  pre-2012 R2 OID `1.2.840.113556.1.4.2066`. With it, an administrative
  password reset (`replace` of `unicodePwd`) enforces password history and
  minimum password age.

```dart
await ldap.modify(userDn, [
  Modification.replace('unicodePwd', [utf16leQuotedPassword])
], controls: [PolicyHintsControl()]);
```

### StartTLS, extended operations and SASL EXTERNAL (client)

`LdapConnection` (not the abstract `Ldap` interface, so that other
implementations keep compiling) has:

* `Future<LdapExtendedResult> startTls()`: StartTLS (RFC 4511 4.14) on a
  plain connection, after `open()` and before `bind()`. The server
  certificate is checked with the `context` and `badCertificateHandler` of
  the constructor (the `context` parameter, ignored before 0.15.0, is now
  used for LDAPS and StartTLS). `isSecure` tells whether the connection is
  encrypted; `reconnect()` repeats StartTLS and the bind.
* `Future<String> whoAmI()`: "Who am I?" (RFC 4532), e.g. `dn:cn=admin,dc=example,dc=com`.
* `Future<String?> passwordModify({String? userIdentity, String? oldPassword, String? newPassword})`:
  Password Modify (RFC 3062); returns the generated password when
  `newPassword` is omitted.
* `Future<LdapResult> bindSaslExternal({String authorizationId = ''})`: SASL
  EXTERNAL with the TLS client certificate of the `context`.
* `Future<LdapExtendedResult> extendedOperation(String requestName, {List<int>? requestValue, List<Control> controls})`:
  any extended operation, with the response name and value.
* `DN.raw(String)`: a name sent without parsing or escaping (UPN and
  `DOMAIN\login` binds of Active Directory, already escaped DNs). Attribute
  maps accept `Uint8List` values (binary, e.g. `unicodePwd`).
* Pending requests fail with `LdapSocketException` when the server closes
  the connection, instead of waiting forever.

```dart
var ldap = LdapConnection(host: 'ldap.example.com', port: 389,
    context: SecurityContext()..setTrustedCertificates('ca.pem'));
await ldap.open();
await ldap.startTls();
await ldap.bind(dn: DN('cn=admin,dc=example,dc=com'), password: 'secret');
print(await ldap.whoAmI());
```

Not implemented: NTLM, Kerberos / GSSAPI and the other SASL mechanisms,
referral chasing, persistent search, LDAP transactions and replication
(DirSync, content synchronization).

### In-memory LDAP server (`package:dartdap_plus/server.dart`)

A pure Dart LDAP v3 server for tests and development, in the spirit of the
UnboundID `InMemoryDirectoryServer`: no Java, no Docker, no openssl.

```dart
import 'package:dartdap_plus/server.dart';

var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com']);
directory.importLdif(File('seed.ldif').readAsStringSync());

var server = LdapServer(directory,
    interceptors: [MyRules()],
    maxSizeLimit: 1000, // like AD: searches without paging stop at 1000
    authenticationRequired: {LdapOperationType.search, LdapOperationType.modify},
    additionalBindCredentials: {'cn=admin,dc=example,dc=com': 'secret'});

var cert = SelfSignedCertificate.generate(commonName: 'localhost');
await server.listen(port: 10389);                                // ldap://
await server.listenSecure(cert.securityContext(), port: 10636); // ldaps://
...
await server.close();
```

* `LdapServer(InMemoryDirectory directory, {List<LdapServerInterceptor>? interceptors, int maxSizeLimit = 0, int maxPageSize = 0, bool allowAnonymousBind = true, Set<LdapOperationType>? authenticationRequired, int authenticationRequiredResultCode, String authenticationRequiredMessage, Map<String, String>? additionalBindCredentials, Set<String>? supportedControls, Set<String>? supportedExtensions, SecurityContext? startTlsContext, bool requestClientCertificate = false, int maxTimeLimit = 0, certificateMapper, NtlmAuthenticator? ntlm, int maxConnections = 0, int maxConnectionsPerAddress = 0, Duration? idleTimeout})`
  with `Future<int> listen({Object address = '127.0.0.1', int port = 0})`,
  `Future<int> listenSecure(SecurityContext context, {Object address = '127.0.0.1', int port = 0})`,
  `port`, `securePort`, `listeners`, `connectionCount`, `Future<void> close()`
  and `Future<int> shutdown({Duration timeout})` (graceful: stop listening,
  drain the operations in progress, send a notice of disconnection, close).
  Many concurrent connections; bind, search, add, modify, delete, modify DN,
  compare, abandon and unbind. Request and response controls are decoded /
  encoded; unsupported critical controls get unavailableCriticalExtension.
* Extended operations (`supportedExtensions`, published in the root DSE;
  others get protocolError, as RFC 4511 requires, unless an interceptor
  answers them):
  * StartTLS (`LdapServer.startTlsOid`, RFC 4511 4.14) on the plain
    listeners when `startTlsContext` is set (it can be set or cleared at any
    time); `op.context.isSecure` / `startedTls` / `peerCertificate` tell
    interceptors how the connection is protected;
  * "Who am I?" (RFC 4532);
  * Password Modify (RFC 3062): the bound user changes the own password
    (with the old one), `additionalBindCredentials` DNs change any password;
    without a new password the server generates one. The password goes to the
    first of `directory.passwordAttributes`.
* Binds: simple, anonymous (`allowAnonymousBind`), SASL EXTERNAL with a
  TLS client certificate (LDAPS or StartTLS with `requestClientCertificate`;
  the certificate must be trusted by the server context, e.g.
  `clientCert.trustedBy(serverCert.securityContext())`; the certificate
  subject is the bind DN, `certificateMapper` changes the mapping; an
  `authzId` of `dn:<the same DN>` is accepted) and NTLM when an
  `NtlmAuthenticator` is set (see below).
* NTLM (MS-NLMP), when `ntlm` is set: the Sicily bind used by Active
  Directory clients and SASL `GSS-SPNEGO` with NTLMSSP tokens; the server
  sends a challenge and checks NTLMv2 / LMv2 (and NTLMv1 with `allowNtlmV1`)
  against the account's NT hash (`NtlmAuthenticator`: `unicodePwd`,
  `sambaNTPassword` or a clear-text `userPassword`, or a custom resolver).
  Client side: `LdapConnection.bindNtlm(domain:, user:, password:` or
  `ntHash:)`. Supported: authentication only. Not supported: message
  signing / sealing (use TLS for confidentiality), the MIC, channel binding
  (EPA) and Kerberos; a server that requires LDAP signing is not emulated.
* Connection limits and lifecycle: `maxConnections`,
  `maxConnectionsPerAddress` (extra connections get a busy notice of
  disconnection), `idleTimeout`, and `shutdown()` for a graceful stop.
* Observability: `events` (a broadcast `Stream<LdapServerEvent>`: connection
  opened / closed / rejected, each completed operation with its type, DN,
  result, duration and entry count, shutdown) and `metrics`
  (`LdapServerMetrics`). Neither carries passwords or credentials.
* Access control: add an `AccessControl` interceptor with ordered
  `AccessRule`s (base / scope, rights read / search / compare / write / add /
  delete / rename, allow / deny, attribute lists, an optional filter, and
  subjects anyone / anonymous / authenticated / self / `dn:` / `subtree:` /
  `group:`), `defaultAllow`, administrator bypass; searches drop unreadable
  entries and attributes. JSON config via `AccessControl.fromJson`.
* Controls (`supportedControls`): simple paged results (`.319`, with
  cookies), server side sort (RFC 2891, `.473` / `.474`: several keys,
  reverse order, ordering rules from the schema or by OID, also with
  paging), tree delete (`.805`), permissive modify (`.1413`) and ManageDsaIT
  (`2.16.840.1.113730.3.4.2`, accepted; there are no referral objects).
  The Active Directory emulator adds the Show Deleted control (`.417`) and
  tombstones (see below); the generic server itself keeps no tombstones.
* Search time limit: the client `timeLimit`, capped by `maxTimeLimit`, ends
  the search with timeLimitExceeded (3).
* Root DSE: `namingContexts`, `supportedLDAPVersion`, `supportedControl`,
  `supportedExtension`, `supportedFeatures` (`+`), `supportedSASLMechanisms`,
  `vendorName`, `vendorVersion`, `subschemaSubentry` and
  `directory.rootDseAttributes`.
* `InMemoryDirectory({required List<String> baseDns, Schema? schema, bool enforceSchema = true, ...})`:
  schema-less storage, or schema checking (see below). Attribute names are case insensitive but keep their original
  spelling; DNs are normalized (`DistinguishedName`); values use
  caseIgnoreMatch, except `caseExactAttributes` (byte-wise) and `dnAttributes`
  (DN matching). Direct API (no interceptors, no authentication): `add`,
  `modify`, `delete`, `modifyDn`, `compare`, `search(baseDn, {scope, filter, attributes, sizeLimit})`
  (`*`, `+`, `1.1`, operational attributes), `getEntry`, `checkPassword`,
  `importLdif`, `exportLdif`, `rootDse`. Failures throw `LdapServerException`
  with the LDAP result code.
* Persistence: `InMemoryDirectory(backend: FileDirectoryBackend('data/dir'))`
  stores the entries in an LDIF snapshot plus a CRC-protected, append-only
  journal, safe against crashes and power loss (atomic snapshot replace on
  compaction, an exclusive lock per folder). Reads are always from memory.
  `close()`, `compact()`, and `MemoryDirectoryBackend` (the default). Every
  write is atomic (a failed plugin / schema / backend commit rolls back);
  `transaction(() { ... })` groups writes into one atomic unit and one
  commit.
* Indexes: `addIndex(attr, {equality = true, presence = true, substring = false})`
  keeps equality, presence and 3-gram substring indexes used by `search` to
  plan candidates for AND / OR / equality / presence / substring filters,
  instead of scanning. Base and one-level searches use the DN child index.
  `removeIndex`, `indexedAttributes`.
* Filters: and, or, not, equality, substrings, `>=`, `<=` (numeric for
  integers), present, approx and extensible match with
  `LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`, real nested
  membership), `BIT_AND` (`.803`), `BIT_OR` (`.804`), the standard
  caseIgnore / caseExact / distinguishedName / integer / octetString rules,
  `:dn` and custom rules (`directory.matchingRules[oid] = ...`).
* LDIF: `LdifReader.parse` / `parseEntries` (base64 `::`, folded lines,
  comments, raw UTF-8, `changetype` add / delete / modify / moddn) and
  `LdifWriter`.
* `SelfSignedCertificate.generate({commonName, subject, organization, dnsNames, ipAddresses, validity, keySize})`:
  RSA key and X.509 v3 certificate in pure Dart (pointycastle + asn1lib), with
  `certificatePem`, `privateKeyPem`, `securityContext()`,
  `clientSecurityContext()` and `trustedBy(context)`. With `subject` (a DN)
  it is also a TLS client certificate for SASL EXTERNAL.

Out of scope for the server: Kerberos / GSSAPI, DIGEST-MD5 and other SASL
mechanisms, NTLM signing / sealing and channel binding, referrals,
replication (multi-master, DirSync, syncrepl) and persistent search.

#### Command line server

`dart run dartdap_plus:ldap_server` (the `dartdap_ldap_server` executable)
starts a generic or Active Directory server from LDIF files or a JSON config,
with LDAP / LDAPS / StartTLS, a file backend (`--data`), indexes (`--index`),
an ACL (`--acl`), NTLM, connection limits and a SIGINT graceful shutdown. See
`--help`.

```sh
dart run dartdap_plus:ldap_server --base dc=example,dc=com --ldif seed.ldif --ldaps
dart run dartdap_plus:ldap_server --ad --domain corp.example.com --import-ldif export.ldf
```

#### Benchmark

`dart run tool/benchmark.dart [users] [--data <dir>]` builds a directory with
nested groups and measures the directory and the server. Example on one
machine (Dart 3.6.2, 10 000 users; your numbers will differ — run it
yourself):

| operation                         | count | time     | throughput |
| --------------------------------- | ----- | -------- | ---------- |
| bulk add (no index)               | 10000 | 431 ms   | 23193/s    |
| equality search, no index (scan)  | 200   | 6577 ms  | 30/s       |
| substring search, no index (scan) | 50    | 1737 ms  | 28/s       |
| equality search, indexed          | 200   | 11 ms    | 17610/s    |
| substring search, indexed         | 200   | 73 ms    | 2724/s     |
| in-chain membership (depth 50)    | 100   | 15403 ms | 6/s        |
| over the wire bind+search         | 500   | 1052 ms  | 475/s      |
| file backend add (fsync each)     | 5000  | 7758 ms  | 644/s      |
| file backend recovery (replay)    | 5001  | 155 ms   | 32093/s    |
| file backend compaction           | 5001  | 132 ms   | 37640/s    |

Equality search goes from a full scan (30/s) to an index lookup (17 610/s),
about 580x on 10 000 entries.

#### Schema (RFC 4512)

`InMemoryDirectory(schema: ...)` makes the directory schema aware. Two schemas
are bundled:

* `Schema.standard()`: RFC 4512 (operational attributes, subschema), RFC 4519
  (core), RFC 4524 (COSINE), RFC 2798 (`inetOrgPerson`), `dcObject`,
  `uidObject`, `labeledURI` and RFC 2307 (`posixAccount`, `posixGroup`,
  `shadowAccount`), with the standard syntaxes and matching rules
  (compatible with the OpenLDAP `core`, `cosine`, `inetorgperson` and `nis`
  schemas).
* `Schema.activeDirectory()`: a subset of the Active Directory schema
  (Windows Server 2008 R2 base schema, generated by
  `tool/generate_ad_schema.dart` from Microsoft's [MS-ADA1], [MS-ADA2],
  [MS-ADA3] and [MS-ADSC] specifications as kept in Samba
  `source4/setup/ad-schema`): `top`, `person`, `organizationalPerson`, `user`,
  `inetOrgPerson`, `computer`, `contact`, `group`, `organizationalUnit`,
  `container`, `domain`, `domainDNS`, `builtinDomain`,
  `foreignSecurityPrincipal`, `lostAndFound`, `configuration`, `dMD`,
  `classSchema`, `attributeSchema`, `subSchema`, their auxiliary classes
  (`securityPrincipal`, `mailRecipient`, `samDomain`, `samDomainBase`) and the
  497 attributes they use, with the AD LDAP syntaxes (Large Integer, DN-Binary,
  security descriptor...). The `systemAuxiliaryClass` of each class is
  published as a DIT content rule, as Active Directory does.
  `ActiveDirectorySchemaInfo` gives the AD metadata (cn, link ids, ranges,
  default object categories).

```dart
var schema = Schema.standard()
  ..addDefinitions(File('my.schema').readAsStringSync()); // OpenLDAP file
var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com'], schema: schema);
```

* Reading: `Schema.parse(text)` / `addDefinitions(text)` accept OpenLDAP
  schema files (`attributetype`, `objectclass`, `objectidentifier` macros),
  LDIF subschema entries (`attributeTypes:`, `objectClasses:`,
  `ldapSyntaxes:`, `matchingRules:`, `dITContentRules:`, including the
  `olc*` values of `cn=schema,cn=config`). `toLdif()` writes them back.
* Model: `AttributeTypeDefinition` (SUP, EQUALITY / ORDERING / SUBSTR,
  SYNTAX with length, SINGLE-VALUE, NO-USER-MODIFICATION, COLLECTIVE,
  USAGE), `ObjectClassDefinition` (ABSTRACT / STRUCTURAL / AUXILIARY,
  inheritance, MUST / MAY), `SyntaxDefinition`, `MatchingRuleDefinition`,
  `DitContentRuleDefinition`, all with `X-` extensions and `definition`
  (RFC 4512 string). `Schema` resolves inheritance (`equalityRule`,
  `syntaxOf`, `superclasses`, `structuralClass`, `requiredAttributes`,
  `allowedAttributes`) and checks its references (`validate()`).
* Checking (`enforceSchema`, default true when a schema is given), on add,
  modify and modify DN: objectClass present and known, one structural class
  chain, MUST attributes, attributes allowed by the classes (or
  `extensibleObject`), auxiliary classes allowed by the DIT content rule,
  SINGLE-VALUE, value syntax (Boolean, INTEGER, DN, Generalized Time, IA5,
  Printable, Numeric, Country, OID, Bit String, UUID, AD DN-Binary...),
  structural class changes, RDN attributes, and, for client requests,
  NO-USER-MODIFICATION. Length bounds (`{64}`) are checked with
  `directory.schemaChecker!.enforceLengthBounds = true`. Errors use the
  standard result codes: objectClassViolation (65),
  undefinedAttributeType (17), constraintViolation (19),
  invalidAttributeSyntax (21), namingViolation (64),
  objectClassModsProhibited (69).
* Matching: equality, ordering and substring filters use the rules of the
  schema (caseIgnore / caseExact / IA5, distinguishedName, uniqueMember,
  integer, boolean, generalizedTime, objectIdentifier (names equal OIDs),
  numericString, telephoneNumber, octetString, bitString, UUID); attributes
  without EQUALITY (as in the AD schema) use the default rule of their
  syntax. Approximate filters (`~=`) compare words by Soundex.
* Publication: the root DSE and every entry (`+`) get `subschemaSubentry`;
  `cn=Subschema` (`subschemaSubentryDn`) returns `objectClasses`,
  `attributeTypes`, `ldapSyntaxes`, `matchingRules` and `dITContentRules`.

See [example/schema_server.dart](example/schema_server.dart).

#### Interceptors

`LdapServerInterceptor` has a `process*Request` and a `process*Result` hook per
operation (bind, search, add, modify, delete, modifyDn, compare, extended) and
`processSearchEntry`, like the UnboundID `InMemoryOperationInterceptor`. A
request hook can change the request (`op.dn`, `op.filter`,
`op.modifications`, ...), refuse it with any result code and diagnostic
message (`op.reject(code, message)` or `throw LdapServerException(...)`) or
answer it itself (`op.respond(...)`, `op.respondWithEntries(...)`). Result
hooks can change the result; `processSearchEntry` can change or drop each
entry. `op.context.isSecure` tells whether the connection is LDAPS and
`op.context.bindDn` which DN is bound.

```dart
/// Refuses the bind of accounts that must change their password, with the
/// Active Directory message (result 49, data 773).
class MustChangePassword extends LdapServerInterceptor {
  @override
  void processBindRequest(BindOperation op) {
    var entry = op.directory.getEntry(op.dn);
    if (entry != null &&
        op.directory.checkPassword(op.dn, op.password) &&
        entry.getString('pwdLastSet') == '0') {
      op.reject(ResultCode.INVALID_CREDENTIALS,
          '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 773, v4563');
    }
  }

  @override
  void processModifyRequest(ModifyOperation op) {
    var setsPassword = op.modifications
        .any((m) => m.attributeName.toLowerCase() == 'unicodepwd');
    if (setsPassword && !op.context.isSecure) {
      op.reject(ResultCode.UNWILLING_TO_PERFORM, '0000001F: password changes need LDAPS');
    }
  }
}
```

See [example/ldap_server.dart](example/ldap_server.dart) and
`test/server_e2e_test.dart` (an interceptor that imitates Active Directory:
UPN / `DOMAIN\login` binds, `data 533` / `data 773`, `unicodePwd` only over
TLS in UTF-16LE quotes, computed `memberOf`, unknown attributes refused,
unique logins).

#### Directory plugins, virtual and linked attributes

`InMemoryDirectory` has extension points below the protocol, used by the
Active Directory emulator and available to any application:

* `directory.plugins` (`DirectoryPlugin`): `prepareAdd`, `prepareModify`,
  `prepareModifyDn`, `prepareDelete` and `entryDeleted` run on every write
  (LDAP, LDIF import or API call), before the schema check, and may add
  generated attributes or refuse the change by throwing an
  `LdapServerException`.
* `directory.addVirtualAttribute(VirtualAttribute(name, compute))`: values
  computed when read or matched (filters see them), returned by name or,
  with `returnedByDefault`, with `*`.
* `directory.addLinkedAttribute('member', 'memberOf')`: the back link is
  computed from an index of the forward link, returned by name and usable in
  filters; `referencingEntries(forward, dn)` queries the index.
* Referential integrity: DN values of the linked attributes and of
  `referentialIntegrityAttributes` follow renames and disappear with deletes.

```dart
var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com'])
  ..addLinkedAttribute('member', 'memberOf')
  ..addVirtualAttribute(VirtualAttribute('entryDnLength', (d, e) => ['${e.dn.length}']));
```

### Active Directory emulator (`package:dartdap_plus/active_directory.dart`)

`ActiveDirectoryEmulator` turns the in-memory server into a functional clone
of an Active Directory domain controller, for tests, labs and small setups.
It is not Active Directory: there is no Kerberos, replication, Group Policy,
DNS or trusts (see the differences below), but it does NTLM binds,
`nTSecurityDescriptor` evaluation and delegation, tombstones / recycle bin
and fine-grained password policies, so LDAP applications see the behaviour
they expect from a domain controller.

```dart
import 'package:dartdap_plus/active_directory.dart';

var ad = ActiveDirectoryEmulator(
  domain: 'corp.example.com',          // DC=corp,DC=example,DC=com, NetBIOS CORP
  administratorPassword: 'Adm1n!2026', // CN=Administrator,CN=Users,...
  passwordPolicy: const ActiveDirectoryPasswordPolicy(lockoutThreshold: 5),
);
var ana = ad.addUser('Ana Silva', sAMAccountName: 'ana', password: 'Initial#2026');
ad.addGroup('Finance', members: [ana]);

var server = ad.createServer();
await server.listen(port: 0);
await server.listenSecure(SelfSignedCertificate.generate(commonName: 'dc01.corp.example.com').securityContext(), port: 0);
```

What it does:

* **Seeded domain**: the domain object (`domainDNS`, domain SID, password
  policy), `CN=Users`, `CN=Computers`, `CN=Builtin`, `OU=Domain Controllers`
  (with the `DC01` computer), `CN=System`, `CN=ForeignSecurityPrincipals`,
  `CN=LostAndFound`, `CN=Program Data`, `CN=Managed Service Accounts`, the
  accounts Administrator (RID 500), Guest (501, disabled) and krbtgt (502),
  the groups Domain Admins / Users / Guests / Computers / Controllers, Schema
  and Enterprise Admins, Cert Publishers, Group Policy Creator Owners,
  Read-only Domain Controllers, Protected Users and the Builtin groups
  (Administrators S-1-5-32-544, Users, Guests, Account / Server / Print /
  Backup Operators, Remote Desktop Users) with their well known SIDs and
  memberships, and the configuration and schema partitions (a `classSchema` /
  `attributeSchema` entry per element of the schema subset).
  `ad.addUser`, `addGroup`, `addComputer`, `addOrganizationalUnit`,
  `addMember`, `setPassword` and `importLdif` add content without going
  through LDAP.
* **Identifiers and timestamps**, whatever the origin of the write (LDAP, LDIF,
  API): `objectGUID`, `objectSid` (domain SID + RID from 1103), the full
  `objectClass` chain, `objectCategory` (from `defaultObjectCategory`),
  `instanceType`, `whenCreated` / `whenChanged`, `uSNCreated` / `uSNChanged`
  (the root DSE has `highestCommittedUSN`), `nTSecurityDescriptor`,
  `sAMAccountType`, a generated `sAMAccountName` when missing. Virtual
  attributes: `distinguishedName`, `name`, `canonicalName`,
  `createTimeStamp` / `modifyTimeStamp`, `primaryGroupToken`,
  `msDS-User-Account-Control-Computed`, `msDS-UserPasswordExpiryTimeComputed`,
  `msDS-PrincipalName`.
* **Accounts**: defaults of `userAccountControl` (514 / 546 without a
  password, 4128 for computers), `primaryGroupID` (513, computers 515),
  `pwdLastSet`, `accountExpires`, `badPwdCount`, `logonCount`...; unique
  `sAMAccountName` (`00000524`) and `userPrincipalName` (`000021C8`); 20
  character logins (16 for computers) without `"/\[]:;|=,+*?<>@`
  (`00000523`); RDN of 64 characters and the `rangeUpper` of the schema
  (`00002082`); enabling an account without a password is refused
  (`0000052D`); computed bits of `userAccountControl` are ignored;
  `pwdLastSet` accepts only `0` and `-1`; `lockoutTime` only `0` (unlock);
  `primaryGroupID` needs the membership; critical system objects cannot be
  deleted.
* **Bind** by DN, user principal name (also the implicit `login@domain`),
  `CORP\login` / `corp.example.com\login` or `<SID=...>`. The client sends
  such names with `DN.raw(...)`. An empty password is an anonymous bind.
  Failures have the Active Directory message
  `80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563`
  with `data` 52e (wrong password or unknown user; `unknownUserBindData` =
  525 to tell them apart), 530 (`logonHours`), 531 (`userWorkstations`),
  532 (password expired, `maxPwdAge`), 533 (disabled), 701
  (`accountExpires`), 773 (`pwdLastSet` = 0) and 775 (locked out). Wrong
  passwords increment `badPwdCount` / `badPasswordTime` and lock the account
  (`lockoutTime`) at `lockoutThreshold`, for `lockoutDuration` (within
  `lockOutObservationWindow`); a successful bind updates `lastLogon`,
  `lastLogonTimestamp` and `logonCount`.
* **Passwords** (`unicodePwd`, the password in double quotes encoded as
  UTF-16LE, `AdPassword.encodeUnicodePwd`): only over TLS (`0000001F`
  otherwise); never returned nor comparable; stored as NT hashes with the
  history in `ntPwdHistory`. A *replace* is an administrative reset (no old
  password, no history, no minimum age, unless the request has the policy
  hints control `PolicyHintsControl`, 1.2.840.113556.1.4.2239 or the
  deprecated .2066); *delete old + add new* is the user change (wrong old
  password: `00000056`; history and `minPwdAge` enforced). Policy failures
  give `0000052D ... Att 9005a (unicodePwd)`.
* **Password policy** (`ActiveDirectoryPasswordPolicy`): length,
  complexity (three of upper case, lower case, digits, symbols; not
  containing the login nor parts of the display name), history, minimum and
  maximum age, lockout threshold, duration and window. The values live in
  the domain object (`minPwdLength`, `pwdProperties`, `pwdHistoryLength`,
  `minPwdAge`, `maxPwdAge`, `lockoutThreshold`...) and can be changed over
  LDAP.
* **Groups**: `memberOf` (and `directReports`, `managedObjects`) as
  back links, kept up to date on rename and delete and usable in filters;
  `member` errors as in AD (`00000562` already a member, `00000561` not a
  member, `0000208D` no such object); `tokenGroups` (base scope: the
  transitive security groups plus the primary group); `groupType` and
  `sAMAccountType`.
* **Searches**: `(objectCategory=person)` short names, `objectSid` in the
  string form, ambiguous name resolution `(anr=Ana S)`, extended DNs
  `<GUID=...>`, `<SID=...>` and `<WKGUID=...,DC=...>`, range retrieval
  (`member;range=0-1499`, `MaxValRange` 1500), `MaxPageSize` 1000 (a search
  without paging stops with sizeLimitExceeded; paged results work), the AD
  root DSE (`defaultNamingContext`, `configurationNamingContext`,
  `schemaNamingContext`, `rootDomainNamingContext`, `dnsHostName`,
  `ldapServiceName`, `serverName`, `dsServiceName`, `supportedControl`,
  `supportedLDAPPolicies`, `supportedCapabilities`, `domainFunctionality`,
  `forestFunctionality`, `domainControllerFunctionality`, `currentTime`,
  `highestCommittedUSN`...).
* **Access**: only the root DSE is anonymous (`000004DC` "a successful bind
  must be completed"); administrators (members, also nested, of Domain
  Admins, Enterprise Admins or Administrators, `administratorDns`, the
  server's `additionalBindCredentials`) write everything; users change their
  own password and the personal attributes of their entry
  (`selfWritableAttributes`); the rest is `00000005` insufficientAccessRights.
  With `enforceSecurityDescriptors: true` the object `nTSecurityDescriptor`
  is also evaluated (`AdAccessEvaluator`, `SecurityDescriptor`, `Ace`,
  `AccessMask`, the SDDL parser `Sddl`): read / write property and property
  set, create / delete child, delete, rename and the change / reset-password
  extended rights, with dynamic inheritance from the ancestors. `ad.grant(dn,
  AccessMask.writeProp, trustee: '<sid or alias>', objectType: 'description')`
  delegates a right (typical OU delegation); new objects get their class
  `defaultSecurityDescriptor` with the creator as owner.
* **NTLM**: enabled by default (`ntlm: false` to disable); clients bind with
  `LdapConnection.bindNtlm(domain: 'CORP', user: 'ana', password: ...)` (or
  `ntHash:`), validated against `unicodePwd`. Bad NTLM passwords count toward
  lockout like simple binds.
* **Tombstones and recycle bin**: a delete moves the object to
  `CN=Deleted Objects` (`isDeleted`, `lastKnownParent`, `msDS-LastKnownRDN`);
  searches hide tombstones unless the Show Deleted control
  (`1.2.840.113556.1.4.417`) is sent; restore with that control (delete
  `isDeleted`, set `distinguishedName`) or `ad.restoreDeletedObject(dn)`,
  which also restores group memberships; `ad.collectTombstones()` removes
  tombstones past `tombstoneLifetime`. A tree delete is still a hard delete.
* **Fine-grained password policy (PSO)**: `ad.addPasswordSettings(name,
  policy, precedence:, appliesTo: [...])` creates an `msDS-PasswordSettings`
  object in the Password Settings Container; the resultant PSO (direct links
  first, then group links, lowest precedence, ties by `objectGUID`) drives
  the checks, lockout and expiry (`ad.passwordPolicyFor(dn)`) and is read as
  the constructed `msDS-ResultantPSO`.
* **Persistence**: `ActiveDirectoryEmulator(backend: FileDirectoryBackend(...))`
  keeps the domain on disk; the USN and RID counters are restored on load.
* **ldifde import**: `AdLdifImporter(ad).import(ldifText)` loads a real-AD
  LDIF export (OUs, groups, accounts, attributes). Password material is
  preserved VERBATIM by default (a 16-byte `unicodePwd` NT hash is kept, not
  re-hashed), so a LOCAL fixture can test NTLM against real hashes;
  `anonymizePasswords` drops it. No real data ships with this package.
* **TLS**: LDAPS and StartTLS (`ad.createServer(startTlsContext: ...)`);
  `unicodePwd` writes work after StartTLS, as on a domain controller. The
  root DSE lists StartTLS and "Who am I?" (answered as `u:CORP\login`);
  Password Modify (RFC 3062) is not available, as in AD. Server side sort,
  tree delete (critical system objects are protected) and permissive modify
  work.
* **Errors**: other failures are rewritten in the AD format (`0000208D` with
  the best match, `00002071`, `00002015`, `00000057`, `0000202F`...)
  (`AdErrors`). The Win32 codes and `data` values are those of Active
  Directory; the `DSID-...` parts are representative.

Helpers: `Sid` (string / binary SIDs), `FileTime`, `AdGuid`, `AdPassword`
(`unicodePwd` encoding, NT hash), `UserAccountControl`, `GroupType`,
`SamAccountType`, `BindData`, `WellKnownRid`. The clock (`clock`) and the
random generator (`random`) can be given for reproducible tests.

Differences from a real domain controller:

* No Kerberos / GSSAPI or DIGEST-MD5, no NTLM signing / sealing, MIC or
  channel binding, no replication (DirSync, multi-master), global catalog,
  Group Policy, DNS or trusts. Binds: simple, SASL EXTERNAL and NTLM
  (NTLMv1 / NTLMv2 over Sicily and GSS-SPNEGO).
* `nTSecurityDescriptor` is evaluated only with `enforceSecurityDescriptors`
  (off by default, where the simple admin / self model above applies); the
  SACL (auditing) is stored but not acted on.
* The schema is a subset (26 classes, 508 attributes of Windows Server 2008
  R2, including the PSO classes); `objectClass` values outside it are
  refused.
* Passwords are kept as NT hashes only (no Kerberos keys,
  `supplementalCredentials` or LM hashes).
* `tokenGroups` has no SIDs of other domains, `sIDHistory` nor
  well known SIDs such as Authenticated Users.
* `DSID-...` values and some message texts differ.

See [example/active_directory.dart](example/active_directory.dart),
[example/ntlm_and_importer.dart](example/ntlm_and_importer.dart),
[example/persistent_server.dart](example/persistent_server.dart),
`test/active_directory_test.dart` and `test/features_0_16_test.dart`.

---

# An LDAP v3 Client Library for Dart (original dartdap documentation)

The Lightweight Directory Access Protocol (LDAP) is a protocol for
accessing directories.

An LDAP directory is organised as a hierarchy of _entries_, where one
or more root entries are allowed.  Each entry can be identified by a
_distinguished name_, which is an ordered sequence of attribute/value
pairs.  Each entry contains a set of _attributes_. Attributes have a
name and are associated with a set of one or more values
(i.e. attributes can be repeated and are unordered).

This library can be used to query (search for and compare entries) and
modify (add, delete and modify) LDAP directories.

This library supports the LDAP v3 protocol, which is defined in
IETF [RFC 4511](https://tools.ietf.org/html/rfc4511).

Breaking changes from previous versions are described at the
bottom of this page.

## Using dartdap

### Examples

To perform operations on an LDAP directory, the basic process is:

1. Create an LDAP connection (`LdapConnection`).
2. Perform LDAP operations (`search`, `add`, `modify`, `modifyDN`, `compare`, `delete`).
3. Close the connection (`close`).

The following [examples](example) are provided:

* [main.dart](example/main.dart) - A basic sample using the LdapConnection() class
* [pool.dart](example/pool.dart) - Connection pool example
* [paged_search.dart](example/paged_search.dart) - demonstrates how to use the paged search control

Note:  As of version 0.5.0, An experimental connection pool is also provided. Please read [pool.md](pool.md).

#### Create an LDAP connection

The first step is to instantiate an `LdapConnection` object using its
constructor.

These properties of the connection can be changed from their defaults:

* hostname (defaults to "localhost");
* ssl: false is plain LDAP, true is LDAPS (LDAP  over SSL/TLS) (defaults to false);
* port: port number (defaults to standard port for LDAP/LDAPS: 389 or 636);
* bindDN: distinguished name for binding, null means unauthenticated (default is null);
* password: password for binding.

These properties can be set using named parameters to the constructor,
or with the `setProtocol` and `setAuthentication` methods.

#### Perform LDAP operations

This example performs a search operation.

The `search` method returns a Future to a `SearchResult` object, from
which a _stream_ of `SearchEntry` objects can be obtained. The results
are obtained by listening to the stream (which in the example is done
using the "await for" syntax).

The `SearchEntry` contains the entry's distinguished name and the
attributes returned.
The `dn` is a String. The `attributes` is a `Map` from the name of
the attribute (a String) to an `Attribute`.

An `Attribute` has a `values` member, which returns a `Set` of the
values of the attribute. It is a Set because LDAP allows attributes to
have multiple values.  It also has a `name` member, which is the name
of the attribute as a String.

#### Close the connection

When finished with the connection, call the `close` method.

In the above example, the close is performed in the _finally_ section,
to ensure it gets closed even if an exception is thrown.

The close method returns a Future, which completes when the
connection is completely closed.

### Searching

A search request returns a stream of SearchResults.

There is _EXPERIMENTAL_ support for search result references (referrals)

If SearchResult.referrals[] is not empty, it is an array of strings which are the DNs to repeat
the search request. The SDK does not automatically follow referrals.

There are two search methods:

* `ldap.search` takes a dart `Filter` object. This is the preferred method. See note below.
* `ldap.query` takes an <https://tools.ietf.org/html/rfc2254> string to construct the filter

### Adding entries

```dart
try {
  var attrs = {
    "objectClass": ["organizationalUnit"],
    "description": "Example organizationalUnit entry"
  };

  await ldap.add(DN("ou=Engineering,dc=example,dc=com"), attrs);

} on LdapResultEntryAlreadyExistsException catch (_) {
  // cannot add entry because it already exists

} on LdapException catch (e) {
  // some other problem

}
```

### Modifying entries

```dart
try {
  var mod1 = new Modification.replace("description", ["Engineering department"]);
  await ldap.modify(DN("ou=Engineering,dc=example,dc=com"), [mod1]);

} on LdapResultObjectClassViolationException catch (_) {
  // cannot modify entry because it would violate the schema rules

} on LdapException catch (e) {
  // some other problem
}
```

### Moving entries

```dart
try {
  await ldap.modifyDN(oldDN, newDN);

} on LdapException catch (e) {
  // some other problem
}
```

### Comparing entries

```dart
try {
  r = await ldap.compare(DN("ou=Engineering,dc=example,dc=com"),
                         "description", "Engineering Dept");
  if (r.resultCode == ResultCode.COMPARE_FALSE) {

  } else if (r.resultCode == ResultCode.COMPARE_TRUE) {

  } else {
    assert(false);
  }

} on LdapException catch (e) {
  // some other problem
}
```

### Deleting entries

```dart
try {
  await ldap.delete(DN("ou=Business Development,dc=example,dc=com"));

} on LdapResultNoSuchObjectException catch (_) {
  // entry did not exist to delete

} on LdapException catch (e) {
  // some other problem
}
```

## Connecting and authenticating

The `LdapConnection` provides a basic connection to the LdapServer. The caller is
responsible for performing any Bind() operations, handling any disconnects, or
retrying on failure.

As of 0.5.0, a protoype LdapConnectionPool() is provided that handles some of the
these tasks. The pool implements the Ldap() interface, and will attempt to bind()
with the provided credentials, and will retry a connection if the server is not
available.

The Connection pool is still experimental, and provides only basic functionality.

See the documentation of `LdapConnection` and `LdapConnectionPool` for more details.

## Exceptions

Methods in the package throws exceptions which are subclasses
of the `LdapException` abstract class.

See the documentaiton of `LdapException` for more details.

## Logging

This package uses the Dart
[logging](https://pub.dartlang.org/packages/logging) package for
logging.

The logging is mainly useful for debugging the package.

### Loggers

The following loggers are used:

Logger: `ldap.control`

* finest = parsing of controls

Logger: `ldap.session`

* warnings = certificate issues
* fine = connections successfully established, and closing them
* finer = details about attempts to establish a connection

Logger: `ldap.send.ldap` for the LDAP messages sent.

* fine = LDAP messages sent.
* finest = details of LDAP message construction

Logger: `ldap.send.bytes` for the raw bytes sent to the socket.
Probably only useful when debugging the dartdap package.

* severe = errors/exceptions when sending
* fine = number of raw bytes sent

Logger: `ldap.recv.ldap` for the LDAP messages receive
(i.e. received ASN.1 objects processed as LDAP messages).

* fine = LDAP messages received.
* finer = LDAP messages processing.

Logger: `ldap.recv.asn1` for the ASN.1 objects received (i.e. parsed
from the raw bytes received). Probably only useful when debugging the
dartdap package.

* fine = ASN.1 messages successfully parsed from the raw bytes
* finest = shows the actual bytes making up the value of the ASN.1 message

Logger: `ldap.recv.bytes` for the raw bytes received from the
  socket.  Probably only useful when debugging the dartdap package.

* fine = number of raw bytes read
* finer = parsing activity of converting the bytes into ASN.1 objects
* finest = shows the actual bytes received and the number in the buffer to parse

### Logging Examples

To take advantage of the hierarchy of loggers, enable
`hierarchicalLoggingEnabled` and set the logging level on individual
loggers. If the logging level is not explicitly set on a logger,
it is inherited from its parent. The root logger is the ultimate
parent; and its logging level is initally Level.INFO.

For example, to view high level connection and LDAP messages send/received:

```dart
import 'package:logging/logging.dart';

...

Logger.root.onRecord.listen((LogRecord rec) {
  print('${rec.time}: ${rec.loggerName}: ${rec.level.name}: ${rec.message}');
});

hierarchicalLoggingEnabled = true;

new Logger("ldap.session").level = Level.FINE;
new Logger("ldap.send.ldap").level = Level.FINE;
new Logger("ldap.recv.ldap").level = Level.FINE;
```

To debug messages received:

```dart
new Logger("ldap.recv.ldap").level = Level.ALL;
new Logger("ldap.recv.asn1").level = Level.FINER;
new Logger("ldap.recv.bytes").level = Level.FINE;
```

Note: in the above examples: SHOUT, SEVERE, WARNING and INFO will
still be logged (except for those loggers and their children where the
level has been set to Level.OFF). To disable those log messages
change the root logger from its default of Level.INFO to Level.OFF.

For example, to suppress all log messages (including suppressing
SHOUT, SEVERE, WARNING and INFO):

```dart
Logger.root.level = Level.OFF;
```

Or leave the root level at the default and only disable logging
from the package:

```dart
new Logger("ldap").level = Level.OFF;


## LDAP Filters and Directory Results.

You are strongly encouraged to use the `Filter` class and `ldap.search()` to construct LDAP filters programatically in preference to using `query` with filter strings.

For example:

```dart
  var filter = Filter.equals("cn", "John Doe");
  var filter = Filter.present("cn");
  var filter = Filter.approx("cn", "John Doe");
  var filter = Filter.greaterOrEquals("cn", "John Doe");
  var filter = Filter.lessOrEquals("cn", "John Doe");
  var filter = Filter.substring("cn", "John Doe");
  var filter = Filter.and([Filter.equals("cn", "John Doe"), Filter.equals("sn", "Doe")]);
  var filter = Filter.or([Filter.equals("cn", "John Doe"), Filter.equals("sn", "Doe")]);
  var filter = Filter.not(Filter.equals("cn", "John Doe"));

  // Avoid this. The parentheses will not be escaped properly.
  ldap.query(('member=cn=some user with (),dc=foo,dc=bar', ...));
```

If directory entries contains special characters such as parentheses, commas, *, etc. - you must properly escape them in string filters. This can be
tricky and often leads to bugs.  Using the Filter class will properly escape these characters (modulo any bugs).

If you get results back from the server that contain special characters, you should not convert them to strings unless you really need to. Instead, use the ASN1Object values directly
as the server has already properly escaped them. In addition to Strings, you can use DNs or ASN1OctetStrings as the assertion value in Filters. For example `Filter.equals('member', johnDN)`.

As a convenience, the ASN1 library will convert ASN1OctetStrings to a vanilla string when you call toString() on the object. This uses utf-8 decoding to convert the octet string which is what LDAP servers use.
Note that Dart uses utf-16 encoded strings internally.


```

## Breaking changes

### 0.10.0 and 0.11.0

There were several bugs related to handling of special characters in DNs and Attributes. Dart uses utf16 encoded strings, and
most ldap servers expect utf8 encoded strings. This can cause problems when special characters are used in DNs and Attributes.

To address this, the handling of DNs and RDNs has been improved. These are now proper Dart classes that handle escaping, concatenation and parsing.

An `RDN` class has been added to represent relative distinguished names.

RDNs will handle escaping and unescaping of special characters for use in DNs.

RDNs can be constructed as follows:

```dart
// From a String
var rdn = RDN.fromString("ou=Engineering");
// From name and value
var rdn = RDN("ou", "Engineering");
// From an OctetString. This is useful when the RDN is received from an LDAP server
var rdn = RDN.fromOctetString("ou", ASN1OctetString("Engineering"));
```

A DN can be constructed as follows:

```dart
// From a String that will be parsed
var dn = DN("ou=Engineering,dc=example,dc=com");
// From an OctetString. This is useful when the DN is received from an LDAP server
var dn = DN.fromOctetString(OctetString.fromUtf8("ou=Engineering,dc=example,dc=com"));

// DN's can be concatenated together using the plus operator:
var dn1 = DN("dc=example,dc=com");
var dn2 = DN("ou=Engineering");
var dn = dn1 + dn2;

// RDNs can be concatenated to a DN
var dn = RDN("ou=Engineering") + DN("dc=example,dc=com") ;
```

#### Attribute handling

Previous versions attempted to returned search results as a `Map<String, Set>`, where the key is the attribute name, and the value is a set of values as Dart objects (mostly Strings).

This can lead to errors for things like a list of DNs returned from an LDAP server. As an example, if you query for role members, you will get a list of DNs as the value of the `member` attribute. Should you escape the String values when sent back to the server or not? The answer is no, the server has already escaped values.

To make this more transparent, `Attribute.values`  returned from search is a Set of ASN1Objects. In most cases these will be ASN1OctetStrings, but they could be other types of ASN1Objects.

If you are going to use the results of a search in another LDAP operation, you should not convert the values to Strings. Instead do something like this:

```dart
  // result is a SearchResult
  var memberAttr = result.attributes["member"];
  for (var attr in memberAttr) {
      // Do something with the octetString.
      // If sent back to the server this will be properly escaped
      var myDN = DN.fromOctetString(attr as ASN1OctetString);
    }
```
As a general rule retain the values as ASN1Objects until you really need them as Dart Objects.

Note that ASN1OctetString.toString() will return the utf8 decoded string. For convenience you can convert objects that you know are strings:

```dart
  var myString = '$someObjectThatYouKnowisAnOctetString';
```


### 0.9.0

Distinguished names (DNs) are now represented by the `DN` class instead of a String.
This allows for more rigourous checking of DNs, including escaping and unescaping of special characters.

The various ldap operations are now updated as follows:

```dart
# Old method
await ldap.add("ou=Engineering,dc=example,dc=com", attrs);
# New method
await ldap.add(DN("ou=Engineering,dc=example,dc=com"), attrs);

# Old method
await ldap.modify("ou=Engineering,dc=example,dc=com", [mod1]);
# New method
await ldap.modify(DN("ou=Engineering,dc=example,dc=com"), [mod1]);

... etc.

```

### 0.6.2

LdapConnectionPool has been refactored.

### 0.6.0

* The library user is now responsible for waiting for all LDAP operations to complete before
calling connection.close()

### 0.5.0

There are many breaking changes in 0.5.0. The most signifcant are:

* dartdap is now null safe.
* The `LdapConnection` class no longer handles automatic retry or error handling. A new
`LdapConnectionPool` has been introduced that will host this functionality.

See the [CHANGELOG.md](CHANGELOG.md)

### Version 0.4.0

* `LdapConnection.search` new signature is `search(attributeName,searchExpression)`
* A new `LdapConnection.query(attr,searchQuery)` supports rfc2254 query filters.

### Version 0.1.x to 0.2.x

* `LdapConnection` changed to support automatic
  connection/reconnections (and authentication when needed). This
  allows connections to be safely reused (i.e. kept open for later
  operations without having to re-open the connection). Previously,
  there was no guarantee a previously working connection would still
  be working when an LDAP operation was performed later: it could have
  been disconnected by intermittent network errors or LDAP server
  timeouts. Previously, the only safe way to use a connection was to
  open one for each LDAP operation (which is very inefficient) or to
  always expect LDAP operations could fail and to open a new
  connection if it fails (verbose and inelegant code).

* The `search` method returns a _Future_ to a `SearchResult`.
  Previously, it returned the SearchResult synchronously.  This change
  was necessary because (with the introduction of automatic
  connections) a search could cause the connection to be opened, and
  bind request to be sent, before the search request is actually sent.

* Renaming of other classes and methods to consistently follow the
  Dart naming
  [conventions](https://www.dartlang.org/effective-dart/style/).  For
  example, `LDAPConnection` becomes `LdapConnection`, `LDAPResult`
  becomes `LdapResult`, `LDAPUtil` becomes `LdapUtil`.

* Exception raised if a bad certificate is encountered when opening a
  SSL/TLS connection. Provide a bad certificate handler function, if
  the application wants to override the default behaviour. Other than
  for testing, accepting bad certificates is a security risk: so, the
  default behaviour is the safer option.

* Internal classes hidden from public interface
  (e.g. `ConnectionManager`, `LDAPUtil`).

* `LDAPConfiguration` removed.

### Version 0.0.x to 0.1.x

* Library is now called "dartdap" instead of "ldap_client".  There was
  a disconnect in the naming: package X was imported, but only library
  Y was imported. That would have been ok if it had multiple
  libraries, but it currently only contains one publicly visible
  library. Also, many of the classes could apply an LDAP server too.

* `LDAPException` renamed to `LdapException` to follow the Dart naming
  [conventions](https://www.dartlang.org/effective-dart/style/).

* New exception classed defined for all the LDAP result error
  conditions. All LDAP operations now throws these new
  exceptions. Instead of checking the resultCode in the LDAPResult
  returned by the LDAP operations, catch the new exceptions.

* `SocketException` exceptions are now being internally caught and
  thrown as `LdapSocketException` objects. This make it easier to detect
  common failure conditions. Instead of catching `SocketException`,
  catch the new `LdapSocketException` or one of its subclasses.

* `LDAPConfiguration` is deprecated. Programs should use whatever
  configuration mechanism they normally use (e.g. databases or
  configuration files) rather than having to use a special
  configuration mechanism only for dartdap (and still having
  to use the other configuration mechanism for the rest of the
  program). It is also unsafe due to a race condition that could
  occur if multiple connections are being established.

* Internal organisation of libraries/imports/exports have been
  cleaned up. This should not be noticable by existing code,
  unless it was directly referencing those internal libraries
  or files.

## References

<https://tools.ietf.org/html/rfc4511>
