# Change Log
## 0.15.0

- Active Directory emulator, `package:dartdap_plus/active_directory.dart`
  (`ActiveDirectoryEmulator`, `ActiveDirectoryInterceptor`):
  - seeded domain (domain object with the password policy, `CN=Users`, `CN=Computers`, `CN=Builtin`,
    `OU=Domain Controllers`, `CN=System`, ..., Administrator / Guest / krbtgt, the default groups with
    their well known SIDs and memberships, configuration and schema partitions);
  - generated `objectGUID`, `objectSid`, `objectCategory`, object class chain, `instanceType`,
    `whenCreated` / `whenChanged`, `uSNCreated` / `uSNChanged`, account defaults and
    `sAMAccountType`; virtual `distinguishedName`, `name`, `canonicalName`, `createTimeStamp`,
    `primaryGroupToken`, `msDS-User-Account-Control-Computed`, ...;
  - bind by DN, UPN, `DOMAIN\login` and `<SID=...>`, with the AD bind errors (`data` 52e, 525,
    530, 531, 532, 533, 701, 773, 775), lockout (`badPwdCount`, `lockoutTime`) and logon statistics;
  - `unicodePwd` over TLS only, administrative reset vs user change, password policy (length,
    complexity, history, minimum / maximum age) stored in the domain object, policy hints control;
  - `memberOf` / `directReports` back links, `tokenGroups`, membership errors, unique
    `sAMAccountName` / `userPrincipalName`, length and character limits;
  - `objectCategory` short names, string SIDs and `anr` in filters, `<GUID=...>` / `<SID=...>` /
    `<WKGUID=...>` DNs, range retrieval, MaxPageSize, AD root DSE;
  - simple access control (administrators, self-writable personal attributes) and AD formatted
    error messages (`AdErrors`);
  - helpers `Sid`, `FileTime`, `AdGuid`, `AdPassword` (`unicodePwd`, NT hash),
    `UserAccountControl`, `GroupType`, `SamAccountType`, `BindData`, `WellKnownRid`,
    `ActiveDirectoryPasswordPolicy`.
- In-memory server, protocol:
  - StartTLS (`startTlsContext`, can be changed at run time), Password Modify (RFC 3062) and
    `supportedExtensions`; "Who am I?" as before;
  - SASL EXTERNAL binds with TLS client certificates (`requestClientCertificate`,
    `certificateMapper`, `defaultCertificateMapper`); `LdapClientContext.isSecure` becomes true
    after StartTLS, with `startedTls` and `peerCertificate`;
  - controls: server side sort (RFC 2891, also with paging), tree delete, permissive modify,
    ManageDsaIT (accepted, no referral objects);
  - search time limit (`timeLimit`, `maxTimeLimit`) with timeLimitExceeded;
  - root DSE: `supportedFeatures`, `supportedSASLMechanisms`, `vendorVersion`;
  - `LdapOperation.startTime`.
- `SelfSignedCertificate.generate(subject:)` for client certificates (SASL EXTERNAL),
  `trustedBy(context)`; generated certificates have the clientAuth extended key usage and
  keyCertSign, so they can be their own trust anchor.
- In-memory server: `DirectoryPlugin` hooks on every write, `VirtualAttribute`s, linked attributes
  (`addLinkedAttribute`, computed back links usable in filters) and referential integrity on rename
  and delete; `modify(..., permissive:)`; faster `hasSubordinates`.
- `Schema.activeDirectory()`: DIT content rules include the auxiliary classes of auxiliary classes
  (e.g. `samDomainBase`); `objectClass` is no longer NO-USER-MODIFICATION.
- Client:
  - `LdapConnection.startTls()`, `isSecure`, `whoAmI()`, `passwordModify(...)`,
    `bindSaslExternal(...)` and `extendedOperation(...)` (`LdapExtendedResult`; protocol classes
    `ExtendedRequest`, `SaslBindRequest`); `reconnect()` repeats StartTLS;
  - the `context` parameter of `LdapConnection` is used (it was ignored);
  - `ExtendedResponse` reads the response name and value correctly (`responseValue`);
    `ServerSideSortResponseControl` reads the result attribute;
  - pending requests fail with `LdapSocketException` when the server closes the connection
    (instead of never completing);
  - `DN.raw(name)` sends a name without parsing or escaping (UPN or `DOMAIN\login` binds, escaped
    DNs); attribute maps accept `Uint8List` (and byte lists inside lists) as binary values.
- Out of scope (documented): NTLM, Kerberos / GSSAPI and other SASL mechanisms, referrals,
  replication, tombstones / show deleted, persistent search.

## 0.14.0

- LDAP schema (RFC 4512) for the in-memory server, in `package:dartdap_plus/server.dart`:
  - `Schema` with `AttributeTypeDefinition`, `ObjectClassDefinition`, `SyntaxDefinition`,
    `MatchingRuleDefinition` and `DitContentRuleDefinition`; inheritance resolution, validation of
    the references, RFC 4512 serialization.
  - Reading of OpenLDAP schema files (with `objectidentifier` macros) and LDIF subschema entries
    (including `cn=config` `olc*` values): `Schema.parse`, `addDefinitions`, `toLdif`.
  - Bundled schemas: `Schema.standard()` (RFC 4512 / 4519 / 4524 / 2798 / 2307, OpenLDAP
    compatible) and `Schema.activeDirectory()` (subset of the Windows Server 2008 R2 schema from
    [MS-ADA1..3] / [MS-ADSC]: 24 classes, 497 attributes, system auxiliary classes as DIT content
    rules), with `ActiveDirectorySchemaInfo` metadata. Generator: `tool/generate_ad_schema.dart`.
  - `InMemoryDirectory(schema:, enforceSchema:, subschemaSubentryDn:)`: optional checking of add,
    modify and modify DN (object classes, structural chain, MUST / MAY, DIT content rules,
    SINGLE-VALUE, syntaxes, structural class changes, RDN, optional length bounds) with the standard
    result codes; the server refuses client values of NO-USER-MODIFICATION attributes
    (`AddOperation.clientAttributeNames`, `ModifyOperation.clientAttributeNames`).
  - Schema aware matching (`InMemoryDirectory.matcherFor`, `ValueMatcher`, `LdapSyntaxes`,
    `MatchingRuleIds`): equality, ordering, substrings and extensible match with the schema rules or
    the default rule of the syntax.
  - Subschema subentry `cn=Subschema` and `subschemaSubentry` in the root DSE and entries.
- Approximate match (`~=`) compares words by Soundex (`ApproximateMatch`), besides the previous
  "same letters" rule.
- Root DSE attributes are returned with `*` even when the schema makes them operational.
- Tests: the test server enforces `Schema.standard()`; the former `needs_schema` test runs in CI.

## 0.13.0

- In-memory LDAP v3 server for tests and development, in `package:dartdap_plus/server.dart`:
  - `LdapServer`: plain LDAP and LDAPS listeners, concurrent connections; bind (simple), search,
    add, modify, delete, modify DN, compare, abandon, unbind and "Who am I?"; request / response
    controls; simple paged results with cookies; size limits; authentication requirements;
    extra bind credentials; unsupported critical controls refused.
  - `InMemoryDirectory`: schema-less entries with case insensitive attribute names (original
    spelling kept), normalized DNs, scopes, size limit, attribute selection (`*`, `+`, `1.1`,
    operational attributes), every filter type including extensible match with
    LDAP_MATCHING_RULE_IN_CHAIN, BIT_AND and BIT_OR, root DSE, LDIF import / export.
  - Interceptors (`LdapServerInterceptor`) before / after every operation and per search entry.
  - `LdifReader` / `LdifWriter`, `DistinguishedName`, `BerElement`, `LdapServerCodec`.
  - `SelfSignedCertificate`: RSA + X.509 v3 certificate generated in pure Dart (pointycastle).
- New dependency: `pointycastle`.
- Client: socket errors are mapped to `LdapSocketRefusedException` /
  `LdapSocketServerNotFoundException` on Linux and Windows too (only macOS error codes were
  recognized), and the macOS-only asserts in those exceptions were removed.
- Tests: the former integration tests (add, bind, delete, search, pool, escape, binary, abandon,
  non-ASCII, integration, health check) now run against the in-memory server, in CI. The test
  certificate was regenerated (valid until 2126).

## 0.12.0 (dartdap_plus)

First release of `dartdap_plus`, an unofficial fork of dartdap 0.11.3
(https://github.com/insinfo/dartdap).

- Package renamed to `dartdap_plus`; import `package:dartdap_plus/dartdap_plus.dart`.
  `package:dartdap_plus/dartdap.dart` exports the same API to ease migration.

- Extensible match filters (RFC 4511 section 4.5.1, `MatchingRuleAssertion`):
  `Filter.extensible({String? matchingRule, String? attributeName, required Object value, bool dnAttributes = false})`
  and the `ExtensibleMatchFilter` class. `dnAttributes` is only encoded when true.
  Constants for the Active Directory matching rules `LDAP_MATCHING_RULE_IN_CHAIN`
  (`1.2.840.113556.1.4.1941`), `LDAP_MATCHING_RULE_BIT_AND` and `LDAP_MATCHING_RULE_BIT_OR`.
- The string filter parser (`parseQuery` / `Ldap.query`) accepts extensible filters,
  e.g. `(member:1.2.840.113556.1.4.1941:=CN=x,DC=y)`, `(cn:dn:2.4.6.8.10:=valor)`,
  `(:dn:2.4.6.8.10:=Dino)`. RFC 4515 `\XX` escapes in the extensible value are decoded.
- Request controls on every operation: `add`, `bind`, `compare`, `delete`, `modify`
  and `modifyDN` accept an optional `{List<Control> controls = const <Control>[]}`
  (in `Ldap`, `LdapConnection` and `LdapConnectionPool`). Bind controls are replayed
  on `reconnect()`. `ConnectionManager.process` takes an optional named `controls`.
- `GenericControl` / `Control.raw(oid, {critical, value})` to send any control.
- `PolicyHintsControl` (Active Directory LDAP_SERVER_POLICY_HINTS, `1.2.840.113556.1.4.2239`,
  and `PolicyHintsControl.deprecated()` for `1.2.840.113556.1.4.2066`): with it, an
  administrative `unicodePwd` replace enforces password history / minimum age.

## 0.11.3

- Fix #73

## 0.11.1

- Improved filter parser to accept special accented characters. Temporary wor around for #69


## 0.11.0

- Improved hadnling for DNs and RDNs. These are now proper Dart classes that handle escaping, concatenation and parsing. See the README for more information.

## 0.9.1
- Escape parens in DN

## 0.9.0
- Added DN class to represent Distinguished Names. This a breaking change. See README notes.


## 0.8.0
- Added a utility to escape charcters in LDAP strings
- Updated ldap.query to support escaping of special characters
- Added tests for #65

## 0.7.6

- Update asn1lib.

## 0.7.5

- Update asn1lib (fix for ASN1Object equals method which impacted ASN1Set)

## 0.7.4

- #63 handle underscore _ in query

## 0.7.3

- #60 Properly escape commas in ldap search and query

## 0.7.2

- Upgraded packages to support latest version

## 0.7.1

- Fixed paged search #58

## 0.7.0

- Fixed #56 (don't throw exception on unknown control)
- Upgraded SDK and asn1 dependencies.

## 0.6.5

- Upgraded asn1 and petitparser dependencies
- Upgraded to new dart linter. Applied lint rules.

## 0.6.3

- Fixed ASN.1 tag encoding bug on modrdn new superior. #48

## 0.6.2

Experimental refactor of LdapConnectionPool.

## 0.6.1

- Added a 30 second timeout to the socket.connect()
- Updated petitparser to fix deprecations
- Added a github workflow
- Reformated many dart files to pass the GH action check

## 0.6.0

- Simplfied connection.close(). Fixes #40. This delegates more responsibility to the library user
  to consume all the results before issuing a connection.close().
- Update pub deps to all null safety libs

## 0.5.0 Null Safety

- The LdapConnection class has been simplified, and no longer provides an automatic mode where a connection
  is automatically opened. The user must call open() and then bind(). Use the LdapConnectionPool class to
  for automatic handling of connections, binds and retries.
- The LdapConnectionPool is a work in progress and is very much incomplete. It will retry a failed connection
  a numerb of times
- SearchResult: The ldap result is now provided via a future. Use `await searchResult.getLdapResult()`.
  Previously you needed to wait until the search entry stream was closed to fetch the ldap result. This was
  error prone, as the consumer might try to access the result before the stream was closed.
- LdapConnection: isAuthenticated method has been removed. Instead, query the connection state enum for
  ConnectionState.bound
- The race condition test was removed as the protocol for connection.open() now blocks an attempt to open an already
  open connection.

## 0.4.4

- Added a SimplePagedResult Control and a sample
- Extensive update to remove use of the "new" keyword

## 0.4.3

Fix #28

## 0.4.2

- Fix missing dependency. Address some analyser warnings.

## 0.4.0-beta

- New Feature: LDAP query parser. implements <https://tools.ietf.org/html/rfc2254>
  See [ldap.query](https://pub.dev/documentation/dartdap/latest/dartdap/LdapConnection/query.html)
- Breaking change: The Filter.substring() constructor now specifies the attribute and patterns
  separately.
- Rorganized to use library imports and move away form using `part of`.

## 0.3.5

- Fix #22

## 0.3.4

- Fixes for #21

## 0.3.3

- socket.destroy() <https://github.com/wstrange/dartdap/issues/20>
- Experimental support for ldap search referrals: <https://github.com/wstrange/dartdap/issues/19>

## 0.3.2

- Bug fix for ASN1 lib. dartfmt

## 0.3.0

- tests compile \* but still need major refactoring. Getting this published so folks can use it again.

## 0.3.0-beta

- prepare for Dart 2.0. All tests except for search_test are broken, but the code works for Dart 2.0.

## 0.2.2 2017-09-15

- Allow SecurityContext to be passed to LdapConnection and setProtocol to enable
  client certificates or custom CA roots to be added.

## 0.2.1 2016-09-26

- Fixed bug when port number is null.

## 0.2.0 2016-09-22

- Fixed race condition with multiple open/bind/close operations in parallel.
- Implemented automatic mode for LdapConnection.
- Deprecated LDAPConfiguration.
- Moved parameters to bind method for re-binding with different credentials.

## 0.1.0 2016-07-21

- Refactored exceptions and created LdapResultExceptions for all result codes.
- Reformatted using Dart dartfmt for code consistency.
- Restructured libraries and organisation of files under the lib directory.

## 0.0.12 2016-07-22

- Fixed bug when parsing large response messages.

## 0.0.9 2016-01-19

- Hierarchical logging support added.
- More bytes received than for one ASN.1 object parsing fixed.
- Extra checks on substring filter pattern added.
- Unit tests refactored and execution requirements documented.
