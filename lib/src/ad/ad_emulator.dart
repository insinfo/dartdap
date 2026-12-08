import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';

import '../control/control.dart';
import '../core/core.dart';
import '../server/directory_backend.dart';
import '../server/directory_plugin.dart';
import '../server/distinguished_name.dart';
import '../server/in_memory_directory.dart';
import '../server/ldap_entry.dart';
import '../server/ldap_server.dart';
import '../server/ntlm_authenticator.dart';
import '../server/operations.dart';
import '../server/schema/ad_schema.dart';
import '../server/schema/schema.dart';
import '../server/server_exception.dart';
import 'ad_access.dart';
import 'ad_errors.dart';
import 'ad_types.dart';
import 'sddl.dart';
import 'security_descriptor.dart';
import 'password_policy.dart';

/// Well known relative ids of a domain.
class WellKnownRid {
  static const administrator = 500;
  static const guest = 501;
  static const krbtgt = 502;
  static const domainAdmins = 512;
  static const domainUsers = 513;
  static const domainGuests = 514;
  static const domainComputers = 515;
  static const domainControllers = 516;
  static const certPublishers = 517;
  static const schemaAdmins = 518;
  static const enterpriseAdmins = 519;
  static const groupPolicyCreatorOwners = 520;
  static const readOnlyDomainControllers = 521;
  static const protectedUsers = 525;
}

/// Turns an [InMemoryDirectory] + [LdapServer] into a functional clone of an
/// Active Directory domain controller, for tests, labs and small setups.
///
/// ```dart
/// var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
/// var server = ad.createServer();
/// await server.listen(port: 10389);
/// await server.listenSecure(SelfSignedCertificate.generate(commonName: 'dc01.corp.example.com').securityContext(), port: 10636);
/// ```
///
/// It configures the directory with [Schema.activeDirectory] (enforced),
/// seeds an empty domain (see [seedDomain]) and installs:
///
/// * a [DirectoryPlugin] maintaining `objectGUID`, `objectSid`,
///   `whenCreated` / `whenChanged`, `uSNCreated` / `uSNChanged`,
///   `objectCategory`, `instanceType`, the object class chain, account
///   defaults (`userAccountControl`, `primaryGroupID`, `pwdLastSet`,
///   `accountExpires`, `sAMAccountType`...), unique `sAMAccountName` /
///   `userPrincipalName`, length limits, the password history;
/// * virtual attributes (`distinguishedName`, `name`, `canonicalName`,
///   `createTimeStamp`, `primaryGroupToken`,
///   `msDS-User-Account-Control-Computed`, ...) and the back links
///   `memberOf`, `directReports`, `managedObjects`;
/// * an [LdapServerInterceptor] ([interceptor]) with the protocol rules: bind
///   by DN, UPN or `DOMAIN\login` with the AD bind errors (`data 52e`,
///   `525`, `530`, `531`, `532`, `533`, `701`, `773`, `775`), lockout,
///   `unicodePwd` (TLS only, reset vs change, password policy, policy hints
///   control), `tokenGroups`, range retrieval, `objectCategory` short names,
///   ANR, `<GUID=...>` / `<SID=...>` / `<WKGUID=...>` DNs, simple access
///   control and AD formatted error messages ([AdErrors]).
class ActiveDirectoryEmulator {
  /// The DNS name of the domain, e.g. `corp.example.com`.
  final String domain;

  /// The NetBIOS (pre Windows 2000) name, e.g. `CORP`.
  final String netbiosName;

  /// The domain SID.
  final Sid domainSid;

  /// The host name of the emulated domain controller (`DC01`).
  final String dcName;

  /// `DC=corp,DC=example,DC=com`.
  final String domainDn;

  /// `CN=Configuration,DC=...` and `CN=Schema,CN=Configuration,DC=...`.
  final String configurationDn;
  final String schemaDn;

  /// The initial password policy, written to the domain object.
  final ActiveDirectoryPasswordPolicy initialPasswordPolicy;

  /// Password writes (`unicodePwd`) need TLS (LDAPS or StartTLS), as on a
  /// real domain controller (default true).
  bool requireSecurePasswordWrite;

  /// When true, `userPassword` writes set the password (like
  /// `dSHeuristics` fUserPwdSupport); by default it is an ordinary
  /// attribute, as in Active Directory.
  bool userPasswordIsPassword;

  /// When true (default), only administrators may add, delete, rename and
  /// modify entries; other users may change their own password and the
  /// [selfWritableAttributes] of their own entry.
  bool enforceAccessControl;

  /// Extra DNs treated as administrators (the DNs of the server's
  /// `additionalBindCredentials` are administrators too).
  final Set<String> administratorDns;

  /// Attributes a user may change on their own entry (the "Personal
  /// Information" property set).
  final Set<String> selfWritableAttributes;

  /// The `data` code of a bind with an unknown account: `52e` (default,
  /// what current domain controllers return) or `525`.
  String unknownUserBindData;

  /// MaxPageSize: searches without paging stop here with sizeLimitExceeded,
  /// and pages are capped to it (default 1000).
  int maxPageSize;

  /// MaxValRange: multi-valued attributes with more values are returned in
  /// ranges (`member;range=0-1499`) (default 1500).
  int maxValRange;

  /// The workstation name checked against `userWorkstations` (data 531).
  String workstationName;

  /// The clock (overridable in tests: lockout, password ages).
  DateTime Function() clock;

  /// The domain / forest / DC functional level (7 = Windows Server 2016).
  int functionalLevel;

  /// The directory holding the domain.
  late final InMemoryDirectory directory;

  /// Evaluates `nTSecurityDescriptor` (see [AdAccessEvaluator]).
  late final AdAccessEvaluator access = AdAccessEvaluator(directory);

  /// Reads / writes the SDDL form of security descriptors with this
  /// domain's SID (for aliases DA, DU, ...).
  late final Sddl sddl = Sddl(domainSid: domainSid.toString());

  /// When true, writes (and reads, through the interceptor) are also
  /// checked against `nTSecurityDescriptor` (see [grant]); off by default,
  /// so the simple admin / self model of [enforceAccessControl] applies
  /// alone. Turning it on makes delegation through ACEs effective.
  bool enforceSecurityDescriptors;

  /// NTLM authentication for attached servers (see [NtlmAuthenticator]):
  /// enabled by default, validating against the stored NT hash
  /// (`unicodePwd`). Set to null to refuse NTLM binds.
  NtlmAuthenticator? ntlm;

  /// How long a deleted object stays as a tombstone before it can be
  /// garbage collected ([collectTombstones]); 180 days on a real domain.
  Duration tombstoneLifetime;

  // objectGUID (hex) -> the member DNs the object had when deleted, for
  // restore
  final Map<String, List<String>> _tombstoneMembers = {};

  /// The server interceptor (see [attach]).
  late final ActiveDirectoryInterceptor interceptor = ActiveDirectoryInterceptor(this);

  final Random _random;
  int _usn = 4096;
  int _nextRid = 1103;

  static const _wellKnownContainers = {
    'A9D1CA15768811D1ADED00C04FD8D5CD': 'CN=Users',
    'AA312825768811D1ADED00C04FD8D5CD': 'CN=Computers',
    'A361B2FFFFD211D1AA4B00C04FD7D83A': 'OU=Domain Controllers',
    'AB1D30F3768811D1ADED00C04FD8D5CD': 'CN=System',
    '22B70C67D56E4EFB91E9300FCA3DC1AA': 'CN=ForeignSecurityPrincipals',
    'AB8153B7768811D1ADED00C04FD8D5CD': 'CN=LostAndFound',
    '09460C08AE1E4A4EA0F64AEE7DAA1E5A': 'CN=Program Data',
    '1EB93889E40C45DF9F0C64D23BBB6237': 'CN=Managed Service Accounts',
  };

  /// Creates the emulator and its directory.
  ///
  /// [domain] is the DNS domain name; [netbiosName] defaults to its first
  /// label in upper case. With [seed] (default) the directory gets an empty
  /// domain whose `Administrator` has [administratorPassword]. Give a
  /// [random] with a seed for reproducible identifiers.
  ActiveDirectoryEmulator({
    required this.domain,
    String? netbiosName,
    Sid? domainSid,
    this.dcName = 'DC01',
    ActiveDirectoryPasswordPolicy passwordPolicy = const ActiveDirectoryPasswordPolicy(),
    String administratorPassword = 'P@ssw0rd!2026',
    bool seed = true,
    bool publishSchema = true,
    List<String> organizationalUnits = const [],
    this.requireSecurePasswordWrite = true,
    this.userPasswordIsPassword = false,
    this.enforceAccessControl = true,
    Set<String>? administratorDns,
    Set<String>? selfWritableAttributes,
    this.unknownUserBindData = BindData.invalidCredentials,
    this.maxPageSize = 1000,
    this.maxValRange = 1500,
    this.workstationName = 'DARTDAP',
    this.functionalLevel = 7,
    this.enforceSecurityDescriptors = false,
    this.tombstoneLifetime = const Duration(days: 180),
    bool ntlm = true,
    DirectoryBackend? backend,
    DateTime Function()? clock,
    Random? random,
  })  : netbiosName = (netbiosName ?? domain.split('.').first).toUpperCase(),
        domainSid = domainSid ?? Sid.randomDomain(random),
        domainDn = domain.split('.').map((p) => 'DC=$p').join(','),
        configurationDn = 'CN=Configuration,${domain.split('.').map((p) => 'DC=$p').join(',')}',
        schemaDn = 'CN=Schema,CN=Configuration,${domain.split('.').map((p) => 'DC=$p').join(',')}',
        initialPasswordPolicy = passwordPolicy,
        administratorDns = administratorDns ?? {},
        selfWritableAttributes = (selfWritableAttributes ?? _defaultSelfWritable).map((a) => a.toLowerCase()).toSet(),
        clock = clock ?? DateTime.now,
        _random = random ?? Random.secure() {
    if (ntlm) {
      this.ntlm = NtlmAuthenticator(
          netbiosDomain: this.netbiosName, dnsDomain: domain, netbiosComputer: dcName, dnsComputer: '$dcName.$domain');
    }
    directory = InMemoryDirectory(
      baseDns: [domainDn, configurationDn, schemaDn],
      schema: Schema.activeDirectory(),
      passwordAttributes: const [],
      generateOperationalAttributes: false,
      subschemaSubentryDn: 'CN=Aggregate,$schemaDn',
      backend: backend,
    );
    _configureDirectory();
    var loaded = directory.entryCount > 0;
    if (loaded) {
      _restoreCounters();
    }
    if (seed && !loaded) {
      seedDomain(administratorPassword: administratorPassword, publishSchema: publishSchema);
      for (var ou in organizationalUnits) {
        addOrganizationalUnit(ou);
      }
    }
  }

  static const _defaultSelfWritable = {
    'telephoneNumber', 'homePhone', 'mobile', 'pager', 'facsimileTelephoneNumber', 'ipPhone', 'otherTelephone', //
    'otherHomePhone', 'otherMobile', 'streetAddress', 'street', 'postalCode', 'postOfficeBox', 'l', 'st', 'c', 'co',
    'countryCode', 'physicalDeliveryOfficeName', 'wWWHomePage', 'url', 'info', 'thumbnailPhoto', 'jpegPhoto',
    'homePostalAddress', 'preferredLanguage',
  };

  // ---------------------------------------------------------------- setup

  void _configureDirectory() {
    var d = directory;
    d.plugins.add(_AdPlugin(this));
    // indexes: the emulator looks accounts up by these on every add, bind
    // and uniqueness check
    d.addIndex('sAMAccountName');
    d.addIndex('userPrincipalName');
    d.addIndex('objectSid');
    d.addLinkedAttribute('member', 'memberOf');
    d.addLinkedAttribute('manager', 'directReports');
    d.addLinkedAttribute('managedBy', 'managedObjects');
    d.referentialIntegrityAttributes.addAll(['seealso', 'secretary', 'assistant', 'owner', 'roleoccupant']);
    d.addVirtualAttribute(VirtualAttribute('distinguishedName', (d, e) => [e.dn], returnedByDefault: true));
    d.addVirtualAttribute(VirtualAttribute('name', (d, e) {
      var dn = e.parsedDn;
      return dn.isEmpty ? null : [dn.rdn.components.first.value];
    }, returnedByDefault: true));
    d.addVirtualAttribute(VirtualAttribute('canonicalName', (d, e) => [canonicalName(e.dn)]));
    d.addVirtualAttribute(VirtualAttribute('createTimeStamp', (d, e) => _list(e.getString('whenCreated'))));
    d.addVirtualAttribute(VirtualAttribute('modifyTimeStamp', (d, e) => _list(e.getString('whenChanged'))));
    d.addVirtualAttribute(VirtualAttribute('primaryGroupToken', (d, e) {
      if (!e.hasObjectClass('group')) return null;
      var sid = e.getBytes('objectSid');
      return sid == null ? null : ['${Sid.fromBytes(sid).rid}'];
    }));
    d.addVirtualAttribute(VirtualAttribute('msDS-User-Account-Control-Computed', (d, e) {
      if (!e.hasAttribute('userAccountControl')) return null;
      var v = 0;
      if (isLockedOut(e)) v |= UserAccountControl.LOCKOUT;
      if (isPasswordExpired(e)) v |= UserAccountControl.PASSWORD_EXPIRED;
      return ['$v'];
    }));
    d.addVirtualAttribute(VirtualAttribute('msDS-UserPasswordExpiryTimeComputed', (d, e) {
      if (!e.hasAttribute('userAccountControl')) return null;
      var uac = _int(e, 'userAccountControl');
      var maxAge = passwordPolicy.maxAge;
      if (uac & UserAccountControl.DONT_EXPIRE_PASSWORD != 0 || maxAge == null) return ['${FileTime.never}'];
      var last = _int(e, 'pwdLastSet');
      if (last == 0) return ['0'];
      return ['${last + maxAge.inMicroseconds * 10}'];
    }));
    d.addVirtualAttribute(VirtualAttribute('msDS-PrincipalName', (d, e) {
      var sam = e.getString('sAMAccountName');
      return sam == null ? null : ['$netbiosName\\$sam'];
    }));
    d.addVirtualAttribute(VirtualAttribute('msDS-ResultantPSO', (d, e) {
      if (!e.hasObjectClass('user')) return null;
      var pso = resultantPso(e.dn);
      return pso == null ? null : [pso.dn];
    }));
    d.rootDseAttributes.addAll(_rootDse());
  }

  static List<Object>? _list(String? v) => v == null ? null : [v];

  Map<String, Object> _rootDse() => {
        'defaultNamingContext': domainDn,
        'rootDomainNamingContext': domainDn,
        'configurationNamingContext': configurationDn,
        'schemaNamingContext': schemaDn,
        'namingContexts': [domainDn, configurationDn, schemaDn],
        'dnsHostName': '${dcName.toLowerCase()}.$domain',
        'ldapServiceName': '$domain:${dcName.toLowerCase()}\$@${domain.toUpperCase()}',
        'serverName': 'CN=$dcName,CN=Servers,CN=Default-First-Site-Name,CN=Sites,$configurationDn',
        'dsServiceName': 'CN=NTDS Settings,CN=$dcName,CN=Servers,CN=Default-First-Site-Name,CN=Sites,$configurationDn',
        'supportedLDAPVersion': ['3', '2'],
        'supportedLDAPPolicies': const [
          'MaxPoolThreads', 'MaxPercentDirSyncRequests', 'MaxDatagramRecv', 'MaxReceiveBuffer', //
          'InitRecvTimeout', 'MaxConnections', 'MaxConnIdleTime', 'MaxPageSize', 'MaxBatchReturnMessages',
          'MaxQueryDuration', 'MaxDirSyncDuration', 'MaxTempTableSize', 'MaxResultSetSize', 'MinResultSets',
          'MaxResultSetsPerConn', 'MaxNotificationPerConn', 'MaxValRange', 'MaxValRangeTransitive',
          'ThreadMemoryLimit', 'SystemMemoryLimitPercent',
        ],
        'supportedCapabilities': const [
          '1.2.840.113556.1.4.800', '1.2.840.113556.1.4.1670', '1.2.840.113556.1.4.1791', //
          '1.2.840.113556.1.4.1935', '1.2.840.113556.1.4.2080', '1.2.840.113556.1.4.2237',
        ],
        'supportedControl': supportedControls.toList(),
        'supportedSASLMechanisms': const ['EXTERNAL'],
        'domainFunctionality': '$functionalLevel',
        'forestFunctionality': '$functionalLevel',
        'domainControllerFunctionality': '$functionalLevel',
        'isSynchronized': 'TRUE',
        'isGlobalCatalogReady': 'TRUE',
        'subschemaSubentry': 'CN=Aggregate,$schemaDn',
      };

  /// The controls the emulated domain controller supports (published in the
  /// root DSE): paged results, server side sort, tree delete, permissive
  /// modify and policy hints (both OIDs).
  final Set<String> supportedControls = {
    SimplePagedResultsControl.OID,
    LdapServer.sortRequestOid,
    LdapServer.treeDeleteOid,
    LdapServer.permissiveModifyOid,
    PolicyHintsControl.OID,
    PolicyHintsControl.DEPRECATED_OID,
  };

  /// Configures [server] for this domain: the interceptor (first), MaxPageSize,
  /// authentication for everything but the root DSE (operationsError
  /// `000004DC` like AD), the supported controls and extended operations
  /// (StartTLS when [LdapServer.startTlsContext] is set, "Who am I?").
  void attach(LdapServer server) {
    if (!identical(server.directory, directory)) {
      throw ArgumentError('the server must use the emulator directory');
    }
    server.interceptors.remove(interceptor);
    server.interceptors.insert(0, interceptor);
    server.maxSizeLimit = maxPageSize;
    server.maxPageSize = maxPageSize;
    server.authenticationRequired
        .addAll(LdapOperationType.values.where((t) => t != LdapOperationType.bind && t != LdapOperationType.extended));
    server.authenticationRequiredResultCode = ResultCode.OPERATIONS_ERROR;
    server.authenticationRequiredMessage = AdErrors.bindRequired().message;
    server.supportedControls.addAll(supportedControls);
    directory.rootDseAttributes['supportedControl'] = server.supportedControls.toList();
    // Active Directory has StartTLS and "Who am I?", not Password Modify
    server.supportedExtensions.remove(LdapServer.passwordModifyOid);
    directory.rootDseAttributes['supportedExtension'] = server.supportedExtensions.toList();
    if (ntlm != null) {
      ntlm!.resolver ??= (context, ntlmDomain, user) {
        var qualified = user.contains('\\') || user.contains('@') ? user : '$ntlmDomain\\$user';
        var account = findAccount(qualified) ?? findAccount(user);
        if (account == null) return null;
        var hash = account.getBytes('unicodePwd');
        return hash == null || hash.length != 16 ? null : NtlmAccount(account.dn, hash);
      };
      ntlm!.onResult ??= (context, account, success) {
        if (account == null) return;
        var entry = directory.getEntryRef(account.dn);
        if (entry == null) return;
        if (success) {
          try {
            directory.modify(entry.dn, [
              Modification.replace('badPwdCount', ['0']),
              Modification.replace('lastLogon', ['${fileTimeNow()}']),
            ]);
          } on Object {
            // best effort
          }
        } else {
          interceptor._badPassword(entry);
        }
      };
      server.ntlm = ntlm;
    }
    _servers.add(server);
  }

  /// Restores the USN / RID counters from a directory loaded from a
  /// backend (so new objects do not reuse identifiers).
  void _restoreCounters() {
    var domainEntry = directory.getEntryRef(domainDn);
    var next = int.tryParse(domainEntry?.getString('nextRid') ?? '');
    if (next != null && next > _nextRid) _nextRid = next;
    for (var base in directory.baseDns) {
      for (var e in directory.search(base.toString(), attributes: const ['uSNChanged', 'uSNCreated'])) {
        for (var a in const ['uSNChanged', 'uSNCreated']) {
          var v = int.tryParse(e.getString(a) ?? '');
          if (v != null && v > _usn) _usn = v;
        }
      }
    }
  }

  final List<LdapServer> _servers = [];

  /// Creates an [LdapServer] for this domain (see [attach]).
  /// With [startTlsContext] the server also offers StartTLS on its plain
  /// listeners (passwords may then be set after StartTLS, as on a domain
  /// controller).
  LdapServer createServer(
      {Map<String, String>? additionalBindCredentials,
      List<LdapServerInterceptor>? interceptors,
      SecurityContext? startTlsContext}) {
    var server = LdapServer(directory,
        interceptors: interceptors,
        additionalBindCredentials: additionalBindCredentials,
        allowAnonymousBind: true,
        startTlsContext: startTlsContext);
    attach(server);
    return server;
  }

  // ---------------------------------------------------------------- policy

  /// The current password policy (read from the domain object).
  ActiveDirectoryPasswordPolicy get passwordPolicy {
    var d = directory.getEntryRef(domainDn);
    return d == null ? initialPasswordPolicy : ActiveDirectoryPasswordPolicy.fromDomainEntry(d);
  }

  // ---------------------------------------------------------------- helpers

  /// The next update sequence number.
  int nextUsn() => ++_usn;

  /// The highest committed USN.
  int get highestCommittedUsn => _usn;

  /// The current time as an AD GeneralizedTime (`20261207120000.0Z`).
  String whenNow() {
    var t = clock().toUtc();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${t.year}${two(t.month)}${two(t.day)}${two(t.hour)}${two(t.minute)}${two(t.second)}.0Z';
  }

  /// The current time as a FILETIME.
  int fileTimeNow() => FileTime.fromDateTime(clock());

  static int _int(LdapEntry e, String name, [int def = 0]) => int.tryParse(e.getString(name)?.trim() ?? '') ?? def;

  /// The canonical name of [dn], e.g. `corp.example.com/Users/Ana`.
  String canonicalName(String dn) {
    var parsed = DistinguishedName.parse(dn);
    var parts = <String>[];
    var dcs = <String>[];
    for (var rdn in parsed.rdns.reversed) {
      var ava = rdn.components.first;
      if (ava.type.toLowerCase() == 'dc' && parts.isEmpty) {
        dcs.insert(0, ava.value);
      } else {
        parts.add(ava.value.replaceAll('/', r'\/'));
      }
    }
    return '${dcs.join('.')}/${parts.join('/')}';
  }

  /// The DN of the object category of the class [name] (its
  /// `defaultObjectCategory`), e.g. `CN=Person,CN=Schema,...` for `user`.
  String? objectCategoryOf(String name) {
    var c = ActiveDirectorySchemaInfo.objectClass(name);
    var cat = c?.defaultObjectCategory;
    return cat == null ? null : 'CN=$cat,$schemaDn';
  }

  /// Finds an account by DN, `userPrincipalName` (or the implicit UPN
  /// `sAMAccountName@domain`), `DOMAIN\sAMAccountName` or
  /// `sAMAccountName`. Returns the stored entry or null.
  LdapEntry? findAccount(String login) {
    var l = login.trim();
    if (l.isEmpty) return null;
    if (l.contains('=') && !l.contains('@')) return directory.getEntryRef(resolveDn(l));
    String? sam;
    var bs = l.indexOf('\\');
    if (bs > 0) {
      var dom = l.substring(0, bs).toLowerCase();
      if (dom != netbiosName.toLowerCase() && dom != domain.toLowerCase()) return null;
      sam = l.substring(bs + 1);
    } else if (l.contains('@')) {
      var byUpn = _findBy('userPrincipalName', l);
      if (byUpn != null) return byUpn;
      var at = l.lastIndexOf('@');
      if (l.substring(at + 1).toLowerCase() != domain.toLowerCase()) return null;
      sam = l.substring(0, at);
    } else {
      sam = l;
    }
    return _findBy('sAMAccountName', sam);
  }

  LdapEntry? _findBy(String attribute, String value) {
    var found = directory.search(domainDn,
        filter: Filter.and([
          Filter.equals(attribute, ASN1OctetString(value)),
          Filter.not(Filter.equals('isDeleted', ASN1OctetString('TRUE'))),
        ]),
        attributes: const ['1.1'],
        sizeLimit: 1);
    return found.isEmpty ? null : directory.getEntryRef(found.first.dn);
  }

  /// Resolves the extended DN forms of Active Directory: `<GUID=...>`,
  /// `<SID=...>` and `<WKGUID=guid,DN>`. Other DNs are returned unchanged.
  String resolveDn(String dn) {
    var t = dn.trim();
    if (!t.startsWith('<')) return dn;
    var m = RegExp(r'^<(GUID|SID|WKGUID)=([^>]*)>(;.*)?$', caseSensitive: false).firstMatch(t);
    if (m == null) return dn;
    var kind = m.group(1)!.toUpperCase();
    var value = m.group(2)!;
    try {
      switch (kind) {
        case 'GUID':
          var bytes = value.contains('-') ? AdGuid.parse(value) : _hexBytes(value);
          return _searchOne(Filter.equals('objectGUID', ASN1OctetString(bytes))) ?? dn;
        case 'SID':
          var bytes = value.toUpperCase().startsWith('S-') ? Sid.parse(value).bytes : _hexBytes(value);
          return _searchOne(Filter.equals('objectSid', ASN1OctetString(bytes))) ?? dn;
        case 'WKGUID':
          var comma = value.indexOf(',');
          var guid = value.substring(0, comma).toUpperCase();
          var base = value.substring(comma + 1);
          var rdn = _wellKnownContainers[guid];
          if (rdn != null && DistinguishedName.equal(base, domainDn)) return '$rdn,$domainDn';
      }
    } on FormatException {
      return dn;
    }
    return dn;
  }

  static Uint8List _hexBytes(String h) =>
      Uint8List.fromList([for (var i = 0; i + 1 < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);

  String? _searchOne(Filter f) {
    for (var base in directory.baseDns) {
      var r = directory.search(base.toString(), filter: f, attributes: const ['1.1'], sizeLimit: 1);
      if (r.isNotEmpty) return r.first.dn;
    }
    return null;
  }

  /// True if the account is locked out now.
  bool isLockedOut(LdapEntry e) {
    var t = _int(e, 'lockoutTime');
    if (t <= 0) return false;
    var duration = passwordPolicy.lockoutDuration;
    if (duration == null) return true;
    return t + duration.inMicroseconds * 10 > fileTimeNow();
  }

  /// True if the password of the account has expired.
  bool isPasswordExpired(LdapEntry e) {
    var uac = _int(e, 'userAccountControl');
    if (uac & UserAccountControl.DONT_EXPIRE_PASSWORD != 0) return false;
    var last = _int(e, 'pwdLastSet');
    if (last == 0) return false;
    var maxAge = passwordPolicy.maxAge;
    if (maxAge == null) return false;
    return last + maxAge.inMicroseconds * 10 < fileTimeNow();
  }

  /// The SIDs of the security groups [dn] belongs to, directly or through
  /// nesting, including the primary group (the `tokenGroups` attribute).
  List<Sid> tokenGroups(String dn) {
    var e = directory.getEntryRef(dn);
    if (e == null) return const [];
    var seen = <String>{};
    var out = <Sid>[];
    var queue = <String>[...directory.referencingEntries('member', e.dn)];
    var primary = _int(e, 'primaryGroupID');
    if (primary != 0) {
      var g = _searchOne(Filter.equals('objectSid', ASN1OctetString(domainSid.withRid(primary).bytes)));
      if (g != null) queue.add(g);
    }
    while (queue.isNotEmpty) {
      var g = directory.getEntryRef(queue.removeLast());
      if (g == null || !seen.add(g.parsedDn.normalized)) continue;
      var sid = g.getBytes('objectSid');
      if (sid != null && GroupType.isSecurity(_int(g, 'groupType'))) out.add(Sid.fromBytes(sid));
      queue.addAll(directory.referencingEntries('member', g.dn));
    }
    return out;
  }

  /// True if [dn] is an administrator: a member (also nested) of Domain
  /// Admins, Enterprise Admins or Administrators, one of
  /// [administratorDns], or an `additionalBindCredentials` DN of an
  /// attached server.
  bool isAdministrator(String dn) {
    if (dn.isEmpty) return false;
    if (administratorDns.any((a) => DistinguishedName.equal(a, dn))) return true;
    for (var s in _servers) {
      if (s.additionalBindCredentials.keys.any((a) => DistinguishedName.equal(a, dn))) return true;
    }
    var admins = {
      domainSid.withRid(WellKnownRid.domainAdmins).toString(),
      domainSid.withRid(WellKnownRid.enterpriseAdmins).toString(),
      'S-1-5-32-544',
    };
    return tokenGroups(dn).any((s) => admins.contains(s.toString()));
  }

  /// The access token of the user bound as [bindDn] for a check against
  /// the object [targetDn]: the user SID, its [tokenGroups], Everyone and
  /// Authenticated Users (and Principal Self when the target is the user).
  AdToken buildToken(String bindDn, {String? targetDn}) {
    var sids = <Sid>[];
    var isSelf = false;
    if (bindDn.isNotEmpty) {
      var e = directory.getEntryRef(bindDn);
      var sid = e?.getBytes('objectSid');
      if (sid != null) sids.add(Sid.fromBytes(sid));
      sids.addAll(tokenGroups(bindDn));
      sids.add(Sid.parse('S-1-5-11')); // Authenticated Users
      isSelf = targetDn != null && DistinguishedName.equal(bindDn, targetDn);
    }
    sids.add(Sid.parse('S-1-1-0')); // Everyone
    return AdToken(sids, isSelf: isSelf);
  }

  /// Checks [password] against the stored NT hash of [entry].
  bool checkPassword(LdapEntry entry, String password) {
    var hash = entry.getBytes('unicodePwd');
    return hash != null && ldapBytesEqual(hash, AdPassword.ntHash(password));
  }

  // ---------------------------------------------------------------- content

  /// Adds an organizational unit `OU=<name>` below [parent] (default: the
  /// domain). Returns its DN.
  String addOrganizationalUnit(String name, {String? parent, String? description}) {
    var dn = 'OU=${escapeDnValue(name)},${parent ?? domainDn}';
    directory.add(LdapEntry(dn, {
      'objectClass': 'organizationalUnit',
      'ou': name,
      if (description != null) 'description': description,
    }));
    return dn;
  }

  /// Adds a user `CN=<cn>` in [container] (default `CN=Users`). With a
  /// [password] the account is enabled (unless [enabled] is false) and its
  /// password set without policy checks; without one it is disabled.
  /// [attributes] are added last (and may override the defaults). Returns
  /// its DN.
  String addUser(String cn,
      {String? sAMAccountName,
      String? userPrincipalName,
      String? password,
      String? container,
      bool enabled = true,
      bool mustChangePassword = false,
      Map<String, Object> attributes = const {}}) {
    var sam = sAMAccountName ?? cn.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '').toLowerCase();
    var dn = 'CN=${escapeDnValue(cn)},${container ?? 'CN=Users,$domainDn'}';
    var uac = UserAccountControl.NORMAL_ACCOUNT;
    if (!enabled || password == null) uac |= UserAccountControl.ACCOUNTDISABLE;
    directory.add(LdapEntry(dn, {
      'objectClass': 'user',
      'cn': cn,
      'sAMAccountName': sam,
      'userPrincipalName': userPrincipalName ?? '$sam@$domain',
      'userAccountControl': '$uac',
      if (password != null) 'unicodePwd': AdPassword.encodeUnicodePwd(password),
      if (password != null) 'pwdLastSet': mustChangePassword ? '0' : '-1',
      ...attributes,
    }));
    return dn;
  }

  /// Adds a group `CN=<cn>` in [container] (default `CN=Users`) with
  /// [members] (DNs). Returns its DN.
  String addGroup(String cn,
      {String? sAMAccountName,
      String? container,
      int groupType = GroupType.globalSecurity,
      List<String> members = const [],
      Map<String, Object> attributes = const {}}) {
    var dn = 'CN=${escapeDnValue(cn)},${container ?? 'CN=Users,$domainDn'}';
    directory.add(LdapEntry(dn, {
      'objectClass': 'group',
      'cn': cn,
      'sAMAccountName': sAMAccountName ?? cn,
      'groupType': '$groupType',
      if (members.isNotEmpty) 'member': members,
      ...attributes,
    }));
    return dn;
  }

  /// Adds a computer account `CN=<name>` in [container] (default
  /// `CN=Computers`). Returns its DN.
  String addComputer(String name, {String? container, Map<String, Object> attributes = const {}}) {
    var dn = 'CN=${escapeDnValue(name)},${container ?? 'CN=Computers,$domainDn'}';
    directory.add(LdapEntry(dn, {
      'objectClass': 'computer',
      'cn': name,
      'sAMAccountName': '${name.toUpperCase()}\$',
      'dNSHostName': '${name.toLowerCase()}.$domain',
      'userAccountControl': '${UserAccountControl.WORKSTATION_TRUST_ACCOUNT}',
      ...attributes,
    }));
    return dn;
  }

  /// Adds [member] to [group].
  void addMember(String group, String member) => directory.modify(group, [
        Modification.add('member', [member])
      ]);

  /// Sets the password of [dn] directly (no policy check, no TLS).
  void setPassword(String dn, String password, {bool mustChange = false}) => directory.modify(dn, [
        Modification.replace('unicodePwd', [AdPassword.encodeUnicodePwd(password)]),
        Modification.replace('pwdLastSet', [mustChange ? '0' : '-1']),
      ]);

  /// Imports LDIF records (through the plugin: identifiers and defaults are
  /// generated). `unicodePwd` values may be given quoted in UTF-16LE (base64)
  /// and are stored as NT hashes.
  int importLdif(String ldif) => directory.importLdif(ldif);

  // ---------------------------------------------------------------- seed

  /// Seeds an empty domain: the domain object (with the password policy),
  /// `CN=Users`, `CN=Computers`, `CN=Builtin`, `OU=Domain Controllers`,
  /// `CN=System`, `CN=ForeignSecurityPrincipals`, `CN=LostAndFound`,
  /// `CN=Program Data`, `CN=Managed Service Accounts`, the default groups
  /// with their well known SIDs (Domain Admins, Domain Users, Domain
  /// Guests, Domain Computers, Domain Controllers, Schema Admins, Enterprise
  /// Admins, Group Policy Creator Owners, Cert Publishers, Read-only Domain
  /// Controllers, Protected Users; Builtin Administrators, Users, Guests,
  /// Account / Server / Print / Backup Operators, Remote Desktop Users),
  /// the accounts Administrator, Guest and krbtgt, the domain controller
  /// computer account and the configuration / schema partitions (with a
  /// classSchema / attributeSchema object per class / attribute of the
  /// schema subset when [publishSchema]).
  void seedDomain({required String administratorPassword, bool publishSchema = true}) {
    var d = directory;
    var users = 'CN=Users,$domainDn';
    var builtin = 'CN=Builtin,$domainDn';
    String sidOf(int rid) => domainSid.withRid(rid).toString();
    var critical = {'isCriticalSystemObject': 'TRUE'};

    d.add(LdapEntry(domainDn, {
      'objectClass': 'domainDNS',
      'dc': domain.split('.').first,
      'objectSid': domainSid.bytes,
      'msDS-Behavior-Version': '$functionalLevel',
      'ms-DS-MachineAccountQuota': '10',
      'nTMixedDomain': '0',
      'forceLogoff': '-9223372036854775808',
      'creationTime': '${fileTimeNow()}',
      'modifiedCount': '1',
      'nextRid': '1000',
      'serverState': '1',
      'uASCompat': '1',
      'wellKnownObjects': [
        for (var w in _wellKnownContainers.entries) 'B:32:${w.key}:${w.value},$domainDn',
        'B:32:18E2EA80684F11D2B9AA00C04F79F805:CN=Deleted Objects,$domainDn',
        'B:32:2FBAC1870ADE11D297C400C04FD8D5CD:CN=Infrastructure,$domainDn',
      ],
      ...initialPasswordPolicy.toDomainAttributes(),
      ...critical,
    }));
    void container(String cn, [String objectClass = 'container', String? description]) =>
        d.add(LdapEntry('CN=$cn,$domainDn', {
          'objectClass': objectClass,
          'cn': cn,
          if (description != null) 'description': description,
          'showInAdvancedViewOnly':
              cn == 'Users' || cn == 'Computers' || cn == 'Managed Service Accounts' ? 'FALSE' : 'TRUE',
          ...critical,
        }));
    container('Users', 'container', 'Default container for upgraded user accounts');
    container('Computers', 'container', 'Default container for upgraded computer accounts');
    container('System', 'container', 'Builtin system settings');
    container('ForeignSecurityPrincipals', 'container',
        'Default container for security identifiers (SIDs) associated with objects from external, trusted domains');
    container('LostAndFound', 'lostAndFound', 'Default container for orphaned objects');
    container('Program Data', 'container', 'Default location for storage of application data.');
    container('Managed Service Accounts', 'container', 'Default container for managed service accounts');
    d.add(LdapEntry('OU=Domain Controllers,$domainDn', {
      'objectClass': 'organizationalUnit',
      'ou': 'Domain Controllers',
      'description': 'Default container for domain controllers',
      ...critical,
    }));
    d.add(LdapEntry(builtin, {
      'objectClass': 'builtinDomain',
      'cn': 'Builtin',
      'objectSid': Sid.parse('S-1-5-32').bytes,
      'creationTime': '${fileTimeNow()}',
      'forceLogoff': '-9223372036854775808',
      'lockoutDuration': '-18000000000',
      'lockOutObservationWindow': '-18000000000',
      'lockoutThreshold': '0',
      'maxPwdAge': '-37108517437440',
      'minPwdAge': '0',
      'minPwdLength': '0',
      'modifiedCountAtLastProm': '0',
      'nextRid': '1000',
      'pwdProperties': '0',
      'pwdHistoryLength': '0',
      'serverState': '1',
      'uASCompat': '1',
      'modifiedCount': '1',
      ...critical,
    }));

    void group(String cn, String container, String sid, int groupType, String description, {String? sam}) =>
        d.add(LdapEntry('CN=$cn,$container', {
          'objectClass': 'group',
          'cn': cn,
          'sAMAccountName': sam ?? cn,
          'objectSid': Sid.parse(sid).bytes,
          'groupType': '$groupType',
          'description': description,
          ...critical,
        }));

    // accounts first (groups reference them)
    void account(String cn, int rid, int uac, String description,
            {int primaryGroup = WellKnownRid.domainUsers, String? password}) =>
        d.add(LdapEntry('CN=$cn,$users', {
          'objectClass': 'user',
          'cn': cn,
          'sAMAccountName': cn,
          'objectSid': domainSid.withRid(rid).bytes,
          'userAccountControl': '$uac',
          'primaryGroupID': '$primaryGroup',
          'description': description,
          if (password != null) 'unicodePwd': AdPassword.encodeUnicodePwd(password),
          if (password != null) 'pwdLastSet': '-1',
          ...critical,
        }));
    account(
        'Administrator',
        WellKnownRid.administrator,
        UserAccountControl.NORMAL_ACCOUNT | UserAccountControl.DONT_EXPIRE_PASSWORD,
        'Built-in account for administering the computer/domain',
        password: administratorPassword);
    account(
        'Guest',
        WellKnownRid.guest,
        UserAccountControl.NORMAL_ACCOUNT |
            UserAccountControl.DONT_EXPIRE_PASSWORD |
            UserAccountControl.ACCOUNTDISABLE |
            UserAccountControl.PASSWD_NOTREQD,
        'Built-in account for guest access to the computer/domain',
        primaryGroup: WellKnownRid.domainGuests);
    account('krbtgt', WellKnownRid.krbtgt, UserAccountControl.NORMAL_ACCOUNT | UserAccountControl.ACCOUNTDISABLE,
        'Key Distribution Center Service Account',
        password: _randomPassword());
    var admin = 'CN=Administrator,$users';

    d.add(LdapEntry('CN=$dcName,OU=Domain Controllers,$domainDn', {
      'objectClass': 'computer',
      'cn': dcName,
      'sAMAccountName': '$dcName\$',
      'objectSid': domainSid.withRid(1000).bytes,
      'userAccountControl': '${UserAccountControl.SERVER_TRUST_ACCOUNT | UserAccountControl.TRUSTED_FOR_DELEGATION}',
      'primaryGroupID': '${WellKnownRid.domainControllers}',
      'dNSHostName': '${dcName.toLowerCase()}.$domain',
      'operatingSystem': 'Windows Server 2016 Datacenter',
      'operatingSystemVersion': '10.0 (14393)',
      ...critical,
    }));

    const g = GroupType.globalSecurity;
    const u = GroupType.universalSecurity;
    const l = GroupType.domainLocalSecurity;
    const b = GroupType.builtinLocal;
    group('Domain Admins', users, sidOf(512), g, 'Designated administrators of the domain');
    group('Domain Users', users, sidOf(513), g, 'All domain users');
    group('Domain Guests', users, sidOf(514), g, 'All domain guests');
    group('Domain Computers', users, sidOf(515), g, 'All workstations and servers joined to the domain');
    group('Domain Controllers', users, sidOf(516), g, 'All domain controllers in the domain');
    group('Cert Publishers', users, sidOf(517), l,
        'Members of this group are permitted to publish certificates to the directory');
    group('Schema Admins', users, sidOf(518), u, 'Designated administrators of the schema');
    group('Enterprise Admins', users, sidOf(519), u, 'Designated administrators of the enterprise');
    group('Group Policy Creator Owners', users, sidOf(520), g,
        'Members in this group can modify group policy for the domain');
    group('Read-only Domain Controllers', users, sidOf(521), g,
        'Members of this group are Read-Only Domain Controllers in the domain');
    group('Protected Users', users, sidOf(525), g,
        'Members of this group are afforded additional protections against authentication security threats.');
    group('Administrators', builtin, 'S-1-5-32-544', b,
        'Administrators have complete and unrestricted access to the computer/domain');
    group('Users', builtin, 'S-1-5-32-545', b,
        'Users are prevented from making accidental or intentional system-wide changes and can run most applications');
    group('Guests', builtin, 'S-1-5-32-546', b,
        'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted');
    group('Account Operators', builtin, 'S-1-5-32-548', b, 'Members can administer domain user and group accounts');
    group('Server Operators', builtin, 'S-1-5-32-549', b, 'Members can administer domain servers');
    group('Print Operators', builtin, 'S-1-5-32-550', b,
        'Members can administer printers installed on domain controllers');
    group('Backup Operators', builtin, 'S-1-5-32-551', b,
        'Backup Operators can override security restrictions for the sole purpose of backing up or restoring files');
    group('Remote Desktop Users', builtin, 'S-1-5-32-555', b,
        'Members in this group are granted the right to logon remotely');

    void members(String group, List<String> m) => d.modify(group, [Modification.add('member', m)]);
    members('CN=Domain Admins,$users', [admin]);
    members('CN=Enterprise Admins,$users', [admin]);
    members('CN=Schema Admins,$users', [admin]);
    members('CN=Group Policy Creator Owners,$users', [admin]);
    members('CN=Administrators,$builtin', [admin, 'CN=Domain Admins,$users', 'CN=Enterprise Admins,$users']);
    members('CN=Users,$builtin', ['CN=Domain Users,$users']);
    members('CN=Guests,$builtin', ['CN=Guest,$users', 'CN=Domain Guests,$users']);

    // the Deleted Objects container (tombstones) and the Password Settings
    // Container (PSOs)
    _ensureDeletedObjects();
    d.add(LdapEntry('CN=Password Settings Container,CN=System,$domainDn', {
      'objectClass': 'msDS-PasswordSettingsContainer',
      'cn': 'Password Settings Container',
      ...critical,
    }));

    // configuration and schema partitions
    d.add(LdapEntry(configurationDn, {'objectClass': 'configuration', 'cn': 'Configuration'}));
    d.add(LdapEntry(schemaDn, {'objectClass': 'dMD', 'cn': 'Schema', 'objectVersion': '87'}));
    if (publishSchema) _publishSchema();
  }

  /// The binary security descriptor given to a new object of [className],
  /// from the schema `defaultSecurityDescriptor` (SDDL) with [owner]
  /// (default Domain Admins). Falls back to a permissive descriptor.
  Uint8List defaultSecurityDescriptorFor(String className, {Sid? owner}) {
    var ddl = ActiveDirectorySchemaInfo.objectClass(className)?.defaultSecurityDescriptor;
    SecurityDescriptor sd;
    if (ddl != null) {
      try {
        sd = sddl.parse(ddl);
      } on Object {
        sd = _fallbackSd();
      }
    } else {
      sd = _fallbackSd();
    }
    sd.owner ??= owner ?? domainSid.withRid(WellKnownRid.domainAdmins);
    sd.group ??= domainSid.withRid(WellKnownRid.domainAdmins);
    return sd.toBytes();
  }

  SecurityDescriptor _fallbackSd() => sddl.parse(
      'D:(A;CI;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)(A;CI;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;CI;RPLCLORC;;;AU)');

  /// The DN of the Deleted Objects container.
  String get deletedObjectsDn => 'CN=Deleted Objects,$domainDn';

  /// The DN of the Password Settings Container.
  String get passwordSettingsContainerDn => 'CN=Password Settings Container,CN=System,$domainDn';

  void _ensureDeletedObjects() {
    if (directory.entryExists(deletedObjectsDn)) return;
    directory.add(LdapEntry(deletedObjectsDn, {
      'objectClass': ['top', 'container'],
      'cn': 'Deleted Objects',
      'isCriticalSystemObject': 'TRUE',
      'showInAdvancedViewOnly': 'TRUE',
      'systemFlags': '-1946157056',
    }));
  }

  void _publishSchema() {
    for (var c in ActiveDirectorySchemaInfo.classes) {
      directory.add(LdapEntry('CN=${c.cn},$schemaDn', {
        'objectClass': 'classSchema',
        'cn': c.cn,
        'lDAPDisplayName': c.ldapDisplayName,
        'governsID': c.governsId,
        'objectClassCategory': '${c.objectClassCategory}',
        'subClassOf': c.subClassOf,
        'rDNAttID': c.rdnAttId,
        'defaultObjectCategory': 'CN=${c.defaultObjectCategory ?? c.cn},$schemaDn',
        if (c.schemaIdGuid != null) 'schemaIDGUID': AdGuid.parse(c.schemaIdGuid!),
        if (c.must.isNotEmpty) 'systemMustContain': c.must,
        if (c.may.isNotEmpty) 'systemMayContain': c.may,
        if (c.auxiliaryClasses.isNotEmpty) 'systemAuxiliaryClass': c.auxiliaryClasses,
        if (c.possibleSuperiors.isNotEmpty) 'systemPossSuperiors': c.possibleSuperiors,
        'systemOnly': 'FALSE',
      }));
    }
    for (var a in ActiveDirectorySchemaInfo.attributes) {
      directory.add(LdapEntry('CN=${a.cn},$schemaDn', {
        'objectClass': 'attributeSchema',
        'cn': a.cn,
        'lDAPDisplayName': a.ldapDisplayName,
        'attributeID': a.attributeId,
        'attributeSyntax': a.attributeSyntax,
        'oMSyntax': '${a.omSyntax}',
        'isSingleValued': a.singleValued ? 'TRUE' : 'FALSE',
        'systemOnly': a.systemOnly ? 'TRUE' : 'FALSE',
        if (a.rangeLower != null) 'rangeLower': '${a.rangeLower}',
        if (a.rangeUpper != null) 'rangeUpper': '${a.rangeUpper}',
        if (a.linkId != null) 'linkID': '${a.linkId}',
        if (a.schemaIdGuid != null) 'schemaIDGUID': AdGuid.parse(a.schemaIdGuid!),
      }));
    }
  }

  // ---------------------------------------------------------------- tombstones

  /// Control OID that includes deleted objects (tombstones) in a search
  /// (LDAP_SERVER_SHOW_DELETED_OID).
  static const showDeletedControl = '1.2.840.113556.1.4.417';

  /// Control OID that includes recycled objects
  /// (LDAP_SERVER_SHOW_RECYCLED_OID).
  static const showRecycledControl = '1.2.840.113556.1.4.2064';

  /// Soft-deletes [dn]: moves the object to [deletedObjectsDn] with an RDN
  /// `<name>\\0ADEL:<objectGUID>`, sets `isDeleted` TRUE, records
  /// `lastKnownParent` and `msDS-LastKnownRDN`, drops its references and
  /// most attributes (the memberships are remembered for [restoreDeletedObject]).
  /// Returns the tombstone DN.
  String tombstone(String dn) {
    _ensureDeletedObjects();
    var entry = directory.getEntryRef(dn);
    if (entry == null) throw AdErrors.noSuchObject(_AdPlugin._bestMatch(directory, dn));
    if (entry.getString('isDeleted')?.toUpperCase() == 'TRUE') return entry.dn;
    var guid = entry.getBytes('objectGUID');
    var guidString = guid == null ? AdGuid.format(AdGuid.random(_random)) : AdGuid.format(guid);
    var parent = entry.parsedDn.parent?.toString() ?? domainDn;
    var rdnValue = entry.parsedDn.rdn.components.first.value;
    var rdnType = entry.parsedDn.rdn.components.first.type;
    // the groups that have this object as a member, to clear now and to
    // restore later
    var groups = directory.referencingEntries('member', entry.dn);
    _tombstoneMembers[guidString.toLowerCase()] = groups;
    // record the metadata on the live entry first, then rename it under
    // Deleted Objects (the rename keeps the subtree, but tombstoned objects
    // are expected to be leaves)
    directory.modify(entry.dn, [
      Modification.replace('isDeleted', ['TRUE']),
      Modification.replace('lastKnownParent', [parent]),
      Modification.replace('msDS-LastKnownRDN', [rdnValue]),
      if (entry.hasAttribute('member')) Modification.replace('member', <String>[]),
    ]);
    var newRdn = '$rdnType=${escapeDnValue('$rdnValue\nDEL:$guidString')}';
    var tombstoneDn = directory.modifyDn(entry.dn, newRdn, deleteOldRdn: true, newSuperior: deletedObjectsDn);
    // a deleted object is removed from the groups it belonged to
    for (var g in groups) {
      try {
        directory.modify(g, [Modification.delete('member', [tombstoneDn])]);
      } on LdapServerException {
        // the group may have gone or already not reference it
      }
    }
    return tombstoneDn;
  }

  /// Restores a tombstone: clears `isDeleted` and moves it back to
  /// [newParent] (default: its `lastKnownParent`) with [newRdn] (default:
  /// its `msDS-LastKnownRDN`). Memberships recorded at deletion are
  /// restored where the groups still exist. Returns the restored DN.
  String restoreDeletedObject(String deletedDn, {String? newParent, String? newRdn}) {
    var entry = directory.getEntryRef(deletedDn);
    if (entry == null || entry.getString('isDeleted')?.toUpperCase() != 'TRUE') {
      throw AdErrors.noSuchObject(_AdPlugin._bestMatch(directory, deletedDn));
    }
    var parent = newParent ?? entry.getString('lastKnownParent');
    if (parent == null || !directory.entryExists(parent)) throw AdErrors.unwilling(0x20B); // cannot find parent
    var rdnValue = newRdn ?? entry.getString('msDS-LastKnownRDN') ?? entry.parsedDn.rdn.components.first.value;
    var rdnType = entry.parsedDn.rdn.components.first.type;
    directory.modify(entry.dn, [
      Modification.replace('isDeleted', <String>[]),
      Modification.replace('lastKnownParent', <String>[]),
      Modification.replace('msDS-LastKnownRDN', <String>[]),
    ]);
    var restoredRdn = '$rdnType=${escapeDnValue(rdnValue)}';
    var dn = directory.modifyDn(entry.dn, restoredRdn, deleteOldRdn: true, newSuperior: parent);
    var guid = entry.getBytes('objectGUID');
    var groups = guid == null ? null : _tombstoneMembers.remove(AdGuid.format(guid).toLowerCase());
    if (groups != null) {
      for (var g in groups) {
        if (!directory.entryExists(g)) continue;
        try {
          directory.modify(g, [Modification.add('member', [dn])]);
        } on LdapServerException {
          // already a member
        }
      }
    }
    return dn;
  }

  /// Permanently removes tombstones older than [tombstoneLifetime] (by
  /// `whenChanged`). Returns how many were removed.
  int collectTombstones() {
    if (!directory.entryExists(deletedObjectsDn)) return 0;
    var deadline = fileTimeNow() - tombstoneLifetime.inMicroseconds * 10;
    var removed = 0;
    for (var e in directory.search(deletedObjectsDn, filter: Filter.equals('isDeleted', ASN1OctetString('TRUE')))) {
      var changed = _parseWhen(e.getString('whenChanged'));
      if (changed != null && changed < deadline) {
        directory.delete(e.dn);
        removed++;
      }
    }
    return removed;
  }

  static int? _parseWhen(String? when) {
    if (when == null) return null;
    var m = RegExp(r'^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})').firstMatch(when);
    if (m == null) return null;
    var t = DateTime.utc(int.parse(m[1]!), int.parse(m[2]!), int.parse(m[3]!), int.parse(m[4]!), int.parse(m[5]!),
        int.parse(m[6]!));
    return FileTime.fromDateTime(t);
  }

  // ---------------------------------------------------------------- PSO

  /// Adds a Password Settings Object (`msDS-PasswordSettings`) named [cn]
  /// in the Password Settings Container, applied to [appliesTo] (user or
  /// group DNs) with [precedence] (lower wins). Returns its DN.
  String addPasswordSettings(String cn, ActiveDirectoryPasswordPolicy policy,
      {required int precedence, List<String> appliesTo = const []}) {
    var dn = 'CN=${escapeDnValue(cn)},$passwordSettingsContainerDn';
    directory.add(LdapEntry(dn, {
      'objectClass': 'msDS-PasswordSettings',
      'cn': cn,
      ...policy.toPsoAttributes(precedence: precedence),
      if (appliesTo.isNotEmpty) 'msDS-PSOAppliesTo': appliesTo,
    }));
    return dn;
  }

  /// The password policy that applies to [dn] (MS-ADTS 3.1.1.5.3.2): the
  /// PSOs linked to the user directly, else the PSOs of the global /
  /// universal groups it belongs to; the one with the lowest
  /// `msDS-PasswordSettingsPrecedence` wins (ties: lowest `objectGUID`).
  /// Falls back to the domain policy.
  ActiveDirectoryPasswordPolicy passwordPolicyFor(String dn) {
    var pso = resultantPso(dn);
    return pso == null ? passwordPolicy : ActiveDirectoryPasswordPolicy.fromPso(pso);
  }

  /// The resultant PSO entry for [dn] (see [passwordPolicyFor]), or null.
  LdapEntry? resultantPso(String dn) {
    var entry = directory.getEntryRef(dn);
    if (entry == null) return null;
    LdapEntry? pick(List<String> psoDns) {
      LdapEntry? best;
      int? bestPrec;
      for (var p in psoDns) {
        var pso = directory.getEntryRef(p);
        if (pso == null || pso.getString('isDeleted')?.toUpperCase() == 'TRUE') continue;
        var prec = int.tryParse(pso.getString('msDS-PasswordSettingsPrecedence') ?? '') ?? 0x7fffffff;
        if (bestPrec == null || prec < bestPrec || (prec == bestPrec && _guidLess(pso, best))) {
          best = pso;
          bestPrec = prec;
        }
      }
      return best;
    }

    var direct = directory.referencingEntries('msDS-PSOAppliesTo', entry.dn);
    var fromUser = pick(direct);
    if (fromUser != null) return fromUser;
    var groupPsos = <String>[];
    var e = directory.getEntryRef(entry.dn)!;
    var groups = <String>[...directory.referencingEntries('member', e.dn)];
    var seen = <String>{};
    while (groups.isNotEmpty) {
      var g = directory.getEntryRef(groups.removeLast());
      if (g == null || !seen.add(g.parsedDn.normalized)) continue;
      groupPsos.addAll(directory.referencingEntries('msDS-PSOAppliesTo', g.dn));
      groups.addAll(directory.referencingEntries('member', g.dn));
    }
    return pick(groupPsos);
  }

  static bool _guidLess(LdapEntry a, LdapEntry? b) {
    if (b == null) return true;
    var ga = a.getBytes('objectGUID');
    var gb = b.getBytes('objectGUID');
    if (ga == null || gb == null) return false;
    for (var i = 0; i < ga.length && i < gb.length; i++) {
      if (ga[i] != gb[i]) return ga[i] < gb[i];
    }
    return false;
  }

  // ---------------------------------------------------------------- delegation

  /// Adds an allow ACE to the `nTSecurityDescriptor` of [dn], delegating
  /// [rights] (an [AccessMask]) to [trustee] (a SID or an SDDL alias such
  /// as a group DN resolved to its SID). With [objectType] (an attribute
  /// name, a property set or an extended right GUID) the grant is limited
  /// to that object; [inheritToChildren] makes it inheritable by the
  /// descendants. Turning on [enforceSecurityDescriptors] makes such
  /// grants effective. Returns the new SDDL of the object.
  String grant(String dn, int rights, {required String trustee, String? objectType, bool inheritToChildren = true}) {
    var entry = directory.getEntryRef(dn);
    if (entry == null) throw AdErrors.noSuchObject(_AdPlugin._bestMatch(directory, dn));
    var sd = access.securityDescriptorOf(entry) ?? SecurityDescriptor(dacl: <Ace>[]);
    sd.dacl ??= <Ace>[];
    Sid sid;
    if (trustee.contains('=')) {
      var te = directory.getEntryRef(resolveDn(trustee));
      var raw = te?.getBytes('objectSid');
      if (raw == null) throw AdErrors.noSuchObject('');
      sid = Sid.fromBytes(raw);
    } else {
      sid = sddl.resolveSid(trustee);
    }
    Uint8List? guid;
    if (objectType != null) {
      guid = access.attributeGuid(objectType) ??
          (RegExp(r'^[0-9a-fA-F-]{36}$').hasMatch(objectType) ? AdGuid.parse(objectType) : null);
    }
    var flags = inheritToChildren ? AceFlags.containerInherit : 0;
    sd.dacl!.add(Ace(guid == null ? AceType.accessAllowed : AceType.accessAllowedObject, flags, rights, sid,
        objectType: guid));
    directory.modify(dn, [Modification.replace('nTSecurityDescriptor', [sd.toBytes()])]);
    return sddl.format(sd);
  }

  String _randomPassword() => String.fromCharCodes(List.generate(32, (_) => 33 + _random.nextInt(94)));

  int _allocateRid() => _nextRid++;

  String _randomSam() {
    const chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    String r(int n) => List.generate(n, (_) => chars[_random.nextInt(chars.length)]).join();
    return '\$${r(6)}-${r(12)}';
  }
}

/// A minimal self-relative security descriptor (owner / group / ACLs absent,
/// DACL present), used as the default `nTSecurityDescriptor`.
final Uint8List _defaultSecurityDescriptor = Uint8List.fromList([1, 0, 4, 0x80, ...List.filled(16, 0)]);

class _AdPlugin extends DirectoryPlugin {
  final ActiveDirectoryEmulator ad;
  _AdPlugin(this.ad);

  static const _nonReplicated = {
    'lastlogon', 'logoncount', 'badpwdcount', 'badpasswordtime', 'lastlogoff', 'lastlogontimestamp', //
  };

  static int _int(LdapEntry e, String n, [int def = 0]) => ActiveDirectoryEmulator._int(e, n, def);

  @override
  void prepareAdd(InMemoryDirectory d, LdapEntry e) {
    var schema = d.schema!;
    var structural = schema.structuralClass(e.getStrings('objectClass'));
    if (structural != null) {
      // the full class chain, top first, then auxiliary classes
      var chain = schema.superclasses(structural.name).reversed.map((c) => c.name).toList();
      var aux = e.getStrings('objectClass').where((o) => !chain.any((c) => c.toLowerCase() == o.toLowerCase()));
      e.setAttribute('objectClass', [...chain, ...aux]);
    }
    var now = ad.whenNow();
    var usn = ad.nextUsn();
    e.setAttribute('whenCreated', now);
    e.setAttribute('whenChanged', now);
    e.setAttribute('uSNCreated', '$usn');
    e.setAttribute('uSNChanged', '$usn');
    if (!e.hasAttribute('objectGUID')) e.setAttribute('objectGUID', AdGuid.random(ad._random));
    var isNcHead = d.baseDns.any((b) => b == e.parsedDn);
    e.setAttribute('instanceType', isNcHead ? (e.parsedDn == d.baseDns.first ? '5' : '13') : '4');
    if (!e.hasAttribute('nTSecurityDescriptor')) {
      e.setAttribute(
          'nTSecurityDescriptor',
          ad.enforceSecurityDescriptors && structural != null
              ? ad.defaultSecurityDescriptorFor(structural.name)
              : _defaultSecurityDescriptor);
    }
    if (!e.hasAttribute('objectCategory') && structural != null) {
      var cat = ad.objectCategoryOf(structural.name);
      if (cat != null) e.setAttribute('objectCategory', cat);
    }
    var classes = e.getStrings('objectClass').map((c) => c.toLowerCase()).toSet();
    var isUser = classes.contains('user');
    var isComputer = classes.contains('computer');
    var isGroup = classes.contains('group');
    if (isUser || isGroup) {
      if (!e.hasAttribute('objectSid')) e.setAttribute('objectSid', ad.domainSid.withRid(ad._allocateRid()).bytes);
      if (!e.hasAttribute('sAMAccountName')) e.setAttribute('sAMAccountName', ad._randomSam());
    }
    if (isUser) {
      if (!e.hasAttribute('userAccountControl')) {
        e.setAttribute(
            'userAccountControl',
            isComputer
                ? '${UserAccountControl.WORKSTATION_TRUST_ACCOUNT | UserAccountControl.PASSWD_NOTREQD}'
                : '${UserAccountControl.NORMAL_ACCOUNT | UserAccountControl.PASSWD_NOTREQD | UserAccountControl.ACCOUNTDISABLE}');
      }
      // a password given on add counts as set now
      if (!e.hasAttribute('pwdLastSet') && e.hasAttribute('unicodePwd')) e.setAttribute('pwdLastSet', '-1');
      for (var def in {
        'primaryGroupID': '${isComputer ? WellKnownRid.domainComputers : WellKnownRid.domainUsers}',
        'pwdLastSet': '0',
        'accountExpires': '${FileTime.never}',
        'badPwdCount': '0',
        'badPasswordTime': '0',
        'lastLogon': '0',
        'lastLogoff': '0',
        'logonCount': '0',
        'codePage': '0',
        'countryCode': '0',
      }.entries) {
        if (!e.hasAttribute(def.key)) e.setAttribute(def.key, def.value);
      }
      _normalizeUac(d, null, e);
      _passwordChanged(d, null, e);
      _checkPrimaryGroup(d, null, e);
    }
    if (isGroup) {
      if (!e.hasAttribute('groupType')) e.setAttribute('groupType', '${GroupType.globalSecurity}');
      e.setAttribute('sAMAccountType', '${SamAccountType.forGroup(_int(e, 'groupType'))}');
    }
    _checkMembers(d, null, e);
    _checkLimits(e);
    _checkUnique(d, e);
  }

  @override
  void prepareModify(InMemoryDirectory d, LdapEntry before, LdapEntry after) {
    var changed = _changedAttributes(before, after);
    if (changed.isEmpty) return;
    if (!changed.every(_nonReplicated.contains)) {
      after.setAttribute('whenChanged', ad.whenNow());
      after.setAttribute('uSNChanged', '${ad.nextUsn()}');
    }
    if (after.hasObjectClass('user')) {
      _normalizeUac(d, before, after);
      if (changed.contains('unicodepwd')) _passwordChanged(d, before, after);
      if (changed.contains('pwdlastset') && after.getString('pwdLastSet')?.trim() == '-1') {
        after.setAttribute('pwdLastSet', '${ad.fileTimeNow()}');
      }
      if (changed.contains('lockouttime') && _int(after, 'lockoutTime') == 0) after.setAttribute('badPwdCount', '0');
      if (changed.contains('primarygroupid')) _checkPrimaryGroup(d, before, after);
    }
    if (after.hasObjectClass('group') && changed.contains('grouptype')) {
      after.setAttribute('sAMAccountType', '${SamAccountType.forGroup(_int(after, 'groupType'))}');
    }
    if (changed.contains('member')) _checkMembers(d, before, after);
    _checkLimits(after, only: changed);
    if (changed.contains('samaccountname') || changed.contains('userprincipalname')) _checkUnique(d, after);
  }

  @override
  void prepareModifyDn(InMemoryDirectory d, LdapEntry before, LdapEntry after) {
    after.setAttribute('whenChanged', ad.whenNow());
    after.setAttribute('uSNChanged', '${ad.nextUsn()}');
    _checkLimits(after, only: {'cn', 'ou', 'name'});
  }

  @override
  void prepareDelete(InMemoryDirectory d, LdapEntry entry, List<LdapEntry> subordinates) {
    for (var e in [entry, ...subordinates]) {
      if (e.getString('isCriticalSystemObject') == 'TRUE') throw AdErrors.willNotPerform('DSID-03152D2C');
    }
  }

  static Set<String> _changedAttributes(LdapEntry a, LdapEntry b) {
    var names = {...a.attributeNames.map((n) => n.toLowerCase()), ...b.attributeNames.map((n) => n.toLowerCase())};
    return names.where((n) {
      var x = a.get(n)?.values ?? const <Uint8List>[];
      var y = b.get(n)?.values ?? const <Uint8List>[];
      if (x.length != y.length) return true;
      for (var i = 0; i < x.length; i++) {
        if (!ldapBytesEqual(x[i], y[i])) return true;
      }
      return false;
    }).toSet();
  }

  void _normalizeUac(InMemoryDirectory d, LdapEntry? before, LdapEntry e) {
    var uac = _int(e, 'userAccountControl');
    var clean = uac & ~UserAccountControl.computed;
    var types = clean & UserAccountControl.accountTypes;
    if (types == 0 || types & (types - 1) != 0) throw AdErrors.unwilling(0x57);
    if (clean != uac) e.setAttribute('userAccountControl', '$clean');
    e.setAttribute('sAMAccountType', '${SamAccountType.forAccount(clean)}');
    // enabling an account without a password needs PASSWD_NOTREQD
    var enabled = clean & UserAccountControl.ACCOUNTDISABLE == 0;
    var wasEnabled = before != null && _int(before, 'userAccountControl') & UserAccountControl.ACCOUNTDISABLE == 0;
    if (enabled &&
        !wasEnabled &&
        !e.hasAttribute('unicodePwd') &&
        clean & UserAccountControl.PASSWD_NOTREQD == 0 &&
        clean & (UserAccountControl.WORKSTATION_TRUST_ACCOUNT | UserAccountControl.SERVER_TRUST_ACCOUNT) == 0) {
      throw AdErrors.passwordRestriction();
    }
  }

  // stores quoted UTF-16 values as NT hashes and keeps the history
  void _passwordChanged(InMemoryDirectory d, LdapEntry? before, LdapEntry e) {
    var v = e.getBytes('unicodePwd');
    if (v == null) return;
    var clear = AdPassword.decodeUnicodePwd(v);
    var hash = clear == null ? v : AdPassword.ntHash(clear);
    if (clear != null) e.setAttribute('unicodePwd', hash);
    var historyLength = ad.passwordPolicy.historyLength;
    var old = e.getBytes('ntPwdHistory') ?? Uint8List(0);
    var history = <int>[...hash, ...old];
    if (history.length > 16 * historyLength) history = history.sublist(0, 16 * historyLength);
    if (history.isEmpty) {
      e.removeAttribute('ntPwdHistory');
    } else {
      e.setAttribute('ntPwdHistory', Uint8List.fromList(history));
    }
    // the password is set now, unless the same operation asks for a change
    // at the next logon (pwdLastSet = 0)
    var pls = e.getString('pwdLastSet')?.trim();
    var setToZero = pls == '0' && (before == null || before.getString('pwdLastSet')?.trim() != '0');
    if (!setToZero) e.setAttribute('pwdLastSet', '${ad.fileTimeNow()}');
  }

  void _checkPrimaryGroup(InMemoryDirectory d, LdapEntry? before, LdapEntry e) {
    var rid = _int(e, 'primaryGroupID');
    if (before == null) return; // defaults and seeds
    var group = ad._searchOne(Filter.equals('objectSid', ASN1OctetString(ad.domainSid.withRid(rid).bytes)));
    if (group == null || !d.referencingEntries('member', e.dn).any((g) => DistinguishedName.equal(g, group))) {
      throw AdErrors.unwilling(0x529);
    }
  }

  void _checkMembers(InMemoryDirectory d, LdapEntry? before, LdapEntry e) {
    var old = before?.getStrings('member').map(DistinguishedName.normalize).toSet() ?? const <String>{};
    for (var m in e.getStrings('member')) {
      String key;
      try {
        key = DistinguishedName.normalize(m);
      } on InvalidDnException {
        throw AdErrors.invalidDn();
      }
      if (old.contains(key)) continue;
      if (!d.entryExists(m)) throw AdErrors.noSuchObject(_bestMatch(d, m));
    }
  }

  static String _bestMatch(InMemoryDirectory d, String dn) {
    var p = DistinguishedName.parse(dn).parent;
    while (p != null && !p.isEmpty) {
      var e = d.getEntryRef(p.toString());
      if (e != null) return e.dn;
      p = p.parent;
    }
    return '';
  }

  static final _forbiddenSam = RegExp(r'["/\\\[\]:;|=,+*?<>@\x00-\x1f]');

  void _checkLimits(LdapEntry e, {Set<String>? only}) {
    for (var a in e.attributes) {
      var lower = a.name.toLowerCase();
      if (only != null && !only.contains(lower)) continue;
      var info = ActiveDirectorySchemaInfo.attribute(a.name);
      if (info == null || (info.rangeUpper == null && info.rangeLower == null)) continue;
      // lengths of strings and octet strings, values of integers
      var syntax = info.attributeSyntax;
      if (!info.isString && syntax != '2.5.5.10' && syntax != '2.5.5.9') continue;
      for (var v in a.values) {
        var size = info.isString ? utf8.decode(v, allowMalformed: true).length : v.length;
        if (syntax == '2.5.5.9') size = int.tryParse(utf8.decode(v, allowMalformed: true)) ?? 0;
        if ((info.rangeUpper != null && size > info.rangeUpper!) ||
            (info.rangeLower != null && size < info.rangeLower!)) {
          throw AdErrors.range(info.ldapDisplayName, info.attributeId);
        }
      }
    }
    var rdnValue = e.parsedDn.isEmpty ? null : e.parsedDn.rdn.components.first.value;
    if (rdnValue != null && rdnValue.length > 64 && (only == null || only.contains('cn') || only.contains('ou'))) {
      throw AdErrors.range('cn', '2.5.4.3');
    }
    var sam = e.getString('sAMAccountName');
    if (sam != null && (only == null || only.contains('samaccountname'))) {
      var max = e.hasObjectClass('computer') ? 16 : (e.hasObjectClass('user') ? 20 : 256);
      if (sam.length > max ||
          _forbiddenSam.hasMatch(sam) ||
          sam.trim().isEmpty ||
          RegExp(r'^[. ]+$').hasMatch(sam) ||
          sam.endsWith('.')) {
        throw AdErrors.invalidAccountName();
      }
    }
  }

  void _checkUnique(InMemoryDirectory d, LdapEntry e) {
    var key = e.parsedDn.normalized;
    var sam = e.getString('sAMAccountName');
    if (sam != null) {
      var other = ad._findBy('sAMAccountName', sam);
      if (other != null && other.parsedDn.normalized != key) throw AdErrors.accountExists();
    }
    var upn = e.getString('userPrincipalName');
    if (upn != null) {
      var other = ad._findBy('userPrincipalName', upn);
      if (other != null && other.parsedDn.normalized != key) {
        throw AdErrors.notUnique('userPrincipalName', '1.2.840.113556.1.4.656');
      }
    }
  }
}

/// The server side rules of the [ActiveDirectoryEmulator] (see there).
class ActiveDirectoryInterceptor extends LdapServerInterceptor {
  final ActiveDirectoryEmulator ad;
  ActiveDirectoryInterceptor(this.ad);

  InMemoryDirectory get _d => ad.directory;

  static const _secretAttributes = {
    'unicodepwd', 'ntpwdhistory', 'dbcspwd', 'lmpwdhistory', 'supplementalcredentials', //
  };

  bool _isAdmin(LdapOperation op) => ad.isAdministrator(op.context.bindDn);

  void _requireAdmin(LdapOperation op) {
    if (ad.enforceAccessControl && !_isAdmin(op)) throw AdErrors.accessDenied();
  }

  // ---------------------------------------------------------------- bind

  @override
  void processBindRequest(BindOperation op) {
    if (op.saslMechanism != null || op.dn.isEmpty) return;
    var server = op.context.server;
    if (server.additionalBindCredentials.keys.any((k) => DistinguishedName.equal(k, op.dn))) return;
    if (op.password.isEmpty) {
      // unauthenticated bind: anonymous, as on a domain controller
      op.dn = '';
      op.respond(LdapOperationResult.success());
      return;
    }
    var account = ad.findAccount(ad.resolveDn(op.dn));
    if (account == null) throw AdErrors.bind(ad.unknownUserBindData);
    op.dn = account.dn;
    var password = op.passwordString;
    if (ad.isLockedOut(account)) throw AdErrors.bind(BindData.accountLocked);
    if (!ad.checkPassword(account, password)) {
      _badPassword(account);
      throw AdErrors.bind(BindData.invalidCredentials);
    }
    var uac = ActiveDirectoryEmulator._int(account, 'userAccountControl');
    var now = ad.fileTimeNow();
    if (uac & UserAccountControl.ACCOUNTDISABLE != 0) throw AdErrors.bind(BindData.accountDisabled);
    var expires = ActiveDirectoryEmulator._int(account, 'accountExpires');
    if (expires != 0 && expires != FileTime.never && expires < now) throw AdErrors.bind(BindData.accountExpired);
    if (!_logonHoursAllow(account.getBytes('logonHours'))) throw AdErrors.bind(BindData.invalidLogonHours);
    var workstations = account.getString('userWorkstations');
    if (workstations != null &&
        workstations.trim().isNotEmpty &&
        !workstations.split(',').any((w) => w.trim().toLowerCase() == ad.workstationName.toLowerCase())) {
      throw AdErrors.bind(BindData.invalidWorkstation);
    }
    if (ActiveDirectoryEmulator._int(account, 'pwdLastSet') == 0) throw AdErrors.bind(BindData.mustChangePassword);
    if (ad.isPasswordExpired(account)) throw AdErrors.bind(BindData.passwordExpired);
    _d.modify(account.dn, [
      Modification.replace('badPwdCount', ['0']),
      Modification.replace('lastLogon', ['$now']),
      Modification.replace('lastLogonTimestamp', ['$now']),
      Modification.replace('logonCount', ['${ActiveDirectoryEmulator._int(account, 'logonCount') + 1}']),
    ]);
    op.respond(LdapOperationResult.success());
  }

  bool _logonHoursAllow(Uint8List? hours) {
    if (hours == null || hours.length < 21) return true;
    var t = ad.clock().toUtc();
    var bit = (t.weekday % 7) * 24 + t.hour;
    return hours[bit >> 3] & (1 << (bit & 7)) != 0;
  }

  void _badPassword(LdapEntry account) {
    var policy = ad.passwordPolicy;
    var now = ad.fileTimeNow();
    var count = ActiveDirectoryEmulator._int(account, 'badPwdCount');
    var last = ActiveDirectoryEmulator._int(account, 'badPasswordTime');
    if (last > 0 && last + policy.lockoutObservationWindow.inMicroseconds * 10 < now) count = 0;
    count++;
    var mods = [
      Modification.replace('badPwdCount', ['$count']),
      Modification.replace('badPasswordTime', ['$now']),
    ];
    if (policy.lockoutThreshold > 0 && count >= policy.lockoutThreshold) {
      mods.add(Modification.replace('lockoutTime', ['$now']));
    }
    _d.modify(account.dn, mods);
  }

  @override
  void processBindResult(BindOperation op, LdapOperationResult result) => _translate(result);

  // ---------------------------------------------------------------- search

  @override
  void processSearchRequest(SearchOperation op) {
    op.baseDn = ad.resolveDn(op.baseDn);
    op.filter = _rewrite(op.filter);
    // hide tombstones unless the Show Deleted control (or Show Recycled) is
    // present, as a domain controller does
    var showDeleted = op.requestControls.any((c) =>
        c.oid == ActiveDirectoryEmulator.showDeletedControl || c.oid == ActiveDirectoryEmulator.showRecycledControl);
    if (!showDeleted) {
      op.filter = Filter.and([op.filter, Filter.not(Filter.equals('isDeleted', ASN1OctetString('TRUE')))]);
    }
  }

  Filter _rewrite(Filter f) {
    switch (f.filterType) {
      case Filter.TYPE_AND:
        return Filter.and(f.subFilters.map(_rewrite).toList());
      case Filter.TYPE_OR:
        return Filter.or(f.subFilters.map(_rewrite).toList());
      case Filter.TYPE_NOT:
        return Filter.not(_rewrite(f.subFilters.first));
      case Filter.TYPE_EQUALITY:
        var attr = f.attributeName!.toLowerCase();
        var value = utf8.decode(_assertion(f), allowMalformed: true);
        if (attr == 'objectcategory' && !value.contains('=')) {
          var dn = ad.objectCategoryOf(value);
          if (dn != null) return Filter.equals(f.attributeName!, ASN1OctetString(dn));
        }
        if (attr == 'objectsid' && value.toUpperCase().startsWith('S-1-')) {
          try {
            return Filter.equals(f.attributeName!, ASN1OctetString(Sid.parse(value).bytes));
          } on FormatException {
            return f;
          }
        }
        if (attr == 'anr') return _anr(value);
        return f;
    }
    return f;
  }

  static List<int> _assertion(Filter f) {
    var v = f.assertionValue;
    if (v is ASN1OctetString) return v.octets;
    if (v is List<int>) return v;
    return utf8.encode('$v');
  }

  // Ambiguous Name Resolution ([MS-ADTS] 3.1.1.3.1.3.3)
  Filter _anr(String value) {
    var v = value.trim();
    var exact = v.startsWith('=');
    if (exact) v = v.substring(1);
    Filter sub(String attr, String s) =>
        exact ? Filter.equals(attr, ASN1OctetString(s)) : SubstringFilter.rfc224(attr, initial: s);
    var attrs = [
      'displayName',
      'givenName',
      'sn',
      'sAMAccountName',
      'name',
      'mail',
      'physicalDeliveryOfficeName',
      'proxyAddresses'
    ];
    var parts = <Filter>[for (var a in attrs) sub(a, v)];
    var words = v.split(RegExp(r'\s+'));
    if (words.length == 2) {
      parts.add(Filter.and([sub('givenName', words[0]), sub('sn', words[1])]));
      parts.add(Filter.and([sub('givenName', words[1]), sub('sn', words[0])]));
    }
    return Filter.or(parts);
  }

  @override
  LdapEntry? processSearchEntry(SearchOperation op, LdapEntry entry) {
    for (var s in _secretAttributes) {
      entry.removeAttribute(s);
    }
    if (entry.dn.isEmpty) {
      entry.setAttribute('currentTime', ad.whenNow());
      entry.setAttribute('highestCommittedUSN', '${ad.highestCommittedUsn}');
      return entry;
    }
    var requested = op.attributes.map((a) => a.toLowerCase()).toList();
    if (op.scope == SearchScope.BASE_LEVEL && requested.any((a) => a == 'tokengroups')) {
      var sids = ad.tokenGroups(entry.dn);
      if (sids.isNotEmpty) entry.setAttribute('tokenGroups', sids.map((s) => s.bytes).toList());
    }
    _ranges(op, entry);
    return entry;
  }

  // Range retrieval: attr;range=low-high
  void _ranges(SearchOperation op, LdapEntry entry) {
    var ranges = <String, (int, int?)>{};
    for (var a in op.attributes) {
      var m = RegExp(r'^([^;]+);range=(\d+)-(\d+|\*)$', caseSensitive: false).firstMatch(a);
      if (m != null) {
        ranges[m.group(1)!.toLowerCase()] = (int.parse(m.group(2)!), m.group(3) == '*' ? null : int.parse(m.group(3)!));
      }
    }
    for (var a in entry.attributes.toList()) {
      var lower = a.name.toLowerCase();
      var r = ranges[lower];
      if (r == null && a.values.length <= ad.maxValRange) continue;
      var (low, high) = r ?? (0, null);
      var n = a.values.length;
      var last = high == null ? n - 1 : min(high, n - 1);
      last = min(last, low + ad.maxValRange - 1);
      var values = low >= n ? <Uint8List>[] : a.values.sublist(low, last + 1);
      var end = last >= n - 1 ? '*' : '$last';
      entry.removeAttribute(a.name);
      entry.putAttribute(LdapAttribute('${a.name};range=$low-$end', values));
    }
  }

  @override
  void processSearchResult(SearchOperation op, LdapOperationResult result) => _translate(result);

  // ---------------------------------------------------------------- add

  @override
  void processAddRequest(AddOperation op) {
    op.entry.dn = ad.resolveDn(op.entry.dn);
    if (ad.enforceAccessControl && !_isAdmin(op)) {
      var parentDn = DistinguishedName.parse(op.entry.dn).parent?.toString();
      var parent = parentDn == null ? null : _d.getEntryRef(parentDn);
      if (ad.enforceSecurityDescriptors && parent != null) {
        var className = _d.schema?.structuralClass(op.entry.getStrings('objectClass'))?.name;
        _checkSd(op, parent, AccessMask.createChild, objectType: className == null ? null : ad.access.classGuid(className));
        // the creator owns the new object
        var creator = _d.getEntryRef(op.context.bindDn)?.getBytes('objectSid');
        if (creator != null && !op.entry.hasAttribute('nTSecurityDescriptor') && className != null) {
          op.entry.setAttribute(
              'nTSecurityDescriptor', ad.defaultSecurityDescriptorFor(className, owner: Sid.fromBytes(creator)));
        }
      } else {
        throw AdErrors.accessDenied();
      }
    }
    var pwd = op.entry.get('unicodePwd') ?? (ad.userPasswordIsPassword ? op.entry.get('userPassword') : null);
    if (pwd != null) {
      _requireSecure(op);
      var isUnicode = pwd.name.toLowerCase() == 'unicodepwd';
      var clear = isUnicode ? AdPassword.decodeUnicodePwd(pwd.values.single) : utf8.decode(pwd.values.single);
      if (clear == null) throw AdErrors.passwordRestriction();
      var reason = ad.passwordPolicy.check(clear,
          samAccountName: op.entry.getString('sAMAccountName'), displayName: op.entry.getString('displayName'));
      if (reason != null) throw AdErrors.passwordRestriction();
      op.entry.removeAttribute(pwd.name);
      op.entry.setAttribute('unicodePwd', AdPassword.ntHash(clear));
    }
    var pls = op.entry.getString('pwdLastSet');
    if (pls != null && pls.trim() != '0' && pls.trim() != '-1') throw AdErrors.unwilling(0x57);
    _checkMemberValues(op.entry.getStrings('member'));
  }

  void _checkMemberValues(List<String> members) {
    for (var m in members) {
      if (!_d.entryExists(m)) throw AdErrors.noSuchObject(_AdPlugin._bestMatch(_d, m));
    }
  }

  void _requireSecure(LdapOperation op) {
    if (ad.requireSecurePasswordWrite && !op.context.isSecure) throw AdErrors.willNotPerform();
  }

  @override
  void processAddResult(AddOperation op, LdapOperationResult result) => _translate(result);

  // ---------------------------------------------------------------- modify

  @override
  void processModifyRequest(ModifyOperation op) {
    op.dn = ad.resolveDn(op.dn);
    var target = _d.getEntryRef(op.dn);
    if (target == null) throw AdErrors.noSuchObject(_AdPlugin._bestMatch(_d, op.dn));
    var admin = _isAdmin(op);
    var self = op.context.isAuthenticated && DistinguishedName.equal(op.context.bindDn, target.dn);
    // restore: a modify with the Show Deleted control that clears isDeleted
    var showDeleted = op.requestControls.any((c) =>
        c.oid == ActiveDirectoryEmulator.showDeletedControl || c.oid == ActiveDirectoryEmulator.showRecycledControl);
    if (showDeleted && target.getString('isDeleted')?.toUpperCase() == 'TRUE') {
      _requireAdmin(op);
      var clearsDeleted = op.modifications.any(
          (m) => m.attributeName.toLowerCase() == 'isdeleted' && m.operation == Modification.DELETE);
      if (clearsDeleted) {
        String? newDn;
        for (var m in op.modifications) {
          if (m.attributeName.toLowerCase() == 'distinguishedname' && m.values.isNotEmpty) {
            newDn = utf8.decode(ldapValueBytes(m.values.first as Object), allowMalformed: true);
          }
        }
        var parent = newDn == null ? null : DistinguishedName.parse(newDn).parent?.toString();
        var rdn = newDn == null ? null : DistinguishedName.parse(newDn).rdn.components.first.value;
        ad.restoreDeletedObject(target.dn, newParent: parent, newRdn: rdn);
        op.respond(LdapOperationResult.success());
        return;
      }
    }
    bool isPassword(Modification m) {
      var n = m.attributeName.toLowerCase();
      return n == 'unicodepwd' || (ad.userPasswordIsPassword && n == 'userpassword');
    }

    var passwordMods = op.modifications.where(isPassword).toList();
    var others = op.modifications.where((m) => !isPassword(m)).toList();
    if (ad.enforceAccessControl && !admin) {
      var selfAllowed = self && others.every((m) => ad.selfWritableAttributes.contains(m.attributeName.toLowerCase()));
      if (!selfAllowed) {
        if (ad.enforceSecurityDescriptors) {
          // writes allowed by the DACL (per attribute / property set)
          for (var m in others) {
            _checkSd(op, target, AccessMask.writeProp,
                objectType: ad.access.attributeGuid(m.attributeName),
                propertySets: _propertySets(m.attributeName));
          }
          // password changes need the change-password extended right
          if (passwordMods.isNotEmpty) {
            _checkSd(op, target, AccessMask.controlAccess, objectType: AdExtendedRights.changePassword);
          }
        } else {
          throw AdErrors.accessDenied();
        }
      }
    }
    var out = <Modification>[...others];
    if (passwordMods.isNotEmpty) {
      _requireSecure(op);
      out.addAll(_passwordModifications(op, target, passwordMods, admin));
    }
    for (var m in others) {
      var n = m.attributeName.toLowerCase();
      var values = m.values.map((v) => utf8.decode(ldapValueBytes(v as Object), allowMalformed: true).trim()).toList();
      if (n == 'pwdlastset' && m.operation != Modification.DELETE && values.any((v) => v != '0' && v != '-1')) {
        throw AdErrors.unwilling(0x57);
      }
      if (n == 'lockouttime' && values.any((v) => v != '0')) throw AdErrors.unwilling(0x57);
      if (n == 'member') _checkMembership(target, m);
    }
    op.modifications = out;
  }

  List<Uint8List>? _propertySets(String attribute) {
    var g = ad.access.attributePropertySet(attribute);
    return g == null ? null : [g];
  }

  void _checkMembership(LdapEntry group, Modification m) {
    var current = group.getStrings('member').map(DistinguishedName.normalize).toSet();
    var values = m.values.map((v) => utf8.decode(ldapValueBytes(v as Object), allowMalformed: true)).toList();
    for (var v in values) {
      String key;
      try {
        key = DistinguishedName.normalize(v);
      } on InvalidDnException {
        throw AdErrors.invalidDn();
      }
      if (m.operation == Modification.ADD) {
        if (current.contains(key)) throw AdErrors.alreadyMember();
        if (!_d.entryExists(v)) throw AdErrors.noSuchObject(_AdPlugin._bestMatch(_d, v));
      } else if (m.operation == Modification.DELETE && !current.contains(key)) {
        throw AdErrors.notMember();
      }
    }
  }

  List<Modification> _passwordModifications(ModifyOperation op, LdapEntry target, List<Modification> mods, bool admin) {
    String decode(Modification m) {
      if (m.values.length != 1) throw AdErrors.passwordRestriction();
      var bytes = ldapValueBytes(m.values.single as Object);
      var s = m.attributeName.toLowerCase() == 'unicodepwd' ? AdPassword.decodeUnicodePwd(bytes) : utf8.decode(bytes);
      if (s == null) throw AdErrors.passwordRestriction();
      return s;
    }

    var policy = ad.passwordPolicy;
    var now = ad.fileTimeNow();
    String newPassword;
    bool enforceHistory;
    if (mods.length == 1 && mods.single.operation == Modification.REPLACE) {
      // administrative reset
      if (!admin) throw AdErrors.accessDenied();
      newPassword = decode(mods.single);
      var hints = op.requestControls.whereType<PolicyHintsControl>().where((c) => c.flags != 0);
      enforceHistory = hints.isNotEmpty;
      if (enforceHistory) _checkMinAge(target, policy, now);
    } else if (mods.length == 2 && mods[0].operation == Modification.DELETE && mods[1].operation == Modification.ADD) {
      // password change by someone who knows the old password
      var uac = ActiveDirectoryEmulator._int(target, 'userAccountControl');
      if (uac & UserAccountControl.PASSWD_CANT_CHANGE != 0 && !admin) throw AdErrors.accessDenied();
      var old = decode(mods[0]);
      if (!ad.checkPassword(target, old)) throw AdErrors.wrongPassword();
      newPassword = decode(mods[1]);
      enforceHistory = true;
      _checkMinAge(target, policy, now);
    } else {
      throw AdErrors.willNotPerform();
    }
    var reason = policy.check(newPassword,
        samAccountName: target.getString('sAMAccountName'), displayName: target.getString('displayName'));
    if (reason != null) throw AdErrors.passwordRestriction();
    var hash = AdPassword.ntHash(newPassword);
    if (enforceHistory && policy.historyLength > 0) {
      var history = target.getBytes('ntPwdHistory') ?? Uint8List(0);
      for (var i = 0; i + 16 <= history.length && i < 16 * policy.historyLength; i += 16) {
        if (ldapBytesEqual(history.sublist(i, i + 16), hash)) throw AdErrors.passwordRestriction();
      }
      var current = target.getBytes('unicodePwd');
      if (current != null && ldapBytesEqual(current, hash)) throw AdErrors.passwordRestriction();
    }
    var setsPwdLastSet = op.modifications.any((m) => m.attributeName.toLowerCase() == 'pwdlastset');
    return [
      Modification.replace('unicodePwd', [hash]),
      if (!setsPwdLastSet) Modification.replace('pwdLastSet', ['$now']),
    ];
  }

  void _checkMinAge(LdapEntry target, ActiveDirectoryPasswordPolicy policy, int now) {
    var last = ActiveDirectoryEmulator._int(target, 'pwdLastSet');
    if (last > 0 && policy.minAge > Duration.zero && last + policy.minAge.inMicroseconds * 10 > now) {
      throw AdErrors.passwordRestriction();
    }
  }

  @override
  void processModifyResult(ModifyOperation op, LdapOperationResult result) => _translate(result);

  // ---------------------------------------------------------------- others

  @override
  void processDeleteRequest(DeleteOperation op) {
    _requireAdmin(op);
    op.dn = ad.resolveDn(op.dn);
    var target = _d.getEntryRef(op.dn);
    if (target == null) throw AdErrors.noSuchObject(_AdPlugin._bestMatch(_d, op.dn));
    if (ad.enforceSecurityDescriptors && !_isAdmin(op)) {
      _checkSd(op, target, AccessMask.delete);
    }
    var treeDelete = op.requestControls.any((c) => c.oid == LdapServer.treeDeleteOid);
    var deleted = target.getString('isDeleted')?.toUpperCase() == 'TRUE';
    // soft-delete leaf objects of the domain partition into Deleted Objects;
    // a tree delete, a recycle of a tombstone or non-domain partitions use a
    // hard delete
    var inDomain = target.parsedDn.isDescendantOf(DistinguishedName.parse(ad.domainDn));
    var isContainerCritical = target.getString('isCriticalSystemObject') == 'TRUE';
    if (!treeDelete && !deleted && inDomain && !isContainerCritical && _d.childCount(target.dn) == 0) {
      ad.tombstone(target.dn);
      op.respond(LdapOperationResult.success());
    }
  }

  // nTSecurityDescriptor check for the current operation
  void _checkSd(LdapOperation op, LdapEntry target, int rights, {Uint8List? objectType, List<Uint8List>? propertySets}) {
    var token = ad.buildToken(op.context.bindDn, targetDn: target.dn);
    if (!ad.access.isGranted(token, target, rights, objectType: objectType, propertySets: propertySets)) {
      throw AdErrors.accessDenied();
    }
  }

  @override
  void processDeleteResult(DeleteOperation op, LdapOperationResult result) => _translate(result);

  @override
  void processModifyDnRequest(ModifyDnOperation op) {
    _requireAdmin(op);
    op.dn = ad.resolveDn(op.dn);
    if (op.newSuperior != null) op.newSuperior = ad.resolveDn(op.newSuperior!);
  }

  @override
  void processModifyDnResult(ModifyDnOperation op, LdapOperationResult result) => _translate(result);

  @override
  void processCompareRequest(CompareOperation op) {
    op.dn = ad.resolveDn(op.dn);
    if (_secretAttributes.contains(op.attribute.toLowerCase())) throw AdErrors.accessDenied();
  }

  @override
  void processCompareResult(CompareOperation op, LdapOperationResult result) => _translate(result);

  @override
  void processExtendedRequest(ExtendedOperation op) {
    if (op.requestName == LdapServer.whoAmIOid) {
      var bound = op.context.bindDn;
      var sam = bound.isEmpty ? null : _d.getEntryRef(bound)?.getString('sAMAccountName');
      var authz = bound.isEmpty ? '' : (sam == null ? 'dn:$bound' : 'u:${ad.netbiosName}\\$sam');
      op.respond(LdapOperationResult(ResultCode.OK, responseValue: utf8.encode(authz)));
    }
  }

  // rewrites generic failures in the Active Directory format
  void _translate(LdapOperationResult result) {
    if (result.isSuccess ||
        result.resultCode == ResultCode.COMPARE_TRUE ||
        result.resultCode == ResultCode.COMPARE_FALSE ||
        result.resultCode == ResultCode.SIZE_LIMIT_EXCEEDED ||
        RegExp(r'^[0-9A-F]{8}:').hasMatch(result.diagnosticMessage)) {
      return;
    }
    var t = AdErrors.translate(LdapServerException(result.resultCode, result.diagnosticMessage, result.matchedDn));
    result.diagnosticMessage = t.message;
    if (result.resultCode == ResultCode.NO_SUCH_OBJECT) result.matchedDn = t.matchedDn;
  }
}
