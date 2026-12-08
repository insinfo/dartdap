import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../control/control.dart';
import '../core/filter.dart';
import '../core/ldap_result.dart';
import '../core/modification.dart';
import 'in_memory_directory.dart';
import 'ldap_entry.dart';
import 'ldap_server.dart';
import 'server_exception.dart';

/// The LDAP operations handled by [LdapServer].
enum LdapOperationType { bind, search, add, modify, delete, modifyDn, compare, extended }

/// Information about a client connection, available to interceptors.
class LdapClientContext {
  /// Unique id of the connection within the server.
  final int connectionId;

  /// True if the connection uses TLS: an LDAPS listener or a completed
  /// StartTLS ([startedTls]).
  bool get isSecure => _isSecure;
  bool _isSecure;

  /// True if TLS was started with the StartTLS extended operation.
  bool get startedTls => _startedTls;
  bool _startedTls = false;

  /// The client certificate of a TLS connection, when the server asked for
  /// one ([LdapServer.requestClientCertificate]) and the client sent it.
  X509Certificate? get peerCertificate => _peerCertificate;
  X509Certificate? _peerCertificate;

  final InternetAddress remoteAddress;
  final int remotePort;

  /// The local (listener) port the client connected to.
  final int localPort;

  /// The server.
  final LdapServer server;

  /// Free storage for interceptors (per connection).
  final Map<String, Object?> attachments = {};

  String _bindDn = '';

  LdapClientContext(
      this.connectionId, bool isSecure, this.remoteAddress, this.remotePort, this.localPort, this.server)
      : _isSecure = isSecure;

  /// The DN of the last successful bind ('' = anonymous).
  String get bindDn => _bindDn;

  bool get isAuthenticated => _bindDn.isNotEmpty;

  /// The directory of the server.
  InMemoryDirectory get directory => server.directory;

  @override
  String toString() =>
      'LdapClientContext(#$connectionId ${remoteAddress.address}:$remotePort, secure=$isSecure, bindDn=$_bindDn)';
}

String _base(String attribute) {
  var i = attribute.indexOf(';');
  return (i < 0 ? attribute : attribute.substring(0, i)).toLowerCase();
}

/// Sets the bind DN of a context (used by the server).
void setContextBindDn(LdapClientContext c, String dn) => c._bindDn = dn;

/// Marks a context as secure (used by the server after LDAPS / StartTLS).
void setContextSecure(LdapClientContext c, {required bool startedTls, X509Certificate? peerCertificate}) {
  c._isSecure = true;
  c._startedTls = startedTls;
  c._peerCertificate = peerCertificate;
}

/// The result of an operation (an LDAPResult). All fields are mutable so
/// that result interceptors can change them.
class LdapOperationResult {
  int resultCode;
  String matchedDn;
  String diagnosticMessage;
  List<String> referrals;

  /// Extended response name (extended operations only).
  String? responseName;

  /// Extended response value (extended operations only).
  Uint8List? responseValue;

  /// serverSaslCreds of a bind response (SASL / NTLM binds only).
  Uint8List? serverSaslCredentials;

  LdapOperationResult(this.resultCode,
      {this.matchedDn = '',
      this.diagnosticMessage = '',
      this.referrals = const [],
      this.responseName,
      this.responseValue});

  factory LdapOperationResult.success([String message = '']) =>
      LdapOperationResult(ResultCode.OK, diagnosticMessage: message);

  factory LdapOperationResult.fromException(LdapServerException e) => LdapOperationResult(e.resultCode,
      matchedDn: e.matchedDn, diagnosticMessage: e.message, referrals: e.referrals);

  bool get isSuccess => resultCode == ResultCode.OK;

  @override
  String toString() => 'LdapOperationResult($resultCode, "$diagnosticMessage")';
}

/// Base class of the requests seen by [LdapServerInterceptor]s.
///
/// Request interceptors may change the public fields, refuse the operation
/// by throwing an [LdapServerException] (or calling [reject]), or answer it
/// themselves with [respond] (the default processing is then skipped).
abstract class LdapOperation {
  final LdapClientContext context;
  final int messageId;

  /// The request controls (may be changed by interceptors).
  List<Control> requestControls;

  /// Controls to send with the response.
  final List<Control> responseControls = [];

  LdapOperationResult? _response;

  /// When the server started processing the request (search time limits
  /// count from here).
  final DateTime startTime = DateTime.now();

  LdapOperation(this.context, this.messageId, this.requestControls);

  LdapOperationType get type;

  /// The result set with [respond], if any.
  LdapOperationResult? get response => _response;

  /// Answers the request without the default processing.
  void respond(LdapOperationResult result) => _response = result;

  /// Refuses the request with [resultCode] and [message].
  Never reject(int resultCode, String message, {String matchedDn = ''}) =>
      throw LdapServerException(resultCode, message, matchedDn);

  /// The first request control with [oid], or null.
  Control? control(String oid) {
    for (var c in requestControls) {
      if (c.oid == oid) return c;
    }
    return null;
  }

  /// The directory of the server.
  InMemoryDirectory get directory => context.directory;
}

/// A simple (or SASL) bind request.
class BindOperation extends LdapOperation {
  /// The bind DN as sent by the client (may be rewritten, e.g. from
  /// `user@domain` to the entry DN).
  String dn;

  /// The simple bind password.
  Uint8List password;

  /// The SASL mechanism, or null for a simple bind. NTLM binds use
  /// `GSS-SPNEGO` (SASL) or `SICILY` (Microsoft's Sicily bind).
  final String? saslMechanism;
  final Uint8List? saslCredentials;

  BindOperation(super.context, super.messageId, super.requestControls, this.dn, this.password,
      {this.saslMechanism, this.saslCredentials});

  @override
  LdapOperationType get type => LdapOperationType.bind;

  /// The password decoded as UTF-8.
  String get passwordString => utf8.decode(password, allowMalformed: true);
}

/// A search request.
class SearchOperation extends LdapOperation {
  String baseDn;
  int scope;
  int derefAliases;
  int sizeLimit;
  int timeLimit;
  bool typesOnly;
  Filter filter;
  List<String> attributes;

  List<LdapEntry>? _responseEntries;

  SearchOperation(super.context, super.messageId, super.requestControls, this.baseDn, this.scope,
      this.derefAliases, this.sizeLimit, this.timeLimit, this.typesOnly, this.filter, this.attributes);

  @override
  LdapOperationType get type => LdapOperationType.search;

  /// Answers the search with [entries] (they still go through
  /// [LdapServerInterceptor.processSearchEntry]) and [result].
  void respondWithEntries(List<LdapEntry> entries, [LdapOperationResult? result]) {
    _responseEntries = entries;
    respond(result ?? LdapOperationResult.success());
  }

  /// Entries given to [respondWithEntries].
  List<LdapEntry>? get responseEntries => _responseEntries;
}

/// An add request.
class AddOperation extends LdapOperation {
  LdapEntry entry;

  /// Lower case names of the attributes sent by the client (attributes
  /// added later by interceptors are not in it). The server refuses client
  /// values of NO-USER-MODIFICATION attributes of an enforced schema.
  final Set<String> clientAttributeNames;

  AddOperation(super.context, super.messageId, super.requestControls, this.entry)
      : clientAttributeNames = entry.attributeNames.map((n) => _base(n)).toSet();

  @override
  LdapOperationType get type => LdapOperationType.add;
}

/// A modify request. Modification values are `Uint8List`.
class ModifyOperation extends LdapOperation {
  String dn;
  List<Modification> modifications;

  /// Lower case names of the attributes modified by the client (see
  /// [AddOperation.clientAttributeNames]).
  final Set<String> clientAttributeNames;

  ModifyOperation(super.context, super.messageId, super.requestControls, this.dn, this.modifications)
      : clientAttributeNames = modifications.map((m) => _base(m.attributeName)).toSet();

  @override
  LdapOperationType get type => LdapOperationType.modify;
}

/// A delete request.
class DeleteOperation extends LdapOperation {
  String dn;
  DeleteOperation(super.context, super.messageId, super.requestControls, this.dn);

  @override
  LdapOperationType get type => LdapOperationType.delete;
}

/// A modify DN request.
class ModifyDnOperation extends LdapOperation {
  String dn;
  String newRdn;
  bool deleteOldRdn;
  String? newSuperior;
  ModifyDnOperation(
      super.context, super.messageId, super.requestControls, this.dn, this.newRdn, this.deleteOldRdn, this.newSuperior);

  @override
  LdapOperationType get type => LdapOperationType.modifyDn;
}

/// A compare request.
class CompareOperation extends LdapOperation {
  String dn;
  String attribute;
  Uint8List value;
  CompareOperation(super.context, super.messageId, super.requestControls, this.dn, this.attribute, this.value);

  @override
  LdapOperationType get type => LdapOperationType.compare;

  String get valueString => utf8.decode(value, allowMalformed: true);
}

/// An extended request. To implement an extended operation, answer it in
/// [LdapServerInterceptor.processExtendedRequest] with [respond], setting
/// [LdapOperationResult.responseName] / [LdapOperationResult.responseValue].
class ExtendedOperation extends LdapOperation {
  String requestName;
  Uint8List? requestValue;
  ExtendedOperation(super.context, super.messageId, super.requestControls, this.requestName, this.requestValue);

  @override
  LdapOperationType get type => LdapOperationType.extended;
}

/// Hooks called by [LdapServer] around each operation, in the style of the
/// UnboundID `InMemoryOperationInterceptor`. Override what you need.
///
/// * `process*Request` runs before the operation: change the request, throw
///   [LdapServerException] (or call [LdapOperation.reject]) to refuse it with
///   any result code / diagnostic message, or call [LdapOperation.respond] to
///   answer it yourself.
/// * `process*Result` runs after the operation (also when it failed or was
///   refused): change the result fields or add response controls. Throwing
///   an [LdapServerException] replaces the result.
/// * [processSearchEntry] runs for each entry to be returned: return it
///   (possibly changed) or null to drop it.
///
/// [LdapOperation.context] tells whether the connection is TLS and which DN
/// is bound. Interceptors run in list order.
abstract class LdapServerInterceptor {
  const LdapServerInterceptor();

  FutureOr<void> processBindRequest(BindOperation op) {}
  FutureOr<void> processBindResult(BindOperation op, LdapOperationResult result) {}

  FutureOr<void> processSearchRequest(SearchOperation op) {}
  FutureOr<LdapEntry?> processSearchEntry(SearchOperation op, LdapEntry entry) => entry;
  FutureOr<void> processSearchResult(SearchOperation op, LdapOperationResult result) {}

  FutureOr<void> processAddRequest(AddOperation op) {}
  FutureOr<void> processAddResult(AddOperation op, LdapOperationResult result) {}

  FutureOr<void> processModifyRequest(ModifyOperation op) {}
  FutureOr<void> processModifyResult(ModifyOperation op, LdapOperationResult result) {}

  FutureOr<void> processDeleteRequest(DeleteOperation op) {}
  FutureOr<void> processDeleteResult(DeleteOperation op, LdapOperationResult result) {}

  FutureOr<void> processModifyDnRequest(ModifyDnOperation op) {}
  FutureOr<void> processModifyDnResult(ModifyDnOperation op, LdapOperationResult result) {}

  FutureOr<void> processCompareRequest(CompareOperation op) {}
  FutureOr<void> processCompareResult(CompareOperation op, LdapOperationResult result) {}

  FutureOr<void> processExtendedRequest(ExtendedOperation op) {}
  FutureOr<void> processExtendedResult(ExtendedOperation op, LdapOperationResult result) {}
}
