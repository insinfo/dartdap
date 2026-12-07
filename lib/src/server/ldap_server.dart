import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:logging/logging.dart';

import '../control/control.dart';
import '../core/ldap_result.dart';
import '../core/modification.dart';
import 'ber.dart';
import 'distinguished_name.dart';
import 'in_memory_directory.dart';
import 'ldap_entry.dart';
import 'operations.dart';
import 'server_codec.dart';
import 'server_exception.dart';

final Logger _log = Logger('ldap.server');

/// A listening socket of an [LdapServer].
class LdapListener {
  final InternetAddress address;
  final int port;
  final bool isSecure;
  final Future<void> Function() _close;
  LdapListener._(this.address, this.port, this.isSecure, this._close);

  @override
  String toString() => '${isSecure ? 'ldaps' : 'ldap'}://${address.address}:$port';
}

/// An LDAP v3 server (RFC 4511) backed by an [InMemoryDirectory].
///
/// Intended for tests and development: it serves plain LDAP ([listen]) and
/// LDAPS ([listenSecure]) to many concurrent clients, supports bind (simple),
/// search (all filters, including extensible match, and the simple paged
/// results control), add, modify, delete, modify DN, compare, abandon,
/// unbind and the "Who am I?" extended operation. Behaviour can be adapted
/// with [interceptors] (see [LdapServerInterceptor]).
///
/// ```dart
/// var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com']);
/// directory.importLdif(ldifText);
/// var server = LdapServer(directory,
///     additionalBindCredentials: {'cn=admin,dc=example,dc=com': 'secret'});
/// var port = await server.listen(port: 10389);
/// ...
/// await server.close();
/// ```
class LdapServer {
  /// "Who am I?" extended operation (RFC 4532).
  static const whoAmIOid = '1.3.6.1.4.1.4203.1.11.3';

  final InMemoryDirectory directory;

  /// Interceptors, called in order. The list may be changed at any time.
  final List<LdapServerInterceptor> interceptors;

  /// Maximum number of entries returned by a search without the paged
  /// results control (0 = no limit). Beyond it the search ends with
  /// sizeLimitExceeded (4), like the Active Directory MaxPageSize.
  int maxSizeLimit;

  /// Maximum page size honoured with the paged results control (0 = no
  /// limit).
  int maxPageSize;

  /// Whether anonymous simple binds (empty DN and password) are accepted.
  bool allowAnonymousBind;

  /// Operations that require a successful bind. A base search of the root
  /// DSE is always allowed.
  final Set<LdapOperationType> authenticationRequired;

  /// Result code and message used when [authenticationRequired] refuses an
  /// operation.
  int authenticationRequiredResultCode;
  String authenticationRequiredMessage;

  /// Extra bind credentials (DN -> password) that do not need an entry, for
  /// example an administrator account.
  final Map<String, String> additionalBindCredentials;

  /// OIDs of the controls the server accepts when marked critical. Other
  /// critical controls make the operation fail with
  /// unavailableCriticalExtension (12) (interceptors run before this check
  /// and may handle / remove controls).
  final Set<String> supportedControls;

  final List<LdapListener> _listeners = [];
  final Set<_Connection> _connections = {};
  int _nextConnectionId = 1;
  final Random _random = Random.secure();

  LdapServer(
    this.directory, {
    List<LdapServerInterceptor>? interceptors,
    this.maxSizeLimit = 0,
    this.maxPageSize = 0,
    this.allowAnonymousBind = true,
    Set<LdapOperationType>? authenticationRequired,
    this.authenticationRequiredResultCode = ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
    this.authenticationRequiredMessage = 'Authentication is required for this operation',
    Map<String, String>? additionalBindCredentials,
    Set<String>? supportedControls,
  })  : interceptors = interceptors ?? [],
        authenticationRequired = authenticationRequired ?? {},
        additionalBindCredentials = additionalBindCredentials ?? {},
        supportedControls = supportedControls ?? {SimplePagedResultsControl.OID} {
    directory.rootDseAttributes.putIfAbsent('supportedControl', () => this.supportedControls.toList());
    directory.rootDseAttributes.putIfAbsent('supportedExtension', () => [whoAmIOid]);
  }

  /// The listeners currently open.
  List<LdapListener> get listeners => List.unmodifiable(_listeners);

  /// Port of the first plain LDAP listener, or null.
  int? get port => _listeners.where((l) => !l.isSecure).map((l) => l.port).firstOrNull;

  /// Port of the first LDAPS listener, or null.
  int? get securePort => _listeners.where((l) => l.isSecure).map((l) => l.port).firstOrNull;

  /// Number of open client connections.
  int get connectionCount => _connections.length;

  /// Starts a plain LDAP listener. [port] 0 picks a free port. Returns the
  /// port.
  Future<int> listen({Object address = '127.0.0.1', int port = 0}) async {
    var s = await ServerSocket.bind(address, port);
    s.listen((socket) => _accept(socket, false), onError: (Object e) => _log.fine('listener error: $e'));
    _listeners.add(LdapListener._(s.address, s.port, false, s.close));
    _log.info('Listening on ldap://${s.address.address}:${s.port}');
    return s.port;
  }

  /// Starts an LDAPS listener using [context] (see [SelfSignedCertificate]).
  /// [port] 0 picks a free port. Returns the port.
  Future<int> listenSecure(SecurityContext context, {Object address = '127.0.0.1', int port = 0}) async {
    var s = await SecureServerSocket.bind(address, port, context);
    s.listen((socket) => _accept(socket, true),
        onError: (Object e) => _log.fine('TLS listener error: $e'));
    _listeners.add(LdapListener._(s.address, s.port, true, s.close));
    _log.info('Listening on ldaps://${s.address.address}:${s.port}');
    return s.port;
  }

  /// Closes the listeners and all client connections.
  Future<void> close() async {
    for (var l in _listeners) {
      await l._close();
    }
    _listeners.clear();
    for (var c in _connections.toList()) {
      c.close();
    }
    _connections.clear();
  }

  void _accept(Socket socket, bool secure) {
    socket.setOption(SocketOption.tcpNoDelay, true);
    var context = LdapClientContext(
        _nextConnectionId++, secure, socket.remoteAddress, socket.remotePort, socket.port, this);
    var c = _Connection(this, socket, context);
    _connections.add(c);
    _log.fine('Connection $context');
    c.start();
  }

  Uint8List _newCookie() => Uint8List.fromList(List.generate(12, (_) => _random.nextInt(256)));
}

class _PagedState {
  final List<LdapEntry> remaining;
  _PagedState(this.remaining);
}

class _Connection {
  final LdapServer server;
  final Socket socket;
  final LdapClientContext context;
  var _pending = <int>[];
  Future<void> _queue = Future.value();
  final Set<int> _abandoned = {};
  final Map<String, _PagedState> _paged = {};
  bool _closed = false;

  _Connection(this.server, this.socket, this.context);

  InMemoryDirectory get directory => server.directory;

  void start() {
    socket.listen(_onData, onError: (Object e) => close(), onDone: close, cancelOnError: true);
  }

  void close() {
    if (_closed) return;
    _closed = true;
    server._connections.remove(this);
    _paged.clear();
    socket.destroy();
    _log.fine('Closed ${context.connectionId}');
  }

  void _send(Uint8List bytes) {
    if (_closed) return;
    try {
      socket.add(bytes);
    } on Object catch (e) {
      _log.fine('send failed: $e');
      close();
    }
  }

  void _disconnect(String reason) {
    _log.warning('Disconnecting ${context.connectionId}: $reason');
    var op = ASN1Sequence(tag: LdapServerCodec.extendedResponse);
    LdapServerCodec.addResult(op, ResultCode.PROTOCOL_ERROR, '', reason, const []);
    op.add(ASN1OctetString(LdapServerCodec.noticeOfDisconnectionOid, tag: 0x8A));
    _send(LdapServerCodec.message(0, op));
    close();
  }

  void _onData(Uint8List data) {
    _pending.addAll(data);
    while (!_closed) {
      int? len;
      try {
        len = BerElement.encodedLength(_pending);
      } on BerDecodingException catch (e) {
        _disconnect(e.message);
        return;
      }
      if (len == null || _pending.length < len) return;
      var bytes = Uint8List.fromList(_pending.sublist(0, len));
      _pending = _pending.sublist(len);

      int id;
      BerElement op;
      List<Control> controls;
      try {
        var parts = BerElement.decode(bytes).children;
        id = parts[0].asInt;
        op = parts[1];
        controls = parts.length > 2 && parts[2].tag == Control.CONTROLS_TAG
            ? LdapServerCodec.decodeControls(parts[2])
            : <Control>[];
      } on Object catch (e) {
        _disconnect('Malformed LDAP message: $e');
        return;
      }
      if (op.tag == LdapServerCodec.abandonRequest) {
        try {
          _abandoned.add(op.asInt);
        } on Object {
          // ignore malformed abandon
        }
        continue;
      }
      _queue = _queue.then((_) => _process(id, op, controls)).catchError((Object e, StackTrace st) {
        _log.severe('Error processing message $id', e, st);
        _disconnect('Internal error');
      });
    }
  }

  Future<void> _process(int id, BerElement op, List<Control> controls) async {
    if (_closed) return;
    if (_abandoned.remove(id)) return;
    try {
      switch (op.tag) {
        case LdapServerCodec.bindRequest:
          return await _bind(id, op, controls);
        case LdapServerCodec.unbindRequest:
          close();
          return;
        case LdapServerCodec.searchRequest:
          return await _search(id, op, controls);
        case LdapServerCodec.addRequest:
          return await _add(id, op, controls);
        case LdapServerCodec.modifyRequest:
          return await _modify(id, op, controls);
        case LdapServerCodec.deleteRequest:
          return await _delete(id, op, controls);
        case LdapServerCodec.modifyDnRequest:
          return await _modifyDn(id, op, controls);
        case LdapServerCodec.compareRequest:
          return await _compare(id, op, controls);
        case LdapServerCodec.extendedRequest:
          return await _extended(id, op, controls);
        default:
          _disconnect('Unsupported protocol operation 0x${op.tag.toRadixString(16)}');
      }
    } on BerDecodingException catch (e) {
      _disconnect('Malformed request: ${e.message}');
    } on RangeError catch (e) {
      _disconnect('Malformed request: $e');
    }
  }

  // ---------------------------------------------------------------------
  // generic operation flow

  Future<LdapOperationResult> _before<T extends LdapOperation>(
      T op,
      FutureOr<void> Function(LdapServerInterceptor i, T op) hook,
      FutureOr<LdapOperationResult> Function(T op) execute) async {
    try {
      for (var i in List.of(server.interceptors)) {
        await hook(i, op);
        if (op.response != null) return op.response!;
      }
      _checkAccess(op);
      return await execute(op);
    } on LdapServerException catch (e) {
      return LdapOperationResult.fromException(e);
    } on Object catch (e, st) {
      _log.severe('Error in ${op.type} request', e, st);
      return LdapOperationResult(ResultCode.OTHER, diagnosticMessage: 'Internal server error: $e');
    }
  }

  Future<LdapOperationResult> _after<T extends LdapOperation>(T op, LdapOperationResult result,
      FutureOr<void> Function(LdapServerInterceptor i, T op, LdapOperationResult r) hook) async {
    for (var i in List.of(server.interceptors)) {
      try {
        await hook(i, op, result);
      } on LdapServerException catch (e) {
        result = LdapOperationResult.fromException(e);
      } on Object catch (e, st) {
        _log.severe('Error in ${op.type} result interceptor', e, st);
        result = LdapOperationResult(ResultCode.OTHER, diagnosticMessage: 'Internal server error: $e');
      }
    }
    return result;
  }

  void _checkAccess(LdapOperation op) {
    for (var c in op.requestControls) {
      if (c.isCritical && !server.supportedControls.contains(c.oid)) {
        throw LdapServerException(
            ResultCode.UNAVAILABLE_CRITICAL_EXTENSION, 'Unsupported critical control ${c.oid}');
      }
    }
    if (op.type == LdapOperationType.bind) return;
    if (!server.authenticationRequired.contains(op.type) || context.isAuthenticated) return;
    if (op is SearchOperation && op.baseDn.isEmpty && op.scope == 0) return; // root DSE
    throw LdapServerException(server.authenticationRequiredResultCode, server.authenticationRequiredMessage);
  }

  void _sendResult(int id, int tag, LdapOperationResult r, List<Control> controls) {
    var seq = ASN1Sequence(tag: tag);
    LdapServerCodec.addResult(seq, r.resultCode, r.matchedDn, r.diagnosticMessage, r.referrals);
    if (tag == LdapServerCodec.extendedResponse) {
      if (r.responseName != null) seq.add(ASN1OctetString(r.responseName, tag: 0x8A));
      if (r.responseValue != null) seq.add(ASN1OctetString(r.responseValue, tag: 0x8B));
    }
    _send(LdapServerCodec.message(id, seq, controls));
  }

  // ---------------------------------------------------------------------
  // bind

  Future<void> _bind(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    var version = c[0].asInt;
    var dn = c[1].asString;
    var auth = c[2];
    BindOperation op;
    if (auth.tag == 0x80) {
      op = BindOperation(context, id, controls, dn, Uint8List.fromList(auth.content));
    } else if (auth.tag == 0xA3) {
      var sasl = auth.children;
      op = BindOperation(context, id, controls, dn, Uint8List(0),
          saslMechanism: sasl[0].asString,
          saslCredentials: sasl.length > 1 ? Uint8List.fromList(sasl[1].content) : null);
    } else {
      _sendResult(id, LdapServerCodec.bindResponse,
          LdapOperationResult(ResultCode.AUTH_METHOD_NOT_SUPPORTED, diagnosticMessage: 'Unknown authentication'),
          const []);
      return;
    }
    // a bind abandons any paged search state
    _paged.clear();
    LdapOperationResult result;
    if (version != 3) {
      result = LdapOperationResult(ResultCode.PROTOCOL_ERROR, diagnosticMessage: 'Only LDAP v3 is supported');
    } else {
      result = await _before(op, (i, o) => i.processBindRequest(o), _executeBind);
    }
    result = await _after(op, result, (i, o, r) => i.processBindResult(o, r));
    setContextBindDn(context, result.isSuccess ? op.dn : '');
    _sendResult(id, LdapServerCodec.bindResponse, result, op.responseControls);
  }

  LdapOperationResult _executeBind(BindOperation op) {
    if (op.saslMechanism != null) {
      throw LdapServerException(
          ResultCode.AUTH_METHOD_NOT_SUPPORTED, 'SASL ${op.saslMechanism} is not supported');
    }
    if (op.dn.isEmpty) {
      if (op.password.isNotEmpty) {
        throw LdapServerException(ResultCode.INVALID_CREDENTIALS, 'A password requires a bind DN');
      }
      if (!server.allowAnonymousBind) {
        throw LdapServerException(ResultCode.INAPPROPRIATE_AUTHENTICATION, 'Anonymous bind is not allowed');
      }
      return LdapOperationResult.success();
    }
    if (op.password.isEmpty) {
      throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'Unauthenticated binds are not allowed');
    }
    for (var entry in server.additionalBindCredentials.entries) {
      if (DistinguishedName.equal(entry.key, op.dn) && entry.value == op.passwordString) {
        return LdapOperationResult.success();
      }
    }
    if (directory.checkPassword(op.dn, op.password)) return LdapOperationResult.success();
    throw LdapServerException(ResultCode.INVALID_CREDENTIALS, 'Invalid credentials');
  }

  // ---------------------------------------------------------------------
  // search

  Future<void> _search(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    var op = SearchOperation(
      context,
      id,
      controls,
      c[0].asString,
      c[1].asInt,
      c[2].asInt,
      c[3].asInt,
      c[4].asInt,
      c[5].asBool,
      LdapServerCodec.decodeFilter(c[6]),
      c[7].children.map((a) => a.asString).toList(),
    );
    var entries = <LdapEntry>[];
    var result = await _before(op, (i, o) => i.processSearchRequest(o), (o) {
      var (list, r) = _executeSearch(o);
      entries = list;
      return r;
    });
    if (op.responseEntries != null) entries = op.responseEntries!;

    for (var entry in entries) {
      if (_closed) return;
      if (_abandoned.remove(id)) return;
      LdapEntry? out = entry;
      for (var i in List.of(server.interceptors)) {
        try {
          out = await i.processSearchEntry(op, out!);
        } on Object catch (x, st) {
          _log.severe('Error in search entry interceptor', x, st);
        }
        if (out == null) break;
      }
      if (out == null) continue;
      _send(LdapServerCodec.message(id, LdapServerCodec.searchEntry(out, typesOnly: op.typesOnly)));
      // let other connections / the abandon request run on big searches
      if (entries.length > 200) await Future<void>.delayed(Duration.zero);
    }
    if (_abandoned.remove(id)) return;
    result = await _after(op, result, (i, o, r) => i.processSearchResult(o, r));
    _sendResult(id, LdapServerCodec.searchResultDone, result, op.responseControls);
  }

  (List<LdapEntry>, LdapOperationResult) _executeSearch(SearchOperation op) {
    var paged = op.requestControls.whereType<SimplePagedResultsControl>().firstOrNull;
    if (paged != null) return _pagedSearch(op, paged);

    var limit = op.sizeLimit;
    if (server.maxSizeLimit > 0 && (limit <= 0 || limit > server.maxSizeLimit)) limit = server.maxSizeLimit;
    var list = directory.search(op.baseDn,
        scope: op.scope, filter: op.filter, attributes: op.attributes, sizeLimit: limit > 0 ? limit + 1 : 0);
    if (limit > 0 && list.length > limit) {
      return (
        list.sublist(0, limit),
        LdapOperationResult(ResultCode.SIZE_LIMIT_EXCEEDED, diagnosticMessage: 'Size limit exceeded')
      );
    }
    return (list, LdapOperationResult.success());
  }

  (List<LdapEntry>, LdapOperationResult) _pagedSearch(SearchOperation op, SimplePagedResultsControl paged) {
    List<LdapEntry> all;
    if (paged.cookie.isEmpty) {
      all = directory.search(op.baseDn,
          scope: op.scope, filter: op.filter, attributes: op.attributes, sizeLimit: op.sizeLimit);
    } else {
      var state = _paged.remove(_hex(paged.cookie));
      if (state == null) {
        throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'Invalid paged results cookie');
      }
      all = state.remaining;
    }
    if (paged.size <= 0) {
      // size 0: the client abandons the paged search
      op.responseControls.add(SimplePagedResultsControl(size: 0, cookie: const <int>[]));
      return (const [], LdapOperationResult.success());
    }
    var pageSize = paged.size;
    if (server.maxPageSize > 0 && pageSize > server.maxPageSize) pageSize = server.maxPageSize;
    var page = all.length <= pageSize ? all : all.sublist(0, pageSize);
    var rest = all.length <= pageSize ? <LdapEntry>[] : all.sublist(pageSize);
    List<int> cookie = const <int>[];
    if (rest.isNotEmpty) {
      cookie = server._newCookie();
      _paged[_hex(cookie)] = _PagedState(rest);
    }
    op.responseControls.add(SimplePagedResultsControl(size: all.length, cookie: cookie));
    return (page, LdapOperationResult.success());
  }

  static String _hex(List<int> b) => b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

  // ---------------------------------------------------------------------
  // updates

  Future<void> _add(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    var entry = LdapEntry(c[0].asString);
    for (var a in c[1].children) {
      var p = a.children;
      entry.addValues(p[0].asString, p[1].children.map((v) => Uint8List.fromList(v.content)).toList());
    }
    var op = AddOperation(context, id, controls, entry);
    var result = await _before(op, (i, o) => i.processAddRequest(o), (o) {
      for (var a in o.entry.attributeNames) {
        if (o.clientAttributeNames.contains(a.toLowerCase())) directory.checkClientModifiable(a);
      }
      directory.add(o.entry);
      return LdapOperationResult.success();
    });
    result = await _after(op, result, (i, o, r) => i.processAddResult(o, r));
    _sendResult(id, LdapServerCodec.addResponse, result, op.responseControls);
  }

  Future<void> _modify(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    var mods = <Modification>[];
    for (var m in c[1].children) {
      var p = m.children;
      var attr = p[1].children;
      mods.add(Modification(
          p[0].asInt, attr[0].asString, attr[1].children.map((v) => Uint8List.fromList(v.content)).toList()));
    }
    var op = ModifyOperation(context, id, controls, c[0].asString, mods);
    var result = await _before(op, (i, o) => i.processModifyRequest(o), (o) {
      for (var m in o.modifications) {
        if (o.clientAttributeNames.contains(m.attributeName.toLowerCase())) {
          directory.checkClientModifiable(m.attributeName);
        }
      }
      directory.modify(o.dn, o.modifications);
      return LdapOperationResult.success();
    });
    result = await _after(op, result, (i, o, r) => i.processModifyResult(o, r));
    _sendResult(id, LdapServerCodec.modifyResponse, result, op.responseControls);
  }

  Future<void> _delete(int id, BerElement e, List<Control> controls) async {
    var op = DeleteOperation(context, id, controls, e.asString);
    var result = await _before(op, (i, o) => i.processDeleteRequest(o), (o) {
      directory.delete(o.dn);
      return LdapOperationResult.success();
    });
    result = await _after(op, result, (i, o, r) => i.processDeleteResult(o, r));
    _sendResult(id, LdapServerCodec.deleteResponse, result, op.responseControls);
  }

  Future<void> _modifyDn(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    String? newSuperior;
    if (c.length > 3 && c[3].tag == 0x80) newSuperior = c[3].asString;
    var op = ModifyDnOperation(context, id, controls, c[0].asString, c[1].asString, c[2].asBool, newSuperior);
    var result = await _before(op, (i, o) => i.processModifyDnRequest(o), (o) {
      directory.modifyDn(o.dn, o.newRdn, deleteOldRdn: o.deleteOldRdn, newSuperior: o.newSuperior);
      return LdapOperationResult.success();
    });
    result = await _after(op, result, (i, o, r) => i.processModifyDnResult(o, r));
    _sendResult(id, LdapServerCodec.modifyDnResponse, result, op.responseControls);
  }

  Future<void> _compare(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    var ava = c[1].children;
    var op = CompareOperation(context, id, controls, c[0].asString, ava[0].asString, Uint8List.fromList(ava[1].content));
    var result = await _before(op, (i, o) => i.processCompareRequest(o), (o) {
      var same = directory.compare(o.dn, o.attribute, o.value);
      return LdapOperationResult(same ? ResultCode.COMPARE_TRUE : ResultCode.COMPARE_FALSE);
    });
    result = await _after(op, result, (i, o, r) => i.processCompareResult(o, r));
    _sendResult(id, LdapServerCodec.compareResponse, result, op.responseControls);
  }

  Future<void> _extended(int id, BerElement e, List<Control> controls) async {
    String? name;
    Uint8List? value;
    for (var p in e.children) {
      if (p.tag == 0x80) name = p.asString;
      if (p.tag == 0x81) value = Uint8List.fromList(p.content);
    }
    var op = ExtendedOperation(context, id, controls, name ?? '', value);
    var result = await _before(op, (i, o) => i.processExtendedRequest(o), (o) {
      if (o.requestName == LdapServer.whoAmIOid) {
        var authz = context.isAuthenticated ? 'dn:${context.bindDn}' : '';
        return LdapOperationResult(ResultCode.OK, responseValue: utf8.encode(authz));
      }
      // RFC 4511 4.12: unknown request names get protocolError
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Unsupported extended operation ${o.requestName}');
    });
    result = await _after(op, result, (i, o, r) => i.processExtendedResult(o, r));
    _sendResult(id, LdapServerCodec.extendedResponse, result, op.responseControls);
  }
}
