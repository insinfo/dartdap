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
import '../core/ntlm.dart';
import 'ber.dart';
import 'distinguished_name.dart';
import 'in_memory_directory.dart';
import 'ldap_entry.dart';
import 'ntlm_authenticator.dart';
import 'operations.dart';
import 'schema/matching.dart';
import 'server_codec.dart';
import 'server_events.dart';
import 'server_exception.dart';

final Logger _log = Logger('ldap.server');

/// The default [LdapServer.certificateMapper]: the subject of the
/// certificate as an LDAP DN (`/DC=com/DC=example/CN=Ana` becomes
/// `CN=Ana,DC=example,DC=com`).
String? defaultCertificateMapper(X509Certificate certificate, LdapClientContext context) {
  var subject = certificate.subject.trim();
  if (subject.isEmpty) return null;
  if (!subject.startsWith('/')) return subject; // already "CN=..., O=..."
  var parts = subject.substring(1).split('/').where((p) => p.contains('=')).toList();
  if (parts.isEmpty) return null;
  String rdn(String p) {
    var i = p.indexOf('=');
    var type = p.substring(0, i);
    if (type == 'emailAddress') type = 'E';
    return '$type=${escapeDnValue(p.substring(i + 1))}';
  }

  return parts.reversed.map(rdn).join(',');
}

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
/// Intended for tests and development: it serves plain LDAP ([listen]),
/// LDAPS ([listenSecure]) and StartTLS ([startTlsContext]) to many
/// concurrent clients and supports bind (simple and SASL EXTERNAL with TLS
/// client certificates), search (all filters, including extensible match),
/// add, modify, delete, modify DN, compare, abandon and unbind, the
/// extended operations StartTLS (RFC 4511), "Who am I?" (RFC 4532) and
/// Password Modify (RFC 3062), and the controls simple paged results
/// (RFC 2696), server side sort (RFC 2891), tree delete, permissive modify
/// and ManageDsaIT (RFC 3296). Behaviour can be adapted with
/// [interceptors] (see [LdapServerInterceptor]).
///
/// NTLM binds (Sicily and SASL GSS-SPNEGO) are available with [ntlm].
/// Operations: connection limits ([maxConnections],
/// [maxConnectionsPerAddress]), [idleTimeout], graceful [shutdown], and
/// [events] / [metrics] for logs and monitoring.
///
/// Kerberos / GSSAPI and other SASL mechanisms, referrals, replication and
/// persistent search are not implemented.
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

  /// StartTLS extended operation (RFC 4511 4.14).
  static const startTlsOid = '1.3.6.1.4.1.1466.20037';

  /// Password Modify extended operation (RFC 3062).
  static const passwordModifyOid = '1.3.6.1.4.1.4203.1.11.1';

  /// Server side sort request / response controls (RFC 2891).
  static const sortRequestOid = '1.2.840.113556.1.4.473';
  static const sortResponseOid = '1.2.840.113556.1.4.474';

  /// Tree delete control: deletes an entry with its subtree.
  static const treeDeleteOid = '1.2.840.113556.1.4.805';

  /// Permissive modify control: adding an existing value or deleting a
  /// missing one is not an error.
  static const permissiveModifyOid = '1.2.840.113556.1.4.1413';

  /// ManageDsaIT control (RFC 3296). Accepted; the server has no referral
  /// objects, so it changes nothing.
  static const manageDsaItOid = '2.16.840.1.113730.3.4.2';

  /// "All operational attributes" feature (`+`, RFC 3673).
  static const allOperationalAttributesFeature = '1.3.6.1.4.1.4203.1.5.1';

  /// The version published as `vendorVersion` in the root DSE.
  static const vendorVersion = '0.16.0';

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

  /// OIDs of the extended operations the server answers (published in the
  /// root DSE). StartTLS is added by [startTlsContext]. Others get
  /// protocolError, unless an interceptor answers them.
  final Set<String> supportedExtensions;

  /// Maximum duration of a search in seconds (0 = no limit). The client
  /// time limit is capped to it; when it expires the search ends with
  /// timeLimitExceeded (3).
  int maxTimeLimit;

  /// Ask TLS clients (LDAPS and StartTLS) for a certificate, for SASL
  /// EXTERNAL binds. The certificate must be trusted by the security
  /// context (see [SelfSignedCertificate.trustedBy]).
  bool requestClientCertificate;

  /// Maps a TLS client certificate to the DN of a SASL EXTERNAL bind. The
  /// default uses the certificate subject as the DN (`CN=Ana,DC=example,
  /// DC=com`); the entry (or an [additionalBindCredentials] DN) must exist.
  /// Return null to refuse the certificate.
  String? Function(X509Certificate certificate, LdapClientContext context)? certificateMapper;

  SecurityContext? _startTlsContext;

  NtlmAuthenticator? _ntlm;

  /// Maximum number of simultaneous connections (0 = no limit). Extra
  /// connections get a notice of disconnection (busy) and are closed.
  int maxConnections;

  /// Maximum number of simultaneous connections from one IP address (0 =
  /// no limit).
  int maxConnectionsPerAddress;

  /// Connections without any request for this long (and nothing in
  /// progress) are closed with a notice of disconnection. Null = never.
  Duration? idleTimeout;

  /// Operation counters (see [LdapServerMetrics]).
  final LdapServerMetrics metrics = LdapServerMetrics();

  final StreamController<LdapServerEvent> _events = StreamController<LdapServerEvent>.broadcast();

  bool _shuttingDown = false;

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
    Set<String>? supportedExtensions,
    SecurityContext? startTlsContext,
    this.requestClientCertificate = false,
    this.maxTimeLimit = 0,
    this.certificateMapper,
    NtlmAuthenticator? ntlm,
    this.maxConnections = 0,
    this.maxConnectionsPerAddress = 0,
    this.idleTimeout,
  })  : interceptors = interceptors ?? [],
        authenticationRequired = authenticationRequired ?? {},
        additionalBindCredentials = additionalBindCredentials ?? {},
        supportedControls = supportedControls ??
            {
              SimplePagedResultsControl.OID,
              sortRequestOid,
              treeDeleteOid,
              permissiveModifyOid,
              manageDsaItOid,
            },
        supportedExtensions = supportedExtensions ?? {whoAmIOid, passwordModifyOid},
        _startTlsContext = startTlsContext {
    if (startTlsContext != null) this.supportedExtensions.add(startTlsOid);
    var root = directory.rootDseAttributes;
    root.putIfAbsent('supportedControl', () => this.supportedControls.toList());
    root.putIfAbsent('supportedExtension', () => this.supportedExtensions.toList());
    root.putIfAbsent('supportedFeatures', () => [allOperationalAttributesFeature]);
    root.putIfAbsent('supportedSASLMechanisms', () => ['EXTERNAL']);
    root.putIfAbsent('vendorVersion', () => vendorVersion);
    if (ntlm != null) this.ntlm = ntlm;
  }

  /// NTLM authentication (see [NtlmAuthenticator]), or null when NTLM
  /// binds are refused (authMethodNotSupported). Setting it publishes
  /// `GSS-SPNEGO` in the root DSE `supportedSASLMechanisms`.
  NtlmAuthenticator? get ntlm => _ntlm;
  set ntlm(NtlmAuthenticator? value) {
    _ntlm = value;
    var root = directory.rootDseAttributes;
    var current = root['supportedSASLMechanisms'];
    var list = <String>[
      if (current is List) ...current.map((e) => '$e') else if (current != null) '$current',
    ];
    list.remove('GSS-SPNEGO');
    if (value != null) list.insert(0, 'GSS-SPNEGO');
    root['supportedSASLMechanisms'] = list;
  }

  /// Events for logs, audit and monitoring (see [LdapServerEvent]): a
  /// broadcast stream; events without listeners are dropped.
  Stream<LdapServerEvent> get events => _events.stream;

  void _emit(LdapServerEvent Function() event) {
    if (_events.hasListener) _events.add(event());
  }

  /// True after [shutdown] started.
  bool get isShuttingDown => _shuttingDown;

  /// The security context of StartTLS, or null when StartTLS is not offered.
  /// Setting it adds / removes [startTlsOid] in [supportedExtensions] and
  /// republishes `supportedExtension` in the root DSE.
  SecurityContext? get startTlsContext => _startTlsContext;
  set startTlsContext(SecurityContext? context) {
    _startTlsContext = context;
    if (context == null) {
      supportedExtensions.remove(startTlsOid);
    } else {
      supportedExtensions.add(startTlsOid);
    }
    directory.rootDseAttributes['supportedExtension'] = supportedExtensions.toList();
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
    var s = await SecureServerSocket.bind(address, port, context, requestClientCertificate: requestClientCertificate);
    s.listen((socket) => _accept(socket, true),
        onError: (Object e) => _log.fine('TLS listener error: $e'));
    _listeners.add(LdapListener._(s.address, s.port, true, s.close));
    _log.info('Listening on ldaps://${s.address.address}:${s.port}');
    return s.port;
  }

  /// Stops the server gracefully: closes the listeners (no new
  /// connections), stops reading new requests, waits up to [timeout] for
  /// the operations in progress to send their responses, then sends a
  /// notice of disconnection (unavailable) to every client and closes the
  /// connections. Returns the number of connections that still had work in
  /// progress when the deadline passed.
  Future<int> shutdown({Duration timeout = const Duration(seconds: 10)}) async {
    if (_shuttingDown) return 0;
    _shuttingDown = true;
    _emit(() => LdapServerEvent(LdapServerEventType.shutdownStarted, detail: 'connections=${_connections.length}'));
    for (var l in _listeners) {
      await l._close();
    }
    _listeners.clear();
    var connections = _connections.toList();
    for (var c in connections) {
      c._stopReading();
    }
    var drained = Future.wait(connections.map((c) => c._queue.catchError((Object _) {})));
    var timedOut = false;
    await Future.any<void>([drained, Future<void>.delayed(timeout, () => timedOut = true)]);
    var busy = timedOut ? connections.where((c) => c._inFlight > 0).length : 0;
    for (var c in _connections.toList()) {
      c._disconnect('The server is shutting down', resultCode: ResultCode.UNAVAILABLE, reason: 'shutdown');
    }
    _connections.clear();
    _emit(() => LdapServerEvent(LdapServerEventType.shutdownCompleted, detail: 'unfinished=$busy'));
    _shuttingDown = false;
    return busy;
  }

  /// Closes the listeners and all client connections at once (see
  /// [shutdown] for a graceful stop).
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
    String? refusal;
    if (_shuttingDown) {
      refusal = 'shutting down';
    } else if (maxConnections > 0 && _connections.length >= maxConnections) {
      refusal = 'too many connections';
    } else if (maxConnectionsPerAddress > 0 &&
        _connections.where((c) => c.context.remoteAddress.address == socket.remoteAddress.address).length >=
            maxConnectionsPerAddress) {
      refusal = 'too many connections from ${socket.remoteAddress.address}';
    }
    if (refusal != null) {
      metrics.connectionsRejected++;
      _emit(() => LdapServerEvent(LdapServerEventType.connectionRejected,
          remoteAddress: socket.remoteAddress, remotePort: socket.remotePort, detail: refusal));
      _log.fine('Refused connection from ${socket.remoteAddress.address}: $refusal');
      try {
        var op = ASN1Sequence(tag: LdapServerCodec.extendedResponse);
        LdapServerCodec.addResult(op, _shuttingDown ? ResultCode.UNAVAILABLE : ResultCode.BUSY, '',
            'Connection refused: $refusal', const []);
        op.add(ASN1OctetString(LdapServerCodec.noticeOfDisconnectionOid, tag: 0x8A));
        socket.add(LdapServerCodec.message(0, op));
        socket.close().catchError((Object _) => socket).whenComplete(socket.destroy);
      } on Object {
        socket.destroy();
      }
      return;
    }
    metrics.connectionsAccepted++;
    socket.setOption(SocketOption.tcpNoDelay, true);
    var context = LdapClientContext(
        _nextConnectionId++, secure, socket.remoteAddress, socket.remotePort, socket.port, this);
    if (socket is SecureSocket) {
      setContextSecure(context, startedTls: false, peerCertificate: socket.peerCertificate);
    }
    var c = _Connection(this, socket, context);
    _connections.add(c);
    _log.fine('Connection $context');
    _emit(() => LdapServerEvent(LdapServerEventType.connectionOpened,
        connectionId: context.connectionId,
        remoteAddress: context.remoteAddress,
        remotePort: context.remotePort,
        detail: secure ? 'ldaps' : 'ldap'));
    c.start();
  }

  Uint8List _newCookie() => Uint8List.fromList(List.generate(12, (_) => _random.nextInt(256)));
}

class _SortKey {
  final String attribute;
  final String? rule;
  final bool reverse;
  _SortKey(this.attribute, this.rule, this.reverse);
}

class _PagedState {
  final List<LdapEntry> remaining;
  _PagedState(this.remaining);
}

class _Connection {
  final LdapServer server;
  Socket socket;
  final LdapClientContext context;
  StreamSubscription<Uint8List>? _subscription;
  // a StartTLS request was read: no more reads until TLS is set up
  bool _startingTls = false;
  var _pending = <int>[];
  Future<void> _queue = Future.value();
  final Set<int> _abandoned = {};
  final Map<String, _PagedState> _paged = {};
  bool _closed = false;
  // requests read and not answered yet
  int _inFlight = 0;
  Timer? _idleTimer;
  String _closeReason = 'client closed';
  // NTLM bind in progress: the server challenge, and whether the client
  // wrapped its token in SPNEGO
  Uint8List? _ntlmChallenge;
  bool _ntlmSpnego = false;

  _Connection(this.server, this.socket, this.context);

  InMemoryDirectory get directory => server.directory;

  void start() {
    _subscription = socket.listen(_onData, onError: (Object e) => close(), onDone: close, cancelOnError: true);
    _armIdleTimer();
  }

  void _armIdleTimer() {
    _idleTimer?.cancel();
    var t = server.idleTimeout;
    if (t == null || _closed) return;
    _idleTimer = Timer(t, () {
      if (_closed) return;
      if (_inFlight > 0) {
        _armIdleTimer();
        return;
      }
      server.metrics.idleDisconnects++;
      _disconnect('Idle timeout', resultCode: ResultCode.UNAVAILABLE, reason: 'idle timeout');
    });
  }

  void _stopReading() {
    _subscription?.pause();
    _idleTimer?.cancel();
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _idleTimer?.cancel();
    server._connections.remove(this);
    _paged.clear();
    socket.destroy();
    _log.fine('Closed ${context.connectionId}');
    server._emit(() => LdapServerEvent(LdapServerEventType.connectionClosed,
        connectionId: context.connectionId,
        remoteAddress: context.remoteAddress,
        remotePort: context.remotePort,
        bindDn: context.bindDn,
        detail: _closeReason));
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

  void _disconnect(String message, {int resultCode = ResultCode.PROTOCOL_ERROR, String? reason}) {
    if (resultCode == ResultCode.PROTOCOL_ERROR) {
      _log.warning('Disconnecting ${context.connectionId}: $message');
    } else {
      _log.fine('Disconnecting ${context.connectionId}: $message');
    }
    _closeReason = reason ?? 'disconnected: $message';
    var op = ASN1Sequence(tag: LdapServerCodec.extendedResponse);
    LdapServerCodec.addResult(op, resultCode, '', message, const []);
    op.add(ASN1OctetString(LdapServerCodec.noticeOfDisconnectionOid, tag: 0x8A));
    _send(LdapServerCodec.message(0, op));
    close();
  }

  void _onData(Uint8List data) {
    if (data.isNotEmpty) _armIdleTimer();
    _pending.addAll(data);
    while (!_closed && !_startingTls) {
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
      if (op.tag == LdapServerCodec.extendedRequest && _isStartTls(op)) {
        // stop reading: the next bytes are the TLS handshake
        _startingTls = true;
        _subscription?.pause();
      }
      if (op.tag == LdapServerCodec.abandonRequest) {
        try {
          _abandoned.add(op.asInt);
        } on Object {
          // ignore malformed abandon
        }
        continue;
      }
      _inFlight++;
      _queue = _queue.then((_) => _process(id, op, controls)).catchError((Object e, StackTrace st) {
        _log.severe('Error processing message $id', e, st);
        _disconnect('Internal error');
      }).whenComplete(() => _inFlight--);
    }
  }

  static bool _isStartTls(BerElement op) {
    try {
      return op.children.any((p) => p.tag == 0x80 && p.asString == LdapServer.startTlsOid);
    } on Object {
      return false;
    }
  }

  // resumes reading after a refused StartTLS
  void _resumeReading() {
    if (!_startingTls) return;
    _startingTls = false;
    _subscription?.resume();
    if (_pending.isNotEmpty) _onData(Uint8List(0));
  }

  Future<void> _startTls(SecurityContext tlsContext) async {
    var buffered = _pending.isEmpty ? null : List<int>.from(_pending);
    _pending = <int>[];
    var old = _subscription;
    _subscription = null;
    try {
      var secure = await SecureSocket.secureServer(socket, tlsContext,
          bufferedData: buffered, requestClientCertificate: server.requestClientCertificate);
      await old?.cancel();
      socket = secure;
      setContextSecure(context, startedTls: true, peerCertificate: secure.peerCertificate);
      _startingTls = false;
      _subscription = secure.listen(_onData, onError: (Object e) => close(), onDone: close, cancelOnError: true);
      _log.fine('TLS started on ${context.connectionId}');
    } on Object catch (e) {
      _log.fine('StartTLS failed on ${context.connectionId}: $e');
      close();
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
          _closeReason = 'unbind';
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

  void _sendResult(int id, int tag, LdapOperationResult r, List<Control> controls, {Uint8List? matchedDnBytes}) {
    var seq = ASN1Sequence(tag: tag);
    if (matchedDnBytes != null) {
      seq.add(ASN1Enumerated(r.resultCode));
      seq.add(ASN1OctetString(matchedDnBytes));
      seq.add(ASN1OctetString(r.diagnosticMessage));
    } else {
      LdapServerCodec.addResult(seq, r.resultCode, r.matchedDn, r.diagnosticMessage, r.referrals);
    }
    if (tag == LdapServerCodec.extendedResponse) {
      if (r.responseName != null) seq.add(ASN1OctetString(r.responseName, tag: 0x8A));
      if (r.responseValue != null) seq.add(ASN1OctetString(r.responseValue, tag: 0x8B));
    }
    if (tag == LdapServerCodec.bindResponse && r.serverSaslCredentials != null && matchedDnBytes == null) {
      seq.add(ASN1OctetString(r.serverSaslCredentials, tag: 0x87));
    }
    _send(LdapServerCodec.message(id, seq, controls));
  }

  // sends the response of [op] and reports it (events, metrics)
  void _finish(LdapOperation op, int tag, LdapOperationResult r,
      {int? entries, String? dn, String? detail, String? bindDn, Uint8List? matchedDnBytes}) {
    _sendResult(op.messageId, tag, r, op.responseControls, matchedDnBytes: matchedDnBytes);
    var m = server.metrics;
    var elapsed = DateTime.now().difference(op.startTime);
    m.operations[op.type] = (m.operations[op.type] ?? 0) + 1;
    m.time[op.type] = (m.time[op.type] ?? Duration.zero) + elapsed;
    var error = r.resultCode != ResultCode.OK &&
        r.resultCode != ResultCode.COMPARE_TRUE &&
        r.resultCode != ResultCode.COMPARE_FALSE &&
        r.resultCode != ResultCode.SASL_BIND_IN_PROGRESS;
    if (error) m.errors[op.type] = (m.errors[op.type] ?? 0) + 1;
    if (error && op.type == LdapOperationType.bind) m.failedBinds++;
    if (entries != null) m.entriesReturned += entries;
    server._emit(() => LdapServerEvent(LdapServerEventType.operation,
        connectionId: context.connectionId,
        remoteAddress: context.remoteAddress,
        remotePort: context.remotePort,
        operation: op.type,
        messageId: op.messageId,
        dn: dn,
        bindDn: bindDn ?? context.bindDn,
        resultCode: r.resultCode,
        diagnosticMessage: r.diagnosticMessage,
        duration: elapsed,
        entries: entries,
        detail: detail));
  }

  // ---------------------------------------------------------------------
  // bind

  Future<void> _bind(int id, BerElement e, List<Control> controls) async {
    var c = e.children;
    var version = c[0].asInt;
    var dn = c[1].asString;
    var auth = c[2];
    BindOperation op;
    var sicily = false;
    if (auth.tag == 0x89) {
      // Sicily package discovery: the packages in the matchedDN
      var available = server.ntlm != null;
      _sendResult(
          id,
          LdapServerCodec.bindResponse,
          available
              ? LdapOperationResult.success()
              : LdapOperationResult(ResultCode.AUTH_METHOD_NOT_SUPPORTED, diagnosticMessage: 'NTLM is not enabled'),
          const [],
          matchedDnBytes: available ? utf8.encode('NTLM') : null);
      return;
    }
    if (auth.tag == 0x80) {
      op = BindOperation(context, id, controls, dn, Uint8List.fromList(auth.content));
    } else if (auth.tag == 0x8A || auth.tag == 0x8B) {
      sicily = true;
      op = BindOperation(context, id, controls, '', Uint8List(0),
          saslMechanism: 'SICILY', saslCredentials: Uint8List.fromList(auth.content));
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
    var inProgress = _ntlmChallenge != null && (result.isSuccess || result.resultCode == ResultCode.SASL_BIND_IN_PROGRESS);
    if (!inProgress) _ntlmChallenge = null;
    setContextBindDn(context, result.isSuccess && !inProgress ? op.dn : '');
    var mechanism = op.saslMechanism?.toUpperCase();
    var method = mechanism == null
        ? 'simple'
        : mechanism == 'SICILY' || mechanism == 'GSS-SPNEGO' || mechanism == 'NTLM'
            ? 'NTLM${inProgress ? ' challenge' : ''}'
            : 'SASL $mechanism';
    _finish(op, LdapServerCodec.bindResponse, result,
        dn: op.dn,
        detail: 'method=$method',
        bindDn: context.bindDn,
        matchedDnBytes: sicily && inProgress && result.isSuccess ? result.serverSaslCredentials : null);
  }

  FutureOr<LdapOperationResult> _executeBind(BindOperation op) {
    if (op.saslMechanism != null) {
      var mechanism = op.saslMechanism!.toUpperCase();
      if (mechanism == 'EXTERNAL') return _externalBind(op);
      if (mechanism == 'SICILY' || mechanism == 'GSS-SPNEGO' || mechanism == 'NTLM') return _ntlmBind(op, mechanism);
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

  // NTLM in a Sicily bind or in SASL GSS-SPNEGO / NTLM
  Future<LdapOperationResult> _ntlmBind(BindOperation op, String mechanism) async {
    var ntlm = server.ntlm;
    if (ntlm == null) {
      _ntlmChallenge = null;
      throw LdapServerException(ResultCode.AUTH_METHOD_NOT_SUPPORTED, 'NTLM is not enabled');
    }
    var sicily = mechanism == 'SICILY';
    var token = op.saslCredentials ?? Uint8List(0);
    var raw = Ntlm.unwrap(token);
    var type = raw == null ? null : Ntlm.messageType(raw);
    if (type == 1) {
      _ntlmSpnego = !sicily && raw!.length != token.length;
      var negotiate = NtlmNegotiateMessage.parse(raw!);
      var serverChallenge = Ntlm.randomBytes(8);
      var challenge = ntlm.challenge(negotiate, serverChallenge).encode();
      _ntlmChallenge = serverChallenge;
      return LdapOperationResult(sicily ? ResultCode.OK : ResultCode.SASL_BIND_IN_PROGRESS)
        ..serverSaslCredentials = _ntlmSpnego ? _spnegoChallenge(challenge) : challenge;
    }
    var serverChallenge = _ntlmChallenge;
    _ntlmChallenge = null;
    if (type != 3 || serverChallenge == null) {
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Unexpected NTLM message');
    }
    NtlmAuthenticateMessage auth;
    try {
      auth = NtlmAuthenticateMessage.parse(raw!);
    } on FormatException catch (e) {
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Malformed NTLM message: ${e.message}');
    }
    if (auth.isAnonymous) {
      throw LdapServerException(ResultCode.INAPPROPRIATE_AUTHENTICATION, 'Anonymous NTLM is not allowed');
    }
    NtlmAccount? account;
    if (ntlm.isOwnDomain(auth.domain)) {
      var resolver = ntlm.resolver;
      account = resolver != null
          ? await resolver(context, auth.domain, auth.user)
          : NtlmAuthenticator.directoryResolver(directory, auth.user);
    }
    var ok = account != null && auth.verify(account.ntHash, serverChallenge, allowV1: ntlm.allowNtlmV1);
    ntlm.onResult?.call(context, account, ok);
    if (!ok) throw LdapServerException(ResultCode.INVALID_CREDENTIALS, 'Invalid credentials');
    op.dn = account.dn;
    return LdapOperationResult.success()..serverSaslCredentials = _ntlmSpnego ? _spnegoAccepted : null;
  }

  // SPNEGO NegTokenResp: accept-incomplete, NTLMSSP mech, the challenge
  static Uint8List _spnegoChallenge(Uint8List challenge) {
    var state = ASN1Sequence(tag: 0xA0)..add(ASN1Enumerated(1));
    var mech = ASN1Sequence(tag: 0xA1)..add(ASN1ObjectIdentifier.fromComponentString('1.3.6.1.4.1.311.2.2.10'));
    var token = ASN1Sequence(tag: 0xA2)..add(ASN1OctetString(challenge));
    var resp = ASN1Sequence()
      ..add(state)
      ..add(mech)
      ..add(token);
    return (ASN1Sequence(tag: 0xA1)..add(resp)).encodedBytes;
  }

  static final Uint8List _spnegoAccepted =
      (ASN1Sequence(tag: 0xA1)..add(ASN1Sequence()..add(ASN1Sequence(tag: 0xA0)..add(ASN1Enumerated(0))))).encodedBytes;

  // SASL EXTERNAL (RFC 4422 appendix A) with the TLS client certificate
  LdapOperationResult _externalBind(BindOperation op) {
    var cert = context.peerCertificate;
    if (!context.isSecure || cert == null) {
      throw LdapServerException(ResultCode.INAPPROPRIATE_AUTHENTICATION, 'SASL EXTERNAL needs a TLS client certificate');
    }
    var dn = (server.certificateMapper ?? defaultCertificateMapper)(cert, context);
    if (dn == null) throw LdapServerException(ResultCode.INVALID_CREDENTIALS, 'Certificate not mapped to an entry');
    var known = server.additionalBindCredentials.keys.any((k) => DistinguishedName.equal(k, dn)) ||
        directory.entryExists(dn);
    if (!known) throw LdapServerException(ResultCode.INVALID_CREDENTIALS, 'No entry for the certificate subject');
    var authzId = utf8.decode(op.saslCredentials ?? const <int>[], allowMalformed: true).trim();
    if (authzId.isNotEmpty) {
      var asked = authzId.toLowerCase().startsWith('dn:') ? authzId.substring(3) : null;
      if (asked == null || !DistinguishedName.equal(asked, dn)) {
        throw LdapServerException(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, 'Authorization identity not allowed');
      }
    }
    op.dn = directory.getEntryRef(dn)?.dn ?? dn;
    return LdapOperationResult.success();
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

    var limit = op.timeLimit;
    if (server.maxTimeLimit > 0 && (limit <= 0 || limit > server.maxTimeLimit)) limit = server.maxTimeLimit;
    var deadline = limit > 0 ? op.startTime.add(Duration(seconds: limit)) : null;
    var sent = 0;
    for (var entry in entries) {
      if (_closed) return;
      if (_abandoned.remove(id)) return;
      if (deadline != null && DateTime.now().isAfter(deadline)) {
        result = LdapOperationResult(ResultCode.TIME_LIMIT_EXCEEDED, diagnosticMessage: 'Time limit exceeded');
        break;
      }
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
      sent++;
      // let other connections / the abandon request run on big searches
      if (entries.length > 200) await Future<void>.delayed(Duration.zero);
    }
    if (_abandoned.remove(id)) return;
    result = await _after(op, result, (i, o, r) => i.processSearchResult(o, r));
    _finish(op, LdapServerCodec.searchResultDone, result,
        dn: op.baseDn, entries: sent, detail: 'scope=${op.scope} filter=${op.filter}');
  }

  (List<LdapEntry>, LdapOperationResult) _executeSearch(SearchOperation op) {
    var sort = _sortKeys(op);
    var paged = op.requestControls.whereType<SimplePagedResultsControl>().firstOrNull;
    if (paged != null) return _pagedSearch(op, paged, sort);

    var limit = op.sizeLimit;
    if (server.maxSizeLimit > 0 && (limit <= 0 || limit > server.maxSizeLimit)) limit = server.maxSizeLimit;
    var list = directory.search(op.baseDn,
        scope: op.scope,
        filter: op.filter,
        attributes: sort == null ? op.attributes : [...op.attributes, ...sort.map((k) => k.attribute)],
        // sorting needs all the entries
        sizeLimit: limit > 0 && sort == null ? limit + 1 : 0);
    if (sort != null) list = _sort(op, list, sort);
    if (limit > 0 && list.length > limit) {
      return (
        list.sublist(0, limit),
        LdapOperationResult(ResultCode.SIZE_LIMIT_EXCEEDED, diagnosticMessage: 'Size limit exceeded')
      );
    }
    return (list, LdapOperationResult.success());
  }

  (List<LdapEntry>, LdapOperationResult) _pagedSearch(
      SearchOperation op, SimplePagedResultsControl paged, List<_SortKey>? sort) {
    List<LdapEntry> all;
    if (paged.cookie.isEmpty) {
      all = directory.search(op.baseDn,
          scope: op.scope,
          filter: op.filter,
          attributes: sort == null ? op.attributes : [...op.attributes, ...sort.map((k) => k.attribute)],
          sizeLimit: sort == null ? op.sizeLimit : 0);
      if (sort != null) {
        all = _sort(op, all, sort);
        if (op.sizeLimit > 0 && all.length > op.sizeLimit) all = all.sublist(0, op.sizeLimit);
      }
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

  // the keys of a server side sort request control, or null
  List<_SortKey>? _sortKeys(SearchOperation op) {
    var c = op.requestControls.where((c) => c.oid == LdapServer.sortRequestOid).firstOrNull;
    if (c == null) return null;
    if (c is ServerSideSortRequestControl) {
      return [for (var k in c.sortKeys) _SortKey(k.attributeDescription, k.orderMatchingRule, k.isReverseOrder)];
    }
    var value = c is GenericControl ? c.value : null;
    if (value == null) throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Sort control without value');
    var keys = <_SortKey>[];
    for (var k in BerElement.decode(Uint8List.fromList(value)).children) {
      var parts = k.children;
      String? rule;
      var reverse = false;
      for (var p in parts.skip(1)) {
        if (p.tag == 0x80) rule = p.asString;
        if (p.tag == 0x81) reverse = p.content.isNotEmpty && p.content.first != 0;
      }
      keys.add(_SortKey(parts.first.asString, rule, reverse));
    }
    if (keys.isEmpty) throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Sort control without keys');
    return keys;
  }

  // sorts [entries] (RFC 2891): entries without a value come last; the
  // attributes added for sorting are removed again
  List<LdapEntry> _sort(SearchOperation op, List<LdapEntry> entries, List<_SortKey> keys) {
    var requested = op.attributes.map((a) => a.toLowerCase()).toSet();
    var all = requested.isEmpty || requested.contains('*');
    var comparators = <int Function(List<int>, List<int>)>[];
    var sortResult = 0;
    String? failed;
    for (var k in keys) {
      var m = k.rule != null ? ValueMatcher.forRule(k.rule!) : directory.orderingMatcherFor(k.attribute);
      if (k.rule != null && (m == null || !m.hasOrdering)) {
        sortResult = ResultCode.INAPPROPRIATE_MATCHING;
        failed = k.attribute;
        comparators.add(_legacyCompare);
      } else {
        comparators.add(m != null && m.hasOrdering ? m.compare : _legacyCompare);
      }
    }
    if (sortResult != 0) {
      var critical = op.requestControls.any((c) => c.oid == LdapServer.sortRequestOid && c.isCritical);
      op.responseControls.add(_sortResponse(sortResult, failed));
      if (critical) throw LdapServerException(ResultCode.UNAVAILABLE_CRITICAL_EXTENSION, 'Cannot sort by $failed');
      return _stripSortAttributes(entries, keys, requested, all);
    }
    // the smallest (or, reversed, largest) value of each key
    List<int>? keyValue(LdapEntry e, int i) {
      var values = e.get(keys[i].attribute)?.values;
      if (values == null || values.isEmpty) return null;
      var best = values.first;
      for (var v in values.skip(1)) {
        var c = comparators[i](v, best);
        if (keys[i].reverse ? c > 0 : c < 0) best = v;
      }
      return best;
    }

    var decorated = [for (var e in entries) (e, [for (var i = 0; i < keys.length; i++) keyValue(e, i)])];
    decorated.sort((a, b) {
      for (var i = 0; i < keys.length; i++) {
        var x = a.$2[i];
        var y = b.$2[i];
        if (x == null && y == null) continue;
        if (x == null) return 1;
        if (y == null) return -1;
        var c = comparators[i](x, y);
        if (c != 0) return keys[i].reverse ? -c : c;
      }
      return 0;
    });
    op.responseControls.add(_sortResponse(0, null));
    return _stripSortAttributes([for (var d in decorated) d.$1], keys, requested, all);
  }

  static List<LdapEntry> _stripSortAttributes(
      List<LdapEntry> entries, List<_SortKey> keys, Set<String> requested, bool all) {
    if (all) return entries;
    var extra = keys.map((k) => k.attribute.toLowerCase()).where((a) => !requested.contains(a)).toList();
    if (extra.isEmpty) return entries;
    for (var e in entries) {
      for (var a in extra) {
        e.removeAttribute(a);
      }
    }
    return entries;
  }

  static int _legacyCompare(List<int> a, List<int> b) {
    var x = utf8.decode(a, allowMalformed: true);
    var y = utf8.decode(b, allowMalformed: true);
    var nx = int.tryParse(x);
    var ny = int.tryParse(y);
    if (nx != null && ny != null) return nx.compareTo(ny);
    return x.toLowerCase().compareTo(y.toLowerCase());
  }

  static Control _sortResponse(int result, String? attribute) {
    var s = ASN1Sequence()..add(ASN1Enumerated(result));
    if (attribute != null) s.add(ASN1OctetString(attribute, tag: 0x80));
    return GenericControl(LdapServer.sortResponseOid, value: s.encodedBytes);
  }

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
    _finish(op, LdapServerCodec.addResponse, result, dn: op.entry.dn);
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
      directory.modify(o.dn, o.modifications,
          permissive: o.requestControls.any((c) => c.oid == LdapServer.permissiveModifyOid));
      return LdapOperationResult.success();
    });
    result = await _after(op, result, (i, o, r) => i.processModifyResult(o, r));
    _finish(op, LdapServerCodec.modifyResponse, result,
        dn: op.dn, detail: 'attributes=${op.modifications.map((m) => m.attributeName).join(',')}');
  }

  Future<void> _delete(int id, BerElement e, List<Control> controls) async {
    var op = DeleteOperation(context, id, controls, e.asString);
    var result = await _before(op, (i, o) => i.processDeleteRequest(o), (o) {
      directory.delete(o.dn, subtree: o.requestControls.any((c) => c.oid == LdapServer.treeDeleteOid));
      return LdapOperationResult.success();
    });
    result = await _after(op, result, (i, o, r) => i.processDeleteResult(o, r));
    _finish(op, LdapServerCodec.deleteResponse, result, dn: op.dn);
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
    _finish(op, LdapServerCodec.modifyDnResponse, result, dn: op.dn, detail: 'newrdn=${op.newRdn}');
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
    _finish(op, LdapServerCodec.compareResponse, result, dn: op.dn, detail: 'attribute=${op.attribute}');
  }

  Future<void> _extended(int id, BerElement e, List<Control> controls) async {
    String? name;
    Uint8List? value;
    for (var p in e.children) {
      if (p.tag == 0x80) name = p.asString;
      if (p.tag == 0x81) value = Uint8List.fromList(p.content);
    }
    var op = ExtendedOperation(context, id, controls, name ?? '', value);
    var startTls = op.requestName == LdapServer.startTlsOid;
    var result = await _before(op, (i, o) => i.processExtendedRequest(o), (o) {
      if (!server.supportedExtensions.contains(o.requestName)) {
        // RFC 4511 4.12: unknown request names get protocolError
        throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Unsupported extended operation ${o.requestName}');
      }
      switch (o.requestName) {
        case LdapServer.whoAmIOid:
          var authz = context.isAuthenticated ? 'dn:${context.bindDn}' : '';
          return LdapOperationResult(ResultCode.OK, responseValue: utf8.encode(authz));
        case LdapServer.startTlsOid:
          if (server.startTlsContext == null) {
            throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'StartTLS is not configured');
          }
          if (context.isSecure) throw LdapServerException(ResultCode.OPERATIONS_ERROR, 'TLS is already in use');
          return LdapOperationResult(ResultCode.OK, responseName: LdapServer.startTlsOid);
        case LdapServer.passwordModifyOid:
          return _passwordModify(o);
      }
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Unsupported extended operation ${o.requestName}');
    });
    result = await _after(op, result, (i, o, r) => i.processExtendedResult(o, r));
    if (startTls) result.responseName ??= LdapServer.startTlsOid;
    _finish(op, LdapServerCodec.extendedResponse, result, detail: 'name=${op.requestName}');
    if (startTls) {
      var tlsContext = server.startTlsContext;
      if (result.isSuccess && tlsContext != null && !_closed) {
        await _startTls(tlsContext);
      } else {
        _resumeReading();
      }
    }
  }

  // Password Modify (RFC 3062): changes the password of the bound user or,
  // for an administrator (an additionalBindCredentials DN), of any user
  LdapOperationResult _passwordModify(ExtendedOperation op) {
    if (!context.isAuthenticated) {
      throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'Password Modify needs an authenticated connection');
    }
    String? user;
    List<int>? oldPassword;
    List<int>? newPassword;
    if (op.requestValue != null && op.requestValue!.isNotEmpty) {
      for (var p in BerElement.decode(op.requestValue!).children) {
        if (p.tag == 0x80) user = p.asString;
        if (p.tag == 0x81) oldPassword = p.content;
        if (p.tag == 0x82) newPassword = p.content;
      }
    }
    var admin = server.additionalBindCredentials.keys.any((k) => DistinguishedName.equal(k, context.bindDn));
    var target = user == null || user.isEmpty ? context.bindDn : user;
    if (target.toLowerCase().startsWith('dn:')) target = target.substring(3);
    var self = DistinguishedName.equal(target, context.bindDn);
    if (!self && !admin) {
      throw LdapServerException(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, 'Only administrators change other passwords');
    }
    var entry = directory.getEntryRef(target);
    if (entry == null) throw LdapServerException(ResultCode.NO_SUCH_OBJECT, 'No such user: $target');
    if (directory.passwordAttributes.isEmpty) {
      throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'The directory has no password attribute');
    }
    if (oldPassword != null && !directory.checkPassword(entry.dn, oldPassword)) {
      throw LdapServerException(ResultCode.INVALID_CREDENTIALS, 'Wrong old password');
    }
    if (self && !admin && oldPassword == null && directory.passwordAttributes.any(entry.hasAttribute)) {
      throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'The old password is required');
    }
    Uint8List? generated;
    if (newPassword == null) {
      const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      generated = utf8.encode(String.fromCharCodes(
          List.generate(16, (_) => chars.codeUnitAt(server._random.nextInt(chars.length)))));
      newPassword = generated;
    }
    directory.modify(entry.dn, [
      Modification(Modification.REPLACE, directory.passwordAttributes.first, [Uint8List.fromList(newPassword)])
    ]);
    if (generated == null) return LdapOperationResult.success();
    var value = ASN1Sequence()..add(ASN1OctetString(generated, tag: 0x80));
    return LdapOperationResult(ResultCode.OK, responseValue: value.encodedBytes);
  }
}
