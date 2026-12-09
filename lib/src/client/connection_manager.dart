import 'dart:async';
import 'dart:collection';
import 'dart:io';

import '../control/control.dart';
import '../core/core.dart';
import '../protocol/ldap_protocol.dart';
import 'client.dart';

/// Holds a pending LDAP operation that we have issued to the server. We
/// expect to get a response back from the server for this op. We match
/// the response against the message Id. example: We send request with id = 1234,
/// we expect a response with id = 1234
///
/// todo: Implement timeouts?
abstract class _PendingOp {
  final Stopwatch _stopwatch = Stopwatch()..start();

  // the message we are waiting for a response from
  LDAPMessage message;

  _PendingOp(this.message);

  @override
  String toString() => 'PendingOp m=$message';

  // Process an LDAP result. Return true if this operation is now complete
  bool processResult(ResponseOp op);

  // The connection closed before the response arrived.
  void abort(Object error);

  void done() {
    var ms = _stopwatch.elapsedMilliseconds;
    loggerSendLdap.fine(() => 'LDAP request serviced: $message ($ms ms)');
  }
}

//================================================================

// A pending operation that has multiple values returned via a
// Stream. Used for SearchResults.
class _StreamPendingOp extends _PendingOp {
  final StreamController<SearchEntry> _controller =
      StreamController<SearchEntry>();
  late SearchResult _searchResult;
  SearchResult get searchResult => _searchResult;

  _StreamPendingOp(super.m) {
    _searchResult = SearchResult(_controller.stream);
  }

  // process the stream op - return false if we expect more data to come
  // or true if the search is complete
  @override
  bool processResult(ResponseOp op) {
    // op is Search Entry. Add it to our stream and keep
    if (op is SearchResultEntry) {
      _controller.add(op.searchEntry);
      return false;
    } else if (op is SearchResultDone) {
      // we should be done now
      // if this is not a done message we are in trouble...

      // SizeLimit Exceeded is not a true error. The partial
      // results from the server will be returned
      if (op.ldapResult.resultCode != ResultCode.OK &&
          op.ldapResult.resultCode != ResultCode.SIZE_LIMIT_EXCEEDED) {
        // Error result: convert to an exception class and add to controller
        _controller.addError(op.ldapResult.exceptionFromResultCode());
      }

      _searchResult.controls = op.controls;
      _searchResult.completeLdapResult(op.ldapResult);

      _controller.close();
      done();
    } else {
      // This is unexpected
      // TODO; Review. Can we recover better from this condition?
      _controller.addError(op.ldapResult.exceptionFromResultCode());
      _controller.close(); // TODO: Is the correct way to handle this?
      loggerConnection.severe('Unexpected op code = $op');
      done();
    }
    return true; // op complete
  }

  @override
  void abort(Object error) {
    if (_controller.isClosed) return;
    _controller.addError(error);
    _controller.close();
  }
}

//================================================================

// A pending operation that expects a single return response message
// returned via a future. For all LDAP ops except search results
class _FuturePendingOp extends _PendingOp {
  var completer = Completer<LdapResult>();

  _FuturePendingOp(super.m);

  @override
  bool processResult(ResponseOp op) {
    var ldapResult = op.ldapResult;

    if (ldapResult.resultCode == ResultCode.OK ||
        ldapResult.resultCode == ResultCode.COMPARE_FALSE ||
        ldapResult.resultCode == ResultCode.COMPARE_TRUE) {
      // These are not treated as errors. Let the result code propagate back.
      completer.complete(ldapResult);
    } else {
      // Everything else is treated as an error: convert to an exception
      completer.completeError(ldapResult.exceptionFromResultCode());
    }

    done();
    return true;
  }

  @override
  void abort(Object error) {
    if (!completer.isCompleted) completer.completeError(error);
  }
}

//================================================================

// One step of a multi-step bind (NTLM, SASL).
class _BindStepPendingOp extends _PendingOp {
  final completer = Completer<LdapBindResult>();

  _BindStepPendingOp(super.m);

  @override
  bool processResult(ResponseOp op) {
    var r = op.ldapResult;
    if (r.resultCode == ResultCode.OK || r.resultCode == ResultCode.SASL_BIND_IN_PROGRESS) {
      completer.complete(r is LdapBindResult ? r : LdapBindResult(r, null, const []));
    } else {
      completer.completeError(r.exceptionFromResultCode());
    }
    done();
    return true;
  }

  @override
  void abort(Object error) {
    if (!completer.isCompleted) completer.completeError(error);
  }
}

//================================================================

// A pending extended operation: completes with the result, response name
// and value.
class _ExtendedPendingOp extends _PendingOp {
  final completer = Completer<LdapExtendedResult>();

  _ExtendedPendingOp(super.m);

  @override
  bool processResult(ResponseOp op) {
    var r = op.ldapResult;
    if (r.resultCode == ResultCode.OK) {
      var ext = op is ExtendedResponse ? op : null;
      completer.complete(LdapExtendedResult(r, ext?.responseName, ext?.responseValue));
    } else {
      completer.completeError(r.exceptionFromResultCode());
    }
    done();
    return true;
  }

  @override
  void abort(Object error) {
    if (!completer.isCompleted) completer.completeError(error);
  }
}

//================================================================

/// Callback function type for handling bad certificates.
///
/// The function should return true to accept the certificate
/// (and the security consequences of doing so) or false to
/// reject it (and not establish the SSL/TLS connection).

typedef BadCertHandlerType = bool Function(X509Certificate cert);

//================================================================

/// Manages the state of the LDAP connection.
///
/// Queues LDAP operations and sends them to the LDAP server.

class ConnectionManager {
  // Queue for all outbound messages.
  final Queue<_PendingOp> _outgoingMessageQueue = Queue<_PendingOp>();

  // Messages that we are expecting a response back from the LDAP server
  final Map<int, _PendingOp> _pendingResponseMessages = {};

  // TIMEOUT when waiting for a pending op to come back from the server.
  static const PENDING_OP_TIMEOUT = Duration(seconds: 10);
  //
  bool _bindPending = false; // true if a BIND is pending
  late Socket _socket;
  StreamSubscription<LDAPMessage>? _subscription;
  bool _isClosed = true;
  bool _isTls = false;

  /// True if the connection is encrypted (LDAPS or after StartTLS).
  bool get isSecure => _isTls;

  //----------------------------------------------------------------
  /// Indicates if the connection is closed.
  ///
  /// Returns true if the connection is closed, false otherwise.
  bool isClosed() => _isClosed;

  int _nextMessageId = 1; // message counter for this connection

  /// The TLS security context (client certificate, trusted roots) used for
  /// LDAPS and StartTLS.
  SecurityContext? securityContext;

  final LdapConnection _connection;

  //----------------------------------------------------------------
  /// Constructor
  ///
  /// Creates and initializes a connection object.
  ///
  /// The actual TCP/IP connection is not established.
  ///

  ConnectionManager(this._connection, {SecurityContext? tlsSecurityContext})
      : securityContext = tlsSecurityContext;

  //================================================================
  // Connecting

  //----------------------------------------------------------------
  /// Establishes a network connection to the LDAP server.
  ///
  /// ## Exceptions
  ///
  /// - [LdapSocketException] when an error with the underlying socket.
  /// - [LdapSocketServerNotFoundException] when the server cannot
  ///   be found. Check the hostname is correct.
  /// - [LdapSocketRefusedException] when the port on the server
  ///   cannot be connected to. Check LDAP is running on the server
  ///   and the port number is correct.
  /// - Other exceptions might also be thrown.

  static const _connectionTimeout = Duration(seconds: 30);

  // 'Connection refused' on macOS (61), Linux (111) and Windows (10061 /
  // ERROR_CONNECTION_REFUSED 1225).
  static bool _isConnectionRefused(SocketException e) =>
      const {61, 111, 10061, 1225}.contains(e.osError?.errorCode);

  // Host name lookup failures: macOS EAI_NONAME (8), Linux EAI_NONAME (-2) /
  // EAI_AGAIN (-3), Windows WSAHOST_NOT_FOUND (11001) / WSANO_DATA (11004).
  static bool _isHostNotFound(SocketException e) =>
      e.message.startsWith('Failed host lookup') ||
      const {8, -2, -3, -5, 11001, 11004}.contains(e.osError?.errorCode);

  Future<ConnectionManager> connect() async {
    try {
      if (isClosed()) {
        _socket = await (_connection.isSSL
            ? SecureSocket.connect(_connection.host, _connection.port,
                onBadCertificate: _connection.badCertHandler,
                context: securityContext,
                timeout: _connectionTimeout)
            : Socket.connect(_connection.host, _connection.port,
                timeout: _connectionTimeout));

        _listen();
        _isTls = _connection.isSSL;
        _isClosed = false;
      }

      return this;
    } on SocketException catch (e) {
      // For known error conditions (e.g. when the socket cannot be created)
      // throw a more meaningful exception. Otherwise, just rethrow it.

      if (_isConnectionRefused(e)) {
        throw LdapSocketRefusedException(e, _connection.host, _connection.port);
      }
      if (_isHostNotFound(e)) {
        throw LdapSocketServerNotFoundException(e, _connection.host);
      }
      rethrow;
    } catch (e) {
      loggerConnection.severe('Exception on connect', e);
      rethrow;
    }
  }

  void _listen() {
    _subscription = _socket.transform(createLdapTransformer()).listen(
        (m) => _handleLDAPMessage(m),
        onError: _ldapListenerOnError,
        onDone: _ldapListenerOnDone);
  }

  /// Starts TLS on the open plain connection, after a successful StartTLS
  /// extended operation (see [LdapConnection.startTls]). Uses the security
  /// context and the bad certificate handler of the connection.
  Future<void> upgradeToTls() async {
    if (_isClosed) throw LdapUsageException('not connected');
    if (_isTls) throw LdapUsageException('TLS is already in use');
    if (_pendingResponseMessages.isNotEmpty || _outgoingMessageQueue.isNotEmpty) {
      throw LdapUsageException('StartTLS with outstanding operations');
    }
    var old = _subscription;
    _subscription = null;
    var secure = await SecureSocket.secure(_socket,
        host: _connection.host, context: securityContext, onBadCertificate: _connection.badCertHandler);
    await old?.cancel();
    _socket = secure;
    _isTls = true;
    _listen();
  }

  //----------------------------------------------------------------
  /// Process an extended operation (RFC 4511 4.12).
  /// Sends one step of a multi-step bind: completes with the result when
  /// it is success or saslBindInProgress (with the server credentials),
  /// with an exception otherwise.
  Future<LdapBindResult> processBindStep(BindRequest rop, {List<Control> controls = const <Control>[]}) {
    if (isClosed()) {
      throw LdapUsageException('not connected');
    }
    var m = LDAPMessage(++_nextMessageId, rop, controls);
    var op = _BindStepPendingOp(m);
    _queueOp(op);
    return op.completer.future;
  }

  Future<LdapExtendedResult> processExtended(ExtendedRequest rop, {List<Control> controls = const <Control>[]}) {
    if (isClosed()) {
      throw LdapUsageException('not connected');
    }
    var m = LDAPMessage(++_nextMessageId, rop, controls);
    var op = _ExtendedPendingOp(m);
    _queueOp(op);
    return op.completer.future;
  }

  //----------------------------------------------------------------
  /// The handler for the listener for LDAP messages.
  ///
  /// This method handles the LDAP messages which have been parsed from the
  /// bytes read from the socket. It is invoked from the bytes-to-LDAPMessage
  /// transformer on the socket.

  void _handleLDAPMessage(LDAPMessage m) {
    loggerRecvLdap.finest(
        () => 'pending = $_pendingResponseMessages, outgoing = $_outgoingMessageQueue');
    // call response handler to figure out what kind of response
    // the message contains.
    var rop = ResponseHandler.handleResponse(m);
    // match it to a pending operation based on message id
    // todo: AN extended protocol op may not match an outstanding request
    // handle this case

    if (rop is ExtendedResponse) {
      loggerRecvLdap.fine(
          'Got extended response ${rop.responseName} code=${rop.ldapResult.resultCode}');
    }

    var pendingOp = _pendingResponseMessages[m.messageId];

    // If this is not true, the server sent us possibly
    // malformed LDAP. What should we do??
    // On disconnect / shutdown server seems to send messageId = 0, 0x78 EXTENDED_RESPONSE
    if (pendingOp == null) {
      var msg =
          'Server sent an unexpected message id = ${m.messageId} opCode=0x${m.protocolTag.toRadixString(16)}';
      loggerRecvLdap.severe(msg);
      //throw LdapParseException(msg);
      return;
    }

    if (pendingOp.processResult(rop)) {
      // op is now complete. Remove it from pending q
      _pendingResponseMessages.remove(m.messageId);
    }

    if (m.protocolTag == BIND_RESPONSE) _bindPending = false;
  }

  //----------------------------------------------------------------
  /// The onError callback for the listener for LDAP messages.

  void _ldapListenerOnError(error, StackTrace stacktrace) {
    loggerConnection.finer('listen: onError', error, stacktrace);

    if (error is SocketException) {
      // Thrown a specific subclass of LdapSocketException if possible,
      // otherwise throw it as a generic LdapSocketException.

      if (_isConnectionRefused(error)) {
        throw LdapSocketRefusedException(error, _connection.host, _connection.port);
      } else if (_isHostNotFound(error)) {
        throw LdapSocketServerNotFoundException(error, _connection.host);
      }
      throw LdapSocketException(error);
    } else {
      throw error;
    }
  }

  //----------------------------------------------------------------
  /// The onDone callback for the listener for LDAP messages.
  ///
  /// This method will be invoked when the listener's stream is done.
  ///
  /// This can happen if the TCP/IP connect is broken.

  void _ldapListenerOnDone() async {
    loggerConnection.fine('socket stream closed');
    // operations waiting for a response fail instead of waiting forever
    var pending = [..._pendingResponseMessages.values, ..._outgoingMessageQueue];
    _pendingResponseMessages.clear();
    _outgoingMessageQueue.clear();
    _bindPending = false;
    for (var op in pending) {
      op.abort(LdapSocketException(const SocketException('Connection closed by the server')));
    }
    _connection.state = ConnectionState.error;
    await close();
    _connection.state = ConnectionState.closed;
  }

  //================================================================
  // Process LDAP operations

  //----------------------------------------------------------------
  /// Process an LDAP Search Request.
  ///
  /// Throws a [LdapUsageException] if the connection is closed.

  SearchResult processSearch(SearchRequest rop, List<Control> controls) {
    if (isClosed()) {
      throw LdapUsageException(
          'Connection is closed - cant process search result');
    }

    var m = LDAPMessage(++_nextMessageId, rop, controls);
    var op = _StreamPendingOp(m);
    _queueOp(op);
    return op.searchResult;
  }

  //----------------------------------------------------------------
  /// Process a generic LDAP operation.
  ///
  /// This is used for processing all LDAP requests, except for
  /// LDAP search requests (which should use [processSearch]).
  ///
  /// The optional [controls] are sent in the `controls [0]` field of the
  /// LDAPMessage.
  ///
  /// Throws a [LdapUsageException] if the connection is closed.

  Future<LdapResult> process(RequestOp rop,
      {List<Control> controls = const <Control>[]}) {
    if (isClosed()) {
      throw LdapUsageException('not connected');
    }

    var m = LDAPMessage(++_nextMessageId, rop, controls);
    var op = _FuturePendingOp(m);
    _queueOp(op);
    return op.completer.future;
  }

  void _queueOp(_PendingOp op) {
    _outgoingMessageQueue.add(op);
    _sendPendingMessage();
  }

  void _sendPendingMessage() {
    //logger.finest('Send pending message()');
    while (_messagesToSend()) {
      var op = _outgoingMessageQueue.removeFirst();
      _sendMessage(op);
    }
  }

  //----------------------------------------------------------------

  /// Return TRUE if there are messages waiting to be sent.
  ///
  /// Note that BIND is synchronous (as per LDAP spec) - so if there is a pending BIND
  /// we must wait to send more messages until the BIND response comes back from the
  /// server
  bool _messagesToSend() =>
      (_outgoingMessageQueue.isNotEmpty) && (_bindPending == false);

  //----------------------------------------------------------------
  // Send a single message to the server. Add the operation to
  // the pending response queue.
  void _sendMessage(_PendingOp op) {
    loggerSendLdap
        .fine(() => '[${op.message.messageId}] Sending LDAP message: ${op.message}');

    sendLdapBytes(op.message);
    _pendingResponseMessages[op.message.messageId] = op;
    if (op.message.protocolTag == BIND_REQUEST) {
      _bindPending = true;
    }
  }

  // Call the [flush] method so we can use [catchError] to detect errors
  // Note: this is experimental. So far no errors/exceptions have been seen.
  // TODO: Experiment with non flush
  // try {
  //   _socket?.flush().then((v) {
  //     loggerSendBytes
  //         .finer('[${op.message.messageId}] Sent ${l.length} bytes');
  //   }).catchError((e) {
  //     loggerSendBytes.severe('[${op.message.messageId}] $e');
  //     throw e;
  //   });
  // } catch (e) {
  //   loggerSendBytes.severe('[${op.message.messageId}] caught: $e');
  //   rethrow;
  // }

  // Send an Ldap Message to the server.
  void sendLdapBytes(LDAPMessage m) {
    var l = m.toBytes();
    loggerSendBytes.finest(() => '[${m.messageId}] Bytes sending: $l');
    _socket.add(l);
  }

  //================================================================
  // Disconnecting

  //----------------------------------------------------------------
  ///
  ///
  /// Close the LDAP connection.
  ///
  /// Returns a Future that is called when the connection is closed

  Future<void> close() async {
    loggerConnection.finer('Closing connection');
    if (!_canClose()) {
      loggerConnection.warning('Trying to close connection that is pending!');
    }
    _socket.destroy();
    _isClosed = true;
    _isTls = false;
  }

  //----------------------------------------------------------------
  /// Return true if there are no more pending messages.
  bool _canClose() {
    if (_pendingResponseMessages.isEmpty && _outgoingMessageQueue.isEmpty) {
      return true;
    }
    _sendPendingMessage();
    return false;
  }
}
