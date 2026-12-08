import 'dart:io';

import 'operations.dart';

/// What an [LdapServerEvent] reports.
enum LdapServerEventType {
  /// A client connected.
  connectionOpened,

  /// A connection was closed (by the client, the server, an idle timeout or
  /// a shutdown; see [LdapServerEvent.reason]).
  connectionClosed,

  /// A connection was refused: connection limits or shutdown.
  connectionRejected,

  /// An operation completed (its response was sent).
  operation,

  /// The server started shutting down / finished shutting down.
  shutdownStarted,
  shutdownCompleted,
}

/// An event of [LdapServer.events], for logs, audit and metrics.
///
/// Events never carry passwords, NTLM responses or other credentials: a
/// bind reports the DN (or the NTLM user) and the method only, and the
/// values of add / modify requests are not included.
class LdapServerEvent {
  final LdapServerEventType type;
  final DateTime time;

  /// The connection (0 for server wide events).
  final int connectionId;
  final InternetAddress? remoteAddress;
  final int? remotePort;

  /// The operation ([LdapServerEventType.operation]).
  final LdapOperationType? operation;
  final int? messageId;

  /// The target DN (bind DN, search base, entry DN).
  final String? dn;

  /// The DN the connection was bound as when the operation ran.
  final String? bindDn;

  /// The LDAP result code and diagnostic message.
  final int? resultCode;
  final String? diagnosticMessage;

  /// How long the operation took (request received -> response sent).
  final Duration? duration;

  /// Entries returned by a search.
  final int? entries;

  /// Extra information: the bind method (`simple`, `SASL EXTERNAL`,
  /// `NTLM`), the search filter and scope, the extended operation name,
  /// or why a connection was closed / refused.
  final String? detail;

  LdapServerEvent(this.type,
      {DateTime? time,
      this.connectionId = 0,
      this.remoteAddress,
      this.remotePort,
      this.operation,
      this.messageId,
      this.dn,
      this.bindDn,
      this.resultCode,
      this.diagnosticMessage,
      this.duration,
      this.entries,
      this.detail})
      : time = time ?? DateTime.now();

  /// A JSON friendly map (null fields omitted).
  Map<String, Object> toJson() => {
        'type': type.name,
        'time': time.toUtc().toIso8601String(),
        if (connectionId != 0) 'connection': connectionId,
        if (remoteAddress != null) 'remote': '${remoteAddress!.address}:$remotePort',
        if (operation != null) 'operation': operation!.name,
        if (messageId != null) 'messageId': messageId!,
        if (dn != null) 'dn': dn!,
        if (bindDn != null) 'bindDn': bindDn!,
        if (resultCode != null) 'resultCode': resultCode!,
        if (diagnosticMessage != null && diagnosticMessage!.isNotEmpty) 'message': diagnosticMessage!,
        if (duration != null) 'ms': duration!.inMicroseconds / 1000,
        if (entries != null) 'entries': entries!,
        if (detail != null) 'detail': detail!,
      };

  @override
  String toString() {
    var b = StringBuffer('${time.toUtc().toIso8601String()} ${type.name}');
    if (connectionId != 0) b.write(' conn=$connectionId');
    if (remoteAddress != null) b.write(' from=${remoteAddress!.address}:$remotePort');
    if (operation != null) b.write(' op=${operation!.name} msgid=$messageId');
    if (dn != null) b.write(' dn="$dn"');
    if (detail != null) b.write(' $detail');
    if (resultCode != null) b.write(' result=$resultCode');
    if (entries != null) b.write(' entries=$entries');
    if (duration != null) b.write(' time=${(duration!.inMicroseconds / 1000).toStringAsFixed(2)}ms');
    if (diagnosticMessage != null && diagnosticMessage!.isNotEmpty) b.write(' msg="$diagnosticMessage"');
    return b.toString();
  }
}

/// Counters kept by an [LdapServer] (see [LdapServer.metrics]).
class LdapServerMetrics {
  /// Connections accepted / refused since the server was created.
  int connectionsAccepted = 0;
  int connectionsRejected = 0;

  /// Connections closed for being idle.
  int idleDisconnects = 0;

  /// Completed operations by type.
  final Map<LdapOperationType, int> operations = {for (var t in LdapOperationType.values) t: 0};

  /// Operations that ended with an error result, by type (compareTrue /
  /// compareFalse and saslBindInProgress are not errors).
  final Map<LdapOperationType, int> errors = {for (var t in LdapOperationType.values) t: 0};

  /// Total processing time by type.
  final Map<LdapOperationType, Duration> time = {for (var t in LdapOperationType.values) t: Duration.zero};

  /// Search entries returned.
  int entriesReturned = 0;

  /// Failed binds (invalid credentials and other bind errors).
  int failedBinds = 0;

  /// All counters as a JSON friendly map.
  Map<String, Object> toJson() => {
        'connectionsAccepted': connectionsAccepted,
        'connectionsRejected': connectionsRejected,
        'idleDisconnects': idleDisconnects,
        'operations': {for (var e in operations.entries) e.key.name: e.value},
        'errors': {for (var e in errors.entries) e.key.name: e.value},
        'timeMs': {for (var e in time.entries) e.key.name: e.value.inMicroseconds / 1000},
        'entriesReturned': entriesReturned,
        'failedBinds': failedBinds,
      };
}
