import '../server/ldap_entry.dart';
import 'ad_types.dart';

/// The domain password and lockout policy of the Active Directory emulator.
///
/// The initial values are written to the domain object (`minPwdLength`,
/// `pwdProperties`, `pwdHistoryLength`, `minPwdAge`, `maxPwdAge`,
/// `lockoutThreshold`, `lockoutDuration`, `lockOutObservationWindow`), where
/// they can be changed over LDAP like on a real domain; the emulator reads
/// them from there ([ActiveDirectoryPasswordPolicy.fromDomainEntry]). The
/// defaults are those of a new Windows domain.
class ActiveDirectoryPasswordPolicy {
  /// Minimum length (`minPwdLength`, default 7).
  final int minLength;

  /// Complexity requirements (`pwdProperties` bit DOMAIN_PASSWORD_COMPLEX,
  /// default true): at least three of upper case, lower case, digits,
  /// symbols and other letters; not containing the `sAMAccountName` nor any
  /// part (3+ characters) of the `displayName`.
  final bool complexity;

  /// Number of remembered passwords (`pwdHistoryLength`, default 24). A
  /// user password change may not reuse one of them; an administrative
  /// reset checks them only with the policy hints control.
  final int historyLength;

  /// Minimum age before the user may change the password again
  /// (`minPwdAge`, default 1 day). Administrative resets ignore it unless
  /// sent with the policy hints control.
  final Duration minAge;

  /// Maximum age (`maxPwdAge`, default 42 days); null = never expires.
  final Duration? maxAge;

  /// Failed binds before the account is locked (`lockoutThreshold`,
  /// default 0 = never).
  final int lockoutThreshold;

  /// How long an account stays locked (`lockoutDuration`, default 30
  /// minutes); null = until an administrator unlocks it.
  final Duration? lockoutDuration;

  /// Window after which the failed bind count is reset
  /// (`lockOutObservationWindow`, default 30 minutes).
  final Duration lockoutObservationWindow;

  const ActiveDirectoryPasswordPolicy({
    this.minLength = 7,
    this.complexity = true,
    this.historyLength = 24,
    this.minAge = const Duration(days: 1),
    this.maxAge = const Duration(days: 42),
    this.lockoutThreshold = 0,
    this.lockoutDuration = const Duration(minutes: 30),
    this.lockoutObservationWindow = const Duration(minutes: 30),
  });

  /// A lax policy for tests: no length, complexity, history or age rules.
  const ActiveDirectoryPasswordPolicy.none()
      : this(
            minLength: 0,
            complexity: false,
            historyLength: 0,
            minAge: Duration.zero,
            maxAge: null,
            lockoutThreshold: 0);

  /// The attributes of the domain object holding this policy.
  Map<String, Object> toDomainAttributes() => {
        'minPwdLength': '$minLength',
        'pwdProperties': complexity ? '1' : '0',
        'pwdHistoryLength': '$historyLength',
        'minPwdAge': '${FileTime.fromDuration(minAge)}',
        'maxPwdAge': maxAge == null ? '-9223372036854775808' : '${FileTime.fromDuration(maxAge!)}',
        'lockoutThreshold': '$lockoutThreshold',
        'lockoutDuration':
            lockoutDuration == null ? '-9223372036854775808' : '${FileTime.fromDuration(lockoutDuration!)}',
        'lockOutObservationWindow': '${FileTime.fromDuration(lockoutObservationWindow)}',
      };

  /// Reads the policy from the domain object (missing values: defaults).
  factory ActiveDirectoryPasswordPolicy.fromDomainEntry(LdapEntry domain) {
    int i(String name, int def) => int.tryParse(domain.getString(name) ?? '') ?? def;
    Duration? d(String name, Duration? def) {
      var v = int.tryParse(domain.getString(name) ?? '');
      if (v == null) return def;
      var r = FileTime.toDuration(v);
      return r == null || r == Duration.zero && name == 'maxPwdAge' ? null : r;
    }

    const defaults = ActiveDirectoryPasswordPolicy();
    return ActiveDirectoryPasswordPolicy(
      minLength: i('minPwdLength', defaults.minLength),
      complexity: i('pwdProperties', 1) & 1 != 0,
      historyLength: i('pwdHistoryLength', defaults.historyLength),
      minAge: d('minPwdAge', defaults.minAge) ?? Duration.zero,
      maxAge: d('maxPwdAge', defaults.maxAge),
      lockoutThreshold: i('lockoutThreshold', defaults.lockoutThreshold),
      lockoutDuration: d('lockoutDuration', defaults.lockoutDuration),
      lockoutObservationWindow: d('lockOutObservationWindow', defaults.lockoutObservationWindow) ?? Duration.zero,
    );
  }

  /// Reads the policy from a Password Settings Object (PSO,
  /// `msDS-PasswordSettings`): `msDS-MinimumPasswordLength`,
  /// `msDS-PasswordComplexityEnabled`, `msDS-PasswordHistoryLength`,
  /// `msDS-MinimumPasswordAge`, `msDS-MaximumPasswordAge`,
  /// `msDS-LockoutThreshold`, `msDS-LockoutDuration` and
  /// `msDS-LockoutObservationWindow`.
  factory ActiveDirectoryPasswordPolicy.fromPso(LdapEntry pso) {
    int i(String name, int def) => int.tryParse(pso.getString(name) ?? '') ?? def;
    bool b(String name, bool def) {
      var v = pso.getString(name)?.trim().toUpperCase();
      return v == null ? def : v == 'TRUE';
    }

    Duration? d(String name, Duration? def) {
      var v = int.tryParse(pso.getString(name) ?? '');
      if (v == null) return def;
      return FileTime.toDuration(v);
    }

    const defaults = ActiveDirectoryPasswordPolicy();
    return ActiveDirectoryPasswordPolicy(
      minLength: i('msDS-MinimumPasswordLength', defaults.minLength),
      complexity: b('msDS-PasswordComplexityEnabled', defaults.complexity),
      historyLength: i('msDS-PasswordHistoryLength', defaults.historyLength),
      minAge: d('msDS-MinimumPasswordAge', defaults.minAge) ?? Duration.zero,
      maxAge: d('msDS-MaximumPasswordAge', defaults.maxAge),
      lockoutThreshold: i('msDS-LockoutThreshold', defaults.lockoutThreshold),
      lockoutDuration: d('msDS-LockoutDuration', defaults.lockoutDuration),
      lockoutObservationWindow: d('msDS-LockoutObservationWindow', defaults.lockoutObservationWindow) ?? Duration.zero,
    );
  }

  /// The attributes of a `msDS-PasswordSettings` object holding this
  /// policy, with [precedence] (`msDS-PasswordSettingsPrecedence`).
  Map<String, Object> toPsoAttributes({required int precedence}) => {
        'msDS-MinimumPasswordLength': '$minLength',
        'msDS-PasswordComplexityEnabled': complexity ? 'TRUE' : 'FALSE',
        'msDS-PasswordHistoryLength': '$historyLength',
        'msDS-PasswordReversibleEncryptionEnabled': 'FALSE',
        'msDS-MinimumPasswordAge': '${FileTime.fromDuration(minAge)}',
        'msDS-MaximumPasswordAge': maxAge == null ? '-9223372036854775808' : '${FileTime.fromDuration(maxAge!)}',
        'msDS-LockoutThreshold': '$lockoutThreshold',
        'msDS-LockoutDuration':
            lockoutDuration == null ? '-9223372036854775808' : '${FileTime.fromDuration(lockoutDuration!)}',
        'msDS-LockoutObservationWindow': '${FileTime.fromDuration(lockoutObservationWindow)}',
        'msDS-PasswordSettingsPrecedence': '$precedence',
      };

  /// Checks length and complexity. Returns null when [password] is
  /// acceptable, or the reason.
  String? check(String password, {String? samAccountName, String? displayName}) {
    if (password.length < minLength) return 'shorter than $minLength characters';
    if (!complexity) return null;
    var lower = password.toLowerCase();
    if (samAccountName != null && samAccountName.length >= 3 && lower.contains(samAccountName.toLowerCase())) {
      return 'contains the account name';
    }
    if (displayName != null) {
      for (var token in displayName.split(RegExp(r'[,.\-_#\s]+'))) {
        if (token.length >= 3 && lower.contains(token.toLowerCase())) return 'contains part of the display name';
      }
    }
    var classes = 0;
    if (RegExp(r'\p{Lu}', unicode: true).hasMatch(password)) classes++;
    if (RegExp(r'\p{Ll}', unicode: true).hasMatch(password)) classes++;
    if (RegExp(r'[0-9]').hasMatch(password)) classes++;
    if (RegExp(r'[^\p{L}\p{N}]', unicode: true).hasMatch(password)) classes++;
    if (RegExp(r'[\p{Lo}\p{Lm}\p{Lt}]', unicode: true).hasMatch(password)) classes++;
    if (classes < 3) return 'does not have three of the four character classes';
    return null;
  }

  @override
  String toString() => 'ActiveDirectoryPasswordPolicy(minLength: $minLength, complexity: $complexity, '
      'history: $historyLength, minAge: $minAge, maxAge: $maxAge, lockoutThreshold: $lockoutThreshold)';
}
