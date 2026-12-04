import 'dart:math' as math;
import 'lexicon.dart';
import 'url_parser.dart';

class UrlHeuristicResult {
  final double score;
  final List<String> reasons;
  final bool hasHard;
  const UrlHeuristicResult(this.score, this.reasons, this.hasHard);
}

class _Signal {
  final String name;
  final double weight;
  final bool hard;
  const _Signal(this.name, this.weight, this.hard);
}

/// Rule-based URL analysis. Runs fully on-device with no network access.
/// Each rule adds a weighted signal; signals combine as 1 - prod(1 - w), so many weak
/// signals can add up but no single weak one can flag a URL on its own.
class UrlAnalyzer {
  /// [shortenerState]: 0 = not a shortener, 1 = shortener left unresolved (by choice),
  /// 2 = resolution failed, 3 = resolved (analysis runs on the destination).
  static UrlHeuristicResult analyze(ParsedUrl p, {int shortenerState = 0}) {
    final sig = <_Signal>[];
    void add(String name, double w, {bool hard = false}) => sig.add(_Signal(name, w, hard));

    final host = p.host;
    final registrable = p.registrable;
    final isSafe = kSafeDomains.contains(registrable);

    // --- host shape
    if (p.ipKind == 2) {
      add('IP_OBFUSCATED', 0.8, hard: true);
    } else if (p.ipKind == 1) {
      add('IP_HOST', 0.55, hard: true);
    }
    if (p.userInfo.isNotEmpty) {
      final looksLikeDomain = p.userInfo.contains('.') || p.userInfo.contains('/');
      add('USERINFO_AT', looksLikeDomain ? 0.85 : 0.5, hard: true);
    }
    if (p.subdomainCount >= 4) {
      add('MANY_SUBDOMAINS', 0.25);
    } else if (p.subdomainCount >= 3) {
      add('MANY_SUBDOMAINS', 0.12);
    }
    if (p.raw.length > 200) {
      add('VERY_LONG_URL', 0.3);
    } else if (p.raw.length > 100) {
      add('LONG_URL', 0.12);
    }
    if (kHighRiskTlds.contains(p.tld)) {
      add('RISKY_TLD', 0.35);
    } else if (kMediumRiskTlds.contains(p.tld)) {
      add('WEAK_RISK_TLD', 0.12);
    }
    if (p.scheme == 'http') add('NO_HTTPS', 0.15);
    if (p.scheme == 'ftp') add('FTP_SCHEME', 0.3);
    if (p.hasNonStandardPort) add('ODD_PORT', 0.3);

    // --- look-alikes and impersonation
    final tokens = host.split(RegExp(r'[.\-]')).where((t) => t.isNotEmpty).toList();
    if (p.hostHasNonAscii) {
      final skeleton = _skeleton(host);
      final skTokens = skeleton.split(RegExp(r'[.\-]')).where((t) => t.isNotEmpty).toList();
      var homograph = false;
      for (final b in kBrandDomains.keys) {
        // The host contains non-Latin letters, so it cannot be the brand's real (ASCII) domain.
        // If it LOOKS like the brand once look-alike letters are mapped, it is a homograph.
        if (skTokens.contains(b)) {
          add('HOMOGRAPH_BRAND', 0.9, hard: true);
          homograph = true;
          break;
        }
      }
      if (!homograph) {
        if (_hasMixedScript(host)) {
          add('MIXED_SCRIPT', 0.75, hard: true);
        } else {
          add('IDN_DOMAIN', 0.25);
        }
      }
    } else {
      final leet = _leet(host);
      if (leet != host) {
        final lTokens = leet.split(RegExp(r'[.\-]')).where((t) => t.isNotEmpty).toList();
        for (final b in kBrandDomains.keys) {
          if (lTokens.contains(b) && !tokens.contains(b) && !_isLegit(registrable, b)) {
            add('LOOKALIKE_BRAND', 0.7, hard: true);
            break;
          }
        }
      }
    }

    // brand name inside a domain that does not belong to that brand
    final regLabel = registrable.split('.').first;
    final subTokens = (registrable == host)
        ? <String>[]
        : host
            .substring(0, host.length - registrable.length)
            .split(RegExp(r'[.\-]'))
            .where((t) => t.isNotEmpty)
            .toList();
    for (final b in kBrandDomains.keys) {
      if (_isLegit(registrable, b)) continue;
      if (subTokens.contains(b)) {
        add('BRAND_IN_SUBDOMAIN', 0.65, hard: true);
        break;
      }
      final regTokens = regLabel.split('-');
      if (regTokens.contains(b)) {
        final risky = tokens.any((t) => kBrandRiskWords.contains(t));
        add('BRAND_IN_DOMAIN', risky ? 0.6 : 0.35, hard: risky);
        break;
      }
    }

    // --- scam-theme words inside the domain name itself (not for well-known safe domains)
    if (!isSafe) {
      final themeHits = regLabel.split('-').where((t) => kScamDomainWords.contains(t)).toSet().length;
      if (themeHits >= 2) {
        add('SCAM_WORDS_IN_DOMAIN', 0.35);
      } else if (themeHits == 1) {
        add('SCAM_WORD_IN_DOMAIN', 0.1);
      }
      // many credential words spread over the host name
      final credHits = tokens.where((t) => kHostCredentialWords.contains(t)).toSet().length;
      if (credHits >= 3) {
        add('CREDENTIAL_WORDS_IN_HOST', 0.35);
      } else if (credHits == 2) {
        add('CREDENTIAL_WORDS_IN_HOST', 0.15);
      }
    }

    // --- obfuscation
    final nested = p.nestedUrls;
    if (nested.isNotEmpty) {
      var crossDomain = false;
      for (final n in nested) {
        final np = ParsedUrl.parse(n);
        if (np == null) continue;
        if (np.registrable != registrable && !kSafeDomains.contains(np.registrable)) {
          crossDomain = true;
        }
      }
      add(crossDomain ? 'NESTED_URL_OTHER_DOMAIN' : 'NESTED_URL', crossDomain ? 0.65 : 0.3,
          hard: true);
    }
    if (p.doubleEncoded) add('DOUBLE_ENCODED', 0.35, hard: true);

    // --- registrable-domain character mix
    final hy = '-'.allMatches(regLabel).length;
    if (hy >= 3) add('MANY_HYPHENS', 0.15);
    final digits = regLabel.runes.where((r) => r >= 0x30 && r <= 0x39).length;
    if (regLabel.length >= 8 && digits / regLabel.length >= 0.3) add('DIGIT_HEAVY_DOMAIN', 0.12);
    if (regLabel.length >= 12 && shannonEntropy(regLabel) >= 3.6) add('RANDOM_LOOKING_DOMAIN', 0.2);

    // --- credential-harvesting words in the path/query (not for well-known safe domains)
    if (!isSafe) {
      final hits = p.keywordHits;
      if (hits >= 2) {
        add('LOGIN_STYLE_PATH', 0.2);
      } else if (hits == 1) {
        add('LOGIN_STYLE_PATH', 0.08);
      }
    }

    // --- shorteners
    switch (shortenerState) {
      case 1:
        add('SHORTENER', 0.25);
        break;
      case 2:
        add('SHORTENER_UNRESOLVED', 0.4);
        break;
      case 3:
        add('SHORTENER_RESOLVED', 0.05);
        break;
    }

    var keep = 1.0;
    var hasHard = false;
    for (final s in sig) {
      keep *= (1 - s.weight);
      if (s.hard) hasHard = true;
    }
    var score = 1 - keep;
    // Safe-domain list is a SIGNAL: it halves ordinary scores but never hides hard signals.
    if (isSafe && !hasHard) score *= 0.5;
    return UrlHeuristicResult(score, sig.map((s) => s.name).toList(), hasHard);
  }

  static bool _isLegit(String registrable, String brand) =>
      kBrandDomains[brand]?.contains(registrable) ?? false;

  static String _skeleton(String host) {
    final sb = StringBuffer();
    for (final r in host.runes) {
      final ch = String.fromCharCode(r);
      sb.write(kConfusables[ch] ?? ch);
    }
    return sb.toString();
  }

  static String _leet(String s) => s
      .replaceAll('rn', 'm')
      .replaceAll('vv', 'w')
      .replaceAll('0', 'o')
      .replaceAll('1', 'l')
      .replaceAll('3', 'e')
      .replaceAll('5', 's');

  static bool _hasMixedScript(String host) {
    for (final label in host.split('.')) {
      var latin = false;
      var other = false;
      for (final r in label.runes) {
        if ((r >= 0x61 && r <= 0x7a) || (r >= 0x41 && r <= 0x5a)) {
          latin = true;
        } else if ((r >= 0x370 && r <= 0x3ff) || (r >= 0x400 && r <= 0x4ff)) {
          other = true;
        }
      }
      if (latin && other) return true;
    }
    return false;
  }

  /// Exposed for tests.
  static double combine(List<double> weights) =>
      1 - weights.fold<double>(1.0, (a, w) => a * (1 - math.min(1.0, w)));
}
