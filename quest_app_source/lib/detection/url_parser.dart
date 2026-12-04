import 'dart:math' as math;
import 'lexicon.dart';
import 'punycode.dart';

String? _tryDecode(String s) {
  try {
    return Uri.decodeComponent(s);
  } catch (_) {
    return null;
  }
}

double shannonEntropy(String s) {
  final n = s.runes.length;
  if (n == 0) return 0;
  final counts = <int, int>{};
  for (final r in s.runes) {
    counts[r] = (counts[r] ?? 0) + 1;
  }
  var h = 0.0;
  for (final c in counts.values) {
    final p = c / n;
    h -= p * (math.log(p) / math.ln2);
  }
  return h;
}

const Set<String> _trackingParams = {
  'fbclid', 'gclid', 'dclid', 'msclkid', 'mc_cid', 'mc_eid', 'igshid', '_hsenc', '_hsmi',
  'yclid', 'twclid',
};

bool _isTracking(String key) {
  final k = key.toLowerCase();
  return k.startsWith('utm_') || _trackingParams.contains(k);
}

/// A URL split into parts for ANALYSIS. The original text is never altered for display.
class ParsedUrl {
  ParsedUrl._({
    required this.raw,
    required this.scheme,
    required this.userInfo,
    required this.host,
    required this.port,
    required this.path,
    required this.query,
    required this.fragment,
  });

  final String raw;
  final String? scheme; // lowercase; null when the text had no scheme
  final String userInfo; // text before '@' in the authority ('' when none)
  final String host; // lowercase, Unicode form (punycode decoded)
  final int? port;
  final String path;
  final String query;
  final String fragment;

  static final RegExp _ipv4 = RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$');

  static ParsedUrl? parse(String raw) {
    final s = raw.trim();
    if (s.isEmpty) return null;
    String? scheme;
    var rest = s;
    final m = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.\-]*)://').firstMatch(s);
    if (m != null) {
      scheme = m.group(1)!.toLowerCase();
      rest = s.substring(m.end);
    } else if (s.startsWith('//')) {
      rest = s.substring(2);
    }
    var end = rest.length;
    for (var i = 0; i < rest.length; i++) {
      final c = rest[i];
      if (c == '/' || c == '?' || c == '#') {
        end = i;
        break;
      }
    }
    var authority = rest.substring(0, end);
    final tail = rest.substring(end);

    var userInfo = '';
    final at = authority.lastIndexOf('@');
    if (at >= 0) {
      userInfo = authority.substring(0, at);
      authority = authority.substring(at + 1);
    }

    var hostPart = authority;
    int? port;
    if (authority.startsWith('[')) {
      final close = authority.indexOf(']');
      if (close < 0) return null;
      hostPart = authority.substring(0, close + 1);
      final after = authority.substring(close + 1);
      if (after.startsWith(':')) port = int.tryParse(after.substring(1));
    } else {
      final colon = authority.lastIndexOf(':');
      if (colon >= 0) {
        final p = authority.substring(colon + 1);
        if (RegExp(r'^\d*$').hasMatch(p)) {
          port = p.isEmpty ? null : int.tryParse(p);
          hostPart = authority.substring(0, colon);
        }
      }
    }
    hostPart = hostPart.toLowerCase();
    if (hostPart.endsWith('.')) hostPart = hostPart.substring(0, hostPart.length - 1);
    if (hostPart.isEmpty) return null;

    var path = tail;
    var query = '';
    var fragment = '';
    final hash = path.indexOf('#');
    if (hash >= 0) {
      fragment = path.substring(hash + 1);
      path = path.substring(0, hash);
    }
    final qm = path.indexOf('?');
    if (qm >= 0) {
      query = path.substring(qm + 1);
      path = path.substring(0, qm);
    }
    return ParsedUrl._(
      raw: raw,
      scheme: scheme,
      userInfo: userInfo,
      host: Punycode.hostToUnicode(hostPart),
      port: port,
      path: path,
      query: query,
      fragment: fragment,
    );
  }

  static String registrableOf(String host) {
    if (_ipv4.hasMatch(host) || host.startsWith('[')) return host;
    final l = host.split('.');
    if (l.length <= 2) return host;
    final last2 = l.sublist(l.length - 2).join('.');
    if (kMultiPartSuffixes.contains(last2)) return l.sublist(l.length - 3).join('.');
    return last2;
  }

  String get hostAscii => Punycode.hostToAscii(host);
  bool get hostHasNonAscii => host.runes.any((r) => r > 0x7f);
  List<String> get labels => host.split('.');
  String get tld => labels.last;
  String get registrable => registrableOf(host);
  int get subdomainCount {
    final reg = registrable;
    if (reg == host) return 0;
    return labels.length - reg.split('.').length;
  }

  /// 0 = not an IP, 1 = plain IP, 2 = obfuscated IP (decimal / hex / octal forms).
  int get ipKind {
    if (host.startsWith('[')) return 1;
    if (_ipv4.hasMatch(host)) {
      final octalLike = host.split('.').any((p) => p.length > 1 && p.startsWith('0'));
      return octalLike ? 2 : 1;
    }
    if (RegExp(r'^\d{8,10}$').hasMatch(host)) return 2;
    if (RegExp(r'^0x[0-9a-f]+(?:\.0x[0-9a-f]+)*$').hasMatch(host)) return 2;
    if (host.contains('0x') &&
        RegExp(r'^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}$').hasMatch(host)) {
      return 2;
    }
    return 0;
  }

  bool get hasNonStandardPort => port != null && port != 80 && port != 443;

  List<MapEntry<String, String>> get params {
    if (query.isEmpty) return const [];
    final out = <MapEntry<String, String>>[];
    for (final part in query.split('&')) {
      if (part.isEmpty) continue;
      final i = part.indexOf('=');
      out.add(MapEntry(i < 0 ? part : part.substring(0, i), i < 0 ? '' : part.substring(i + 1)));
    }
    return out;
  }

  /// Parameters with pure tracking noise (utm_*, fbclid, gclid ...) removed.
  /// Everything else is kept: some parameters identify the real destination.
  List<MapEntry<String, String>> get cleanParams =>
      params.where((e) => !_isTracking(e.key)).toList();

  String get decodedPath => _tryDecode(path) ?? path;
  String get decodedQuery => _tryDecode(query) ?? query;

  /// True when decoding once leaves another layer of %XX escapes that decodes again.
  bool get doubleEncoded {
    final once = _tryDecode('$path?$query');
    if (once == null) return false;
    if (!RegExp(r'%[0-9a-fA-F]{2}').hasMatch(once)) return false;
    final twice = _tryDecode(once);
    return twice != null && twice != once;
  }

  /// URLs hidden inside parameters or the path (redirector chains), after up to 3 decodings.
  List<String> get nestedUrls {
    final out = <String>[];
    final sources = <String>[for (final e in cleanParams) e.value, path];
    final scheme = RegExp(r'https?://', caseSensitive: false);
    for (final s in sources) {
      var cur = s;
      for (var i = 0; i < 3; i++) {
        final d = _tryDecode(cur);
        if (d == null || d == cur) break;
        cur = d;
      }
      final m = scheme.firstMatch(cur);
      if (m != null) {
        out.add(cur.substring(m.start));
      } else if (cur.trimLeft().startsWith('//')) {
        out.add('http:${cur.trimLeft()}');
      }
    }
    return out;
  }

  int get keywordHits {
    final text = '$decodedPath $decodedQuery'.toLowerCase();
    var n = 0;
    for (final k in kUrlPathKeywords) {
      if (text.contains(k)) n++;
    }
    return n;
  }
}

/// Finds URLs in chat text (http(s)://, www., bare domains, IP addresses).
class UrlExtractor {
  static final RegExp _candidate = RegExp(
    r'(?:(?:https?|ftp)://|www\.)[^\s<>"\u201c\u201d\u2018\u2019]+'
    r'|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?(?:[/?#][^\s<>"\u201c\u201d\u2018\u2019]*)?'
    r'|(?:[a-z0-9\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff\u0900-\u097f\u0c00-\u0c7f]'
    r'(?:[a-z0-9\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff\u0900-\u097f\u0c00-\u0c7f-]{0,61}'
    r'[a-z0-9\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff\u0900-\u097f\u0c00-\u0c7f])?\.)+'
    r'(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})(?::\d{2,5})?'
    r'(?:[/?#][^\s<>"\u201c\u201d\u2018\u2019]*)?',
    caseSensitive: false,
  );

  static const String _trailing = '.,;:!?\'")]}>\u201d\u2019';

  static String _trim(String s) {
    var t = s;
    while (t.isNotEmpty && _trailing.contains(t[t.length - 1])) {
      final last = t[t.length - 1];
      if (last == ')' && '('.allMatches(t).length >= ')'.allMatches(t).length) break;
      t = t.substring(0, t.length - 1);
    }
    return t;
  }

  static List<String> extract(String text, {int max = 10}) {
    final out = <String>[];
    final seen = <String>{};
    for (final m in _candidate.allMatches(text)) {
      if (m.start > 0 && text[m.start - 1] == '@') continue; // e-mail address
      final s = _trim(m.group(0)!);
      if (s.length < 4) continue;
      final lower = s.toLowerCase();
      final hasScheme =
          lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('ftp://');
      if (!hasScheme && !lower.startsWith('www.')) {
        final p = ParsedUrl.parse(s);
        if (p == null) continue;
        if (p.ipKind == 0 && !kKnownTlds.contains(p.tld)) continue;
      }
      if (seen.add(lower)) out.add(s);
      if (out.length >= max) break;
    }
    return out;
  }
}
