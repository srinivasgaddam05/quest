import 'lexicon.dart';
import 'url_parser.dart';

/// Numeric features for the optional URL classifier. The SAME code is used by the app and by
/// tool/train_url_model.dart, so training and inference can never drift apart.
class UrlFeatures {
  static const List<String> names = [
    'len_url', 'len_host', 'dots', 'subdomains', 'ip', 'at', 'https', 'http', 'hyphens',
    'digits_ratio', 'entropy_host', 'len_path', 'len_query', 'num_params', 'tld_high',
    'tld_med', 'shortener', 'idn', 'nested', 'port', 'kw_count', 'pct_encoded',
  ];

  static double _min(num a, num b) => (a < b ? a : b).toDouble();

  static List<double> extract(ParsedUrl p, {required bool shortener}) {
    final host = p.host;
    final digits = host.runes.where((r) => r >= 0x30 && r <= 0x39).length;
    return <double>[
      _min(p.raw.length, 300) / 100,
      _min(host.length, 100) / 50,
      _min('.'.allMatches(host).length, 10) / 5,
      _min(p.subdomainCount, 8) / 4,
      p.ipKind > 0 ? 1.0 : 0.0,
      p.userInfo.isNotEmpty ? 1.0 : 0.0,
      p.scheme == 'https' ? 1.0 : 0.0,
      p.scheme == 'http' ? 1.0 : 0.0,
      _min('-'.allMatches(host).length, 8) / 4,
      host.isEmpty ? 0.0 : digits / host.length,
      shannonEntropy(host) / 4.5,
      _min(p.path.length, 200) / 100,
      _min(p.query.length, 300) / 100,
      _min(p.cleanParams.length, 10) / 5,
      kHighRiskTlds.contains(p.tld) ? 1.0 : 0.0,
      kMediumRiskTlds.contains(p.tld) ? 1.0 : 0.0,
      shortener ? 1.0 : 0.0,
      (p.hostHasNonAscii || p.host.contains('xn--')) ? 1.0 : 0.0,
      p.nestedUrls.isNotEmpty ? 1.0 : 0.0,
      p.hasNonStandardPort ? 1.0 : 0.0,
      _min(p.keywordHits, 4) / 4,
      _min('%'.allMatches(p.raw).length, 30) / 10,
    ];
  }
}
