import 'dart:math' as math;
import 'lexicon.dart';
import 'ml_models.dart';
import 'shortener_resolver.dart';
import 'text_analyzer.dart';
import 'url_analyzer.dart';
import 'url_features.dart';
import 'url_parser.dart';

class DetectionConfig {
  const DetectionConfig({
    this.urlThreshold = 0.6,
    this.textThreshold = 0.6,
    this.resolveShorteners = true,
  });
  final double urlThreshold;
  final double textThreshold;
  final bool resolveShorteners;
}

class UrlFinding {
  final String url; // as it appeared in the message
  final double score;
  final double? mlScore;
  final List<String> reasons;
  const UrlFinding({required this.url, required this.score, this.mlScore, required this.reasons});
}

class ScanResult {
  final UrlFinding? link;
  final TextVerdict? text;
  const ScanResult({this.link, this.text});
  bool get flagged => link != null || text != null;
  static const ScanResult clean = ScanResult();
}

/// Pipeline: extract -> normalise -> allowlist -> (shortener) -> heuristics -> ML -> decision.
/// Pure Dart, runs on the recipient's device only.
class DetectionEngine {
  DetectionEngine({
    this.urlModel,
    this.textModel,
    this.resolver,
    this.config = const DetectionConfig(),
    Set<String> allowlist = const {},
  }) : _allowlist = allowlist.map((e) => e.toLowerCase()).toSet() {
    _text = TextAnalyzer(model: textModel, threshold: config.textThreshold);
  }

  final UrlModel? urlModel;
  final TextModel? textModel;
  final ShortenerResolver? resolver;
  final DetectionConfig config;
  late final TextAnalyzer _text;
  Set<String> _allowlist;

  /// Admin global allowlist: the ONLY true bypass (domain-level, fully audited on the server).
  set allowlist(Set<String> v) => _allowlist = v.map((e) => e.toLowerCase()).toSet();

  String get versionString => '$kHeuristicVersion-u${urlModel?.version ?? 0}-t${textModel?.version ?? 0}';

  bool _allowed(ParsedUrl p) {
    if (_allowlist.isEmpty) return false;
    final host = p.host;
    final reg = p.registrable;
    for (final a in _allowlist) {
      if (host == a || reg == a || host.endsWith('.$a')) return true;
    }
    return false;
  }

  Future<ScanResult> scan(String text) async {
    UrlFinding? worst;
    final urls = UrlExtractor.extract(text);
    for (final u in urls) {
      UrlFinding? f;
      try {
        f = await analyzeUrl(u);
      } catch (_) {
        // A failure while analysing a URL must not let it through silently.
        f = UrlFinding(url: u, score: 0.6, reasons: const ['ANALYSIS_FAILED']);
      }
      if (f != null && (worst == null || f.score > worst.score)) worst = f;
    }
    final tv = _text.analyze(text, hasUrl: urls.isNotEmpty);
    return ScanResult(link: worst, text: tv.flagged ? tv : null);
  }

  Future<UrlFinding?> analyzeUrl(String raw) async {
    var p = ParsedUrl.parse(raw);
    if (p == null) {
      // Cannot normalise: fail toward caution rather than silently passing it.
      return UrlFinding(url: raw, score: 0.6, reasons: const ['NORMALIZATION_FAILED']);
    }
    if (_allowed(p)) return null;

    var shortenerState = 0;
    if (isShortenerHost(p.host)) {
      shortenerState = 1;
      final r = resolver;
      if (config.resolveShorteners && r != null) {
        final res = await r.resolve(raw);
        final fp = res.finalUrl == null ? null : ParsedUrl.parse(res.finalUrl!);
        if (fp != null) {
          if (_allowed(fp)) return null;
          p = fp;
          shortenerState = 3;
        } else {
          shortenerState = 2;
        }
      }
    }

    final h = UrlAnalyzer.analyze(p, shortenerState: shortenerState);
    double? ml;
    final m = urlModel;
    if (m != null) {
      try {
        ml = m.score(UrlFeatures.extract(p, shortener: shortenerState > 0));
      } catch (_) {
        ml = null; // ML failure: heuristics only
      }
    }
    var combined = h.score;
    if (ml != null) combined = math.max(h.score, 0.5 * h.score + 0.5 * ml);
    final isSafe = kSafeDomains.contains(p.registrable);
    final flagged = combined >= config.urlThreshold || (ml != null && ml >= 0.95 && !isSafe);
    if (!flagged) return null;
    final reasons = <String>[...h.reasons];
    if (ml != null && ml >= 0.5) reasons.add('ML_HIGH');
    return UrlFinding(url: raw, score: math.min(1.0, combined), mlScore: ml, reasons: reasons);
  }
}
