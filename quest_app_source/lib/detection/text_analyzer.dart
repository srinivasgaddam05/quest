import 'lexicon.dart';
import 'ml_models.dart';
import 'text_tokenizer.dart';

class TextVerdict {
  final bool flagged;
  final String? category; // one of the five fixed enum values, never free text
  final double score;
  final double heuristicScore;
  final double? mlScore;
  const TextVerdict({
    required this.flagged,
    required this.category,
    required this.score,
    required this.heuristicScore,
    required this.mlScore,
  });
}

class _Compiled {
  _Compiled(PhraseRule r)
      : category = r.category,
        weight = r.weight,
        phrase = TextNormalizer.normalize(r.phrase),
        boundary = r.phrase.runes.every((c) => c < 0x0900);
  final String category;
  final double weight;
  final String phrase;
  final bool boundary; // whole-word match for Latin text; plain substring for Indic scripts
}

class TextNormalizer {
  static final RegExp _zeroWidth = RegExp('[\u200b\u200c\u200d\u2060\ufeff]');
  static final RegExp _punct =
      RegExp('[.,!?;:"\'()\\[\\]{}<>|*_~`\u0964\u0965\u2018\u2019\u201c\u201d\u2013\u2014\u2026]');
  static final RegExp _spaces = RegExp(r'\s+');

  /// For matching only. The original text is never altered for display.
  static String normalize(String s) {
    var t = s.toLowerCase();
    t = t.replaceAll(_zeroWidth, '');
    t = t.replaceAll(_punct, ' ');
    return t.replaceAll(_spaces, ' ').trim();
  }
}

/// Multilingual (English / Hinglish / Hindi / Telugu) phrase heuristics plus an optional
/// English-only ML score. Output is a fixed category + numbers; raw text never leaves this class.
class TextAnalyzer {
  TextAnalyzer({this.model, this.threshold = 0.6});
  final TextModel? model;
  final double threshold;

  /// ML alone may flag only when it is very sure (protects against promo-spam false alarms).
  static const double mlAloneThreshold = 0.97;

  static final List<_Compiled> _rules = kPhraseRules.map((r) => _Compiled(r)).toList();
  static final RegExp _credentialRequest = RegExp(
    r'\b(?:share|send|tell|give|provide|read|forward)\b(?: \w+){0,3} (?:otp|pin|cvv|cvc|password|passcode|card number|upi pin|mpin)\b',
  );

  static int _indexOf(String norm, _Compiled r) {
    if (!r.boundary) return norm.indexOf(r.phrase);
    var start = 0;
    while (true) {
      final i = norm.indexOf(r.phrase, start);
      if (i < 0) return -1;
      final end = i + r.phrase.length;
      final before = i == 0 || norm[i - 1] == ' ';
      final after = end >= norm.length || norm[end] == ' ';
      if (before && after) return i;
      start = i + 1;
    }
  }

  /// "never share your OTP" is a warning, not a request.
  static bool _negated(String norm, int index) {
    final from = index - 30 < 0 ? 0 : index - 30;
    final window = ' ${norm.substring(from, index)}';
    for (final n in kNegators) {
      if (window.contains(' $n ')) return true;
    }
    return false;
  }

  ({double score, String? category}) _heuristics(String text, bool hasUrl) {
    final norm = TextNormalizer.normalize(text);
    if (norm.isEmpty) return (score: 0.0, category: null);
    final byCat = <String, List<double>>{};
    for (final r in _rules) {
      final i = _indexOf(norm, r);
      if (i < 0) continue;
      if (r.category == kCatOtp && _negated(norm, i)) continue;
      byCat.putIfAbsent(r.category, () => <double>[]).add(r.weight);
    }
    final cred = _credentialRequest.firstMatch(norm);
    if (cred != null && !_negated(norm, cred.start)) {
      byCat.putIfAbsent(kCatOtp, () => <double>[]).add(0.8);
    }
    if (byCat.isEmpty) return (score: 0.0, category: null);

    final catScore = <String, double>{};
    byCat.forEach((cat, ws) {
      ws.sort((a, b) => b.compareTo(a));
      final s = ws.first + 0.1 * (ws.length - 1);
      catScore[cat] = s > 1.0 ? 1.0 : s;
    });
    var best = catScore.entries.first;
    for (final e in catScore.entries) {
      if (e.value > best.value) best = e;
    }
    var category = best.key;
    // Prefer a specific category over generic urgency when it is reasonably strong.
    if (category == kCatUrgency) {
      for (final e in catScore.entries) {
        if (e.key != kCatUrgency && e.value >= 0.5) {
          category = e.key;
          break;
        }
      }
    }
    var score = best.value + 0.1 * (catScore.length - 1);
    if (hasUrl && best.value >= 0.35) score += 0.15;
    if (score > 1.0) score = 1.0;
    return (score: score, category: category);
  }

  TextVerdict analyze(String text, {required bool hasUrl}) {
    final h = _heuristics(text, hasUrl);
    double? ml;
    final m = model;
    if (m != null && TextTokenizer.isMostlyEnglish(text)) {
      try {
        ml = m.score(text);
      } catch (_) {
        ml = null; // ML failure: fall back to heuristics only
      }
    }
    var combined = h.score;
    if (ml != null) {
      final blend = 0.6 * h.score + 0.4 * ml;
      if (blend > combined) combined = blend;
    }
    final flagged = combined >= threshold || (ml != null && ml >= mlAloneThreshold);
    return TextVerdict(
      flagged: flagged,
      category: flagged ? (h.category ?? kCatOther) : null,
      score: combined,
      heuristicScore: h.score,
      mlScore: ml,
    );
  }
}
