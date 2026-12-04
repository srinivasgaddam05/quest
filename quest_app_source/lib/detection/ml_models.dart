import 'dart:convert';
import 'dart:math' as math;
import 'text_tokenizer.dart';
import 'url_features.dart';

double _sigmoid(double z) {
  final c = z.clamp(-30.0, 30.0).toDouble();
  return 1 / (1 + math.exp(-c));
}

/// Logistic regression over [UrlFeatures]. Weights come from tool/train_url_model.dart.
class UrlModel {
  UrlModel({required this.version, required this.weights, required this.bias});
  final String version;
  final List<double> weights;
  final double bias;

  /// Returns null if the file does not match this build's feature list (so a stale model is ignored).
  static UrlModel? fromJsonString(String source) {
    try {
      final j = jsonDecode(source) as Map<String, dynamic>;
      final names = (j['features'] as List).map((e) => e as String).toList();
      if (names.length != UrlFeatures.names.length) return null;
      for (var i = 0; i < names.length; i++) {
        if (names[i] != UrlFeatures.names[i]) return null;
      }
      return UrlModel(
        version: '${j['version']}',
        weights: (j['weights'] as List).map((e) => (e as num).toDouble()).toList(),
        bias: (j['bias'] as num).toDouble(),
      );
    } catch (_) {
      return null;
    }
  }

  double score(List<double> x) {
    var z = bias;
    for (var i = 0; i < weights.length && i < x.length; i++) {
      z += weights[i] * x[i];
    }
    return _sigmoid(z);
  }

  Map<String, dynamic> toJson({Map<String, dynamic>? metrics}) => {
        'kind': 'url_lr',
        'version': version,
        'features': UrlFeatures.names,
        'weights': weights,
        'bias': bias,
        'metrics': ?metrics,
      };
}

/// Multinomial Naive Bayes expressed as log-odds weights per token.
class TextModel {
  TextModel({required this.version, required this.prior, required this.weights});
  final String version;
  final double prior; // ln(P(spam)/P(ham))
  final Map<String, double> weights; // token -> ln(P(w|spam)/P(w|ham))

  static TextModel? fromJsonString(String source) {
    try {
      final j = jsonDecode(source) as Map<String, dynamic>;
      if (j['kind'] != 'text_nb') return null;
      final w = (j['weights'] as Map<String, dynamic>)
          .map((k, v) => MapEntry(k, (v as num).toDouble()));
      return TextModel(
        version: '${j['version']}',
        prior: (j['prior'] as num).toDouble(),
        weights: w,
      );
    } catch (_) {
      return null;
    }
  }

  double score(String text) {
    final counts = <String, int>{};
    for (final t in TextTokenizer.tokens(text)) {
      counts[t] = (counts[t] ?? 0) + 1;
    }
    var lo = prior;
    counts.forEach((t, c) {
      final w = weights[t];
      if (w != null) lo += w * (c > 3 ? 3 : c);
    });
    return _sigmoid(lo);
  }

  Map<String, dynamic> toJson({Map<String, dynamic>? metrics}) => {
        'kind': 'text_nb',
        'version': version,
        'prior': prior,
        'weights': weights,
        'metrics': ?metrics,
      };
}
