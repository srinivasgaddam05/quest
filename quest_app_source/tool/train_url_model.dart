// Trains the URL classifier (logistic regression) and writes assets/models/url_model.json.
// Features come from lib/detection/url_features.dart, the SAME code the app uses.
//
//   dart run tool/train_url_model.dart --file urls.csv --url-col URL --label-col label --malicious 0
//
//   --malicious  which label value(s) mean malicious/phishing, comma separated (default 1).
//                CHECK YOUR DATASET'S DOCUMENTATION: some datasets use 1 for legitimate.
//   --keep-scheme  keep the http/https features (default: ignored, because many datasets
//                store phishing and benign URLs with different scheme conventions).
// Data split: 70% train / 15% validation / 15% test (fixed seed). Test is only reported.
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'package:quest_app/detection/ml_models.dart';
import 'package:quest_app/detection/shortener_resolver.dart';
import 'package:quest_app/detection/url_features.dart';
import 'package:quest_app/detection/url_parser.dart';

List<String> _splitCsv(String line) {
  final out = <String>[];
  final sb = StringBuffer();
  var quoted = false;
  for (var i = 0; i < line.length; i++) {
    final c = line[i];
    if (quoted) {
      if (c == '"') {
        if (i + 1 < line.length && line[i + 1] == '"') {
          sb.write('"');
          i++;
        } else {
          quoted = false;
        }
      } else {
        sb.write(c);
      }
    } else if (c == '"') {
      quoted = true;
    } else if (c == ',') {
      out.add(sb.toString());
      sb.clear();
    } else {
      sb.write(c);
    }
  }
  out.add(sb.toString());
  return out;
}

class _Row {
  _Row(this.x, this.y);
  final List<double> x;
  final int y; // 1 = malicious
}

double _sigmoid(double z) => 1 / (1 + math.exp(-z.clamp(-30.0, 30.0).toDouble()));

void main(List<String> args) {
  String? file;
  var urlCol = 'url';
  var labelCol = 'label';
  var malicious = <String>{'1'};
  var keepScheme = false;
  var out = 'assets/models/url_model.json';
  var maxRows = 400000;
  for (var i = 0; i < args.length; i++) {
    final a = args[i];
    if (a == '--file' && i + 1 < args.length) file = args[++i];
    if (a == '--url-col' && i + 1 < args.length) urlCol = args[++i].toLowerCase();
    if (a == '--label-col' && i + 1 < args.length) labelCol = args[++i].toLowerCase();
    if (a == '--malicious' && i + 1 < args.length) {
      malicious = args[++i].split(',').map((e) => e.trim().toLowerCase()).toSet();
    }
    if (a == '--keep-scheme') keepScheme = true;
    if (a == '--out' && i + 1 < args.length) out = args[++i];
    if (a == '--max' && i + 1 < args.length) maxRows = int.parse(args[++i]);
  }
  if (file == null) {
    stderr.writeln('Usage: dart run tool/train_url_model.dart --file urls.csv --url-col URL --label-col label --malicious 0');
    exit(64);
  }

  final lines = const LineSplitter().convert(utf8.decode(File(file).readAsBytesSync(), allowMalformed: true));
  final header = _splitCsv(lines.first).map((e) => e.trim().toLowerCase()).toList();
  final ui = header.indexOf(urlCol);
  final li = header.indexOf(labelCol);
  if (ui < 0 || li < 0) {
    stderr.writeln('Columns not found. Header was: $header');
    exit(65);
  }

  final rows = <_Row>[];
  for (var n = 1; n < lines.length && rows.length < maxRows; n++) {
    final cells = _splitCsv(lines[n]);
    if (cells.length <= ui || cells.length <= li) continue;
    var url = cells[ui].trim();
    if (url.isEmpty) continue;
    if (!keepScheme) url = url.replaceFirst(RegExp(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://'), '');
    final p = ParsedUrl.parse(url);
    if (p == null) continue;
    final y = malicious.contains(cells[li].trim().toLowerCase()) ? 1 : 0;
    rows.add(_Row(UrlFeatures.extract(p, shortener: isShortenerHost(p.host)), y));
  }
  final pos = rows.where((r) => r.y == 1).length;
  stdout.writeln('Loaded ${rows.length} URLs: $pos malicious, ${rows.length - pos} benign');
  if (pos < 50 || rows.length - pos < 50) {
    stderr.writeln('Need at least 50 of each class. Check --malicious and column names.');
    exit(65);
  }

  final rnd = math.Random(42);
  final p1 = rows.where((r) => r.y == 1).toList()..shuffle(rnd);
  final p0 = rows.where((r) => r.y == 0).toList()..shuffle(rnd);
  List<_Row> part(List<_Row> l, double a, double b) =>
      l.sublist((l.length * a).floor(), (l.length * b).floor());
  final train = [...part(p1, 0, 0.7), ...part(p0, 0, 0.7)];
  final val = [...part(p1, 0.7, 0.85), ...part(p0, 0.7, 0.85)];
  final test = [...part(p1, 0.85, 1.0), ...part(p0, 0.85, 1.0)];
  stdout.writeln('Split: train=${train.length} validation=${val.length} test=${test.length}');

  final d = UrlFeatures.names.length;
  final w = List<double>.filled(d, 0.0);
  var b = 0.0;
  final nPos = train.where((r) => r.y == 1).length;
  final posWeight = (train.length - nPos) / nPos; // balance the classes
  const epochs = 25;
  const l2 = 1e-4;
  for (var e = 0; e < epochs; e++) {
    final lr = 0.3 / (1 + e * 0.5);
    train.shuffle(rnd);
    for (final r in train) {
      var z = b;
      for (var j = 0; j < d; j++) {
        z += w[j] * r.x[j];
      }
      final err = (_sigmoid(z) - r.y) * (r.y == 1 ? posWeight : 1.0);
      for (var j = 0; j < d; j++) {
        w[j] -= lr * (err * r.x[j] + l2 * w[j]);
      }
      b -= lr * err;
    }
  }
  final model = UrlModel(version: '1', weights: w, bias: b);

  Map<String, dynamic> evaluate(String name, List<_Row> set) {
    var tp = 0, fp = 0, tn = 0, fn = 0;
    for (final r in set) {
      final pred = model.score(r.x) >= 0.5;
      if (r.y == 1 && pred) tp++;
      if (r.y == 1 && !pred) fn++;
      if (r.y == 0 && pred) fp++;
      if (r.y == 0 && !pred) tn++;
    }
    final precision = tp + fp == 0 ? 0.0 : tp / (tp + fp);
    final recall = tp + fn == 0 ? 0.0 : tp / (tp + fn);
    final f1 = precision + recall == 0 ? 0.0 : 2 * precision * recall / (precision + recall);
    final fpr = fp + tn == 0 ? 0.0 : fp / (fp + tn);
    stdout.writeln('--- $name (threshold 0.5)');
    stdout.writeln('precision=${precision.toStringAsFixed(3)} recall=${recall.toStringAsFixed(3)} '
        'f1=${f1.toStringAsFixed(3)} false-positive-rate=${fpr.toStringAsFixed(3)}');
    stdout.writeln('confusion matrix: TP=$tp FP=$fp TN=$tn FN=$fn');
    return {'precision': precision, 'recall': recall, 'f1': f1, 'fpr': fpr, 'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn, 'n': set.length};
  }

  evaluate('VALIDATION', val);
  final testMetrics = evaluate('TEST', test);

  final f = File(out)..createSync(recursive: true);
  f.writeAsStringSync(jsonEncode(model.toJson(metrics: {'test': testMetrics})));
  stdout.writeln('Wrote $out');
}
