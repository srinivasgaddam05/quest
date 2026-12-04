// Trains the English text-scam model (multinomial Naive Bayes) and writes
// assets/models/text_model.json. Uses the SAME tokenizer as the app.
//
//   dart run tool/train_text_model.dart --file path/SMSSpamCollection --file tool/data/team_examples.tsv
//
// Input files: one example per line, "spam<TAB>text" or "ham<TAB>text".
// Data split: 70% train / 15% validation / 15% test (stratified, fixed seed).
// The test split is never used to make any decision here, only to report metrics.
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'package:quest_app/detection/ml_models.dart';
import 'package:quest_app/detection/text_tokenizer.dart';

class _Doc {
  _Doc(this.spam, this.text);
  final bool spam;
  final String text;
}

void main(List<String> args) {
  final files = <String>[];
  var out = 'assets/models/text_model.json';
  for (var i = 0; i < args.length; i++) {
    if (args[i] == '--file' && i + 1 < args.length) {
      files.add(args[++i]);
    } else if (args[i] == '--out' && i + 1 < args.length) {
      out = args[++i];
    }
  }
  if (files.isEmpty) {
    stderr.writeln('Usage: dart run tool/train_text_model.dart --file <tsv> [--file <tsv> ...] [--out <json>]');
    exit(64);
  }

  final docs = <_Doc>[];
  for (final f in files) {
    final text = utf8.decode(File(f).readAsBytesSync(), allowMalformed: true);
    for (final line in const LineSplitter().convert(text)) {
      final tab = line.indexOf('\t');
      if (tab <= 0) continue;
      final label = line.substring(0, tab).trim().toLowerCase();
      final body = line.substring(tab + 1).trim();
      if (body.isEmpty) continue;
      if (label == 'spam') docs.add(_Doc(true, body));
      if (label == 'ham') docs.add(_Doc(false, body));
    }
  }
  final spamAll = docs.where((d) => d.spam).toList();
  final hamAll = docs.where((d) => !d.spam).toList();
  stdout.writeln('Loaded ${docs.length} examples: ${spamAll.length} spam, ${hamAll.length} ham');
  if (spamAll.length < 20 || hamAll.length < 20) {
    stderr.writeln('Not enough data. Add the SMS Spam Collection file (see README_CHUNK3.md).');
    exit(65);
  }

  final rnd = math.Random(42);
  spamAll.shuffle(rnd);
  hamAll.shuffle(rnd);
  List<_Doc> part(List<_Doc> l, double a, double b) =>
      l.sublist((l.length * a).floor(), (l.length * b).floor());
  final train = [...part(spamAll, 0, 0.7), ...part(hamAll, 0, 0.7)];
  final val = [...part(spamAll, 0.7, 0.85), ...part(hamAll, 0.7, 0.85)];
  final test = [...part(spamAll, 0.85, 1.0), ...part(hamAll, 0.85, 1.0)];
  stdout.writeln('Split: train=${train.length} validation=${val.length} test=${test.length}');

  // ---- train
  final cs = <String, int>{};
  final ch = <String, int>{};
  var nSpamDocs = 0;
  var nHamDocs = 0;
  for (final d in train) {
    final counts = <String, int>{};
    for (final t in TextTokenizer.tokens(d.text)) {
      counts[t] = (counts[t] ?? 0) + 1;
    }
    final target = d.spam ? cs : ch;
    counts.forEach((t, c) => target[t] = (target[t] ?? 0) + (c > 3 ? 3 : c));
    if (d.spam) {
      nSpamDocs++;
    } else {
      nHamDocs++;
    }
  }
  final vocab = <String>{...cs.keys, ...ch.keys}
      .where((t) => (cs[t] ?? 0) + (ch[t] ?? 0) >= 3)
      .toList();
  final v = vocab.length;
  final totalS = vocab.fold<int>(0, (a, t) => a + (cs[t] ?? 0));
  final totalH = vocab.fold<int>(0, (a, t) => a + (ch[t] ?? 0));
  final weights = <String, double>{};
  for (final t in vocab) {
    final lw = math.log(((cs[t] ?? 0) + 1) / (totalS + v)) - math.log(((ch[t] ?? 0) + 1) / (totalH + v));
    if (lw.abs() >= 0.15) weights[t] = double.parse(lw.toStringAsFixed(4));
  }
  final model = TextModel(
    version: '1',
    prior: math.log(nSpamDocs / nHamDocs),
    weights: weights,
  );
  stdout.writeln('Vocabulary kept: ${weights.length} tokens');

  Map<String, dynamic> evaluate(String name, List<_Doc> set) {
    var tp = 0, fp = 0, tn = 0, fn = 0;
    for (final d in set) {
      final pred = model.score(d.text) >= 0.5;
      if (d.spam && pred) tp++;
      if (d.spam && !pred) fn++;
      if (!d.spam && pred) fp++;
      if (!d.spam && !pred) tn++;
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
  stdout.writeln('Wrote $out (${f.lengthSync()} bytes)');
}
