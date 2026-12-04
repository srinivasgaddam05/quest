// This command-line tool intentionally prints its evaluation summary.
// ignore_for_file: avoid_print
// Scores the EXISTING Quest detector on a labelled TSV file and prints
// precision, recall, F1, false-positive rate and a confusion matrix per component.
//
//   dart run tool/evaluate.dart --file tool/data/eval_template.tsv
//
// Options
//   --file <tsv>          labelled data (repeat the option to use several files)
//   --split dev|test|all  which rows to score (default: all). Tune on dev, report on test.
//   --errors              also print every wrongly classified row
//   --csv <path>          write one line per row (expected, predicted, score) as UTF-8 CSV
//   --url-model <json>    optional URL ML model (default: heuristics only)
//   --text-model <json>   optional English text ML model (default: heuristics only)
//   --resolve-shorteners  really follow short links over the network (default: OFF, so the
//                         numbers are repeatable). Off means a short link is judged by its
//                         shortener signal only.
//
// File format: tab-separated, first line is a header. Columns (any order, "text" must be LAST):
//   type      link | text | msg      link = one URL, text = message without link judged as text,
//                                    msg = a whole message, judged as "would a popup appear"
//   lang      en | hi | te | hinglish | - (only used for text and msg rows)
//   set       free tag, e.g. normal | adversarial | benign-edge | real
//   split     dev | test (empty = dev)
//   label     scam | benign   (spam / ham are also accepted)
//   category  optional, text/msg scam rows only: OTP_SCAM | LOTTERY_SCAM | BANK_ALERT_SCAM |
//             URGENCY_THREAT | OTHER_TEXT_SCAM
//   text      the URL or message
// Lines starting with # and empty lines are ignored.
import 'dart:convert';
import 'dart:io';
import 'package:quest_app/detection/detection_engine.dart';
import 'package:quest_app/detection/ml_models.dart';
import 'package:quest_app/detection/shortener_resolver.dart';

class Sample {
  Sample({
    required this.line,
    required this.type,
    required this.lang,
    required this.set,
    required this.split,
    required this.scam,
    required this.category,
    required this.text,
  });
  final int line;
  final String type;
  final String lang;
  final String set;
  final String split;
  final bool scam;
  final String category;
  final String text;
}

class Result {
  Result(this.s, this.predicted, this.score, this.predCategory, this.reasons);
  final Sample s;
  final bool predicted;
  final double score;
  final String? predCategory;
  final List<String> reasons;
  bool get correct => s.scam == predicted;
}

class Counts {
  int tp = 0, fp = 0, tn = 0, fn = 0;
  void add(bool actual, bool pred) {
    if (actual && pred) tp++;
    if (!actual && pred) fp++;
    if (!actual && !pred) tn++;
    if (actual && !pred) fn++;
  }

  int get n => tp + fp + tn + fn;
  double? get precision => (tp + fp) == 0 ? null : tp / (tp + fp);
  double? get recall => (tp + fn) == 0 ? null : tp / (tp + fn);
  double? get fpr => (fp + tn) == 0 ? null : fp / (fp + tn);
  double? get accuracy => n == 0 ? null : (tp + tn) / n;
  double? get f1 {
    final p = precision, r = recall;
    if (p == null || r == null || (p + r) == 0) return null;
    return 2 * p * r / (p + r);
  }
}

String f(double? v) => v == null ? 'n/a' : v.toStringAsFixed(3);

String csvCell(String v) => '"${v.replaceAll('"', '""')}"';

String clip(String s, int n) {
  final one = s.replaceAll(RegExp(r'\s+'), ' ');
  return one.length <= n ? one : '${one.substring(0, n)}...';
}

List<Sample> loadFile(String path) {
  final raw = utf8.decode(File(path).readAsBytesSync(), allowMalformed: true).replaceFirst('\uFEFF', '');
  final lines = const LineSplitter().convert(raw);
  List<String>? header;
  final out = <Sample>[];
  for (var i = 0; i < lines.length; i++) {
    final line = lines[i];
    if (line.trim().isEmpty || line.startsWith('#')) continue;
    if (header == null) {
      header = line.split('\t').map((e) => e.trim().toLowerCase()).toList();
      for (final need in ['type', 'label', 'text']) {
        if (!header.contains(need)) {
          stderr.writeln('$path: header is missing the "$need" column');
          exit(64);
        }
      }
      if (header.last != 'text') {
        stderr.writeln('$path: the "text" column must be the LAST column');
        exit(64);
      }
      continue;
    }
    final parts = line.split('\t');
    if (parts.length < header.length) {
      stderr.writeln('$path line ${i + 1}: expected ${header.length} columns, found ${parts.length} - skipped');
      continue;
    }
    // Everything from the text column onwards is the text (so stray tabs inside it are kept).
    final cells = <String, String>{};
    for (var c = 0; c < header.length - 1; c++) {
      cells[header[c]] = parts[c].trim();
    }
    cells['text'] = parts.sublist(header.length - 1).join(' ').trim();
    final label = (cells['label'] ?? '').toLowerCase();
    final isScam = label == 'scam' || label == 'spam';
    final isBenign = label == 'benign' || label == 'ham';
    if (!isScam && !isBenign) {
      stderr.writeln('$path line ${i + 1}: label must be scam or benign - skipped');
      continue;
    }
    final type = (cells['type'] ?? '').toLowerCase();
    if (!{'link', 'text', 'msg'}.contains(type)) {
      stderr.writeln('$path line ${i + 1}: type must be link, text or msg - skipped');
      continue;
    }
    if ((cells['text'] ?? '').isEmpty) continue;
    final split = (cells['split'] ?? '').toLowerCase();
    out.add(Sample(
      line: i + 1,
      type: type,
      lang: (cells['lang'] ?? '-').isEmpty ? '-' : cells['lang']!.toLowerCase(),
      set: (cells['set'] ?? '').isEmpty ? 'untagged' : cells['set']!,
      split: split.isEmpty ? 'dev' : split,
      scam: isScam,
      category: (cells['category'] ?? '').toUpperCase(),
      text: cells['text']!,
    ));
  }
  return out;
}

void report(String title, List<Result> rs) {
  final c = Counts();
  for (final r in rs) {
    c.add(r.s.scam, r.predicted);
  }
  print('');
  print('== $title  (n=${c.n}: ${c.tp + c.fn} scam, ${c.tn + c.fp} benign)');
  print('                  predicted scam   predicted benign');
  print('   actual scam    ${c.tp.toString().padLeft(10)}       ${c.fn.toString().padLeft(10)}     (TP, FN)');
  print('   actual benign  ${c.fp.toString().padLeft(10)}       ${c.tn.toString().padLeft(10)}     (FP, TN)');
  print('   precision ${f(c.precision)}   recall ${f(c.recall)}   F1 ${f(c.f1)}   '
      'false-positive rate ${f(c.fpr)}   accuracy ${f(c.accuracy)}');
  if (c.tp + c.fn < 10 || c.tn + c.fp < 10) {
    print('   WARNING: fewer than 10 scam or fewer than 10 benign rows - treat these numbers as indicative only.');
  }
  // Category accuracy: only rows that are real scams, flagged, and have a category in the file.
  final cat = rs.where((r) => r.s.scam && r.predicted && r.s.category.isNotEmpty && r.s.type != 'link').toList();
  if (cat.isNotEmpty) {
    final ok = cat.where((r) => r.predCategory == r.s.category).length;
    print('   category correct on flagged scams: $ok of ${cat.length}');
  }
}

Future<void> main(List<String> args) async {
  final files = <String>[];
  var splitFilter = 'all';
  var showErrors = false;
  String? csvPath, urlModelPath, textModelPath;
  var resolve = false;
  for (var i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--file':
        if (i + 1 < args.length) files.add(args[++i]);
      case '--split':
        if (i + 1 < args.length) splitFilter = args[++i].toLowerCase();
      case '--errors':
        showErrors = true;
      case '--csv':
        if (i + 1 < args.length) csvPath = args[++i];
      case '--url-model':
        if (i + 1 < args.length) urlModelPath = args[++i];
      case '--text-model':
        if (i + 1 < args.length) textModelPath = args[++i];
      case '--resolve-shorteners':
        resolve = true;
    }
  }
  if (files.isEmpty || !{'all', 'dev', 'test'}.contains(splitFilter)) {
    stderr.writeln('Usage: dart run tool/evaluate.dart --file <tsv> [--split dev|test|all] [--errors] '
        '[--csv out.csv] [--url-model json] [--text-model json] [--resolve-shorteners]');
    exit(64);
  }

  final urlModel = urlModelPath == null ? null : UrlModel.fromJsonString(File(urlModelPath).readAsStringSync());
  final textModel = textModelPath == null ? null : TextModel.fromJsonString(File(textModelPath).readAsStringSync());
  final engine = DetectionEngine(
    urlModel: urlModel,
    textModel: textModel,
    resolver: resolve ? ShortenerResolver() : null,
    config: DetectionConfig(resolveShorteners: resolve),
  );

  var samples = <Sample>[];
  for (final p in files) {
    samples.addAll(loadFile(p));
  }
  if (splitFilter != 'all') samples = samples.where((s) => s.split == splitFilter).toList();
  if (samples.isEmpty) {
    stderr.writeln('No usable rows found.');
    exit(1);
  }

  final results = <Result>[];
  for (final s in samples) {
    try {
      if (s.type == 'link') {
        final fnd = await engine.analyzeUrl(s.text);
        results.add(Result(s, fnd != null, fnd?.score ?? 0.0, null, fnd?.reasons ?? const []));
      } else {
        final r = await engine.scan(s.text);
        final flagged = s.type == 'text' ? r.text != null : r.flagged;
        final score = s.type == 'text'
            ? (r.text?.score ?? 0.0)
            : [r.link?.score ?? 0.0, r.text?.score ?? 0.0].reduce((a, b) => a > b ? a : b);
        final reasons = <String>[if (r.link != null) ...r.link!.reasons, if (r.text != null) 'TEXT:${r.text!.category}'];
        results.add(Result(s, flagged, score, r.text?.category, reasons));
      }
    } catch (e) {
      stderr.writeln('line ${s.line}: detector threw "$e" - counted as NOT flagged');
      results.add(Result(s, false, 0.0, null, const ['EVAL_ERROR']));
    }
  }

  print('Quest detector evaluation');
  print('detector version : ${engine.versionString}');
  print('thresholds       : url ${engine.config.urlThreshold}, text ${engine.config.textThreshold}');
  print('shortener lookups: ${resolve ? 'ON (network, not repeatable)' : 'OFF'}');
  print('files            : ${files.join(', ')}');
  print('rows scored      : ${results.length} (split: $splitFilter)');

  List<Result> pick(bool Function(Result) t) => results.where(t).toList();

  report('LINK decision (all link rows)', pick((r) => r.s.type == 'link'));
  final linkSets = results.where((r) => r.s.type == 'link').map((r) => r.s.set).toSet().toList()..sort();
  if (linkSets.length > 1) {
    for (final st in linkSets) {
      report('LINK, set "$st"', pick((r) => r.s.type == 'link' && r.s.set == st));
    }
  }
  report('TEXT heuristic (all languages)', pick((r) => r.s.type == 'text'));
  final langs = results.where((r) => r.s.type == 'text').map((r) => r.s.lang).toSet().toList()..sort();
  for (final l in langs) {
    report('TEXT, language "$l"', pick((r) => r.s.type == 'text' && r.s.lang == l));
  }
  if (results.any((r) => r.s.type == 'msg')) {
    report('MESSAGE decision (link OR text would trigger the popup)', pick((r) => r.s.type == 'msg'));
  }

  print('');
  print('Note: ML components are only scored if you pass --url-model / --text-model; '
      'without them the numbers above are for the heuristic layer.');

  if (showErrors) {
    print('');
    print('== Wrongly classified rows');
    var any = false;
    for (final r in results.where((r) => !r.correct)) {
      any = true;
      final kind = r.s.scam ? 'MISSED (false negative)' : 'FALSE ALARM (false positive)';
      print('line ${r.s.line} [${r.s.type}/${r.s.lang}/${r.s.set}] $kind score ${r.score.toStringAsFixed(2)}');
      print('   ${clip(r.s.text, 110)}');
      if (r.reasons.isNotEmpty) print('   reasons: ${r.reasons.join(', ')}');
    }
    if (!any) print('none');
  }

  if (csvPath != null) {
    final sb = StringBuffer('\uFEFF');
    sb.writeln('line,type,lang,set,split,expected,predicted,correct,score,expected_category,predicted_category,reasons,text');
    for (final r in results) {
      sb.writeln([
        r.s.line,
        r.s.type,
        r.s.lang,
        csvCell(r.s.set),
        r.s.split,
        r.s.scam ? 'scam' : 'benign',
        r.predicted ? 'scam' : 'benign',
        r.correct ? 'yes' : 'NO',
        r.score.toStringAsFixed(3),
        r.s.category,
        r.predCategory ?? '',
        csvCell(r.reasons.join(' ')),
        csvCell(r.s.text),
      ].join(','));
    }
    File(csvPath).writeAsBytesSync(utf8.encode(sb.toString()));
    print('');
    print('Per-row results written to $csvPath');
  }
}
