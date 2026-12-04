/// Shared by the app and tool/train_text_model.dart so training and inference match exactly.
class TextTokenizer {
  static final RegExp _url = RegExp(r'(?:https?://|www\.)\S+', caseSensitive: false);
  static final RegExp _digits = RegExp(r'\d+');
  static final RegExp _split = RegExp(r'[^a-z0-9_]+');

  static List<String> tokens(String text) {
    var t = text.toLowerCase().replaceAll(_url, ' urltoken ');
    t = t.replaceAllMapped(_digits, (m) => m.group(0)!.length >= 5 ? ' longnum ' : ' num ');
    return t.split(_split).where((w) => w.length >= 2).toList();
  }

  /// The ML text model is English-only (by design). True when the message is mostly Latin letters.
  static bool isMostlyEnglish(String text) {
    var ascii = 0;
    var other = 0;
    for (final r in text.runes) {
      if ((r >= 0x41 && r <= 0x5a) || (r >= 0x61 && r <= 0x7a)) {
        ascii++;
      } else if (r >= 0x0370) {
        other++;
      }
    }
    return ascii >= 8 && ascii / (ascii + other) >= 0.8;
  }
}
