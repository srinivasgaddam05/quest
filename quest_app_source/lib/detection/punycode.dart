/// RFC 3492 Punycode (the encoding behind internationalised domain names).
/// Pure Dart, no dependencies.
class Punycode {
  static const int _base = 36;
  static const int _tMin = 1;
  static const int _tMax = 26;
  static const int _skew = 38;
  static const int _damp = 700;
  static const int _initialBias = 72;
  static const int _initialN = 128;

  static int _adapt(int delta, int numPoints, bool first) {
    delta = first ? delta ~/ _damp : delta ~/ 2;
    delta += delta ~/ numPoints;
    var k = 0;
    while (delta > ((_base - _tMin) * _tMax) ~/ 2) {
      delta ~/= (_base - _tMin);
      k += _base;
    }
    return k + (((_base - _tMin + 1) * delta) ~/ (delta + _skew));
  }

  static int _digit(int cp) {
    if (cp >= 0x30 && cp <= 0x39) return cp - 22; // 0-9 -> 26..35
    if (cp >= 0x41 && cp <= 0x5A) return cp - 0x41; // A-Z
    if (cp >= 0x61 && cp <= 0x7A) return cp - 0x61; // a-z
    return -1;
  }

  static int _encodeDigit(int d) => d < 26 ? d + 0x61 : d + 22;

  /// Decodes the part of a label after "xn--". Returns null if malformed.
  static String? decode(String input) {
    final output = <int>[];
    var basicEnd = input.lastIndexOf('-');
    if (basicEnd < 0) basicEnd = 0;
    for (var j = 0; j < basicEnd; j++) {
      final c = input.codeUnitAt(j);
      if (c >= 0x80) return null;
      output.add(c);
    }
    var n = _initialN;
    var i = 0;
    var bias = _initialBias;
    var idx = basicEnd > 0 ? basicEnd + 1 : 0;
    while (idx < input.length) {
      final oldi = i;
      var w = 1;
      for (var k = _base;; k += _base) {
        if (idx >= input.length) return null;
        final digit = _digit(input.codeUnitAt(idx++));
        if (digit < 0) return null;
        i += digit * w;
        final t = k <= bias ? _tMin : (k >= bias + _tMax ? _tMax : k - bias);
        if (digit < t) break;
        w *= (_base - t);
        if (w > (1 << 40)) return null;
      }
      bias = _adapt(i - oldi, output.length + 1, oldi == 0);
      n += i ~/ (output.length + 1);
      i %= (output.length + 1);
      if (n > 0x10FFFF) return null;
      output.insert(i, n);
      i++;
    }
    return String.fromCharCodes(output);
  }

  /// Encodes a Unicode label (without the "xn--" prefix).
  static String? encode(String input) {
    final cps = input.runes.toList();
    final output = StringBuffer();
    var basicCount = 0;
    for (final c in cps) {
      if (c < 0x80) {
        output.writeCharCode(c);
        basicCount++;
      }
    }
    var h = basicCount;
    if (basicCount > 0) output.write('-');
    var n = _initialN;
    var delta = 0;
    var bias = _initialBias;
    while (h < cps.length) {
      var m = 0x7FFFFFFF;
      for (final c in cps) {
        if (c >= n && c < m) m = c;
      }
      delta += (m - n) * (h + 1);
      n = m;
      for (final c in cps) {
        if (c < n) delta++;
        if (c == n) {
          var q = delta;
          for (var k = _base;; k += _base) {
            final t = k <= bias ? _tMin : (k >= bias + _tMax ? _tMax : k - bias);
            if (q < t) break;
            output.writeCharCode(_encodeDigit(t + (q - t) % (_base - t)));
            q = (q - t) ~/ (_base - t);
          }
          output.writeCharCode(_encodeDigit(q));
          bias = _adapt(delta, h + 1, h == basicCount);
          delta = 0;
          h++;
        }
      }
      delta++;
      n++;
    }
    return output.toString();
  }

  /// "xn--" labels become Unicode (used for analysis); other labels are unchanged.
  static String hostToUnicode(String host) => host
      .split('.')
      .map((l) => l.startsWith('xn--') ? (decode(l.substring(4)) ?? l) : l)
      .join('.');

  /// Unicode labels become "xn--" labels.
  static String hostToAscii(String host) => host.split('.').map((l) {
        if (l.runes.every((r) => r < 0x80)) return l;
        final e = encode(l);
        return e == null ? l : 'xn--$e';
      }).join('.');
}
