import 'dart:async';
import 'dart:io';
import 'package:flutter/foundation.dart' show kIsWeb;
import 'lexicon.dart';
import 'url_parser.dart';

class ResolveResult {
  final String? finalUrl; // null = could not resolve
  const ResolveResult(this.finalUrl);
}

bool isShortenerHost(String host) {
  final h = host.toLowerCase();
  final reg = ParsedUrl.registrableOf(h);
  if (kBrandedShorteners.contains(h) || kBrandedShorteners.contains(reg)) return false;
  return kShorteners.contains(h) || kShorteners.contains(reg);
}

/// Follows a shortened link's redirects WITHOUT loading the page body.
///
/// PRIVACY: the shortening service (and anyone on the network path) can see that this device
/// looked the link up, and the device's IP address. No cookies, no identifiers and no message
/// content are sent. Quest's own server is never involved. This is disclosed in the README.
class ShortenerResolver {
  ShortenerResolver({this.timeout = const Duration(seconds: 4), this.maxHops = 5});
  final Duration timeout;
  final int maxHops;

  Future<ResolveResult> resolve(String url) async {
    // Browsers hide cross-origin redirect locations. Leave these links unresolved.
    if (kIsWeb) return const ResolveResult(null);
    final client = HttpClient()..connectionTimeout = timeout;
    client.userAgent = 'Mozilla/5.0';
    try {
      var current = url.contains('://') ? url : 'https://$url';
      for (var hop = 0; hop < maxHops; hop++) {
        final uri = Uri.parse(current);
        var status = -1;
        String? location;
        for (final method in const ['HEAD', 'GET']) {
          final req = method == 'HEAD'
              ? await client.headUrl(uri).timeout(timeout)
              : await client.getUrl(uri).timeout(timeout);
          req.followRedirects = false;
          final res = await req.close().timeout(timeout);
          status = res.statusCode;
          location = res.headers.value('location');
          await res.drain<void>().timeout(timeout);
          if (method == 'HEAD' && (status == 405 || status == 400 || status == 501)) continue;
          break;
        }
        if (status >= 300 && status < 400 && location != null) {
          current = uri.resolve(location).toString();
          final next = Uri.tryParse(current);
          if (next == null || next.host.isEmpty) return const ResolveResult(null);
          if (!isShortenerHost(next.host)) return ResolveResult(current);
          continue;
        }
        return const ResolveResult(null); // no redirect: nothing to learn
      }
      return const ResolveResult(null); // too many hops
    } catch (_) {
      return const ResolveResult(null); // timeout / network error -> caller treats as suspicious
    } finally {
      client.close(force: true);
    }
  }
}
