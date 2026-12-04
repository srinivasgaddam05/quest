import 'dart:js_interop';
import 'dart:typed_data';

import 'package:web/web.dart' as web;

String get deviceProfile {
  final profile = Uri.base.queryParameters['profile'];
  return profile != null && RegExp(r'^[a-zA-Z0-9_-]{1,32}$').hasMatch(profile)
      ? profile
      : 'default';
}

String get defaultServerUrl => Uri.base.origin;

class MessageHistory {
  MessageHistory(String profile, String userId)
    : _key = 'quest.messages.$profile.$userId';

  final String _key;

  Future<String?> read() async => web.window.localStorage.getItem(_key);

  Future<void> write(String data) async =>
      web.window.localStorage.setItem(_key, data);
}

Future<String> saveDownload(
  String profile,
  String name,
  Uint8List bytes,
) async {
  final blob = web.Blob(
    <JSAny>[bytes.toJS].toJS,
    web.BlobPropertyBag(type: 'application/octet-stream'),
  );
  final url = web.URL.createObjectURL(blob);
  final link = web.HTMLAnchorElement()
    ..href = url
    ..download = name;
  web.document.body!.appendChild(link);
  link.click();
  link.remove();
  Future<void>.delayed(
    const Duration(seconds: 1),
    () => web.URL.revokeObjectURL(url),
  );
  return name;
}
