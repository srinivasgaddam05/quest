import 'dart:io';
import 'dart:typed_data';

import 'package:path_provider/path_provider.dart';

String get deviceProfile => Platform.environment['QUEST_PROFILE'] ?? 'default';
String get defaultServerUrl => 'http://localhost:8080';

class MessageHistory {
  MessageHistory(this.profile, this.userId);

  final String profile;
  final String userId;
  late final File _file;

  Future<String?> read() async {
    final base = await getApplicationSupportDirectory();
    final sep = Platform.pathSeparator;
    final dir = Directory('${base.path}${sep}quest$sep$profile$sep$userId');
    await dir.create(recursive: true);
    _file = File('${dir.path}${sep}messages.json');
    return await _file.exists() ? _file.readAsString() : null;
  }

  Future<void> write(String data) => _file.writeAsString(data);
}

Future<String> saveDownload(
  String profile,
  String name,
  Uint8List bytes,
) async {
  final base = await getApplicationDocumentsDirectory();
  final sep = Platform.pathSeparator;
  final dir = Directory('${base.path}${sep}Quest downloads$sep$profile');
  await dir.create(recursive: true);
  final target = File('${dir.path}$sep$name');
  await target.writeAsBytes(bytes, flush: true);
  return target.path;
}
