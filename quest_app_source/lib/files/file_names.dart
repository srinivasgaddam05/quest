/// A file name received from another user is UNTRUSTED. This keeps only a plain, safe name:
/// no folders, no "..", no characters Windows rejects, no reserved device names.
String safeFileName(String raw) {
  var s = raw.replaceAll('\\', '/').split('/').last;
  s = s.replaceAll(RegExp(r'[\x00-\x1f<>:"|?*]'), '_').trim();
  s = s.replaceAll(RegExp(r'^\.+'), ''); // no hidden or ".." names
  s = s.replaceAll(RegExp(r'[. ]+$'), ''); // Windows drops trailing dots and spaces
  if (s.isEmpty) return 'file';

  if (s.length > 100) {
    final dot = s.lastIndexOf('.');
    final ext = (dot > 0 && s.length - dot <= 11) ? s.substring(dot) : '';
    s = s.substring(0, 100 - ext.length) + ext;
  }

  const reserved = {
    'con', 'prn', 'aux', 'nul',
    'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9',
    'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9',
  };
  final stem = s.split('.').first.toLowerCase();
  if (reserved.contains(stem)) s = 'file_$s';
  return s;
}

String humanSize(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
}
