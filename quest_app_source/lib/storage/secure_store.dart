import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart'
    show defaultTargetPlatform, kIsWeb, TargetPlatform;
import 'package:flutter/services.dart' show MethodChannel;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../config.dart';

/// Thin wrapper over the platform keystore (Keychain / Android Keystore / Windows DPAPI).
/// Every key is namespaced by [kProfile] so two instances can run side by side.
class SecureStore {
  static const _keychain = MethodChannel('quest/keychain');
  // The local macOS runner has no Keychain Sharing provisioning profile.
  // Use the legacy Keychain on macOS; retain platform defaults elsewhere.
  final FlutterSecureStorage _s = const FlutterSecureStorage(
    mOptions: MacOsOptions(usesDataProtectionKeychain: false),
  );

  String _k(String key) => '$kProfile.$key';

  Future<String?> read(String key) => _s.read(key: _k(key));
  Future<void> write(String key, String value) =>
      _s.write(key: _k(key), value: value);
  Future<void> delete(String key) => _s.delete(key: _k(key));

  /// All entries whose un-prefixed key starts with [prefix] (returned un-prefixed).
  Future<Map<String, String>> readPrefix(String prefix) async {
    final p = _k(prefix);
    final cut = '$kProfile.'.length;
    final out = <String, String>{};
    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.macOS) {
      // The legacy Keychain supports lookup by account and enumeration of attributes.
      // Asking the plugin to fetch every secret in one query returns errSecParam.
      final keys = await _keychain.invokeListMethod<String>(
        'keysWithPrefix',
        p,
      );
      for (final key in keys ?? const <String>[]) {
        final value = await _s.read(key: key);
        if (value != null) out[key.substring(cut)] = value;
      }
      return out;
    }
    final all = await _s.readAll();
    all.forEach((k, v) {
      if (k.startsWith(p)) out[k.substring(cut)] = v;
    });
    return out;
  }

  Future<void> deletePrefix(String prefix) async {
    final m = await readPrefix(prefix);
    for (final k in m.keys) {
      await delete(k);
    }
  }

  /// 32-byte key that encrypts every vodozemac pickle before it is written to secure storage.
  Future<Uint8List> pickleKey() async {
    final existing = await read('pickle_key');
    if (existing != null) return base64Decode(existing);
    final r = Random.secure();
    final key = Uint8List.fromList(
      List<int>.generate(32, (_) => r.nextInt(256)),
    );
    await write('pickle_key', base64Encode(key));
    return key;
  }
}
