import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:flutter_vodozemac/flutter_vodozemac.dart' as fv;
import 'package:vodozemac/vodozemac.dart' as vod;
import '../config.dart';
import '../storage/secure_store.dart';

/// All cryptography goes through vodozemac (audited Olm/Megolm). No custom crypto here.
/// - 1:1 and key sharing: Olm sessions (one per remote device)
/// - groups: Megolm (one outbound session per conversation, inbound sessions per sender device)
/// Everything persisted is a vodozemac *encrypted pickle*, stored in the platform keystore.
class CryptoService {
  CryptoService(this._store);
  final SecureStore _store;

  static bool _inited = false;
  late Uint8List _pickleKey;
  vod.Account? _account;
  String _username = '';
  String fingerprint = '';
  bool _fresh = false;

  final Map<String, vod.Session> _olm = {}; // remote deviceId -> session
  final Map<String, vod.GroupSession> _mgOut = {}; // conversationId -> outbound
  final Map<String, Set<String>> _mgShared = {}; // conversationId -> deviceIds that have the key
  final Map<String, List<vod.InboundGroupSession>> _mgIn = {}; // 'conv|device' -> sessions

  Future<void> init() async {
    if (!_inited) {
      await fv.init();
      _inited = true;
    }
    _pickleKey = await _store.pickleKey();
  }

  static String _safe(String s) => s.replaceAll(RegExp(r'[^A-Za-z0-9]'), '_');

  static String randomHex(int bytes) {
    final r = Random.secure();
    return List<int>.generate(bytes, (_) => r.nextInt(256))
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
  }

  // ---------- lifecycle ----------

  /// Loads the stored account if it belongs to [username]. Returns false if there is none.
  Future<bool> loadForUser(String username) async {
    final storedUser = await _store.read('crypto.username');
    final pickle = await _store.read('crypto.account');
    final fp = await _store.read('crypto.fingerprint');
    if (storedUser != username || pickle == null || fp == null) return false;
    try {
      _account = vod.Account.fromPickleEncrypted(pickle: pickle, pickleKey: _pickleKey);
    } catch (_) {
      return false;
    }
    _username = username;
    fingerprint = fp;
    _fresh = false;
    _olm.clear();
    _mgOut.clear();
    _mgShared.clear();
    _mgIn.clear();

    const olmP = 'crypto.olm.';
    const outP = 'crypto.mgout.';
    const metaP = 'crypto.mgoutmeta.';
    const inP = 'crypto.mgin.';
    final all = await _store.readPrefix('crypto.');
    all.forEach((key, value) {
      try {
        if (key.startsWith(olmP)) {
          _olm[key.substring(olmP.length)] =
              vod.Session.fromPickleEncrypted(pickle: value, pickleKey: _pickleKey);
        } else if (key.startsWith(outP)) {
          _mgOut[key.substring(outP.length)] =
              vod.GroupSession.fromPickleEncrypted(pickle: value, pickleKey: _pickleKey);
        } else if (key.startsWith(metaP)) {
          final m = jsonDecode(value) as Map<String, dynamic>;
          _mgShared[key.substring(metaP.length)] =
              (m['shared'] as List).map((e) => e as String).toSet();
        } else if (key.startsWith(inP)) {
          final parts = key.substring(inP.length).split('.');
          if (parts.length == 3) {
            _mgIn.putIfAbsent('${parts[0]}|${parts[1]}', () => <vod.InboundGroupSession>[]).add(
                vod.InboundGroupSession.fromPickleEncrypted(
                    pickle: value, pickleKey: _pickleKey));
          }
        }
      } catch (_) {
        // a corrupt pickle must not stop the app from starting
      }
    });
    return true;
  }

  /// Creates a brand-new device identity in memory. Nothing is written until [commit].
  void createFresh(String username) {
    final a = vod.Account();
    a.generateOneTimeKeys(kOneTimeKeyBatch);
    _account = a;
    _username = username;
    fingerprint = randomHex(16);
    _fresh = true;
    _olm.clear();
    _mgOut.clear();
    _mgShared.clear();
    _mgIn.clear();
  }

  /// Call after the server accepted the login/registration.
  Future<void> commit() async {
    if (_fresh) {
      await _store.deletePrefix('crypto.');
      await _store.write('crypto.username', _username);
      await _store.write('crypto.fingerprint', fingerprint);
      _fresh = false;
    }
    await saveAccount();
  }

  Future<void> saveAccount() =>
      _store.write('crypto.account', _account!.toPickleEncrypted(_pickleKey));

  // ---------- identity & one-time keys ----------

  String get curve25519 => _account!.curve25519Key.toBase64();
  String get ed25519 => _account!.ed25519Key.toBase64();

  List<Map<String, String>> unpublishedOneTimeKeys() => _account!.oneTimeKeys.entries
      .map((e) => <String, String>{'keyId': e.key, 'key': e.value.toBase64()})
      .toList();

  void generateOneTimeKeys(int n) => _account!.generateOneTimeKeys(n);
  void markPublished() => _account!.markKeysAsPublished();

  // ---------- Olm (1:1) ----------

  bool hasSession(String deviceId) => _olm.containsKey(deviceId);

  Future<void> createOutbound(String deviceId, String theirIdentityKey, String theirOneTimeKey) async {
    final s = _account!.createOutboundSession(
      identityKey: vod.Curve25519PublicKey.fromBase64(theirIdentityKey),
      oneTimeKey: vod.Curve25519PublicKey.fromBase64(theirOneTimeKey),
    );
    _olm[deviceId] = s;
    await _saveOlm(deviceId);
  }

  Future<({int type, String ciphertext})> encryptOlm(String deviceId, String plaintext) async {
    final r = _olm[deviceId]!.encrypt(plaintext);
    await _saveOlm(deviceId); // ratchet moved forward: persist
    return (type: r.messageType, ciphertext: r.ciphertext);
  }

  /// Returns the plaintext, or null if it cannot be decrypted.
  Future<String?> decryptOlm({
    required String senderDeviceId,
    required String senderIdentityKey,
    required int type,
    required String ciphertext,
  }) async {
    final existing = _olm[senderDeviceId];
    if (existing != null) {
      try {
        final p = existing.decrypt(messageType: type, ciphertext: ciphertext);
        await _saveOlm(senderDeviceId);
        return p;
      } catch (_) {
        // fall through: may be a new pre-key message starting a fresh session
      }
    }
    if (type == 0) {
      try {
        final r = _account!.createInboundSession(
          theirIdentityKey: vod.Curve25519PublicKey.fromBase64(senderIdentityKey),
          preKeyMessageBase64: ciphertext,
        );
        _olm[senderDeviceId] = r.session;
        await _saveOlm(senderDeviceId);
        await saveAccount(); // a one-time key was consumed
        return r.plaintext;
      } catch (_) {
        return null;
      }
    }
    return null;
  }

  Future<void> _saveOlm(String deviceId) =>
      _store.write('crypto.olm.$deviceId', _olm[deviceId]!.toPickleEncrypted(_pickleKey));

  // ---------- Megolm (groups) ----------

  /// Returns the current outbound group session, creating/rotating it when needed.
  vod.GroupSession ensureOutboundGroup(String conversationId) {
    final s = _mgOut[conversationId];
    if (s == null || s.messageIndex >= kMegolmRotateAfter) {
      _mgOut[conversationId] = vod.GroupSession();
      _mgShared[conversationId] = <String>{};
    }
    return _mgOut[conversationId]!;
  }

  Set<String> sharedWith(String conversationId) =>
      _mgShared.putIfAbsent(conversationId, () => <String>{});

  void markShared(String conversationId, Iterable<String> deviceIds) =>
      sharedWith(conversationId).addAll(deviceIds);

  String encryptGroup(String conversationId, String plaintext) =>
      _mgOut[conversationId]!.encrypt(plaintext);

  Future<void> saveOutboundGroup(String conversationId) async {
    final s = _mgOut[conversationId];
    if (s == null) return;
    await _store.write('crypto.mgout.$conversationId', s.toPickleEncrypted(_pickleKey));
    await _store.write('crypto.mgoutmeta.$conversationId',
        jsonEncode({'shared': sharedWith(conversationId).toList()}));
  }

  /// Called when membership changes: the next send creates a new session and re-shares it
  /// only with the members who are still in the group.
  Future<void> discardOutboundGroup(String conversationId) async {
    _mgOut.remove(conversationId);
    _mgShared.remove(conversationId);
    await _store.delete('crypto.mgout.$conversationId');
    await _store.delete('crypto.mgoutmeta.$conversationId');
  }

  Future<void> addInboundGroup({
    required String conversationId,
    required String senderDeviceId,
    required String sessionKey,
  }) async {
    final inb = vod.InboundGroupSession(sessionKey);
    final list = _mgIn.putIfAbsent('$conversationId|$senderDeviceId', () => <vod.InboundGroupSession>[]);
    if (list.any((x) => x.sessionId == inb.sessionId)) return;
    list.add(inb);
    await _store.write(
      'crypto.mgin.$conversationId.$senderDeviceId.${_safe(inb.sessionId)}',
      inb.toPickleEncrypted(_pickleKey),
    );
  }

  String? decryptGroup(String conversationId, String senderDeviceId, String ciphertext) {
    final list = _mgIn['$conversationId|$senderDeviceId'];
    if (list == null) return null;
    for (final s in list) {
      try {
        return s.decrypt(ciphertext).plaintext;
      } catch (_) {}
    }
    return null;
  }
}
