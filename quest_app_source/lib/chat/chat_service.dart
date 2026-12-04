import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:web_socket_channel/web_socket_channel.dart';
import '../api/api_client.dart';
import '../config.dart';
import '../crypto/crypto_service.dart';
import '../files/file_crypto.dart';
import '../files/file_names.dart';
import '../models.dart';
import '../platform/device.dart';
import '../storage/local_store.dart';

typedef IncomingHook = Future<void> Function(ChatMessage message);

/// WebSocket transport + the send/receive logic that ties the server, crypto and local store together.
class ChatService {
  ChatService({
    required this.api,
    required this.crypto,
    required this.local,
    required this.myUserId,
    required this.myDeviceId,
  });

  final ApiClient api;
  final CryptoService crypto;
  final LocalStore local;
  final String myUserId;
  final String myDeviceId;

  VoidCallback? onChanged;
  void Function(bool connected)? onStatus;
  void Function(String conversationId)? onMembership;

  /// Chunk 3 plugs the scam scanner in here (runs on the recipient device only).
  IncomingHook? onIncomingText;

  WebSocketChannel? _channel;
  bool _ready = false;
  bool _stopped = true;
  final Map<String, Completer<void>> _pending = {};
  final Map<String, List<DeviceInfo>> _dirCache = {};
  final Map<String, List<Map<String, dynamic>>> _waiting = {};
  final Set<String> _retried = {};
  Future<void> _queue = Future<void>.value();
  Timer? _keyTimer;

  // ------------------------------------------------------------ lifecycle

  void start() {
    if (!_stopped) return;
    _stopped = false;
    unawaited(_loop());
    _keyTimer = Timer.periodic(const Duration(minutes: 5), (_) {
      replenishKeys().catchError((Object e) => debugPrint('replenish failed: $e'));
    });
  }

  void stop() {
    _stopped = true;
    _keyTimer?.cancel();
    _ready = false;
    try {
      _channel?.sink.close();
    } catch (_) {}
    _channel = null;
  }

  Future<void> replenishKeys() async {
    final onServer = await api.keyCount();
    var pending = crypto.unpublishedOneTimeKeys();
    if (onServer + pending.length < kOneTimeKeyLowWater) {
      crypto.generateOneTimeKeys(kOneTimeKeyBatch);
      pending = crypto.unpublishedOneTimeKeys();
    }
    if (pending.isNotEmpty) {
      await api.uploadOneTimeKeys(pending);
      crypto.markPublished();
      await crypto.saveAccount();
    }
  }

  Future<void> _loop() async {
    var delay = 1;
    while (!_stopped) {
      try {
        final token = await api.freshAccessToken();
        if (_stopped) break;
        final wsUrl = '${api.baseUrl.replaceFirst('http', 'ws')}/ws';
        final ch = WebSocketChannel.connect(Uri.parse(wsUrl));
        await ch.ready;
        if (_stopped) {
          await ch.sink.close();
          break;
        }
        _channel = ch;
        // Token goes in the first frame, not the URL, so it never lands in server logs.
        ch.sink.add(jsonEncode({'t': 'auth', 'token': token}));
        delay = 1;
        await for (final data in ch.stream) {
          _onFrame(data);
        }
      } catch (e) {
        debugPrint('ws error: $e');
      }
      _ready = false;
      _channel = null;
      if (_stopped) break;
      onStatus?.call(false);
      await Future<void>.delayed(Duration(seconds: delay));
      delay = delay * 2 > 15 ? 15 : delay * 2;
    }
  }

  void _onFrame(dynamic raw) {
    final Map<String, dynamic> f;
    try {
      f = jsonDecode(raw as String) as Map<String, dynamic>;
    } catch (_) {
      return;
    }
    switch (f['t']) {
      case 'ready':
        _ready = true;
        onStatus?.call(true);
        break;
      case 'msg':
        _enqueue(() => _handleMsg(f));
        break;
      case 'sent':
        _pending.remove(f['clientMsgId'])?.complete();
        break;
      case 'membership':
        _enqueue(() => _handleMembership(f));
        break;
      case 'error':
        if (_pending.isNotEmpty) {
          final k = _pending.keys.first;
          _pending
              .remove(k)!
              .completeError(StateError(f['error']?.toString() ?? 'send failed'));
        }
        break;
    }
  }

  void _enqueue(Future<void> Function() job) {
    _queue = _queue.then((_) => job()).catchError((Object e) {
      debugPrint('frame handling failed: $e');
    });
  }

  void _ack(List<String> ids) {
    try {
      _channel?.sink.add(jsonEncode({'t': 'ack', 'ids': ids}));
    } catch (_) {}
  }

  Future<void> _sendFrame(Map<String, dynamic> frame) {
    final ch = _channel;
    if (ch == null || !_ready) throw StateError('Not connected to server');
    final id = frame['clientMsgId'] as String;
    final c = Completer<void>();
    _pending[id] = c;
    ch.sink.add(jsonEncode(frame));
    return c.future.timeout(const Duration(seconds: 15), onTimeout: () {
      _pending.remove(id);
      throw TimeoutException('Server did not confirm the message');
    });
  }

  // ------------------------------------------------------------ device directory

  Future<List<DeviceInfo>> devicesFor(String conversationId) async {
    final l = await api.conversationDevices(conversationId);
    _dirCache[conversationId] = l;
    return l;
  }

  Future<DeviceInfo?> _device(String conversationId, String deviceId) async {
    DeviceInfo? find(List<DeviceInfo>? l) {
      if (l == null) return null;
      for (final d in l) {
        if (d.deviceId == deviceId) return d;
      }
      return null;
    }

    final cached = find(_dirCache[conversationId]);
    if (cached != null) return cached;
    try {
      await devicesFor(conversationId);
    } catch (_) {
      return null;
    }
    return find(_dirCache[conversationId]);
  }

  // ------------------------------------------------------------ receiving

  Future<void> _handleMsg(Map<String, dynamic> f) async {
    final id = f['id'] as String;
    if (local.seenFrame(id)) {
      _ack([id]);
      return;
    }
    final convId = f['conversationId'] as String;
    final senderDev = f['senderDeviceId'] as String;
    final senderUser = f['senderUserId'] as String;
    final kind = f['kind'] as String;
    final type = (f['type'] as num?)?.toInt();
    final cipher = f['ciphertext'] as String;
    final firstTime = !_dirCache.containsKey(convId);

    final dev = await _device(convId, senderDev);
    String? plaintext;
    if (dev != null) {
      if (kind == 'megolm') {
        plaintext = crypto.decryptGroup(convId, senderDev, cipher);
      } else {
        plaintext = await crypto.decryptOlm(
          senderDeviceId: senderDev,
          senderIdentityKey: dev.identityKey,
          type: type ?? 1,
          ciphertext: cipher,
        );
      }
    }

    if (plaintext == null) {
      // A group message can arrive before its key. Hold it briefly (unacked) and retry
      // when the key arrives; if it still fails after redelivery, show a placeholder.
      if (kind == 'megolm' && dev != null && _retried.add(id)) {
        _waiting.putIfAbsent('$convId|$senderDev', () => <Map<String, dynamic>>[]).add(f);
        return;
      }
      _storeUndecryptable(f);
      local.markSeen(id);
      _ack([id]);
      onChanged?.call();
      return;
    }

    Map<String, dynamic> p;
    try {
      p = jsonDecode(plaintext) as Map<String, dynamic>;
    } catch (_) {
      _storeUndecryptable(f);
      local.markSeen(id);
      _ack([id]);
      onChanged?.call();
      return;
    }

    // The conversation id is inside the encrypted payload: the server cannot move a message
    // into a different conversation.
    if (p['c'] != convId) {
      local.markSeen(id);
      _ack([id]);
      return;
    }

    final k = p['k'];
    if (k == 'room_key') {
      final key = p['key'] as String?;
      if (key != null) {
        try {
          await crypto.addInboundGroup(
              conversationId: convId, senderDeviceId: senderDev, sessionKey: key);
        } catch (e) {
          debugPrint('bad room key: $e');
        }
      }
      local.markSeen(id);
      _ack([id]);
      await _retryWaiting(convId, senderDev);
    } else if (k == 'text') {
      final serverTs = DateTime.tryParse((f['ts'] as String?) ?? '')?.toLocal() ?? DateTime.now();
      final msg = ChatMessage(
        id: (p['mid'] as String?) ?? id,
        conversationId: convId,
        senderUserId: senderUser,
        senderDeviceId: senderDev,
        body: (p['b'] as String?) ?? '',
        ts: serverTs,
        outgoing: senderUser == myUserId,
        status: 'sent',
        scanState: senderUser == myUserId ? 'clean' : 'pending',
      );
      local.upsert(msg);
      local.markSeen(id);
      _ack([id]);
      onChanged?.call();
      if (firstTime) onMembership?.call(convId); // unknown conversation: refresh the list
      if (!msg.outgoing) {
        try {
          await onIncomingText?.call(msg);
        } catch (e) {
          debugPrint('scanner failed: $e');
        }
        if (msg.scanState == 'pending') {
          // Detector failure must never hide or block messaging (fail open).
          msg.scanState = 'clean';
          local.touch();
          onChanged?.call();
        }
      }
    } else if (k == 'file') {
      // A shared file: the encrypted blob is on the server, the key is in this E2EE message.
      final fid = p['fid'];
      final key = p['key'];
      final rawName = p['n'];
      final size = p['sz'];
      final okId = fid is String && RegExp(r'^[0-9a-fA-F-]{36}$').hasMatch(fid);
      var okKey = false;
      if (key is String) {
        try {
          okKey = base64Decode(key).length == 32;
        } catch (_) {}
      }
      if (okId && okKey && rawName is String && size is num) {
        final serverTs =
            DateTime.tryParse((f['ts'] as String?) ?? '')?.toLocal() ?? DateTime.now();
        final name = safeFileName(rawName); // never trust a name sent by someone else
        final msg = ChatMessage(
          id: (p['mid'] as String?) ?? id,
          conversationId: convId,
          senderUserId: senderUser,
          senderDeviceId: senderDev,
          body: 'File: $name',
          ts: serverTs,
          outgoing: senderUser == myUserId,
          status: 'sent',
          scanState: 'clean', // files are not scanned; only transfer metadata is watched
          file: Attachment(fileId: fid, key: key as String, name: name, size: size.toInt()),
        );
        local.upsert(msg);
        onChanged?.call();
        if (firstTime) onMembership?.call(convId);
      }
      local.markSeen(id);
      _ack([id]);
    } else {
      local.markSeen(id);
      _ack([id]);
    }
  }

  Future<void> _retryWaiting(String convId, String senderDev) async {
    final list = _waiting.remove('$convId|$senderDev');
    if (list == null) return;
    for (final f in list) {
      await _handleMsg(f);
    }
  }

  void _storeUndecryptable(Map<String, dynamic> f) {
    final id = f['id'] as String;
    final ts = DateTime.tryParse((f['ts'] as String?) ?? '')?.toLocal() ?? DateTime.now();
    local.upsert(ChatMessage(
      id: 'undec-$id',
      conversationId: f['conversationId'] as String,
      senderUserId: f['senderUserId'] as String,
      senderDeviceId: f['senderDeviceId'] as String,
      body: '[Unable to decrypt this message]',
      ts: ts,
      outgoing: false,
      status: 'undecryptable',
    ));
  }

  Future<void> _handleMembership(Map<String, dynamic> f) async {
    final convId = f['conversationId'] as String;
    final action = f['action'] as String?;
    _dirCache.remove(convId);
    if (action == 'removed') {
      // Forward secrecy for removals: never reuse the old group key.
      await crypto.discardOutboundGroup(convId);
    }
    onMembership?.call(convId);
  }

  // ------------------------------------------------------------ sending

  Future<void> sendText(Conversation conv, String text) async {
    final mid = CryptoService.randomHex(16);
    final msg = ChatMessage(
      id: mid,
      conversationId: conv.id,
      senderUserId: myUserId,
      senderDeviceId: myDeviceId,
      body: text,
      ts: DateTime.now(),
      outgoing: true,
      status: 'sending',
    );
    local.upsert(msg);
    onChanged?.call();
    try {
      final all = await devicesFor(conv.id);
      final targets = all.where((d) => d.deviceId != myDeviceId).toList();
      final payload = jsonEncode({
        'v': 1,
        'k': 'text',
        'c': conv.id,
        'mid': mid,
        'b': text,
        't': DateTime.now().millisecondsSinceEpoch,
      });
      if (conv.isGroup) {
        await _sendGroup(conv.id, targets, payload, mid);
      } else {
        await _sendDirect(conv.id, targets, payload, mid);
      }
      msg.status = 'sent';
    } catch (e) {
      msg.status = 'failed';
      msg.error = e.toString();
    }
    local.touch();
    onChanged?.call();
  }

  /// Encrypts [bytes] on this device, uploads the opaque blob, then sends the file key and
  /// details inside a normal end-to-end encrypted message.
  Future<void> sendFile(Conversation conv, String name, Uint8List bytes) async {
    final mid = CryptoService.randomHex(16);
    final shown = safeFileName(name);
    final msg = ChatMessage(
      id: mid,
      conversationId: conv.id,
      senderUserId: myUserId,
      senderDeviceId: myDeviceId,
      body: 'File: $shown',
      ts: DateTime.now(),
      outgoing: true,
      status: 'sending',
      file: Attachment(fileId: '', key: '', name: shown, size: bytes.length),
    );
    local.upsert(msg);
    onChanged?.call();
    try {
      if (bytes.isEmpty) throw StateError('That file is empty.');
      if (bytes.length > kMaxAttachmentBytes) {
        throw StateError('File is too large (limit ${kMaxAttachmentBytes ~/ (1024 * 1024)} MB).');
      }
      final enc = await FileCrypto.encrypt(bytes);
      final fileId = await api.uploadFile(conv.id, enc.bytes);
      msg.file = Attachment(fileId: fileId, key: enc.keyB64, name: shown, size: bytes.length);
      final all = await devicesFor(conv.id);
      final targets = all.where((d) => d.deviceId != myDeviceId).toList();
      final payload = jsonEncode({
        'v': 1,
        'k': 'file',
        'c': conv.id,
        'mid': mid,
        'fid': fileId,
        'key': enc.keyB64,
        'n': shown,
        'sz': bytes.length,
        't': DateTime.now().millisecondsSinceEpoch,
      });
      if (conv.isGroup) {
        await _sendGroup(conv.id, targets, payload, mid);
      } else {
        await _sendDirect(conv.id, targets, payload, mid);
      }
      msg.status = 'sent';
    } catch (e) {
      msg.status = 'failed';
      msg.error = e.toString();
    }
    local.touch();
    onChanged?.call();
  }

  /// Downloads the encrypted blob, decrypts it here and saves it. Returns the saved path.
  Future<String> downloadAttachment(ChatMessage m) async {
    final a = m.file;
    if (a == null || a.fileId.isEmpty) throw StateError('This message has no file.');
    final blob = await api.downloadFile(a.fileId);
    final clear = await FileCrypto.decrypt(blob, a.key);
    final prefix = m.id.length >= 6 ? m.id.substring(0, 6) : m.id;
    final saved = await saveDownload(kProfile, '${prefix}_${safeFileName(a.name)}', clear);
    a.savedPath = saved;
    local.touch();
    onChanged?.call();
    return saved;
  }

  /// Makes sure we have an Olm session with each device, claiming one-time keys from the server.
  Future<void> _ensureSessions(List<DeviceInfo> devices) async {
    final missing = devices.where((d) => !crypto.hasSession(d.deviceId)).toList();
    if (missing.isEmpty) return;
    final byUser = <String, List<DeviceInfo>>{};
    for (final d in missing) {
      byUser.putIfAbsent(d.userId, () => <DeviceInfo>[]).add(d);
    }
    for (final entry in byUser.entries) {
      final bundle = await api.keyBundle(entry.key);
      final list = (bundle['devices'] as List?) ?? const [];
      for (final raw in list) {
        final b = raw as Map<String, dynamic>;
        final deviceId = b['deviceId'] as String;
        if (!entry.value.any((d) => d.deviceId == deviceId)) continue;
        final otk = b['oneTimeKey'] as Map<String, dynamic>?;
        if (otk == null) continue; // that device has no one-time keys left right now
        await crypto.createOutbound(deviceId, b['identityKey'] as String, otk['key'] as String);
      }
    }
  }

  Future<List<Map<String, dynamic>>> _encryptFor(
      List<DeviceInfo> devices, String payload, List<String> usedOut) async {
    final recipients = <Map<String, dynamic>>[];
    for (final d in devices) {
      if (!crypto.hasSession(d.deviceId)) continue;
      final e = await crypto.encryptOlm(d.deviceId, payload);
      recipients.add({'deviceId': d.deviceId, 'type': e.type, 'ciphertext': e.ciphertext});
      usedOut.add(d.deviceId);
    }
    return recipients;
  }

  Future<void> _sendDirect(
      String convId, List<DeviceInfo> targets, String payload, String mid) async {
    await _ensureSessions(targets);
    final used = <String>[];
    final recipients = await _encryptFor(targets, payload, used);
    if (recipients.isEmpty) {
      throw StateError('No encryption keys available for the recipient yet. Try again shortly.');
    }
    await _sendFrame({
      't': 'send',
      'clientMsgId': mid,
      'conversationId': convId,
      'kind': 'olm',
      'recipients': recipients,
    });
  }

  Future<void> _sendGroup(
      String convId, List<DeviceInfo> targets, String payload, String mid) async {
    final session = crypto.ensureOutboundGroup(convId);
    final shared = crypto.sharedWith(convId);

    // 1) Give the current group key to any device that does not have it yet (Olm-encrypted).
    final fresh = targets.where((d) => !shared.contains(d.deviceId)).toList();
    if (fresh.isNotEmpty) {
      await _ensureSessions(fresh);
      final keyPayload = jsonEncode({
        'v': 1,
        'k': 'room_key',
        'c': convId,
        'sid': session.sessionId,
        'key': session.sessionKey,
      });
      final used = <String>[];
      final recips = await _encryptFor(fresh, keyPayload, used);
      if (recips.isNotEmpty) {
        await _sendFrame({
          't': 'send',
          'clientMsgId': '${mid}k',
          'conversationId': convId,
          'kind': 'keyshare',
          'recipients': recips,
        });
        crypto.markShared(convId, used);
      }
    }

    // 2) Encrypt once with Megolm and deliver to every device that holds the key.
    final cipher = crypto.encryptGroup(convId, payload);
    final holders = targets.where((d) => shared.contains(d.deviceId)).toList();
    await crypto.saveOutboundGroup(convId);
    if (holders.isEmpty) return; // nobody else to deliver to yet
    await _sendFrame({
      't': 'send',
      'clientMsgId': mid,
      'conversationId': convId,
      'kind': 'megolm',
      'recipients': holders
          .map((d) => <String, dynamic>{'deviceId': d.deviceId, 'ciphertext': cipher})
          .toList(),
    });
  }
}
