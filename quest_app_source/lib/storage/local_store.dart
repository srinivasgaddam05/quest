import 'dart:async';
import 'dart:convert';

import '../config.dart';
import '../models.dart';
import '../platform/device.dart';

/// Decrypted message history lives only on this device (the server deletes ciphertext after delivery).
/// History is plain JSON in app storage, separate from the encrypted transport.
class LocalStore {
  MessageHistory? _history;
  final Map<String, List<ChatMessage>> _msgs = {};
  final List<String> _seen = [];
  final Set<String> _seenSet = {};
  Timer? _timer;

  Future<void> open(String userId) async {
    _timer?.cancel();
    final history = _history = MessageHistory(kProfile, userId);
    _msgs.clear();
    _seen.clear();
    _seenSet.clear();
    try {
      final stored = await history.read();
      if (stored == null) return;
      final j = jsonDecode(stored) as Map<String, dynamic>;
      final m = (j['messages'] as Map<String, dynamic>?) ?? {};
      m.forEach((cid, list) {
        _msgs[cid] = (list as List)
            .map((e) => ChatMessage.fromJson(e as Map<String, dynamic>))
            .toList();
      });
      for (final id in (j['seen'] as List?) ?? const []) {
        final s = id as String;
        _seen.add(s);
        _seenSet.add(s);
      }
    } catch (_) {
      _msgs.clear();
      _seen.clear();
      _seenSet.clear();
    }
  }

  List<ChatMessage> messages(String conversationId) =>
      _msgs[conversationId] ?? const <ChatMessage>[];

  void upsert(ChatMessage m) {
    final list = _msgs.putIfAbsent(m.conversationId, () => <ChatMessage>[]);
    final i = list.indexWhere((x) => x.id == m.id);
    if (i >= 0) {
      list[i] = m;
    } else {
      list.add(m);
      list.sort((a, b) => a.ts.compareTo(b.ts));
    }
    _scheduleSave();
  }

  void touch() => _scheduleSave();

  bool seenFrame(String id) => _seenSet.contains(id);

  void markSeen(String id) {
    if (_seenSet.add(id)) {
      _seen.add(id);
      if (_seen.length > 2000) {
        _seenSet.remove(_seen.removeAt(0));
      }
      _scheduleSave();
    }
  }

  void _scheduleSave() {
    _timer?.cancel();
    _timer = Timer(const Duration(milliseconds: 400), flush);
  }

  Future<void> flush() async {
    final history = _history;
    if (history == null) return;
    final data = jsonEncode({
      'messages': _msgs.map(
        (k, v) => MapEntry(k, v.map((m) => m.toJson()).toList()),
      ),
      'seen': _seen,
    });
    try {
      await history.write(data);
    } catch (_) {}
  }
}
