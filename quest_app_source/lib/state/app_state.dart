import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import '../api/api_client.dart';
import '../chat/chat_service.dart';
import '../config.dart';
import '../crypto/crypto_service.dart';
import '../detection/scanner.dart';
import '../models.dart';
import '../storage/local_store.dart';
import '../storage/secure_store.dart';

class AppState extends ChangeNotifier {
  final SecureStore store = SecureStore();
  final ApiClient api = ApiClient();
  late final CryptoService crypto = CryptoService(store);
  final LocalStore local = LocalStore();
  late final MessageScanner scanner = MessageScanner(
    api: api,
    onChanged: notifyListeners,
    persist: local.touch,
  );
  final Set<String> _revealed =
      <String>{}; // one-time "Open Anyway" reveals (memory only)
  Timer? _allowTimer;
  ChatService? chat;

  bool booting = true;
  bool loggedIn = false;
  bool connected = false;
  bool busy = false;
  String? error;
  String serverUrl = kDefaultServerUrl;
  String? myUserId;
  String? myUsername;
  String? myDeviceId;
  List<Conversation> conversations = [];

  // ------------------------------------------------------------ startup

  void _wireApi() {
    api.onTokens = (access, refresh) => store.write('auth.refresh', refresh);
    api.onSessionExpired = () async {
      await logout();
    };
  }

  Future<void> boot() async {
    try {
      serverUrl = await store.read('auth.server') ?? kDefaultServerUrl;
      final rt = await store.read('auth.refresh');
      final uid = await store.read('auth.user_id');
      final un = await store.read('auth.username');
      final did = await store.read('auth.device_id');
      if (rt != null && uid != null && un != null && did != null) {
        api.baseUrl = serverUrl;
        api.refreshToken = rt;
        _wireApi();
        await crypto.init();
        final hasKeys = await crypto.loadForUser(un);
        if (!hasKeys) {
          await _clearAuth();
        } else {
          try {
            await api.freshAccessToken();
            myUserId = uid;
            myUsername = un;
            myDeviceId = did;
            await _startSession();
          } on ApiException catch (e) {
            if (e.status == 401) {
              await _clearAuth();
            } else {
              error = 'Could not restore session: ${e.message}';
            }
          }
        }
      }
    } catch (e) {
      error = _friendlyAuthFailure(e);
    }
    booting = false;
    notifyListeners();
  }

  Future<void> _startSession() async {
    await local.open(myUserId!);
    final c = ChatService(
      api: api,
      crypto: crypto,
      local: local,
      myUserId: myUserId!,
      myDeviceId: myDeviceId!,
    );
    c.onChanged = notifyListeners;
    c.onStatus = (v) {
      connected = v;
      if (v) scanner.flushPending();
      notifyListeners();
    };
    c.onMembership = (_) {
      refreshConversations();
    };
    c.onIncomingText = scanner.scanIncoming;
    chat = c;
    loggedIn = true;
    try {
      await scanner.init();
      await scanner.refreshAllowlist();
    } catch (e) {
      debugPrint('detector init failed: $e');
    }
    _allowTimer?.cancel();
    _allowTimer = Timer.periodic(
      const Duration(minutes: 10),
      (_) => scanner.refreshAllowlist(),
    );
    try {
      await c.replenishKeys();
    } catch (e) {
      debugPrint('replenish failed: $e');
    }
    try {
      await refreshConversations();
    } catch (e) {
      debugPrint('conversation load failed: $e');
    }
    c.start();
    notifyListeners();
  }

  // ------------------------------------------------------------ auth

  Future<void> authenticate({
    required bool register,
    required String server,
    required String username,
    required String password,
  }) async {
    busy = true;
    error = null;
    notifyListeners();
    try {
      serverUrl = server.trim().replaceAll(RegExp(r'/+$'), '');
      api.baseUrl = serverUrl;
      _wireApi();
      final name = username.trim().toLowerCase();
      await crypto.init();
      final reuse = register ? false : await crypto.loadForUser(name);
      if (!reuse) crypto.createFresh(name);
      final device = <String, dynamic>{
        'fingerprint': crypto.fingerprint,
        'identityKey': crypto.curve25519,
        'signingKey': crypto.ed25519,
      };
      final res = register
          ? await api.register(name, password, device)
          : await api.login(name, password, device);
      api.accessToken = res['accessToken'] as String;
      api.refreshToken = res['refreshToken'] as String;
      myUserId = res['userId'] as String;
      myDeviceId = res['deviceId'] as String;
      myUsername = name;
      await crypto.commit();
      await store.write('auth.server', serverUrl);
      await store.write('auth.refresh', api.refreshToken!);
      await store.write('auth.user_id', myUserId!);
      await store.write('auth.username', name);
      await store.write('auth.device_id', myDeviceId!);
      await _startSession();
    } on ApiException catch (e) {
      error = _friendly(e);
    } catch (e) {
      error = _friendlyAuthFailure(e);
    }
    busy = false;
    notifyListeners();
  }

  String _friendly(ApiException e) {
    switch (e.message) {
      case 'invalid_credentials':
        return 'Wrong username or password.';
      case 'username_taken':
        return 'That username is already taken.';
      case 'bad_request':
        return 'Username: 3-32 chars (a-z, 0-9, _). Password: at least 8 characters.';
      default:
        return e.message;
    }
  }

  String _friendlyAuthFailure(Object error) {
    if (error is PlatformException) {
      final code = error.details is int ? '${error.details}' : error.code;
      if (code == '-50' || code == '-34018') {
        return 'macOS could not open Quest’s secure storage (Keychain error $code). Quit the app, reopen the rebuilt version, and try again.';
      }
      return 'Quest could not access secure storage on this device ($code).';
    }
    if (error is http.ClientException) {
      return 'Could not reach the backend at $serverUrl. Make sure the backend is running and the address is correct.';
    }
    if (error is TimeoutException) {
      return 'The backend did not respond in time. Check that it is running, then try again.';
    }
    return 'Could not complete the request. Please check the server address and try again.';
  }

  void clearError() {
    if (error == null) return;
    error = null;
    notifyListeners();
  }

  Future<void> _clearAuth() async {
    for (final k in [
      'auth.refresh',
      'auth.user_id',
      'auth.username',
      'auth.device_id',
    ]) {
      await store.delete(k);
    }
    api.accessToken = null;
    api.refreshToken = null;
  }

  Future<void> logout() async {
    chat?.stop();
    chat = null;
    _allowTimer?.cancel();
    _revealed.clear();
    await local.flush();
    await _clearAuth();
    loggedIn = false;
    connected = false;
    conversations = [];
    notifyListeners();
  }

  // ------------------------------------------------------------ conversations

  Future<void> refreshConversations() async {
    conversations = await api.conversations();
    notifyListeners();
  }

  Conversation? conversationById(String id) {
    for (final c in conversations) {
      if (c.id == id) return c;
    }
    return null;
  }

  Future<String> _userIdFor(String username) async {
    final name = username.trim().toLowerCase();
    final hits = await api.searchUsers(name);
    for (final u in hits) {
      if (u.username == name) return u.userId;
    }
    throw ApiException(404, 'User "$name" was not found.');
  }

  Future<String> openDirect(String username) async {
    final uid = await _userIdFor(username);
    final id = await api.createDirect(uid);
    await refreshConversations();
    return id;
  }

  Future<String> createGroup(String name, List<String> usernames) async {
    final ids = <String>[];
    for (final u in usernames) {
      if (u.trim().isEmpty) continue;
      ids.add(await _userIdFor(u));
    }
    final id = await api.createGroup(name.trim(), ids);
    await refreshConversations();
    return id;
  }

  Future<void> addMember(Conversation c, String username) async {
    await api.addMember(c.id, await _userIdFor(username));
    await refreshConversations();
  }

  Future<void> removeMember(Conversation c, String userId) async {
    await api.removeMember(c.id, userId);
    await refreshConversations();
  }

  // ------------------------------------------------------------ messages

  List<ChatMessage> messagesFor(String conversationId) =>
      local.messages(conversationId);

  bool isRevealed(String messageId) => _revealed.contains(messageId);

  /// "Open Anyway": reveal this message for now only, and log the override on the server.
  Future<void> openAnyway(ChatMessage m) async {
    _revealed.add(m.id);
    notifyListeners();
    await scanner.logOverride(m);
  }

  /// Called when a chat is closed: revealed messages are hidden again (one-time only).
  void hideRevealed(String conversationId) {
    final ids = local.messages(conversationId).map((m) => m.id).toSet();
    _revealed.removeWhere(ids.contains);
  }

  Future<void> send(Conversation c, String text) async {
    final t = text.trim();
    if (t.isEmpty) return;
    await chat?.sendText(c, t);
  }

  Future<void> sendFile(Conversation c, String name, Uint8List bytes) async {
    await chat?.sendFile(c, name, bytes);
  }

  Future<String> downloadAttachment(ChatMessage m) async {
    final c = chat;
    if (c == null) throw StateError('Not signed in');
    return c.downloadAttachment(m);
  }
}
