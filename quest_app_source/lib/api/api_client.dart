import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'package:http/http.dart' as http;
import '../models.dart';

class ApiException implements Exception {
  final int status;
  final String message;
  ApiException(this.status, this.message);
  @override
  String toString() => message;
}

class ApiClient {
  String baseUrl = '';
  String? accessToken;
  String? refreshToken;

  /// Called whenever the refresh token rotates so it can be persisted.
  Future<void> Function(String access, String refresh)? onTokens;

  /// Called when the server rejects the refresh token (session is over).
  Future<void> Function()? onSessionExpired;

  final http.Client _http = http.Client();
  Future<bool>? _refreshing;

  Uri _uri(String path, [Map<String, String>? query]) {
    final u = Uri.parse('$baseUrl$path');
    return query == null ? u : u.replace(queryParameters: query);
  }

  Future<http.Response> _raw(String method, String path,
      {Object? body, Map<String, String>? query, bool auth = true}) {
    final headers = <String, String>{};
    if (method == 'POST') headers['content-type'] = 'application/json';
    if (auth && accessToken != null) headers['authorization'] = 'Bearer $accessToken';
    final uri = _uri(path, query);
    switch (method) {
      case 'GET':
        return _http.get(uri, headers: headers);
      case 'POST':
        return _http.post(uri, headers: headers, body: jsonEncode(body ?? <String, dynamic>{}));
      case 'DELETE':
        return _http.delete(uri, headers: headers);
      default:
        throw ArgumentError('Unsupported method $method');
    }
  }

  String _errorText(http.Response r) {
    try {
      final j = jsonDecode(r.body);
      if (j is Map && j['error'] != null) return j['error'].toString();
    } catch (_) {}
    return 'HTTP ${r.statusCode}';
  }

  Future<dynamic> _send(String method, String path,
      {Object? body, Map<String, String>? query, bool auth = true}) async {
    var res = await _raw(method, path, body: body, query: query, auth: auth);
    if (res.statusCode == 401 && auth && refreshToken != null) {
      if (await _refresh()) {
        res = await _raw(method, path, body: body, query: query, auth: auth);
      }
    }
    if (res.statusCode >= 400) throw ApiException(res.statusCode, _errorText(res));
    if (res.body.isEmpty) return null;
    return jsonDecode(res.body);
  }

  Future<bool> _refresh() {
    return _refreshing ??= _doRefresh().whenComplete(() => _refreshing = null);
  }

  Future<bool> _doRefresh() async {
    final rt = refreshToken;
    if (rt == null) return false;
    final res = await _raw('POST', '/auth/refresh', body: {'refreshToken': rt}, auth: false);
    if (refreshToken != rt) return false;
    if (res.statusCode == 401) {
      await onSessionExpired?.call();
      return false;
    }
    if (res.statusCode != 200) throw ApiException(res.statusCode, _errorText(res));
    final j = jsonDecode(res.body) as Map<String, dynamic>;
    accessToken = j['accessToken'] as String;
    refreshToken = j['refreshToken'] as String;
    await onTokens?.call(accessToken!, refreshToken!);
    return true;
  }

  /// Rotates tokens and returns a fresh access token (used before opening the WebSocket).
  Future<String> freshAccessToken() async {
    if (!await _refresh()) throw ApiException(401, 'session_expired');
    return accessToken!;
  }

  // ---- auth ----
  Future<Map<String, dynamic>> register(
      String username, String password, Map<String, dynamic> device) async {
    final r = await _send('POST', '/auth/register',
        body: {'username': username, 'password': password, 'device': device}, auth: false);
    return r as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> login(
      String username, String password, Map<String, dynamic> device) async {
    final r = await _send('POST', '/auth/login',
        body: {'username': username, 'password': password, 'device': device}, auth: false);
    return r as Map<String, dynamic>;
  }

  // ---- keys ----
  Future<int> keyCount() async {
    final r = await _send('GET', '/keys/count') as Map<String, dynamic>;
    return (r['count'] as num).toInt();
  }

  Future<void> uploadOneTimeKeys(List<Map<String, String>> keys) async {
    for (var i = 0; i < keys.length; i += 100) {
      final end = (i + 100 < keys.length) ? i + 100 : keys.length;
      await _send('POST', '/keys/upload', body: {'oneTimeKeys': keys.sublist(i, end)});
    }
  }

  Future<Map<String, dynamic>> keyBundle(String userId) async {
    final r = await _send('GET', '/keys/bundle/$userId');
    return r as Map<String, dynamic>;
  }

  // ---- users & conversations ----
  Future<List<Member>> searchUsers(String q) async {
    final r = await _send('GET', '/users/search', query: {'q': q}) as List;
    return r
        .map((e) => Member(userId: e['id'] as String, username: e['username'] as String))
        .toList();
  }

  Future<List<Conversation>> conversations() async {
    final r = await _send('GET', '/conversations') as List;
    return r.map((e) => Conversation.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<String> createDirect(String userId) async {
    final r = await _send('POST', '/conversations/direct', body: {'userId': userId})
        as Map<String, dynamic>;
    return r['conversationId'] as String;
  }

  Future<String> createGroup(String name, List<String> memberIds) async {
    final r = await _send('POST', '/groups', body: {'name': name, 'memberIds': memberIds})
        as Map<String, dynamic>;
    return r['conversationId'] as String;
  }

  Future<void> addMember(String conversationId, String userId) async {
    await _send('POST', '/groups/$conversationId/members', body: {'userId': userId});
  }

  Future<void> removeMember(String conversationId, String userId) async {
    await _send('DELETE', '/groups/$conversationId/members/$userId');
  }

  Future<List<DeviceInfo>> conversationDevices(String conversationId) async {
    final r = await _send('GET', '/conversations/$conversationId/devices') as List;
    return r.map((e) => DeviceInfo.fromJson(e as Map<String, dynamic>)).toList();
  }

  // ---- security events & allowlist
  Future<List<String>> allowlist() async {
    final r = await _send('GET', '/allowlist') as Map<String, dynamic>;
    return ((r['domains'] as List?) ?? const []).map((e) => e as String).toList();
  }

  /// Reports a security event. Returns the server's event id.
  Future<String> postEvent(Map<String, dynamic> body) async {
    final r = await _send('POST', '/events', body: body) as Map<String, dynamic>;
    return r['eventId'] as String;
  }

  // ---- files: the bytes are already encrypted on this device before they get here ----
  Future<http.Response> _rawBytes(String method, String path,
      {Uint8List? body, Map<String, String>? extra}) {
    final headers = <String, String>{
      if (accessToken != null) 'authorization': 'Bearer $accessToken',
      ...?extra,
    };
    final uri = _uri(path);
    if (method == 'POST') {
      headers['content-type'] = 'application/octet-stream';
      return _http.post(uri, headers: headers, body: body);
    }
    return _http.get(uri, headers: headers);
  }

  Future<http.Response> _sendBytes(String method, String path,
      {Uint8List? body, Map<String, String>? extra}) async {
    var res = await _rawBytes(method, path, body: body, extra: extra);
    if (res.statusCode == 401 && refreshToken != null) {
      if (await _refresh()) {
        res = await _rawBytes(method, path, body: body, extra: extra);
      }
    }
    if (res.statusCode >= 400) throw ApiException(res.statusCode, _errorText(res));
    return res;
  }

  /// Uploads an already-encrypted blob. Returns the server's file id.
  Future<String> uploadFile(String conversationId, Uint8List encrypted) async {
    final r = await _sendBytes('POST', '/files',
        body: encrypted, extra: {'x-conversation-id': conversationId});
    final j = jsonDecode(r.body) as Map<String, dynamic>;
    return j['fileId'] as String;
  }

  Future<Uint8List> downloadFile(String fileId) async {
    final r = await _sendBytes('GET', '/files/$fileId');
    return r.bodyBytes;
  }
}
