class DeviceInfo {
  final String userId;
  final String deviceId;
  final String identityKey;
  final String signingKey;
  const DeviceInfo({
    required this.userId,
    required this.deviceId,
    required this.identityKey,
    required this.signingKey,
  });
  factory DeviceInfo.fromJson(Map<String, dynamic> j) => DeviceInfo(
        userId: j['userId'] as String,
        deviceId: j['deviceId'] as String,
        identityKey: j['identityKey'] as String,
        signingKey: j['signingKey'] as String,
      );
}

class Member {
  final String userId;
  final String username;
  const Member({required this.userId, required this.username});
}

class Conversation {
  final String id;
  final String type; // 'direct' | 'group'
  final String? name;
  final String createdBy;
  final List<Member> members;
  const Conversation({
    required this.id,
    required this.type,
    required this.name,
    required this.createdBy,
    required this.members,
  });

  bool get isGroup => type == 'group';

  String titleFor(String myUserId) {
    if (isGroup) return name ?? 'Group';
    for (final m in members) {
      if (m.userId != myUserId) return m.username;
    }
    return 'Chat';
  }

  String usernameOf(String userId) {
    for (final m in members) {
      if (m.userId == userId) return m.username;
    }
    return 'unknown';
  }

  factory Conversation.fromJson(Map<String, dynamic> j) {
    final raw = (j['members'] as List?) ?? const [];
    return Conversation(
      id: j['id'] as String,
      type: j['type'] as String,
      name: j['name'] as String?,
      createdBy: j['createdBy'] as String,
      members: raw
          .map((m) => Member(
                userId: m['userId'] as String,
                username: m['username'] as String,
              ))
          .toList(),
    );
  }
}

/// A file shared in a chat. The file itself is encrypted on the sender device; [key] came to us
/// inside an end-to-end encrypted message and is stored only in this device's local history.
class Attachment {
  Attachment({
    required this.fileId,
    required this.key,
    required this.name,
    required this.size,
    this.savedPath,
  });
  final String fileId;
  final String key; // base64 AES-256 key
  final String name; // already sanitised
  final int size; // original size in bytes
  String? savedPath; // set after a successful download

  Map<String, dynamic> toJson() =>
      {'fileId': fileId, 'key': key, 'name': name, 'size': size, 'savedPath': savedPath};

  factory Attachment.fromJson(Map<String, dynamic> j) => Attachment(
        fileId: j['fileId'] as String,
        key: j['key'] as String,
        name: j['name'] as String,
        size: (j['size'] as num).toInt(),
        savedPath: j['savedPath'] as String?,
      );
}

class ChatMessage {
  final String id;
  final String conversationId;
  final String senderUserId;
  final String senderDeviceId;
  final String body;
  final DateTime ts;
  final bool outgoing;
  String status; // sending | sent | failed | undecryptable
  String? error;

  /// Scam-scan state for INCOMING messages: pending | clean | flagged.
  String scanState;

  /// What was flagged: 'link' and/or 'text'. Empty when clean.
  List<String> flagKinds;

  /// Server-side security-event ids for this message (used to link an "Open Anyway" override).
  List<String> flagEventIds;

  /// Set when this message is a shared file instead of text.
  Attachment? file;

  ChatMessage({
    required this.id,
    required this.conversationId,
    required this.senderUserId,
    required this.senderDeviceId,
    required this.body,
    required this.ts,
    required this.outgoing,
    this.status = 'sent',
    this.error,
    this.scanState = 'clean',
    List<String>? flagKinds,
    List<String>? flagEventIds,
    this.file,
  })  : flagKinds = flagKinds ?? <String>[],
        flagEventIds = flagEventIds ?? <String>[];

  Map<String, dynamic> toJson() => {
        'id': id,
        'conversationId': conversationId,
        'senderUserId': senderUserId,
        'senderDeviceId': senderDeviceId,
        'body': body,
        'ts': ts.millisecondsSinceEpoch,
        'outgoing': outgoing,
        'status': status,
        'error': error,
        'scanState': scanState,
        'flagKinds': flagKinds,
        'flagEventIds': flagEventIds,
        'file': file?.toJson(),
      };

  factory ChatMessage.fromJson(Map<String, dynamic> j) {
    var scan = (j['scanState'] as String?) ?? 'clean';
    if (scan == 'pending') scan = 'clean'; // app closed mid-scan: do not leave it hidden forever
    return ChatMessage(
      id: j['id'] as String,
      conversationId: j['conversationId'] as String,
      senderUserId: j['senderUserId'] as String,
      senderDeviceId: j['senderDeviceId'] as String,
      body: j['body'] as String,
      ts: DateTime.fromMillisecondsSinceEpoch(j['ts'] as int),
      outgoing: j['outgoing'] as bool,
      status: (j['status'] as String?) ?? 'sent',
      error: j['error'] as String?,
      scanState: scan,
      flagKinds: ((j['flagKinds'] as List?) ?? const []).map((e) => e as String).toList(),
      flagEventIds: ((j['flagEventIds'] as List?) ?? const []).map((e) => e as String).toList(),
      file: j['file'] == null ? null : Attachment.fromJson(j['file'] as Map<String, dynamic>),
    );
  }
}
