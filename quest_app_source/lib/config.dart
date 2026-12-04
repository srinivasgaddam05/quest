import 'platform/device.dart';

final String kDefaultServerUrl = defaultServerUrl;
const int kOneTimeKeyBatch = 50;
const int kOneTimeKeyLowWater = 20;
const int kMegolmRotateAfter =
    100; // rotate group session after this many messages

/// Lets you run two instances on one PC with fully separate storage:
///   $env:QUEST_PROFILE="bob"; Start-Process .\quest_app.exe
final String kProfile = const String.fromEnvironment('QUEST_PROFILE').isEmpty
    ? deviceProfile
    : const String.fromEnvironment('QUEST_PROFILE');

/// Largest file we send: the server accepts 10 MB per upload and encryption adds 28 bytes.
const int kMaxAttachmentBytes = 10 * 1024 * 1024 - 64;
