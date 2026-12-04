import 'dart:convert';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';

/// Result of encrypting a file on this device.
class EncryptedBlob {
  EncryptedBlob(this.bytes, this.keyB64);

  /// nonce (12 bytes) + ciphertext + authentication tag (16 bytes). This is all the server ever sees.
  final Uint8List bytes;

  /// The random one-time file key. It travels only inside an end-to-end encrypted chat message.
  final String keyB64;
}

/// File encryption: AES-256-GCM from the audited `cryptography` package (a standard AEAD,
/// not custom cryptography). A fresh random key and nonce are used for every file.
class FileCrypto {
  static final AesGcm _aes = AesGcm.with256bits();

  /// Bytes added to the file size by nonce (12) + tag (16).
  static const int overhead = 28;

  static Future<EncryptedBlob> encrypt(Uint8List plain) async {
    final key = await _aes.newSecretKey();
    final box = await _aes.encrypt(plain, secretKey: key);
    final keyBytes = await key.extractBytes();
    return EncryptedBlob(Uint8List.fromList(box.concatenation()), base64Encode(keyBytes));
  }

  /// Throws if the key is wrong or the data was changed (GCM checks authenticity).
  static Future<Uint8List> decrypt(Uint8List blob, String keyB64) async {
    if (blob.length < overhead) throw const FormatException('File data is too short');
    final box = SecretBox.fromConcatenation(blob, nonceLength: 12, macLength: 16);
    final clear = await _aes.decrypt(box, secretKey: SecretKey(base64Decode(keyB64)));
    return Uint8List.fromList(clear);
  }
}
