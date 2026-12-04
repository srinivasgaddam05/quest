import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:quest_app/files/file_crypto.dart';
import 'package:quest_app/files/file_names.dart';

void main() {
  final plain = Uint8List.fromList(
      List<int>.generate(5000, (i) => i % 251)..addAll('ZEBRA-FILE-MARKER-1234'.codeUnits));

  test('encrypt then decrypt returns the same bytes', () async {
    final enc = await FileCrypto.encrypt(plain);
    final back = await FileCrypto.decrypt(enc.bytes, enc.keyB64);
    expect(back, plain);
  });

  test('blob is plain size + 28 bytes and hides the content', () async {
    final enc = await FileCrypto.encrypt(plain);
    expect(enc.bytes.length, plain.length + FileCrypto.overhead);
    expect(String.fromCharCodes(enc.bytes).contains('ZEBRA-FILE-MARKER'), isFalse);
  });

  test('every file gets a different key', () async {
    final a = await FileCrypto.encrypt(plain);
    final b = await FileCrypto.encrypt(plain);
    expect(a.keyB64 == b.keyB64, isFalse);
  });

  test('changed data is rejected', () async {
    final enc = await FileCrypto.encrypt(plain);
    final bad = Uint8List.fromList(enc.bytes);
    bad[40] = bad[40] ^ 1;
    await expectLater(FileCrypto.decrypt(bad, enc.keyB64), throwsA(anything));
  });

  test('wrong key is rejected', () async {
    final a = await FileCrypto.encrypt(plain);
    final b = await FileCrypto.encrypt(plain);
    await expectLater(FileCrypto.decrypt(a.bytes, b.keyB64), throwsA(anything));
  });

  test('too-short data is rejected', () async {
    await expectLater(FileCrypto.decrypt(Uint8List(10), 'AAAA'), throwsA(anything));
  });

  test('file names are made safe', () {
    expect(safeFileName(r'..\..\Windows\evil.exe'), 'evil.exe');
    expect(safeFileName('a/b/c.txt'), 'c.txt');
    expect(safeFileName('../../etc/passwd'), 'passwd');
    expect(safeFileName('CON.txt'), 'file_CON.txt');
    expect(safeFileName(''), 'file');
    expect(safeFileName('..'), 'file');
    expect(safeFileName('report?.pdf'), 'report_.pdf');
    expect(safeFileName('.hidden'), 'hidden');
    expect(safeFileName('name. '), 'name');
    final long = safeFileName('${'a' * 200}.pdf');
    expect(long.length <= 100, isTrue);
    expect(long.endsWith('.pdf'), isTrue);
  });
}
