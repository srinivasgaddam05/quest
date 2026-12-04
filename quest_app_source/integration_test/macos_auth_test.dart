// The Material compatibility import supports the Flutter SDK used by Quest.
// ignore_for_file: deprecated_member_use

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:quest_app/main.dart';
import 'package:quest_app/storage/secure_store.dart';
import 'package:quest_app/ui/home_screen.dart';
import 'package:quest_app/ui/login_screen.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('native Keychain and local account creation and sign-in', (
    tester,
  ) async {
    const server = String.fromEnvironment('QUEST_TEST_SERVER');
    expect(
      server,
      isNotEmpty,
      reason: 'Set QUEST_TEST_SERVER with --dart-define to your disposable backend.',
    );
    final marker = DateTime.now().millisecondsSinceEpoch.toString();
    final store = SecureStore();
    final key = 'smoke.$marker';
    await store.write(key, marker);
    try {
      expect(await store.read(key), marker);
      expect(await store.readPrefix('smoke.'), containsPair(key, marker));
    } finally {
      await store.delete(key);
    }
    expect(await store.read(key), isNull);

    final username = 'native_$marker';
    const password = 'QuestNative-Test2026!';
    await tester.pumpWidget(const QuestApp());
    await _waitFor(tester, find.text('Welcome back'));
    await _tap(tester, find.widgetWithText(TextButton, 'Create account'));
    await _enter(tester, 'Backend server address', server);
    await _enter(tester, 'Username', username);
    await _enter(tester, 'Password', password);
    await _enter(tester, 'Confirm password', password);
    await _tap(tester, find.byKey(const ValueKey('register-submit')));
    await _waitForConnection(tester);
    await _tap(tester, find.byTooltip('Log out'));
    await _waitFor(tester, find.text('Welcome back'));
    await _enter(tester, 'Username', username);
    await _enter(tester, 'Password', password);
    await _tap(tester, find.byKey(const ValueKey('login-submit')));
    await _waitForConnection(tester);
    await _tap(tester, find.byTooltip('Log out'));
    await _waitFor(tester, find.text('Welcome back'));
  });
}

Future<void> _waitForConnection(WidgetTester tester) async {
  final home = find.byType(HomeScreen);
  final login = find.byType(LoginScreen);
  for (var i = 0; i < 100; i++) {
    if (home.evaluate().isNotEmpty &&
        tester.widget<HomeScreen>(home).app.connected) {
      return;
    }
    if (login.evaluate().isNotEmpty) {
      final error = tester.widget<LoginScreen>(login).app.error;
      if (error != null) fail(error);
    }
    await tester.pump(const Duration(milliseconds: 100));
  }
  fail('The native client did not connect after authenticating.');
}

Future<void> _waitFor(WidgetTester tester, Finder finder) async {
  for (var i = 0; i < 100 && finder.evaluate().isEmpty; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(finder, findsOneWidget);
}

Future<void> _tap(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _enter(WidgetTester tester, String label, String value) async {
  final field = find.widgetWithText(TextFormField, label);
  await tester.ensureVisible(field);
  await tester.enterText(field, value);
}
