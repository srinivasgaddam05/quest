// Flutter 3.50 still ships Material through this SDK compatibility library.
// ignore_for_file: deprecated_member_use

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:quest_app/main.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const storage = MethodChannel('plugins.it_nomads.com/flutter_secure_storage');

  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(storage, (call) async {
          if (call.method == 'readAll') return <String, String>{};
          if (call.method == 'containsKey') return false;
          return null;
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(storage, null);
  });

  testWidgets(
    'sign in page only offers sign in and a clear create-account link',
    (tester) async {
      await tester.pumpWidget(const QuestApp());
      await tester.pumpAndSettle();

      expect(find.text('Welcome back'), findsOneWidget);
      expect(find.text('Sign in'), findsOneWidget);
      expect(find.byKey(const ValueKey('login-submit')), findsOneWidget);
      expect(find.byKey(const ValueKey('register-submit')), findsNothing);
      expect(find.text('New to Quest?'), findsOneWidget);
    },
  );

  testWidgets(
    'create-account page has its own form and no sign-in submit button',
    (tester) async {
      await tester.pumpWidget(const QuestApp());
      await tester.pumpAndSettle();
      final createLink = find.widgetWithText(TextButton, 'Create account');
      await tester.ensureVisible(createLink);
      await tester.tap(createLink);
      await tester.pumpAndSettle();

      expect(find.text('Create your account'), findsOneWidget);
      expect(find.text('Confirm password'), findsOneWidget);
      expect(find.byKey(const ValueKey('register-submit')), findsOneWidget);
      expect(find.byKey(const ValueKey('login-submit')), findsNothing);
      expect(find.text('Already have an account?'), findsOneWidget);
      expect(find.widgetWithText(TextButton, 'Sign in'), findsOneWidget);
    },
  );

  testWidgets('registering validates confirmation before submitting', (
    tester,
  ) async {
    await tester.pumpWidget(const QuestApp());
    await tester.pumpAndSettle();
    final createLink = find.widgetWithText(TextButton, 'Create account');
    await tester.ensureVisible(createLink);
    await tester.tap(createLink);
    await tester.pumpAndSettle();
    final server = find.widgetWithText(TextFormField, 'Backend server address');
    await tester.ensureVisible(server);
    await tester.enterText(server, 'http://localhost:8080');
    final username = find.widgetWithText(TextFormField, 'Username');
    await tester.ensureVisible(username);
    await tester.enterText(username, 'srinivas');
    final password = find.widgetWithText(TextFormField, 'Password');
    await tester.ensureVisible(password);
    await tester.enterText(password, 'password123');
    final confirm = find.widgetWithText(TextFormField, 'Confirm password');
    await tester.ensureVisible(confirm);
    await tester.enterText(confirm, 'password321');
    final submit = find.byKey(const ValueKey('register-submit'));
    await tester.ensureVisible(submit);
    await tester.tap(submit);
    await tester.pumpAndSettle();

    expect(find.text('The passwords do not match.'), findsOneWidget);
    expect(find.byKey(const ValueKey('login-submit')), findsNothing);
  });
}
