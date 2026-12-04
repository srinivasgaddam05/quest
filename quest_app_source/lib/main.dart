// The Material re-export remains available for this SDK range; Flutter 3.50 marks it deprecated.
// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import 'config.dart';
import 'state/app_state.dart';
import 'ui/home_screen.dart';
import 'ui/login_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const QuestApp());
}

class QuestApp extends StatefulWidget {
  const QuestApp({super.key});
  @override
  State<QuestApp> createState() => _QuestAppState();
}

class _QuestAppState extends State<QuestApp> {
  final AppState app = AppState();

  @override
  void initState() {
    super.initState();
    app.boot();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: kProfile == 'default' ? 'Quest' : 'Quest ($kProfile)',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(colorSchemeSeed: Colors.indigo, useMaterial3: true),
      home: ListenableBuilder(
        listenable: app,
        builder: (context, _) {
          if (app.booting) {
            return const Scaffold(body: Center(child: CircularProgressIndicator()));
          }
          return app.loggedIn ? HomeScreen(app: app) : LoginScreen(app: app);
        },
      ),
    );
  }
}
