// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';

/// The single, unified warning popup (links and text). No risk tiers are shown to the user.
/// Returns true only when the user taps "Open Anyway".
Future<bool> showUnifiedPopup(BuildContext context) async {
  final r = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => AlertDialog(
      icon: const Icon(Icons.warning_amber_rounded, color: Colors.orange, size: 40),
      title: const Text('This message may be unsafe'),
      content: const Text(
        'Quest thinks this message could be a scam. Opening it is at your own risk.',
      ),
      actions: [
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text("Don't Open"),
        ),
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Open Anyway'),
        ),
      ],
    ),
  );
  return r ?? false;
}
