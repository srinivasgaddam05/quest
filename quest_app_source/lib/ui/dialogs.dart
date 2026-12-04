// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import '../state/app_state.dart';
import 'chat_screen.dart';

void _toast(BuildContext context, Object e) {
  ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
}

Future<String?> _askText(BuildContext context, String title, String label) {
  final c = TextEditingController();
  return showDialog<String>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(title),
      content: TextField(
        controller: c,
        autofocus: true,
        decoration: InputDecoration(labelText: label),
        onSubmitted: (v) => Navigator.of(ctx).pop(v),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
        FilledButton(onPressed: () => Navigator.of(ctx).pop(c.text), child: const Text('OK')),
      ],
    ),
  );
}

Future<void> showNewChatDialog(BuildContext context, AppState app) async {
  final name = await _askText(context, 'New chat', 'Username');
  if (name == null || name.trim().isEmpty) return;
  try {
    final id = await app.openDirect(name);
    if (!context.mounted) return;
    Navigator.of(context).push(MaterialPageRoute<void>(
        builder: (_) => ChatScreen(app: app, conversationId: id)));
  } catch (e) {
    if (context.mounted) _toast(context, e);
  }
}

Future<void> showNewGroupDialog(BuildContext context, AppState app) async {
  final nameC = TextEditingController();
  final membersC = TextEditingController();
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('New group'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
              controller: nameC,
              autofocus: true,
              decoration: const InputDecoration(labelText: 'Group name')),
          TextField(
              controller: membersC,
              decoration: const InputDecoration(
                  labelText: 'Usernames, separated by commas',
                  helperText: 'You are added automatically')),
        ],
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(ctx).pop(false), child: const Text('Cancel')),
        FilledButton(onPressed: () => Navigator.of(ctx).pop(true), child: const Text('Create')),
      ],
    ),
  );
  if (ok != true || nameC.text.trim().isEmpty) return;
  try {
    final id = await app.createGroup(nameC.text, membersC.text.split(','));
    if (!context.mounted) return;
    Navigator.of(context).push(MaterialPageRoute<void>(
        builder: (_) => ChatScreen(app: app, conversationId: id)));
  } catch (e) {
    if (context.mounted) _toast(context, e);
  }
}

Future<void> showMembersDialog(BuildContext context, AppState app, String conversationId) {
  return showDialog<void>(
    context: context,
    builder: (ctx) => ListenableBuilder(
      listenable: app,
      builder: (ctx, _) {
        final conv = app.conversationById(conversationId);
        if (conv == null) return const AlertDialog(content: Text('Group not found.'));
        final iAmOwner = conv.createdBy == app.myUserId;
        return AlertDialog(
          title: Text('Members of ${conv.name ?? 'group'}'),
          content: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final m in conv.members)
                  ListTile(
                    dense: true,
                    title: Text(m.username + (m.userId == conv.createdBy ? ' (owner)' : '')),
                    trailing: (iAmOwner && m.userId != app.myUserId)
                        ? IconButton(
                            tooltip: 'Remove',
                            icon: const Icon(Icons.person_remove),
                            onPressed: () async {
                              try {
                                await app.removeMember(conv, m.userId);
                              } catch (e) {
                                if (ctx.mounted) _toast(ctx, e);
                              }
                            },
                          )
                        : null,
                  ),
              ],
            ),
          ),
          actions: [
            if (iAmOwner)
              TextButton(
                onPressed: () async {
                  final n = await _askText(ctx, 'Add member', 'Username');
                  if (n == null || n.trim().isEmpty) return;
                  try {
                    await app.addMember(conv, n);
                  } catch (e) {
                    if (ctx.mounted) _toast(ctx, e);
                  }
                },
                child: const Text('Add member'),
              ),
            TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Close')),
          ],
        );
      },
    ),
  );
}
