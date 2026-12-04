// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import '../config.dart';
import '../state/app_state.dart';
import 'chat_screen.dart';
import 'dialogs.dart';

class HomeScreen extends StatelessWidget {
  const HomeScreen({super.key, required this.app});
  final AppState app;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: app,
      builder: (context, _) {
        final me = app.myUserId ?? '';
        return Scaffold(
          appBar: AppBar(
            title: Text(kProfile == 'default'
                ? 'Quest - ${app.myUsername}'
                : 'Quest - ${app.myUsername} [$kProfile]'),
            actions: [
              Tooltip(
                message: app.connected ? 'Connected' : 'Connecting...',
                child: Icon(Icons.circle,
                    size: 14, color: app.connected ? Colors.green : Colors.orange),
              ),
              IconButton(
                tooltip: 'Refresh',
                icon: const Icon(Icons.refresh),
                onPressed: () => app.refreshConversations(),
              ),
              IconButton(
                tooltip: 'New chat',
                icon: const Icon(Icons.person_add),
                onPressed: () => showNewChatDialog(context, app),
              ),
              IconButton(
                tooltip: 'New group',
                icon: const Icon(Icons.group_add),
                onPressed: () => showNewGroupDialog(context, app),
              ),
              IconButton(
                tooltip: 'Log out',
                icon: const Icon(Icons.logout),
                onPressed: () => app.logout(),
              ),
            ],
          ),
          body: app.conversations.isEmpty
              ? const Center(child: Text('No chats yet. Use the icons above to start one.'))
              : ListView.separated(
                  itemCount: app.conversations.length,
                  separatorBuilder: (context, index) => const Divider(height: 1),
                  itemBuilder: (context, i) {
                    final c = app.conversations[i];
                    final msgs = app.messagesFor(c.id);
                    final last = msgs.isEmpty
                        ? ''
                        : (msgs.last.scanState == 'clean'
                            ? msgs.last.body
                            : 'Message hidden - open the chat to review');
                    return ListTile(
                      leading: CircleAvatar(
                          child: Icon(c.isGroup ? Icons.group : Icons.person)),
                      title: Text(c.titleFor(me)),
                      subtitle: Text(last, maxLines: 1, overflow: TextOverflow.ellipsis),
                      onTap: () => Navigator.of(context).push(MaterialPageRoute<void>(
                          builder: (_) => ChatScreen(app: app, conversationId: c.id))),
                    );
                  },
                ),
        );
      },
    );
  }
}
