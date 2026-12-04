import 'package:file_selector/file_selector.dart';
// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import '../config.dart';
import '../files/file_names.dart';
import '../models.dart';
import '../state/app_state.dart';
import 'dialogs.dart';
import 'popup.dart';

class ChatScreen extends StatefulWidget {
  const ChatScreen({super.key, required this.app, required this.conversationId});
  final AppState app;
  final String conversationId;
  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final TextEditingController _input = TextEditingController();
  final FocusNode _focus = FocusNode();
  final Set<String> _downloading = <String>{};

  @override
  void dispose() {
    // "Open Anyway" is one-time: leaving the chat hides revealed messages again.
    widget.app.hideRevealed(widget.conversationId);
    _input.dispose();
    _focus.dispose();
    super.dispose();
  }

  Future<void> _send(Conversation c) async {
    final text = _input.text;
    if (text.trim().isEmpty) return;
    _input.clear();
    _focus.requestFocus();
    await widget.app.send(c, text);
  }

  void _say(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(text)));
  }

  Future<void> _attach(Conversation c) async {
    try {
      final XFile? picked = await openFile();
      if (picked == null) return;
      final size = await picked.length();
      if (size > kMaxAttachmentBytes) {
        _say('That file is too large (limit ${kMaxAttachmentBytes ~/ (1024 * 1024)} MB).');
        return;
      }
      final bytes = await picked.readAsBytes();
      await widget.app.sendFile(c, picked.name, bytes);
    } catch (e) {
      _say('Could not attach the file: $e');
    }
  }

  Future<void> _download(ChatMessage m) async {
    setState(() => _downloading.add(m.id));
    try {
      final path = await widget.app.downloadAttachment(m);
      _say('Saved to $path');
    } catch (e) {
      _say('Download failed: $e');
    }
    if (mounted) setState(() => _downloading.remove(m.id));
  }

  Future<void> _review(ChatMessage m) async {
    final open = await showUnifiedPopup(context);
    if (open) await widget.app.openAnyway(m);
  }

  String _hhmm(DateTime t) =>
      '${t.hour.toString().padLeft(2, '0')}:${t.minute.toString().padLeft(2, '0')}';

  Widget _bubbleContent(BuildContext context, Conversation conv, ChatMessage m) {
    final app = widget.app;
    final scheme = Theme.of(context).colorScheme;
    final label = Theme.of(context).textTheme.labelSmall;
    final sender = (conv.isGroup && !m.outgoing)
        ? Text(conv.usernameOf(m.senderUserId), style: label)
        : null;

    final file = m.file;
    if (file != null) {
      final busy = _downloading.contains(m.id);
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          ?sender,
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.insert_drive_file_outlined, size: 20),
              const SizedBox(width: 6),
              Flexible(child: SelectableText(file.name)),
            ],
          ),
          Text(humanSize(file.size), style: label),
          if (!m.outgoing && file.fileId.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: OutlinedButton.icon(
                onPressed: busy ? null : () => _download(m),
                icon: const Icon(Icons.download, size: 18),
                label: Text(busy
                    ? 'Downloading...'
                    : (file.savedPath == null ? 'Download' : 'Download again')),
              ),
            ),
          if (file.savedPath != null)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: SelectableText('Saved to: ${file.savedPath}', style: label),
            ),
          const SizedBox(height: 2),
          Text(
            m.status == 'sending'
                ? 'sending...'
                : m.status == 'failed'
                    ? 'failed: ${m.error ?? ''}'
                    : _hhmm(m.ts),
            style: label,
          ),
        ],
      );
    }

    if (m.scanState == 'pending') {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          ?sender,
          const Text('Checking message...', style: TextStyle(fontStyle: FontStyle.italic)),
        ],
      );
    }

    if (m.scanState == 'flagged' && !app.isRevealed(m.id)) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          ?sender,
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.warning_amber_rounded, color: scheme.error, size: 20),
              const SizedBox(width: 6),
              const Text('Suspicious message'),
            ],
          ),
          const SizedBox(height: 6),
          OutlinedButton(onPressed: () => _review(m), child: const Text('Review')),
          Text(_hhmm(m.ts), style: label),
        ],
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        ?sender,
        SelectionArea(child: Text(m.body)),
        const SizedBox(height: 2),
        Text(
          m.status == 'sending'
              ? 'sending...'
              : m.status == 'failed'
                  ? 'failed: ${m.error ?? ''}'
                  : (m.scanState == 'flagged' ? '${_hhmm(m.ts)}  -  opened anyway' : _hhmm(m.ts)),
          style: label,
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.app,
      builder: (context, _) {
        final app = widget.app;
        final conv = app.conversationById(widget.conversationId);
        if (conv == null) {
          return Scaffold(
            appBar: AppBar(title: const Text('Chat')),
            body: const Center(child: Text('You are no longer in this chat.')),
          );
        }
        final msgs = app.messagesFor(conv.id);
        final scheme = Theme.of(context).colorScheme;
        return Scaffold(
          appBar: AppBar(
            title: Text(conv.titleFor(app.myUserId ?? '')),
            actions: [
              if (conv.isGroup)
                IconButton(
                  tooltip: 'Members',
                  icon: const Icon(Icons.group),
                  onPressed: () => showMembersDialog(context, app, conv.id),
                ),
            ],
          ),
          body: Column(
            children: [
              Expanded(
                child: ListView.builder(
                  reverse: true,
                  padding: const EdgeInsets.all(12),
                  itemCount: msgs.length,
                  itemBuilder: (context, i) {
                    final m = msgs[msgs.length - 1 - i];
                    final mine = m.outgoing;
                    final bad = m.status == 'undecryptable' ||
                        m.status == 'failed' ||
                        (m.scanState == 'flagged' && !app.isRevealed(m.id));
                    return Align(
                      alignment: mine ? Alignment.centerRight : Alignment.centerLeft,
                      child: Container(
                        margin: const EdgeInsets.symmetric(vertical: 3),
                        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                        constraints: const BoxConstraints(maxWidth: 480),
                        decoration: BoxDecoration(
                          color: bad
                              ? scheme.errorContainer
                              : (mine ? scheme.primaryContainer : scheme.surfaceContainerHighest),
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: _bubbleContent(context, conv, m),
                      ),
                    );
                  },
                ),
              ),
              SafeArea(
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
                  child: Row(
                    children: [
                      IconButton(
                        tooltip: 'Attach file (files are not scanned for malware)',
                        onPressed: () => _attach(conv),
                        icon: const Icon(Icons.attach_file),
                      ),
                      Expanded(
                        child: TextField(
                          controller: _input,
                          focusNode: _focus,
                          autofocus: true,
                          onSubmitted: (_) => _send(conv),
                          decoration: const InputDecoration(
                              hintText: 'Message', border: OutlineInputBorder()),
                        ),
                      ),
                      const SizedBox(width: 8),
                      IconButton.filled(
                        tooltip: 'Send message',
                        onPressed: () => _send(conv),
                        icon: const Icon(Icons.send),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}
