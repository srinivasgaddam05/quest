// ignore_for_file: deprecated_member_use

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../config.dart';
import '../files/file_names.dart';
import '../models.dart';
import '../state/app_state.dart';
import 'dialogs.dart';
import 'popup.dart';

class ChatScreen extends StatefulWidget {
  const ChatScreen({
    super.key,
    required this.app,
    required this.conversationId,
  });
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
        _say(
          'That file is too large (limit ${kMaxAttachmentBytes ~/ (1024 * 1024)} MB).',
        );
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

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.app,
      builder: (context, _) {
        final app = widget.app;
        final conversation = app.conversationById(widget.conversationId);
        if (conversation == null) {
          return Scaffold(
            appBar: AppBar(title: const Text('Chat')),
            body: const Center(child: Text('You are no longer in this chat.')),
          );
        }

        final title = conversation.titleFor(app.myUserId ?? '');
        final messages = app.messagesFor(conversation.id);
        return Scaffold(
          backgroundColor: _paper,
          body: Column(
            children: [
              _ConversationHeader(
                title: title,
                memberCount: conversation.isGroup
                    ? conversation.members.length
                    : null,
                connected: app.connected,
                onMembers: conversation.isGroup
                    ? () => showMembersDialog(context, app, conversation.id)
                    : null,
              ),
              Expanded(
                child: CustomPaint(
                  painter: const _ChatPaper(),
                  child: _ChatWidth(
                    child: messages.isEmpty
                        ? const _EmptyConversation()
                        : ListView.builder(
                            reverse: true,
                            padding: const EdgeInsets.fromLTRB(16, 24, 16, 16),
                            itemCount: messages.length,
                            itemBuilder: (context, index) {
                              final position = messages.length - 1 - index;
                              final message = messages[position];
                              final newDay =
                                  position == 0 ||
                                  !DateUtils.isSameDay(
                                    messages[position - 1].ts.toLocal(),
                                    message.ts.toLocal(),
                                  );
                              return Column(
                                children: [
                                  if (newDay)
                                    _DayDivider(date: message.ts.toLocal()),
                                  _MessageTile(
                                    message: message,
                                    sender: conversation.usernameOf(
                                      message.senderUserId,
                                    ),
                                    showSender: conversation.isGroup,
                                    revealed: app.isRevealed(message.id),
                                    downloading: _downloading.contains(
                                      message.id,
                                    ),
                                    onReview: () => _review(message),
                                    onDownload: () => _download(message),
                                  ),
                                ],
                              );
                            },
                          ),
                  ),
                ),
              ),
              _Composer(
                controller: _input,
                focusNode: _focus,
                onAttach: () => _attach(conversation),
                onSend: () => _send(conversation),
              ),
            ],
          ),
        );
      },
    );
  }
}

const _paper = Color(0xFFF1F5F2);
const _ink = Color(0xFF172F29);
const _muted = Color(0xFF4E655D);
const _line = Color(0xFFD5E2D9);
const _green = Color(0xFF176B57);
const _warning = Color(0xFF80460A);

class _ChatWidth extends StatelessWidget {
  const _ChatWidth({required this.child});
  final Widget child;

  @override
  Widget build(BuildContext context) => Center(
    child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 940),
      child: child,
    ),
  );
}

class _ConversationHeader extends StatelessWidget {
  const _ConversationHeader({
    required this.title,
    required this.memberCount,
    required this.connected,
    required this.onMembers,
  });

  final String title;
  final int? memberCount;
  final bool connected;
  final VoidCallback? onMembers;

  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 600;
    final status = connected ? 'Connected' : 'Connecting…';
    return DecoratedBox(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          colors: [Color(0xFF112E28), Color(0xFF1D493C)],
        ),
      ),
      child: SafeArea(
        bottom: false,
        child: _ChatWidth(
          child: Padding(
            padding: EdgeInsets.symmetric(
              horizontal: wide ? 16 : 8,
              vertical: 14,
            ),
            child: Row(
              children: [
                const BackButton(color: Color(0xFFE6F3EB)),
                const SizedBox(width: 8),
                _ChatAvatar(name: title, group: memberCount != null, size: 42),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Semantics(
                        header: true,
                        child: Text(
                          title,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 20,
                            fontWeight: FontWeight.w700,
                            color: Colors.white,
                            letterSpacing: -0.35,
                          ),
                        ),
                      ),
                      const SizedBox(height: 3),
                      Row(
                        children: [
                          const Icon(
                            Icons.lock_outline,
                            size: 13,
                            color: Color(0xFFB6D5C6),
                          ),
                          const SizedBox(width: 5),
                          Flexible(
                            child: Text(
                              memberCount == null
                                  ? 'End-to-end encrypted'
                                  : 'End-to-end encrypted · ${memberCount!} members',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                color: Color(0xFFCEE3D8),
                                fontSize: 12,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Tooltip(
                  message: status,
                  excludeFromSemantics: wide,
                  child: Container(
                    padding: EdgeInsets.symmetric(
                      horizontal: wide ? 11 : 7,
                      vertical: 7,
                    ),
                    decoration: BoxDecoration(
                      color: Colors.white.withValues(alpha: 0.08),
                      border: Border.all(
                        color: Colors.white.withValues(alpha: 0.16),
                      ),
                      borderRadius: BorderRadius.circular(24),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          Icons.circle,
                          size: 8,
                          color: connected
                              ? const Color(0xFF9BEAC2)
                              : const Color(0xFFFFCE93),
                        ),
                        if (wide) ...[
                          const SizedBox(width: 6),
                          Text(
                            status,
                            style: const TextStyle(
                              fontSize: 12,
                              color: Color(0xFFECF6EF),
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                if (onMembers != null) ...[
                  const SizedBox(width: 6),
                  IconButton(
                    tooltip: 'Members',
                    icon: const Icon(
                      Icons.group_outlined,
                      color: Color(0xFFE6F3EB),
                    ),
                    onPressed: onMembers,
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _ChatAvatar extends StatelessWidget {
  const _ChatAvatar({required this.name, this.group = false, this.size = 30});
  final String name;
  final bool group;
  final double size;

  @override
  Widget build(BuildContext context) {
    final words = name
        .split(RegExp(r'[ _-]+'))
        .where((word) => word.isNotEmpty);
    final initials = words
        .take(2)
        .map((word) => word.characters.first.toUpperCase())
        .join();
    return ExcludeSemantics(
      child: Container(
        width: size,
        height: size,
        alignment: Alignment.center,
        decoration: const BoxDecoration(
          color: Color(0xFFD6EBDF),
          borderRadius: BorderRadius.all(Radius.circular(12)),
        ),
        child: group
            ? Icon(Icons.groups_outlined, color: _green, size: size * 0.53)
            : Text(
                initials.isEmpty ? '?' : initials,
                maxLines: 1,
                style: TextStyle(
                  color: _green,
                  fontSize: size * 0.34,
                  fontWeight: FontWeight.w700,
                ),
              ),
      ),
    );
  }
}

class _ChatPaper extends CustomPainter {
  const _ChatPaper();

  @override
  void paint(Canvas canvas, Size size) {
    final dot = Paint()..color = const Color(0xFFDCE7DE);
    for (double x = 12; x < size.width; x += 24) {
      for (double y = 12; y < size.height; y += 24) {
        canvas.drawCircle(Offset(x, y), 0.8, dot);
      }
    }
  }

  @override
  bool shouldRepaint(_ChatPaper oldDelegate) => false;
}

class _DayDivider extends StatelessWidget {
  const _DayDivider({required this.date});
  final DateTime date;

  @override
  Widget build(BuildContext context) {
    final label = DateUtils.isSameDay(date, DateTime.now())
        ? 'Today'
        : MaterialLocalizations.of(context).formatMediumDate(date);
    return Padding(
      padding: const EdgeInsets.fromLTRB(0, 10, 0, 12),
      child: Row(
        children: [
          const Expanded(child: Divider(color: _line)),
          Container(
            margin: const EdgeInsets.symmetric(horizontal: 12),
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 5),
            decoration: BoxDecoration(
              color: _paper,
              border: Border.all(color: _line),
              borderRadius: BorderRadius.circular(16),
            ),
            child: Text(
              label,
              style: const TextStyle(
                color: _muted,
                fontSize: 12,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
          const Expanded(child: Divider(color: _line)),
        ],
      ),
    );
  }
}

class _EmptyConversation extends StatelessWidget {
  const _EmptyConversation();

  @override
  Widget build(BuildContext context) => Center(
    child: Container(
      margin: const EdgeInsets.all(16),
      padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 24),
      decoration: BoxDecoration(
        color: Colors.white,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: _line),
      ),
      child: const Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.chat_bubble_outline_rounded, color: _green, size: 30),
          SizedBox(height: 12),
          Text(
            'Start the conversation',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w700,
              color: _ink,
            ),
          ),
          SizedBox(height: 5),
          Text(
            'Send a message or attach a file below.',
            textAlign: TextAlign.center,
            style: TextStyle(color: _muted),
          ),
        ],
      ),
    ),
  );
}

class _MessageTile extends StatelessWidget {
  const _MessageTile({
    required this.message,
    required this.sender,
    required this.showSender,
    required this.revealed,
    required this.downloading,
    required this.onReview,
    required this.onDownload,
  });

  final ChatMessage message;
  final String sender;
  final bool showSender;
  final bool revealed;
  final bool downloading;
  final VoidCallback onReview;
  final VoidCallback onDownload;

  @override
  Widget build(BuildContext context) {
    final outgoing = message.outgoing;
    final hidden = message.scanState == 'flagged' && !revealed;
    final failed =
        message.status == 'failed' || message.status == 'undecryptable';
    final file = message.file;
    final metadataColor = hidden || failed ? _warning : _muted;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.end,
        mainAxisAlignment: outgoing
            ? MainAxisAlignment.end
            : MainAxisAlignment.start,
        children: [
          if (!outgoing) ...[
            _ChatAvatar(name: sender),
            const SizedBox(width: 8),
          ],
          Flexible(
            child: Container(
              constraints: const BoxConstraints(maxWidth: 450),
              padding: const EdgeInsets.fromLTRB(14, 10, 14, 8),
              decoration: BoxDecoration(
                color: hidden || failed
                    ? const Color(0xFFFFF4DD)
                    : outgoing
                    ? const Color(0xFFD9EFE3)
                    : Colors.white,
                border: Border.all(
                  color: hidden || failed
                      ? const Color(0xFFE6C58D)
                      : outgoing
                      ? const Color(0xFFC2E2D1)
                      : _line,
                ),
                borderRadius: BorderRadius.only(
                  topLeft: const Radius.circular(17),
                  topRight: const Radius.circular(17),
                  bottomLeft: Radius.circular(outgoing ? 17 : 5),
                  bottomRight: Radius.circular(outgoing ? 5 : 17),
                ),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (showSender && !outgoing) ...[
                    Text(
                      sender,
                      style: const TextStyle(
                        color: _green,
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 4),
                  ],
                  if (file != null)
                    _AttachmentContent(
                      file: file,
                      outgoing: outgoing,
                      downloading: downloading,
                      onDownload: onDownload,
                    )
                  else if (message.scanState == 'pending')
                    const Text(
                      'Checking message…',
                      style: TextStyle(
                        color: _muted,
                        fontStyle: FontStyle.italic,
                      ),
                    )
                  else if (hidden)
                    _WarningContent(onReview: onReview)
                  else
                    SelectionArea(
                      child: Text(
                        message.body,
                        style: const TextStyle(
                          color: _ink,
                          fontSize: 15,
                          height: 1.42,
                        ),
                      ),
                    ),
                  if (message.scanState != 'pending') ...[
                    const SizedBox(height: 5),
                    _MessageMeta(
                      message: message,
                      color: metadataColor,
                      revealed: revealed,
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _MessageMeta extends StatelessWidget {
  const _MessageMeta({
    required this.message,
    required this.color,
    required this.revealed,
  });
  final ChatMessage message;
  final Color color;
  final bool revealed;

  @override
  Widget build(BuildContext context) {
    final time = MaterialLocalizations.of(context).formatTimeOfDay(
      TimeOfDay.fromDateTime(message.ts.toLocal()),
      alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
    );
    final label = switch (message.status) {
      'sending' => 'Sending…',
      'failed' =>
        message.error == null
            ? 'Send failed'
            : 'Send failed · ${message.error}',
      _ when revealed && message.scanState == 'flagged' =>
        '$time · Opened anyway',
      _ => time,
    };
    return Wrap(
      spacing: 5,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Text(label, style: TextStyle(fontSize: 11, color: color)),
        if (message.outgoing && message.status == 'sent')
          const Icon(
            Icons.check_rounded,
            semanticLabel: 'Sent',
            size: 14,
            color: _green,
          ),
      ],
    );
  }
}

class _WarningContent extends StatelessWidget {
  const _WarningContent({required this.onReview});
  final VoidCallback onReview;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        const Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.warning_amber_rounded, color: _warning, size: 19),
            SizedBox(width: 7),
            Flexible(
              child: Text(
                'Suspicious message',
                style: TextStyle(
                  color: _warning,
                  fontSize: 14,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 3),
        const Text(
          'Review before opening this message.',
          style: TextStyle(color: Color(0xFF674C2D), fontSize: 13),
        ),
        const SizedBox(height: 5),
        OutlinedButton(
          style: OutlinedButton.styleFrom(
            foregroundColor: _warning,
            side: const BorderSide(color: Color(0xFFCA9E59)),
          ),
          onPressed: onReview,
          child: const Text('Review'),
        ),
      ],
    );
  }
}

class _AttachmentContent extends StatelessWidget {
  const _AttachmentContent({
    required this.file,
    required this.outgoing,
    required this.downloading,
    required this.onDownload,
  });
  final Attachment file;
  final bool outgoing;
  final bool downloading;
  final VoidCallback onDownload;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Container(
              width: 36,
              height: 36,
              decoration: BoxDecoration(
                color: const Color(0xFFE8F3EC),
                borderRadius: BorderRadius.circular(10),
              ),
              child: const Icon(
                Icons.description_outlined,
                size: 20,
                color: _green,
              ),
            ),
            const SizedBox(width: 9),
            Flexible(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  SelectionArea(
                    child: Text(
                      file.name,
                      style: const TextStyle(
                        color: _ink,
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  Text(
                    humanSize(file.size),
                    style: const TextStyle(color: _muted, fontSize: 12),
                  ),
                ],
              ),
            ),
          ],
        ),
        if (!outgoing && file.fileId.isNotEmpty) ...[
          const SizedBox(height: 6),
          OutlinedButton.icon(
            style: OutlinedButton.styleFrom(
              foregroundColor: _green,
              side: const BorderSide(color: _line),
            ),
            onPressed: downloading ? null : onDownload,
            icon: const Icon(Icons.download_rounded, size: 17),
            label: Text(
              downloading
                  ? 'Downloading…'
                  : file.savedPath == null
                  ? 'Download'
                  : 'Download again',
            ),
          ),
        ],
        if (file.savedPath != null)
          SelectionArea(
            child: Text(
              'Saved to: ${file.savedPath}',
              style: const TextStyle(color: _muted, fontSize: 11),
            ),
          ),
      ],
    );
  }
}

class _Composer extends StatelessWidget {
  const _Composer({
    required this.controller,
    required this.focusNode,
    required this.onAttach,
    required this.onSend,
  });

  final TextEditingController controller;
  final FocusNode focusNode;
  final VoidCallback onAttach;
  final VoidCallback onSend;

  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 600;
    return DecoratedBox(
      decoration: const BoxDecoration(
        color: Color(0xFFFAFCFA),
        border: Border(top: BorderSide(color: _line)),
      ),
      child: SafeArea(
        top: false,
        child: _ChatWidth(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                Row(
                  children: [
                    IconButton(
                      tooltip:
                          'Attach file (files are not scanned for malware)',
                      style: IconButton.styleFrom(
                        foregroundColor: _green,
                        backgroundColor: const Color(0xFFEAF2ED),
                        minimumSize: const Size(46, 46),
                      ),
                      icon: const Icon(Icons.attach_file_rounded),
                      onPressed: onAttach,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: controller,
                        focusNode: focusNode,
                        autofocus: true,
                        onSubmitted: (_) => onSend(),
                        style: const TextStyle(color: _ink),
                        decoration: InputDecoration(
                          hintText: 'Message',
                          hintStyle: const TextStyle(color: _muted),
                          filled: true,
                          fillColor: Colors.white,
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 12,
                          ),
                          enabledBorder: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                            borderSide: const BorderSide(color: _line),
                          ),
                          focusedBorder: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                            borderSide: const BorderSide(
                              color: _green,
                              width: 1.5,
                            ),
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Tooltip(
                      message: 'Send message',
                      child: FilledButton(
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(46, 46),
                          padding: EdgeInsets.symmetric(
                            horizontal: wide ? 14 : 10,
                          ),
                          backgroundColor: _green,
                          foregroundColor: Colors.white,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(14),
                          ),
                        ),
                        onPressed: onSend,
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.send_rounded, size: 18),
                            if (wide) ...[
                              const SizedBox(width: 7),
                              const Text('Send'),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
                if (wide) ...[
                  const SizedBox(height: 5),
                  const Text(
                    'Enter to send',
                    style: TextStyle(color: _muted, fontSize: 11),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
