import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show AssetManifest, rootBundle;
import '../api/api_client.dart';
import '../models.dart';
import 'detection_engine.dart';
import 'ml_models.dart';
import 'shortener_resolver.dart';

class _PendingEvent {
  _PendingEvent(this.message, this.body);
  final ChatMessage message;
  final Map<String, dynamic> body;
}

/// Runs the detection engine on INCOMING messages, marks them flagged/clean, and reports
/// flagged events to the server. What the server receives:
///   link flag  -> the flagged URL in full, reasons, scores, detector version
///   text flag  -> ONE fixed category (OTP_SCAM, ...) and scores. Never the message text.
/// Safe messages produce no server traffic at all.
class MessageScanner {
  MessageScanner({required this.api, required this.onChanged, required this.persist});
  final ApiClient api;
  final VoidCallback onChanged;
  final VoidCallback persist;

  DetectionEngine? _engine;
  Set<String> _allowlist = {};
  final List<_PendingEvent> _pending = [];

  Future<String?> _loadAsset(String path, Set<String> assets) async {
    if (!assets.contains(path)) return null;
    try {
      return await rootBundle.loadString(path);
    } catch (_) {
      return null; // model not bundled: heuristics-only (documented fallback)
    }
  }

  Future<void> init() async {
    final manifest = await AssetManifest.loadFromAssetBundle(rootBundle);
    final assets = manifest.listAssets().toSet();
    final urlSrc = await _loadAsset('assets/models/url_model.json', assets);
    final textSrc = await _loadAsset('assets/models/text_model.json', assets);
    final urlModel = urlSrc == null ? null : UrlModel.fromJsonString(urlSrc);
    final textModel = textSrc == null ? null : TextModel.fromJsonString(textSrc);
    _engine = DetectionEngine(
      urlModel: urlModel,
      textModel: textModel,
      resolver: ShortenerResolver(),
      allowlist: _allowlist,
    );
    debugPrint('detector ready: ${_engine!.versionString}');
  }

  Future<void> refreshAllowlist() async {
    try {
      _allowlist = (await api.allowlist()).map((e) => e.toLowerCase()).toSet();
      _engine?.allowlist = _allowlist;
    } catch (_) {
      // keep the previous list
    }
  }

  Future<void> scanIncoming(ChatMessage m) async {
    try {
      await flushPending();
      final engine = _engine;
      if (engine == null) {
        m.scanState = 'clean';
      } else {
        final r = await engine.scan(m.body);
        if (!r.flagged) {
          m.scanState = 'clean';
        } else {
          m.scanState = 'flagged';
          m.flagKinds = [if (r.link != null) 'link', if (r.text != null) 'text'];
          m.flagEventIds = [];
          final version = engine.versionString;
          if (r.link != null) {
            final l = r.link!;
            await _report(m, {
              'type': 'LINK_FLAG',
              'attackType': 'WEBSITE_PHISHING',
              'conversationId': m.conversationId,
              'senderUserId': m.senderUserId,
              'url': l.url.length > 2000 ? l.url.substring(0, 2000) : l.url,
              'reasons': l.reasons.take(20).map((e) => e.length > 60 ? e.substring(0, 60) : e).toList(),
              if (l.mlScore != null) 'mlScore': l.mlScore!.clamp(0.0, 1.0),
              'score': l.score.clamp(0.0, 1.0),
              'detectorVersion': version,
            });
          }
          if (r.text != null) {
            final t = r.text!;
            await _report(m, {
              'type': 'TEXT_FLAG',
              'conversationId': m.conversationId,
              'senderUserId': m.senderUserId,
              'category': t.category,
              if (t.mlScore != null) 'mlScore': t.mlScore!.clamp(0.0, 1.0),
              'heuristicScore': t.heuristicScore.clamp(0.0, 1.0),
              'score': t.score.clamp(0.0, 1.0),
              'detectorVersion': version,
            });
          }
        }
      }
    } catch (e) {
      debugPrint('scan failed: $e');
      m.scanState = 'clean'; // fail open: a broken detector must not block messages
    }
    persist();
    onChanged();
  }

  Future<String?> _post(Map<String, dynamic> body) async {
    try {
      return await api.postEvent(body);
    } on ApiException catch (e) {
      if ((e.status == 400 || e.status == 403) && body.containsKey('senderUserId')) {
        final b2 = Map<String, dynamic>.from(body)..remove('senderUserId');
        try {
          return await api.postEvent(b2);
        } catch (_) {}
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  Future<void> _report(ChatMessage m, Map<String, dynamic> body) async {
    final id = await _post(body);
    if (id != null) {
      m.flagEventIds.add(id);
    } else if (_pending.length < 50) {
      _pending.add(_PendingEvent(m, body)); // retried later
    }
  }

  Future<void> flushPending() async {
    if (_pending.isEmpty) return;
    final todo = List<_PendingEvent>.from(_pending);
    _pending.clear();
    for (final p in todo) {
      final id = await _post(p.body);
      if (id != null) {
        p.message.flagEventIds.add(id);
        persist();
      } else {
        _pending.add(p);
      }
    }
  }

  /// "Open Anyway": log an override that points at the original flag(s).
  /// ONE-TIME only: this never creates an allowlist entry or any lasting trust.
  Future<void> logOverride(ChatMessage m) async {
    try {
      if (m.flagEventIds.isEmpty) await flushPending();
      final version = _engine?.versionString ?? 'unknown';
      for (final id in m.flagEventIds) {
        await _post({
          'type': 'OPEN_ANYWAY_OVERRIDE',
          'refEventId': id,
          'detectorVersion': version,
        });
      }
    } catch (e) {
      debugPrint('override log failed: $e');
    }
  }
}
