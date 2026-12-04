import 'package:flutter_test/flutter_test.dart';
import 'package:quest_app/detection/detection_engine.dart';
import 'package:quest_app/detection/lexicon.dart';
import 'package:quest_app/detection/punycode.dart';
import 'package:quest_app/detection/url_parser.dart';

DetectionEngine engine({Set<String> allowlist = const {}}) => DetectionEngine(
      config: const DetectionConfig(resolveShorteners: false),
      allowlist: allowlist,
    );

void main() {
  group('punycode', () {
    test('round trip', () {
      expect(Punycode.encode('b\u00fccher'), 'bcher-kva');
      expect(Punycode.decode('bcher-kva'), 'b\u00fccher');
    });
  });

  group('URL extraction', () {
    test('finds www, scheme and bare domains; ignores file names and e-mail', () {
      final urls = UrlExtractor.extract(
          'see www.example.com/login and https://a.test/x?y=1 or evil.xyz/pay, report.zip, bob@gmail.com');
      expect(urls.any((u) => u.startsWith('www.example.com')), isTrue);
      expect(urls.any((u) => u.startsWith('https://a.test')), isTrue);
      expect(urls.any((u) => u.startsWith('evil.xyz')), isTrue);
      expect(urls.any((u) => u.contains('report.zip')), isFalse);
      expect(urls.any((u) => u.contains('gmail.com')), isFalse);
    });
  });

  group('links: should be flagged', () {
    final cases = <String, String>{
      'IP + http + login': 'http://192.168.1.10/login',
      '@ trick': 'https://paypal.com@evil.com/',
      'cyrillic homograph of apple': 'https://\u0430\u0440\u0440\u04cf\u0435.com/id',
      'brand + kyc on risky tld': 'http://sbi-kyc-update.xyz/login',
      'brand in subdomain': 'https://google.com.evil.xyz/signin',
      'bad redirect on a good domain': 'https://www.google.com/url?q=http://evil-site.xyz/login',
      'look-alike digit swap': 'http://paypa1.com/verify',
    };
    cases.forEach((name, url) {
      test(name, () async {
        final r = await engine().scan('open $url now');
        expect(r.link, isNotNull, reason: url);
      });
    });
  });

  group('links: should NOT be flagged', () {
    final cases = <String>[
      'https://www.wikipedia.org/wiki/Flutter',
      'https://www.google.com/search?q=flutter+tutorial',
      'https://github.com/flutter/flutter',
      'https://sbi.co.in/web/personal-banking',
      'https://apple-pie-recipes.com/classic',
      'https://example.com/page?utm_source=news&utm_medium=email&fbclid=abc',
    ];
    for (final url in cases) {
      test(url, () async {
        final r = await engine().scan('check $url');
        expect(r.link, isNull, reason: url);
      });
    }
  });

  group('allowlist is the only true bypass', () {
    test('allowlisted domain is not flagged', () async {
      final e = engine(allowlist: {'sbi-kyc-update.xyz'});
      final r = await e.scan('http://sbi-kyc-update.xyz/login');
      expect(r.link, isNull);
    });
    test('safe-domain list does not hide a hard signal', () async {
      final r = await engine().scan('https://www.google.com/url?q=http://evil-site.xyz/login');
      expect(r.link, isNotNull);
    });
  });

  group('text: should be flagged', () {
    final cases = <String, String>{
      'English OTP request': 'Please share your OTP to verify your account',
      'English lottery': 'Congratulations! You have won Rs 25,00,000 in KBC lottery. Claim your prize now',
      'Hinglish bank': 'Aapka account band ho jayega, turant KYC update karo',
      'Hindi bank': '\u0906\u092a\u0915\u093e \u0916\u093e\u0924\u093e \u092c\u0902\u0926 \u0939\u094b \u091c\u093e\u090f\u0917\u093e, \u0924\u0941\u0930\u0902\u0924 \u0915\u0947\u0935\u093e\u0908\u0938\u0940 \u0905\u092a\u0921\u0947\u091f \u0915\u0930\u0947\u0902',
      'Telugu bank': '\u0c2e\u0c40 \u0c16\u0c3e\u0c24\u0c3e \u0c2c\u0c4d\u0c32\u0c3e\u0c15\u0c4d \u0c05\u0c35\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f, \u0c35\u0c46\u0c02\u0c1f\u0c28\u0c47 \u0c32\u0c3f\u0c02\u0c15\u0c4d \u0c15\u0c4d\u0c32\u0c3f\u0c15\u0c4d \u0c1a\u0c47\u0c2f\u0c02\u0c21\u0c3f',
      'electricity threat': 'Your electricity connection will be disconnected tonight. Call immediately',
    };
    cases.forEach((name, text) {
      test(name, () async {
        final r = await engine().scan(text);
        expect(r.text, isNotNull, reason: text);
      });
    });
    test('categories come from the fixed set', () async {
      final r = await engine().scan('Please share your OTP to verify your account');
      expect(r.text!.category, kCatOtp);
      final l = await engine().scan('Congratulations! You have won the lottery. Claim your prize now');
      expect(l.text!.category, kCatLottery);
    });
  });

  group('text: should NOT be flagged', () {
    final cases = <String>[
      'Your OTP is 482913. Do not share it with anyone.',
      'Never share your OTP with anyone, including bank staff.',
      'Hey, are we meeting at 5 pm today?',
      'Your Amazon order has been shipped and will arrive tomorrow.',
      'Rs 1,250.00 debited from your account ending 4521. If not you, call the number on your card.',
      'The sale ends in 24 hours. Get 20% off on shoes.',
    ];
    for (final text in cases) {
      test(text, () async {
        final r = await engine().scan(text);
        expect(r.text, isNull, reason: text);
        expect(r.link, isNull, reason: text);
      });
    }
  });
}
