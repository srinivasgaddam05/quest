import Cocoa
import FlutterMacOS
import Security

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    let keychain = FlutterMethodChannel(
      name: "quest/keychain", binaryMessenger: flutterViewController.engine.binaryMessenger)
    keychain.setMethodCallHandler { call, result in
      guard call.method == "keysWithPrefix" else {
        result(FlutterMethodNotImplemented)
        return
      }
      guard let prefix = call.arguments as? String, !prefix.isEmpty else {
        result(FlutterError(code: "invalid_prefix", message: nil, details: nil))
        return
      }

      // Enumerate account names only. The plugin reads each matching value by key.
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "flutter_secure_storage_service",
        kSecReturnAttributes as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll,
      ]
      var response: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &response)
      if status == errSecItemNotFound {
        result([String]())
      } else if status == errSecSuccess {
        let items = response as? [[String: Any]] ?? []
        result(items.compactMap { $0[kSecAttrAccount as String] as? String }
          .filter { $0.hasPrefix(prefix) })
      } else {
        result(FlutterError(code: "keychain_lookup_failed", message: nil, details: status))
      }
    }

    super.awakeFromNib()
  }
}
