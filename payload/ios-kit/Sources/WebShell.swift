import Foundation
import WebKit
import UIKit

/// 承载镜像前台的 WebView 外壳
///
/// 关键点：他们的 app-reg-guard.js 会检测
///   window.__SMIOS_APP_AUTH__.device_id   或   window.webkit.messageHandlers.smAppBridge
/// 检测不到就弹"请下载官方 App"的遮罩。这里在 documentStart 注入同名对象，
/// 让镜像前台认为自己在官方客户端内，直接给出注册/游戏界面。
final class WebShell: NSObject, WKScriptMessageHandler {
    static let shared = WebShell()

    private var keepAlive: [WKWebView] = []

    func open(base: String, deviceID: String, from root: UIViewController) {
        let urlString: String
        if base.hasSuffix("/") {
            urlString = base + "game/?d=" + deviceID
        } else {
            urlString = base + "/game/?d=" + deviceID
        }
        guard let url = URL(string: urlString) else { return }

        let cfg = WKWebViewConfiguration()
        cfg.allowsInlineMediaPlayback = true
        cfg.mediaTypesRequiringUserActionForPlayback = []
        // 假装是官方 App
        let js = """
        window.__SMIOS_APP_AUTH__ = { device_id: "\(deviceID)", platform: "ios", v: "0.2(77)" };
        """
        cfg.userContentController.addUserScript(
            WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        cfg.userContentController.add(self, name: "smAppBridge")
        cfg.userContentController.add(self, name: "pcStatusBar")

        let wv = WKWebView(frame: root.view.bounds, configuration: cfg)
        wv.customUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
            + "AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
        wv.load(URLRequest(url: url))

        let vc = UIViewController()
        vc.view = wv
        vc.modalPresentationStyle = .fullScreen
        root.present(vc, animated: true)
        keepAlive.append(wv)
        CrashLog.shared.step("webshell.open", urlString)
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ controller: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        let body = message.body
        let text: String
        if let s = body as? String { text = s }
        else if JSONSerialization.isValidJSONObject(body),
                let d = try? JSONSerialization.data(withJSONObject: body, options: []),
                let s = String(data: d, encoding: .utf8) { text = s }
        else { text = String(describing: body) }
        CrashLog.shared.step("bridge.\(message.name)", String(text.prefix(200)))
    }
}
