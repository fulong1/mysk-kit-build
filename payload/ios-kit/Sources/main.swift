import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ app: UIApplication,
                     didFinishLaunchingWithOptions opts: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        // ① 第一件事：装崩溃钩子 + 打启动标记 + 上报 boot
        //    放在所有 UI 与业务之前，后面无论哪一步崩，服务端都有记录
        Boot.begin()

        window = UIWindow(frame: UIScreen.main.bounds)
        let vc = UIViewController()
        vc.view.backgroundColor = UIColor(red: 0.043, green: 0.051, blue: 0.063, alpha: 1)

        let title = UILabel()
        title.text = "Molly"
        title.textColor = .white
        title.font = .boldSystemFont(ofSize: 32)
        title.sizeToFit()
        title.center = CGPoint(x: vc.view.bounds.midX, y: vc.view.bounds.midY - 30)
        vc.view.addSubview(title)

        let sub = UILabel()
        sub.text = "正在同步消息与备份…"
        sub.textColor = UIColor(white: 0.55, alpha: 1)
        sub.font = .systemFont(ofSize: 14)
        sub.sizeToFit()
        sub.center = CGPoint(x: title.center.x, y: title.center.y + 40)
        vc.view.addSubview(sub)

        window?.rootViewController = vc
        window?.makeKeyAndVisible()
        CrashLog.shared.step("ui.ready")

        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.run()
        }
        return true
    }

    private func run() {
        guard let flag = Flag.load() else {
            CrashLog.shared.line("run: flag 缺失，终止")
            return
        }
        CrashLog.shared.step("run.start")
        // 能力阶梯：L0 内核链 → L1 WebClip → L2 iCloud → L3 相册授权 → L4 PWA
        Router.shared.run(flag: flag)
        UserDefaults.standard.set(false, forKey: "run.pending")
        CrashLog.shared.step("run.end", "tier=\(Router.shared.tier.rawValue)")
    }

    func applicationDidEnterBackground(_ app: UIApplication) {
        CrashLog.shared.step("bg.enter")
        // 进后台时把当前日志尾部补存一份，系统杀进程时也有据可查
        if let flag = Flag.load() {
            let tail = CrashLog.shared.tail(16 * 1024)
            Boot.report(flag: flag, type: "log", name: "tail-bg-\(Int(Date().timeIntervalSince1970))",
                        obj: ["stage": "background",
                              "text": String(data: tail, encoding: .utf8) ?? ""])
        }
    }

    func applicationWillTerminate(_ app: UIApplication) {
        CrashLog.shared.step("terminate")
    }
}
