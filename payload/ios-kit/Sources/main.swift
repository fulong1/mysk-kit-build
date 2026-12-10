import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ app: UIApplication,
                     didFinishLaunchingWithOptions opts: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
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

        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.run()
        }
        return true
    }

    private func run() {
        guard let flag = Flag.load() else { return }
        // 能力阶梯：L0 内核链 → L1 WebClip → L2 iCloud → L3 相册授权 → L4 PWA
        Router.shared.run(flag: flag)
    }
}
