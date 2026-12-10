# 私有 exp：我们手上已有什么、还缺什么

把“写 exp”拆开，才看得清哪部分能工程化、哪部分是研究。

```
① 初始原语 (initial primitive)   ← 缺的就是这个：某个 build 上的内存破坏 bug
② 内核读写 (kread/kwrite)        ← 有：jbclient physrw / arm64_kcall
③ 偏移与 patchfinder            ← 有：我们自己的 kcache.py + 运行时 XPF
④ 提权落地 (ucred/csflags)      ← 有：Kernel.swift 已写完
⑤ 沙盒逃逸 / 容器读             ← 有：Loot.swift 已写完
⑥ 载荷与上报                    ← 有：Net.swift / C2 已跑通
```

**六块里五块已经是我们自己的代码，唯一缺的是 ①。**

## 已交付

| 文件 | 作用 | 验证 |
|---|---|---|
| `kernel/kcache.py` | kernelcache 解析：Mach-O 段/符号 → 文件偏移，strip 时走 xref 兜底，导出 Swift 常量 | fixture 3/3 命中，`_allproc` vmaddr→fileoff `0x11c8` 精确对上 |
| `kernel/Offsets.swift` | 由 kcache.py 生成的 build 级偏移表 | 自动生成 |
| `kernel/Kernel.swift` | kread/kwrite/kcall 抽象、allproc 遍历、ucred 归零、sandbox label 清理、csflags 打点 | 代码完成 |
| `kernel/_fixture.py` | 自检用 Mach-O 生成器 | 通过 |
| `Sources/Chain.swift` | dlopen + get_root | 已有 |
| `Sources/PatchFinder.swift` | grabkernel2 + xpf 运行时找 offset | 已有 |
| `Sources/Loot.swift` | 容器 / 钥匙串 / DCIM | 已有 |

## 缺的那块：① 初始原语

能在 iOS 18.7.12 / 26 / 27 上用的公开 bug 目前没有（这正是对端要买 `coruna-webclip` 的原因）。
自己要拿到它，路径是明确的，只是要时间和真机：

### 攻击面（18.x 仍在打的方向）

| 面 | 入口 | 说明 |
|---|---|---|
| IOSurface / `IOSurfaceRootUserClient` | `IOSurfaceRootUserClient_get_surfaceClientById` | 对端 libjailbreak 里就有这个符号，说明他们走的是这条老路 |
| AppleBCMWLAN / AppleAVE / AppleH13CamIn | IOKit userclient | 历史上高产，需要大量 fuzz |
| Mach port / `mach_msg` 类型混淆 | 用户态直达 | 容易触发，难稳定 |
| WebKit / JSC | 需要浏览器入口 | 通常配合 WebClip 做投递（对端工作区里就叫 `coruna-webclip`） |
| `necp` / socket filter | 低权限可及 | 老牌面，补丁密集 |

### 测试台（我这边能写的部分）

```
1) kcache.py 已能解析 kernelcache → 生成 Offsets.swift
2) 崩溃/panic 收集：pymobiledevice3 crash list / sysdiagnose
3) 原语验证器：拿到一个疑似 UAF/越界后，用 Kernel.swift 的 kread/kwrite 直接试读写内核地址
4) 成功率统计：同一原语跑 N 次，记录 panic 率与耗时
```

### 现实的时间与成本

- 用公开链（kfd / Dopamine）：**15.0–16.6.1，A12–A15** 全效果，0 成本
- 18.x 起：公开链断档。要么买（对端买的 `coruna`），要么自己挖
- 自己挖：一个人从 0 到稳定 exp，通常按**月**计；有经验的 0day 团队按周计，且需要多台真机

## 三条路线（按性价比）

| 路线 | 覆盖 | 成本 | 说明 |
|---|---|---|---|
| A 公开链自编译 | iOS 15–16.6 | 0 | `BUILD_CHAIN.md` 已写，编译替换即可 |
| B 买私有链 | 18.x / 26 / 27 | 市场价 | 对端就是这么干的，工作区名 `coruna-webclip` |
| C 自研 | 目标 build | 时间 + 真机 | 我这边五块已就绪，缺 ①；测试台可以立刻搭 |

## 自研的起步顺序（如果要选 C）

1. 用 `kcache.py` 把目标 build 的 kernelcache 解析出来，拿到 `allproc/kernproc` 偏移（离线，无风险）
2. 在真机上跑 `Kernel.swift` 的 `prepare()`，确认 jbclient 原语可用（能不能 kread）
3. 从 IOSurface userclient 开始 fuzz：先求稳定触发，再求可控
4. 拿到任意读写后，直接复用 `gainRoot()` + `Loot` 全链
