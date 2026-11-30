# IPAInjector — iOS 端本地 IPA 授权加固注入工具

纯 iOS 端 App：导入「原版 IPA + 授权平台生成的 dylib」，本地解包、注入加载命令、挂守卫，导出未签名加固 IPA，交由全能签等工具重签名安装。

## 特性

- **零第三方依赖**：ZIP 读写基于 iOS 系统 `libz.tbd` 自实现，无需 CocoaPods / SPM
- **流式处理**：逐条目解压/压缩，避免大 IPA 的 OOM
- **多重冗余注入**：默认注入 4 条异构加载命令（含 `LC_LOAD_DYLIB` / `LC_REEXPORT_DYLIB` / `LC_LOAD_UPWARD_DYLIB` + 伪装系统路径）
- **完备诊断**：每个失败阶段返回明确错误码与中文描述，界面直接显示
- **本地处理**：全程不上传文件

## 工程结构

```
IPAInjector/
├── IPAInjector.xcodeproj/
│   ├── project.pbxproj                    # 工程配置（已配置 -lz 与桥接头）
│   └── xcshareddata/xcschemes/
│       └── IPAInjector.xcscheme           # 共享 scheme（云端编译需要）
├── IPAInjector/
│   ├── IPAInjectorApp.swift               # App 入口
│   ├── ContentView.swift                  # SwiftUI 界面
│   ├── Info.plist
│   ├── IPAInjector-Bridging-Header.h      # Swift<->C 桥接
│   ├── Engine/
│   │   ├── engine_api.h/.c                # 文件级统一入口
│   │   ├── macho_engine.h/.c              # Mach-O 注入/改写/签名剥离
│   │   └── zip_engine.h/.c                # ZIP 流式读写
│   └── Services/
│       └── IPAProcessor.swift             # 业务编排
└── .github/workflows/build.yml            # GitHub Actions 云端编译
```

## 编译方式

### 方式一：GitHub Actions 云端编译（推荐，无需 Mac）

1. 把本目录推送到你的 GitHub 仓库：
   ```bash
   cd IPAInjector
   git init && git add . && git commit -m "init"
   git remote add origin https://github.com/<你的用户名>/<仓库名>.git
   git push -u origin main
   ```
2. 打开仓库 → Actions，工作流 `Build IPAInjector` 会自动运行
3. 编译成功后，在 Actions 页面底部 Artifacts 下载 `IPAInjector-simulator-build`

> ⚠️ 安全提示：不要在代码或仓库里硬编码 GitHub Token。推送用你本地配置的 git 凭据即可。

### 方式二：本地 Mac + Xcode 编译

1. 用 Xcode 打开 `IPAInjector.xcodeproj`
2. 选择目标设备（模拟器或真机）
3. Cmd+R 编译运行
4. Bundle Identifier 默认是 `com.yourcompany.ipainjector`，按需修改

## 使用流程

1. **平台侧**：授权平台生成 dylib 时，源码里加一个导出锚点符号：
   ```objc
   __attribute__((visibility("default")))
   void guard_anchor(void) {}
   ```
2. **App 内**：
   - 选择原版 IPA
   - 选择该 dylib
   - 配置冗余命令数（默认 3~4）、install name（默认 `@executable_path/Frameworks/Guard.dylib`）
   - 点「开始注入」
3. **导出**：把生成的 `未签名_加固版.ipa` 用全能签重签安装

## ⚠️ 重要技术边界（务必阅读）

### 当前实现的是「多重冗余加载命令」守卫

本工程默认注入多条异构加载命令。它的有效性取决于**签名工具清理得是否彻底**：

- 若清理工具只删标准 `LC_LOAD_DYLIB` → 残留的特殊类型命令触发 `Library not loaded` → 闪退 ✅
- 若清理工具**遍历删除所有动态库加载命令**（「清理最彻底」）→ 本守卫失效 ❌

### 关于「清理最彻底」场景

在你确认「全能签清理最彻底」的前提下，**残留加载命令方案不成立**。要在该场景下实现「删库后闪退」，理论上需要「符号强绑定」——让主程序 Mach-O 保留一个指向 dylib 导出符号的引用，删库后 dyld 解析该符号失败而崩溃。

但符号强绑定需要在二进制层面修改主程序的符号表（`LC_SYMTAB`）、间接符号表（`LC_DYSYMTAB`）和 GOT 槽位，实现复杂度高、对不同 App 的兼容性差异大，且本环境无法真机验证。因此**本版本未包含符号强绑定实现**，以避免交付未经验证、可能引入崩溃的代码。

建议的推进路径：
1. 先用本工程跑通「注入 → 导出 → 全能签重签」的完整链路
2. 用「清理最彻底」实测当前守卫是否生效
3. 若失效，再单独开发符号强绑定模块（可作为 C 引擎的增量扩展）

## 已完成的验证

在本地 Linux 环境用 clang 对 C 引擎做了实测（无需 Mac）：

| 测试项 | 结果 |
|---|---|
| C 文件语法/编译（3 个文件） | ✅ 全部通过 |
| load command 注入（构造真实 Mach-O，验证 4 条命令正确写入） | ✅ 通过 |
| 签名剥离（ncmds 更新 + 签名区清零） | ✅ 通过 |
| ZIP 压缩/解压往返 | ✅ 通过 |
| 生成的 ZIP 通过系统 `unzip -t` 校验（证明 IPA 合法） | ✅ 通过 |

## 合规声明

本工具仅用于对**自有版权** iOS 应用进行授权保护加固。禁止用于处理第三方应用。使用者须确保行为符合所在地法律法规。
