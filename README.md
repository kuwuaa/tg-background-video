# TG Background Video（TG后台视频播放）

[![LSPosed Repo](https://img.shields.io/badge/LSPosed%20Repo-io.github.kuwuaa.tgbgvideo-2AABEE?style=flat-square&logo=android&logoColor=white)](https://modules.lsposed.org/module/io.github.kuwuaa.tgbgvideo/)
[![Release](https://img.shields.io/github/v/release/kuwuaa/tg-background-video?style=flat-square&label=Release)](https://github.com/kuwuaa/tg-background-video/releases)
[![LSPosed Downloads](https://img.shields.io/github/downloads/Xposed-Modules-Repo/io.github.kuwuaa.tgbgvideo/total?style=flat-square&label=LSPosed%20Downloads&color=2ea44f)](https://modules.lsposed.org/module/io.github.kuwuaa.tgbgvideo/)
[![License](https://img.shields.io/github/license/kuwuaa/tg-background-video?style=flat-square)](LICENSE)

[English](README_EN.md) | 简体中文

一个极简、零依赖的 Xposed / LSPosed 模块，用于修复 **Telegram Android 13.2.1 及以上版本**切到后台、锁屏或使用应用内小窗切后台时视频自动暂停的问题。

- **极致轻量**：纯 Java 实现，无第三方运行时依赖，APK 仅约 22 KB。
- **跨版本自适应**：内置纯 Java DEX 字节码解析器，无需硬编码混淆名，同时兼容开启 R8 混淆的官方版（含官网直装版 `org.telegram.messenger.web` / Play 版）与未混淆的第三方客户端。
- **低开销缓存**：基于目标 APK 路径、大小与修改时间生成指纹，仅首次启动或 Telegram 更新后扫描一次（约 150ms），后续冷启动直接命中本地缓存。

---

## 问题成因与实现原理

### 1. 为什么 Telegram 13.2+ 不能后台播放视频了？

在 Telegram Android **13.1.1 及之前**的版本中，`PhotoViewer` 仅实现了 `onPause()`（只处理动画关闭与短视频循环开关），当 App 退到后台或锁屏触发 `LaunchActivity.onStop()` 时，并不会主动暂停正在播放的视频。

从 **13.2.1**（重构通用画中画架构 `org.telegram.utils.pip.*` 的提交）开始，官方在 `LaunchActivity.onStop()` 中新增了两道切后台强制停播逻辑：

```java
// org.telegram.ui.LaunchActivity
@Override
protected void onStop() {
    super.onStop();
    ...
    PipCoordinator.getInstance().onActivityStop(this);
    if (PhotoViewer.hasInstance() && PhotoViewer.getInstance().isVisible()) {
        PhotoViewer.getInstance().onStop();
    }
    ...
}
```

#### 第一道拦停：`PhotoViewer.onStop()`

13.2.1 为 `PhotoViewer` 新增了 `onStop()`，直接判定只要未进入系统画中画（或分屏/多窗口），就强制暂停全屏视频：

```java
// org.telegram.ui.PhotoViewer
public void onStop() {
    // the app went to the background without picture-in-picture: the video must not keep playing there
    if (AndroidUtilities.isInPictureInPictureMode(parentActivity)) {
        return;
    }
    // floating windows and split screen: some systems (e.g. MagicOS) stop the window once another one gets focus, though it stays on screen
    if (AndroidUtilities.isInMultiwindow || Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && parentActivity != null && parentActivity.isInMultiWindowMode()) {
        FileLog.d("PhotoViewer: onStop in multi-window mode, keep playing");
        return;
    }
    if (videoPlayer != null ? isPlaying : photoViewerWebView != null && photoViewerWebView.isControllable() && photoViewerWebView.isPlaying()) {
        pauseVideoOrWeb();
    }
}
```

#### 第二道拦停：`PipCoordinator.onActivityStop()` 与 `PipContent.pausesWhenAppHidden()`

如果用户未授予悬浮窗权限，视频小窗以应用内浮窗（`!floating.isOverlay()`）运行时，切后台会走到 `PipCoordinator.onActivityStop()`，遍历当前 `PipSession` 并检查 `PipContent.pausesWhenAppHidden()`（默认返回 `true`），为真则调用 `session.content.pause()` 暂停播放：

```java
// org.telegram.utils.pip.PipCoordinator
public void onActivityStop(@NonNull Activity activity) {
    ...
    // in-app windows are not visible outside the app: pause, keep the window
    for (int i = 0; i < sessions.size(); i++) {
        final PipSession session = sessions.get(i);
        if (session.state == PipSession.STATE_FLOATING
                && session.floating != null
                && !session.floating.isOverlay()
                && session.content.pausesWhenAppHidden()) {
            session.content.pause();
            session.invalidate();
        }
    }
}
```

---

### 2. 如何跨版本定位 R8 混淆后的方法？

官方发布的 Telegram APK 开启了 R8 混淆与方法内联（例如在 `org.telegram.messenger.web` 13.4.6 中，`PhotoViewer.onStop()` 被混淆为 `PhotoViewer#g1()`，`PipCoordinator.onActivityStop()` 被内联进 `LaunchActivity.onStop()`，`PipContent.pausesWhenAppHidden()` 被混淆为接口 `ec8#p0()`），每次发版符号名都可能变化。

本模块内置 [`DexTargetResolver`](app/src/main/java/io/github/kuwuaa/tgbgvideo/DexTargetResolver.java)，在 Telegram 主进程加载时直接解析 APK 内的 `classes*.dex`，按三级策略自动定位目标：

1. **定位 `PhotoViewer.onStop()`**：
   - **优先（字符串指纹）**：扫描 `org.telegram.ui.PhotoViewer` 中所有 `()V` 方法的 `const-string` 指令，命中特征日志 `"PhotoViewer: onStop"`；
   - **次选（未混淆直连）**：若存在明文 `onStop()V` 则直接使用；
   - **兜底（调用图回溯）**：扫描 `org.telegram.ui.LaunchActivity#onStop()V` 的 Dalvik 指令流，仅在唯一匹配时提取其中对 `PhotoViewer` 发起的 `invoke-virtual ()V` 调用。

2. **定位 `PipContent.pausesWhenAppHidden()` 及其全部实现类**：
   - 若为未混淆客户端，优先直接验证并使用明文接口 `org.telegram.utils.pip.PipContent#pausesWhenAppHidden()Z`；
   - 否则扫描 `LaunchActivity.onStop()` 的字节码（若未被 R8 内联，则进一步下钻到其中参数以 `Activity` / `LaunchActivity` 结尾的非框架方法），严格校验连续指令模式：
     ```text
     invoke-interface {content}, <PipContentInterface>-><pausesMethod>()Z
     move-result vX
     if-eqz vX, ...
     invoke-interface {content}, <PipContentInterface>-><pauseMethod>()V
     ```
   - 拿到接口描述符与方法名后，跨全部 DEX 构建类继承/接口实现层次图，遍历收集所有直接或间接实现该接口、且声明了具体非静态虚方法 `<pausesMethod>()Z` 的实现类（跳过接口本身，13.4.6 中共 7 个实现类）。

3. **原子写入与结果缓存**：
   - 解析结果以 `APK路径|修改时间|文件大小` 作为指纹，附带格式头与 `END` 结束标记，通过临时文件原子重命名写入宿主应用私有缓存目录 `cache/tg_bg_video_targets_v2.cache`。只要 Telegram 未更新，后续启动无需再次扫描 DEX。

---

### 3. 运行时 Hook 行为

[`MainHook`](app/src/main/java/io/github/kuwuaa/tgbgvideo/MainHook.java) 仅对以下三点执行最小化 Hook，不改动其它任何逻辑：

1. **Hook `LaunchActivity.onStop()`**：使用可重入的 `ThreadLocal<Integer>` 深度计数精确标记当前线程是否正处于 `LaunchActivity.onStop()` 执行期间，退出时自动清理。
2. **Hook `PhotoViewer.onStop()`**：在 `beforeHookedMethod` 直接 `param.setResult(null)` 提前返回，阻止切后台/锁屏暂停全屏视频。
3. **Hook 各实现类的 `PipContent.pausesWhenAppHidden()`**：仅当 `LaunchActivity.onStop()` Hook 成功且当前线程深度计数 `> 0` 时返回 `false`，阻止应用内小窗切后台停播，同时不影响其它场景下的原始逻辑。

---

## 安装与使用

1. 前提：已安装 **LSPosed**（或兼容 Xposed API 93+ 的框架）。
2. 在 **LSPosed 管理器 → 仓库** 中搜索 **`TG Background Video`**（或访问 [LSPosed 官方模块页](https://modules.lsposed.org/module/io.github.kuwuaa.tgbgvideo/) / [GitHub Releases](https://github.com/kuwuaa/tg-background-video/releases)）下载并安装 APK。
3. 打开 **LSPosed 管理器** → 模块 → 启用 **「TG后台视频播放」** → 勾选你使用的 Telegram 客户端（作用域已预置官方版、官网直装版、Beta 版及常见第三方客户端）。
4. **强行停止**并重新打开 Telegram 即可生效。

查看生效日志（LSPosed 日志或 `logcat -s TGBgVideoFix`）：
```text
[TGBgVideoFix] Loaded in org.telegram.messenger.web, resolving targets...
[TGBgVideoFix] Resolved in 163ms: ResolvedTargets{photoViewerOnStop=org.telegram.ui.PhotoViewer#g1 (string-fingerprint), pipContent=ec8#p0 (launch-onstop-inlined), pipImpls=[...]}
[TGBgVideoFix] Hooked LaunchActivity.onStop()
[TGBgVideoFix] Hooked PhotoViewer.onStop -> org.telegram.ui.PhotoViewer#g1 (string-fingerprint)
[TGBgVideoFix] Hooked 7/7 PipContent#p0 implementations
```

---

## 本地构建与桌面自测

### 使用 Gradle 构建

```bash
./gradlew :app:assembleRelease
```

如需正式签名，可在项目根目录创建 `keystore.properties`（已被 `.gitignore` 忽略）：

```properties
storeFile=release.jks
storePassword=your_store_password
keyAlias=your_alias
keyPassword=your_key_password
```

### 在桌面端测试 DEX 解析器

可直接用本地 JDK 跑 `DexTargetResolver` 验证任意版本 Telegram APK 是否能被正确解析：

```bash
./gradlew :app:compileReleaseJavaWithJavac
java -cp app/build/intermediates/javac/release/compileReleaseJavaWithJavac/classes \
  io.github.kuwuaa.tgbgvideo.DexTargetResolver /path/to/telegram.apk
```

---

## 开源协议

[MIT License](LICENSE)
