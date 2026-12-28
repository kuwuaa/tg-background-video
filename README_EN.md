# TG Background Video

[![LSPosed Repo](https://img.shields.io/badge/LSPosed%20Repo-io.github.kuwuaa.tgbgvideo-2AABEE?style=flat-square&logo=android&logoColor=white)](https://modules.lsposed.org/module/io.github.kuwuaa.tgbgvideo/)
[![Release](https://img.shields.io/github/v/release/kuwuaa/tg-background-video?style=flat-square&label=Release)](https://github.com/kuwuaa/tg-background-video/releases)
[![LSPosed Downloads](https://img.shields.io/github/downloads/Xposed-Modules-Repo/io.github.kuwuaa.tgbgvideo/total?style=flat-square&label=LSPosed%20Downloads&color=2ea44f)](https://modules.lsposed.org/module/io.github.kuwuaa.tgbgvideo/)
[![License](https://img.shields.io/github/license/kuwuaa/tg-background-video?style=flat-square)](LICENSE)

English | [简体中文](README.md)

A minimal, zero-dependency Xposed / LSPosed module that restores **background and screen-off video playback** in **Telegram for Android 13.2.1+**.

- **Tiny footprint**: Pure Java, zero runtime third-party libraries (~22 KB APK).
- **Update-resilient**: Built-in pure-Java DEX bytecode resolver that automatically adapts to R8 obfuscated official releases (`org.telegram.messenger` / `org.telegram.messenger.web`) as well as unobfuscated third-party forks.
- **Fast cold start**: Caches resolved symbols per APK fingerprint (`path|mtime|size`), taking ~150 ms only on first launch or after a Telegram update.

---

## Root Cause & How It Works

### 1. Why did Telegram 13.2+ break background video playback?

In Telegram Android **13.1.1 and earlier**, `PhotoViewer` did not stop video playback when the activity went to background or the screen turned off.

Starting in **13.2.1** (when Telegram introduced its unified `org.telegram.utils.pip` architecture), two background-pause checks were added to `LaunchActivity.onStop()`:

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

#### Gate 1: `PhotoViewer.onStop()`

A new `PhotoViewer.onStop()` method explicitly pauses fullscreen video whenever the activity stops outside system Picture-in-Picture or multi-window mode:

```java
// org.telegram.ui.PhotoViewer
public void onStop() {
    // the app went to the background without picture-in-picture: the video must not keep playing there
    if (AndroidUtilities.isInPictureInPictureMode(parentActivity)) {
        return;
    }
    if (AndroidUtilities.isInMultiwindow || Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && parentActivity != null && parentActivity.isInMultiWindowMode()) {
        FileLog.d("PhotoViewer: onStop in multi-window mode, keep playing");
        return;
    }
    if (videoPlayer != null ? isPlaying : photoViewerWebView != null && photoViewerWebView.isControllable() && photoViewerWebView.isPlaying()) {
        pauseVideoOrWeb();
    }
}
```

#### Gate 2: `PipCoordinator.onActivityStop()` & `PipContent.pausesWhenAppHidden()`

When floating video runs inside an in-app window (`!floating.isOverlay()`, e.g. without overlay permission), `PipCoordinator.onActivityStop()` iterates over active sessions and pauses any content whose `PipContent.pausesWhenAppHidden()` returns `true` (the default):

```java
// org.telegram.utils.pip.PipCoordinator
public void onActivityStop(@NonNull Activity activity) {
    ...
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

### 2. Dynamic DEX Bytecode Resolution (R8-Safe)

Official Telegram APKs are obfuscated and inlined by R8 (for example, in v13.4.6 `PhotoViewer.onStop()` is renamed to `PhotoViewer#g1()`, `PipCoordinator.onActivityStop()` is inlined directly into `LaunchActivity.onStop()`, and `PipContent.pausesWhenAppHidden()` becomes `ec8#p0()`).

[`DexTargetResolver`](app/src/main/java/io/github/kuwuaa/tgbgvideo/DexTargetResolver.java) parses the host APK's `classes*.dex` directly in pure Java:

1. **Resolve `PhotoViewer.onStop()`**:
   - **String fingerprint** (preferred): scans `()V` methods in `org.telegram.ui.PhotoViewer` for the `const-string` `"PhotoViewer: onStop"`.
   - **Direct name**: matches unobfuscated `onStop()V` if present.
   - **Callgraph fallback**: inspects `LaunchActivity.onStop()V` instructions for a unique `invoke-virtual ()V` call targeting `PhotoViewer`.

2. **Resolve `PipContent.pausesWhenAppHidden()` and all concrete implementations**:
   - Uses unobfuscated `org.telegram.utils.pip.PipContent#pausesWhenAppHidden()Z` first when present.
   - Otherwise scans `LaunchActivity.onStop()` (and, if not inlined, any non-framework helper whose parameters end with `Activity` / `LaunchActivity`) for the exact Dalvik sequence:
     ```text
     invoke-interface {content}, <PipContentInterface>-><pausesMethod>()Z
     move-result vX
     if-eqz vX, ...
     invoke-interface {content}, <PipContentInterface>-><pauseMethod>()V
     ```
   - Builds the cross-DEX class/interface hierarchy graph to collect all concrete direct or indirect subclasses implementing `<PipContentInterface>` and declaring non-static virtual `<pausesMethod>()Z` (skipping interfaces themselves).

3. **Atomic fingerprint cache**:
   - Persists resolved targets with a header magic and `END` sentinel atomically via temp-file rename to `<app dataDir>/cache/tg_bg_video_targets_v2.cache`, invalidated automatically whenever the APK path, mtime, or size changes.

---

### 3. Minimal Runtime Hooks

[`MainHook`](app/src/main/java/io/github/kuwuaa/tgbgvideo/MainHook.java) hooks only:

1. `LaunchActivity.onStop()` — tracks a re-entrant `ThreadLocal<Integer>` depth counter around its execution and removes it on exit.
2. `PhotoViewer.onStop()` — short-circuits with `param.setResult(null)` so fullscreen video keeps playing in background / screen-off.
3. `<PipContentImpl>.pausesWhenAppHidden()` — installed only when `LaunchActivity.onStop()` is hooked, returning `false` while inside `LaunchActivity.onStop()` to keep in-app floating video playing without altering any other call site.

---

## Installation

1. Requires **LSPosed** (or any Xposed API 93+ compatible framework).
2. Install from **LSPosed Manager → Repository** (`TG Background Video` / [LSPosed Module Page](https://modules.lsposed.org/module/io.github.kuwuaa.tgbgvideo/)) or download the APK from [GitHub Releases](https://github.com/kuwuaa/tg-background-video/releases).
3. Open **LSPosed Manager**, enable **TG Background Video**, and select your Telegram client in the scope list.
4. **Force-stop** and relaunch Telegram.

Check LSPosed logs or `logcat -s TGBgVideoFix` to verify activation:
```text
[TGBgVideoFix] Loaded in org.telegram.messenger.web, resolving targets...
[TGBgVideoFix] Resolved in 163ms: ResolvedTargets{photoViewerOnStop=org.telegram.ui.PhotoViewer#g1 (string-fingerprint), pipContent=ec8#p0 (launch-onstop-inlined), pipImpls=[...]}
[TGBgVideoFix] Hooked LaunchActivity.onStop()
[TGBgVideoFix] Hooked PhotoViewer.onStop -> org.telegram.ui.PhotoViewer#g1 (string-fingerprint)
[TGBgVideoFix] Hooked 7/7 PipContent#p0 implementations
```

---

## Build & Desktop Verification

```bash
./gradlew :app:assembleRelease
```

For release signing, create `keystore.properties` in the project root (ignored by `.gitignore`):

```properties
storeFile=release.jks
storePassword=your_store_password
keyAlias=your_alias
keyPassword=your_key_password
```

To verify target resolution against any Telegram APK on desktop:

```bash
./gradlew :app:compileReleaseJavaWithJavac
java -cp app/build/intermediates/javac/release/compileReleaseJavaWithJavac/classes \
  io.github.kuwuaa.tgbgvideo.DexTargetResolver /path/to/telegram.apk
```

---

## License

[MIT License](LICENSE)
