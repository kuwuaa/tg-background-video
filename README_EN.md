# TG Background Video

English | [简体中文](README.md)

A minimal, zero-dependency Xposed / LSPosed module that restores **background and screen-off video playback** in **Telegram for Android 13.2.1+**.

- **Tiny footprint**: Pure Java, zero runtime third-party libraries (~20 KB APK).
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
   - **Callgraph fallback**: inspects `LaunchActivity.onStop()V` instructions for an `invoke-virtual ()V` call targeting `PhotoViewer`.

2. **Resolve `PipContent.pausesWhenAppHidden()` and all implementations**:
   - Scans `LaunchActivity.onStop()` (and, if not inlined, any `(Activity)V` / `(LaunchActivity)V` helper it calls) for the consecutive Dalvik pattern:
     ```text
     invoke-interface {content}, <PipContentInterface>-><pausesMethod>()Z
     ...
     invoke-interface {content}, <PipContentInterface>-><pauseMethod>()V
     ```
   - Scans all class definitions implementing `<PipContentInterface>` to collect every concrete class declaring `<pausesMethod>()Z`.

3. **Fingerprint cache**:
   - Persists the resolved class/method names to `<app dataDir>/cache/tg_bg_video_targets_v1.cache`, invalidated automatically whenever the APK path, mtime, or size changes.

---

### 3. Minimal Runtime Hooks

[`MainHook`](app/src/main/java/io/github/kuwuaa/tgbgvideo/MainHook.java) hooks only:

1. `LaunchActivity.onStop()` — sets a `ThreadLocal<Boolean>` flag around its execution.
2. `PhotoViewer.onStop()` — short-circuits with `param.setResult(null)` so fullscreen video keeps playing in background / screen-off.
3. `<PipContentImpl>.pausesWhenAppHidden()` — returns `false` only while inside `LaunchActivity.onStop()`, keeping in-app floating video playing without altering any other call site.

---

## Installation

1. Requires **LSPosed** (or any Xposed API 93+ compatible framework).
2. Download and install the APK from [Releases](../../releases).
3. Open **LSPosed Manager**, enable **TG Background Video**, and select your Telegram client in the scope list.
4. **Force-stop** and relaunch Telegram.

---

## Build & Desktop Verification

```bash
./gradlew :app:assembleRelease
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
