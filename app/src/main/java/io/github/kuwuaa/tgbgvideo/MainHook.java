package io.github.kuwuaa.tgbgvideo;

import android.content.pm.ApplicationInfo;
import android.util.Log;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public final class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "TGBgVideoFix";
    private static final String CACHE_FILE_NAME = "tg_bg_video_targets_v2.cache";
    private static final String CACHE_MAGIC = "TGBG_CACHE_V2";
    private static final String CACHE_END = "END";

    private static final AtomicBoolean sHooked = new AtomicBoolean(false);
    private static final ThreadLocal<Integer> sOnStopDepth = new ThreadLocal<>();

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.classLoader == null || !lpparam.isFirstApplication) {
            return;
        }
        // Only hook the main app process
        if (lpparam.packageName == null || !lpparam.packageName.equals(lpparam.processName)) {
            return;
        }

        Class<?> launchActivityClass = XposedHelpers.findClassIfExists(
                "org.telegram.ui.LaunchActivity", lpparam.classLoader);
        if (launchActivityClass == null) {
            return;
        }

        if (!sHooked.compareAndSet(false, true)) {
            return;
        }

        long t0 = System.currentTimeMillis();
        log("Loaded in " + lpparam.packageName + ", resolving targets...");

        DexTargetResolver.ResolvedTargets targets = resolveWithCache(lpparam.appInfo);
        if (targets == null || !targets.hasAnyTarget()) {
            log("No targets resolved for " + lpparam.packageName + " (maybe older than 13.2 or unsupported fork)");
            return;
        }

        log("Resolved in " + (System.currentTimeMillis() - t0) + "ms: " + targets);

        // 1. Track LaunchActivity.onStop() execution depth on current thread (re-entrant safe)
        boolean launchOnStopHooked = false;
        try {
            XposedHelpers.findAndHookMethod(launchActivityClass, "onStop", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    Integer cur = sOnStopDepth.get();
                    sOnStopDepth.set(cur == null ? 1 : cur + 1);
                }

                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Integer cur = sOnStopDepth.get();
                    if (cur == null || cur <= 1) {
                        sOnStopDepth.remove();
                    } else {
                        sOnStopDepth.set(cur - 1);
                    }
                }
            });
            launchOnStopHooked = true;
            log("Hooked LaunchActivity.onStop()");
        } catch (Throwable t) {
            logError("Failed to hook LaunchActivity.onStop()", t);
        }

        // 2. Skip PhotoViewer.onStop() so fullscreen video keeps playing in background / screen-off
        if (targets.photoViewerOnStopMethod != null) {
            try {
                Class<?> pvClass = XposedHelpers.findClassIfExists(
                        targets.photoViewerClass, lpparam.classLoader);
                if (pvClass != null) {
                    Method m = pvClass.getDeclaredMethod(targets.photoViewerOnStopMethod);
                    m.setAccessible(true);
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            Log.d(TAG, "Blocked PhotoViewer.onStop() -> keep video playing in background");
                            param.setResult(null);
                        }
                    });
                    log("Hooked PhotoViewer.onStop -> " + targets.photoViewerClass
                            + "#" + targets.photoViewerOnStopMethod
                            + " (" + targets.photoViewerOnStopSource + ")");
                }
            } catch (Throwable t) {
                logError("Failed to hook PhotoViewer.onStop (" + targets.photoViewerOnStopMethod + ")", t);
            }
        }

        // 3. Return false from PipContent.pausesWhenAppHidden() during LaunchActivity.onStop()
        //    so in-app floating windows also keep playing in background / screen-off
        if (launchOnStopHooked && targets.pipPausesMethod != null && !targets.pipImplClasses.isEmpty()) {
            int hookedCount = 0;
            for (String implClassName : targets.pipImplClasses) {
                try {
                    Class<?> implClass = XposedHelpers.findClassIfExists(implClassName, lpparam.classLoader);
                    if (implClass == null || implClass.isInterface()) continue;
                    Method m = implClass.getDeclaredMethod(targets.pipPausesMethod);
                    if (Modifier.isAbstract(m.getModifiers()) || Modifier.isStatic(m.getModifiers())) {
                        continue;
                    }
                    m.setAccessible(true);
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            Integer depth = sOnStopDepth.get();
                            if (depth != null && depth > 0) {
                                Log.d(TAG, "Blocked PipContent.pausesWhenAppHidden() on "
                                        + implClassName + " -> keep floating video playing");
                                param.setResult(Boolean.FALSE);
                            }
                        }
                    });
                    hookedCount++;
                } catch (Throwable t) {
                    logError("Failed to hook PipContent impl " + implClassName + "#" + targets.pipPausesMethod, t);
                }
            }
            log("Hooked " + hookedCount + "/" + targets.pipImplClasses.size()
                    + " PipContent#" + targets.pipPausesMethod + " implementations");
        }
    }

    private static DexTargetResolver.ResolvedTargets resolveWithCache(ApplicationInfo appInfo) {
        if (appInfo == null || appInfo.sourceDir == null) {
            return null;
        }
        List<String> apkPaths = new ArrayList<>();
        apkPaths.add(appInfo.sourceDir);
        if (appInfo.splitSourceDirs != null) {
            Collections.addAll(apkPaths, appInfo.splitSourceDirs);
        }

        String fingerprint = buildApkFingerprint(apkPaths);
        File cacheFile = getCacheFile(appInfo);

        DexTargetResolver.ResolvedTargets cached = readCache(cacheFile, fingerprint);
        if (cached != null) {
            log("Cache hit (" + apkPaths.size() + " apk(s), fp=" + Integer.toHexString(fingerprint.hashCode()) + ")");
            return cached;
        }

        try {
            DexTargetResolver.ResolvedTargets resolved = DexTargetResolver.resolve(apkPaths);
            if (resolved != null && resolved.hasAnyTarget()) {
                writeCacheAtomic(cacheFile, fingerprint, resolved);
            }
            return resolved;
        } catch (Throwable t) {
            logError("DEX target resolution failed", t);
            return null;
        }
    }

    private static String buildApkFingerprint(List<String> apkPaths) {
        StringBuilder sb = new StringBuilder();
        for (String p : apkPaths) {
            File f = new File(p);
            sb.append(p).append('|').append(f.lastModified()).append('|').append(f.length()).append(';');
        }
        return sb.toString();
    }

    private static File getCacheFile(ApplicationInfo appInfo) {
        if (appInfo.dataDir == null) return null;
        File cacheDir = new File(appInfo.dataDir, "cache");
        if (!cacheDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            cacheDir.mkdirs();
        }
        return new File(cacheDir, CACHE_FILE_NAME);
    }

    private static DexTargetResolver.ResolvedTargets readCache(File file, String expectedFp) {
        if (file == null || !file.isFile()) return null;
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
            String magic = br.readLine();
            String fp = br.readLine();
            if (!CACHE_MAGIC.equals(magic) || !expectedFp.equals(fp)) return null;

            String pvMethod = br.readLine();
            String pvSource = br.readLine();
            String pipIface = br.readLine();
            String pipMethod = br.readLine();
            String pipSource = br.readLine();
            String implsLine = br.readLine();
            String endMarker = br.readLine();
            if (!CACHE_END.equals(endMarker)) {
                return null;
            }

            DexTargetResolver.ResolvedTargets t = new DexTargetResolver.ResolvedTargets();
            t.photoViewerOnStopMethod = emptyToNull(pvMethod);
            t.photoViewerOnStopSource = emptyToNull(pvSource);
            t.pipContentInterface = emptyToNull(pipIface);
            t.pipPausesMethod = emptyToNull(pipMethod);
            t.pipPausesSource = emptyToNull(pipSource);
            if (implsLine != null && !implsLine.isEmpty()) {
                for (String s : implsLine.split(",")) {
                    if (!s.isEmpty()) t.pipImplClasses.add(s);
                }
            }
            return t.hasAnyTarget() ? t : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void writeCacheAtomic(File file, String fp, DexTargetResolver.ResolvedTargets t) {
        if (file == null) return;
        File tmpFile = new File(file.getParentFile(), file.getName() + ".tmp");
        try {
            try (BufferedWriter bw = new BufferedWriter(
                    new OutputStreamWriter(new FileOutputStream(tmpFile), StandardCharsets.UTF_8))) {
                bw.write(CACHE_MAGIC);
                bw.newLine();
                bw.write(fp);
                bw.newLine();
                bw.write(nullToEmpty(t.photoViewerOnStopMethod));
                bw.newLine();
                bw.write(nullToEmpty(t.photoViewerOnStopSource));
                bw.newLine();
                bw.write(nullToEmpty(t.pipContentInterface));
                bw.newLine();
                bw.write(nullToEmpty(t.pipPausesMethod));
                bw.newLine();
                bw.write(nullToEmpty(t.pipPausesSource));
                bw.newLine();
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < t.pipImplClasses.size(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append(t.pipImplClasses.get(i));
                }
                bw.write(sb.toString());
                bw.newLine();
                bw.write(CACHE_END);
                bw.newLine();
            }
            if (!tmpFile.renameTo(file)) {
                // Fallback if destination already exists on older FS
                //noinspection ResultOfMethodCallIgnored
                file.delete();
                if (!tmpFile.renameTo(file)) {
                    //noinspection ResultOfMethodCallIgnored
                    tmpFile.delete();
                }
            }
        } catch (Throwable ignored) {
            //noinspection ResultOfMethodCallIgnored
            tmpFile.delete();
        }
    }

    private static String emptyToNull(String s) {
        return (s == null || s.isEmpty()) ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static void log(String msg) {
        Log.i(TAG, msg);
        XposedBridge.log("[" + TAG + "] " + msg);
    }

    private static void logError(String msg, Throwable t) {
        Log.e(TAG, msg, t);
        XposedBridge.log("[" + TAG + "] " + msg);
        XposedBridge.log(t);
    }
}
