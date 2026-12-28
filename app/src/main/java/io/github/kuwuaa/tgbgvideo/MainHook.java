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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public final class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "TGBgVideoFix";
    private static final String CACHE_FILE_NAME = "tg_bg_video_targets_v1.cache";
    private static final ThreadLocal<Boolean> sInLaunchActivityOnStop = new ThreadLocal<>();

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.classLoader == null) {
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

        long t0 = System.currentTimeMillis();
        log("Loaded in " + lpparam.packageName + ", resolving targets...");

        DexTargetResolver.ResolvedTargets targets = resolveWithCache(lpparam.appInfo);
        if (targets == null || !targets.hasAnyTarget()) {
            log("No targets resolved for " + lpparam.packageName + " (maybe older than 13.2 or unsupported fork)");
            return;
        }

        log("Resolved in " + (System.currentTimeMillis() - t0) + "ms: " + targets);

        // 1. Track LaunchActivity.onStop() execution on current thread
        try {
            XposedHelpers.findAndHookMethod(launchActivityClass, "onStop", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    sInLaunchActivityOnStop.set(Boolean.TRUE);
                }

                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    sInLaunchActivityOnStop.set(Boolean.FALSE);
                }
            });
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
        if (targets.pipPausesMethod != null && !targets.pipImplClasses.isEmpty()) {
            int hookedCount = 0;
            for (String implClassName : targets.pipImplClasses) {
                try {
                    Class<?> implClass = XposedHelpers.findClassIfExists(implClassName, lpparam.classLoader);
                    if (implClass == null) continue;
                    Method m = implClass.getDeclaredMethod(targets.pipPausesMethod);
                    m.setAccessible(true);
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (Boolean.TRUE.equals(sInLaunchActivityOnStop.get())) {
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
            log("Cache hit for " + fingerprint);
            return cached;
        }

        try {
            DexTargetResolver.ResolvedTargets resolved = DexTargetResolver.resolve(apkPaths);
            if (resolved != null && resolved.hasAnyTarget()) {
                writeCache(cacheFile, fingerprint, resolved);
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
            String fp = br.readLine();
            if (!expectedFp.equals(fp)) return null;

            DexTargetResolver.ResolvedTargets t = new DexTargetResolver.ResolvedTargets();
            t.photoViewerOnStopMethod = emptyToNull(br.readLine());
            t.photoViewerOnStopSource = emptyToNull(br.readLine());
            t.pipContentInterface = emptyToNull(br.readLine());
            t.pipPausesMethod = emptyToNull(br.readLine());
            t.pipPausesSource = emptyToNull(br.readLine());
            String implsLine = br.readLine();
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

    private static void writeCache(File file, String fp, DexTargetResolver.ResolvedTargets t) {
        if (file == null) return;
        try (BufferedWriter bw = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.UTF_8))) {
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
        } catch (Throwable ignored) {
            // Non-fatal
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
