package io.github.kuwuaa.tgbgvideo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java DEX bytecode target resolver for Telegram (both R8-obfuscated official APKs and
 * unobfuscated forks).
 *
 * <p>Resolves:
 * <ol>
 *   <li>{@code PhotoViewer.onStop()}</li>
 *   <li>{@code PipContent.pausesWhenAppHidden()} and all implementing classes</li>
 * </ol>
 */
public final class DexTargetResolver {

    private static final String LAUNCH_ACTIVITY_DESC = "Lorg/telegram/ui/LaunchActivity;";
    private static final String PHOTO_VIEWER_DESC = "Lorg/telegram/ui/PhotoViewer;";
    private static final String PIP_CONTENT_DESC = "Lorg/telegram/utils/pip/PipContent;";
    private static final String PHOTO_VIEWER_ONSTOP_LOG = "PhotoViewer: onStop";

    public static final class ResolvedTargets {
        public String photoViewerClass = "org.telegram.ui.PhotoViewer";
        public String photoViewerOnStopMethod;
        public String photoViewerOnStopSource;

        public String pipContentInterface;
        public String pipPausesMethod;
        public String pipPausesSource;
        public final List<String> pipImplClasses = new ArrayList<>();

        public boolean hasAnyTarget() {
            return photoViewerOnStopMethod != null || (pipPausesMethod != null && !pipImplClasses.isEmpty());
        }

        @Override
        public String toString() {
            return "ResolvedTargets{"
                    + "photoViewerOnStop=" + photoViewerClass + "#" + photoViewerOnStopMethod
                    + " (" + photoViewerOnStopSource + ")"
                    + ", pipContent=" + pipContentInterface + "#" + pipPausesMethod
                    + " (" + pipPausesSource + ")"
                    + ", pipImpls=" + pipImplClasses
                    + "}";
        }
    }

    private static final class InvokeRef {
        final int unitOffset;
        final int opcode;
        final String classDesc;
        final String methodName;
        final String proto;

        InvokeRef(int unitOffset, int opcode, String classDesc, String methodName, String proto) {
            this.unitOffset = unitOffset;
            this.opcode = opcode;
            this.classDesc = classDesc;
            this.methodName = methodName;
            this.proto = proto;
        }
    }

    private static final class MethodScan {
        final List<String> strings = new ArrayList<>();
        final List<InvokeRef> invokes = new ArrayList<>();
    }

    public static ResolvedTargets resolve(List<String> apkPaths) throws IOException {
        List<DexImage> dexes = new ArrayList<>();
        for (String apkPath : apkPaths) {
            if (apkPath == null) continue;
            File f = new File(apkPath);
            if (!f.isFile()) continue;
            try (ZipFile zip = new ZipFile(f)) {
                Enumeration<? extends ZipEntry> entries = zip.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    String name = entry.getName();
                    if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                        byte[] bytes = readAll(zip.getInputStream(entry), (int) entry.getSize());
                        if (isValidDex(bytes)) {
                            dexes.add(new DexImage(name, bytes));
                        }
                    }
                }
            }
        }

        ResolvedTargets result = new ResolvedTargets();
        List<InvokeRef> launchOnStopInvokes = null;
        String pvDirectOnStop = null;
        String pvStringOnStop = null;
        boolean hasUnobfPipContent = false;

        // Pass 1: locate LaunchActivity.onStop() and PhotoViewer.onStop()
        for (DexImage dex : dexes) {
            for (int i = 0; i < dex.classDefsSize; i++) {
                int clsOff = dex.classDefsOff + i * 32;
                int classIdx = dex.readU4(clsOff);
                String classDesc = dex.getType(classIdx);

                if (PIP_CONTENT_DESC.equals(classDesc)) {
                    hasUnobfPipContent = true;
                }

                int classDataOff = dex.readU4(clsOff + 24);
                if (classDataOff == 0) continue;

                if (LAUNCH_ACTIVITY_DESC.equals(classDesc)) {
                    List<MethodEntry> methods = dex.readClassMethods(classDataOff);
                    for (MethodEntry m : methods) {
                        if (m.codeOff != 0 && "onStop".equals(m.name) && "()V".equals(m.proto)) {
                            launchOnStopInvokes = dex.scanMethodCode(m.codeOff, false).invokes;
                            break;
                        }
                    }
                } else if (PHOTO_VIEWER_DESC.equals(classDesc)) {
                    List<MethodEntry> methods = dex.readClassMethods(classDataOff);
                    for (MethodEntry m : methods) {
                        if (m.codeOff == 0 || !"()V".equals(m.proto)) continue;
                        if ("onStop".equals(m.name)) {
                            pvDirectOnStop = m.name;
                        }
                        if (pvStringOnStop == null) {
                            MethodScan scan = dex.scanMethodCode(m.codeOff, true);
                            for (String s : scan.strings) {
                                if (s.contains(PHOTO_VIEWER_ONSTOP_LOG)) {
                                    pvStringOnStop = m.name;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (pvStringOnStop != null) {
            result.photoViewerOnStopMethod = pvStringOnStop;
            result.photoViewerOnStopSource = "string-fingerprint";
        } else if (pvDirectOnStop != null) {
            result.photoViewerOnStopMethod = pvDirectOnStop;
            result.photoViewerOnStopSource = "direct-name";
        } else if (launchOnStopInvokes != null) {
            // Fallback: find the ()V instance method invoked on PhotoViewer inside LaunchActivity.onStop()
            for (InvokeRef inv : launchOnStopInvokes) {
                if (PHOTO_VIEWER_DESC.equals(inv.classDesc)
                        && "()V".equals(inv.proto)
                        && !"<init>".equals(inv.methodName)
                        && !"<clinit>".equals(inv.methodName)
                        && (inv.opcode == 0x6e || inv.opcode == 0x74)) {
                    result.photoViewerOnStopMethod = inv.methodName;
                    result.photoViewerOnStopSource = "callgraph-fallback";
                }
            }
        }

        // Pass 2: locate PipContent.pausesWhenAppHidden() from LaunchActivity.onStop() (inlined or non-inlined)
        String[] pipPair = null;
        if (launchOnStopInvokes != null) {
            pipPair = findPipPauseInterfacePair(launchOnStopInvokes);
            if (pipPair != null) {
                result.pipContentInterface = descriptorToClassName(pipPair[0]);
                result.pipPausesMethod = pipPair[1];
                result.pipPausesSource = "launch-onstop-inlined";
            } else {
                // Non-inlined fallback: inspect methods (Activity)V / (LaunchActivity)V called from LaunchActivity.onStop()
                Set<String> candidateKeys = new HashSet<>();
                for (InvokeRef inv : launchOnStopInvokes) {
                    if ("(Landroid/app/Activity;)V".equals(inv.proto)
                            || ("(" + LAUNCH_ACTIVITY_DESC + ")V").equals(inv.proto)) {
                        candidateKeys.add(inv.classDesc + "->" + inv.methodName + inv.proto);
                    }
                }
                if (!candidateKeys.isEmpty()) {
                    outer:
                    for (DexImage dex : dexes) {
                        for (int i = 0; i < dex.classDefsSize; i++) {
                            int clsOff = dex.classDefsOff + i * 32;
                            int classDataOff = dex.readU4(clsOff + 24);
                            if (classDataOff == 0) continue;
                            String classDesc = dex.getType(dex.readU4(clsOff));
                            boolean maybeMatch = false;
                            for (String key : candidateKeys) {
                                if (key.startsWith(classDesc + "->")) {
                                    maybeMatch = true;
                                    break;
                                }
                            }
                            if (!maybeMatch) continue;
                            for (MethodEntry m : dex.readClassMethods(classDataOff)) {
                                if (m.codeOff == 0) continue;
                                String key = classDesc + "->" + m.name + m.proto;
                                if (candidateKeys.contains(key)) {
                                    MethodScan subScan = dex.scanMethodCode(m.codeOff, false);
                                    pipPair = findPipPauseInterfacePair(subScan.invokes);
                                    if (pipPair != null) {
                                        result.pipContentInterface = descriptorToClassName(pipPair[0]);
                                        result.pipPausesMethod = pipPair[1];
                                        result.pipPausesSource = "coordinator-onstop-method";
                                        break outer;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (pipPair == null && hasUnobfPipContent) {
            pipPair = new String[]{PIP_CONTENT_DESC, "pausesWhenAppHidden"};
            result.pipContentInterface = descriptorToClassName(PIP_CONTENT_DESC);
            result.pipPausesMethod = "pausesWhenAppHidden";
            result.pipPausesSource = "direct-name";
        }

        // Pass 3: find all classes implementing PipContent that declare the pausesWhenAppHidden()Z method
        if (pipPair != null) {
            String targetIfaceDesc = pipPair[0];
            String targetMethodName = pipPair[1];
            Set<String> impls = new LinkedHashSet<>();

            for (DexImage dex : dexes) {
                for (int i = 0; i < dex.classDefsSize; i++) {
                    int clsOff = dex.classDefsOff + i * 32;
                    int classIdx = dex.readU4(clsOff);
                    int interfacesOff = dex.readU4(clsOff + 12);
                    int classDataOff = dex.readU4(clsOff + 24);
                    if (classDataOff == 0) continue;

                    String classDesc = dex.getType(classIdx);
                    boolean matches = targetIfaceDesc.equals(classDesc);
                    if (!matches && interfacesOff != 0) {
                        int ifaceCount = dex.readU4(interfacesOff);
                        for (int j = 0; j < ifaceCount; j++) {
                            int typeIdx = dex.readU2(interfacesOff + 4 + j * 2);
                            if (targetIfaceDesc.equals(dex.getType(typeIdx))) {
                                matches = true;
                                break;
                            }
                        }
                    }
                    if (!matches) continue;

                    for (MethodEntry m : dex.readClassMethods(classDataOff)) {
                        if (m.codeOff != 0 && targetMethodName.equals(m.name) && "()Z".equals(m.proto)) {
                            impls.add(descriptorToClassName(classDesc));
                            break;
                        }
                    }
                }
            }
            result.pipImplClasses.addAll(impls);
        }

        return result;
    }

    /**
     * Pattern in PipCoordinator.onActivityStop:
     * <pre>
     *   invoke-interface {content}, PipContent.pausesWhenAppHidden()Z
     *   move-result vX
     *   if-eqz vX, ...
     *   invoke-interface {content}, PipContent.pause()V
     * </pre>
     */
    private static String[] findPipPauseInterfacePair(List<InvokeRef> invokes) {
        for (int i = 0; i < invokes.size() - 1; i++) {
            InvokeRef a = invokes.get(i);
            if ((a.opcode != 0x72 && a.opcode != 0x78) || !"()Z".equals(a.proto)) {
                continue;
            }
            // Look ahead within next 16 code units for an invoke-interface ()V on the same interface
            for (int j = i + 1; j < invokes.size(); j++) {
                InvokeRef b = invokes.get(j);
                if (b.unitOffset - a.unitOffset > 16) {
                    break;
                }
                if ((b.opcode == 0x72 || b.opcode == 0x78)
                        && a.classDesc.equals(b.classDesc)
                        && "()V".equals(b.proto)
                        && !a.classDesc.startsWith("Ljava/")
                        && !a.classDesc.startsWith("Landroid/")) {
                    return new String[]{a.classDesc, a.methodName};
                }
            }
        }
        return null;
    }

    private static String descriptorToClassName(String desc) {
        if (desc.startsWith("L") && desc.endsWith(";")) {
            return desc.substring(1, desc.length() - 1).replace('/', '.');
        }
        return desc;
    }

    private static boolean isValidDex(byte[] b) {
        return b != null && b.length >= 112
                && b[0] == 'd' && b[1] == 'e' && b[2] == 'x' && b[3] == '\n';
    }

    private static byte[] readAll(InputStream is, int sizeHint) throws IOException {
        try (InputStream in = is) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(sizeHint > 0 ? sizeHint : 65536);
            byte[] buf = new byte[32768];
            int n;
            while ((n = in.read(buf)) != -1) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    private static final class MethodEntry {
        final String name;
        final String proto;
        final int codeOff;

        MethodEntry(String name, String proto, int codeOff) {
            this.name = name;
            this.proto = proto;
            this.codeOff = codeOff;
        }
    }

    private static final class DexImage {
        final String name;
        final byte[] data;
        final int stringIdsSize;
        final int stringIdsOff;
        final int typeIdsSize;
        final int typeIdsOff;
        final int protoIdsSize;
        final int protoIdsOff;
        final int methodIdsSize;
        final int methodIdsOff;
        final int classDefsSize;
        final int classDefsOff;

        final String[] stringCache;
        final String[] protoCache;

        DexImage(String name, byte[] data) {
            this.name = name;
            this.data = data;
            this.stringIdsSize = readU4(56);
            this.stringIdsOff = readU4(60);
            this.typeIdsSize = readU4(64);
            this.typeIdsOff = readU4(68);
            this.protoIdsSize = readU4(72);
            this.protoIdsOff = readU4(76);
            this.methodIdsSize = readU4(88);
            this.methodIdsOff = readU4(92);
            this.classDefsSize = readU4(96);
            this.classDefsOff = readU4(100);
            this.stringCache = new String[stringIdsSize];
            this.protoCache = new String[protoIdsSize];
        }

        int readU2(int off) {
            return (data[off] & 0xFF) | ((data[off + 1] & 0xFF) << 8);
        }

        int readU4(int off) {
            return (data[off] & 0xFF)
                    | ((data[off + 1] & 0xFF) << 8)
                    | ((data[off + 2] & 0xFF) << 16)
                    | ((data[off + 3] & 0xFF) << 24);
        }

        private int ulebCursor;

        int readUleb128() {
            int result = 0;
            int shift = 0;
            while (true) {
                int b = data[ulebCursor++] & 0xFF;
                result |= (b & 0x7F) << shift;
                if ((b & 0x80) == 0) {
                    return result;
                }
                shift += 7;
            }
        }

        String getString(int idx) {
            if (idx < 0 || idx >= stringIdsSize) return "";
            String cached = stringCache[idx];
            if (cached != null) return cached;
            int off = readU4(stringIdsOff + idx * 4);
            while ((data[off++] & 0x80) != 0) {
                // Skip ULEB128 utf16_size
            }
            int end = off;
            while (end < data.length && data[end] != 0) {
                end++;
            }
            String s = new String(data, off, end - off, StandardCharsets.UTF_8);
            stringCache[idx] = s;
            return s;
        }

        String getType(int typeIdx) {
            if (typeIdx < 0 || typeIdx >= typeIdsSize) return "";
            int strIdx = readU4(typeIdsOff + typeIdx * 4);
            return getString(strIdx);
        }

        String getProto(int protoIdx) {
            if (protoIdx < 0 || protoIdx >= protoIdsSize) return "";
            String cached = protoCache[protoIdx];
            if (cached != null) return cached;
            int off = protoIdsOff + protoIdx * 12;
            int retTypeIdx = readU4(off + 4);
            int paramsOff = readU4(off + 8);
            StringBuilder sb = new StringBuilder();
            sb.append('(');
            if (paramsOff != 0) {
                int count = readU4(paramsOff);
                for (int i = 0; i < count; i++) {
                    sb.append(getType(readU2(paramsOff + 4 + i * 2)));
                }
            }
            sb.append(')').append(getType(retTypeIdx));
            String res = sb.toString();
            protoCache[protoIdx] = res;
            return res;
        }

        List<MethodEntry> readClassMethods(int classDataOff) {
            ulebCursor = classDataOff;
            int staticFieldsSize = readUleb128();
            int instanceFieldsSize = readUleb128();
            int directMethodsSize = readUleb128();
            int virtualMethodsSize = readUleb128();

            for (int i = 0; i < staticFieldsSize + instanceFieldsSize; i++) {
                readUleb128(); // field_idx_diff
                readUleb128(); // access_flags
            }

            List<MethodEntry> out = new ArrayList<>(directMethodsSize + virtualMethodsSize);
            int[] counts = {directMethodsSize, virtualMethodsSize};
            for (int count : counts) {
                int methodIdx = 0;
                for (int i = 0; i < count; i++) {
                    methodIdx += readUleb128();
                    readUleb128(); // access_flags
                    int codeOff = readUleb128();
                    int mOff = methodIdsOff + methodIdx * 8;
                    int protoIdx = readU2(mOff + 2);
                    int nameIdx = readU4(mOff + 4);
                    out.add(new MethodEntry(getString(nameIdx), getProto(protoIdx), codeOff));
                }
            }
            return out;
        }

        MethodScan scanMethodCode(int codeOff, boolean collectStrings) {
            MethodScan scan = new MethodScan();
            if (codeOff <= 0 || codeOff + 16 > data.length) return scan;
            int insnsSize = readU4(codeOff + 12);
            int insnsBase = codeOff + 16;
            if (insnsSize <= 0 || insnsBase + insnsSize * 2 > data.length) return scan;

            int i = 0;
            while (i < insnsSize) {
                int unit = readU2(insnsBase + i * 2);
                int op = unit & 0xFF;

                if (op == 0x1A) { // const-string (21c)
                    if (collectStrings && i + 1 < insnsSize) {
                        int sIdx = readU2(insnsBase + (i + 1) * 2);
                        scan.strings.add(getString(sIdx));
                    }
                    i += 2;
                } else if (op == 0x1B) { // const-string/jumbo (31c)
                    if (collectStrings && i + 2 < insnsSize) {
                        int sIdx = readU4(insnsBase + (i + 1) * 2);
                        scan.strings.add(getString(sIdx));
                    }
                    i += 3;
                } else if ((op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78)) { // invoke-*
                    if (i + 2 < insnsSize) {
                        int mIdx = readU2(insnsBase + (i + 1) * 2);
                        if (mIdx < methodIdsSize) {
                            int mOff = methodIdsOff + mIdx * 8;
                            int clsIdx = readU2(mOff);
                            int protoIdx = readU2(mOff + 2);
                            int nameIdx = readU4(mOff + 4);
                            scan.invokes.add(new InvokeRef(
                                    i, op, getType(clsIdx), getString(nameIdx), getProto(protoIdx)));
                        }
                    }
                    i += 3;
                } else {
                    int w = dalvikWidth(op, unit, insnsBase, i, insnsSize);
                    if (w <= 0) w = 1;
                    i += w;
                }
            }
            return scan;
        }

        private int dalvikWidth(int op, int firstUnit, int insnsBase, int i, int insnsSize) {
            if (op == 0x00) {
                int hi = (firstUnit >>> 8) & 0xFF;
                if (hi == 0x01 && i + 1 < insnsSize) { // packed-switch-payload
                    int sz = readU2(insnsBase + (i + 1) * 2);
                    return sz * 2 + 4;
                } else if (hi == 0x02 && i + 1 < insnsSize) { // sparse-switch-payload
                    int sz = readU2(insnsBase + (i + 1) * 2);
                    return sz * 4 + 2;
                } else if (hi == 0x03 && i + 3 < insnsSize) { // fill-array-data-payload
                    int ew = readU2(insnsBase + (i + 1) * 2);
                    int sz = readU4(insnsBase + (i + 2) * 2);
                    return (int) (((long) sz * ew + 1L) / 2L) + 4;
                }
                return 1;
            }
            if (op == 0x18) return 5;
            if (op == 0xFA || op == 0xFB) return 4;
            if (op == 0x03 || op == 0x06 || op == 0x09 || op == 0x14 || op == 0x17
                    || op == 0x1B || op == 0x24 || op == 0x25 || op == 0x26
                    || op == 0x2A || op == 0x2B || op == 0x2C
                    || (op >= 0x6E && op <= 0x78)
                    || op == 0xFC || op == 0xFD) {
                return 3;
            }
            if (op == 0x02 || op == 0x05 || op == 0x08 || op == 0x13 || op == 0x15
                    || op == 0x16 || op == 0x19 || op == 0x1A || op == 0x1C
                    || op == 0x1F || op == 0x20 || op == 0x22 || op == 0x23
                    || op == 0x29
                    || (op >= 0x2D && op <= 0x3D)
                    || (op >= 0x44 && op <= 0x6D)
                    || (op >= 0x90 && op <= 0xAF)
                    || (op >= 0xD0 && op <= 0xE2)
                    || op == 0xFE || op == 0xFF) {
                return 2;
            }
            return 1;
        }
    }

    /** Standalone CLI entry point for desktop verification against a real APK. */
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.out.println("Usage: java io.github.kuwuaa.tgbgvideo.DexTargetResolver <apk1> [apk2 ...]");
            return;
        }
        long t0 = System.currentTimeMillis();
        List<String> paths = new ArrayList<>();
        for (String a : args) paths.add(a);
        ResolvedTargets targets = resolve(paths);
        long dt = System.currentTimeMillis() - t0;
        System.out.println("Resolved in " + dt + " ms: " + targets);
    }
}
