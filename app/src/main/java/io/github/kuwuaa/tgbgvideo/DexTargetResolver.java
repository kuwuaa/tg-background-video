package io.github.kuwuaa.tgbgvideo;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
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
 *   <li>{@code PipContent.pausesWhenAppHidden()} and all concrete implementing classes</li>
 * </ol>
 */
public final class DexTargetResolver {

    private static final String LAUNCH_ACTIVITY_DESC = "Lorg/telegram/ui/LaunchActivity;";
    private static final String PHOTO_VIEWER_DESC = "Lorg/telegram/ui/PhotoViewer;";
    private static final String PIP_CONTENT_DESC = "Lorg/telegram/utils/pip/PipContent;";
    private static final String PHOTO_VIEWER_ONSTOP_LOG = "PhotoViewer: onStop";

    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_INTERFACE = 0x0200;
    private static final int ACC_ABSTRACT = 0x0400;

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
        final boolean followedByMoveResultIfEqz;

        InvokeRef(int unitOffset, int opcode, String classDesc, String methodName, String proto,
                  boolean followedByMoveResultIfEqz) {
            this.unitOffset = unitOffset;
            this.opcode = opcode;
            this.classDesc = classDesc;
            this.methodName = methodName;
            this.proto = proto;
            this.followedByMoveResultIfEqz = followedByMoveResultIfEqz;
        }
    }

    private static final class MethodScan {
        final List<String> strings = new ArrayList<>();
        final List<InvokeRef> invokes = new ArrayList<>();
    }

    private static final class ClassMeta {
        final DexImage dex;
        final String classDesc;
        final int accessFlags;
        final String superDesc;
        final List<String> interfaces;
        final int classDataOff;

        ClassMeta(DexImage dex, String classDesc, int accessFlags, String superDesc,
                  List<String> interfaces, int classDataOff) {
            this.dex = dex;
            this.classDesc = classDesc;
            this.accessFlags = accessFlags;
            this.superDesc = superDesc;
            this.interfaces = interfaces;
            this.classDataOff = classDataOff;
        }
    }

    public static ResolvedTargets resolve(List<String> apkPaths) {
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
                        try {
                            byte[] bytes = readAll(zip.getInputStream(entry), entry.getSize());
                            if (isValidDex(bytes)) {
                                DexImage img = DexImage.tryCreate(name, bytes);
                                if (img != null) {
                                    dexes.add(img);
                                }
                            }
                        } catch (Throwable ignored) {
                            // Skip malformed individual DEX entry without aborting remaining DEXes
                        }
                    }
                }
            } catch (IOException ignored) {
                // Skip unreadable split APK without aborting base.apk
            }
        }

        ResolvedTargets result = new ResolvedTargets();
        List<InvokeRef> launchOnStopInvokes = null;
        String pvDirectOnStop = null;
        String pvStringOnStop = null;
        boolean hasUnobfPipContentMethod = false;

        // Pass 1: locate LaunchActivity.onStop(), PhotoViewer.onStop(), and unobfuscated PipContent
        for (DexImage dex : dexes) {
            for (int i = 0; i < dex.classDefsSize; i++) {
                int clsOff = dex.classDefsOff + i * 32;
                int classIdx = dex.readU4(clsOff);
                String classDesc = dex.getType(classIdx);
                int classDataOff = dex.readU4(clsOff + 24);
                if (classDataOff == 0) continue;

                if (PIP_CONTENT_DESC.equals(classDesc)) {
                    for (MethodEntry m : dex.readClassMethods(classDataOff)) {
                        if (!m.isDirect && "pausesWhenAppHidden".equals(m.name) && "()Z".equals(m.proto)) {
                            hasUnobfPipContentMethod = true;
                            break;
                        }
                    }
                } else if (LAUNCH_ACTIVITY_DESC.equals(classDesc)) {
                    for (MethodEntry m : dex.readClassMethods(classDataOff)) {
                        if (!m.isDirect && m.codeOff != 0 && "onStop".equals(m.name) && "()V".equals(m.proto)) {
                            launchOnStopInvokes = dex.scanMethodCode(m.codeOff, false).invokes;
                            break;
                        }
                    }
                } else if (PHOTO_VIEWER_DESC.equals(classDesc)) {
                    for (MethodEntry m : dex.readClassMethods(classDataOff)) {
                        if (m.codeOff == 0 || !"()V".equals(m.proto) || (m.accessFlags & ACC_STATIC) != 0) {
                            continue;
                        }
                        if (!m.isDirect && "onStop".equals(m.name)) {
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
            // Fallback: find the unique ()V virtual method invoked on PhotoViewer inside LaunchActivity.onStop()
            Set<String> pvCandidates = new LinkedHashSet<>();
            for (InvokeRef inv : launchOnStopInvokes) {
                if (PHOTO_VIEWER_DESC.equals(inv.classDesc)
                        && "()V".equals(inv.proto)
                        && !"<init>".equals(inv.methodName)
                        && !"<clinit>".equals(inv.methodName)
                        && (inv.opcode == 0x6e || inv.opcode == 0x74)) {
                    pvCandidates.add(inv.methodName);
                }
            }
            if (pvCandidates.size() == 1) {
                result.photoViewerOnStopMethod = pvCandidates.iterator().next();
                result.photoViewerOnStopSource = "callgraph-fallback";
            }
        }

        // Pass 2: locate PipContent.pausesWhenAppHidden()
        String[] pipPair = null;
        if (hasUnobfPipContentMethod) {
            pipPair = new String[]{PIP_CONTENT_DESC, "pausesWhenAppHidden"};
            result.pipContentInterface = descriptorToClassName(PIP_CONTENT_DESC);
            result.pipPausesMethod = "pausesWhenAppHidden";
            result.pipPausesSource = "direct-name";
        } else if (launchOnStopInvokes != null) {
            pipPair = findPipPauseInterfacePair(launchOnStopInvokes);
            if (pipPair != null) {
                result.pipContentInterface = descriptorToClassName(pipPair[0]);
                result.pipPausesMethod = pipPair[1];
                result.pipPausesSource = "launch-onstop-inlined";
            } else {
                // Non-inlined fallback: inspect helper methods receiving Activity / LaunchActivity called from LaunchActivity.onStop()
                Set<String> candidateKeys = new HashSet<>();
                for (InvokeRef inv : launchOnStopInvokes) {
                    if (!isFrameworkClass(inv.classDesc)
                            && (inv.proto.endsWith("Landroid/app/Activity;)V")
                            || inv.proto.endsWith(LAUNCH_ACTIVITY_DESC + ")V"))) {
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

        // Pass 3: find all concrete classes implementing/inheriting PipContent across all DEXes
        if (pipPair != null) {
            String targetIfaceDesc = pipPair[0];
            String targetMethodName = pipPair[1];

            // Build class hierarchy index across all DEXes to capture indirect subclasses & subinterfaces
            Map<String, List<ClassMeta>> childrenByParent = new HashMap<>();
            for (DexImage dex : dexes) {
                for (int i = 0; i < dex.classDefsSize; i++) {
                    int clsOff = dex.classDefsOff + i * 32;
                    String classDesc = dex.getType(dex.readU4(clsOff));
                    int accessFlags = dex.readU4(clsOff + 4);
                    int superIdx = dex.readU4(clsOff + 8);
                    String superDesc = (superIdx == -1 || superIdx >= dex.typeIdsSize) ? null : dex.getType(superIdx);
                    int interfacesOff = dex.readU4(clsOff + 12);
                    int classDataOff = dex.readU4(clsOff + 24);

                    List<String> ifaces = dex.readInterfaceList(interfacesOff);
                    ClassMeta meta = new ClassMeta(dex, classDesc, accessFlags, superDesc, ifaces, classDataOff);

                    if (superDesc != null && !"Ljava/lang/Object;".equals(superDesc)) {
                        addChild(childrenByParent, superDesc, meta);
                    }
                    for (String iface : ifaces) {
                        addChild(childrenByParent, iface, meta);
                    }
                }
            }

            Set<String> visited = new HashSet<>();
            Deque<String> queue = new ArrayDeque<>();
            List<ClassMeta> hierarchyNodes = new ArrayList<>();
            visited.add(targetIfaceDesc);
            queue.add(targetIfaceDesc);

            while (!queue.isEmpty()) {
                String parent = queue.poll();
                List<ClassMeta> children = childrenByParent.get(parent);
                if (children == null) continue;
                for (ClassMeta child : children) {
                    if (visited.add(child.classDesc)) {
                        hierarchyNodes.add(child);
                        queue.add(child.classDesc);
                    }
                }
            }

            Set<String> impls = new LinkedHashSet<>();
            for (ClassMeta node : hierarchyNodes) {
                // Skip interfaces themselves (LSPlant/LSPosed cannot reliably hook interface default methods)
                if ((node.accessFlags & ACC_INTERFACE) != 0) continue;
                if (node.classDataOff == 0) continue;

                for (MethodEntry m : node.dex.readClassMethods(node.classDataOff)) {
                    if (!m.isDirect
                            && m.codeOff != 0
                            && (m.accessFlags & (ACC_STATIC | ACC_ABSTRACT)) == 0
                            && targetMethodName.equals(m.name)
                            && "()Z".equals(m.proto)) {
                        impls.add(descriptorToClassName(node.classDesc));
                        break;
                    }
                }
            }
            result.pipImplClasses.addAll(impls);
        }

        return result;
    }

    private static void addChild(Map<String, List<ClassMeta>> map, String parent, ClassMeta child) {
        List<ClassMeta> list = map.get(parent);
        if (list == null) {
            list = new ArrayList<>();
            map.put(parent, list);
        }
        list.add(child);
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
            if ((a.opcode != 0x72 && a.opcode != 0x78)
                    || !"()Z".equals(a.proto)
                    || !a.followedByMoveResultIfEqz
                    || isFrameworkClass(a.classDesc)) {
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
                        && "()V".equals(b.proto)) {
                    return new String[]{a.classDesc, a.methodName};
                }
            }
        }
        return null;
    }

    private static boolean isFrameworkClass(String classDesc) {
        return classDesc == null
                || classDesc.startsWith("Ljava/")
                || classDesc.startsWith("Ljavax/")
                || classDesc.startsWith("Landroid/")
                || classDesc.startsWith("Landroidx/")
                || classDesc.startsWith("Lkotlin/")
                || classDesc.startsWith("Lkotlinx/")
                || classDesc.startsWith("Lcom/google/");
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

    private static byte[] readAll(InputStream is, long knownSize) throws IOException {
        try (InputStream in = is) {
            if (knownSize > 0 && knownSize <= 64L * 1024L * 1024L) {
                byte[] buf = new byte[(int) knownSize];
                int offset = 0;
                while (offset < buf.length) {
                    int n = in.read(buf, offset, buf.length - offset);
                    if (n == -1) {
                        throw new EOFException("Unexpected EOF while reading DEX entry");
                    }
                    offset += n;
                }
                return buf;
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream(65536);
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
        final int accessFlags;
        final int codeOff;
        final boolean isDirect;

        MethodEntry(String name, String proto, int accessFlags, int codeOff, boolean isDirect) {
            this.name = name;
            this.proto = proto;
            this.accessFlags = accessFlags;
            this.codeOff = codeOff;
            this.isDirect = isDirect;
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

        private DexImage(String name, byte[] data,
                         int stringIdsSize, int stringIdsOff,
                         int typeIdsSize, int typeIdsOff,
                         int protoIdsSize, int protoIdsOff,
                         int methodIdsSize, int methodIdsOff,
                         int classDefsSize, int classDefsOff) {
            this.name = name;
            this.data = data;
            this.stringIdsSize = stringIdsSize;
            this.stringIdsOff = stringIdsOff;
            this.typeIdsSize = typeIdsSize;
            this.typeIdsOff = typeIdsOff;
            this.protoIdsSize = protoIdsSize;
            this.protoIdsOff = protoIdsOff;
            this.methodIdsSize = methodIdsSize;
            this.methodIdsOff = methodIdsOff;
            this.classDefsSize = classDefsSize;
            this.classDefsOff = classDefsOff;
            this.stringCache = new String[stringIdsSize];
            this.protoCache = new String[protoIdsSize];
        }

        static DexImage tryCreate(String name, byte[] data) {
            int stringIdsSize = readU4(data, 56);
            int stringIdsOff = readU4(data, 60);
            int typeIdsSize = readU4(data, 64);
            int typeIdsOff = readU4(data, 68);
            int protoIdsSize = readU4(data, 72);
            int protoIdsOff = readU4(data, 76);
            int methodIdsSize = readU4(data, 88);
            int methodIdsOff = readU4(data, 92);
            int classDefsSize = readU4(data, 96);
            int classDefsOff = readU4(data, 100);

            if (!isValidSection(data.length, stringIdsSize, stringIdsOff, 4)
                    || !isValidSection(data.length, typeIdsSize, typeIdsOff, 4)
                    || !isValidSection(data.length, protoIdsSize, protoIdsOff, 12)
                    || !isValidSection(data.length, methodIdsSize, methodIdsOff, 8)
                    || !isValidSection(data.length, classDefsSize, classDefsOff, 32)) {
                return null;
            }
            return new DexImage(name, data,
                    stringIdsSize, stringIdsOff,
                    typeIdsSize, typeIdsOff,
                    protoIdsSize, protoIdsOff,
                    methodIdsSize, methodIdsOff,
                    classDefsSize, classDefsOff);
        }

        private static boolean isValidSection(int len, int count, int offset, int entrySize) {
            if (count < 0 || offset < 0) return false;
            if (count == 0) return true;
            return (long) offset + (long) count * entrySize <= len;
        }

        private static int readU4(byte[] data, int off) {
            return (data[off] & 0xFF)
                    | ((data[off + 1] & 0xFF) << 8)
                    | ((data[off + 2] & 0xFF) << 16)
                    | ((data[off + 3] & 0xFF) << 24);
        }

        int readU2(int off) {
            return (data[off] & 0xFF) | ((data[off + 1] & 0xFF) << 8);
        }

        int readU4(int off) {
            return readU4(data, off);
        }

        private int ulebCursor;

        int readUleb128() {
            int result = 0;
            int shift = 0;
            for (int step = 0; step < 5; step++) {
                if (ulebCursor < 0 || ulebCursor >= data.length) {
                    return -1;
                }
                int b = data[ulebCursor++] & 0xFF;
                result |= (b & 0x7F) << shift;
                if ((b & 0x80) == 0) {
                    return result;
                }
                shift += 7;
            }
            return -1;
        }

        String getString(int idx) {
            if (idx < 0 || idx >= stringIdsSize) return "";
            String cached = stringCache[idx];
            if (cached != null) return cached;
            int off = readU4(stringIdsOff + idx * 4);
            if (off < 0 || off >= data.length) return "";
            int skip = 0;
            while (off < data.length && skip < 5 && (data[off++] & 0x80) != 0) {
                skip++;
            }
            if (off >= data.length) return "";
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
            if (paramsOff > 0 && (long) paramsOff + 4L <= data.length) {
                int count = readU4(paramsOff);
                if (count > 0 && (long) paramsOff + 4L + (long) count * 2L <= data.length) {
                    for (int i = 0; i < count; i++) {
                        sb.append(getType(readU2(paramsOff + 4 + i * 2)));
                    }
                }
            }
            sb.append(')').append(getType(retTypeIdx));
            String res = sb.toString();
            protoCache[protoIdx] = res;
            return res;
        }

        List<String> readInterfaceList(int interfacesOff) {
            List<String> out = new ArrayList<>();
            if (interfacesOff <= 0 || (long) interfacesOff + 4L > data.length) {
                return out;
            }
            int count = readU4(interfacesOff);
            if (count <= 0 || (long) interfacesOff + 4L + (long) count * 2L > data.length) {
                return out;
            }
            for (int j = 0; j < count; j++) {
                int typeIdx = readU2(interfacesOff + 4 + j * 2);
                String desc = getType(typeIdx);
                if (!desc.isEmpty()) {
                    out.add(desc);
                }
            }
            return out;
        }

        List<MethodEntry> readClassMethods(int classDataOff) {
            List<MethodEntry> out = new ArrayList<>();
            if (classDataOff <= 0 || classDataOff >= data.length) return out;
            ulebCursor = classDataOff;
            int staticFieldsSize = readUleb128();
            int instanceFieldsSize = readUleb128();
            int directMethodsSize = readUleb128();
            int virtualMethodsSize = readUleb128();
            if (staticFieldsSize < 0 || instanceFieldsSize < 0
                    || directMethodsSize < 0 || virtualMethodsSize < 0) {
                return out;
            }

            long totalFields = (long) staticFieldsSize + instanceFieldsSize;
            for (long i = 0; i < totalFields; i++) {
                if (readUleb128() < 0 || readUleb128() < 0) return out;
            }

            int[] counts = {directMethodsSize, virtualMethodsSize};
            boolean[] isDirectFlags = {true, false};
            for (int g = 0; g < 2; g++) {
                int count = counts[g];
                boolean isDirect = isDirectFlags[g];
                int methodIdx = 0;
                for (int i = 0; i < count; i++) {
                    int diff = readUleb128();
                    int accessFlags = readUleb128();
                    int codeOff = readUleb128();
                    if (diff < 0 || accessFlags < 0 || codeOff < 0) return out;
                    methodIdx += diff;
                    if (methodIdx < 0 || methodIdx >= methodIdsSize) return out;
                    int mOff = methodIdsOff + methodIdx * 8;
                    int protoIdx = readU2(mOff + 2);
                    int nameIdx = readU4(mOff + 4);
                    out.add(new MethodEntry(getString(nameIdx), getProto(protoIdx), accessFlags, codeOff, isDirect));
                }
            }
            return out;
        }

        MethodScan scanMethodCode(int codeOff, boolean collectStrings) {
            MethodScan scan = new MethodScan();
            if (codeOff <= 0 || (long) codeOff + 16L > data.length) return scan;
            int insnsSize = readU4(codeOff + 12);
            long insnsBaseLong = (long) codeOff + 16L;
            if (insnsSize <= 0 || insnsBaseLong + (long) insnsSize * 2L > data.length) return scan;
            int insnsBase = (int) insnsBaseLong;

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
                        if (mIdx >= 0 && mIdx < methodIdsSize) {
                            int mOff = methodIdsOff + mIdx * 8;
                            int clsIdx = readU2(mOff);
                            int protoIdx = readU2(mOff + 2);
                            int nameIdx = readU4(mOff + 4);
                            boolean moveResultIfEqz = false;
                            // Verify exact sequence: invoke-interface (3 units) -> move-result (0x0A, 1 unit) -> if-eqz (0x38, 2 units)
                            if ((op == 0x72 || op == 0x78) && i + 5 < insnsSize) {
                                int u1 = readU2(insnsBase + (i + 3) * 2);
                                int u2 = readU2(insnsBase + (i + 4) * 2);
                                if ((u1 & 0xFF) == 0x0A && (u2 & 0xFF) == 0x38
                                        && ((u1 >>> 8) & 0xFF) == ((u2 >>> 8) & 0xFF)) {
                                    moveResultIfEqz = true;
                                }
                            }
                            scan.invokes.add(new InvokeRef(
                                    i, op, getType(clsIdx), getString(nameIdx), getProto(protoIdx), moveResultIfEqz));
                        }
                    }
                    i += 3;
                } else {
                    int w = dalvikWidth(op, unit, insnsBase, i, insnsSize);
                    if (w <= 0 || w > insnsSize - i) {
                        break;
                    }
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
                    long width = (long) sz * 2L + 4L;
                    return width > insnsSize - i ? -1 : (int) width;
                } else if (hi == 0x02 && i + 1 < insnsSize) { // sparse-switch-payload
                    int sz = readU2(insnsBase + (i + 1) * 2);
                    long width = (long) sz * 4L + 2L;
                    return width > insnsSize - i ? -1 : (int) width;
                } else if (hi == 0x03 && i + 3 < insnsSize) { // fill-array-data-payload
                    int ew = readU2(insnsBase + (i + 1) * 2);
                    long sz = readU4(insnsBase + (i + 2) * 2) & 0xFFFFFFFFL;
                    long width = (sz * ew + 1L) / 2L + 4L;
                    return width > insnsSize - i ? -1 : (int) width;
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
    public static void main(String[] args) {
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
