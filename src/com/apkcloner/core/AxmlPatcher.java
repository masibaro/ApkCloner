package com.apkcloner.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Patches a compiled (binary) AndroidManifest.xml so that the app can be installed next to the
 * original: new package name, new label, and de-conflicted providers / permissions / sharedUserId.
 * Only attribute values are rewritten; the string pool grows by appending, so all existing
 * indices stay valid.
 */
public final class AxmlPatcher {
    public static final class Result {
        public byte[] data;
        public String originalPackage;
        public final List<String> warnings = new ArrayList<String>();
    }

    private static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";
    private static final int TYPE_XML = 0x0003;
    private static final int TYPE_POOL = 0x0001;
    private static final int TYPE_START_ELEMENT = 0x0102;
    private static final int TYPE_END_ELEMENT = 0x0103;

    private static final class El {
        int off;
        String name;
        int parent;
        boolean launcher;
    }

    private final byte[] d;
    private final List<String> pool;
    private final Map<String, Integer> poolIndex = new HashMap<String, Integer>();
    private final boolean utf8;
    private int poolOff;
    private int poolSize;

    private AxmlPatcher(byte[] data) throws IOException {
        d = data;
        if (d.length < 8 || u16(d, 0) != TYPE_XML) throw new IOException("Not a binary XML file");
        int pos = u16(d, 2);
        int found = -1;
        int end = Math.min(i32(d, 4), d.length);
        while (pos + 8 <= end) {
            int type = u16(d, pos);
            int size = i32(d, pos + 4);
            if (size < 8) throw new IOException("Corrupt chunk");
            if (type == TYPE_POOL) {
                found = pos;
                poolSize = size;
                break;
            }
            pos += size;
        }
        if (found < 0) throw new IOException("String pool not found");
        poolOff = found;
        int flags = i32(d, poolOff + 16);
        utf8 = (flags & 0x100) != 0;
        pool = readPool();
        for (int i = 0; i < pool.size(); i++) {
            if (!poolIndex.containsKey(pool.get(i))) poolIndex.put(pool.get(i), i);
        }
    }

    public static Result patchManifest(byte[] axml, String newPackage, String newLabel)
            throws IOException {
        return new AxmlPatcher(axml.clone()).run(newPackage, newLabel);
    }

    private Result run(String newPkg, String newLabel) throws IOException {
        Result res = new Result();
        List<El> els = new ArrayList<El>();
        List<Integer> stack = new ArrayList<Integer>();
        int end = Math.min(i32(d, 4), d.length);
        int pos = u16(d, 2);
        String origPkg = null;
        Set<String> declaredPerms = new HashSet<String>();

        while (pos + 8 <= end) {
            int type = u16(d, pos);
            int size = i32(d, pos + 4);
            if (size < 8) throw new IOException("Corrupt chunk");
            if (type == TYPE_START_ELEMENT) {
                El e = new El();
                e.off = pos;
                e.name = pool.get(i32(d, pos + 20));
                e.parent = stack.isEmpty() ? -1 : stack.get(stack.size() - 1);
                els.add(e);
                stack.add(els.size() - 1);
                if (e.name.equals("manifest")) {
                    origPkg = attr(pos, null, "package");
                } else if (e.name.equals("permission") || e.name.equals("permission-tree")
                        || e.name.equals("permission-group")) {
                    String n = attr(pos, ANDROID_NS, "name");
                    if (n != null) declaredPerms.add(n);
                } else if (e.name.equals("category")) {
                    String c = attr(pos, ANDROID_NS, "name");
                    if ("android.intent.category.LAUNCHER".equals(c)
                            || "android.intent.category.LEANBACK_LAUNCHER".equals(c)) {
                        int p = e.parent;
                        while (p >= 0 && !els.get(p).name.equals("activity")
                                && !els.get(p).name.equals("activity-alias")) {
                            p = els.get(p).parent;
                        }
                        if (p >= 0) els.get(p).launcher = true;
                    }
                }
            } else if (type == TYPE_END_ELEMENT && !stack.isEmpty()) {
                stack.remove(stack.size() - 1);
            }
            pos += size;
        }
        if (origPkg == null) throw new IOException("Manifest has no package attribute");
        if (origPkg.equals(newPkg)) throw new IOException("New package name equals the original");
        res.originalPackage = origPkg;

        boolean appLabelSet = false;
        boolean launcherLabelSet = false;
        for (El e : els) {
            int o = e.off;
            String n = e.name;
            if (n.equals("manifest")) {
                if (attrIndex(o, null, "split") >= 0) {
                    throw new IOException("Split APK(번들의 일부)는 지원하지 않습니다");
                }
                set(o, null, "package", newPkg);
                if (attr(o, ANDROID_NS, "sharedUserId") != null) {
                    set(o, ANDROID_NS, "sharedUserId", newPkg + ".uid");
                    res.warnings.add("sharedUserId 를 변경했습니다");
                }
            } else if (n.equals("application")) {
                if ("true".equals(attrBoolean(o, "isSplitRequired"))) {
                    throw new IOException("Split APK(번들의 일부)는 지원하지 않습니다");
                }
                appLabelSet = set(o, ANDROID_NS, "label", newLabel);
                expand(o, origPkg, "name", "backupAgent", "manageSpaceActivity",
                        "appComponentFactory", "zygotePreloadName");
                fixProcess(o, origPkg, newPkg);
            } else if (n.equals("activity") || n.equals("activity-alias")) {
                expand(o, origPkg, "name", "parentActivityName", "targetActivity");
                if (e.launcher && set(o, ANDROID_NS, "label", newLabel)) launcherLabelSet = true;
                fixProcess(o, origPkg, newPkg);
            } else if (n.equals("service") || n.equals("receiver")) {
                expand(o, origPkg, "name");
                fixProcess(o, origPkg, newPkg);
            } else if (n.equals("provider")) {
                expand(o, origPkg, "name");
                fixProcess(o, origPkg, newPkg);
                String auth = attr(o, ANDROID_NS, "authorities");
                if (auth != null) {
                    StringBuilder sb = new StringBuilder();
                    for (String a : auth.split(";")) {
                        if (sb.length() > 0) sb.append(';');
                        if (a.equals(origPkg) || a.startsWith(origPkg + ".")) {
                            sb.append(newPkg).append(a.substring(origPkg.length()));
                        } else {
                            sb.append(a).append('.').append(newPkg);
                        }
                    }
                    set(o, ANDROID_NS, "authorities", sb.toString());
                }
            } else if (n.equals("instrumentation")) {
                expand(o, origPkg, "name");
                if (origPkg.equals(attr(o, ANDROID_NS, "targetPackage"))) {
                    set(o, ANDROID_NS, "targetPackage", newPkg);
                }
            }

            if (n.equals("permission") || n.equals("permission-tree")
                    || n.equals("permission-group") || n.equals("uses-permission")
                    || n.equals("uses-permission-sdk-23")) {
                mapPerm(o, "name", origPkg, newPkg, declaredPerms);
            }
            mapPerm(o, "permission", origPkg, newPkg, declaredPerms);
            mapPerm(o, "readPermission", origPkg, newPkg, declaredPerms);
            mapPerm(o, "writePermission", origPkg, newPkg, declaredPerms);
        }
        if (!appLabelSet && !launcherLabelSet) {
            res.warnings.add("매니페스트에 label 속성이 없어 앱 이름을 바꾸지 못했습니다");
        }

        res.data = rebuild();
        return res;
    }

    private void mapPerm(int o, String attrName, String orig, String nw, Set<String> declared) {
        String v = attr(o, ANDROID_NS, attrName);
        if (v == null) return;
        String r = v;
        if (v.startsWith(orig + ".")) r = nw + v.substring(orig.length());
        else if (declared.contains(v)) r = v + "." + nw;
        if (!r.equals(v)) set(o, ANDROID_NS, attrName, r);
    }

    private void fixProcess(int o, String orig, String nw) {
        String p = attr(o, ANDROID_NS, "process");
        if (p != null && (p.equals(orig) || p.startsWith(orig + ".") || p.startsWith(orig + ":"))) {
            set(o, ANDROID_NS, "process", nw + p.substring(orig.length()));
        }
        String t = attr(o, ANDROID_NS, "taskAffinity");
        if (t != null && (t.equals(orig) || t.startsWith(orig + "."))) {
            set(o, ANDROID_NS, "taskAffinity", nw + t.substring(orig.length()));
        }
    }

    // Relative class names are resolved against the manifest package, which is about to change.
    private void expand(int o, String orig, String... names) {
        for (String name : names) {
            String v = attr(o, ANDROID_NS, name);
            if (v == null || v.isEmpty()) continue;
            String full = null;
            if (v.startsWith(".")) full = orig + v;
            else if (v.indexOf('.') < 0) full = orig + "." + v;
            if (full != null) set(o, ANDROID_NS, name, full);
        }
    }

    private int attrIndex(int o, String ns, String name) {
        int count = u16(d, o + 28);
        int base = o + 16 + u16(d, o + 24);
        int sz = u16(d, o + 26);
        for (int i = 0; i < count; i++) {
            int a = base + i * sz;
            int nsIdx = i32(d, a);
            int nameIdx = i32(d, a + 4);
            if (nameIdx < 0 || nameIdx >= pool.size() || !pool.get(nameIdx).equals(name)) continue;
            String nsStr = nsIdx < 0 ? null : pool.get(nsIdx);
            if (ns == null ? nsStr == null : ns.equals(nsStr)) return a;
        }
        return -1;
    }

    private String attr(int o, String ns, String name) {
        int a = attrIndex(o, ns, name);
        if (a < 0) return null;
        int raw = i32(d, a + 8);
        if (raw >= 0) return pool.get(raw);
        if ((d[a + 15] & 0xff) == 0x03) return pool.get(i32(d, a + 16));
        return null;
    }

    private String attrBoolean(int o, String name) {
        int a = attrIndex(o, ANDROID_NS, name);
        if (a < 0 || (d[a + 15] & 0xff) != 0x12) return null;
        return i32(d, a + 16) != 0 ? "true" : "false";
    }

    private boolean set(int o, String ns, String name, String value) {
        int a = attrIndex(o, ns, name);
        if (a < 0) return false;
        Integer idx = poolIndex.get(value);
        if (idx == null) {
            pool.add(value);
            idx = pool.size() - 1;
            poolIndex.put(value, idx);
        }
        p32(d, a + 8, idx);
        d[a + 15] = 0x03;
        p32(d, a + 16, idx);
        return true;
    }

    private List<String> readPool() throws IOException {
        int count = i32(d, poolOff + 8);
        int styleCount = i32(d, poolOff + 12);
        int strStart = i32(d, poolOff + 20);
        int offsetsAt = poolOff + u16(d, poolOff + 2);
        if (styleCount != 0) throw new IOException("Styled string pool is not supported");
        List<String> out = new ArrayList<String>(count);
        for (int i = 0; i < count; i++) {
            int so = poolOff + strStart + i32(d, offsetsAt + 4 * i);
            if (utf8) {
                int p = so;
                if ((d[p] & 0x80) != 0) p++;
                p++;
                int bl = d[p] & 0xff;
                p++;
                if ((bl & 0x80) != 0) {
                    bl = ((bl & 0x7f) << 8) | (d[p] & 0xff);
                    p++;
                }
                out.add(new String(d, p, bl, StandardCharsets.UTF_8));
            } else {
                int len = u16(d, so);
                int p = so + 2;
                if ((len & 0x8000) != 0) {
                    len = ((len & 0x7fff) << 16) | u16(d, p);
                    p += 2;
                }
                out.add(new String(d, p, len * 2, StandardCharsets.UTF_16LE));
            }
        }
        return out;
    }

    private byte[] writePool() {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int n = pool.size();
        int[] offs = new int[n];
        for (int i = 0; i < n; i++) {
            offs[i] = data.size();
            String s = pool.get(i);
            if (utf8) {
                byte[] b = s.getBytes(StandardCharsets.UTF_8);
                writeLen8(data, s.length());
                writeLen8(data, b.length);
                data.write(b, 0, b.length);
                data.write(0);
            } else {
                int len = s.length();
                if (len > 0x7fff) {
                    int hi = (len >> 16) | 0x8000;
                    data.write(hi & 0xff);
                    data.write(hi >> 8);
                    data.write(len & 0xff);
                    data.write((len >> 8) & 0xff);
                } else {
                    data.write(len & 0xff);
                    data.write(len >> 8);
                }
                byte[] b = s.getBytes(StandardCharsets.UTF_16LE);
                data.write(b, 0, b.length);
                data.write(0);
                data.write(0);
            }
        }
        while (data.size() % 4 != 0) data.write(0);
        int strStart = 28 + 4 * n;
        byte[] out = new byte[strStart + data.size()];
        p16(out, 0, TYPE_POOL);
        p16(out, 2, 28);
        p32(out, 4, out.length);
        p32(out, 8, n);
        p32(out, 12, 0);
        p32(out, 16, utf8 ? 0x100 : 0);
        p32(out, 20, strStart);
        p32(out, 24, 0);
        for (int i = 0; i < n; i++) p32(out, 28 + 4 * i, offs[i]);
        System.arraycopy(data.toByteArray(), 0, out, strStart, data.size());
        return out;
    }

    private static void writeLen8(ByteArrayOutputStream o, int len) {
        if (len > 0x7f) {
            o.write((len >> 8) | 0x80);
            o.write(len & 0xff);
        } else {
            o.write(len);
        }
    }

    private byte[] rebuild() {
        byte[] newPool = writePool();
        int tail = poolOff + poolSize;
        int fileEnd = Math.min(i32(d, 4), d.length);
        byte[] out = new byte[poolOff + newPool.length + (fileEnd - tail)];
        System.arraycopy(d, 0, out, 0, poolOff);
        System.arraycopy(newPool, 0, out, poolOff, newPool.length);
        System.arraycopy(d, tail, out, poolOff + newPool.length, fileEnd - tail);
        p32(out, 4, out.length);
        return out;
    }

    static int u16(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8);
    }

    static int i32(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8) | ((b[o + 2] & 0xff) << 16)
                | ((b[o + 3] & 0xff) << 24);
    }

    static void p16(byte[] b, int o, int v) {
        b[o] = (byte) v;
        b[o + 1] = (byte) (v >> 8);
    }

    static void p32(byte[] b, int o, int v) {
        b[o] = (byte) v;
        b[o + 1] = (byte) (v >> 8);
        b[o + 2] = (byte) (v >> 16);
        b[o + 3] = (byte) (v >> 24);
    }
}
