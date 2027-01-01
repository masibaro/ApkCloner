package com.apkcloner.core;

import com.android.apksig.ApkSigner;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/** Rewrites an APK with a new package name / label and re-signs it. */
public final class ApkCloner {
    public static final class Result {
        public String originalPackage;
        public List<String> warnings = new ArrayList<String>();
    }

    private static final Pattern SIGNATURE_FILE =
            Pattern.compile("META-INF/([^/]+\\.(SF|RSA|DSA|EC)|MANIFEST\\.MF)",
                    Pattern.CASE_INSENSITIVE);

    private static final class Entry {
        String name;
        int flags, method, time, date, crc, intAttr, extAttr;
        long csize, usize, localOffset;
    }

    public static boolean isValidPackageName(String s) {
        return s != null && s.length() <= 127
                && s.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    }

    public static Result clone(File input, File output, String newPackage, String newLabel,
            PrivateKey key, List<X509Certificate> chain) throws Exception {
        if (!isValidPackageName(newPackage)) throw new IOException("잘못된 패키지명입니다");
        File unsigned = new File(output.getPath() + ".unsigned");
        Result result = new Result();
        try {
            rewrite(input, unsigned, newPackage, newLabel, result);
            ApkSigner.SignerConfig cfg =
                    new ApkSigner.SignerConfig.Builder("clone", key, chain).build();
            if (output.exists() && !output.delete()) throw new IOException("출력 파일을 지울 수 없습니다");
            new ApkSigner.Builder(Collections.singletonList(cfg))
                    .setInputApk(unsigned)
                    .setOutputApk(output)
                    .setMinSdkVersion(26)
                    .setV1SigningEnabled(false)
                    .setV2SigningEnabled(true)
                    .setV3SigningEnabled(true)
                    .build()
                    .sign();
        } finally {
            unsigned.delete();
        }
        return result;
    }

    private static void rewrite(File in, File out, String newPkg, String newLabel, Result result)
            throws IOException {
        RandomAccessFile raf = new RandomAccessFile(in, "r");
        try {
            List<Entry> entries = readCentralDirectory(raf);

            byte[] manifest = null;
            Entry manifestEntry = null;
            for (Entry e : entries) {
                if (e.name.equals("AndroidManifest.xml")) {
                    manifestEntry = e;
                    manifest = readEntry(raf, e);
                }
            }
            if (manifest == null) throw new IOException("AndroidManifest.xml 이 없습니다");
            AxmlPatcher.Result pr = AxmlPatcher.patchManifest(manifest, newPkg, newLabel);
            result.originalPackage = pr.originalPackage;
            result.warnings.addAll(pr.warnings);

            OutputStream fos = new BufferedOutputStream(new FileOutputStream(out), 1 << 16);
            try {
                CountingOut co = new CountingOut(fos);
                List<Entry> written = new ArrayList<Entry>();
                byte[] buf = new byte[1 << 16];
                for (Entry e : entries) {
                    if (SIGNATURE_FILE.matcher(e.name).matches()) continue;
                    byte[] replacement = null;
                    if (e == manifestEntry) {
                        replacement = pr.data;
                    } else if (e.name.equals("resources.arsc")) {
                        byte[] arsc = readEntry(raf, e);
                        if (patchArscPackage(arsc, pr.originalPackage, newPkg)) {
                            replacement = arsc;
                        } else if (e.method != 0) {
                            // resources.arsc must be stored (uncompressed) for targetSdk >= 30
                            replacement = arsc;
                        }
                    }
                    Entry ne = new Entry();
                    ne.name = e.name;
                    ne.flags = e.flags & 0x0800;
                    ne.time = e.time;
                    ne.date = e.date;
                    ne.intAttr = e.intAttr;
                    ne.extAttr = e.extAttr;
                    if (replacement != null) {
                        ne.method = 0;
                        CRC32 crc = new CRC32();
                        crc.update(replacement);
                        ne.crc = (int) crc.getValue();
                        ne.csize = ne.usize = replacement.length;
                    } else {
                        ne.method = e.method;
                        ne.crc = e.crc;
                        ne.csize = e.csize;
                        ne.usize = e.usize;
                    }
                    ne.localOffset = co.count;
                    writeLocalHeader(co, ne);
                    if (replacement != null) {
                        co.write(replacement);
                    } else {
                        copyRaw(raf, e, co, buf);
                    }
                    written.add(ne);
                }
                long cdStart = co.count;
                for (Entry ne : written) writeCentralHeader(co, ne);
                long cdSize = co.count - cdStart;
                byte[] eocd = new byte[22];
                AxmlPatcher.p32(eocd, 0, 0x06054b50);
                AxmlPatcher.p16(eocd, 8, written.size());
                AxmlPatcher.p16(eocd, 10, written.size());
                AxmlPatcher.p32(eocd, 12, (int) cdSize);
                AxmlPatcher.p32(eocd, 16, (int) cdStart);
                co.write(eocd);
            } finally {
                fos.close();
            }
        } finally {
            raf.close();
        }
    }

    /** Patches the package name stored in the resource table header (fixed-size field). */
    static boolean patchArscPackage(byte[] a, String orig, String nw) {
        if (a.length < 12 || AxmlPatcher.u16(a, 0) != 0x0002 || nw.length() > 127) return false;
        int pos = AxmlPatcher.u16(a, 2);
        boolean changed = false;
        while (pos + 8 <= a.length) {
            int type = AxmlPatcher.u16(a, pos);
            int size = AxmlPatcher.i32(a, pos + 4);
            if (size < 8) break;
            if (type == 0x0200 && AxmlPatcher.i32(a, pos + 8) == 0x7f) {
                int nameAt = pos + 12;
                int len = 0;
                while (len < 128 && (a[nameAt + len * 2] != 0 || a[nameAt + len * 2 + 1] != 0)) len++;
                String cur = new String(a, nameAt, len * 2, StandardCharsets.UTF_16LE);
                if (cur.equals(orig)) {
                    for (int i = 0; i < 256; i++) a[nameAt + i] = 0;
                    byte[] n = nw.getBytes(StandardCharsets.UTF_16LE);
                    System.arraycopy(n, 0, a, nameAt, n.length);
                    changed = true;
                }
            }
            pos += size;
        }
        return changed;
    }

    private static List<Entry> readCentralDirectory(RandomAccessFile raf) throws IOException {
        long len = raf.length();
        int max = (int) Math.min(len, 65557);
        byte[] tail = new byte[max];
        raf.seek(len - max);
        raf.readFully(tail);
        int eocd = -1;
        for (int i = max - 22; i >= 0; i--) {
            if (AxmlPatcher.i32(tail, i) == 0x06054b50) {
                eocd = i;
                break;
            }
        }
        if (eocd < 0) throw new IOException("올바른 APK(ZIP)가 아닙니다");
        int count = AxmlPatcher.u16(tail, eocd + 10);
        long cdSize = AxmlPatcher.i32(tail, eocd + 12) & 0xffffffffL;
        long cdOff = AxmlPatcher.i32(tail, eocd + 16) & 0xffffffffL;
        if (count == 0xffff || cdSize == 0xffffffffL || cdOff == 0xffffffffL) {
            throw new IOException("ZIP64 는 지원하지 않습니다");
        }
        byte[] cd = new byte[(int) cdSize];
        raf.seek(cdOff);
        raf.readFully(cd);
        List<Entry> list = new ArrayList<Entry>();
        int p = 0;
        for (int i = 0; i < count; i++) {
            if (AxmlPatcher.i32(cd, p) != 0x02014b50) throw new IOException("손상된 ZIP 디렉터리");
            Entry e = new Entry();
            e.flags = AxmlPatcher.u16(cd, p + 8);
            e.method = AxmlPatcher.u16(cd, p + 10);
            e.time = AxmlPatcher.u16(cd, p + 12);
            e.date = AxmlPatcher.u16(cd, p + 14);
            e.crc = AxmlPatcher.i32(cd, p + 16);
            e.csize = AxmlPatcher.i32(cd, p + 20) & 0xffffffffL;
            e.usize = AxmlPatcher.i32(cd, p + 24) & 0xffffffffL;
            int nl = AxmlPatcher.u16(cd, p + 28);
            int el = AxmlPatcher.u16(cd, p + 30);
            int cl = AxmlPatcher.u16(cd, p + 32);
            e.intAttr = AxmlPatcher.u16(cd, p + 36);
            e.extAttr = AxmlPatcher.i32(cd, p + 38);
            e.localOffset = AxmlPatcher.i32(cd, p + 42) & 0xffffffffL;
            e.name = new String(cd, p + 46, nl, StandardCharsets.UTF_8);
            list.add(e);
            p += 46 + nl + el + cl;
        }
        return list;
    }

    private static long dataStart(RandomAccessFile raf, Entry e) throws IOException {
        byte[] h = new byte[30];
        raf.seek(e.localOffset);
        raf.readFully(h);
        if (AxmlPatcher.i32(h, 0) != 0x04034b50) throw new IOException("손상된 ZIP 엔트리");
        return e.localOffset + 30 + AxmlPatcher.u16(h, 26) + AxmlPatcher.u16(h, 28);
    }

    private static byte[] readEntry(RandomAccessFile raf, Entry e) throws IOException {
        byte[] comp = new byte[(int) e.csize];
        raf.seek(dataStart(raf, e));
        raf.readFully(comp);
        if (e.method == 0) return comp;
        if (e.method != 8) throw new IOException("지원하지 않는 압축 방식: " + e.method);
        Inflater inf = new Inflater(true);
        try {
            inf.setInput(comp);
            ByteArrayOutputStream bos = new ByteArrayOutputStream((int) e.usize);
            byte[] b = new byte[1 << 16];
            while (!inf.finished()) {
                int n = inf.inflate(b);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
                bos.write(b, 0, n);
            }
            return bos.toByteArray();
        } catch (DataFormatException ex) {
            throw new IOException("압축 해제 실패: " + e.name);
        } finally {
            inf.end();
        }
    }

    private static void copyRaw(RandomAccessFile raf, Entry e, OutputStream out, byte[] buf)
            throws IOException {
        raf.seek(dataStart(raf, e));
        long left = e.csize;
        while (left > 0) {
            int n = raf.read(buf, 0, (int) Math.min(buf.length, left));
            if (n < 0) throw new IOException("Unexpected EOF");
            out.write(buf, 0, n);
            left -= n;
        }
    }

    private static void writeLocalHeader(CountingOut co, Entry e) throws IOException {
        byte[] name = e.name.getBytes(StandardCharsets.UTF_8);
        int pad = 0;
        if (e.method == 0) {
            int align = e.name.endsWith(".so") ? 4096 : 4;
            long dataAt = co.count + 30 + name.length;
            pad = (int) ((align - (dataAt % align)) % align);
        }
        byte[] h = new byte[30 + name.length + pad];
        AxmlPatcher.p32(h, 0, 0x04034b50);
        AxmlPatcher.p16(h, 4, 20);
        AxmlPatcher.p16(h, 6, e.flags);
        AxmlPatcher.p16(h, 8, e.method);
        AxmlPatcher.p16(h, 10, e.time);
        AxmlPatcher.p16(h, 12, e.date);
        AxmlPatcher.p32(h, 14, e.crc);
        AxmlPatcher.p32(h, 18, (int) e.csize);
        AxmlPatcher.p32(h, 22, (int) e.usize);
        AxmlPatcher.p16(h, 26, name.length);
        AxmlPatcher.p16(h, 28, pad);
        System.arraycopy(name, 0, h, 30, name.length);
        co.write(h);
    }

    private static void writeCentralHeader(CountingOut co, Entry e) throws IOException {
        byte[] name = e.name.getBytes(StandardCharsets.UTF_8);
        byte[] h = new byte[46 + name.length];
        AxmlPatcher.p32(h, 0, 0x02014b50);
        AxmlPatcher.p16(h, 4, 20);
        AxmlPatcher.p16(h, 6, 20);
        AxmlPatcher.p16(h, 8, e.flags);
        AxmlPatcher.p16(h, 10, e.method);
        AxmlPatcher.p16(h, 12, e.time);
        AxmlPatcher.p16(h, 14, e.date);
        AxmlPatcher.p32(h, 16, e.crc);
        AxmlPatcher.p32(h, 20, (int) e.csize);
        AxmlPatcher.p32(h, 24, (int) e.usize);
        AxmlPatcher.p16(h, 28, name.length);
        AxmlPatcher.p16(h, 36, e.intAttr);
        AxmlPatcher.p32(h, 38, e.extAttr);
        AxmlPatcher.p32(h, 42, (int) e.localOffset);
        System.arraycopy(name, 0, h, 46, name.length);
        co.write(h);
    }

    private static final class CountingOut extends OutputStream {
        final OutputStream o;
        long count;

        CountingOut(OutputStream o) {
            this.o = o;
        }

        @Override
        public void write(int b) throws IOException {
            o.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            o.write(b, off, len);
            count += len;
        }
    }
}
