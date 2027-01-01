import com.apkcloner.core.ApkCloner;
import java.io.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;

public class CloneTest {
    public static void main(String[] a) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream("tools/debug.keystore")) { ks.load(in, "android".toCharArray()); }
        PrivateKey k = (PrivateKey) ks.getKey("debug", "android".toCharArray());
        List<X509Certificate> chain = new ArrayList<>();
        for (java.security.cert.Certificate c : ks.getCertificateChain("debug")) chain.add((X509Certificate) c);
        ApkCloner.Result r = ApkCloner.clone(new File(a[0]), new File(a[1]), a[2], a[3], k, chain);
        System.out.println(r.originalPackage + " " + r.warnings);
    }
}
