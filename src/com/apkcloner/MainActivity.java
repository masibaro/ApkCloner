package com.apkcloner;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.text.InputType;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.apkcloner.core.ApkCloner;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.security.auth.x500.X500Principal;

public class MainActivity extends Activity {
    private static final int REQ_PICK = 1;
    private static final int REQ_SAVE = 2;
    private static final String ACTION_INSTALL_RESULT = "com.apkcloner.INSTALL_RESULT";
    private static final String KEY_ALIAS = "apkcloner_signer";

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private ImageView iconView;
    private TextView infoView;
    private EditText nameEdit;
    private EditText pkgEdit;
    private Button makeBtn;
    private Button installBtn;
    private Button saveBtn;
    private ProgressBar progress;
    private TextView statusView;

    private File sourceApk;
    private String sourcePackage;
    private String sourceLabel;
    private File resultApk;
    private String resultLabel;

    private final BroadcastReceiver installReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            int status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, -1);
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent confirm = i.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(confirm);
                }
            } else if (status == PackageInstaller.STATUS_SUCCESS) {
                toast("설치 완료");
            } else {
                toast("설치 실패: " + i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE));
            }
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        buildUi();
        IntentFilter f = new IntentFilter(ACTION_INSTALL_RESULT);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installReceiver, f, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(installReceiver, f);
        }
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(installReceiver);
        executor.shutdownNow();
        super.onDestroy();
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(16), dp(16), dp(16));

        TextView desc = new TextView(this);
        desc.setText("APK 를 선택하면 다른 패키지명/앱 이름으로 바꾼 복제 APK 를 만들어 줍니다. "
                + "원본 앱과 동시에 설치해 서로 다른 계정으로 사용할 수 있습니다.");
        root.addView(desc);

        Button pickFile = new Button(this);
        pickFile.setText("APK 파일 선택");
        pickFile.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("*/*");
                startActivityForResult(i, REQ_PICK);
            }
        });
        root.addView(pickFile);

        Button pickApp = new Button(this);
        pickApp.setText("설치된 앱에서 선택");
        pickApp.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showInstalledApps();
            }
        });
        root.addView(pickApp);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(12), 0, dp(12));
        iconView = new ImageView(this);
        row.addView(iconView, new LinearLayout.LayoutParams(dp(48), dp(48)));
        infoView = new TextView(this);
        infoView.setText("선택된 APK 없음");
        infoView.setPadding(dp(12), 0, 0, 0);
        row.addView(infoView);
        root.addView(row);

        root.addView(label("복제 앱 이름"));
        nameEdit = new EditText(this);
        nameEdit.setSingleLine(true);
        root.addView(nameEdit);

        root.addView(label("복제 패키지명 (원본과 달라야 함)"));
        pkgEdit = new EditText(this);
        pkgEdit.setSingleLine(true);
        pkgEdit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        root.addView(pkgEdit);

        makeBtn = new Button(this);
        makeBtn.setText("복제 APK 만들기");
        makeBtn.setEnabled(false);
        makeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startClone();
            }
        });
        root.addView(makeBtn);

        progress = new ProgressBar(this);
        progress.setIndeterminate(true);
        progress.setVisibility(View.GONE);
        root.addView(progress);

        statusView = new TextView(this);
        statusView.setPadding(0, dp(8), 0, dp(8));
        root.addView(statusView);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        installBtn = new Button(this);
        installBtn.setText("설치");
        installBtn.setEnabled(false);
        installBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                installResult();
            }
        });
        saveBtn = new Button(this);
        saveBtn.setText("파일로 저장");
        saveBtn.setEnabled(false);
        saveBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("application/vnd.android.package-archive");
                i.putExtra(Intent.EXTRA_TITLE, resultLabel + ".apk");
                startActivityForResult(i, REQ_SAVE);
            }
        });
        actions.addView(installBtn, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        actions.addView(saveBtn, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        root.addView(actions);

        TextView note = new TextView(this);
        note.setPadding(0, dp(16), 0, 0);
        note.setTextSize(12);
        note.setText("※ 복제본은 서명이 달라지고 패키지명이 바뀌므로 Google/카카오/네이버 로그인, "
                + "Firebase, 서명·무결성 검사, 일부 은행/게임 앱은 동작하지 않을 수 있습니다.\n"
                + "※ 분할 APK(스플릿/번들) 앱은 지원하지 않습니다.");
        root.addView(note);

        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);
    }

    private TextView label(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setPadding(0, dp(8), 0, 0);
        return t;
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    private void showInstalledApps() {
        setBusy(true, "설치된 앱 목록을 불러오는 중…");
        executor.execute(new Runnable() {
            @Override
            public void run() {
                final PackageManager pm = getPackageManager();
                final List<ApplicationInfo> apps = new ArrayList<ApplicationInfo>();
                final List<String> names = new ArrayList<String>();
                for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
                    if (ai.packageName.equals(getPackageName())) continue;
                    if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                    apps.add(ai);
                }
                final List<ApplicationInfo> sorted = new ArrayList<ApplicationInfo>();
                final List<String> labels = new ArrayList<String>();
                for (ApplicationInfo ai : apps) labels.add(pm.getApplicationLabel(ai).toString());
                Integer[] order = new Integer[apps.size()];
                for (int i = 0; i < order.length; i++) order[i] = i;
                java.util.Arrays.sort(order, new Comparator<Integer>() {
                    @Override
                    public int compare(Integer a, Integer b2) {
                        return labels.get(a).compareToIgnoreCase(labels.get(b2));
                    }
                });
                for (Integer i : order) {
                    sorted.add(apps.get(i));
                    names.add(labels.get(i) + "\n" + apps.get(i).packageName);
                }
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        setBusy(false, "");
                        new AlertDialog.Builder(MainActivity.this)
                                .setTitle("복제할 앱 선택")
                                .setItems(names.toArray(new String[0]),
                                        new DialogInterface.OnClickListener() {
                                            @Override
                                            public void onClick(DialogInterface d, int which) {
                                                ApplicationInfo ai = sorted.get(which);
                                                if (ai.splitSourceDirs != null
                                                        && ai.splitSourceDirs.length > 0) {
                                                    toast("분할 APK 앱은 지원하지 않습니다");
                                                    return;
                                                }
                                                loadSource(new File(ai.sourceDir));
                                            }
                                        })
                                .show();
                    }
                });
            }
        });
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        final Uri uri = data.getData();
        if (req == REQ_PICK) {
            setBusy(true, "APK 를 불러오는 중…");
            executor.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        File dst = new File(getCacheDir(), "source.apk");
                        InputStream in = getContentResolver().openInputStream(uri);
                        try {
                            copy(in, new FileOutputStream(dst));
                        } finally {
                            in.close();
                        }
                        final File f = dst;
                        ui.post(new Runnable() {
                            @Override
                            public void run() {
                                setBusy(false, "");
                                loadSource(f);
                            }
                        });
                    } catch (final Exception e) {
                        fail("APK 를 읽지 못했습니다: " + e.getMessage());
                    }
                }
            });
        } else if (req == REQ_SAVE && resultApk != null) {
            try {
                OutputStream os = getContentResolver().openOutputStream(uri);
                copy(new FileInputStream(resultApk), os);
                toast("저장했습니다");
            } catch (Exception e) {
                toast("저장 실패: " + e.getMessage());
            }
        }
    }

    private static void copy(InputStream in, OutputStream out) throws java.io.IOException {
        try {
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        } finally {
            out.close();
            in.close();
        }
    }

    private void loadSource(File apk) {
        PackageManager pm = getPackageManager();
        PackageInfo pi = pm.getPackageArchiveInfo(apk.getPath(), 0);
        if (pi == null || pi.applicationInfo == null) {
            toast("올바른 APK 가 아닙니다");
            return;
        }
        ApplicationInfo ai = pi.applicationInfo;
        ai.sourceDir = apk.getPath();
        ai.publicSourceDir = apk.getPath();
        sourceApk = apk;
        sourcePackage = pi.packageName;
        sourceLabel = ai.loadLabel(pm).toString();
        Drawable icon = ai.loadIcon(pm);
        iconView.setImageDrawable(icon);
        infoView.setText(sourceLabel + "\n" + sourcePackage);
        nameEdit.setText(sourceLabel + " 2");
        pkgEdit.setText(suggestPackage(sourcePackage));
        makeBtn.setEnabled(true);
        statusView.setText("");
        installBtn.setEnabled(false);
        saveBtn.setEnabled(false);
    }

    private String suggestPackage(String base) {
        PackageManager pm = getPackageManager();
        for (int i = 1; i < 100; i++) {
            String cand = base + ".clone" + (i == 1 ? "" : String.valueOf(i));
            try {
                pm.getPackageInfo(cand, 0);
            } catch (PackageManager.NameNotFoundException e) {
                return cand;
            }
        }
        return base + ".clone";
    }

    private void setBusy(boolean busy, String msg) {
        progress.setVisibility(busy ? View.VISIBLE : View.GONE);
        makeBtn.setEnabled(!busy && sourceApk != null);
        if (msg != null && !msg.isEmpty()) statusView.setText(msg);
    }

    private void fail(final String msg) {
        ui.post(new Runnable() {
            @Override
            public void run() {
                setBusy(false, msg);
            }
        });
    }

    private void startClone() {
        final String newPkg = pkgEdit.getText().toString().trim();
        final String newName = nameEdit.getText().toString().trim();
        if (newName.isEmpty()) {
            toast("앱 이름을 입력하세요");
            return;
        }
        if (!ApkCloner.isValidPackageName(newPkg)) {
            toast("패키지명 형식이 올바르지 않습니다 (예: com.example.app2)");
            return;
        }
        if (newPkg.equals(sourcePackage)) {
            toast("원본과 다른 패키지명을 입력하세요");
            return;
        }
        installBtn.setEnabled(false);
        saveBtn.setEnabled(false);
        setBusy(true, "복제 APK 를 만드는 중…");
        final File src = sourceApk;
        executor.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    File dir = new File(getCacheDir(), "out");
                    dir.mkdirs();
                    File out = new File(dir, "clone.apk");
                    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                    ks.load(null);
                    if (!ks.containsAlias(KEY_ALIAS)) generateKey();
                    PrivateKey key = (PrivateKey) ks.getKey(KEY_ALIAS, null);
                    List<X509Certificate> chain = new ArrayList<X509Certificate>();
                    for (Certificate c : ks.getCertificateChain(KEY_ALIAS)) {
                        chain.add((X509Certificate) c);
                    }
                    final ApkCloner.Result r =
                            ApkCloner.clone(src, out, newPkg, newName, key, chain);
                    resultApk = out;
                    resultLabel = newName;
                    final long size = out.length();
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            setBusy(false, "");
                            StringBuilder sb = new StringBuilder("완료 (" + size / 1024 / 1024.0
                                    + " MB)\n" + r.originalPackage + " → " + newPkg);
                            for (String w : r.warnings) sb.append("\n⚠ ").append(w);
                            statusView.setText(sb.toString());
                            installBtn.setEnabled(true);
                            saveBtn.setEnabled(true);
                        }
                    });
                } catch (final Throwable t) {
                    fail("실패: " + t);
                }
            }
        });
    }

    private void generateKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA,
                "AndroidKeyStore");
        kpg.initialize(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1,
                        KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                .setCertificateSubject(new X500Principal("CN=ApkCloner"))
                .build());
        kpg.generateKeyPair();
    }

    private void installResult() {
        if (resultApk == null) return;
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            toast("이 앱에 '알 수 없는 앱 설치' 권한을 허용한 뒤 다시 눌러주세요");
            startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + getPackageName())));
            return;
        }
        try {
            PackageInstaller pi = getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                    PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            int id = pi.createSession(params);
            PackageInstaller.Session s = pi.openSession(id);
            OutputStream os = s.openWrite("clone.apk", 0, resultApk.length());
            copy(new FileInputStream(resultApk), os);
            s.fsync(os);
            Intent i = new Intent(ACTION_INSTALL_RESULT).setPackage(getPackageName());
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 31) flags |= PendingIntent.FLAG_MUTABLE;
            PendingIntent pend = PendingIntent.getBroadcast(this, id, i, flags);
            s.commit(pend.getIntentSender());
            s.close();
        } catch (Exception e) {
            toast("설치 시작 실패: " + e);
        }
    }
}
