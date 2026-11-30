package com.cameravault.sdkprobe;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.widget.*;
import java.io.*;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class ProbeActivity extends Activity {
    private static final String VENDOR = "com.langxing.zhilianjiumu";
    private static final String ABI = "arm64-v8a";
    private static final long LIMIT = 16L * 1024 * 1024;
    private static final String DEP = "libvp_log.so", SDK = "libOKSMARTPPCS.so";
    private TextView result;
    private native String inspect(String dependency, String sdk);

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 24, 24, 24);
        TextView info = new TextView(this);
        info.setText("Camera Vault — SDK load probe\n\nTests whether the installed Vue990 networking libraries can load in a separate ARM64 app. No camera connection, credentials, root access, or network permission. Vue990 can be closed.");
        layout.addView(info);
        Button start = new Button(this);
        start.setText("Test SDK compatibility");
        layout.addView(start);
        result = new TextView(this);
        result.setTextIsSelectable(true);
        layout.addView(result);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(layout);
        setContentView(scroll);
        start.setOnClickListener(v -> {
            start.setEnabled(false);
            result.setText("Checking installed library files...");
            new Thread(() -> {
                String report;
                try {
                    System.loadLibrary("cameravault_probe");
                    ApplicationInfo app = getPackageManager().getApplicationInfo(VENDOR, 0);
                    File dir = new File(getFilesDir(), "sdk-probe");
                    if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("Cannot create private probe directory");
                    File dep = copyLibrary(app, dir, DEP);
                    File sdk = copyLibrary(app, dir, SDK);
                    report = inspect(dep.getAbsolutePath(), sdk.getAbsolutePath());
                } catch (Throwable e) {
                    report = "Probe failed: " + e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage());
                }
                final String finished = report;
                runOnUiThread(() -> result.setText(finished + "\n\nThis test does not authenticate or start video."));
            }, "camera-vault-probe").start();
        });
    }

    private static File copyLibrary(ApplicationInfo app, File dir, String name) throws IOException {
        List<String> paths = new ArrayList<>();
        paths.add(app.sourceDir);
        if (app.splitSourceDirs != null) for (String path : app.splitSourceDirs) paths.add(path);
        String entry = "lib/" + ABI + "/" + name;
        for (String path : paths) {
            try (ZipFile zip = new ZipFile(path)) {
                ZipEntry found = zip.getEntry(entry);
                if (found == null) continue;
                if (found.getSize() < 64 || found.getSize() > LIMIT) throw new IOException("Unexpected library size: " + name);
                File out = new File(dir, name), temp = File.createTempFile("sdk-", ".tmp", dir);
                try {
                    try (InputStream in = zip.getInputStream(found); FileOutputStream os = new FileOutputStream(temp)) {
                        byte[] buffer = new byte[8192]; int n; long total = 0;
                        while ((n = in.read(buffer)) != -1) {
                            total += n;
                            if (total > LIMIT) throw new IOException("Library too large");
                            os.write(buffer, 0, n);
                        }
                        if (total != found.getSize()) throw new IOException("Truncated library");
                    }
                    try (DataInputStream in = new DataInputStream(new FileInputStream(temp))) {
                        byte[] h = new byte[20]; in.readFully(h);
                        if (h[0] != 0x7f || h[1] != 'E' || h[2] != 'L' || h[3] != 'F' ||
                            h[4] != 2 || h[5] != 1 || (h[18] & 255) != 183 || h[19] != 0)
                            throw new IOException("Not a little-endian ARM64 ELF: " + name);
                    }
                    if (out.exists() && !out.delete()) throw new IOException("Cannot replace probe copy");
                    if (!temp.setReadOnly() || !temp.renameTo(out)) throw new IOException("Cannot install private library copy");
                    return out;
                } finally { if (temp.exists()) temp.delete(); }
            }
        }
        throw new FileNotFoundException("ARM64 library absent in installed Vue990 APK splits: " + name);
    }
}
