package com.cameravault.sdkprobe;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.text.InputType;
import android.widget.*;
import java.io.*;
import java.net.URL;
import java.net.URLEncoder;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.vstarcam.JNIApi;

public final class ProbeActivity extends Activity {
    private static final String VENDOR = "com.langxing.zhilianjiumu";
    private static final String ABI = "arm64-v8a";
    private static final long LIMIT = 16L * 1024 * 1024;
    private TextView result;
    private EditText uid, vuid, server, extra, username, password;
    private Button start;
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private volatile boolean initialized;
    private volatile long handle;
    private volatile int state = -99;
    private volatile int callbacks;
    private volatile boolean released;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24,24,24,24);
        TextView intro = new TextView(this);
        intro.setText("Camera Vault — camera setup\n\nThe SDK starts automatically. To connect your camera, use the device ID shown on its label or in Vue990 device details. Connect Camera looks up the device ID using the vendor's HTTPS service (vuid.eye4.cn). No need to know its IP or server settings. If you do not know the camera login, leave both login fields blank; the connection test will not attempt authentication.");
        layout.addView(intro);
        uid=field(layout,"Camera device ID",false);
        username=field(layout,"Camera username (if known)",false);
        password=field(layout,"Camera password (if known)",true);
        Button more=new Button(this);more.setText("Advanced connection settings");layout.addView(more);
        LinearLayout advanced=new LinearLayout(this);advanced.setOrientation(LinearLayout.VERTICAL);advanced.setVisibility(android.view.View.GONE);layout.addView(advanced);
        vuid=field(advanced,"VUID (if supplied)",false);
        server=field(advanced,"Vendor server (if supplied)",false);
        extra=field(advanced,"Vendor connection parameter (if supplied)",false);
        more.setOnClickListener(v->advanced.setVisibility(advanced.getVisibility()==android.view.View.VISIBLE?android.view.View.GONE:android.view.View.VISIBLE));
        start=new Button(this); start.setText("Connect camera"); start.setEnabled(false); layout.addView(start);
        Button stop=new Button(this); stop.setText("Cancel test");layout.addView(stop);
        result=new TextView(this);result.setTextIsSelectable(true);layout.addView(result);
        ScrollView scroll=new ScrollView(this);scroll.addView(layout);setContentView(scroll);
        start.setOnClickListener(v -> {
            final String id=uid.getText().toString().trim(), vid=vuid.getText().toString().trim(),
                srv=server.getText().toString().trim(), param=extra.getText().toString().trim(),
                user=username.getText().toString(), pass=password.getText().toString();
            if(!id.matches("[A-Za-z0-9_-]{5,128}") || (user.isEmpty() && !pass.isEmpty()) || id.length()>128 || vid.length()>128 || srv.length()>4096 || param.length()>4096 || user.length()>128 || pass.length()>256) {
                result.setText("Enter your camera device ID. If you enter a password, also enter its username.");return;
            }
            if(!user.isEmpty() && pass.isEmpty()) {new android.app.AlertDialog.Builder(this).setTitle("Blank camera password").setMessage("Only continue if you know that this camera is configured with an empty password. Otherwise enter the correct password or leave both login fields blank.").setNegativeButton("Cancel",null).setPositiveButton("Continue",(d,w)->begin(id,vid,srv,param,user,pass)).show();return;}
            begin(id,vid,srv,param,user,pass);
        });
        stop.setOnClickListener(v->{cancelled.set(true);append("Cancellation requested; native calls may take time to return.");});
        result.setText("Starting networking SDK…\n");
        new Thread(()->{try{loadSdk();append("SDK ready. Enter camera device ID to connect.");runOnUiThread(()->start.setEnabled(true));}catch(Throwable e){append("SDK initialization failed: "+e.getClass().getSimpleName());}},"camera-sdk-init").start();
    }
    private void begin(String id,String vid,String srv,String param,String user,String pass){
        if(!start.isEnabled())return;
        password.setText("");cancelled.set(false);start.setEnabled(false);append("Starting camera session…");
        new Thread(()->runTest(id,vid,srv,param,user,pass),"camera-session-test").start();
    }
    private EditText field(LinearLayout parent,String hint,boolean secret) {
        EditText e=new EditText(this);
        e.setHint(hint);e.setSingleLine(true);e.setSaveEnabled(false);
        e.setInputType(InputType.TYPE_CLASS_TEXT | (secret?InputType.TYPE_TEXT_VARIATION_PASSWORD:InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        parent.addView(e);return e;
    }
    private void append(String s) { runOnUiThread(()->result.append(s+"\n")); }
    private void loadSdk() throws Exception {
        if(initialized)return;
        ApplicationInfo app=getPackageManager().getApplicationInfo(VENDOR,0);
        File dir=new File(getFilesDir(),"session-sdk");
        if(!dir.isDirectory()&&!dir.mkdirs())throw new IOException("Private directory unavailable");
        File dep=copyLibrary(app,dir,"libvp_log.so");
        File sdk=copyLibrary(app,dir,"libOKSMARTPPCS.so");
        System.load(dep.getAbsolutePath());
        System.load(sdk.getAbsolutePath());
        append("JNI library loaded.");
        initialized=JNIApi.init((p,s)->{state=s;append("State callback: "+s);},
            (p,data,code)->{callbacks++;append("Command callback "+code+" ("+(data==null?0:data.length)+" bytes)");},
            p->{released=true;append("Release callback received.");},
            (a,b)->append("Vendor server callback received."));
        append("JNIApi.init: "+initialized);
        if(!initialized)throw new IOException("SDK initialization returned false");
    }
    private void runTest(String id,String vid,String srv,String param,String user,String pass) {
        try {
            loadSdk();
            if(cancelled.get())return;
            state=-99;callbacks=0;released=false;
            append("Resolving camera ID through the vendor…");
            String resolved=resolveUid(id);
            append("Vendor lookup returned a transport UID.");
            if(cancelled.get())return;
            long p=JNIApi.create(resolved,null);
            if(p==0)throw new IOException("SDK client creation returned zero");
            handle=p;
            append("SDK client created.");
            boolean bound=JNIApi.clientSetVuid(p,vid.isEmpty()?id:vid);
            append("VUID binding: "+bound);
            if(!bound)return;
            if(cancelled.get())return;
            // Type 126 is the control-session connection type in the related SDK.
            // Exact server and final parameter may vary with the device firmware.
            int code=JNIApi.connect(p,126,srv.isEmpty()?null:srv,0,param.isEmpty()?null:param);
            append("Control connect result: "+code);
            for(int i=0;i<50 && code!=3 && state!=3 && !cancelled.get() && !released;i++)Thread.sleep(300);
            append("Last reported state: "+(state==-99?"no callback":Integer.toString(state)));
            if(cancelled.get()||released){append("Session ended before authentication.");return;}
            if(code!=3 && state!=3) {append("Expected connected state 3 not reached. No login attempted; vendor configuration may be required.");return;}
            if(user.isEmpty()){append("Control connection reached expected state. No credentials provided; login and video not attempted.");return;}
            boolean submitted=JNIApi.login(p,user,pass);
            append("Login API returned: "+submitted);
            if(submitted) {
                for(int i=0;i<20&&!cancelled.get()&&!released;i++)Thread.sleep(250);
                append("Callbacks received: "+callbacks);
                append("Login request submitted. Camera acceptance and video are not yet verified.");
            } else append("Login request was not accepted by the SDK.");
        } catch(Throwable e) {
            // Do not print exception messages from native code: they could include connection secrets.
            append("Test stopped: "+(e instanceof LookupException?e.getMessage():e.getClass().getSimpleName()));
        } finally {
            long p=handle;handle=0;
            if(p!=0&&!released) {
                try { JNIApi.disconnect(p); } catch(Throwable ignored) {}
                if(!released)try { JNIApi.destroy(p); } catch(Throwable ignored) {}
            }
            append("Session test ended. No video requested. Restart this companion before another test.");
            // A fresh process avoids reusing callbacks or a vendor session after failure.
        }
    }
    private static final class LookupException extends IOException {
        LookupException(String message){super(message);}
    }
    private static String resolveUid(String id) throws Exception {
        URL url=new URL("https://vuid.eye4.cn?vuid="+URLEncoder.encode(id,"UTF-8"));
        HttpsURLConnection c=(HttpsURLConnection)url.openConnection();
        c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(6000);c.setReadTimeout(6000);
        c.setRequestProperty("Accept","application/json");
        try{
            int status=c.getResponseCode();
            if(status!=200)throw new LookupException("Vendor lookup returned HTTP "+status+".");
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            try(InputStream in=c.getInputStream()){
                byte[] buf=new byte[4096];int n;
                while((n=in.read(buf))!=-1){
                    if(out.size()+n>65536)throw new LookupException("Vendor lookup response too large.");
                    out.write(buf,0,n);
                }
            }
            String uid;
            try{uid=new JSONObject(out.toString("UTF-8")).optString("uid","").trim();}
            catch(Exception e){throw new LookupException("Vendor returned an unexpected response.");}
            if(!uid.matches("[A-Za-z0-9_-]{6,128}"))throw new LookupException("Vendor did not return a valid transport UID.");
            return uid;
        }finally{c.disconnect();}
    }
    @Override protected void onDestroy(){cancelled.set(true);super.onDestroy();}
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
