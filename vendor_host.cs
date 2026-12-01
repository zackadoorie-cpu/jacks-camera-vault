using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using System.Web.Script.Serialization;
using Microsoft.Win32;

public sealed class VendorSettings {
    public string uid { get; set; }
    public string user { get; set; }
    public string password { get; set; }
    public string directory { get; set; }
}
internal sealed class CameraAx : AxHost {
    public CameraAx() : base("1E125331-B4E3-4EE3-B3C1-24AD1A3E5DEB") {}
    public object Call(string name, params object[] args) {
        object o = GetOcx();
        return o.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, o, args, CultureInfo.InvariantCulture);
    }
    public object Read(string name) {
        object o = GetOcx();
        return o.GetType().InvokeMember(name, BindingFlags.GetProperty, null, o, null, CultureInfo.InvariantCulture);
    }
}
internal sealed class VendorWindow : Form {
    private CameraAx camera;
    private System.Windows.Forms.Timer timer;
    private VendorSettings settings;
    private string file;
    private bool pending;
    private bool connected;
    private bool everCaptured;
    private bool reconnectUsed;
    private DateTime requested;
    private DateTime disconnected;
    private DateTime connectionStarted;
    private bool closing;
    public VendorWindow(VendorSettings c) {
        settings=c;
        Text="Camera Vault — Windows SDK host";
        ClientSize=new Size(640,480);
        StartPosition=FormStartPosition.CenterScreen;
        ShowInTaskbar=false;
        file=Path.Combine(c.directory,"frame.jpg");
        Shown += delegate { BeginInvoke(new Action(InitializeCamera)); };
        FormClosing += delegate { Shutdown(); };
    }
    private void InitializeCamera() {
        try {
            HostProgram.Status("initializing");
            camera=new CameraAx();
            ((System.ComponentModel.ISupportInitialize)camera).BeginInit();
            camera.Dock=DockStyle.Fill;
            Controls.Add(camera);
            ((System.ComponentModel.ISupportInitialize)camera).EndInit();
            camera.CreateControl();
            // Vendor IPCamDemo uses AddDev4(922, nLan, ID, 0, name, account, password, 1)
            // for P2P devices, followed by ConnectAll. No guessed password or captured token.
            camera.Call("ClearDevs");
            camera.Call("AddDev4",922,0,settings.uid,0,"Camera Vault",settings.user,settings.password,1);
            settings.password=null;
            settings.user=null;
            HostProgram.Status("connecting");
            connectionStarted=DateTime.UtcNow;
            camera.Call("ConnectAll");
            timer=new System.Windows.Forms.Timer();
            timer.Interval=400;
            timer.Tick+=delegate { Tick(); };
            timer.Start();
            Thread watcher=new Thread(delegate() {
                try { while(Console.ReadLine()!=null) {} } catch {}
                try { if(!IsDisposed) BeginInvoke(new Action(Close)); } catch {}
            });
            watcher.IsBackground=true;
            watcher.Start();
        } catch(COMException e) {
            HostProgram.Status(e.ErrorCode==unchecked((int)0x80040154)?"missing_runtime":"sdk_error");
            Close();
        } catch {
            HostProgram.Status("sdk_error"); Close();
        }
    }
    private void Tick() {
        if(closing) return;
        try {
            bool now=Convert.ToBoolean(camera.Read("IsConnected"),CultureInfo.InvariantCulture);
            if(!now) {
                // Do not tell the user that video timed out when the legacy
                // control never connected to the requested camera.
                if(!everCaptured && (DateTime.UtcNow-connectionStarted).TotalSeconds>=20) {
                    HostProgram.Status("sdk_not_connected");
                    Close();
                    return;
                }
                if(connected) { connected=false; disconnected=DateTime.UtcNow; pending=false; DeleteCapture(); HostProgram.Status("connection_lost"); }
                if(everCaptured && !reconnectUsed && disconnected!=DateTime.MinValue && (DateTime.UtcNow-disconnected).TotalSeconds>=3) {
                    reconnectUsed=true;
                    camera.Call("DisConnectAll");
                    HostProgram.Status("connecting");
                    camera.Call("ConnectAll");
                }
                return;
            }
            if(!connected) {connected=true; HostProgram.Status("waiting_frame");}
            if(pending) {
                if(File.Exists(file)) {
                    byte[] data=null;
                    try {
                        using(FileStream stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                            if(stream.Length<=0 || stream.Length>32*1024*1024) throw new IOException();
                            data=new byte[(int)stream.Length];
                            int offset=0;
                            while(offset<data.Length) { int n=stream.Read(data,offset,data.Length-offset); if(n==0)throw new IOException();offset+=n; }
                        }
                        using(MemoryStream input=new MemoryStream(data))
                        using(Image image=Image.FromStream(input,true,true)) {
                            if(image.Width<1||image.Height<1||image.Width>4096||image.Height>4096)throw new IOException();
                            if(data.Length<4||data[0]!=255||data[1]!=216||data[data.Length-2]!=255||data[data.Length-1]!=217||data.Length>2*1024*1024) {
                                using(MemoryStream output=new MemoryStream()) { image.Save(output,ImageFormat.Jpeg);data=output.ToArray(); }
                            }
                            if(data.Length>2*1024*1024)throw new IOException();
                        }
                    } catch { data=null; }
                    if(data!=null) {
                        DeleteCapture();
                        pending=false;
                        HostProgram.Frame(data);
                        everCaptured=true;
                        return;
                    }
                }
                if((DateTime.UtcNow-requested).TotalSeconds<3) return;
                DeleteCapture();
                pending=false;
            }
            if(File.Exists(file)) { DeleteCapture();if(File.Exists(file)) return; }
            camera.Call("Capture",file);
            requested=DateTime.UtcNow;
            pending=true;
        } catch {
            HostProgram.Status("sdk_error");Close();
        }
    }
    private void DeleteCapture() { try { File.Delete(file); } catch {} }
    private void Shutdown() {
        if(closing)return;closing=true;
        if(timer!=null)timer.Stop();
        if(camera!=null) { try {camera.Call("DisConnectAll");}catch{} try{camera.Call("ClearDevs");}catch{} }
        DeleteCapture();
    }
}
internal static class HostProgram {
    private static BinaryWriter pipe;
    private static readonly object gate=new object();
    public static void Status(string code) { Write(2,System.Text.Encoding.UTF8.GetBytes(code)); }
    public static void Frame(byte[] frame) { Write(1,frame); }
    private static void Write(byte kind,byte[] bytes) {
        lock(gate) {pipe.Write(kind);pipe.Write(bytes.Length);pipe.Write(bytes);pipe.Flush();}
    }
    [STAThread]
    public static int Main() {
        pipe=new BinaryWriter(Console.OpenStandardOutput());
        try {
            string input=Console.ReadLine();
            if(String.IsNullOrEmpty(input)||input.Length>8192) {Status("bad_config");return 2;}
            VendorSettings settings=new JavaScriptSerializer().Deserialize<VendorSettings>(input);
            input=null;
            if(settings==null||String.IsNullOrWhiteSpace(settings.uid)||!Directory.Exists(settings.directory)) {Status("bad_config");return 2;}
            using(RegistryKey classes=RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot,RegistryView.Registry32))
            using(RegistryKey key=classes.OpenSubKey(@"CLSID\{1E125331-B4E3-4EE3-B3C1-24AD1A3E5DEB}")) {
                if(key==null){Status("missing_runtime");return 3;}
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
            using(VendorWindow window=new VendorWindow(settings)) {Application.Run(window);}
            return 0;
        } catch {try {Status("sdk_error");}catch{} return 4;}
    }
}
