package com.vstarcam;
import com.vstarcam.app_p2p_api.*;
public final class JNIApi {
    public static native boolean init(ClientStateListener s,ClientCommandListener c,ClientReleaseListener r,ClientIpsListener i);
    public static native long create(String id,String extra);
    public static native boolean clientSetVuid(long p,String vuid);
    public static native int connect(long p,int type,String server,int mode,String extra);
    public static native boolean login(long p,String username,String password);
    public static native boolean disconnect(long p);
    public static native void destroy(long p);
}
