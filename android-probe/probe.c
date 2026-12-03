#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

JNIEXPORT jstring JNICALL Java_com_cameravault_sdkprobe_ProbeActivity_inspect(
    JNIEnv *env, jobject self, jstring dep, jstring sdk) {
    (void)self;
    char report[2048];
    const char *d = (*env)->GetStringUTFChars(env, dep, 0);
    const char *s = (*env)->GetStringUTFChars(env, sdk, 0);
    if (!d || !s) {
        if (d) (*env)->ReleaseStringUTFChars(env, dep, d);
        if (s) (*env)->ReleaseStringUTFChars(env, sdk, s);
        return NULL;
    }
#if defined(__aarch64__)
    const char *abi = "ARM64";
#else
    const char *abi = "unexpected ABI";
#endif
    // Do not initialize a session, call vendor functions, or enumerate handles.
    // Keep successful handles loaded until this dedicated process exits.
    void *dependency = dlopen(d, RTLD_NOW | RTLD_GLOBAL);
    if (!dependency) {
        const char *err = dlerror();
        snprintf(report, sizeof report, "Probe ABI: %s\nDependency load failed: %s", abi, err ? err : "unknown");
    } else {
        void *library = dlopen(s, RTLD_NOW | RTLD_LOCAL);
        if (!library) {
            const char *err = dlerror();
            snprintf(report, sizeof report, "Probe ABI: %s\nDependency loaded\nSDK load failed: %s", abi, err ? err : "unknown");
        } else {
            const char *names[] = {"PPCS_Initialize", "PPCS_Connect", "PPCS_Read", "PPCS_Write",
                "PPCS_Close", "Java_com_vstarcam_JNIApi_connect", "Java_com_vstarcam_JNIApi_login"};
            size_t used = (size_t)snprintf(report, sizeof report, "Probe ABI: %s\nDependency loaded\nSDK mapped successfully (JNI initialization not tested)\n", abi);
            unsigned present = 0;
            for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
                int found = dlsym(library, names[i]) != NULL;
                present += found;
                if (used < sizeof report) {
                    int n = snprintf(report + used, sizeof report - used, "%s: %s\n", names[i], found ? "present" : "missing");
                    if (n > 0) used += (size_t)n;
                }
            }
            if (used < sizeof report) snprintf(report + used, sizeof report - used, "Exports present: %u/7", present);
        }
    }
    (*env)->ReleaseStringUTFChars(env, dep, d);
    (*env)->ReleaseStringUTFChars(env, sdk, s);
    return (*env)->NewStringUTF(env, report);
}
