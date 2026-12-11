#include <objc/runtime.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#define V27_LOG_PATH_MAX 1024

typedef void (*CaptureOutputIMP)(id self, SEL _cmd, id output, void *sampleBuffer, id connection);

typedef struct {
    Class cls;
    IMP original;
    const char *name;
    const char *superName;
    unsigned long count;
} HookEntry;

static HookEntry *g_entries = NULL;
static size_t g_entry_count = 0;
static int g_installed = 0;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

static void V27Log(const char *fmt, ...) {
    const char *home = getenv("HOME");
    char path[V27_LOG_PATH_MAX];

    if (home != NULL && home[0] != '\0') {
        snprintf(path, sizeof(path), "%s/Documents/aweme_probe.txt", home);
    } else {
        snprintf(path, sizeof(path), "/tmp/aweme_probe.txt");
    }

    pthread_mutex_lock(&g_log_lock);

    FILE *fp = fopen(path, "a");
    if (fp != NULL) {
        va_list ap;
        va_start(ap, fmt);
        vfprintf(fp, fmt, ap);
        va_end(ap);
        fflush(fp);
        fclose(fp);
    }

    pthread_mutex_unlock(&g_log_lock);
}

static int ImageLoaded(const char *needle) {
    if (needle == NULL) {
        return 0;
    }

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name != NULL && strstr(name, needle) != NULL) {
            return 1;
        }
    }
    return 0;
}

static int HasKeyword(const char *name) {
    static const char *keys[] = {
        "Camera", "Sonic", "Krypton", "BDP", "UVP", "Video",
        "Capture", "ScreenRecorder", "SampleBuffer", "LiveStream",
        "LiveCore", "Mic", "Audio", "PF", "Provider", "Pipeline"
    };

    if (name == NULL) {
        return 0;
    }

    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (strstr(name, keys[i]) != NULL) {
            return 1;
        }
    }
    return 0;
}

static HookEntry *FindEntryForInstance(id obj) {
    if (obj == NULL) {
        return NULL;
    }

    Class cls = object_getClass(obj);
    while (cls != NULL) {
        for (size_t i = 0; i < g_entry_count; i++) {
            if (g_entries[i].cls == cls) {
                return &g_entries[i];
            }
        }
        cls = class_getSuperclass(cls);
    }
    return NULL;
}

static void HookedCaptureOutput(id self, SEL _cmd, id output, void *sampleBuffer, id connection) {
    HookEntry *entry = FindEntryForInstance(self);
    unsigned long callCount = 0;

    if (entry != NULL) {
        entry->count++;
        callCount = entry->count;
    }

    if (callCount <= 8 || callCount % 100 == 0) {
        Class realCls = object_getClass(self);
        const char *realName = realCls != NULL ? class_getName(realCls) : "(nil)";
        const char *outName = output != NULL ? object_getClassName(output) : "(nil)";

        V27Log("CALL cls=%s sel=%s output=%s sample=%p conn=%p count=%lu\n",
               realName != NULL ? realName : "(nil)",
               _cmd != NULL ? sel_getName(_cmd) : "(nil)",
               outName != NULL ? outName : "(nil)",
               sampleBuffer,
               connection,
               callCount);
    }

    if (entry != NULL && entry->original != NULL) {
        ((CaptureOutputIMP)entry->original)(self, _cmd, output, sampleBuffer, connection);
    }
}

static void InstallProbeHooks(void) {
    if (g_installed) {
        return;
    }
    g_installed = 1;

    SEL targetSel = sel_registerName("captureOutput:didOutputSampleBuffer:fromConnection:");

    V27Log("=== v27 install begin ===\n");

    int classCount = objc_getClassList(NULL, 0);
    if (classCount <= 0) {
        V27Log("NO_CLASSES\n");
        return;
    }

    Class *classes = (Class *)calloc((size_t)classCount, sizeof(Class));
    if (classes == NULL) {
        V27Log("ALLOC_CLASSES_FAILED count=%d\n", classCount);
        return;
    }

    objc_getClassList(classes, classCount);

    g_entries = (HookEntry *)calloc((size_t)classCount + 8, sizeof(HookEntry));
    if (g_entries == NULL) {
        V27Log("ALLOC_ENTRIES_FAILED count=%d\n", classCount);
        free(classes);
        return;
    }

    for (int i = 0; i < classCount; i++) {
        Class cls = classes[i];
        if (cls == NULL) {
            continue;
        }

        unsigned int methodCount = 0;
        Method *methods = class_copyMethodList(cls, &methodCount);
        if (methods == NULL) {
            continue;
        }

        Method targetMethod = NULL;
        for (unsigned int j = 0; j < methodCount; j++) {
            if (sel_isEqual(method_getName(methods[j]), targetSel)) {
                targetMethod = methods[j];
                break;
            }
        }

        if (targetMethod == NULL) {
            free(methods);
            continue;
        }

        const char *className = class_getName(cls);
        Class superCls = class_getSuperclass(cls);
        const char *superName = superCls != NULL ? class_getName(superCls) : "(nil)";
        const char *typeEncoding = method_getTypeEncoding(targetMethod);

        V27Log("CLASS direct=1 priority=%d cls=%s super=%s type=%s\n",
               HasKeyword(className),
               className != NULL ? className : "(nil)",
               superName != NULL ? superName : "(nil)",
               typeEncoding != NULL ? typeEncoding : "(nil)");

        IMP original = method_getImplementation(targetMethod);
        IMP replaced = class_replaceMethod(cls, targetSel, (IMP)HookedCaptureOutput, typeEncoding);

        if (replaced != NULL && replaced != (IMP)HookedCaptureOutput) {
            original = replaced;
        }

        if (original == NULL || original == (IMP)HookedCaptureOutput) {
            V27Log("SWIZZLE_SKIP cls=%s original=%p\n",
                   className != NULL ? className : "(nil)",
                   original);
            free(methods);
            continue;
        }

        g_entries[g_entry_count].cls = cls;
        g_entries[g_entry_count].original = original;
        g_entries[g_entry_count].name = className;
        g_entries[g_entry_count].superName = superName;
        g_entries[g_entry_count].count = 0;
        g_entry_count++;

        V27Log("SWIZZLE cls=%s old=%p new=%p\n",
               className != NULL ? className : "(nil)",
               original,
               (IMP)HookedCaptureOutput);

        free(methods);
    }

    free(classes);

    V27Log("=== v27 install done hooked=%zu ===\n", g_entry_count);
}

static void *ProbeThread(void *arg) {
    (void)arg;

    char osrelease[128];
    size_t osreleaseLen = sizeof(osrelease);
    osrelease[0] = '\0';

    if (sysctlbyname("kern.osrelease", osrelease, &osreleaseLen, NULL, 0) != 0) {
        snprintf(osrelease, sizeof(osrelease), "unknown");
    }

    V27Log("=== v27 probe start pid=%d kernel=%s ===\n", getpid(), osrelease);

    int loaded = 0;
    for (int i = 0; i < 80; i++) {
        if (ImageLoaded("AwemeCore")) {
            loaded = 1;
            break;
        }
        usleep(250000);
    }

    V27Log("AwemeCoreLoaded=%d\n", loaded);

    usleep(500000);
    InstallProbeHooks();

    return NULL;
}

%ctor {
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, ProbeThread, NULL);
    if (rc == 0) {
        pthread_detach(thread);
    } else {
        V27Log("THREAD_CREATE_FAILED rc=%d\n", rc);
    }
}
