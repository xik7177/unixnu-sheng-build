// Dump 4xx HTTP responses seen inside akd for diagnostics.
// Compiled only into the combined libunixnu_akd_baa_compat.dylib.
#include <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <dlfcn.h>
#include <libkern/OSAtomic.h>
#include <os/log.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define MAX_DUMP_HOOKS 64

typedef struct {
    Class cls;
    IMP orig;
} DumpHookEntry;

static DumpHookEntry g_entries[MAX_DUMP_HOOKS];
static int g_entryCount = 0;
static os_log_t g_httpLog = nil;

static bool isAkdProc(void) {
    const char *pn = getprogname();
    return pn != NULL && strcmp(pn, "akd") == 0;
}

static void dump_response(id dataTask, NSData *data) {
    if (dataTask == nil || data == nil) return;
    NSHTTPURLResponse *resp = nil;
    @try {
        id r = [dataTask valueForKey:@"response"];
        if ([r isKindOfClass:[NSHTTPURLResponse class]]) resp = (NSHTTPURLResponse *)r;
    } @catch (id e) { (void)e; return; }
    if (resp == nil || resp.statusCode < 400) return;

    NSString *url = resp.URL.absoluteString ?: @"(null)";
    NSData *body = data;
    FILE *f = fopen("/private/var/log/unixnu_akd_http.log", "a");
    if (f != NULL) {
        fprintf(f, "=== HTTP %ld %s len=%zu\n", (long)resp.statusCode,
                url.UTF8String ?: "(null)", (size_t)body.length);
        const unsigned char *p = (const unsigned char *)body.bytes;
        size_t n = body.length;
        if (n > 8192) n = 8192;
        for (size_t i = 0; i < n; ++i) {
            unsigned char c = p[i];
            if (c >= 0x20 && c <= 0x7e) fputc((int)c, f);
            else fprintf(f, "\\x%02x", c);
        }
        fputc('\n', f);
        fclose(f);
    }
    os_log_error(g_httpLog, "HTTP %{public}ld %{public}@ body=%zu",
                 (long)resp.statusCode, url, (size_t)body.length);
}

static IMP find_orig_for_self(id self) {
    Class c = object_getClass(self);
    while (c != Nil) {
        for (int i = 0; i < g_entryCount; ++i) {
            if (g_entries[i].cls == c) return g_entries[i].orig;
        }
        c = class_getSuperclass(c);
    }
    return nil;
}

static void swizzled_didReceiveData(id self, SEL _cmd, id session, id dataTask, NSData *data) {
    dump_response(dataTask, data);
    IMP orig = find_orig_for_self(self);
    if (orig != nil) {
        ((void (*)(id, SEL, id, id, NSData *))orig)(self, _cmd, session, dataTask, data);
    }
}

static void install_did_receive_data_hook(void) {
    int classCount = objc_getClassList(NULL, 0);
    if (classCount <= 0) return;
    Class *classes = (Class *)calloc((size_t)classCount, sizeof(Class));
    if (classes == NULL) return;
    classCount = objc_getClassList(classes, classCount);

    SEL sel = @selector(URLSession:dataTask:didReceiveData:);
    for (int i = 0; i < classCount; ++i) {
        Class cls = classes[i];
        if (cls == Nil || class_isMetaClass(cls)) continue;
        unsigned int n = 0;
        Method *methods = class_copyMethodList(cls, &n);
        if (methods == NULL) continue;
        for (unsigned int j = 0; j < n; ++j) {
            if (!sel_isEqual(method_getName(methods[j]), sel)) continue;
            IMP prev = method_getImplementation(methods[j]);
            if (prev == NULL || prev == (IMP)swizzled_didReceiveData) continue;
            bool dup = false;
            for (int k = 0; k < g_entryCount; ++k) {
                if (g_entries[k].orig == prev) { dup = true; break; }
            }
            if (dup) continue;
            if (g_entryCount >= MAX_DUMP_HOOKS) break;
            const char *types = method_getTypeEncoding(methods[j]);
            IMP swapped = method_setImplementation(methods[j], (IMP)swizzled_didReceiveData);
            if (swapped != nil && swapped != (IMP)swizzled_didReceiveData) {
                g_entries[g_entryCount].cls = cls;
                g_entries[g_entryCount].orig = swapped;
                g_entryCount++;
                os_log(g_httpLog,
                       "installed 4xx response dump on %s (types=%{public}s)",
                       class_getName(cls), types ? types : "(null)");
            }
        }
        free(methods);
    }
    free(classes);
    os_log(g_httpLog, "4xx response dump installed on %d delegate classes", g_entryCount);
}

@interface UniXNUHttpDumpBootstrap : NSObject
@end
@implementation UniXNUHttpDumpBootstrap
+ (void)load {
    if (!isAkdProc()) return;
    g_httpLog = os_log_create("org.unixnu", "http-dump");
    install_did_receive_data_hook();
}
@end
