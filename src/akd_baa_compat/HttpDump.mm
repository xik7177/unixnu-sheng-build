// Dump 4xx HTTP responses seen inside akd for diagnostics.
// Compiled only into the combined libunixnu_akd_baa_compat.dylib.
#include <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <dlfcn.h>
#include <libkern/OSAtomic.h>
#include <os/log.h>
#include <stdio.h>
#include <stdlib.h>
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
    if (resp == nil || resp.statusCode < 200) return;
    NSString *url = resp.URL.absoluteString ?: @"(null)";
    bool isGsa = [url containsString:@"gsa.apple.com"];
    if (resp.statusCode < 400 && !isGsa) return;
    // Dump request headers for GSA endpoints so we can audit identity fields.
    @try {
        id req = nil;
        if ([dataTask respondsToSelector:@selector(currentRequest)]) {
            req = ((id (*)(id, SEL))objc_msgSend)(dataTask, @selector(currentRequest));
        }
        if (req == nil && [dataTask respondsToSelector:@selector(originalRequest)]) {
            req = ((id (*)(id, SEL))objc_msgSend)(dataTask, @selector(originalRequest));
        }
        if ([req isKindOfClass:[NSURLRequest class]]) {
            NSDictionary *hdrs = [(NSURLRequest *)req allHTTPHeaderFields];
            if ([hdrs isKindOfClass:[NSDictionary class]] && hdrs.count > 0) {
                NSData *hj = [NSJSONSerialization dataWithJSONObject:hdrs options:0 error:nil];
                if (hj != nil) {
                    NSString *hs = [[NSString alloc] initWithData:hj encoding:NSUTF8StringEncoding];
                    const char *hp = hs.UTF8String;
                    size_t hl = hp != NULL ? strlen(hp) : 0;
                    for (size_t off = 0; off < hl; off += 180) {
                        size_t chunk = hl - off;
                        if (chunk > 180) chunk = 180;
                        char tmp[181];
                        memcpy(tmp, hp + off, chunk);
                        tmp[chunk] = '\0';
                        os_log_error(g_httpLog, "REQHDR[%zu/%zu] %{public}ld %{public}@ %{public}s",
                                     off, hl, (long)resp.statusCode, url, tmp);
                    }
                }
            }
        }
    } @catch (id e) { (void)e; }
    NSData *body = data;
    const unsigned char *p = (const unsigned char *)body.bytes;
    size_t n = body.length;
    if (n > 8192) n = 8192;
    // Escaped body (max 4x + NUL) for both file and unified log.
    char *esc = (char *)malloc(n * 4 + 1);
    if (esc == NULL) return;
    size_t e = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = p[i];
        if (c >= 0x20 && c <= 0x7e) esc[e++] = (char)c;
        else { esc[e++] = '\\'; esc[e++] = 'x';
               esc[e++] = "0123456789abcdef"[c >> 4];
               esc[e++] = "0123456789abcdef"[c & 0xf]; }
    }
    esc[e] = '\0';

    char hdr[2048];
    snprintf(hdr, sizeof(hdr), "=== HTTP %ld %s len=%zu\n",
             (long)resp.statusCode, url.UTF8String ?: "(null)", (size_t)body.length);
    static const char *const paths[] = {
        "/private/var/db/unixnu-auth/http.log",
        "/tmp/unixnu_akd_http.log",
        "/private/var/log/unixnu_akd_http.log",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        FILE *f = fopen(paths[i], "a");
        if (f != NULL) {
            fputs(hdr, f);
            fputs(esc, f);
            fputc('\n', f);
            fclose(f);
        }
    }
    os_log_error(g_httpLog, "HTTP %{public}ld %{public}@ body=%zu",
                 (long)resp.statusCode, url, (size_t)body.length);
    // Also stream escaped body in small chunks so sandbox file restrictions cannot hide it.
    for (size_t off = 0; off < e; off += 180) {
        size_t chunk = e - off;
        if (chunk > 180) chunk = 180;
        char tmp[181];
        memcpy(tmp, esc + off, chunk);
        tmp[chunk] = '\0';
        os_log_error(g_httpLog, "BODY[%zu/%zu] %{public}s", off, e, tmp);
    }
    free(esc);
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
