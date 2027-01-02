// SPDX-License-Identifier: BSD-2-Clause-Patent
// Owner runtime compatibility dylib for Apple's signed akd on macOS boards
// without Apple SEP hardware.
//
// Problem:
//   On SM8550 there is no Apple Secure Enclave. akd's BAA signing path calls
//   CryptoTokenKit SEPClientObject:createKey with tag "sepk:*", which fails with
//   CryptoTokenKit Code=-3 / SecKeyCreateRandomKey_ios -26275. akd then attaches
//   x-apple-baa-error to its Anisette headers; Apple's SRP endpoint refuses to
//   issue a protocol key ("selected protocol key missing", AppleIDAuthSupport
//   Code=2) and the UI shows "Verification failed / unknown error".
//
// Fix:
//   Force -[… _shouldAddBAAV1HeadersWithCompletion:] to report NO, using the
//   existing "DeviceIdentity is not supported. No BAA V1 headers." native path
//   (the same path taken by real non-T2 Intel Macs). No BAA signing is attempted
//   and no x-apple-baa-* error headers are emitted, while all X-Apple-I-MD* /
//   X-Apple-I-SDID Anisette headers stay intact.
//
// Safety:
//   - Only active inside akd (or when UNIXNU_AKD_BAA_COMPAT_FORCE=1).
//   - Kill switch: UNIXNU_AKD_BAA_COMPAT=0 restores the original implementation.
//   - The completion block is invoked through a typed block call so clang emits
//     the arm64e ptrauth `blraa` with the block field's address diversity. A
//     plain C function-pointer call (blraaz) traps with EXC_ARM_PAC_FAIL because
//     akd's stack block signs its invoke pointer with `pacia` keyed on the
//     invoke field address (seen in akd 26C5035r at 0x100011da4).
//   - Both v@?B and v@?B@"NSError" block arities are supported (selected from
//     method_getTypeEncoding() at swizzle time).
//   - Bootstrapped from +load (no __mod_init_func, matching -Wl,-no_inits).

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>

#include <atomic>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {

os_log_t compatLog(void) {
    static os_log_t log = os_log_create("org.unixnu", "akd-baa-compat");
    return log;
}

static std::atomic<bool> g_installed{false};
static std::atomic<bool> g_disabled{false};
static std::atomic<unsigned int> g_suppressed{0};
static bool g_completionHasError = false;
static IMP g_originalImp = nullptr;

bool isAkdProcess(void) {
    const char *force = getenv("UNIXNU_AKD_BAA_COMPAT_FORCE");
    if (force && strcmp(force, "1") == 0) {
        return true;
    }
    char path[1024];
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) != 0) {
        return false;
    }
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strcmp(base, "akd") == 0;
}

// Is the object actually a block? Blocks live in __NSStackBlock__ /
// __NSMallocBlock__ / __NSGlobalBlock__ (or the concrete classes' subclasses).
bool isBlockObject(id obj) {
    Class cls = object_getClass(obj);
    const char *name = cls ? class_getName(cls) : nullptr;
    return name != nullptr && strstr(name, "Block") != nullptr;
}

// On arm64e the block's invoke field is ptrauth-signed with address diversity
// (akd 26C5035r builds a stack block with `pacia x16, x9`, x9 = &invoke field).
// A hand-rolled invoke call compiles to `blraaz` (zero diversity) and traps with
// EXC_ARM_PAC_FAIL, so the completion must be declared as a real block pointer
// here and invoked directly; clang then emits the matching `blraa`.
void swizzled_baa_completion_bool(id self, SEL _cmd, void (^completion)(BOOL)) {
    (void)self;
    (void)_cmd;
    if (!g_originalImp) {
        return;
    }
    g_suppressed.fetch_add(1, std::memory_order_relaxed);
    if (!completion) {
        return;
    }
    if (!isBlockObject(completion)) {
        os_log_error(compatLog(), "completion is not a block; suppressing without callback");
        return;
    }
    completion(NO);
}

void swizzled_baa_completion_bool_error(id self, SEL _cmd,
                                        void (^completion)(BOOL, NSError *)) {
    (void)self;
    (void)_cmd;
    if (!g_originalImp) {
        return;
    }
    g_suppressed.fetch_add(1, std::memory_order_relaxed);
    if (!completion) {
        return;
    }
    if (!isBlockObject(completion)) {
        os_log_error(compatLog(), "completion is not a block; suppressing without callback");
        return;
    }
    completion(NO, nil);
}

bool installAkdBaCompatHooks(void) {
    if (g_installed.load(std::memory_order_acquire)) {
        return true;
    }
    // macOS 27.3 akd exposes this as the underscore-prefixed private selector
    // _shouldAddBAAV1HeadersWithCompletion:. Accept both spellings.
    static const char *kCandidateSelectors[] = {
        "_shouldAddBAAV1HeadersWithCompletion:",
        "shouldAddBAAV1HeadersWithCompletion:",
    };
    SEL sels[2] = { sel_registerName(kCandidateSelectors[0]),
                    sel_registerName(kCandidateSelectors[1]) };
    int classCount = objc_getClassList(nullptr, 0);
    if (classCount <= 0) {
        return false;
    }
    Class *classes = static_cast<Class *>(calloc(static_cast<size_t>(classCount), sizeof(Class)));
    if (!classes) {
        return false;
    }
    classCount = objc_getClassList(classes, classCount);

    bool found = false;
    int scannedMetaclasses = 0;
    for (int i = 0; i < classCount && !found; ++i) {
        // _shouldAddBAAV1HeadersWithCompletion: is a class method (metaclass),
        // so scanning only class_copyMethodList(classes[i]) never finds it.
        Class owners[2] = { classes[i], object_getClass(classes[i]) };
        for (int o = 0; o < 2 && !found; ++o) {
            Class owner = owners[o];
            if (!owner) {
                continue;
            }
            if (o == 1) {
                ++scannedMetaclasses;
            }
            unsigned int methodCount = 0;
            Method *methods = class_copyMethodList(owner, &methodCount);
            if (!methods) {
                continue;
            }
            for (unsigned int j = 0; j < methodCount; ++j) {
                Method m = methods[j];
                SEL methodSel = method_getName(m);
                if (!sel_isEqual(methodSel, sels[0]) && !sel_isEqual(methodSel, sels[1])) {
                    continue;
                }
                const char *matchedName = sel_getName(methodSel);
                const char *types = method_getTypeEncoding(m);
                g_completionHasError = (types && strstr(types, "@?<v@?B@\"NSError\">") != nullptr);
                IMP replacement = g_completionHasError
                    ? reinterpret_cast<IMP>(swizzled_baa_completion_bool_error)
                    : reinterpret_cast<IMP>(swizzled_baa_completion_bool);
                IMP prev = method_setImplementation(m, replacement);
                if (prev && prev != replacement) {
                    g_originalImp = prev;
                    found = true;
                    os_log(compatLog(),
                           "installed BAA V1 header suppression on %s (%s, selector=%{public}s, completion_has_error=%d, types=%{public}s)",
                                class_getName(classes[i]), o == 1 ? "class" : "instance",
                                matchedName ? matchedName : "(null)",
                                g_completionHasError ? 1 : 0, types ? types : "(null)");
                }
                break;
            }
            free(methods);
        }
    }
    free(classes);

    if (found) {
        g_installed.store(true, std::memory_order_release);
    } else {
        os_log_error(compatLog(), "_shouldAddBAAV1HeadersWithCompletion: not found in akd class/metaclass list (metaclasses=%d, classes=%lu)",
                     scannedMetaclasses, (unsigned long)objc_getClassList(nullptr, 0));
    }
    return found;
}

void unixnu_akd_baa_compat_entry(void) {
    const char *keepEnv = getenv("UNIXNU_AKD_BAA_COMPAT_KEEP_ENV");
    if (!keepEnv || strcmp(keepEnv, "1") != 0) {
        unsetenv("DYLD_INSERT_LIBRARIES");
    }
    const char *disabled = getenv("UNIXNU_AKD_BAA_COMPAT");
    if (disabled && strcmp(disabled, "0") == 0) {
        g_disabled.store(true, std::memory_order_relaxed);
        return;
    }
    if (!isAkdProcess()) {
        return;
    }
    installAkdBaCompatHooks();
}

}  // namespace

extern "C" __attribute__((visibility("default"))) int unixnu_akd_baa_compat_install_for_testing(void) {
    return installAkdBaCompatHooks() ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint32_t unixnu_akd_baa_compat_suppressed_count_for_testing(void) {
    return g_suppressed.load(std::memory_order_relaxed);
}

@interface UniXNUAkdBaCompatBootstrap : NSObject
@end

@implementation UniXNUAkdBaCompatBootstrap
+ (void)load {
    unixnu_akd_baa_compat_entry();
}
@end
