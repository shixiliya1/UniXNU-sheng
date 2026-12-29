// SPDX-License-Identifier: BSD-2-Clause-Patent
// Local interactive sheng owner utility. No daemon, login hook, network or account edits.
// Uses the device keybag interface of AppleKeyStoreState 25b0619f (NativeKeyStoreEvents.cpp).
#define __STDC_WANT_LIB_EXT1__ 1
#import <Foundation/Foundation.h>
#import <OpenDirectory/OpenDirectory.h>
#import <IOKit/IOKitLib.h>
#import <Security/AuthSession.h>
#include <errno.h>
#include <pwd.h>
#include <readpassphrase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include "AssociationPolicy.h"

static const char bagpath[] = "/private/var/.unixnu-aks-keybag-v1";
typedef struct {
    io_connect_t connection;
    char *input;
    size_t allocated;
    size_t length;
} ShengSession;

static Disk disk_state(void) {
    struct stat st;
    if (lstat(bagpath, &st) != 0) return errno == ENOENT ? DiskMissing : DiskUnknown;
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 07777) != 0600 ||
        st.st_nlink != 1 || st.st_size != 8192) return DiskUnknown;
    return DiskPresent;
}
static bool on_sheng(void) {
    // Require both board-specific diagnostics, without reading any device identifiers.
    size_t fp = 0, aks = 0;
    if (sysctlbyname("kern.unixnu_fingerprint", NULL, &fp, NULL, 0) ||
        sysctlbyname("kern.unixnu_aks_diag", NULL, &aks, NULL, 0)) return false;
    return fp > 0 && aks > 0;
}
static io_connect_t open_native_keystore(void) {
    if (!on_sheng()) return IO_OBJECT_NULL;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleKeyStore"));
    if (!svc) return IO_OBJECT_NULL;
    CFTypeRef marker = IORegistryEntryCreateCFProperty(svc, CFSTR("NativeKeyStoreEvents"), kCFAllocatorDefault, 0);
    bool valid = marker && CFEqual(marker, kCFBooleanTrue);
    if (marker) CFRelease(marker);
    io_connect_t conn = IO_OBJECT_NULL;
    if (valid && IOServiceOpen(svc, mach_task_self(), 0, &conn) != KERN_SUCCESS) conn = IO_OBJECT_NULL;
    IOObjectRelease(svc);
    return conn;
}
static Snapshot query(void *opaque) {
    ShengSession *s = opaque;
    uint64_t handle = 0, flags = 0;
    uint32_t count = 1;
    kern_return_t rc = IOConnectCallScalarMethod(s->connection, 7, &handle, 1, &flags, &count);
    return (Snapshot){rc == KERN_SUCCESS && count == 1, flags, disk_state()};
}
static bool current_owner(void *opaque) {
    (void)opaque;
    struct stat console, term;
    SecuritySessionId session;
    SessionAttributeBits bits = 0;
    if (getuid() != AKS_FIRST_OWNER || geteuid() != getuid() || getgid() != getegid()) return false;
    if (stat("/dev/console", &console) || console.st_uid != getuid()) return false;
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO) || !isatty(STDERR_FILENO) ||
        fstat(STDIN_FILENO, &term) || !S_ISCHR(term.st_mode) || term.st_uid != getuid()) return false;
    if (SessionGetInfo(callerSecuritySession, &session, &bits) != errSessionSuccess ||
        (bits & sessionIsRemote) || !(bits & sessionHasGraphicAccess)) return false;
    return true;
}
static bool confirm(void *opaque) {
    (void)opaque;
    fputs("First association for this local console account only.\n"
          "This sets the device software keybag passcode to your existing login password.\n"
          "It does not change the login password or reset the keychain.\n"
          "Continue only on your single-user sheng installation with an independent backup.\n"
          "If a previous keybag was lost or removed, cancel. Type ASSOCIATE to proceed: ",stderr);
    char reply[24] = {0};
    if (!fgets(reply, sizeof reply, stdin)) return false;
    return strcmp(reply, "ASSOCIATE\n") == 0;
}
static void finish(void *opaque) {
    ShengSession *s = opaque;
    if (s->input) {
        memset_s(s->input, s->allocated, 0, s->allocated);
        munlock(s->input, s->allocated);
        munmap(s->input, s->allocated);
        s->input = NULL;
    }
    s->length = s->allocated = 0;
}
static bool authenticate(void *opaque) {
    ShengSession *s = opaque;
    @autoreleasepool {
        struct passwd *pw = getpwuid(getuid());
        if (!pw || pw->pw_uid != AKS_FIRST_OWNER || !pw->pw_name) return false;
        NSString *name = [NSString stringWithUTF8String:pw->pw_name];
        if (!name.length) return false;
        ODNode *node = [[ODNode alloc] initWithSession:[ODSession defaultSession]
                                                name:@"/Local/Default" error:NULL];
        if (!node) return false;
        ODRecord *record = [node recordWithRecordType:kODRecordTypeUsers name:name
                                          attributes:@[kODAttributeTypeUniqueID] error:NULL];
        NSArray *uids = [record valuesForAttribute:kODAttributeTypeUniqueID error:NULL];
        if (uids.count != 1 || ![uids.firstObject isEqual:@"501"]) return false;
        // No arguments, pipes, account exports or environment variables carry the password.
        struct rlimit no_core = {0, 0};
        if (setrlimit(RLIMIT_CORE, &no_core)) return false;
        s->allocated = (size_t)getpagesize();
        char *p = mmap(NULL, s->allocated, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
        if (p == MAP_FAILED) return false;
        s->input = p;
        if (mlock(p, s->allocated)) return false;
        if (!readpassphrase("Current local macOS login password (input hidden): ",
                            p, AKS_MAX_INPUT + 2, RPP_REQUIRE_TTY)) return false;
        s->length = strlen(p);
        if (!s->length || s->length > AKS_MAX_INPUT) return false;
        NSString *login = [[NSString alloc] initWithBytesNoCopy:p length:s->length
                                                       encoding:NSUTF8StringEncoding freeWhenDone:NO];
        if (!login.length) return false;
        // OpenDirectory verifies the existing local account before any state change.
        return [record verifyPassword:login error:NULL] == YES;
    }
}
static bool associate(void *opaque) {
    ShengSession *s = opaque;
    if (!s->input || s->length == 0 || s->length > AKS_MAX_INPUT) return false;
    // Use the existing AKS first-set operation, with no old passcode. Never retry,
    // replace an existing passcode, or submit an empty new value.
    uint64_t args[12] = {0}, reply = 0;
    args[5] = (uint64_t)(uintptr_t)s->input;
    args[6] = (uint64_t)s->length;
    uint32_t count = 1;
    kern_return_t rc = IOConnectCallScalarMethod(s->connection, 15, args, 12, &reply, &count);
    memset_s(args, sizeof args, 0, sizeof args);
    if (rc != KERN_SUCCESS) fprintf(stderr, "AKS first association returned 0x%08x.\n", (unsigned)rc);
    return rc == KERN_SUCCESS && count == 1 && reply == 0;
}
static int display(Snapshot state) {
    if (!state.queried) { fputs("AKS status unavailable.\n",stderr); return 3; }
    printf("locked=%d no_pin=%d ever_unlocked=%d file=%s\n",
           !!(state.flags & AKS_LOCKED), !!(state.flags & AKS_NO_PIN),
           !!(state.flags & AKS_UNLOCKED_ONCE),
           state.disk == DiskMissing ? "absent" : state.disk == DiskPresent ? "present" : "unverified");
    switch (classify(state)) {
        case FirstUse: puts("State: first association available."); return 0;
        case Existing: puts("Existing keybag. Account association not verified. No change."); return 0;
        default: fputs("State requires review. Do not reset the keybag.\n",stderr); return 3;
    }
}
int main(int argc, char **argv) {
    @autoreleasepool {
        const bool status = argc == 1 || (argc == 2 && !strcmp(argv[1], "--status"));
        const bool enroll = argc == 2 && !strcmp(argv[1], "--associate");
        if (!status && !enroll) {
            fputs("Usage: unixnu-aks-associate [--status | --associate]\n",stderr);
            return 2;
        }
        if (enroll && !current_owner(NULL)) {
            fputs("Run from the original owner's local graphical Terminal without sudo or redirection.\n",stderr);
            return 3;
        }
        ShengSession ctx = {0};
        ctx.connection = open_native_keystore();
        if (!ctx.connection) { fputs("No compatible sheng AppleKeyStore service.\n",stderr); return 3; }
        int rc = 0;
        if (status) {
            rc = display(query(&ctx));
        } else {
            const Operations ops = {current_owner, query, confirm, authenticate, associate, finish};
            Result result = run_association(&ops, &ctx);
            switch (result) {
                case ResultOK:
                    puts("First set acknowledged and protected state read back. Keep this session open and run --status.");
                    break;
                case ResultAlready: fputs("Existing keybag. Account association not verified. No change.\n",stderr); rc = 3; break;
                case ResultOwner: fputs("Local owner required. No change.\n",stderr); rc = 3; break;
                case ResultCheck: fputs("Not a verified first-use state. No change.\n",stderr); rc = 3; break;
                case ResultCancel: fputs("Cancelled. No change.\n",stderr); rc = 4; break;
                case ResultAuthentication:
                    fputs("Local account verification did not complete. No association attempted.\n",stderr);
                    rc = 5; break;
                case ResultChanged: fputs("Session or keybag changed. No association attempted.\n",stderr); rc = 6; break;
                case ResultUncertain:
                    fputs("Association not confirmed. Keep the session open. Check --status. Do not retry or reset.\n",stderr);
                    rc = 7; break;
            }
        }
        IOServiceClose(ctx.connection);
        return rc;
    }
}
