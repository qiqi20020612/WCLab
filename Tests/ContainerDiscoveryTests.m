// Container-discovery regression checks with mocked iOS services.
// Run from the repository root on macOS with Xcode installed.
// xcrun --sdk macosx clang -fobjc-arc -fblocks -Wno-deprecated-declarations -Wno-nullability-completeness -framework Foundation Tests/ContainerDiscoveryTests.m -o /tmp/wclab-container-tests
// /tmp/wclab-container-tests

#import <Foundation/Foundation.h>
#import "../Sources/Core/WCLSDatabase.h"
#include <dlfcn.h>
#include <xpc/xpc.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/fsgetpath.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>

static NSString *const mainPath = @"/private/var/mobile/Containers/Data/Application/11111111-1111-1111-1111-111111111111";
static NSString *const clonePath = @"/private/var/mobile/Containers/Data/Application/22222222-2222-2222-2222-222222222222";
static NSArray *installedProxies;
static NSDictionary *targetedProxies;
static NSArray *desktopIdentifiers;
static NSArray *databaseApps;
static NSString *queryPath;
static NSString *inodePath;
static NSString *directAccessPath;
static uint64_t queryClass;
static uint64_t queryFlags;
static NSString *queryIdentifier;
static int queryFrees;
static int queryCreates;
static int desktopCalls;
static int databaseCalls;
static BOOL reportMissing;

// Foundation can resolve an existing /private/var path back to its /var alias.
@interface ExistingPrivatePath : NSString {
    NSString *_path;
}
- (instancetype)initWithPath:(NSString *)path;
@end
@implementation ExistingPrivatePath
- (instancetype)initWithPath:(NSString *)path {
    _path = [path copy];
    return self;
}
- (NSUInteger)length {
    return _path.length;
}
- (unichar)characterAtIndex:(NSUInteger)index {
    return [_path characterAtIndex:index];
}
- (void)getCharacters:(unichar *)buffer range:(NSRange)range {
    [_path getCharacters:buffer range:range];
}
- (NSString *)stringByStandardizingPath {
    return [_path substringFromIndex:8];
}
- (id)copyWithZone:(NSZone *)zone {
    return self;
}
@end

@interface FakeProxy : NSObject
@property NSString *bundleIdentifier;
@property NSString *localizedName;
@property id dataContainerURL;
@property id containerURL;
@property NSURL *bundleURL;
@property NSString *bundleExecutable;
@end
@implementation FakeProxy
+ (id)applicationProxyForIdentifier:(NSString *)identifier { return targetedProxies[identifier]; }
@end

@interface FakeWorkspace : NSObject
@end
@implementation FakeWorkspace
+ (id)defaultWorkspace { return [self new]; }
- (NSArray *)allInstalledApplications { return installedProxies; }
- (NSArray *)allApplications { return installedProxies; }
@end

@implementation WCLSApp
@end

static Class testClassFromString(NSString *name) {
    if ([name isEqual:@"LSApplicationProxy"]) return FakeProxy.class;
    if ([name isEqual:@"LSApplicationWorkspace"]) return FakeWorkspace.class;
    return NSClassFromString(name);
}

static void *testQueryCreate(void) { queryCreates++; return (void *)0x33; }
static void testQueryClass(void *query, uint64_t value) { queryClass = value; }
static void testQueryIdentifiers(void *query, xpc_object_t value) {
    queryIdentifier = @(xpc_string_get_string_ptr(value));
}
static void testQueryFlags(void *query, uint64_t flags) { queryFlags = flags; }
static void *testQueryResult(void *query) {
    return queryPath && queryClass == 2 ? (void *)0x44 : NULL;
}
static const char *testObjectPath(void *object) { return queryPath.UTF8String; }
static void testQueryFree(void *query) { queryFrees++; }
static CFArrayRef testDesktopIDs(BOOL first, BOOL second) {
    desktopCalls++;
    return (CFArrayRef)CFBridgingRetain(desktopIdentifiers ?: @[]);
}
static void *testDlopen(const char *path, int flags) {
    if (strstr(path, "containermanager")) return (void *)0x11;
    if (strstr(path, "SpringBoardServices")) return (void *)0x22;
    return NULL;
}
static void *testDlsym(void *handle, const char *name) {
    if (!strcmp(name, "container_query_create")) return (void *)testQueryCreate;
    if (!strcmp(name, "container_query_set_class")) return (void *)testQueryClass;
    if (!strcmp(name, "container_query_set_identifiers")) return (void *)testQueryIdentifiers;
    if (!strcmp(name, "container_query_operation_set_flags")) return (void *)testQueryFlags;
    if (!strcmp(name, "container_query_get_single_result")) return (void *)testQueryResult;
    if (!strcmp(name, "container_object_get_path")) return (void *)testObjectPath;
    if (!strcmp(name, "container_query_free")) return (void *)testQueryFree;
    if (!strcmp(name, "SBSCopyApplicationDisplayIdentifiers")) return (void *)testDesktopIDs;
    return NULL;
}
static int testDlclose(void *handle) { return 0; }
static int testLstat(const char *path, struct stat *info) {
    if (!strncmp(path, "/private/var/mobile/", 20)) {
        errno = reportMissing ? ENOENT : EACCES;
        return -1;
    }
    return lstat(path, info);
}
static int testStatfs(const char *path, struct statfs *info) {
    memset(info, 0, sizeof(*info));
    return inodePath ? 0 : -1;
}
static int testFsgetpath(char *buffer, size_t size, fsid_t *fsid, uint64_t inode) {
    if (!inodePath) return -1;
    strlcpy(buffer, inodePath.UTF8String, size);
    return (int)strlen(buffer);
}
static int testOpen(const char *path, int flags, ...) {
    if (directAccessPath && !strcmp(path, directAccessPath.fileSystemRepresentation)) {
        return open(NSTemporaryDirectory().fileSystemRepresentation, O_RDONLY | O_DIRECTORY);
    }
    int mode = 0;
    if (flags & O_CREAT) {
        va_list arguments;
        va_start(arguments, flags);
        mode = va_arg(arguments, int);
        va_end(arguments);
    }
    return open(path, flags, mode);
}

#define NSClassFromString testClassFromString
#define dlopen testDlopen
#define dlsym testDlsym
#define dlclose testDlclose
#define lstat testLstat
#define statfs(path, info) testStatfs(path, info)
#define fsgetpath testFsgetpath
#define open testOpen
#include "../Sources/Core/WCSandbox.m"
#undef NSClassFromString
#undef dlopen
#undef dlsym
#undef dlclose
#undef lstat
#undef statfs
#undef fsgetpath
#undef open

NSArray<WCLSApp *> *WCLaunchServicesApps(void) { databaseCalls++; return databaseApps ?: @[]; }
int64_t worse_query(NSString *path, NSString *group, bool alt, bool create) { return -6; }
void worse_query_release(int64_t handle) {}

static void reset(void) {
    installedProxies = @[];
    targetedProxies = @{};
    desktopIdentifiers = @[];
    databaseApps = @[];
    queryPath = nil;
    inodePath = nil;
    directAccessPath = nil;
    queryClass = 0;
    queryFlags = 0;
    queryIdentifier = nil;
    queryFrees = queryCreates = desktopCalls = databaseCalls = 0;
    reportMissing = NO;
    WCSetPreferredContainer(nil);
}

static FakeProxy *proxy(NSString *identifier, NSString *path, BOOL hasPackage) {
    FakeProxy *value = [FakeProxy new];
    value.bundleIdentifier = identifier;
    value.localizedName = identifier;
    value.dataContainerURL = [NSURL fileURLWithPath:path];
    if (hasPackage) {
        value.bundleExecutable = @"WeChat";
        value.bundleURL = [NSURL fileURLWithPath:@"/private/var/mobile/Bundle/WeChat.app"];
    }
    return value;
}

static int failures;
static void check(BOOL result, const char *message) {
    printf("%s %s\n", result ? "PASS" : "FAIL", message);
    if (!result) failures++;
}

int main(void) {
    @autoreleasepool {
        reset();
        targetedProxies = @{@"com.tencent.xin": proxy(@"com.tencent.xin", mainPath, NO)};
        NSArray *apps = WCWeChatApps();
        check(apps.count == 1 && [((WCWeChatApp *)apps.firstObject).containerPath isEqual:mainPath],
              "exact main-app lookup recovers an empty application list");

        reset();
        reportMissing = YES;
        targetedProxies = @{@"com.tencent.xin": proxy(@"com.tencent.xin", mainPath, NO)};
        apps = WCWeChatApps();
        check(apps.count == 1, "authoritative main-app path reaches authorization despite a sandbox-hidden lstat result");

        reset();
        queryPath = [mainPath substringFromIndex:8];
        apps = WCWeChatApps();
        check(apps.count == 1 && [((WCWeChatApp *)apps.firstObject).containerPath isEqual:mainPath],
              "read-only container query recovers the main app and normalizes /var paths");
        check(queryFlags == 0x100000000ULL && [queryIdentifier isEqual:@"com.tencent.xin"] && queryFrees == queryCreates,
              "container query targets only the main app, requests metadata only, and releases queries");

        reset();
        installedProxies = @[proxy(@"unrelated.one", mainPath, NO), proxy(@"unrelated.two", clonePath, NO)];
        desktopIdentifiers = @[@"com.example.wechat.clone"];
        targetedProxies = @{@"com.example.wechat.clone": proxy(@"com.example.wechat.clone", clonePath, YES)};
        apps = WCWeChatApps();
        check(apps.count == 1 && desktopCalls == 1 && [((WCWeChatApp *)apps.firstObject).bundleID isEqual:@"com.example.wechat.clone"],
              "desktop fallback runs when a nonempty application list contains no WeChat");

        reset();
        installedProxies = @[proxy(@"clone", clonePath, YES), proxy(@"clone", [clonePath substringFromIndex:8], YES)];
        apps = WCWeChatApps();
        check(apps.count == 1 && queryCreates == 0 && databaseCalls == 0,
              "existing clone discovery deduplicates normalized paths and skips slower fallbacks");

        reset();
        WCLSApp *databaseApp = [WCLSApp new];
        databaseApp.bundleID = @"clone";
        databaseApp.name = @"微信";
        databaseApp.container = clonePath;
        databaseApp.bundlePath = @"/private/var/mobile/Bundle/WeChat.app";
        databaseApp.bundleName = @"WeChat";
        databaseApps = @[databaseApp];
        apps = WCWeChatApps();
        check(apps.count == 1 && databaseCalls == 1, "LaunchServices database fallback remains usable");

        reset();
        inodePath = [mainPath stringByAppendingPathComponent:@"Library/Preferences/com.tencent.xin.plist"];
        apps = WCWeChatApps();
        check(apps.count == 1 && [((WCWeChatApp *)apps.firstObject).containerPath isEqual:mainPath],
              "bounded legacy inode fallback recovers a WeChat container");

        reset();
        queryPath = @"/private/var/mobile/Containers/Data/Application/not-a-uuid";
        check(WCWeChatApps().count == 0, "malformed container-query paths are rejected");

        reset();
        queryPath = [mainPath stringByAppendingPathComponent:@"Library"];
        check(WCWeChatApps().count == 0, "container subdirectories are rejected as container roots");

        reset();
        installedProxies = @[proxy(@"other.one", mainPath, NO), proxy(@"other.two", clonePath, NO)];
        check(WCWeChatApps().count == 0, "unrelated applications are excluded");

        reset();
        reportMissing = YES;
        databaseApps = @[databaseApp];
        check(WCWeChatApps().count == 0, "deleted database records remain excluded");

        reset();
        directAccessPath = mainPath;
        WCSetPreferredContainer(mainPath);
        NSString *savedDiagnostic = nil;
        apps = WCWeChatAppsWithDiagnostics(&savedDiagnostic);
        if (apps.count != 1 || queryCreates || databaseCalls) fprintf(stderr, "%s\n", savedDiagnostic.UTF8String);
        check(apps.count == 1 && [((WCWeChatApp *)apps.firstObject).containerPath isEqual:mainPath] && queryCreates == 0 && databaseCalls == 0,
              "an accessible saved container is reused when application enumeration is unavailable");

        reset();
        queryPath = mainPath;
        NSString *diagnostic = nil;
        apps = WCWeChatAppsWithDiagnostics(&diagnostic);
        check(apps.count == 1 && [diagnostic containsString:@"LaunchServices"] && [diagnostic containsString:@"只读容器查询 class 2"],
              "diagnostics include the container-discovery attempts");

        reset();
        FakeProxy *existingProxy = proxy(@"com.tencent.xin", mainPath, NO);
        existingProxy.dataContainerURL = [[ExistingPrivatePath alloc] initWithPath:mainPath];
        targetedProxies = @{@"com.tencent.xin": existingProxy};
        apps = WCWeChatApps();
        check(apps.count == 1 && [((WCWeChatApp *)apps.firstObject).containerPath isEqual:mainPath],
              "a real /private/var alias remains a valid container after Foundation standardization");

        reset();
        directAccessPath = mainPath;
        WCSetPreferredContainer([[ExistingPrivatePath alloc] initWithPath:mainPath]);
        apps = WCWeChatApps();
        check(apps.count == 1 && [((WCWeChatApp *)apps.firstObject).containerPath isEqual:mainPath] && queryCreates == 0 && databaseCalls == 0,
              "a saved container survives Foundation resolving its /private/var alias");

        printf("Failures: %d\n", failures);
        return failures ? 1 : 0;
    }
}
