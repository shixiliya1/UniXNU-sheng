/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Unprivileged SecurityAgent SFAuthorizationPluginView for lockscreen and admin fingerprint prompts.
 * Never handles user passwords and never grants trust by itself: root sheng-fp-manager verifies the
 * finger via QSEE TA and issues a single-use root-only ticket consumed by the privileged mechanism. */
#import <Cocoa/Cocoa.h>
#import <SecurityInterface/SFAuthorizationPluginView.h>
#import <dispatch/dispatch.h>
#import <errno.h>
#import <os/log.h>
#import <stdatomic.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <sys/un.h>
#import <unistd.h>
#import "FingerprintAuthView.h"
#import "FingerprintTicket.h"

#define SHENG_FP_SOCK_PATH "/var/run/org.unixnu.sheng-fingerprint.sock"

static os_log_t sheng_fp_auth_log(void) {
    static os_log_t log = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create("org.unixnu.sheng-fingerprint", "authview");
    });
    return log;
}

static int sheng_fp_connect_daemon(int timeout_sec) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {.tv_sec = timeout_sec, .tv_usec = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int yes = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_len = (unsigned char)sizeof(addr);
    strlcpy(addr.sun_path, SHENG_FP_SOCK_PATH, sizeof(addr.sun_path));
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    uid_t peer = (uid_t)-1;
    gid_t gid = (gid_t)-1;
    if (getpeereid(fd, &peer, &gid) != 0 || peer != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int sheng_fp_write_line(int fd, NSData *jsonData) {
    if (!jsonData) return -1;
    NSMutableData *framed = [NSMutableData dataWithData:jsonData];
    const uint8_t nl = '\n';
    [framed appendBytes:&nl length:1];
    const uint8_t *bytes = (const uint8_t *)framed.bytes;
    size_t remaining = framed.length;
    size_t off = 0;
    while (off < remaining) {
        ssize_t n = write(fd, bytes + off, remaining - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static NSData *sheng_fp_read_line(int fd) {
    NSMutableData *buf = [NSMutableData dataWithCapacity:256];
    uint8_t byte = 0;
    while (buf.length < 16384) {
        ssize_t n = read(fd, &byte, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1) return nil;
        if (byte == '\n') return buf;
        [buf appendBytes:&byte length:1];
    }
    return nil;
}

@interface ShengFpAuthView : SFAuthorizationPluginView {
    BOOL _isAdmin;
    NSView *_container;
    NSTextField *_clockLabel;
    NSTextField *_dateLabel;
    NSTextField *_userLabel;
    NSTextField *_promptLabel;
    NSTextField *_detailLabel;
    NSButton *_passwordButton;
    NSTimer *_clockTimer;
    NSString *_requestUUID;
    _Atomic int _activeFd;
    _Atomic int _finished;
}
- (instancetype)initWithCallbacks:(const AuthorizationCallbacks *)callbacks
                     andEngineRef:(AuthorizationEngineRef)engineRef
                          isAdmin:(BOOL)isAdmin;
- (void)cancelAndFinishWithResult:(AuthorizationResult)result;
- (void)cancelOnly;
@end

@implementation ShengFpAuthView

- (instancetype)initWithCallbacks:(const AuthorizationCallbacks *)callbacks
                     andEngineRef:(AuthorizationEngineRef)engineRef
                          isAdmin:(BOOL)isAdmin {
    self = [super initWithCallbacks:callbacks andEngineRef:engineRef];
    if (self) {
        _isAdmin = isAdmin;
        atomic_init(&_activeFd, -1);
        atomic_init(&_finished, 0);
    }
    return self;
}

- (void)buildView {
    const CGFloat height = _isAdmin ? 148.0 : 214.0;
    _container = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 384, height)];
    _container.autoresizingMask = NSViewWidthSizable;

    NSStackView *stack = [[NSStackView alloc] initWithFrame:NSZeroRect];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeCenterX;
    stack.spacing = _isAdmin ? 8.0 : 9.0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [_container addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:_container.leadingAnchor constant:16.0],
        [stack.trailingAnchor constraintEqualToAnchor:_container.trailingAnchor constant:-16.0],
        [stack.topAnchor constraintEqualToAnchor:_container.topAnchor constant:12.0],
        [stack.bottomAnchor constraintLessThanOrEqualToAnchor:_container.bottomAnchor constant:-10.0],
    ]];

    if (!_isAdmin) {
        _clockLabel = [NSTextField labelWithString:@""];
        _clockLabel.font = [NSFont monospacedDigitSystemFontOfSize:36.0 weight:NSFontWeightLight];
        _clockLabel.alignment = NSTextAlignmentCenter;
        [stack addArrangedSubview:_clockLabel];

        _dateLabel = [NSTextField labelWithString:@""];
        _dateLabel.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightRegular];
        _dateLabel.textColor = [NSColor secondaryLabelColor];
        _dateLabel.alignment = NSTextAlignmentCenter;
        [stack addArrangedSubview:_dateLabel];

        _userLabel = [NSTextField labelWithString:@""];
        _userLabel.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightMedium];
        _userLabel.alignment = NSTextAlignmentCenter;
        [stack addArrangedSubview:_userLabel];
        [self refreshClock];
    }

    NSImage *symbol = [NSImage imageWithSystemSymbolName:@"touchid" accessibilityDescription:@"侧边指纹"];
    if (symbol) {
        NSImageSymbolConfiguration *cfg =
            [NSImageSymbolConfiguration configurationWithPointSize:(_isAdmin ? 34.0 : 38.0)
                                                            weight:NSFontWeightRegular];
        NSImageView *iconView = [NSImageView imageViewWithImage:[symbol imageWithSymbolConfiguration:cfg] ?: symbol];
        iconView.contentTintColor = [NSColor controlAccentColor];
        [stack addArrangedSubview:iconView];
    }

    _promptLabel = [NSTextField labelWithString:(_isAdmin ? @"请轻触侧边指纹以允许更改" : @"请轻触侧边指纹解锁")];
    _promptLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightSemibold];
    _promptLabel.alignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:_promptLabel];

    _detailLabel = [NSTextField labelWithString:@"请按稳侧边电源键约 1 秒"];
    _detailLabel.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
    _detailLabel.textColor = [NSColor secondaryLabelColor];
    _detailLabel.alignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:_detailLabel];

    _passwordButton = [NSButton buttonWithTitle:@"使用密码" target:self action:@selector(usePasswordPressed:)];
    _passwordButton.bezelStyle = NSBezelStyleRounded;
    [stack addArrangedSubview:_passwordButton];
}

- (void)refreshClock {
    if (_isAdmin || !_clockLabel) return;
    NSDate *now = [NSDate date];
    NSDateFormatter *tf = [[NSDateFormatter alloc] init];
    tf.dateFormat = @"HH:mm";
    _clockLabel.stringValue = [tf stringFromDate:now];

    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"M月d日 EEEE";
    _dateLabel.stringValue = [df stringFromDate:now];
}

- (NSView *)viewForType:(SFViewType)inType {
    (void)inType;
    if (!_container) [self buildView];
    return _container;
}

- (NSView *)firstKeyView { if (!_container) [self buildView]; return _passwordButton; }
- (NSView *)lastKeyView { if (!_container) [self buildView]; return _passwordButton; }
- (NSResponder *)firstResponder { if (!_container) [self buildView]; return _passwordButton; }

- (void)setEnabled:(BOOL)inEnabled {
    _passwordButton.enabled = inEnabled;
}

- (void)willActivateWithUser:(NSDictionary *)inUserInformation {
    if (!_container) [self buildView];
    if (!_isAdmin && _userLabel) {
        NSString *name = inUserInformation[SFAuthorizationPluginViewUserNameKey];
        if (!name.length) name = inUserInformation[SFAuthorizationPluginViewUserShortNameKey];
        if (name.length) _userLabel.stringValue = name;
    }
}

- (void)didActivate {
    if (!_container) [self buildView];
    [self setButton:SFButtonTypeOK enabled:NO];
    if (!_isAdmin) {
        [self refreshClock];
        __weak ShengFpAuthView *weakSelf = self;
        _clockTimer = [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer * _Nonnull t) {
            (void)t;
            [weakSelf refreshClock];
        }];
    }
    [self startFingerprintIdentify];
}

- (void)didDeactivate {
    [self cancelOnly];
}

- (void)buttonPressed:(SFButtonType)inButtonType {
    if (inButtonType == SFButtonTypeCancel) {
        [self cancelAndFinishWithResult:kAuthorizationResultUserCanceled];
        return;
    }
    [self cancelAndFinishWithResult:kAuthorizationResultDeny];
}

- (void)usePasswordPressed:(id)sender {
    (void)sender;
    [self cancelAndFinishWithResult:kAuthorizationResultDeny];
}

- (void)sendCancelForRequest:(NSString *)req {
    if (!req.length) return;
    NSArray *args = @[@"auth-cancel", @"--request", req];
    NSData *payload = [NSJSONSerialization dataWithJSONObject:args options:0 error:nil];
    if (!payload) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int fd = sheng_fp_connect_daemon(2);
        if (fd < 0) return;
        (void)sheng_fp_write_line(fd, payload);
        (void)sheng_fp_read_line(fd);
        close(fd);
    });
}

- (void)cancelOnly {
    if (_clockTimer) {
        [_clockTimer invalidate];
        _clockTimer = nil;
    }
    int fd = atomic_exchange(&_activeFd, -1);
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
    NSString *req = _requestUUID;
    _requestUUID = nil;
    if (req.length) {
        [self sendCancelForRequest:req];
    }
}

- (void)cancelAndFinishWithResult:(AuthorizationResult)result {
    if (atomic_exchange(&_finished, 1) != 0) return;
    [self cancelOnly];
    const AuthorizationCallbacks *cb = [self callbacks];
    AuthorizationEngineRef eng = [self engineRef];
    if (cb && cb->SetResult) {
        cb->SetResult(eng, result);
    }
}

- (void)startFingerprintIdentify {
    NSString *req = [[NSUUID UUID] UUIDString];
    _requestUUID = req;
    NSString *mode = _isAdmin ? @"admin" : @"unlock";
    NSArray *args = @[@"auth-identify", @"--request", req, @"--mode", mode];
    NSData *payload = [NSJSONSerialization dataWithJSONObject:args options:0 error:nil];
    if (!payload) {
        [self cancelAndFinishWithResult:kAuthorizationResultDeny];
        return;
    }

    __weak ShengFpAuthView *weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int fd = sheng_fp_connect_daemon(65);
        if (fd < 0) {
            os_log_error(sheng_fp_auth_log(), "connect to daemon failed errno=%{public}d", errno);
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf cancelAndFinishWithResult:kAuthorizationResultDeny];
            });
            return;
        }
        ShengFpAuthView *s1 = weakSelf;
        if (!s1 || atomic_load(&s1->_finished) != 0) { close(fd); return; }
        atomic_store(&s1->_activeFd, fd);
        if (sheng_fp_write_line(fd, payload) != 0) {
            os_log_error(sheng_fp_auth_log(), "write to daemon failed errno=%{public}d", errno);
            int cur = atomic_exchange(&s1->_activeFd, -1);
            if (cur >= 0) close(cur);
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf cancelAndFinishWithResult:kAuthorizationResultDeny];
            });
            return;
        }
        s1 = nil;

        NSString *ticket = nil;
        for (;;) {
            ShengFpAuthView *chk = weakSelf;
            if (!chk || atomic_load(&chk->_finished) != 0) break;
            chk = nil;
            NSData *line = sheng_fp_read_line(fd);
            if (!line) {
                os_log_error(sheng_fp_auth_log(), "read from daemon ended errno=%{public}d", errno);
                break;
            }
            id obj = [NSJSONSerialization JSONObjectWithData:line options:0 error:nil];
            if (![obj isKindOfClass:[NSDictionary class]]) break;
            NSDictionary *dict = (NSDictionary *)obj;
            if ([dict[@"activity"] isKindOfClass:[NSNumber class]] && [dict[@"activity"] boolValue]) {
                if ([dict[@"mismatch"] isKindOfClass:[NSNumber class]]) {
                    int strike = [dict[@"mismatch"] intValue];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        ShengFpAuthView *ui = weakSelf;
                        if (ui && atomic_load(&ui->_finished) == 0 && ui->_detailLabel) {
                            int remaining = 5 - strike;
                            if (remaining > 0) {
                                ui->_detailLabel.stringValue = [NSString stringWithFormat:@"指纹未匹配，请抬起手指重试（剩余 %d 次）", remaining];
                            } else {
                                ui->_detailLabel.stringValue = @"指纹尝试次数过多，请点击「使用密码」";
                            }
                        }
                    });
                }
                continue;
            }
            if ([dict[@"error"] isKindOfClass:[NSString class]]) {
                os_log_error(sheng_fp_auth_log(), "daemon returned error: %{public}@", dict[@"error"]);
            }
            NSString *resultStr = [dict[@"result"] isKindOfClass:[NSString class]] ? dict[@"result"] : nil;
            if (resultStr.length) {
                NSData *innerData = [resultStr dataUsingEncoding:NSUTF8StringEncoding];
                id inner = innerData ? [NSJSONSerialization JSONObjectWithData:innerData options:0 error:nil] : nil;
                if ([inner isKindOfClass:[NSDictionary class]]) {
                    NSString *t = ((NSDictionary *)inner)[@"ticket"];
                    if ([t isKindOfClass:[NSString class]] &&
                        sheng_fp_ticket_nonce_valid(t.UTF8String, strlen(t.UTF8String))) {
                        ticket = t;
                    }
                }
            }
            break;
        }

        ShengFpAuthView *s2 = weakSelf;
        if (s2) {
            int cur = atomic_exchange(&s2->_activeFd, -1);
            if (cur >= 0) close(cur);
            s2 = nil;
        } else {
            close(fd);
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            ShengFpAuthView *strongSelf = weakSelf;
            if (!strongSelf) return;
            if (atomic_load(&strongSelf->_finished) != 0) return;
            if (ticket.length) {
                strongSelf->_requestUUID = nil;
                strongSelf->_detailLabel.stringValue = @"验证通过";
                const AuthorizationCallbacks *cb = [strongSelf callbacks];
                AuthorizationEngineRef eng = [strongSelf engineRef];
                const char *utf8 = ticket.UTF8String;
                AuthorizationValue val = {.length = strlen(utf8), .data = (void *)utf8};
                if (cb && cb->SetContextValue &&
                    cb->SetContextValue(eng, SHENG_FP_TICKET_CTX_KEY, 0, &val) == errAuthorizationSuccess) {
                    [strongSelf cancelAndFinishWithResult:kAuthorizationResultAllow];
                    return;
                }
            }
            [strongSelf cancelAndFinishWithResult:kAuthorizationResultDeny];
        });
    });
}

@end

void *sheng_fp_ui_create(const AuthorizationCallbacks *cb, AuthorizationEngineRef engine, int is_admin) {
    @autoreleasepool {
        ShengFpAuthView *view = [[ShengFpAuthView alloc] initWithCallbacks:cb
                                                              andEngineRef:engine
                                                                   isAdmin:(is_admin != 0)];
        return (__bridge_retained void *)view;
    }
}

OSStatus sheng_fp_ui_invoke(void *handle) {
    if (!handle) return errAuthorizationInternal;
    @autoreleasepool {
        ShengFpAuthView *view = (__bridge ShengFpAuthView *)handle;
        @try {
            [view displayView];
            return errAuthorizationSuccess;
        } @catch (NSException *ex) {
            os_log_error(sheng_fp_auth_log(), "sheng_fp_ui_invoke exception: %{public}@", ex.reason ?: ex.name);
            [view cancelAndFinishWithResult:kAuthorizationResultDeny];
            return errAuthorizationSuccess;
        }
    }
}

OSStatus sheng_fp_ui_deactivate(void *handle) {
    if (!handle) return errAuthorizationSuccess;
    @autoreleasepool {
        ShengFpAuthView *view = (__bridge ShengFpAuthView *)handle;
        [view cancelOnly];
        const AuthorizationCallbacks *cb = [view callbacks];
        AuthorizationEngineRef eng = [view engineRef];
        return (cb && cb->DidDeactivate) ? cb->DidDeactivate(eng) : errAuthorizationSuccess;
    }
}

void sheng_fp_ui_destroy(void *handle) {
    if (!handle) return;
    @autoreleasepool {
        ShengFpAuthView *view = (__bridge_transfer ShengFpAuthView *)handle;
        [view cancelOnly];
        view = nil;
    }
}
