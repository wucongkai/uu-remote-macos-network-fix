//go:build darwin

#import <Cocoa/Cocoa.h>
#include <stdlib.h>

extern void goTrayOnShow(void);
extern void goTrayOnToggle(void);
extern void goTrayOnQuit(void);

@interface UUTrayController : NSObject
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenu *menu;
@property (nonatomic, strong) NSMenuItem *statusMenuItem;
@property (nonatomic, strong) NSMenuItem *toggleMenuItem;
@end

@implementation UUTrayController

- (void)onStatusClick:(NSStatusBarButton *)button {
    NSEvent *event = NSApp.currentEvent;
    if (event.type == NSEventTypeRightMouseUp ||
        (event.modifierFlags & NSEventModifierFlagControl)) {
        [self.menu popUpMenuPositioningItem:nil
                                atLocation:NSMakePoint(NSMinX(button.bounds), NSMaxY(button.bounds))
                                    inView:button];
        return;
    }
    goTrayOnShow();
}

- (void)onShow:(id)sender {
    goTrayOnShow();
}

- (void)onToggle:(id)sender {
    goTrayOnToggle();
}

- (void)onQuit:(id)sender {
    goTrayOnQuit();
}

@end

static UUTrayController *gTrayCtrl = nil;

void uuTrayStart(const void *iconBytes, int iconLen) {
    NSData *iconData = nil;
    if (iconBytes != NULL && iconLen > 0) {
        iconData = [NSData dataWithBytes:iconBytes length:(NSUInteger)iconLen];
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayCtrl != nil) {
            return;
        }
        UUTrayController *ctrl = [[UUTrayController alloc] init];
        NSStatusItem *item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];

        if (iconData != nil) {
            NSImage *img = [[NSImage alloc] initWithData:iconData];
            [img setSize:NSMakeSize(18, 18)];
            [img setTemplate:YES];
            item.button.image = img;
        } else {
            item.button.title = @"UU";
        }
        item.button.toolTip = @"UU 连接助手";

        NSMenu *menu = [[NSMenu alloc] init];

        NSMenuItem *showItem = [[NSMenuItem alloc] initWithTitle:@"显示主窗口"
                                                         action:@selector(onShow:)
                                                  keyEquivalent:@""];
        showItem.target = ctrl;
        [menu addItem:showItem];

        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *statusItem = [[NSMenuItem alloc] initWithTitle:@"适配服务：准备中"
                                                           action:nil
                                                    keyEquivalent:@""];
        statusItem.enabled = NO;
        [menu addItem:statusItem];

        NSMenuItem *toggleItem = [[NSMenuItem alloc] initWithTitle:@"停止适配服务"
                                                           action:@selector(onToggle:)
                                                    keyEquivalent:@""];
        toggleItem.target = ctrl;
        [menu addItem:toggleItem];

        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"退出 UU 连接助手"
                                                         action:@selector(onQuit:)
                                                  keyEquivalent:@"q"];
        quitItem.target = ctrl;
        [menu addItem:quitItem];

        ctrl.menu = menu;
        item.button.target = ctrl;
        item.button.action = @selector(onStatusClick:);
        [item.button sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];
        ctrl.statusItem = item;
        ctrl.statusMenuItem = statusItem;
        ctrl.toggleMenuItem = toggleItem;
        gTrayCtrl = ctrl;
    });
}

void uuTrayUpdate(const char *statusTitle, const char *toggleTitle) {
    NSString *statusStr = [NSString stringWithUTF8String:statusTitle];
    NSString *toggleStr = [NSString stringWithUTF8String:toggleTitle];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayCtrl == nil) {
            return;
        }
        gTrayCtrl.statusMenuItem.title = statusStr;
        gTrayCtrl.toggleMenuItem.title = toggleStr;
    });
}

void uuTrayActivateApp(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp unhide:nil];
        [NSApp activateIgnoringOtherApps:YES];
    });
}

void uuTrayStop(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayCtrl != nil && gTrayCtrl.statusItem != nil) {
            [[NSStatusBar systemStatusBar] removeStatusItem:gTrayCtrl.statusItem];
            gTrayCtrl.statusItem = nil;
            gTrayCtrl = nil;
        }
    });
}
