// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 huamidev
//
//  WCSandbox.h
//  沙盒扩展获取 + 微信数据容器定位。
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// 本 App 生效签名里带的所有 App Group。
NSArray<NSString *> *WCEntitledAppGroups(void);

/// 候选 Group（手动指定 → 成功过的 → 签名里的 → 内置兜底），已去重。
NSArray<NSString *> *WCAppGroupCandidates(void);

/// 候选里真正存在容器的那些（可以拿来做 worse_query）。
NSArray<NSString *> *WCUsableAppGroups(void);

/// 选出一个可用的 App Group（优先本次已成功过的）。
NSString *_Nullable WCResolvedAppGroup(void);

/// 手动指定 Group（nil / 空串表示清除）。用于签名工具改写 Group 的情况。
void WCSetAppGroupOverride(NSString *_Nullable group);
NSString *_Nullable WCAppGroupOverride(void);

/// 为 path 申请沙盒扩展：逐个 Group、std/alt 两种 flag 试，成功返回 handle（>=0）。
/// method 输出每次尝试的结果，用于诊断。
int64_t WCGrantAccess(NSString *path, NSString *_Nullable *_Nullable method);

/// 释放 WCGrantAccess 拿到的 handle。
void WCReleaseAccess(int64_t handle);

/// 进程是否在运行（用于提醒：微信没退出就写缓存会被它自己的实验表覆盖）。
BOOL WCProcessIsRunning(NSString *name);

/// 给 mmexpt 下的两个缓存文件加/去 UF_IMMUTABLE，防止微信启动后把实验表写回覆盖。
BOOL WCSetCacheFilesLocked(NSString *dir, BOOL locked);

/// 两个缓存文件当前是否带 UF_IMMUTABLE。
BOOL WCCacheFilesLocked(NSString *dir);

/// 完整诊断文本：签名 Group、候选容器、逐组授权结果、微信容器与 Group 缓存状态。
/// 生成过程中会定位微信并申请一次扩展，需在后台执行。
NSString *WCAppGroupDiagnostics(void);

/// 一个已安装的微信（含多开分身）。
@interface WCWeChatApp : NSObject
@property (nonatomic, copy) NSString *bundleID;
@property (nonatomic, copy) NSString *displayName;
@property (nonatomic, copy) NSString *containerPath;
@end

/// 列出所有微信（含多开）。枚举失败时按主微信 Bundle ID 定点查询，再尝试数据库和有时限的 inode 反查。
NSArray<WCWeChatApp *> *WCWeChatApps(void);
/// 同时返回各条定位路径的结果，供自检和问题反馈使用。
NSArray<WCWeChatApp *> *WCWeChatAppsWithDiagnostics(NSString *_Nullable *_Nullable diagnostic);

/// 当前选中的微信容器（多开时用于固定操作对象）。
void WCSetPreferredContainer(NSString *_Nullable path);
NSString *_Nullable WCPreferredContainer(void);

/// 在指定容器里找 mmexpt 目录（多开时直接指定分身容器）。
NSArray<NSString *> *WCExptDirectoriesInContainer(NSString *container, NSString *_Nullable *_Nullable diagnostic);

NS_ASSUME_NONNULL_END
