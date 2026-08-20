# 通过MelonLoader获取某二字游戏的Aes信息Mod

[English](README_EN.md) | 简体中文

一个基于 [MelonLoader](https://github.com/LavaGang/MelonLoader) 的运行时 Mod，
用于从目标应用程序中提取 AES 加密信息，并拦截其网络层的 HTTP 流量。

> 本项目仅供学习与研究协议加密机制使用，请勿用于任何商业或违法用途。

## 功能

KeyDumper 通过 [Harmony](https://github.com/pardeike/Harmony) 在运行时对
.NET 应用程序进行 Hook，实现以下功能：

1. **提取 AES 密钥** — 在 `Net.CipherAES.Encrypt` 首次调用时拦截，
   并将其全部实例/静态字段（AES Key、IV、混淆参数、版本信息）导出到文本文件。
2. **捕获 HTTP 请求** — Hook `HttpWebRequest` 相关方法及
   `NetHttpClient.Request`，记录 URL、请求体、请求头、User-Agent 和 Cookie。
3. **检查网络封包层** — Hook `Net.Packet.Packet` 状态变更、`ProcImpl`
   以及 `Obfuscator` 静态方法，捕获组装完成的请求查询与 URL 混淆输入。
4. **捕获哈希计算** — Hook `HashAlgorithm.ComputeHash` 拦截 MD5 输入，
   从中分离出 API 名称与混淆参数。
5. **记录 Token / BaseUri 信息** — Hook `OperationManager` 中与
   访问令牌和基础 URI 相关的方法。

所有输出写入 `key_dump.txt`（路径可配置），同时输出到 MelonLoader 控制台。

## 工作原理

目标应用程序的托管程序集从磁盘加载的是加密的 IL，运行时才在内存中解密。
其中 `Net.CipherAES` 类负责应用程序 Servlet 通信的 AES-CBC 加解密。
由于密钥在执行期间以明文形式存在于内存中，KeyDumper 使用 Harmony Hook
其 `Encrypt` 方法，在首次调用时导出实例字段 —— 无需静态脱壳反编译。

## 配置

所有可配置常量位于 `KeyDumper.cs` 顶部的 `KeyDumperMod` 类中，
在 `CONFIGURATION` region 内：

| 常量 | 说明 | 默认值 |
|---|---|---|
| `OutPath` | 输出文件路径 | `"key_dump.txt"`（游戏 exe 旁边） |
| `UrlFilterPatterns` | HTTP 捕获时匹配的 URL 子串 | `{ "Servlet", "servlet" }` |
| `HashMarker` | MD5 哈希输入中的分隔标记（`apiName + MARKER + obfuscateParam`） | `"GameTag"` |
| `ObfuscatorFilterPatterns` | Obfuscator 前缀过滤子串 | `{ "Servlet", HashMarker, "http" }` |

请根据你的目标应用程序的协议自行调整这些常量。

## 构建

### 前置条件

- .NET Framework 4.7.2 Developer Pack（或安装了 .NET 桌面开发工作负载的 Visual Studio）
- .NET SDK（用于 `dotnet build`）

### 步骤

```bash
dotnet build -c Release
```

输出：`bin/Release/KeyDumper.dll`

将 DLL 复制到目标应用程序的 Mods 目录：

```bash
cp bin/Release/KeyDumper.dll <target_app>/Mods/
```

### 使用本地 MelonLoader 引用

如果需要匹配目标应用程序旁安装的特定 MelonLoader 版本，
请编辑 `KeyDumper.csproj`，将 `PackageReference` 替换为指向你本地
MelonLoader 安装目录的 `<Reference>` 元素。详见 `.csproj` 文件内注释。

## 使用方法

1. 确保目标应用程序已安装 MelonLoader。
2. 将 `KeyDumper.dll` 复制到 Mods 目录。
3. 正常启动应用程序。
4. 触发任意网络活动（登录、刷新档案等）。
5. 打开 `key_dump.txt`，其中包含：
   - `Net.CipherAES` 实例字段（AES Key、IV、混淆参数）
   - 哈希计算输入（API 名称 + 混淆参数）
   - HTTP 请求捕获（URL、请求头、请求体）
   - Net.Packet 状态导出（查询明文、组装后的请求）
   - OperationManager 的 token/baseUri 捕获

## 输出示例

```
===== Net.CipherAES instance fields (via Encrypt) =====
  String AesKey = <32字节密钥明文>
  String AesIV = <16字节IV明文>
  String ObfuscateParam = <8字节混淆参数>
  Int32 KEY_SIZE = 32
  ...
===== Hash input captured (HashAlgorithm.ComputeHash) =====
  Full input = GetGameSettingApiGameTag8bF76dE9
  API name   = GetGameSettingApi
  ObfuscateParam (after salt) = 8bF76dE9
```

## 安全提示

输出文件（`key_dump.txt`）包含明文形式的加密密钥。
该文件仅可用于你拥有或被授权测试的应用程序的协议分析与个人研究，
使用后请及时删除。**密钥不得离开你的设备。**

## 免责声明

本软件按"现状"提供，不提供任何形式的保证。作者不对你的账号、
数据或设备造成的任何损害负责。使用风险自负。
你需自行确保遵守所有适用的法律法规及服务条款。

## 许可证

MIT License，详见 [LICENSE](LICENSE)。
