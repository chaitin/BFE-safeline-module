# BFE-safeline-module

BFE 的 Chaitin SafeLine WAF 请求检测模块。SDK 通过 Go Modules 引用 t1k-go，
本仓库只保留 BFE 请求适配、配置、监控和阻断响应，不再内嵌 SDK 副本。

## 依赖要求

- Go 1.17 及以上版本
- BFE v1.2.0 及以上版本
- t1k-go 版本以本仓库 go.mod 为准；修复完成但尚未发布 tag 时固定到修复提交的伪版本

## 通过 Go Modules 接入 BFE

正式 tag 发布前，当前 SDK 修复位于个人 fork，保留官方 module path。
Go 不会继承依赖模块的 replace，因此在 BFE 主工程中先添加与本仓库 go.mod
相同的 t1k-go 远端替换规则，再引入本模块：

```sh
go mod edit -replace=github.com/chaitin/t1k-go=github.com/sanWenyua/t1k-go@v0.0.0-20261203095658-c0ace3a5d1e9
go get github.com/chaitin/BFE-safeline-module/mod_safeline_waf_detection@codex/fix-sdk-lifecycle
```

在 BFE 的模块注册文件中增加 import，并把模块实例添加到 moduleList：

```go
import safeline "github.com/chaitin/BFE-safeline-module/mod_safeline_waf_detection"

// 在 moduleList 中添加：
safeline.NewModuleSafelineWaf()
```

将 mod_safeline_waf_detection.conf 放入
BFE 的 conf/mod_safeline_waf_detection/ 目录并填写 SafelineAddress，
在 BFE 的 conf/bfe.conf 的 Server 配置中启用：

```ini
Modules = mod_safeline_waf_detection
```

然后正常构建 BFE。依赖由 BFE 主工程的 go.mod/go.sum 解析，使用 vendor 的工程需重新生成 vendor。

也可以继续复制 mod_safeline_waf_detection 目录到 BFE 的 bfe_modules 目录，
使用原有本地 import 路径注册；这种接入方式需要在 BFE 主工程中另行添加
本仓库 go.mod 指定的 t1k-go 版本和上述远端替换规则，复制插件源码本身不会复制根目录的依赖声明。

官方修复 tag 发布后，在 BFE 主工程移除 t1k-go 的 replace 并升级到该 tag；
本仓库的 go.mod/go.sum 也应同步更新。当前固定提交用于本轮后续测试，不自动追随 fork 分支。
如果 tag 仍发布在个人 fork，则更新上述 replace 的 fork 版本，并同步更新本仓库依赖。

## 配置

```ini
[basic]
SafelineAddress="127.0.0.1:8000"

# 检测总超时，单位毫秒，默认 60000；不包含调用 SDK 前的客户端 body 读取
# ReqTimeOut=60000

# 检测连接池大小，默认 9，必须为正数
# DetectConn=9

# 最大送检 body 字节数，默认 0 表示全量；例如 1048576 表示 1 MiB
# MaxDetectBodySize=0

# 阻断响应状态码，默认 403
# SafelineDetectBlockCode=403

[log]
# LogPrefix=safeline_waf
# LogDir=../log
# RotateWhen=NEXTHOUR
# BackUpCount=24
```

## 检测行为

- 当前模块仅调用请求检测；检测端初始化会预建全部连接。连接失败时记录错误、清理连接并跳过 WAF 回调注册，BFE 继续启动，沿用原启动策略；该次启动不会自动恢复 WAF。
- 请求检测同步执行，取池、内置拨号及 WAF 读写支持取消，检测结束后再释放请求资源。
- 请求沿用 ReqTimeOut 配置；内置拨号默认 3 秒，业务连接池不再发送定时心跳。
- Linux/macOS 等支持的平台上，SDK 复用原生 TCP 连接前会非阻塞检查已收到的 FIN/RST，丢弃失效空闲连接，优先使用其他健康连接，再按需重建；此检查不发送心跳。
- 复用连接写失败且本次累计写出 0 字节时，SDK 在原总超时内重连并尝试一次；已写出任何数据或读取响应失败时直接返回错误，避免重复检测。
- 缺失或冲突的检测判定返回错误；检测错误时按原有策略继续转发，不伪造攻击判定。
- MaxDetectBodySize 默认 0，保持全量 body 检测；可设置为 1～4294967295 字节。正数限制 BFE 预读取和 SDK 送检长度，达到上限继续检测已读取内容，不自动拒绝请求或跳过检测。
- 送检范围之外的 body 不参与检测。放行后按“已读取前缀＋剩余原始流”转发完整 body，保留转发 header、已知的原始 Content-Length 和原始 body 的 Close 责任；未新增协议响应大小上限。
- 已解码的 body 直接交给 SDK，避免再次解析 chunked framing。
- 检测 URL 根据原始 RequestURI 构造，前置 rewrite 不会改变 WAF 的 URI 检测对象；业务转发仍使用 BFE 重写后的 URL。
- Scheme 来自接入 TLS 状态；HTTP 协议版本、客户端地址和可用的本地连接地址分别填充。
- 阻断时默认返回 HTTP 403，响应体包含 safeline-event-id，可用于定位 WAF 攻击日志。

## 验证

本仓库可独立执行：

```sh
go test -race ./...
```

复制接入时，在 BFE 主工程中执行：

```sh
go test -race ./bfe_modules/mod_safeline_waf_detection/...
```

模块回归覆盖超时后恢复、body 原文与 Close 责任、chunked body 和 HTTP/2 TLS/IPv6 元数据。
连接池、协议和 SDK 生命周期测试统一由 t1k-go 仓库维护。
