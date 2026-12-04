# BFE-safeline-module

在 BFE 中接入 Chaitin SafeLine WAF，对 HTTP 请求进行检测，并按检测结果拦截恶意请求。

## 依赖要求

- Go 1.16 及以上版本
- BFE v1.4.0 及以上版本
- t1k-go v1.6.0，由 Go Modules 自动管理

## 引入插件

在 BFE 主工程目录中操作。使用 Go 1.16 时，需先执行以下命令：
t1k-go v1.6.0 默认依赖的 xerrors 构建标签不兼容 Go 1.16；以下规则选择兼容版本。
Go Modules 不会继承插件的 `replace`，因此需要在主工程设置：

```sh
go mod edit -replace=golang.org/x/xerrors=golang.org/x/xerrors@v0.0.0-20200804184101-5ec99f83aff1
```

安装插件：

```sh
go get github.com/chaitin/BFE-safeline-module/mod_safeline_waf_detection@v1.0.0
```

在 `bfe_modules/bfe_modules.go` 中添加 import：

```go
import safeline "github.com/chaitin/BFE-safeline-module/mod_safeline_waf_detection"
```

将插件实例加入该文件已有的 `moduleList`：

```go
safeline.NewModuleSafelineWaf(),
```

将本仓库的配置文件复制到 BFE 配置目录：

```sh
mkdir -p conf/mod_safeline_waf_detection
cp /path/to/BFE-safeline-module/mod_safeline_waf_detection.conf conf/mod_safeline_waf_detection/
```

填写检测服务地址，并在 `conf/bfe.conf` 的 `[Server]` 中启用插件；已有其他模块时，将本插件追加到原模块列表：

```ini
[Server]
Modules = mod_safeline_waf_detection
```

完成注册后执行 `go mod tidy`，再按 BFE 的构建流程编译。使用 vendor 的工程还需执行 `go mod vendor`。

也可以将插件目录复制到 BFE 的 `bfe_modules/` 下，使用本地包路径注册。
这种方式需在 BFE 主工程执行 `go get github.com/chaitin/t1k-go@v1.6.0`，再更新依赖并构建。
使用 Go 1.16 时，同样需要先设置上述 xerrors 替换规则。

## 配置

配置文件：`conf/mod_safeline_waf_detection/mod_safeline_waf_detection.conf`。

```ini
[basic]
SafelineAddress="127.0.0.1:8000"
ReqTimeOut=60000
DetectConn=9
MaxDetectBodySize=0
SafelineDetectBlockCode=403

[log]
LogPrefix=safeline_waf
LogDir=../log
RotateWhen=NEXTHOUR
BackUpCount=24
```

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `SafelineAddress` | 无 | 必填，检测服务的 `host:port` |
| `ReqTimeOut` | `60000` | 检测总超时，单位毫秒，包含取池、拨号及检测服务读写，不包含此前的客户端 body 读取；`0` 使用默认值 |
| `DetectConn` | `9` | 检测连接池大小，正整数；`0` 使用默认值 |
| `MaxDetectBodySize` | `0` | 最大送检 body 字节数，范围 `0..4294967295`；`0` 全量检测，正数只检测指定长度的前缀 |
| `SafelineDetectBlockCode` | `403` | 命中阻断策略时返回的 HTTP 状态码 |

例如，设置 `MaxDetectBodySize=1048576` 可检测 body 的前 1 MiB。超过上限的部分不参与检测；放行后仍转发完整 body。

## 使用示例

启动已注册插件并配置路由的 BFE 后，向其监听地址发送请求：

```sh
# 普通请求
curl -i http://127.0.0.1:8080/

# 攻击检测示例，是否阻断取决于检测服务的策略
curl -i 'http://127.0.0.1:8080/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'
```

命中阻断策略时默认返回 HTTP 403，响应体包含可用于定位攻击日志的 `safeline-event-id`。

## 运行行为

- 仅检测请求。检测使用原始请求 URI，业务转发仍使用 BFE 的路由和 rewrite 结果。
- 启动时预建检测连接。连接失败时，BFE 继续启动但不启用 WAF；检测服务恢复后需重启 BFE。
- 运行期间检测超时或发生检测错误时，请求继续转发。客户端 body 读取超时由 BFE 的 HTTP 配置负责。
- 连接池复用检测连接，不发送周期心跳；失效连接由 SDK 检查、淘汰和按需重建。

## 开发与验证

```sh
go test -race ./...
```

正式版本的改动及原因见 [CHANGELOG.md](CHANGELOG.md)。

## 发布与下载

在 [GitHub Releases](https://github.com/chaitin/BFE-safeline-module/releases) 下载插件发布包及校验文件：

- `BFE-safeline-module-v1.0.0.tar.gz`：插件源码、配置示例、go.mod/go.sum、README 和 CHANGELOG，不包含完整 BFE 二进制。
- `SHA256SUMS`：压缩包的 SHA256 校验值。

```sh
sha256sum -c SHA256SUMS
tar -xzf BFE-safeline-module-v1.0.0.tar.gz
```

维护者发布时，先在 CHANGELOG 中记录对应版本及改动原因，再推送同版本 tag：

```sh
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin v1.0.0
```

CI 会先执行 Go 1.16、1.17、1.20 的 race 测试，再打包并上传对应 GitHub Release，发布说明取自 CHANGELOG 的对应版本。
普通分支和 PR 也会测试、打包，可从 Actions 的 `plugin-release` artifact 检查发布内容，不会创建 Release。
