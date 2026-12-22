# mdc

[Melodia](https://github.com/ShuiGongYU/Melodia) 的按需下载组件：按文件偏移解密 QMC2 格式（`.mflac` / `.mgg`）音频。

只解密服务端为当前账号下发了 ekey 的文件。本组件不获取链接与 ekey，也不生成任何账号凭据或权益。

算法思路来源于公开研究（unlock-music、qmc2-rust 及其衍生实现）。

## 构建

需要 Rust 1.89 或更高版本，无第三方依赖。

```sh
cargo test
cargo build --release
```

Android（以 arm64 为例，其余目标换用对应的 clang）：

```sh
rustup target add aarch64-linux-android
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang"
cargo build --release --target aarch64-linux-android
```

推送 `v*` tag 后由 CI 构建全部平台产物，并连同 `component.json` 发布到 Releases。`minAppVersion` 取自仓库变量 `MIN_APP_VERSION`。

## ABI（版本 1）

```c
uint32_t mdc_abi_version(void);
void*    mdc_session_open(const uint8_t* ekey, size_t ekey_len, int32_t* err);
int32_t  mdc_session_decrypt(void* s, uint64_t offset, uint8_t* buf, size_t len);
int64_t  mdc_audio_length(void* s, uint64_t file_size, const uint8_t* tail, size_t tail_len);
void     mdc_session_close(void* s);
```

- `ekey` 为接口返回的 ekey 字符串字节
- `mdc_session_decrypt` 原地解密，返回 0 表示成功
- `mdc_audio_length` 的 `tail` 取文件末尾最多 8192 字节；参数非法时返回负的错误码
- 会话只读，可并发解密；关闭时不能有进行中的调用

| 错误码 | 含义 |
|---|---|
| 1 | ekey 非法 Base64 |
| 2 | V2 外层解包失败 |
| 3 | 派生密钥长度非法 |
| 4 | TEA 填充校验失败 |
| 5 | 空密钥 |
| 6 | 参数非法（空指针、越界） |
| -1 | 内部错误 |

Android 产物另导出 `com.lin0721.linmusic.core.player.decrypt.NativeDecryptBridge` 的 JNI 函数。`lastOpenError` 按线程记录，须与 `open` 在同一线程读取。

## 可识别的尾部

`musicex`、`QTag`、`STag`、V1 内嵌密钥区（不超过 4096 字节）。其余情况视为无附加数据。

## 许可证

GPL-3.0-or-later
