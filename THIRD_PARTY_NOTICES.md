<!-- @author kongweiguang -->

# TaoVM 第三方许可证声明

## 许可证审计（请先阅读）
**醒目审计结论：GPL/AGPL 表达式命中 1 个第三方包，LGPL 表达式命中 2 个；AGPL 0 个、SSPL 0 个、未声明许可证 0 个。**

以上命中均来自双许可或多许可表达式，不代表必须选择 Copyleft 选项；实际使用、修改或再分发时仍应选择并遵守适用的许可证。下表箭头从被依赖包指向依赖方，只列代表性链路；完整反向依赖树见文末附录。

| 包 | 版本 | Cargo metadata 许可证字段 | 代表性依赖路径 |
|---|---:|---|---|
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | r-efi@5.3.0 ← getrandom@0.3.4 ← taovm-control@0.1.0 |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | r-efi@7.2.0 ← getrandom@0.4.4 ← uuid@1.29.3 ← taovm-domain@0.1.0 |
| self_cell | 1.3.0 | Apache-2.0 OR GPL-2.0-only | self_cell@1.3.0 ← cosmic-text@0.19.0 ← gpui-pre-wgpu@0.3.14 ← gpui-pre-linux@0.3.14 ← gpui-pre-platform@0.3.14 ← gpui-kit@0.11.0 ← taovm-desktop@0.1.0 |

为覆盖目标特定依赖，反向树使用 `cargo tree --locked --target all -i <包名>@<版本>`；其范围比当前主机二进制实际链接范围更宽。

## 许可证分布统计

数据来源为仓库根目录真实执行的 `cargo metadata --locked --format-version 1`。共分析 857 个第三方包，排除 30 个本地 `workspace_members`；范围包括 Cargo 元数据返回的正常、构建、开发及目标特定依赖，不等同于某一发布二进制的实际链接清单。

| 审计项 | 包数量 |
|---|---:|
| GPL（不含 AGPL/LGPL）表达式命中 | 1 |
| AGPL 表达式命中 | 0 |
| LGPL 表达式命中 | 2 |
| SSPL 表达式命中 | 0 |
| 未声明许可证 | 0 |
| 未提供仓库 URL（表中显示“—”） | 4 |

### 按 Cargo metadata 原始许可证字段统计

以下统计保留 `OR`、`AND`、`WITH` 及少量旧式 `/` 写法，不拆分或归一化表达式。

| 许可证字段 | 包数量 |
|---|---:|
| MIT OR Apache-2.0 | 398 |
| MIT | 181 |
| Apache-2.0 OR MIT | 69 |
| Apache-2.0 | 38 |
| MIT/Apache-2.0 | 38 |
| Unicode-3.0 | 22 |
| Zlib OR Apache-2.0 OR MIT | 21 |
| Unlicense OR MIT | 13 |
| BSD-3-Clause | 9 |
| MIT OR Apache-2.0 OR Zlib | 9 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 5 |
| ISC | 5 |
| Apache-2.0 OR ISC OR MIT | 4 |
| Apache-2.0/MIT | 4 |
| BSD-2-Clause | 4 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 3 |
| MPL-2.0 | 3 |
| Zlib | 3 |
| 0BSD | 2 |
| BSD-2-Clause OR Apache-2.0 OR MIT | 2 |
| BSD-3-Clause OR Apache-2.0 | 2 |
| BSL-1.0 | 2 |
| MIT / Apache-2.0 | 2 |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 2 |
| MIT OR Zlib OR Apache-2.0 | 2 |
| Unlicense/MIT | 2 |
| (Apache-2.0 OR MIT) AND BSD-3-Clause | 1 |
| (MIT OR Apache-2.0) AND NCSA | 1 |
| 0BSD OR MIT OR Apache-2.0 | 1 |
| Apache-2.0 / MIT | 1 |
| Apache-2.0 AND ISC | 1 |
| Apache-2.0 OR BSL-1.0 | 1 |
| Apache-2.0 OR GPL-2.0-only | 1 |
| BSD-2-Clause OR MIT OR Apache-2.0 | 1 |
| CC0-1.0 | 1 |
| CC0-1.0 OR Apache-2.0 | 1 |
| CC0-1.0 OR MIT-0 OR Apache-2.0 | 1 |
| CDLA-Permissive-2.0 | 1 |

## 第三方 crate 清单

按 crate 名称、版本排序。许可证与仓库 URL 均直接取自上述 Cargo metadata；没有仓库 URL 时显示“—”。

| Crate | 版本 | SPDX 许可证（metadata 原始值） | 仓库 URL |
|---|---:|---|---|
| accesskit | 0.24.1 | MIT OR Apache-2.0 | <https://github.com/AccessKit/accesskit> |
| accesskit_atspi_common | 0.19.1 | MIT OR Apache-2.0 | <https://github.com/AccessKit/accesskit> |
| accesskit_consumer | 0.38.0 | MIT OR Apache-2.0 | <https://github.com/AccessKit/accesskit> |
| accesskit_macos | 0.26.3 | MIT OR Apache-2.0 | <https://github.com/AccessKit/accesskit> |
| accesskit_unix | 0.22.1 | MIT OR Apache-2.0 | <https://github.com/AccessKit/accesskit> |
| accesskit_windows | 0.34.0 | MIT OR Apache-2.0 | <https://github.com/AccessKit/accesskit> |
| addr2line | 0.27.1 | Apache-2.0 OR MIT | <https://github.com/gimli-rs/addr2line> |
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | <https://github.com/oyvindln/adler2> |
| aead | 0.6.1 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| aes | 0.8.4 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/block-ciphers> |
| aho-corasick | 1.1.5 | Unlicense OR MIT | <https://github.com/BurntSushi/aho-corasick> |
| aligned | 0.4.3 | MIT OR Apache-2.0 | <https://github.com/rust-embedded-community/aligned> |
| aligned-vec | 0.6.4 | MIT | <https://github.com/sarah-ek/aligned-vec/> |
| allocator-api2 | 0.2.22 | MIT OR Apache-2.0 | <https://github.com/zakarumych/allocator-api2> |
| android_system_properties | 0.1.7 | MIT OR Apache-2.0 | <https://github.com/nical/android_system_properties> |
| annotate-snippets | 0.12.18 | MIT OR Apache-2.0 | <https://github.com/rust-lang/annotate-snippets-rs> |
| anstream | 1.0.1 | MIT OR Apache-2.0 | <https://github.com/rust-cli/anstyle.git> |
| anstyle | 1.0.15 | MIT OR Apache-2.0 | <https://github.com/rust-cli/anstyle.git> |
| anstyle-parse | 1.0.1 | MIT OR Apache-2.0 | <https://github.com/rust-cli/anstyle.git> |
| anstyle-query | 1.1.6 | MIT OR Apache-2.0 | <https://github.com/rust-cli/anstyle.git> |
| anstyle-wincon | 3.0.12 | MIT OR Apache-2.0 | <https://github.com/rust-cli/anstyle.git> |
| anyhow | 1.0.105 | MIT OR Apache-2.0 | <https://github.com/dtolnay/anyhow> |
| arbitrary | 1.5.0 | MIT OR Apache-2.0 | <https://github.com/rust-fuzz/arbitrary/> |
| arboard | 3.6.1 | MIT OR Apache-2.0 | <https://github.com/1Password/arboard> |
| arc-swap | 1.9.5 | MIT OR Apache-2.0 | <https://github.com/vorner/arc-swap> |
| arg_enum_proc_macro | 0.3.4 | MIT | <https://github.com/lu-zero/arg_enum_proc_macro> |
| arraydeque | 0.5.1 | MIT/Apache-2.0 | <https://github.com/andylokandy/arraydeque> |
| arrayref | 0.3.9 | BSD-2-Clause | <https://github.com/droundy/arrayref> |
| arrayvec | 0.7.9 | MIT OR Apache-2.0 | <https://github.com/bluss/arrayvec> |
| as-slice | 0.2.1 | MIT OR Apache-2.0 | <https://github.com/japaric/as-slice> |
| ash | 0.38.0+1.3.281 | MIT OR Apache-2.0 | <https://github.com/ash-rs/ash> |
| ashpd | 0.13.13 | MIT | <https://github.com/bilelmoussaoui/ashpd> |
| asn1-rs | 0.7.2 | MIT OR Apache-2.0 | <https://github.com/rusticata/asn1-rs.git> |
| asn1-rs-derive | 0.6.0 | MIT OR Apache-2.0 | <https://github.com/rusticata/asn1-rs.git> |
| asn1-rs-impl | 0.2.0 | MIT/Apache-2.0 | <https://github.com/rusticata/asn1-rs.git> |
| async-broadcast | 0.7.2 | MIT OR Apache-2.0 | <https://github.com/smol-rs/async-broadcast> |
| async-channel | 2.5.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-channel> |
| async-executor | 1.14.1 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-executor> |
| async-fs | 2.3.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-fs> |
| async-io | 2.6.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-io> |
| async-lock | 3.5.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-lock> |
| async-net | 2.0.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-net> |
| async-process | 2.6.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-process> |
| async-recursion | 1.2.0 | MIT OR Apache-2.0 | <https://github.com/dcchut/async-recursion> |
| async-signal | 0.2.15 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-signal> |
| async-task | 4.8.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/async-task> |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | <https://github.com/dtolnay/async-trait> |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT | <https://github.com/smol-rs/atomic-waker> |
| atspi | 0.29.0 | Apache-2.0 OR MIT | <https://github.com/odilia-app/atspi> |
| atspi-common | 0.13.0 | Apache-2.0 OR MIT | <https://github.com/odilia-app/atspi> |
| atspi-proxies | 0.13.0 | Apache-2.0 OR MIT | <https://github.com/odilia-app/atspi> |
| autocfg | 1.5.1 | Apache-2.0 OR MIT | <https://github.com/cuviper/autocfg> |
| av-scenechange | 0.14.1 | MIT | <https://github.com/rust-av/av-scenechange> |
| av1-grain | 0.2.5 | BSD-2-Clause | <https://github.com/rust-av/av1-grain> |
| avif-serialize | 0.8.9 | BSD-3-Clause | <https://github.com/kornelski/avif-serialize> |
| backtrace | 0.3.77 | MIT OR Apache-2.0 | <https://github.com/rust-lang/backtrace-rs> |
| base62 | 2.2.6 | MIT | <https://github.com/fbernier/base62> |
| base64 | 0.22.1 | MIT OR Apache-2.0 | <https://github.com/marshallpierce/rust-base64> |
| base64 | 0.23.1 | MIT OR Apache-2.0 | <https://github.com/marshallpierce/rust-base64> |
| bit_field | 0.10.4 | MIT OR Apache-2.0 | <https://github.com/phil-opp/rust-bit-field> |
| bit-set | 0.10.0 | Apache-2.0 OR MIT | <https://github.com/contain-rs/bit-set> |
| bit-vec | 0.9.1 | Apache-2.0 OR MIT | <https://github.com/contain-rs/bit-vec> |
| bitflags | 1.3.2 | MIT/Apache-2.0 | <https://github.com/bitflags/bitflags> |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | <https://github.com/bitflags/bitflags> |
| bitstream-io | 4.10.0 | MIT/Apache-2.0 | <https://github.com/tuffy/bitstream-io> |
| block | 0.1.6 | MIT | <http://github.com/SSheldon/rust-block> |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| block-buffer | 0.12.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| block-padding | 0.3.3 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| block2 | 0.5.1 | MIT | <https://github.com/madsmtm/objc2> |
| block2 | 0.6.2 | MIT | <https://github.com/madsmtm/objc2> |
| blocking | 1.7.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/blocking> |
| bstr | 1.14.0 | MIT OR Apache-2.0 | <https://github.com/BurntSushi/bstr> |
| built | 0.8.1 | MIT | <https://github.com/lukaslueg/built> |
| bumpalo | 3.20.4 | MIT OR Apache-2.0 | <https://github.com/fitzgen/bumpalo> |
| bytemuck | 1.25.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/Lokathor/bytemuck> |
| bytemuck_derive | 1.12.1 | Zlib OR Apache-2.0 OR MIT | <https://github.com/Lokathor/bytemuck> |
| byteorder | 1.5.1 | Unlicense OR MIT | <https://github.com/BurntSushi/byteorder> |
| byteorder-lite | 0.1.0 | Unlicense OR MIT | <https://github.com/image-rs/byteorder-lite> |
| bytes | 1.12.2 | MIT | <https://github.com/tokio-rs/bytes> |
| calloop | 0.14.5 | MIT | <https://github.com/Smithay/calloop> |
| calloop-wayland-source | 0.4.2 | MIT | <https://github.com/smithay/calloop-wayland-source> |
| cbc | 0.1.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/block-modes> |
| cbindgen | 0.28.0 | MPL-2.0 | <https://github.com/mozilla/cbindgen> |
| cc | 1.14.0 | MIT OR Apache-2.0 | <https://github.com/rust-lang/cc-rs> |
| cfg_aliases | 0.2.2 | MIT | <https://github.com/katharostech/cfg_aliases> |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | <https://github.com/rust-lang/cfg-if> |
| chacha20 | 0.10.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/stream-ciphers> |
| chacha20poly1305 | 0.11.0 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/AEADs> |
| chrono | 0.4.46 | MIT OR Apache-2.0 | <https://github.com/chronotope/chrono> |
| cipher | 0.4.4 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| cipher | 0.5.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| clap | 4.6.10 | MIT OR Apache-2.0 | <https://github.com/clap-rs/clap> |
| clap_builder | 4.6.10 | MIT OR Apache-2.0 | <https://github.com/clap-rs/clap> |
| clap_derive | 4.6.9 | MIT OR Apache-2.0 | <https://github.com/clap-rs/clap> |
| clap_lex | 1.1.2 | MIT OR Apache-2.0 | <https://github.com/clap-rs/clap> |
| clipboard-win | 5.5.0 | BSL-1.0 | <https://github.com/DoumanAsh/clipboard-win> |
| cmov | 0.5.4 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/utils> |
| cocoa | 0.25.0 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| cocoa-foundation | 0.1.2 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| codespan-reporting | 0.13.1 | Apache-2.0 | <https://github.com/brendanzab/codespan> |
| color_quant | 1.1.0 | MIT | <https://github.com/image-rs/color_quant.git> |
| colorchoice | 1.0.6 | MIT OR Apache-2.0 | <https://github.com/rust-cli/anstyle.git> |
| concurrent-queue | 2.5.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/concurrent-queue> |
| console_error_panic_hook | 0.1.7 | Apache-2.0/MIT | <https://github.com/rustwasm/console_error_panic_hook> |
| const-oid | 0.10.3 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/formats> |
| convert_case | 0.10.0 | MIT | <https://github.com/rutrum/convert-case> |
| core_detect | 1.0.0 | MIT/Apache-2.0 | <https://github.com/thomcc/core_detect> |
| core_maths | 0.1.1 | MIT | <https://github.com/robertbastian/core_maths> |
| core-foundation | 0.10.1 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-foundation | 0.9.4 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-graphics | 0.23.2 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-graphics | 0.24.0 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-graphics-helmer-fork | 0.24.0 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-graphics-types | 0.1.3 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-graphics-types | 0.2.0 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| core-text | 21.0.0 | MIT OR Apache-2.0 | <https://github.com/servo/core-foundation-rs> |
| cosmic-text | 0.19.0 | MIT OR Apache-2.0 | <https://github.com/pop-os/cosmic-text> |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| cpufeatures | 0.3.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | <https://github.com/srijs/rust-crc32fast> |
| crossbeam-deque | 0.8.8 | MIT OR Apache-2.0 | <https://github.com/crossbeam-rs/crossbeam> |
| crossbeam-epoch | 0.9.21 | MIT OR Apache-2.0 | <https://github.com/crossbeam-rs/crossbeam> |
| crossbeam-utils | 0.8.23 | MIT OR Apache-2.0 | <https://github.com/crossbeam-rs/crossbeam> |
| crunchy | 0.2.4 | MIT | <https://github.com/eira-fransham/crunchy> |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| crypto-common | 0.2.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| ctor | 1.0.14 | Apache-2.0 OR MIT | <https://github.com/mmastrac/linktime> |
| ctutils | 0.4.8 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/utils> |
| data-encoding | 2.11.1 | MIT | <https://github.com/ia0/data-encoding> |
| data-url | 0.3.2 | MIT OR Apache-2.0 | <https://github.com/servo/rust-url> |
| der-parser | 10.0.0 | MIT OR Apache-2.0 | <https://github.com/rusticata/der-parser.git> |
| deranged | 0.5.9 | MIT OR Apache-2.0 | <https://github.com/jhpratt/deranged> |
| derive_more | 2.1.1 | MIT | <https://github.com/JelteF/derive_more> |
| derive_more-impl | 2.1.1 | MIT | <https://github.com/JelteF/derive_more> |
| digest | 0.10.7 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| digest | 0.11.3 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| dirs | 5.0.1 | MIT OR Apache-2.0 | <https://github.com/soc/dirs-rs> |
| dirs | 6.0.0 | MIT OR Apache-2.0 | <https://github.com/soc/dirs-rs> |
| dirs-sys | 0.4.1 | MIT OR Apache-2.0 | <https://github.com/dirs-dev/dirs-sys-rs> |
| dirs-sys | 0.5.0 | MIT OR Apache-2.0 | <https://github.com/dirs-dev/dirs-sys-rs> |
| dispatch | 0.2.0 | MIT | <http://github.com/SSheldon/rust-dispatch> |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | <https://github.com/yaahc/displaydoc> |
| dlib | 0.5.3 | MIT | <https://github.com/elinorbgr/dlib> |
| document-features | 0.2.12 | MIT OR Apache-2.0 | <https://github.com/slint-ui/document-features> |
| downcast-rs | 1.2.1 | MIT/Apache-2.0 | <https://github.com/marcianx/downcast-rs> |
| dunce | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 | <https://gitlab.com/kornelski/dunce> |
| dwrote | 0.11.5 | MPL-2.0 | <https://github.com/servo/dwrote-rs> |
| dyn-clone | 1.0.20 | MIT OR Apache-2.0 | <https://github.com/dtolnay/dyn-clone> |
| either | 1.19.0 | MIT OR Apache-2.0 | <https://github.com/rayon-rs/either> |
| embed-resource | 3.0.12 | MIT | <https://github.com/nabijaczleweli/rust-embed-resource> |
| encoding_rs | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause | <https://github.com/hsivonen/encoding_rs> |
| encoding_rs_io | 0.1.8 | MIT OR Apache-2.0 | <https://github.com/BurntSushi/encoding_rs_io> |
| endi | 1.1.1 | MIT | <https://github.com/zeenix/endi> |
| enum-iterator | 2.3.0 | 0BSD | <https://github.com/stephaneyfx/enum-iterator.git> |
| enum-iterator-derive | 1.5.0 | 0BSD | <https://github.com/stephaneyfx/enum-iterator.git> |
| enumflags2 | 0.7.12 | MIT OR Apache-2.0 | <https://github.com/meithecatte/enumflags2> |
| enumflags2_derive | 0.7.12 | MIT OR Apache-2.0 | <https://github.com/meithecatte/enumflags2> |
| enumn | 0.1.14 | MIT OR Apache-2.0 | <https://github.com/dtolnay/enumn> |
| equator | 0.4.2 | MIT | <https://github.com/sarah-ek/equator/> |
| equator-macro | 0.4.2 | MIT | <https://github.com/sarah-ek/equator/> |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | <https://github.com/indexmap-rs/equivalent> |
| errno | 0.3.15 | MIT OR Apache-2.0 | <https://github.com/lambda-fairy/rust-errno> |
| error-code | 3.4.0 | BSL-1.0 | <https://github.com/DoumanAsh/error-code> |
| etagere | 0.2.15 | MIT/Apache-2.0 | <https://github.com/nical/etagere> |
| euclid | 0.22.14 | MIT OR Apache-2.0 | <https://github.com/servo/euclid> |
| event-listener | 5.4.2 | Apache-2.0 OR MIT | <https://github.com/smol-rs/event-listener> |
| event-listener-strategy | 0.5.4 | Apache-2.0 OR MIT | <https://github.com/smol-rs/event-listener-strategy> |
| exr | 1.74.3 | BSD-3-Clause | <https://github.com/johannesvollmer/exrs> |
| fallible-iterator | 0.3.0 | MIT/Apache-2.0 | <https://github.com/sfackler/rust-fallible-iterator> |
| fallible-streaming-iterator | 0.1.9 | MIT/Apache-2.0 | <https://github.com/sfackler/fallible-streaming-iterator> |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/fastrand> |
| fax | 0.2.7 | MIT | <https://github.com/pdf-rs/fax> |
| fdeflate | 0.3.7 | MIT OR Apache-2.0 | <https://github.com/image-rs/fdeflate> |
| filedescriptor | 0.8.3 | MIT | <https://github.com/wezterm/wezterm> |
| find-msvc-tools | 0.1.18 | MIT OR Apache-2.0 | <https://github.com/rust-lang/cc-rs> |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | <https://github.com/rust-lang/flate2-rs> |
| float-cmp | 0.9.0 | MIT | <https://github.com/mikedilger/float-cmp> |
| float-ord | 0.3.2 | MIT / Apache-2.0 | <https://github.com/notriddle/rust-float-ord> |
| fluent-uri | 0.1.4 | MIT | <https://github.com/yescallop/fluent-uri-rs> |
| flume | 0.12.0 | Apache-2.0/MIT | <https://github.com/zesterer/flume> |
| fnv | 1.0.7 | Apache-2.0 / MIT | <https://github.com/servo/rust-fnv> |
| foldhash | 0.2.0 | Zlib | <https://github.com/orlp/foldhash> |
| font-types | 0.11.3 | MIT OR Apache-2.0 | <https://github.com/googlefonts/fontations> |
| font-types | 0.12.7 | MIT OR Apache-2.0 | <https://github.com/googlefonts/fontations> |
| fontconfig-parser | 0.5.9 | MIT | <https://github.com/Riey/fontconfig-parser> |
| fontdb | 0.23.0 | MIT | <https://github.com/RazrFalcon/fontdb> |
| foreign-types | 0.5.0 | MIT/Apache-2.0 | <https://github.com/sfackler/foreign-types> |
| foreign-types-macros | 0.2.4 | MIT/Apache-2.0 | <https://github.com/sfackler/foreign-types> |
| foreign-types-shared | 0.3.1 | MIT/Apache-2.0 | <https://github.com/sfackler/foreign-types> |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 | <https://github.com/servo/rust-url> |
| freetype-sys | 0.20.1 | MIT | <https://github.com/PistonDevelopers/freetype-sys.git> |
| fs2 | 0.4.3 | MIT/Apache-2.0 | <https://github.com/danburkert/fs2-rs> |
| futf | 0.1.5 | MIT / Apache-2.0 | <https://github.com/servo/futf> |
| futures | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-lite | 2.7.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/futures-lite> |
| futures-macro | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| generic-array | 0.14.7 | MIT | <https://github.com/fizyk20/generic-array.git> |
| gethostname | 1.1.0 | Apache-2.0 | <https://codeberg.org/swsnr/gethostname.rs.git> |
| getrandom | 0.2.17 | MIT OR Apache-2.0 | <https://github.com/rust-random/getrandom> |
| getrandom | 0.3.4 | MIT OR Apache-2.0 | <https://github.com/rust-random/getrandom> |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | <https://github.com/rust-random/getrandom> |
| gif | 0.13.3 | MIT OR Apache-2.0 | <https://github.com/image-rs/image-gif> |
| gif | 0.14.2 | MIT OR Apache-2.0 | <https://github.com/image-rs/image-gif> |
| gimli | 0.34.1 | MIT OR Apache-2.0 | <https://github.com/gimli-rs/gimli> |
| gl_generator | 0.14.0 | Apache-2.0 | <https://github.com/brendanzab/gl-rs/> |
| glob | 0.3.4 | MIT OR Apache-2.0 | <https://github.com/rust-lang/glob> |
| globset | 0.4.22 | Unlicense OR MIT | <https://github.com/BurntSushi/ripgrep/tree/master/crates/globset> |
| globwalk | 0.8.1 | MIT | <https://github.com/gilnaa/globwalk> |
| glow | 0.17.0 | MIT OR Apache-2.0 OR Zlib | <https://github.com/grovesNL/glow> |
| glutin_wgl_sys | 0.6.1 | Apache-2.0 | <https://github.com/rust-windowing/glutin> |
| gpu-allocator | 0.28.0 | MIT OR Apache-2.0 | <https://github.com/Traverse-Research/gpu-allocator> |
| gpui-base | 0.11.0 | Apache-2.0 | <https://github.com/longbridge/gpui-kit> |
| gpui-component | 0.11.0 | Apache-2.0 | <https://github.com/longbridge/gpui-kit> |
| gpui-component-macros | 0.11.0 | Apache-2.0 | — |
| gpui-kit | 0.11.0 | Apache-2.0 | <https://github.com/longbridge/gpui-kit> |
| gpui-kit-assets | 0.11.0 | Apache-2.0 | <https://github.com/longbridge/gpui-kit> |
| gpui-pre | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-apple | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-collections | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-derive-refineable | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-http-client | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-ios | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-linux | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-macos | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-macros | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-platform | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-refineable | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-reqwest | 0.12.15 | MIT OR Apache-2.0 | <https://github.com/seanmonstar/reqwest> |
| gpui-pre-scheduler | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-shared-string | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-sum-tree | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-util | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-web | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-wgpu | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-windows | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-ztracing | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| gpui-pre-ztracing-macro | 0.3.14 | Apache-2.0 | <https://github.com/zed-industries/zed> |
| granit-parser | 1.3.0 | MIT OR Apache-2.0 | <https://github.com/bourumir-wyngs/granit-parser> |
| h2 | 0.4.21 | MIT | <https://github.com/hyperium/h2> |
| half | 2.7.1 | MIT OR Apache-2.0 | <https://github.com/VoidStarKat/half-rs> |
| harfrust | 0.5.2 | MIT | <https://github.com/harfbuzz/harfrust> |
| hash32 | 0.3.1 | MIT OR Apache-2.0 | <https://github.com/japaric/hash32> |
| hashbrown | 0.16.1 | MIT OR Apache-2.0 | <https://github.com/rust-lang/hashbrown> |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | <https://github.com/rust-lang/hashbrown> |
| heapless | 0.9.4 | MIT OR Apache-2.0 | <https://github.com/rust-embedded/heapless> |
| heck | 0.4.1 | MIT OR Apache-2.0 | <https://github.com/withoutboats/heck> |
| heck | 0.5.0 | MIT OR Apache-2.0 | <https://github.com/withoutboats/heck> |
| hermit-abi | 0.5.3 | MIT OR Apache-2.0 | <https://github.com/hermit-os/hermit-rs> |
| hex | 0.4.3 | MIT OR Apache-2.0 | <https://github.com/KokaKiwi/rust-hex> |
| hkdf | 0.12.4 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/KDFs/> |
| hmac | 0.12.1 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/MACs> |
| html5ever | 0.27.0 | MIT OR Apache-2.0 | <https://github.com/servo/html5ever> |
| http | 1.6.0 | MIT OR Apache-2.0 | <https://github.com/hyperium/http> |
| http-body | 1.1.0 | MIT | <https://github.com/hyperium/http-body> |
| http-body-util | 0.1.5 | MIT | <https://github.com/hyperium/http-body> |
| httparse | 1.10.1 | MIT OR Apache-2.0 | <https://github.com/seanmonstar/httparse> |
| hybrid-array | 0.4.16 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/hybrid-array> |
| hyper | 1.13.1 | MIT | <https://github.com/hyperium/hyper> |
| hyper-rustls | 0.27.10 | Apache-2.0 OR ISC OR MIT | <https://github.com/rustls/hyper-rustls> |
| hyper-util | 0.1.22 | MIT | <https://github.com/hyperium/hyper-util> |
| iana-time-zone | 0.1.65 | MIT OR Apache-2.0 | <https://github.com/strawlab/iana-time-zone> |
| iana-time-zone-haiku | 0.1.2 | MIT OR Apache-2.0 | <https://github.com/strawlab/iana-time-zone> |
| icu_collections | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_locale_core | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_locale_fallback | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_locale_fallback_data | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_normalizer | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_properties | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_properties_data | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_provider | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_segmenter | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_segmenter_data | 2.4.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| idna | 1.1.0 | MIT OR Apache-2.0 | <https://github.com/servo/rust-url/> |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | <https://github.com/hsivonen/idna_adapter> |
| ignore | 0.4.35 | Unlicense OR MIT | <https://github.com/BurntSushi/ripgrep/tree/master/crates/ignore> |
| image | 0.25.10 | MIT OR Apache-2.0 | <https://github.com/image-rs/image> |
| image-webp | 0.2.5 | MIT OR Apache-2.0 | <https://github.com/image-rs/image-webp> |
| imagesize | 0.13.0 | MIT | <https://github.com/Roughsketch/imagesize> |
| imagesize | 0.14.0 | MIT | <https://github.com/Roughsketch/imagesize> |
| imgref | 1.12.3 | CC0-1.0 OR Apache-2.0 | <https://github.com/kornelski/imgref> |
| indexmap | 2.15.0 | Apache-2.0 OR MIT | <https://github.com/indexmap-rs/indexmap> |
| inotify | 0.11.5 | ISC | <https://github.com/hannobraun/inotify-rs> |
| inotify-sys | 0.1.8 | ISC | <https://github.com/hannobraun/inotify-sys> |
| inout | 0.1.4 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| inout | 0.2.6 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| instant | 0.1.13 | BSD-3-Clause | <https://github.com/sebcrozet/instant> |
| interpolate_name | 0.2.4 | MIT | <https://github.com/lu-zero/interpolate_name> |
| inventory | 0.3.25 | MIT OR Apache-2.0 | <https://github.com/dtolnay/inventory> |
| ipnet | 2.12.3 | MIT OR Apache-2.0 | <https://github.com/krisprice/ipnet> |
| is_terminal_polyfill | 1.70.2 | MIT OR Apache-2.0 | <https://github.com/polyfill-rs/is_terminal_polyfill> |
| is-docker | 0.2.0 | MIT | <https://github.com/TheLarkInn/is-docker> |
| is-wsl | 0.4.0 | MIT | <https://github.com/TheLarkInn/is-wsl> |
| itertools | 0.11.0 | MIT OR Apache-2.0 | <https://github.com/rust-itertools/itertools> |
| itertools | 0.13.0 | MIT OR Apache-2.0 | <https://github.com/rust-itertools/itertools> |
| itertools | 0.14.0 | MIT OR Apache-2.0 | <https://github.com/rust-itertools/itertools> |
| itoa | 1.0.19 | MIT OR Apache-2.0 | <https://github.com/dtolnay/itoa> |
| jiff | 1.1.1 | Unlicense OR MIT | <https://github.com/BurntSushi/jiff> |
| jiff-core | 1.1.1 | Unlicense OR MIT | <https://github.com/BurntSushi/jiff> |
| jiff-static | 1.1.1 | Unlicense OR MIT | <https://github.com/BurntSushi/jiff> |
| jiff-tzdb | 1.0.0 | Unlicense OR MIT | <https://github.com/BurntSushi/jiff> |
| jiff-tzdb-platform | 1.0.0 | Unlicense OR MIT | <https://github.com/BurntSushi/jiff> |
| jni-sys | 0.3.1 | MIT OR Apache-2.0 | <https://github.com/jni-rs/jni-sys> |
| jni-sys | 0.4.1 | MIT OR Apache-2.0 | <https://github.com/jni-rs/jni-sys> |
| jni-sys-macros | 0.4.1 | MIT OR Apache-2.0 | <https://github.com/jni-rs/jni-sys> |
| jobserver | 0.1.35 | MIT OR Apache-2.0 | <https://github.com/rust-lang/jobserver-rs> |
| js-sys | 0.3.107 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys> |
| khronos_api | 3.1.0 | Apache-2.0 | <https://github.com/brendanzab/gl-rs/> |
| khronos-egl | 6.0.0 | MIT/Apache-2.0 | <https://github.com/timothee-haudebourg/khronos-egl> |
| kqueue | 1.2.1 | MIT | <https://gitlab.com/rust-kqueue/rust-kqueue> |
| kqueue-sys | 1.1.2 | MIT | <https://gitlab.com/rust-kqueue/rust-kqueue-sys> |
| kurbo | 0.11.3 | Apache-2.0 OR MIT | <https://github.com/linebender/kurbo> |
| kurbo | 0.13.1 | Apache-2.0 OR MIT | <https://github.com/linebender/kurbo> |
| lazy_static | 1.5.1 | MIT OR Apache-2.0 | <https://github.com/rust-lang-nursery/lazy-static.rs> |
| lebe | 0.5.3 | BSD-3-Clause | <https://github.com/johannesvollmer/lebe> |
| libc | 0.2.191 | MIT OR Apache-2.0 | <https://github.com/rust-lang/libc> |
| libfuzzer-sys | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | <https://github.com/rust-fuzz/libfuzzer> |
| libloading | 0.8.9 | ISC | <https://github.com/nagisa/rust_libloading/> |
| libm | 0.2.16 | MIT | <https://github.com/rust-lang/compiler-builtins> |
| libredox | 0.1.25 | MIT | <https://gitlab.redox-os.org/redox-os/libredox.git> |
| libsqlite3-sys | 0.40.0 | MIT | <https://github.com/rusqlite/rusqlite> |
| linebender_resource_handle | 0.1.1 | Apache-2.0 OR MIT | <https://github.com/linebender/raw_resource_handle> |
| link-section | 0.19.4 | Apache-2.0 OR MIT | <https://github.com/mmastrac/linktime> |
| linktime-proc-macro | 0.2.3 | Apache-2.0 OR MIT | <https://github.com/mmastrac/linktime> |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/sunfishcode/linux-raw-sys> |
| litemap | 0.8.3 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| litrs | 1.1.0 | MIT OR Apache-2.0 | <https://github.com/LukasKalbertodt/litrs> |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | <https://github.com/Amanieu/parking_lot> |
| log | 0.4.35 | MIT OR Apache-2.0 | <https://github.com/rust-lang/log> |
| loop9 | 0.1.5 | MIT | <https://gitlab.com/kornelski/loop9.git> |
| lru-slab | 0.1.3 | MIT OR Apache-2.0 OR Zlib | <https://github.com/Ralith/lru-slab> |
| lsp-types | 0.97.0 | MIT | <https://github.com/gluon-lang/lsp-types> |
| lyon_geom | 1.0.20 | MIT OR Apache-2.0 | <https://github.com/nical/lyon> |
| lyon_path | 1.0.19 | MIT OR Apache-2.0 | <https://github.com/nical/lyon> |
| mac | 0.1.1 | MIT/Apache-2.0 | <https://github.com/reem/rust-mac.git> |
| mac-notification-sys | 0.6.16 | MIT/Apache-2.0 | <https://github.com/h4llow3En/mac-notification-sys> |
| mach2 | 0.6.0 | BSD-2-Clause OR MIT OR Apache-2.0 | <https://github.com/JohnTitor/mach2> |
| malloc_buf | 0.0.6 | MIT | <https://github.com/SSheldon/malloc_buf> |
| markdown | 1.0.0 | MIT | <https://github.com/wooorm/markdown-rs> |
| markup5ever | 0.12.1 | MIT OR Apache-2.0 | <https://github.com/servo/html5ever> |
| markup5ever_rcdom | 0.3.0 | MIT OR Apache-2.0 | <https://github.com/servo/html5ever> |
| maybe-rayon | 0.1.1 | MIT | <https://github.com/shssoichiro/maybe-rayon> |
| md-5 | 0.10.6 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/hashes> |
| memchr | 2.8.4 | Unlicense OR MIT | <https://github.com/BurntSushi/memchr> |
| memmap2 | 0.9.12 | MIT OR Apache-2.0 | <https://github.com/RazrFalcon/memmap2-rs> |
| memoffset | 0.9.1 | MIT | <https://github.com/Gilnaa/memoffset> |
| mime | 0.3.18 | MIT OR Apache-2.0 | <https://github.com/hyperium/mime> |
| mime_guess | 2.0.5 | MIT | <https://github.com/abonander/mime_guess> |
| minimal-lexical | 0.2.1 | MIT/Apache-2.0 | <https://github.com/Alexhuszagh/minimal-lexical> |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | <https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide> |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | <https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide> |
| mio | 1.2.6 | MIT | <https://github.com/tokio-rs/mio> |
| moxcms | 0.8.2 | BSD-3-Clause OR Apache-2.0 | <https://github.com/awxkee/moxcms.git> |
| multiversion | 0.8.1 | MIT OR Apache-2.0 | <https://github.com/calebzulawski/multiversion> |
| multiversion_no_op | 1.0.0 | Apache-2.0 OR MIT | <https://github.com/hsivonen/multiversion_no_op> |
| multiversion-macros | 0.8.1 | MIT OR Apache-2.0 | <https://github.com/calebzulawski/multiversion> |
| naga | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| naga-types | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| ndk-sys | 0.6.0+11769913 | MIT OR Apache-2.0 | <https://github.com/rust-mobile/ndk> |
| new_debug_unreachable | 1.0.6 | MIT | <https://github.com/mbrubeck/rust-debug-unreachable> |
| no_std_io2 | 0.9.4 | Apache-2.0 OR MIT | <https://github.com/wcampbell0x2a/no-std-io2> |
| nohash-hasher | 0.2.0 | Apache-2.0 OR MIT | <https://github.com/paritytech/nohash-hasher> |
| nom | 7.1.3 | MIT | <https://github.com/Geal/nom> |
| nom | 8.0.0 | MIT | <https://github.com/rust-bakery/nom> |
| noop_proc_macro | 0.3.0 | MIT | <https://github.com/lu-zero/noop_proc_macro> |
| normpath | 1.5.2 | MIT OR Apache-2.0 | <https://github.com/dylni/normpath> |
| notify | 8.2.2 | CC0-1.0 | <https://github.com/notify-rs/notify.git> |
| notify-rust | 4.19.0 | MIT OR Apache-2.0 | <https://github.com/hoodie/notify-rust> |
| notify-types | 2.3.1 | MIT OR Apache-2.0 | <https://github.com/notify-rs/notify.git> |
| ntapi | 0.4.3 | Apache-2.0 OR MIT | <https://github.com/MSxDOS/ntapi> |
| num | 0.4.3 | MIT OR Apache-2.0 | <https://github.com/rust-num/num> |
| num_cpus | 1.17.0 | MIT OR Apache-2.0 | <https://github.com/seanmonstar/num_cpus> |
| num-bigint | 0.4.8 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-bigint> |
| num-bigint-dig | 0.9.1 | MIT/Apache-2.0 | <https://github.com/dignifiedquire/num-bigint> |
| num-complex | 0.4.6 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-complex> |
| num-conv | 0.2.2 | MIT OR Apache-2.0 | <https://github.com/jhpratt/num-conv> |
| num-derive | 0.4.2 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-derive> |
| num-integer | 0.1.47 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-integer> |
| num-iter | 0.1.46 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-iter> |
| num-rational | 0.4.2 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-rational> |
| num-traits | 0.2.19 | MIT OR Apache-2.0 | <https://github.com/rust-num/num-traits> |
| objc | 0.2.7 | MIT | <http://github.com/SSheldon/rust-objc> |
| objc_exception | 0.1.2 | MIT | <http://github.com/SSheldon/rust-objc-exception> |
| objc_id | 0.1.1 | MIT | <http://github.com/SSheldon/rust-objc-id> |
| objc-foundation | 0.1.1 | MIT | <http://github.com/SSheldon/rust-objc-foundation> |
| objc-sys | 0.3.5 | MIT | <https://github.com/madsmtm/objc2> |
| objc2 | 0.5.3 | MIT | <https://github.com/madsmtm/objc2> |
| objc2 | 0.6.5 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-app-kit | 0.2.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-app-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-cloud-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-data | 0.2.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-data | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-foundation | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-graphics | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-image | 0.2.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-image | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-services | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-text | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-core-video | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-encode | 4.1.0 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-foundation | 0.2.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-foundation | 0.3.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-io-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-io-surface | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-metal | 0.2.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-metal | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-quartz-core | 0.2.2 | MIT | <https://github.com/madsmtm/objc2> |
| objc2-quartz-core | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-security | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-ui-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-uniform-type-identifiers | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| objc2-user-notifications | 0.3.2 | Zlib OR Apache-2.0 OR MIT | <https://github.com/madsmtm/objc2> |
| object | 0.40.0 | Apache-2.0 OR MIT | <https://github.com/gimli-rs/object> |
| oid-registry | 0.8.1 | MIT OR Apache-2.0 | <https://github.com/rusticata/oid-registry.git> |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | <https://github.com/matklad/once_cell> |
| once_cell_polyfill | 1.70.2 | MIT OR Apache-2.0 | <https://github.com/polyfill-rs/once_cell_polyfill> |
| oo7 | 0.6.0 | MIT | <https://github.com/linux-credentials/oo7> |
| open | 5.4.5 | MIT | <https://github.com/Byron/open-rs> |
| openssl-probe | 0.2.2 | MIT OR Apache-2.0 | <https://github.com/rustls/openssl-probe> |
| option-ext | 0.2.0 | MPL-2.0 | <https://github.com/soc/option-ext.git> |
| ordered-float | 5.5.1 | MIT | <https://github.com/reem/rust-ordered-float> |
| ordered-stream | 0.2.0 | MIT OR Apache-2.0 | <https://github.com/danieldg/ordered-stream> |
| parking | 2.2.1 | Apache-2.0 OR MIT | <https://github.com/smol-rs/parking> |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | <https://github.com/Amanieu/parking_lot> |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | <https://github.com/Amanieu/parking_lot> |
| paste | 1.0.15 | MIT OR Apache-2.0 | <https://github.com/dtolnay/paste> |
| pastey | 0.1.1 | MIT OR Apache-2.0 | <https://github.com/as1100k/pastey> |
| pastey | 0.2.3 | MIT OR Apache-2.0 | <https://github.com/as1100k/pastey> |
| pathfinder_geometry | 0.5.1 | MIT/Apache-2.0 | <https://github.com/servo/pathfinder> |
| pathfinder_simd | 0.5.7 | MIT OR Apache-2.0 | <https://github.com/servo/pathfinder> |
| pbkdf2 | 0.12.2 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/password-hashes/tree/master/pbkdf2> |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | <https://github.com/servo/rust-url/> |
| phf | 0.11.3 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf | 0.13.1 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_codegen | 0.11.3 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_generator | 0.11.3 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_generator | 0.13.1 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_macros | 0.13.1 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_shared | 0.11.3 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_shared | 0.13.1 | MIT | <https://github.com/rust-phf/rust-phf> |
| pico-args | 0.5.0 | MIT | <https://github.com/RazrFalcon/pico-args> |
| pin-project | 1.2.0 | Apache-2.0 OR MIT | <https://github.com/taiki-e/pin-project> |
| pin-project-internal | 1.2.0 | Apache-2.0 OR MIT | <https://github.com/taiki-e/pin-project> |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | <https://github.com/taiki-e/pin-project-lite> |
| piper | 0.2.5 | MIT OR Apache-2.0 | <https://github.com/smol-rs/piper> |
| pkg-config | 0.3.34 | MIT OR Apache-2.0 | <https://github.com/rust-lang/pkg-config-rs> |
| plist | 1.10.5 | MIT | <https://github.com/ebarnard/rust-plist/> |
| png | 0.17.16 | MIT OR Apache-2.0 | <https://github.com/image-rs/image-png> |
| png | 0.18.1 | MIT OR Apache-2.0 | <https://github.com/image-rs/image-png> |
| polling | 3.12.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/polling> |
| pollster | 0.4.0 | Apache-2.0/MIT | <https://github.com/zesterer/pollster> |
| poly1305 | 0.9.1 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/universal-hashes> |
| polycool | 0.4.0 | MIT OR Apache-2.0 | <https://github.com/linebender/kurbo> |
| portable-atomic | 1.15.0 | Apache-2.0 OR MIT | <https://github.com/taiki-e/portable-atomic> |
| portable-atomic-util | 0.2.8 | Apache-2.0 OR MIT | <https://github.com/taiki-e/portable-atomic-util> |
| potential_utf | 0.1.6 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| powerfmt | 0.2.1 | MIT OR Apache-2.0 | <https://github.com/jhpratt/powerfmt> |
| ppv-lite86 | 0.2.21 | MIT OR Apache-2.0 | <https://github.com/cryptocorrosion/cryptocorrosion> |
| precomputed-hash | 0.1.1 | MIT | <https://github.com/emilio/precomputed-hash> |
| presser | 0.3.1 | MIT OR Apache-2.0 | <https://github.com/EmbarkStudios/presser> |
| proc-macro-crate | 3.5.0 | MIT OR Apache-2.0 | <https://github.com/bkchr/proc-macro-crate> |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | <https://github.com/dtolnay/proc-macro2> |
| profiling | 1.0.18 | MIT OR Apache-2.0 | <https://github.com/aclysma/profiling> |
| profiling-procmacros | 1.0.18 | MIT OR Apache-2.0 | <https://github.com/aclysma/profiling> |
| pxfm | 0.2.1 | BSD-3-Clause OR Apache-2.0 | <https://github.com/awxkee/pxfm> |
| qoi | 0.4.1 | MIT/Apache-2.0 | <https://github.com/aldanor/qoi-rust> |
| quick-error | 2.0.1 | MIT/Apache-2.0 | <http://github.com/tailhook/quick-error> |
| quick-xml | 0.41.0 | MIT | <https://github.com/tafia/quick-xml> |
| quick-xml | 0.42.0 | MIT | <https://github.com/tafia/quick-xml> |
| quinn | 0.11.12 | MIT OR Apache-2.0 | <https://github.com/quinn-rs/quinn> |
| quinn-proto | 0.11.19 | MIT OR Apache-2.0 | <https://github.com/quinn-rs/quinn> |
| quinn-udp | 0.5.16 | MIT OR Apache-2.0 | <https://github.com/quinn-rs/quinn> |
| quote | 1.0.47 | MIT OR Apache-2.0 | <https://github.com/dtolnay/quote> |
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | <https://github.com/r-efi/r-efi> |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | <https://github.com/r-efi/r-efi> |
| rand | 0.10.5 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand | 0.8.8 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand | 0.9.5 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand_chacha | 0.3.1 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand_chacha | 0.9.0 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand_core> |
| rand_core | 0.6.4 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand_core | 0.9.5 | MIT OR Apache-2.0 | <https://github.com/rust-random/rand> |
| rand_pcg | 0.10.3 | MIT OR Apache-2.0 | <https://github.com/rust-random/rngs> |
| range-alloc | 0.1.5 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/range-alloc> |
| rangemap | 1.9.0 | MIT/Apache-2.0 | <https://github.com/jeffparsons/rangemap> |
| rav1e | 0.8.1 | BSD-2-Clause | <https://github.com/xiph/rav1e/> |
| ravif | 0.13.0 | BSD-3-Clause | <https://github.com/kornelski/cavif-rs> |
| raw-window-handle | 0.6.2 | MIT OR Apache-2.0 OR Zlib | <https://github.com/rust-windowing/raw-window-handle> |
| raw-window-metal | 1.1.0 | MIT OR Apache-2.0 | <https://github.com/rust-windowing/raw-window-metal> |
| rayon | 1.12.0 | MIT OR Apache-2.0 | <https://github.com/rayon-rs/rayon> |
| rayon-core | 1.13.0 | MIT OR Apache-2.0 | <https://github.com/rayon-rs/rayon> |
| rcgen | 0.14.12 | MIT OR Apache-2.0 | <https://github.com/rustls/rcgen> |
| read-fonts | 0.37.0 | MIT OR Apache-2.0 | <https://github.com/googlefonts/fontations> |
| read-fonts | 0.41.0 | MIT OR Apache-2.0 | <https://github.com/googlefonts/fontations> |
| redox_syscall | 0.5.18 | MIT | <https://gitlab.redox-os.org/redox-os/syscall> |
| redox_users | 0.4.6 | MIT | <https://gitlab.redox-os.org/redox-os/users> |
| redox_users | 0.5.3 | MIT | <https://gitlab.redox-os.org/redox-os/users> |
| ref-cast | 1.0.27 | MIT OR Apache-2.0 | <https://github.com/dtolnay/ref-cast> |
| ref-cast-impl | 1.0.27 | MIT OR Apache-2.0 | <https://github.com/dtolnay/ref-cast> |
| regex | 1.13.2 | MIT OR Apache-2.0 | <https://github.com/rust-lang/regex> |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | <https://github.com/rust-lang/regex> |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | <https://github.com/rust-lang/regex> |
| renderdoc-sys | 1.1.0 | MIT OR Apache-2.0 | <https://github.com/ebkalderon/renderdoc-rs> |
| reqwest | 0.12.28 | MIT OR Apache-2.0 | <https://github.com/seanmonstar/reqwest> |
| resvg | 0.45.1 | Apache-2.0 OR MIT | <https://github.com/linebender/resvg> |
| resvg | 0.46.0 | Apache-2.0 OR MIT | <https://github.com/linebender/resvg> |
| rgb | 0.8.53 | MIT | <https://github.com/kornelski/rust-rgb> |
| ring | 0.17.14 | Apache-2.0 AND ISC | <https://github.com/briansmith/ring> |
| rmcp | 3.12.0 | Apache-2.0 | <https://github.com/modelcontextprotocol/rust-sdk/> |
| ropey | 2.0.0-beta.1 | MIT OR Apache-2.0 | <https://github.com/cessen/ropey> |
| roxmltree | 0.20.0 | MIT OR Apache-2.0 | <https://github.com/RazrFalcon/roxmltree> |
| roxmltree | 0.21.3 | MIT OR Apache-2.0 | <https://github.com/RazrFalcon/roxmltree> |
| rpassword | 7.5.2 | Apache-2.0 | <https://github.com/conradkleinespel/rpassword> |
| rtoolbox | 0.0.3 | Apache-2.0 | <https://github.com/conradkleinespel/duck> |
| rusqlite | 0.43.0 | MIT | <https://github.com/rusqlite/rusqlite> |
| rust-embed | 8.14.0 | MIT | <https://pyrossh.dev/repos/rust-embed> |
| rust-embed-impl | 8.14.0 | MIT | <https://pyrossh.dev/repos/rust-embed> |
| rust-embed-utils | 8.14.0 | MIT | <https://pyrossh.dev/repos/rust-embed> |
| rust-i18n | 4.2.4 | MIT | <https://github.com/longbridge/rust-i18n> |
| rust-i18n-macro | 4.2.4 | MIT | <https://github.com/longbridge/rust-i18n> |
| rust-i18n-support | 4.2.4 | MIT | <https://github.com/longbridge/rust-i18n> |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | <https://github.com/djc/rustc-version-rs> |
| rustc-demangle | 0.1.28 | MIT/Apache-2.0 | <https://github.com/rust-lang/rustc-demangle> |
| rustc-hash | 1.1.0 | Apache-2.0/MIT | <https://github.com/rust-lang-nursery/rustc-hash> |
| rustc-hash | 2.1.4 | Apache-2.0 OR MIT | <https://github.com/rust-lang/rustc-hash> |
| rusticata-macros | 4.1.0 | MIT/Apache-2.0 | <https://github.com/rusticata/rusticata-macros.git> |
| rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/rustix> |
| rustls | 0.23.49 | Apache-2.0 OR ISC OR MIT | <https://github.com/rustls/rustls> |
| rustls-native-certs | 0.8.5 | Apache-2.0 OR ISC OR MIT | <https://github.com/rustls/rustls-native-certs> |
| rustls-pemfile | 2.2.0 | Apache-2.0 OR ISC OR MIT | <https://github.com/rustls/pemfile> |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 | <https://github.com/rustls/pki-types> |
| rustls-webpki | 0.103.17 | ISC | <https://github.com/rustls/webpki> |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | <https://github.com/dtolnay/rustversion> |
| rustybuzz | 0.20.1 | MIT | <https://github.com/harfbuzz/rustybuzz> |
| ryu | 1.0.23 | Apache-2.0 OR BSL-1.0 | <https://github.com/dtolnay/ryu> |
| same-file | 1.0.6 | Unlicense/MIT | <https://github.com/BurntSushi/same-file> |
| schannel | 0.1.31 | MIT | <https://github.com/steffengy/schannel-rs> |
| schemars | 1.2.3 | MIT | <https://github.com/GREsau/schemars> |
| schemars_derive | 1.2.3 | MIT | <https://github.com/GREsau/schemars> |
| scoped-tls | 1.0.1 | MIT/Apache-2.0 | <https://github.com/alexcrichton/scoped-tls> |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | <https://github.com/bluss/scopeguard> |
| screencapturekit | 0.2.8 | MIT OR Apache-2.0 | <https://github.com/svtlabs/screencapturekit-rs/tree/main/screencapturekit> |
| screencapturekit-sys | 0.2.8 | MIT OR Apache-2.0 | <https://github.com/svtlabs/screencapturekit-rs/tree/main/screencapturekit-sys> |
| seahash | 4.1.0 | MIT | <https://gitlab.redox-os.org/redox-os/seahash> |
| security-framework | 3.7.0 | MIT OR Apache-2.0 | <https://github.com/kornelski/rust-security-framework> |
| security-framework-sys | 2.17.0 | MIT OR Apache-2.0 | <https://github.com/kornelski/rust-security-framework> |
| self_cell | 1.3.0 | Apache-2.0 OR GPL-2.0-only | <https://github.com/Voultapher/self_cell> |
| semver | 1.0.28 | MIT OR Apache-2.0 | <https://github.com/dtolnay/semver> |
| serde | 1.0.230 | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_bytes | 0.11.19 | MIT OR Apache-2.0 | <https://github.com/serde-rs/bytes> |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_derive_internals | 0.30.0 | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | <https://github.com/serde-rs/json> |
| serde_repr | 0.1.21 | MIT OR Apache-2.0 | <https://github.com/dtolnay/serde-repr> |
| serde_spanned | 0.6.9 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| serde_spanned | 1.1.3 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| serde_urlencoded | 0.7.1 | MIT/Apache-2.0 | <https://github.com/nox/serde_urlencoded> |
| serde-saphyr | 1.3.0 | MIT OR Apache-2.0 | <https://github.com/bourumir-wyngs/serde-saphyr> |
| sha1_smol | 1.0.1 | BSD-3-Clause | <https://github.com/mitsuhiko/sha1-smol> |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/hashes> |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/hashes> |
| shellexpand | 3.1.2 | MIT/Apache-2.0 | <https://gitlab.com/ijackson/rust-shellexpand> |
| shlex | 2.0.1 | MIT OR Apache-2.0 | <https://github.com/comex/rust-shlex> |
| signal-hook-registry | 1.4.9 | MIT OR Apache-2.0 | <https://github.com/vorner/signal-hook> |
| simd_helpers | 0.1.1 | MIT | <https://github.com/lu-zero/simd_helpers> |
| simd-adler32 | 0.3.10 | MIT | <https://github.com/mcountryman/simd-adler32> |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 | <https://github.com/rusticstuff/simdutf8> |
| similar | 2.7.0 | Apache-2.0 | <https://github.com/mitsuhiko/similar> |
| simplecss | 0.2.2 | Apache-2.0 OR MIT | <https://github.com/linebender/simplecss> |
| siphasher | 1.0.5 | MIT OR Apache-2.0 | <https://github.com/jedisct1/rust-siphash> |
| skrifa | 0.40.0 | MIT OR Apache-2.0 | <https://github.com/googlefonts/fontations> |
| skrifa | 0.44.0 | MIT OR Apache-2.0 | <https://github.com/googlefonts/fontations> |
| slab | 0.4.12 | MIT | <https://github.com/tokio-rs/slab> |
| slotmap | 1.1.1 | Zlib | <https://github.com/orlp/slotmap> |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | <https://github.com/smallvec/smallvec> |
| smol | 2.0.2 | Apache-2.0 OR MIT | <https://github.com/smol-rs/smol> |
| smol_str | 0.3.7 | MIT OR Apache-2.0 | <https://github.com/rust-lang/rust-analyzer/tree/master/lib/smol_str> |
| socket2 | 0.6.7 | MIT OR Apache-2.0 | <https://github.com/rust-lang/socket2> |
| spin | 0.10.1 | MIT | <https://github.com/mvdnes/spin-rs.git> |
| spin | 0.9.9 | MIT | <https://github.com/mvdnes/spin-rs.git> |
| spirv | 0.4.0+sdk-1.4.341.0 | Apache-2.0 | <https://github.com/gfx-rs/rspirv> |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | <https://github.com/storyyeller/stable_deref_trait> |
| static_assertions | 1.1.0 | MIT OR Apache-2.0 | <https://github.com/nvzqz/static-assertions-rs> |
| str_indices | 0.4.4 | MIT OR Apache-2.0 | <https://github.com/cessen/str_indices> |
| strict-num | 0.1.1 | MIT | <https://github.com/RazrFalcon/strict-num> |
| string_cache | 0.8.9 | MIT OR Apache-2.0 | <https://github.com/servo/string-cache> |
| string_cache_codegen | 0.5.4 | MIT OR Apache-2.0 | <https://github.com/servo/string-cache> |
| strsim | 0.11.1 | MIT | <https://github.com/rapidfuzz/strsim-rs> |
| strum | 0.28.0 | MIT | <https://github.com/Peternator7/strum> |
| strum_macros | 0.28.0 | MIT | <https://github.com/Peternator7/strum> |
| subtle | 2.6.1 | BSD-3-Clause | <https://github.com/dalek-cryptography/subtle> |
| svg_fmt | 0.4.5 | MIT/Apache-2.0 | <https://github.com/nical/rust_debug> |
| svgtypes | 0.15.3 | Apache-2.0 OR MIT | <https://github.com/linebender/svgtypes> |
| svgtypes | 0.16.2 | Apache-2.0 OR MIT | <https://github.com/linebender/svgtypes> |
| swash | 0.2.10 | Apache-2.0 OR MIT | <https://github.com/dfrg/swash> |
| syn | 2.0.119 | MIT OR Apache-2.0 | <https://github.com/dtolnay/syn> |
| syn | 3.0.10 | MIT OR Apache-2.0 | <https://github.com/dtolnay/syn> |
| sync_wrapper | 1.0.3 | Apache-2.0 | <https://github.com/Actyx/sync_wrapper> |
| synstructure | 0.13.2 | MIT | <https://github.com/mystor/synstructure> |
| synstructure | 0.14.0 | MIT | <https://github.com/mystor/synstructure> |
| sys-locale | 0.3.2 | MIT OR Apache-2.0 | <https://github.com/1Password/sys-locale> |
| sysinfo | 0.31.4 | MIT | <https://github.com/GuillaumeGomez/sysinfo> |
| sysinfo | 0.40.4 | MIT | <https://github.com/GuillaumeGomez/sysinfo> |
| system-configuration | 0.6.1 | MIT OR Apache-2.0 | <https://github.com/mullvad/system-configuration-rs> |
| system-configuration-sys | 0.6.0 | MIT OR Apache-2.0 | <https://github.com/mullvad/system-configuration-rs> |
| taffy | 0.15.1 | MIT | <https://github.com/DioxusLabs/taffy> |
| tao-core-video-sys | 0.2.0 | MIT | — |
| target-features | 0.1.6 | MIT OR Apache-2.0 | <https://github.com/calebzulawski/target-features> |
| tauri-winrt-notification | 0.8.1 | MIT OR Apache-2.0 | <https://github.com/tauri-apps/winrt-notification> |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | <https://github.com/Stebalien/tempfile> |
| tendril | 0.4.3 | MIT/Apache-2.0 | <https://github.com/servo/tendril> |
| termcolor | 1.4.1 | Unlicense OR MIT | <https://github.com/BurntSushi/termcolor> |
| thiserror | 1.0.69 | MIT OR Apache-2.0 | <https://github.com/dtolnay/thiserror> |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | <https://github.com/dtolnay/thiserror> |
| thiserror-impl | 1.0.69 | MIT OR Apache-2.0 | <https://github.com/dtolnay/thiserror> |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | <https://github.com/dtolnay/thiserror> |
| tiff | 0.11.3 | MIT | <https://github.com/image-rs/image-tiff> |
| time | 0.3.55 | MIT OR Apache-2.0 | <https://github.com/time-rs/time> |
| time-core | 0.1.9 | MIT OR Apache-2.0 | <https://github.com/time-rs/time> |
| time-macros | 0.2.32 | MIT OR Apache-2.0 | <https://github.com/time-rs/time> |
| tiny-skia | 0.11.4 | BSD-3-Clause | <https://github.com/RazrFalcon/tiny-skia> |
| tiny-skia-path | 0.11.4 | BSD-3-Clause | <https://github.com/RazrFalcon/tiny-skia/tree/master/path> |
| tinystr | 0.8.5 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | <https://github.com/Lokathor/tinyvec> |
| tokio | 1.54.2 | MIT | <https://github.com/tokio-rs/tokio> |
| tokio-macros | 2.7.2 | MIT | <https://github.com/tokio-rs/tokio> |
| tokio-rustls | 0.26.6 | MIT OR Apache-2.0 | <https://github.com/rustls/tokio-rustls> |
| tokio-socks | 0.5.3 | MIT | <https://github.com/sticnarf/tokio-socks> |
| tokio-util | 0.7.20 | MIT | <https://github.com/tokio-rs/tokio> |
| toml | 0.8.23 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_datetime | 0.6.11 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_datetime | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_edit | 0.22.27 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_edit | 0.25.21+spec-1.1.0 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_parser | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_write | 0.1.2 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| toml_writer | 1.2.0+spec-1.1.0 | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| tower | 0.5.3 | MIT | <https://github.com/tower-rs/tower> |
| tower-http | 0.6.11 | MIT | <https://github.com/tower-rs/tower-http> |
| tower-layer | 0.3.3 | MIT | <https://github.com/tower-rs/tower> |
| tower-service | 0.3.3 | MIT | <https://github.com/tower-rs/tower> |
| tracing | 0.1.44 | MIT | <https://github.com/tokio-rs/tracing> |
| tracing-attributes | 0.1.32 | MIT | <https://github.com/tokio-rs/tracing> |
| tracing-core | 0.1.37 | MIT | <https://github.com/tokio-rs/tracing> |
| triomphe | 0.1.17 | MIT OR Apache-2.0 | <https://github.com/Manishearth/triomphe> |
| try-lock | 0.2.5 | MIT | <https://github.com/seanmonstar/try-lock> |
| ttf-parser | 0.25.1 | MIT OR Apache-2.0 | <https://github.com/harfbuzz/ttf-parser> |
| typed-path | 0.12.4 | MIT OR Apache-2.0 | <https://github.com/chipsenkbeil/typed-path> |
| typenum | 1.20.1 | MIT OR Apache-2.0 | <https://github.com/paholg/typenum> |
| uds_windows | 1.2.1 | MIT | <https://github.com/haraldh/rust_uds_windows> |
| unicase | 2.10.0 | MIT OR Apache-2.0 | <https://github.com/seanmonstar/unicase> |
| unicode-bidi | 0.3.18 | MIT OR Apache-2.0 | <https://github.com/servo/unicode-bidi> |
| unicode-bidi-mirroring | 0.4.0 | MIT/Apache-2.0 | <https://github.com/RazrFalcon/unicode-bidi-mirroring> |
| unicode-ccc | 0.4.0 | MIT/Apache-2.0 | <https://github.com/RazrFalcon/unicode-ccc> |
| unicode-general-category | 1.1.0 | Apache-2.0 | <https://github.com/yeslogic/unicode-general-category> |
| unicode-id | 0.3.7 | MIT OR Apache-2.0 | <https://github.com/Boshen/unicode-id> |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | <https://github.com/dtolnay/unicode-ident> |
| unicode-linebreak | 0.1.5 | Apache-2.0 | <https://github.com/axelf4/unicode-linebreak> |
| unicode-normalization | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | <https://github.com/unicode-rs/unicode-normalization> |
| unicode-properties | 0.1.5 | (MIT OR Apache-2.0) AND Unicode-3.0 | <https://github.com/unicode-rs/unicode-properties> |
| unicode-script | 0.5.9 | MIT OR Apache-2.0 | <https://github.com/unicode-rs/unicode-script> |
| unicode-segmentation | 1.14.0 | MIT OR Apache-2.0 | <https://github.com/unicode-rs/unicode-segmentation> |
| unicode-vo | 0.1.0 | MIT/Apache-2.0 | <https://github.com/RazrFalcon/unicode-vo> |
| unicode-width | 0.2.3 | MIT OR Apache-2.0 | <https://github.com/unicode-rs/unicode-width> |
| universal-hash | 0.6.1 | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| untrusted | 0.9.0 | ISC | <https://github.com/briansmith/untrusted> |
| url | 2.5.9 | MIT OR Apache-2.0 | <https://github.com/servo/rust-url> |
| usvg | 0.45.1 | Apache-2.0 OR MIT | <https://github.com/linebender/resvg> |
| usvg | 0.46.0 | Apache-2.0 OR MIT | <https://github.com/linebender/resvg> |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | <https://github.com/hsivonen/utf_types> |
| utf-8 | 0.7.6 | MIT OR Apache-2.0 | <https://github.com/SimonSapin/rust-utf8> |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | <https://github.com/hsivonen/utf8_iter> |
| utf8parse | 0.2.2 | Apache-2.0 OR MIT | <https://github.com/alacritty/vte> |
| uuid | 1.29.3 | Apache-2.0 OR MIT | <https://github.com/uuid-rs/uuid> |
| v_frame | 0.3.9 | BSD-2-Clause | <https://github.com/rust-av/v_frame> |
| vcpkg | 0.2.15 | MIT/Apache-2.0 | <https://github.com/mcgoo/vcpkg-rs> |
| version_check | 0.9.5 | MIT/Apache-2.0 | <https://github.com/SergioBenitez/version_check> |
| vswhom | 0.1.0 | MIT | <https://github.com/nabijaczleweli/vswhom.rs> |
| vswhom-sys | 0.1.3 | MIT | <https://github.com/nabijaczleweli/vswhom-sys.rs> |
| waker-fn | 1.2.0 | Apache-2.0 OR MIT | <https://github.com/smol-rs/waker-fn> |
| walkdir | 2.5.1 | Unlicense/MIT | <https://github.com/BurntSushi/walkdir> |
| want | 0.3.2 | MIT | <https://github.com/seanmonstar/want> |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasi> |
| wasip2 | 1.0.4+wasi-0.2.12 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasi-rs> |
| wasm_thread | 0.3.3 | Apache-2.0 OR MIT | <https://github.com/chemicstry/wasm_thread> |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen> |
| wasm-bindgen-futures | 0.4.80 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures> |
| wasm-bindgen-macro | 0.2.130 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro> |
| wasm-bindgen-macro-support | 0.2.130 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support> |
| wasm-bindgen-shared | 0.2.130 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared> |
| wasm-streams | 0.4.2 | MIT OR Apache-2.0 | <https://github.com/MattiasBuelens/wasm-streams/> |
| wayland-backend | 0.3.17 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-client | 0.31.15 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-cursor | 0.31.14 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-protocols | 0.32.13 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-protocols-plasma | 0.3.12 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-protocols-wlr | 0.3.12 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-scanner | 0.31.11 | MIT | <https://github.com/smithay/wayland-rs> |
| wayland-sys | 0.31.11 | MIT | <https://github.com/smithay/wayland-rs> |
| web-sys | 0.3.107 | MIT OR Apache-2.0 | <https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys> |
| web-time | 1.1.0 | MIT OR Apache-2.0 | <https://github.com/daxpedda/web-time> |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 | <https://github.com/rustls/webpki-roots> |
| weezl | 0.1.12 | MIT OR Apache-2.0 | <https://github.com/image-rs/weezl> |
| wgpu | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-core | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-core-deps-apple | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-core-deps-emscripten | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-core-deps-wasm | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-core-deps-windows-linux-android | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-hal | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-naga-bridge | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| wgpu-types | 30.0.2 | MIT OR Apache-2.0 | <https://github.com/gfx-rs/wgpu> |
| which | 8.0.7 | MIT | <https://github.com/harryfei/which-rs.git> |
| winapi | 0.3.9 | MIT/Apache-2.0 | <https://github.com/retep998/winapi-rs> |
| winapi-i686-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | <https://github.com/retep998/winapi-rs> |
| winapi-util | 0.1.11 | Unlicense OR MIT | <https://github.com/BurntSushi/winapi-util> |
| winapi-x86_64-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | <https://github.com/retep998/winapi-rs> |
| windows | 0.57.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows | 0.58.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows | 0.61.3 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows | 0.62.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_aarch64_gnullvm | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_aarch64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_aarch64_gnullvm | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_aarch64_msvc | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_aarch64_msvc | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_aarch64_msvc | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_gnu | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_gnu | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_gnu | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_gnullvm | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_gnullvm | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_msvc | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_msvc | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_i686_msvc | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_gnu | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_gnu | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_gnu | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_gnullvm | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_gnullvm | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_msvc | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_msvc | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows_x86_64_msvc | 0.53.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-capture | 1.5.0 | MIT | <https://github.com/NiiightmareXD/windows-capture> |
| windows-collections | 0.2.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-collections | 0.3.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-core | 0.57.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-core | 0.58.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-core | 0.61.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-core | 0.62.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-dpapi | 0.2.0 | MIT OR Apache-2.0 | <https://github.com/sheridans/windows-dpapi> |
| windows-future | 0.2.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-future | 0.3.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-implement | 0.57.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-implement | 0.58.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-implement | 0.60.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-interface | 0.57.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-interface | 0.58.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-interface | 0.59.3 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-link | 0.1.3 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-link | 0.101.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-numerics | 0.2.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-numerics | 0.3.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-registry | 0.4.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-registry | 0.6.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-result | 0.1.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-result | 0.2.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-result | 0.3.4 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-result | 0.4.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-strings | 0.1.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-strings | 0.3.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-strings | 0.4.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-strings | 0.5.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-sys | 0.101.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-sys | 0.48.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-sys | 0.52.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-targets | 0.48.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-targets | 0.53.5 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-threading | 0.1.0 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-threading | 0.2.1 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-version | 0.1.7 | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| winnow | 0.7.15 | MIT | <https://github.com/winnow-rs/winnow> |
| winnow | 1.0.5 | MIT | <https://github.com/winnow-rs/winnow> |
| winreg | 0.56.0 | MIT | <https://github.com/gentoo90/winreg-rs> |
| wio | 0.2.2 | MIT/Apache-2.0 | <https://github.com/retep998/wio-rs> |
| wit-bindgen | 0.57.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wit-bindgen> |
| writeable | 0.6.4 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| x11 | 2.21.0 | MIT | <https://github.com/AltF02/x11-rs.git> |
| x11rb | 0.13.2 | MIT OR Apache-2.0 | <https://github.com/psychon/x11rb> |
| x11rb-protocol | 0.13.2 | MIT OR Apache-2.0 | <https://github.com/psychon/x11rb> |
| x509-parser | 0.18.1 | MIT OR Apache-2.0 | <https://github.com/rusticata/x509-parser.git> |
| xcb | 1.7.1 | MIT | <https://github.com/rust-x-bindings/rust-xcb> |
| xcursor | 0.3.12 | MIT | <https://github.com/esposm03/xcursor-rs> |
| xkbcommon | 0.8.0 | MIT | <https://github.com/rust-x-bindings/xkbcommon-rs> |
| xkeysym | 0.2.1 | MIT OR Apache-2.0 OR Zlib | <https://github.com/notgull/xkeysym> |
| xml-rs | 0.8.29 | MIT | <https://github.com/kornelski/xml-rs> |
| xml5ever | 0.18.1 | MIT OR Apache-2.0 | <https://github.com/servo/html5ever> |
| xmlwriter | 0.1.0 | MIT | <https://github.com/RazrFalcon/xmlwriter> |
| y4m | 0.8.0 | MIT | <https://github.com/image-rs/y4m.git> |
| yasna | 0.6.0 | MIT OR Apache-2.0 | <https://github.com/qnighy/yasna.rs> |
| yazi | 0.2.2 | Apache-2.0 OR MIT | <https://github.com/dfrg/yazi> |
| yeslogic-fontconfig-sys | 6.0.2 | MIT | <https://github.com/yeslogic/fontconfig-rs> |
| yoke | 0.8.4 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| yoke-derive | 0.8.4 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zbus | 5.19.0 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus | 6.6.0 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus_macros | 5.19.0 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus_macros | 6.6.0 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus_names | 4.3.5 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus_utils | 6.2.0 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus_xml | 5.2.1 | MIT | <https://github.com/z-galaxy/zbus/> |
| zbus-lockstep | 0.5.2 | MIT | <https://github.com/luukvanderduim/zbus-lockstep> |
| zbus-lockstep-macros | 0.5.2 | MIT | <https://github.com/luukvanderduim/zbus-lockstep> |
| zcheapstr | 1.4.0 | MIT | <https://github.com/z-galaxy/zcheapstr/> |
| zed-font-kit | 0.14.1-zed | MIT OR Apache-2.0 | <https://github.com/servo/font-kit> |
| zed-scap | 0.0.8-zed | MIT | <https://github.com/helmerapp/scap> |
| zeno | 0.3.3 | Apache-2.0 OR MIT | <https://github.com/dfrg/zeno> |
| zerocopy | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | <https://github.com/google/zerocopy> |
| zerocopy-derive | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | <https://github.com/google/zerocopy> |
| zerofrom | 0.1.8 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zerofrom-derive | 0.1.8 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/utils> |
| zeroize_derive | 1.5.0 | Apache-2.0 OR MIT | <https://github.com/RustCrypto/utils> |
| zerotrie | 0.2.5 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zerovec | 0.11.9 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zerovec-derive | 0.11.7 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zip | 7.4.0 | MIT | <https://github.com/zip-rs/zip2.git> |
| zlib-rs | 0.6.9 | Zlib | <https://github.com/trifectatechfoundation/zlib-rs> |
| zmij | 1.0.23 | MIT | <https://github.com/dtolnay/zmij> |
| zocket | 0.2.1 | MIT | <https://github.com/z-galaxy/zocket> |
| zruntime | 0.2.5 | MIT | <https://github.com/z-galaxy/zruntime> |
| zune-core | 0.4.12 | MIT OR Apache-2.0 OR Zlib | — |
| zune-core | 0.5.4 | MIT OR Apache-2.0 OR Zlib | <https://github.com/etemesi254/zune-image> |
| zune-inflate | 0.2.54 | MIT OR Apache-2.0 OR Zlib | — |
| zune-jpeg | 0.4.21 | MIT OR Apache-2.0 OR Zlib | <https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg> |
| zune-jpeg | 0.5.15 | MIT OR Apache-2.0 OR Zlib | <https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg> |
| zvariant | 5.15.1 | MIT | <https://github.com/z-galaxy/zbus/> |
| zvariant_derive | 5.15.1 | MIT | <https://github.com/z-galaxy/zbus/> |
| zvariant_utils | 4.2.0 | MIT | <https://github.com/z-galaxy/zbus/> |

## 外部自备组件（不随 TaoVM 分发）

TaoVM 仓库和发布包不包含、也不分发下列组件。用户须从官方或受信来源自行获取，并遵守各自许可证、最终用户许可及商标政策；TaoVM 的 Apache-2.0 许可不授予这些组件的任何权利。

| 组件 | 获取与许可边界 |
|---|---|
| QEMU | 从 QEMU 官方项目或操作系统发行版自行获取。QEMU 主体采用 GPL-2.0 系列许可，单个文件也可能采用其他许可，具体以随包 `COPYING` 及源码声明为准。TaoVM 只进行受控进程与 QMP 适配，不附带 QEMU 二进制或源码。 |
| Stambha 运行时包 | 从 Stambha 官方或用户已授权的受信来源自行获取；许可和再分发条件以该运行时包随附文件为准。本仓库不包含运行时包，也不授予再分发权。 |
| EDK2 及其他固件 | 从受信来源自行获取。EDK2 开源部分通常采用 BSD-2-Clause-Patent，但具体固件可能包含其他二进制模块和许可，以固件包的 `LICENSE`/`NOTICE` 为准。 |
| macOS IPSW | 从 Apple 官方渠道自行获取，受 Apple 软件许可及 macOS 使用条件约束。TaoVM 不提供镜像，也不授予 macOS 安装或使用权。 |
| Ubuntu ISO | 从 Ubuntu 官方渠道自行获取；镜像内组件适用各自开源许可，并可能受 Ubuntu 商标政策约束，具体以镜像随附许可为准。 |
| Windows ISO | 从 Microsoft 官方渠道自行获取，受 Microsoft 软件许可条款约束。TaoVM 不提供镜像、许可密钥或 Windows 使用权。 |

## 附录 A：Copyleft 审计的完整反向依赖树

以下内容来自上述 `cargo tree --locked --target all -i` 命令，三条命令的退出码均为 0。为避免泄漏本机环境，仅删除了输出中的本机绝对路径，保留包名、版本、分支和 `(*)` 重复分支标记。

### r-efi@5.3.0

命令：`cargo tree --locked --target all -i r-efi@5.3.0`

```text
r-efi v5.3.0
└── getrandom v0.3.4
    ├── gpui-pre v0.3.14
    │   ├── gpui-base v0.11.0
    │   │   ├── gpui-component v0.11.0
    │   │   │   └── gpui-kit v0.11.0
    │   │   │       ├── taovm-desktop v0.1.0
    │   │   │       └── taovm-ui v0.1.0
    │   │   │           └── taovm-desktop v0.1.0
    │   │   └── gpui-kit v0.11.0 (*)
    │   ├── gpui-component v0.11.0 (*)
    │   ├── gpui-kit v0.11.0 (*)
    │   ├── gpui-kit-assets v0.11.0
    │   │   ├── gpui-component v0.11.0 (*)
    │   │   └── gpui-kit v0.11.0 (*)
    │   ├── gpui-pre-apple v0.3.14
    │   │   ├── gpui-pre-ios v0.3.14
    │   │   │   └── gpui-pre-platform v0.3.14
    │   │   │       └── gpui-kit v0.11.0 (*)
    │   │   └── gpui-pre-macos v0.3.14
    │   │       └── gpui-pre-platform v0.3.14 (*)
    │   ├── gpui-pre-ios v0.3.14 (*)
    │   ├── gpui-pre-linux v0.3.14
    │   │   └── gpui-pre-platform v0.3.14 (*)
    │   ├── gpui-pre-macos v0.3.14 (*)
    │   ├── gpui-pre-platform v0.3.14 (*)
    │   ├── gpui-pre-web v0.3.14
    │   │   ├── gpui-kit v0.11.0 (*)
    │   │   └── gpui-pre-platform v0.3.14 (*)
    │   ├── gpui-pre-wgpu v0.3.14
    │   │   ├── gpui-pre-linux v0.3.14 (*)
    │   │   └── gpui-pre-web v0.3.14 (*)
    │   ├── gpui-pre-windows v0.3.14
    │   │   └── gpui-pre-platform v0.3.14 (*)
    │   ├── taovm-desktop v0.1.0
    │   └── taovm-ui v0.1.0 (*)
    ├── rand_core v0.9.5
    │   ├── rand v0.9.5
    │   │   ├── gpui-pre v0.3.14 (*)
    │   │   ├── gpui-pre-scheduler v0.3.14
    │   │   │   ├── gpui-pre v0.3.14 (*)
    │   │   │   ├── gpui-pre-macos v0.3.14 (*)
    │   │   │   ├── gpui-pre-web v0.3.14 (*)
    │   │   │   └── gpui-pre-windows v0.3.14 (*)
    │   │   ├── gpui-pre-windows v0.3.14 (*)
    │   │   └── num-bigint-dig v0.9.1
    │   │       └── oo7 v0.6.0
    │   │           └── gpui-pre-linux v0.3.14 (*)
    │   └── rand_chacha v0.9.0
    │       └── rand v0.9.5 (*)
    └── taovm-control v0.1.0
        ├── taovm-cli v0.1.0
        │   [dev-dependencies]
        │   └── taovm-mcp v0.1.0
        ├── taovm-desktop v0.1.0
        └── taovm-mcp v0.1.0
```

### r-efi@7.2.0

命令：`cargo tree --locked --target all -i r-efi@7.2.0`

```text
r-efi v7.2.0
└── getrandom v0.4.4
    ├── ashpd v0.13.13
    │   ├── gpui-base v0.11.0
    │   │   ├── gpui-component v0.11.0
    │   │   │   └── gpui-kit v0.11.0
    │   │   │       ├── taovm-desktop v0.1.0
    │   │   │       └── taovm-ui v0.1.0
    │   │   │           └── taovm-desktop v0.1.0
    │   │   └── gpui-kit v0.11.0 (*)
    │   ├── gpui-pre-linux v0.3.14
    │   │   └── gpui-pre-platform v0.3.14
    │   │       └── gpui-kit v0.11.0 (*)
    │   └── oo7 v0.6.0
    │       └── gpui-pre-linux v0.3.14 (*)
    ├── crypto-common v0.2.2
    │   ├── aead v0.6.1
    │   │   └── chacha20poly1305 v0.11.0
    │   │       └── guest-protocol v0.1.0
    │   │           ├── taovm-guest-host v0.1.0
    │   │           │   └── taovm-manager v0.1.0
    │   │           │       ├── taovm-cli v0.1.0
    │   │           │       │   [dev-dependencies]
    │   │           │       │   └── taovm-mcp v0.1.0
    │   │           │       ├── taovm-control v0.1.0
    │   │           │       │   ├── taovm-cli v0.1.0 (*)
    │   │           │       │   ├── taovm-desktop v0.1.0
    │   │           │       │   └── taovm-mcp v0.1.0
    │   │           │       └── taovm-desktop v0.1.0
    │   │           │   [dev-dependencies]
    │   │           │   └── taovm-tools v0.1.0
    │   │           ├── taovm-secure-store v0.1.0
    │   │           │   ├── taovm-guest-host v0.1.0 (*)
    │   │           │   └── taovm-tools v0.1.0
    │   │           ├── taovm-tools v0.1.0
    │   │           └── taovm-transfer-session v0.1.0
    │   │               ├── taovm-guest-host v0.1.0 (*)
    │   │               ├── taovm-manager v0.1.0 (*)
    │   │               ├── taovm-platform-clipboard v0.1.0
    │   │               │   ├── taovm-desktop v0.1.0
    │   │               │   ├── taovm-manager v0.1.0 (*)
    │   │               │   └── taovm-tools v0.1.0
    │   │               └── taovm-tools v0.1.0
    │   │           [dev-dependencies]
    │   │           └── taovm-manager v0.1.0 (*)
    │   ├── cipher v0.5.2
    │   │   ├── chacha20 v0.10.2
    │   │   │   └── chacha20poly1305 v0.11.0 (*)
    │   │   └── chacha20poly1305 v0.11.0 (*)
    │   └── universal-hash v0.6.1
    │       └── poly1305 v0.9.1
    │           └── chacha20poly1305 v0.11.0 (*)
    ├── oo7 v0.6.0 (*)
    ├── tempfile v3.27.0
    │   ├── cbindgen v0.28.0
    │   │   [build-dependencies]
    │   │   └── gpui-pre-apple v0.3.14
    │   │       ├── gpui-pre-ios v0.3.14
    │   │       │   └── gpui-pre-platform v0.3.14 (*)
    │   │       └── gpui-pre-macos v0.3.14
    │   │           └── gpui-pre-platform v0.3.14 (*)
    │   └── uds_windows v1.2.1
    │       ├── zbus v5.19.0
    │       │   ├── accesskit_unix v0.22.1
    │       │   │   └── gpui-pre-linux v0.3.14 (*)
    │       │   ├── ashpd v0.13.13 (*)
    │       │   ├── atspi-common v0.13.0
    │       │   │   ├── accesskit_atspi_common v0.19.1
    │       │   │   │   └── accesskit_unix v0.22.1 (*)
    │       │   │   ├── atspi v0.29.0
    │       │   │   │   └── accesskit_unix v0.22.1 (*)
    │       │   │   └── atspi-proxies v0.13.0
    │       │   │       └── atspi v0.29.0 (*)
    │       │   ├── atspi-proxies v0.13.0 (*)
    │       │   └── oo7 v0.6.0 (*)
    │       └── zbus v6.6.0
    │           └── notify-rust v4.19.0
    │               └── gpui-pre-linux v0.3.14 (*)
    │   [dev-dependencies]
    │   ├── guest-protocol v0.1.0 (*)
    │   ├── taovm-application v0.1.0
    │   │   ├── taovm-cli v0.1.0 (*)
    │   │   ├── taovm-control v0.1.0 (*)
    │   │   ├── taovm-desktop v0.1.0
    │   │   ├── taovm-host v0.1.0
    │   │   │   └── taovm-manager v0.1.0 (*)
    │   │   ├── taovm-infrastructure v0.1.0
    │   │   │   └── taovm-manager v0.1.0 (*)
    │   │   ├── taovm-manager v0.1.0 (*)
    │   │   ├── taovm-mcp v0.1.0
    │   │   └── taovm-ui v0.1.0 (*)
    │   ├── taovm-guest-files v0.1.0
    │   │   ├── taovm-guest-host v0.1.0 (*)
    │   │   └── taovm-tools v0.1.0
    │   ├── taovm-guest-host v0.1.0 (*)
    │   ├── taovm-manager v0.1.0 (*)
    │   ├── taovm-tools v0.1.0
    │   ├── taovm-transfer v0.1.0
    │   │   ├── taovm-application v0.1.0 (*)
    │   │   ├── taovm-guest-files v0.1.0 (*)
    │   │   ├── taovm-guest-host v0.1.0 (*)
    │   │   ├── taovm-install v0.1.0
    │   │   │   └── taovm-manager v0.1.0 (*)
    │   │   ├── taovm-manager v0.1.0 (*)
    │   │   ├── taovm-tools v0.1.0
    │   │   └── taovm-transfer-session v0.1.0 (*)
    │   └── taovm-transfer-session v0.1.0 (*)
    └── uuid v1.29.3
        ├── accesskit v0.24.1
        │   ├── accesskit_atspi_common v0.19.1 (*)
        │   ├── accesskit_consumer v0.38.0
        │   │   ├── accesskit_atspi_common v0.19.1 (*)
        │   │   ├── accesskit_macos v0.26.3
        │   │   │   └── gpui-pre-macos v0.3.14 (*)
        │   │   └── accesskit_windows v0.34.0
        │   │       └── gpui-pre-windows v0.3.14
        │   │           └── gpui-pre-platform v0.3.14 (*)
        │   ├── accesskit_macos v0.26.3 (*)
        │   ├── accesskit_unix v0.22.1 (*)
        │   ├── accesskit_windows v0.34.0 (*)
        │   ├── gpui-pre v0.3.14
        │   │   ├── gpui-base v0.11.0 (*)
        │   │   ├── gpui-component v0.11.0 (*)
        │   │   ├── gpui-kit v0.11.0 (*)
        │   │   ├── gpui-kit-assets v0.11.0
        │   │   │   ├── gpui-component v0.11.0 (*)
        │   │   │   └── gpui-kit v0.11.0 (*)
        │   │   ├── gpui-pre-apple v0.3.14 (*)
        │   │   ├── gpui-pre-ios v0.3.14 (*)
        │   │   ├── gpui-pre-linux v0.3.14 (*)
        │   │   ├── gpui-pre-macos v0.3.14 (*)
        │   │   ├── gpui-pre-platform v0.3.14 (*)
        │   │   ├── gpui-pre-web v0.3.14
        │   │   │   ├── gpui-kit v0.11.0 (*)
        │   │   │   └── gpui-pre-platform v0.3.14 (*)
        │   │   ├── gpui-pre-wgpu v0.3.14
        │   │   │   ├── gpui-pre-linux v0.3.14 (*)
        │   │   │   └── gpui-pre-web v0.3.14 (*)
        │   │   ├── gpui-pre-windows v0.3.14 (*)
        │   │   ├── taovm-desktop v0.1.0
        │   │   └── taovm-ui v0.1.0 (*)
        │   ├── gpui-pre-linux v0.3.14 (*)
        │   ├── gpui-pre-macos v0.3.14 (*)
        │   └── gpui-pre-windows v0.3.14 (*)
        ├── gpui-component v0.11.0 (*)
        ├── gpui-pre v0.3.14 (*)
        ├── gpui-pre-ios v0.3.14 (*)
        ├── gpui-pre-linux v0.3.14 (*)
        ├── gpui-pre-macos v0.3.14 (*)
        ├── gpui-pre-web v0.3.14 (*)
        ├── gpui-pre-windows v0.3.14 (*)
        ├── guest-protocol v0.1.0 (*)
        ├── mac-notification-sys v0.6.16
        │   └── notify-rust v4.19.0 (*)
        ├── rmcp v3.12.0
        │   └── taovm-mcp v0.1.0
        ├── taovm-application v0.1.0 (*)
        ├── taovm-apps-host v0.1.0
        │   ├── taovm-application v0.1.0 (*)
        │   ├── taovm-guest-host v0.1.0 (*)
        │   └── taovm-manager v0.1.0 (*)
        │   [dev-dependencies]
        │   └── taovm-tools v0.1.0
        ├── taovm-control v0.1.0 (*)
        ├── taovm-desktop v0.1.0
        ├── taovm-domain v0.1.0
        │   ├── taovm-application v0.1.0 (*)
        │   ├── taovm-control v0.1.0 (*)
        │   ├── taovm-infrastructure v0.1.0 (*)
        │   ├── taovm-manager v0.1.0 (*)
        │   └── taovm-ui v0.1.0 (*)
        ├── taovm-guest-exec v0.1.0
        │   ├── taovm-guest-host v0.1.0 (*)
        │   └── taovm-tools v0.1.0
        │   [dev-dependencies]
        │   ├── taovm-guest-host v0.1.0 (*)
        │   └── taovm-tools v0.1.0
        ├── taovm-guest-files v0.1.0 (*)
        ├── taovm-guest-host v0.1.0 (*)
        ├── taovm-install v0.1.0 (*)
        ├── taovm-manager v0.1.0 (*)
        ├── taovm-restore v0.1.0
        │   ├── taovm-install v0.1.0 (*)
        │   └── taovm-manager v0.1.0 (*)
        ├── taovm-tools v0.1.0
        ├── taovm-transfer v0.1.0 (*)
        ├── taovm-transfer-session v0.1.0 (*)
        ├── zbus v5.19.0 (*)
        └── zbus v6.6.0 (*)
```

### self_cell@1.3.0

命令：`cargo tree --locked --target all -i self_cell@1.3.0`

```text
self_cell v1.3.0
└── cosmic-text v0.19.0
    └── gpui-pre-wgpu v0.3.14
        ├── gpui-pre-linux v0.3.14
        │   └── gpui-pre-platform v0.3.14
        │       └── gpui-kit v0.11.0
        │           ├── taovm-desktop v0.1.0
        │           └── taovm-ui v0.1.0
        │               └── taovm-desktop v0.1.0
        └── gpui-pre-web v0.3.14
            ├── gpui-kit v0.11.0 (*)
            └── gpui-pre-platform v0.3.14 (*)
```
