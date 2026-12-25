<div align="center">

# FuzzGen4Ghidra

**面向 Ghidra 的 AFL++ 与 libFuzzer 自动化 Fuzz 驱动合成与四维目标评分工作台（支持桌面库与 Android NDK / JNI）**

[English](./README.md) | [简体中文](./README_CN.md) · [🌐 Live Documentation & Showcase](https://overkazaf.github.io/FuzzGen4Ghidra/)

[![Stars](https://img.shields.io/github/stars/overkazaf/FuzzGen4Ghidra?style=flat-square&color=f97316)](https://github.com/overkazaf/FuzzGen4Ghidra/stargazers)
[![Ghidra](https://img.shields.io/badge/Ghidra-11.0%2B_(实测_11.4.3)-bf360c?style=flat-square)](https://ghidra-sre.org/)
[![Language](https://img.shields.io/badge/Java_17%2B_%7C_Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#环境要求与安装指南)
[![Fuzzers](https://img.shields.io/badge/Fuzzers-AFL%2B%2B_%26_libFuzzer-ef4444?style=flat-square)](#功能矩阵)
[![Android](https://img.shields.io/badge/Android-NDK_%2B_JNI_桩_%2B_基址偏移寻址-10b981?style=flat-square)](#2-android-ndk-交叉编译与无导出符号-jni-so-实战)
[![Tests](https://img.shields.io/badge/Tests-70_Passed-10b981?style=flat-square)](#验证套件与漏洞实验靶场)
[![Docs](https://img.shields.io/badge/Docs-GitHub_Pages-38bdf8?style=flat-square)](https://overkazaf.github.io/FuzzGen4Ghidra/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat-square)](./Module.manifest)

</div>

---

**FuzzGen4Ghidra** 打通了 Ghidra 静态逆向工程与覆盖率引导模糊测试（`AFL++`、`libFuzzer`）之间的最后一公里。它将 **Ghidra 反编译器函数原型恢复**、**`angr` CFG 四维可测性自动评分**与 **Jinja2 C 代码合成引擎**深度结合，能够从原生动态库（`ELF`、`Mach-O`、加固剥离符号的 Android JNI `.so`）中精准定位高危攻击面，并一键导出可直接编译运行的完整 Fuzz 工程包（含 `Makefile`、`types.h`、零内存泄漏 `JNIEnv`/`JavaVM` 桩、非导出本地函数 `load_bias` 解析器、NDK 交叉编译/设备推送脚本与初始种子语料）。

| Harness 实时代码预览与模式切换器 | 四维目标评分与排序结果面板 |
|:---:|:---:|
| ![Harness Preview Dialog](docs/images/harness-preview.png) | ![Scan Fuzz Targets Results](docs/images/scan-results.png) |

---

## 核心亮点与差异化优势

- **`angr` 四维攻击面自动评分（`TargetScorer`）** — 基于 `CFGFast` 从**输入面（30%）**、**基本块复杂度（25%）**、**高危 Sink 调用（25%）**与**调用可行性（20%）**四个加权维度对二进制中所有非平凡函数打分（`0–100`），流式推送进度并优先锁定 `parse_kv`（`54.0`）等高价值目标。
- **反编译签名归一化与 Buffer+Length 智能配对（`params.py`）** — 自动将 Ghidra 伪类型映射为标准 C 类型（`undefined4 -> uint32_t`、`uchar * -> unsigned char *`），分类为 `BUFFER`、`INT`、`FLOAT`、`STRUCT_PTR`、`FUNC_PTR`，为不透明结构体指针分配 256 字节栈内存，并按命名启发式自动将长度参数绑定至对应输入切片。
- **双主流 Fuzzer 格式即切即用（`AFL++` & `libFuzzer`）** — 在预览窗口一键切换文件输入驱动的 **AFL++** 模式（`main(argc, argv)` + `afl-gcc`/`afl-clang-fast` + ASan）与内存进程内 **libFuzzer** 模式（`LLVMFuzzerTestOneInput` + `-fsanitize=fuzzer,address`）。
- **加固 Android `.so` 非导出本地函数寻址（`load_bias + ELF vaddr`）** — 针对仅导出 `JNI_OnLoad` 的生产级 Android 动态库，自动通过导出锚点计算运行时加载偏移（`dlsym(h, "JNI_OnLoad") - anchor_vaddr`，无锚点时回退至 `dl_iterate_phdr()`），直接调用内部局部函数；寻址失败立即输出 `FATAL` 并 `exit(2)`，彻底杜绝“空跑零崩溃”假阴性。
- **零泄漏 `JNIEnv` / `JavaVM` 桩环境合成（`jni_stub.h`）** — 为 `JNINativeInterface` 与 `JNIInvokeInterface` 全部函数槽填充安全兜底实现，完整实现 `GetStringUTFChars`、`GetByteArrayRegion`、`NewByteArray`、`FindClass`、`RegisterNatives` 等高频回调，并采用静态内存池避免数百万次迭代触发 ASan 内存泄漏报错，默认支持前置执行 `JNI_OnLoad`。
- **一键生成 Android NDK 交叉编译与 `adb` 真机推送脚本** — 自动识别 Android Bionic ELF（检测 `liblog.so` / `.note.android.ident`），匹配 `arm64-v8a`（`aarch64-linux-android`）、`armeabi-v7a`、`x86`、`x86_64` 工具链，随包生成 `build_android.sh` 与 `run_on_device.sh`。

---

## 系统架构与合成流水线

```mermaid
flowchart LR
    subgraph GH["1. Ghidra JVM 插件端"]
        UI["CodeBrowser 菜单与<br/>HarnessPreviewDialog"]
        DC["DecompInterface<br/>带类型函数原型提取"]
        EM["EngineManager + Protocol<br/>JSON-Line TCP :13371"]
    end

    subgraph PY["2. Python 分析引擎 (angr)"]
        PF["platform.py<br/>ELF / Mach-O / Android NDK ABI 识别"]
        SC["TargetScorer (CFGFast)<br/>输入面30% · 复杂度25% · 危险度25% · 可行性20%"]
        PR["params.py<br/>Ghidra->C 类型归一化 · Buffer+Len 配对"]
    end

    subgraph GEN["3. Jinja2 驱动代码合成"]
        TPL["afl_harness.c.j2 · libfuzzer_harness.c.j2<br/>_resolve_target.c.j2 · jni_stub.h.j2"]
        BND["完整可编译 Fuzz 工程包<br/>Makefile · types.h · NDK 脚本 · seeds/"]
    end

    UI --> DC --> EM
    EM <-- "JSON-Line TCP 127.0.0.1:13371" --> PF
    PF --> SC
    PF --> PR --> TPL --> BND
    SC --> EM
```

---

## 功能矩阵

### 参数类型识别与输入反序列化策略

| 参数分类 | 匹配的 Ghidra / C 类型 | Harness 生成的反序列化行为 |
|---|---|---|
| `BUFFER` | `void *`、`char *`、`uint8_t *`、`byte *`、`uchar *` | 切分剩余 Fuzz 输入字节流；自动配对的长度参数同步获得当前切片真实字节数 |
| `INT` | `int`、`uint32_t`、`size_t`、`undefined1..8`、`dword` | 通过带边界检查的 `consume_bytes()` 精确消费 `sizeof(T)` 字节 |
| `FLOAT` | `float`、`double` | 消费 `4` 或 `8` 字节填充浮点标量 |
| `STRUCT_PTR` | 自定义/不透明结构体指针（如 `kv_pair_t *`） | 自动补齐结构体前置声明，并分配由 Fuzz 数据填充的 256 字节栈缓冲区 |
| `FUNC_PTR` | `code *`、函数指针类型 | 安全置为 `NULL` 防止非法间接跳转 |

### 平台、函数寻址与 JNI 模式矩阵

| 配置维度 | 可选模式 | 行为说明 |
|---|---|---|
| **Fuzzer 格式（`fmt`）** | `afl` \| `libfuzzer` | AFL++ 文件输入 `main()` 驱动 vs. libFuzzer 内存 `LLVMFuzzerTestOneInput()` 驱动 |
| **目标平台** | `auto` \| `host` \| `android` | 自动检测 Android Bionic `.so`（`NEEDED liblog.so` / `.note.android.ident`）及 NDK 架构三元组 |
| **寻址模式（`call_mode`）** | `auto` \| `dlsym` \| `address` | 导出符号走 `dlsym`；未导出局部函数走 `load_bias + ELF vaddr`（锚点偏移或 `dl_iterate_phdr`） |
| **JNI 模式（`jni_mode`）** | `auto` \| `env` \| `onload` \| `off` | `Java_*` 自动合成 `(JNIEnv *, jobject, ...)`；`JNI_OnLoad` 按初始化函数单次调用；普通 C 函数关闭 JNI |

---

## 环境要求与安装指南

### 前置依赖

- **Ghidra** `11.0+`（已在 `11.4.3` 完整验证）与 **JDK** `17+`（推荐 `JDK 21+`）
- **Python** `3.10+`，安装 `angr>=9.2` 与 `jinja2`
- **C/C++ 编译工具链**：LLVM `clang`（用于 libFuzzer / ASan）、`AFL++`（可选，用于 AFL 模式）或 **Android NDK r25+**（`ANDROID_NDK_HOME`，可选，用于交叉编译 Android `.so` 驱动）

### 1. 构建并安装 Ghidra 扩展包

```bash
git clone https://github.com/overkazaf/FuzzGen4Ghidra.git
cd FuzzGen4Ghidra

export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.4.3_PUBLIC
gradle buildExtension -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR"

# 构建产物：dist/ghidra_*_FuzzGen4Ghidra.zip
# 安装路径：Ghidra → File → Install Extensions... → Add (+) → 选择 zip → 重启 Ghidra
# 启用插件：CodeBrowser → File → Configure... → 勾选 FuzzGen4Ghidra
```

### 2. 配置 Python 引擎虚拟环境

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "angr>=9.2" jinja2

# 可选：启动 ghidraRun 前显式指定虚拟环境 Python 解释器路径
export FUZZGEN_PYTHON="$PWD/.venv/bin/python3"
```

*（注：若未设置 `FUZZGEN_PYTHON`，`EngineManager` 会自动在项目目录及上级目录查找 `.venv/bin/python3`。）*

---

## 快速开始与实战示例

### 1. Ghidra 交互式工作流（桌面动态库）

1. 在 **CodeBrowser** 中导入并分析目标动态库（如 `libparser.so` 或 `demo/libdemo.dylib`）。
2. 点击顶部菜单 **FuzzGen4Ghidra → Scan Fuzz Targets**，查看按四维评分排序的 Top-20 高价值函数（如 `parse_kv`、`process_header`）。
3. 在 **Listing** 或 **Decompiler** 中定位目标函数，右键点击 **FuzzGen4Ghidra → Generate Fuzz Harness**。
4. 在 **Harness Preview** 窗口选择 **`libfuzzer`** 或 **`afl`**，点击 **Save to Directory...** 导出完整工程包并直接启动模糊测试：

```bash
cd output_dir/
cp /path/to/libparser.so ./
make          # 自动启用 AddressSanitizer (+ libFuzzer 或 afl-gcc) 编译
make fuzz     # 加载自动生成的 seeds/seed_000 启动覆盖率模糊测试
```

### 2. Android NDK 交叉编译与无导出符号 JNI `.so` 实战

审计从 APK 解包出的加固或裁剪符号 `.so`（例如仅导出 `JNI_OnLoad`）时：

1. 在 Ghidra 中打开该 `.so`，右键任意内部解析函数或 `Java_*` JNI 函数 → **FuzzGen4Ghidra → Generate Fuzz Harness**。
2. 插件自动识别 `platform=android`、`call_mode=address`（针对非导出函数）及 `run_jni_onload=true`。导出目录后使用 NDK 一键交叉编译并推送至设备：

```bash
cd android_harness_out/
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/28.0.12916984

make                  # 调用 aarch64-linux-android21-clang 编译 ARM64 PIE + ASan 可执行驱动
./run_on_device.sh    # 自动通过 adb push 目标 .so、harness 与 seeds/ 至 /data/local/tmp 并运行
```

### 3. 独立命令行 TCP 引擎模式（无需启动 Ghidra）

在自动化脚本或测试环境中，可直接启动 Python 引擎并通过 JSON-line TCP（`127.0.0.1:13371`）生成驱动：

```bash
# 终端 1：启动独立引擎服务
PYTHONPATH=python .venv/bin/python3 -m fuzzgen4ghidra_engine --host 127.0.0.1 --port 13371 -v

# 终端 2：初始化二进制、执行四维评分并合成 libFuzzer 工程包
echo '{"type":"init","params":{"binary_path":"./demo/libdemo.dylib"}}' | nc 127.0.0.1 13371
echo '{"type":"scan_targets","params":{"ghidra_functions":[]}}' | nc 127.0.0.1 13371
echo '{"type":"generate_harness","params":{
  "func_addr":"0x5f0",
  "func_name":"process_header",
  "target_binary":"libdemo.dylib",
  "fmt":"libfuzzer",
  "output_dir":"/tmp/fuzz_process_header",
  "ghidra_signature":{"params":[
    {"name":"data","type":"uchar *","size":8},
    {"name":"len","type":"int","size":4}
  ]}
}}' | nc 127.0.0.1 13371
```

---

## 验证套件与漏洞实验靶场

项目内置 **70 项自动化测试**以及两套真实可触发的原生动态库漏洞实验靶场：

```bash
# 1. 运行核心单元测试与模板生成测试（无需安装 angr）
PYTHONPATH=python python3 -m pytest test/ -v --ignore=test/test_integration.py

# 2. 运行全部 70 项测试（含 angr CFG、C 编译器实编验证与 Android NDK/JNI 回归测试）
PYTHONPATH=python .venv/bin/python3 -m pytest test/ -v

# 3. 运行 4 级栈溢出利用靶场 (demo/) 与 5 类 CWE 动态库审计靶场 (demo/so_audit/)
make -C demo poc
make -C demo/so_audit asan
```

---

## 项目目录结构

```text
FuzzGen4Ghidra/
├── demo/
│   ├── libdemo.c & poc_demo.c                   # 含栈溢出解析库与 4 级代码执行利用 PoC
│   └── so_audit/                                # 模拟含 5 类典型 CWE 漏洞的 Android/Linux .so 靶场
├── docs/
│   ├── index.html & styles.css & app.js         # GitHub Pages 暗色主题交互式文档与展示主页
│   └── images/                                  # 真实 Ghidra 插件截图（harness-preview、scan-results）
├── python/fuzzgen4ghidra_engine/
│   ├── engine.py                                # FuzzGenEngine（angr 加载、目标扫描与工程包导出）
│   ├── harness.py                               # Jinja2 驱动、Makefile、JNI 桩与 NDK 脚本生成器
│   ├── models.py & protocol.py                  # FuzzTarget、ParamInfo、ParamType 与 JSON-line 协议
│   ├── params.py                                # Ghidra->C 类型归一化与 Buffer+Length 智能配对
│   ├── platform.py                              # ELF/Mach-O/Android NDK ABI 检测与锚点偏移计算
│   ├── scorer.py                                # 四维加权可测性评分器
│   ├── server.py                                # 多线程 TCP JSON-line 服务端 (:13371)
│   └── templates/                               # afl/libfuzzer C、_resolve_target、jni_stub、Makefile、NDK 模板
├── src/main/java/fuzzgen4ghidra/
│   ├── FuzzGen4GhidraPlugin.java                # Ghidra ProgramPlugin 入口
│   ├── actions/                                 # ScanTargetsAction 与 GenerateHarnessAction
│   ├── engine/                                  # EngineManager（.venv 自动发现）与 EngineProtocol
│   └── ui/HarnessPreviewDialog.java             # 格式/平台/寻址/JNI 实时预览与一键导出对话框
├── test/                                        # 70 项单测、实编回归、NDK/JNI 与端到端集成测试
├── build.gradle                                 # Ghidra 扩展 Gradle 构建配置
└── extension.properties                         # Ghidra 扩展元信息
```

---

## overkazaf Ghidra 安全工具矩阵（Security Suite）

FuzzGen4Ghidra 是开源 **overkazaf Ghidra Security Suite** 的核心组件之一，五款工具协同构成覆盖“反混淆 → 类型重建 → 漏洞挖掘 → Fuzz 驱动生成 → 符号求解”的完整二进制安全分析闭环：

| 项目 | 分析阶段 | 核心能力 | 链接 |
|---|---|---|---|
| **[D810G](https://github.com/overkazaf/D810G)** | 反混淆还原 | OLLVM/Tigress 控制流平坦化还原、96 条 Z3 验证 MBA 化简规则、不透明谓词与虚假控制流消除、字符串解密与 VM 分析 | [GitHub](https://github.com/overkazaf/D810G) · [文档站](https://overkazaf.github.io/D810G/) |
| **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** | 类型与类重建 | 纯 Java High P-Code SSA 跨过程超 4 KB 结构体、联合体、数组与 `-fno-rtti` 剥离符号 C++ 虚表/继承层级恢复 | [GitHub](https://github.com/overkazaf/Structor4Ghidra) · [文档站](https://overkazaf.github.io/Structor4Ghidra/) |
| **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** | 污点与漏洞挖掘 | 融合 High P-Code SSA 与 `angr` VEX/Z3 的二进制 CWE 漏洞扫描器、指针生命周期状态机、SARIF 2.1.0 与 `--baseline` 增量门禁 | [GitHub](https://github.com/overkazaf/VulnHunter4Ghidra) · [文档站](https://overkazaf.github.io/VulnHunter4Ghidra/) |
| **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** *(当前仓库)* | Fuzz 驱动合成 | 基于 `angr` 四维目标评分与 Ghidra 类型恢复，自动生成支持 Android NDK、JNI 桩与本地符号偏移解析的 AFL++ / libFuzzer C Harness | [GitHub](https://github.com/overkazaf/FuzzGen4Ghidra) · [文档站](https://overkazaf.github.io/FuzzGen4Ghidra/) |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** | 符号与混合执行 | 一键符号化 `argv` / 函数参数 / 寄存器 / 内存、Find/Avoid 路径引导，基于 `angr` + `Triton` 双后端与 Z3 交互式求解约束 | [GitHub](https://github.com/overkazaf/Ponce4Ghidra) · [文档站](https://overkazaf.github.io/Ponce4Ghidra/) |

---

## 开源协议

本项目基于 **Apache License 2.0** 开源（详见 [`Module.manifest`](./Module.manifest)）。
