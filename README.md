<div align="center">

# FuzzGen4Ghidra

**Automated AFL++ & libFuzzer Harness Synthesis and Target Scoring Workbench for Ghidra (Desktop & Android NDK / JNI)**

[English](./README.md) | [简体中文](./README_CN.md) · [🌐 Live Documentation & Showcase](https://overkazaf.github.io/FuzzGen4Ghidra/)

[![Stars](https://img.shields.io/github/stars/overkazaf/FuzzGen4Ghidra?style=flat-square&color=f97316)](https://github.com/overkazaf/FuzzGen4Ghidra/stargazers)
[![Ghidra](https://img.shields.io/badge/Ghidra-11.0%2B_(Tested_11.4.3)-bf360c?style=flat-square)](https://ghidra-sre.org/)
[![Language](https://img.shields.io/badge/Java_17%2B_%7C_Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#prerequisites--installation)
[![Fuzzers](https://img.shields.io/badge/Fuzzers-AFL%2B%2B_%26_libFuzzer-ef4444?style=flat-square)](#feature-matrix)
[![Android](https://img.shields.io/badge/Android-NDK_%2B_JNI_Stubs_%2B_Load_Bias-10b981?style=flat-square)](#android-ndk-cross-compilation--jni-fuzzing)
[![Tests](https://img.shields.io/badge/Tests-70_Passed-10b981?style=flat-square)](#verification--demos)
[![Docs](https://img.shields.io/badge/Docs-GitHub_Pages-38bdf8?style=flat-square)](https://overkazaf.github.io/FuzzGen4Ghidra/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat-square)](./Module.manifest)

</div>

---

**FuzzGen4Ghidra** bridges static reverse engineering in Ghidra and dynamic coverage-guided fuzzing (`AFL++`, `libFuzzer`). Combining **Ghidra Decompiler signature recovery** with **`angr` CFG 4-axis target scoring** and **Jinja2 C code synthesis**, it ranks the highest-value attack surfaces in native shared libraries (`ELF`, `Mach-O`, hardened Android JNI `.so`) and exports complete, ready-to-compile fuzzing bundles — including `Makefile`, `types.h`, ASan-safe `JNIEnv`/`JavaVM` stubs, load-bias local-symbol resolvers, NDK build scripts, and initial seed corpora.

| Live Harness Preview & Mode Switcher | 4-Axis Ranked Fuzz Target Scanner |
|:---:|:---:|
| ![Harness Preview Dialog](docs/images/harness-preview.png) | ![Scan Fuzz Targets Results](docs/images/scan-results.png) |

---

## Key Highlights & Differentiators

- **4-Axis `angr` Fuzzability Scorer (`TargetScorer`)** — Ranks every non-trivial function (`0–100`) across **Input Surface (30%)**, **CFG Complexity (25%)**, **Dangerous Sinks (25%)**, and **Call Feasibility (20%)**, streaming live scan progress into Ghidra so you fuzz `parse_kv` (`54.0`) instead of `get_api_version` (`2.0`).
- **Decompiler Type & Buffer+Length Pairing (`params.py`)** — Normalizes non-standard Ghidra types (`undefined4 -> uint32_t`, `uchar * -> unsigned char *`), classifies parameters into `BUFFER`, `INT`, `FLOAT`, `STRUCT_PTR`, and `FUNC_PTR`, allocates 256-byte raw stack storage for opaque struct pointers, and automatically binds length scalars to their matching buffer slices.
- **Dual Fuzzer Ecosystems (`AFL++` & `libFuzzer`)** — Switch instantaneously between file-driven **AFL++** harnesses (`main(argc, argv)` + `afl-gcc`/`afl-clang-fast` + ASan) and in-process **libFuzzer** harnesses (`LLVMFuzzerTestOneInput` + `-fsanitize=fuzzer,address`).
- **Hardened Android `.so` Local-Symbol Resolution (`load_bias + vaddr`)** — Commercial Android libraries often strip exports down to `JNI_OnLoad` alone. FuzzGen4Ghidra computes runtime `load_bias` from an exported anchor (`dlsym(h, "JNI_OnLoad") - anchor_vaddr`, falling back to `dl_iterate_phdr()`) to invoke non-exported internal functions directly by ELF virtual address — failing loudly (`FATAL` + `exit(2)`) if resolution fails.
- **Zero-Leak `JNIEnv` & `JavaVM` Synthesis (`jni_stub.h`)** — Populates every slot of `JNINativeInterface` and `JNIInvokeInterface` with safe no-ops while implementing real `GetStringUTFChars`, `GetByteArrayRegion`, `NewByteArray`, `FindClass`, and `RegisterNatives` backed by a static memory pool (preventing false ASan/LSan leak aborts across millions of iterations), with optional `JNI_OnLoad` pre-execution.
- **One-Click Android NDK Cross-Build & `adb` Deployment** — Auto-detects Android ELFs (`liblog.so` / `.note.android.ident`), selects the matching NDK triple (`aarch64-linux-android` / `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`), and generates `build_android.sh` + `run_on_device.sh` (`adb push` + on-device execution).

---

## Architecture & Analysis Pipeline

```mermaid
flowchart LR
    subgraph GH["1. Ghidra JVM Extension"]
        UI["CodeBrowser Actions &<br/>HarnessPreviewDialog"]
        DC["DecompInterface<br/>Typed Function Signatures"]
        EM["EngineManager + Protocol<br/>JSON-Line TCP :13371"]
    end

    subgraph PY["2. Python Analysis Engine (angr)"]
        PF["platform.py<br/>ELF / Mach-O / Android NDK ABI"]
        SC["TargetScorer (CFGFast)<br/>Input 30% · Block 25% · Sink 25% · Feas 20%"]
        PR["params.py<br/>Ghidra->C Map · Buffer+Len Pairing"]
    end

    subgraph GEN["3. Jinja2 Harness Synthesis"]
        TPL["afl_harness.c.j2 · libfuzzer_harness.c.j2<br/>_resolve_target.c.j2 · jni_stub.h.j2"]
        BND["Exported Fuzz Bundle<br/>Makefile · types.h · NDK Scripts · seeds/"]
    end

    UI --> DC --> EM
    EM <-- "JSON-Line TCP 127.0.0.1:13371" --> PF
    PF --> SC
    PF --> PR --> TPL --> BND
    SC --> EM
```

---

## Feature Matrix

### Capabilities & Parameter Deserialization Matrix

| Parameter Class | Matched Ghidra / C Types | Synthesized Harness Deserialization |
|---|---|---|
| `BUFFER` | `void *`, `char *`, `uint8_t *`, `byte *`, `uchar *` | Slices remaining fuzzer input buffer; auto-paired length param receives exact slice byte count |
| `INT` | `int`, `uint32_t`, `size_t`, `undefined1..8`, `dword` | Consumes exact `sizeof(T)` bytes from input stream via bounds-checked `consume_bytes()` |
| `FLOAT` | `float`, `double` | Consumes `4` or `8` bytes into IEEE-754 scalar storage |
| `STRUCT_PTR` | Custom/opaque pointer types (e.g., `kv_pair_t *`) | Emits forward struct declaration + 256-byte fuzz-populated stack buffer |
| `FUNC_PTR` | `code *`, C function pointers | Safely stubbed to `NULL` |

### Target Resolution & JNI Modes

| Option | Modes | Behavior |
|---|---|---|
| **Fuzzer Format (`fmt`)** | `afl` \| `libfuzzer` | File-based `main()` for AFL++ vs. in-memory `LLVMFuzzerTestOneInput()` for libFuzzer |
| **Target Platform** | `auto` \| `host` \| `android` | Auto-detects Android Bionic `.so` (`NEEDED liblog.so` / `.note.android.ident`) and NDK triple/ABI |
| **Call Mode (`call_mode`)** | `auto` \| `dlsym` \| `address` | `dlsym` for exported symbols; `load_bias + ELF vaddr` (via anchor or `dl_iterate_phdr`) for stripped/local functions |
| **JNI Mode (`jni_mode`)** | `auto` \| `env` \| `onload` \| `off` | Synthesizes `(JNIEnv *, jobject, ...)` for `Java_*`, `(JavaVM *, void *)` for `JNI_OnLoad`, or plain C |

---

## Prerequisites & Installation

### Prerequisites

- **Ghidra** `11.0+` (tested with `11.4.3`) and **JDK** `17+` (`JDK 21+` recommended)
- **Python** `3.10+` with `angr>=9.2` and `jinja2`
- **C/C++ Toolchain**: LLVM `clang` (for libFuzzer / ASan), `AFL++` (optional, for AFL harnesses), or **Android NDK r25+** (`ANDROID_NDK_HOME`, optional for Android `.so` targets)

### 1. Build & Install the Ghidra Extension

```bash
git clone https://github.com/overkazaf/FuzzGen4Ghidra.git
cd FuzzGen4Ghidra

export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.4.3_PUBLIC
gradle buildExtension -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR"

# Output archive: dist/ghidra_*_FuzzGen4Ghidra.zip
# In Ghidra: File → Install Extensions... → Add (+) → select zip → Restart Ghidra
# In CodeBrowser: File → Configure... → enable FuzzGen4Ghidra
```

### 2. Configure the Python Engine Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "angr>=9.2" jinja2

# Optional: explicitly point Ghidra to your Python venv before launching ghidraRun
export FUZZGEN_PYTHON="$PWD/.venv/bin/python3"
```

*(Note: `EngineManager` automatically discovers `.venv/bin/python3` in `FuzzGen4Ghidra` or its parent directories if `FUZZGEN_PYTHON` is unset.)*

---

## Quickstart & Real Usage Examples

### 1. Interactive Ghidra Workflow (Desktop Shared Library)

1. Open a shared library (e.g. `libparser.so` or `demo/libdemo.dylib`) in **CodeBrowser**.
2. Run **FuzzGen4Ghidra → Scan Fuzz Targets** from the top menu bar to inspect the 4-axis ranked top targets (`parse_kv`, `process_header`, etc.).
3. Navigate to a high-scoring target function in the **Listing** or **Decompiler**, right-click → **FuzzGen4Ghidra → Generate Fuzz Harness**.
4. In **Harness Preview**, choose **`libfuzzer`** or **`afl`**, click **Save to Directory...**, and launch fuzzing immediately:

```bash
cd output_dir/
cp /path/to/libparser.so ./
make          # Compiles harness with AddressSanitizer (+ libFuzzer or afl-gcc)
make fuzz     # Starts coverage-guided fuzzing with generated seeds/seed_000
```

### 2. Android NDK Cross-Compilation & Stripped JNI `.so` Fuzzing

When auditing an Android APK native library (`unzip app.apk 'lib/arm64-v8a/*.so'`) that exports only `JNI_OnLoad`:

1. Load the `.so` in Ghidra, right-click any internal local function or `Java_*` JNI entry → **FuzzGen4Ghidra → Generate Fuzz Harness**.
2. FuzzGen4Ghidra auto-selects `platform=android`, `call_mode=address` (for non-exported functions), and `run_jni_onload=true`. Save the bundle and cross-compile with Android NDK:

```bash
cd android_harness_out/
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/28.0.12916984

make                  # Cross-compiles PIE ARM64 binary with aarch64-linux-android21-clang + ASan
./run_on_device.sh    # adb push target .so + harness + seeds/ to /data/local/tmp and run
```

### 3. Headless / Standalone TCP Engine Mode (Without Ghidra)

You can drive the Python engine directly over JSON-line TCP (`127.0.0.1:13371`) from scripts or CI pipelines:

```bash
# Terminal 1: Start standalone FuzzGen4Ghidra engine
PYTHONPATH=python .venv/bin/python3 -m fuzzgen4ghidra_engine --host 127.0.0.1 --port 13371 -v

# Terminal 2: Load binary, rank targets, and synthesize a libFuzzer bundle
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

## Verification & Demos

FuzzGen4Ghidra includes **70 automated tests** plus two end-to-end vulnerable native library labs:

```bash
# Run unit & template synthesis tests (no angr required)
PYTHONPATH=python python3 -m pytest test/ -v --ignore=test/test_integration.py

# Run full 70-test suite including angr CFG, C compilation & Android NDK/JNI checks
PYTHONPATH=python .venv/bin/python3 -m pytest test/ -v

# Run 4-stage stack overflow exploitation PoC lab (demo/) & 5-CWE .so audit lab (demo/so_audit/)
make -C demo poc
make -C demo/so_audit asan
```

---

## Project Layout

```text
FuzzGen4Ghidra/
├── demo/
│   ├── libdemo.c & poc_demo.c                   # Vulnerable parser library & 4-stage exploit PoC
│   └── so_audit/                                # Simulated Android/Linux .so with 5 CWE patterns
├── docs/
│   ├── index.html & styles.css & app.js         # GitHub Pages dark-mode interactive showcase
│   └── images/                                  # Real Ghidra screenshots (harness-preview, scan-results)
├── python/fuzzgen4ghidra_engine/
│   ├── engine.py                                # FuzzGenEngine (angr Project, scan & bundle export)
│   ├── harness.py                               # Jinja2 harness, Makefile, JNI & NDK script renderer
│   ├── models.py & protocol.py                  # FuzzTarget, ParamInfo, ParamType & JSON-line protocol
│   ├── params.py                                # Ghidra->C type normalizer & buffer+length pairing
│   ├── platform.py                              # ELF/Mach-O/Android NDK ABI & anchor vaddr resolver
│   ├── scorer.py                                # 4-axis weighted fuzzability scorer
│   ├── server.py                                # Multi-threaded TCP JSON-line server (:13371)
│   └── templates/                               # afl/libfuzzer C, _resolve_target, jni_stub, Makefile, NDK scripts
├── src/main/java/fuzzgen4ghidra/
│   ├── FuzzGen4GhidraPlugin.java                # Ghidra ProgramPlugin entry point
│   ├── actions/                                 # ScanTargetsAction & GenerateHarnessAction
│   ├── engine/                                  # EngineManager (.venv auto-discovery) & EngineProtocol
│   └── ui/HarnessPreviewDialog.java             # Live format/platform/call/JNI switcher & bundle exporter
├── test/                                        # 70 unit, regression, NDK/JNI & integration tests
├── build.gradle                                 # Ghidra extension Gradle build script
└── extension.properties                         # Ghidra extension metadata
```

---

## overkazaf Ghidra Security Suite

FuzzGen4Ghidra is part of the open-source **overkazaf Ghidra Security Suite** — an end-to-end binary reverse engineering and vulnerability research workflow for Ghidra:

| Project | Stage | Core Capability | Links |
|---|---|---|---|
| **[D810G](https://github.com/overkazaf/D810G)** | Deobfuscation | OLLVM/Tigress control-flow deflattening, 96 Z3-verified MBA rules, opaque predicate & BCF removal, string decryption, VM analysis | [GitHub](https://github.com/overkazaf/D810G) · [Docs](https://overkazaf.github.io/D810G/) |
| **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** | Type & Class Recovery | Pure-Java High P-Code SSA interprocedural >4 KB struct, union, array & `-fno-rtti` stripped C++ vtable/hierarchy reconstruction | [GitHub](https://github.com/overkazaf/Structor4Ghidra) · [Docs](https://overkazaf.github.io/Structor4Ghidra/) |
| **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** | Taint & CWE Hunting | Hybrid High P-Code SSA + `angr` VEX/Z3 vulnerability scanner, pointer lifecycle state machines, SARIF 2.1.0 & `--baseline` CI gate | [GitHub](https://github.com/overkazaf/VulnHunter4Ghidra) · [Docs](https://overkazaf.github.io/VulnHunter4Ghidra/) |
| **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** *(this repo)* | Fuzz Harness Synthesis | 4-axis `angr` target scoring & automated AFL++ / libFuzzer C harness generation with Android NDK, JNI stubs & local-symbol bias resolution | [GitHub](https://github.com/overkazaf/FuzzGen4Ghidra) · [Docs](https://overkazaf.github.io/FuzzGen4Ghidra/) |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** | Symbolic & Concolic Solving | Interactive `argv` / arg / register / memory symbolization, Find/Avoid steering & Z3 constraint solving via `angr` + `Triton` | [GitHub](https://github.com/overkazaf/Ponce4Ghidra) · [Docs](https://overkazaf.github.io/Ponce4Ghidra/) |

---

## License

Licensed under the **Apache License 2.0** (see [`Module.manifest`](./Module.manifest)).
