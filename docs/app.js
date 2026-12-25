(function () {
  'use strict';

  var STORAGE_THEME_KEY = 'fuzzgen4ghidra-theme';
  var STORAGE_LANG_KEY = 'fuzzgen4ghidra-lang';

  var TRANSLATIONS = {
    en: {
      'suite.bar': 'overkazaf · Ghidra Security Suite',
      'nav.showcase': 'Showcase',
      'nav.architecture': 'Architecture',
      'nav.capabilities': 'Capabilities',
      'nav.matrix': 'Type & JNI Matrix',
      'nav.quickstart': 'Quick Start',
      'nav.suite': 'Ghidra Suite',

      'hero.eyebrow': 'Ghidra Decompiler Signatures · angr 4-Axis Scoring · AFL++ & libFuzzer',
      'hero.subtitle':
        'Automated fuzzing harness synthesis for Ghidra powered by angr. Rank high-risk binary functions on 4 axes and export ready-to-compile AFL++ & libFuzzer bundles — complete with Android NDK Makefiles, leak-free JNIEnv stubs, and load-bias resolvers for non-exported .so functions.',
      'hero.cta.quickstart': 'Quick Start Guide',
      'hero.cta.showcase': 'View Live Showcase',
      'hero.cta.github': 'View on GitHub',
      'hero.install.label': 'Quick Build & Engine Setup',
      'hero.card.title': 'Synthesis & Validation Telemetry',
      'hero.kpi.score': 'Input (30%), Complexity (25%), Danger (25%), Feasibility (20%)',
      'hero.kpi.fmt': 'AFL++ file driver & libFuzzer LLVMFuzzerTestOneInput + ASan',
      'hero.kpi.ndk': 'Android arm64-v8a/armeabi-v7a, jni_stub.h & load_bias vaddr',
      'hero.kpi.tests': 'Verified protocol, scorer, host/NDK C compilation & JNI ASan',

      'code.copy': 'Copy',
      'code.copied': 'Copied!',

      'show.kicker': 'In-Ghidra Workbench & Synthesized Harnesses',
      'show.title': 'From Decompiler Function to Running Fuzzer in One Click',
      'show.lead':
        'Scan an entire shared library to rank high-risk entry points, preview synthesized C code with live mode switches, and export a complete buildable fuzz bundle.',
      'show.shot1': 'Harness Preview Dialog: Switch between AFL++ & libFuzzer, toggle Android NDK/JNI & local-symbol call modes, and export the full bundle.',
      'show.shot2': 'Scan Fuzz Targets Table: Top-ranked functions scored by Input Surface, CFG Complexity, Dangerous Calls (memcpy/strcpy), and Feasibility.',
      'show.code1.t': 'Desktop Shared Library · Buffer + Length Auto-Pairing',
      'show.code2.t': 'Stripped Local Symbol (load_bias + vaddr) & JNI_OnLoad Init',

      'arch.kicker': 'Dual-Process JVM ⇄ Python Architecture',
      'arch.title': '4-Stage Harness Synthesis Pipeline',
      'arch.lead':
        'Ghidra handles Decompiler type recovery and Swing preview dialogs on the JVM while a Python angr + Jinja2 engine over JSON-line TCP (:13371) performs CFG analysis, scoring, and multi-platform C code synthesis.',

      'cap.kicker': 'Engine Capabilities',
      'cap.title': 'Built for Real-World Desktop & Mobile Libraries',
      'cap.lead':
        'Handles stripped local functions, Bionic cross-compilation, JNI runtime callbacks, and multi-parameter deserialization out of the box.',
      'cap.c1.t': 'Automated Attack-Surface Ranking',
      'cap.c1.d': 'Scores every function across Input Surface (30%), Basic-Block Complexity (25%), Dangerous Sinks (25%), and Call Feasibility (20%) to surface top fuzz candidates immediately.',
      'cap.c2.t': 'Smart Signature Deserialization',
      'cap.c2.d': 'Maps Ghidra types (undefined4, uchar *) to valid C, consumes scalars and 256-byte struct buffers first, splits remaining fuzz bytes across buffers, and binds paired length scalars.',
      'cap.c3.t': 'One-Click Format Switching',
      'cap.c3.d': 'Toggle live between file-driven AFL++ harnesses and in-memory LLVMFuzzerTestOneInput drivers with preconfigured AddressSanitizer and UndefinedBehaviorSanitizer flags.',
      'cap.c4.t': 'Non-Exported Local Symbol Fuzzing',
      'cap.c4.d': 'Computes ASLR load_bias from an exported anchor (e.g., JNI_OnLoad) or dl_iterate_phdr() to fuzz hidden internal functions by raw ELF virtual address, failing loudly with exit(2) on error.',
      'cap.c5.t': 'Permissive Static-Pool JNIEnv & JavaVM',
      'cap.c5.d': 'Generates jni_stub.h covering all JNINativeInterface slots with functional String/ByteArray/RegisterNatives helpers backed by a static pool and optional JNI_OnLoad pre-init.',
      'cap.c6.t': 'Turnkey NDK Build & Device Runner',
      'cap.c6.d': 'Auto-selects aarch64-linux-android / armv7a-linux-androideabi toolchains and emits build_android.sh plus run_on_device.sh to push target .so, harness, and seeds over adb.',

      'mat.kicker': 'Synthesis Reference',
      'mat.title': 'Parameter Classification & Android JNI Modes',
      'mat.col.match': 'Matched Ghidra / C Signatures',
      'mat.col.beh': 'Generated Harness Behavior',
      'mat.p1': 'Slices remaining fuzzer input bytes; auto-paired length argument receives exact slice size',
      'mat.p2': 'Reads exact sizeof(T) bytes from input stream via bounds-checked consume_bytes()',
      'mat.p3': 'Reads 4 or 8 bytes into floating-point scalar variable',
      'mat.p4': 'Emits forward struct declaration + 256-byte fuzz-filled stack buffer',
      'mat.p5': 'Stubbed safely to NULL',
      'mat.col.opt': 'Harness Option',
      'mat.col.modes': 'Supported Modes',
      'mat.col.desc': 'Resolution & Runtime Semantics',
      'mat.m1': 'dlsym for exported functions; load_bias + ELF vaddr for stripped/internal symbols (hard exit(2) on failure)',
      'mat.m2': 'Java_* injects stub (JNIEnv *, jobject) and fuzzes remaining args; JNI_OnLoad runs (JavaVM *, void *)',
      'mat.m3': 'Executes library JNI_OnLoad once before fuzz loop so RegisterNatives and global state initialize',

      'qs.kicker': 'Step-by-Step Usage',
      'qs.title': 'Desktop, Android NDK & Headless TCP Workflows',
      'qs.host.t': '1. Build Extension & Fuzz Host Library',
      'qs.ndk.t': '2. Android NDK Cross-Compile & On-Device Fuzzing',
      'qs.tcp.t': '3. Standalone Headless TCP Engine (:13371)',

      'suite.kicker': 'End-to-End Binary Analysis Ecosystem',
      'suite.title': 'overkazaf Ghidra Security Suite',
      'suite.lead': 'Five interoperable Ghidra extensions spanning deobfuscation, type reconstruction, taint hunting, fuzz harness synthesis, and symbolic execution.',
      'suite.d810g': 'OLLVM/Tigress deflattening, 96 Z3-verified MBA rules, opaque predicate & BCF removal, string decryption & VM analysis.',
      'suite.structor': 'Pure-Java High P-Code SSA >4 KB struct, union, array & -fno-rtti stripped C++ vtable/hierarchy workbench.',
      'suite.vulnhunter': 'Hybrid High P-Code SSA + angr VEX/Z3 taint & CWE vulnerability scanner with SARIF 2.1.0 CI gates.',
      'suite.fuzzgen': '4-axis angr target scoring & automated AFL++ / libFuzzer C harness generator with Android NDK & JNI stubs.',
      'suite.ponce': 'Interactive symbolic & concolic execution (angr + Triton) with Z3 multi-solution constraint solving.',

      'footer.text': 'FuzzGen4Ghidra · Apache License 2.0 · Automated AFL++ & libFuzzer Synthesis for Ghidra'
    },
    zh: {
      'suite.bar': 'overkazaf · Ghidra 安全工具矩阵',
      'nav.showcase': '界面与代码',
      'nav.architecture': '架构流水线',
      'nav.capabilities': '核心特性',
      'nav.matrix': '类型与 JNI 矩阵',
      'nav.quickstart': '快速开始',
      'nav.suite': '安全套件',

      'hero.eyebrow': 'Ghidra 反编译原型恢复 · angr 四维目标评分 · AFL++ 与 libFuzzer',
      'hero.subtitle':
        '基于 angr 的 Ghidra 自动化 Fuzz 驱动合成插件。从四个加权维度评估高价值攻击面，一键导出可直接编译的 AFL++ 与 libFuzzer 工程包——内置 Android NDK 交叉编译、零泄漏 JNIEnv 桩与非导出函数 load_bias 偏移寻址。',
      'hero.cta.quickstart': '快速上手指南',
      'hero.cta.showcase': '查看界面与代码展示',
      'hero.cta.github': '访问 GitHub',
      'hero.install.label': '一键构建扩展与配置引擎',
      'hero.card.title': '代码合成与回归验证指标',
      'hero.kpi.score': '输入面(30%)、复杂度(25%)、危险调用(25%)、可行性(20%)',
      'hero.kpi.fmt': '同时支持 AFL++ 文件驱动与 libFuzzer 内存驱动 + ASan',
      'hero.kpi.ndk': '支持 Android arm64-v8a/armeabi-v7a、jni_stub.h 与基址寻址',
      'hero.kpi.tests': '覆盖协议、四维评分、桌面/NDK 实编验证与 JNI ASan 测试',

      'code.copy': '复制',
      'code.copied': '已复制！',

      'show.kicker': 'Ghidra 内置预览与合成代码展示',
      'show.title': '从反编译器函数到运行 Fuzzer 仅需一次右键',
      'show.lead':
        '全库扫描自动排序高风险入口函数，在预览对话框中实时切换 Fuzzer 格式、目标平台与 JNI 模式，一键导出完整可编译 Fuzz 工程包。',
      'show.shot1': 'Harness Preview 预览窗口：支持实时切换 AFL++ / libFuzzer、Android NDK / JNI 及本地符号寻址模式，并一键导出工程目录。',
      'show.shot2': 'Scan Fuzz Targets 评分面板：按输入面、基本块复杂度、危险调用（memcpy/strcpy）与可行性输出 Top 高价值目标。',
      'show.code1.t': '桌面动态库 · Buffer + Length 参数自动配对切片',
      'show.code2.t': '加固 Android .so 非导出本地函数（load_bias + vaddr）与 JNI_OnLoad 初始化',

      'arch.kicker': 'JVM ⇄ Python 双进程协同架构',
      'arch.title': '4 阶段 Fuzz 驱动合成流水线',
      'arch.lead':
        'Ghidra Java 端负责反编译器签名提取与交互预览，Python angr + Jinja2 引擎通过 JSON-line TCP (:13371) 完成 CFG 分析、四维评分与多平台 C 代码合成。',

      'cap.kicker': '核心工程能力',
      'cap.title': '专为真实桌面与移动端原生动态库打造',
      'cap.lead':
        '开箱解决非导出局部函数寻址、Android Bionic 交叉编译、JNI 回调桩崩溃与多参数字节流反序列化难题。',
      'cap.c1.t': '四维攻击面自动量化评分',
      'cap.c1.d': '综合输入面（30%）、基本块复杂度（25%）、高危函数调用（25%）与调用可行性（20%）输出 0–100 评分，快速锁定最值得 Fuzz 的解析函数。',
      'cap.c2.t': '智能参数分类与长度绑定',
      'cap.c2.d': '将 Ghidra 非标准类型（undefined4、uchar *）映射为合法 C 类型，按序消费标量与 256 字节结构体缓冲区，自动平分多缓冲区并绑定对应长度参数。',
      'cap.c3.t': 'AFL++ 与 libFuzzer 双格式秒切',
      'cap.c3.d': '即时切换基于文件的 AFL++ 驱动与进程内 LLVMFuzzerTestOneInput 驱动，Makefile 默认集成 AddressSanitizer 与 UBSan。',
      'cap.c4.t': '非导出局部函数基址偏移调用',
      'cap.c4.d': '通过导出锚点（如 JNI_OnLoad）或 dl_iterate_phdr() 计算 ASLR load_bias，直接按 ELF 虚拟地址调用内部隐藏函数；解析失败立即 exit(2) 杜绝假阴性。',
      'cap.c5.t': '零内存泄漏静态池 JNIEnv / JavaVM',
      'cap.c5.d': '合成填满全部 JNINativeInterface 槽位的 jni_stub.h，内置静态池支撑的字符串/字节数组/RegisterNatives 实现，并支持前置运行 JNI_OnLoad。',
      'cap.c6.t': '一键 Android NDK 交叉编译与推送',
      'cap.c6.d': '自动匹配 aarch64-linux-android / armv7a-linux-androideabi 编译三元组，随包生成 build_android.sh 与 adb 自动推送执行脚本 run_on_device.sh。',

      'mat.kicker': '代码合成技术参考',
      'mat.title': '参数反序列化策略与 Android JNI 模式矩阵',
      'mat.col.match': '匹配的 Ghidra / C 类型签名',
      'mat.col.beh': '生成的 Harness 反序列化行为',
      'mat.p1': '切分剩余 Fuzz 输入字节流；自动配对的长度参数同步获得当前切片字节数',
      'mat.p2': '通过带边界检查的 consume_bytes() 从输入流精确读取 sizeof(T) 字节',
      'mat.p3': '读取 4 或 8 字节填充浮点标量变量',
      'mat.p4': '生成结构体前置声明 + 由 Fuzz 数据填充的 256 字节栈缓冲区',
      'mat.p5': '安全置为 NULL 指针',
      'mat.col.opt': '配置选项',
      'mat.col.modes': '支持模式',
      'mat.col.desc': '寻址与运行时语义',
      'mat.m1': '导出函数走 dlsym；未导出局部符号走 load_bias + ELF vaddr（失败打印 FATAL 并 exit(2)）',
      'mat.m2': 'Java_* 自动注入桩 (JNIEnv *, jobject) 并 Fuzz 后续参数；JNI_OnLoad 按 (JavaVM *, void *) 调用',
      'mat.m3': '在进入 Fuzz 循环前单次执行 JNI_OnLoad，完成 RegisterNatives 动态注册与全局状态初始化',

      'qs.kicker': '分步实战指南',
      'qs.title': '桌面动态库、Android NDK 与无头 TCP 引擎工作流',
      'qs.host.t': '1. 构建扩展并 Fuzz 桌面动态库',
      'qs.ndk.t': '2. Android NDK 交叉编译与真机推送运行',
      'qs.tcp.t': '3. 独立无头 TCP 引擎命令行调用 (:13371)',

      'suite.kicker': '端到端二进制安全分析生态',
      'suite.title': 'overkazaf Ghidra Security Suite',
      'suite.lead': '五款协同工作的 Ghidra 安全插件，覆盖“反混淆 → 类型重建 → 污点漏洞挖掘 → Fuzz 驱动合成 → 符号执行求解”完整工作流。',
      'suite.d810g': 'OLLVM/Tigress 控制流平坦化还原、96 条 Z3 验证 MBA 规则、不透明谓词与虚假控制流消除、字符串解密与 VM 分析。',
      'suite.structor': '纯 Java High P-Code SSA 跨过程超 4 KB 结构体、联合体、数组与 -fno-rtti 剥离 C++ 虚表/类层级恢复。',
      'suite.vulnhunter': '融合 High P-Code SSA 与 angr VEX/Z3 的二进制污点与 CWE 漏洞扫描工作台，支持 SARIF 2.1.0 门禁。',
      'suite.fuzzgen': '基于 angr 四维目标评分与 Ghidra 类型恢复，自动生成支持 Android NDK 与 JNI 桩的 AFL++ / libFuzzer 驱动。',
      'suite.ponce': '基于 angr + Triton 双后端与 Z3 的交互式符号与混合执行插件，一键符号化并求解路径约束。',

      'footer.text': 'FuzzGen4Ghidra · Apache License 2.0 · 面向 Ghidra 的自动化 AFL++ 与 libFuzzer 驱动合成器'
    }
  };

  function getSaved(k, fb) {
    try { return window.localStorage.getItem(k) || fb; } catch (_) { return fb; }
  }
  function setSaved(k, v) {
    try { window.localStorage.setItem(k, v); } catch (_) {}
  }

  function applyTheme(theme) {
    var norm = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', norm);
    var btn = document.getElementById('theme-toggle');
    if (btn) {
      btn.textContent = norm === 'light' ? '☾ Dark' : '☀ Light';
    }
    setSaved(STORAGE_THEME_KEY, norm);
  }

  function applyLang(lang) {
    var norm = lang === 'zh' ? 'zh' : 'en';
    var dict = TRANSLATIONS[norm];
    document.documentElement.setAttribute('lang', norm === 'zh' ? 'zh-CN' : 'en');
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute('data-i18n');
      if (Object.prototype.hasOwnProperty.call(dict, k)) {
        nodes[i].textContent = dict[k];
      }
    }
    var htmlNodes = document.querySelectorAll('[data-i18n-html]');
    for (var j = 0; j < htmlNodes.length; j++) {
      var hk = htmlNodes[j].getAttribute('data-i18n-html');
      if (Object.prototype.hasOwnProperty.call(dict, hk)) {
        htmlNodes[j].innerHTML = dict[hk];
      }
    }
    var btn = document.getElementById('lang-toggle');
    if (btn) {
      btn.textContent = norm === 'zh' ? 'EN' : '中文';
    }
    setSaved(STORAGE_LANG_KEY, norm);
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        var ok = document.execCommand('copy');
        document.body.removeChild(ta);
        ok ? resolve() : reject(new Error('copy failed'));
      } catch (e) { reject(e); }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    applyTheme(getSaved(STORAGE_THEME_KEY, 'dark'));
    var urlLang = null;
    try { urlLang = new URLSearchParams(window.location.search).get('lang'); } catch (_) {}
    applyLang((urlLang === 'zh' || urlLang === 'en') ? urlLang : getSaved(STORAGE_LANG_KEY, 'en'));

    var tBtn = document.getElementById('theme-toggle');
    if (tBtn) {
      tBtn.addEventListener('click', function () {
        applyTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
      });
    }
    var lBtn = document.getElementById('lang-toggle');
    if (lBtn) {
      lBtn.addEventListener('click', function () {
        applyLang(document.documentElement.getAttribute('lang') === 'zh-CN' ? 'en' : 'zh');
      });
    }

    var cBtns = document.querySelectorAll('.copy-btn[data-copy-target]');
    for (var i = 0; i < cBtns.length; i++) {
      (function (btn) {
        btn.addEventListener('click', function () {
          var target = document.getElementById(btn.getAttribute('data-copy-target'));
          if (!target) return;
          copyText((target.textContent || '').trim()).then(function () {
            var lang = document.documentElement.getAttribute('lang') === 'zh-CN' ? 'zh' : 'en';
            btn.classList.add('copied');
            btn.textContent = TRANSLATIONS[lang]['code.copied'];
            window.setTimeout(function () {
              btn.classList.remove('copied');
              var cur = document.documentElement.getAttribute('lang') === 'zh-CN' ? 'zh' : 'en';
              btn.textContent = TRANSLATIONS[cur]['code.copy'];
            }, 1600);
          }, function () {});
        });
      })(cBtns[i]);
    }
  });
})();
