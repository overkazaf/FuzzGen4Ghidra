/* ══════════════════════════════════════════════════════════════════════
   FuzzGen4Ghidra — +5 // terminal theme Bilingual Dictionary & Runtime
   Matches https://overkazaf.github.io/blogs/ 1:1 (localStorage('pref-theme'))
   ══════════════════════════════════════════════════════════════════════ */
window.P5_I18N = {
  en: {
    'suite.bar': '[ghidra-suite]',
    'hero.subtitle':
      'Automated fuzzing harness synthesis for Ghidra powered by angr. Rank high-risk binary functions on 4 axes and export ready-to-compile AFL++ & libFuzzer bundles — complete with Android NDK Makefiles, leak-free JNIEnv stubs, and load-bias resolvers for non-exported .so functions.',
    'hero.cta.quickstart': '$ ./quickstart',
    'hero.cta.showcase': './live_harnesses',
    'hero.cta.matrix': './type_jni_matrix',
    'hero.cta.github': 'git clone ↗',
    'hero.install.label': 'bash // quick build & engine setup',
    'hero.kpi.score': 'Input (30%), Complexity (25%), Danger (25%), Feasibility (20%)',
    'hero.kpi.fmt': 'AFL++ file driver & libFuzzer LLVMFuzzerTestOneInput + ASan',
    'hero.kpi.ndk': 'Android arm64-v8a/armeabi-v7a, jni_stub.h & load_bias vaddr',
    'hero.kpi.tests': 'Verified protocol, scorer, host/NDK C compilation & JNI ASan',

    'arch.kicker': 'Dual-Process Ghidra JVM <-> JSON-Line TCP (:13371) <-> Python angr + Jinja2 Code Synthesizer',
    'arch.title': '4-Stage Harness Synthesis Architecture',
    'arch.lead':
      'Ghidra handles Decompiler type recovery and Swing preview dialogs on the JVM while a Python angr + Jinja2 engine over JSON-line TCP (:13371) performs CFG analysis, scoring, and multi-platform C code synthesis.',

    'insight.tag': '[INSIGHT]',
    'insight.title': 'Why naive dlsym() fuzz harnesses fail on hardened Android JNI .so targets',
    'insight.body':
      'Commercial Android native libraries frequently strip all local symbols, export only JNI_OnLoad, and bind internal parsers dynamically via RegisterNatives. FuzzGen4Ghidra computes ASLR load_bias from an exported anchor (falling back to dl_iterate_phdr), runs JNI_OnLoad once against a zero-malloc static-pool JavaVM/JNIEnv stub (jni_stub.h) so ASan LeakSanitizer stays clean across millions of iterations, and binds unexported internal targets directly at load_bias + ELF_vaddr.',

    'show.kicker': 'In-Ghidra Workbench Screenshots & Synthesized libFuzzer / Android JNI Harnesses',
    'show.title': 'From Decompiler Function to Running Fuzzer in One Click',
    'show.lead':
      'Scan an entire shared library to rank high-risk entry points, preview synthesized C code with live mode switches, and export a complete buildable fuzz bundle.',
    'show.shot1': 'Harness Preview Dialog: Switch between AFL++ & libFuzzer, toggle Android NDK/JNI & local-symbol call modes, and export the full bundle.',
    'show.shot2': 'Scan Fuzz Targets Table: Top-ranked functions scored by Input Surface, CFG Complexity, Dangerous Calls (memcpy/strcpy), and Feasibility.',
    'show.code1.t': 'c // libFuzzer · buffer + length auto-pairing',
    'show.code2.t': 'c // android jni .so · load_bias + vaddr & JNI_OnLoad',

    'cap.kicker': 'Engine Capabilities · ParamType Deserialization · Android JNI Modes · Tool Matrix',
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

    'cmp.title': 'How FuzzGen4Ghidra Compares',
    'cmp.col.cap': 'Capability',
    'cmp.col.man': 'Manual dlopen Harness',
    'cmp.col.src': 'Source/AST Generators (FUDGE / FuzzGen)',
    'cmp.r1.c': 'Stripped Binary-Only Targets',
    'cmp.r1.fg': 'Native — uses Ghidra Decompiler + angr CFGFast',
    'cmp.r1.m': 'Hours of manual RE per target',
    'cmp.r1.s': 'Requires C/C++ source or DWARF headers',
    'cmp.r2.c': 'Non-Exported Internal Functions',
    'cmp.r2.fg': 'Automated anchor / dl_iterate_phdr load_bias + vaddr',
    'cmp.r2.m': 'Custom phdr boilerplate per .so',
    'cmp.r2.s': 'Exported public APIs only',
    'cmp.r3.c': 'Android NDK & Leak-Free JNIEnv',
    'cmp.r3.fg': 'Turnkey jni_stub.h + JNI_OnLoad + NDK Makefile + adb',
    'cmp.r3.m': 'Fragile hand-stubbed vtables',
    'cmp.r3.s': 'None',
    'cmp.r4.c': 'Automated Candidate Triage',
    'cmp.r4.fg': '4-Axis 0-100 attack-surface ranking across entire binary',
    'cmp.r4.m': 'Manual symbol browsing',
    'cmp.r4.s': 'Consumer call-site frequency only',

    'qs.kicker': 'Step-by-Step Usage · Host Shared Libraries · Android NDK r28 · JSON-Line TCP (:13371)',
    'qs.title': 'Desktop, Android NDK & Headless TCP Workflows',
    'qs.host.t': '1. Build Extension & Fuzz Host Library',
    'qs.ndk.t': '2. Android NDK Cross-Compile & On-Device Fuzzing',
    'qs.tcp.t': '3. Standalone Headless TCP Engine (:13371)',

    'suite.kicker': 'End-to-End Binary Analysis Ecosystem · Deobfuscation -> Types -> Taint -> Fuzzing -> Symbolic',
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
    'suite.bar': '[ghidra-安全套件]',
    'hero.subtitle':
      '基于 angr 的 Ghidra 自动化 Fuzz 驱动合成插件。从四个加权维度评估高价值攻击面，一键导出可直接编译的 AFL++ 与 libFuzzer 工程包——内置 Android NDK 交叉编译、零泄漏 JNIEnv 桩与非导出函数 load_bias 偏移寻址。',
    'hero.cta.quickstart': '$ ./快速开始',
    'hero.cta.showcase': './实战驱动代码',
    'hero.cta.matrix': './类型与JNI矩阵',
    'hero.cta.github': 'git clone ↗',
    'hero.install.label': 'bash // 一键构建扩展与配置引擎',
    'hero.kpi.score': '输入面(30%)、复杂度(25%)、危险调用(25%)、可行性(20%)',
    'hero.kpi.fmt': '同时支持 AFL++ 文件驱动与 libFuzzer 内存驱动 + ASan',
    'hero.kpi.ndk': '支持 Android arm64-v8a/armeabi-v7a、jni_stub.h 与基址寻址',
    'hero.kpi.tests': '覆盖协议、四维评分、桌面/NDK 实编验证与 JNI ASan 测试',

    'arch.kicker': 'Ghidra JVM <-> JSON-Line TCP (:13371) <-> Python angr + Jinja2 双进程协同架构',
    'arch.title': '4 阶段 Fuzz 驱动合成系统架构',
    'arch.lead':
      'Ghidra Java 端负责反编译器签名提取与交互预览，Python angr + Jinja2 引擎通过 JSON-line TCP (:13371) 完成 CFG 分析、四维评分与多平台 C 代码合成。',

    'insight.tag': '[启发时刻]',
    'insight.title': '为什么传统 dlsym() Fuzz 驱动在加固 Android JNI .so 面前寸步难行？',
    'insight.body':
      '真实商业 Android 原生库普遍剥离全部局部符号，仅导出 JNI_OnLoad 并通过 RegisterNatives 动态绑定内部解析函数。FuzzGen4Ghidra 利用导出锚点或 dl_iterate_phdr 实时解算 ASLR load_bias，在进入 Fuzz 循环前对零动态分配静态池支撑的 JavaVM/JNIEnv 桩（jni_stub.h）执行一次 JNI_OnLoad 初始化（确保百万次迭代下 ASan LeakSanitizer 零泄漏），随后直接跳转 load_bias + ELF_vaddr 对隐藏内部函数发起内存级 Fuzz。',

    'show.kicker': 'Ghidra 工作台真实截图与合成 libFuzzer / Android JNI 驱动代码',
    'show.title': '从反编译器函数到运行 Fuzzer 仅需一次右键',
    'show.lead':
      '全库扫描自动排序高风险入口函数，在预览对话框中实时切换 Fuzzer 格式、目标平台与 JNI 模式，一键导出完整可编译 Fuzz 工程包。',
    'show.shot1': 'Harness Preview 预览窗口：支持实时切换 AFL++ / libFuzzer、Android NDK / JNI 及本地符号寻址模式，并一键导出工程目录。',
    'show.shot2': 'Scan Fuzz Targets 评分面板：按输入面、基本块复杂度、危险调用（memcpy/strcpy）与可行性输出 Top 高价值目标。',
    'show.code1.t': 'c // libFuzzer · Buffer + Length 参数自动配对切片',
    'show.code2.t': 'c // Android JNI .so · load_bias + vaddr 与 JNI_OnLoad 初始化',

    'cap.kicker': '核心工程特性 · 参数反序列化矩阵 · Android JNI 模式 · 同类工具对比',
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

    'cmp.title': '与传统方案对比',
    'cmp.col.cap': '能力维度',
    'cmp.col.man': '手写 dlopen / JNI 驱动',
    'cmp.col.src': '源码 AST 生成器 (FUDGE / FuzzGen)',
    'cmp.r1.c': '纯剥离二进制目标（无源码）',
    'cmp.r1.fg': '原生支持 —— 结合 Ghidra 反编译器与 angr CFGFast',
    'cmp.r1.m': '每个目标需数小时人工逆向还原签名',
    'cmp.r1.s': '强依赖 C/C++ 源码或 DWARF 头文件',
    'cmp.r2.c': '非导出内部局部函数 Fuzz',
    'cmp.r2.fg': '自动生成锚点 / dl_iterate_phdr load_bias + vaddr 寻址',
    'cmp.r2.m': '需逐库编写重复的 phdr 基址解析代码',
    'cmp.r2.s': '仅支持公开导出 API',
    'cmp.r3.c': 'Android NDK 与零泄漏 JNI 桩',
    'cmp.r3.fg': '内置静态池 jni_stub.h + JNI_OnLoad + NDK Makefile + adb',
    'cmp.r3.m': '手写虚表极易触发空指针或 ASan 泄漏',
    'cmp.r3.s': '无支持',
    'cmp.r4.c': '攻击面候选函数自动排序',
    'cmp.r4.fg': '全库四维加权（0–100 分）自动锁定高危入口',
    'cmp.r4.m': '人工翻阅符号表盲找',
    'cmp.r4.s': '仅统计调用频次',

    'qs.kicker': '分步实战指南 · 桌面动态库 · Android NDK r28 · JSON-Line TCP (:13371)',
    'qs.title': '桌面动态库、Android NDK 与无头 TCP 引擎工作流',
    'qs.host.t': '1. 构建扩展并 Fuzz 桌面动态库',
    'qs.ndk.t': '2. Android NDK 交叉编译与真机推送运行',
    'qs.tcp.t': '3. 独立无头 TCP 引擎命令行调用 (:13371)',

    'suite.kicker': '端到端二进制安全分析生态 · 反混淆 -> 类型重建 -> 污点挖掘 -> Fuzz 合成 -> 符号执行',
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

/* ══════════════════════════════════════════════════════════════════════
   +5 // terminal theme — Shared Runtime (Theme, Lang, Progress, Copy, Keys)
   Uses the exact same localStorage('pref-theme') key as overkazaf/blogs!
   ══════════════════════════════════════════════════════════════════════ */
(function () {
  var savedTheme = localStorage.getItem('pref-theme') || 'dark';
  document.documentElement.setAttribute('data-theme', savedTheme);

  var params = new URLSearchParams(window.location.search);
  var urlLang = params.get('lang');
  var savedLang = urlLang || localStorage.getItem('pref-lang') || document.documentElement.getAttribute('data-default-lang') || 'en';
  if (savedLang !== 'zh' && savedLang !== 'en') savedLang = 'en';
  document.documentElement.setAttribute('data-lang', savedLang);
})();

document.addEventListener('DOMContentLoaded', function () {
  // 1. Reading progress bar
  var prog = document.getElementById('reading-progress');
  if (!prog) {
    prog = document.createElement('div');
    prog.id = 'reading-progress';
    document.body.prepend(prog);
  }

  // 2. Floating [^] top button (exact match with overkazaf/blogs)
  var topBtn = document.getElementById('back-to-top');
  if (!topBtn) {
    topBtn = document.createElement('button');
    topBtn.id = 'back-to-top';
    topBtn.textContent = '[^] top';
    topBtn.setAttribute('aria-label', 'Back to top');
    document.body.appendChild(topBtn);
  }
  topBtn.addEventListener('click', function () {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  window.addEventListener('scroll', function () {
    var total = document.documentElement.scrollHeight - window.innerHeight;
    var pct = total > 0 ? Math.min(100, Math.max(0, (window.scrollY / total) * 100)) : 0;
    prog.style.width = pct + '%';
    topBtn.classList.toggle('visible', window.scrollY > 360);
  }, { passive: true });

  // 3. Theme toggle (dark CRT <-> paper terminal)
  function syncThemeLabel() {
    var cur = document.documentElement.getAttribute('data-theme') || 'dark';
    document.querySelectorAll('[data-action="toggle-theme"]').forEach(function (btn) {
      btn.textContent = cur === 'dark' ? '[paper]' : '[crt]';
      btn.title = cur === 'dark' ? 'Switch to Paper Terminal (Light)' : 'Switch to CRT Phosphor (Dark)';
    });
  }
  document.querySelectorAll('[data-action="toggle-theme"]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme') || 'dark';
      var next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('pref-theme', next);
      syncThemeLabel();
    });
  });
  syncThemeLabel();

  // 4. Language toggle
  function applyLang(lang) {
    document.documentElement.setAttribute('data-lang', lang);
    document.documentElement.setAttribute('lang', lang === 'zh' ? 'zh-CN' : 'en');
    localStorage.setItem('pref-lang', lang);
    if (window.P5_I18N && window.P5_I18N[lang]) {
      var dict = window.P5_I18N[lang];
      document.querySelectorAll('[data-i18n]').forEach(function (el) {
        var k = el.getAttribute('data-i18n');
        if (dict[k] !== undefined) el.textContent = dict[k];
      });
      document.querySelectorAll('[data-i18n-html]').forEach(function (el) {
        var k = el.getAttribute('data-i18n-html');
        if (dict[k] !== undefined) el.innerHTML = dict[k];
      });
      document.querySelectorAll('[data-i18n-placeholder]').forEach(function (el) {
        var k = el.getAttribute('data-i18n-placeholder');
        if (dict[k] !== undefined) el.setAttribute('placeholder', dict[k]);
      });
    }
    document.querySelectorAll('[data-action="toggle-lang"]').forEach(function (btn) {
      btn.textContent = lang === 'zh' ? '[EN]' : '[中文]';
    });
  }
  document.querySelectorAll('[data-action="toggle-lang"]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-lang') || 'en';
      applyLang(cur === 'en' ? 'zh' : 'en');
    });
  });
  applyLang(document.documentElement.getAttribute('data-lang') || 'en');

  // 5. One-click copy buttons for .p5-code blocks
  document.querySelectorAll('.p5-copy').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var box = btn.closest('.p5-code');
      var pre = box ? box.querySelector('pre') : null;
      var text = btn.getAttribute('data-copy') || (pre ? pre.innerText : '');
      if (!text) return;
      navigator.clipboard.writeText(text.trim()).then(function () {
        var orig = btn.textContent;
        btn.textContent = 'copied ✓';
        btn.classList.add('copied');
        setTimeout(function () {
          btn.textContent = orig;
          btn.classList.remove('copied');
        }, 1400);
      });
    });
  });

  // 6. Active menu section tracking
  var navLinks = Array.from(document.querySelectorAll('.p5-menu a[href^="#"]'));
  var secPairs = navLinks.map(function (a) {
    var id = a.getAttribute('href').slice(1);
    return { a: a, el: id ? document.getElementById(id) : null };
  }).filter(function (x) { return x.el; });

  if (secPairs.length) {
    window.addEventListener('scroll', function () {
      var pos = window.scrollY + 130;
      var cur = secPairs[0];
      secPairs.forEach(function (p) {
        if (p.el.offsetTop <= pos) cur = p;
      });
      secPairs.forEach(function (p) { p.a.classList.remove('active'); });
      if (cur) cur.a.classList.add('active');
    }, { passive: true });
  }

  // 7. Geek keyboard shortcuts (/ search, t theme, l lang)
  document.addEventListener('keydown', function (e) {
    var tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : '';
    if (tag === 'input' || tag === 'textarea' || e.metaKey || e.ctrlKey || e.altKey) {
      if (e.key === 'Escape' && (tag === 'input' || tag === 'textarea')) e.target.blur();
      return;
    }
    if (e.key === '/') {
      var inp = document.querySelector('.p5-filter-input, input[type="search"]');
      if (inp) { e.preventDefault(); inp.focus(); }
    } else if (e.key === 't') {
      var tb = document.querySelector('[data-action="toggle-theme"]');
      if (tb) tb.click();
    } else if (e.key === 'l') {
      var lb = document.querySelector('[data-action="toggle-lang"]');
      if (lb) lb.click();
    }
  });
});
