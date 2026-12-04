---
layout: post
title: "PWN的一些小工具"
date: 2026-12-04 21:23:40 +0800
permalink: /pwn-tools/
toc: true
copy_code: true
---

## 前言

本文主要是通过编写一些pwn方向的小工具,提升编程能力的同时加深对pwn方向的了解,我们将Python脚本编写完成后,通常会保存为 `.py` 文件,需要在GDB中使用的指令通过 `source your_script.py` 命令加载即可注册命令,也可以将其放入 `~/.gdb_scripts/` 或写入 `.gdbinit` 文件实现自动加载

<div class="blank-gap" style="height:2.00em"></div>

用Python编写自定义GDB指令,主要有以下几种方式

| 方式       | 核心类/机制              | 适用场景                              |
| ---------- | ------------------------ | ------------------------------------- |
| CLI命令    | `gdb.Command` 子类       | 最常用,在GDB交互命令行中直接使用      |
| MI命令     | `gdb.MICommand` 子类     | 供IDE、调试器前端等程序通过MI接口调用 |
| 可配置参数 | `gdb.Parameter` 子类     | 为自定义命令添加 `set`/`show` 选项    |
| 命令包装   | `define` + `python` 语句 | 快速封装简单操作序列，轻量级胶水方案  |

<div class="blank-gap" style="height:2.00em"></div>

我们编写python脚本后可以通过`source xxx.py`来加载脚本,也可以直接放在`.gdbinit`文件中,这样gdb会自动加载,如果我们将完整版的代码全放在`.gdbinit`文件中的话会十分臃肿,于是我们可以在`.gdbinit`文件中写入`source /home/chipfesen/work/tool/my_gdb/gdb_base_hight.py`,然后在`gdb_base_hight.py`文件中编写我们的代码

<div class="blank-gap" style="height:2.00em"></div>

## GDB主程序基址提取器

这个小工具主要是给 GDB 加一个叫 `base` 的自定义命令,敲一下就能打印当前调试进程的 主程序 / 堆 / libc 三个内存段的基址,用途是 Pwn / CTF 调试时快速拿基址算偏移(如 `system = libc_base + libc.sym["system"]`)

<div class="blank-gap" style="height:2.00em"></div>

### 简洁版

```python
import gdb
import re


def show(label, val):
    text = val if val else "not found"
    pad = " " * max(0, 16 - len(label))
    print(f"\033[0;31;47m{label}\033[0m{pad} {text}")


class BaseCmd(gdb.Command):
    """Print binary / heap / libc base addresses (needs a running inferior)."""

    def __init__(self):
        super().__init__("base", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        out = gdb.execute("vmmap", to_string=True)
        base_addr = heap_addr = libc_addr = None

        for line in out.splitlines():
            tokens = line.split()
            start = next(
                (t for t in tokens if re.fullmatch(r"0x[0-9a-fA-F]+", t)), None
            )
            if start is None:
                continue

            if "libc.so" in line and libc_addr is None:
                libc_addr = start
            elif "[heap]" in line and heap_addr is None:
                heap_addr = start
            elif re.search(r"/home/\S*", line) and base_addr is None:
                base_addr = start

        show("base address", base_addr)
        show("heap base", heap_addr)
        show("libc base", libc_addr)


BaseCmd()
```

<div class="blank-gap" style="height:2.00em"></div>

source之后我们用base即可打印我们需要用到的地址

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/1_gdb_base_low.png" alt="1_gdb_base_low" width="1129" height="800" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

#### 1.`show()`:  带对齐的彩色输出

```python
def show(label, val):
    text = val if val else "not found"
    pad  = " " * max(0, 16 - len(label))
    print(f"\033[0;31;47m{label}\033[0m{pad} {text}")
```

`text`:  值为 `None` 时回退成 `"not found"`

`pad`:  手工计算补位空格,让标签列宽固定 16(`max(0, ...)` 防止 label 过长时出负数)

`\033[0;31;47m ... \033[0m`:  ANSI 转义,红字白底高亮,只包裹 label 本身,填充空格保持正常背景

<div class="blank-gap" style="height:4.00em"></div>

#### 2.`BaseCmd`:  命令主体

```py
class BaseCmd(gdb.Command):
    """Print binary / heap / libc base addresses (needs a running inferior)."""
```

继承 `gdb.Command`,这是编写 CLI 自定义命令的标准基类

三引号字符串是 `help base` 时显示的帮助文本

"needs a running inferior" 提示:  必须先 `run` 起进程,否则 `vmmap` 会报错

<div class="blank-gap" style="height:4.00em"></div>

#### 3.`__init__`:  注册命令

```py
def __init__(self):
    super().__init__("base", gdb.COMMAND_USER)
```

| 参数               | 含义                                        |
| ------------------ | ------------------------------------------- |
| `"base"`           | 命令名,用户在 GDB 中输入 `base` 即可调用    |
| `gdb.COMMAND_USER` | 命令分类为用户自定义命令,`help user` 可查看 |

<div class="blank-gap" style="height:4.00em"></div>

#### 4.`invoke`:  命令逻辑

```py
def invoke(self, arg, from_tty):
    out = gdb.execute("vmmap", to_string=True)
```

`invoke(self, arg, from_tty)` 是必须实现的方法

​	`arg`:  用户在 `base` 后面输入的参数(这里没用到,即 `base` 不接受参数)

​	`from_tty`:  是否来自终端交互

`gdb.execute("vmmap", to_string=True)` 调用 pwndbg/gef 提供的 `vmmap` 命令,`to_string=True` 把输出捕获成字符串而不是打印到屏幕

<div class="blank-gap" style="height:4.00em"></div>

#### 5.逐行解析内存映射

```py
base_addr = heap_addr = libc_addr = None

for line in out.splitlines():
    tokens = line.split()
    start = next((t for t in tokens if re.fullmatch(r"0x[0-9a-fA-F]+", t)), None)
```

逐行遍历 `vmmap` 输出

每行按空白切分，用 `re.fullmatch(r"0x[0-9a-fA-F]+", t)` 找到第一个纯十六进制 token 作为段起始地址

`next((...), None)` 是生成器 + 默认值写法,找不到就返回 `None`

用 `fullmatch`(而非 `match`/`search`)可避免把 `r-xp`、`/path` 之类误判为地址

<div class="blank-gap" style="height:4.00em"></div>

#### 6.分类匹配

```py
    if "libc.so" in line and libc_addr is None:
        libc_addr = start
    elif "[heap]" in line and heap_addr is None:
        heap_addr = start
    elif re.search(r"/home/\S*", line) and base_addr is None:
        base_addr = start
```

| 条件                            | 目标变量    | 说明          |
| ------------------------------- | ----------- | ------------- |
| `"libc.so" in line`             | `libc_addr` | libc 映射行   |
| `"[heap]" in line`              | `heap_addr` | 堆段          |
| `re.search(r"/home/\S*", line)` | `base_addr` | 主程序 ELF 行 |

`is None` 判断保证只记录第一次出现的段(按地址升序,第一次出现就是基址)

用 `elif` 而非独立 `if`:   一行只属于一个类别,避免误判

<div class="blank-gap" style="height:4.00em"></div>

#### 7.输出结果

```py
    show("base address", base_addr)
    show("heap base", heap_addr)
    show("libc base", libc_addr)
```

调用 `show()` 三行彩色输出

<div class="blank-gap" style="height:4.00em"></div>

#### 8.`BaseCmd()`:  实例化注册

```py
BaseCmd()
```

实例化注册

<div class="blank-gap" style="height:6.00em"></div>

### 健壮版

```python
import gdb
import os
import re

ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
DELETED = " (deleted)"
LIBC_RE = re.compile(r"libc(\.so|-\d)")


def _maps():
    """vmmap (pwndbg / GEF / PEDA) 或 GDB 自己的 info proc mappings"""
    for cmd in ("vmmap", "info proc mappings"):
        try:
            return gdb.execute(cmd, to_string=True)
        except gdb.error:
            pass
    return ""


def _parse(line):
    """返回某一映射行的 (start, path),否则返回 None"""
    toks = ANSI_RE.sub("", line).split()
    start = next((t for t in toks if ADDR_RE.fullmatch(t)), None)
    if start is None:
        return None

    idx = next(
        (i for i, t in enumerate(toks) if "/" in t or t.startswith("[")),
        None,
    )
    if idx is None:
        return None

    path = " ".join(toks[idx:])
    if path.endswith(DELETED):
        path = path[: -len(DELETED)].rstrip()
    return int(start, 16), path


def _target():
    """主可执行文件的确切路径和基本名"""
    fn = (gdb.current_progspace().filename or "").strip()
    if fn.endswith(DELETED):
        fn = fn[: -len(DELETED)].rstrip()
    if not fn:
        return set(), ""
    try:
        real = os.path.realpath(fn)
    except OSError:
        real = fn
    return {fn, real, os.path.abspath(fn)}, os.path.basename(fn)


def _color():
    """像其他 GDB 的输出一样,遵循 GDB 的样式切换和 NO_COLOR 设置"""
    if os.environ.get("NO_COLOR"):
        return False
    try:
        val = gdb.parameter("style enabled")
    except (gdb.error, RuntimeError):
        return True
    if isinstance(val, str):
        return val.strip().lower() not in ("0", "off", "false", "no")
    return val is not False


def show(label, val, color):
    text = f"0x{val:x}" if val is not None else "not found"
    pad = " " * max(0, 16 - len(label))
    if color:
        print(f"\033[0;31;47m{label}\033[0m{pad} {text}")
    else:
        print(f"{label:<16} {text}")


def find():
    """返回(exe基址,堆基址,libc基址);缺失的就是None"""
    exact, name = _target()
    base = heap = libc = None

    for line in _maps().splitlines():
        parsed = _parse(line)
        if parsed is None:
            continue
        start, path = parsed

        if path in exact or (name and os.path.basename(path) == name):
            base = start if base is None else min(base, start)
        elif path == "[heap]":
            heap = start if heap is None else min(heap, start)
        elif LIBC_RE.match(os.path.basename(path)):
            libc = start if libc is None else min(libc, start)

    return base, heap, libc


class BaseCmd(gdb.Command):
    """打印可执行文件 / 堆 / libc 基地址(需要正在运行的子进程)"""

    def __init__(self):
        super().__init__("base", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        base, heap, libc = find()
        color = _color()
        show("base address", base, color)
        show("heap base", heap, color)
        show("libc base", libc, color)


BaseCmd()
```

<div class="blank-gap" style="height:2.00em"></div>

也是source之后使用base即可,此处的完整版只是多加了对不同环境的验证,以及没有pwndbg环境下的适配

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/2_gdb_base_hight.png" alt="2_gdb_base_hight" width="724" height="618" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

#### 1.常量与正则

```py
ADDR_RE  = re.compile(r"0x[0-9a-fA-F]+")
ANSI_RE  = re.compile(r"\x1b\[[0-9;]*m")
DELETED  = " (deleted)"
LIBC_RE  = re.compile(r"libc(\.so|-\d)")
```

| 常量      | 作用                                                         |
| --------- | ------------------------------------------------------------ |
| `ADDR_RE` | 匹配十六进制地址,用 `fullmatch` 确保是"纯地址" token         |
| `ANSI_RE` | 匹配 ANSI 颜色转义序列,用于剔除 vmmap 输出里的染色码(pwndbg 的 vmmap 会带颜色) |
| `DELETED` | 已删除映射的后缀标记 `(deleted)`                             |
| `LIBC_RE` | 同时识别 `libc.so.6` 和 `libc-2.31.so` 两种命名              |

<div class="blank-gap" style="height:2.00em"></div>

#### 2.`_maps()`:  多命令兜底

```py
def _maps():
    for cmd in ("vmmap", "info proc mappings"):
        try:
            return gdb.execute(cmd, to_string=True)
        except gdb.error:
            pass
    return ""
```

依次尝试：

`vmmap` : pwndbg / GEF / PEDA 提供,输出最全面

`info proc mappings` : GDB 原生命令,在任何环境都有

都失败则返回 `""`

<div class="blank-gap" style="height:4.00em"></div>

#### 3.`_parse()`:  单行解析

```py
def _parse(line):
    toks = ANSI_RE.sub("", line).split()
    start = next((t for t in toks if ADDR_RE.fullmatch(t)), None)
    if start is None:
        return None

    idx = next(
        (i for i, t in enumerate(toks) if "/" in t or t.startswith("[")),
        None,
    )
    if idx is None:
        return None

    path = " ".join(toks[idx:])
    if path.endswith(DELETED):
        path = path[: -len(DELETED)].rstrip()
    return int(start, 16), path
```

逐行处理的步骤:  

​	剥离 ANSI 颜色:  `ANSI_RE.sub("", line)` 来得到干净文本

​	提取起始地址:  第一个 `fullmatch(ADDR_RE)` 的 token

​	定位路径列:  找第一个含 `/` 或 `[` 开头的 token 作为路径起点

​		含 `/` --> 文件路径

​		`[heap]` / `[stack]` / `[vdso]` --> 特殊段

​	拼完整路径:  `" ".join(toks[idx:])`,因为路径中可能含空格(虽然罕见)

​	处理 `(deleted)`:  GDB 对已删除的可执行文件会显示 `... (deleted)` 后缀,剥掉它才好匹配

​	返回 `(int(start,16), path)` ,已转成整数,后面比较好比较

<div class="blank-gap" style="height:4.00em"></div>

#### 4.`_target()`:   主程序识别

```py
def _target():
    fn = (gdb.current_progspace().filename or "").strip()
    if fn.endswith(DELETED):
        fn = fn[: -len(DELETED)].rstrip()
    if not fn:
        return set(), ""
    try:
        real = os.path.realpath(fn)
    except OSError:
        real = fn
    return {fn, real, os.path.abspath(fn)}, os.path.basename(fn)
```

| 返回值                    | 内容         | 用途               |
| ------------------------- | ------------ | ------------------ |
| `{fn, real, abspath(fn)}` | 三种路径形式 | 用于精确匹配映射行 |
| `os.path.basename(fn)`    | 主程序文件名 | 用于兜底模糊匹配   |

<div class="blank-gap" style="height:4.00em"></div>

#### 5.`_color()`:  尊重终端样式开关

```py
def _color():
    if os.environ.get("NO_COLOR"):
        return False
    try:
        val = gdb.parameter("style enabled")
    except (gdb.error, RuntimeError):
        return True
    if isinstance(val, str):
        return val.strip().lower() not in ("0", "off", "false", "no")
    return val is not False
```

判断是否应该上色,规则与 GDB 自身一致：

​	环境变量 `NO_COLOR` 存在则不上色

​	读取 GDB 参数 `style enabled`(GDB 10+ 的开关)

​	该参数可能是字符串 `"on"/"off"` 或布尔,两种都兼容

​	读取失败(老版本 GDB 无此参数)则默认上色

<div class="blank-gap" style="height:4.00em"></div>

#### 6.`show()`:  支持颜色/无颜色两种

```py
def show(label, val, color):
    text = f"0x{val:x}" if val is not None else "not found"
    pad = " " * max(0, 16 - len(label))
    if color:
        print(f"\033[0;31;47m{label}\033[0m{pad} {text}")
    else:
        print(f"{label:<16} {text}")
```

`val` 现在是整数,用 `f"0x{val:x}"` 格式化

有颜色分支:  仅高亮 label

无颜色分支:  `{label:<16}` 直接用宽度格式化

两个分支列对齐一致(都是 17 列后接 text)

<div class="blank-gap" style="height:4.00em"></div>

#### 7.`find()`:  汇总三个基址

```py
def find():
    exact, name = _target()
    base = heap = libc = None

    for line in _maps().splitlines():
        parsed = _parse(line)
        if parsed is None:
            continue
        start, path = parsed

        if path in exact or (name and os.path.basename(path) == name):
            base = start if base is None else min(base, start)
        elif path == "[heap]":
            heap = start if heap is None else min(heap, start)
        elif LIBC_RE.match(os.path.basename(path)):
            libc = start if libc is None else min(libc, start)

    return base, heap, libc
```

三类匹配规则：

| 类别   | 匹配条件                                                   |
| ------ | ---------------------------------------------------------- |
| 主程序 | `path` 精确命中三种目标路径之一,或 `basename` 与主程序同名 |
| 堆     | `path == "[heap]"`                                         |
| libc   | `basename` 以 `libc.so` 或 `libc-<数字>` 开头              |

<div class="blank-gap" style="height:4.00em"></div>

#### 8.`BaseCmd`:  命令类

```py
class BaseCmd(gdb.Command):
    """Print executable / heap / libc base addresses (needs a running inferior)."""

    def __init__(self):
        super().__init__("base", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        base, heap, libc = find()
        color = _color()
        show("base address", base, color)
        show("heap base",    heap, color)
        show("libc base",    libc, color)

BaseCmd()
```

`invoke` 里只是调 `find()` 拿三元组 + `_color()` 判断上色

末尾 `BaseCmd()` 实例化,向 GDB 注册 `base` 命令

<div class="blank-gap" style="height:6.00em"></div>

## ELF依赖库替换器

这个小工具是把本地 ELF 的动态链接依赖"换绑"到题目/远程的那套 libc + ld 上也就是改解释器、换 libc 的 NEEDED 项、设 rpath,来让 `./pwn` 跑起来时用的是指定版本 glibc,而不是系统自带的(因为系统 libc 版本不对的话,计算偏移就会出错)

### 简洁版

```py
import sys, os, glob, subprocess

def sh(*cmd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)
    
def elf_class(path):
    with open(path, "rb") as f:
        return 32 if f.read(5)[4] == 1 else 64
    
def main():
    if len(sys.argv) < 3:
        sys.exit(f"用法: {sys.argv[0]} <elf> <libc.so.6> [ld.so]")
    elf, libc = map(os.path.abspath, sys.argv[1:3])
    # 找 ld：显式指定 > libc 同目录的 ld-*.so
    if len(sys.argv) > 3:
        ld = os.path.abspath(sys.argv[3])
    else:
        d = os.path.dirname(libc)
        ld = next(glob.glob(os.path.join(d, "ld-*.so*")), None)
        if not ld:
            sys.exit("找不到ld,请作为第3个参数指定")
            
    elf_bits  = elf_class(elf)
    libc_bits = elf_class(libc)
    if elf_bits != libc_bits:
         sys.exit(f"架构不匹配: elf={elf_bits}位, libc={libc_bits}位")
    # 抓 ELF 原本依赖的 libc 名（libc.so.6 / libc.so.0 等）
    
    dyn = subprocess.check_output(["readelf", "-d", elf], text=True)
    names = [l.split("[")[1].rstrip("]") for l in dyn.splitlines()
             if "NEEDED" in l and "libc.so" in l] or ["libc.so.6"]
    
    for n in names:
        sh("patchelf", "--replace-needed", n, libc, elf)
    sh("patchelf", "--set-interpreter", ld, elf)
    sh("patchelf", "--set-rpath", os.path.dirname(libc), elf)
    print(f"ok {os.path.basename(elf)} -> {os.path.basename(libc)} + {os.path.basename(ld)}")
    
if __name__ == "__main__":
    main()
```

<div class="blank-gap" style="height:2.00em"></div>

#### 用法

```bash
# libc 和 ld 放同目录，自动找 ld
$ libc-patch ./pwn ./glibc/libc.so.6

# 显式指定 ld
$ libc-patch ./pwn ./glibc/libc.so.6 ./glibc/ld-2.31.so

# 验证
$ ./pwn
$ LD_TRACE_LOADED_OBJECTS=1 ./pwn
$ patchelf --print-interpreter ./pwn
$ patchelf --print-needed ./pwn
```

<div class="blank-gap" style="height:2.00em"></div>

#### 实例演示

```bash
cd ~/work/tool/my_gdb
cp libc_demo demo_low
python3 libc_patch_low.py demo_low \
    ~/work/glibc/glibc-2.25/64/lib/libc.so.6 \
    ~/work/glibc/glibc-2.25/64/lib/ld-2.25.so
./demo_low
```

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/3_libc_patch_low.png" alt="3_libc_patch_low" width="1235" height="446" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

#### 1.用到的库

| 模块         | 用途                                                         |
| ------------ | ------------------------------------------------------------ |
| `sys`        | `sys.argv` 读参数、`sys.exit` 报错退出                       |
| `os`         | `path.abspath` 转绝对路径、`path.dirname` 取目录、`path.basename` 取文件名 |
| `glob`       | 匹配 `ld-*.so*` 找加载器                                     |
| `subprocess` | `run(..., check=True)` 执行并回显；`check_output` 捕获 `readelf` 输出 |

<div class="blank-gap" style="height:4.00em"></div>

#### 2.辅助函数 `sh()`:   执行并回显命令

```py
def sh(*cmd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)
```

`*cmd` 接收变长参数,如 `sh("patchelf", "--replace-needed", n, libc, elf)`

`print("+", " ".join(cmd))` 模仿 shell 的 `set -x`,把每条执行的命令打印出来,用户能看到改了什么

`subprocess.run(cmd, check=True)`:  命令失败(非 0 退出)抛 `CalledProcessError`,脚本随之终止

<div class="blank-gap" style="height:4.00em"></div>

#### 3.`elf_class()`:   判断 32/64 位

```py
def elf_class(path):
    with open(path, "rb") as f:
        return 32 if f.read(5)[4] == 1 else 64
```

读前 5 字节,第 5 字节(`head[4]`)是 ELF class 字段

​	`1` → 32 位(`ELFCLASS32`)

​	`2` → 64 位(`ELFCLASS64`)

用 `r"rb"` 以二进制打开,`f.read(5)[4]` 取偏移 4 的字节

只判断 class,不校验字节序、e_machine,这是简洁版的局限

<div class="blank-gap" style="height:4.00em"></div>

#### 4.参数解析与路径规范化

```py
if len(sys.argv) < 3:
    sys.exit(f"用法: {sys.argv[0]} <elf> <libc.so.6> [ld.so]")
elf, libc = map(os.path.abspath, sys.argv[1:3])
```

用 `sys.argv`(无 `argparse`),少于 2 个参数就打印用法退出

`os.path.abspath` 转绝对路径,因为 `patchelf` 会改写文件,相对路径下调用容易出意外

<div class="blank-gap" style="height:4.00em"></div>

#### 5.找 ld

```py
if len(sys.argv) > 3:
    ld = os.path.abspath(sys.argv[3])
else:
    d = os.path.dirname(libc)
    ld = next(iter(glob.glob(os.path.join(d, "ld-*.so*"))), None)
    if not ld:
        sys.exit("找不到 ld，请作为第 3 个参数指定")
```

如果显式给了第 3 个参数就直接用

否则 `glob("ld-*.so*")` 找 libc 同目录下的加载器,取第一个

`next(iter(...), None)`:  找到就用,没找到返回 `None` → 报错提示用户手动指定

<div class="blank-gap" style="height:4.00em"></div>

#### 6.架构检查

```py
if elf_class(elf) != elf_class(libc):
    sys.exit(f"架构不匹配: elf={elf_class(elf)}位, libc={elf_class(libc)}位")
```

只对比 32/64 位,不检查 x86-64 与 AArch64 的差别(两者都是 64 位),也不查大小端

<div class="blank-gap" style="height:4.00em"></div>

#### 7.读 NEEDED 里与 libc 相关的名字

```py
dyn = subprocess.check_output(["readelf", "-d", elf], text=True)
names = [l.split("[")[1].rstrip("]") for l in dyn.splitlines()
         if "NEEDED" in l and "libc.so" in l] or ["libc.so.6"]
```

`readelf -d` 输出每个动态段，`NEEDED` 行形如：

```
0x0000000000000001 (NEEDED)  Shared library: [libc.so.6]
```

`l.split("[")[1].rstrip("]")`：切割 `[` 取第 2 段 → `libc.so.6]` → `rstrip("]")` → `libc.so.6`

`if "NEEDED" in l and "libc.so" in l`:  只保留依赖行且提到 `libc.so`

`or ["libc.so.6"]`:  兜底,万一没匹配到(比如 ELF 依赖名不标准),就默认按 `libc.so.6` 改

`subprocess.check_output(..., text=True)`:  `text=True` 让返回的是 `str` 而非 `bytes`

<div class="blank-gap" style="height:4.00em"></div>

#### 8.执行三句 patchelf

```py
for n in names:
    sh("patchelf", "--replace-needed", n, libc, elf)
sh("patchelf", "--set-interpreter", ld, elf)
sh("patchelf", "--set-rpath", os.path.dirname(libc), elf)
```

| 命令                                   | 作用                                              |
| -------------------------------------- | ------------------------------------------------- |
| `--replace-needed <旧名> <libc> <elf>` | 把 NEEDED 里的旧名换成新 libc 的绝对路径          |
| `--set-interpreter <ld> <elf>`         | 把 `PT_INTERP`(动态加载器)改成新 ld               |
| `--set-rpath <libc目录> <elf>`         | 把 DT_RPATH 设成 libc 所在目录,运行时优先在此搜库 |

<div class="blank-gap" style="height:4.00em"></div>

#### 9.成功提示

```py
print(f"ok {os.path.basename(elf)} -> {os.path.basename(libc)} + {os.path.basename(ld)}")
```

<div class="blank-gap" style="height:12.00em"></div>

### 健壮版

libc-patch(健壮版):  用指定的 libc + ld 重写 ELF 的动态链接依赖
用法:
    libc_patch_hight.py <elf> <libc.so.6> [ld.so] [--no-backup] [--dry-run] [--absolute]

相比简洁版:

​	按 ELF 魔数 / class / 字节序 / e_machine 完整校验,而不是只比 32/64

​	用 patchelf --print-needed 读依赖,不再解析可能被本地化的 readelf 输出

​	ld 自动发现时按 ELF 机器码过滤,避免拿错架构的 loader

​	在同目录临时文件上修改并校验,成功后原子替换;失败不动原文件

​	默认保留 <elf>.bak 备份,rpath 保留原值并前置 libc 目录

​	默认把 NEEDED 写成 libc 的 soname,由 rpath 目录定位;--absolute 则把 NEEDED 固定	为该 libc 的绝对路径

```py
#!/usr/bin/env python3
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ELF_MAGIC = b"\x7fELF"
ET_EXEC, ET_DYN = 2, 3
MACHINES = {3: "i386", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
# libc.so.6 / libc-2.31.so / libc.musl-x86_64.so.1
LIBC_RE = re.compile(r"^libc[.-]")


class ElfError(Exception):
    pass


def die(msg):
    sys.exit(f"错误: {msg}")


def elf_info(path):
    """读 ELF 头,返回 class / endian / type / machine"""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError as exc:
        raise ElfError(f"读不了 {path}: {exc}")

    if len(head) < 52 or head[:4] != ELF_MAGIC:
        raise ElfError(f"不是ELF文件: {path}")
    if head[4] not in (1, 2) or head[5] not in (1, 2):
        raise ElfError(f"ELF头异常: {path}")

    endian = "little" if head[5] == 1 else "big"
    return {
        "class": 32 if head[4] == 1 else 64,
        "endian": endian,
        "type": int.from_bytes(head[16:18], endian),
        "machine": int.from_bytes(head[18:20], endian),
    }


def compat(a, b):
    return (a["class"], a["endian"], a["machine"]) == (
        b["class"], b["endian"], b["machine"])


def describe(info):
    machine = MACHINES.get(info["machine"], f"EM_{info['machine']}")
    return f"{info['class']}位 {machine} {info['endian']}-endian"


def run(cmd, capture=False):
    if not capture:
        print("+", " ".join(cmd))
        subprocess.run(cmd, check=True)
        return ""
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        die(f"命令失败: {' '.join(cmd)}\n{proc.stderr.strip()}")
    return proc.stdout


def patchelf(*args, capture=False):
    return run(["patchelf", *args], capture=capture)


def print_needed(path):
    return [x for x in patchelf("--print-needed", path, capture=True).splitlines() if x]


def print_interpreter(path):
    return patchelf("--print-interpreter", path, capture=True).strip()


def require_interpreter(path):
    """目标必须有 PT_INTERP,否则是静态链接,本工具不适用"""
    proc = subprocess.run(["patchelf", "--print-interpreter", path],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        die("目标没有 PT_INTERP(为静态链接?),本工具只适用于动态链接 ELF")
    return proc.stdout.strip()


def read_soname(path):
    """读 DT_SONAME;没有就返回空串(不报错)"""
    proc = subprocess.run(["patchelf", "--print-soname", path],
                          capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def ld_candidates(libc_dir, ref):
    """libc 同目录下架构匹配的 ld"""
    paths = sorted({
        p for pat in ("ld-*.so*", "ld.so*")
        for p in glob.glob(os.path.join(libc_dir, pat))
    })
    good = []
    for path in paths:
        try:
            info = elf_info(path)
        except ElfError:
            continue
        if info["type"] == ET_DYN and compat(ref, info):
            good.append(path)
    return good


def make_backup(elf):
    path, n = elf + ".bak", 0
    while os.path.exists(path):
        n += 1
        path = f"{elf}.bak.{n}"
    shutil.copy2(elf, path)
    return path


def safe_unlink(path):
    try:
        if path and os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def link_name_for(libc):
    """NEEDED 该写什么:优先 soname,让 rpath 真正参与定位
    soname 必须能在 libc 同目录里找到、且确实指向同一个文件,否则退回
    绝对路径,避免 rpath 目录里同名文件其实是另一个 libc 的情况
    """
    candidate = read_soname(libc) or os.path.basename(libc)
    path = os.path.join(os.path.dirname(libc), candidate)
    try:
        if os.path.exists(path) and os.path.samefile(path, libc):
            return candidate
    except OSError:
        pass
    return libc


def build_commands(target, link_name, ld, to_replace, rpath):
    cmds = [["patchelf", "--replace-needed", name, link_name, target]
            for name in to_replace]
    cmds.append(["patchelf", "--set-interpreter", ld, target])
    cmds.append(["patchelf", "--set-rpath", rpath, target])
    return cmds


def main():
    ap = argparse.ArgumentParser(
        description="用指定的 libc + ld 重写 ELF 的动态链接依赖(健壮版)",
        epilog="示例: %(prog)s ./pwn ./libc-2.31.so ./ld-2.31.so",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("elf", help="要修改的 ELF(会被原地替换)")
    ap.add_argument("libc", help="目标 libc.so.6")
    ap.add_argument("ld", nargs="?", help="目标 ld.so;省略时在 libc 同目录自动找")
    ap.add_argument("--no-backup", action="store_true", help="不生成 .bak 备份")
    ap.add_argument("--dry-run", action="store_true", help="只打印将执行的命令")
    ap.add_argument("--absolute", action="store_true",
                    help="NEEDED 写成 libc 绝对路径(不依赖 rpath)")
    args = ap.parse_args()

    if shutil.which("patchelf") is None:
        die("找不到 patchelf(apt install patchelf / pkg install patchelf)")

    elf = os.path.realpath(args.elf)
    libc = os.path.realpath(args.libc)
    for path in (elf, libc):
        if not os.path.isfile(path):
            die(f"文件不存在: {path}")
    if elf == libc:
        die("第一个参数和第二个参数是同一个文件")

    try:
        einfo = elf_info(elf)
        linfo = elf_info(libc)
    except ElfError as exc:
        die(str(exc))

    if einfo["type"] not in (ET_EXEC, ET_DYN):
        die(f"{os.path.basename(elf)} 不是可执行文件或共享库")
    if linfo["type"] != ET_DYN:
        die(f"{os.path.basename(libc)} 不是共享库(ET_DYN)")
    if not compat(einfo, linfo):
        die(f"架构不匹配: elf={describe(einfo)} libc={describe(linfo)}")

    old_interp = require_interpreter(elf)

    if args.ld:
        ld = os.path.abspath(args.ld)
        if not os.path.isfile(ld):
            die(f"ld 不存在: {ld}")
        try:
            ldinfo = elf_info(ld)
        except ElfError as exc:
            die(str(exc))
        if ldinfo["type"] != ET_DYN:
            die(f"{os.path.basename(ld)} 不是共享库(ET_DYN)")
        if not compat(einfo, ldinfo):
            die(f"ld 架构不匹配: elf={describe(einfo)} ld={describe(ldinfo)}")
    else:
        candidates = ld_candidates(os.path.dirname(libc), einfo)
        if not candidates:
            die("在 libc 同目录找不到匹配的 ld,请用第 3 个参数指定")
        ld = candidates[0]
        if len(candidates) > 1:
            rest = ", ".join(os.path.basename(c) for c in candidates[1:])
            print(f"[!] 有多个候选 ld,选用 {os.path.basename(ld)};其余: {rest}")

    needed = print_needed(elf)
    libc_needed = [n for n in needed if LIBC_RE.match(os.path.basename(n))]
    if not libc_needed:
        die("目标 ELF 没有 libc 的 NEEDED 项(为静态链接?)")

    if args.absolute:
        link_name = libc
    else:
        link_name = link_name_for(libc)
        if link_name == libc:
            print("[!] 目录中没有指向该 libc 的 soname 入口,NEEDED 改用绝对路径")

    to_replace = [n for n in libc_needed if n != link_name]

    old_rpath = patchelf("--print-rpath", elf, capture=True).strip()
    rpath_parts = [os.path.dirname(libc)]
    for part in old_rpath.split(":"):
        if part and part not in rpath_parts:
            rpath_parts.append(part)
    rpath = ":".join(rpath_parts)

    if args.dry_run:
        print(f"[dry-run] {elf}")
        for cmd in build_commands(elf, link_name, ld, to_replace, rpath):
            print("+", " ".join(cmd))
        return

    # 在目标同目录的临时文件上修改,成功后再原子替换;中途失败不修改原文件
    tmp = None
    try:
        try:
            fd, tmp = tempfile.mkstemp(prefix=".libc-patch-",
                                       dir=os.path.dirname(elf) or ".")
        except OSError as exc:
            die(f"无法在 {os.path.dirname(elf)} 创建临时文件(目录只读或空间不足): {exc}")
        os.close(fd)
        shutil.copy2(elf, tmp)
        for cmd in build_commands(tmp, link_name, ld, to_replace, rpath):
            run(cmd)
        patched = print_needed(tmp)
        if link_name not in patched or any(name in patched for name in to_replace):
            die("校验失败: NEEDED 没有被正确替换")
        if print_interpreter(tmp) != ld:
            die("校验失败: interpreter 没有被正确设置")
    except BaseException:
        safe_unlink(tmp)
        raise

    try:
        if not args.no_backup:
            print(f"备份: {make_backup(elf)}")
        os.replace(tmp, elf)
    finally:
        safe_unlink(tmp)

    print(f"ok {os.path.basename(elf)} → {os.path.basename(libc)} + {os.path.basename(ld)}")
    print(f"  needed: {link_name}")
    print(f"  interp: {old_interp} → {ld}")
    print(f"  rpath : {rpath}")


if __name__ == "__main__":
    try:
        main()
    except ElfError as exc:
        die(str(exc))
    except subprocess.CalledProcessError as exc:
        die(f"命令失败: {' '.join(map(str, exc.cmd))}\n{exc.stderr or ''}".rstrip())
    except OSError as exc:
        die(f"文件操作失败: {exc}")
    except KeyboardInterrupt:
        sys.exit(130)
```

<div class="blank-gap" style="height:4.00em"></div>

#### 用法

```bash
# 前提: 已安装 patchelf; 目标是动态链接 ELF(静态会被拒绝)
python3 libc_patch_hight.py --help

# libc 和 ld 同目录, 自动找 ld
#    - 按 ELF class/字节序/e_machine 过滤
#    - 多个候选: 打印 [!] 并选排序第一个
#    - 找不到: 报错并要求显式指定
python3 libc_patch_hight.py ./pwn ./glibc/libc.so.6

# 显式指定 ld (只校验架构, 不校验 libc/ld 版本是否配套)
python3 libc_patch_hight.py ./pwn ./glibc/libc.so.6 ./glibc/ld-2.31.so

# 预演: 只打印将执行的 patchelf 命令, 不动文件
# (仍会做 ELF/架构/PT_INTERP 校验, 可能打印 [!] 候选 ld 提示)
python3 libc_patch_hight.py ./pwn ./glibc/libc.so.6 --dry-run

# 不生成 .bak 备份 (危险: 成功 patch 后没有原件可回退)
python3 libc_patch_hight.py ./pwn ./glibc/libc.so.6 --no-backup

# 默认行为: NEEDED = libc 的 soname, 由 RUNPATH 定位
# 例外: 目录里没有指向同一文件的 soname 入口时, 自动退回绝对路径并提示 [!]
# 想强制绝对路径 (不受 LD_LIBRARY_PATH 影响, 但不可迁移):
python3 libc_patch_hight.py --absolute ./pwn ./glibc/libc.so.6 ./glibc/ld-2.31.so

# 验证
./pwn                                      # 能正常跑
LD_TRACE_LOADED_OBJECTS=1 ./pwn            # 看实际解析到的 libc 路径(ldd 等价)
patchelf --print-interpreter ./pwn         # 指向你给的 ld
patchelf --print-needed ./pwn              # 默认模式: 仍是 libc.so.6
patchelf --print-rpath ./pwn               # 应包含 libc 目录(+ 原有 rpath)

# 回退
ls -l ./pwn.bak*                           # .bak 是最早原件, .bak.N 是第 N 次中间备份
cp ./pwn.bak ./pwn                         # 恢复到第一次 patch 之前
```

<div class="blank-gap" style="height:4.00em"></div>

#### 实例演示

```bash
cd ~/work/tool/my_gdb
cp libc_demo demo_hight

# 1 先看要执行什么
python3 libc_patch_hight.py --dry-run demo_hight \
    ~/work/glibc/glibc-2.25/64/lib/libc.so.6

# 2 再真改(ld 可省略,自动发现)
python3 libc_patch_hight.py demo_hight \
    ~/work/glibc/glibc-2.25/64/lib/libc.so.6 \
    ~/work/glibc/glibc-2.25/64/lib/ld-2.25.so

./demo_hight
```

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/4_libc_patch_hight.png" alt="4_libc_patch_hight" width="1278" height="705" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

#### 1.文件头与依赖

```py
import argparse, glob, os, re, shutil, subprocess, sys, tempfile
```

| 模块         | 后面用在哪                               |
| ------------ | ---------------------------------------- |
| `argparse`   | `main()` 里的参数解析                    |
| `glob`       | `ld_candidates()` 找 `ld-*.so*`          |
| `os`         | 路径处理、`os.replace`、`os.path.exists` |
| `re`         | `LIBC_RE`                                |
| `shutil`     | `copy2`、`which("patchelf")`             |
| `subprocess` | 调 patchelf、捕获输出                    |
| `sys`        | `exit`、`argv`、`exit(130)`              |
| `tempfile`   | 事务层 `mkstemp`                         |

<div class="blank-gap" style="height:2.00em"></div>

```py
ELF_MAGIC = b"\x7fELF"
ET_EXEC, ET_DYN = 2, 3
MACHINES = {3: "i386", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
LIBC_RE = re.compile(r"^libc[.-]")
```

| 常量             | 作用                                             |
| ---------------- | ------------------------------------------------ |
| `ELF_MAGIC`      | 前 4 字节魔数                                    |
| `ET_EXEC/ET_DYN` | ELF 类型                                         |
| `MACHINES`       | `e_machine` 数字 → 可读名，只用于报错            |
| `LIBC_RE`        | `libc.` / `libc-` 开头，不匹配 libcrypto/libcurl |

<div class="blank-gap" style="height:4.00em"></div>

#### 2.异常与退出策略

```py
class ElfError(Exception):
    pass

def die(msg):
    sys.exit(f"错误: {msg}")
```

`ElfError`:  所有"ELF 不合法"错误统一类型,供 `__main__` 集中捕获

`die()`:  所有致命出口都走此处,只打印一行 `错误: xxx` 然后退出

<div class="blank-gap" style="height:4.00em"></div>

#### 3.`elf_info()`解析 ELF 头

```py
def elf_info(path):
    """读 ELF 头,返回 class / endian / type / machine。"""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError as exc:
        raise ElfError(f"读不了 {path}: {exc}")

    if len(head) < 52 or head[:4] != ELF_MAGIC:
        raise ElfError(f"不是 ELF 文件: {path}")
    if head[4] not in (1, 2) or head[5] not in (1, 2):
        raise ElfError(f"ELF 头异常: {path}")

    endian = "little" if head[5] == 1 else "big"
    return {
        "class": 32 if head[4] == 1 else 64,
        "endian": endian,
        "type": int.from_bytes(head[16:18], endian),
        "machine": int.from_bytes(head[18:20], endian),
    }
```

四步校验：

​	读前 64 字节(ELF64 头长度,ELF32 头 52 字节,多读无影响)

​	读失败 → `ElfError`

​	长度 < 52 或魔数不对 → 不是 ELF

​	class / endian 字段非法 → 头异常

​	按字节序解码 `e_type` / `e_machine`

<div class="blank-gap" style="height:4.00em"></div>

#### 4.`compat()`三元组全等

```py
def compat(a, b):
    return (a["class"], a["endian"], a["machine"]) == (
        b["class"], b["endian"], b["machine"])
```

不能只对比 32/64 :

​	x86-64 与 AArch64 都是 64 位,但完全不能互换

​	ARM 大小端 ABI 不通

`(class, endian, machine)` 是二进制兼容的最小充分条件,所有架构检查都走这一个函数

<div class="blank-gap" style="height:4.00em"></div>

#### 5.`describe()`报错可读化

```py
def describe(info):
    machine = MACHINES.get(info["machine"], f"EM_{info['machine']}")
    return f"{info['class']}位 {machine} {info['endian']}-endian"
```

把字典转成 `"64位 x86-64 little-endian"` 这种报错文本;未知机器码回退 `EM_<数字>`

<div class="blank-gap" style="height:4.00em"></div>

#### 6.`run()` / `patchelf()`统一命令执行入口

```py
def run(cmd, capture=False):
    if not capture:
        print("+", " ".join(cmd))
        subprocess.run(cmd, check=True)
        return ""
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        die(f"命令失败: {' '.join(cmd)}\n{proc.stderr.strip()}")
    return proc.stdout

def patchelf(*args, capture=False):
    return run(["patchelf", *args], capture=capture)
```

**两种模式**：

| `capture` | 行为                                              | 失败时                 |
| --------- | ------------------------------------------------- | ---------------------- |
| `False`   | 回显 `+ cmd`,`check=True` 抛 `CalledProcessError` | `__main__` 捕获        |
| `True`    | 捕获 stdou,自己判返回码                           | 直接 `die()` 带 stderr |

<div class="blank-gap" style="height:4.00em"></div>

#### 7.读 NEEDED / interp

```py
def print_needed(path):
    return [x for x in patchelf("--print-needed", path, capture=True).splitlines() if x]

def print_interpreter(path):
    return patchelf("--print-interpreter", path, capture=True).strip()
```

用 patchelf 的结构化输出代替 `readelf -d` 的文本解析来避免本地化风险

<div class="blank-gap" style="height:4.00em"></div>

#### 8.`require_interpreter()`静态链接拦截

```py
def require_interpreter(path):
    """目标必须有 PT_INTERP,否则是静态链接,本工具不适用"""
    proc = subprocess.run(["patchelf", "--print-interpreter", path],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        die("目标没有 PT_INTERP(为静态链接?),本工具只适用于动态链接 ELF")
    return proc.stdout.strip()
```

为什么单独写而不复用 `print_interpreter`:  `patchelf --print-interpreter` 在无 `PT_INTERP` 时返回非零,而 `run(capture=True)` 遇非零直接 `die`

<div class="blank-gap" style="height:4.00em"></div>

#### 9.`read_soname()`读 libc 的 SONAME

```py
def read_soname(path):
    """读 DT_SONAME;没有就返回空串(不报错)"""
    proc = subprocess.run(["patchelf", "--print-soname", path],
                          capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else ""
```

调 `patchelf --print-soname` 拿 libc 的 `DT_SONAME`(正常 glibc 是 `libc.so.6`)

失败不报错,而是返回空串,有些 libc 可能没有 SONAME,因此由调用方决定怎么办

<div class="blank-gap" style="height:4.00em"></div>

#### 10.`ld_candidates()`架构过滤找 ld

```py
def ld_candidates(libc_dir, ref):
    paths = sorted({
        p for pat in ("ld-*.so*", "ld.so*")
        for p in glob.glob(os.path.join(libc_dir, pat))
    })
    good = []
    for path in paths:
        try:
            info = elf_info(path)
        except ElfError:
            continue
        if info["type"] == ET_DYN and compat(ref, info):
            good.append(path)
    return good
```

三层过滤:

​	两种 glob 模式覆盖不同发行版命名,`set` 去重,`sorted` 保证顺序确定

​	非 ELF 直接跳过

​	只保留 ET_DYN 且 `compat` 架构匹配的

<div class="blank-gap" style="height:4.00em"></div>

#### 11.`make_backup()` / `safe_unlink()`

```py
def make_backup(elf):
    path, n = elf + ".bak", 0
    while os.path.exists(path):
        n += 1
        path = f"{elf}.bak.{n}"
    shutil.copy2(elf, path)
    return path
```

永不覆盖备份:  `pwn.bak` → `pwn.bak.1` → `pwn.bak.2`……防止唯一干净版本被覆盖

`copy2` 保留权限/时间戳

<div class="blank-gap" style="height:2.00em"></div>

```py
def safe_unlink(path):
    try:
        if path and os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass
```

保证原始异常正常传播

<div class="blank-gap" style="height:4.00em"></div>

#### 12.`link_name_for()`决定 NEEDED 写什么

```py
def link_name_for(libc):
    """NEEDED 该写什么:优先 soname,让 rpath 真正参与定位
    soname 必须能在 libc 同目录里找到、且确实指向同一个文件,否则退回
    绝对路径,避免 rpath 目录里同名文件其实是另一个 libc 的情况
    """
    candidate = read_soname(libc) or os.path.basename(libc)
    path = os.path.join(os.path.dirname(libc), candidate)
    try:
        if os.path.exists(path) and os.path.samefile(path, libc):
            return candidate
    except OSError:
        pass
    return libc
```

策略:

1. 候选名 = libc 的 SONAME(如 `libc.so.6`),没有就退回 `basename(libc)`

2. 验证候选名可用:  在 libc 同目录拼出 `dir/candidate`,确认:

   ​	`exists(path)`:  文件存在

   ​	`samefile(path, libc)`:  确实是同一个文件(比较 inode + 设备号,能穿透软链)

3. 两个条件都满足 → 返回 `candidate`(如 `libc.so.6`),NEEDED 写 soname,由 rpath 定位

4. 否则 → 返回绝对路径 `libc`,回退保守行为

<div class="blank-gap" style="height:4.00em"></div>

#### 13.`build_commands()`计划与执行分离

```py
def build_commands(target, link_name, ld, to_replace, rpath):
    cmds = [["patchelf", "--replace-needed", name, link_name, target]
            for name in to_replace]
    cmds.append(["patchelf", "--set-interpreter", ld, target])
    cmds.append(["patchelf", "--set-rpath", rpath, target])
    return cmds
```

只生成要执行的命令列表而不执行,`target` 是参数,所以 dry-run 传 `elf`、实际执行传 `tmp`

参数名 `link_name` 而非 `libc`:  传入的是"NEEDED 里该写的字符串"(可能是 soname,也可能是绝对路径),名字准确反映职责

<div class="blank-gap" style="height:4.00em"></div>

#### 14.`main()` 主流程

##### (1) 参数解析

```py
ap.add_argument("elf", help="要修改的 ELF(会被原地替换)")
ap.add_argument("libc", help="目标 libc.so.6")
ap.add_argument("ld", nargs="?", help="目标 ld.so;省略时在 libc 同目录自动找")
ap.add_argument("--no-backup", action="store_true", help="不生成 .bak 备份")
ap.add_argument("--dry-run", action="store_true", help="只打印将执行的命令")
ap.add_argument("--absolute", action="store_true",
                help="NEEDED 写成 libc 绝对路径(不依赖 rpath)")
```

`ld` 是可选位置参数(`nargs="?"`),省略时自动发现

`--absolute`:  把 NEEDED 写成绝对路径,不走 soname 策略

`--dry-run`:  只预演

`--no-backup`:  跳过备份

<div class="blank-gap" style="height:4.00em"></div>

##### (2) patchelf 存在性 + 路径规范化 + 文件检查

```py
if shutil.which("patchelf") is None:
    die("找不到 patchelf(apt install patchelf / pkg install patchelf)")

elf = os.path.realpath(args.elf)
libc = os.path.realpath(args.libc)
for path in (elf, libc):
    if not os.path.isfile(path):
        die(f"文件不存在: {path}")
if elf == libc:
    die("第一个参数和第二个参数是同一个文件")
```

`realpath` 解软链后再比较,同一文件的不同软链形式也能正确拦截;`isfile` 同时排除目录

<div class="blank-gap" style="height:4.00em"></div>

##### (3) ELF 合法性 + 类型检查

```py
try:
    einfo = elf_info(elf)
    linfo = elf_info(libc)
except ElfError as exc:
    die(str(exc))

if einfo["type"] not in (ET_EXEC, ET_DYN):
    die(f"{os.path.basename(elf)} 不是可执行文件或共享库")
if linfo["type"] != ET_DYN:
    die(f"{os.path.basename(libc)} 不是共享库(ET_DYN)")
if not compat(einfo, linfo):
    die(f"架构不匹配: elf={describe(einfo)} libc={describe(linfo)}")
```

目标 ELF 允许 `ET_EXEC` 或 `ET_DYN`(PIE)

libc 必须 `ET_DYN`

两者必须 `compat`

<div class="blank-gap" style="height:4.00em"></div>

##### (4) 记录旧解释器 + 确认动态链接

```py
old_interp = require_interpreter(elf)
```

保存旧 interp 供最后对比显示,确认目标有 PT_INTERP(否则是静态链接,直接退出)

<div class="blank-gap" style="height:4.00em"></div>

##### (5) 确定 ld,显式分支

```py
if args.ld:
    ld = os.path.abspath(args.ld)
    if not os.path.isfile(ld):
        die(f"ld 不存在: {ld}")
    try:
        ldinfo = elf_info(ld)
    except ElfError as exc:
        die(str(exc))
    if ldinfo["type"] != ET_DYN:
        die(f"{os.path.basename(ld)} 不是共享库(ET_DYN)")
    if not compat(einfo, ldinfo):
        die(f"ld 架构不匹配: elf={describe(einfo)} ld={describe(ldinfo)}")
```

显式指定的 ld 也要过检查:  是否存在、是否为 ELF、是否为 ET_DYN、架构 `compat`

<div class="blank-gap" style="height:4.00em"></div>

##### (6) 确定 ld,自动发现分支

```python
else:
    candidates = ld_candidates(os.path.dirname(libc), einfo)
    if not candidates:
        die("在 libc 同目录找不到匹配的 ld,请用第 3 个参数指定")
    ld = candidates[0]
    if len(candidates) > 1:
        rest = ", ".join(os.path.basename(c) for c in candidates[1:])
        print(f"[!] 有多个候选 ld,选用 {os.path.basename(ld)};其余: {rest}")
```

用 `ld_candidates` 按架构过滤后取第一个;有多个候选时明确提示,不静默选择

<div class="blank-gap" style="height:4.00em"></div>

##### (7) 读 NEEDED、识别 libc 依赖

```py
needed = print_needed(elf)
libc_needed = [n for n in needed if LIBC_RE.match(os.path.basename(n))]
if not libc_needed:
    die("目标 ELF 没有 libc 的 NEEDED 项(为静态链接?)")
```

`LIBC_RE` 只认 `libc.` / `libc-` 开头,`basename` 后再匹配,避免路径中间出现 `libc.` 的误判

<div class="blank-gap" style="height:4.00em"></div>

##### (8) 决定 `link_name`

```py
if args.absolute:
    link_name = libc
else:
    link_name = link_name_for(libc)
    if link_name == libc:
        print("[!] 目录中没有指向该 libc 的 soname 入口,NEEDED 改用绝对路径")

to_replace = [n for n in libc_needed if n != link_name]
```

`--absolute` → NEEDED 写绝对路径

默认 → 尝试 soname;若 `link_name_for` 最终退回绝对路径(说明 soname 验证没过),打印警告让用户知道 rpath 不会真正生效

`to_replace` 排除的是 `link_name` 本身,避免 `--replace-needed X X` 这种无意义操作

<div class="blank-gap" style="height:4.00em"></div>

##### (9) 合并 rpath

```py
old_rpath = patchelf("--print-rpath", elf, capture=True).strip()
rpath_parts = [os.path.dirname(libc)]
for part in old_rpath.split(":"):
    if part and part not in rpath_parts:
        rpath_parts.append(part)
rpath = ":".join(rpath_parts)
```

新 libc 目录前置 + 原 rpath 逐项保留去重,保留原 rpath 是为了不破坏 ELF 对其他私有库的依赖查找

<div class="blank-gap" style="height:4.00em"></div>

##### (10) `--dry-run` 提前返回

```py
if args.dry_run:
    print(f"[dry-run] {elf}")
    for cmd in build_commands(elf, link_name, ld, to_replace, rpath):
        print("+", " ".join(cmd))
    return
```

放在所有写操作之前,不创建临时文件、不备份、不执行 patchelf,展示的命令与实际执行共用 `build_commands`,保证一致

<div class="blank-gap" style="height:4.00em"></div>

##### (11) 事务层:  临时文件上修改

```py
tmp = None
try:
    try:
        fd, tmp = tempfile.mkstemp(prefix=".libc-patch-",
                                   dir=os.path.dirname(elf) or ".")
    except OSError as exc:
        die(f"无法在 {os.path.dirname(elf)} 创建临时文件(目录只读或空间不足): {exc}")
    os.close(fd)
    shutil.copy2(elf, tmp)
    for cmd in build_commands(tmp, link_name, ld, to_replace, rpath):
        run(cmd)
    patched = print_needed(tmp)
    if link_name not in patched or any(name in patched for name in to_replace):
        die("校验失败: NEEDED 没有被正确替换")
    if print_interpreter(tmp) != ld:
        die("校验失败: interpreter 没有被正确设置")
except BaseException:
    safe_unlink(tmp)
    raise
```

关键点:  

| 设计                        | 作用                                                         |
| --------------------------- | ------------------------------------------------------------ |
| `dir=os.path.dirname(elf)`  | 临时文件与目标同一文件系统,`os.replace` 才是原子操作         |
| `prefix=".libc-patch-"`     | 同目录、隐藏、可识别                                         |
| `mkstemp` 外裹 `try/except` | 目录只读/空间不足时给出诊断,而不是裸 traceback               |
| `shutil.copy2`              | 保留权限位和时间戳                                           |
| 在 `tmp` 上跑 patchelf      | 原 `elf` 全程不动                                            |
| 改后校验                    | patchelf 返回 0 不算数:  NEEDED 必须含目标、旧名必须全消失、interp 必须精确等于 `ld` |
| `except BaseException`      | 包含 `KeyboardInterrupt`,Ctrl-C 也清理临时文件               |
| `safe_unlink`               | 清理失败不掩盖原始异常                                       |

<div class="blank-gap" style="height:4.00em"></div>

##### (12) 备份 + 原子替换

```py
try:
    if not args.no_backup:
        print(f"备份: {make_backup(elf)}")
    os.replace(tmp, elf)
finally:
    safe_unlink(tmp)
```

默认备份,`--no-backup` 跳过

`os.replace` 是 POSIX 原子 rename,要么全成功、要么原文件不变

`finally` 兜底清理(正常路径下 `tmp` 已被移走,`safe_unlink` 会跳过)

<div class="blank-gap" style="height:4.00em"></div>

##### (13) 结果输出

```py
print(f"ok {os.path.basename(elf)} → {os.path.basename(libc)} + {os.path.basename(ld)}")
print(f"  needed: {link_name}")
print(f"  interp: {old_interp} → {ld}")
print(f"  rpath : {rpath}")
```

四行打印:  改了谁、NEEDED 最终写成什么、interp 从哪到哪、新 rpath 是什么,`needed:`让用户直接看到 soname 策略是否生效

<div class="blank-gap" style="height:4.00em"></div>

#### 15.__main__` 统一异常出口

```py
if __name__ == "__main__":
    try:
        main()
    except ElfError as exc:
        die(str(exc))
    except subprocess.CalledProcessError as exc:
        die(f"命令失败: {' '.join(map(str, exc.cmd))}\n{exc.stderr or ''}".rstrip())
    except OSError as exc:
        die(f"文件操作失败: {exc}")
    except KeyboardInterrupt:
        sys.exit(130)
```

| 异常                 | 来源                               | 出口                           |
| -------------------- | ---------------------------------- | ------------------------------ |
| `ElfError`           | 自己 raise                         | 错误: <msg>                    |
| `CalledProcessError` | `run(check=True)` 的 patchelf 失败 | 错误: 命令失败: <cmd> <stderr> |
| `OSError`            | 任意文件操作                       | 错误: 文件操作失败: <msg>      |
| `KeyboardInterrupt`  | Ctrl-C                             | 静默退出码 130                 |

任何路径下用户都看不到 traceback

<div class="blank-gap" style="height:8.00em"></div>

## GDB_IDA_同步器

### 前言

需要的文件为gdb侧的`ida_sync.py`以及ida侧的`ida_sync_plugin.py`,gdb选择器仅为方便自动选择对应架构的gdb

插件需要放在`%APPDATA%\Hex-Rays\IDA Pro\plugins\`

该工具总体是一个“GDB 主动上报,IDA 被动跟随”的桥接工具:  两端用 TCP 上的换行分隔 JSON 通信,IDA 不进入调试模式,只负责把视图跳到 GDB 当前 PC

<div class="blank-gap" style="height:2.00em"></div>

**GDB 端(gdb_side/ida_sync.py)**

加载与命令
    在 GDB 里 source ida_sync.py 后注册 ida-sync 命令:  start / stop / wait / once / status / follow / port
    start 起一个 TCP 服务,默认监听 0.0.0.0:23947,wait 会阻塞到 IDA 连上

位置采集
    挂 gdb.events.stop 钩子,断点,单步,信号停下时读取当前 PC
    计算主程序加载基址:
        本地优先 info proc mappings / /proc/<pid>/maps;
        远程（qemu-user / gdbserver）没有这些信息时，解析 ELF 程序头:
            ET_EXEC 用首个 PT_LOAD 的 vaddr(如 0x400000);
            ET_DYN 用 AT_ENTRY - e_entry
    用 gdb.solib_name() 判断模块;如果拿不到模块名,或它误报成主程序,再用主程序 [min_vaddr, max_end) 范围核验一次,这样 loader(ld-uClibc/ld-linux)和 libc 的地址会被跳过,不会发给 IDA
    最终算出 offset = pc - base,连同 pc/base/module/pid/tid/reason 组成一条 JSON

网络与线程
    接受线程只负责 accept,发 hello,补发最近一条位置;
    发送线程从队列取消息发送,避免 stop 钩子被网络阻塞;
    队列只保留最新位置,防止步进时积压;
    新 IDA 连上时会先收到 hello,再收到最近位置,所以“先跑再连”也能同步

交互细节
    连接通知投递到 GDB 主线程打印,并用 readline 重绘提示符,避免 pwndbg> 不出现;
    调用 dont_repeat,空行不会重复执行 start;
    start 幂等,重复执行不会踢掉 IDA;
    兼容老版本 GDB / Python 2;
    可选的 iot-gdb + pick_gdb.py 按 ELF 架构自动选 gdb 并预先 source

<div class="blank-gap" style="height:2.00em"></div>

**IDA 端(ida_side/ida_sync_plugin.py)**

插件形态
    标准 plugin_t 插件,运行在 Windows IDA 里;IDA 只打开目标二进制做静态分析,不 attach 调试器
    注册菜单动作和右键子菜单 IDA Sync:  手动同步,实时跟随,自动分析,以及连接/断开/设置/状态

连接
    插件是 TCP 客户端,主动连虚拟机里的 GDB 服务(默认 23947)
    后台读线程只做 socket 收包和入队,不涉及 IDA API;
    连接失败每 2 秒重试,最多 10 次,超限自动停止并提示;
    连接用 generation 计数,避免旧线程重连造成重复连接

消息处理
    主线程每 100 ms 定时器排空队列;
    位置消息会合并,一个周期只处理最新一条,避免快速单步时积压;
    计算 IDA 地址:

```
ea = idaapi.get_imagebase() + offset
```

​    非 PIE(如 hnap_service)imagebase 是 0x400000,offset 就是 pc - 0x400000; PIE 的 imagebase 通常是 0,offset 等于链接时 VA
​    先做模块名匹配(主程序基名与 IDA 数据库一致),再检查 getseg(ea) 是否在数据库段内;loader/libc 或外部地址直接跳过

显示与模式
    jumpto(ea) 跳转:
    打开 Auto analyze 时,先 auto_make_code,必要时 plan_and_wait,add_func,再显示;
    Live follow 开:  每次位置更新都跳;
    Live follow 关:  只记录最新位置,按右键选择“手动同步”再跳

<div class="blank-gap" style="height:2.00em"></div>

### 演示

**ELF架构**

elf架构演示的文件就是前文ELF依赖库替换器工具的测试文件

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/5_gdb_ida_sync_elf_1.png" alt="5_gdb_ida_sync_elf_1" width="722" height="665" loading="lazy" decoding="async" />

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/6_gdb_ida_sync_elf_2.png" alt="6_gdb_ida_sync_elf_2" width="1920" height="1020" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

我之前自定义过了所以此处的默认已经变为我配置的环境了

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/7_gdb_ida_sync_elf_3.png" alt="7_gdb_ida_sync_elf_3" width="960" height="1020" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

在main处下断点后我们使用手动同步

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/8_gdb_ida_sync_elf_4.png" alt="8_gdb_ida_sync_elf_4" width="1639" height="851" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

可以发现定位到的地址也就是基地址加上0x15BF偏移

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/9_gdb_ida_sync_elf_5.png" alt="9_gdb_ida_sync_elf_5" width="1660" height="890" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

接下来单步s尝试自动跟随,可以发现ida成功同步跟随

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/10_gdb_ida_sync_elf_6.png" alt="10_gdb_ida_sync_elf_6" width="1646" height="900" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

**MIPS架构**

此处我在mipsb架构使用的是我[另一篇文章](https://chipfesen.github.io/iot/pwn/2026/10/13/CVE-2026-8260.html)中的固件,想要使用gdb调试的话需要对应架构的版本

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/11_gdb_ida_sync_mips_1.png" alt="11_gdb_ida_sync_mips_1" width="727" height="666" loading="lazy" decoding="async" />

<img src="/md/PWN的一些小工具/PWN的一些小工具_img/12_gdb_ida_sync_mips_2.png" alt="12_gdb_ida_sync_mips_2" width="1919" height="1018" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

安装工具

```bash
apt-get update
apt-get install -y qemu-user-static
ls /proc/sys/fs/binfmt_misc/ | grep qemu-mips

mount -o remount,rw /proc/sys/fs/binfmt_misc
update-binfmts --enable qemu-mips
```

<div class="blank-gap" style="height:4.00em"></div>

### gdb端

ida_sync.py — GDB 侧位置广播服务(配合 IDA 插件 ida_sync_plugin.py)

在 GDB(pwndbg / 原生 GDB 均可)中 source 本文件后可

    (gdb) ida-sync start            # 监听 0.0.0.0:23947
    (gdb) ida-sync status
    (gdb) ida-sync once             # 手动补发一次当前位置
    (gdb) ida-sync follow off       # 暂停自动推送
    (gdb) ida-sync stop

GDB 每次停下(断点/单步/信号)都会把 PC 及其相对主程序基址的偏移,通过换行分隔的 JSON 推送给已连接的 IDA 插件,偏移而非绝对地址是关键:  PIE程序在 GDB 里加载到 0x5555_5555_4000,而 IDA 静态库通常以 0 或 0x400000为 imagebase,插件用 imagebase + offset 重新落位

注意:IDA 与 GDB 不能同时 attach 同一个 gdbserver(只有单客户端);本工具只做GDB 调试,IDA 跟随显示,IDA 插件不需要进入调试模式

<div class="blank-gap" style="height:1.00em"></div>

```py
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import re
import socket
import struct
import sys
import threading
import time

try:
    import queue
except ImportError:  # GDB 自带 Python 2 时
    import Queue as queue

import gdb

PROTO_VERSION = 1
DEFAULT_PORT = 23947

_WRITE_LOCK = threading.Lock()


def _as_text(value):
    """GDB 7.x 可能使用 Python 2:把 unicode 输出转成字节串."""
    if sys.version_info[0] == 2 and not isinstance(value, str):
        try:
            return value.encode("utf-8")
        except Exception:
            return value
    return value


def _emit(text):
    """Print to GDB's stdout, thread-safe enough for our use."""
    with _WRITE_LOCK:
        gdb.write(_as_text("[ida-sync] %s\n" % text))
        try:
            gdb.flush()
        except Exception:
            pass


def _refresh_prompt():
    """异步输出后让 GDB 重新显示提示符(readline redisplay).

    只在实际终端里这么做:`idat/gdb -batch` 等非 tty 场景没有初始化
    readline,调用 redisplay 会直接段错误.
    """
    try:
        import os
        if not os.isatty(0) or not os.isatty(1):
            return
        import readline
        readline.redisplay()
    except Exception:
        pass


def _post_note(text):
    """从后台线程安全地打印一条通知,并补出新的 GDB 提示符.

    GDB 在提示符处收到异步输出时不会自动重绘 `pwndbg> `;把输出投递到
    GDB 事件循环,在回调里 redisplay,才能立刻出现下一行提示符.
    """
    def _do():
        _emit(text)
        _refresh_prompt()

    # 非交互(gdb -batch / 重定向)没有 readline 事件循环:直接打印.
    # 若把回调 post 进去,GDB 退出时可能才执行,会段错误.
    try:
        import os
        interactive = os.isatty(0) and os.isatty(1)
    except Exception:
        interactive = False
    if not interactive:
        _emit(text)
        return
    try:
        gdb.post_event(_do)
    except Exception:
        _emit(text)


# --------------------------------------------------------------------------
# 地址解析
# --------------------------------------------------------------------------

_MAPS_RE = re.compile(
    r"^\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+"
    r"(0x[0-9a-fA-F]+)\s+(.*)$"
)


def _clean_path(path):
    """去掉 gdb remote target 的 "target:" 前缀,返回本机可读的绝对路径."""
    if not path:
        return None
    for prefix in ("target:", "remote:"):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    return os.path.realpath(os.path.expanduser(path))


def _read_proc_maps(pid):
    rows = []
    try:
        with open("/proc/%d/maps" % pid, "r") as fp:
            for line in fp:
                parts = line.rstrip("\n").split(None, 5)
                if len(parts) < 6:
                    continue
                rng, _perms, off, _dev, _ino, path = parts
                start, _, end = rng.partition("-")
                try:
                    rows.append((int(start, 16), int(off, 16), end, path))
                except ValueError:
                    continue
    except (OSError, IOError):
        return []
    return rows


def _gdb_proc_mappings():
    try:
        out = gdb.execute("info proc mappings", to_string=True)
    except gdb.error:
        return []
    rows = []
    for line in out.splitlines():
        m = _MAPS_RE.match(line)
        if not m:
            continue
        start = int(m.group(1), 16)
        offset = int(m.group(4), 16)
        path = m.group(5).strip()
        # 某些 GDB 版本在 Offset 与 objfile 之间还有 Perms 列
        if re.match(r"^[rwxps-]{3,4}\s", path):
            path = path.split(None, 1)[1].strip()
        if path:
            rows.append((start, offset, path))
    return rows


_ET_EXEC = 2
_ET_DYN = 3
_PT_LOAD = 1


def _elf_info(path):
    """解析 ELF 头/程序头,返回 e_type,e_entry,首个 PT_LOAD 的 vaddr.

    不依赖外部 readelf,也不依赖目标架构:MIPS/ARM/AArch64/x86 都适用.
    同时兼容 Python 2/3(GDB 7.x 常见).
    """
    try:
        fp = open(path, "rb")
    except (OSError, IOError):
        return None
    try:
        hdr = fp.read(64)
        if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
            return None
        elf_class = hdr[4]
        endian = "<" if hdr[5] == 1 else ">"
        if elf_class == 2:  # ELF64
            (e_type, _machine, _version, e_entry, e_phoff, _shoff,
             _flags, _ehsize, e_phentsize, e_phnum) = struct.unpack(
                endian + "HHIQQQIHHH", hdr[16:58])
            ph_fmt, ph_min = endian + "IIQQQQQQ", 56
        elif elf_class == 1:  # ELF32
            (e_type, _machine, _version, e_entry, e_phoff, _shoff,
             _flags, _ehsize, e_phentsize, e_phnum) = struct.unpack(
                endian + "HHIIIIIHHH", hdr[16:46])
            ph_fmt, ph_min = endian + "IIIIIIII", 32
        else:
            return None

        min_vaddr = None
        max_end = None
        if e_phoff and e_phentsize >= ph_min and 0 < e_phnum <= 4096:
            fp.seek(e_phoff)
            table = fp.read(e_phentsize * e_phnum)
            for idx in range(e_phnum):
                chunk = table[idx * e_phentsize:(idx + 1) * e_phentsize]
                if len(chunk) < ph_min:
                    continue
                fields = struct.unpack(ph_fmt, chunk[:ph_min])
                if fields[0] != _PT_LOAD:
                    continue
                if elf_class == 2:
                    vaddr, memsz = fields[3], fields[6]
                else:
                    vaddr, memsz = fields[2], fields[5]
                if min_vaddr is None or vaddr < min_vaddr:
                    min_vaddr = vaddr
                end = vaddr + memsz
                if max_end is None or end > max_end:
                    max_end = end
        return {"type": e_type, "entry": e_entry,
                "min_vaddr": min_vaddr, "max_end": max_end}
    except (OSError, IOError, struct.error):
        return None
    finally:
        try:
            fp.close()
        except Exception:
            pass


def _auxv_entry():
    """通过 info auxv 取 AT_ENTRY(运行时入口),remote target 也可用."""
    try:
        out = gdb.execute("info auxv", to_string=True)
    except gdb.error:
        return None
    for line in out.splitlines():
        if "AT_ENTRY" not in line:
            continue
        m = re.search(r"(0x[0-9a-fA-F]+)\s*$", line.strip())
        if m:
            return int(m.group(1), 16)
    return None


def _is_remote_target():
    """老版本 GDB 没有 Inferior.connection,用 target: 文件名前缀兜底."""
    try:
        conn = getattr(gdb.selected_inferior(), "connection", None)
        if conn is not None:
            return getattr(conn, "type", "native") != "native"
    except (gdb.error, AttributeError):
        pass
    try:
        name = gdb.current_progspace().filename or ""
        if name.startswith("target:") or name.startswith("remote:"):
            return True
    except (gdb.error, AttributeError):
        pass
    return False


_BASE_CACHE = {}


def _find_base(path):
    """返回 *path* 的加载基址:优先 /proc,其次 AT_ENTRY - e_entry."""
    if not path:
        return None
    want = _clean_path(path)
    if not want:
        return None
    try:
        pid = gdb.selected_inferior().pid
    except gdb.error:
        pid = 0
    key = (pid, want)
    if key in _BASE_CACHE:
        return _BASE_CACHE[key]

    candidates = []
    for start, offset, rowpath in _gdb_proc_mappings():
        clean = rowpath.replace(" (deleted)", "")
        if not clean.startswith("/"):
            continue
        if _clean_path(clean) == want:
            candidates.append(start - offset)
    remote = _is_remote_target()
    if not candidates and not remote and pid:
        for start, offset, _end, rowpath in _read_proc_maps(pid):
            clean = rowpath.replace(" (deleted)", "")
            if not clean.startswith("/"):
                continue
            if _clean_path(clean) == want:
                candidates.append(start - offset)
    if not candidates:
        # remote(qemu-user / gdbserver)通常没有 info proc mappings:
        #   ET_EXEC(固件里最常见):基址就是首个 PT_LOAD 的 vaddr,如 0x400000
        #   ET_DYN(PIE):基址 = AT_ENTRY - e_entry
        info = _elf_info(want)
        if info is not None:
            if info["type"] == _ET_EXEC and info["min_vaddr"] is not None:
                candidates.append(info["min_vaddr"])
            elif info["type"] == _ET_DYN and info["entry"]:
                runtime = _auxv_entry()
                if runtime and runtime > info["entry"]:
                    bias = runtime - info["entry"]
                    if bias % 0x1000 == 0:
                        candidates.append(bias)

    base = min(candidates) if candidates else None
    _BASE_CACHE[key] = base
    return base


def _executable_path():
    try:
        path = gdb.current_progspace().filename
    except gdb.error:
        path = None
    return _clean_path(path)


def _current_pc():
    frame = gdb.newest_frame()
    if frame is not None:
        try:
            return int(frame.pc())
        except gdb.error:
            pass
    return int(gdb.parse_and_eval("$pc"))


def _module_of(pc, exe):
    """Return the path of the shared library containing *pc*, else None."""
    try:
        name = gdb.solib_name(pc)
    except Exception:
        name = None
    if name:
        return _clean_path(name)
    return None


def _in_main_image(pc, base, info):
    """判断 PC 是否落在主程序 [min_vaddr, max_end) 范围内."""
    if base is None or info is None:
        return False
    lo, hi = info["min_vaddr"], info["max_end"]
    if lo is None or hi is None:
        return False
    if info["type"] == _ET_EXEC:
        return lo <= pc < hi
    off = pc - base
    return lo <= off < hi


def _stop_reason(event):
    if isinstance(event, gdb.BreakpointEvent):
        return "breakpoint"
    if isinstance(event, gdb.SignalEvent):
        return "signal"
    return "step"


def _thread_id():
    try:
        th = gdb.selected_thread()
        return th.num if th is not None else None
    except gdb.error:
        return None


# --------------------------------------------------------------------------
# TCP 服务
# --------------------------------------------------------------------------

class SyncServer(object):
    def __init__(self):
        self.port = DEFAULT_PORT
        self.follow = True
        self.running = False
        self.sent = 0
        self.seq = 0
        self._sock = None
        self._threads = []
        self._client = None
        self._client_addr = None
        self._client_lock = threading.Lock()
        self._q = queue.Queue(maxsize=1)
        self._q_lock = threading.Lock()
        self._stop = threading.Event()
        self._last_pos = None
        self._hello_cache = None
        self._gdb_version = None
        self._started_at = None

    # -- lifecycle ---------------------------------------------------------
    def start(self, port):
        if self.running:
            self.stop()
        self.port = int(port)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.port))
        sock.listen(4)
        sock.settimeout(0.5)
        self._sock = sock
        self._stop.clear()
        self.running = True
        self._started_at = time.time()
        self._gdb_version = gdb.VERSION
        try:
            self._hello_cache = self._hello()
        except Exception:
            self._hello_cache = None

        t = threading.Thread(target=self._accept_loop, name="ida-sync-accept")
        t.daemon = True
        t.start()
        self._threads.append(t)
        t = threading.Thread(target=self._send_loop, name="ida-sync-send")
        t.daemon = True
        t.start()
        self._threads.append(t)

    def stop(self):
        self._stop.set()
        self.running = False
        with self._client_lock:
            self._drop_client_locked()
        try:
            if self._sock is not None:
                self._sock.close()
        except OSError:
            pass
        self._sock = None
        for t in self._threads:
            t.join(timeout=1.0)
        self._threads = []

    # -- client management -------------------------------------------------
    def _client_count(self):
        with self._client_lock:
            return 1 if self._client is not None else 0

    def _drop_client_locked(self):
        if self._client is not None:
            try:
                self._client.close()
            except OSError:
                pass
            self._client = None
            self._client_addr = None

    def _send_to_client(self, payload):
        line = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._client_lock:
            client = self._client
            if client is None:
                return False
            try:
                client.sendall(line)
            except OSError:
                self._drop_client_locked()
                return False
        self.sent += 1
        return True

    def _hello(self):
        hello = {
            "type": "hello",
            "proto": PROTO_VERSION,
            "role": "gdb",
            "gdb_version": self._gdb_version,
            "port": self.port,
            "time": time.time(),
        }
        try:
            pid = gdb.selected_inferior().pid
            hello["pid"] = pid
        except gdb.error:
            pass
        exe = _executable_path()
        if exe:
            hello["exe"] = exe
            base = _find_base(exe)
            if base:
                hello["exe_base"] = base
        return hello

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.settimeout(None)
            with self._client_lock:
                self._drop_client_locked()
                self._client = client
                self._client_addr = addr
            _post_note("IDA 已连接: %s:%s" % addr)
            # hello/last_pos 都在主线程构造好,这里只发送,避免跨线程调用 GDB API
            if self._hello_cache is not None:
                self._send_to_client(self._hello_cache)
            if self._last_pos is not None:
                self._send_to_client(self._last_pos)

    def _send_loop(self):
        while not self._stop.is_set():
            try:
                payload = self._q.get(timeout=0.2)
            except queue.Empty:
                continue
            self._send_to_client(payload)

    # -- positions ---------------------------------------------------------
    def push(self, pos):
        self._last_pos = pos
        with self._q_lock:
            try:
                if self._q.full():
                    self._q.get_nowait()
            except queue.Empty:
                pass
            try:
                self._q.put_nowait(pos)
            except queue.Full:
                pass

    def build_position(self, reason="manual"):
        try:
            pc = _current_pc()
        except gdb.error:
            return None
        exe = _executable_path()
        if not exe:
            return None
        base = _find_base(exe)
        info = _elf_info(exe)
        module = _module_of(pc, exe)
        # gdb 有时拿不到 so 名,甚至会把 loader 地址报成主程序;
        # 两种情况都用主程序范围再核验一次,避免把 0x3ffe... 发给 IDA.
        if module is None or module == exe:
            module = exe if _in_main_image(pc, base, info) else ""
        if module == exe:
            module_base = base
        elif module:
            module_base = _find_base(module)
        else:
            module_base = None
        self.seq += 1
        try:
            pid = gdb.selected_inferior().pid
        except gdb.error:
            pid = None
        self._hello_cache = {
            "type": "hello",
            "proto": PROTO_VERSION,
            "role": "gdb",
            "gdb_version": self._gdb_version,
            "port": self.port,
            "pid": pid,
            "exe": exe,
            "exe_base": base,
            "time": time.time(),
        }
        pos = {
            "type": "pos",
            "seq": self.seq,
            "pc": pc,
            "base": base,
            "offset": (pc - base) if base is not None else None,
            "module": module,
            "module_base": module_base,
            "module_offset": (pc - module_base) if module_base is not None else None,
            "exe": exe,
            "pid": pid,
            "tid": _thread_id(),
            "reason": reason,
            "time": time.time(),
        }
        return pos

    def send_position(self, reason="manual"):
        pos = self.build_position(reason)
        if pos is None:
            return None
        self.push(pos)
        return pos

    def last_pos(self):
        return self._last_pos

    def client_addr(self):
        with self._client_lock:
            return self._client_addr


SERVER = SyncServer()


# --------------------------------------------------------------------------
# GDB hook
# --------------------------------------------------------------------------

def _on_stop(event):
    if not SERVER.running or not SERVER.follow:
        return
    try:
        pos = SERVER.build_position(_stop_reason(event))
    except Exception as exc:  # never break the debugger because of us
        _emit("构造位置失败: %s" % exc)
        return
    if pos is not None:
        SERVER.push(pos)


def _on_exit(event):
    if SERVER.running:
        _emit("被调试进程已退出")


def _on_new_objfile(event):
    _BASE_CACHE.clear()


def _install_hooks():
    gdb.events.stop.connect(_on_stop)
    gdb.events.exited.connect(_on_exit)
    gdb.events.new_objfile.connect(_on_new_objfile)


_HOOKS_INSTALLED = True
_install_hooks()


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def _local_ips():
    ips = set()
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            ips.add(ip)
    except OSError:
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    return sorted(ip for ip in ips if not ip.startswith("127."))


class IdasynCommand(gdb.Command):
    """GDB -> IDA 位置同步.用法: ida-sync start|stop|once|status|follow|port"""

    def __init__(self):
        completer = getattr(gdb, "COMPLETE_NONE", None)
        if completer is None:
            super(IdasynCommand, self).__init__("ida-sync", gdb.COMMAND_USER)
        else:
            super(IdasynCommand, self).__init__(
                "ida-sync", gdb.COMMAND_USER, completer)

    def invoke(self, arg, from_tty):
        # GDB 默认在空行时重复上一条命令;不关掉的话,连接后按回车会
        # 反复执行 ida-sync start(重启服务,踢掉 IDA).
        try:
            self.dont_repeat()
        except Exception:
            pass
        argv = arg.split()
        action = argv[0] if argv else "status"
        if action == "start":
            if len(argv) > 1:
                port = int(argv[1])
            elif SERVER.running:
                # 不带参数时沿用当前端口,避免'再敲一次 start'把服务迁回默认端口
                port = SERVER.port
            else:
                port = DEFAULT_PORT
            if SERVER.running and SERVER.port == port:
                addr = SERVER.client_addr()
                if addr:
                    _emit("服务已在运行: 0.0.0.0:%d,客户端 %s:%s"
                          % (port, addr[0], addr[1]))
                else:
                    _emit("服务已在运行: 0.0.0.0:%d,等待 IDA 连接" % port)
                return
            try:
                SERVER.start(port)
            except OSError as exc:
                _emit("无法监听 0.0.0.0:%d: %s" % (port, exc))
                return
            _emit("已监听 0.0.0.0:%d(follow=%s)"
                  % (port, "on" if SERVER.follow else "off"))
            ips = _local_ips()
            if ips:
                _emit("在 IDA 插件里连接: %s" % ", ".join(
                    "%s:%d" % (ip, port) for ip in ips))
            _emit("提示: 先在 GDB 里 run 起来,插件连上后会立刻收到当前位置")
        elif action == "stop":
            SERVER.stop()
            _emit("已停止")
        elif action == "wait":
            if not SERVER.running:
                _emit("服务未启动,先执行 ida-sync start")
                return
            timeout = float(argv[1]) if len(argv) > 1 else 60.0
            _emit("等待 IDA 插件连接(最多 %g 秒,Ctrl+C 可放弃)..." % timeout)
            deadline = time.time() + timeout
            try:
                while time.time() < deadline:
                    if SERVER._client_count():
                        addr = SERVER.client_addr()
                        _emit("IDA 已连接: %s:%s,继续调试"
                              % (addr if addr else ("?", "?")))
                        return
                    time.sleep(0.05)
            except KeyboardInterrupt:
                _emit("已取消等待")
                return
            _emit("等待超时.检查: Windows 插件是否 Connect,"
                  "IP/端口是否对应,VM 防火墙是否放行")
        elif action == "once":
            if not SERVER.running:
                _emit("服务未启动,先执行 ida-sync start")
                return
            pos = SERVER.send_position("manual")
            if pos is None:
                _emit("当前没有可发送的位置(程序还没运行?)")
            else:
                _emit("已发送 PC=%#x offset=%s reason=manual"
                      % (pos["pc"], hex(pos["offset"]) if pos["offset"] is not None else "?"))
        elif action == "follow":
            value = argv[1].lower() if len(argv) > 1 else ""
            if value in ("on", "1", "true", "yes"):
                SERVER.follow = True
            elif value in ("off", "0", "false", "no"):
                SERVER.follow = False
            else:
                _emit("用法: ida-sync follow on|off")
                return
            _emit("自动推送: %s" % ("on" if SERVER.follow else "off"))
        elif action == "port":
            if len(argv) < 2:
                _emit("用法: ida-sync port <port>")
                return
            SERVER.port = int(argv[1])
            _emit("端口设置为 %d(重启服务后生效)" % SERVER.port)
        elif action in ("status", ""):
            addr = SERVER.client_addr()
            _emit("running=%s port=%d follow=%s clients=%d sent=%d"
                  % (SERVER.running, SERVER.port, SERVER.follow,
                     SERVER._client_count(), SERVER.sent))
            if addr:
                _emit("客户端: %s:%s" % addr)
            pos = SERVER.last_pos()
            if pos:
                _emit("最近位置: pc=%#x reason=%s seq=%d"
                      % (pos["pc"], pos["reason"], pos["seq"]))
        elif action in ("help", "?"):
            _emit("用法: ida-sync start [port] | stop | wait [秒] | once | "
                  "status | follow on|off | port <n>")
        else:
            _emit("未知子命令 %r,用 ida-sync help 查看" % action)


IdasynCommand()
_emit("ida_sync.py 已加载:ida-sync start [port]")
```

<div class="blank-gap" style="height:4.00em"></div>

#### 1.文件头,导入与常量

这一段声明脚本用途,协议版本,默认端口和全局输出锁, gdb 模块只能在 GDB 内导入,queue 做了 Python 2 的 Queue 兼容,struct 用于解析 ELF,threading 用于网络线程.

```python
#!/usr/bin/env python3

# -*- coding: utf-8 -*-

"""ida_sync.py — GDB 侧位置广播服务(配合 IDA 插件 ida_sync_plugin.py).

在 GDB(pwndbg / 原生 GDB 均可)中 source 本文件后:

    (gdb) ida-sync start            # 监听 0.0.0.0:23947
    (gdb) ida-sync status
    (gdb) ida-sync once             # 手动补发一次当前位置
    (gdb) ida-sync follow off       # 暂停自动推送
    (gdb) ida-sync stop

GDB 每次停下(断点/单步/信号)都会把 PC 及其相对主程序基址的偏移,通过
换行分隔的 JSON 推送给已连接的 IDA 插件.偏移而非绝对地址是关键:PIE
程序在 GDB 里加载到 0x5555_5555_4000,而 IDA 静态库通常以 0 或 0x400000
为 imagebase,插件用 imagebase + offset 重新落位

注意:IDA 与 GDB 不能同时 attach 同一个 gdbserver(只有单客户端);
本工具只做GDB 调试,IDA 跟随显示,IDA 插件不需要进入调试模式
"""

import json
import os
import re
import socket
import struct
import sys
import threading
import time

try:
    import queue
except ImportError:  # GDB 自带 Python 2 时
    import Queue as queue

import gdb

PROTO_VERSION = 1
DEFAULT_PORT = 23947

_WRITE_LOCK = threading.Lock()


```

<div class="blank-gap" style="height:4.00em"></div>

#### 2.输出与提示符辅助函数

_as_text 处理 GDB 内嵌 Python 2 的 unicode 输出, _emit 在锁内写 GDB 标准输出, _refresh_prompt 只在真实终端调用readline.redisplay,避免 batch 模式段错误, _post_note 把连接通知投递到 GDB 主线程,打印后重绘提示符;非交互模式直接打印,避免 post_event 回调在 GDB 退出阶段执行

```python
def _as_text(value):
    """GDB 7.x 可能使用 Python 2:把 unicode 输出转成字节串."""
    if sys.version_info[0] == 2 and not isinstance(value, str):
        try:
            return value.encode("utf-8")
        except Exception:
            return value
    return value


def _emit(text):
    """Print to GDB's stdout, thread-safe enough for our use."""
    with _WRITE_LOCK:
        gdb.write(_as_text("[ida-sync] %s\n" % text))
        try:
            gdb.flush()
        except Exception:
            pass


def _refresh_prompt():
    """异步输出后让 GDB 重新显示提示符(readline redisplay).

    只在实际终端里这么做:`idat/gdb -batch` 等非 tty 场景没有初始化
    readline,调用 redisplay 会直接段错误.
    """
    try:
        import os
        if not os.isatty(0) or not os.isatty(1):
            return
        import readline
        readline.redisplay()
    except Exception:
        pass


def _post_note(text):
    """从后台线程安全地打印一条通知,并补出新的 GDB 提示符.

    GDB 在提示符处收到异步输出时不会自动重绘 `pwndbg> `;把输出投递到
    GDB 事件循环,在回调里 redisplay,才能立刻出现下一行提示符.
    """
    def _do():
        _emit(text)
        _refresh_prompt()
    
    # 非交互(gdb -batch / 重定向)没有 readline 事件循环:直接打印.
    # 若把回调 post 进去,GDB 退出时可能才执行,会段错误.
    try:
        import os
        interactive = os.isatty(0) and os.isatty(1)
    except Exception:
        interactive = False
    if not interactive:
        _emit(text)
        return
    try:
        gdb.post_event(_do)
    except Exception:
        _emit(text)


```

<div class="blank-gap" style="height:4.00em"></div>

#### 3.地址映射解析

_MAPS_RE 匹配 info proc mappings 的行, _clean_path 去掉 target: 前缀并 realpath, _read_proc_maps 读本地 /proc/<pid>/maps

_gdb_proc_mappings 优先用 GDB 命令,并兼容输出中多一列 Perms 的版本

```py
# --------------------------------------------------------------------------

# 地址解析

# --------------------------------------------------------------------------

_MAPS_RE = re.compile(
    r"^\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+"
    r"(0x[0-9a-fA-F]+)\s+(.*)$"
)


def _clean_path(path):
    """去掉 gdb remote target 的 "target:" 前缀,返回本机可读的绝对路径."""
    if not path:
        return None
    for prefix in ("target:", "remote:"):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    return os.path.realpath(os.path.expanduser(path))


def _read_proc_maps(pid):
    rows = []
    try:
        with open("/proc/%d/maps" % pid, "r") as fp:
            for line in fp:
                parts = line.rstrip("\n").split(None, 5)
                if len(parts) < 6:
                    continue
                rng, _perms, off, _dev, _ino, path = parts
                start, _, end = rng.partition("-")
                try:
                    rows.append((int(start, 16), int(off, 16), end, path))
                except ValueError:
                    continue
    except (OSError, IOError):
        return []
    return rows



def _gdb_proc_mappings():
    try:
        out = gdb.execute("info proc mappings", to_string=True)
    except gdb.error:
        return []
    rows = []
    for line in out.splitlines():
        m = _MAPS_RE.match(line)
        if not m:
            continue
        start = int(m.group(1), 16)
        offset = int(m.group(4), 16)
        path = m.group(5).strip()

        # 某些 GDB 版本在 Offset 与 objfile 之间还有 Perms 列

         if re.match(r"^[rwxps-]{3,4}\s", path):
             path = path.split(None, 1)[1].strip()
         if path:
             rows.append((start, offset, path))
     return rows
```

<div class="blank-gap" style="height:4.00em"></div>

#### 4.ELF 信息解析

定义 ET_EXEC, ET_DYN, PT_LOAD, _elf_info 按 ELF32/ELF64,大小端解析头与程序头,返回 e_type, e_entry, 首个 PT_LOAD 的 vaddr 和所有 PT_LOAD 的最大结束地址,不依赖 readelf,因此可用于跨架构远程目标

```py
_ET_EXEC = 2
_ET_DYN = 3
_PT_LOAD = 1


def _elf_info(path):
    """解析 ELF 头/程序头,返回 e_type,e_entry,首个 PT_LOAD 的 vaddr.

不依赖外部 readelf,也不依赖目标架构:MIPS/ARM/AArch64/x86 都适用.
同时兼容 Python 2/3(GDB 7.x 常见).
"""
try:
    fp = open(path, "rb")
except (OSError, IOError):
    return None
try:
    hdr = fp.read(64)
    if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
        return None
    elf_class = hdr[4]
    endian = "<" if hdr[5] == 1 else ">"
    if elf_class == 2:  # ELF64
        (e_type, _machine, _version, e_entry, e_phoff, _shoff,
         _flags, _ehsize, e_phentsize, e_phnum) = struct.unpack(
            endian + "HHIQQQIHHH", hdr[16:58])
        ph_fmt, ph_min = endian + "IIQQQQQQ", 56
    elif elf_class == 1:  # ELF32
        (e_type, _machine, _version, e_entry, e_phoff, _shoff,
         _flags, _ehsize, e_phentsize, e_phnum) = struct.unpack(
            endian + "HHIIIIIHHH", hdr[16:46])
        ph_fmt, ph_min = endian + "IIIIIIII", 32
    else:
        return None

     min_vaddr = None
     max_end = None
     if e_phoff and e_phentsize >= ph_min and 0 < e_phnum <= 4096:
         fp.seek(e_phoff)
         table = fp.read(e_phentsize * e_phnum)
         for idx in range(e_phnum):
             chunk = table[idx * e_phentsize:(idx + 1) * e_phentsize]
             if len(chunk) < ph_min:
                 continue
             fields = struct.unpack(ph_fmt, chunk[:ph_min])
             if fields[0] != _PT_LOAD:
                 continue
             if elf_class == 2:
                 vaddr, memsz = fields[3], fields[6]
             else:
                 vaddr, memsz = fields[2], fields[5]
             if min_vaddr is None or vaddr < min_vaddr:
                 min_vaddr = vaddr
             end = vaddr + memsz
             if max_end is None or end > max_end:
                 max_end = end
     return {"type": e_type, "entry": e_entry,
             "min_vaddr": min_vaddr, "max_end": max_end}
except (OSError, IOError, struct.error):
     return None
finally:
     try:
         fp.close()
     except Exception:
         pass
```

<div class="blank-gap" style="height:4.00em"></div>

#### 5.基址计算与缓存

_auxv_entry 从 info auxv 取 AT_ENTRY, _is_remote_target 兼容新旧 GDB 判断远程, _find_base 先查映射,再按需读 /proc,最后按 ELF 类型兜底: ET_EXEC 用 min_vaddr,ET_DYN 用 AT_ENTRY - e_entry; 结果按 (pid, 路径) 缓存,避免每次 stop 重复解析

```py
def _auxv_entry():
    """通过 info auxv 取 AT_ENTRY(运行时入口),remote target 也可用."""
    try:
        out = gdb.execute("info auxv", to_string=True)
    except gdb.error:
        return None
    for line in out.splitlines():
        if "AT_ENTRY" not in line:
            continue
        m = re.search(r"(0x[0-9a-fA-F]+)\s*$", line.strip())
        if m:
            return int(m.group(1), 16)
    return None


def _is_remote_target():
    """老版本 GDB 没有 Inferior.connection,用 target: 文件名前缀兜底."""
    try:
        conn = getattr(gdb.selected_inferior(), "connection", None)
        if conn is not None:
            return getattr(conn, "type", "native") != "native"
    except (gdb.error, AttributeError):
        pass
    try:
        name = gdb.current_progspace().filename or ""
        if name.startswith("target:") or name.startswith("remote:"):
            return True
    except (gdb.error, AttributeError):
        pass
    return False


_BASE_CACHE = {}


def _find_base(path):
    """返回 *path* 的加载基址:优先 /proc,其次 AT_ENTRY - e_entry."""
    if not path:
        return None
    want = _clean_path(path)
    if not want:
        return None
    try:
        pid = gdb.selected_inferior().pid
    except gdb.error:
        pid = 0
    key = (pid, want)
    if key in _BASE_CACHE:
        return _BASE_CACHE[key]

    candidates = []
    for start, offset, rowpath in _gdb_proc_mappings():
        clean = rowpath.replace(" (deleted)", "")
        if not clean.startswith("/"):
            continue
        if _clean_path(clean) == want:
            candidates.append(start - offset)
    remote = _is_remote_target()
    if not candidates and not remote and pid:
        for start, offset, _end, rowpath in _read_proc_maps(pid):
            clean = rowpath.replace(" (deleted)", "")
            if not clean.startswith("/"):
                continue
            if _clean_path(clean) == want:
                candidates.append(start - offset)
    if not candidates:
        # remote(qemu-user / gdbserver)通常没有 info proc mappings:
        #   ET_EXEC(固件里最常见):基址就是首个 PT_LOAD 的 vaddr,如 0x400000
        #   ET_DYN(PIE):基址 = AT_ENTRY - e_entry
        info = _elf_info(want)
        if info is not None:
            if info["type"] == _ET_EXEC and info["min_vaddr"] is not None:
                candidates.append(info["min_vaddr"])
            elif info["type"] == _ET_DYN and info["entry"]:
                runtime = _auxv_entry()
                if runtime and runtime > info["entry"]:
                    bias = runtime - info["entry"]
                    if bias % 0x1000 == 0:
                        candidates.append(bias)

    base = min(candidates) if candidates else None
    _BASE_CACHE[key] = base
    return base
```

<div class="blank-gap" style="height:4.00em"></div>

#### 6.PC,模块与线程辅助

_executable_path 取主程序路径, _current_pc 优先用当前帧寄存器, _module_of 用 gdb.solib_name 判断共享库, _in_main_image 用主程序地址范围校验 PC,避免把 loader 或 libc 当成主程序, _stop_reason 区分断点,信号,单步, _thread_id 取当前线程号

```py
def _executable_path():
    try:
        path = gdb.current_progspace().filename
    except gdb.error:
        path = None
    return _clean_path(path)


def _current_pc():
    frame = gdb.newest_frame()
    if frame is not None:
        try:
            return int(frame.pc())
        except gdb.error:
            pass
    return int(gdb.parse_and_eval("$pc"))


def _module_of(pc, exe):
    """Return the path of the shared library containing *pc*, else None."""
    try:
        name = gdb.solib_name(pc)
    except Exception:
        name = None
    if name:
        return _clean_path(name)
    return None


def _in_main_image(pc, base, info):
    """判断 PC 是否落在主程序 [min_vaddr, max_end) 范围内."""
    if base is None or info is None:
        return False
    lo, hi = info["min_vaddr"], info["max_end"]
    if lo is None or hi is None:
        return False
    if info["type"] == _ET_EXEC:
        return lo <= pc < hi
    off = pc - base
    return lo <= off < hi


def _stop_reason(event):
    if isinstance(event, gdb.BreakpointEvent):
        return "breakpoint"
    if isinstance(event, gdb.SignalEvent):
        return "signal"
    return "step"


def _thread_id():
    try:
        th = gdb.selected_thread()
        return th.num if th is not None else None
    except gdb.error:
        return None
```

<div class="blank-gap" style="height:4.00em"></div>

#### 7.SyncServer 初始化与生命周期

SyncServer 保存端口,是否自动推送,运行状态,客户端,发送队列和缓存, start 绑定 0.0.0.0,启动 accept 线程和 sender 线程; stop 关闭 socket,断开客户端并等待线程, _client_count, _drop_client_locked, _send_to_client 负责客户端的替换和发送

```py
# --------------------------------------------------------------------------
# TCP 服务
# --------------------------------------------------------------------------

class SyncServer(object):
    def __init__(self):
        self.port = DEFAULT_PORT
        self.follow = True
        self.running = False
        self.sent = 0
        self.seq = 0
        self._sock = None
        self._threads = []
        self._client = None
        self._client_addr = None
        self._client_lock = threading.Lock()
        self._q = queue.Queue(maxsize=1)
        self._q_lock = threading.Lock()
        self._stop = threading.Event()
        self._last_pos = None
        self._hello_cache = None
        self._gdb_version = None
        self._started_at = None

    # -- lifecycle ---------------------------------------------------------
    def start(self, port):
        if self.running:
            self.stop()
        self.port = int(port)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.port))
        sock.listen(4)
        sock.settimeout(0.5)
        self._sock = sock
        self._stop.clear()
        self.running = True
        self._started_at = time.time()
        self._gdb_version = gdb.VERSION
        try:
            self._hello_cache = self._hello()
        except Exception:
            self._hello_cache = None

        t = threading.Thread(target=self._accept_loop, name="ida-sync-accept")
        t.daemon = True
        t.start()
        self._threads.append(t)
        t = threading.Thread(target=self._send_loop, name="ida-sync-send")
        t.daemon = True
        t.start()
        self._threads.append(t)

    def stop(self):
        self._stop.set()
        self.running = False
        with self._client_lock:
            self._drop_client_locked()
        try:
            if self._sock is not None:
                self._sock.close()
        except OSError:
            pass
        self._sock = None
        for t in self._threads:
            t.join(timeout=1.0)
        self._threads = []

    # -- client management -------------------------------------------------
    def _client_count(self):
        with self._client_lock:
            return 1 if self._client is not None else 0

    def _drop_client_locked(self):
        if self._client is not None:
            try:
                self._client.close()
            except OSError:
                pass
            self._client = None
            self._client_addr = None

    def _send_to_client(self, payload):
        line = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._client_lock:
            client = self._client
            if client is None:
                return False
            try:
                client.sendall(line)
            except OSError:
                self._drop_client_locked()
                return False
        self.sent += 1
        return True
```

<div class="blank-gap" style="height:4.00em"></div>

#### 8.hello,accept 与发送循环

_hello 组装握手消息,包含协议版本,GDB 版本,pid,exe 和 exe_base. accept 线程接受连接,替换旧客户端,发送缓存的 hello 和最近位置, sender 线程从最多一条的队列取位置发送,网络故障时丢弃客户端

```py
    def _hello(self):
        hello = {
            "type": "hello",
            "proto": PROTO_VERSION,
            "role": "gdb",
            "gdb_version": self._gdb_version,
            "port": self.port,
            "time": time.time(),
        }
        try:
            pid = gdb.selected_inferior().pid
            hello["pid"] = pid
        except gdb.error:
            pass
        exe = _executable_path()
        if exe:
            hello["exe"] = exe
            base = _find_base(exe)
            if base:
                hello["exe_base"] = base
        return hello

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.settimeout(None)
            with self._client_lock:
                self._drop_client_locked()
                self._client = client
                self._client_addr = addr
            _post_note("IDA 已连接: %s:%s" % addr)
            # hello/last_pos 都在主线程构造好,这里只发送,避免跨线程调用 GDB API
            if self._hello_cache is not None:
                self._send_to_client(self._hello_cache)
            if self._last_pos is not None:
                self._send_to_client(self._last_pos)

    def _send_loop(self):
        while not self._stop.is_set():
            try:
                payload = self._q.get(timeout=0.2)
            except queue.Empty:
                continue
            self._send_to_client(payload)

    # -- positions ---------------------------------------------------------
    def push(self, pos):
        self._last_pos = pos
        with self._q_lock:
            try:
                if self._q.full():
                    self._q.get_nowait()
            except queue.Empty:
                pass
            try:
                self._q.put_nowait(pos)
            except queue.Full:
                pass
```

<div class="blank-gap" style="height:4.00em"></div>

#### 9.位置构造

build_position 是核心: 取 PC 和主程序路径,算基址和 ELF 范围,判断模块; 如果 GDB 误报主程序,再用主程序范围复核; 生成 pc, base, offset, module, module_base, pid, tid, reason, seq 等字段, send_position 手动构造并 push, last_pos 和 client_addr 供状态查询

```py
    def build_position(self, reason="manual"):
        try:
            pc = _current_pc()
        except gdb.error:
            return None
        exe = _executable_path()
        if not exe:
            return None
        base = _find_base(exe)
        info = _elf_info(exe)
        module = _module_of(pc, exe)
        # gdb 有时拿不到 so 名,甚至会把 loader 地址报成主程序;
        # 两种情况都用主程序范围再核验一次,避免把 0x3ffe... 发给 IDA.
        if module is None or module == exe:
            module = exe if _in_main_image(pc, base, info) else ""
        if module == exe:
            module_base = base
        elif module:
            module_base = _find_base(module)
        else:
            module_base = None
        self.seq += 1
        try:
            pid = gdb.selected_inferior().pid
        except gdb.error:
            pid = None
        self._hello_cache = {
            "type": "hello",
            "proto": PROTO_VERSION,
            "role": "gdb",
            "gdb_version": self._gdb_version,
            "port": self.port,
            "pid": pid,
            "exe": exe,
            "exe_base": base,
            "time": time.time(),
        }
        pos = {
            "type": "pos",
            "seq": self.seq,
            "pc": pc,
            "base": base,
            "offset": (pc - base) if base is not None else None,
            "module": module,
            "module_base": module_base,
            "module_offset": (pc - module_base) if module_base is not None else None,
            "exe": exe,
            "pid": pid,
            "tid": _thread_id(),
            "reason": reason,
            "time": time.time(),
        }
        return pos

    def send_position(self, reason="manual"):
        pos = self.build_position(reason)
        if pos is None:
            return None
        self.push(pos)
        return pos

    def last_pos(self):
        return self._last_pos

    def client_addr(self):
        with self._client_lock:
            return self._client_addr
```

<div class="blank-gap" style="height:4.00em"></div>

#### 10.全局实例与 GDB 事件钩子

创建全局 SERVER, _on_stop 只在服务运行且 follow 打开时构造位置,异常只打印不打断调试, _on_exit 提示被调试进程退出, _on_new_objfile 清空基址缓存, _install_hooks 注册事件,脚本加载时立即执行一次

```py
SERVER = SyncServer()


# --------------------------------------------------------------------------
# GDB hook
# --------------------------------------------------------------------------

def _on_stop(event):
    if not SERVER.running or not SERVER.follow:
        return
    try:
        pos = SERVER.build_position(_stop_reason(event))
    except Exception as exc:  # never break the debugger because of us
        _emit("构造位置失败: %s" % exc)
        return
    if pos is not None:
        SERVER.push(pos)


def _on_exit(event):
    if SERVER.running:
        _emit("被调试进程已退出")


def _on_new_objfile(event):
    _BASE_CACHE.clear()


def _install_hooks():
    gdb.events.stop.connect(_on_stop)
    gdb.events.exited.connect(_on_exit)
    gdb.events.new_objfile.connect(_on_new_objfile)


_HOOKS_INSTALLED = True
_install_hooks()
```

<div class="blank-gap" style="height:4.00em"></div>

#### 11.命令与本地 IP

_local_ips 用主机名和 UDP connect 枚举本机非回环地址, IdasynCommand 注册 ida-sync,invoke 先调用 dont_repeat,再分发 start/stop/wait/once/status/follow/port/help, start 做幂等处理并打印可连接地址; wait 阻塞等待 IDA; once 手动补发; status 输出服务状态;follow 控制自动推送,最后实例化命令并打印加载提示

```py
# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def _local_ips():
    ips = set()
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            ips.add(ip)
    except OSError:
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    return sorted(ip for ip in ips if not ip.startswith("127."))


class IdasynCommand(gdb.Command):
    """GDB -> IDA 位置同步.用法: ida-sync start|stop|once|status|follow|port"""

    def __init__(self):
        completer = getattr(gdb, "COMPLETE_NONE", None)
        if completer is None:
            super(IdasynCommand, self).__init__("ida-sync", gdb.COMMAND_USER)
        else:
            super(IdasynCommand, self).__init__(
                "ida-sync", gdb.COMMAND_USER, completer)

    def invoke(self, arg, from_tty):
        # GDB 默认在空行时重复上一条命令;不关掉的话,连接后按回车会
        # 反复执行 ida-sync start(重启服务,踢掉 IDA).
        try:
            self.dont_repeat()
        except Exception:
            pass
        argv = arg.split()
        action = argv[0] if argv else "status"
        if action == "start":
            if len(argv) > 1:
                port = int(argv[1])
            elif SERVER.running:
                # 不带参数时沿用当前端口,避免'再敲一次 start'把服务迁回默认端口
                port = SERVER.port
            else:
                port = DEFAULT_PORT
            if SERVER.running and SERVER.port == port:
                addr = SERVER.client_addr()
                if addr:
                    _emit("服务已在运行: 0.0.0.0:%d,客户端 %s:%s"
                          % (port, addr[0], addr[1]))
                else:
                    _emit("服务已在运行: 0.0.0.0:%d,等待 IDA 连接" % port)
                return
            try:
                SERVER.start(port)
            except OSError as exc:
                _emit("无法监听 0.0.0.0:%d: %s" % (port, exc))
                return
            _emit("已监听 0.0.0.0:%d(follow=%s)"
                  % (port, "on" if SERVER.follow else "off"))
            ips = _local_ips()
            if ips:
                _emit("在 IDA 插件里连接: %s" % ", ".join(
                    "%s:%d" % (ip, port) for ip in ips))
            _emit("提示: 先在 GDB 里 run 起来,插件连上后会立刻收到当前位置")
        elif action == "stop":
            SERVER.stop()
            _emit("已停止")
        elif action == "wait":
            if not SERVER.running:
                _emit("服务未启动,先执行 ida-sync start")
                return
            timeout = float(argv[1]) if len(argv) > 1 else 60.0
            _emit("等待 IDA 插件连接(最多 %g 秒,Ctrl+C 可放弃)..." % timeout)
            deadline = time.time() + timeout
            try:
                while time.time() < deadline:
                    if SERVER._client_count():
                        addr = SERVER.client_addr()
                        _emit("IDA 已连接: %s:%s,继续调试"
                              % (addr if addr else ("?", "?")))
                        return
                    time.sleep(0.05)
            except KeyboardInterrupt:
                _emit("已取消等待")
                return
            _emit("等待超时.检查: Windows 插件是否 Connect,"
                  "IP/端口是否对应,VM 防火墙是否放行")
        elif action == "once":
            if not SERVER.running:
                _emit("服务未启动,先执行 ida-sync start")
                return
            pos = SERVER.send_position("manual")
            if pos is None:
                _emit("当前没有可发送的位置(程序还没运行?)")
            else:
                _emit("已发送 PC=%#x offset=%s reason=manual"
                      % (pos["pc"], hex(pos["offset"]) if pos["offset"] is not None else "?"))
        elif action == "follow":
            value = argv[1].lower() if len(argv) > 1 else ""
            if value in ("on", "1", "true", "yes"):
                SERVER.follow = True
            elif value in ("off", "0", "false", "no"):
                SERVER.follow = False
            else:
                _emit("用法: ida-sync follow on|off")
                return
            _emit("自动推送: %s" % ("on" if SERVER.follow else "off"))
        elif action == "port":
            if len(argv) < 2:
                _emit("用法: ida-sync port <port>")
                return
            SERVER.port = int(argv[1])
            _emit("端口设置为 %d(重启服务后生效)" % SERVER.port)
        elif action in ("status", ""):
            addr = SERVER.client_addr()
            _emit("running=%s port=%d follow=%s clients=%d sent=%d"
                  % (SERVER.running, SERVER.port, SERVER.follow,
                     SERVER._client_count(), SERVER.sent))
            if addr:
                _emit("客户端: %s:%s" % addr)
            pos = SERVER.last_pos()
            if pos:
                _emit("最近位置: pc=%#x reason=%s seq=%d"
                      % (pos["pc"], pos["reason"], pos["seq"]))
        elif action in ("help", "?"):
            _emit("用法: ida-sync start [port] | stop | wait [秒] | once | "
                  "status | follow on|off | port <n>")
        else:
            _emit("未知子命令 %r,用 ida-sync help 查看" % action)


IdasynCommand()
_emit("ida_sync.py 已加载:ida-sync start [port]")
```

<div class="blank-gap" style="height:4.00em"></div>

#### 数据流总结

GDB stop -> _on_stop -> build_position -> SyncServer.push -> sender thread -> TCP JSON -> IDA, 新客户端连接时, accept 线程先发 hello, 再补发最近一条位置

<div class="blank-gap" style="height:4.00em"></div>

#### 关键设计

地址用 offset = pc - base 而不是绝对地址, 以适配 PIE 和 IDA imagebase
远程目标没有 /proc 时, 用 ELF 程序头或 AT_ENTRY 兜底
模块与主程序范围双重校验, 避免 loader/libc 地址被误同步
网络线程与 GDB API 解耦, GDB API 只在主线程或 stop 钩子中使用
连接通知通过 post_event + readline.redisplay 维持提示符
兼容旧 GDB/Python 2, 并对 start/空行重复等交互问题做了防护

<div class="blank-gap" style="height:6.00em"></div>

### ida端

ida_sync_plugin.py — IDA Pro 插件:跟随 GDB 的调试位置

运行在 Windows 宿主机上的 IDA(静态分析同一个二进制),通过 TCP 连接Ubuntu 虚拟机里 GDB 侧 ``ida_sync.py`` 起的同步服务(默认 23947 端口)插件本身不进入调试模式,只负责把 IDA 的视图跳到 GDB 当前的 PC

两种工作方式(对应插件菜单):

​	手动同步:保持 "Live follow" 关闭,GDB 里随便单步多少行,IDA 只在你从右键菜单 'IDA Sync → 手动同步' 里选择时跳到 GDB 最近的	位置

​	实时跟随:打开 "Live follow",GDB 每停一次(断点/单步),IDA 立刻jumpto;再打开 "Auto analyze" 时,会先确保该行已反汇编/已建函数,也	就是'GDB 走一行,IDA 分析一行'

安装:
	Windows: 把本文件复制到 IDA 的 user plugins 目录,例如
	`%APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\`
	重启 IDA,菜单 Edit > Plugins > IDA Sync: Connect to gdb

协议:  换行分隔 JSON

<div class="blank-gap" style="height:1.00em"></div>

```py
# -*- coding: utf-8 -*-
"""ida_sync_plugin.py — IDA Pro 插件:跟随 GDB 的调试位置.

运行在 Windows 宿主机上的 IDA(静态分析同一个二进制),通过 TCP 连接
Ubuntu 虚拟机里 GDB 侧 ``ida_sync.py`` 起的同步服务(默认 23947 端口).
插件本身**不进入调试模式**,只负责把 IDA 的视图跳到 GDB 当前的 PC.

两种工作方式(对应插件菜单):

1. 手动同步:保持 "Live follow" 关闭.GDB 里随便单步多少行,IDA 只在
   你从右键菜单 'IDA Sync → 手动同步' 里选择时跳到 GDB 最近的位置.
2. 实时跟随:打开 "Live follow".GDB 每停一次(断点/单步),IDA 立刻
   jumpto;再打开 "Auto analyze" 时,会先确保该行已反汇编/已建函数,
   也就是'GDB 走一行,IDA 分析一行'.

安装:
    Windows: 把本文件复制到 IDA 的 user plugins 目录,例如
    %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\
    重启 IDA,菜单 Edit > Plugins > IDA Sync: Connect to gdb.

协议:换行分隔 JSON(见 README.md).
"""

import json
import os
import queue
import socket
import threading
import time

import idaapi
import ida_auto
import ida_bytes
import ida_funcs
import ida_kernwin
import idc

PLUGIN_NAME = "IDA GDB Sync"
DEFAULT_PORT = 23947
RECONNECT_DELAY = 2.0
MAX_CONNECT_ATTEMPTS = 10
TIMER_MS = 100

ACT_CONNECT = "ida_sync:connect"
ACT_DISCONNECT = "ida_sync:disconnect"
ACT_SYNC_NOW = "ida_sync:sync_now"
ACT_LIVE = "ida_sync:live"
ACT_ANALYZE = "ida_sync:analyze"
ACT_SETTINGS = "ida_sync:settings"
ACT_STATUS = "ida_sync:status"

# 右键菜单专用动作(短标签,挂在 'IDA Sync/' 子菜单下)
ACT_POPUP_SYNC = "ida_sync:popup_sync"
ACT_POPUP_LIVE = "ida_sync:popup_live"
ACT_POPUP_ANALYZE = "ida_sync:popup_analyze"


# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------

def _cfg_path():
    return os.path.join(idaapi.get_user_idadir(), "ida_sync.json")


def _load_cfg():
    try:
        with open(_cfg_path(), "r", encoding="utf-8") as fp:
            data = json.load(fp)
        return {
            "host": str(data.get("host", "")),
            "port": int(data.get("port", DEFAULT_PORT)),
            "live": bool(data.get("live", False)),
            "analyze": bool(data.get("analyze", True)),
        }
    except (OSError, ValueError):
        return {"host": "", "port": DEFAULT_PORT, "live": False, "analyze": True}


def _save_cfg(state):
    data = {
        "host": state.host,
        "port": state.port,
        "live": state.live,
        "analyze": state.analyze,
    }
    try:
        with open(_cfg_path(), "w", encoding="utf-8") as fp:
            json.dump(data, fp, ensure_ascii=False, indent=2)
    except OSError as exc:
        _msg("保存配置失败: %s" % exc)


def _msg(text):
    ida_kernwin.msg("[ida-sync] %s\n" % text)


# --------------------------------------------------------------------------
# 地址/模块映射
# --------------------------------------------------------------------------

def _base_name(path):
    if not path:
        return ""
    return os.path.basename(path.replace("\\", "/")).lower()


def _stem(name):
    return os.path.splitext(name)[0]


def same_module(module_path, db_path):
    mod = _base_name(module_path)
    db = _base_name(db_path)
    if not mod or not db:
        return False
    if mod == db or _stem(mod) == _stem(db):
        return True
    # Windows 上 II 有时把原始路径记成 PC 路径;再比一次路径尾部
    return db.endswith(mod) or mod.endswith(db)


def map_pos(pos):
    """把 GDB 位置映射为 IDA 数据库中的 EA;无法映射时返回 None."""
    base = pos.get("base")
    offset = pos.get("offset")
    if base is None or offset is None:
        return None
    module = pos.get("module") or pos.get("exe") or ""
    db = idaapi.get_input_file_path()
    if not same_module(module, db):
        return None
    return idaapi.get_imagebase() + int(offset)


def ensure_analyzed(ea):
    """确保 ea 处有指令;若不属于任何函数则尝试建函数('分析一行')."""
    try:
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_code(flags):
            return
        ida_auto.auto_make_code(ea)
        ida_auto.plan_and_wait(ea, ea + 16)
        if ida_funcs.get_func(ea) is None:
            ida_funcs.add_func(ea)
    except Exception as exc:  # 分析失败不应打断同步
        _msg("分析 %#x 失败: %s" % (ea, exc))


# --------------------------------------------------------------------------
# 同步状态(网络线程只碰 socket/queue,IDA API 全部在主线程)
# --------------------------------------------------------------------------

class SyncState(object):
    def __init__(self):
        cfg = _load_cfg()
        self.host = cfg["host"]
        self.port = cfg["port"]
        self.live = cfg["live"]
        self.analyze = cfg["analyze"]
        self.want_connected = False
        self.connected = False
        self.server_info = {}
        self.last_pos = None
        self.last_ea = None
        self.rx = queue.Queue()
        self._sock = None
        self._sock_lock = threading.Lock()
        self._reader = None
        self._gen = 0
        self._warned = set()

    # -- connection management -------------------------------------------
    def connect(self, host, port):
        self.host = host
        self.port = int(port)
        _save_cfg(self)
        self.disconnect(quiet=True)
        self._gen += 1
        gen = self._gen
        self.want_connected = True
        hello = {
            "type": "hello",
            "proto": 1,
            "role": "ida",
            "ida_version": idaapi.get_kernel_version(),
            "db": idaapi.get_input_file_path(),
            "imagebase": idaapi.get_imagebase(),
        }
        self._reader = threading.Thread(
            target=self._reader_loop, args=(host, int(port), hello, gen),
            name="ida-sync-reader")
        self._reader.daemon = True
        self._reader.start()
        _msg("正在连接 %s:%d ..." % (host, port))

    def disconnect(self, quiet=False):
        self._gen += 1
        self.want_connected = False
        with self._sock_lock:
            sock = self._sock
            self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self.connected = False
        if not quiet:
            _msg("已断开")

    def _reader_loop(self, host, port, hello, gen):
        hello_line = (json.dumps(hello, ensure_ascii=False) + "\n").encode("utf-8")
        attempts = 0
        while self.want_connected and self._gen == gen:
            try:
                sock = socket.create_connection((host, port), timeout=3)
            except OSError as exc:
                attempts += 1
                if attempts >= MAX_CONNECT_ATTEMPTS:
                    self.want_connected = False
                    self.connected = False
                    self.rx.put({"type": "_status",
                                 "text": "连接 %s:%d 失败(已尝试 %d 次),停止重试. "
                                         "请检查 IP/端口/防火墙后重新 Connect"
                                         % (host, port, attempts)})
                    break
                self.rx.put({"type": "_status",
                             "text": "连接 %s:%d 失败: %s(%d/%d,%d 秒后重试)"
                                     % (host, port, exc, attempts,
                                        MAX_CONNECT_ATTEMPTS,
                                        int(RECONNECT_DELAY))})
                time.sleep(RECONNECT_DELAY)
                continue
            sock.settimeout(None)
            attempts = 0
            if not self.want_connected or self._gen != gen:
                sock.close()
                break
            with self._sock_lock:
                self._sock = sock
            self.connected = True
            self.rx.put({"type": "_status", "text": "已连接 %s:%d" % (host, port)})
            try:
                sock.sendall(hello_line)
            except OSError as exc:
                self.rx.put({"type": "_status", "text": "发送 hello 失败: %s" % exc})
            buf = b""
            while self.want_connected and self._gen == gen:
                try:
                    data = sock.recv(65536)
                except OSError:
                    break
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    self.rx.put(msg)
            with self._sock_lock:
                if self._sock is sock:
                    self._sock = None
            try:
                sock.close()
            except OSError:
                pass
            self.connected = False
            if self.want_connected and self._gen == gen:
                self.rx.put({"type": "_status", "text": "连接断开,重连中..."})
                time.sleep(RECONNECT_DELAY)

    # -- message handling (main thread) ----------------------------------
    def pump(self):
        """主线程排空接收队列;位置消息合并,只同步最新一条."""
        latest_pos = None
        for _ in range(100):
            try:
                msg = self.rx.get_nowait()
            except queue.Empty:
                break
            if msg.get("type") == "pos":
                self.last_pos = msg
                latest_pos = msg
                continue
            self._handle(msg)
        if latest_pos is not None and self.live:
            self.sync_to(latest_pos)

    def _handle(self, msg):
        mtype = msg.get("type")
        if mtype == "_status":
            _msg(msg.get("text", ""))
        elif mtype == "hello":
            self.server_info = msg
            _msg("GDB 侧已就绪: gdb=%s pid=%s exe=%s"
                 % (msg.get("gdb_version"), msg.get("pid"), msg.get("exe")))
        elif mtype == "pos":
            self.last_pos = msg
            if self.live:
                self.sync_to(msg)  # 供测试/直接投递时使用;定时器走 pump 合并
        elif mtype == "bye":
            self.server_info = {}
            _msg("GDB 侧关闭了服务")

    def sync_to(self, pos):
        ea = map_pos(pos)
        if ea is None:
            module = pos.get("module") or pos.get("exe") or "?"
            key = _base_name(module)
            if key not in self._warned:
                self._warned.add(key)
                _msg("位置在 %s,与当前 IDA 数据库不匹配,跳过"
                     % (os.path.basename(module) or module))
            return False
        try:
            if idaapi.getseg(ea) is None:
                _msg("目标 %#x 不在 IDA 数据库的段内(loader/libc?),跳过" % ea)
                return False
        except Exception:
            pass
        self.last_ea = ea
        if self.analyze:
            ensure_analyzed(ea)
        ok = ida_kernwin.jumpto(ea)
        if not ok:
            _msg("jumpto(%#x) 失败" % ea)
        return ok

    def sync_last(self):
        if self.last_pos is None:
            _msg("还没有收到 GDB 位置:确认 gdb 里已 ida-sync start 并 run")
            return
        ea = map_pos(self.last_pos)
        if ea is None:
            _msg("最近位置无法映射: %s+%s"
                 % (self.last_pos.get("module"),
                    hex(self.last_pos.get("offset") or 0)))
            return
        if self.sync_to(self.last_pos):
            _msg("已同步到 %#x (pc=%#x, %s)"
                 % (ea, int(self.last_pos.get("pc", 0)),
                    self.last_pos.get("reason")))

    def describe(self):
        info = self.server_info or {}
        addr = "%s:%d" % (self.host, self.port)
        return ("connected=%s(target=%s) live=%s analyze=%s last_pc=%s last_ea=%s"
                % (self.connected, addr, self.live, self.analyze,
                   hex(int(self.last_pos.get("pc", 0))) if self.last_pos else "-",
                   hex(self.last_ea) if self.last_ea else "-"))


STATE = SyncState()


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

class _Handler(ida_kernwin.action_handler_t):
    def __init__(self, fn):
        ida_kernwin.action_handler_t.__init__(self)
        self.fn = fn

    def activate(self, ctx):
        self.fn()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


def _ask_host_port():
    host = STATE.host
    h = ida_kernwin.ask_str(host, 0, "gdb 所在主机的 IP(Ubuntu 虚拟机)")
    if h is None:
        return None
    h = h.strip()
    if not h:
        _msg("主机地址不能为空")
        return None
    port = ida_kernwin.ask_str(str(STATE.port), 0, "同步端口(默认 %d)" % DEFAULT_PORT)
    if port is None:
        return None
    try:
        port = int(port.strip())
    except ValueError:
        _msg("端口不是数字")
        return None
    return h, port


def _ask_connect_target():
    """弹框选择默认或自定义, 返回 (host, port); 取消返回 None."""
    host = (STATE.host or "").strip()
    saved_port = int(STATE.port or DEFAULT_PORT)
    default_desc = ("%s:%d" % (host, DEFAULT_PORT)) if host else "未配置"

    choice = ida_kernwin.ask_buttons(
        "默认", "自定义", "取消", ida_kernwin.ASKBTN_YES,
        "选择连接方式\n默认: %s\n自定义: 手动输入 Host/Port" % default_desc)

    if choice == ida_kernwin.ASKBTN_CANCEL:
        return None
    if choice == ida_kernwin.ASKBTN_YES:
        if not host:
            _msg("默认地址未配置,请选择自定义")
            return None
        return host, DEFAULT_PORT

    custom_host = ida_kernwin.ask_str(host, 0, "GDB Host (自定义)")
    if custom_host is None:
        return None
    custom_host = custom_host.strip()
    if not custom_host:
        _msg("自定义主机地址不能为空")
        return None

    port_text = ida_kernwin.ask_str(str(saved_port), 0, "GDB Port (自定义)")
    if port_text is None:
        return None
    try:
        port = int(port_text.strip())
    except ValueError:
        _msg("端口不是数字")
        return None
    if not (1 <= port <= 65535):
        _msg("端口必须在 1-65535 之间")
        return None
    return custom_host, port


def _act_connect_dialog():
    if STATE.want_connected:
        _act_disconnect()
        return
    picked = _ask_connect_target()
    if not picked:
        return
    host, port = picked
    STATE.host, STATE.port = host, port
    _save_cfg(STATE)
    STATE.connect(host, port)


def _act_connect():
    if STATE.want_connected:
        _act_disconnect()
        return
    _act_connect_dialog()


def _act_disconnect():
    STATE.disconnect()


def _act_sync_now():
    STATE.sync_last()


def _apply_checks():
    for name in (ACT_LIVE, ACT_POPUP_LIVE):
        set_check(name, STATE.live)
    for name in (ACT_ANALYZE, ACT_POPUP_ANALYZE):
        set_check(name, STATE.analyze)


def _act_live():
    STATE.live = not STATE.live
    _apply_checks()
    _save_cfg(STATE)
    _msg("Live follow: %s" % ("ON" if STATE.live else "OFF"))
    if STATE.live and STATE.last_pos is not None:
        STATE.sync_to(STATE.last_pos)


def _act_analyze():
    STATE.analyze = not STATE.analyze
    _apply_checks()
    _save_cfg(STATE)
    _msg("Auto analyze: %s" % ("ON" if STATE.analyze else "OFF"))


def _act_settings():
    picked = _ask_host_port()
    if not picked:
        return
    STATE.host, STATE.port = picked
    _save_cfg(STATE)
    _msg("已保存 %s:%d,可重新 Connect" % (STATE.host, STATE.port))
    if STATE.want_connected:
        STATE.connect(STATE.host, STATE.port)


def _act_status():
    _msg(STATE.describe())


def set_check(action, value):
    """设置可勾选动作的选中态(兼容 IDA 8.x / 9.x 的不同 API)."""
    checked = bool(value)
    try:
        if hasattr(ida_kernwin, "update_action_checked"):
            ida_kernwin.update_action_checked(action, checked)
            return
        ida_kernwin.set_action_state(action, 1 if checked else 0)
    except Exception:
        try:
            ida_kernwin.set_action_state(action, 1 if checked else 0)
        except Exception:
            pass


ACTIONS = [
    (ACT_CONNECT, "IDA Sync: Connect to gdb", _act_connect, ""),
    (ACT_DISCONNECT, "IDA Sync: Disconnect", _act_disconnect, ""),
    (ACT_SYNC_NOW, "IDA Sync: Sync now", _act_sync_now, ""),
    (ACT_LIVE, "IDA Sync: Live follow", _act_live, ""),
    (ACT_ANALYZE, "IDA Sync: Auto analyze", _act_analyze, ""),
    (ACT_SETTINGS, "IDA Sync: Settings...", _act_settings, ""),
    (ACT_STATUS, "IDA Sync: Status", _act_status, ""),
]

POPUP_ACTIONS = [
    (ACT_POPUP_SYNC, "手动同步", _act_sync_now, ""),
    (ACT_POPUP_LIVE, "实时跟随", _act_live, ""),
    (ACT_POPUP_ANALYZE, "自动分析", _act_analyze, ""),
]


def register_actions():
    main_names = set(a[0] for a in ACTIONS)
    for name, label, fn, shortcut in ACTIONS + POPUP_ACTIONS:
        desc = ida_kernwin.action_desc_t(
            name, label, _Handler(fn), shortcut or None, label, -1)
        if not ida_kernwin.register_action(desc):
            _msg("注册动作失败: %s" % name)
            continue
        if name in main_names:
            ida_kernwin.attach_action_to_menu("Edit/Plugins/", name, 0)
    for name in (ACT_LIVE, ACT_ANALYZE, ACT_POPUP_LIVE, ACT_POPUP_ANALYZE):
        try:
            ida_kernwin.update_action_checkable(name, True)
        except Exception:
            pass
    _apply_checks()


def unregister_actions():
    for name, _label, _fn, _sc in ACTIONS + POPUP_ACTIONS:
        try:
            ida_kernwin.unregister_action(name)
        except Exception:
            pass


# --------------------------------------------------------------------------
# Plugin
# --------------------------------------------------------------------------

class _SyncPopupHook(ida_kernwin.UI_Hooks):
    """右键菜单:IDA Sync/ 子菜单(手动同步 / 实时跟随 / 自动分析)."""

    def finish_populating_widget_popup(self, widget, popup, ctx=None):
        try:
            wt = ida_kernwin.get_widget_type(widget)
        except Exception:
            return
        allowed = set()
        for name in ("BWN_DISASM", "BWN_PSEUDOCODE", "BWN_HEXVIEW"):
            value = getattr(ida_kernwin, name, None)
            if value is not None:
                allowed.add(value)
        if allowed and wt not in allowed:
            return
        for act in (ACT_POPUP_SYNC, ACT_POPUP_LIVE, ACT_POPUP_ANALYZE):
            try:
                ida_kernwin.attach_action_to_popup(widget, popup, act, "IDA Sync/")
            except Exception as exc:
                _msg("右键菜单挂载失败: %s" % exc)


def _timer_cb(*args):
    # IDA 9.x 以无参方式调用定时器回调(旧版本可能传 interval);
    # 写成 *args 同时兼容两种约定.
    STATE.pump()
    return TIMER_MS


class IdaSyncPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "Follow GDB debugging position (runs inside IDA, static database)"
    help = "Connect to gdb-side ida_sync.py over TCP and jump to its PC"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""

    def init(self):
        self._timer = None
        self._popup_hook = None
        try:
            register_actions()
            self._popup_hook = _SyncPopupHook()
            self._popup_hook.hook()
            # register_timer 返回 timer 对象;unregister_timer 必须传这个对象
            self._timer = ida_kernwin.register_timer(TIMER_MS, _timer_cb)
            _msg("插件已加载.Edit > Plugins 里 Connect;"
                 "右键菜单 IDA Sync 可手动同步/实时跟随")
            if STATE.want_connected:
                STATE.connect(STATE.host, STATE.port)
        except Exception as exc:
            _msg("初始化失败: %s" % exc)
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        if arg == "live":
            _act_live()
        elif arg == "sync":
            _act_sync_now()
        else:
            _act_connect_dialog()

    def term(self):
        try:
            STATE.disconnect(quiet=True)
        except Exception:
            pass
        if getattr(self, "_timer", None):
            try:
                ida_kernwin.unregister_timer(self._timer)
            except Exception:
                pass
            self._timer = None
        if getattr(self, "_popup_hook", None):
            try:
                self._popup_hook.unhook()
            except Exception:
                pass
            self._popup_hook = None
        unregister_actions()


def PLUGIN_ENTRY():
    return IdaSyncPlugin()
```

<div class="blank-gap" style="height:4.00em"></div>

#### 1.文件头,导入,常量与动作名

说明插件定位: 不进入调试模式, 只跟随 GDB PC, 导入 IDA 各模块, 定义默认端口 23947, 重连间隔 2 秒, 最多 10 次, 定时器 100ms, 以及普通菜单和右键菜单的 action 名

```py
# -*- coding: utf-8 -*-
"""ida_sync_plugin.py — IDA Pro 插件:跟随 GDB 的调试位置.

运行在 Windows 宿主机上的 IDA(静态分析同一个二进制),通过 TCP 连接
Ubuntu 虚拟机里 GDB 侧 ``ida_sync.py`` 起的同步服务(默认 23947 端口).
插件本身**不进入调试模式**,只负责把 IDA 的视图跳到 GDB 当前的 PC.

两种工作方式(对应插件菜单):

1. 手动同步:保持 "Live follow" 关闭.GDB 里随便单步多少行,IDA 只在
   你从右键菜单 'IDA Sync → 手动同步' 里选择时跳到 GDB 最近的位置.
2. 实时跟随:打开 "Live follow".GDB 每停一次(断点/单步),IDA 立刻
   jumpto;再打开 "Auto analyze" 时,会先确保该行已反汇编/已建函数,
   也就是'GDB 走一行,IDA 分析一行'.

安装:
    Windows: 把本文件复制到 IDA 的 user plugins 目录,例如
    %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\
    重启 IDA,菜单 Edit > Plugins > IDA Sync: Connect to gdb.

协议:换行分隔 JSON(见 README.md).
"""

import json
import os
import queue
import socket
import threading
import time

import idaapi
import ida_auto
import ida_bytes
import ida_funcs
import ida_kernwin
import idc

PLUGIN_NAME = "IDA GDB Sync"
DEFAULT_PORT = 23947
RECONNECT_DELAY = 2.0
MAX_CONNECT_ATTEMPTS = 10
TIMER_MS = 100

ACT_CONNECT = "ida_sync:connect"
ACT_DISCONNECT = "ida_sync:disconnect"
ACT_SYNC_NOW = "ida_sync:sync_now"
ACT_LIVE = "ida_sync:live"
ACT_ANALYZE = "ida_sync:analyze"
ACT_SETTINGS = "ida_sync:settings"
ACT_STATUS = "ida_sync:status"

# 右键菜单专用动作(短标签,挂在 'IDA Sync/' 子菜单下)
ACT_POPUP_SYNC = "ida_sync:popup_sync"
ACT_POPUP_LIVE = "ida_sync:popup_live"
ACT_POPUP_ANALYZE = "ida_sync:popup_analyze"
```

<div class="blank-gap" style="height:4.00em"></div>

#### 2.配置读写

_cfg_path 返回 IDA 用户目录下的 ida_sync.json, _load_cfg 读取 host,port,live,analyze 并给默认值, _save_cfg 写回, _msg 输出到 IDA Output

```py
# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------

def _cfg_path():
    return os.path.join(idaapi.get_user_idadir(), "ida_sync.json")


def _load_cfg():
    try:
        with open(_cfg_path(), "r", encoding="utf-8") as fp:
            data = json.load(fp)
        return {
            "host": str(data.get("host", "")),
            "port": int(data.get("port", DEFAULT_PORT)),
            "live": bool(data.get("live", False)),
            "analyze": bool(data.get("analyze", True)),
        }
    except (OSError, ValueError):
        return {"host": "", "port": DEFAULT_PORT, "live": False, "analyze": True}


def _save_cfg(state):
    data = {
        "host": state.host,
        "port": state.port,
        "live": state.live,
        "analyze": state.analyze,
    }
    try:
        with open(_cfg_path(), "w", encoding="utf-8") as fp:
            json.dump(data, fp, ensure_ascii=False, indent=2)
    except OSError as exc:
        _msg("保存配置失败: %s" % exc)


def _msg(text):
```

<div class="blank-gap" style="height:4.00em"></div>

#### 3.地址映射与自动分析

_base_name/_stem 规范化名字, same_module 比较 GDB 模块和 IDA 数据库名, map_pos 用 imagebase + offset 得到 EA, 先检查模块名,ensure_analyzed 反汇编, 等待分析, 建函数

```py
# --------------------------------------------------------------------------
# 地址/模块映射
# --------------------------------------------------------------------------

def _base_name(path):
    if not path:
        return ""
    return os.path.basename(path.replace("\\", "/")).lower()


def _stem(name):
    return os.path.splitext(name)[0]


def same_module(module_path, db_path):
    mod = _base_name(module_path)
    db = _base_name(db_path)
    if not mod or not db:
        return False
    if mod == db or _stem(mod) == _stem(db):
        return True
    # Windows 上 II 有时把原始路径记成 PC 路径;再比一次路径尾部
    return db.endswith(mod) or mod.endswith(db)


def map_pos(pos):
    """把 GDB 位置映射为 IDA 数据库中的 EA;无法映射时返回 None."""
    base = pos.get("base")
    offset = pos.get("offset")
    if base is None or offset is None:
        return None
    module = pos.get("module") or pos.get("exe") or ""
    db = idaapi.get_input_file_path()
    if not same_module(module, db):
        return None
    return idaapi.get_imagebase() + int(offset)


def ensure_analyzed(ea):
    """确保 ea 处有指令;若不属于任何函数则尝试建函数('分析一行')."""
    try:
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_code(flags):
            return
        ida_auto.auto_make_code(ea)
        ida_auto.plan_and_wait(ea, ea + 16)
        if ida_funcs.get_func(ea) is None:
            ida_funcs.add_func(ea)
    except Exception as exc:  # 分析失败不应打断同步
        _msg("分析 %#x 失败: %s" % (ea, exc))
```

<div class="blank-gap" style="height:4.00em"></div>

#### 4.SyncState 初始化,连接与断开

保存配置, 状态, 最近位置, 队列, socket, 读线程和 generation, connect 断开旧连接, 递增 generation, 构造 hello, 启动读线程, disconnect 关闭 socket 并清空状态

```py
class SyncState(object):
    def __init__(self):
        cfg = _load_cfg()
        self.host = cfg["host"]
        self.port = cfg["port"]
        self.live = cfg["live"]
        self.analyze = cfg["analyze"]
        self.want_connected = False
        self.connected = False
        self.server_info = {}
        self.last_pos = None
        self.last_ea = None
        self.rx = queue.Queue()
        self._sock = None
        self._sock_lock = threading.Lock()
        self._reader = None
        self._gen = 0
        self._warned = set()

    # -- connection management -------------------------------------------
    def connect(self, host, port):
        self.host = host
        self.port = int(port)
        _save_cfg(self)
        self.disconnect(quiet=True)
        self._gen += 1
        gen = self._gen
        self.want_connected = True
        hello = {
            "type": "hello",
            "proto": 1,
            "role": "ida",
            "ida_version": idaapi.get_kernel_version(),
            "db": idaapi.get_input_file_path(),
            "imagebase": idaapi.get_imagebase(),
        }
        self._reader = threading.Thread(
            target=self._reader_loop, args=(host, int(port), hello, gen),
            name="ida-sync-reader")
        self._reader.daemon = True
        self._reader.start()
        _msg("正在连接 %s:%d ..." % (host, port))

    def disconnect(self, quiet=False):
        self._gen += 1
        self.want_connected = False
        with self._sock_lock:
            sock = self._sock
            self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self.connected = False
        if not quiet:
            _msg("已断开")
```

<div class="blank-gap" style="height:4.00em"></div>

#### 5.读线程与重连上限

后台线程只碰 socket 和队列, 失败每 2 秒重试, 最多 10 次; 超限停止并提示, 成功后发送 hello, 按行解析 JSON 入队, 断线按 generation 判断是否重连

```py
    def _reader_loop(self, host, port, hello, gen):
        hello_line = (json.dumps(hello, ensure_ascii=False) + "\n").encode("utf-8")
        attempts = 0
        while self.want_connected and self._gen == gen:
            try:
                sock = socket.create_connection((host, port), timeout=3)
            except OSError as exc:
                attempts += 1
                if attempts >= MAX_CONNECT_ATTEMPTS:
                    self.want_connected = False
                    self.connected = False
                    self.rx.put({"type": "_status",
                                 "text": "连接 %s:%d 失败(已尝试 %d 次),停止重试. "
                                         "请检查 IP/端口/防火墙后重新 Connect"
                                         % (host, port, attempts)})
                    break
                self.rx.put({"type": "_status",
                             "text": "连接 %s:%d 失败: %s(%d/%d,%d 秒后重试)"
                                     % (host, port, exc, attempts,
                                        MAX_CONNECT_ATTEMPTS,
                                        int(RECONNECT_DELAY))})
                time.sleep(RECONNECT_DELAY)
                continue
            sock.settimeout(None)
            attempts = 0
            if not self.want_connected or self._gen != gen:
                sock.close()
                break
            with self._sock_lock:
                self._sock = sock
            self.connected = True
            self.rx.put({"type": "_status", "text": "已连接 %s:%d" % (host, port)})
            try:
                sock.sendall(hello_line)
            except OSError as exc:
                self.rx.put({"type": "_status", "text": "发送 hello 失败: %s" % exc})
            buf = b""
            while self.want_connected and self._gen == gen:
                try:
                    data = sock.recv(65536)
                except OSError:
                    break
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    self.rx.put(msg)
            with self._sock_lock:
                if self._sock is sock:
                    self._sock = None
            try:
                sock.close()
            except OSError:
                pass
            self.connected = False
            if self.want_connected and self._gen == gen:
                self.rx.put({"type": "_status", "text": "连接断开,重连中..."})
                time.sleep(RECONNECT_DELAY)

    # -- message handling (main thread) ----------------------------------
```

<div class="blank-gap" style="height:4.00em"></div>

#### 6.主线程队列处理

pump 每 100ms 在主线程运行, 一次最多 100 条, 位置消息只保留最新一条, _handle 处理 _status, hello, pos, bye

```py
    def pump(self):
        """主线程排空接收队列;位置消息合并,只同步最新一条."""
        latest_pos = None
        for _ in range(100):
            try:
                msg = self.rx.get_nowait()
            except queue.Empty:
                break
            if msg.get("type") == "pos":
                self.last_pos = msg
                latest_pos = msg
                continue
            self._handle(msg)
        if latest_pos is not None and self.live:
            self.sync_to(latest_pos)

    def _handle(self, msg):
        mtype = msg.get("type")
        if mtype == "_status":
            _msg(msg.get("text", ""))
        elif mtype == "hello":
            self.server_info = msg
            _msg("GDB 侧已就绪: gdb=%s pid=%s exe=%s"
                 % (msg.get("gdb_version"), msg.get("pid"), msg.get("exe")))
        elif mtype == "pos":
            self.last_pos = msg
            if self.live:
                self.sync_to(msg)  # 供测试/直接投递时使用;定时器走 pump 合并
        elif mtype == "bye":
            self.server_info = {}
            _msg("GDB 侧关闭了服务")
```

<div class="blank-gap" style="height:4.00em"></div>

#### 7.同步与状态描述

sync_to 做映射, 模块/段校验, 自动分析, jumpto, sync_last 手动同步, describe 汇总连接和位置信息

```py
    def sync_to(self, pos):
        ea = map_pos(pos)
        if ea is None:
            module = pos.get("module") or pos.get("exe") or "?"
            key = _base_name(module)
            if key not in self._warned:
                self._warned.add(key)
                _msg("位置在 %s,与当前 IDA 数据库不匹配,跳过"
                     % (os.path.basename(module) or module))
            return False
        try:
            if idaapi.getseg(ea) is None:
                _msg("目标 %#x 不在 IDA 数据库的段内(loader/libc?),跳过" % ea)
                return False
        except Exception:
            pass
        self.last_ea = ea
        if self.analyze:
            ensure_analyzed(ea)
        ok = ida_kernwin.jumpto(ea)
        if not ok:
            _msg("jumpto(%#x) 失败" % ea)
        return ok

    def sync_last(self):
        if self.last_pos is None:
            _msg("还没有收到 GDB 位置:确认 gdb 里已 ida-sync start 并 run")
            return
        ea = map_pos(self.last_pos)
        if ea is None:
            _msg("最近位置无法映射: %s+%s"
                 % (self.last_pos.get("module"),
                    hex(self.last_pos.get("offset") or 0)))
            return
        if self.sync_to(self.last_pos):
            _msg("已同步到 %#x (pc=%#x, %s)"
                 % (ea, int(self.last_pos.get("pc", 0)),
                    self.last_pos.get("reason")))

    def describe(self):
        info = self.server_info or {}
        addr = "%s:%d" % (self.host, self.port)
        return ("connected=%s(target=%s) live=%s analyze=%s last_pc=%s last_ea=%s"
                % (self.connected, addr, self.live, self.analyze,
                   hex(int(self.last_pos.get("pc", 0))) if self.last_pos else "-",
                   hex(self.last_ea) if self.last_ea else "-"))
```

<div class="blank-gap" style="height:4.00em"></div>

#### 8.全局状态, action 包装, 旧设置函数

创建 STATE. _Handler 把普通函数包装成 action handler, _ask_host_port 是 Settings 使用的两次 ask_str 方式

```py
STATE = SyncState()


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

class _Handler(ida_kernwin.action_handler_t):
    def __init__(self, fn):
        ida_kernwin.action_handler_t.__init__(self)
        self.fn = fn

    def activate(self, ctx):
        self.fn()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


def _ask_host_port():
    host = STATE.host
    h = ida_kernwin.ask_str(host, 0, "gdb 所在主机的 IP(Ubuntu 虚拟机)")
    if h is None:
        return None
    h = h.strip()
    if not h:
        _msg("主机地址不能为空")
        return None
    port = ida_kernwin.ask_str(str(STATE.port), 0, "同步端口(默认 %d)" % DEFAULT_PORT)
    if port is None:
        return None
    try:
        port = int(port.strip())
    except ValueError:
        _msg("端口不是数字")
        return None
    return h, port
```

<div class="blank-gap" style="height:4.00em"></div>

#### 9.默认/自定义连接选择

_ask_connect_target 用 ask_buttons 弹出 默认/自定义/取消, 默认返回已保存 host + 23947; 自定义依次用 ask_str 询问 Host 和 Port 并校验; 取消返回 None, 这里不依赖 Form 语法

```py
def _ask_connect_target():
    """弹框选择默认或自定义, 返回 (host, port); 取消返回 None."""
    host = (STATE.host or "").strip()
    saved_port = int(STATE.port or DEFAULT_PORT)
    default_desc = ("%s:%d" % (host, DEFAULT_PORT)) if host else "未配置"

    choice = ida_kernwin.ask_buttons(
        "默认", "自定义", "取消", ida_kernwin.ASKBTN_YES,
        "选择连接方式\n默认: %s\n自定义: 手动输入 Host/Port" % default_desc)

    if choice == ida_kernwin.ASKBTN_CANCEL:
        return None
    if choice == ida_kernwin.ASKBTN_YES:
        if not host:
            _msg("默认地址未配置,请选择自定义")
            return None
        return host, DEFAULT_PORT

    custom_host = ida_kernwin.ask_str(host, 0, "GDB Host (自定义)")
    if custom_host is None:
        return None
    custom_host = custom_host.strip()
    if not custom_host:
        _msg("自定义主机地址不能为空")
        return None

    port_text = ida_kernwin.ask_str(str(saved_port), 0, "GDB Port (自定义)")
    if port_text is None:
        return None
    try:
        port = int(port_text.strip())
    except ValueError:
        _msg("端口不是数字")
        return None
    if not (1 <= port <= 65535):
        _msg("端口必须在 1-65535 之间")
        return None
    return custom_host, port
```

<div class="blank-gap" style="height:4.00em"></div>

#### 10.连接及动作处理

_act_connect_dialog 已连接则断开, 否则询问目标, 保存配置并连接, _act_connect 复用, 后面是断开, 手动同步, live, analyze, settings,status

```py
def _act_connect_dialog():
    if STATE.want_connected:
        _act_disconnect()
        return
    picked = _ask_connect_target()
    if not picked:
        return
    host, port = picked
    STATE.host, STATE.port = host, port
    _save_cfg(STATE)
    STATE.connect(host, port)


def _act_connect():
    if STATE.want_connected:
        _act_disconnect()
        return
    _act_connect_dialog()


def _act_disconnect():
    STATE.disconnect()


def _act_sync_now():
    STATE.sync_last()


def _apply_checks():
    for name in (ACT_LIVE, ACT_POPUP_LIVE):
        set_check(name, STATE.live)
    for name in (ACT_ANALYZE, ACT_POPUP_ANALYZE):
        set_check(name, STATE.analyze)


def _act_live():
    STATE.live = not STATE.live
    _apply_checks()
    _save_cfg(STATE)
    _msg("Live follow: %s" % ("ON" if STATE.live else "OFF"))
    if STATE.live and STATE.last_pos is not None:
        STATE.sync_to(STATE.last_pos)


def _act_analyze():
    STATE.analyze = not STATE.analyze
    _apply_checks()
    _save_cfg(STATE)
    _msg("Auto analyze: %s" % ("ON" if STATE.analyze else "OFF"))


def _act_settings():
    picked = _ask_host_port()
    if not picked:
        return
    STATE.host, STATE.port = picked
    _save_cfg(STATE)
    _msg("已保存 %s:%d,可重新 Connect" % (STATE.host, STATE.port))
    if STATE.want_connected:
        STATE.connect(STATE.host, STATE.port)


def _act_status():
    _msg(STATE.describe())
```

<div class="blank-gap" style="height:4.00em"></div>

#### 11.动作注册与注销

set_check 兼容 IDA 8/9, ACTIONS 是菜单动作, POPUP_ACTIONS 是右键短标签, register_actions 注册, 挂菜单, 设置 checkable; unregister_actions 注销

```py
def set_check(action, value):
    """设置可勾选动作的选中态(兼容 IDA 8.x / 9.x 的不同 API)."""
    checked = bool(value)
    try:
        if hasattr(ida_kernwin, "update_action_checked"):
            ida_kernwin.update_action_checked(action, checked)
            return
        ida_kernwin.set_action_state(action, 1 if checked else 0)
    except Exception:
        try:
            ida_kernwin.set_action_state(action, 1 if checked else 0)
        except Exception:
            pass


ACTIONS = [
    (ACT_CONNECT, "IDA Sync: Connect to gdb", _act_connect, ""),
    (ACT_DISCONNECT, "IDA Sync: Disconnect", _act_disconnect, ""),
    (ACT_SYNC_NOW, "IDA Sync: Sync now", _act_sync_now, ""),
    (ACT_LIVE, "IDA Sync: Live follow", _act_live, ""),
    (ACT_ANALYZE, "IDA Sync: Auto analyze", _act_analyze, ""),
    (ACT_SETTINGS, "IDA Sync: Settings...", _act_settings, ""),
    (ACT_STATUS, "IDA Sync: Status", _act_status, ""),
]

POPUP_ACTIONS = [
    (ACT_POPUP_SYNC, "手动同步", _act_sync_now, ""),
    (ACT_POPUP_LIVE, "实时跟随", _act_live, ""),
    (ACT_POPUP_ANALYZE, "自动分析", _act_analyze, ""),
]


def register_actions():
    main_names = set(a[0] for a in ACTIONS)
    for name, label, fn, shortcut in ACTIONS + POPUP_ACTIONS:
        desc = ida_kernwin.action_desc_t(
            name, label, _Handler(fn), shortcut or None, label, -1)
        if not ida_kernwin.register_action(desc):
            _msg("注册动作失败: %s" % name)
            continue
        if name in main_names:
            ida_kernwin.attach_action_to_menu("Edit/Plugins/", name, 0)
    for name in (ACT_LIVE, ACT_ANALYZE, ACT_POPUP_LIVE, ACT_POPUP_ANALYZE):
        try:
            ida_kernwin.update_action_checkable(name, True)
        except Exception:
            pass
    _apply_checks()


def unregister_actions():
    for name, _label, _fn, _sc in ACTIONS + POPUP_ACTIONS:
        try:
            ida_kernwin.unregister_action(name)
        except Exception:
            pass
```

<div class="blank-gap" style="height:4.00em"></div>

#### 12.右键菜单钩子与定时器

_SyncPopupHook 在反汇编/伪代码/Hex 右键时挂 IDA Sync 子菜单, _timer_cb 兼容有参/无参, 调用 pump

```py
# --------------------------------------------------------------------------
# Plugin
# --------------------------------------------------------------------------

class _SyncPopupHook(ida_kernwin.UI_Hooks):
    """右键菜单:IDA Sync/ 子菜单(手动同步 / 实时跟随 / 自动分析)."""

    def finish_populating_widget_popup(self, widget, popup, ctx=None):
        try:
            wt = ida_kernwin.get_widget_type(widget)
        except Exception:
            return
        allowed = set()
        for name in ("BWN_DISASM", "BWN_PSEUDOCODE", "BWN_HEXVIEW"):
            value = getattr(ida_kernwin, name, None)
            if value is not None:
                allowed.add(value)
        if allowed and wt not in allowed:
            return
        for act in (ACT_POPUP_SYNC, ACT_POPUP_LIVE, ACT_POPUP_ANALYZE):
            try:
                ida_kernwin.attach_action_to_popup(widget, popup, act, "IDA Sync/")
            except Exception as exc:
                _msg("右键菜单挂载失败: %s" % exc)


def _timer_cb(*args):
    # IDA 9.x 以无参方式调用定时器回调(旧版本可能传 interval);
    # 写成 *args 同时兼容两种约定.
    STATE.pump()
    return TIMER_MS
```

<div class="blank-gap" style="height:4.00em"></div>

#### 13.插件生命周期

init 注册动作, 右键钩子, 定时器, 按配置自动连接, run 支持 live/sync, 默认打开连接选择, term 断开, 注销定时器, 卸载钩子, 注销动作, PLUGIN_ENTRY 返回实例

```py
class IdaSyncPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "Follow GDB debugging position (runs inside IDA, static database)"
    help = "Connect to gdb-side ida_sync.py over TCP and jump to its PC"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""

    def init(self):
        self._timer = None
        self._popup_hook = None
        try:
            register_actions()
            self._popup_hook = _SyncPopupHook()
            self._popup_hook.hook()
            # register_timer 返回 timer 对象;unregister_timer 必须传这个对象
            self._timer = ida_kernwin.register_timer(TIMER_MS, _timer_cb)
            _msg("插件已加载.Edit > Plugins 里 Connect;"
                 "右键菜单 IDA Sync 可手动同步/实时跟随")
            if STATE.want_connected:
                STATE.connect(STATE.host, STATE.port)
        except Exception as exc:
            _msg("初始化失败: %s" % exc)
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        if arg == "live":
            _act_live()
        elif arg == "sync":
            _act_sync_now()
        else:
            _act_connect_dialog()

    def term(self):
        try:
            STATE.disconnect(quiet=True)
        except Exception:
            pass
        if getattr(self, "_timer", None):
            try:
                ida_kernwin.unregister_timer(self._timer)
            except Exception:
                pass
            self._timer = None
        if getattr(self, "_popup_hook", None):
            try:
                self._popup_hook.unhook()
            except Exception:
                pass
            self._popup_hook = None
        unregister_actions()


def PLUGIN_ENTRY():
    return IdaSyncPlugin()
```

<div class="blank-gap" style="height:4.00em"></div>

#### 连接流程

Quick run plugins -> IDA GDB Sync -> run() -> _act_connect_dialog() -> _ask_connect_target(), 默认: 已保存 host + 23947, 自定义: 依次输入 host/port, 确认后保存, 取消则不修改

<div class="blank-gap" style="height:2.00em"></div>

#### 关键设计

后台线程只碰 socket/queue; IDA API 在主线程
位置合并, 只处理最新一条
imagebase + offset, 模块名 + 段范围双重校验
连接失败最多 10 次
连接选择用 ask_buttons/ask_str, 避免 IDA Form 语法错误

<div class="blank-gap" style="height:8.00em"></div>

### gdb选择器

需要将路径改为自己实际存放的位置,该工具是可选的

<div class="blank-gap" style="height:2.00em"></div>

#### iot-gdb

按目标 ELF 架构自动挑选 GDB,并预先 source ida_sync.py

用法:
  iot-gdb <目标ELF> [传给 gdb 的参数...]

例:
  iot-gdb ./rootfs/bin/busybox
  iot-gdb ./rootfs/bin/busybox -ex "ida-sync start"

GDB 查找规则见 pick_gdb.py(默认目录 $IOT_GDB_DIR 或/home/chipfesen/work/iot/gdb)

<div class="blank-gap" style="height:2.00em"></div>

```bash
#!/usr/bin/env bash
# -*- coding: utf-8 -*-

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
if [ $# -lt 1 ]; then
    echo "用法: iot-gdb <目标ELF> [gdb 参数...]" >&2
    exit 2
fi
TARGET="$1"
shift

GDB=$(python3 "$HERE/pick_gdb.py" "$TARGET") || exit 1
ARCH=$(python3 "$HERE/pick_gdb.py" --arch "$TARGET" 2>/dev/null || echo unknown)
echo "[iot-gdb] arch=$ARCH gdb=$GDB" >&2

# 跨架构调试时默认跳过 ~/.gdbinit(pwndbg 等通常是 x86 向的,在 MIPS/ARM target 上可能卡住或报错),需要保留初始化文件时设
# IOT_GDB_LOAD_INIT=1
INIT_OPT=(-nx)
if [ "${IOT_GDB_LOAD_INIT:-0}" = "1" ]; then
    INIT_OPT=()
fi

# -ex source 必须在用户 -x/-ex 之前,否则命令文件里用不到 ida-sync
exec "$GDB" -q "${INIT_OPT[@]}" -ex "source $HERE/ida_sync.py" "$@" "$TARGET"
```

<div class="blank-gap" style="height:4.00em"></div>

##### 1.初始化与参数处理

```bash
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
if [ $# -lt 1 ]; then
    echo "用法: iot-gdb <目标ELF> [gdb 参数...]" >&2
    exit 2
fi
TARGET="$1"
shift
```

含义:

set -u: 使用未定义变量时报错退出,避免 $1 或 $HERE 为空时静默出错

HERE=$(cd "$(dirname "$0")" && pwd):
    取脚本所在目录;
    cd 进去后用 pwd 得到绝对路径;
    后续用 $HERE/pick_gdb.py 和 $HERE/ida_sync.py,所以这两个文件必须和 iot-gdb 在同一目录

if [ $# -lt 1 ]: 没有参数时:
    把用法写到 stderr(>&2);
    退出码 2,表示用法错误

TARGET="$1": 第一个参数是目标 ELF 路径,加引号以支持空格

shift: 把第一个参数移出,剩下的 "$@" 就是传给 gdb 的额外参数

注意: 这里没有 set -e,所以后续命令失败不会自动退出;只有显式检查的命令才会 exit

<div class="blank-gap" style="height:4.00em"></div>

##### 2.选择 GDB 并打印信息

```bash
GDB=$(python3 "$HERE/pick_gdb.py" "$TARGET") || exit 1
ARCH=$(python3 "$HERE/pick_gdb.py" --arch "$TARGET" 2>/dev/null || echo unknown)
echo "[iot-gdb] arch=$ARCH gdb=$GDB" >&2
```

含义:

第一行调用 pick_gdb.py,传入目标 ELF,得到 GDB 路径:
    用 $(...) 捕获 stdout;
    如果 pick_gdb.py 退出码非 0,|| exit 1 让 iot-gdb 也退出 1;
    错误信息由 pick_gdb.py 自己写到 stderr

第二行再次调用 pick_gdb.py,但加 --arch,只取架构名:
    2>/dev/null 隐藏这次调用的错误输出;
    || echo unknown 在失败时回退成 unknown,不让脚本退出

第三行把架构和 GDB 路径打印到 stderr:
    使用 stderr 是为了不污染 gdb 的 stdout;
    用户会看到类似 [iot-gdb] arch=mipsel gdb=/home/chipfesen/work/iot/gdb/gdb-mipsel

<div class="blank-gap" style="height:2.00em"></div>

注意:

这里调用了两次 pick_gdb.py,会解析两次 ELF,也会重新查找并验证 GDB,有重复开销
第一次失败会直接退出;第二次失败只显示 unknown,不影响后续启动
如果 python3 不存在,第一次命令替换失败,脚本退出 1;第二次会回退 unknown

<div class="blank-gap" style="height:4.00em"></div>

##### 3.是否跳过 ~/.gdbinit

```bash
INIT_OPT=(-nx)
if [ "${IOT_GDB_LOAD_INIT:-0}" = "1" ]; then
    INIT_OPT=()
fi
```

含义:

INIT_OPT=(-nx): 定义一个 bash 数组,默认内容是 -nx,-nx 让 gdb 不加载任何 .gdbinit
if [ "${IOT_GDB_LOAD_INIT:-0}" = "1" ]:  ${VAR:-0} 表示变量未设置时用 0;用户设置 IOT_GDB_LOAD_INIT=1 时,把数组清空,恢复加载用户的 ~/.gdbinit
这样默认行为是干净启动,需要 pwndbg 等配置时显式开启

注意: INIT_OPT=() 是空数组,展开 "${INIT_OPT[@]}" 时不会产生任何参数,所以命令仍然合法

<div class="blank-gap" style="height:4.00em"></div>

##### 4.启动 GDB

```bash
exec "$GDB" -q "${INIT_OPT[@]}" -ex "source $HERE/ida_sync.py" "$@" "$TARGET"
```

含义:

exec: 用 gdb 替换当前 shell 进程,不再返回; gdb 的退出码就是脚本的退出码
"$GDB": 使用 pick_gdb.py 选出的 gdb 路径,加引号支持空格
-q: 不打印 gdb 的启动版权信息
"${INIT_OPT[@]}": 展开为 -nx,或者为空,取决于环境变量
-ex "source $HERE/ida_sync.py": 启动后立即加载同步工具,注册 ida-sync 命令
"$@": 用户在目标文件之后传入的所有参数,例如 -ex "set pagination off" 或 -x cmds.gdb
"$TARGET": 目标 ELF,放在最后,作为 gdb 要调试的可执行文件

<div class="blank-gap" style="height:8.00em"></div>

#### pick_gdb.py

根据目标 ELF 的架构,选一个可用的 GDB

GDB 搜索顺序:

$IOT_GDB_DIR(默认 /home/chipfesen/work/iot/gdb)下的
gdb-<arch> / <arch> / <arch>/bin/gdb

PATH 里的 gdb-multiarch

PATH 里的 gdb

用法:
  pick_gdb.py <elf>            # 打印选中的 gdb 路径
  pick_gdb.py --arch <elf> # 只打印架构名(mips/mipsel/armhf/aarch64/...)

```py
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import struct
import subprocess
import sys

GDB_DIR = os.environ.get("IOT_GDB_DIR", "/home/chipfesen/work/iot/gdb")

EM_386 = 3
EM_MIPS = 8
EM_PPC = 20
EM_PPC64 = 21
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243


def elf_arch(path):
    """返回 (arch_name, bits, endian),无法识别时 arch 为 None"""
    try:
        with open(path, "rb") as fp:
            hdr = fp.read(64)
    except (OSError, IOError):
        return None, None, None
    if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
        return None, None, None
    bits = 64 if hdr[4] == 2 else 32
    endian = "le" if hdr[5] == 1 else "be"
    fmt = "<H" if endian == "le" else ">H"
    machine = struct.unpack(fmt, hdr[18:20])[0]

    if machine == EM_MIPS:
        if bits == 64:
            return ("mips64" if endian == "be" else "mips64el"), bits, endian
        return ("mips" if endian == "be" else "mipsel"), bits, endian
    if machine == EM_ARM:
        return ("armeb" if endian == "be" else "armhf"), bits, endian
    if machine == EM_AARCH64:
        return ("aarch64_be" if endian == "be" else "aarch64"), bits, endian
    if machine == EM_X86_64:
        return "x86_64", bits, endian
    if machine == EM_386:
        return "i386", bits, endian
    if machine == EM_PPC:
        return "powerpc", bits, endian
    if machine == EM_PPC64:
        return "powerpc64", bits, endian
    if machine == EM_RISCV:
        return ("riscv64" if bits == 64 else "riscv32"), bits, endian
    return None, bits, endian


def candidates(arch):
    names = []
    if not arch:
        return names
    names.extend(["gdb-" + arch, arch])
    if arch == "armhf":
        names.extend(["gdb-arm", "arm"])
    if arch == "mipsel":
        names.extend(["gdb-mipsel", "mipsel"])
    names.extend(["gdb-multiarch"])
    return names


GDB_ARCH = {
    "mips": "mips", "mipsel": "mips",
    "mips64": "mips", "mips64el": "mips",
    "armhf": "arm", "armeb": "arm",
    "aarch64": "aarch64", "aarch64_be": "aarch64",
    "x86_64": "i386:x86-64", "i386": "i386",
    "powerpc": "powerpc:common", "powerpc64": "powerpc:common64",
    "riscv32": "riscv:rv32", "riscv64": "riscv:rv64",
}


def supports_arch(gdb_path, arch):
    token = GDB_ARCH.get(arch)
    if not token:
        return True
    try:
        proc = subprocess.run(
            [gdb_path, "-q", "-nx", "-batch",
             "-ex", "set architecture %s" % token],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    out = proc.stdout.decode("utf-8", "replace").lower()
    return proc.returncode == 0 and "undefined item" not in out


def find_gdb(arch):
    seen = set()
    for name in candidates(arch):
        paths = [
            os.path.join(GDB_DIR, name),
            os.path.join(GDB_DIR, name, "bin", "gdb"),
        ]
        for path in paths:
            if path in seen:
                continue
            seen.add(path)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                if supports_arch(path, arch):
                    return path
    for name in ("gdb-multiarch", "gdb"):
        for d in os.environ.get("PATH", "").split(os.pathsep):
            path = os.path.join(d, name)
            if path in seen:
                continue
            seen.add(path)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                if supports_arch(path, arch):
                    return path
    return None


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("用法: pick_gdb.py [--arch] <elf>\n")
        return 2
    want_arch = argv[1] == "--arch"
    target = argv[2] if want_arch else argv[1]
    arch, bits, endian = elf_arch(target)
    if want_arch:
        print(arch or "unknown")
        return 0 if arch else 1
    if not arch:
        sys.stderr.write("无法识别 ELF 架构: %s\n" % target)
        return 1
    path = find_gdb(arch)
    if not path:
        sys.stderr.write(
            "找不到支持 %s 的 gdb,请把 gdb-%s 放到 %s,"
            "或安装 gdb-multiarch\n" % (arch, arch, GDB_DIR))
        return 1
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
```

<div class="blank-gap" style="height:4.00em"></div>

##### 1.文件头,导入,常量

```py
import os
import struct
import subprocess
import sys

GDB_DIR = os.environ.get("IOT_GDB_DIR", "/home/chipfesen/work/iot/gdb")

EM_386 = 3
EM_MIPS = 8
EM_PPC = 20
EM_PPC64 = 21
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243
```

os:  路径、环境变量、可执行权限判断
struct:  按字节解析 ELF 头中的 e_machine
subprocess:  启动候选 GDB,验证它是否支持目标架构
sys:  命令行参数、退出码
GDB_DIR:  跨架构 GDB 的默认目录,可用环境变量 IOT_GDB_DIR 覆盖
EM_*:  ELF 标准的 e_machine 编号,用于判断 CPU 架构

<div class="blank-gap" style="height:4.00em"></div>

##### 2.elf_arch(): 解析 ELF 架构

```py
def elf_arch(path):
    """返回 (arch_name, bits, endian),无法识别时 arch 为 None."""
    try:
        with open(path, "rb") as fp:
            hdr = fp.read(64)
    except (OSError, IOError):
        return None, None, None
    if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
        return None, None, None
    bits = 64 if hdr[4] == 2 else 32
    endian = "le" if hdr[5] == 1 else "be"
    fmt = "<H" if endian == "le" else ">H"
    machine = struct.unpack(fmt, hdr[18:20])[0]

    if machine == EM_MIPS:
        if bits == 64:
            return ("mips64" if endian == "be" else "mips64el"), bits, endian
        return ("mips" if endian == "be" else "mipsel"), bits, endian
    if machine == EM_ARM:
        return ("armeb" if endian == "be" else "armhf"), bits, endian
    if machine == EM_AARCH64:
        return ("aarch64_be" if endian == "be" else "aarch64"), bits, endian
    if machine == EM_X86_64:
        return "x86_64", bits, endian
    if machine == EM_386:
        return "i386", bits, endian
    if machine == EM_PPC:
        return "powerpc", bits, endian
    if machine == EM_PPC64:
        return "powerpc64", bits, endian
    if machine == EM_RISCV:
        return ("riscv64" if bits == 64 else "riscv32"), bits, endian
    return None, bits, endian
```

逐行含义:

函数接收 ELF 路径,返回三元组 (架构名, 位数, 端序)
打开文件只读,读前 64 字节; ELF32 头 52 字节,ELF64 头 64 字节,读 64 字节足够了
打不开文件(不存在,无权限)时返回 (None, None, None)
检查长度至少 52 字节,并检查魔数 \x7fELF; 不是 ELF 直接返回 None
hdr[4] 是 EI_CLASS:   2 表示为 ELF64,其他按 32 位处理
hdr[5] 是 EI_DATA:   1 表示为小端,否则按大端
根据端序选择 struct.unpack 的格式: <H 小端 16 位,>H 大端 16 位
hdr[18:20] 是 ELF 头的 e_machine 字段,按端序解出 CPU 编号
之后按 e_machine 映射成名字:

```
    MIPS 64 位:  大端 mips64,小端 mips64el;
    MIPS 32 位:  大端 mips,小端 mipsel;
    ARM 32 位:  大端 armeb,小端 armhf;
    AArch64:  大端 aarch64_be,小端 aarch64;
    x86_64:  x86_64;
    i386:  i386;
    PowerPC 32/64:  powerpc / powerpc64;
    RISC-V:  按位数 riscv64 / riscv32
```

不认识的架构返回 None,但仍带回 bits 和 endian,便于调试

需要注意:

这里只看 e_machine 和端序,不解析 e_flags,所以小端 ARM 统一叫 armhf,armel 会被归到 armhf
只支持 ELF; raw firmware,uImage,压缩镜像等会返回 None
bits = 64 if hdr[4] == 2 else 32 没有严格校验 EI_CLASS 只能是 1 或 2,但前面已经验证过 ELF 魔数,实际影响很小

<div class="blank-gap" style="height:4.00em"></div>

##### 3.candidates(): 生成候选 GDB 文件名

```py
def candidates(arch):
    names = []
    if not arch:
        return names
    names.extend(["gdb-" + arch, arch])
    if arch == "armhf":
        names.extend(["gdb-arm", "arm"])
    if arch == "mipsel":
        names.extend(["gdb-mipsel", "mipsel"])
    names.extend(["gdb-multiarch"])
    return names
```

含义:

输入架构名,输出一组可能的 GDB 文件名
如果架构为空,就返回空列表
通用候选是 gdb-<arch> 和裸名 <arch>,例如:
    mips 对应 gdb-mips,mips
    aarch64 对应 gdb-aarch64,aarch64
对 armhf 额外兼容 gdb-arm,arm
对 mipsel 额外兼容 gdb-mipsel,mipsel
    这两项其实和前面的通用候选重复,后面 find_gdb 用 seen 去重,不影响结果
最后加入 gdb-multiarch,作为通用候选

这个函数只生成文件名,并不检查文件是否存在或是否支持架构

<div class="blank-gap" style="height:4.00em"></div>

##### 4.GDB_ARCH 与 supports_arch(): 验证 GDB 是否支持架构

```py
GDB_ARCH = {
    "mips": "mips", "mipsel": "mips",
    "mips64": "mips", "mips64el": "mips",
    "armhf": "arm", "armeb": "arm",
    "aarch64": "aarch64", "aarch64_be": "aarch64",
    "x86_64": "i386:x86-64", "i386": "i386",
    "powerpc": "powerpc:common", "powerpc64": "powerpc:common64",
    "riscv32": "riscv:rv32", "riscv64": "riscv:rv64",
}


def supports_arch(gdb_path, arch):
    token = GDB_ARCH.get(arch)
    if not token:
        return True
    try:
        proc = subprocess.run(
            [gdb_path, "-q", "-nx", "-batch",
             "-ex", "set architecture %s" % token],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    out = proc.stdout.decode("utf-8", "replace").lower()
    return proc.returncode == 0 and "undefined item" not in out
```

含义:

GDB_ARCH 把 ELF 架构名翻译成 GDB 的 set architecture 名称:
    mipsel 用 mips;
    armhf 用 arm;
    x86_64 用 i386:x86-64;
    其他同理

supports_arch(gdb_path, arch) 真正启动候选 GDB 做验证:  如果架构不在表里,直接返回 True(宽松处理)
    用 -q -nx -batch 启动,避免加载用户 init,避免交互
    执行 -ex "set architecture <token>"
    stdout 和 stderr 合并,超时 10 秒
    启动失败(不是可执行文件,权限不足,超时)返回 False
    输出转小写,如果退出码为 0 且没有 undefined item,认为支持

这样能避免选到文件名像交叉 GDB,实际只支持 x86 的 /usr/bin/gdb

<div class="blank-gap" style="height:2.00em"></div>

需要注意:

这里只验证 GDB 能接受该架构,不验证它是否带 Python,是否能连目标,ABI 是否完全匹配,每验证一个候选都会启动一次 GDB,候选多时有启动开销,timeout=10 对慢机器可能偏短,但一般够用

<div class="blank-gap" style="height:4.00em"></div>

##### 5.find_gdb()

```py
def find_gdb(arch):
    seen = set()
    for name in candidates(arch):
        paths = [
            os.path.join(GDB_DIR, name),
            os.path.join(GDB_DIR, name, "bin", "gdb"),
        ]
        for path in paths:
            if path in seen:
                continue
            seen.add(path)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                if supports_arch(path, arch):
                    return path
    for name in ("gdb-multiarch", "gdb"):
        for d in os.environ.get("PATH", "").split(os.pathsep):
            path = os.path.join(d, name)
            if path in seen:
                continue
            seen.add(path)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                if supports_arch(path, arch):
                    return path
    return None
```

含义:

seen 用来记录已经检查过的路径,避免重复验证
第一轮在 GDB_DIR 下查找:
    GDB_DIR/<name>,例如 /home/chipfesen/work/iot/gdb/gdb-mips;
    GDB_DIR/<name>/bin/gdb,兼容目录加 bin/gdb 的安装结构

每个路径要求:  是普通文件(isfile,会跟随符号链接),有可执行权限(X_OK),通过 supports_arch 验证,找到第一个满足条件的就返回

第一轮找不到时,回退到 PATH,先找 gdb-multiarch,再找 gdb,同样要求可执行且通过架构验证,全部失败返回 None

搜索优先级是先专用目录,后 PATH; 在专用目录内部按 candidates 的顺序,先精确名字,再通用名字,最后 gdb-multiarch

<div class="blank-gap" style="height:4.00em"></div>

##### 6.main(): 参数处理,输出与退出码

```py
def main(argv):
    if len(argv) < 2:
        sys.stderr.write("用法: pick_gdb.py [--arch] <elf>\n")
        return 2
    want_arch = argv[1] == "--arch"
    target = argv[2] if want_arch else argv[1]
    arch, bits, endian = elf_arch(target)
    if want_arch:
        print(arch or "unknown")
        return 0 if arch else 1
    if not arch:
        sys.stderr.write("无法识别 ELF 架构: %s\n" % target)
        return 1
    path = find_gdb(arch)
    if not path:
        sys.stderr.write(
            "找不到支持 %s 的 gdb,请把 gdb-%s 放到 %s,"
            "或安装 gdb-multiarch.\n" % (arch, arch, GDB_DIR))
        return 1
    print(path)
    return 0
```

含义:

argv 包含脚本名,所以 len(argv) < 2 表示没有给目标文件,打印用法并返回 2

如果第一个参数是 --arch:
    目标文件是 argv[2];
    只输出架构名,识别失败输出 unknown,返回 1

普通模式:
    目标文件是 argv[1];
    识别架构失败,stderr 报错,返回 1

识别成功后调用 find_gdb(arch):
    找不到时,提示应放到 GDB_DIR 或安装 gdb-multiarch,返回 1;
    找到时把路径打印到 stdout,返回 0

<div class="blank-gap" style="height:2.00em"></div>

##### 7.入口

```py
if __name__ == "__main__":
    sys.exit(main(sys.argv))
```

只有直接执行脚本时才运行 main;把 main 的返回值作为进程退出码:

0: 成功;
1: 架构无法识别或找不到 GDB;
2: 参数不足

<div class="blank-gap" style="height:6.00em"></div>

## 演示文件

### GDB主程序基址提取器测试文件

```c
/*
 * gdb_test.c - 打印 `base` gdb 命令从 pwndbg 的 vmmap 中
 * 提取的那三个相同的基址:
 *
 *     base address   可执行文件的加载基址 (该 ELF 的首个映射)
 *     heap base      [heap] 映射的起始地址
 *     libc base      libc.so.6 的首个映射
 *
 * 本程序读取 /proc/self/maps, 而这正是 pwndbg 的 vmmap 所解析的
 * 同一数据源, 因此其输出可与 gdb 命令 1:1 对照:
 *
 *     (gdb) b print_bases
 *     (gdb) r
 *     (gdb) base
 *     (gdb) c
 *
 * 编译: gcc -g -O0 -o gdb_test gdb_test.c
 */

#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* 返回首个路径名包含 `needle` 的映射的起始地址
 * 当 needle == NULL 时, 返回 [heap] 的起始地址
 * /proc/self/maps 已排序, 因此首个命中项即为加载基址 */
static unsigned long maps_start(const char *needle)
{
    ...
}

...

__attribute__((noinline))
static void print_bases(void)
{
    ...
}

/* 在 main() 运行之前创建 [heap] 映射, 使得惯用的
 * `b main` + `r` + `base` 工作流就能看到堆 */
__attribute__((constructor))
static void make_heap(void)
{
    ...
}

int main(void)
{
    print_bases();

    /* 交互式运行时让进程保持存活, 以便 gdb 的 `base`
     * 命令能在同一次运行中继续检查它 */
    ...
}
```

<div class="blank-gap" style="height:4.00em"></div>

### ELF依赖库替换器测试文件

```c
/*
 * libc_demo.c - 演示 libc_patch: 打印当前进程实际加载的 libc
 *
 * 正常用 gcc 编译的程序会引用 __libc_start_main@GLIBC_2.34 (glibc 2.34+),
 * 一旦把 libc 换成 2.25/2.23 就会直接报 "version `GLIBC_2.34' not found"
 * 这里用自定义 _start 代替 crt1.o, 只引用 GLIBC_2.2.5 的老符号, 因此同一个
 * 二进制可以在 2.2x ~ 2.3x 的 glibc 之间反复 patch 做演示
 *
 * build:
 *   gcc -O0 -g -fno-stack-protector -nostartfiles -o libc_demo libc_demo.c
 *
 * demo:
 *   cp libc_demo demo-225
 *   python3 libc_patch_robust.py demo-225 <libc-2.25.so> <ld-2.25.so>
 *   ./demo-225
 */

#define _GNU_SOURCE
#include <gnu/libc-version.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { MAP_EXE, MAP_HEAP, MAP_LIBC };

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int is_libc(const char *path)
{
    const char *name = base_name(path);
    return strncmp(name, "libc", 4) == 0 &&
           (name[4] == '.' || name[4] == '-');
}

static int is_exe(const char *path, const char *exe)
{
    size_t n = strlen(exe);
    return strncmp(path, exe, n) == 0 && (path[n] == '\0' || path[n] == ' ');
}

/* 在 /proc/self/maps 里找第一条命中映射, 返回起始地址, 并可选拷出路径 */
static unsigned long find_map(int kind, const char *exe,
                              char *path_out, size_t cap)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[PATH_MAX + 256];

    if (fp == NULL)
        return 0;

    while (fgets(line, sizeof line, fp) != NULL) {
        unsigned long start;
        char perms[8];
        char path[PATH_MAX] = "";

        if (sscanf(line, "%lx-%*s %7s %*s %*s %*s %4095[^\n]",
                   &start, perms, path) < 2)
            continue;

        if (kind == MAP_HEAP)
            if (strcmp(path, "[heap]") != 0)
                continue;
        if (kind == MAP_LIBC)
            if (!is_libc(path))
                continue;
        if (kind == MAP_EXE)
            if (!is_exe(path, exe))
                continue;

        if (path_out != NULL && path[0] != '\0')
            snprintf(path_out, cap, "%s", path);
        fclose(fp);
        return start;
    }

    fclose(fp);
    return 0;
}

/* 不用 crt1.o 时没有 __libc_start_main, 自己接管入口 */
__asm__(
".global _start\n"
"_start:\n"
"  xor %rbp, %rbp\n"
"  and $-16, %rsp\n"
"  call libc_demo_prepare\n"
"  call main\n"
"  mov %eax, %edi\n"
"  call exit\n"
);

/* 没有 crt1.o 时, 可执行文件自己的 .init_array 不会被执行,
 * 所以由 _start 直接调用: 先 malloc 一次, 让 b main 时 [heap] 已存在 */
__attribute__((used))
void libc_demo_prepare(void)
{
    void *p = malloc(0x40);
    if (p != NULL)
        memset(p, 0, 0x40);
}

int main(void)
{
    char exe[PATH_MAX] = "";
    char libc_path[PATH_MAX] = "";

    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0)
        exe[n] = '\0';

    unsigned long exe_base = exe[0] ? find_map(MAP_EXE, exe, NULL, 0) : 0;
    unsigned long heap_base = find_map(MAP_HEAP, NULL, NULL, 0);
    unsigned long libc_base = find_map(MAP_LIBC, NULL, libc_path, sizeof libc_path);

    printf("%-16s %s\n", "libc version", gnu_get_libc_version());
    printf("%-16s %s\n", "libc file", libc_path[0] ? libc_path : "not found");
    printf("%-16s 0x%lx\n", "base address", exe_base);
    printf("%-16s 0x%lx\n", "heap base", heap_base);
    printf("%-16s 0x%lx\n", "libc base", libc_base);

    /* 交互运行时停住, 方便同时开 gdb 看 vmmap / 记下地址 */
    if (isatty(STDIN_FILENO)) {
        printf("press Enter to exit ...");
        fflush(stdout);
        getchar();
    }

    return 0;
}
```

<div class="blank-gap" style="height:7.00em"></div>
