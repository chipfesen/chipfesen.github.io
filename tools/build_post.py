# -*- coding: utf-8 -*-
"""
把 md/ 下某个归档目录转成可发布的页面。

目录约定:
    md/<文章>/
        <文章>.md          <- 源文件，本脚本不改它
        <文章>_img/        <- 图片目录
        index.md           <- 本脚本生成的发布版

做三件事:
  1. 还原空行排版 —— Markdown 会把连续空行折叠成一个，这里换成带高度的空 div
  2. 图片懒加载 —— 转成 <img loading="lazy">，并写入宽高避免布局跳动
  3. 图片路径 —— 相对路径换成站点绝对路径

用法:
    python tools/build_post.py md/qemu逃逸 --permalink /qemu/
"""
import os
import re
import struct
import sys
import time

BLOG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 每多一个空行增加的高度（em）。1em = 16px
EM_PER_BLANK = 1.0


def image_size(path):
    """读取 PNG / JPEG 的宽高，失败返回 None"""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None

    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        return struct.unpack(">II", data[16:24])

    if data[:2] == b"\xff\xd8":  # JPEG
        i = 2
        n = len(data)
        while i < n - 9:
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                          0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return w, h
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            if i + 4 > n:
                break
            i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
    return None


def convert(src_text, src_dir, img_dir_name, url_prefix):
    lines = src_text.split("\n")
    out = []
    in_code = False
    gaps = 0
    i = 0

    while i < len(lines):
        line = lines[i]

        if line.startswith("```"):
            in_code = not in_code
            out.append(line)
            i += 1
            continue
        if in_code:
            out.append(line)
            i += 1
            continue

        if line.strip() == "":
            j = i
            while j < len(lines) and lines[j].strip() == "":
                j += 1
            n_blank = j - i
            if n_blank >= 2:
                out.append("")
                out.append('<div class="blank-gap" style="height:%.2fem"></div>'
                           % ((n_blank - 1) * EM_PER_BLANK))
                out.append("")
                gaps += 1
            else:
                out.append("")
            i = j
            continue

        out.append(line)
        i += 1

    text = "\n".join(out)
    missing = []

    # 图片：兼容 ./xxx_img/a.png 和 xxx_img/a.png 两种写法
    pattern = re.compile(
        r"!\[([^\]]*)\]\((?:\./)?" + re.escape(img_dir_name) + r"/([^)]+)\)"
    )

    def to_img(m):
        alt, name = m.group(1), m.group(2)
        size = image_size(os.path.join(src_dir, img_dir_name, name))
        if size:
            wh = ' width="%d" height="%d"' % size
        else:
            wh = ""
            missing.append(name)
        return ('<img src="%s%s" alt="%s"%s loading="lazy" decoding="async" />'
                % (url_prefix, name, alt.replace('"', "&quot;"), wh))

    text, n_img = pattern.subn(to_img, text)

    # 正文首个 H1 与页面 title 重复，去掉
    text, n_h1 = re.subn(r"^#\s+[^\n]*\n", "", text, count=1, flags=re.M)

    return text, gaps, n_img, n_h1, missing


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return

    rel_dir = sys.argv[1].strip("/\\")
    permalink = None
    args = sys.argv[2:]
    for k, a in enumerate(args):
        if a == "--permalink" and k + 1 < len(args):
            permalink = args[k + 1]

    # 注意：Git Bash(MSYS) 会把 /qemu/ 这种参数自动转换成 D:/xxx/qemu/。
    # 这里只取最后一段，还原成 /xxx/ 形式的 URL 路径。
    if permalink:
        seg = permalink.replace("\\", "/").rstrip("/").split("/")[-1]
    else:
        seg = os.path.basename(rel_dir)
    permalink = "/%s/" % seg

    src_dir = os.path.join(BLOG, rel_dir)
    if not os.path.isdir(src_dir):
        print("目录不存在: %s" % src_dir)
        return

    # 找源 md（排除 index.md）和图片目录
    src_md = None
    img_dir = None
    for name in sorted(os.listdir(src_dir)):
        p = os.path.join(src_dir, name)
        if name.lower().endswith(".md") and name != "index.md":
            src_md = p
        elif os.path.isdir(p) and ("img" in name.lower() or name.lower().startswith("image")):
            img_dir = name

    if not src_md:
        print("未找到源 md: %s" % src_dir)
        return
    if not img_dir:
        print("未找到图片目录: %s" % src_dir)
        return

    with open(src_md, encoding="utf-8") as fh:
        src = fh.read()

    # 标题取正文第一个 H1
    m = re.search(r"^#\s+(.+?)\s*$", src, re.M)
    title = m.group(1).strip() if m else os.path.splitext(os.path.basename(src_md))[0]

    # 日期取源文件修改时间
    ts = time.localtime(os.path.getmtime(src_md))
    date_str = time.strftime("%Y-%m-%d %H:%M:%S +0800", ts)

    url_prefix = "/%s/%s/" % (rel_dir.replace("\\", "/"), img_dir)
    body, gaps, n_img, n_h1, missing = convert(src, src_dir, img_dir, url_prefix)

    front = (
        "---\n"
        "layout: post\n"
        'title: "%s"\n'
        "date: %s\n"
        "permalink: %s\n"
        "toc: true\n"
        "copy_code: true\n"
        "---\n\n" % (title.replace('"', '\\"'), date_str, permalink)
    )

    dst = os.path.join(src_dir, "index.md")
    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(front + body.lstrip("\n"))

    print("源文件:   %s" % src_md)
    print("标题:     %s" % title)
    print("日期:     %s" % date_str)
    print("链接:     %s" % permalink)
    print("图片目录: %s/  (%d 个文件)" % (img_dir, len(os.listdir(os.path.join(src_dir, img_dir)))))
    print("图片改写: %d 处 -> %s" % (n_img, url_prefix))
    print("空行占位: %d 处" % gaps)
    print("去掉正文 H1: %d 处" % n_h1)
    if missing:
        print("未读到尺寸: %s" % ", ".join(missing))
    print("输出:     %s (%.1f KB)" % (dst, os.path.getsize(dst) / 1024))


if __name__ == "__main__":
    main()
