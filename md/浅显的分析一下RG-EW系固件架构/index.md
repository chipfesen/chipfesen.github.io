---
layout: post
title: "浅显的分析一下RG-EW系固件架构"
date: 2026-12-13 23:03:29 +0800
permalink: /rg-ew-arch/
toc: true
copy_code: true
---

## 前言

> 本文是对该固件的架构浅显的分析一下,十月份的时候运气好第一次挖漏洞便挖到了锐捷的一个家用路由器的认证绕过高危漏洞,不过目前厂家还未修复完成,因此目前先对其架构来进行分析,本文不涉及到漏洞具体情况

IoT 固件安全的核心在于识别固件中的漏洞(如硬编码凭证、缓冲区溢出、不安全更新机制)并通过静态分析、动态仿真、模糊测试、加密验证和安全开发流程(SDL)进行系统化防护,研究显示,固件漏洞主要来自默认凭证、过时组件和不安全接口,常用工具包括 Binwalk、IDA Pro、QEMU、AFL++ 等

在 IoT(物联网)里,固件(Firmware)指嵌入在设备硬件中的底层软件,通常存放在单片机/SoC 的 Flash、ROM 或嵌入式存储中,负责让硬件“跑起来”并完成特定功能

而家用路由器中的固件,就是运行在路由器硬件上的嵌入式操作系统和配套软件集合,通常基于 Linux,它决定路由器如何启动、如何驱动无线/有线网卡、如何分配 IP、如何转发数据、如何提供管理页面和安全功能

<div class="blank-gap" style="height:2.00em"></div>

**术语表**

| 术语               | 解释                                                |
| ------------------ | --------------------------------------------------- |
| **U-Boot**         | 引导加载器,加载内核                                 |
| **uImage**         | U-Boot 内核镜像格式(64 字节头 + 数据)               |
| **Squashfs**       | 只读压缩文件系统,固件根常用                         |
| **overlay**        | 可写层,叠在只读根上,保存配置/改动                   |
| **mtd**            | Flash 分区抽象,`/proc/mtd` 可看                     |
| **procd**          | OpenWrt 的 init/进程监督                            |
| **ubus**           | OpenWrt 的进程间消息总线                            |
| **UCI**            | OpenWrt 的统一配置接口                              |
| **LuCI**           | OpenWrt 的 Lua Web 框架                             |
| **CGI**            | Web 服务器把请求交给外部程序                        |
| **SGI/unifyframe** | 锐捷自研的设备 RPC/转发层                           |
| **ctype**          | SGI 调用类型:  ac_config/dev_config/dev_sta/dev_cap |
| **sysauth**        | LuCI 节点的“是否需要认证”属性                       |
| **session**        | LuCI 会话,文件在 `/tmp/luci-sessions`               |
| **factory-mode**   | 工厂模式,放宽防火墙、启动工厂服务                   |
| **develop-mode**   | 开发模式,允许 dropbear 等调试入口                   |
| **sysupgrade**     | OpenWrt 的升级/备份/恢复工具                        |

<div class="blank-gap" style="height:2.00em"></div>

## 固件

### 1.下载固件

该漏洞的固件版本为`RG-EW系列EW_3.0(1)B11P380正式版本`,在[官网](https://www.ruijie.com.cn/fw/rj/292325/)可下载到,是未加密的

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/1_ruijie_ew1300g.png" alt="1_ruijie_ew1300g" width="1915" height="853" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

该固件大致可分为三层:

```txt
┌─────────────────────────────────────────────────────────┐
│ 管理面(Management Plane)                                 │
│   lighttpd + LuCI(Lua CGI)  ← 浏览器                     │
│   mqtt / mqlink / 云平台    ← 远程管理                    │
├─────────────────────────────────────────────────────────┤
│ 控制面(Control Plane)                                    │
│   ubus(进程间消息)                                       │
│   UCI(统一配置)                                          │
│   unifyframe-sgi / uf_sys(锐捷设备 RPC)                  │
│   procd(进程监督)                                        │
├─────────────────────────────────────────────────────────┤
│ 数据面(Data Plane)                                       │
│   netifd(接口) → firewall(iptables) → dnsmasq(DHCP/DNS)  │
│   bridge/VLAN、hwnat、shortcut-fe(转发加速)              │
└─────────────────────────────────────────────────────────┘
```

管理面改配置 → 控制面把配置下发 → 数据面按配置转发

例如:  Web 页面改 LAN IP,最终是 `uci set network.lan.ipaddr=...` + `uci commit`,然后 `reload_config`/`procd` 通知 `netifd` 重新配置接口;`firewall`、`dnsmasq` 再按新配置工作

<div class="blank-gap" style="height:2.00em"></div>

下载后的固件是压缩包形式,我们需要解压,直接使用tar解压的话由于名字中有括号会导致解压失败,所以我们要改名后再解压

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/2_tar_error.png" alt="2_tar_error" width="920" height="61" loading="lazy" decoding="async" />

```bash
tar -xzf EW_3.0_1_B11P380_EW1300G_13192711.tar.gz
```

<div class="blank-gap" style="height:2.00em"></div>

解压出来的`EW_3.0_1_B11P380_EW1300G_13192711_install.bin`文件就是我们需要的(我将括号改为了下划线),继续使用binwalk提取

```bash
binwalk -Me EW_3.0_1_B11P380_EW1300G_13192711_install.bin
```

<div class="blank-gap" style="height:2.00em"></div>

对 `EW_3.0_1_B11P380_EW1300G_13192711_install.bin` 执行`binwalk`时我们可以看到:

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/3_binwalk_1.png" alt="3_binwalk_1" width="1649" height="798" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/4_binwalk_2.png" alt="4_binwalk_2" width="1649" height="786" loading="lazy" decoding="async" />

| 偏移       | 内容                             | 说明                                        |
| ---------- | -------------------------------- | ------------------------------------------- |
| `0x0`      | U-Boot legacy uImage 头(64 字节) | 内核镜像头                                  |
| `0x40`     | LZMA 压缩的内核                  | `Linux-3.10.108`,MIPS,加载地址 `0x81001000` |
| `0x269165` | Squashfs 4.0(xz)                 | 根文件系统,约 4.66 MB,1822 个 inode         |

也就是说这个 `install.bin` 不是一个完整的 Flash 全镜像,而是“内核 uImage + 根文件系统 Squashfs”的拼接,真机烧录时,U-Boot/升级程序会把它们分别写到 `kernel`、`rootfs` 等 mtd 分区

<div class="blank-gap" style="height:4.00em"></div>

### 2.分析文件结构

解压后我们可以看到文件夹如图所示

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/5_squashfs-root.png" alt="5_squashfs-root" width="711" height="182" loading="lazy" decoding="async" />

| 名称               | 是什么                                                       |
| ------------------ | ------------------------------------------------------------ |
| `40`               | binwalk 从原始 `.bin` 文件偏移 40 字节处识别到的文件,对应上面的LZMA 压缩的内核 |
| `40.7z`            | 上面的 `40` 被识别为 7z 压缩包后重命名的文件                 |
| `_40.extracted/`   | binwalk 对 `40.7z` 进行递归解压(`-M` 参数的作用)后生成的目录,里面是 7z 解压出来的内容 |
| `269165.squashfs`  | binwalk 从原始 `.bin` 文件偏移 269165 字节处识别到的 SquashFS 文件系统镜像,原样提取出来 |
| `squashfs-root/`   | binwalk 调用 `unsquashfs`/`sasquatch` 把 `269165.squashfs` 解压后的根文件系统目录 |
| `squashfs-root-0/` | 此处是空文件夹,不用管                                        |

```
EW_3.0_1_...install.bin
├── [偏移 40]      → 40.7z
│                      └── _40.extracted/   ← 7z 解压内容
│
└── [偏移 269165]  → 269165.squashfs
                       └── squashfs-root/   ← 真正的根文件系统
```

<div class="blank-gap" style="height:4.00em"></div>

进入`squashfs-root`文件夹

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/6_squashfs-root.png" alt="6_squashfs-root" width="1042" height="255" loading="lazy" decoding="async" />

| 目录 | 作用 | 这个固件里的实际内容 |
| --- | --- | --- |
| bin | 基本命令 | 只有一个 392KB 的 busybox 和指向它的软链(ash、ls、cp…),加上 hwnat、hwnat_tool、login.sh 等 5 个独立文件 |
| dev | 设备节点 | 空,运行期由 devtmpfs/mdev 填 |
| etc | 配置 + 启动脚本(1.7M / 324 文件) | init.d/ 50 多个服务(lighttpd、dnsmasq、firewall、mqtt、quagga、apmgr…)、config/ UCI 配置、rg_config/ 厂商 JSON 配置、preinit/、passwd、device_info、firstboot.conffiles |
| lib | 共享库 + 框架脚本 | uClibc 全家桶、libubox/libubus/libuci/libfstools/libiwinfo,以及 OpenWrt 的 /lib/{config,functions,preinit,netifd,upgrade,netifd} 脚本 |
| media | 通用挂载点 | 空 |
| mnt | 通用挂载点 | 空 |
| overlay | overlayfs 的 upper 可写层 | 空,运行期在这里挂 jffs2,和 /rom 合并成 / |
| proc | 内核伪文件系统挂载点 | 空 |
| rom | squashfs 挂载点 | 只有一个:  “firstboot 之后 / 是 jffs2,/rom 是 squashfs” |
| root | root 家目录(passwd 里 root:/root:/bin/ash) | 空 |
| sbin | 系统管理程序 | init(会 exec /sbin/procd)、mount_root(fstools,负责 overlay)、firstboot、jffs2reset、hotplug-call、kmodloader,以及厂商的 apmgr、led_core.elf、log_mng、config_update*.sh |
| sys | 内核伪文件系统挂载点 | 空 |
| tmp | tmpfs 内存盘(1777) | 打包时残留了 dev_mode、topology_internal,属构建痕迹 |
| usr | 应用层(13M,最大) | usr/sbin 全是业务脚本(dhcpmon、config_update、crontab 任务、dev_cap…),usr/lib 有 libhttpd、libcurl、libmosquitto、liblua、libjson-c,usr/share 有 zoneinfo 等 |
| www | Web 界面(3.8M) | lighttpd 的 document-root:cgi-bin/luci(LuCI)、luci-static/eweb-ehr(Reyee 前端资源)、做浏览器兼容跳转、e/index.htm 跳到 /cgi-bin/luci 登录页 |
| var | —— | 是符号链接 → /dev/null |

<div class="blank-gap" style="height:4.00em"></div>

**只读根 + overlay + tmpfs**

运行时文件系统通常是这样叠的：

```
/            → Squashfs 只读根(/rom 是它的备份/参考)
/overlay     → 可写层,保存 /etc/config 的修改、dropbear key 等
/tmp         → tmpfs,重启即失
/var         → 固件里是 -> /dev/null(厂商设计),运行时由脚本/挂载处理
```

因此修改改 `/etc/config` 后要 `uci commit`,否则只在内存里;`/tmp` 里的东西重启就丢失,包括会话、日志、锁文件、上传的临时文件

<div class="blank-gap" style="height:4.00em"></div>

## 启动链

### 真机启动链

越靠上越底层、越早执行;越靠下越靠近应用层、越晚执行

```
BootROM
 → U-Boot (flash 0x0,128K)          读 firmware 分区,uImage CRC 校验,bootm
   → Linux 3.10.108 (LZMA uImage, load 0x81001000,含 7.8KB 空 initramfs)
     → mount root=/dev/mtdblock5 (squashfs) + rootfs_data(mtdblock6) 待挂
       → /sbin/init  ──(PREINIT 未设)──→ /etc/preinit (fork 子进程)
         → /lib/preinit/* 顺序执行:
            01 product_info → /tmp/rg_device/
            05 factory-mode / develop-mode → /tmp/develop_mode
            80 mount_root: rootfs_data→/overlay,overlayfs move 到 /
            99 rg_device_info_check
       → /sbin/init (第二次) ──exec──→ /sbin/procd  → PID 1
         → procd 起 /sbin/ubusd,解析 /etc/inittab
           → rcS: /etc/rc.d/S* 按文件名排序
              S00 product_info / rg-passwd / sysfixtime
              S10 boot / klogd / syslogd / upgrade_compat
              S11 wifi, sysinfo,sysctl
              S13 rg_sys (insmod)
              S19 unifyframe-sgi / network_check / wireless_bridge
              S20 network(netifd),vlan_ref
              S21 firewall,rg_led
              S22 dnsmasq,arp_static
              S24 dropbear(仅 develop_mode),wireless_conf_init
              S29 easydisc → S30 mqtt
              S50 frame_init / lighttpd / stad
              S65 rg_task → S68 shortcut-fe
              S80 mosquitto / rcgamed
              S88 apmgr
              S90/91 ip_conflict_check / hwnat / user_list
              S95 done (rc.local) → S98 sysntpd
              S99 cls-sshd / config_update / cron / factory / ...
                  zzz_system_recovery_init / zzzzzz_up_init_finist
           → ttyS1 askfirst: /bin/login
```

| 层级                                 | 含义                                                         |
| ------------------------------------ | ------------------------------------------------------------ |
| **BootROM**                          | 芯片内部固化的最底层启动代码,上电后最先执行,负责从 Flash 加载下一级引导程序 |
| **U-Boot**                           | 引导加载器,初始化内存/外设,加载并启动 Linux 内核             |
| **Linux 3.10.108**                   | 内核启动,挂载根文件系统,执行第一个用户态程序                 |
| **`/etc/preinit`**                   | OpenWrt 风格的早期用户态初始化脚本,做硬件检测、MAC 设置、挂载 overlay、判断恢复模式等 |
| **preinit hooks**                    | preinit 里按顺序执行的一系列 hook 函数(硬件信息、MAC、mount_root、恢复配置......) |
| **`/sbin/init`(procd 的 init 阶段)** | 内核启动的 1 号进程,OpenWrt 用 procd 作为 init,接管后续服务启动 |
| **`/etc/rc.d/S\*`**                  | 按编号顺序执行的启动脚本链接,编号越小越早启动                |
| **S10 ~ S99**                        | 各个具体服务:  基础配置、厂商框架、网络、防火墙、DNS、SSH、云管理、Web、AP 管理等 |

<div class="blank-gap" style="height:6.00em"></div>

#### preinit 阶段

```
/etc/preinit
  boot_run_hook preinit_essential        # 本固件无注册者,空跑
  boot_run_hook preinit_main             # 13 个钩子,按文件名 glob 序执行
   01_setup_rg_device_info     product_info→ProductID, 解 /sbin/hw/{hwconfig,rg-factory}.tar.gz → /tmp/rg_device/
   02_default_set_state        载入 /etc/diag.sh(本机是空实现 set_state(){ :; })
   02_preinit_do_capacity.sh   把 /etc/capacity/capacity.json 拷进 /tmp/rg_device/(依赖 01 建目录)
   03_preinit_do_ramips.sh     ramips_board_detect → /tmp/sysinfo/board_name
   04_handle_checksumming      板级 checksum 修复(本板空转)
   05_detect_factory_mode      product_info 的 factory-mode/develop-mode → /tmp/factory-mode、/tmp/develop_mode
   05_set_iface_mac_ramips     按 rg_device.json 的 eth 数量 + product_info 的 ethaddr 设 MAC
   07_set_preinit_iface_ramips ifconfig eth0 up(预置网络口)
   10_sysinfo                  写 /tmp/sysinfo/{board_name,model}
   70_initramfs_test           INITRAMFS 分支判断(空转)
   80_mount_root               mount_root/mount_root2 → overlayfs 切根；随后
                                 boot_run_hook preinit_mount_root(无注册者)
                                 /sysupgrade.tgz 解密恢复配置
                                 /overlay 空 → touch .reset_factory
   85_waninfo_set              生成 /tmp/waninfo.json(sys_mac / ethaddr)
   99_rg_device_info_check     校验 /tmp/rg_device/rg_device.json 与 /sbin/hw/<pid>/ 是否一致,不一致则回滚
```

<div class="blank-gap" style="height:2.00em"></div>

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/7_preinit.png" alt="7_preinit" width="965" height="351" loading="lazy" decoding="async" />

`/etc/preinit` 会跑 `/lib/preinit/*` 里的 hook,和架构理解最相关的几个如下所示:

| hook                          | 作用                                                         |
| ----------------------------- | ------------------------------------------------------------ |
| `01_setup_rg_device_info`     | 从 `product_info` 读 `ProductID`,解压 `/sbin/hw/hwconfig.tar.gz`,把对应型号的 `rg_device.json` 落到 `/tmp/rg_device/` |
| `02_default_set_state`        | 初始化 LED/状态                                              |
| `02_preinit_do_capacity.sh`   | 拷贝 `capacity.json` 到 `/tmp/rg_device/`                    |
| `03_preinit_do_ramips.sh`     | ramips 板级检测                                              |
| `05_detect_factory_mode`      | 读 `product_info` 的 `factory-mode`/`develop-mode`,创建 `/tmp/factory-mode`、`/tmp/develop_mode` |
| `05_set_iface_mac_ramips`     | 读 `ethaddr`,按 `rg_device.json` 给接口设 MAC                |
| `07_set_preinit_iface_ramips` | 起 preinit 网口                                              |
| `10_sysinfo`                  | 设备树信息                                                   |
| `80_mount_root`               | 挂载 overlay;处理 `sysupgrade.tgz` 配置恢复;检查 `/overlay` 是否为空(恢复出厂) |
| `85_waninfo_set`              | 生成 WAN MAC 信息 `/tmp/waninfo.json`                        |
| `99_rg_device_info_check`     | 校验/修正 `/tmp/rg_device/rg_device.json`                    |

<div class="blank-gap" style="height:2.00em"></div>

其中的 `80_mount_root` 把“启动”和“升级/恢复”连在了一起

```sh
#!/bin/sh
do_mount_root() {
	cat /proc/cpuinfo | grep 7623
	if [ "$?" == "0" ]; then
		mount_root2
	else
		mount_root
	fi
	boot_run_hook preinit_mount_root
	[ -f /sysupgrade.tgz ] && {
		echo "- config restore -"
		cd /
		mv sysupgrade.tgz /tmp
		/usr/sbin/rg_crypto dec -t B -in "/tmp/sysupgrade.tgz" | tar  xzf -  -C / 
		if [ $? -ne 0 ]; then
			tar xzf /tmp/sysupgrade.tgz
		else
			echo "- restore config success -"
		fi
		rm -f /tmp/sysupgrade.tgz
		touch /etc/.upgrade_compat_flag
		sync
	}
        if [ -f /etc/config/.reset_factory ]; then
		echo "/etc/config/.reset_factory exist, restore factory again"                                                                       
                rm -rf /overlay/*
                rm -rf /etc/config/.reset_factory
                sync
                reboot -f
        else
                if [ "`ls /overlay/`" == "" ]; then
                        touch /etc/config/.reset_factory
                        echo "restore factory mode, touch /etc/config/.reset_factory"
                        sync
                fi
        fi                                                                                        
}                                                                                                
[ "$INITRAMFS" = "1" ] || boot_hook_add preinit_main do_mount_root
```

这段脚本是 preinit 阶段“挂根 + 配置恢复 + 恢复出厂”的核心,作用如下:

​	按 CPU 平台选择 overlay 挂载方式
​	升级后解密并恢复用户配置
​	用两阶段标记-重启机制执行恢复出厂
​	将自身注册进 `preinit_main` hook 链

<div class="blank-gap" style="height:4.00em"></div>

##### 函数入口与平台分支

```sh
do_mount_root() {
	cat /proc/cpuinfo | grep 7623
	if [ "$?" == "0" ]; then
		mount_root2
	else
		mount_root
	fi
```

`grep 7623` 判断是不是 MTK MT7623 平台(7623 是联发科的一款路由/网关 SoC)

是 7623 → 调 `mount_root2`;否则 → 调标准 `mount_root`

说明该固件至少支持两类硬件平台,overlay 挂载逻辑不同

<div class="blank-gap" style="height:4.00em"></div>

```sh
	boot_run_hook preinit_mount_root
```

挂载根之后,再跑一组名为 `preinit_mount_root` 的 hook(OpenWrt 的 hook 机制,其他脚本可往这个 hook 里注册函数)

<div class="blank-gap" style="height:4.00em"></div>

##### 升级后恢复配置

```sh
	[ -f /sysupgrade.tgz ] && {
		echo "- config restore -"
		cd /
		mv sysupgrade.tgz /tmp
		/usr/sbin/rg_crypto dec -t B -in "/tmp/sysupgrade.tgz" | tar xzf - -C /
		if [ $? -ne 0 ]; then
			tar xzf /tmp/sysupgrade.tgz
		else
			echo "- restore config success -"
		fi
		rm -f /tmp/sysupgrade.tgz
		touch /etc/.upgrade_compat_flag
		sync
	}
```

流程:

​	检测 `/sysupgrade.tgz` 存在 → 进入恢复配置分支

​	`cd /`,`mv` 到 `/tmp`(根是只读 squashfs,`/tmp` 可写)

​	`rg_crypto dec -t B` 解密 → 管道给 `tar xzf - -C /` 解压到根

​	失败回退:  `tar xzf /tmp/sysupgrade.tgz`(因为前面 `cd /` 了,等价于解压到 `/`)

​	删除临时包,`touch /etc/.upgrade_compat_flag` 标记升级兼容完成,`sync` 落盘

<div class="blank-gap" style="height:4.00em"></div>

##### 两阶段恢复出厂

```sh
	if [ -f /etc/config/.reset_factory ]; then
		echo "/etc/config/.reset_factory exist, restore factory again"
		rm -rf /overlay/*
		rm -rf /etc/config/.reset_factory
		sync
		reboot -f
	else
		if [ "`ls /overlay/`" == "" ]; then
			touch /etc/config/.reset_factory
			echo "restore factory mode, touch /etc/config/.reset_factory"
			sync
		fi
	fi
```

逻辑是两阶段、靠重启完成:

| 阶段              | 条件                                    | 动作                                            |
| ----------------- | --------------------------------------- | ----------------------------------------------- |
| **阶段 A (标记)** | `/overlay` 为空,且没有 `.reset_factory` | `touch /etc/config/.reset_factory`,写进 overlay |
| **阶段 B (执行)** | 下次启动发现 `.reset_factory` 存在      | 清空 `/overlay/*`、删 flag、`sync`、`reboot -f` |

这样设计的原因:  清空 overlay 不能当场完成(因为overlay 正在使用),所以先打标记,重启后在新一轮 preinit 里执行清空,再重启一次让空 overlay 生效

<div class="blank-gap" style="height:4.00em"></div>

##### hook 注册

```sh
[ "$INITRAMFS" = "1" ] || boot_hook_add preinit_main do_mount_root
```

`INITRAMFS=1` 时(initramfs 恢复/首次启动环境)不注册这个 hook

否则把 `do_mount_root` 注册到 `preinit_main` 这个 hook 链,由 `/etc/preinit` 在主流程中调用

<div class="blank-gap" style="height:4.00em"></div>

#### procd阶段

procd是使用C语言编写的OpenWrt进程管理服务,它作为守护进程运行,主要负责监控系统中的各类进程,确保异常退出的进程能够被重新启动,同时管理进程的启动顺序和状态

<div class="blank-gap" style="height:2.00em"></div>

##### init

此处我们反编译的不是常驻的 `/sbin/procd`,而是 procd 源码树里 `initd/init.c` 编出来的 `/sbin/init`,属于PID 1 的第一阶段程序;它做完早期挂载、加载 boot 模块、拉起 preinit 后,会 `exec` 成真正的 `/sbin/procd`,`ftext` 就是 `main()`(`_ftext` 是 uClibc 链接脚本里 .text 起点的符号,IDA 顺着这个符号命的名)

对照了上游仓库,发现这段代码与 procd 2014-06-04 的 commit `1dbd229` 到 2014-10-06 之间的快照几乎逐行一致,所以是 OpenWrt 14.07 / Barrier Breaker 时代的代码

上游源码对照：[initd/init.c](https://gogs.librecmc.org/OWEALS/procd/src/commit/1dbd229aa7a9100b2793024d01385b91015cd700/initd/init.c)、[initd/early.c](https://gogs.librecmc.org/OWEALS/procd/src/commit/1dbd229aa7a9100b2793024d01385b91015cd700/initd/early.c)、[initd/mkdev.c](https://gogs.librecmc.org/OWEALS/procd/src/commit/1dbd229aa7a9100b2793024d01385b91015cd700/initd/mkdev.c)、[initd/preinit.c](https://gogs.librecmc.org/OWEALS/procd/src/commit/1dbd229aa7a9100b2793024d01385b91015cd700/initd/preinit.c)

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/8_procd.png" alt="8_procd" width="1006" height="653" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

启动链路

```txt
内核 → /sbin/init（PREINIT 未设，但 init 不检查它）
         └─ preinit(): setenv PREINIT=1 → /bin/sh /etc/preinit
  main()
   ├─ sigaction(SIGTERM / SIGUSR1 / SIGUSR2) → reboot 处理器
   ├─ early()          挂 /proc /sys /tmp /dev;mkdev 重建 /dev 节点;绑控制台
   ├─ cmdline()        解析 init_debug=N → 全局 debug
   ├─ watchdog_init(1) ← 空桩,只 getenv("WDTFD")
   ├─ fork → /sbin/kmodloader /etc/modules-boot.d/   然后阻塞 waitpid
   ├─ uloop_init()
   ├─ preinit()
   │    ├─ fork → /sbin/procd -h /etc/hotplug-preinit.json   (plugd)
   │    └─ PREINIT=1;fork → /bin/sh /etc/preinit
   └─ uloop_run()
         └─ preinit 退出 → spawn_procd()
              ├─ kill(plugd_pid, SIGKILL)
              ├─ /tmp/sysupgrade 存在 → while(1) sleep(1)
              ├─ unsetenv INITRAMFS / PREINIT
              ├─ WDTFD 分支(watchdog_fd()=NULL,不会执行)
              └─ exec /sbin/procd     ← PID 1 就地变身
```

`/etc/preinit` 的两段式设计是 OpenWrt 的固定套路:  脚本开头有一句 `[ -z "$PREINIT" ] && exec /sbin/init`,所以它被内核/initramfs 直接当 init 跑时会立刻交给 `/sbin/init`;而 procd 的 `preinit()` 再以 `PREINIT=1` 跑第二遍,这一遍才执行 `preinit_essential`、`preinit_main`、`failsafe`、`mount_root` 这些 hook(见 [base-files/etc/preinit](https://github.com/openwrt/openwrt/blob/master/package/base-files/files/etc/preinit))

<div class="blank-gap" style="height:2.00em"></div>

###### main(0x400F30, _ftext)

我们结合源码分析,可以发现`sa_shutdown` 的结构在 0x4129D0,内容是 `{flags=8, handler=0x4012A0, …}`

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/9_procd_init_main.png" alt="9_procd_init_main" width="1919" height="950" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/10_procd_init_sigaction.png" alt="10_procd_init_sigaction" width="421" height="315" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/11_procd_init_sigaction.png" alt="11_procd_init_sigaction" width="403" height="120" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/12_procd_init_sa_shutdown.png" alt="12_procd_init_sa_shutdown" width="878" height="254" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

MIPS 的 `struct sigaction` 是 `sa_flags` 在前(这点和 x86 不同),而 MIPS 的 `SA_SIGINFO` 正好是 8,所以三个信号都带 `SA_SIGINFO`,处理器是 `signal_shutdown`:

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/13_signal_shutdown.png" alt="13_signal_shutdown" width="384" height="263" loading="lazy" decoding="async" />

MIPS 上 15/16/17 = `SIGTERM` / `SIGUSR1` / `SIGUSR2`(x86 的 16/17 是 STKFLT/CHLD,不能照搬),也就是说任何能向 1 号进程发这三个信号的人(root)都能让设备硬重启

kmodloader:  `fork` 后子进程 `execvp("/sbin/kmodloader", {"/sbin/kmodloader","/etc/modules-boot.d/",NULL})`;`debug<3` 时先把 0/1/2 重定向到 `/dev/null`;失败 `exit(-1)`,父进程阻塞 `waitpid(pid, 0, 0)`

因此上游 2014-11 之所以把它改成 `120 × 10ms` 的 `WNOHANG` 轮询 + `watchdog_ping()`,就是因为模块多的时候 kmodloader 会超过看门狗超时,而这个固件不仅还是阻塞等待,看门狗本身还被桩掉了,所以真卡住就是永久卡住,只能断电

<div class="blank-gap" style="height:4.00em"></div>

###### early_(0x4013A0)

只有 `getpid()==1` 才执行。挂载与常量：

| 调用                                                       | 常量 | 含义                            |
| ---------------------------------------------------------- | ---- | ------------------------------- |
| `mount("proc","/proc","proc",1024,0)`                      | 1024 | `MS_NOATIME`                    |
| `mount("sysfs","/sys","sysfs",1024,0)`                     | 1024 | `MS_NOATIME`                    |
| `mount("tmpfs","/tmp","tmpfs",1030,0)`                     | 1030 | `MS_NOATIME\|MS_NODEV\|MS_NOSUID` |
| `mount("tmpfs","/dev","tmpfs",1024,"mode=0755,size=512K")` | 512K | 盖掉内核 devtmpfs               |
| `mount("devpts","/dev/pts","devpts",1024,"mode=600")`      |      |                                 |

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/14_early.png" alt="14_early()" width="785" height="682" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

`mkdir(0777)` 实际会被 PID1 默认 umask 022 削成 0755(上游 2016 年才显式写 0755)

**`mkdev("\*", 0600)`**(0x401BF4 → 0x401960):

​	`chdir("/dev")`;`malloc(strlen(name)+2)`,`pattern = "*" + name`,所以这里拼出来是 `"**"`;

​	`find_devs(1)` 扫 `/sys/dev/block`,`find_devs(0)` 扫 `/sys/dev/char`;

​	对每个 `major:minor` 软链 `readlink`,用 `fnmatch` 匹配,命中就 `umask(0); mknod(basename, S_IFCHR|0600, makedev(...))`;

​	`"**"` 匹配一切,所以它把 sysfs 里能看到的设备全部按 0600 重建

`mknod("/dev/null", 0666, makedev(1,3))`:  `438=0666`、`259=(1<<8)|3`(MIPS 旧 dev 编码),由于上一步已经用 `S_IFCHR|0600` 建过 `/dev/null`,这条调用只会 `EEXIST`(返回值也没人看),最终 /dev/null 是 0600,由于这条 `mknod` 的 mode 少了 `S_IFCHR`,Linux 会把 `(mode & S_IFMT)==0` 当普通文件处理,万一 mkdev 没建出来,`/dev/null` 会变成一个普通文件,往它写数据会写进 512K 的 tmpfs,init 没有导入 `chmod`,之后也没有别的地方纠正权限

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/15_early.png" alt="15_early()" width="615" height="198" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/16_sub_401BF4.png" alt="16_sub_401BF4" width="584" height="520" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

控制台打不开时不重定向,fd 保持内核继承的状态

```c
setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);   // 厂商值,不是 2014 上游值
if (stat("/dev/console", &st)) { 只打日志 }
else { fd = open("/dev/console", O_RDWR); 
      if (fd<0) fd = open("/dev/null", O_RDWR);
       dup2(fd,0..2); 
      if (fd>=3) close(fd); }
LOG("Console is alive\n");
```

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/17_path.png" alt="17_path" width="796" height="420" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

###### cmdline_(0x4012EC)

`debug` 就是反编译里那个 `::n3`:  `<3` 让 kmodloader 静默,`>=4` 打印 preinit pid,之后还会被 `spawn_procd` 塞进 `DBGLVL` 传给 procd, `read()` 不检查返回值是上游同款的老问题(2014-10 被换成通用 `get_cmdline_val()` 时一起消失)

```c
fd = open("/proc/cmdline", O_RDONLY);
v3[read(fd, v3, 1023)] = 0;              // read 返回值没检查：-1 时写 v3[-1]
close(fd);
regcomp(&re, "init_debug=([0-9]+)", REG_EXTENDED);   // 1 = REG_EXTENDED
if (!regexec(&re, v3, 2, matches, 0)) {
    v3[matches[1].rm_eo] = 0;
    debug = atoi(&v3[matches[1].rm_so]);
}
regfree(&re);
```

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/18_sub_4012EC.png" alt="18_sub_4012EC" width="1009" height="607" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:4.00em"></div>

###### preinit_(0x401784)

`plugd` 的 argv 数组在 .rodata 0x402370

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/19_off_402370.png" alt="19_off_402370" width="1114" height="670" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/20_off_402370.png" alt="20_off_402370" width="960" height="194" loading="lazy" decoding="async" />

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/21_off_402370.png" alt="21_off_402370" width="872" height="80" loading="lazy" decoding="async" />

结合起来是

```
{ "/sbin/procd", "-h", "/etc/hotplug-preinit.json", NULL }
```

也就是说 plugd 不是独立程序,而是 `/sbin/procd` 的 `-h`(hotplug)模式,同目录 procd 里能看到 `run as hotplug daemon` 的 usage 字符串,正好对应

<div class="blank-gap" style="height:2.00em"></div>

流程:

```c
LOG("- preinit -");
plugd_proc.cb = plugd_proc_cb;  
plugd_proc.pid = fork();
  子：execvp(plug); 失败 ERROR + exit(-1)
  父：uloop_process_add(&plugd_proc);        // 单参,反编译的0x400000 是伪影
setenv("PREINIT", "1", 1);
preinit_proc.cb = spawn_procd;  
preinit_proc.pid = fork();
  子：execvp("/bin/sh", {"/bin/sh","/etc/preinit",NULL}); 失败 ERROR + exit(-1)
  父：uloop_process_add(&preinit_proc);
      if (debug>=4) DEBUG(4, "Launched preinit instance, pid=%d\n");
```

```c
int sub_401784()
{
  int v0; // $v0
  const char *procd:_Failed_to_start_plugd_n; // $a0
  const char *procd:_Failed_to_start_new_plugd_instance_n; // $a0
  int v3; // $v0
  int result; // $v0
  char *_sbin_kmodloader[4]; // [sp+20h] [-24h] BYREF
  char *_sbin_kmodloader_1[5]; // [sp+30h] [-14h] BYREF

  _sbin_kmodloader_1[0] = "/bin/sh";
  _sbin_kmodloader_1[1] = "/etc/preinit";
  _sbin_kmodloader_1[2] = 0;
  memcpy(_sbin_kmodloader, &off_402370, sizeof(_sbin_kmodloader));// "/sbin/procd"
  syslog(0, "- preinit -\n");
  fputs("procd: - preinit -\n", stderr);
  psub_4015F0 = (int)sub_4015F0;
  v0 = fork();
  dword_412A90 = v0;
  if ( !v0 )
  {
    execvp(_sbin_kmodloader[0], _sbin_kmodloader);
    syslog(0, "Failed to start plugd\n");
    procd:_Failed_to_start_plugd_n = "procd: Failed to start plugd\n";
    goto LABEL_7;
  }
  if ( v0 <= 0 )
  {
    syslog(0, "Failed to start new plugd instance\n");
    procd:_Failed_to_start_new_plugd_instance_n = "procd: Failed to start new plugd instance\n";
    return fputs(procd:_Failed_to_start_new_plugd_instance_n, stderr);
  }
  uloop_process_add(&unk_412A80, 0x400000);
  setenv("PREINIT", "1", 1);
  psub_4015F8 = (int)sub_4015F8;
  v3 = fork();
  dword_412AA4 = v3;
  if ( !v3 )
  {
    execvp(_sbin_kmodloader_1[0], _sbin_kmodloader_1);
    syslog(0, "Failed to start preinit\n");
    procd:_Failed_to_start_plugd_n = "procd: Failed to start preinit\n";
LABEL_7:
    fputs(procd:_Failed_to_start_plugd_n, stderr);
    exit(-1);
  }
  if ( v3 <= 0 )
  {
    syslog(0, "Failed to start new preinit instance\n");
    procd:_Failed_to_start_new_plugd_instance_n = "procd: Failed to start new preinit instance\n";
    return fputs(procd:_Failed_to_start_new_plugd_instance_n, stderr);
  }
  uloop_process_add(&unk_412A94, 0x400000);
  result = (unsigned int)n3 < 4;
  if ( (unsigned int)n3 >= 4 )
  {
    syslog(0, "Launched preinit instance, pid=%d\n", dword_412AA4);
    return fprintf(stderr, "procd: %s(%d): Launched preinit instance, pid=%d\n", "preinit", 120, dword_412AA4);
  }
  return result;
}
```

`plugd_proc_cb` 只做 `proc->pid = 0`,作用是避免 `spawn_procd` 里 `kill(plugd_proc.pid)` 杀到一个被复用的 pid

<div class="blank-gap" style="height:6.00em"></div>

##### procd

此处和 init 是同一套源码的两个程序:  init 负责“把根文件系统弄起来”,procd 负责“之后一直管进程和 ubus”

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/22_procd.png" alt="22_procd" width="983" height="603" loading="lazy" decoding="async" />

<div class="blank-gap" style="height:2.00em"></div>

###### main(0x402090, _ftext)

此处的`_ftext` 和上游[procd.c](https://gogs.librecmc.org/OWEALS/procd/src/commit/1dbd229aa7a9100b2793024d01385b91015cd700/procd.c)的 main 能逐行对上

```c
if ((dbglvl = getenv("DBGLVL"))) { debug = atoi(dbglvl); unsetenv("DBGLVL"); }
while ((ch = getopt(argc, argv, "d:s:h:")) != -1) {
    case 'h': return hotplug_run(optarg);   // 0x409AB0,独立 hotplug 守护
    case 's': ubus_socket = optarg;
    case 'd': debug = atoi(optarg);
    default:  usage(); return 1;
}
uloop_init();
procd_signal();        // 0x4025E0
trigger_init();        // 0x407DB0
if (getpid() != 1) procd_connect_ubus();   // 0x403B54,非 PID1(容器/被别的 init 拉起)
else               procd_state_next();     // 0x402A0C,PID1 的状态机
uloop_run();
```

```c
int __fastcall ftext(int argc, const char **argv, const char **envp)
{
  int env; // $v0
  int opt; // $v0
  const char *v8; // $s0

  env = getenv("DBGLVL", argv, envp);
  if ( env )
  {
    fbss = atoi(env);
    unsetenv("DBGLVL");
  }
  while ( 1 )
  {
    opt = getopt(argc, argv, "d:s:h:");
    if ( opt == -1 )
      break;
    switch ( opt )
    {
      case 'h':
        return sub_409AB0(optarg);
      case 's':
        optarg_0 = optarg;
        break;
      case 'd':
        fbss = atoi(optarg);
        break;
      default:
        v8 = *argv;
        syslog(
          0,
          "Usage: %s [options]\n"
          "Options:\n"
          "\t-s <path>\tPath to ubus socket\n"
          "\t-h <path>\trun as hotplug daemon\n"
          "\t-d <level>\tEnable debug messages\n"
          "\n",
          v8);
        fprintf(
          stderr,
          "procd: Usage: %s [options]\n"
          "Options:\n"
          "\t-s <path>\tPath to ubus socket\n"
          "\t-h <path>\trun as hotplug daemon\n"
          "\t-d <level>\tEnable debug messages\n"
          "\n",
          v8);
        return 1;
    }
  }
  uloop_init();
  sub_4025E0();
  sub_407DB0();
  if ( getpid() == 1 )
    sub_402A0C();
  else
    sub_403B54();
  uloop_run();
  return 0;
}
```

因此三种运行形态如下:

| 形态                     | 入口                   | 作用                                             |
| ------------------------ | ---------------------- | ------------------------------------------------ |
| `/sbin/procd`(PID 1)     | `procd_state_next()`   | 正常开机,状态机推进                             |
| `/sbin/procd -h <json>`  | `hotplug_run()`        | 独立 hotplug 守护(preinit 阶段的 plugd 就是它) |
| 非 PID1 的 `/sbin/procd` | `procd_connect_ubus()` | 只做 ubus 服务管理(容器/子 init 场景)          |

<div class="blank-gap" style="height:10.00em"></div>

###### ubus_connect_cb_(0x4039CC)

`main(sub_402090)` → `procd_state_next(sub_403B54)`  → `ubus_connect_cb(sub_4039CC)`

`ubus_connect_cb`(0x4039CC) 连接成功后注册三类东西:  `service` 对象、`system` 对象、watch(订阅 `ubus.object.add` + notify 回调),然后把 fd 挂进 uloop;失败则 1 秒后重试

上游:  [ubus.c](https://gogs.librecmc.org/OWEALS/procd/src/commit/1dbd229aa7a9100b2793024d01385b91015cd700/ubus.c)

```c
static void
ubus_connect_cb(struct uloop_timeout *timeout)
{
	ctx = ubus_connect(ubus_socket);

	if (!ctx) {
		DEBUG(4, "Connection to ubus failed\n");
		uloop_timeout_set(&ubus_timer, 1000);
		return;
	}

	ctx->connection_lost = ubus_disconnect_cb;
	ubus_init_service(ctx);
	ubus_init_system(ctx);
	watch_ubus(ctx);

	DEBUG(2, "Connected to ubus, id=%08x\n", ctx->local_id);
	ubus_add_uloop(ctx);
}
```

<img src="/md/浅显的分析一下RG-EW系固件架构/浅显的分析一下RG-EW系固件架构_img/23_ubus_connect_cb.png" alt="23_ubus_connect_cb" width="919" height="687" loading="lazy" decoding="async" />

| 二进制              | 上游函数             | 位置                    |
| ------------------- | -------------------- | ----------------------- |
| `sub_4039CC`(288 B) | `ubus_connect_cb`    | `ubus.c:43`             |
| `sub_4039B0`(28 B)  | `ubus_disconnect_cb` | `ubus.c:37`             |
| `sub_403AEC`(104 B) | `ubus_reconnect_cb`  | `ubus.c:25`             |
| `sub_403B54`(28 B)  | `procd_connect_ubus` | `ubus.c:62`             |
| `sub_4057AC`(20 B)  | `ubus_init_service`  | `service/service.c:463` |
| `sub_4046C4`(172 B) | `ubus_init_system`   | `system.c:327`          |
| `sub_4082E0`(200 B) | `watch_ubus`         | `service/watch.c`       |

`sub_4039CC` 在二进制里只有一个实参(`struct uloop_timeout *timeout`),但函数体没用它,所以 IDA 把原型抹成了无参,真正的触发链是:

```c
procd_connect_ubus()              // 0x403B54
{
    ubus_timer.cb = ubus_connect_cb;
    uloop_timeout_set(&ubus_timer, 1000);   // 1 秒后第一次尝试
}
```

`state_enter()` 进 INIT 状态、以及 `main()` 的非 PID1 分支,都是调这个函数,所以 procd 不会在启动瞬间连 ubus,而是先等 1 秒,这一秒是留给 `service_start_early("ubus", "/sbin/ubusd")` 把 ubusd 拉起来的

<div class="blank-gap" style="height:4.00em"></div>

**ubus_connect(ubus_socket)**

`ubus_socket` 就是 main 里 `-s` 参数存下来的全局(IDA 叫它 `optarg_0`,是跟着 main 里 `optarg_0 = optarg` 起的名字);

init 的 `spawn_procd` 是 `execvp("/sbin/procd", {"/sbin/procd", NULL})`,没有带上 `-s`,所以这里是 `ubus_connect(NULL)`,走 libubus 的默认 socket 路径;

返回 `struct ubus_context *`,存进全局 `dword_41CDDC`(即 `ctx`);失败返回 NULL

<div class="blank-gap" style="height:4.00em"></div>

```
procd_connect_ubus()  ──1000ms →  ubus_connect_cb
                                      │ 成功
                                      ├─ 注册 service / system / watch
                                      ├─ uloop_fd_add(sock, READ|BLOCKING)
                                      └─ 之后由 libubus 读事件
                                      │ 失败
                                      └─ 1000ms 后再来

ubusd 挂掉 / socket EOF
   └─ libubus 调 ctx->connection_lost(ctx)
        └─ ubus_disconnect_cb(0x4039B0)
             ├─ ubus_timer.cb = ubus_reconnect_cb
             └─ uloop_timeout_set(&ubus_timer, 2000)     ← 这里变 2 秒

ubus_reconnect_cb(0x403AEC)
   ├─ ubus_reconnect(ctx, ubus_socket) == 0 → ubus_add_uloop(ctx)
   └─ 失败 → 2000ms 后再来
```

<div class="blank-gap" style="height:6.00em"></div>

#### rc.d

etc/rc.d

/etc/rc.d 里没有任何真实脚本,全都是指向 ../init.d/<name> 的软链接(65 个 S* + 26 个 K*,由 /etc/init.d/<name> enable 生成)

命名规则是 S<START><名字> / K<STOP><名字>:  启动时按文件名排序运行 S(数字相同则按字母序),关机时运行 K;S 的序号来自脚本里的 START=,因为 procd 内建了 rcS,/etc/rc.d 就是唯一的执行清单,/etc/rc0.d 是旧机制残留

<div class="blank-gap" style="height:2.00em"></div>

**S00–S13:  最早期**

| 链接 | 指向 | 作用 |
| --- | --- | --- |
| S00product_info | /usr/sbin/recover_prod_info | 校验/恢复 product_info 分区(产品号、MAC、region、功率) |
| S00rg-passwd | /usr/sbin/set-passwd | 每次开机按出厂 shadow 重设 root 密码(strings 里有 /rom/etc/shadow、passwd %s) |
| S00sysfixtime | 脚本 | 无 RTC,用镜像里最新文件的 mtime 把时间拨到合理值 |
| S10boot | 脚本 | 标准 boot:hostname、时区、/var 目录、uci-defaults |
| S10klogd / S10syslogd | busybox | 内核/系统日志(syslogd -C 走内存环形缓冲) |
| S10upgrade_compat | upgrade_compat.sh | 升级后旧配置兼容迁移 |
| S11sysctl | sysctl -p | 内核参数 |
| S11sysinfo | sysinfo.elf | 设备信息采集/上报(闭源 ELF) |
| S11sysinfo_sw_cap | dev_mode_sw_cap.lua | 软件能力集/开发模式 |
| S11wifi | /sbin/wifi | 拉起 MTK mt7615 无线 |
| S12elisten | elisten.elf | 事件监听框架(插件在 /etc/elisten.d) |
| S13rg_sys | insmod | 加载厂商 rg_sys.ko + mtdoops.ko mtddev=kdump |

<div class="blank-gap" style="height:2.00em"></div>

**S15–S24:  网络与基础设施**

| 链接 | 指向 | 作用 |
| --- | --- | --- |
| S15factory_ip | 脚本 | 工厂模式时用 /sbin/hw/<pid>/factory_network 覆盖网络配置 |
| S16dhcp_snp | dhcp_snooping | DHCP Snooping(仅非 ROUTER 模式启用) |
| S17dhcpmon | dhcpmon.elf -i eth0 | DHCP 客户端/服务器监控 |
| S18manager_ip | manager_ip_exec.lua | 管理 IP / 管理 VLAN |
| S19network_check | 脚本 | /etc/config/network 缺失 → firstboot + 重启 |
| S19unifyframe-sgi | unifyframe-sgi.elf | 统一框架服务,配 uf_ubus_call.elf |
| S19wireless_bridge | wireless_bridge.elf | 无线桥接 |
| S20network / S20vlan_ref | netifd / lua | 接口管理;network_update.lua 刷新 VLAN 引用 |
| S21firewall | fw3 | iptables 规则 |
| S21rg_led | led_core.elf | LED 状态机(客户端 led_send_message) |
| S22arp_static / S22dnsmasq | 脚本 / dnsmasq | 静态 ARP;DNS+DHCP |
| S23was / S23wifidog | was.elf / wifidog | 无线侧服务;强制门户(portal、rg_pnpd) |
| S24dropbear | dropbear | SSH,端口 54133,允许 root 密码登录 |
| S24wireless_conf_init | lua | 无线配置兼容转换 |

<div class="blank-gap" style="height:2.00em"></div>

**S29–S68:  业务与加速**

| 链接 | 指向 | 作用 |
| --- | --- | --- |
| S29easydisc | easydisc.elf | 设备自动发现(会改 mosquitto 的 SSL 配置) |
| S30mqtt | mqtt.elf | MQTT 客户端(连云/管理平台) |
| S40network_monitor | 守护进程 | 链路监测与切换 |
| S50frame_init | lua 组合 | wifiinfo.lua、macfilterinfo.lua、get_global_cfg.lua、兼容配置监视 |
| S50lighttpd | lighttpd | Web(/www + /cgi-bin/luci) |
| S50stad | stad.elf | STA/中继模式守护 |
| S60quagga | zebra/ospfd | 动态路由套件 |
| S65rg_task | /sbin/rg_task | 厂商计划任务/定时器 |
| S68shortcut-fe | 内核模块 | 快转(Shortcut-FE 加速) |

<div class="blank-gap" style="height:2.00em"></div>

**S80–S99:  重业务与收尾**

| 链接 | 指向 | 作用 |
| --- | --- | --- |
| S80mosquitto | mosquitto | 本地 MQTT broker |
| S80rcgame | rcgamed | 游戏加速/QoS |
| S88apmgr | /sbin/apmgr | AP 管理主控,生成 /tmp/apmgr/device.json |
| S90ip_conflict_check | network_update & | IP 冲突检测 |
| S91hwnat | 模块/hwnat_tool | MT7621 硬件 NAT |
| S91user_list | user_list.elf | 终端用户列表 |
| S95done | 脚本 | /tmp/root、block mount、跑 rc.local、set_state done |
| S98sysntpd | ntpd | NTP 客户端 |
| S99cls-sshd | /sbin/cls-sshd | 云 SSH 隧道(配 cls-create-sshtunnel*) |
| S99config_update | config_update.sh | 配置变更下发 |
| S99cron | crond | 计划任务 |
| S99dns_proxy | dns_proxy.sh | DNS 代理/重定向 |
| S99factory | 脚本 | factory-mode=1 时放开防火墙、杀 LED、起 /usr/sbin/factory;否则删掉 telnetd/telnet |
| S99firewall_wan | 脚本 | WAN 侧防火墙规则 |
| S99flow_audit / S99flowctrl.init | libflow_audit / 脚本 | 流量审计;流控 QoS |
| S99mqlink | mqlink | 云端连接管理(配合 mqtt/mosquitto) |
| S99nat_dmz / S99port_mapping | nat_dmz.sh / 脚本 | DMZ;端口映射 |
| S99rg_mtdoops | 脚本 | 把内核 oops 落进 kdump 分区 |
| S99thermalp_threshold | thermalp_threshold_init.lua | 温控阈值 |
| S99tmngtd | tmngtd.elf | 终端管理服务 |
| S99wlanconfig_init / S99z_access_ctl_config_upate | 脚本 | WLAN 配置初始化;ACL 配置同步 |
| S99zzz_system_recovery_init | 脚本 | U-Boot env(ap_upgrade/is_recoveryed)+ TFTP 恢复,把 firmware mtd bind 成 tftp 文件 |
| S99zzzzzz_up_init_finist | 脚本 | 收尾:重试下发 LED “初始化完成” |

<div class="blank-gap" style="height:2.00em"></div>

K 链接(关机/停止)

26 个 K* 就是上面这些服务的 stop 钩子,K100* 那批是厂商把 STOP=100 的服务(factory、frame_init、product_info、rg_led、rg-passwd、stad、thermalp_threshold、wireless_conf_init、wlanconfig_init、两个 zzz*)放到最后停止;其余是 K11sysinfo、K20mqlink、K30wifi、K50dropbear、K90network/factory_ip/rcgame、K91hwnat、K98boot/klogd/syslogd、K99umount 等

<div class="blank-gap" style="height:8.00em"></div>

### 仿真启动链

由于仿真不可能跑原厂 ramips 的完整 preinit/procd(缺 mtd、Wi-Fi、switch 驱动),且实际漏洞与preinit/procd无关,所以用 `emu-ew1300g.sh`(自行编写的) 来仿真

<div class="blank-gap" style="height:2.00em"></div>

仿真需要有以下文件:

| 文件                                                         | 大小              | 作用                                            |
| ------------------------------------------------------------ | ----------------- | ----------------------------------------------- |
| ~/work/iot/qemu/qemu-system/mipsel/vmlinux-3.2.0-4-4kc-malta | 7.8 MB            | malta 内核(不是固件自带那个 3.10 ramips uImage) |
| .../_EW_3.0_1_..._install.bin.extracted/squashfs-root        | 22 MB / 1318 文件 | 被仿真的根文件系统(只读输入,不改)               |
| emu-ew1300g.sh                                               | 17 KB             | 构建 + 启动 + 自检(旧版备份 .bak 35 KB)         |

<div class="blank-gap" style="height:2.00em"></div>

```
[宿主机] build 一次性                       [QEMU] 每次 run
  固件 squashfs-root ──tar──► work/rootfs
  生成 /etc/emu-init.sh(取代 PID 1)
  mke2fs -d ──► rootfs.ext4 (ext4)
                                   ┌───────────────────────────────────────────┐
                                   │ malta 内核 3.2.0-4-4kc-malta              │
                                   │ root=/dev/sda(ext4) init=/etc/emu-init.sh │
                                   └───────────────────────────────────────────┘
                                              │
                                    emu-init.sh（7 段,见下）
                                              │
                    ubusd → unifyframe-sgi(死) / uf_ubus_call → lighttpd
                                              │
                        hostfwd 127.0.0.1:8080 → guest eth0:80 → CGI
```

<div class="blank-gap" style="height:2.00em"></div>

#### 1.宿主机侧 build

| 步骤      | 实际动作                                                   | 结果                |
| --------- | ---------------------------------------------------------- | ------------------- |
| 固件      | 自动探测到 .../_EW_..._install.bin.extracted/squashfs-root | 1318 个文件原样拷入 |
| 注入 init | 用 heredoc 生成 /etc/emu-init.sh,占位符替换 + sh -n 校验   | 新增 1 个文件       |
| 保持语义  | /var 保持 -> /dev/null 软链;/tmp 改 1777                   | 与固件一致          |
| 打包      | mke2fs -d,关 has_journal/metadata_csum/64bit(3.2 内核不认) | 70MB 镜像,du 23M    |
| 校验      | dumpe2fs 查特性、debugfs 查 init/lighttpd/ubusd/ld-uClibc  | 全部通过            |

<div class="blank-gap" style="height:4.00em"></div>

#### 2.QEMU 启动

```bash
qemu-system-mipsel -M malta -cpu 74Kf -m 256M
  -kernel ~/work/iot/qemu/qemu-system/mipsel/vmlinux-3.2.0-4-4kc-malta
  -drive file=emu-run/rootfs.ext4,format=raw,if=ide
  -append "root=/dev/sda rw console=ttyS0 init=/etc/emu-init.sh"
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:8080-:80
  -device pcnet,netdev=net0 -monitor none
  -display none -serial file:emu-run/console.log
```

-cpu 74Kf(24Kf 会让固件二进制 SIGILL)、pcnet(内核内建,e1000 是模块)、init= 直接指向生成的脚本

<div class="blank-gap" style="height:4.00em"></div>

#### 3.用户态:  emu-init.sh 的 7 段

| 段 | 动作 | 本次实测 |
| --- | --- | --- |
| 0 | 零重定向:devtmpfs /dev(失败才 mknod 5 个节点)→ proc/sysfs → exec 重接 0/1/2 | 此段禁止任何 >,否则 ash 直接退出→kernel panic |
| 1 | tmpfs /tmp;/var 去软链后挂 tmpfs;建 /tmp/{uniframe_sgi,luci-sessions,log,rg_device,coredump,network} | ubusd 需要可写 /var/run |
| 2 | core_pattern、解 modules_info.tar.gz/hwconfig.tar.gz、写 hostname | unifyframe 缺 cap 文件会直接退出 |
| 3 | ifconfig lo up;后台轮询 eth0 10.0.2.15/24 + route add default gw 10.0.2.2 | 日志里 pcnet32 … link up 约 2.7s |
| 4 | 生成 network(lan=192.168.110.1)、sysinfo、luci.themes.Eweb、mqtt 等 | 本镜像里这几个文件原本缺失,守卫触发 |
| 5 | ubusd → unifyframe-sgi → uf_ubus_call → lighttpd(pid/errorlog 移 /tmp、禁 mod_unifyframe) | 状态块显示 http listening |
| 6/7 | 打印状态 + 各日志尾 6 行 → /bin/sh -i → 退出后 sleep 3600 保活 | console.log 末尾停在 / # |

<div class="blank-gap" style="height:4.00em"></div>

#### 4.一次 HTTP 请求的路径

```
宿主机 curl 127.0.0.1:8080
  → qemu user-net hostfwd
    → guest eth0:80
      → lighttpd(/tmp/emu-lighttpd.conf,CGI 模式,无 mod_unifyframe)
        → /www/cgi-bin/luci(Lua CGI)
          → luci.dispatcher → authenticator.htmlauth → tool.doCheck
            ├─ 正常路径: adminCheck 原生模块
            └─ 降级分支: MD5('K' ‖ time ‖ sn ‖ ip)
```

所以 /api/env、/api/overview 这类请求和登录页走的是同一条 CGI 路径,不经过 SGI socket,这也是禁掉 mod_unifyframe 后 /api 仍然可用的原因

<div class="blank-gap" style="height:4.00em"></div>

#### 5.与真机启动链的对应关系

| 真机 | 仿真 |
| --- | --- |
| BootROM → U-Boot | 无(QEMU 直接 -kernel) |
| Linux 3.10 ramips + squashfs + jffs2 overlay | Linux 3.2 malta + ext4 rw |
| /sbin/init → preinit hooks → procd | /etc/emu-init.sh 一段脚本 |
| procd/rcS 按序起 60+ 服务 | 手工起 4 个:  ubusd、sgi、uf_ubus_call、lighttpd |
| /etc/init.d/*、netifd、firewall、dnsmasq | 全部不跑(ifconfig 直接配 IP) |
| /var -> /dev/null | 运行时改成 tmpfs(否则 ubusd 起不来) |

<div class="blank-gap" style="height:4.00em"></div>

#### emu-ew1300g.sh

```bash
#!/usr/bin/env bash
# EW1300G (ReyeeOS) 全系统仿真 —— 通用版
#
# 原理:qemu-system-mipsel 跑 mipsel malta 内核,把固件自带的 squashfs-root
#       打成 ext4 当根,用生成的 /etc/emu-init.sh 取代原厂 procd,只拉起
#       ubusd → unifyframe-sgi / uf_ubus_call → lighttpd,让 Web 与 /api 可用.
#
# 用法:./emu-ew1300g.sh [all|build|run|selftest|info|clean] [选项]
#   --fw <dir|file>  固件 squashfs-root,也接受 .extracted 或 install.bin(默认自动探测)
#   --kernel <file>  mipsel 内核(默认自动探测,可用环境变量 KERNEL 覆盖)
#   --work <dir>     工作目录(默认 <脚本目录>/emu-work)
#   --http-port <n>  宿主机端口(默认 8080,只绑 127.0.0.1)
#   --cpu <model>    默认 74Kf(24Kf 会让固件用户态 SIGILL,别改)
#   --mem <size>     默认 256M
#   --headless       不开控制台,日志写 work/console.log
#   --log            交互模式同时写日志
#   --no-shell       guest 不落交互 shell
set -o pipefail
export LC_ALL=C

SD=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

#-------------------------------- 默认值 ---------------------------------------
KVER=3.2.0-4-4kc-malta
CPU=${CPU:-74Kf}
MEM=${MEM:-256M}
HTTP_PORT=${HTTP_PORT:-8080}
LAN_IP=${LAN_IP:-192.168.110.1}
SERIAL_NUM=${SERIAL_NUM:-EW1300G0A8200001}
SYS_MAC=${SYS_MAC:-aa:bb:cc:dd:ee:01}
IMG_MB=${IMG_MB:-0}            # 0 = 按 rootfs 大小自动算
KERNEL=${KERNEL:-}
FW=${FW:-}
CMD=all
HEADLESS=0
WANT_SHELL=1
WANT_LOG=0

# 工作目录:  优先用已存在的旧目录,避免重复建一份 100MB+ 镜像
if [ -z "$WORK" ]; then
  for d in "$SD/emu-work" "$SD/EW1300G-emu" "$SD/ew1300g-emu"; do
    [ -d "$d" ] && { WORK=$d; break; }
  done
  WORK=${WORK:-$SD/emu-work}
fi

#-------------------------------- 输出 -----------------------------------------
if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'; else B=; G=; Y=; R=; N=; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*"; }
err()  { printf '  %s✗%s %s\n' "$R" "$N" "$*" >&2; }
die()  { err "$*"; exit 1; }

usage() {
  cat <<'EOF'
用法:  ./emu-ew1300g.sh [all|build|run|selftest|info|clean] [选项]
  --fw <dir|file>  固件 squashfs-root，也接受 .extracted 或 install.bin(默认自动探测)
  --kernel <file>  mipsel 内核(默认自动探测，可用环境变量 KERNEL 覆盖)
  --work <dir>     工作目录(默认 <脚本目录>/emu-work)
  --http-port <n>  宿主机端口(默认 8080，只绑 127.0.0.1)
  --cpu <model>    默认 74Kf(24Kf 会让固件用户态 SIGILL,不要修改)
  --mem <size>     默认 256M
  --headless       不开控制台,日志写 work/console.log
  --log            交互模式同时写日志
  --no-shell       guest 不落交互 shell
EOF
}

#-------------------------------- 参数 -----------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    build|run|all|clean|info|selftest) CMD=$1; shift ;;
    --fw)        FW=$2; shift 2 ;;
    --kernel)    KERNEL=$2; shift 2 ;;
    --work)      WORK=$2; shift 2 ;;
    --cpu)       CPU=$2; shift 2 ;;
    --mem)       MEM=$2; shift 2 ;;
    --http-port) HTTP_PORT=$2; shift 2 ;;
    --lan-ip)    LAN_IP=$2; shift 2 ;;
    --serial)    SERIAL_NUM=$2; shift 2 ;;
    --headless)  HEADLESS=1; shift ;;
    --log)       WANT_LOG=1; shift ;;
    --no-shell)  WANT_SHELL=0; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           die "未知参数: $1(--help 查看用法)" ;;
  esac
done

ROOTFS="$WORK/rootfs"
IMG="$WORK/rootfs.ext4"
LOG="$WORK/console.log"
QERR="$WORK/qemu.err"

#-------------------------------- 探测 -----------------------------------------
find_kernel() {
  local c
  for c in "$KERNEL" \
           "$SD/qemu-system/mipsel/vmlinux-$KVER" \
           "$SD/../qemu/qemu-system/mipsel/vmlinux-$KVER" \
           "$SD/../../qemu/qemu-system/mipsel/vmlinux-$KVER" \
           "$HOME/qemu/qemu-system/mipsel/vmlinux-$KVER" \
           "$HOME/work/iot/qemu/qemu-system/mipsel/vmlinux-$KVER"; do
    [ -n "$c" ] && [ -f "$c" ] && { printf '%s\n' "$c"; return 0; }
  done
  c=$(find "$HOME" -maxdepth 6 -name "vmlinux-$KVER" -path '*mipsel*' 2>/dev/null | head -1)
  [ -n "$c" ] && { printf '%s\n' "$c"; return 0; }
  return 1
}

norm_fw() {
  local d=$1
  [ -f "$d" ] && d="$d.extracted"
  [ -d "$d/squashfs-root" ] && d="$d/squashfs-root"
  [ -x "$d/bin/busybox" ] || die "--fw 不是有效的 squashfs-root: $1"
  printf '%s\n' "$d"
}

find_fw() {
  local d f
  [ -n "$FW" ] && { norm_fw "$FW"; return 0; }
  for d in "$SD" "$SD/.." "$SD/../.." "$HOME/work/iot"; do
    [ -d "$d" ] || continue
    f=$(find "$d" -maxdepth 6 -type d -name squashfs-root 2>/dev/null | while read -r x; do
          [ -x "$x/bin/busybox" ] && { printf '%s\n' "$x"; break; }
        done)
    [ -n "$f" ] && { printf '%s\n' "$f"; return 0; }
  done
  return 1
}

require_kernel() {
  KERNEL=$(find_kernel) || die "找不到内核 vmlinux-$KVER,请用 --kernel 指定"
  file -b "$KERNEL" | grep -q LSB || die "内核不是小端(LSB): $KERNEL"
  case "$CPU" in 74Kf|34Kf) : ;; *) warn "CPU=$CPU 可能让固件用户态 SIGILL(建议 74Kf)" ;; esac
}

require_qemu() {
  command -v qemu-system-mipsel >/dev/null || die "缺少 qemu-system-mipsel"
}

require_mke2fs() {
  command -v mke2fs >/dev/null || die "缺少 mke2fs(apt install e2fsprogs)"
  local p; p=$(mktemp -d) || die "mktemp 失败"
  if ! mke2fs -q -t ext4 -F -d "$p" "$p.img" 1M >/dev/null 2>&1; then
    rm -rf "$p" "$p.img"; die "mke2fs 不支持 -d(需 e2fsprogs >= 1.43)"
  fi
  rm -rf "$p" "$p.img"
}

#-------------------------------- 生成仿真 init --------------------------------
gen_init() {
  cat > "$ROOTFS/etc/emu-init.sh" <<'INITEOF'
#!/bin/sh
# 仿真 init(由 emu-ew1300g.sh 生成,勿在真机运行)
PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
# 阶段0 零重定向:/dev 不可用前禁止任何重定向(非交互 ash 会直接退出 → kernel panic)
if ! mount -t devtmpfs devtmpfs /dev; then
	mknod /dev/console c 5 1; mknod /dev/null c 1 3
	mknod /dev/tty c 5 0;    mknod /dev/zero c 1 5
	mknod /dev/ttyS0  c 4 64
fi
mount -t proc  proc  /proc
mount -t sysfs sysfs /sys
exec </dev/console >/dev/console 2>&1

echo
echo "=== EW1300G emu init  (kernel $(uname -r)) ==="

# 伪文件系统(原厂 /var 是 -> /dev/null,但 ubusd 需要可写的 /var/run)
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/uniframe_sgi /tmp/luci-sessions /tmp/log /tmp/rg_device /tmp/coredump /tmp/network
chmod 1777 /tmp; chmod 700 /tmp/luci-sessions
[ -L /var ] && rm -f /var
[ -d /var ] || { mkdir -p /var; mount -t tmpfs tmpfs /var; }
mkdir -p /var/run /var/log /var/lock /var/state

# 原厂 preinit/init.d/boot 的残留步骤:unifyframe 缺这两个会直接退出
mkdir -p /tmp/coredump
echo "/tmp/coredump/%e.core" > /proc/sys/kernel/core_pattern 2>/dev/null
[ -f /sbin/modules_info/modules_info.tar.gz ] && \
	(cd /tmp/rg_device && tar -zxf /sbin/modules_info/modules_info.tar.gz) 2>/dev/null
if [ -f /sbin/hw/hwconfig.tar.gz ]; then
	mkdir -p /tmp/hwcfg
	tar -zxf /sbin/hw/hwconfig.tar.gz -C /tmp/hwcfg 2>/dev/null
	cp -f /tmp/hwcfg/default/* /tmp/rg_device/ 2>/dev/null
fi
echo "Reyee-EW1300G" > /proc/sys/kernel/hostname 2>/dev/null

# 网络:qemu user-net 固定 10.0.2.0/24(网卡是 pcnet,出现可能要几十秒,轮询等)
ifconfig lo 127.0.0.1 up
configure_net() {
	i=0
	while [ $i -lt 60 ]; do
		if ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up; then
			route add default gw 10.0.2.2
			echo "  [i] eth0 = 10.0.2.15/24  (hostfwd → 宿主机 :@HTTP_PORT@)"
			return 0
		fi
		sleep 2; i=$((i+1))
	done
	echo "  [!] 等 eth0 超时(120s)"
	return 1
}
configure_net &

# uci 最小配置(原厂由 uci-defaults/preinit 生成,malta 无 mtd 走不到那条路)
if ! uci -q get network.lan.ipaddr >/dev/null 2>&1; then
	cat > /etc/config/network <<'NETEOF'
config interface 'loopback'
	option ifname 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config interface 'lan'
	option ifname 'eth0'
	option proto 'static'
	option ipaddr '@LAN_IP@'
	option netmask '255.255.255.0'

config interface 'wan'
	option ifname 'eth0.2'
	option proto 'dhcp'
NETEOF
fi
if [ ! -f /etc/config/sysinfo ]; then
	cat > /etc/config/sysinfo <<'SYSEOF'
config sysinfo 'sysinfo'
	option forwardMode 'ROUTER'
	option model 'EW1300G'
	option product_class 'EW1300G'
	option dev_type 'egw'
	option software_version 'EW_3.0(1)B11P380'
	option hardware_version 'V1.0'
	option serial_num '@SERIAL_NUM@'
	option sys_mac '@SYS_MAC@'
	option hostname 'Reyee-EW1300G'
	option region 'CN'
SYSEOF
fi
# 模板里的 <%=media%> 取 luci.themes.Eweb,缺了就是静态资源全 404 / 白屏
uci -q get luci.themes.Eweb >/dev/null 2>&1 || {
	uci set luci.themes.Eweb='/luci-static/eweb-ehr'; uci commit luci; }
[ -f /etc/config/mqtt ]    || printf "config mqtt 'mqtt'\n\toption networkId '0'\n"           > /etc/config/mqtt
[ -f /etc/config/apmgr ]   || printf "config global 'global'\n\toption rlink_enable '0'\n"    > /etc/config/apmgr
[ -f /etc/config/upgrade ] || printf "config upgrade 'upgrade'\n\toption autoUpgrade '1'\n"   > /etc/config/upgrade
[ -f /etc/config/rg_pnpd ] || printf "config pnp 'pnp'\n\toption enable '0'\n"                > /etc/config/rg_pnpd

# 服务
echo "  [i] ubusd"; /sbin/ubusd >/tmp/ubusd.log 2>&1 & sleep 1
echo "  [i] unifyframe-sgi"; /usr/sbin/unifyframe-sgi.elf >/tmp/uniframe_sgi/sgi.out 2>&1 &
echo "  [i] uf_ubus_call";   /usr/sbin/uf_ubus_call.elf   >/tmp/uniframe_sgi/ubus_call.out 2>&1 & sleep 2
# lighttpd:pid/errorlog 移出 /var;禁用 mod_unifyframe(真 SGI 在仿真里起不来,
# 否则 /cgi-bin/luci 被劫持到 socket → 请求挂死;CGI 路径本身能提供完整 /api)
if [ -f /etc/lighttpd/lighttpd.conf ]; then
	sed -e 's|/var/run/lighttpd.pid|/tmp/lighttpd.pid|g' \
	    -e 's|/var/log/lighttpd/error.log|/tmp/lighttpd-error.log|g' \
	    -e 's|^[[:space:]]*"mod_unifyframe",|# &|' \
	    -e 's|^[[:space:]]*unifyframe\.assign|# &|' \
	    /etc/lighttpd/lighttpd.conf > /tmp/emu-lighttpd.conf
	grep -q '^[[:space:]]*"mod_unifyframe"' /tmp/emu-lighttpd.conf && \
		echo "  [!] mod_unifyframe 未禁用,/api 可能挂死"
fi
echo "  [i] lighttpd"; /usr/sbin/lighttpd -D -f /tmp/emu-lighttpd.conf >/tmp/lighttpd.out 2>&1 & sleep 2

# 状态(pidof 按 comm 截断到 15 字节,unifyframe-sgi.elf 匹配不到,用 ps)
echo
echo "------------------ 状态 ------------------"
printf "  ubusd      : "; pidof ubusd >/dev/null 2>&1 && echo running || echo down
printf "  unifyframe : "; ps 2>/dev/null | grep -q '[u]nifyframe-sgi' && echo running || echo down
printf "  http :80   : "; netstat -ltn 2>/dev/null | grep -q ':80 ' && echo listening || echo down
printf "  serial     : "; uci -q get sysinfo.@sysinfo[0].serial_num || echo '?'
printf "  lan(uci)   : "; uci -q get network.lan.ipaddr || echo '?'
echo "------------------------------------------"
for f in /tmp/ubusd.log /tmp/uniframe_sgi/sgi.out /tmp/uniframe_sgi/ubus_call.out /tmp/lighttpd.out; do
	[ -s "$f" ] && { echo "  [$f]"; tail -6 "$f" | sed 's/^/    /'; }
done
echo

if [ "@WANT_SHELL@" = "1" ]; then
	echo "  已进入仿真设备 shell(Ctrl-A X 退出)"
	/bin/sh -i
fi
echo "  服务在后台运行,休眠保活。"
while :; do sleep 3600; done
INITEOF

  sed -i "s|@LAN_IP@|${LAN_IP}|g; s|@HTTP_PORT@|${HTTP_PORT}|g; s|@SERIAL_NUM@|${SERIAL_NUM}|g; s|@SYS_MAC@|${SYS_MAC}|g; s|@WANT_SHELL@|${WANT_SHELL}|g" "$ROOTFS/etc/emu-init.sh"
  if grep -q '@[A-Z_]*@' "$ROOTFS/etc/emu-init.sh"; then
    die "init 仍有未替换占位符: $(grep -o '@[A-Z_]*@' "$ROOTFS/etc/emu-init.sh" | sort -u | tr '\n' ' ')"
  fi
  sh -n "$ROOTFS/etc/emu-init.sh" || die "生成的 init 有语法错误"
  chmod 755 "$ROOTFS/etc/emu-init.sh"
}

#-------------------------------- build ----------------------------------------
build() {
  local fw
  fw=$(find_fw) || die "找不到固件 squashfs-root,请用 --fw 指定"
  require_kernel
  require_mke2fs

  step "build: rootfs"
  ok "固件: $fw"
  ok "内核: $KERNEL"
  rm -rf "$ROOTFS" "$IMG"; mkdir -p "$WORK" "$ROOTFS"
  ( cd "$fw" && tar cf - . ) | ( cd "$ROOTFS" && tar xf - --no-same-owner 2>/dev/null )
  [ -x "$ROOTFS/bin/busybox" ] || die "复制 rootfs 失败"

  gen_init
  rm -rf "$ROOTFS/tmp"/* 2>/dev/null; mkdir -p "$ROOTFS/tmp"; chmod 1777 "$ROOTFS/tmp"
  [ -L "$ROOTFS/var" ] || { rm -rf "$ROOTFS/var"; ln -s /dev/null "$ROOTFS/var"; }

  step "build: ext4"
  [ "$IMG_MB" -gt 0 ] 2>/dev/null || IMG_MB=$(( $(du -sm "$ROOTFS" | cut -f1) + 48 ))
  # 3.2 内核不认 metadata_csum/64bit,且不需要 journal
  mke2fs -q -t ext4 -F -L ew1300g -b 1024 -m 0 \
      -O ^has_journal,^metadata_csum,^64bit \
      -d "$ROOTFS" "$IMG" "${IMG_MB}M" 2>"$WORK/mke2fs.err" \
    || { cat "$WORK/mke2fs.err" >&2; die "mke2fs 失败"; }

  step "build: 校验"
  dumpe2fs -h "$IMG" 2>/dev/null | grep -q metadata_csum && die "镜像含 metadata_csum，3.2 内核挂不上"
  debugfs -R "stat /etc/emu-init.sh" "$IMG" 2>/dev/null | grep -q "Inode:" || die "init 未进镜像"
  ok "镜像: $IMG ($(du -h "$IMG" | cut -f1))"
  ok "工作目录: $WORK"
}

#-------------------------------- run ------------------------------------------
qemu_argv() {
  # pcnet 是内核内建的,e1000/rtl8139 是模块(本方案没有 modprobe → 不会有 eth0)
  QA=(-M malta -cpu "$CPU" -m "$MEM" -kernel "$KERNEL"
      -drive "file=$IMG,format=raw,if=ide"
      -append "root=/dev/sda rw console=ttyS0 init=/etc/emu-init.sh"
      -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:80"
      -device pcnet,netdev=net0 -monitor none)
  if [ "$HEADLESS" = 1 ]; then
    QA+=(-display none -serial "file:$LOG")
  else
    QA+=(-nographic)
  fi
}

port_free() { ! (exec 3<>/dev/tcp/127.0.0.1/"$HTTP_PORT") 2>/dev/null; }

run() {
  require_qemu; require_kernel
  [ -f "$IMG" ] || die "镜像不存在: $IMG(先 build)"
  port_free || die "127.0.0.1:$HTTP_PORT 已被占用(旧 qemu 未退?): ss -ltnp | grep :$HTTP_PORT"
  qemu_argv
  step "run"
  ok "HTTP http://127.0.0.1:$HTTP_PORT/  →  guest:80"
  [ "$HEADLESS" = 0 ] && say "  退出: Ctrl-A X(headless 模式用 kill)"
  if [ "$HEADLESS" = 0 ] && [ "$WANT_LOG" = 1 ]; then
    qemu-system-mipsel "${QA[@]}" 2>&1 | tee "$LOG"
  else
    qemu-system-mipsel "${QA[@]}"
  fi
}

#-------------------------------- selftest -------------------------------------
QPID=""
cleanup() {
  [ -n "$QPID" ] || return 0
  kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null
  QPID=""
}

selftest() {
  require_qemu; require_kernel
  [ -f "$IMG" ] || build
  port_free || die "127.0.0.1:$HTTP_PORT 已被占用"
  HEADLESS=1; qemu_argv
  : > "$LOG"; : > "$QERR"
  step "selftest: 启动"
  qemu-system-mipsel "${QA[@]}" >/dev/null 2>>"$QERR" &
  QPID=$!
  trap cleanup EXIT INT TERM

  local i
  for i in $(seq 1 60); do
    grep -q -- '------------------ 状态' "$LOG" 2>/dev/null && break
    kill -0 "$QPID" 2>/dev/null || { err "qemu 退出:"; tail -8 "$QERR" | sed 's/^/    /'; return 1; }
    grep -qi 'kernel panic' "$LOG" 2>/dev/null && { err "kernel panic"; tail -10 "$LOG" | sed 's/^/    /'; return 1; }
    sleep 3
  done
  grep -q -- '------------------ 状态' "$LOG" 2>/dev/null || { err "启动超时"; tail -20 "$LOG" | sed 's/^/    /'; return 1; }
  ok "guest 就绪"

  step "selftest: 探测"
  local base="http://127.0.0.1:$HTTP_PORT" r
  curl -s -m 60 -o /dev/null -w '  GET /e/        HTTP %{http_code}  %{time_total}s\n' "$base/e/"
  curl -s -m 180 -o "$WORK/login.html" -w '  GET luci/      HTTP %{http_code}  %{size_download}B  %{time_total}s\n' "$base/cgi-bin/luci/"
  r=$(curl -s -m 180 -X POST "$base/cgi-bin/luci/api/env" -H 'Content-Type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"getIndex"}')
  printf '  POST /api/env  %.150s\n' "$r"
  printf '%s' "$r" | grep -q serial_num && ok "未认证泄漏 serial_num 生效" || warn "未见 serial_num"
  step "selftest: guest 状态"
  sed -n '/------------------ 状态/,/^------------------------------------------/p' "$LOG" | sed 's/^/  /'
}

#-------------------------------- info / clean --------------------------------
info() {
  say "${B}EW1300G 仿真配置${N}"
  say "  脚本目录: $SD"
  say "  固件    : ${FW:-(自动探测)}"
  say "  内核    : ${KERNEL:-$(find_kernel || echo '未找到')}"
  say "  工作目录: $WORK"
  for f in "$ROOTFS" "$IMG" "$LOG"; do
    [ -e "$f" ] && printf '    ✓ %s (%s)\n' "$f" "$(du -sh "$f" 2>/dev/null | cut -f1)" \
                || printf '    · %s (未生成)\n' "$f"
  done
  say "  端口    : $HTTP_PORT   LAN(uci)=$LAN_IP   CPU=$CPU MEM=$MEM"
}

clean() {
  case "$WORK" in ""|"/"|"$HOME") die "拒绝删除 WORK=$WORK" ;; esac
  [ -d "$WORK" ] || { say "不存在: $WORK"; return; }
  chmod -R u+w "$WORK" 2>/dev/null
  rm -rf "$WORK"
  ok "已删除 $WORK"
}

#-------------------------------- main -----------------------------------------
case "$CMD" in
  build)    build ;;
  run)      run ;;
  all)      build; run ;;
  selftest) [ -f "$IMG" ] || build; selftest ;;
  info)     info ;;
  clean)    clean ;;
  *)        die "未知命令: $CMD" ;;
esac
```

<div class="blank-gap" style="height:2.00em"></div>

##### 1.调用图

```
main (L427)
 ├─ build     (L299) ── find_fw / require_kernel / require_mke2fs / gen_init
 ├─ run       (L348) ── require_qemu / require_kernel / port_free / qemu_argv
 ├─ all       = build + run
 ├─ selftest  (L371) ── build(无镜像时) / qemu_argv / cleanup(trap)
 ├─ info      (L405)
 └─ clean     (L418)
```

<div class="blank-gap" style="height:4.00em"></div>

##### 2.逐段解析

**头部与全局开关**
set -o pipefail:tar | tar、find | head 这类管道只要有一环失败就能感知
没有 set -e:  全脚本靠显式 || die 和 if ! 控制流程,好处是 gen_init 里 heredoc 的内容不会被误伤;代价是漏检的命令会静默失败(目前关键路径都有检查)
export LC_ALL=C:  mke2fs -h、dumpe2fs 的输出会被本地化,脚本又用 grep 解析它们

```bash
set -o pipefail
export LC_ALL=C

SD=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
```

<div class="blank-gap" style="height:2.00em"></div>

**默认值**

```bash
KVER=3.2.0-4-4kc-malta
CPU=${CPU:-74Kf}
MEM=${MEM:-256M}
HTTP_PORT=${HTTP_PORT:-8080}
LAN_IP=${LAN_IP:-192.168.110.1}
SERIAL_NUM=${SERIAL_NUM:-EW1300G0A8200001}
SYS_MAC=${SYS_MAC:-aa:bb:cc:dd:ee:01}
IMG_MB=${IMG_MB:-0}            # 0 = 按 rootfs 大小自动算
KERNEL=${KERNEL:-}
FW=${FW:-}
CMD=all
HEADLESS=0
WANT_SHELL=1
WANT_LOG=0

# 工作目录:  优先用已存在的旧目录,避免重复建一份 100MB+ 镜像
if [ -z "$WORK" ]; then
  for d in "$SD/emu-work" "$SD/EW1300G-emu" "$SD/ew1300g-emu"; do
    [ -d "$d" ] && { WORK=$d; break; }
  done
  WORK=${WORK:-$SD/emu-work}
fi
```

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| KVER | 3.2.0-4-4kc-malta | 只用于拼内核文件名 |
| CPU / MEM | 74Kf / 256M | 24Kf 会让固件用户态 SIGILL |
| HTTP_PORT | 8080 | 只绑 127.0.0.1 |
| LAN_IP / SERIAL_NUM / SYS_MAC | 192.168.110.1 / EW1300G0A8200001 / aa:bb:… | 写进 uci 与 C-1 令牌的输入 |
| IMG_MB | 0 | 0 = 按 rootfs 自动 +48MB |
| WORK | 自动 | 依次找 emu-work → EW1300G-emu → ew1300g-emu,复用旧目录 |

后面派生 ROOTFS/IMG/LOG/QERR

<div class="blank-gap" style="height:2.00em"></div>

**输出与 usage**

say/step/ok/warn/err/die 六个函数;颜色只在 [ -t 1 ] 时启用,重定向到文件时是纯文本,usage() 用 heredoc 而不是旧版的 sed -n '9,20p',旧写法在改文件头时会错位

```bash
if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'; else B=; G=; Y=; R=; N=; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*"; }
err()  { printf '  %s✗%s %s\n' "$R" "$N" "$*" >&2; }
die()  { err "$*"; exit 1; }

usage() {
  cat <<'EOF'
用法:  ./emu-ew1300g.sh [all|build|run|selftest|info|clean] [选项]
  --fw <dir|file>  固件 squashfs-root，也接受 .extracted 或 install.bin(默认自动探测)
  --kernel <file>  mipsel 内核(默认自动探测，可用环境变量 KERNEL 覆盖)
  --work <dir>     工作目录(默认 <脚本目录>/emu-work)
  --http-port <n>  宿主机端口(默认 8080，只绑 127.0.0.1)
  --cpu <model>    默认 74Kf(24Kf 会让固件用户态 SIGILL,不要修改)
  --mem <size>     默认 256M
  --headless       不开控制台,日志写 work/console.log
  --log            交互模式同时写日志
  --no-shell       guest 不落交互 shell
EOF
}
```

<div class="blank-gap" style="height:2.00em"></div>

**参数解析**

```bash
while [ $# -gt 0 ]; do
  case "$1" in
    build|run|all|clean|info|selftest) CMD=$1; shift ;;
    --fw)        FW=$2; shift 2 ;;
    --kernel)    KERNEL=$2; shift 2 ;;
    --work)      WORK=$2; shift 2 ;;
    --cpu)       CPU=$2; shift 2 ;;
    --mem)       MEM=$2; shift 2 ;;
    --http-port) HTTP_PORT=$2; shift 2 ;;
    --lan-ip)    LAN_IP=$2; shift 2 ;;
    --serial)    SERIAL_NUM=$2; shift 2 ;;
    --headless)  HEADLESS=1; shift ;;
    --log)       WANT_LOG=1; shift ;;
    --no-shell)  WANT_SHELL=0; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           die "未知参数: $1(--help 查看用法)" ;;
  esac
done

ROOTFS="$WORK/rootfs"
IMG="$WORK/rootfs.ext4"
LOG="$WORK/console.log"
QERR="$WORK/qemu.err"
```

case 循环,先识别 6 个子命令,再识别 11 个选项(--fw/--kernel/--work/--cpu/--mem/--http-port/--lan-ip/--serial/--headless/--log/--no-shell),未知参数直接 die,注意 --fw 的值在解析阶段不校验,留到 norm_fw 里做

<div class="blank-gap" style="height:2.00em"></div>

**探测**

find_kernel:  按 6 个候选依次找($KERNEL 环境变量 → 脚本相邻 qemu-system/ → ../、../../ → ~/qemu、~/work/iot/qemu),最后 find ~ -maxdepth 6 兜底,返回路径而不是设置全局,便于用 $(...) 捕获
norm_fw:  把 install.bin → .extracted → squashfs-root 逐级归一,最后用 bin/busybox 可执行来判定“这就是根文件系统”
find_fw:  在 $SD、上级、上上级、~/work/iot 下找 squashfs-root,且必须带可执行的 bin/busybox;管道里的 while read ... break 用来跳过空目录或伪匹配
require_kernel:  file 检查 LSB(大端内核会 Exec format error),并对非 74Kf/34Kf 的 CPU 给警告
require_mke2fs:  真的拿 1MB 临时镜像试一次 -d,不解析帮助文本(帮助文本会被翻译、-h 还非 0 退出)

```bash
find_kernel() {
  local c
  for c in "$KERNEL" \
           "$SD/qemu-system/mipsel/vmlinux-$KVER" \
           "$SD/../qemu/qemu-system/mipsel/vmlinux-$KVER" \
           "$SD/../../qemu/qemu-system/mipsel/vmlinux-$KVER" \
           "$HOME/qemu/qemu-system/mipsel/vmlinux-$KVER" \
           "$HOME/work/iot/qemu/qemu-system/mipsel/vmlinux-$KVER"; do
    [ -n "$c" ] && [ -f "$c" ] && { printf '%s\n' "$c"; return 0; }
  done
  c=$(find "$HOME" -maxdepth 6 -name "vmlinux-$KVER" -path '*mipsel*' 2>/dev/null | head -1)
  [ -n "$c" ] && { printf '%s\n' "$c"; return 0; }
  return 1
}

norm_fw() {
  local d=$1
  [ -f "$d" ] && d="$d.extracted"
  [ -d "$d/squashfs-root" ] && d="$d/squashfs-root"
  [ -x "$d/bin/busybox" ] || die "--fw 不是有效的 squashfs-root: $1"
  printf '%s\n' "$d"
}

find_fw() {
  local d f
  [ -n "$FW" ] && { norm_fw "$FW"; return 0; }
  for d in "$SD" "$SD/.." "$SD/../.." "$HOME/work/iot"; do
    [ -d "$d" ] || continue
    f=$(find "$d" -maxdepth 6 -type d -name squashfs-root 2>/dev/null | while read -r x; do
          [ -x "$x/bin/busybox" ] && { printf '%s\n' "$x"; break; }
        done)
    [ -n "$f" ] && { printf '%s\n' "$f"; return 0; }
  done
  return 1
}

require_kernel() {
  KERNEL=$(find_kernel) || die "找不到内核 vmlinux-$KVER,请用 --kernel 指定"
  file -b "$KERNEL" | grep -q LSB || die "内核不是小端(LSB): $KERNEL"
  case "$CPU" in 74Kf|34Kf) : ;; *) warn "CPU=$CPU 可能让固件用户态 SIGILL(建议 74Kf)" ;; esac
}

require_qemu() {
  command -v qemu-system-mipsel >/dev/null || die "缺少 qemu-system-mipsel"
}

require_mke2fs() {
  command -v mke2fs >/dev/null || die "缺少 mke2fs(apt install e2fsprogs)"
  local p; p=$(mktemp -d) || die "mktemp 失败"
  if ! mke2fs -q -t ext4 -F -d "$p" "$p.img" 1M >/dev/null 2>&1; then
    rm -rf "$p" "$p.img"; die "mke2fs 不支持 -d(需 e2fsprogs >= 1.43)"
  fi
  rm -rf "$p" "$p.img"
}
```

<div class="blank-gap" style="height:4.00em"></div>

**gen_init(核心)**

用 <<'INITEOF'(带引号)生成 /etc/emu-init.sh:

带引号 → 构建期不展开 $i、$1、$?,生成物才能保留运行时变量;
需要注入的构建期值用 @LAN_IP@、@HTTP_PORT@、@SERIAL_NUM@、@SYS_MAC@、@WANT_SHELL@ 五个占位符,生成后统一 sed -i 替换;
三重兜底:  残留 @X@ → die;sh -n 语法检查;chmod 755

```bash
gen_init() {
  cat > "$ROOTFS/etc/emu-init.sh" <<'INITEOF'
#!/bin/sh
# 仿真 init(由 emu-ew1300g.sh 生成,勿在真机运行)
PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
# 阶段0 零重定向:  /dev 不可用前禁止任何重定向(非交互 ash 会直接退出 → kernel panic)
if ! mount -t devtmpfs devtmpfs /dev; then
	mknod /dev/console c 5 1; mknod /dev/null c 1 3
	mknod /dev/tty c 5 0;    mknod /dev/zero c 1 5
	mknod /dev/ttyS0  c 4 64
fi
mount -t proc  proc  /proc
mount -t sysfs sysfs /sys
exec </dev/console >/dev/console 2>&1

echo
echo "=== EW1300G emu init  (kernel $(uname -r)) ==="

# 伪文件系统(原厂 /var 是 -> /dev/null,但 ubusd 需要可写的 /var/run)
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/uniframe_sgi /tmp/luci-sessions /tmp/log /tmp/rg_device /tmp/coredump /tmp/network
chmod 1777 /tmp; chmod 700 /tmp/luci-sessions
[ -L /var ] && rm -f /var
[ -d /var ] || { mkdir -p /var; mount -t tmpfs tmpfs /var; }
mkdir -p /var/run /var/log /var/lock /var/state

# 原厂 preinit/init.d/boot 的残留步骤: unifyframe 缺这两个会直接退出
mkdir -p /tmp/coredump
echo "/tmp/coredump/%e.core" > /proc/sys/kernel/core_pattern 2>/dev/null
[ -f /sbin/modules_info/modules_info.tar.gz ] && \
	(cd /tmp/rg_device && tar -zxf /sbin/modules_info/modules_info.tar.gz) 2>/dev/null
if [ -f /sbin/hw/hwconfig.tar.gz ]; then
	mkdir -p /tmp/hwcfg
	tar -zxf /sbin/hw/hwconfig.tar.gz -C /tmp/hwcfg 2>/dev/null
	cp -f /tmp/hwcfg/default/* /tmp/rg_device/ 2>/dev/null
fi
echo "Reyee-EW1300G" > /proc/sys/kernel/hostname 2>/dev/null

# 网络: qemu user-net 固定 10.0.2.0/24(网卡是 pcnet,出现可能要几十秒,轮询等)
ifconfig lo 127.0.0.1 up
configure_net() {
	i=0
	while [ $i -lt 60 ]; do
		if ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up; then
			route add default gw 10.0.2.2
			echo "  [i] eth0 = 10.0.2.15/24  (hostfwd → 宿主机 :@HTTP_PORT@)"
			return 0
		fi
		sleep 2; i=$((i+1))
	done
	echo "  [!] 等 eth0 超时(120s)"
	return 1
}
configure_net &

# uci 最小配置(原厂由 uci-defaults/preinit 生成,malta 无 mtd 走不到那条路)
if ! uci -q get network.lan.ipaddr >/dev/null 2>&1; then
	cat > /etc/config/network <<'NETEOF'
config interface 'loopback'
	option ifname 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config interface 'lan'
	option ifname 'eth0'
	option proto 'static'
	option ipaddr '@LAN_IP@'
	option netmask '255.255.255.0'

config interface 'wan'
	option ifname 'eth0.2'
	option proto 'dhcp'
NETEOF
fi
if [ ! -f /etc/config/sysinfo ]; then
	cat > /etc/config/sysinfo <<'SYSEOF'
config sysinfo 'sysinfo'
	option forwardMode 'ROUTER'
	option model 'EW1300G'
	option product_class 'EW1300G'
	option dev_type 'egw'
	option software_version 'EW_3.0(1)B11P380'
	option hardware_version 'V1.0'
	option serial_num '@SERIAL_NUM@'
	option sys_mac '@SYS_MAC@'
	option hostname 'Reyee-EW1300G'
	option region 'CN'
SYSEOF
fi
# 模板里的 <%=media%> 取 luci.themes.Eweb,缺了就是静态资源全 404 / 白屏
uci -q get luci.themes.Eweb >/dev/null 2>&1 || {
	uci set luci.themes.Eweb='/luci-static/eweb-ehr'; uci commit luci; }
[ -f /etc/config/mqtt ]    || printf "config mqtt 'mqtt'\n\toption networkId '0'\n"           > /etc/config/mqtt
[ -f /etc/config/apmgr ]   || printf "config global 'global'\n\toption rlink_enable '0'\n"    > /etc/config/apmgr
[ -f /etc/config/upgrade ] || printf "config upgrade 'upgrade'\n\toption autoUpgrade '1'\n"   > /etc/config/upgrade
[ -f /etc/config/rg_pnpd ] || printf "config pnp 'pnp'\n\toption enable '0'\n"                > /etc/config/rg_pnpd

# 服务
echo "  [i] ubusd"; /sbin/ubusd >/tmp/ubusd.log 2>&1 & sleep 1
echo "  [i] unifyframe-sgi"; /usr/sbin/unifyframe-sgi.elf >/tmp/uniframe_sgi/sgi.out 2>&1 &
echo "  [i] uf_ubus_call";   /usr/sbin/uf_ubus_call.elf   >/tmp/uniframe_sgi/ubus_call.out 2>&1 & sleep 2
# lighttpd：pid/errorlog 移出 /var；禁用 mod_unifyframe(真 SGI 在仿真里起不来,
# 否则 /cgi-bin/luci 被劫持到 socket → 请求挂死；CGI 路径本身能提供完整 /api)
if [ -f /etc/lighttpd/lighttpd.conf ]; then
	sed -e 's|/var/run/lighttpd.pid|/tmp/lighttpd.pid|g' \
	    -e 's|/var/log/lighttpd/error.log|/tmp/lighttpd-error.log|g' \
	    -e 's|^[[:space:]]*"mod_unifyframe",|# &|' \
	    -e 's|^[[:space:]]*unifyframe\.assign|# &|' \
	    /etc/lighttpd/lighttpd.conf > /tmp/emu-lighttpd.conf
	grep -q '^[[:space:]]*"mod_unifyframe"' /tmp/emu-lighttpd.conf && \
		echo "  [!] mod_unifyframe 未禁用,/api 可能挂死"
fi
echo "  [i] lighttpd"; /usr/sbin/lighttpd -D -f /tmp/emu-lighttpd.conf >/tmp/lighttpd.out 2>&1 & sleep 2

# 状态(pidof 按 comm 截断到 15 字节,unifyframe-sgi.elf 匹配不到,用 ps)
echo
echo "------------------ 状态 ------------------"
printf "  ubusd      : "; pidof ubusd >/dev/null 2>&1 && echo running || echo down
printf "  unifyframe : "; ps 2>/dev/null | grep -q '[u]nifyframe-sgi' && echo running || echo down
printf "  http :80   : "; netstat -ltn 2>/dev/null | grep -q ':80 ' && echo listening || echo down
printf "  serial     : "; uci -q get sysinfo.@sysinfo[0].serial_num || echo '?'
printf "  lan(uci)   : "; uci -q get network.lan.ipaddr || echo '?'
echo "------------------------------------------"
for f in /tmp/ubusd.log /tmp/uniframe_sgi/sgi.out /tmp/uniframe_sgi/ubus_call.out /tmp/lighttpd.out; do
	[ -s "$f" ] && { echo "  [$f]"; tail -6 "$f" | sed 's/^/    /'; }
done
echo

if [ "@WANT_SHELL@" = "1" ]; then
	echo "  已进入仿真设备 shell(Ctrl-A X 退出)"
	/bin/sh -i
fi
echo "  服务在后台运行,休眠保活"
while :; do sleep 3600; done
INITEOF

  sed -i "s|@LAN_IP@|${LAN_IP}|g; s|@HTTP_PORT@|${HTTP_PORT}|g; s|@SERIAL_NUM@|${SERIAL_NUM}|g; s|@SYS_MAC@|${SYS_MAC}|g; s|@WANT_SHELL@|${WANT_SHELL}|g" "$ROOTFS/etc/emu-init.sh"
  if grep -q '@[A-Z_]*@' "$ROOTFS/etc/emu-init.sh"; then
    die "init 仍有未替换占位符: $(grep -o '@[A-Z_]*@' "$ROOTFS/etc/emu-init.sh" | sort -u | tr '\n' ' ')"
  fi
  sh -n "$ROOTFS/etc/emu-init.sh" || die "生成的 init 有语法错误"
  chmod 755 "$ROOTFS/etc/emu-init.sh"
}

```

生成的 init 自身分 7 段:
| 段 | 内容 | 为什么 |
| --- | --- | --- |
| 0 | devtmpfs /dev(失败 mknod 5 个节点)→ proc/sysfs → exec 重接 0/1/2 | 此前禁止任何重定向,否则非交互 ash 直接退出→Attempted to kill init |
| 1 | tmpfs /tmp;/var 去 -> /dev/null 软链后挂 tmpfs | ubusd 硬编码 /var/run/ubus.sock |
| 2 | core_pattern、解 modules_info/hwconfig、写 hostname | unifyframe 缺 cap 文件会直接退出 |
| 3 | 后台轮询 eth0 10.0.2.15 + 默认路由 | qemu user-net 固定;pcnet 出现可能要几十秒 |
| 4 | 生成 network/sysinfo/luci.themes.Eweb/mqtt 等 | 原厂由 preinit/uci-defaults 生成,malta 无 mtd 走不到 |
| 5 | ubusd → unifyframe-sgi → uf_ubus_call → lighttpd(改 4 处 conf) | 真 SGI 会死,禁 mod_unifyframe 让 CGI 提供 /api |
| 6/7 | 状态块 → 各日志 tail → /bin/sh -i → sleep 保活 | selftest 靠状态块判就绪 |

<div class="blank-gap" style="height:2.00em"></div>

**build**

```
find_fw → require_kernel → require_mke2fs
rm -rf rootfs IMG → tar | tar(保留软链,--no-same-owner)
gen_init → 清 /tmp、chmod 1777、/var 强制回软链
IMG_MB 自动 = du -sm rootfs + 48
mke2fs -q -t ext4 -F -b 1024 -O ^has_journal,^metadata_csum,^64bit -d rootfs IMG
dumpe2fs 查特性 → debugfs 查 /etc/emu-init.sh 是否进镜像
```

```bash
build() {
  local fw
  fw=$(find_fw) || die "找不到固件 squashfs-root,请用 --fw 指定"
  require_kernel
  require_mke2fs

  step "build: rootfs"
  ok "固件: $fw"
  ok "内核: $KERNEL"
  rm -rf "$ROOTFS" "$IMG"; mkdir -p "$WORK" "$ROOTFS"
  ( cd "$fw" && tar cf - . ) | ( cd "$ROOTFS" && tar xf - --no-same-owner 2>/dev/null )
  [ -x "$ROOTFS/bin/busybox" ] || die "复制 rootfs 失败"

  gen_init
  rm -rf "$ROOTFS/tmp"/* 2>/dev/null; mkdir -p "$ROOTFS/tmp"; chmod 1777 "$ROOTFS/tmp"
  [ -L "$ROOTFS/var" ] || { rm -rf "$ROOTFS/var"; ln -s /dev/null "$ROOTFS/var"; }

  step "build: ext4"
  [ "$IMG_MB" -gt 0 ] 2>/dev/null || IMG_MB=$(( $(du -sm "$ROOTFS" | cut -f1) + 48 ))
  # 3.2 内核不认 metadata_csum/64bit，且不需要 journal
  mke2fs -q -t ext4 -F -L ew1300g -b 1024 -m 0 \
      -O ^has_journal,^metadata_csum,^64bit \
      -d "$ROOTFS" "$IMG" "${IMG_MB}M" 2>"$WORK/mke2fs.err" \
    || { cat "$WORK/mke2fs.err" >&2; die "mke2fs 失败"; }

  step "build: 校验"
  dumpe2fs -h "$IMG" 2>/dev/null | grep -q metadata_csum && die "镜像含 metadata_csum,3.2 内核挂不上"
  debugfs -R "stat /etc/emu-init.sh" "$IMG" 2>/dev/null | grep -q "Inode:" || die "init 未进镜像"
  ok "镜像: $IMG ($(du -h "$IMG" | cut -f1))"
  ok "工作目录: $WORK"
}
```

关掉 metadata_csum/64bit 是因为 Debian 3.2 内核不认;-b 1024 与 160MB 以下的小镜像配合更省空间

<div class="blank-gap" style="height:2.00em"></div>

**qemu_argv**

```
-M malta -cpu $CPU -m $MEM -kernel $KERNEL
-drive file=$IMG,format=raw,if=ide          # 设备仍是 /dev/sda
-append "root=/dev/sda rw console=ttyS0 init=/etc/emu-init.sh"
-netdev user,id=net0,hostfwd=tcp:127.0.0.1:$HTTP_PORT-:80
-device pcnet,netdev=net0 -monitor none
[headless] -display none -serial file:$LOG   # 否则 -nographic
```

```bash
qemu_argv() {
  # pcnet 是内核内建的,e1000/rtl8139 是模块(本方案没有 modprobe → 不会有 eth0)
  QA=(-M malta -cpu "$CPU" -m "$MEM" -kernel "$KERNEL"
      -drive "file=$IMG,format=raw,if=ide"
      -append "root=/dev/sda rw console=ttyS0 init=/etc/emu-init.sh"
      -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:80"
      -device pcnet,netdev=net0 -monitor none)
  if [ "$HEADLESS" = 1 ]; then
    QA+=(-display none -serial "file:$LOG")
  else
    QA+=(-nographic)
  fi
}

port_free() { ! (exec 3<>/dev/tcp/127.0.0.1/"$HTTP_PORT") 2>/dev/null; }
```

pcnet(内核内建,e1000 是模块)、format=raw(消除 qemu 的 block0 写限制警告)、127.0.0.1(不把带洞的 Web 暴露到局域网)、-monitor none(后台运行时别抢 stdio)

<div class="blank-gap" style="height:2.00em"></div>

**run**

前置检查 → port_free(用 bash 的 /dev/tcp 试连,比解析 ss 输出稳)→ 前台跑;--log 且非 headless 时用 tee 落盘

```bash
run() {
  require_qemu; require_kernel
  [ -f "$IMG" ] || die "镜像不存在: $IMG(先 build)"
  port_free || die "127.0.0.1:$HTTP_PORT 已被占用(旧 qemu 未退?): ss -ltnp | grep :$HTTP_PORT"
  qemu_argv
  step "run"
  ok "HTTP http://127.0.0.1:$HTTP_PORT/  →  guest:80"
  [ "$HEADLESS" = 0 ] && say "  退出: Ctrl-A X(headless 模式用 kill)"
  if [ "$HEADLESS" = 0 ] && [ "$WANT_LOG" = 1 ]; then
    qemu-system-mipsel "${QA[@]}" 2>&1 | tee "$LOG"
  else
    qemu-system-mipsel "${QA[@]}"
  fi
}
```

<div class="blank-gap" style="height:2.00em"></div>

**selftest**

cleanup() 用全局 QPID,因为 EXIT trap 触发时函数里的 local 已经销毁
启动后每 3s 轮询 console.log:  等状态、发现 kernel panic 立即退出、qemu 死亡则打印 qemu.err
就绪后 curl 三连(/e/、/cgi-bin/luci/、POST /api/env),最后把从日志中打印状态块

```bash
QPID=""
cleanup() {
  [ -n "$QPID" ] || return 0
  kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null
  QPID=""
}

selftest() {
  require_qemu; require_kernel
  [ -f "$IMG" ] || build
  port_free || die "127.0.0.1:$HTTP_PORT 已被占用"
  HEADLESS=1; qemu_argv
  : > "$LOG"; : > "$QERR"
  step "selftest: 启动"
  qemu-system-mipsel "${QA[@]}" >/dev/null 2>>"$QERR" &
  QPID=$!
  trap cleanup EXIT INT TERM

  local i
  for i in $(seq 1 60); do
    grep -q -- '------------------ 状态' "$LOG" 2>/dev/null && break
    kill -0 "$QPID" 2>/dev/null || { err "qemu 退出:"; tail -8 "$QERR" | sed 's/^/    /'; return 1; }
    grep -qi 'kernel panic' "$LOG" 2>/dev/null && { err "kernel panic"; tail -10 "$LOG" | sed 's/^/    /'; return 1; }
    sleep 3
  done
  grep -q -- '------------------ 状态' "$LOG" 2>/dev/null || { err "启动超时"; tail -20 "$LOG" | sed 's/^/    /'; return 1; }
  ok "guest 就绪"

  step "selftest: 探测"
  local base="http://127.0.0.1:$HTTP_PORT" r
  curl -s -m 60 -o /dev/null -w '  GET /e/        HTTP %{http_code}  %{time_total}s\n' "$base/e/"
  curl -s -m 180 -o "$WORK/login.html" -w '  GET luci/      HTTP %{http_code}  %{size_download}B  %{time_total}s\n' "$base/cgi-bin/luci/"
  r=$(curl -s -m 180 -X POST "$base/cgi-bin/luci/api/env" -H 'Content-Type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"getIndex"}')
  printf '  POST /api/env  %.150s\n' "$r"
  printf '%s' "$r" | grep -q serial_num && ok "未认证泄漏 serial_num 生效" || warn "未见 serial_num"
  step "selftest: guest 状态"
  sed -n '/------------------ 状态/,/^------------------------------------------/p' "$LOG" | sed 's/^/  /'
}
```

<div class="blank-gap" style="height:2.00em"></div>

**info / clean**

info 只读:打印脚本目录、固件/内核探测结果、工作目录里各产物是否存在,clean 有防呆(拒绝 /、空、$HOME)

```bash
info() {
  say "${B}EW1300G 仿真配置${N}"
  say "  脚本目录: $SD"
  say "  固件    : ${FW:-（自动探测）}"
  say "  内核    : ${KERNEL:-$(find_kernel || echo '未找到')}"
  say "  工作目录: $WORK"
  for f in "$ROOTFS" "$IMG" "$LOG"; do
    [ -e "$f" ] && printf '    ✓ %s (%s)\n' "$f" "$(du -sh "$f" 2>/dev/null | cut -f1)" \
                || printf '    · %s (未生成)\n' "$f"
  done
  say "  端口    : $HTTP_PORT   LAN(uci)=$LAN_IP   CPU=$CPU MEM=$MEM"
}

clean() {
  case "$WORK" in ""|"/"|"$HOME") die "拒绝删除 WORK=$WORK" ;; esac
  [ -d "$WORK" ] || { say "不存在: $WORK"; return; }
  chmod -R u+w "$WORK" 2>/dev/null
  rm -rf "$WORK"
  ok "已删除 $WORK"
}
```

<div class="blank-gap" style="height:2.00em"></div>

**main**

case 分派;selftest 在没有镜像时先 build;all = build; run.脚本退出码就是最后一条命令的退出码(selftest 失败会返回 1)

```bash
case "$CMD" in
  build)    build ;;
  run)      run ;;
  all)      build; run ;;
  selftest) [ -f "$IMG" ] || build; selftest ;;
  info)     info ;;
  clean)    clean ;;
  *)        die "未知命令: $CMD" ;;
esac
```

<div class="blank-gap" style="height:2.00em"></div>

##### 3.可调变量一览

| 变量 | 方式 | 影响 |
| --- | --- | --- |
| KERNEL / FW | 环境变量或 --kernel/--fw | 探测失败时的手动指定 |
| WORK | --work | 镜像/日志/证据目录 |
| CPU / MEM | --cpu/--mem | 必须 74Kf;内存别超 256M(32 位内核) |
| HTTP_PORT / LAN_IP | --http-port/--lan-ip | 端口转发与 uci 里的 LAN |
| SERIAL_NUM / SYS_MAC | --serial | 写进 sysinfo,也是 C-1 令牌输入 |
| IMG_MB | 环境变量 | 0 = 自动 |
| WANT_SHELL / HEADLESS / WANT_LOG | --no-shell/--headless/--log | 交互与日志行为 |

<div class="blank-gap" style="height:2.00em"></div>

##### 4.设计取舍

把 init 嵌在脚本里生成,而不是单独维护一个文件:  好处是构建期值(IP/端口/SN)能一次注入、init 与启动器永远同版本;代价是改 init 要动脚本里的 heredoc
没有 set -e:  为了在 gen_init 里安全地写 heredoc 内容,并允许“失败→给提示”的流程;关键步骤都显式检查
探测优先、参数兜底:所有路径都能自动找,找不到才要求手填
只绑 127.0.0.1:  默认安全;需要给别的机器看时改 hostfwd 即可

<div class="blank-gap" style="height:4.00em"></div>

##### 5.常用命令

```
./emu-ew1300g.sh                        # build + run(自动探测)
./emu-ew1300g.sh selftest               # 后台起、探测、自动收尾
./emu-ew1300g.sh run --headless         # 无控制台,日志 console.log
./emu-ew1300g.sh run --work <旧目录>     # 复用已有镜像
./emu-ew1300g.sh info                   # 看当前探测到了什么
./emu-ew1300g.sh clean                  # 删工作目录
```

<div class="blank-gap" style="height:6.00em"></div>

## 运行时的进程与三条平面

### 常驻进程(概念表)

| 进程 | 角色 | 备注 |
| --- | --- | --- |
| procd(PID 1) | init/服务监督 | 由 /sbin/init 跑完 preinit 后 exec 而来;拉起 ubusd、按 rc.d 起服务、respawn |
| ubusd | 进程间消息总线 | 由 procd 直接 exec(不是 init.d 服务);netifd、SGI、Web 等通过 ubus 交互 |
| netifd | 网络接口管理 | 读 /etc/config/network |
| unifyframe-sgi.elf | 锐捷设备 RPC 守护进程 | /api/cmd、后端模块调用 |
| uf_ubus_call.elf | SGI 的 ubus 配套 | 注册 ubus 对象、监控并在异常时重启 SGI、记录调用 |
| lighttpd | Web 服务器 | root 运行(未设 server.username);CGI 拉 Lua |
| dnsmasq | DHCP/DNS | /etc/config/dhcp |
| dropbear | SSH | 仅 develop_mode(/tmp/develop_mode 存在才真正启动) |
| mqtt/mqlink | 云管理 | 连接云端/上级 AP |
| mosquitto | MQTT broker | 本地消息 |
| rcgamed | 游戏加速 | rcgame |
| apmgr | AP 管理 | 多 AP/组网 |
| easydisc | 设备发现 | 云/访客网络相关 |
| elisten | 事件监听 | 插件在 /etc/elisten.d |
| wifidog | 强制门户 | 由 /sbin/portal_restart、/sbin/portal_stop 控制;portal 不是进程,只是一对控制脚本 |

另有 rg_task(计划任务)、stad(STA/中继)、sysinfo.elf、dhcpmon(-i eth0)、cron、sysntpd、klogd/syslogd 等常驻项

uf_sys 不是常驻进程,而是“多调用二进制”：dev_sta、dev_config、ac_config、dev_cap 都是它的软链,按需执行,注意这四个名字在 /usr/lib/lua/ 下另有同名 Lua 模块(dev_sta.lua、dev_config.lua…),CLI 与 Lua 是两条不同入口,读代码时不要混淆

<div class="blank-gap" style="height:2.00em"></div>

### 三条平面的协作

```
点击“修改 LAN IP”后
  → Web/LuCI(管理面)
    → uci set network.lan.ipaddr=...
    → uci commit network                        # 只落盘,不触发重载
      → 调用方执行 /sbin/reload_config           # 控制面
        → 对 /etc/config/* 做 uci show + md5 差分
        → ubus call service event {"type":"config.change","data":{"package":"network"}}
          → procd 按 /etc/config/ucitrack 查表
            → 执行 network 的 reload
              → netifd 重新配置接口(数据面)
                → firewall / dnsmasq 按新配置工作
```

另一个“读设备信息”的例子:

```
Web /api/overview
  → LuCI module
    → 有的直接读 UCI(如 getIndex / getSysinfo)
    → 有的走 cmd → libuflua → libunifyframe → SGI(如设备能力、状态)
```

补充一点路径差异:  生产环境里 /api/cmd 还要经过 lighttpd 的 mod_unifyframe,按 unifyframe.assign 把请求转发到 SGI socket;仿真环境下该模块被禁用,改由 CGI 直连,接口表现一样,送达路径不同

同一个 /api/* 下,不同接口的后端可能完全不同:  有的只读 UCI,有的走 SGI,有的读写文件,有的执行 shell

<div class="blank-gap" style="height:2.00em"></div>

### 运行时目录与日志

| 路径 | 内容 | 说明 |
| --- | --- | --- |
| /tmp/uniframe_sgi/ | lib_uf_server.sock、lib_uf_client.sock;sgi.log、client.log、cmd.log、error.log(均带 .bak)、record/ | 排查 SGI 的第一现场 |
| /tmp/rg_device/ | rg_device.json、dev_modules_info、capacity.json | 硬件/能力信息;/usr/bin/dev_modules_info 软链到这里 |
| /tmp/luci-sessions/ | LuCI 会话文件 | sessionpath 来自 /etc/config/luci 的 sauth 段;sessiontime 配的是 3600 秒(代码兜底 900) |
| /tmp/luci-indexcache | 控制器索引缓存 | 由 www/cgi-bin/luci 指定;首次请求慢的原因之一 |
| /tmp/coredump/ | core 文件 | core_pattern 指向这里 |
| /tmp/debug/、/tmp/sysinfo/ | 各服务日志、board_name/model | 重启即失 |
| /var/log/ | 系统/lighttpd 日志 | 本固件 /var 是 -> /dev/null 的软链,实际写不进去;真机日志基本都落在 /tmp |

日志大多在 tmpfs 里

<div class="blank-gap" style="height:6.00em"></div>

## Web 栈

### lighttpd 配置

/etc/lighttpd/lighttpd.conf 的核心:

```
server.modules = (
  "mod_rewrite",
  "mod_setenv",
  "mod_proxy",
  "mod_unifyframe",
  "mod_cgi",
)

server.document-root = "/www/"
cgi.assign = ( "/cgi-bin/luci" => "", ".lua" => "/usr/bin/lua" )
unifyframe.assign = ( "uri.path" => "/cgi-bin/luci", "requst.pathinfo" => "/api/cmd" )
```

三个关键点:

    文档根是 /www/;
    /cgi-bin/luci 交给 CGI(按前缀匹配,所以 /cgi-bin/luci/api/env 也走它,PATH_INFO=/api/env),.lua 后缀交给 /usr/bin/lua;
    /api/cmd 可能被 mod_unifyframe 劫持到 SGI(真机)

两点补充:

    requst.pathinfo 是固件里原样的拼写(少一个 e),不是笔误;改成 request.pathinfo 反而匹配不上,照抄即可
    lighttpd 配置里没有 server.username,/etc/init.d/lighttpd 里 procd 也没指定 user/group,因此 lighttpd 与 CGI 都以 root 运行,这是理解影响面的前提,Web 层的任何执行缺陷都不是"www-data",而是 root

<div class="blank-gap" style="height:4.00em"></div>

### 静态资源

```
GET /                → /www/index.html(JS 跳转到 /cgi-bin/luci/)
GET /luci-static/... → /www/luci-static/...
GET /e/              → /www/e/index.htm(跳登录页)
```

<div class="blank-gap" style="height:4.00em"></div>

### LuCI 页面

```
GET /cgi-bin/luci/
  → lighttpd mod_cgi(PATH_INFO 为空)
    → /www/cgi-bin/luci(135 字节 Lua 脚本)
      → require "luci.sgi.cgi"
        → luci.sgi.cgi.run()
          → 协程执行 luci.dispatcher.httpdispatch()
            → dispatch()
              → createtree() 扫描 /usr/lib/lua/luci/controller/**
                → 命中 eweb 节点,渲染 template("entry")
```

/www/cgi-bin/luci 全文(135 字节):

```lua
#!/usr/bin/lua
require "luci.cacheloader"
require "luci.sgi.cgi"
luci.dispatcher.indexcache = "/tmp/luci-indexcache"
luci.sgi.cgi.run()
```

luci.sgi.cgi.run() 把 CGI 环境包装成 LuCI 请求,用协程执行 httpdispatch,再把 Status/Header/Body 写回标准输出,每个 CGI 请求是一个新的 Lua 进程,请求之间不共享 Lua 状态,只共享 /tmp、UCI、会话文件等外部状态

需要补一句的是:  controller/eweb/index.lua 只在建树时执行一次,它把根节点 alias("eweb"),并把 eweb 节点设为 template("entry")、sysauth="admin"、sysauth_authenticator="htmlauth"、index=true,请求命中后渲染的是入口模板,不会再次执行这个文件

<div class="blank-gap" style="height:2.00em"></div>

### /api/* 路由

/usr/lib/lua/luci/controller/eweb/api.lua 把 API 分组:
| 路径 | 处理函数 | 典型用途 |
| --- | --- | --- |
| /api/env | rpc_env | 登录页主题、型号、SN |
| /api/auth | rpc_auth | 登录/认证 |
| /api/common | rpc_common | 通用 |
| /api/cmd | rpc_cmd | 设备命令/模块调用 |
| /api/system | rpc_system | 系统设置、升级、重启 |
| /api/diagnose | rpc_diagnose | 诊断(抓包等) |
| /api/overview | rpc_overview | 概览 |
| /api/network | rpc_network | 网络 |
| /api/wireless | rpc_wireless | 无线 |
| /api/download | down_file | 下载 |
| /api/switch | rpc_switch | 交换机 |
| /api/openvpn | openvpn | VPN |

另外还有:

    controller/eweb/upload.lua:/api/upload/upgradeLocal、restoreConfig、vpnUpload、fileTml、upgradeSignature;
    controller/eweb/wifitest.lua:/api/wifitest/upload|download|delete|uploadNullFile;
    controller/admin/servicectl.lua:/servicectl/status|restart

这些控制器大多只是"薄路由",真正逻辑在 luci/modules/*.lua

<div class="blank-gap" style="height:4.00em"></div>

### 控制器树与 entry

LuCI 的控制器不是手写路由表,而是每个 controller 文件在 index() 里调用 entry() 注册节点:

```lua
entry({"api","overview"}, call("rpc_overview"), nil)
```

<div class="blank-gap" style="height:2.00em"></div>

dispatcher 第一次请求时扫描 /usr/lib/lua/luci/controller/**,建立树并缓存到 /tmp/luci-indexcache,节点可以带:

    sysauth: 是否需要认证
    sysauth_authenticator: 用哪个认证器
    leaf: 是否是叶子节点
    target: 模板/函数
    index: 是否是入口节点

<div class="blank-gap" style="height:2.00em"></div>

这里最关键的是 API 的认证挂在哪,api.lua 的写法是:

```lua
local b = node("api")
b.sysauth = "admin"
b.sysauth_authenticator = a          -- api.lua 内的内联函数
b.notemplate = true
...
entry({"api","auth"}, call("rpc_auth"), nil).sysauth = false
entry({"api","env"},  call("rpc_env"),  nil).sysauth = false
```

子节点通过 node 的元表继承 api 节点属性,所以整棵 /api/* 默认都要认证;内联认证器先拿 auth 参数去 luci.sauth 查会话,查不到再回落 tool.doCheck(),和登录页是同一个 doCheck

<div class="blank-gap" style="height:6.00em"></div>

### 请求链总图

```
Browser
  │
  ▼
lighttpd (root)
  ├─ 静态 /www
  ├─ mod_cgi → /www/cgi-bin/luci (Lua)
  │              └─ luci.sgi.cgi → luci.dispatcher
  │                    ├─ controller/eweb/api.lua
  │                    │     └─ luci/modules/*.lua
  │                    │            ├─ UCI 直接读写
  │                    │            └─ cmd.lua → libuflua → SGI
  │                    └─ 认证/会话(dispatcher + sauth + tool.doCheck)
  └─ mod_unifyframe(仅真机 /api/cmd)
        → /tmp/cli_lighttpd_unifyframe_sgi.sock_*      # lighttpd 侧客户端 socket
          → unifyframe-sgi(服务端 /tmp/uniframe_sgi/lib_uf_server.sock)
```

<div class="blank-gap" style="height:6.00em"></div>

## LuCI 框架的内部结构

### 目录分工

| 路径 | 作用 |
| --- | --- |
| luci/controller/ | 路由:  把 URL 映射到函数/模板(eweb/、admin/) |
| luci/modules/ | 业务逻辑:  system、network、overview、diagnose、file、env、cmd、noauth… |
| luci/model/ | UCI/网络模型:  uci.lua、network.lua、firewall.lua、ipkg.lua,以及 cbi/、network/ |
| luci/view/ | 模板:  entry.htm、sysauth.htm、header/footer.htm、cbi/、themes/ |
| luci/sgi/ | CGI 适配层:  cgi.lua、uhttpd.lua、olduhttpd.lua |
| luci/utils/ | 工具:  tool.lua、jsonrpc.lua、logFile.lua、debug.lua(http 不在这里) |
| luci/http.lua + luci/http/ | HTTP 请求/响应封装(顶层) |
| luci/i18n.lua + luci/lang/ | 国际化:  i18n 是单文件,翻译表在 lang/(index.lua、zh_cn.lua) |
| luci/ltn12.lua | 流式编解码(单文件,JSON-RPC 用) |
| luci/template.lua + luci/template/ | 模板引擎 |
| luci/dispatcher.lua、luci/sauth.lua | 路由分发、会话管理 |

<div class="blank-gap" style="height:2.00em"></div>

### 会话

/etc/config/luci:

```
config internal sauth
    option sessionpath "/tmp/luci-sessions"
    option sessiontime 3600
```

Cookie 名 = 设备 SN(取 sysinfo.sysinfo.serial_num,取不到时用 "SN"),值 = sid(32 位十六进制);服务端把 <sid> 写成 /tmp/luci-sessions/<sid>,内容是一张 Lua 字节码表 {rip, user="admin", token, sid};文件 0600、目录 0700,sane() 会校验 uid 与权限;会话是文件 + Cookie,不是数据库;/tmp 是 tmpfs,重启后所有会话失效;配置缺失时 luci/sauth.lua 的兜底是 15*60 = 900 秒(本固件配置为 3600)

<div class="blank-gap" style="height:4.00em"></div>

### 模板与静态资源

模板在 luci/view/,由 luci.template 渲染;静态资源在 /www/luci-static/eweb-ehr;翻译表只有 lang/zh_cn.lua(+ index.lua),其余语言回退英文;首次请求要建控制器索引、加载 i18n、渲染模板,所以 MIPS 全系统仿真下可能 10～20 秒(实测登录页首个请求约 17 秒)

<div class="blank-gap" style="height:4.00em"></div>

### Web 层薄弱

controller 基本只做:

解析请求 → 调 module → 返回 JSON/模板

<div class="blank-gap" style="height:2.00em"></div>

真正的设备操作在 module 或 SGI,module 里大致分三类:

```
直接读写 UCI(luci.model.uci)
走 cmd → libuflua → SGI(设备能力、状态、命令)
直接 读写文件 / 执行 shell(luci.sys.exec、tool.forkExec)
```

<div class="blank-gap" style="height:2.00em"></div>

因此这意味着,寻找 Web 漏洞的话,不能只看 controller,要跟到 module / SGI;读业务逻辑,先找 module,再找它调用了谁(UCI / cmd / 文件 / shell);认证相关的缺陷往往在 luci/utils/tool.lua 和 luci/dispatcher.lua,而不是 controller 本身

<div class="blank-gap" style="height:6.00em"></div>

## 锐捷 SGI / unifyframe 层

### 为什么有这一层

Web 是 Lua,设备操作大量是 C/C++ 原生模块(无线、交换、网络、系统),如果每个 Web 请求都直接链接这些原生库,Lua 进程会变得又大又脆,锐捷的做法是:

```
Web Lua  ──unix socket──►  unifyframe-sgi(常驻)  ──►  原生模块 / 业务 Lua 模块
```

好处:  解耦、统一权限、统一日志;代价:  多了一层序列化/协议/错误码,调试复杂

<div class="blank-gap" style="height:4.00em"></div>

### 组件

| 组件 | 作用 |
| --- | --- |
| unifyframe-sgi.elf | SGI 守护进程:  收请求、按 moduleId 找模块、执行、回包 |
| uf_ubus_call.elf | 注册 ubus 对象、监控并在异常时重启 SGI、记录调用 |
| uf_sys | 多调用二进制;dev_sta/dev_config/ac_config/dev_cap 是它的软链 |
| libunifyframe.so | unix socket、帧协议、client/server |
| libuflua.so | Lua 绑定:  client_call() → uf_client_call() |
| mod_unifyframe.so | lighttpd 模块:  把 /api/cmd 转给 SGI |

<div class="blank-gap" style="height:2.00em"></div>

### 调用类型(ctype)

ctype 不是一张表,而是每个模块文件各自实现的 get_ctype(),fetch() 把它作为第一个参数传给 libuflua.client_call():

```lua
-- ac_config.lua
function get_ctype() local a; a = 0; return a end
-- dev_config.lua
function get_ctype() return 1 end
-- dev_sta.lua
function get_ctype() return 2 end
-- dev_cap.lua
function get_ctype() return 3 end
```

| ctype | 命令 | 典型用途 |
| --- | --- | --- |
| 0 | ac_config | 控制器/AP 配置 |
| 1 | dev_config | 设备配置 |
| 2 | dev_sta | 设备状态/动作 |
| 3 | dev_cap | 设备能力 |

luci/modules/cmd.lua 里的 acConfig、devConfig、devSta、devCap 就是这四类包装

<div class="blank-gap" style="height:2.00em"></div>

### 模块系统

/usr/bin/dev_modules_info 是 /tmp/rg_device/dev_modules_info 的软链,内容来自 /sbin/modules_info/modules_info.tar.gz:

```json
{
  "modules": [
    {"moduleId":"1","moduleName":"wireless","type":"group"},
    {"moduleId":"2","moduleName":"timezone","type":"network"},
    {"moduleId":"7","moduleName":"eweb_password","type":"network"},
    {"moduleId":"21","moduleName":"network","type":"single"},
    ...
  ]
}
```

<div class="blank-gap" style="height:2.00em"></div>

三类 type 实际分布:  group 1 个、network 9 个、single 11 个;部分条目额外带 support_mode(如只在 ROUTER 模式可用);SGI 加载它的证据:unifyframe-sgi.elf 里有 /usr/bin/dev_modules_info、uf_get_module_id、"module find in modules_info!"

注意,还有另一套编号:/usr/lib/lua/dev_module_id.lua 的 MODULE_LIST 把名字映射到4 位码(wifi→0141、dev_diag→0181…,查不到返回 9999),用于拼接业务应答里的 rcode,与 modules_info 的 moduleId 不是一回事,不要混用

业务 Lua 模块在:

```
/usr/local/lua/ac_config/
/usr/local/lua/dev_config/
/usr/local/lua/dev_sta/
/usr/local/lua/global/
```

例如 /usr/local/lua/dev_sta/webAuth.lua 就是登录认证的后端模块

<div class="blank-gap" style="height:2.00em"></div>

调用流程

```
Lua: cmd.devSta.get({device="pc", module="webAuth", data={...}})
  → luci.modules.cmd 包装(结果按 JSON 解码,并记录 eweblog/write_log)
    → /usr/lib/lua/dev_sta.lua:fetch(...)
      → require "libuflua"
        → libuflua.client_call(get_ctype()=2, ...)
          → libunifyframe.uf_client_call()
            → unix socket /tmp/uniframe_sgi/lib_uf_server.sock
              → unifyframe-sgi.elf
                → 按 moduleId 找模块(modules_info)
                  → 执行原生模块 / 业务 Lua 模块
                    → 返回 JSON 文本
            ← 原路带回
```

fetch() 的签名有 9 个参数(a~i),其中 g/d/h/i 这类 "1" 会被转成布尔;调用时 device 是必填(常见值 "pc"、"device")

<div class="blank-gap" style="height:4.00em"></div>

### SGI 也会反向调用 Web

unifyframe-sgi.elf 的字符串里有:

```
curl -m 5 -s -k -X POST http://%s/cgi-bin/luci/api/cmd?auth=%s -H content-type:application/json -d '{"method":"%s.%s","params":{"module":"%s","device":"device"}}'
curl -m 5 -s -k -X POST http://%s/cgi-bin/luci/api/cmd?auth=%s -H content-type:application/json -d '{"method":"%s.%s","params":{"module":"%s","data":%s,"device":"device"}}'
```

(另外还有 http://%s/cgi-bin/luci/api/auth 和 http://%s/%s?page=fwd_tbl_json&t=%ld)

这说明控制面是双向的:  Web 可以通过 socket 调 SGI;SGI 也可以通过 HTTP 调 /api/cmd(带 auth 参数),用于跨设备/上下级场景,理解这一点才能理解为什么“认证参数”会在系统内部流动,以及为什么 /api/cmd 是 Web 与设备控制面的交汇点

<div class="blank-gap" style="height:4.00em"></div>

### SGI 的现场

| 路径 | 内容 |
| --- | --- |
| /tmp/uniframe_sgi/lib_uf_server.sock | server socket |
| /tmp/uniframe_sgi/lib_uf_client.sock-%d-%d | client socket(-<pid>-<tid>) |
| /tmp/uniframe_sgi/sgi.log | SGI 主日志 |
| /tmp/uniframe_sgi/client.log | 客户端日志 |
| /tmp/uniframe_sgi/cmd.log | 命令日志 |
| /tmp/uniframe_sgi/error.log | 错误日志(带 .bak) |
| /tmp/uniframe_sgi/record/ | 请求记录 |
| /etc/rg_config/global/、/etc/rg_config/single/ | 全局/单模块配置 JSON |

<div class="blank-gap" style="height:8.00em"></div>

## 配置系统:  UCI、overlay、uci-defaults

### 三个来源

| 来源 | 位置 | 特点 |
| --- | --- | --- |
| 固件默认 | /rom/etc/config/ | 只读,升级时被替换 |
| 用户/运行时 | /etc/config/(overlay) | uci set/commit 写这里 |
| 临时 | /tmp/.uci/、/tmp/rg_device/ | 重启即失 |

镜像里的 /rom 是空目录(只有一个 note),运行期由 mount_root 把 squashfs 移到 /rom、jffs2 挂到 /overlay,之后才有 /rom/etc/config,也就是说"固件默认"这一层是运行时才出现的,解包镜像时看不到

uci set 先写 /tmp/.uci/(staging),uci commit 才合并进 /etc/config;reload_config 做 md5 差分并通过 ubus call service event 通知 procd,procd 再按 /etc/config/ucitrack 触发对应服务的 reload,只 uci set 不 commit,重启就丢;只 commit 不 reload,服务可能还在用旧配置

<div class="blank-gap" style="height:2.00em"></div>

### 关键配置文件

| 文件 | 内容 |
| --- | --- |
| /etc/config/network | LAN/WAN、协议、IP、VLAN |
| /etc/config/system | hostname、时区、NTP |
| /etc/config/luci | 语言、会话、主题 |
| /etc/config/firewall | zone、rule、NAT |
| /etc/config/dhcp | dnsmasq、DHCP 池 |
| /etc/config/dropbear | SSH(仅 develop_mode 真正启动) |
| /etc/config/mqtt、mqlink | 云管理 |
| /etc/config/device_key、mqtt_password | 设备身份/云密码 |
| /etc/config/sysinfo | 型号、SN、forwardMode、WAN IP(运行时生成) |

sysinfo 在固件镜像里根本不存在(不是"不完整"),它由启动过程生成:

    /etc/uci-defaults/02_network 会读 sysinfo.@sysinfo[0].forwardMode / relayMode 并 uci commit -m sysinfo;
    /etc/init.d/sysinfo(sysinfo.elf,START=11)从 /tmp/rg_device/rg_device.json 和 UCI 补齐字段,同时还会 uci commit network、uci commit dhcp、改 auto_nat66;
    仿真是 emu-init.sh 直接写一份等价的 /etc/config/sysinfo

<div class="blank-gap" style="height:4.00em"></div>

### uci-defaults

/etc/uci-defaults/ 里的脚本由 /etc/init.d/boot 的 uci_apply_defaults() 执行:

```sh
for file in $files; do
    ( . "./$(basename $file)" ) && rm -f "$file"
done
uci commit
```

所以它每次 boot 都会调用,但脚本执行成功后立刻被删除(在 overlay 里留下 whiteout),效果上只跑一次;sysupgrade 保留配置时可能重新出现,本固件的脚本包括 01_leds、02_network、03_dat2uci、09_fix-seama-header、10_migrate-shadow、11_migrate-sysctl、12_network-generate-ula、13_migrate-luci、13_migrate-upgrade、14-port_mapping 等

<div class="blank-gap" style="height:8.00em"></div>

## 升级、恢复、工厂模式、调试模式

### 固件升级

Web 侧是两步:

| 入口 | 动作 |
| --- | --- |
| /api/upload/upgradeLocal → luci/modules/file.lua:upgradeLocal() | 上传到 /tmp/firmware.img;include /lib/upgrade;platform_check_image 校验镜像;算 md5、从 /proc/mtd(或 /proc/partitions)取分区大小、stat 取镜像大小,返回 {storage,size,keep,path,valid} 给前端;执行 sync; echo 3 > /proc/sys/vm/drop_caches 清缓存 |
| /api/system 的 upgradeConfirm | 才真正执行升级 |

```lua
"killall dropbear; sleep 2; /sbin/sysupgrade %s %q"   -- 保留配置时带 -n
-- 或云端整包升级:
"rg_tipc_client_upgrade upgrade_req"
```

/sbin/sysupgrade 是标准 OpenWrt 脚本,支持 -r 恢复配置、-b 备份、-n 不保留配置;重启由 sysupgrade 自己完成

<div class="blank-gap" style="height:2.00em"></div>

### 配置备份/恢复

| 场景 | 实现 |
| --- | --- |
| 备份 | backupConfig() 执行 sysupgrade -b -,把输出当文件下载(backup-<hostname>-<product_class>-<date>.tar.gz) |
| 恢复 | /api/upload/restoreConfig 上传到 /tmp/restoreCmd → sysupgrade -r /tmp/restoreCmd → 成功后 sync; sleep 1; reboot |
| 启动时 | 80_mount_root 发现 /sysupgrade.tgz,先 mv 到 /tmp,用 rg_crypto dec -t B 解密后 tar xzf 到 /(解密失败则按明文 tar),成功后 touch /etc/.upgrade_compat_flag |

这条链路把 Web 上传、UCI 配置、rg_crypto、启动脚本 串在一起,是结构上的高价值区域;最后那个 flag 文件正是升级兼容脚本的触发条件

<div class="blank-gap" style="height:2.00em"></div>

### 工厂模式

product_info 里 factory-mode=1 时(preinit 05_detect_factory_mode 同时创建 /tmp/factory-mode 和 /tmp/develop_mode):

| 脚本 | 行为 |
| --- | --- |
| factory_ip(S15) | 用 /sbin/hw/<ProductID>/factory_network 覆盖 /etc/config/network |
| factory(S99) | 把两个 firewall zone 的 input/output/forward 全部改成 ACCEPT 并重启防火墙,杀掉 LED 守护、把 LED 全部置 default-on,然后启动 /usr/sbin/factory(161 KB 的工厂测试程序) |
| /etc/init.d/factory | 在非工厂模式的分支里才删除 telnetd/telnet(两者都是 busybox 软链),不是 boot 脚本干的 |

<div class="blank-gap" style="height:4.00em"></div>

### 开发模式

product_info 里 develop-mode=1 时,preinit 创建 /tmp/develop_mode;dropbear 初始化脚本只有看到这个文件才启动 SSH:

```sh
[ ! -f "/tmp/develop_mode" ] && return
```

也就是说,SSH 是否可用取决于一个 /tmp 标记 + product_info 的标志位,该脚本每次启动还会用 /etc/dropbear_rsa_host_key.bak 覆盖 host key,等于固定主机密钥

<div class="blank-gap" style="height:2.00em"></div>

### 升级兼容脚本

/etc/init.d/upgrade_compat(START=10)在启动时运行 /usr/sbin/upgrade_compat.sh:

| 检查/步骤 | 说明 |
| --- | --- |
| 版本比对 | 比较 /etc/openwrt_version 与 /etc/config/.upgrade_compat,版本不同才继续 |
| flag 检查 | 还要求 /etc/.upgrade_compat_flag 存在,否则直接 return,这个文件只在 80_mount_root 恢复过配置(/sysupgrade.tgz)之后才被 touch |
| 执行 | 满足条件后遍历 /usr/local/upgrade_compat/ 下的所有文件并 eval 执行(.sh、.lua 都会被当脚本跑),日志写到 /tmp/debug/upgrade_compat/upgrade_compat.log |

这类“升级后自动执行脚本”的机制,是结构上的高价值点:  它会在启动早期以 root 执行固定目录下的任意文件
