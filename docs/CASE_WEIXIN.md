# 案例：微信 4.x（Qt5 / mmui）进程内解锁

本案例是库中 `weixin_mmui` provider 的来源。所有数字均为本机实测。

## 环境

| 项 | 值 |
|---|---|
| 系统 | Windows 11 |
| 宿主 Python | 3.14.0，64 位 |
| 目标 | 微信 `4.2.0.13`，`Weixin.exe`（安装目录因机器而异） |
| 目标位数 | 64 位 |
| 窗口 | `class='Qt51514QWindowIcon'`，`title='微信'`，渲染子窗口 `MMUIRenderSubWindowHW` |
| 权限 | 普通用户（非管理员） |
| 关键模块 | `Weixin.dll`，约 196 MB，仅 117 个导出（静态链接 Qt） |

## 症状

解锁前（同一进程、主窗口已显示）：

```text
UIA 节点数：3（backend=uia）
WM_GETOBJECT(OBJID_CLIENT,    -4) -> lresult=0x0
WM_GETOBJECT(UiaRootObjectId, -25) -> lresult=0x0
```

聊天列表、输入框、搜索框全部不可见，只能拿到一圈 Qt 原生的空壳节点。

## 框架判定

- 进程 `Weixin.exe` + 加载 `Weixin.dll`；
- 顶层窗口类 `Qt51514QWindowIcon`（Qt 5.15.14 自绘）；
- 渲染子窗口 `MMUIRenderSubWindowHW`，内部是 `mmui` 自绘控件（**没有**独立 HWND）。

## 为什么不能靠导出表

`Weixin.dll` 静态链接了 Qt，只有 117 个导出，`QAccessible*` 一个都没有。
所以不能用"按导出名找函数"的路子（企业微信的 DuiLib 方案能那么做），
只能改**指令字节**，且地址必须每次现场定位。

## 门控结构

`QAccessible::queryAccessibleInterface` 开头是一段"未激活就直接返回 nullptr"的短路：

```asm
cmp  byte ptr [rip+disp32], 0     ; 80 3D <disp32> 00   gate = QAccessible::active
je   short_circuit                ; 0F 84 <rel32>
...
```

本版本（4.2.0.13）实测地址：

| 名字 | RVA | 字节 / 目标 |
|---|---|---|
| getter | `0x87B130` | `0F B6 05 <disp32>`（`movzx eax, byte ptr [rip+disp]`）+ `C3` |
| setter | `0x87B140` | `88 0D <disp32>`（`mov byte ptr [rip+disp], cl`）+ `C3` |
| gate 字节 | `0xB50ABC8` | 初始 `0x00`，即 `QAccessible::active` |
| cmp | `0x87A93B` | `80 3D <disp32> 00`，disp 指向 `0xB50ABC8` |
| patch | `0x87A942` | `0F 84 EA 06 00 00`（`je`，6 字节） |

把 `0x87A942` 起的 6 字节改成 `90 90 90 90 90 90`，分支被跳过，
interface 正常创建，无障碍树立刻展开。

### 定位必须按结构特征

RVA 会随版本变化，写死就废了。`find_gate_site()` 要求**三条线索互相印证**：

1. 存在 `movzx eax, byte [rip+disp]` + `ret`（getter）；
2. 存在 `mov byte [rip+disp], cl` + `ret`（setter），且指向**同一个字节**；
3. 存在 `cmp byte [rip+disp], 0` + `je rel32`，disp 也指向同一字节，且位于 getter
   之前、距离不超过 `0x2000`（"同一函数内"的近似；本版本实际 0x7F5）。

任一条不满足就拒绝执行，**不猜、不硬写**。定位结果落在 `.text` 内或 gate 不在数据段，
同样拒绝——这是防"长得像但写错位置"的最后一道闸。

## 验证数据

| 指标 | 关态 | 开态 |
|---|---|---|
| UIA 节点数 | 3 | 63（展开搜索面板时 83） |
| `WM_GETOBJECT(UiaRootObjectId, -25)` | `0x0` | `0x10000` |
| `WM_GETOBJECT(OBJID_CLIENT, -4)` | `0x0` | `0xC1xx`（对象地址，每次不同） |
| 稳定性 | —— | 60 秒内节点数与探针不变、无崩溃 |
| 写回原 6 字节后 | 节点回落 3 | 双向可逆 |

另外确认：

- gate 字节**全程保持 `0x00`**（没有改开关本身）；`+0x28` 计数器与 `+0x2c..0x2f`
  四个标志都不变；
- 不需要注入 DLL、不需要远程线程、不需要改屏幕阅读器标志（`SPI_GETSCREENREADER`）；
- 改动落在写时复制页，只在本进程有效，**重启微信即恢复磁盘原值**。

### 真实 UI 操作验收

只数节点数不够，还要证明控件可读写：

- 目标：搜索框 `mmui::XValidatorTextEdit`；
- 前提：先展开搜索面板（未展开时该控件不存在），UIA 遍历深度上限至少 40
  （provider 内部固定用 `max(ctx.depth, 40)`）；
- 操作：`ValuePattern.SetValue("aaa")` → 读回 → 清空。

## 第三方独立交叉验证

本节记录一台独立机器上用第三方 RPA 工具（影刀）捕获微信 UIA 时的观测结果。
它与本库无任何代码关系，是**外部来源的正交证据**。

观测手段（只读、不改目标）：

- ETW 观察影刀 Provider 进程的行为：只有一次对 `Weixin.dll` 的远程写，
  没有任何 DLL 注入、没有 `CreateRemoteThread` 桩；
- 目标进程整段 `.text`（126,318,871 字节）与磁盘文件逐字节比对。

实测结论（同一版本 4.2.0.13）：

| 项 | 影刀观测 | 本库自测 |
|---|---|---|
| 补丁点 | `rva 0x87A942` | `rva 0x87A942` |
| 写入内容 | `0F 84 EA 06 00 00` → 6×`90` | 同 |
| 注入 DLL / 远程线程 | 无 / 无 | 无 / 无 |
| gate `0xB50ABC8` | 全程 `0x00` | 全程 `0x00` |
| `.text` 差异点数量 | 仅 1 处（即补丁点） | —— |
| 节点数 | 4 → 63 | 3 → 63 |
| `WM_GETOBJECT(OBJID_CLIENT, -4)` | `0xC148` | `0xC1xx` |
| `WM_GETOBJECT(UiaRootObjectId, -25)` | `0x10000` | `0x10000` |

这组数据的意义：

1. **补丁点被独立复现**。两个互不相关的实现落到同一 RVA、写同样 6 字节，
   说明 `find_gate_site()` 的三条线索判据选中的位置是对的，不是"碰巧节点数涨了"。
2. **6 字节是充分的**。对方全程未改 gate 字节、也未动 `+0x28` 计数器或
   `+0x2c..0x2f` 标志，效果与本库一致 —— 支持上文"不需要改开关本身"的结论。
3. **关态节点数会浮动**（影刀看到 4，本库记 3，都远低于开态）。
   这是第二个样本，再次说明判据必须用阈值（`ON_NODE_THRESHOLD`），
   不能用等值比较；状态判定仍以补丁点字节（6×90 = 开）为准。
4. **改动面可核验**。把"整段 `.text` 与磁盘逐字节比对"作为证据手段，
   能回答"除了这 6 字节还动过别处吗"，比只数节点数更硬。

注意：`0x87A942` 只是本版本的留痕记录，与上文 RVA 表同性质。
本 provider 的定位**仍然全部走结构特征**，不据此新增任何硬编码地址；
影刀的实现也不作为依赖或前提 —— 本库不调用它、不读写它的目录。

## 限制

1. **仅内存**：不写磁盘、不改注册表、不注入 DLL；重启微信后需要重新 `unlock`。
2. **跟随版本**：4.2.0.13 的 RVA 只作为记录，provider 每次运行都重新定位；
   升级后若特征变化会拒绝执行，不会乱写。
3. **x64 only**：`Weixin.dll` 必须是 PE32+；32 位分支未验证，直接拒绝。
4. **同权限**：微信以管理员运行时，本命令也要管理员，否则 `WriteProcessMemory` 报错。
5. **窗口必须可见**：最小化时任何应用都只有 1 个节点，不能据此判断失败。
6. 只有主窗口进程有这套结构；多开实例需对目标 pid 分别执行。

## 复现

```powershell
# 只读：看识别结果、当前节点数、定位到的 RVA
uiaunlock scan --pid <pid>

# 只打印计划，不写任何字节
uiaunlock unlock --pid <pid> --dry-run

# 写入 6×NOP（写前备份并回读校验，写完恢复页保护）
uiaunlock unlock --pid <pid> --yes

# A/B 可逆：关 -> 开 ->（原状态是关就关回）
uiaunlock verify --pid <pid>
```

脚本里需要"关回去"时，`WeixinMmuiProvider.restore(ctx)` 会把磁盘原值写回补丁点，
等价于 `--off`。

## 踩过的坑

1. **改 gate 字节没用**：真正决定"要不要返回 interface"的是那条 `je`，gate 只是判断条件；
   改 gate 还要担心被别处重置。
2. **导出表里找不到 `QAccessible`**：静态链接 Qt，117 个导出全是业务符号。
3. **搜索框在树很深的位置**：深度 6 的遍历看不到它，容易误判"解锁无效"。
4. **节点数会被面板状态影响**：3 / 63 / 83 都是正常值，判据要用阈值而不是等值比较，
   状态则以补丁点字节为准（6×90 = 开）。
5. **写完必须回读**：`WriteProcessMemory` 成功不代表生效；回读 6 字节 + 节点数双校验。
