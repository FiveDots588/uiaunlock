"""uiaunlock.providers.weixin_mmui —— 微信 4.x（Qt5 / mmui）UIA 无障碍树进程内解锁。

原理
----
微信主界面是 Qt5 自绘（窗口类形如 ``Qt51514QWindowIcon``，渲染子窗口
``MMUIRenderSubWindowHW``），并且把 Qt 的无障碍树默认关着。
``QAccessible::queryAccessibleInterface`` 开头有一段：

    cmp byte ptr [rip + gate], 0      ; 80 3D <disp32> 00
    je  直接返回 nullptr              ; 0F 84 <rel32>

``gate`` 就是 ``QAccessible::active`` 这个字节，启动时是 0，于是函数立刻返回空
interface —— UIA/MSAA 客户端只能看到 3 个骨架节点。

把这条 ``je``（6 字节）在**目标进程内存**里改成 6 个 NOP，分支被跳过，
无障碍树立刻展开。实测（2026-11，Weixin 4.2.0.13，x64，Windows 11）：

- 节点数 3 → 63（展开搜索面板时 83）；
- ``WM_GETOBJECT(UiaRootObjectId=-25)`` 的 lresult 从 ``0x0`` 变为 ``0x10000``，
  ``OBJID_CLIENT(-4)`` 变为 ``0xC1xx``；
- 60 秒内稳定、无崩溃；写回原 6 字节后节点数回落，双向可逆；
- 解锁后搜索框 ``mmui::XValidatorTextEdit`` 可用 ``ValuePattern.SetValue``
  写入并读回（真实 UI 操作验收通过）。

边界（务必读）
--------------
- **只改目标进程内存**：不写磁盘、不改注册表、不注入 DLL、不起远程线程；
  改动落在写时复制页，微信重启即恢复磁盘原值。
- **不需要**改 gate 字节本身（全程保持 0x00），也不需要读屏软件标志。
- **版本绑定**：补丁点每次运行都用结构特征在磁盘 Weixin.dll 里现场定位，
  不写死任何 RVA；微信升级后如果特征变了，会明确拒绝执行而不是乱写。
- 需要与微信同权限（微信以管理员运行时本命令也要管理员）。

────────────────────────────────────────────────────────────────────────
微信升级后如何重新定位
────────────────────────────────────────────────────────────────────────
本 provider 不含任何硬编码地址，定位全部由 :func:`find_gate_site` 完成。
升级后如果报错，按报错类型分三步查：

1) "没找到 getter/setter 对"
   说明 Qt 的无障碍总开关不再是一个"直接读/写同一字节并 ret"的小函数。
   用调试器或 capstone 在 ``Weixin.dll`` 的 ``.text`` 里搜：

       getter: 0F B6 05 ?? ?? ?? ?? C3        ; movzx eax, byte [rip+disp]; ret
       setter: 88 0D    ?? ?? ?? ?? C3        ; mov   byte [rip+disp], cl; ret

   RIP 相对目标 = 指令起点 + 指令长度（getter 是 +7，setter 是 +6），
   两者指向同一地址的那个字节就是 gate。

2) "找到 gate 但没找到 cmp+je 序列"
   在 ``.text`` 里搜 ``80 3D ?? ?? ?? ?? 00`` 且 imm8 为 0、紧随 ``0F 84``
   的序列，把 disp32 按同样规则换算成绝对 RVA，要求等于上一步的 gate。
   ``0F 84`` 所在位置就是补丁点（6 字节）。
   若编译器把 ``je`` 换成了 ``jne`` / ``test`` 或尾部跳转，就以 gate 为准，
   人工确认"gate == 0 就跳过创建"的那条分支，把它的 6 字节当作补丁点。

3) "cmp 指向的字节与 getter/setter 不一致" / "gate 不在数据段"
   说明命中了一个长得像但不是目标的序列。带上 ``--dry-run`` 打印的候选信息
   （``find_gate_site`` 的 evidence）人工比对；确认新特征后改
   :func:`find_gate_site` 里的字节模式即可，**不要**改成写死 RVA。

版本记录：
    4.2.0.13  getter=0x87B130  setter=0x87B140
              cmp=0x87A93B  patch=0x87A942  gate=0xB50ABC8
              实测 3 -> 63 节点，UiaRootObjectId 0x0 -> 0x10000
"""
from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .. import pe, probe, w32
from ..probe import NodeCount
from ..w32 import W32Error
from .base import (
    KIND_IN_PROCESS,
    Plan,
    Provider,
    ProviderError,
    UnlockResult,
    VerifyResult,
)

# ---------------------------------------------------------------- 目标特征
PROCESS_EXE = "Weixin.exe"
MODULE_NAME = "Weixin.dll"
WINDOW_CLASS_PREFIX = "Qt515"
WINDOW_CLASS_MARK = "QWindowIcon"
TEXT_SECTION = ".text"

# 补丁点固定 6 字节：0F 84 <rel32> -> 90 90 90 90 90 90
PATCH_SIZE = 6
PATCH_NOP = b"\x90" * PATCH_SIZE
JE_OPCODE = b"\x0F\x84"

# "同一函数内"的启发式距离：实测 4.2.0.13 里 cmp 在 getter 之前 0x7F5 字节，
# 取 0x2000 留足余量，同时能排除掉"另一个函数里恰好引用同一字节"的假阳性。
MAX_GETTER_DISTANCE = 0x2000

# 微信的控件树层级较深（搜索框要 40 层才够），节点统计必须用大深度。
MIN_TREE_DEPTH = 40

# 节点数判据（本机实测：关态 3，开态 63，搜索面板展开 83）。
ON_NODE_THRESHOLD = 20
OFF_NODE_THRESHOLD = 8
UNLOCK_TIMEOUT_S = 6.0

READ_ACCESS = w32.PROCESS_QUERY_INFORMATION | w32.PROCESS_VM_READ
WRITE_ACCESS = READ_ACCESS | w32.PROCESS_VM_OPERATION | w32.PROCESS_VM_WRITE


class LocateError(RuntimeError):
    """结构特征定位失败（没找到 getter/setter 对、没有 cmp+je、交叉校验不一致）。"""


@dataclass
class GateSite:
    """一次成功定位的结果。所有 RVA 都相对 ``Weixin.dll`` 模块基址。"""

    gate_rva: int
    getter_rva: int
    setter_rva: int
    cmp_rva: int
    patch_rva: int
    disk_bytes: bytes = b""
    evidence: List[str] = field(default_factory=list)

    @property
    def patch_size(self) -> int:
        return len(self.disk_bytes) or PATCH_SIZE


# ---------------------------------------------------------------- 特征定位


def _scan_getters(text: bytes, text_rva: int) -> Dict[int, List[int]]:
    """找 ``movzx eax, byte ptr [rip+disp32]`` + ``ret``，返回 {gate_rva: [getter_rva]}。"""
    found: Dict[int, List[int]] = {}
    needle = b"\x0F\xB6\x05"
    i = text.find(needle)
    while i >= 0:
        # 0F B6 05 <disp32> C3 = 8 字节；要求紧跟 ret，才算"直接返回开关值"
        if i + 8 <= len(text) and text[i + 7] == 0xC3:
            disp = struct.unpack_from("<i", text, i + 3)[0]
            # RIP 相对寻址的基准是"下一条指令"，即起点 + 7
            found.setdefault(text_rva + i + 7 + disp, []).append(text_rva + i)
        i = text.find(needle, i + 1)
    return found


def _scan_setters(text: bytes, text_rva: int) -> Dict[int, List[int]]:
    """找 ``mov byte ptr [rip+disp32], cl`` + ``ret``，返回 {gate_rva: [setter_rva]}。"""
    found: Dict[int, List[int]] = {}
    needle = b"\x88\x0D"
    i = text.find(needle)
    while i >= 0:
        # 88 0D <disp32> C3 = 7 字节
        if i + 7 <= len(text) and text[i + 6] == 0xC3:
            disp = struct.unpack_from("<i", text, i + 2)[0]
            found.setdefault(text_rva + i + 6 + disp, []).append(text_rva + i)
        i = text.find(needle, i + 1)
    return found


def _scan_gate_tests(text: bytes, text_rva: int) -> List[dict]:
    """找 ``80 3D <disp32> 00`` + ``0F 84 <rel32>``（cmp gate,0 + je rel32）。"""
    out: List[dict] = []
    needle = b"\x80\x3D"
    i = text.find(needle)
    while i >= 0:
        # 80 3D disp32 imm8 = 7 字节；紧跟 0F 84 rel32 = 6 字节；合计 13
        if (
            i + 13 <= len(text)
            and text[i + 6] == 0x00
            and text[i + 7: i + 9] == JE_OPCODE
        ):
            disp = struct.unpack_from("<i", text, i + 2)[0]
            out.append({
                "cmp_rva": text_rva + i,
                "patch_rva": text_rva + i + 7,
                "gate_rva": text_rva + i + 7 + disp,
            })
        i = text.find(needle, i + 1)
    return out


def find_gate_site(
    text: bytes,
    text_rva: int = 0,
    max_distance: int = MAX_GETTER_DISTANCE,
) -> GateSite:
    """在 ``.text`` 机器码里按结构特征定位 gate 字节与 je 补丁点。

    三条线索必须互相印证才认：

    1. 存在 ``movzx eax, byte [rip+disp]`` + ``ret``（getter）；
    2. 存在 ``mov byte [rip+disp], cl`` + ``ret``（setter），且指向**同一个字节**；
    3. 存在 ``cmp byte [rip+disp], 0`` + ``je rel32``，disp 也指向同一字节，
       并且位置在 getter 之前、距离不超过 ``max_distance``（同一函数内的近似）。

    任一条不满足都抛 :class:`LocateError` —— 宁可拒绝执行，也不能凭"看起来像"
    就往目标进程里写字节。
    """
    getters = _scan_getters(text, text_rva)
    setters = _scan_setters(text, text_rva)
    gates = set(getters) & set(setters)
    if not gates:
        raise LocateError(
            "没找到 getter/setter 对：没有任何一个数据字节同时被 "
            "`movzx eax, byte [rip+disp]` 和 `mov byte [rip+disp], cl` 直接读写。"
            "Qt 版本可能变了，见本模块 docstring 的「升级后如何重新定位」"
        )

    tests = _scan_gate_tests(text, text_rva)
    if not tests:
        raise LocateError(
            "找到了 getter/setter，但没找到 `80 3D <disp32> 00` + `0F 84` 序列"
        )

    candidates: List[Tuple[int, int, dict]] = []
    for item in tests:
        gate = item["gate_rva"]
        if gate not in gates:
            continue
        # cmp 必须位于 getter 之前：这是"同一个函数里先判断再返回"的形态
        later = [g for g in getters[gate] if g > item["cmp_rva"]]
        if not later:
            continue
        getter_rva = min(later)
        distance = getter_rva - item["cmp_rva"]
        if distance > max_distance:
            continue
        candidates.append((distance, getter_rva, item))

    if not candidates:
        raise LocateError(
            "cmp/je 指向的字节与 getter/setter 不一致，或与 getter 距离超过 "
            f"0x{max_distance:X} 字节（疑似不在同一个函数内）。候选 gate："
            + ", ".join(f"0x{g:X}" for g in sorted(gates)[:8])
        )

    # 多个候选时取"离 getter 最近"的那个，并保留候选数量作为证据
    distance, getter_rva, item = min(candidates, key=lambda c: c[0])
    gate_rva = item["gate_rva"]
    setter_rva = min(setters[gate_rva])

    offset = item["patch_rva"] - text_rva
    patch_bytes = text[offset: offset + PATCH_SIZE]
    if len(patch_bytes) != PATCH_SIZE or not patch_bytes.startswith(JE_OPCODE):
        raise LocateError(
            f"补丁点 0x{item['patch_rva']:X} 的字节不是以 0F 84 开头的 je rel32"
        )

    evidence = [
        f"getter rva=0x{getter_rva:X}  movzx eax, byte ptr [rip+disp] -> 0x{gate_rva:X}",
        f"setter rva=0x{setter_rva:X}  mov byte ptr [rip+disp], cl   -> 0x{gate_rva:X}",
        f"cmp    rva=0x{item['cmp_rva']:X}  80 3D <disp32> 00          -> 0x{gate_rva:X}",
        f"patch  rva=0x{item['patch_rva']:X}  0F 84 <rel32>（6 字节，距 getter 0x{distance:X}）",
        f"gate   rva=0x{gate_rva:X}",
    ]
    if len(candidates) > 1:
        evidence.append(f"另有 {len(candidates) - 1} 个候选，已取距 getter 最近者")

    return GateSite(
        gate_rva=gate_rva,
        getter_rva=getter_rva,
        setter_rva=setter_rva,
        cmp_rva=item["cmp_rva"],
        patch_rva=item["patch_rva"],
        disk_bytes=patch_bytes,
        evidence=evidence,
    )


# ---------------------------------------------------------------- provider


class WeixinMmuiProvider(Provider):
    id = "weixin_mmui"
    display_name = "微信 4.x（Qt5 / mmui）无障碍树开关（进程内）"
    kind = KIND_IN_PROCESS
    priority = 85  # 运行期热开、可逆；低于已验证更久的企业微信方案，高于启动期方案
    notes = (
        "已验证方案：把 Weixin.dll 里 `cmp gate,0` 后的 je 改成 6×NOP，"
        "在该进程生命周期内展开 UIA 树；只改内存，重启微信即恢复。"
    )

    def __init__(self) -> None:
        # 定位结果缓存：key=(pid, 模块基址)。同一进程内不必反复读 196MB 的 DLL。
        self._cache: Dict[Tuple[int, int], Tuple[GateSite, str]] = {}

    # ------------------------------------------------------------ 定位

    def locate(self, ctx) -> Tuple[GateSite, str]:
        """在磁盘 ``Weixin.dll`` 的 ``.text`` 里现场定位，返回 ``(site, 来源)``。

        为什么读磁盘而不是读内存：特征扫描要遍历上百 MB 的 .text，按节读文件
        最快；同时磁盘上的这 6 字节还能作为"原值"基准（用来判断当前是否已打补丁）。
        运行中的模块与磁盘文件若因热更新不一致，写入前的回读校验会发现。
        """
        mod = ctx.module(MODULE_NAME)
        if mod is None:
            raise ProviderError(f"目标进程未加载 {MODULE_NAME}（微信可能已退出/重启）")

        key = (ctx.pid, mod.base)
        if key in self._cache:
            return self._cache[key]

        path = mod.path
        if not path or not os.path.isfile(path):
            raise ProviderError(
                f"读不到磁盘上的 {MODULE_NAME}（模块路径为空或文件不存在）："
                "无法做结构特征定位。请确认与微信同权限运行"
            )
        try:
            machine, is_64, sections = pe.parse_layout_file(path)
        except (OSError, pe.PEError) as exc:
            raise ProviderError(f"解析 {MODULE_NAME} 的 PE 头失败：{exc}") from exc
        if not is_64 or machine != pe.MACHINE_X64:
            raise ProviderError(
                f"{MODULE_NAME} 不是 x64 镜像（machine=0x{machine:04X}），拒绝执行"
            )

        text = next((s for s in sections if s.name == TEXT_SECTION), None)
        if text is None:
            raise ProviderError(f"{MODULE_NAME} 里没有 {TEXT_SECTION} 段")
        try:
            data = pe.read_section_file(path, text)
        except OSError as exc:
            raise ProviderError(f"读取 {TEXT_SECTION} 段失败：{exc}") from exc

        try:
            site = find_gate_site(data, text.virtual_address)
        except LocateError as exc:
            raise ProviderError(str(exc)) from exc

        holder = next((s for s in sections if s.contains(site.gate_rva)), None)
        if holder is None or holder.name == TEXT_SECTION:
            raise ProviderError(
                f"定位到的 gate 0x{site.gate_rva:X} 不在数据段"
                f"（段={holder.name if holder else '越界'}），特征匹配不可信，拒绝执行"
            )
        site.evidence.append(f"gate   rva=0x{site.gate_rva:X}  (段 {holder.name})")
        site.evidence.append(f"磁盘补丁点 = {site.disk_bytes.hex(' ').upper()}")

        self._cache[key] = (site, path)
        return site, path

    # ------------------------------------------------------------ 内存读写

    def _read_patch(self, ctx, site: GateSite) -> bytes:
        """读补丁点的当前 6 字节（只读，不需要写权限）。"""
        mod = ctx.module(MODULE_NAME)
        if mod is None:
            raise ProviderError(f"目标进程未加载 {MODULE_NAME}")
        address = mod.base + site.patch_rva
        try:
            with w32.MemoryReader(ctx.pid) as reader:
                data = reader.read(address, site.patch_size)
        except W32Error as exc:
            raise ProviderError(
                f"读取补丁点 0x{address:X} 失败：{exc}"
            ) from exc
        if len(data) != site.patch_size:
            raise ProviderError(
                f"读取补丁点 0x{address:X} 只拿到 {len(data)} 字节，目标可能已退出"
            )
        return data

    def _write_patch(self, ctx, site: GateSite, payload: bytes, label: str) -> dict:
        """把补丁点写成 ``payload``：查保护 -> 改 RWX -> 写 -> 刷指令缓存 -> 恢复保护。

        写前必须回读并确认当前内容是"磁盘原值"或"6×90"之一；其它内容一律拒绝，
        避免定位错误时把正常指令改成 NOP 导致微信崩溃。
        """
        mod = ctx.module(MODULE_NAME)
        if mod is None:
            raise ProviderError(f"目标进程未加载 {MODULE_NAME}")
        address = mod.base + site.patch_rva
        current = self._read_patch(ctx, site)

        record = {
            "label": label,
            "address": f"0x{address:X}",
            "before": current.hex(" ").upper(),
            "after": payload.hex(" ").upper(),
            "written": False,
        }
        if current == payload:
            record["note"] = "已是目标内容，跳过写入"
            return record
        if current not in (site.disk_bytes, PATCH_NOP):
            raise ProviderError(
                f"拒绝写入（{label}）：补丁点当前 6 字节 = {current.hex(' ').upper()}，"
                f"既不是磁盘原值 {site.disk_bytes.hex(' ').upper()}，也不是 "
                f"{PATCH_NOP.hex(' ').upper()}。可能定位错了或微信已升级，"
                "请重启微信后重试"
            )

        try:
            with w32.ProcessHandle(ctx.pid, WRITE_ACCESS) as handle:
                info = w32.virtual_query(handle, address)
                old_protect = int(info.Protect)
                record["old_protect"] = f"0x{old_protect:X}"
                try:
                    w32.virtual_protect_ex(
                        handle, address, len(payload), w32.PAGE_EXECUTE_READWRITE
                    )
                    written = w32.write_process_memory(handle, address, payload)
                    w32.flush_instruction_cache(handle, address, len(payload))
                finally:
                    w32.virtual_protect_ex(handle, address, len(payload), old_protect)
                readback = w32.read_process_memory(handle, address, len(payload))
        except W32Error as exc:
            raise ProviderError(f"写入补丁点失败：{exc}") from exc

        record["written"] = True
        record["written_bytes"] = written
        record["readback"] = readback.hex(" ").upper()
        if readback != payload:
            raise ProviderError(
                f"回读校验失败：期望 {payload.hex(' ').upper()}，"
                f"实际 {readback.hex(' ').upper()}；补丁可能未生效"
            )
        return record

    # ------------------------------------------------------------ 节点与探针

    def _depth(self, ctx) -> int:
        """微信的树很深，统计深度至少 40（搜索框在 40 层以内）。"""
        return max(int(getattr(ctx, "depth", 6) or 6), MIN_TREE_DEPTH)

    def _count(self, ctx) -> NodeCount:
        return probe.count_nodes(ctx.hwnd, max_depth=self._depth(ctx))

    @staticmethod
    def _probes(ctx) -> Dict[str, str]:
        """三种 WM_GETOBJECT 探针的 lresult 快照（只读）。"""
        try:
            hits = probe.probe_window(ctx.hwnd)
        except Exception:
            return {}
        return {h.name: f"0x{h.lresult & 0xFFFFFFFFFFFFFFFF:X}" for h in hits}

    # ------------------------------------------------------------ 识别

    def detect(self, ctx) -> float:
        """置信度：加载 Weixin.dll 0.50 + Qt5 自绘窗口类 0.30 + 进程名 0.20。

        没有 Weixin.dll 直接 0：同名窗口类的 Qt 应用很多，不能靠窗口类认微信。
        """
        if ctx.module(MODULE_NAME) is None:
            return 0.0
        score = 0.50
        cls = str(getattr(ctx, "window_class", "") or "")
        if cls.startswith(WINDOW_CLASS_PREFIX) and WINDOW_CLASS_MARK in cls:
            score += 0.30
        if str(getattr(ctx, "process_name", "") or "").lower() == PROCESS_EXE.lower():
            score += 0.20
        return min(1.0, score)

    # ------------------------------------------------------------ 计划

    def _warnings(self) -> List[str]:
        return [
            "本方案会修改目标进程内 Weixin.dll 的 6 个指令字节（je -> 6×NOP）："
            "只影响当前进程，不写磁盘、不注入 DLL、不起远程线程",
            "写前会回读校验；当前内容既不是磁盘原值也不是 6×90 时一律拒绝执行",
            "需要与微信相同的权限（微信以管理员运行时，本命令也要管理员）",
            "开关只在本次进程生命周期内有效，微信重启后需重新 unlock",
            "若机器上同时装有会自行给微信打补丁的 RPA/自动化工具：plan/--dry-run 显示"
            "「已解锁」属正常（unlock 会幂等跳过写入）；但 restore 与 verify 的强制关闭"
            "会临时或永久关掉这棵树，可能打断对方正在抓取元素的操作",
            "微信升级后特征可能变化，本库每次运行都重新定位；定位失败会拒绝执行",
        ]

    def plan(self, ctx) -> Plan:
        """纯预览：定位 + 读当前字节，不写任何东西。"""
        warnings = self._warnings()
        mod = ctx.module(MODULE_NAME)
        base = dict(
            provider_id=self.id, display_name=self.display_name, kind=self.kind,
            pid=ctx.pid, bitness=ctx.bitness, warnings=warnings,
        )
        if mod is None:
            return Plan(allowed=False, reason=f"目标进程未加载 {MODULE_NAME}", **base)
        if int(ctx.bitness) != 64:
            return Plan(
                allowed=False,
                reason=f"目标进程是 {ctx.bitness} 位；本方案只支持 x64 微信（Weixin.dll 为 x64 镜像）",
                **base,
            )

        try:
            site, source = self.locate(ctx)
        except ProviderError as exc:
            return Plan(allowed=False, reason=f"结构特征定位失败：{exc}", **base)

        try:
            current = self._read_patch(ctx, site)
        except ProviderError as exc:
            return Plan(allowed=False, reason=str(exc), **base)

        address = mod.base + site.patch_rva
        steps = [
            "定位（只读）：" + site.evidence[0],
            "交叉校验：" + "；".join(site.evidence[1:4]),
            f"当前补丁点 0x{address:X} = {current.hex(' ').upper()}"
            f"（{'已解锁' if current == PATCH_NOP else '未解锁'}）",
            f"写前备份这 6 字节（磁盘原值 {site.disk_bytes.hex(' ').upper()}）",
            "VirtualQueryEx 取原保护 -> VirtualProtectEx(RWX) -> WriteProcessMemory(6×90) "
            "-> FlushInstructionCache -> 恢复原保护",
            "回读校验 = 90 90 90 90 90 90",
            f"统计 UIA 节点数（深度 ≥ {MIN_TREE_DEPTH}）与三探针，节点数明显增加才算成功",
            "还原方式：写回磁盘原值（verify 结束时自动恢复到原状态）",
        ]
        if current not in (site.disk_bytes, PATCH_NOP):
            return Plan(
                allowed=False,
                reason=(
                    f"补丁点当前字节 {current.hex(' ').upper()} 既不是磁盘原值 "
                    f"{site.disk_bytes.hex(' ').upper()}，也不是 6×90；拒绝执行"
                    "（可能定位错了或微信已升级，请重启微信后重试）"
                ),
                steps=steps, **base,
            )

        return Plan(
            allowed=True,
            reason=f"结构特征定位来源：{source}",
            steps=steps, **base,
        )

    # ------------------------------------------------------------ 解锁

    def unlock(self, ctx) -> UnlockResult:
        started = time.time()
        plan = self.plan(ctx)
        if not plan.allowed:
            return UnlockResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"拒绝执行：{plan.reason}",
                before_nodes=ctx.node_total, after_nodes=ctx.node_total,
                evidence={"plan": plan.as_dict()},
                duration_ms=int((time.time() - started) * 1000),
            )

        try:
            site, source = self.locate(ctx)
        except ProviderError as exc:
            return UnlockResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"定位失败：{exc}",
                before_nodes=ctx.node_total, after_nodes=ctx.node_total,
                duration_ms=int((time.time() - started) * 1000),
            )

        before = self._count(ctx)
        probes_before = self._probes(ctx)
        try:
            record = self._write_patch(ctx, site, PATCH_NOP, "打开（je -> 6×NOP）")
        except ProviderError as exc:
            return UnlockResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"写入失败：{exc}",
                before_nodes=before.count, after_nodes=before.count,
                evidence={
                    "export_source": source, "evidence": site.evidence,
                    "probes_before": probes_before, "plan": plan.as_dict(),
                },
                duration_ms=int((time.time() - started) * 1000),
            )

        after = probe.wait_node_count(
            ctx.hwnd,
            lambda n: n.count > before.count or n.count >= ON_NODE_THRESHOLD,
            timeout_s=UNLOCK_TIMEOUT_S,
            max_depth=self._depth(ctx),
        )
        probes_after = self._probes(ctx)

        grew = after.count > before.count
        # 幂等：本来就是开态（写前已是 6×90）时只需要"当前仍可用"
        already = not record.get("written", False)
        ok = after.count >= ON_NODE_THRESHOLD and (grew or already)

        if ok:
            message = (
                f"解锁成功：UIA 节点数 {before.count} -> {after.count}"
                if grew else
                f"目标已处于解锁态（节点数 {after.count}），已重新确认补丁"
            )
        elif after.backend != "uia":
            message = (
                f"已写入 6 字节，但节点计数后端是 {after.backend}"
                "（没有安装 uiautomation），无法确认树是否展开；"
                "请安装 uiaunlock[uia] 后重新执行 unlock/verify 复核"
            )
        else:
            message = (
                f"已写入 6 字节，但节点数没有达到可用水平（{before.count} -> {after.count}，"
                f"阈值 {ON_NODE_THRESHOLD}）。请确认窗口可见/未最小化；若仍失败，"
                "可能微信版本不受支持或安全软件拦截了写内存"
            )

        return UnlockResult(
            provider_id=self.id, ok=ok, pid=ctx.pid, message=message,
            before_nodes=before.count, after_nodes=after.count,
            actions=[record],
            evidence={
                "export_source": source,
                "evidence": site.evidence,
                "gate_rva": f"0x{site.gate_rva:X}",
                "patch_rva": f"0x{site.patch_rva:X}",
                "patch_address": f"0x{ctx.module(MODULE_NAME).base + site.patch_rva:X}"
                if ctx.module(MODULE_NAME) else "",
                "disk_bytes": site.disk_bytes.hex(" ").upper(),
                "probes_before": probes_before,
                "probes_after": probes_after,
                "backend": after.backend,
                "control_types": after.control_types,
                "plan": plan.as_dict(),
            },
            duration_ms=int((time.time() - started) * 1000),
        )

    def restore(self, ctx) -> UnlockResult:
        """把补丁点写回磁盘原值（等价于 ``--off``）。"""
        started = time.time()
        plan = self.plan(ctx)
        if not plan.allowed:
            return UnlockResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"拒绝执行：{plan.reason}",
                before_nodes=ctx.node_total, after_nodes=ctx.node_total,
                duration_ms=int((time.time() - started) * 1000),
            )
        site, _source = self.locate(ctx)
        before = self._count(ctx)
        try:
            record = self._write_patch(ctx, site, site.disk_bytes, "还原（写回磁盘原值）")
        except ProviderError as exc:
            return UnlockResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"还原失败：{exc}",
                before_nodes=before.count, after_nodes=before.count,
                duration_ms=int((time.time() - started) * 1000),
            )
        after = probe.wait_node_count(
            ctx.hwnd,
            lambda n: n.count <= OFF_NODE_THRESHOLD,
            timeout_s=UNLOCK_TIMEOUT_S,
            max_depth=self._depth(ctx),
        )
        ok = after.count <= OFF_NODE_THRESHOLD
        return UnlockResult(
            provider_id=self.id, ok=ok, pid=ctx.pid,
            message=(
                f"已还原：节点数 {before.count} -> {after.count}"
                if ok else
                f"已写回原值，但节点数仍为 {after.count}（未回落到关态阈值）"
            ),
            before_nodes=before.count, after_nodes=after.count,
            actions=[record],
            evidence={"evidence": site.evidence, "backend": after.backend},
            duration_ms=int((time.time() - started) * 1000),
        )

    # ------------------------------------------------------------ 可逆验证

    def verify(self, ctx) -> VerifyResult:
        """A/B 对照：关 -> 开 ->（原状态是关就再关回）。判据只有节点数。

        当前状态以**补丁点字节**为准（6×90 = 开），不看节点数 —— 搜索面板
        展开与否、窗口是否在前台都会影响节点数，但字节值不会骗人。
        """
        plan = self.plan(ctx)
        if not plan.allowed:
            return VerifyResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"无法验证：{plan.reason}",
            )
        try:
            site, source = self.locate(ctx)
            current = self._read_patch(ctx, site)
        except ProviderError as exc:
            return VerifyResult(
                provider_id=self.id, ok=False, pid=ctx.pid, message=str(exc)
            )

        original_on = current == PATCH_NOP
        stages: List[dict] = []

        def measure(label: str, enabled: bool) -> int:
            payload = PATCH_NOP if enabled else site.disk_bytes
            record = self._write_patch(ctx, site, payload, label)
            predicate = (
                (lambda n: n.count >= ON_NODE_THRESHOLD) if enabled
                else (lambda n: n.count <= OFF_NODE_THRESHOLD)
            )
            nodes = probe.wait_node_count(
                ctx.hwnd, predicate, timeout_s=UNLOCK_TIMEOUT_S,
                max_depth=self._depth(ctx),
            )
            stages.append({
                "stage": label, "enabled": enabled, "nodes": nodes.count,
                "backend": nodes.backend, "calls": [record],
            })
            return nodes.count

        n_base = self._count(ctx)
        try:
            n_off = measure("强制关闭", False)
            n_on = measure("强制打开", True)
            if original_on:
                n_restored, restored_to = n_on, "on(already)"
            else:
                n_restored = measure("恢复为关闭", False)
                restored_to = "off"
        except ProviderError as exc:
            # 与 unlock/restore 保持一致：写失败返回结果对象，不向上抛 traceback
            return VerifyResult(
                provider_id=self.id, ok=False, pid=ctx.pid,
                message=f"验证中断：{exc}",
                evidence={
                    "export_source": source,
                    "original_state": "on" if original_on else "off",
                    "stages": stages,
                },
            )
        stages.insert(0, {
            "stage": "初始状态", "enabled": original_on,
            "nodes": n_base.count, "backend": n_base.backend, "calls": [],
        })

        jump_up = n_on >= ON_NODE_THRESHOLD and n_on > n_off
        jump_down = True if original_on else n_restored <= OFF_NODE_THRESHOLD
        reversible = bool(jump_up and jump_down)

        if reversible:
            message = (
                f"可逆跳变成立：关={n_off} → 开={n_on}"
                + ("（原状态为开，已保持开启）" if original_on
                   else f" → 再关={n_restored}")
            )
        else:
            message = (
                f"未能证明可逆跳变：关={n_off}，开={n_on}，恢复={n_restored}。"
                "请检查窗口是否可见、是否被安全软件拦截写内存"
            )

        return VerifyResult(
            provider_id=self.id, ok=reversible, pid=ctx.pid,
            message=message, reversible=reversible,
            evidence={
                "export_source": source,
                "original_state": "on" if original_on else "off",
                "restored_to": restored_to,
                "gate_rva": f"0x{site.gate_rva:X}",
                "patch_rva": f"0x{site.patch_rva:X}",
                "evidence": site.evidence,
                "stages": stages,
            },
        )
