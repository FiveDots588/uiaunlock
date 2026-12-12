"""weixin_mmui provider 的纯单元测试。

原则：**绝不碰真实微信进程、绝不写任何进程内存**。
特征定位用合成机器码，plan/unlock 的拒绝路径用 monkeypatch 替换掉
"读磁盘 DLL / 读目标内存"这两处 IO。
"""
from __future__ import annotations

import struct

import pytest

from uiaunlock.probe import NodeCount
from uiaunlock.providers import registry
from uiaunlock.providers.base import KIND_IN_PROCESS, ProviderError
from uiaunlock.providers.weixin_mmui import (
    MAX_GETTER_DISTANCE,
    PATCH_NOP,
    GateSite,
    LocateError,
    WeixinMmuiProvider,
    find_gate_site,
)
from uiaunlock.w32 import ModuleInfo

from conftest import FakeContext

TEXT_RVA = 0x1000
GATE_RVA = 0x5000
DISK_BYTES = b"\x0F\x84\xEA\x06\x00\x00"  # 4.2.0.13 实测的 je rel32
MODULE_BASE = 0x7FF600000000
PATCH_RVA = 0x87A942


def _synthetic_text(
    gate_rva: int = GATE_RVA,
    with_cmp: bool = True,
    with_setter: bool = True,
    cmp_off: int = 0x900,
    getter_off: int = 0x1000,
    setter_off: int = 0x1100,
    setter_gate_rva: int = GATE_RVA,
) -> bytes:
    """拼一段只含目标三处指令的 .text，供特征定位使用。"""
    buf = bytearray(0x4000)

    getter_rva = TEXT_RVA + getter_off
    buf[getter_off: getter_off + 8] = (
        b"\x0F\xB6\x05" + struct.pack("<i", gate_rva - (getter_rva + 7)) + b"\xC3"
    )

    if with_setter:
        setter_rva = TEXT_RVA + setter_off
        buf[setter_off: setter_off + 7] = (
            b"\x88\x0D" + struct.pack("<i", setter_gate_rva - (setter_rva + 6)) + b"\xC3"
        )

    if with_cmp:
        cmp_rva = TEXT_RVA + cmp_off
        buf[cmp_off: cmp_off + 13] = (
            b"\x80\x3D"
            + struct.pack("<i", gate_rva - (cmp_rva + 7))
            + b"\x00"
            + b"\x0F\x84"
            + struct.pack("<i", 0x6EA)
        )
    return bytes(buf)


def _weixin_modules(path: str = "") -> list:
    return [ModuleInfo(name="Weixin.dll", path=path, base=MODULE_BASE)]


def _weixin_ctx(nodes: int = 3, with_module: bool = True, path: str = "") -> FakeContext:
    ctx = FakeContext(
        modules=_weixin_modules(path) if with_module else [],
        window_class="Qt51514QWindowIcon",
        nodes=nodes,
    )
    ctx.process_name = "Weixin.exe"
    return ctx


def _stub_locate(monkeypatch, provider: WeixinMmuiProvider, disk_bytes: bytes = DISK_BYTES):
    site = GateSite(
        gate_rva=0xB50ABC8,
        getter_rva=0x87B130,
        setter_rva=0x87B140,
        cmp_rva=0x87A93B,
        patch_rva=PATCH_RVA,
        disk_bytes=disk_bytes,
        evidence=["stub：结构特征定位"],
    )
    monkeypatch.setattr(provider, "locate", lambda ctx: (site, "synthetic"))
    return site


# ---------------------------------------------------------------- 特征定位


def test_find_gate_site_synthetic():
    site = find_gate_site(_synthetic_text(), TEXT_RVA)
    assert site.gate_rva == GATE_RVA
    assert site.getter_rva == TEXT_RVA + 0x1000
    assert site.setter_rva == TEXT_RVA + 0x1100
    assert site.cmp_rva == TEXT_RVA + 0x900
    # je 紧跟在 7 字节的 cmp 之后
    assert site.patch_rva == TEXT_RVA + 0x907
    assert site.disk_bytes == b"\x0F\x84" + struct.pack("<i", 0x6EA)
    assert any("getter" in line for line in site.evidence)


def test_find_gate_site_requires_both_directions():
    # 只有 getter 没有 setter：不能确认这是"一个可读写的开关字节"
    with pytest.raises(LocateError) as exc:
        find_gate_site(_synthetic_text(with_setter=False), TEXT_RVA)
    assert "getter/setter" in str(exc.value)


def test_find_gate_site_requires_cmp_je():
    with pytest.raises(LocateError) as exc:
        find_gate_site(_synthetic_text(with_cmp=False), TEXT_RVA)
    assert "80 3D" in str(exc.value)


def test_find_gate_site_rejects_mismatched_targets():
    # setter 指向相邻字节：三处线索没有指向同一个字节，必须拒绝
    with pytest.raises(LocateError):
        find_gate_site(_synthetic_text(setter_gate_rva=GATE_RVA + 1), TEXT_RVA)


def test_find_gate_site_rejects_far_cmp():
    # cmp 离 getter 太远（疑似不同函数）时拒绝
    far = MAX_GETTER_DISTANCE + 0x400
    with pytest.raises(LocateError) as exc:
        find_gate_site(_synthetic_text(cmp_off=0x100, getter_off=0x100 + far), TEXT_RVA)
    assert "不一致" in str(exc.value) or "同一个函数" in str(exc.value)


def test_find_gate_site_ignores_lookalike_gate():
    # 只有"看起来像"的 cmp+je（目标字节没有 getter/setter）时同样拒绝
    text = bytearray(_synthetic_text(with_cmp=False))
    cmp_off = 0x1800
    cmp_rva = TEXT_RVA + cmp_off
    text[cmp_off: cmp_off + 13] = (
        b"\x80\x3D" + struct.pack("<i", 0x9000 - (cmp_rva + 7)) + b"\x00\x0F\x84"
        + struct.pack("<i", 0x10)
    )
    with pytest.raises(LocateError):
        find_gate_site(bytes(text), TEXT_RVA)


# ---------------------------------------------------------------- 识别


def test_detect_full_match():
    assert WeixinMmuiProvider().detect(_weixin_ctx()) == pytest.approx(1.0)


def test_detect_without_module():
    assert WeixinMmuiProvider().detect(_weixin_ctx(with_module=False)) == 0.0


def test_detect_module_only():
    # 只有 Weixin.dll、窗口类不认识：0.50，足够参与排序但不能独占结论
    ctx = FakeContext(modules=_weixin_modules(), window_class="SomethingElse")
    ctx.process_name = "other.exe"
    assert WeixinMmuiProvider().detect(ctx) == pytest.approx(0.5)


# ---------------------------------------------------------------- 计划


def test_plan_allowed_when_bytes_are_disk_original(monkeypatch):
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: DISK_BYTES)

    ctx = _weixin_ctx()
    plan = provider.plan(ctx)
    assert plan.allowed, plan.reason
    address = MODULE_BASE + PATCH_RVA
    assert f"0x{address:X}" in "\n".join(plan.steps)
    assert any("6×90" in s for s in plan.steps)
    assert any("回读校验" in s for s in plan.steps)
    assert plan.actions == []  # 内存补丁不是"调用导出函数"，不应伪造远程调用
    assert plan.describe()


def test_plan_allowed_when_already_patched(monkeypatch):
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: PATCH_NOP)

    plan = provider.plan(_weixin_ctx(nodes=63))
    assert plan.allowed, plan.reason
    assert any("已解锁" in s for s in plan.steps)


@pytest.mark.parametrize("bad", [b"\xCC" * 6, b"\x0F\x84\x00\x00\x00\x00"])
def test_plan_refuses_unknown_bytes(monkeypatch, bad):
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: bad)

    plan = provider.plan(_weixin_ctx())
    assert not plan.allowed
    assert "既不是磁盘原值" in plan.reason or "拒绝" in plan.reason
    assert "拒绝执行" in plan.describe()


def test_plan_refuses_when_locate_fails(monkeypatch):
    provider = WeixinMmuiProvider()

    def boom(ctx):
        raise ProviderError("没找到 getter/setter 对")

    monkeypatch.setattr(provider, "locate", boom)
    plan = provider.plan(_weixin_ctx())
    assert not plan.allowed
    assert "结构特征定位失败" in plan.reason


def test_plan_refuses_32bit_target():
    provider = WeixinMmuiProvider()
    ctx = _weixin_ctx()
    ctx.bitness = 32
    plan = provider.plan(ctx)
    assert not plan.allowed
    assert "x64" in plan.reason


# ---------------------------------------------------------------- 拒绝执行


def test_unlock_refuses_without_touching_memory(monkeypatch):
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: b"\xCC" * 6)

    def no_write(*args, **kwargs):  # 一旦被调用就说明拒绝逻辑失效
        raise AssertionError("拒绝路径不应写内存")

    monkeypatch.setattr(provider, "_write_patch", no_write)

    result = provider.unlock(_weixin_ctx())
    assert not result.ok
    assert "拒绝执行" in result.message


# ---------------------------------------------------------------- 可逆验证


def _stub_probe(monkeypatch, count: int) -> None:
    """把节点统计替换成固定值，避免 verify 真的去遍历窗口（hwnd=0）。"""
    from uiaunlock import probe as probe_mod

    monkeypatch.setattr(
        probe_mod, "count_nodes",
        lambda hwnd, **kwargs: NodeCount(count=count, backend="uia"),
    )
    monkeypatch.setattr(
        probe_mod, "wait_node_count",
        lambda hwnd, predicate, **kwargs: NodeCount(count=count, backend="uia"),
    )


def test_verify_returns_result_when_write_raises(monkeypatch):
    # 写失败必须和 unlock/restore 一样返回 ok=False 的结果对象，而不是抛 traceback
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: DISK_BYTES)
    _stub_probe(monkeypatch, count=3)

    def refuse(*args, **kwargs):
        raise ProviderError("拒绝写入：补丁点当前 6 字节 = CC CC CC CC CC CC")

    monkeypatch.setattr(provider, "_write_patch", refuse)

    result = provider.verify(_weixin_ctx())
    assert not result.ok
    assert result.reversible is False
    assert "验证中断" in result.message
    assert "拒绝写入" in result.message
    assert result.evidence["original_state"] == "off"
    assert result.evidence["stages"] == []
    assert result.as_dict()["ok"] is False


def test_verify_keeps_finished_stages_when_later_stage_fails(monkeypatch):
    # 第二步写失败时，第一步已完成的结果要保留在 evidence 里，便于定位卡在哪一阶段
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: DISK_BYTES)
    _stub_probe(monkeypatch, count=3)

    calls = {"n": 0}

    def flaky(ctx, site, payload, label):
        calls["n"] += 1
        if calls["n"] > 1:
            raise ProviderError("写入补丁点失败：WriteProcessMemory err=5")
        return {"label": label, "written": True}

    monkeypatch.setattr(provider, "_write_patch", flaky)

    result = provider.verify(_weixin_ctx())
    assert not result.ok
    assert "写入补丁点失败" in result.message
    assert [s["stage"] for s in result.evidence["stages"]] == ["强制关闭"]
    assert result.evidence["stages"][0]["enabled"] is False


def test_plan_warns_about_other_patching_tools(monkeypatch):
    # 机器上另有会自己打补丁的 RPA 工具时，plan 必须提前说明幂等与误伤风险
    provider = WeixinMmuiProvider()
    _stub_locate(monkeypatch, provider)
    monkeypatch.setattr(provider, "_read_patch", lambda ctx, site: PATCH_NOP)

    plan = provider.plan(_weixin_ctx(nodes=63))
    hints = [w for w in plan.warnings if "RPA" in w]
    assert hints, plan.warnings
    hint = hints[0]
    assert "幂等" in hint
    assert "restore" in hint and "verify" in hint


def test_registry_registers_weixin():
    providers = registry.get_providers()
    by_id = {p.id: p for p in providers}
    assert "weixin_mmui" in by_id
    assert by_id["weixin_mmui"].kind == KIND_IN_PROCESS
    # 必须高于启动期方案（qt_startup=70 / cef=75），低于已验证更久的企业微信（90）
    assert by_id["qt_startup"].priority < by_id["weixin_mmui"].priority < by_id["wxwork_duilib"].priority
