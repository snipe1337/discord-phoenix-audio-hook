from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

import frida
from cse_logger import Logger


class ProcessVerifier:
    ProcessQueryLimitedInformation = 0x1000
    Kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    Version = ctypes.WinDLL("version", use_last_error=True)

    @classmethod
    def GetProcessImagePath(cls, pid: int) -> Optional[str]:
        handle = cls.Kernel32.OpenProcess(cls.ProcessQueryLimitedInformation, False, pid)
        if not handle:
            return None
        try:
            size = wt.DWORD(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            if cls.Kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return buf.value
            return None
        finally:
            cls.Kernel32.CloseHandle(handle)

    @classmethod
    def GetProductName(cls, exe_path: str) -> str:
        dummy = wt.DWORD(0)
        info_size = cls.Version.GetFileVersionInfoSizeW(exe_path, ctypes.byref(dummy))
        if not info_size:
            return ""
        buf = ctypes.create_string_buffer(info_size)
        if not cls.Version.GetFileVersionInfoW(exe_path, 0, info_size, buf):
            return ""

        lang_cp = "040904b0"
        trans_ptr = ctypes.c_void_p()
        trans_len = wt.UINT(0)
        if cls.Version.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)):
            if trans_len.value >= 4:
                lang, cp = ctypes.cast(trans_ptr, ctypes.POINTER(wt.WORD * 2)).contents
                lang_cp = f"{lang:04x}{cp:04x}"

        for sub in (f"\\StringFileInfo\\{lang_cp}\\ProductName", "\\StringFileInfo\\040904b0\\ProductName"):
            val_ptr = ctypes.c_void_p()
            val_len = wt.UINT(0)
            if cls.Version.VerQueryValueW(buf, sub, ctypes.byref(val_ptr), ctypes.byref(val_len)) and val_len.value > 0:
                return ctypes.wstring_at(val_ptr, val_len.value).rstrip("\x00").strip()
        return ""

    @classmethod
    def IsDiscordPhoenix(cls, pid: int) -> tuple[bool, str]:
        exe_path = cls.GetProcessImagePath(pid)
        if not exe_path:
            return False, "unreadable image path"
        product = cls.GetProductName(exe_path)
        return product.lower() == "discord phoenix", product or "unknown"


class ProcessVerifier:
    ProcessQueryLimitedInformation = 0x1000
    Kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    Version = ctypes.WinDLL("version", use_last_error=True)

    @classmethod
    def GetProcessImagePath(cls, pid: int) -> Optional[str]:
        handle = cls.Kernel32.OpenProcess(cls.ProcessQueryLimitedInformation, False, pid)
        if not handle:
            return None
        try:
            size = wt.DWORD(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            if cls.Kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return buf.value
            return None
        finally:
            cls.Kernel32.CloseHandle(handle)

    @classmethod
    def GetProductName(cls, exe_path: str) -> str:
        dummy = wt.DWORD(0)
        info_size = cls.Version.GetFileVersionInfoSizeW(exe_path, ctypes.byref(dummy))
        if not info_size:
            return ""
        buf = ctypes.create_string_buffer(info_size)
        if not cls.Version.GetFileVersionInfoW(exe_path, 0, info_size, buf):
            return ""

        lang_cp = "040904b0"
        trans_ptr = ctypes.c_void_p()
        trans_len = wt.UINT(0)
        if cls.Version.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)):
            if trans_len.value >= 4:
                lang, cp = ctypes.cast(trans_ptr, ctypes.POINTER(wt.WORD * 2)).contents
                lang_cp = f"{lang:04x}{cp:04x}"

        for sub in (f"\\StringFileInfo\\{lang_cp}\\ProductName", "\\StringFileInfo\\040904b0\\ProductName"):
            val_ptr = ctypes.c_void_p()
            val_len = wt.UINT(0)
            if cls.Version.VerQueryValueW(buf, sub, ctypes.byref(val_ptr), ctypes.byref(val_len)) and val_len.value > 0:
                return ctypes.wstring_at(val_ptr, val_len.value).rstrip("\x00").strip()
        return ""

    @classmethod
    def IsDiscordPhoenix(cls, pid: int) -> tuple[bool, str]:
        exe_path = cls.GetProcessImagePath(pid)
        if not exe_path:
            return False, "unreadable image path"
        product = cls.GetProductName(exe_path)
        return product.lower() == "discord phoenix", product or "unknown"


@dataclass(frozen=True)
class HookTargetSpec:
    Name: str
    Rvas: Dict[str, int]
    Pattern: str


@dataclass
class GainConfig:
    Gain: float = 2.0
    PollInterval: float = 1.5
    Targets: List[str] = field(default_factory=lambda: ["discord_media.exe", "discord.exe"])


class FridaPayloadBuilder:
    OpusEncodeFloatSpec = HookTargetSpec(
        Name="opus_encode_float",
        Rvas={"discord.exe": 0x11D72C10, "discord_media.exe": 0x0271DC20},
        Pattern=(
            "48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 57 48 83 ec 70 "
            "41 8b d8 48 8b fa 44 8b 81 94 00 00 00 48 8b f1 "
            "8b 91 a0 00 00 00 49 8b e9 8b cb e8 ?? ?? ?? ??"
        ),
    )

    @classmethod
    def BuildScript(cls, proc_name: str, cfg: GainConfig) -> str:
        key = proc_name.lower()
        rva = cls.OpusEncodeFloatSpec.Rvas.get(key, 0)
        return f"""
'use strict';

let currentGain = {cfg.Gain};

const mainMod = Process.enumerateModules()[0];
const base = mainMod.base;

function hexToBytes(h) {{
    return h.trim().split(/\\s+/).map(x => parseInt(x, 16));
}}

function resolveEncodeTarget(rva, pattern) {{
    if (rva) {{
        const candidate = base.add(rva);
        try {{
            const head = new Uint8Array(candidate.readByteArray(8));
            const patHead = hexToBytes(pattern.split(/\\s+/).slice(0, 8).join(' '));
            let ok = true;
            for (let i = 0; i < patHead.length; i++) {{
                if (head[i] !== patHead[i]) {{ ok = false; break; }}
            }}
            if (ok) return candidate;
        }} catch (_) {{}}
    }}
    const matches = Memory.scanSync(mainMod.base, mainMod.size, pattern);
    if (matches.length > 0) return matches[0].address;
    return null;
}}

const encodeAddr = resolveEncodeTarget({rva}, '{cls.OpusEncodeFloatSpec.Pattern}');

if (encodeAddr) {{
    Interceptor.attach(encodeAddr, {{
        onEnter(args) {{
            const g = currentGain;
            if (g === 1.0) return;

            const st = args[0];
            const pcm = args[1];
            const frameSize = args[2].toInt32();
            if (pcm.isNull() || frameSize <= 0 || frameSize > 5760) return;

            let ch = 2;
            try {{ ch = st.add(0x94).readS32(); }} catch (_) {{ ch = 2; }}
            if (ch !== 1 && ch !== 2) ch = 2;

            const total = frameSize * ch;
            const samples = new Float32Array(pcm.readByteArray(total * 4));
            for (let i = 0; i < total; i++) {{
                samples[i] *= g;
            }}
            pcm.writeByteArray(samples.buffer);
        }}
    }});
    send({{ level: 'success', msg: `hooked opus_encode_float @ ${{encodeAddr}}` }});
}} else {{
    send({{ level: 'warn', msg: 'opus_encode_float not found' }});
}}

rpc.exports = {{
    setgain(g) {{
        currentGain = g;
        return currentGain;
    }}
}};
"""


class RyzeGainHook:
    def __init__(self, config: GainConfig) -> None:
        self.Config = config
        self.Log = Logger(name="ryze")
        self.Device = frida.get_local_device()
        self.Sessions: Dict[int, frida.core.Session] = {}
        self.Scripts: Dict[int, frida.core.Script] = {}
        self.IgnoredPids: Set[int] = set()
        self.Running = threading.Event()
        self.Running.set()

    def _OnAgentMessage(self, pid: int, proc_name: str, message: dict, data: object) -> None:
        mtype = message.get("type")
        if mtype == "send":
            payload = message.get("payload") or {}
            lvl = str(payload.get("level", "info")).lower()
            text = f"[{proc_name}:{pid}] {str(payload.get('msg', '')).lower()}"
            if lvl == "success":
                self.Log.success(text)
            elif lvl == "warn":
                self.Log.warn(text)
            elif lvl == "error":
                self.Log.error(text)
            else:
                self.Log.info(text)
        elif mtype == "error":
            desc = str(message.get("description", "unknown frida error")).lower()
            self.Log.error(f"[{proc_name}:{pid}] {desc}")

    def _AttachProcess(self, pid: int, name: str) -> None:
        if pid in self.Sessions:
            return
        try:
            session = self.Device.attach(pid)
            source = FridaPayloadBuilder.BuildScript(name, self.Config)
            script = session.create_script(source)
            script.on("message", lambda msg, d: self._OnAgentMessage(pid, name, msg, d))
            session.on("detached", lambda reason, *_: self._OnDetached(pid, name, str(reason)))
            script.load()
            self.Sessions[pid] = session
            self.Scripts[pid] = script
            self.Log.success(f"attached to {name.lower()} (pid={pid})")
        except Exception as exc:
            self.Log.error(f"failed to attach {name.lower()} (pid={pid}): {str(exc).lower()}")

    def _OnDetached(self, pid: int, name: str, reason: str) -> None:
        self.Sessions.pop(pid, None)
        self.Scripts.pop(pid, None)
        self.Log.warn(f"detached {name.lower()} (pid={pid}): {reason.lower()}")

    def ScanAndAttach(self) -> None:
        target_set = {t.lower() for t in self.Config.Targets}
        for proc in self.Device.enumerate_processes():
            if proc.name.lower() in target_set and proc.pid not in self.Sessions and proc.pid not in self.IgnoredPids:
                is_phoenix, _product = ProcessVerifier.IsDiscordPhoenix(proc.pid)
                if not is_phoenix:
                    self.IgnoredPids.add(proc.pid)
                    continue
                self._AttachProcess(proc.pid, proc.name)

    def _WatchLoop(self) -> None:
        while self.Running.is_set():
            try:
                self.ScanAndAttach()
            except Exception as exc:
                self.Log.error(f"process scan error: {str(exc).lower()}")
            self.Running.wait(self.Config.PollInterval)

    def UpdateGain(self, gain: float) -> None:
        self.Config.Gain = gain
        for pid, script in list(self.Scripts.items()):
            try:
                script.exports_sync.setgain(gain)
            except Exception as exc:
                self.Log.warn(f"rpc setgain failed on pid={pid}: {str(exc).lower()}")
        self.Log.info(f"gain updated -> {gain:.2f}x")

    def DetachAll(self) -> None:
        self.Running.clear()
        for _pid, script in list(self.Scripts.items()):
            try:
                script.unload()
            except Exception:
                pass
        for _pid, session in list(self.Sessions.items()):
            try:
                session.detach()
            except Exception:
                pass
        self.Scripts.clear()
        self.Sessions.clear()
        self.Log.sys("all frida hooks unloaded")

    def RunInteractive(self) -> int:
        self.Log.sys(f"starting gain hook | gain={self.Config.Gain:.2f}x")
        self.ScanAndAttach()

        watcher = threading.Thread(target=self._WatchLoop, daemon=True)
        watcher.start()

        try:
            while self.Running.is_set():
                try:
                    prompt = self.Log._format_msg(self.Log.CYAN, "input", "gain > ")
                    raw = input(prompt)
                except EOFError:
                    break
                cmd = raw.strip().lower()
                if not cmd:
                    continue
                if cmd in ("quit", "exit", "q"):
                    break
                try:
                    self.UpdateGain(float(cmd))
                except ValueError:
                    self.Log.warn("enter a numeric gain value (e.g. 2.5) or 'quit'")
        except KeyboardInterrupt:
            pass
        finally:
            self.DetachAll()
        return 0


class HookCli:
    @staticmethod
    def ParseArgs() -> GainConfig:
        parser = argparse.ArgumentParser(description="ryze frida gain hook for discord phoenix")
        parser.add_argument("--gain", type=float, default=2.0, help="initial float32 mic gain (default: 2.0)")
        args = parser.parse_args()
        return GainConfig(Gain=args.gain)


if __name__ == "__main__":
    cfg = HookCli.ParseArgs()
    hook = RyzeGainHook(cfg)
    raise SystemExit(hook.RunInteractive())
