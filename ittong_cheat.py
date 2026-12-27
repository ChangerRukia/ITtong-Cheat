from __future__ import annotations

import argparse
import bisect
import ctypes
import ctypes.wintypes as w
import json
import os
import queue
import re
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

APP_TITLE = "IT通 内存答案读取器"
APP_VERSION = "v1.1.19"
API_ENABLED = True

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
MEM_TYPES = {0x20000, 0x40000, 0x1000000}
INVALID_HANDLE = ctypes.c_void_p(-1).value

class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", w.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", w.DWORD),
        ("Protect", w.DWORD),
        ("Type", w.DWORD),
    ]

class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", w.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", w.DWORD),
        ("cntUsage", w.DWORD),
        ("th32ProcessID", w.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", w.DWORD),
        ("cntThreads", w.DWORD),
        ("th32ParentProcessID", w.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", w.DWORD),
        ("szExeFile", w.WCHAR * 260),
    ]

def list_processes(exe_name="IT通.exe"):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]
    k32.CreateToolhelp32Snapshot.restype = w.HANDLE
    k32.Process32FirstW.argtypes = [w.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32FirstW.restype = w.BOOL
    k32.Process32NextW.argtypes = [w.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.restype = w.BOOL
    k32.CloseHandle.argtypes = [w.HANDLE]
    k32.CloseHandle.restype = w.BOOL

    pids = []
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == INVALID_HANDLE:
        return pids
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            if pe.szExeFile.lower() == exe_name.lower():
                pids.append(pe.th32ProcessID)
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return pids

class ProcMem:

    WANTED_TYPES = (
        "PyUnicode_Type", "PyDict_Type", "PyList_Type", "PyTuple_Type",
        "PyLong_Type", "PyBytes_Type", "PyType_Type", "PyBool_Type",
        "PyFloat_Type",
    )

    def __init__(self, pid):
        self.pid = int(pid)
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.psapi = ctypes.WinDLL("psapi", use_last_error=True)
        self._proto()
        self.h = self.k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, self.pid)
        if not self.h:
            raise OSError("OpenProcess 失败 (PID=%s, GetLastError=%s)" % (pid, ctypes.get_last_error()))
        self.regions = []
        self.bases = []
        self.types = {}
        self.task_groups = []
        self.scoring_rules = []
        self.api_tokens = []
        self._resolve_python()
        self.dict_pat = struct.pack("<Q", self.types["PyDict_Type"])
        self.refresh()

    def _proto(self):
        k = self.k32
        k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        k.OpenProcess.restype = w.HANDLE
        k.VirtualQueryEx.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
        k.VirtualQueryEx.restype = ctypes.c_size_t
        k.ReadProcessMemory.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k.ReadProcessMemory.restype = w.BOOL
        k.CloseHandle.argtypes = [w.HANDLE]
        k.CloseHandle.restype = w.BOOL
        p = self.psapi
        p.EnumProcessModulesEx.argtypes = [w.HANDLE, ctypes.POINTER(w.HMODULE), w.DWORD,
                                           ctypes.POINTER(w.DWORD), w.DWORD]
        p.EnumProcessModulesEx.restype = w.BOOL
        p.GetModuleFileNameExW.argtypes = [w.HANDLE, w.HMODULE, w.LPWSTR, w.DWORD]
        p.GetModuleFileNameExW.restype = w.DWORD
        p.GetModuleInformation.argtypes = [w.HANDLE, w.HMODULE, ctypes.POINTER(MODULEINFO), w.DWORD]
        p.GetModuleInformation.restype = w.BOOL

    def close(self):
        if getattr(self, "h", None):
            try:
                self.k32.CloseHandle(self.h)
            except Exception:
                pass
            self.h = None

    def _read_raw(self, addr, size):
        if size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        if not self.k32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
            return b""
        return buf.raw[: got.value]

    def refresh(self):
        regions = []
        addr = 0
        limit = 0x7FFFFFFFFFFF
        while addr < limit:
            mbi = MBI()
            if not self.k32.VirtualQueryEx(self.h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                           ctypes.sizeof(mbi)):
                break
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            if size == 0:
                break
            prot = mbi.Protect & 0xFF
            if (mbi.State == MEM_COMMIT and prot in READABLE and
                    not (mbi.Protect & PAGE_GUARD) and mbi.Type in MEM_TYPES):
                blob = self._read_raw(base, size)
                if blob:
                    regions.append((base, blob))
            addr = base + size
        regions.sort(key=lambda r: r[0])
        self.regions = regions
        self.bases = [r[0] for r in regions]

    def read(self, addr, size):
        if addr is None or size <= 0:
            return None
        i = bisect.bisect_right(self.bases, addr) - 1
        if i < 0:
            return None
        b, blob = self.regions[i]
        off = addr - b
        if off < 0 or off + size > len(blob):
            return None
        return blob[off: off + size]

    def u64(self, addr):
        d = self.read(addr, 8)
        return struct.unpack("<Q", d)[0] if d else None

    def u32(self, addr):
        d = self.read(addr, 4)
        return struct.unpack("<I", d)[0] if d else None

    def _list_modules(self):
        arr = (w.HMODULE * 2048)()
        need = w.DWORD(0)
        if not self.psapi.EnumProcessModulesEx(self.h, arr, ctypes.sizeof(arr),
                                               ctypes.byref(need), 0x03):
            return []
        n = need.value // ctypes.sizeof(w.HMODULE)
        out = []
        for i in range(min(n, 2048)):
            mi = MODULEINFO()
            self.psapi.GetModuleInformation(self.h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi))
            buf = ctypes.create_unicode_buffer(520)
            self.psapi.GetModuleFileNameExW(self.h, arr[i], buf, 520)
            out.append((mi.lpBaseOfDll, mi.SizeOfImage, buf.value))
        return out

    def _resolve_python(self):
        py = None
        for base, size, path in self._list_modules():
            low = path.lower().replace("\\", "/")
            if "python3" in low and low.endswith(".dll"):
                py = (base, size)
                break
        if not py:
            raise RuntimeError("目标进程未加载 python3*.dll，不是 IT通（或版本不符）。")
        self.pybase, self.pysize = py
        data = self._read_raw(self.pybase, self.pysize)
        if not data:
            raise RuntimeError("读取 python3x.dll 镜像失败。")

        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        opt = e_lfanew + 24
        magic = int.from_bytes(data[opt:opt + 2], "little")
        dd = opt + (112 if magic == 0x20B else 96)
        exp_rva = int.from_bytes(data[dd:dd + 4], "little")
        nnames = int.from_bytes(data[exp_rva + 24:exp_rva + 28], "little")
        addr_funcs = int.from_bytes(data[exp_rva + 28:exp_rva + 32], "little")
        addr_names = int.from_bytes(data[exp_rva + 32:exp_rva + 36], "little")
        addr_ords = int.from_bytes(data[exp_rva + 36:exp_rva + 40], "little")
        types = {}
        for j in range(nnames):
            nrva = int.from_bytes(data[addr_names + j * 4: addr_names + j * 4 + 4], "little")
            end = data.find(b"\0", nrva)
            name = data[nrva:end].decode("ascii", "replace")
            if name in self.WANTED_TYPES:
                o = int.from_bytes(data[addr_ords + j * 2: addr_ords + j * 2 + 2], "little")
                rva = int.from_bytes(data[addr_funcs + o * 4: addr_funcs + o * 4 + 4], "little")
                types[name] = self.pybase + rva
        missing = [n for n in ("PyUnicode_Type", "PyDict_Type", "PyList_Type",
                               "PyTuple_Type", "PyLong_Type") if n not in types]
        if missing:
            raise RuntimeError("python3x.dll 导出解析失败，缺少: %s" % missing)
        self.types = types

    def read_unicode(self, ptr):
        if not ptr:
            return None
        t = self.u64(ptr + 8)
        if t != self.types["PyUnicode_Type"]:
            return None
        ln = self.u64(ptr + 16)
        if ln is None or ln > 200000:
            return None
        st = self.u32(ptr + 32)
        if st is None:
            return None
        kind = (st >> 2) & 7
        ascii_flag = (st >> 6) & 1
        if ascii_flag or kind == 1:
            d = self.read(ptr + 48, ln)
            return d.decode("latin-1", "replace") if d is not None else None
        if kind == 2:
            d = self.read(ptr + 72, ln * 2)
            return d.decode("utf-16le", "replace") if d is not None else None
        if kind == 4:
            d = self.read(ptr + 72, ln * 4)
            return d.decode("utf-32le", "replace") if d is not None else None
        return None

    def parse_long(self, ptr, is_bool=False):
        d = self.read(ptr + 16, 8)
        if not d:
            return None
        sz = struct.unpack("<q", d)[0]
        if abs(sz) > 4:
            return None
        if sz == 0:
            return False if is_bool else 0
        digits = self.read(ptr + 24, 4 * abs(sz))
        if not digits:
            return None
        v = 0
        for i, dd in enumerate(struct.unpack("<" + "I" * abs(sz), digits)):
            v |= dd << (30 * i)
        if sz < 0:
            v = -v
        if is_bool:
            return bool(v)
        return v

    def parse_value(self, ptr, depth=0):
        if not ptr:
            return None
        if depth > 5:
            return "<max-depth>"
        t = self.u64(ptr + 8)
        if t is None:
            return None
        ty = self.types
        if t == ty["PyUnicode_Type"]:
            return self.read_unicode(ptr)
        if t == ty.get("PyBool_Type"):
            return self.parse_long(ptr, True)
        if t == ty["PyLong_Type"]:
            return self.parse_long(ptr)
        if t == ty.get("PyFloat_Type"):
            d = self.read(ptr + 16, 8)
            return struct.unpack("<d", d)[0] if d else None
        if t == ty.get("PyBytes_Type"):
            sz = self.u64(ptr + 24)
            if sz is None or sz > 4096:
                return "<bytes>"
            d = self.read(ptr + 32, sz)
            return d.decode("utf-8", "replace") if d is not None else None
        if t == ty["PyList_Type"]:
            sz = self.u64(ptr + 16)
            it = self.u64(ptr + 24)
            if sz is None or sz > 400 or it is None:
                return "<list?>"
            return [self.parse_value(self.u64(it + 8 * i) or 0, depth + 1) for i in range(sz)]
        if t == ty["PyTuple_Type"]:
            sz = self.u64(ptr + 16)
            if sz is None or sz > 400:
                return "<tuple?>"
            return [self.parse_value(self.u64(ptr + 24 + 8 * i) or 0, depth + 1) for i in range(sz)]
        if t == ty["PyDict_Type"]:
            return self.parse_dict(ptr, depth + 1, values=True)
        return "<obj 0x%x>" % ptr

    def parse_dict(self, ptr, depth=0, values=True):
        mu = self.u64(ptr + 16)
        if mu is None or mu > 5000:
            return None
        keysp = self.u64(ptr + 32)
        valsp = self.u64(ptr + 40)
        if keysp is None:
            return None
        if keysp == 0:
            return {}
        hdr = self.read(keysp, 40)
        if not hdr:
            return None
        refcnt, dsize, lookup, usable, nentries = struct.unpack("<QQQQQ", hdr)
        if dsize < 8 or dsize > 0x100000 or (dsize & (dsize - 1)) != 0:
            return None
        if not (self.pybase <= lookup < self.pybase + self.pysize):
            return None
        if nentries > dsize:
            return None
        if dsize <= 0xFF:
            ixs = 1
        elif dsize <= 0xFFFF:
            ixs = 2
        elif dsize <= 0xFFFFFFFF:
            ixs = 4
        else:
            ixs = 8
        ent = keysp + 40 + dsize * ixs
        out = {}
        lim = min(nentries, 300)
        for i in range(lim):
            rec = self.read(ent + 24 * i, 24)
            if not rec:
                break
            _h, kp, vp = struct.unpack("<QQQ", rec)
            if not kp or kp == 0xFFFFFFFFFFFFFFFF:
                continue
            key = self.read_unicode(kp)
            if key is None:
                continue
            if values:
                if valsp:
                    vp = self.u64(valsp + 8 * i) or 0
                out[key] = self.parse_value(vp, depth + 1) if vp else None
            else:
                out[key] = None
        return out

    def _task_group_from_dict(self, d, ptr):
        order = []
        for key in ("questions", "question_list", "paper_questions",
                    "questions_list", "logical_questions"):
            v = d.get(key)
            if not isinstance(v, list) or not v:
                continue
            ids = []
            for item in v:
                if isinstance(item, dict):
                    qid = item.get("id")
                    if isinstance(qid, int) and not isinstance(qid, bool):
                        ids.append(qid)
                elif isinstance(item, int) and not isinstance(item, bool):
                    ids.append(item)
            if len(ids) > len(order):
                order = ids
        if not order:
            return None

        task_id = None
        task_name = None

        def take_meta(m):
            nonlocal task_id, task_name
            if not isinstance(m, dict):
                return
            if task_id is None:
                for k in ("task_id", "id", "paper_id", "exam_id"):
                    v = m.get(k)
                    if isinstance(v, int) and not isinstance(v, bool):
                        task_id = v
                        break
            if task_name is None:
                for k in ("task_name", "name", "title", "paper_name", "exam_name"):
                    v = m.get(k)
                    if isinstance(v, str) and v.strip():
                        task_name = v.strip()
                        break

        for k in ("task_info", "current_task", "task", "task_data",
                  "cur_task", "paper_info", "paper", "exam_info"):
            v = d.get(k)
            if isinstance(v, dict):
                take_meta(v)
                for vv in v.values():
                    if isinstance(vv, dict):
                        take_meta(vv)
            elif isinstance(v, int) and not isinstance(v, bool) and task_id is None:
                task_id = v
        take_meta(d)

        if task_id is None or task_name is None:
            def walk(x, depth):
                nonlocal task_id, task_name
                if depth > 3:
                    return
                if isinstance(x, dict):
                    if task_id is None:
                        for k in ("task_id", "taskId"):
                            v = x.get(k)
                            if isinstance(v, int) and not isinstance(v, bool):
                                task_id = v
                                break
                    if task_name is None:
                        for k in ("task_name", "taskName"):
                            v = x.get(k)
                            if isinstance(v, str) and v.strip():
                                task_name = v.strip()
                                break
                    for vv in x.values():
                        walk(vv, depth + 1)
                elif isinstance(x, list):
                    for vv in x[:5]:
                        walk(vv, depth + 1)

            walk(d, 0)

        if task_id is not None:
            key = "task:%s" % task_id
        elif task_name:
            key = "name:%s" % task_name
        else:
            key = "ptr:%x" % ptr
        return {
            "key": key,
            "task_id": task_id,
            "task_name": task_name,
            "label": _task_group_label(task_id, task_name),
            "question_ids": order,
            "ptr": "0x%x" % ptr,
        }

    def _find_scoring_rules(self):
        start_pat = "BEGINCOMMENT".encode("utf-16le")
        end_pat = "ENDCOMMENT".encode("utf-16le")
        out = []
        seen = set()
        fname_re = re.compile(
            r"[A-Za-z0-9_\-\u4e00-\u9fff\.]+\.(?:py|txt|c|cpp|java|html|css|js|json|psd|sql)",
            re.I,
        )

        def norm_name(fn):
            if not fn:
                return None
            fn = str(fn).strip().strip("\"'`:;,()[]{} ")
            fn = re.split(r"[\\/]", fn)[-1].strip()
            return fn or None

        def deescape(s):
            s = s.replace("\\\\", "/").replace('\\"', '"')
            for a, b in (("\\n", "\n"), ("\\r", "\r"), ("\\t", "\t")):
                s = s.replace(a, b)
            return s

        def find_filename(head, body):
            m = fname_re.findall(deescape(head))
            if m:
                return norm_name(m[-1])
            m = fname_re.findall(deescape(body[:400]))
            if m:
                return norm_name(m[0])
            return None

        def add_rule(fn, text, ptr):
            if "\\n" in text or '\\"' in text:
                try:
                    text = json.loads('"' + text + '"')
                except Exception:
                    text = unescape_fragment(text)
            if text in seen:
                return
            seen.add(text)
            out.append({"filename": norm_name(fn), "text": text, "ptr": ptr})

        def unescape_fragment(txt):
            def repl(m):
                c = m.group(1)
                return {"n": "\n", "r": "\r", "t": "\t", "b": "\b",
                        "f": "\f", '"': '"', "\\": "\\", "/": "/"}.get(c, c)
            txt = re.sub(r"\\(.)", repl, txt)
            return txt

        for base, blob in self.regions:
            st = 0
            while True:
                i = blob.find(start_pat, st)
                if i < 0:
                    break
                j = blob.find(end_pat, i)
                if j < 0:
                    break
                back = i - 4000
                if back < 0:
                    back = 0
                if back % 2:
                    back -= 1
                raw = blob[back: j + len(end_pat) + 4]
                txt = raw.decode("utf-16le", "ignore")
                k = txt.rfind("BEGINCOMMENT")
                if k < 0:
                    st = i + 2
                    continue
                body = txt[k:]
                e = body.find("ENDCOMMENT")
                if e >= 0:
                    body = body[: e + len("ENDCOMMENT")]
                fn = find_filename(txt[:k], body)
                add_rule(fn, body, "0x%x" % (base + i))
                st = i + 2

            s8 = b"BEGINCOMMENT"
            e8 = b"ENDCOMMENT"
            st = 0
            while True:
                i = blob.find(s8, st)
                if i < 0:
                    break
                j = blob.find(e8, i)
                if j < 0:
                    break
                back = max(0, i - 4000)
                raw = blob[back: j + len(e8) + 64]
                txt = raw.decode("utf-8", "ignore")
                if "\\n" in txt or '\\"' in txt:
                    try:
                        txt = json.loads('"' + txt + '"')
                    except Exception:
                        txt = txt.replace('\\"', '"').replace("\\n", "\n")
                        if "\\" in txt:
                            txt = unescape_fragment(txt)
                k = txt.rfind("BEGINCOMMENT")
                if k < 0:
                    st = i + 1
                    continue
                body = txt[k:]
                e = body.find("ENDCOMMENT")
                if e >= 0:
                    body = body[: e + len("ENDCOMMENT")]
                fn = find_filename(txt[:k], body)
                add_rule(fn, body, "0x%x" % (base + i))
                st = i + 1
        return out

    def _find_scoring_fragments(self, candidate_names=None):
        out = []
        seen = set()
        names = []
        for n in (candidate_names or []):
            if n:
                nl = str(n).strip().lower()
                if nl and all(nl != x[0] for x in names):
                    names.append((nl, str(n).strip()))
        for base, blob in self.regions:
            blen = len(blob)
            for enc, pat, step in (("utf-16le", "RANGE::".encode("utf-16le"), 2),
                                   ("utf-8", b"RANGE::", 1)):
                st = 0
                last_end = -1
                while True:
                    i = blob.find(pat, st)
                    if i < 0:
                        break
                    st = i + step
                    if enc == "utf-16le" and (i & 1):
                        continue
                    if i < last_end:
                        continue
                    ws = max(0, i - 900)
                    we = min(blen, i + 1100)
                    if enc == "utf-16le" and (ws & 1):
                        ws -= 1
                    last_end = we - 64
                    try:
                        txt = blob[ws:we].decode(enc, "replace")
                    except Exception:
                        continue
                    lines = _rule_window_lines(txt)
                    if not lines:
                        continue
                    key = tuple(lines)
                    if key in seen:
                        continue
                    seen.add(key)
                    fn = None
                    nb0 = max(0, i - 6000)
                    nb1 = min(blen, i + 4000)
                    if enc == "utf-16le" and (nb0 & 1):
                        nb0 -= 1
                    try:
                        nb = blob[nb0:nb1].decode(enc, "replace").lower()
                    except Exception:
                        nb = ""
                    for nl, orig in names:
                        if nl in nb:
                            fn = orig
                            break
                    if not fn:
                        m = re.search(r"openfile\s+([a-z0-9_\-\u4e00-\u9fff]+\.[a-z0-9]+)", nb)
                        if m:
                            fn = m.group(1)
                    out.append({"filename": fn, "lines": lines, "ptr": "0x%x" % (base + i)})
        return out

    def scan(self):
        self.refresh()
        try:
            self.api_tokens = _api_tokens_from_regions(self.regions)
        except Exception:
            self.api_tokens = []
        pat = self.dict_pat
        candidates = []
        for base, blob in self.regions:
            st = 0
            find = blob.find
            blen = len(blob)
            while True:
                i = find(pat, st)
                if i < 0:
                    break
                if i >= 8:
                    candidates.append(base + i - 8)
                st = i + 4
                if st >= blen:
                    break
        questions = {}
        extras = []
        groups = []
        seen = set()
        for c in candidates:
            if c in seen:
                continue
            seen.add(c)
            keys = self.parse_dict(c, values=False)
            if not keys:
                continue
            if "question_name" in keys and "id" in keys and "question_require" in keys:
                d = self.parse_dict(c, values=True)
                if d and isinstance(d.get("id"), int):
                    qid = d["id"]
                    prev = questions.get(qid)
                    if prev is None or (_quality(d), _completeness(d)) > (_quality(prev), _completeness(prev)):
                        questions[qid] = d
                continue
            if any(k in keys for k in ("questions", "logical_questions",
                                        "question_list", "paper_questions", "questions_list")):
                d = self.parse_dict(c, values=True)
                if d:
                    g = self._task_group_from_dict(d, c)
                    if g:
                        groups.append(g)
            if any(k in keys for k in ANSWER_KEYS):
                d = self.parse_dict(c, values=True)
                if not d:
                    continue
                hit = {}
                for k in ANSWER_KEYS:
                    v = d.get(k)
                    if v not in (None, "", [], {}):
                        hit[k] = v
                if hit:
                    extras.append({"ptr": "0x%x" % c, "answers": hit,
                                   "question_name": d.get("question_name"),
                                   "id": d.get("id")})
        self.task_groups = _merge_task_groups([], groups)
        rules = [r for r in self._find_scoring_rules()
                 if _rule_lines_are_code_dsl([r.get("text", "")])]
        self.scoring_rules = rules
        if rules:
            prog_qs = [q for q in questions.values()
                       if q.get("exam_type") in (11, 13, 14) or q.get("file_url")]

            def set_rules(q, rs):
                texts = []
                files = []
                for r in rs:
                    if r["text"] not in texts:
                        texts.append(r["text"])
                    if r.get("filename"):
                        files.append(r["filename"])
                q["_scoring_rules"] = texts
                if files:
                    q["_scoring_rule_files"] = sorted(set(files), key=str.lower)

            used = set()
            for q in questions.values():
                fn = _question_filename(q)
                if not fn:
                    continue
                fnl = fn.lower()
                rs = [r for r in rules
                      if r.get("filename") and r["filename"].lower() == fnl]
                if rs:
                    set_rules(q, rs)
                    used.update(r["text"] for r in rs)

            for q in questions.values():
                if q.get("_scoring_rules"):
                    continue
                fn = _question_filename(q)
                if not fn:
                    continue
                rs = [r for r in rules
                      if not r.get("filename") and r["text"] not in used
                      and re.search(re.escape(fn), r["text"], re.I)]
                if rs:
                    set_rules(q, rs)
                    used.update(r["text"] for r in rs)

            unmatched = [r for r in rules if r["text"] not in used]
            if unmatched:
                lack = [q for q in prog_qs if not q.get("_scoring_rules")]
                if len(lack) == 1:
                    set_rules(lack[0], unmatched)
                    used.update(r["text"] for r in unmatched)
        self.scoring_fragments = []
        try:
            names = []
            for q in questions.values():
                fn = _question_filename(q)
                if fn and fn not in names:
                    names.append(fn)
            frags = self._find_scoring_fragments(names)
            self.scoring_fragments = frags
            prog_qs_all = [q for q in questions.values()
                           if q.get("exam_type") in (11, 13, 14)]
            frag_by_q = {}
            unowned = []
            for fr in frags:
                fnl = (fr.get("filename") or "").lower()
                hit_q = None
                if fnl:
                    for q in prog_qs_all:
                        if (_question_filename(q) or "").lower() == fnl:
                            hit_q = q
                            break
                if hit_q is None:
                    unowned.append(fr)
                else:
                    frag_by_q.setdefault(hit_q.get("id"), []).extend(fr["lines"])
            lacking = [q for q in prog_qs_all
                       if not q.get("_scoring_rules")]
            for q in prog_qs_all:
                if q.get("_scoring_rules"):
                    continue
                lines = list(frag_by_q.get(q.get("id")) or [])
                if unowned and len(lacking) == 1 and lacking[0] is q:
                    for fr in unowned:
                        lines.extend(fr["lines"])
                if lines:
                    uniq = []
                    for ln in lines:
                        if ln not in uniq:
                            uniq.append(ln)
                    if _rule_lines_are_code_dsl(uniq):
                        q["_scoring_fragments"] = uniq
        except Exception:
            pass

        qs = sorted(questions.values(),
                    key=lambda x: ((x.get("exam_type") or 0), (x.get("id") or 0)))
        return qs, extras, self.task_groups

TYPE_NAMES = {
    1: "表格题", 2: "文字题", 3: "演示题", 4: "选择题", 5: "PS题",
    6: "打字题", 7: "连线题", 8: "拖曳题", 9: "综合题", 10: "填空题",
    11: "命令行题", 12: "网页题", 13: "编程题", 14: "物联网题",
}

ANSWER_KEYS = (
    "correct_answer", "correct_answers", "choice_correct_answer",
    "answer", "answers", "answer_explanation", "correct_mapping",
    "correct_lines", "correct_options",
)

_PLACEHOLDER_RE = re.compile(r"^<(?:obj 0x[0-9a-fA-F]+|list\?|tuple\?|bytes|max-depth)>$")

def _is_placeholder(v):
    return isinstance(v, str) and bool(_PLACEHOLDER_RE.match(v.strip()))

def _completeness(d):
    return sum(1 for v in d.values()
               if v not in (None, "", [], {}) and not _is_placeholder(v))

_RECORD_FIELD_WEIGHTS = {
    "drag_content": 4, "match_content": 4, "correct_mapping": 5,
    "correct_answer": 5, "correct_answers": 4, "choice_content": 2,
    "choice_options": 2, "web_content": 3, "python_content": 3,
    "iot_content": 3, "fill_content": 2, "typing_content": 3,
    "composite_content": 2, "cmd_content": 2,
}

def _quality(d):
    score = 0
    for k, v in d.items():
        if v in (None, "", [], {}) or _is_placeholder(v):
            continue
        score += 1 + _RECORD_FIELD_WEIGHTS.get(k, 0)
    return score

def _question_filename(q):
    from urllib.parse import unquote
    fn_re = re.compile(
        r"([\w\-\.\u4e00-\u9fff]+\.(?:py|html|css|js|txt|c|cpp|java|sql|psd))", re.I)

    def norm(x):
        if not x:
            return None
        x = unquote(str(x)).strip().strip("\"'`:;, ")
        return re.split(r"[\\/]", x)[-1] or None

    fu = q.get("file_url")
    if isinstance(fu, str):
        m = re.search(r"[?&]filename=([^&]+)", fu)
        if m:
            return norm(m.group(1))
    for k in ("python_content", "cmd_content"):
        v = q.get(k)
        if isinstance(v, str) and v.strip()[:1] in "{[":
            mm = re.search(r'"(?:filename|file_name|name)"\s*:\s*"([^"]+)"', v)
            if mm and fn_re.search(mm.group(1)):
                return norm(mm.group(1))
    for k in ("upload_code", "release_folder", "question_name",
              "python_content", "cmd_content"):
        v = q.get(k)
        if isinstance(v, str):
            mm = fn_re.search(v)
            if mm:
                return norm(mm.group(1))
    return None

def _task_group_label(task_id, task_name):
    if task_id is not None:
        lab = "任务 %s" % task_id
    else:
        lab = "任务"
    if task_name:
        tn = str(task_name).strip()
        if len(tn) > 28:
            tn = tn[:27] + "…"
        lab += " · " + tn
    return lab

def _merge_task_groups(old_groups, new_groups):
    merged = {}
    order = []
    for g in list(old_groups or []) + list(new_groups or []):
        k = g.get("key")
        if not k:
            continue
        if k not in merged:
            merged[k] = dict(g)
            order.append(k)
            continue
        prev = merged[k]
        if prev.get("task_id") is None and g.get("task_id") is not None:
            prev["task_id"] = g.get("task_id")
        if not prev.get("task_name") and g.get("task_name"):
            prev["task_name"] = g.get("task_name")
        if len(g.get("question_ids") or []) > len(prev.get("question_ids") or []):
            prev["question_ids"] = list(g.get("question_ids") or [])
        if g.get("ptr"):
            prev["ptr"] = g.get("ptr")
        prev["label"] = _task_group_label(prev.get("task_id"), prev.get("task_name"))
    return [merged[k] for k in order]

def choice_answer_token(q):
    if q.get("exam_type") != 4:
        return None
    cc = _try_json(q.get("choice_content"))
    ca = q.get("correct_answer")
    if ca in (None, "", [], {}) and isinstance(cc, dict):
        ca = cc.get("correct_answer")
        if ca in (None, "", [], {}):
            ca = cc.get("answer")
    if ca in (None, "", [], {}):
        ca = q.get("choice_correct_answer")
    if ca in (None, "", [], {}) or isinstance(ca, bool):
        return "?"
    if isinstance(ca, (list, tuple)):
        raw = [str(x) for x in ca]
    else:
        s = str(ca).strip().upper()
        if any(ch in "ABCDEFGH" for ch in s):
            raw = [x for x in re.split(r"[,，\s/、;；]+", s) if x]
        else:
            raw = [s]
    letters = []
    for x in raw:
        xu = x.strip().upper()
        if not xu:
            continue
        if re.fullmatch(r"[A-H]+", xu):
            for ch in xu:
                if ch not in letters:
                    letters.append(ch)
        elif xu not in letters:
            letters.append(xu)
    return "".join(letters) if letters else "?"

def _format_choice_sheet(entries):
    parts = []
    for i in range(0, len(entries), 5):
        chunk = entries[i:i + 5]
        nums = [n for n, _ in chunk]
        toks = [t for _, t in chunk]
        if all(len(t) == 1 for t in toks):
            body = "".join(toks)
        else:
            body = " ".join(toks)
        if len(nums) == 1:
            head = str(nums[0])
        elif nums == list(range(nums[0], nums[-1] + 1)):
            head = "%d-%d" % (nums[0], nums[-1])
        elif len(nums) <= 3:
            head = "-".join(str(n) for n in nums)
        else:
            head = "%d-%d" % (nums[0], nums[-1])
        parts.append(head + " " + body)
    return parts

def build_choice_sheets(records, task_groups):
    by_id = {}
    for r in records or []:
        if r.get("id") is not None:
            by_id[r.get("id")] = r

    def make_sheet(label, key, task_id, ordered):
        entries = []
        ids = []
        for pos, r in ordered:
            tok = choice_answer_token(r.get("raw") or {})
            if tok is None:
                continue
            entries.append((pos, tok))
            ids.append(r.get("id"))
        if not entries:
            return None
        lines = _format_choice_sheet(entries)
        return {
            "key": key, "label": label, "task_id": task_id,
            "question_ids": ids, "lines": lines, "text": " ".join(lines),
        }

    sheets = []
    claimed = set()
    group_list = []
    for g in task_groups or []:
        lids = [q for q in (g.get("question_ids") or []) if q in by_id]
        group_list.append((g, lids))

    def sort_key(item):
        tid = item[0].get("task_id")
        return (0, tid) if isinstance(tid, int) else (1, 0)

    group_list.sort(key=sort_key)
    for g, ids in group_list:
        if not ids:
            continue
        ordered = []
        for pos, qid in enumerate(ids, 1):
            ordered.append((pos, by_id[qid]))
            claimed.add(qid)
        sh = make_sheet(g.get("label") or "任务", g.get("key") or "",
                        g.get("task_id"), ordered)
        if sh:
            sheets.append(sh)
    leftovers = [r for r in records or []
                 if r.get("id") not in claimed
                 and choice_answer_token(r.get("raw") or {}) is not None]
    if leftovers:
        leftovers.sort(key=lambda r: r.get("id") or 0)
        ordered = [(i, r) for i, r in enumerate(leftovers, 1)]
        sh = make_sheet("未分组任务", "unassigned", None, ordered)
        if sh:
            sheets.append(sh)
    return sheets

WEBCODE_TYPES = (11, 12, 13, 14)

_RULE_CHECK_RE = re.compile(r"^&\d+(?:\.\d+)?\s+\S")
_RULE_KEYWORDS = frozenset(("beginor", "endor", "beginand", "endand",
                            "ZRLimitOver", "ENDCOMMENT", "CaseSensitive", "&&D&&"))
_RULE_ZRLIMIT_RE = re.compile(r"^ZRLimitStart\d+(?:\.\d+)?$")
_RULE_BEGIN_RE = re.compile(r"^BEGINCOMMENT\[")
_RULE_PRINTABLE = set("\n\t")

def _rule_window_lines(txt):
    if not txt:
        return []
    txt = txt.replace("\\n", "\n").replace("\\r", "").replace("\\t", " ").replace('\\"', '"')
    buf = []
    for ch in txt:
        o = ord(ch)
        if (ch in _RULE_PRINTABLE or 32 <= o < 0x7f or 0x4e00 <= o <= 0x9fff
                or ch in "\u3001\u3002\uff0c\uff1b\uff1a\uff08\uff09\u3010\u3011\u201c\u201d\u2018\u2019\u300a\u300b\uff01\uff1f"):
            buf.append(ch)
        else:
            buf.append("\u00b7")
    out = []
    for ln in "".join(buf).split("\n"):
        s = ln.strip()
        if not s or "\u00b7" in s or len(s) > 300:
            continue
        if _RULE_CHECK_RE.match(s):
            if not ("::" in s or "@>" in s):
                continue
        elif not (s in _RULE_KEYWORDS or _RULE_ZRLIMIT_RE.match(s) or _RULE_BEGIN_RE.match(s)):
            continue
        if s not in out:
            out.append(s)
    return out

def _rule_lines_are_code_dsl(lines):
    for ln in lines or []:
        s = str(ln)
        if "\x00" in s or "\ufffd" in s:
            continue
        if "RANGE::" in s or "ZRLimit" in s or "&&D&&" in s or "Place(" in s or "openfile" in s:
            return True
    return False

def _rule_fragment_lines(q):
    fr = q.get("_scoring_fragments") if isinstance(q, dict) else None
    out = []
    for x in fr or []:
        if isinstance(x, (list, tuple)):
            for y in x:
                s = str(y)
                if s not in out:
                    out.append(s)
        else:
            s = str(x)
            if s not in out:
                out.append(s)
    return out

def rule_fragment_hints(lines):
    hints = []
    line_checks = {}
    loc_checks = []
    for ln in lines or []:
        s = str(ln).strip()
        if not s.startswith("&"):
            continue
        m = re.search(r"line\(value=(\d+)\)", s)
        if m:
            vals = re.findall(r'@>\s*"([^"]*)"', s)
            if vals:
                slot = line_checks.setdefault(m.group(1), [])
                for v in vals:
                    if v not in slot:
                        slot.append(v)
            continue
        m = re.search(r'locate\(line@>\s*"([^"]*)"\)', s)
        if m:
            target = m.group(1)
            rest = s[m.end():]
            vals = []
            for v in re.findall(r'@>\s*"([^"]*)"', rest):
                if v not in vals:
                    vals.append(v)
            loc_checks.append((target, vals))
    for no in sorted(line_checks, key=lambda x: int(x)):
        hints.append("第%s行（line %s）需出现：%s" % (no, no, " 或 ".join(line_checks[no])))
    for target, vals in loc_checks:
        if vals:
            hints.append('包含 "%s" 的行之后需出现：%s' % (target, " 或 ".join(vals)))
        else:
            hints.append('需定位/输出包含 "%s" 的行' % target)
    return hints

def format_rule_fragments_text(frags, hints=None):
    frags = [str(x) for x in (frags or [])]
    if not frags:
        return ""
    hints = hints if hints is not None else rule_fragment_hints(frags)
    parts = ["评分规则（从内存碎片还原，可能不完整）:"]
    if hints:
        parts.append("  要点:")
        for h in hints:
            parts.append("    · " + h)
    parts.append("  原始规则碎片行:")
    for ln in frags:
        parts.append("    " + ln)
    return "\n".join(parts)

def build_webcode_entries(records):
    out = []
    for rec in records or []:
        raw = rec.get("raw") or {}
        t = raw.get("exam_type")
        rules = raw.get("_scoring_rules") or []
        frags = _rule_fragment_lines(raw)
        frag_hints = rule_fragment_hints(frags) if frags else []
        if t not in WEBCODE_TYPES and not rules and not frags:
            continue
        expected = []
        seen_norm = set()

        def _norm_key(v):
            norm = re.sub(r"\s+", "", str(v))
            if "and" in norm:
                parts = [p for p in re.split(r"and", norm) if p]
                if len(parts) > 1:
                    norm = "and".join(sorted(parts))
            return norm

        details = []
        original = []
        if t == 12:
            wc = _try_json(raw.get("web_content"))
            if isinstance(wc, dict):
                for i, r in enumerate(wc.get("requirements") or [], 1):
                    if isinstance(r, dict):
                        desc = r.get("description") or r.get("type") or "要求"
                        if r.get("type") == "regex_match" and r.get("value"):
                            val = str(r.get("value"))
                            norm = _norm_key(val)
                            details.append("%d. %s  (score=%s)" % (i, desc, r.get("score")))
                            details.append("   期望修改为/包含: %s" % val)
                            if norm not in seen_norm:
                                seen_norm.add(norm)
                                expected.append(val)
                        else:
                            details.append("%d. %s  =>  %s" %
                                           (i, desc, json.dumps(r, ensure_ascii=False)))
                    else:
                        details.append("%d. %s" % (i, r))
                        expected.append(str(r))
                ih = wc.get("initial_html")
                if ih:
                    lines = [ln.strip() for ln in str(ih).splitlines() if ln.strip()]
                    key_lines = [ln for ln in lines
                                 if (re.search(r"<h[1-6][\s>]", ln, re.I) or
                                     re.search(r"<p[\s>]", ln, re.I) or "了解更多" in ln)]
                    if key_lines:
                        original = key_lines
                        details.append("原始 HTML 中需要修改的行:")
                        details.extend("    " + ln for ln in key_lines)
        rule_pat = re.compile(
            r'(?:value\d*|expect\w*|answer)\s*@>\s*(?:"([^"]*)"|\'([^\']*)\')')
        for rt in rules:
            rt = str(rt)
            for mm in rule_pat.finditer(rt):
                v = mm.group(1) or mm.group(2) or ""
                v = v.strip()
                norm = _norm_key(v)
                if v and norm not in seen_norm:
                    seen_norm.add(norm)
                    expected.append(v)
            for h in rule_fragment_hints(rt.splitlines()):
                norm_h = _norm_key(h)
                if h and norm_h not in seen_norm:
                    seen_norm.add(norm_h)
                    expected.append(h)
            details.append("完整评分规则:")
            details.extend("    " + ln for ln in rt.splitlines())
        if t in (11, 13) and not expected and rules:
            for rt in rules:
                for ln in str(rt).splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    if any(k in s for k in ("@>", "value", "expect", "==", "!=", ">=", "<=")):
                        if s not in expected:
                            expected.append(s)
                if len(expected) >= 40:
                    break
        if frags:
            details.append("评分规则（内存碎片还原，可能不完整）:")
            details.extend("    " + ln for ln in frags)
            for h in frag_hints:
                if h not in expected:
                    expected.append(h)
        if t in (11, 13) and not expected and frags:
            for ln in frags:
                if ln.startswith("&") and ln not in expected:
                    expected.append(ln)
        if not expected and not details:
            continue
        out.append({
            "id": rec.get("id"),
            "name": rec.get("question_name"),
            "type": t,
            "type_name": rec.get("type_name") or TYPE_NAMES.get(t, str(t)),
            "expected": expected,
            "original": original,
            "details": details,
            "fragments": frags,
            "fragment_hints": frag_hints,
        })
    return out

def format_webcode_text(entries):
    parts = []
    for e in entries or []:
        parts.append("【%s】%s (id=%s)" % (e["type_name"], e["name"], e["id"]))
        if e["expected"]:
            parts.append("评分规则（期望的修改结果）:")
            for i, v in enumerate(e["expected"], 1):
                parts.append("  %d. %s" % (i, v))
        else:
            parts.append("（暂未提取到期望答案：请进入该题后再扫描；完整信息见“题目详情”页）")
        if e.get("original"):
            parts.append("原始 HTML 中需要修改的行:")
            for ln in e["original"]:
                parts.append("  " + ln)
        if e.get("fragments"):
            parts.append("内存碎片原文（评分规则被打散，可能不完整）:")
            for ln in e["fragments"]:
                parts.append("    " + ln)
        parts.append("")
    return "\n".join(parts).rstrip()

def format_webcode_brief(entries):
    parts = []
    for e in entries or []:
        exp = e.get("expected") or []
        if not exp:
            parts.append("%s(%s): 见主窗口评分规则" % (e["name"], e["type_name"]))
            continue
        parts.append("%s:" % e["name"])
        for v in exp:
            parts.append("  " + str(v))
    return "\n".join(parts).rstrip()

def _try_json(v):
    if isinstance(v, str):
        s = v.strip()
        if s[:1] in "{[":
            try:
                return json.loads(s)
            except Exception:
                return v
    return v

def _pretty(v):
    if isinstance(v, (dict, list)):
        try:
            return json.dumps(v, ensure_ascii=False, indent=2)
        except Exception:
            return str(v)
    return str(v)

def _find_keys(obj, keywords, prefix=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if any(x in kl for x in keywords) and v not in (None, "", [], {}):
                out.append((prefix + str(k), v))
            else:
                out.extend(_find_keys(v, keywords, prefix + str(k) + "."))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_find_keys(v, keywords, prefix + "[%d]." % i))
    elif isinstance(obj, str):
        s = obj.strip()
        if s[:1] in "{[":
            try:
                parsed = json.loads(s)
            except Exception:
                parsed = None
            if parsed is not None:
                out.extend(_find_keys(parsed, keywords, prefix))
    return out

def _drag_zone_label(zid):
    s = str(zid).strip()
    s2 = re.sub(r"^(?:zone[_\-]?\s*|区域\s*|区\s*)", "", s, flags=re.I).strip(" _-:")
    return s2 or s

def _drag_item_desc(it):
    if not isinstance(it, dict):
        return str(it)
    txt = str(it.get("text") or "").strip()
    if re.match(r"^(?:图片项|拖拽项|选项|item)\s*\d*$", txt, re.I):
        txt = ""
    fn = ""
    u = it.get("image_url") or it.get("image") or ""
    if isinstance(u, str) and u:
        m = re.search(r"[?&]filename=([^&]+)", u)
        fn = m.group(1) if m else u.split("/")[-1].split("\\")[-1]
        try:
            from urllib.parse import unquote
            fn = unquote(fn)
        except Exception:
            pass
    return fn or txt or str(it.get("id") or "")

def parse_drag_answer(q):
    src = _try_json(q.get("drag_content"))
    if not isinstance(src, dict):
        src = {}
    items = src.get("items") if isinstance(src.get("items"), list) else []
    zones = src.get("zones") if isinstance(src.get("zones"), list) else []
    item_ids = {str(it.get("id")) for it in items
                if isinstance(it, dict) and it.get("id") is not None}
    zone_ids = {str(z.get("id")) for z in zones
                if isinstance(z, dict) and z.get("id") is not None}

    maps = None
    for cand in (src.get("mappings"), src.get("correct_mapping"), src.get("answer_mapping"),
                 src.get("correct_mappings"), src.get("answer"), src.get("answers"),
                 q.get("correct_mapping"), q.get("drag_answer"), q.get("drag_answers"),
                 q.get("correct_answer"), q.get("answers")):
        if cand not in (None, "", [], {}):
            maps = cand
            break
    if isinstance(maps, str):
        m2 = _try_json(maps)
        if isinstance(m2, (dict, list)):
            maps = m2

    def classify(a, b):
        sa, sb = str(a), str(b)
        if sa in zone_ids and sb in item_ids:
            return sa, sb
        if sb in zone_ids and sa in item_ids:
            return sb, sa
        la, lb = sa.lower(), sb.lower()
        a_is_zone = ("zone" in la) or ("区" in la)
        b_is_zone = ("zone" in lb) or ("区" in lb)
        if a_is_zone and not b_is_zone:
            return sa, sb
        if b_is_zone and not a_is_zone:
            return sb, sa
        return sb, sa

    raw_pairs = []
    if isinstance(maps, list):
        for m in maps:
            if isinstance(m, dict):
                iid = zid = score = None
                for k, v in m.items():
                    kl = str(k).lower()
                    if kl == "score":
                        score = v
                    elif any(x in kl for x in ("zone", "target", "位置", "区")):
                        zid = v
                    elif any(x in kl for x in ("item", "项目", "素材", "选项")):
                        iid = v
                if iid is not None and zid is not None:
                    raw_pairs.append((str(zid), str(iid), score))
                elif len(m) >= 2:
                    kv = [(k, v) for k, v in m.items() if str(k).lower() != "score"]
                    if len(kv) >= 2:
                        z, i = classify(kv[0][1], kv[1][1])
                        raw_pairs.append((z, i, score))
            elif isinstance(m, (list, tuple)) and len(m) >= 2:
                z, i = classify(m[0], m[1])
                raw_pairs.append((z, i, None))
    elif isinstance(maps, dict):
        for k, v in maps.items():
            if str(k).lower() in ("mapping", "mappings", "answers", "answer", "data", "result"):
                continue
            if isinstance(v, (list, tuple)):
                for vv in v:
                    z, i = classify(k, vv)
                    raw_pairs.append((z, i, None))
            elif isinstance(v, dict):
                continue
            else:
                z, i = classify(k, v)
                raw_pairs.append((z, i, None))

    seen = set()
    pairs = []
    for z, i, sc in raw_pairs:
        if (z, i) in seen:
            continue
        seen.add((z, i))
        pairs.append((z, i, sc))
    return src, items, zones, pairs

def build_drag_answer_text(q):
    _src, items, zones, pairs = parse_drag_answer(q)
    if not pairs:
        return None
    item_index = {}
    for idx, it in enumerate(items, 1):
        if isinstance(it, dict) and it.get("id") is not None:
            item_index[str(it.get("id"))] = idx
    zone_order = [str(z.get("id")) for z in zones
                  if isinstance(z, dict) and z.get("id") is not None]

    def item_num(iid):
        if iid in item_index:
            return item_index[iid]
        m = re.search(r"(\d+)$", iid)
        return int(m.group(1)) if m else iid

    by_zone = {}
    for z, i, _sc in pairs:
        by_zone.setdefault(z, []).append(i)
    zone_keys = [z for z in zone_order if z in by_zone] + \
                [z for z in by_zone if z not in zone_order]

    lines = []
    if items:
        legend = []
        for idx, it in enumerate(items, 1):
            legend.append("%d=%s" % (idx, _drag_item_desc(it)))
        lines.append("拖拽项编号: " + "   ".join(legend))
    for z in zone_keys:
        nums = [str(item_num(i)) for i in by_zone[z]]
        lines.append("  %s 区 ← %s" % (_drag_zone_label(z), "、".join(nums)))
    quick = []
    for z in zone_keys:
        nums = [str(item_num(i)) for i in by_zone[z]]
        quick.append("%s:%s" % (_drag_zone_label(z), ",".join(nums)))
    lines.append("速记: " + "  ".join(quick))
    rev = []
    for z in zone_keys:
        for i in by_zone[z]:
            rev.append("%s→%s" % (item_num(i), _drag_zone_label(z)))
    lines.append("按项目: " + "  ".join(rev))
    return "\n".join(lines)

def _match_node_center(v):
    try:
        if isinstance(v, (list, tuple)):
            if len(v) >= 4:
                return ((float(v[0]) + float(v[2])) / 2.0,
                        (float(v[1]) + float(v[3])) / 2.0)
            if len(v) == 2:
                return (float(v[0]), float(v[1]))
        elif isinstance(v, dict):
            if "x1" in v and "x2" in v:
                return ((float(v["x1"]) + float(v["x2"])) / 2.0,
                        (float(v.get("y1", 0)) + float(v.get("y2", 0))) / 2.0)
            if "x" in v and "y" in v:
                return (float(v["x"]), float(v["y"]))
            if "left" in v and "right" in v:
                return ((float(v["left"]) + float(v["right"])) / 2.0,
                        (float(v.get("top", v.get("y1", 0))) +
                         float(v.get("bottom", v.get("y2", 0)))) / 2.0)
    except Exception:
        return None
    return None

def _match_circle_no(idx):
    if 1 <= idx <= 20:
        return chr(0x2460 + idx - 1)
    return str(idx)

def parse_match_answer(q):
    if not isinstance(q, dict):
        return [], [], [], 0.0
    mc = _try_json(q.get("match_content"))
    if not isinstance(mc, dict):
        mc = q.get("match_content") if isinstance(q.get("match_content"), dict) else None
    if not isinstance(mc, dict):
        return [], [], [], 0.0
    nodes = mc.get("nodes")
    centers = {}
    if isinstance(nodes, dict):
        for name, v in nodes.items():
            c = _match_node_center(v)
            if c:
                centers[str(name)] = c
    elif isinstance(nodes, (list, tuple)):
        for i, v in enumerate(nodes):
            c = _match_node_center(v)
            if not c:
                continue
            nm = None
            if isinstance(v, dict):
                nm = v.get("id") or v.get("name") or v.get("node")
            centers[str(nm) if nm else "node%d" % (i + 1)] = c
    if not centers:
        return [], [], [], 0.0
    xs = [c[0] for c in centers.values()]
    mid = (min(xs) + max(xs)) / 2.0
    left = sorted([n for n, c in centers.items() if c[0] < mid],
                  key=lambda n: centers[n][1])
    right = sorted([n for n, c in centers.items() if c[0] >= mid],
                   key=lambda n: centers[n][1])
    left_set = set(left)
    right_set = set(right)
    pairs = []
    total = 0.0
    lines = mc.get("lines")
    if lines is None:
        lines = mc.get("correct_lines")
    if isinstance(lines, dict):
        lines = [{"from_node": k, "to_node": v} for k, v in lines.items()]
    if isinstance(lines, (list, tuple)):
        for ln in lines:
            if not isinstance(ln, dict):
                continue
            a = ln.get("from_node") or ln.get("from") or ln.get("left") or ln.get("source") or ""
            b = ln.get("to_node") or ln.get("to") or ln.get("right") or ln.get("target") or ""
            a = str(a)
            b = str(b)
            if not a or not b:
                continue
            if a in right_set and b in left_set:
                a, b = b, a
            sc = ln.get("score")
            pairs.append((a, b, sc))
            try:
                total += float(sc or 0)
            except Exception:
                pass
    return left, right, pairs, total

def build_match_answer_text(q):
    left, right, pairs, _total = parse_match_answer(q)
    if not pairs:
        return None
    lnum = {n: i for i, n in enumerate(left, 1)}
    rlet = {n: chr(65 + i) for i, n in enumerate(right)}
    rows = []
    quick = []
    for a, b, sc in pairs:
        li = lnum.get(a)
        rl = rlet.get(b, b)
        rows.append("  %s → %s%s" % (_match_circle_no(li) if li else a, rl,
                                     ("  (%s分)" % sc) if sc is not None else ""))
        quick.append("%s→%s" % (li if li else a, rl))
    out = ["左列按背景图从上到下编号 ①~⑩（即 1~10），右列按从上到下为 A B C D E F G H I J:"]
    out.extend(rows)
    out.append("速记: " + "  ".join(quick))
    out.append("完整: " + "  ".join("%s—%s" % (a, b) for a, b, _ in pairs))
    return "\n".join(out)

def build_match_brief_text(q):
    left, right, pairs, _total = parse_match_answer(q)
    if not pairs:
        return None
    lnum = {n: i for i, n in enumerate(left, 1)}
    rlet = {n: chr(65 + i) for i, n in enumerate(right)}
    return "  ".join("%s→%s" % (lnum.get(a, a), rlet.get(b, b)) for a, b, _ in pairs)

def build_match_entries(records):
    entries = []
    for rec in records or []:
        if rec.get("exam_type") != 7:
            continue
        raw = rec.get("raw") or {}
        entries.append({
            "id": rec.get("id"),
            "name": rec.get("question_name"),
            "exam_type": 7,
            "text": build_match_answer_text(raw) or "",
            "brief": build_match_brief_text(raw) or "",
        })
    return entries

def format_match_text(entries):
    if not entries:
        return ""
    out = []
    for e in entries:
        out.append("【%s (id=%s)】" % (e.get("name") or "连线题", e.get("id")))
        if e.get("text"):
            out.append(e["text"])
        else:
            out.append("（暂无答案：进入该题后再扫描，详见“题目详情”）")
        out.append("")
    return "\n".join(out).rstrip()


def format_iot_api_answer(rc):
    """把物联网题官方 rule_content（JSON）整理成可读的参考答案。"""
    if not isinstance(rc, dict):
        return ""
    out = []
    cps = rc.get("checkpoints")
    if isinstance(cps, list) and cps:
        out.append("评分要点（%d 项，总分 %s）:" % (len(cps), rc.get("total_score")))
        for c in cps:
            if isinstance(c, dict):
                nm = c.get("name") or c.get("title") or c.get("desc") or ""
                sc = c.get("score")
                out.append("  · %s%s" % (nm, ("  [%s 分]" % sc) if sc is not None else ""))
            elif c:
                out.append("  · %s" % c)
    ap = rc.get("answer_project")
    if isinstance(ap, dict):
        inst = ap.get("instances")
        if isinstance(inst, list) and inst:
            out.append("")
            out.append("器件实例（放到画布坐标）:")
            id2dev = {}
            for it in inst:
                if not isinstance(it, dict):
                    continue
                iid = it.get("iid")
                dev = it.get("dev")
                if iid:
                    id2dev[iid] = dev
                out.append("  %s = %s  @ (%s, %s)" % (iid, dev, it.get("x"), it.get("y")))
            wires = ap.get("wires")
            if isinstance(wires, list) and wires:
                out.append("")
                out.append("需要连接的导线（%d 根）:" % len(wires))
                for w in wires:
                    if not isinstance(w, dict):
                        continue
                    def _ep(end):
                        if isinstance(end, dict):
                            iid = end.get("iid")
                            pin = end.get("pin")
                        elif isinstance(end, str):
                            if "." in end:
                                iid, pin = end.split(".", 1)
                            else:
                                iid, pin = end, None
                        else:
                            iid, pin = None, None
                        dev = id2dev.get(iid, iid)
                        return "%s.%s" % (dev, pin)
                    a = _ep(w.get("a") if w.get("a") is not None else w.get("from"))
                    b = _ep(w.get("b") if w.get("b") is not None else w.get("to"))
                    kind = w.get("kind") or w.get("type") or ""
                    out.append("  %s%s ↔ %s" % (("[%s] " % kind) if kind else "", a, b))
            prog = ap.get("program")
            if isinstance(prog, dict) and prog.get("root"):
                out.append("")
                out.append("程序: 含积木程序（program.root 非空），需按题目要求搭建积木")
    return "\n".join(out)

def build_answer_text(q):
    t = q.get("exam_type")
    L = []
    L.append("【%s】 %s" % (TYPE_NAMES.get(t, "未知题型(%s)" % t), q.get("question_name")))
    L.append("题目 ID: %s    题型编号: %s    时间限制: %s 秒" %
             (q.get("id"), t, q.get("time_limit")))
    req = q.get("question_require")
    if req:
        L.append("题目要求:")
        L.append(str(req))
    L.append("")

    found = [False]

    def add(title, body):
        found[0] = True
        L.append("▶ " + title)
        L.append(body)
        L.append("")

    if t == 6:
        tc = q.get("typing_content")
        if tc:
            add("打字内容（照此输入）", str(tc))

    if t == 12:
        wc = _try_json(q.get("web_content"))
        if isinstance(wc, dict):
            reqs = wc.get("requirements") or []
            if reqs:
                lines = ["评分规则（即期望的修改结果）:"]
                for i, r in enumerate(reqs, 1):
                    if isinstance(r, dict):
                        desc = r.get("description") or r.get("type") or "要求"
                        lines.append("%d. %s  (score=%s)" % (i, desc, r.get("score")))
                        if r.get("type") == "regex_match" and r.get("value"):
                            lines.append("   期望: %s" % r.get("value"))
                        else:
                            lines.append("   条件: %s" % json.dumps(r, ensure_ascii=False))
                    else:
                        lines.append("%d. %s" % (i, r))
                add("网页题答案（需写入/生成的代码）", "\n".join(lines))
            else:
                add("web_content", _pretty(wc))
            ih = wc.get("initial_html")
            if ih:
                L.append("--- 初始 HTML（参考） ---")
                L.append(str(ih))
                L.append("")
        elif q.get("web_content"):
            add("web_content", _pretty(q.get("web_content")))

    if t in (13, 11):
        for k in ("python_content", "cmd_content"):
            v = q.get(k)
            if v:
                add(k + "（评分规则/答案）", _pretty(_try_json(v)))
        if not (q.get("python_content") or q.get("cmd_content") or q.get("_scoring_rules")
                or _rule_fragment_lines(q)):
            ans_like = _find_keys(q, ("scoring", "rule", "answer", "correct",
                                      "solution", "expect"))
            ans_like = [(p, v) for p, v in ans_like
                        if not p.startswith(("question_require", "question_name",
                                             "python_content", "cmd_content"))]
            if ans_like:
                lines = ["内嵌答案/规则:"]
                for p, v in ans_like:
                    lines.append("   %s = %s" % (p, _pretty(v)[:1500]))
                add("代码题答案字段", "\n".join(lines))
            else:
                add("提示", "内存中暂未找到该题的评分规则/答案——"
                            "请进入该题（打开题目）后点“重新扫描(F5)”。")
        if any(q.get(k) for k in ("file_url", "upload_code", "release_folder")):
            L.append("▶ 题目素材")
            for k in ("file_url", "upload_code", "release_folder"):
                if q.get(k):
                    L.append("   %s: %s" % (k, q.get(k)))
            L.append("")

    if t == 14:
        iot = _try_json(q.get("iot_content"))
        if isinstance(iot, dict):
            lines = ["标题: %s    主控板: %s" % (iot.get("title"), iot.get("board"))]
            devs = iot.get("devices")
            if devs:
                lines.append("可用器件: %s" % ", ".join(devs))
            ans_like = _find_keys(iot, ("answer", "solution", "correct", "expected",
                                        "require", "standard", "rule"))
            if ans_like:
                lines.append("内嵌答案/规则:")
                for path, val in ans_like:
                    lines.append("   %s = %s" % (path, _pretty(val)[:1500]))
            else:
                lines.append("(iot_content 中未发现 answer/solution 字段；"
                             "标准做法见上方题目要求的 ①~⑤ 步骤)")
            add("物联网题型信息", "\n".join(lines))

    if t == 14 and isinstance(q.get("_api_iot_rule"), dict):
        _iot_ans = format_iot_api_answer(q["_api_iot_rule"])
        if _iot_ans:
            add("物联网官方答案（联网获取）", _iot_ans)

    if q.get("_scoring_rules"):
        _rule_txt = "\n\n".join(str(x) for x in q["_scoring_rules"])
        _rule_hints = rule_fragment_hints(_rule_txt.splitlines())
        _rule_body = _rule_txt
        if _rule_hints:
            _rule_body = ("判分要点:\n" + "\n".join("  · " + h for h in _rule_hints) +
                          "\n\n完整判分规则:\n" + _rule_txt)
        add("评分规则（StudentScorer 判分规则）", _rule_body)

    if q.get("_scoring_fragments"):
        add("评分规则（内存碎片还原，可能不完整）",
            format_rule_fragments_text(_rule_fragment_lines(q)))

    if t == 4:
        cc = _try_json(q.get("choice_content"))
        stem = None
        stem_imgs = None
        opts = None
        if isinstance(cc, dict):
            stem = (cc.get("text") or cc.get("stem_text") or
                    cc.get("question") or cc.get("title"))
            stem_imgs = cc.get("images") or cc.get("stem_images")
            opts = cc.get("choice_options") or cc.get("options")
        elif isinstance(cc, str) and cc.strip():
            stem = cc
        if stem_imgs is None:
            stem_imgs = q.get("images")
        if stem:
            L.append("▶ 题干")
            L.append(str(stem))
            if stem_imgs:
                L.append("[题干图片 %d 张]" % len(stem_imgs))
            L.append("")
        if not opts:
            opts = _try_json(q.get("choice_options"))
        if isinstance(opts, str):
            opts = _try_json(opts)
        items = []
        if isinstance(opts, dict):
            for lbl in sorted(opts.keys(), key=lambda x: str(x)):
                o = opts[lbl]
                if isinstance(o, dict):
                    items.append((str(lbl),
                                  o.get("text") or o.get("opt_text") or o.get("content") or "",
                                  o.get("images") or o.get("opt_images") or [],
                                  bool(o.get("is_correct"))))
                else:
                    items.append((str(lbl), str(o), [], False))
        elif isinstance(opts, (list, tuple)):
            for i, o in enumerate(opts):
                if isinstance(o, dict):
                    items.append((str(o.get("label") or o.get("opt_label") or chr(65 + i)),
                                  o.get("text") or o.get("opt_text") or o.get("content") or o.get("value") or "",
                                  o.get("images") or o.get("opt_images") or [],
                                  bool(o.get("is_correct"))))
                else:
                    items.append((chr(65 + i), str(o), [], False))
        ca = q.get("correct_answer")
        if ca in (None, "", [], {}) and isinstance(cc, dict):
            ca = cc.get("correct_answer") or cc.get("answer")
        if ca in (None, "", [], {}):
            ca = q.get("choice_correct_answer")
        correct_set = set()
        if ca not in (None, "", [], {}):
            if isinstance(ca, (list, tuple)):
                raw = [str(x).strip().upper() for x in ca]
                shown = ", ".join(str(x) for x in ca)
            else:
                raw = [x for x in re.split(r"[,，\s/、]+", str(ca).strip().upper()) if x]
                shown = str(ca)
            for x in raw:
                if len(x) > 1 and all(ch in "ABCDEFGH" for ch in x):
                    correct_set.update(list(x))
                else:
                    correct_set.add(x)
            L.append("▶ ✅ 正确答案: %s" % shown)
            L.append("")
        if items:
            L.append("▶ 选项")
            for lbl, txt, imgs, iscorr in items:
                line = "  %s. %s" % (lbl, str(txt)[:500])
                if imgs:
                    line += "  [图片 %d 张]" % len(imgs)
                if iscorr or lbl.strip().upper() in correct_set:
                    line += "   ✔"
                L.append(line)
            L.append("")
        skip_keys = {"choice_answers", "choice_has_answered", "has_answered",
                     "user_answer", "answered", "is_correct", "score",
                     "score_earned", "choice_exam_type"}
        ans_bits = []
        for src in (q, cc if isinstance(cc, dict) else {}):
            for path, val in _find_keys(
                    src, ("correct", "answer", "solution", "standard", "标准", "right")):
                leaf = path.split(".")[-1].split("[")[0].lower()
                if isinstance(val, bool) or leaf in skip_keys:
                    continue
                ans_bits.append("%s = %s" % (path, _pretty(val)[:2000]))
        if ans_bits:
            add("选择题答案字段", "\n".join(ans_bits))
        ex = q.get("answer_explanation")
        if ex:
            add("答案解析", str(ex))

    if t == 7:
        match_ans = build_match_answer_text(q)
        if match_ans:
            add("连线题答案（左列编号 → 右列字母，对应背景图上的编号/字母）", match_ans)

    if t == 8:
        drag_ans = build_drag_answer_text(q)
        if drag_ans:
            add("拖曳题答案（数字 = 拖拽项序号，见下方图例）", drag_ans)

    if t in (7, 8):
        for k in ("match_content", "drag_content"):
            if q.get(k) not in (None, "", [], {}):
                L.append("▶ " + k)
                L.append(_pretty(_try_json(q.get(k)))[:3000])
                L.append("")

    if t == 9 and q.get("composite_content") not in (None, "", [], {}):
        L.append("▶ composite_content")
        L.append(_pretty(_try_json(q.get("composite_content")))[:3000])
        L.append("")

    if t == 10:
        for k in ("fill_config", "fill_content"):
            if q.get(k) not in (None, "", [], {}):
                L.append("▶ " + k)
                L.append(_pretty(_try_json(q.get(k)))[:3000])
                L.append("")

    for k in ANSWER_KEYS:
        v = q.get(k)
        if v not in (None, "", [], {}):
            add("答案字段 %s" % k, _pretty(v))

    if not found[0]:
        deep = _find_keys(q, ("correct", "answer", "solution", "standard",
                              "标准", "right"))
        bits = []
        for path, val in deep:
            if isinstance(val, bool):
                continue
            bits.append("%s = %s" % (path, _pretty(val)[:2000]))
        if bits:
            add("深层答案线索", "\n".join(bits))

    if not found[0]:
        L.append("⚠ 该题对象中没有直接的标准答案字段。")
        L.append("   该题型的评分/答案可能由服务端在交卷时下发或计算；")
        L.append("   工具已提取题干与素材信息，可据此作答。")
    return "\n".join(L)

def build_records(questions, extras):
    recs = []
    for q in questions:
        recs.append({
            "id": q.get("id"),
            "exam_type": q.get("exam_type"),
            "type_name": TYPE_NAMES.get(q.get("exam_type"), str(q.get("exam_type"))),
            "question_name": q.get("question_name"),
            "question_require": q.get("question_require"),
            "answer_text": build_answer_text(q),
            "raw": q,
        })
    return recs

OPERATION_TYPES = (9,)
OPERATION_OTHER_TYPES = (1, 2, 3, 5)

def _parse_fill_content(q):
    fc = _try_json(q.get("fill_content")) if q else None
    stem = ""
    blanks = []
    if isinstance(fc, dict):
        stem = str(fc.get("stem_text") or fc.get("stem") or fc.get("text") or "")
        raw_blanks = fc.get("blanks") or []
        if isinstance(raw_blanks, list):
            for i, b in enumerate(raw_blanks, 1):
                if isinstance(b, dict):
                    no = b.get("no") or b.get("index") or i
                    ans = b.get("answers")
                    if ans is None:
                        ans = b.get("answer")
                    if isinstance(ans, str):
                        ans = [ans]
                    elif not isinstance(ans, (list, tuple)):
                        ans = [] if ans in (None, "") else [ans]
                    cleaned = []
                    for x in ans:
                        s = str(x).strip()
                        if s and s not in cleaned:
                            cleaned.append(s)
                    blanks.append((no, cleaned, b.get("score")))
                elif b not in (None, ""):
                    blanks.append((i, [str(b)], None))
    elif isinstance(fc, str) and fc.strip():
        stem = fc
    if not blanks and q:
        for k in ("fill_answers", "correct_answers", "answers", "correct_answer"):
            v = q.get(k)
            if isinstance(v, dict) and v:
                for kk in sorted(v.keys(), key=lambda x: str(x)):
                    vv = v[kk]
                    if isinstance(vv, (list, tuple)):
                        blanks.append((kk, [str(x) for x in vv], None))
                    elif vv not in (None, ""):
                        blanks.append((kk, [str(vv)], None))
                break
            if isinstance(v, (list, tuple)) and v:
                for i, vv in enumerate(v, 1):
                    if isinstance(vv, (list, tuple)):
                        blanks.append((i, [str(x) for x in vv], None))
                    else:
                        blanks.append((i, [str(vv)], None))
                break
    return stem, blanks

def fill_answer_lines(q):
    _stem, blanks = _parse_fill_content(q)
    out = []
    for no, ans, _sc in blanks:
        if ans:
            out.append("第%s空: %s" % (no, " / ".join(ans)))
        else:
            out.append("第%s空: （未提取到答案）" % no)
    return out

def _brief_for_record(rec, wc_map=None):
    raw = rec.get("raw") or {}
    t = raw.get("exam_type")
    out = []
    if t == 4:
        tok = choice_answer_token(raw)
        if tok:
            out.append("答案: %s" % tok)
        return out
    if t == 6:
        tc = raw.get("typing_content")
        if tc:
            s = str(tc).replace("\n", " ⏎ ")
            out.append("打字内容: " + (s if len(s) <= 400 else s[:400] + "…"))
        return out
    if t == 7:
        m_brief = build_match_brief_text(raw)
        if m_brief:
            out.append("连线(左列编号→右列字母): " + m_brief)
        else:
            out.append("（未提取到连线答案：进入该题后按 F5 重扫）")
        return out
    if t == 8:
        txt = build_drag_answer_text(raw)
        if txt:
            out.extend(txt.splitlines())
        else:
            out.append("（未提取到拖曳答案：进入该题后按 F5 重扫）")
        return out
    if t == 10:
        lines = fill_answer_lines(raw)
        if lines:
            out.extend(lines)
        return out
    if t in WEBCODE_TYPES:
        wc = (wc_map or {}).get(rec.get("id")) or {}
        exp = wc.get("expected") or []
        if exp:
            for v in exp:
                s = re.sub(r"\s+", " ", str(v)).strip()
                out.append("期望: " + (s if len(s) <= 400 else s[:400] + "…"))
        elif raw.get("_scoring_rules"):
            first = [ln.strip() for ln in str(raw["_scoring_rules"][0]).splitlines() if ln.strip()]
            out.append("评分规则: " + " | ".join(first[:4])[:300])
        else:
            out.append("（暂无评分规则/答案：进入该题后再扫描，详见“题目详情”）")
        return out
    for k in ("correct_answer", "correct_answers", "answer", "answers",
              "correct_mapping", "correct_lines", "correct_options"):
        v = raw.get(k)
        if v in (None, "", [], {}) or _is_placeholder(v):
            continue
        s = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list, tuple)) else str(v)
        s = re.sub(r"\s+", " ", s).strip()
        out.append("%s: %s" % (k, s if len(s) <= 300 else s[:300] + "…"))
    if not out and raw.get("_scoring_rules"):
        first = [ln.strip() for ln in str(raw["_scoring_rules"][0]).splitlines() if ln.strip()]
        out.append("评分规则: " + " | ".join(first[:4])[:300])
    if not out:
        deep = _find_keys(raw, ("correct", "answer", "solution", "standard", "right"))
        for path, val in deep[:8]:
            if isinstance(val, bool) or _is_placeholder(val):
                continue
            s = json.dumps(val, ensure_ascii=False) if isinstance(val, (dict, list, tuple)) else str(val)
            s = re.sub(r"\s+", " ", s).strip()
            out.append("%s: %s" % (path, s if len(s) <= 240 else s[:240] + "…"))
    return out

def build_operation_entries(records, webcode_entries=None):
    recs = list(records or [])
    wc_map = {}
    for e in webcode_entries or []:
        if e.get("id") is not None:
            wc_map[e.get("id")] = e

    def by_sub(r):
        raw = r.get("raw") or {}
        si = raw.get("sub_index")
        if not isinstance(si, int):
            si = 999
        return (si, r.get("id") or 0)

    out = []
    composites = [r for r in recs if (r.get("raw") or {}).get("exam_type") == 9]
    composites.sort(key=lambda r: (r.get("id") or 0))
    for comp in composites:
        raw = comp.get("raw") or {}
        cc = _try_json(raw.get("composite_content"))
        stem = ""
        child_count = raw.get("child_count")
        total = raw.get("total_score") or raw.get("score") or raw.get("max_score")
        if isinstance(cc, dict):
            stem = str(cc.get("stem") or cc.get("stem_text") or cc.get("text") or "")
            child_count = cc.get("child_count", child_count)
            total = cc.get("total_score", total)
        gt = raw.get("group_tag")
        kids = []
        if gt:
            for r in recs:
                if r is comp:
                    continue
                rr = r.get("raw") or {}
                if rr.get("group_tag") == gt and rr.get("exam_type") != 9:
                    kids.append(r)
        kids.sort(key=by_sub)
        children = []
        for pos, kr in enumerate(kids, 1):
            kraw = kr.get("raw") or {}
            kt = kraw.get("exam_type")
            si = kraw.get("sub_index")
            no = si if isinstance(si, int) and si > 0 else pos
            lines = _brief_for_record(kr, wc_map)
            children.append({
                "no": no, "id": kr.get("id"), "name": kr.get("question_name"),
                "type": kt,
                "type_name": kr.get("type_name") or TYPE_NAMES.get(kt, str(kt)),
                "score": kraw.get("score") or kraw.get("max_score"),
                "lines": lines, "text": "\n".join(lines),
            })
        out.append({
            "kind": "composite", "id": comp.get("id"), "name": comp.get("question_name"),
            "type": 9, "type_name": comp.get("type_name") or TYPE_NAMES.get(9),
            "stem": stem,
            "child_count": child_count if child_count is not None else len(kids),
            "total_score": total, "group_tag": gt, "children": children,
        })
    for r in recs:
        raw = r.get("raw") or {}
        t = raw.get("exam_type")
        if t in OPERATION_OTHER_TYPES:
            lines = _brief_for_record(r, wc_map)
            out.append({
                "kind": "single", "id": r.get("id"), "name": r.get("question_name"),
                "type": t, "type_name": r.get("type_name") or TYPE_NAMES.get(t, str(t)),
                "stem": "", "child_count": 0,
                "total_score": raw.get("score") or raw.get("max_score"),
                "children": [], "lines": lines, "text": "\n".join(lines),
            })
    return out

def build_fill_entries(records, operation_entries=None):
    owner = {}
    for op in operation_entries or []:
        for ch in op.get("children") or []:
            if ch.get("type") == 10:
                owner[ch.get("id")] = op.get("name")
    out = []
    for r in records or []:
        raw = r.get("raw") or {}
        if raw.get("exam_type") != 10:
            continue
        stem, blanks = _parse_fill_content(raw)
        lines = fill_answer_lines(raw)
        out.append({
            "id": r.get("id"), "name": r.get("question_name"),
            "type_name": r.get("type_name") or "填空题",
            "score": raw.get("score") or raw.get("max_score"),
            "stem": stem, "blanks": [(no, ans) for no, ans, _sc in blanks],
            "lines": lines, "text": "\n".join(lines), "owner": owner.get(r.get("id")),
        })
    out.sort(key=lambda e: (e.get("id") or 0))
    return out

def format_operation_fill_text(ops, fills):
    parts = ["═══ 操作题（综合题 + 子题） ═══"]
    if ops:
        for op in ops:
            head = "◆【%s】%s (id=%s)" % (op.get("type_name") or "综合题", op.get("name"), op.get("id"))
            meta = []
            if op.get("total_score") not in (None, ""):
                meta.append("总分 %s" % op["total_score"])
            if op.get("kind") == "composite":
                meta.append("共 %s 小题" % op.get("child_count"))
            if meta:
                head += "  " + "，".join(meta)
            parts.append(head)
            if op.get("stem"):
                parts.append("  题干: " + str(op["stem"]))
            if op.get("kind") == "composite":
                kids = op.get("children") or []
                if not kids:
                    parts.append("  （暂无子题数据：请进入该操作题后再扫描）")
                for ch in kids:
                    sc = ch.get("score")
                    chead = "  (%s)【%s】%s (id=%s)" % (
                        ch["no"], ch["type_name"], ch["name"], ch["id"])
                    if sc not in (None, ""):
                        chead += "  %s分" % sc
                    parts.append(chead)
                    for ln in ch.get("lines") or []:
                        parts.append("      " + ln)
            else:
                for ln in op.get("lines") or []:
                    parts.append("      " + ln)
            parts.append("")
    else:
        parts.append("（暂无操作题）")
        parts.append("")
    parts.append("═══ 填空题（多个答案用 / 分隔，填任一个即可） ═══")
    if fills:
        for f in fills:
            head = "◆【填空题】%s (id=%s)" % (f.get("name"), f.get("id"))
            if f.get("owner"):
                head += "  （操作题「%s」的子题）" % f["owner"]
            parts.append(head)
            if f.get("stem"):
                parts.append("  题干: " + str(f["stem"]))
            for ln in f.get("lines") or []:
                parts.append("  " + ln)
            parts.append("")
    else:
        parts.append("（暂无填空题）")
    return "\n".join(parts).rstrip()

def format_operation_fill_brief(ops, fills):
    parts = []
    if ops:
        parts.append("【操作题】")
        for op in ops:
            if op.get("kind") == "composite":
                meta = []
                if op.get("total_score") not in (None, ""):
                    meta.append("%s分" % op["total_score"])
                if op.get("child_count") is not None:
                    meta.append("%s小题" % op["child_count"])
                parts.append("%s%s" % (op.get("name"),
                                       ("（%s）" % "，".join(meta)) if meta else ""))
                kids = op.get("children") or []
                if not kids:
                    parts.append("  （暂无子题答案，进入该题后重扫）")
                for ch in kids:
                    lines = list(ch.get("lines") or [])
                    if not lines:
                        parts.append(" %s. [%s] %s: （未提取到答案）" % (
                            ch["no"], ch["type_name"], ch["name"]))
                        continue
                    if ch.get("type") == 8:
                        keep = [ln.strip() for ln in lines
                                if ln.strip().startswith(("速记", "按项目"))]
                        lines = ["  ".join(keep)] if keep else lines[:4]
                    else:
                        lines = lines[:8]
                    parts.append(" %s. [%s] %s: %s" % (
                        ch["no"], ch["type_name"], ch["name"], lines[0].strip()))
                    for ln in lines[1:]:
                        parts.append("      " + ln.strip())
            else:
                parts.append("%s【%s】" % (op.get("name"), op.get("type_name")))
                for ln in op.get("lines") or []:
                    parts.append("  " + ln.strip())
        parts.append("")
    if fills:
        parts.append("【填空题】")
        for f in fills:
            lines = f.get("lines") or []
            short = [re.sub(r"^第(\S+)空:\s*", r"\1=", ln) for ln in lines]
            parts.append("%s: %s" % (f.get("name"), "；".join(short)))
        parts.append("")
    return "\n".join(parts).rstrip()

API_BASE = "http://82.157.19.113:5000/api"
API_STATUS = "未启用"
_API_CACHE = {"tasks": None, "token": None, "detail": {}, "full": {}}
_API_TASKS_TTL = 40.0
_API_Q_TTL = 1800.0

def _api_tokens_from_regions(regions):
    pat = re.compile(rb"Bearer\s+(eyJ[A-Za-z0-9._\-]+)")
    counts = {}
    for _base, blob in regions or []:
        for m in pat.finditer(blob):
            tok = m.group(1).decode("ascii", "replace")
            if len(tok) >= 100:
                counts[tok] = counts.get(tok, 0) + 1
    return [t for t, _n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]

def _api_http_get(path, token, timeout=5.0):
    try:
        req = urllib.request.Request(API_BASE + path, headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "User-Agent": "okhttp/3.12.1",
        })
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
        j = json.loads(data.decode("utf-8", "replace"))
        return j if isinstance(j, dict) else None
    except Exception:
        return None

def _api_tasks_for_token(token):
    tc = _API_CACHE.get("tasks")
    if tc and tc[1] == token and tc[2] is not None and time.time() - tc[0] < _API_TASKS_TTL:
        return tc[2]
    j = _api_http_get("/exam/student/tasks", token)
    if j and j.get("code") == 200 and isinstance(j.get("data"), list):
        _API_CACHE["tasks"] = (time.time(), token, j["data"])
        return j["data"]
    return None

def _api_pick_token(tokens):
    tokens = [t for t in (tokens or []) if t]
    if not tokens:
        return None
    cached = _API_CACHE.get("token")
    if cached and cached in tokens:
        if _api_tasks_for_token(cached) is not None:
            return cached
    for tok in tokens:
        if _api_tasks_for_token(tok) is not None:
            _API_CACHE["token"] = tok
            return tok
    return None

def _api_detail(qid, token):
    hit = _API_CACHE["detail"].get(qid)
    if hit and time.time() - hit[0] < _API_Q_TTL:
        return hit[1]
    j = _api_http_get("/question/detail/%s" % qid, token)
    if j and j.get("code") == 200 and isinstance(j.get("data"), dict):
        _API_CACHE["detail"][qid] = (time.time(), j["data"])
        return j["data"]
    return None

def _api_full(qid, token):
    hit = _API_CACHE["full"].get(qid)
    if hit and time.time() - hit[0] < _API_Q_TTL:
        return hit[1]
    j = _api_http_get("/question/questions/%s" % qid, token)
    if j and j.get("code") == 200 and isinstance(j.get("data"), dict):
        _API_CACHE["full"][qid] = (time.time(), j["data"])
        return j["data"]
    return None

def _api_task_qids(task):
    tc = task.get("test_config") if isinstance(task, dict) else None
    if isinstance(tc, str):
        try:
            tc = json.loads(tc)
        except Exception:
            tc = None
    out = []
    if isinstance(tc, dict):
        pmap = tc.get("paper_question_ids")
        if isinstance(pmap, dict):
            def _key(k):
                s = str(k)
                return (0, int(s)) if s.isdigit() else (1, s)
            for k in sorted(pmap.keys(), key=_key):
                v = pmap[k]
                if isinstance(v, (list, tuple)):
                    out.extend(v)
        elif isinstance(pmap, list):
            out.extend(pmap)
    res = []
    seen = set()
    for x in out:
        try:
            xi = int(x)
        except Exception:
            continue
        if xi not in seen:
            seen.add(xi)
            res.append(xi)
    return res

def _api_apply_fields(q, t, detail, full):
    rc = detail.get("rule_content") if isinstance(detail, dict) else None
    if isinstance(rc, str) and rc.strip():
        rcs = rc.strip()
        if t in (11, 13):
            if any(k in rcs for k in ("&&", "RANGE::", "BEGINCOMMENT", "ENDCOMMENT")):
                q["_scoring_rules"] = [rc]
                q.pop("_scoring_fragments", None)
        elif t == 12:
            wc = None
            try:
                wc = json.loads(rcs)
            except Exception:
                wc = None
            if isinstance(wc, dict) and wc.get("requirements"):
                q["web_content"] = rc
        elif t == 14:
            iot_rule = None
            try:
                iot_rule = json.loads(rcs)
            except Exception:
                iot_rule = None
            if isinstance(iot_rule, dict):
                q["_api_iot_rule"] = iot_rule
    for src in (detail, full):
        if not isinstance(src, dict):
            continue
        for k in ("correct_answer", "correct_answers", "answer_explanation",
                  "blanks", "correct_mapping"):
            if q.get(k) in (None, "", [], {}) and src.get(k) not in (None, "", [], {}):
                q[k] = src[k]
        if t == 6 and not q.get("typing_content") and src.get("typing_content"):
            q["typing_content"] = src["typing_content"]
        if t == 8 and not q.get("drag_content") and src.get("drag_content"):
            q["drag_content"] = src["drag_content"]
        if t == 12 and not q.get("web_content") and src.get("web_content"):
            q["web_content"] = src["web_content"]
        if t == 14 and not q.get("iot_content") and src.get("iot_content"):
            q["iot_content"] = src["iot_content"]
        if t == 10 and not q.get("fill_content") and src.get("fill_content"):
            q["fill_content"] = src["fill_content"]
        if not q.get("question_require") and src.get("question_require"):
            q["question_require"] = src["question_require"]

def enrich_questions_with_api(qs, tokens):
    global API_STATUS
    qs = [q for q in (qs or []) if isinstance(q, dict)]
    if not qs:
        API_STATUS = "无题目"
        return 0
    if not API_ENABLED:
        API_STATUS = "离线(已关闭)"
        return 0
    try:
        tok = _api_pick_token(tokens)
        if not tok:
            API_STATUS = "无有效 token" if tokens else "未找到 token"
            return 0
        tasks = _api_tasks_for_token(tok)
        if not tasks:
            API_STATUS = "任务接口不可用"
            return 0
        rec_ids = set(q.get("id") for q in qs)
        wanted = []
        for task in tasks:
            if not isinstance(task, dict):
                continue
            qids = _api_task_qids(task)
            if any(x in rec_ids for x in qids):
                for x in qids:
                    if x in rec_ids and x not in wanted:
                        wanted.append(x)
        if not wanted:
            API_STATUS = "无匹配任务"
            return 0
        by_id = {}
        for q in qs:
            by_id.setdefault(q.get("id"), []).append(q)
        hit = 0
        for qid in wanted:
            detail = _api_detail(qid, tok)
            full = _api_full(qid, tok)
            if detail is None and full is None:
                continue
            for q in by_id.get(qid, []):
                _api_apply_fields(q, q.get("exam_type"), detail, full)
                hit += 1
        API_STATUS = "官方 %d 题" % hit if hit else "未取到答案"
        return hit
    except Exception as e:
        API_STATUS = "异常(%s)" % str(e)[:24]
        return 0

def scan_it_processes(preferred_pid=None):
    pids = list_processes("IT通.exe")
    if not pids:
        raise RuntimeError("未找到 IT通.exe 进程（请先打开 IT通 并登录到答题界面）")
    if preferred_pid is not None:
        pids = [preferred_pid] if preferred_pid in pids else []
        if not pids:
            raise RuntimeError("指定的 IT通 进程 %s 不存在" % preferred_pid)
    results = []
    errors = []
    for pid in pids:
        try:
            mem = ProcMem(pid)
            try:
                qs, extras, groups = mem.scan()
                try:
                    enrich_questions_with_api(qs, getattr(mem, "api_tokens", []))
                except Exception:
                    pass
            finally:
                mem.close()
            recs = build_records(qs, extras)
            results.append((pid, recs, extras, groups))
        except Exception as e:
            errors.append("%s: %s" % (pid, e))
    if not results:
        raise RuntimeError("；".join(errors) or "扫描失败")
    results.sort(key=lambda r: (len(r[1]), len(r[2])), reverse=True)
    best = results[0]
    all_groups = []
    for r in results:
        all_groups = _merge_task_groups(all_groups, r[3])
    return best[0], best[1], best[2], best[3], all_groups

def _make_jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _make_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_make_jsonable(v) for v in obj]
    return obj

def export_json(path, pid, records, extras, task_groups=None):
    data = {
        "app": APP_TITLE,
        "version": APP_VERSION,
        "pid": pid,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "questions": _make_jsonable(records),
        "extra_answer_dicts": _make_jsonable(extras),
    }
    if task_groups is not None:
        data["choice_sheets"] = _make_jsonable(build_choice_sheets(records, task_groups))
        data["task_groups"] = _make_jsonable(task_groups)
    wc = build_webcode_entries(records)
    ops = build_operation_entries(records, wc)
    fills = build_fill_entries(records, ops)
    data["webcode_entries"] = _make_jsonable(wc)
    data["operation_entries"] = _make_jsonable(ops)
    data["fill_entries"] = _make_jsonable(fills)
    data["opfill_text"] = format_operation_fill_text(ops, fills)
    mt = build_match_entries(records)
    data["match_entries"] = _make_jsonable(mt)
    data["match_text"] = format_match_text(mt)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

class _Win32Clipboard:
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    def __init__(self):
        self.u = ctypes.WinDLL("user32", use_last_error=True)
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        u, k = self.u, self.k
        k.GlobalAlloc.argtypes = [w.UINT, ctypes.c_size_t]
        k.GlobalAlloc.restype = w.HGLOBAL
        k.GlobalLock.argtypes = [w.HGLOBAL]
        k.GlobalLock.restype = ctypes.c_void_p
        k.GlobalUnlock.argtypes = [w.HGLOBAL]
        k.GlobalUnlock.restype = w.BOOL
        k.GlobalFree.argtypes = [w.HGLOBAL]
        k.GlobalFree.restype = w.HGLOBAL
        u.OpenClipboard.argtypes = [w.HWND]
        u.OpenClipboard.restype = w.BOOL
        u.EmptyClipboard.restype = w.BOOL
        u.SetClipboardData.argtypes = [w.UINT, w.HANDLE]
        u.SetClipboardData.restype = w.HANDLE
        u.GetClipboardData.argtypes = [w.UINT]
        u.GetClipboardData.restype = w.HANDLE
        u.IsClipboardFormatAvailable.argtypes = [w.UINT]
        u.IsClipboardFormatAvailable.restype = w.BOOL
        u.CloseClipboard.restype = w.BOOL

    def set_text(self, text):
        if not self.u.OpenClipboard(None):
            return False
        try:
            self.u.EmptyClipboard()
            if not text:
                return True
            data = (text + "\0").encode("utf-16-le")
            h = self.k.GlobalAlloc(self.GMEM_MOVEABLE, len(data))
            if not h:
                return False
            p = self.k.GlobalLock(h)
            if not p:
                self.k.GlobalFree(h)
                return False
            ctypes.memmove(p, data, len(data))
            self.k.GlobalUnlock(h)
            if not self.u.SetClipboardData(self.CF_UNICODETEXT, h):
                self.k.GlobalFree(h)
                return False
            return True
        finally:
            self.u.CloseClipboard()

    def get_text(self):
        try:
            if not self.u.IsClipboardFormatAvailable(self.CF_UNICODETEXT):
                return ""
            if not self.u.OpenClipboard(None):
                return ""
            try:
                h = self.u.GetClipboardData(self.CF_UNICODETEXT)
                if not h:
                    return ""
                p = self.k.GlobalLock(h)
                if not p:
                    return ""
                try:
                    return ctypes.wstring_at(p)
                finally:
                    self.k.GlobalUnlock(h)
            finally:
                self.u.CloseClipboard()
        except Exception:
            return ""

class _KbdInput(ctypes.Structure):
    _fields_ = [("wVk", w.WORD), ("wScan", w.WORD), ("dwFlags", w.DWORD),
                ("time", w.DWORD), ("dwExtraInfo", ctypes.c_void_p)]

class _MouseInput(ctypes.Structure):
    _fields_ = [("dx", w.LONG), ("dy", w.LONG), ("mouseData", w.DWORD),
                ("dwFlags", w.DWORD), ("time", w.DWORD),
                ("dwExtraInfo", ctypes.c_void_p)]

class _HardwareInput(ctypes.Structure):
    _fields_ = [("uMsg", w.DWORD), ("wParamL", w.WORD), ("wParamH", w.WORD)]

class _InputUnion(ctypes.Union):
    _fields_ = [("ki", _KbdInput), ("mi", _MouseInput), ("hi", _HardwareInput)]

class _Input(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", w.DWORD), ("u", _InputUnion)]

def send_unicode_text(text, delay=0.03, stop_event=None):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SendInput.argtypes = [w.UINT, ctypes.POINTER(_Input), ctypes.c_int]
    user32.SendInput.restype = w.UINT
    KEYEVENTF_KEYUP = 0x0002
    KEYEVENTF_UNICODE = 0x0004

    def send(ki):
        inp = _Input(type=1)
        inp.ki = ki
        return user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_Input))

    for ch in text:
        if stop_event is not None and stop_event.is_set():
            return False
        if ch == "\r":
            continue
        if ch == "\n":
            for flag in (0, KEYEVENTF_KEYUP):
                send(_KbdInput(wVk=0x0D, wScan=0, dwFlags=flag, time=0,
                               dwExtraInfo=None))
        else:
            raw = ch.encode("utf-16-le")
            for j in range(0, len(raw), 2):
                unit = raw[j] | (raw[j + 1] << 8)
                for flag in (KEYEVENTF_UNICODE,
                             KEYEVENTF_UNICODE | KEYEVENTF_KEYUP):
                    send(_KbdInput(wVk=0, wScan=unit, dwFlags=flag, time=0,
                                   dwExtraInfo=None))
        if delay > 0:
            time.sleep(delay)
    return True

def get_foreground_window_info():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return 0, 0
    pid = w.DWORD(0)
    user32.GetWindowThreadProcessId(w.HWND(hwnd), ctypes.byref(pid))
    return hwnd, pid.value

def get_process_image_name(pid):
    if not pid:
        return ""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel32.OpenProcess.restype = w.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = w.BOOL
    kernel32.CloseHandle.argtypes = [w.HANDLE]
    h = kernel32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = w.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return os.path.basename(buf.value).strip().lower()
    except Exception:
        pass
    finally:
        kernel32.CloseHandle(h)
    return ""

def is_ittong_process(pid):
    name = get_process_image_name(pid)
    return name in ("ittong.exe", "it通.exe") or "ittong" in name

class _GuiThreadInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", w.DWORD), ("flags", w.DWORD),
        ("hwndActive", w.HWND), ("hwndFocus", w.HWND),
        ("hwndCapture", w.HWND), ("hwndMenuOwner", w.HWND),
        ("hwndMoveSize", w.HWND), ("hwndCaret", w.HWND),
        ("rcCaret", w.LONG * 4),
    ]

def get_focus_hwnd(hwnd):
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
        user32.GetWindowThreadProcessId.restype = w.DWORD
        user32.GetGUIThreadInfo.argtypes = [w.DWORD, ctypes.POINTER(_GuiThreadInfo)]
        user32.GetGUIThreadInfo.restype = w.BOOL
        tid = user32.GetWindowThreadProcessId(w.HWND(hwnd), None)
        info = _GuiThreadInfo()
        info.cbSize = ctypes.sizeof(_GuiThreadInfo)
        if tid and user32.GetGUIThreadInfo(tid, ctypes.byref(info)) and info.hwndFocus:
            return int(info.hwndFocus)
    except Exception:
        pass
    return int(hwnd)

def send_ctrl_a():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SendInput.argtypes = [w.UINT, ctypes.POINTER(_Input), ctypes.c_int]
    user32.SendInput.restype = w.UINT
    KEYEVENTF_KEYUP = 0x0002

    def send(vk, flag):
        inp = _Input(type=1)
        inp.ki = _KbdInput(wVk=vk, wScan=0, dwFlags=flag, time=0,
                           dwExtraInfo=None)
        return user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_Input))

    send(0x11, 0)
    send(0x41, 0)
    send(0x41, KEYEVENTF_KEYUP)
    send(0x11, KEYEVENTF_KEYUP)

def post_wmchar_text(hwnd, text, delay=0.02, stop_event=None):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
    user32.PostMessageW.restype = w.BOOL
    WM_CHAR = 0x0102
    for ch in text:
        if stop_event is not None and stop_event.is_set():
            return False
        if ch == "\r":
            continue
        if ch == "\n":
            if not user32.PostMessageW(w.HWND(hwnd), WM_CHAR, 0x0D, 1):
                return False
        else:
            raw = ch.encode("utf-16-le")
            for j in range(0, len(raw), 2):
                unit = raw[j] | (raw[j + 1] << 8)
                if not user32.PostMessageW(w.HWND(hwnd), WM_CHAR, unit, 1):
                    return False
        if delay > 0:
            time.sleep(delay)
    return True

_UIA_BRIDGE_PS = r'''
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName UIAutomationClient | Out-Null
Add-Type -AssemblyName UIAutomationTypes | Out-Null

$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]
$script:snapId = 0
$script:snapEls = $null

function Out-Json($obj) {
  $json = $obj | ConvertTo-Json -Compress -Depth 12
  [Console]::Out.WriteLine($json)
  [Console]::Out.Flush()
}

function Get-AnswerWindow([int]$procId) {
  $root = $AE::RootElement
  $cond = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $procId)
  $wins = $root.FindAll($TS::Children, $cond)
  foreach ($w in $wins) {
    try { if ($w.Current.ClassName -eq 'AnswerWindow') { return $w } } catch {}
  }
  return $null
}

while ($true) {
  $line = [Console]::In.ReadLine()
  if ($null -eq $line) { break }
  $line = $line.Trim()
  if ($line -eq '') { continue }
  try {
    $req = $line | ConvertFrom-Json
    $cmd = [string]$req.cmd
    if ($cmd -eq 'quit') { Out-Json @{ok=$true}; break }
    elseif ($cmd -eq 'snap') {
      $procId = [int]$req.pid
      $win = Get-AnswerWindow $procId
      if ($null -eq $win) { Out-Json @{ok=$false; err='window not found'}; continue }
      $all = $win.FindAll($TS::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
      $script:snapId++
      $script:snapEls = $all
      $items = New-Object System.Collections.ArrayList
      $i = 0
      foreach ($e in $all) {
        $c = $e.Current
        $tog = -1; $hasInvoke = $false; $hasValue = $false
        try { $p = $e.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern); if ($p) { $tog = [int]$p.Current.ToggleState } } catch {}
        try { $q = $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern); if ($q) { $hasInvoke = $true } } catch {}
        try { $v = $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern); if ($v) { $hasValue = $true } } catch {}
        $rr = $c.BoundingRectangle
        $null = $items.Add(@{ i=$i; type=[string]($c.ControlType.ProgrammaticName -replace 'ControlType\.',''); cls=[string]$c.ClassName; name=[string]$c.Name; x=[int]$rr.X; y=[int]$rr.Y; w=[int]$rr.Width; h=[int]$rr.Height; enabled=[bool]$c.IsEnabled; offscreen=[bool]$c.IsOffscreen; toggle=$tog; invoke=$hasInvoke; value=$hasValue; focused=[bool]$c.HasKeyboardFocus })
        $i++
      }
      $wr = $win.Current.BoundingRectangle
      Out-Json @{ ok=$true; sid=$script:snapId; count=$all.Count; window=@{name=[string]$win.Current.Name; x=[int]$wr.X; y=[int]$wr.Y; w=[int]$wr.Width; h=[int]$wr.Height}; items=$items }
    }
    elseif ($cmd -eq 'toggle' -or $cmd -eq 'invoke') {
      $sid = [int]$req.sid
      if ($sid -ne $script:snapId -or $null -eq $script:snapEls) { Out-Json @{ok=$false; err='stale snapshot'}; continue }
      $idx = [int]$req.index
      if ($idx -lt 0 -or $idx -ge $script:snapEls.Count) { Out-Json @{ok=$false; err='bad index'}; continue }
      $e = $script:snapEls[$idx]
      $done = $false
      if ($cmd -eq 'toggle') {
        try { $p = $e.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern); if ($p) { $p.Toggle(); $done = $true } } catch {}
      }
      if (-not $done) {
        try { $q = $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern); if ($q) { $q.Invoke(); $done = $true } } catch {}
      }
      if (-not $done) {
        try { $p2 = $e.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern); if ($p2) { $p2.Toggle(); $done = $true } } catch {}
      }
      Out-Json @{ok=$done}
    }
    else { Out-Json @{ok=$false; err='unknown cmd'} }
  } catch {
    Out-Json @{ok=$false; err=[string]$_.Exception.Message}
  }
}
'''

class UiaBridgeError(Exception):
    pass

class UiaBridge:

    def __init__(self):
        self.proc = None
        self.script_path = None

    def start(self):
        if self.proc is not None and self.proc.poll() is None:
            return
        import tempfile as _tf
        fd, path = _tf.mkstemp(prefix="ittong_uia_", suffix=".ps1")
        os.close(fd)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(_UIA_BRIDGE_PS)
        self.script_path = path
        si = None
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
        except Exception:
            si = None
        self.proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            startupinfo=si)

    def call(self, req):
        if self.proc is None or self.proc.poll() is not None:
            raise UiaBridgeError("UI Automation 桥进程未运行")
        data = (json.dumps(req) + "\n").encode("utf-8")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = b""
            try:
                err = self.proc.stderr.read()
            except Exception:
                pass
            raise UiaBridgeError("桥进程无响应: " + err.decode("utf-8", "replace")[:300])
        return json.loads(line.decode("utf-8"))

    def snap(self, pid):
        return self.call({"cmd": "snap", "pid": int(pid)})

    def toggle(self, sid, index):
        return self.call({"cmd": "toggle", "sid": int(sid), "index": int(index)})

    def invoke(self, sid, index):
        return self.call({"cmd": "invoke", "sid": int(sid), "index": int(index)})

    def close(self):
        try:
            if self.proc is not None and self.proc.poll() is None:
                try:
                    self.proc.stdin.write(b'{"cmd":"quit"}\n')
                    self.proc.stdin.flush()
                    self.proc.wait(timeout=1.5)
                except Exception:
                    self.proc.kill()
        finally:
            if self.script_path:
                try:
                    os.remove(self.script_path)
                except Exception:
                    pass
            self.proc = None
            self.script_path = None

def _uia_norm_text(s):
    s = str(s or "")
    s = re.sub(r"^【[^】]*】", "", s.strip())
    return re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "", s).lower()

def _choice_stem_text(q):
    cc = _try_json(q.get("choice_content"))
    stem = ""
    if isinstance(cc, dict):
        stem = cc.get("text") or cc.get("stem_text") or cc.get("question") or cc.get("title") or ""
    elif isinstance(cc, str) and cc.strip():
        stem = cc
    if not stem:
        stem = q.get("stem_text") or q.get("question_name") or ""
    return str(stem)

def match_choice_record(uia_stem, records):
    key = _uia_norm_text(uia_stem)
    if not key:
        return None
    best = None
    best_score = 0
    for r in records or []:
        raw = r.get("raw") or {}
        if raw.get("exam_type") != 4:
            continue
        cands = []
        st = _uia_norm_text(_choice_stem_text(raw))
        if st:
            cands.append(st)
        nm = _uia_norm_text(raw.get("question_name") or "")
        if nm:
            cands.append(nm)
        for c in cands:
            if len(c) < 6:
                continue
            if key.startswith(c) or c.startswith(key):
                score = min(len(c), len(key))
                if score > best_score:
                    best_score = score
                    best = r
    return best

def _uia_parse_page(snap):
    info = {"stem": "", "sel": "", "msg": "", "boxes": {}, "submit": None, "side": [], "items": []}
    items = (snap or {}).get("items") or []
    info["items"] = items
    for it in items:
        t = it.get("type")
        nm_raw = it.get("name") or ""
        nm = nm_raw.strip()
        if t == "Text":
            if nm_raw.startswith("【选择题】"):
                info["stem"] = nm_raw
            elif nm.startswith("当前选择"):
                info["sel"] = nm
            elif ("已记录" in nm or "已提交" in nm) and not info["msg"]:
                info["msg"] = nm
        elif t == "Button" and it.get("cls") == "QPushButton":
            if nm.startswith("选择题"):
                info["side"].append(it)
            elif "提交答案" in nm:
                info["submit"] = it
        elif t == "CheckBox" and it.get("cls") == "QPushButton":
            if len(nm) == 1 and nm.upper() in "ABCDEFGH":
                info["boxes"][nm.upper()] = it
    return info

def _uia_selected_letters(sel):
    m = re.search(r"[：:]\s*([A-Ha-h]+)", sel or "")
    return set(m.group(1).upper()) if m else set()

def _uia_do_inject(bridge, pid, snap, tok, log, rec=None):
    page = _uia_parse_page(snap)
    desired = set(tok)
    sel_letters = _uia_selected_letters(page["sel"])
    recorded = ("已记录" in page["sel"]) or ("已提交" in page["sel"])
    tag = ""
    if rec is not None:
        tag = "[%s %s] " % (rec.get("id"), rec.get("question_name") or "")
    if recorded:
        if sel_letters == desired:
            log("%s已记录且答案正确（%s），跳过" % (tag, "".join(sorted(sel_letters))))
            return "skip"
        log("%s已记录但选项 %s 与标准答案 %s 不一致，跳过（需人工处理）" %
            (tag, "".join(sorted(sel_letters)) or "?", tok))
        return "fail"
    cur_sid = snap.get("sid")

    for letter in sorted(sel_letters - desired):
        page = _uia_parse_page(snap)
        box = page["boxes"].get(letter)
        if not box:
            continue
        r = bridge.toggle(cur_sid, box["i"])
        if not r.get("ok"):
            log("%s切换选项 %s 失败: %s" % (tag, letter, r.get("err")))
            return "fail"
        time.sleep(0.2)
        snap = bridge.snap(pid)
        cur_sid = snap.get("sid")

    for letter in [c for c in tok if c not in sel_letters]:
        page = _uia_parse_page(snap)
        box = page["boxes"].get(letter)
        if not box:
            log("%s页面上找不到选项 %s 的按钮" % (tag, letter))
            return "fail"
        if box.get("toggle") == 1:
            continue
        r = bridge.toggle(cur_sid, box["i"])
        if not r.get("ok"):
            log("%s切换选项 %s 失败: %s" % (tag, letter, r.get("err")))
            return "fail"
        time.sleep(0.2)
        snap = bridge.snap(pid)
        cur_sid = snap.get("sid")
    page = _uia_parse_page(snap)
    sel_letters = _uia_selected_letters(page["sel"])
    if sel_letters != desired:
        time.sleep(0.25)
        snap = bridge.snap(pid)
        cur_sid = snap.get("sid")
        page = _uia_parse_page(snap)
        sel_letters = _uia_selected_letters(page["sel"])
    if sel_letters != desired:
        log("%s点选后界面显示「%s」，与目标 %s 不一致" % (tag, page["sel"], tok))
        return "fail"

    sub = page.get("submit")
    if not sub:
        log("%s未找到「提交答案」按钮" % tag)
        return "fail"
    r = bridge.invoke(cur_sid, sub["i"])
    if not r.get("ok"):
        log("%s点击「提交答案」失败: %s" % (tag, r.get("err")))
        return "fail"
    for _try in range(8):
        time.sleep(0.3)
        snap = bridge.snap(pid)
        page = _uia_parse_page(snap)
        sel2 = page["sel"]
        msg2 = page["msg"]
        if ("已记录" in sel2) or ("已提交" in sel2) or ("已记录" in msg2) or ("已提交" in msg2):
            log("%s注入成功：正确选项 %s（界面回显：%s %s）" %
                (tag, tok, sel2, ("｜" + msg2) if msg2 else ""))
            return "ok"
    log("%s提交后回显未确认：当前选择=「%s」 %s" % (tag, page["sel"], page["msg"]))
    return "fail"

def inject_current_choice(pid, records, log=print):
    bridge = UiaBridge()
    try:
        bridge.start()
        snap = bridge.snap(pid)
        if not snap.get("ok"):
            log("注入失败：找不到 IT通 的答题界面（%s）" % snap.get("err"))
            return "fail"
        page = _uia_parse_page(snap)
        if not page["stem"]:
            log("注入失败：当前页面不是选择题（未找到选择题题干）")
            return "fail"
        rec = match_choice_record(page["stem"], records)
        if rec is None:
            log("注入失败：内存里没有匹配到这道选择题（请先 F5 重新扫描）")
            return "fail"
        tok = choice_answer_token(rec.get("raw") or {})
        if not tok or not re.fullmatch(r"[A-H]+", tok):
            log("注入失败：该题标准答案无效（%r）" % (tok,))
            return "fail"
        return _uia_do_inject(bridge, pid, snap, tok, log, rec)
    finally:
        bridge.close()

def inject_all_choice_questions(pid, records, log=print, step_delay=0.45, task_groups=None):
    stats = {"ok": 0, "skip": 0, "fail": 0}
    bridge = UiaBridge()
    try:
        bridge.start()
        snap = bridge.snap(pid)
        if not snap.get("ok"):
            log("注入失败：找不到 IT通 的答题界面（%s）" % snap.get("err"))
            stats["fail"] += 1
            return stats
        page = _uia_parse_page(snap)
        total = len(page["side"])
        if total == 0:
            log("侧栏没有找到选择题列表按钮")
            stats["fail"] += 1
            return stats
        expected_ids = None
        if task_groups:
            by_id = {r.get("id"): r for r in (records or [])}
            cands = []
            for g in task_groups:
                ids = [q for q in (g.get("question_ids") or []) if q in by_id]
                if len(ids) == total and all((by_id[q].get("raw") or {}).get("exam_type") == 4 for q in ids):
                    cands.append(ids)
            if len(cands) == 1:
                expected_ids = cands[0]
        log("开始注入：答题界面侧栏共 %d 道选择题%s" %
            (total, "（已关联任务题目顺序）" if expected_ids else ""))
        done_keys = set()
        for k in range(total):
            snap = bridge.snap(pid)
            if not snap.get("ok"):
                log("第 %d 题：快照失败（%s）" % (k + 1, snap.get("err")))
                stats["fail"] += 1
                continue
            page = _uia_parse_page(snap)
            if k >= len(page["side"]):
                log("第 %d 题：侧栏题目数量变化（%d），停止" % (k + 1, len(page["side"])))
                break
            btn = page["side"][k]
            r = bridge.invoke(snap["sid"], btn["i"])
            if not r.get("ok"):
                log("切换到 第%d题 失败: %s" % (k + 1, r.get("err")))
                stats["fail"] += 1
                continue
            stem = ""
            rec = None
            last_snap = None
            prev_stem = None
            want_id = expected_ids[k] if (expected_ids and k < len(expected_ids)) else None
            deadline = time.time() + 6.0
            first = True
            while time.time() < deadline:
                time.sleep(step_delay if first else 0.3)
                first = False
                sn = bridge.snap(pid)
                if not sn.get("ok"):
                    continue
                pg = _uia_parse_page(sn)
                cur = pg["stem"]
                if not cur:
                    prev_stem = None
                    continue
                rc = match_choice_record(cur, records)
                if want_id is not None:
                    if rc is None or rc.get("id") != want_id:
                        prev_stem = cur
                        continue
                    stem = cur
                    rec = rc
                    last_snap = sn
                    break
                if cur == prev_stem and rc is not None:
                    stem = cur
                    rec = rc
                    last_snap = sn
                    break
                prev_stem = cur
            if not stem or rec is None:
                log("第%d题：页面未切换到预期题目（侧栏「%s」），跳过" % (k + 1, (btn.get("name") or "").strip()))
                stats["skip"] += 1
                continue
            qkey = rec.get("id") or _uia_norm_text(stem)[:60]
            if qkey in done_keys:
                log("第%d题：与上一题相同（%s），跳过" % (k + 1, rec.get("id")))
                stats["skip"] += 1
                continue
            tok = choice_answer_token(rec.get("raw") or {})
            if not tok or not re.fullmatch(r"[A-H]+", tok):
                log("第%d题（id=%s）：标准答案无效（%r），跳过" % (k + 1, rec.get("id"), tok))
                stats["skip"] += 1
                continue
            res = _uia_do_inject(bridge, pid, last_snap, tok, log, rec)
            stats[res] = stats.get(res, 0) + 1
            if res in ("ok", "skip"):
                done_keys.add(qkey)
    finally:
        bridge.close()
    return stats

def _enable_dpi_awareness():
    """让进程感知高 DPI，界面按物理分辨率渲染，文字更清晰。"""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass

def _run_gui(pid=None, selftest=False, selftest_out=None):
    _enable_dpi_awareness()
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog

    class App(tk.Tk):
        def __init__(self, pid):
            super().__init__()
            self.title(APP_VERSION)
            self._exam_key_menu_var = None
            self.pid = pid
            self.mem = None
            self.records = []
            self.pid_locked = pid is not None
            self.extras = []
            self.task_groups = []
            self.sheet_groups = []
            self.last_scan = 0.0
            self.busy = False
            self.q = queue.Queue()
            self.auto = tk.BooleanVar(value=True)
            self.topmost = tk.BooleanVar(value=False)
            self.clipboard = _Win32Clipboard()
            self.clip_guard = False
            self.clip_guard_text = ""
            self.clip_guard_on = tk.BooleanVar(value=False)
            self.last_error = None
            self.typing_busy = False
            self.typing_stop = threading.Event()
            self._injecting = False
            self.exam_win = None
            self.exam_text = None
            self.exam_menu = None
            self.webcode_entries = []
            self.op_entries = []
            self.fill_entries = []
            self.match_entries = []
            self.exam_task_key = None
            self._exam_key_var = None
            self._exam_drag = (0, 0)
            self.exam_font_size = 10
            self._exam_pos = None
            self._exam_ans_segments = []
            self._auto_job = None
            self._build()
            self.after(200, self._poll)
            self._schedule_auto(1500)
            if self.pid:
                self.scan_async()
            else:
                self.status_var.set("等待扫描：点击「重新扫描」（自动查找 IT通.exe）")

        def _build(self):
            self.configure(bg="#e9edf2")
            try:
                _style = ttk.Style(self)
                _style.configure("TNotebook.Tab", font=("Microsoft YaHei", 11), padding=(14, 6))
                _style.configure("TNotebook", background="#e9edf2")
            except Exception:
                pass
            sw = self.winfo_screenwidth()
            sh = self.winfo_screenheight()
            ww = min(1480, max(1040, int(sw * 0.88)))
            wh = min(940, max(700, int(sh * 0.88)))
            self.geometry("%dx%d+%d+%d" % (ww, wh, max(0, (sw - ww) // 2), max(0, (sh - wh) // 2 - 8)))
            self.minsize(1000, 660)

            root = ttk.Frame(self)
            root.pack(fill="both", expand=True)

            # ---------------- 左侧边栏：版本号 + 所有功能按钮 ----------------
            side = tk.Frame(root, bg="#1f2937", width=228)
            side.pack(side="left", fill="y")
            side.pack_propagate(False)

            self.ver_lbl = tk.Label(side, text=APP_VERSION, bg="#1f2937", fg="#93c5fd",
                                    font=("Segoe UI", 18, "bold"), anchor="w", padx=16, pady=12)
            self.ver_lbl.pack(fill="x")
            tk.Frame(side, bg="#374151", height=1).pack(fill="x", padx=12, pady=(0, 8))

            def side_btn(text, cmd, primary=False):
                b = tk.Button(side, text=text, command=cmd, anchor="w", padx=14, pady=6,
                              font=("Microsoft YaHei", 11),
                              bg=("#2563eb" if primary else "#2b3648"),
                              fg="#ffffff", activebackground="#1d4ed8", activeforeground="#ffffff",
                              relief="flat", bd=0, highlightthickness=0, cursor="hand2")
                b.pack(fill="x", padx=10, pady=3)
                return b

            tk.Label(side, text="功能", bg="#1f2937", fg="#9ca3af", anchor="w",
                     font=("Microsoft YaHei", 9)).pack(fill="x", padx=16, pady=(4, 2))
            self.btn_exam = side_btn("考试模式", self.enter_exam_mode, primary=True)
            self.btn_guard = side_btn("剪切板：启动", self.toggle_clipboard_guard)
            self.btn_scan = side_btn("重新扫描 (F5)", self.scan_async)
            self.btn_type = side_btn("打字题：3秒后自动打字", self.auto_type_typing)
            self.btn_inject_one = side_btn("⚡ 注入当前选择题", lambda: self.inject_choice(False))
            self.btn_inject_all = side_btn("⚡ 一键注入全部选择题", lambda: self.inject_choice(True))
            self.btn_unlock = side_btn("🔓 解锁已结束任务", self.unlock_ended_tasks)
            self.btn_copy = side_btn("复制当前答案", self.copy_current)
            self.btn_export = side_btn("导出全部 JSON", self.export_all)

            tk.Frame(side, bg="#374151", height=1).pack(fill="x", padx=12, pady=8)
            opt = tk.Frame(side, bg="#1f2937")
            opt.pack(fill="x", padx=10)
            self.chk_top = tk.Checkbutton(opt, text="窗口置顶", variable=self.topmost,
                                          command=self._apply_topmost, bg="#1f2937", fg="#e5e7eb",
                                          selectcolor="#1f2937", activebackground="#1f2937",
                                          activeforeground="#ffffff", font=("Microsoft YaHei", 10))
            self.chk_top.pack(anchor="w")
            self.chk_auto = tk.Checkbutton(opt, text="自动刷新(10s)", variable=self.auto,
                                           command=self._auto_changed, bg="#1f2937", fg="#e5e7eb",
                                           selectcolor="#1f2937", activebackground="#1f2937",
                                           activeforeground="#ffffff", font=("Microsoft YaHei", 10))
            self.chk_auto.pack(anchor="w")
            self.tip_var = tk.StringVar(value="")
            tk.Label(side, textvariable=self.tip_var, bg="#1f2937", fg="#fbbf24",
                     font=("Microsoft YaHei", 9), justify="left", anchor="w",
                     wraplength=196, padx=14, pady=8).pack(side="bottom", fill="x")

            # ---------------- 右侧主区：状态条 + 标签页 ----------------
            main = ttk.Frame(root, padding=(10, 8, 10, 10))
            main.pack(side="left", fill="both", expand=True)

            top = ttk.Frame(main)
            top.pack(fill="x", pady=(0, 6))
            self.status_var = tk.StringVar(value="未连接")
            tk.Label(top, textvariable=self.status_var, font=("Microsoft YaHei", 11),
                     fg="#374151", anchor="w").pack(side="left", fill="x", expand=True)

            self.nb = ttk.Notebook(main)
            self.nb.pack(fill="both", expand=True)

            tab_detail = ttk.Frame(self.nb)
            tab_ans = ttk.Frame(self.nb)
            self.nb.add(tab_detail, text="题目详情")
            self.nb.add(tab_ans, text="答案汇总")

            paned = ttk.PanedWindow(tab_detail, orient="horizontal")
            paned.pack(fill="both", expand=True)

            left = ttk.Frame(paned)
            paned.add(left, weight=1)
            self.listbox = tk.Listbox(left, width=44, exportselection=False,
                                      font=("Microsoft YaHei", 11), activestyle="none",
                                      selectbackground="#2563eb", selectforeground="#ffffff")
            self.listbox.pack(side="left", fill="both", expand=True)
            sb = ttk.Scrollbar(left, command=self.listbox.yview)
            sb.pack(side="right", fill="y")
            self.listbox.config(yscrollcommand=sb.set)
            self.listbox.bind("<<ListboxSelect>>", self._on_select)

            right = ttk.Frame(paned)
            paned.add(right, weight=3)
            self.text = tk.Text(right, wrap="word", font=("Microsoft YaHei", 12),
                                padx=10, pady=8, relief="flat", bg="#ffffff")
            self.text.pack(side="left", fill="both", expand=True)
            sb2 = ttk.Scrollbar(right, command=self.text.yview)
            sb2.pack(side="right", fill="y")
            self.text.config(yscrollcommand=sb2.set)

            ans_top = ttk.Frame(tab_ans, padding=(6, 8))
            ans_top.pack(fill="x")
            tk.Label(ans_top, text="全部答案汇总：选择题（1-5 ABABC）｜ 网页&代码题 ｜ 操作题 ｜ 填空题 ｜ 连线题",
                     font=("Microsoft YaHei", 10), fg="#374151").pack(side="left")
            self.btn_copy_all = ttk.Button(ans_top, text="复制本页全部", command=self.copy_answers_all)
            self.btn_copy_all.pack(side="right")
            ans_wrap = ttk.Frame(tab_ans)
            ans_wrap.pack(fill="both", expand=True)
            self.answers_text = tk.Text(ans_wrap, wrap="word", font=("Microsoft YaHei", 12),
                                        padx=10, pady=8, relief="flat", bg="#ffffff")
            self.answers_text.pack(side="left", fill="both", expand=True)
            sb3 = ttk.Scrollbar(ans_wrap, command=self.answers_text.yview)
            sb3.pack(side="right", fill="y")
            self.answers_text.config(yscrollcommand=sb3.set, state="disabled")

            self.bind("<F5>", lambda e: self.scan_async())

            self.attributes("-topmost", bool(self.topmost.get()))

        def _apply_topmost(self):
            try:
                self.attributes("-topmost", bool(self.topmost.get()))
            except Exception:
                pass

        def _schedule_auto(self, delay_ms):
            if self._auto_job is not None:
                try:
                    self.after_cancel(self._auto_job)
                except Exception:
                    pass
                self._auto_job = None
            if self.auto.get():
                self._auto_job = self.after(delay_ms, self._auto_tick)

        def _auto_changed(self):
            self._schedule_auto(200)

        def _auto_tick(self):
            self._auto_job = None
            if not self.auto.get():
                return
            if self.busy:
                self._schedule_auto(1000)
                return
            self.scan_async()

        def scan_async(self):
            if self.busy:
                return
            self.busy = True
            self.status_var.set("正在读取内存...")

            def work():
                try:
                    preferred = self.pid if self.pid_locked else None
                    pid, recs, extras, groups, all_groups = scan_it_processes(preferred)
                    self.q.put(("ok", pid, recs, extras, all_groups))
                except Exception as e:
                    self.q.put(("err", str(e)))

            threading.Thread(target=work, daemon=True).start()

        def inject_choice(self, all_q=True):
            if self._injecting:
                self.tip_var.set("正在注入中，请稍候…")
                return
            pid = self.pid
            recs = list(self.records)
            if not pid:
                self.tip_var.set("请先等待扫描完成（未找到 IT通 进程）")
                return
            self._injecting = True
            self.tip_var.set("正在准备注入…" if all_q else "正在注入当前选择题…")

            def tip(msg):
                self.q.put(("tip", msg))

            def work():
                try:
                    if all_q:
                        stats = inject_all_choice_questions(
                            pid, recs, log=tip, task_groups=list(self.task_groups))
                        tip("注入完成：成功 %d，跳过 %d，失败 %d" %
                            (stats.get("ok", 0), stats.get("skip", 0), stats.get("fail", 0)))
                    else:
                        res = inject_current_choice(pid, recs, log=tip)
                        if res == "fail":
                            tip("注入未成功，详见上方提示")
                except Exception as e:
                    tip("注入出错: %s" % e)
                finally:
                    self._injecting = False

            threading.Thread(target=work, daemon=True).start()

        def _poll(self):
            try:
                while True:
                    item = self.q.get_nowait()
                    if item[0] == "ok":
                        _, pid, recs, extras, groups = item
                        keep = self._selected_key()
                        self.records = recs
                        self.extras = extras
                        self.task_groups = _merge_task_groups(self.task_groups, groups)
                        self.last_error = None
                        self.last_scan = time.time()
                        self._fill_list(keep)
                        self._refresh_sheet()
                        self.status_var.set(
                            "PID %s | 题 %d | 联网 %s | %s" %
                            (pid, len(recs), API_STATUS, time.strftime("%H:%M:%S")))
                    elif item[0] == "tip":
                        self.tip_var.set(item[1])
                        continue
                    else:
                        self.last_error = item[1]
                        self.status_var.set("扫描失败: " + item[1])
                    self.busy = False
                    self._schedule_auto(8000)
            except queue.Empty:
                pass
            self.after(200, self._poll)

        def _selected_key(self):
            sel = self.listbox.curselection()
            if not sel:
                return None
            i = sel[0]
            if i < len(self.records):
                return ("q", self.records[i].get("id"))
            if i - len(self.records) < len(self.extras):
                return ("e", self.extras[i - len(self.records)].get("ptr"))
            return None

        def _fill_list(self, keep=None):
            self.listbox.delete(0, "end")
            for r in self.records:
                self.listbox.insert("end", "%s [%s] (id=%s)" %
                                    (r["question_name"], r["type_name"], r["id"]))
            for e in self.extras:
                self.listbox.insert("end", "★ 额外答案字典 %s %s" %
                                    (e.get("question_name") or "", e.get("ptr")))
            sel = 0
            if keep is not None:
                if keep[0] == "q":
                    for i, r in enumerate(self.records):
                        if r.get("id") == keep[1]:
                            sel = i
                            break
                else:
                    for i, e in enumerate(self.extras):
                        if e.get("ptr") == keep[1]:
                            sel = len(self.records) + i
                            break
            if self.records or self.extras:
                self.listbox.selection_set(sel)
                self.listbox.see(sel)
                self._on_select(None)
            else:
                self.text.delete("1.0", "end")

        def _current_text(self):
            sel = self.listbox.curselection()
            if not sel:
                return ""
            i = sel[0]
            if i < len(self.records):
                return self.records[i]["answer_text"]
            e = self.extras[i - len(self.records)]
            return "额外答案字典 @ %s\n%s" % (e.get("ptr"),
                                              json.dumps(e.get("answers"), ensure_ascii=False, indent=2))

        def _on_select(self, _evt):
            txt = self._current_text()
            self.text.delete("1.0", "end")
            self.text.insert("1.0", txt)

        def _refresh_sheet(self):
            self.sheet_groups = build_choice_sheets(self.records, self.task_groups)
            try:
                self.webcode_entries = build_webcode_entries(self.records)
            except Exception:
                self.webcode_entries = []
            try:
                self.op_entries = build_operation_entries(self.records, self.webcode_entries)
                self.fill_entries = build_fill_entries(self.records, self.op_entries)
            except Exception:
                self.op_entries = []
                self.fill_entries = []
            try:
                self.match_entries = build_match_entries(self.records)
            except Exception:
                self.match_entries = []
            try:
                self.answers_text.config(state="normal")
                self.answers_text.delete("1.0", "end")
                self.answers_text.insert("1.0", self._answers_text_display())
                self.answers_text.config(state="disabled")
            except Exception:
                pass
            self._update_exam()

        def _answers_text_display(self):
            parts = []
            parts.append("═══════ 一、选择题答案 ═══════")
            if self.sheet_groups:
                parts.append(self._sheet_text_display())
            else:
                parts.append("暂未识别到带答案的选择题。")
            parts.append("")
            parts.append("═══════ 二、网页&代码题 ═══════")
            wc = format_webcode_text(self.webcode_entries)
            parts.append(wc if wc else "暂未识别到网页/代码题答案。")
            parts.append("")
            parts.append("═══════ 三、操作题&填空题 ═══════")
            op = self._opfill_text_display()
            parts.append(op if op else "暂未识别到操作题或填空题答案。")
            parts.append("")
            parts.append("═══════ 四、连线题 ═══════")
            mt = format_match_text(getattr(self, "match_entries", []) or [])
            parts.append(mt if mt else "暂未识别到连线题答案。")
            return "\n".join(parts)

        def copy_webcode(self):
            txt = format_webcode_text(self.webcode_entries)
            if not txt:
                self.tip_var.set("暂无可复制的网页/代码题答案")
                return
            if self._set_clipboard(txt):
                self.tip_var.set("已复制网页/代码题答案")

        def _webcode_text_display(self):
            return format_webcode_text(self.webcode_entries)

        def _sheet_text_display(self):
            parts = []
            for sh in self.sheet_groups:
                parts.append("【%s】" % sh["label"])
                parts.extend(sh["lines"])
                parts.append("")
            return "\n".join(parts).rstrip()

        def copy_sheet(self):
            if not self.sheet_groups:
                self.tip_var.set("暂无可复制的选择题答案")
                return
            if self._set_clipboard(self._sheet_text_display()):
                self.tip_var.set("已复制选择题答案汇总")

        def _opfill_text_display(self):
            if not self.op_entries and not self.fill_entries:
                return ""
            return format_operation_fill_text(self.op_entries, self.fill_entries)

        def copy_answers_all(self):
            txt = self._answers_text_display()
            if not txt:
                self.tip_var.set("暂无可复制的答案")
                return
            if self._set_clipboard(txt):
                self.tip_var.set("已复制全部答案（选择题+网页代码题+操作题+填空题+连线题）")

        def copy_opfill(self):
            txt = self._opfill_text_display()
            if not txt:
                self.tip_var.set("暂无可复制的操作题/填空题答案")
                return
            if self._set_clipboard(txt):
                self.tip_var.set("已复制操作题/填空题答案")

        def _pick_sheet(self, key=None):
            if not self.sheet_groups:
                return None
            if key:
                for sh in self.sheet_groups:
                    if sh["key"] == key:
                        return sh
            rec = self._current_record()
            if rec:
                for sh in self.sheet_groups:
                    if rec.get("id") in (sh.get("question_ids") or []):
                        return sh
            with_tid = [sh for sh in self.sheet_groups
                        if isinstance(sh.get("task_id"), int)]
            if with_tid:
                return max(with_tid, key=lambda s: s["task_id"])
            return self.sheet_groups[-1]

        def _exam_font_specs(self):
            s = int(getattr(self, "exam_font_size", 10) or 10)
            return {
                "base": ("Microsoft YaHei", s),
                "normal": ("Microsoft YaHei", s),
                "hdr": ("Microsoft YaHei", max(7, s - 1), "bold"),
                "choice": ("Consolas", s + 2, "bold"),
            }

        def _apply_exam_fonts(self):
            specs = self._exam_font_specs()
            t = self.exam_text
            if t is not None:
                try:
                    t.config(font=specs["base"])
                    t.tag_configure("hdr", font=specs["hdr"], foreground="#0b57d0")
                    t.tag_configure("choice", font=specs["choice"], foreground="#111111")
                    t.tag_configure("normal", font=specs["normal"], foreground="#111111")
                except Exception:
                    pass

        def _render_exam_ans(self):
            t = self.exam_text
            if t is None:
                return
            try:
                top = t.yview()[0]
            except Exception:
                top = 0.0
            try:
                t.config(state="normal")
                t.delete("1.0", "end")
                for txt, tag in (self._exam_ans_segments or []):
                    t.insert("end", txt, tag)
                t.config(state="disabled")
                if top:
                    t.yview_moveto(top)
            except Exception:
                pass

        def _exam_wheel_scroll(self, event):
            try:
                if self.exam_text is not None:
                    self.exam_text.yview_scroll(-1 if getattr(event, "delta", 0) > 0 else 1, "units")
            except Exception:
                pass
            return "break"

        def _exam_zoom_wheel(self, event):
            try:
                step = 1 if getattr(event, "delta", 0) > 0 else -1
            except Exception:
                step = 1
            return self._exam_zoom(step)

        def _exam_zoom(self, delta):
            cur = int(getattr(self, "exam_font_size", 10) or 10)
            new = max(7, min(20, cur + delta))
            if new == cur:
                return "break"
            self.exam_font_size = new
            self._apply_exam_fonts()
            self._render_exam_ans()
            self._fit_exam_window()
            return "break"

        def _ensure_exam_window(self):
            if self.exam_win is not None:
                try:
                    if self.exam_win.winfo_exists():
                        return self.exam_win
                except Exception:
                    pass
            w = tk.Toplevel(self)
            w.withdraw()
            w.overrideredirect(True)
            try:
                w.attributes("-topmost", True)
            except Exception:
                pass
            try:
                w.attributes("-alpha", 0.94)
            except Exception:
                pass
            w.configure(bg="#f4f5f7")
            frame = tk.Frame(w, bg="#ffffff", highlightbackground="#b9c0c9",
                             highlightthickness=1)
            frame.pack(fill="both", expand=True)
            hdr = tk.Frame(frame, bg="#eef1f5")
            hdr.pack(fill="x")
            hdr_lbl = tk.Label(hdr, text="考试模式 · 左键拖标题栏 / 中键拖动 / 双击退出 / 右键菜单 / Ctrl+滚轮调字号",
                               bg="#eef1f5", fg="#55606e", font=("Microsoft YaHei", 8),
                               anchor="w")
            hdr_lbl.pack(side="left", padx=6, pady=2)
            specs = self._exam_font_specs()
            box = tk.Frame(frame, bg="#ffffff")
            box.pack(fill="both", expand=True, padx=2, pady=(0, 2))
            t = tk.Text(box, bg="#ffffff", fg="#111111", font=specs["base"], wrap="word",
                        relief="flat", borderwidth=0, highlightthickness=0,
                        padx=8, pady=5, cursor="xterm", height=1, width=10)
            sb = ttk.Scrollbar(box, orient="vertical", command=t.yview)
            t.config(yscrollcommand=sb.set, state="disabled")
            t.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            self.exam_win = w
            self.exam_text = t
            self.exam_menu = None
            self._apply_exam_fonts()
            self._set_exam_text(t, "等待识别答案...")

            def start_drag(e):
                self._exam_drag = (e.x_root - w.winfo_x(), e.y_root - w.winfo_y())
                return "break"

            def drag(e):
                if self._exam_drag is None:
                    return "break"
                x = e.x_root - self._exam_drag[0]
                y = e.y_root - self._exam_drag[1]
                self._exam_pos = (x, y)
                w.geometry("+%d+%d" % (x, y))
                return "break"

            for widget in (frame, hdr, hdr_lbl):
                widget.bind("<ButtonPress-1>", start_drag)
                widget.bind("<B1-Motion>", drag)
            for widget in (w, frame, hdr, hdr_lbl, t):
                widget.bind("<ButtonPress-2>", start_drag)
                widget.bind("<B2-Motion>", drag)
                widget.bind("<Button-3>", self._exam_menu)
            for widget in (w, frame, hdr, hdr_lbl):
                widget.bind("<Double-Button-1>", self.exit_exam_mode)
            t.bind("<Control-c>", lambda e: self._copy_text_selection(t))
            t.bind("<Control-C>", lambda e: self._copy_text_selection(t))
            t.bind("<Control-MouseWheel>", self._exam_zoom_wheel)
            t.bind("<MouseWheel>", self._exam_wheel_scroll)
            t.bind("<Control-plus>", lambda e: self._exam_zoom(1))
            t.bind("<Control-equal>", lambda e: self._exam_zoom(1))
            t.bind("<Control-minus>", lambda e: self._exam_zoom(-1))
            w.protocol("WM_DELETE_WINDOW", self.exit_exam_mode)

            sw = self.winfo_screenwidth()
            w.geometry("+%d+%d" % (max(0, sw - 360), 70))
            return w

        def _set_exam_text(self, widget, text):
            try:
                widget.config(state="normal")
                widget.delete("1.0", "end")
                widget.insert("1.0", text)
                widget.config(state="disabled")
                widget.yview_moveto(0.0)
            except Exception:
                pass

        def _copy_text_selection(self, widget):
            try:
                sel = widget.get("sel.first", "sel.last")
            except Exception:
                sel = ""
            if sel:
                self._set_clipboard(sel)
            return "break"

        def _copy_text_all(self, widget):
            try:
                txt = widget.get("1.0", "end-1c")
            except Exception:
                txt = ""
            if txt:
                self._set_clipboard(txt)

        def _exam_menu(self, event):
            m = tk.Menu(self, tearoff=0)
            cur = self.exam_text
            m.add_command(label="复制选中内容",
                          command=lambda: self._copy_text_selection(cur))
            m.add_command(label="复制全部答案",
                          command=lambda: self._copy_text_all(cur))
            m.add_separator()
            m.add_command(label="字号 +", command=lambda: self._exam_zoom(1))
            m.add_command(label="字号 -", command=lambda: self._exam_zoom(-1))
            m.add_command(label="退出考试模式（回到主窗口）", command=self.exit_exam_mode)
            if self.sheet_groups:
                m.add_separator()
                if self._exam_key_var is None:
                    self._exam_key_var = tk.StringVar(master=self, value="")
                self._exam_key_var.set(self.exam_task_key or "")
                if len(self.sheet_groups) > 1:
                    m.add_radiobutton(label="选择题：全部任务（合并显示）", value="",
                                      variable=self._exam_key_var,
                                      command=self._exam_menu_pick)
                for sh in self.sheet_groups:
                    m.add_radiobutton(label="只看：" + sh["label"], value=sh["key"],
                                      variable=self._exam_key_var,
                                      command=self._exam_menu_pick)
            try:
                m.tk_popup(event.x_root, event.y_root)
            finally:
                m.grab_release()
            return "break"

        def _exam_menu_pick(self):
            if self._exam_key_var is not None:
                k = self._exam_key_var.get()
                self.exam_task_key = k if k else None
                self._update_exam()

        def _update_exam(self):
            if self.exam_win is None:
                return
            segs = []
            all_sheets = list(self.sheet_groups or [])
            sheets = all_sheets
            if self.exam_task_key:
                sheets = [sh for sh in all_sheets if sh.get("key") == self.exam_task_key]
                if not sheets:
                    self.exam_task_key = None
                    sheets = all_sheets
            if sheets:
                multi = len(all_sheets) > 1
                for idx, sh in enumerate(sheets):
                    if idx:
                        segs.append(("\n", "normal"))
                    if multi or self.exam_task_key:
                        segs.append(("【选择题】%s\n" % sh.get("label", ""), "hdr"))
                    else:
                        segs.append(("【选择题】\n", "hdr"))
                    segs.append(("\n".join(sh.get("lines") or []) + "\n", "choice"))
            else:
                segs.append(("【选择题】\n", "hdr"))
                segs.append(("等待识别选择题...\n", "normal"))
            wc_text = format_webcode_brief(self.webcode_entries)
            segs.append(("\n【网页&代码题】\n", "hdr"))
            segs.append(((wc_text or "暂未识别到网页/代码题答案") + "\n", "normal"))
            op_text = format_operation_fill_brief(self.op_entries, self.fill_entries)
            if not op_text:
                op_text = "暂未识别到操作题/填空题答案"
            segs.append(("\n【操作题&填空题】\n", "hdr"))
            segs.append((op_text + "\n", "normal"))
            mt_lines = []
            for e in (getattr(self, "match_entries", None) or []):
                nm = e.get("name") or "连线题"
                if e.get("brief"):
                    mt_lines.append("%s: %s" % (nm, e["brief"]))
                else:
                    mt_lines.append("%s: 暂无答案（进入该题后重扫）" % nm)
            if mt_lines:
                segs.append(("\n【连线题】\n", "hdr"))
                segs.append(("\n".join(mt_lines) + "\n", "normal"))
            self._exam_ans_segments = segs
            self._render_exam_ans()
            self._fit_exam_window()

        def _fit_exam_window(self, text=None):
            if self.exam_win is None:
                return
            try:
                if not self.exam_win.winfo_exists():
                    return
            except Exception:
                return
            s = int(getattr(self, "exam_font_size", 10) or 10)
            t = self.exam_text
            txt = ""
            if t is not None:
                try:
                    txt = t.get("1.0", "end-1c")
                except Exception:
                    txt = ""
            max_w = 760
            lines = txt.split("\n") or [""]
            fnt = None
            cfnt = None
            try:
                import tkinter.font as tkfont
                fnt = tkfont.Font(master=self, family="Microsoft YaHei", size=s)
                cfnt = tkfont.Font(master=self, family="Consolas", size=s + 2, weight="bold")
                tw = 0
                for l in lines:
                    m = fnt.measure(l)
                    if m > tw:
                        tw = m
                    if l and "-" in l and any(ch in "ABCDEFGH" for ch in l):
                        m2 = cfnt.measure(l)
                        if m2 > tw:
                            tw = m2
            except Exception:
                fnt = None
                cfnt = None
                tw = max(len(l) for l in lines) * 10
            w_px = min(max_w, max(190, int(tw) + 72))
            avail = max(60, w_px - 54)
            nlines = 0
            for ln in lines:
                if not ln:
                    nlines += 1
                    continue
                if fnt is None:
                    nlines += max(1, int(len(ln) * 10 / avail) + 1)
                    continue
                cur = 0
                cnt = 1
                for ch in ln:
                    cw = fnt.measure(ch)
                    if 0x20 <= ord(ch) < 0x7f:
                        cw = max(cw, int(s * 0.62) + 2)
                    if cur + cw <= avail:
                        cur += cw
                    else:
                        cnt += 1
                        cur = cw
                nlines += cnt
            line_h = int(fnt.metrics("linespace") * 1.35) + 1 if fnt is not None else 21
            hdr_h = 24
            min_h = 60
            max_h = min(int(self.winfo_screenheight() * 0.86), hdr_h + 22 + line_h * 46)
            h_px = min(max_h, max(min_h, hdr_h + 14 + line_h * max(1, nlines)))
            sw = self.winfo_screenwidth()
            sh = self.winfo_screenheight()
            x = y = None
            if self._exam_pos is not None:
                x, y = self._exam_pos
            else:
                try:
                    if self.exam_win.winfo_viewable():
                        x = self.exam_win.winfo_x()
                        y = self.exam_win.winfo_y()
                except Exception:
                    pass
            if x is None:
                x = sw - w_px - 12
                y = 70
            x = min(max(0, x), max(0, sw - w_px))
            y = min(max(0, y), max(0, sh - h_px - 4))
            self._exam_pos = (x, y)
            self.exam_win.geometry("%dx%d+%d+%d" % (w_px, h_px, x, y))

        def enter_exam_mode(self):
            self._refresh_sheet()
            if (self.exam_task_key and
                    not any(sh["key"] == self.exam_task_key for sh in self.sheet_groups)):
                self.exam_task_key = None
            w = self._ensure_exam_window()
            self._update_exam()
            self.withdraw()
            w.deiconify()
            self.after_idle(self._fit_exam_window)
            try:
                w.attributes("-topmost", True)
                w.lift()
            except Exception:
                pass

        def exit_exam_mode(self, _evt=None):
            if self.exam_win is not None:
                try:
                    self.exam_win.withdraw()
                except Exception:
                    pass
            self.deiconify()
            try:
                self.lift()
            except Exception:
                pass
            return "break"
        def _current_record(self):
            sel = self.listbox.curselection()
            if not sel:
                return None
            i = sel[0]
            if 0 <= i < len(self.records):
                return self.records[i]
            return None

        def _typing_record(self):
            rec = self._current_record()
            if rec and rec.get("exam_type") == 6 and (rec.get("raw") or {}).get("typing_content"):
                return rec
            cands = [r for r in self.records if r.get("exam_type") == 6
                     and (r.get("raw") or {}).get("typing_content")]
            if len(cands) == 1:
                return cands[0]
            return None

        def _typing_text(self):
            rec = self._typing_record()
            if not rec:
                return ""
            raw = rec.get("raw") or {}
            tc = raw.get("typing_content")
            return str(tc) if tc else ""

        def _set_clipboard(self, text):
            if self.clipboard.set_text(text):
                return True
            try:
                self.clipboard_clear()
                self.clipboard_append(text)
                return True
            except Exception:
                return False

        def copy_current(self):
            txt = self._current_text()
            if not txt:
                return
            if self._set_clipboard(txt):
                self.tip_var.set("已复制当前答案到剪贴板")
            else:
                self.tip_var.set("剪贴板写入失败")

        def unlock_ended_tasks(self):
            def work():
                pid = self.pid
                try:
                    pids = list_processes()
                except Exception:
                    pids = []
                if not pid or pid not in pids:
                    pid = pids[0] if pids else None
                if not pid:
                    self.after(0, lambda: self.tip_var.set("未找到 IT通 进程，请先打开 IT通"))
                    return
                try:
                    n = unlock_expired_tasks(pid, log=None)
                    if n:
                        msg = "已解锁 %d 个「已结束」任务 → 去 IT通 任务列表点「开始任务」进入" % n
                    else:
                        msg = "没有找到可解锁的「已结束」任务（请确认 IT通 停在任务列表页）"
                except Exception as e:
                    msg = "解锁失败: %s" % e
                self.after(0, lambda: self.tip_var.set(msg))
            self.tip_var.set("正在解锁已结束任务...")
            threading.Thread(target=work, daemon=True).start()

        def toggle_clipboard_guard(self):
            if self.clip_guard:
                self.clip_guard = False
                self.clip_guard_on.set(False)
                self.btn_guard.config(text="剪切板：启动")
                self.tip_var.set("剪切板已关闭")
                return
            tc = self._typing_text()
            if not tc:
                for r in self.records:
                    if r.get("exam_type") == 6:
                        tc = str((r.get("raw") or {}).get("typing_content") or "")
                        if tc:
                            break
            if not tc:
                self.tip_var.set("未找到打字题内容（请先进入打字题）")
                return
            self.clip_guard_text = tc
            if not self._set_clipboard(tc):
                self.tip_var.set("剪贴板写入失败")
                return
            self.clip_guard = True
            self.clip_guard_on.set(True)
            self.btn_guard.config(text="剪切板：关闭")
            self.tip_var.set("剪切板已启动（%d 字符，被清空会自动补回）" % len(tc))
            self.after(400, self._guard_tick)

        def _guard_tick(self):
            if not self.clip_guard:
                return
            cur = self.clipboard.get_text()
            if cur != self.clip_guard_text:
                self._set_clipboard(self.clip_guard_text)
            self.after(400, self._guard_tick)

        def auto_type_typing(self):
            if self.typing_busy:
                self.typing_stop.set()
                self.tip_var.set("已请求停止自动打字")
                return
            tc = self._typing_text()
            if not tc:
                n_typing = sum(1 for r in self.records if r.get("exam_type") == 6
                               and (r.get("raw") or {}).get("typing_content"))
                self.tip_var.set("请先在列表里选中一道打字题（内存中共 %d 道）" % n_typing)
                return
            self.typing_busy = True
            self.typing_stop = threading.Event()
            self.btn_type.config(text="停止自动打字")
            self._countdown_autotype(tc, 3)

        def _countdown_autotype(self, tc, left):
            if not self.typing_busy:
                return
            if left > 0:
                self.tip_var.set("%d 秒后自动打字，请点一下 IT通 打字输入框" % left)
                self.after(1000, lambda: self._countdown_autotype(tc, left - 1))
                return
            self.tip_var.set("正在自动打字...")

            def work():
                ok = False
                msg = "自动打字已停止"
                try:
                    hwnd, fg_pid = get_foreground_window_info()
                    fg_name = get_process_image_name(fg_pid)
                    ok_fg = bool(hwnd) and (
                        is_ittong_process(fg_pid) or
                        (fg_pid and fg_pid == self.pid and not fg_name))
                    if not ok_fg:
                        msg = ("已取消：当前前台窗口不是 IT通（pid=%s, exe=%s），"
                               "请点一下 IT通 的打字输入框" %
                               (fg_pid or "?", fg_name or "?"))
                    else:
                        if fg_pid and fg_pid != self.pid:
                            self.pid = fg_pid
                        focus_hwnd = get_focus_hwnd(hwnd)
                        send_ctrl_a()
                        time.sleep(0.15)
                        if not post_wmchar_text(focus_hwnd, tc, delay=0.02,
                                                stop_event=self.typing_stop):
                            msg = "自动打字失败（窗口消息投递被拒绝）"
                        else:
                            ok = True
                            msg = "自动打字完成（%d 字符）" % len(tc)
                except Exception as e:
                    msg = "自动打字出错: %s" % e

                def done():
                    self.typing_busy = False
                    self.btn_type.config(text="打字题：3秒后自动打字")
                    self.tip_var.set(msg)
                self.after(0, done)

            threading.Thread(target=work, daemon=True).start()

        def export_all(self):
            if not self.records:
                messagebox.showinfo(APP_VERSION, "还没有扫描结果")
                return
            p = filedialog.asksaveasfilename(defaultextension=".json",
                                             filetypes=[("JSON", "*.json")],
                                             initialfile="ittong_answers.json")
            if not p:
                return
            export_json(p, self.pid, self.records, self.extras, self.task_groups)
            messagebox.showinfo(APP_VERSION, "已导出: " + p)

    app = App(pid)
    if selftest:
        app.withdraw()
        app.scan_async()

        def finish():
            exam_err = None
            try:
                app._refresh_sheet()
                app._ensure_exam_window()
                app._update_exam()
                if app.exam_win is not None:
                    app.exam_win.withdraw()
            except Exception as e:
                exam_err = repr(e)
            line = "GUI selftest %s: 题目 %d 条，额外答案 %d 个，列表项 %d，选择题任务 %d 个，网页&代码题 %d 个，操作题 %d 个，填空题 %d 个，连线题 %d 个" % (
                APP_VERSION, len(app.records), len(app.extras), app.listbox.size(),
                len(app.sheet_groups), len(app.webcode_entries),
                len(app.op_entries), len(app.fill_entries), len(app.match_entries))
            if exam_err:
                line += "，考试模式异常 %s" % exam_err
            print(line)
            if selftest_out:
                try:
                    with open(selftest_out, "w", encoding="utf-8") as f:
                        f.write(line + "\n")
                        for sh in app.sheet_groups:
                            f.write("[%s] %s\n" % (sh["label"], sh["text"]))
                        f.write("\n===== 全部答案汇总 =====\n")
                        try:
                            f.write(app._answers_text_display())
                        except Exception as e:
                            f.write("全部答案汇总异常: %r" % (e,))
                        f.write("\n===== 操作题&填空题 =====\n")
                        f.write(format_operation_fill_text(app.op_entries, app.fill_entries))
                        f.write("\n\n===== 连线题 =====\n")
                        f.write(format_match_text(app.match_entries))
                        f.write("\n===== 考试模式-全部答案 =====\n")
                        f.write("".join(t for t, _ in (app._exam_ans_segments or [])))
                except Exception:
                    pass
            try:
                app.attributes("-topmost", False)
            except Exception:
                pass
            app.destroy()

        t0 = time.time()

        def wait_done():
            done = (not app.busy) and (app.records or app.extras or app.last_error)
            if done or time.time() - t0 > 30:
                finish()
            else:
                app.after(200, wait_done)

        app.after(300, wait_done)
    app.mainloop()

PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
UNLOCK_FROM = "已结束"
UNLOCK_TO = "未完成"

def unlock_expired_tasks(pid, log=print):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    k32.OpenProcess.restype = w.HANDLE
    k32.VirtualQueryEx.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.ReadProcessMemory.restype = w.BOOL
    k32.WriteProcessMemory.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.WriteProcessMemory.restype = w.BOOL
    k32.CloseHandle.argtypes = [w.HANDLE]
    k32.CloseHandle.restype = w.BOOL

    h = k32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
        False, int(pid))
    if not h:
        raise OSError("OpenProcess 失败 (PID=%s, GetLastError=%s)" % (pid, ctypes.get_last_error()))
    try:
        pat = UNLOCK_FROM.encode("utf-16-le")
        rep = UNLOCK_TO.encode("utf-16-le")
        hits = []
        addr = 0
        limit = 0x7FFFFFFFFFFF
        while addr < limit:
            mbi = MBI()
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            if size == 0:
                break
            prot = mbi.Protect & 0xFF
            if (mbi.State == MEM_COMMIT and prot in READABLE and
                    not (mbi.Protect & PAGE_GUARD) and mbi.Type in MEM_TYPES):
                buf = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(got)):
                    blob = buf.raw[:got.value]
                    i = blob.find(pat)
                    while i >= 0:
                        if i >= 24:
                            try:
                                qsize = struct.unpack_from("<i", blob, i - 20)[0]
                                qoff = struct.unpack_from("<q", blob, i - 8)[0]
                            except Exception:
                                qsize, qoff = -1, -1
                            if qsize == 3 and qoff == 24:
                                hits.append(base + i)
                        i = blob.find(pat, i + 1)
            addr = base + size
        patched = 0
        written = ctypes.c_size_t(0)
        for a in hits:
            wbuf = ctypes.create_string_buffer(rep, len(rep))
            if (k32.WriteProcessMemory(h, ctypes.c_void_p(a), wbuf, len(rep), ctypes.byref(written))
                    and written.value == len(rep)):
                patched += 1
        if log:
            log("找到「%s」任务状态条目 %d 个，成功替换为「%s」%d 个" %
                (UNLOCK_FROM, len(hits), UNLOCK_TO, patched))
            if patched:
                log("现在在 IT通 任务列表里点选已结束的任务，再点「开始任务」即可进入（会先显示 正在准备任务）")
                log("提示：IT通 里「刷新任务列表」或重开软件后会恢复「已结束」，需要再次解锁")
        return patched
    finally:
        k32.CloseHandle(h)

def _print_cli(pid, dump_path, sheet_only=False, as_text=False, opfill_only=False):
    if pid is None:
        try:
            pid, recs, extras, groups, _all_groups = scan_it_processes(None)
        except Exception as e:
            print("扫描失败: %s" % e)
            return 2
    else:
        mem = ProcMem(pid)
        try:
            qs, extras, groups = mem.scan()
            try:
                enrich_questions_with_api(qs, getattr(mem, "api_tokens", []))
            except Exception:
                pass
        finally:
            mem.close()
        recs = build_records(qs, extras)
    sheets = build_choice_sheets(recs, groups)
    out = sys.stdout
    if as_text and dump_path:
        out = open(dump_path, "w", encoding="utf-8")
    try:
        if opfill_only:
            wc = build_webcode_entries(recs)
            ops = build_operation_entries(recs, wc)
            fills = build_fill_entries(recs, ops)
            print(format_operation_fill_text(ops, fills), file=out)
            print("操作题 %d 个，填空题 %d 个" % (len(ops), len(fills)), file=out)
            if as_text and dump_path:
                out.close()
            return 0
        if not sheet_only:
            print("附着进程 PID=%s ..." % pid, file=out)
            for r in recs:
                print("=" * 70, file=out)
                print(r["answer_text"], file=out)
            print("=" * 70, file=out)
        if sheet_only:
            for sh in sheets:
                print("【%s】" % sh["label"], file=out)
                for line in sh["lines"]:
                    print(line, file=out)
            if not sheets:
                print("暂无选择题答案。", file=out)
        else:
            for sh in sheets:
                print("【%s】" % sh["label"], file=out)
                for line in sh["lines"]:
                    print(line, file=out)
        print("共 %d 道题，额外答案字典 %d 个，选择题任务 %d 个 | 联网: %s" %
              (len(recs), len(extras), len(sheets), API_STATUS), file=out)
    finally:
        if as_text and dump_path:
            out.close()
    if not as_text and dump_path:
        export_json(dump_path, pid, recs, extras, groups)
        print("已导出 JSON: %s" % dump_path)
    return 0

def _inject_cli(pid, all_q=True):
    try:
        if pid is None:
            pid, recs, extras, groups, _all_groups = scan_it_processes(None)
            all_groups = _all_groups
        else:
            mem = ProcMem(pid)
            try:
                qs, extras, groups = mem.scan()
            finally:
                mem.close()
            recs = build_records(qs, extras)
            all_groups = groups
    except Exception as e:
        print("扫描失败: %s" % e)
        return 2
    print("附着进程 PID=%s，内存题目 %d 条" % (pid, len(recs)))
    if all_q:
        stats = inject_all_choice_questions(pid, recs, log=print, task_groups=all_groups)
        print("注入完成：成功 %d，跳过 %d，失败 %d" %
              (stats.get("ok", 0), stats.get("skip", 0), stats.get("fail", 0)))
        return 0 if stats.get("fail", 0) == 0 else 1
    res = inject_current_choice(pid, recs, log=print)
    return 0 if res in ("ok", "skip") else 1

def _unlock_cli(pid):
    try:
        if pid is None:
            pids = list_processes()
        else:
            pids = [int(pid)]
        if not pids:
            print("未找到 IT通 进程")
            return 2
        total = 0
        for p in pids:
            try:
                total += unlock_expired_tasks(p, log=print)
            except Exception as e:
                print("解锁失败 PID=%s: %s" % (p, e))
        if total:
            print("解锁完成：共 %d 个任务状态已改为「未完成」" % total)
            return 0
        print("没有找到可解锁的「已结束」任务（请确认 IT通 停在任务列表页）")
        return 1
    except Exception as e:
        print("解锁失败: %s" % e)
        return 2

def main():
    global API_ENABLED
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description=APP_VERSION)
    ap.add_argument("--version", action="version", version=APP_VERSION)
    ap.add_argument("--pid", type=int, default=None, help="IT通进程 PID（默认自动查找）")
    ap.add_argument("--list", action="store_true", help="命令行模式：打印答案")
    ap.add_argument("--sheet", action="store_true", help="命令行模式：仅打印选择题答案汇总")
    ap.add_argument("--opfill", action="store_true", help="命令行模式：仅打印操作题/填空题答案汇总")
    ap.add_argument("--inject", action="store_true",
                    help="把选择题标准答案直接注入 IT通 答题界面（逐题提交全部选择题）")
    ap.add_argument("--inject-current", action="store_true",
                    help="仅把标准答案注入 IT通 当前显示的那道选择题")
    ap.add_argument("--unlock", action="store_true",
                    help="把 IT通 任务列表中「已结束」的任务解锁为「未完成」（内存替换，仅本机有效）")
    ap.add_argument("--dump", default=None, help="命令行模式：导出 JSON 文件路径")
    ap.add_argument("--text-out", action="store_true",
                    help="与 --dump 同用：把答案文本写入文件而不是 JSON")
    ap.add_argument("--selfcheck", action="store_true", help="自检：扫描并创建隐藏 GUI 后退出")
    ap.add_argument("--selfcheck-out", default=None, help="自检结果写入文件（无控制台 exe 用）")
    ap.add_argument("--offline", action="store_true",
                    help="不联网获取官方答案（仅本地内存扫描）")
    args = ap.parse_args()
    if args.offline:
        API_ENABLED = False

    if args.unlock:
        sys.exit(_unlock_cli(args.pid))

    if args.inject or args.inject_current:
        sys.exit(_inject_cli(args.pid, all_q=bool(args.inject)))

    if args.list or args.dump or args.sheet or args.opfill:
        sys.exit(_print_cli(args.pid, args.dump, sheet_only=args.sheet,
                            as_text=args.text_out, opfill_only=args.opfill))

    if args.selfcheck or args.selfcheck_out:
        _run_gui(args.pid, selftest=True, selftest_out=args.selfcheck_out)
        sys.exit(0)

    _run_gui(args.pid)

if __name__ == "__main__":
    main()
