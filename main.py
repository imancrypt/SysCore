#!/usr/bin/env python3
"""
SysCore CLI v4.0 - Cross-Platform Sistem Optimizasyon ve Güvenlik Denetim Aracı
Sıfır Harici Bağımlılık (Zero-Dependency) | Hardened Security | Self-Test Suite
"""

import ctypes
import datetime
import hashlib
import json
import logging
import os
import platform
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ==============================================================================
# 1. TUI RENK VE GÖRSEL BİLEŞEN MOTORU
# ==============================================================================
class Theme:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"

    @staticmethod
    def disable():
        for attr in dir(Theme):
            if attr.isupper():
                setattr(Theme, attr, "")


if os.name == "nt":
    os.system("")  # Windows ANSI escape desteği


def format_bytes(size_bytes: int) -> str:
    if size_bytes < 0:
        return "0.00 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    idx = 0
    val = float(size_bytes)
    while val >= 1024.0 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    return f"{val:.2f} {units[idx]}"


def progress_bar(percent: float, width: int = 24) -> str:
    percent = max(0.0, min(100.0, percent))
    filled = int(round(width * percent / 100.0))
    empty = width - filled
    color = Theme.GREEN if percent < 65 else (Theme.YELLOW if percent < 85 else Theme.RED)
    return f"{color}[{'█' * filled}{'░' * empty}]{Theme.RESET} {percent:5.1f}%"


def print_box(title: str, lines: List[str], border_color: str = Theme.CYAN, width: int = 72):
    inner_w = width - 2
    title_str = f" {title} "
    top_pad = max(0, inner_w - len(title_str) - 1)
    print(f"\n{border_color}╭─{Theme.BOLD}{title_str}{Theme.RESET}{border_color}{'─' * top_pad}╮{Theme.RESET}")
    for line in lines:
        print(f"{border_color}│{Theme.RESET} {line}")
    print(f"{border_color}╰{'─' * inner_w}╯{Theme.RESET}")


# ==============================================================================
# 2. GÜVENLİK DENETİMİ VE ERİŞİM KONTROL KATMANI (SECURITY GUARD)
# ==============================================================================
class SecurityGuard:
    """
    Path Traversal, Symlink yönlendirmesi, kritik sistem dizini koruması
    ve Command Injection önlemlerini zorunlu kılan güvenlik sınıfı.
    """

    CRITICAL_SYSTEM_PATHS = {
        "/", "/bin", "/sbin", "/usr", "/etc", "/var", "/boot", "/dev",
        "/proc", "/sys", "/lib", "/lib64", "/opt", "/root",
        "/System", "/Library", "/Applications", "/private",
        "C:\\", "C:\\Windows", "C:\\Windows\\System32", "C:\\Program Files",
        "C:\\Program Files (x86)", "C:\\ProgramData"
    }

    @classmethod
    def normalize(cls, path: Path) -> Path:
        return Path(os.path.abspath(str(path)))

    @classmethod
    def is_critical_path(cls, target: Path) -> bool:
        norm_target = str(cls.normalize(target)).rstrip("\\/")
        if not norm_target:
            return True
        for crit in cls.CRITICAL_SYSTEM_PATHS:
            norm_crit = str(cls.normalize(Path(crit))).rstrip("\\/")
            if norm_target.lower() == norm_crit.lower():
                return True
        return False

    @classmethod
    def is_safe_to_delete(cls, target: Path, allowed_root: Path) -> Tuple[bool, str]:
        try:
            if target.is_symlink():
                return False, "Sembolik bağlantı (symlink) engellendi"

            if cls.is_critical_path(target):
                return False, "Kritik sistem dizini koruması"

            resolved_root = str(allowed_root.resolve())
            resolved_target = str(target.resolve())

            if os.path.commonpath([resolved_root, resolved_target]) != resolved_root:
                return False, "Path Traversal tespit edildi (kök dizin dışı)"

            if resolved_root == resolved_target:
                return False, "Kök dizinin kendisi silinemez"

            return True, "OK"
        except Exception as exc:
            return False, f"Güvenlik doğrulama hatası: {exc}"

    @staticmethod
    def run_safe_command(binary_name: str, args: List[str], timeout: int = 8) -> Tuple[bool, str]:
        """shell=False ve shutil.which() doğrulaması ile güvenli komut yürütme."""
        bin_path = shutil.which(binary_name)
        if not bin_path:
            return False, f"'{binary_name}' sistemde bulunamadı"
        try:
            proc = subprocess.run(
                [bin_path] + args,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False
            )
            output = (proc.stdout or proc.stderr or "").strip()
            return proc.returncode == 0, output
        except subprocess.TimeoutExpired:
            return False, f"'{binary_name}' zaman aşımına uğradı ({timeout}s)"
        except Exception as exc:
            return False, f"Çalıştırma hatası: {exc}"


# ==============================================================================
# 3. DENETİM GÜNLÜĞÜ (AUDIT LOGGER)
# ==============================================================================
class AuditLogger:
    def __init__(self, log_dir: Optional[Path] = None):
        self.log_dir = log_dir or (Path.home() / ".syscore_audit")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.log_dir, 0o700)
        except OSError:
            pass

        self.log_file = self.log_dir / "syscore_audit.log"
        self.logger = logging.getLogger(f"SysCoreAudit_{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()

        handler = logging.FileHandler(self.log_file, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)

        try:
            os.chmod(self.log_file, 0o600)
        except OSError:
            pass

    def record(self, action: str, status: str, detail: str):
        self.logger.info(f"[{action}] ({status}) -> {detail}")


# ==============================================================================
# 4. ÇEKİRDEK SİSTEM OPTİMİZASYON VE DENETİM MOTORU
# ==============================================================================
class SysCoreEngine:
    def __init__(self, dry_run: bool = True, log_dir: Optional[Path] = None):
        self.dry_run = dry_run
        self.os_name = platform.system()
        self.audit = AuditLogger(log_dir=log_dir)
        self.audit.record("INIT", "SUCCESS", f"OS={self.os_name}, DryRun={self.dry_run}")

    # --- MODÜL 1: SİSTEM SAĞLIĞI VE KAYNAK DİAGNOSTİĞİ ---
    def get_system_health(self) -> Dict:
        uptime_str = self._get_uptime()
        mem_info = self._get_memory_info()
        root_drive = "C:\\" if self.os_name == "Windows" else "/"
        disk = shutil.disk_usage(root_drive)
        disk_pct = (disk.used / disk.total) * 100.0 if disk.total else 0.0

        load_avg = "N/A"
        if hasattr(os, "getloadavg"):
            try:
                l1, l5, l15 = os.getloadavg()
                load_avg = f"{l1:.2f}, {l5:.2f}, {l15:.2f}"
            except OSError:
                pass

        data = {
            "timestamp": datetime.datetime.now().isoformat(),
            "hostname": socket.gethostname(),
            "os": self.os_name,
            "release": platform.release(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "cpu_cores": os.cpu_count() or 1,
            "load_average": load_avg,
            "uptime": uptime_str,
            "disk": {
                "mount": root_drive,
                "total_bytes": disk.total,
                "used_bytes": disk.used,
                "free_bytes": disk.free,
                "percent": round(disk_pct, 2),
            },
            "memory": mem_info,
        }
        self.audit.record("HEALTH_CHECK", "SUCCESS", f"RAM={mem_info['percent']}%, Disk={disk_pct:.1f}%")
        return data

    def _get_uptime(self) -> str:
        try:
            if self.os_name == "Linux" and Path("/proc/uptime").exists():
                seconds = float(Path("/proc/uptime").read_text().split()[0])
                return str(datetime.timedelta(seconds=int(seconds)))
            elif self.os_name == "Windows":
                ms = ctypes.windll.kernel32.GetTickCount64()
                return str(datetime.timedelta(seconds=int(ms // 1000)))
            elif self.os_name == "Darwin":
                ok, out = SecurityGuard.run_safe_command("sysctl", ["-n", "kern.boottime"])
                if ok and "sec =" in out:
                    boot_sec = int(out.split("sec =")[1].split(",")[0].strip())
                    uptime_sec = int(time.time()) - boot_sec
                    return str(datetime.timedelta(seconds=max(0, uptime_sec)))
        except Exception:
            pass
        return "Bilinmiyor"

    def _get_memory_info(self) -> Dict:
        total, available = 0, 0
        try:
            if self.os_name == "Linux" and Path("/proc/meminfo").exists():
                mem_map = {}
                for line in Path("/proc/meminfo").read_text().splitlines():
                    parts = line.split(":")
                    if len(parts) == 2:
                        val = int(parts[1].strip().split()[0]) * 1024
                        mem_map[parts[0].strip()] = val
                total = mem_map.get("MemTotal", 0)
                available = mem_map.get("MemAvailable", mem_map.get("MemFree", 0))
            elif self.os_name == "Windows":
                class MEMORYSTATUSEX(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_ulong),
                        ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                    ]
                stat_mem = MEMORYSTATUSEX()
                stat_mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat_mem))
                total = stat_mem.ullTotalPhys
                available = stat_mem.ullAvailPhys
            elif self.os_name == "Darwin":
                ok_t, out_t = SecurityGuard.run_safe_command("sysctl", ["-n", "hw.memsize"])
                ok_v, out_v = SecurityGuard.run_safe_command("vm_stat", [])
                if ok_t and out_t.isdigit():
                    total = int(out_t)
                if ok_v:
                    free_pages = 0
                    for line in out_v.splitlines():
                        if "Pages free:" in line or "Pages inactive:" in line:
                            num = "".join(ch for ch in line.split(":")[1] if ch.isdigit())
                            if num:
                                free_pages += int(num)
                    available = free_pages * 4096
        except Exception:
            pass

        used = max(0, total - available)
        pct = (used / total) * 100.0 if total else 0.0
        return {
            "total_bytes": total,
            "used_bytes": used,
            "free_bytes": available,
            "percent": round(pct, 2),
        }

    # --- MODÜL 2: GEÇİCİ DOSYA VE ÖNBELLEK TEMİZLİĞİ ---
    def get_default_temp_targets(self) -> List[Path]:
        home = Path.home()
        if self.os_name == "Windows":
            candidates = [
                Path(os.environ.get("TEMP", "")),
                Path(os.environ.get("TMP", "")),
                home / "AppData" / "Local" / "Temp",
            ]
        elif self.os_name == "Darwin":
            candidates = [
                Path("/tmp"),
                home / "Library" / "Caches",
            ]
        else:
            candidates = [
                Path("/tmp"),
                Path("/var/tmp"),
                home / ".cache",
            ]
        unique = []
        seen = set()
        for p in candidates:
            if str(p) and p.exists() and p.is_dir():
                norm = str(p.resolve())
                if norm not in seen:
                    seen.add(norm)
                    unique.append(p)
        return unique

    def clean_temp_directories(
        self,
        targets: Optional[List[Path]] = None,
        min_age_hours: float = 24.0
    ) -> Dict:
        targets = targets if targets is not None else self.get_default_temp_targets()
        now = time.time()
        age_threshold = min_age_hours * 3600.0

        stats = {
            "dry_run": self.dry_run,
            "scanned_dirs": [],
            "files_targeted": 0,
            "dirs_removed": 0,
            "bytes_reclaimed": 0,
            "skipped_recent": 0,
            "skipped_locked_or_unsafe": 0,
        }

        for root in targets:
            if not root.exists() or not root.is_dir():
                continue
            stats["scanned_dirs"].append(str(root))

            for dirpath, dirnames, filenames in os.walk(root, topdown=False):
                current_dir = Path(dirpath)
                for fname in filenames:
                    fpath = current_dir / fname
                    safe, _ = SecurityGuard.is_safe_to_delete(fpath, root)
                    if not safe:
                        stats["skipped_locked_or_unsafe"] += 1
                        continue
                    try:
                        st = fpath.stat()
                        if (now - st.st_mtime) < age_threshold:
                            stats["skipped_recent"] += 1
                            continue
                        fsize = st.st_size
                        if not self.dry_run:
                            fpath.unlink()
                        stats["files_targeted"] += 1
                        stats["bytes_reclaimed"] += fsize
                    except OSError:
                        stats["skipped_locked_or_unsafe"] += 1

                if current_dir != root:
                    safe_d, _ = SecurityGuard.is_safe_to_delete(current_dir, root)
                    if safe_d:
                        try:
                            if not any(current_dir.iterdir()):
                                if not self.dry_run:
                                    current_dir.rmdir()
                                stats["dirs_removed"] += 1
                        except OSError:
                            pass

        self.audit.record(
            "TEMP_CLEAN",
            "DRY_RUN" if self.dry_run else "EXECUTED",
            f"Files={stats['files_targeted']}, Reclaimed={format_bytes(stats['bytes_reclaimed'])}"
        )
        return stats

    # --- MODÜL 3: BÜYÜK DOSYA ANALİZİ ---
    def find_large_files(self, search_root: Optional[Path] = None, min_mb: int = 100, limit: int = 15) -> List[Dict]:
        root = search_root or Path.home()
        min_bytes = min_mb * 1024 * 1024
        results: List[Tuple[int, str]] = []

        for dirpath, dirnames, filenames in os.walk(root):
            # Gizli sistem/git dizinlerini atla
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__", "proc", "sys"}]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                try:
                    if fpath.is_symlink():
                        continue
                    size = fpath.stat().st_size
                    if size >= min_bytes:
                        results.append((size, str(fpath)))
                except OSError:
                    continue

        results.sort(key=lambda x: x[0], reverse=True)
        top_items = [{"path": p, "size_bytes": s, "size_human": format_bytes(s)} for s, p in results[:limit]]
        self.audit.record("LARGE_FILES", "SUCCESS", f"Root={root}, Found={len(top_items)}")
        return top_items

    # --- MODÜL 4: SHA-256 DUBLİKAT DOSYA TARAMASI VE GÜVENLİ TEMİZLİK ---
    @staticmethod
    def compute_sha256(filepath: Path, chunk_size: int = 65536) -> Optional[str]:
        hasher = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return hasher.hexdigest()
        except OSError:
            return None

    def find_duplicates(self, scan_dir: Optional[Path] = None, min_bytes: int = 1024) -> Dict[str, List[Dict]]:
        target_dir = scan_dir or (Path.home() / "Downloads")
        if not target_dir.exists() or not target_dir.is_dir():
            target_dir = Path.home()

        size_groups: Dict[int, List[Path]] = {}
        for dirpath, dirnames, filenames in os.walk(target_dir):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__"}]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                try:
                    if fpath.is_symlink():
                        continue
                    sz = fpath.stat().st_size
                    if sz >= min_bytes:
                        size_groups.setdefault(sz, []).append(fpath)
                except OSError:
                    continue

        duplicates: Dict[str, List[Dict]] = {}
        for sz, paths in size_groups.items():
            if len(paths) < 2:
                continue
            hash_map: Dict[str, List[Dict]] = {}
            for p in paths:
                digest = self.compute_sha256(p)
                if digest:
                    hash_map.setdefault(digest, []).append({
                        "path": str(p),
                        "size_bytes": sz,
                        "size_human": format_bytes(sz),
                        "mtime": p.stat().st_mtime,
                    })
            for digest, items in hash_map.items():
                if len(items) > 1:
                    # En eski dosyayı (orijinal) ilk sıraya koy
                    items.sort(key=lambda x: x["mtime"])
                    duplicates[digest] = items

        self.audit.record("DUPLICATE_SCAN", "SUCCESS", f"Dir={target_dir}, Groups={len(duplicates)}")
        return duplicates

    def remove_duplicate_copies(self, duplicates: Dict[str, List[Dict]], allowed_root: Path) -> Dict:
        """Her dublikat grubunda ilk (en eski) dosyayı korur, fazla kopyaları siler."""
        removed_count = 0
        reclaimed_bytes = 0
        errors = 0

        for digest, items in duplicates.items():
            # items[0] orijinal olarak korunur, items[1:] hedeflenir
            for copy_item in items[1:]:
                fpath = Path(copy_item["path"])
                safe, _ = SecurityGuard.is_safe_to_delete(fpath, allowed_root)
                if not safe:
                    errors += 1
                    continue
                try:
                    if not self.dry_run:
                        fpath.unlink()
                    removed_count += 1
                    reclaimed_bytes += copy_item["size_bytes"]
                except OSError:
                    errors += 1

        self.audit.record(
            "DUPLICATE_CLEAN",
            "DRY_RUN" if self.dry_run else "EXECUTED",
            f"Removed={removed_count}, Reclaimed={format_bytes(reclaimed_bytes)}"
        )
        return {
            "dry_run": self.dry_run,
            "removed_copies": removed_count,
            "bytes_reclaimed": reclaimed_bytes,
            "errors": errors,
        }

    # --- MODÜL 5: GELİŞTİRİCİ PAKET VE KONTEYNER ÖNBELLEK ANALİZİ ---
    def scan_dev_caches(self) -> List[Dict]:
        """pip, npm, cargo, go, maven ve docker önbellek boyutlarını denetler."""
        home = Path.home()
        cache_locations = [
            ("Python pip Cache", home / ".cache" / "pip"),
            ("Python pip (Windows)", home / "AppData" / "Local" / "pip" / "Cache"),
            ("Node.js npm Cache", home / ".npm"),
            ("Node.js npm (Windows)", home / "AppData" / "Local" / "npm-cache"),
            ("Yarn Cache", home / ".cache" / "yarn"),
            ("Rust Cargo Registry", home / ".cargo" / "registry" / "cache"),
            ("Go Module Cache", home / "go" / "pkg" / "mod" / "cache"),
            ("Gradle Cache", home / ".gradle" / "caches"),
        ]

        found_caches = []
        for label, cpath in cache_locations:
            if cpath.exists() and cpath.is_dir():
                total_sz = 0
                file_cnt = 0
                for dp, _, fns in os.walk(cpath):
                    for fn in fns:
                        fp = Path(dp) / fn
                        try:
                            if not fp.is_symlink():
                                total_sz += fp.stat().st_size
                                file_cnt += 1
                        except OSError:
                            pass
                if total_sz > 0:
                    found_caches.append({
                        "name": label,
                        "path": str(cpath),
                        "files": file_cnt,
                        "size_bytes": total_sz,
                        "size_human": format_bytes(total_sz),
                    })

        # Docker sistem kullanım kontrolü
        ok, docker_out = SecurityGuard.run_safe_command("docker", ["system", "df"])
        if ok and docker_out:
            found_caches.append({
                "name": "Docker Engine Storage",
                "path": "docker system df",
                "files": -1,
                "size_bytes": 0,
                "size_human": "Aktif (Detay raporlandı)",
                "raw_info": docker_out,
            })

        self.audit.record("DEV_CACHE_SCAN", "SUCCESS", f"Found={len(found_caches)}")
        return found_caches

    # --- MODÜL 6: AKTİF SÜREÇ (PROCESS) MONİTÖRÜ ---
    def get_top_processes(self, limit: int = 10) -> List[str]:
        if self.os_name in ("Linux", "Darwin"):
            ok, out = SecurityGuard.run_safe_command("ps", ["-eo", "pid,pcpu,pmem,comm", "--sort=-pmem"])
            if not ok:
                ok, out = SecurityGuard.run_safe_command("ps", ["aux"])
            if ok and out:
                return out.splitlines()[: limit + 1]
        elif self.os_name == "Windows":
            ok, out = SecurityGuard.run_safe_command("tasklist", ["/FO", "TABLE"])
            if ok and out:
                return out.splitlines()[: limit + 3]
        return ["Süreç bilgisi alınamadı."]

    # --- MODÜL 7: BAŞLANGIÇ (STARTUP) VE ZAMANLANMIŞ GÖREV DENETİMİ ---
    def get_startup_entries(self) -> List[Dict]:
        entries = []
        home = Path.home()

        if self.os_name == "Linux":
            autostart_dir = home / ".config" / "autostart"
            if autostart_dir.exists():
                for f in autostart_dir.glob("*.desktop"):
                    entries.append({"source": "XDG Autostart", "name": f.name, "path": str(f)})
            ok, cron_out = SecurityGuard.run_safe_command("crontab", ["-l"])
            if ok and cron_out:
                for line in cron_out.splitlines():
                    if line.strip() and not line.strip().startswith("#"):
                        entries.append({"source": "User Crontab", "name": line.strip()[:50], "path": "crontab"})

        elif self.os_name == "Darwin":
            launch_dir = home / "Library" / "LaunchAgents"
            if launch_dir.exists():
                for f in launch_dir.glob("*.plist"):
                    entries.append({"source": "LaunchAgents", "name": f.name, "path": str(f)})

        elif self.os_name == "Windows":
            try:
                import winreg
                reg_paths = [
                    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                ]
                for hive, subkey in reg_paths:
                    try:
                        with winreg.OpenKey(hive, subkey) as key:
                            idx = 0
                            while True:
                                name, val, _ = winreg.EnumValue(key, idx)
                                entries.append({"source": "Windows Registry", "name": name, "path": str(val)})
                                idx += 1
                    except OSError:
                        pass
            except ImportError:
                pass

        self.audit.record("STARTUP_AUDIT", "SUCCESS", f"Entries={len(entries)}")
        return entries

    # --- MODÜL 8: SİSTEM GÜVENLİK VE DOSYA İZİN DENETİMİ (SECURITY AUDIT) ---
    def run_security_audit(self) -> List[Dict]:
        """SSH izinleri, dünya yazılabilir (world-writable) dosyalar ve ortam güvenliğini denetler."""
        findings = []
        home = Path.home()

        # 1. SSH Dizin ve Anahtar İzin Kontrolü (POSIX)
        ssh_dir = home / ".ssh"
        if self.os_name != "Windows" and ssh_dir.exists():
            mode = stat.S_IMODE(ssh_dir.stat().st_mode)
            if mode & 0o077:
                findings.append({
                    "severity": "YÜKSEK",
                    "check": "SSH Dizin İzinleri",
                    "detail": f"{ssh_dir} izinleri çok geniş ({oct(mode)}). 0o700 olmalı."
                })
            else:
                findings.append({
                    "severity": "GÜVENLİ",
                    "check": "SSH Dizin İzinleri",
                    "detail": f"{ssh_dir} izinleri sıkılaştırılmış ({oct(mode)})."
                })

            for key_file in ssh_dir.glob("id_*"):
                if not key_file.name.endswith(".pub") and key_file.is_file():
                    kmode = stat.S_IMODE(key_file.stat().st_mode)
                    if kmode & 0o077:
                        findings.append({
                            "severity": "KRİTİK",
                            "check": "Özel SSH Anahtarı İzni",
                            "detail": f"{key_file.name} başkaları tarafından okunabilir ({oct(kmode)}). 0o600 olmalı."
                        })

        # 2. Ortam Değişkenlerinde Açık Gizli Anahtar Taraması
        sensitive_keywords = ("SECRET", "PASSWORD", "TOKEN", "API_KEY", "PRIVATE_KEY")
        exposed_vars = [k for k in os.environ if any(s in k.upper() for s in sensitive_keywords)]
        if exposed_vars:
            findings.append({
                "severity": "UYARI",
                "check": "Ortam Değişkeni Hijyeni",
                "detail": f"{len(exposed_vars)} adet hassas anahtar isimli env değişkeni aktif: {', '.join(exposed_vars[:5])}"
            })
        else:
            findings.append({
                "severity": "GÜVENLİ",
                "check": "Ortam Değişkeni Hijyeni",
                "detail": "Açıkta hassas kimlik bilgisi anahtarı tespit edilmedi."
            })

        # 3. Root / Administrator Yetki Kontrolü
        is_admin = False
        if self.os_name == "Windows":
            try:
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                pass
        else:
            is_admin = (os.geteuid() == 0)

        findings.append({
            "severity": "BİLGİ",
            "check": "Çalışma Yetki Seviyesi",
            "detail": "Yönetici (Root/Admin) yetkisiyle çalışıyor." if is_admin else "Standart kullanıcı yetkisi (Least Privilege)."
        })

        self.audit.record("SECURITY_AUDIT", "SUCCESS", f"Findings={len(findings)}")
        return findings

    # --- MODÜL 9: AĞ DNS ÖNBELLEK TEMİZLİĞİ ---
    def flush_dns_cache(self) -> Tuple[bool, str]:
        if self.dry_run:
            msg = "[Dry-Run] DNS önbellek temizliği simüle edildi."
            self.audit.record("DNS_FLUSH", "DRY_RUN", msg)
            return True, msg

        if self.os_name == "Windows":
            ok, out = SecurityGuard.run_safe_command("ipconfig", ["/flushdns"])
        elif self.os_name == "Darwin":
            ok, out = SecurityGuard.run_safe_command("dscacheutil", ["-flushcache"])
        else:
            ok, out = SecurityGuard.run_safe_command("resolvectl", ["flush-caches"])
            if not ok:
                ok, out = SecurityGuard.run_safe_command("systemd-resolve", ["--flush-caches"])

        self.audit.record("DNS_FLUSH", "SUCCESS" if ok else "INFO", out[:120])
        return ok, out

    # --- MODÜL 10: TAM SİSTEM JSON RAPOR İHRACI ---
    def export_full_report(self) -> Path:
        report = {
            "syscore_version": "4.0",
            "health": self.get_system_health(),
            "dev_caches": self.scan_dev_caches(),
            "startup_entries": self.get_startup_entries(),
            "security_audit": self.run_security_audit(),
        }
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = self.audit.log_dir / f"syscore_report_{ts}.json"
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        self.audit.record("EXPORT_JSON", "SUCCESS", str(out_path))
        return out_path


# ==============================================================================
# 5. OTOMATİK BİRİM VE GÜVENLİK TEST PAKETİ (--self-test)
# ==============================================================================
class SysCoreTestSuite(unittest.TestCase):
    def setUp(self):
        self.test_root = Path(tempfile.mkdtemp(prefix="syscore_test_"))
        self.log_dir = self.test_root / "logs"
        self.engine = SysCoreEngine(dry_run=True, log_dir=self.log_dir)

    def tearDown(self):
        shutil.rmtree(self.test_root, ignore_errors=True)

    def test_01_security_critical_path_block(self):
        self.assertTrue(SecurityGuard.is_critical_path(Path("/")))
        self.assertTrue(SecurityGuard.is_critical_path(Path("/etc")))
        self.assertTrue(SecurityGuard.is_critical_path(Path("C:\\Windows\\System32")))
        self.assertFalse(SecurityGuard.is_critical_path(self.test_root / "safe_file.txt"))

    def test_02_security_path_traversal_block(self):
        outside_file = self.test_root.parent / "outside.txt"
        safe, reason = SecurityGuard.is_safe_to_delete(outside_file, self.test_root)
        self.assertFalse(safe)
        self.assertIn("Path Traversal", reason)

    def test_03_security_symlink_block(self):
        if os.name == "nt":
            self.skipTest("Windows symlink yetkisi gerektirebilir")
        real_file = self.test_root / "real.txt"
        real_file.write_text("data", encoding="utf-8")
        link_file = self.test_root / "link.txt"
        link_file.symlink_to(real_file)

        safe, reason = SecurityGuard.is_safe_to_delete(link_file, self.test_root)
        self.assertFalse(safe)
        self.assertIn("Sembolik bağlantı", reason)

    def test_04_temp_clean_dry_run_and_live(self):
        temp_sub = self.test_root / "tmp_test"
        temp_sub.mkdir()
        old_file = temp_sub / "old_cache.tmp"
        new_file = temp_sub / "fresh_cache.tmp"
        old_file.write_bytes(b"A" * 4096)
        new_file.write_bytes(b"B" * 2048)

        # old_file mtime değerini 48 saat geriye al
        past_time = time.time() - (48 * 3600)
        os.utime(old_file, (past_time, past_time))

        # 1. Dry-run testi: hiçbir dosya silinmemeli
        self.engine.dry_run = True
        res_dry = self.engine.clean_temp_directories(targets=[temp_sub], min_age_hours=24.0)
        self.assertEqual(res_dry["files_targeted"], 1)
        self.assertEqual(res_dry["bytes_reclaimed"], 4096)
        self.assertTrue(old_file.exists())
        self.assertTrue(new_file.exists())

        # 2. Canlı mod testi: sadece eski dosya silinmeli, yeni dosya korunmalı
        self.engine.dry_run = False
        res_live = self.engine.clean_temp_directories(targets=[temp_sub], min_age_hours=24.0)
        self.assertEqual(res_live["files_targeted"], 1)
        self.assertFalse(old_file.exists())
        self.assertTrue(new_file.exists())

    def test_05_sha256_duplicate_detection_and_cleanup(self):
        dup_dir = self.test_root / "dups"
        dup_dir.mkdir()
        f1 = dup_dir / "doc_original.txt"
        f2 = dup_dir / "doc_copy1.txt"
        f3 = dup_dir / "doc_copy2.txt"
        f4 = dup_dir / "unique.txt"

        payload = b"SysCore identical content block " * 100
        f1.write_bytes(payload)
        f2.write_bytes(payload)
        f3.write_bytes(payload)
        f4.write_bytes(b"Different content " * 100)

        # f1 en eski olsun
        t0 = time.time() - 500
        os.utime(f1, (t0, t0))

        dups = self.engine.find_duplicates(scan_dir=dup_dir, min_bytes=100)
        self.assertEqual(len(dups), 1)
        digest = next(iter(dups))
        self.assertEqual(len(dups[digest]), 3)

        self.engine.dry_run = False
        clean_res = self.engine.remove_duplicate_copies(dups, allowed_root=dup_dir)
        self.assertEqual(clean_res["removed_copies"], 2)
        self.assertTrue(f1.exists())
        self.assertFalse(f2.exists())
        self.assertFalse(f3.exists())
        self.assertTrue(f4.exists())

    def test_06_health_and_json_export(self):
        health = self.engine.get_system_health()
        self.assertIn("cpu_cores", health)
        self.assertGreaterEqual(health["cpu_cores"], 1)

        report_path = self.engine.export_full_report()
        self.assertTrue(report_path.exists())
        parsed = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(parsed["syscore_version"], "4.0")


def run_self_tests() -> bool:
    print(f"\n{Theme.CYAN}{Theme.BOLD}[SysCore Self-Test] Güvenlik ve Fonksiyon Testleri Başlatılıyor...{Theme.RESET}\n")
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(SysCoreTestSuite)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return result.wasSuccessful()


# ==============================================================================
# 6. İNTERAKTİF TUI MENÜ ARAYÜZÜ
# ==============================================================================
def interactive_cli():
    engine = SysCoreEngine(dry_run=True)

    while True:
        mode_badge = (
            f"{Theme.GREEN}● GÜVENLİ DRY-RUN (Simülasyon){Theme.RESET}"
            if engine.dry_run
            else f"{Theme.RED}{Theme.BOLD}▲ CANLI İCRA MODU (Aktif Silme){Theme.RESET}"
        )

        menu_lines = [
            f"Durum : {mode_badge}",
            f"{Theme.DIM}{'─' * 68}{Theme.RESET}",
            f"{Theme.CYAN}[1]{Theme.RESET} Sistem Sağlığı ve Kaynak Diagnostiği      {Theme.DIM}[CPU / RAM / Disk]{Theme.RESET}",
            f"{Theme.CYAN}[2]{Theme.RESET} Geçici Dosya ve Önbellek Temizliği         {Theme.DIM}[Temp / Cache >24s]{Theme.RESET}",
            f"{Theme.CYAN}[3]{Theme.RESET} Büyük Dosyaların Tespiti (>100 MB)         {Theme.DIM}[Disk Analizi]{Theme.RESET}",
            f"{Theme.CYAN}[4]{Theme.RESET} Dublikat Dosya Taraması & Temizliği        {Theme.DIM}[SHA-256 Hash]{Theme.RESET}",
            f"{Theme.CYAN}[5]{Theme.RESET} Geliştirici & Konteyner Önbellekleri       {Theme.DIM}[pip/npm/docker]{Theme.RESET}",
            f"{Theme.CYAN}[6]{Theme.RESET} Aktif Süreçlerin (Process) İzlenmesi       {Theme.DIM}[Top CPU / RAM]{Theme.RESET}",
            f"{Theme.CYAN}[7]{Theme.RESET} Başlangıç (Startup) & Cron Denetimi        {Theme.DIM}[Autostart]{Theme.RESET}",
            f"{Theme.CYAN}[8]{Theme.RESET} Sistem Güvenlik ve İzin Denetimi (Audit)   {Theme.DIM}[SSH / Env / Root]{Theme.RESET}",
            f"{Theme.CYAN}[9]{Theme.RESET} Ağ DNS Önbelleğinin Sıfırlanması           {Theme.DIM}[DNS Flush]{Theme.RESET}",
            f"{Theme.CYAN}[10]{Theme.RESET} Tam Sistem Raporunu JSON Olarak Dışa Aktar {Theme.DIM}[JSON Export]{Theme.RESET}",
            f"{Theme.YELLOW}[11]{Theme.RESET} Güvenlik Modunu Değiştir (Dry-Run / Canlı) {Theme.DIM}[Mod Geçişi]{Theme.RESET}",
            f"{Theme.YELLOW}[12]{Theme.RESET} Yerleşik Otomatik Test Paketini Çalıştır   {Theme.DIM}[Unit & Security]{Theme.RESET}",
            f"{Theme.RED}[0]{Theme.RESET} Çıkış",
        ]
        print_box("SYSCORE CLI v4.0 — SİSTEM OPTİMİZASYON VE GÜVENLİK AUDİT ARACI", menu_lines)

        choice = input(f"\n{Theme.BOLD}Seçiminizi girin (0-12): {Theme.RESET}").strip()

        if choice == "0":
            print(f"\n{Theme.CYAN}SysCore kapatıldı. Denetim günlüğü: {engine.audit.log_file}{Theme.RESET}")
            break

        elif choice == "1":
            h = engine.get_system_health()
            m = h["memory"]
            d = h["disk"]
            lines = [
                f"Sunucu / Host     : {Theme.BOLD}{h['hostname']}{Theme.RESET} ({h['os']} {h['release']} - {h['architecture']})",
                f"İşlemci (CPU)     : {h['cpu_cores']} Çekirdek | Yük Ortalaması: {h['load_average']}",
                f"Kesintisiz Süre   : {h['uptime']} | Python {h['python_version']}",
                "",
                f"Disk ({d['mount']})        : {progress_bar(d['percent'])} ({format_bytes(d['used_bytes'])} / {format_bytes(d['total_bytes'])})",
                f"Bellek (RAM)      : {progress_bar(m['percent'])} ({format_bytes(m['used_bytes'])} / {format_bytes(m['total_bytes'])})",
            ]
            print_box("SİSTEM SAĞLIĞI VE KAYNAK RAPORU", lines, Theme.GREEN)

        elif choice == "2":
            if not engine.dry_run:
                confirm = input(f"{Theme.RED}DİKKAT: Canlı mod aktif! Eski geçici dosyalar kalıcı silinecek. Onaylıyor musunuz? (e/h): {Theme.RESET}").strip().lower()
                if confirm != "e":
                    print("İşlem iptal edildi.")
                    continue
            res = engine.clean_temp_directories()
            lines = [
                f"Çalışma Modu      : {'Simülasyon (Dry-Run)' if res['dry_run'] else 'CANLI İCRA'}",
                f"Taranan Dizinler  : {', '.join(res['scanned_dirs'])}",
                f"Hedeflenen Dosya  : {res['files_targeted']} adet",
                f"Boş Klasör        : {res['dirs_removed']} adet",
                f"Kazanılan Alan    : {Theme.GREEN}{Theme.BOLD}{format_bytes(res['bytes_reclaimed'])}{Theme.RESET}",
                f"Korunan (<24s)    : {res['skipped_recent']} dosya | Kilitli/Engelli: {res['skipped_locked_or_unsafe']}",
            ]
            print_box("GEÇİCİ DOSYA VE ÖNBELLEK TEMİZLİK SONUCU", lines, Theme.CYAN)

        elif choice == "3":
            print(f"\n{Theme.DIM}'{Path.home()}' dizininde 100 MB üzeri dosyalar taranıyor...{Theme.RESET}")
            items = engine.find_large_files()
            if not items:
                print_box("BÜYÜK DOSYA ANALİZİ", ["100 MB üzerinde dosya bulunamadı."], Theme.GREEN)
            else:
                lines = [f"{Theme.YELLOW}{it['size_human']:>10}{Theme.RESET} │ {it['path']}" for it in items]
                print_box(f"TESPİT EDİLEN EN BÜYÜK {len(items)} DOSYA", lines, Theme.YELLOW)

        elif choice == "4":
            scan_target = Path.home() / "Downloads"
            if not scan_target.exists():
                scan_target = Path.home()
            print(f"\n{Theme.DIM}'{scan_target}' dizininde SHA-256 dublikat taraması yapılıyor...{Theme.RESET}")
            dups = engine.find_duplicates(scan_dir=scan_target)
            if not dups:
                print_box("DUBLİKAT DOSYA ANALİZİ", ["Aynı içeriğe sahip dublikat dosya bulunamadı."], Theme.GREEN)
            else:
                lines = []
                total_wasted = 0
                for idx, (digest, group) in enumerate(list(dups.items())[:10], 1):
                    wasted = group[0]["size_bytes"] * (len(group) - 1)
                    total_wasted += wasted
                    lines.append(f"{Theme.MAGENTA}Grup #{idx}{Theme.RESET} [{digest[:12]}...] — {len(group)} kopya (Tasarruf: {format_bytes(wasted)})")
                    for g_idx, item in enumerate(group):
                        tag = f"{Theme.GREEN}[ORİJİNAL]{Theme.RESET}" if g_idx == 0 else f"{Theme.RED}[KOPYA]{Theme.RESET}"
                        lines.append(f"   {tag} {item['path']}")
                lines.append(f"\nToplam Potansiyel Kazanç: {Theme.BOLD}{format_bytes(total_wasted)}{Theme.RESET}")
                print_box("SHA-256 DUBLİKAT DOSYA RAPORU", lines, Theme.MAGENTA)

                ans = input("Fazla kopyaları temizlemek ister misiniz? (e/h): ").strip().lower()
                if ans == "e":
                    c_res = engine.remove_duplicate_copies(dups, allowed_root=scan_target)
                    print(f"Sonuç ({'Dry-Run' if c_res['dry_run'] else 'Canlı'}): {c_res['removed_copies']} kopya işlendi, {format_bytes(c_res['bytes_reclaimed'])} alan hesaplandı.")

        elif choice == "5":
            caches = engine.scan_dev_caches()
            if not caches:
                print_box("GELİŞTİRİCİ ÖNBELLEK ANALİZİ", ["Aktif paket yöneticisi önbelleği tespit edilmedi."], Theme.GREEN)
            else:
                lines = [f"{Theme.CYAN}{c['name']:<26}{Theme.RESET} │ {c['size_human']:>12} │ {c['path']}" for c in caches]
                print_box("GELİŞTİRİCİ & KONTEYNER ÖNBELLEKLERİ", lines, Theme.CYAN)

        elif choice == "6":
            procs = engine.get_top_processes(limit=12)
            print_box("AKTİF SÜREÇLER (TOP CPU / RAM)", procs, Theme.BLUE)

        elif choice == "7":
            entries = engine.get_startup_entries()
            if not entries:
                print_box("BAŞLANGIÇ (STARTUP) DENETİMİ", ["Kullanıcı düzeyinde başlangıç kaydı bulunamadı."], Theme.GREEN)
            else:
                lines = [f"[{e['source']}] {Theme.BOLD}{e['name']}{Theme.RESET} -> {e['path']}" for e in entries]
                print_box("BAŞLANGIÇ (STARTUP) VE CRON KAYITLARI", lines, Theme.YELLOW)

        elif choice == "8":
            findings = engine.run_security_audit()
            lines = []
            for f in findings:
                sev = f["severity"]
                col = Theme.RED if sev in ("KRİTİK", "YÜKSEK") else (Theme.YELLOW if sev == "UYARI" else Theme.GREEN)
                lines.append(f"{col}[{sev:<7}]{Theme.RESET} {Theme.BOLD}{f['check']}{Theme.RESET}: {f['detail']}")
            print_box("SİSTEM GÜVENLİK VE İZİN DENETİMİ (SECURITY AUDIT)", lines, Theme.RED)

        elif choice == "9":
            ok, out = engine.flush_dns_cache()
            print_box("AĞ DNS ÖNBELLEK İŞLEMİ", [out or "İşlem tamamlandı."], Theme.CYAN if ok else Theme.YELLOW)

        elif choice == "10":
            report_file = engine.export_full_report()
            print_box("JSON RAPOR DIŞA AKTARILDI", [f"Dosya Konumu: {Theme.GREEN}{report_file}{Theme.RESET}"], Theme.GREEN)

        elif choice == "11":
            engine.dry_run = not engine.dry_run
            print(f"\n{Theme.YELLOW}[Mod Güncellendi] Yeni Dry-Run Durumu: {engine.dry_run}{Theme.RESET}")

        elif choice == "12":
            run_self_tests()

        else:
            print(f"{Theme.RED}Geçersiz seçim. Lütfen 0 ile 12 arasında bir değer girin.{Theme.RESET}")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        success = run_self_tests()
        sys.exit(0 if success else 1)
    try:
        interactive_cli()
    except KeyboardInterrupt:
        print("\nKullanıcı tarafından sonlandırıldı.")
        sys.exit(0)
