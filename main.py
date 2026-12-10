"""
Təhlükəsiz və Modern Sistem Optimallaşdırma Utiliti (v3.0 - Modern TUI & Security Hardened)
==========================================================================================
Cross-Platform (Windows, macOS, Linux) sistem baxımı, diaqnostika və optimallaşdırma aləti.

Yeni Dizayn və Funksiyalar:
1. Modern Terminal UI (TUI): Unicode çərçivələr, rəngli status nişanları və vizual resurs çubuqları (Progress Bars).
2. Detallı Sistem Diaqnostikası (CPU, RAM, Disk istifadəsi və Sistem İşləmə Müddəti / Uptime).
3. Təhlükəsiz Müvəqqəti Fayl və Keş Təmizləyicisi (Symlink və Path Traversal qorumalı).
4. Dublikat Fayl Axtarışı (SHA-256 Hash müqayisəsi ilə yer boşaltma).
5. Böyük Faylların Analizi (>100 MB).
6. Aktiv Proseslərin Monitorinqi (Ən çox RAM/CPU istifadə edən proseslər).
7. Avtomatik Başlanğıc (Startup) Proqramlarının Siyahılanması.
8. Şəbəkə DNS Keşinin Təmizlənməsi.
9. Hesabatların JSON formatında ixracı və Audit Loglama.
"""

import os
import sys
import json
import time
import shutil
import hashlib
import logging
import platform
import tempfile
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict


class Theme:
    """Terminal interfeysi üçün rənglər və Unicode dizayn elementləri."""
    # Windows terminallarında ANSI rənglərini aktivləşdir
    if platform.system() == "Windows":
        os.system("")

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    CYAN = "\033[38;5;51m"
    BLUE = "\033[38;5;39m"
    GREEN = "\033[38;5;46m"
    YELLOW = "\033[38;5;226m"
    RED = "\033[38;5;196m"
    MAGENTA = "\033[38;5;213m"
    WHITE = "\033[38;5;255m"
    GRAY = "\033[38;5;244m"

    @classmethod
    def render_bar(cls, percent: float, width: int = 24) -> str:
        """Faiz göstəricisinə uyğun rəngli vizual çubuq (progress bar) yaradır."""
        percent = max(0.0, min(100.0, percent))
        filled = int((percent / 100.0) * width)
        empty = width - filled

        if percent < 60:
            color = cls.GREEN
        elif percent < 85:
            color = cls.YELLOW
        else:
            color = cls.RED

        bar = f"{color}{'█' * filled}{cls.GRAY}{'░' * empty}{cls.RESET}"
        return f"[{bar}] {color}{percent:5.1f}%{cls.RESET}"

    @classmethod
    def box_header(cls, title: str, width: int = 64):
        """Modern Unicode başlıq qutusu çap edir."""
        print(f"\n{cls.CYAN}╭{'─' * (width - 2)}╮{cls.RESET}")
        padded = f" {title} ".center(width - 2)
        print(f"{cls.CYAN}│{cls.BOLD}{cls.WHITE}{padded}{cls.RESET}{cls.CYAN}│{cls.RESET}")
        print(f"{cls.CYAN}╰{'─' * (width - 2)}╯{cls.RESET}")

    @classmethod
    def section_divider(cls, label: str = "", width: int = 64):
        """Bölmə ayırıcı xətt çap edir."""
        if label:
            side = (width - len(label) - 4) // 2
            rem = width - len(label) - 4 - side
            print(f"{cls.GRAY}{'─' * side} {cls.CYAN}{label}{cls.GRAY} {'─' * rem}{cls.RESET}")
        else:
            print(f"{cls.GRAY}{'─' * width}{cls.RESET}")


class SecurityAuditGuard:
    """Fayl və sistem əməliyyatları üçün təhlükəsizlik yoxlamalarını icra edən sinif."""

    PROTECTED_PATHS = {
        "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc",
        "/root", "/run", "/sbin", "/sys", "/usr", "/var",
        "C:\\", "C:\\Windows\\System32", "C:\\Windows\\SysWOW64",
        "C:\\Program Files", "C:\\Program Files (x86)",
        "/System", "/Library", "/Applications", "/Users"
    }

    @classmethod
    def is_safe_target(cls, target_path: Path, allowed_root: Path) -> bool:
        """Path Traversal və kritik sistem qovluqlarının silinməsinin qarşısını alır."""
        try:
            if target_path.is_symlink():
                return False

            resolved_target = target_path.resolve(strict=False)
            resolved_root = allowed_root.resolve(strict=False)

            if os.path.commonpath([str(resolved_target), str(resolved_root)]) != str(resolved_root):
                return False

            if resolved_target == resolved_root:
                return False

            target_str = str(resolved_target)
            for protected in cls.PROTECTED_PATHS:
                if target_str.lower() == protected.lower():
                    return False

            return True
        except Exception:
            return False

    @staticmethod
    def get_safe_executable(cmd_name: str):
        """Sistem PATH-indən icra edilə bilən faylın tam və etibarlı yolunu tapır."""
        return shutil.which(cmd_name)


class SystemOptimizer:
    def __init__(self, dry_run: bool = True):
        self.os_type = platform.system()
        self.dry_run = dry_run
        self.freed_space_bytes = 0
        self.deleted_files_count = 0
        self.deleted_dirs_count = 0
        self.errors_count = 0
        self._setup_secure_logging()

    def _setup_secure_logging(self):
        """Təhlükəsiz audit log faylı yaradır (yalnız cari istifadəçi oxuya bilər)."""
        log_dir = Path.home() / ".system_optimizer_logs"
        log_dir.mkdir(mode=0o700, exist_ok=True)
        log_file = log_dir / f"audit_{datetime.now().strftime('%Y%m%d')}.log"

        logging.basicConfig(
            filename=str(log_file),
            level=logging.INFO,
            format="%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        if self.os_type != "Windows" and log_file.exists():
            os.chmod(log_file, 0o600)
        logging.info(f"Sistem Optimallaşdırıcı işə salındı. OS: {self.os_type}, Dry-Run: {self.dry_run}")

    @staticmethod
    def format_bytes(size: float) -> str:
        """Bayt ölçüsünü oxunaqlı formata (KB, MB, GB) çevirir."""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0:
                return f"{size:.2f} {unit}"
            size /= 1024.0
        return f"{size:.2f} PB"

    def get_system_health(self) -> dict:
        """Sistem sağlamlığı və resurs istifadəsini vizual çubuqlarla göstərir."""
        Theme.box_header(f"SİSTEM DİAQNOSTİKASI • {self.os_type.upper()}")

        report = {
            "timestamp": datetime.now().isoformat(),
            "os": f"{self.os_type} {platform.release()} ({platform.machine()})",
            "cpu_cores": os.cpu_count(),
            "uptime": self._get_uptime(),
            "disk": {},
            "memory": {}
        }

        print(f"  {Theme.GRAY}Əməliyyat Sistemi :{Theme.RESET} {Theme.WHITE}{report['os']}{Theme.RESET}")
        print(f"  {Theme.GRAY}Prosessor (CPU)   :{Theme.RESET} {Theme.WHITE}{platform.processor() or 'Naməlum'} ({report['cpu_cores']} nüvə){Theme.RESET}")
        print(f"  {Theme.GRAY}İşləmə Müddəti    :{Theme.RESET} {Theme.CYAN}{report['uptime']}{Theme.RESET}\n")

        # Disk İstifadəsi
        Theme.section_divider("DİSK YADDAŞI")
        root_path = "C:\\" if self.os_type == "Windows" else "/"
        try:
            total, used, free = shutil.disk_usage(root_path)
            percent_used = (used / total) * 100
            report["disk"] = {
                "total": self.format_bytes(total),
                "used": self.format_bytes(used),
                "free": self.format_bytes(free),
                "percent": round(percent_used, 1)
            }
            print(f"  {Theme.GRAY}Bölmə ({root_path})       :{Theme.RESET} {Theme.render_bar(percent_used)}")
            print(f"  {Theme.GRAY}Həcm Məlumatı     :{Theme.RESET} {Theme.WHITE}{report['disk']['used']}{Theme.RESET} istifadə / {Theme.GREEN}{report['disk']['free']}{Theme.RESET} boş (Cəmi: {report['disk']['total']})\n")
        except Exception as e:
            print(f"  {Theme.RED}[!] Disk məlumatı oxunarkən xəta: {e}{Theme.RESET}\n")

        # Yaddaş (RAM) Məlumatı
        Theme.section_divider("OPERATİV YADDAŞ (RAM)")
        report["memory"] = self._get_memory_info()
        Theme.section_divider()
        print()
        return report

    def _get_uptime(self) -> str:
        """Sistemin nə qədər müddətdir açıq olduğunu hesablayır."""
        try:
            if self.os_type == "Linux":
                with open('/proc/uptime', 'r') as f:
                    uptime_seconds = float(f.readline().split()[0])
                return str(timedelta(seconds=int(uptime_seconds)))
            elif self.os_type == "Windows":
                import ctypes
                lib = ctypes.windll.kernel32
                t = lib.GetTickCount64()
                return str(timedelta(milliseconds=t)).split('.')[0]
            elif self.os_type == "Darwin":
                sysctl_path = SecurityAuditGuard.get_safe_executable("sysctl")
                if sysctl_path:
                    out = subprocess.check_output([sysctl_path, "-n", "kern.boottime"], shell=False).decode()
                    boot_sec = int(out.split("sec = ")[1].split(",")[0])
                    uptime_seconds = int(time.time() - boot_sec)
                    return str(timedelta(seconds=uptime_seconds))
        except Exception:
            pass
        return "Hesablana bilmədi"

    def _get_memory_info(self) -> dict:
        """RAM istifadəsini təhlükəsiz şəkildə əldə edir və vizual çubuqla göstərir."""
        mem_data = {}
        try:
            if self.os_type == "Linux":
                with open('/proc/meminfo', 'r') as f:
                    lines = f.readlines()
                info = {line.split()[0].rstrip(':'): int(line.split()[1]) * 1024 for line in lines[:5]}
                total = info.get('MemTotal', 0)
                available = info.get('MemAvailable', 0)
                used = total - available
                percent = (used / total) * 100 if total > 0 else 0
                mem_data = {"total": self.format_bytes(total), "used": self.format_bytes(used), "free": self.format_bytes(available)}
                print(f"  {Theme.GRAY}RAM İstifadəsi    :{Theme.RESET} {Theme.render_bar(percent)}")
                print(f"  {Theme.GRAY}Yaddaş Pay bölgüsü:{Theme.RESET} {Theme.WHITE}{mem_data['used']}{Theme.RESET} aktiv / {Theme.GREEN}{mem_data['free']}{Theme.RESET} boş (Cəmi: {mem_data['total']})")

            elif self.os_type == "Windows":
                import ctypes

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
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                    ]

                stat = MEMORYSTATUSEX()
                stat.dwLength = ctypes.sizeof(stat)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
                total = stat.ullTotalPhys
                free = stat.ullAvailPhys
                used = total - free
                mem_data = {"total": self.format_bytes(total), "used": self.format_bytes(used), "free": self.format_bytes(free)}
                print(f"  {Theme.GRAY}RAM İstifadəsi    :{Theme.RESET} {Theme.render_bar(float(stat.dwMemoryLoad))}")
                print(f"  {Theme.GRAY}Yaddaş Pay bölgüsü:{Theme.RESET} {Theme.WHITE}{mem_data['used']}{Theme.RESET} aktiv / {Theme.GREEN}{mem_data['free']}{Theme.RESET} boş (Cəmi: {mem_data['total']})")

            elif self.os_type == "Darwin":
                sysctl_path = SecurityAuditGuard.get_safe_executable("sysctl")
                if sysctl_path:
                    total = int(subprocess.check_output([sysctl_path, "-n", "hw.memsize"], shell=False).decode().strip())
                    mem_data = {"total": self.format_bytes(total)}
                    print(f"  {Theme.GRAY}Ümumi RAM         :{Theme.RESET} {Theme.WHITE}{mem_data['total']}{Theme.RESET}")
        except Exception as e:
            print(f"  {Theme.RED}[!] RAM məlumatı alına bilmədi: {e}{Theme.RESET}")
        return mem_data

    def get_target_temp_directories(self) -> list:
        """Təmizlənməsi təhlükəsiz olan müvəqqəti qovluqları müəyyən edir."""
        targets = [Path(tempfile.gettempdir())]
        home = Path.home()

        if self.os_type == "Windows":
            sys_root = Path(os.environ.get('SystemRoot', 'C:\\Windows'))
            targets.extend([
                sys_root / 'Temp',
                home / 'AppData' / 'Local' / 'Temp',
            ])
        elif self.os_type == "Darwin":
            targets.extend([
                home / 'Library' / 'Caches',
                home / 'Library' / 'Logs'
            ])
        elif self.os_type == "Linux":
            targets.extend([
                home / '.cache',
                Path('/var/tmp')
            ])

        unique_targets = []
        seen = set()
        for path in targets:
            try:
                if path.is_symlink():
                    continue
                resolved = path.resolve()
                if resolved.exists() and resolved.is_dir() and resolved not in seen:
                    if str(resolved) not in SecurityAuditGuard.PROTECTED_PATHS:
                        seen.add(resolved)
                        unique_targets.append(resolved)
            except Exception:
                continue
        return unique_targets

    def clean_temp_files(self, min_age_days: int = 1):
        """Təhlükəsizlik yoxlamalarından keçən köhnə müvəqqəti faylları təmizləyir."""
        mode_tag = f"{Theme.YELLOW}SİMULYASİYA (DRY-RUN){Theme.RESET}" if self.dry_run else f"{Theme.RED}CANLI İCRA{Theme.RESET}"
        Theme.box_header("MÜVƏQQƏTİ FAYL VƏ KEŞ TƏMİZLİYİ")
        print(f"  {Theme.GRAY}Rejim :{Theme.RESET} {mode_tag}")
        print(f"  {Theme.GRAY}Qayda :{Theme.RESET} Son {min_age_days} gün ərzində dəyişdirilən aktiv fayllar qorunur.\n")

        self.freed_space_bytes = 0
        self.deleted_files_count = 0
        self.deleted_dirs_count = 0
        self.errors_count = 0

        cutoff_time = time.time() - (min_age_days * 86400)
        target_dirs = self.get_target_temp_directories()

        for root_folder in target_dirs:
            print(f"  {Theme.CYAN}⟳{Theme.RESET} Taranır: {Theme.WHITE}{root_folder}{Theme.RESET}")
            self._clean_directory_recursive(root_folder, root_folder, cutoff_time)

        logging.info(
            f"Temp Cleanup (Dry-Run={self.dry_run}): {self.deleted_files_count} fayl, "
            f"{self.format_bytes(self.freed_space_bytes)} yer."
        )

        print()
        Theme.section_divider("TƏMİZLİK NƏTİCƏSİ")
        print(f"  {Theme.GRAY}Hədəflənən Fayllar :{Theme.RESET} {Theme.WHITE}{self.deleted_files_count} ədəd{Theme.RESET}")
        print(f"  {Theme.GRAY}Boş Qovluqlar      :{Theme.RESET} {Theme.WHITE}{self.deleted_dirs_count} ədəd{Theme.RESET}")
        print(f"  {Theme.GRAY}Qazanılan Yaddaş   :{Theme.RESET} {Theme.GREEN}{Theme.BOLD}{self.format_bytes(self.freed_space_bytes)}{Theme.RESET}")
        print(f"  {Theme.GRAY}Kilidli/İcazəsiz   :{Theme.RESET} {Theme.YELLOW}{self.errors_count} element{Theme.RESET}")
        Theme.section_divider()
        print()

    def _clean_directory_recursive(self, current_path: Path, allowed_root: Path, cutoff_time: float):
        """Rekursiv və təhlükəsiz qovluq təmizliyi."""
        try:
            for item in current_path.iterdir():
                if not SecurityAuditGuard.is_safe_target(item, allowed_root):
                    self.errors_count += 1
                    continue

                try:
                    if item.is_file():
                        stat = item.stat()
                        if stat.st_mtime < cutoff_time:
                            size = stat.st_size
                            if not self.dry_run:
                                item.unlink()
                            self.freed_space_bytes += size
                            self.deleted_files_count += 1

                    elif item.is_dir():
                        self._clean_directory_recursive(item, allowed_root, cutoff_time)
                        if not self.dry_run and not any(item.iterdir()):
                            item.rmdir()
                            self.deleted_dirs_count += 1
                except (PermissionError, OSError):
                    self.errors_count += 1
        except (PermissionError, OSError):
            self.errors_count += 1

    def find_duplicate_files(self, search_path: Path = None, min_size_kb: int = 512):
        """SHA-256 alqoritmi ilə eyni məzmunlu dublikat faylları aşkarlayır."""
        target = search_path or (Path.home() / "Downloads")
        Theme.box_header("DUBLİKAT FAYL ANALİZİ (SHA-256)")

        if not target.exists() or not target.is_dir():
            print(f"  {Theme.YELLOW}[!] Hədəf qovluq mövcud deyil: {target}{Theme.RESET}\n")
            return

        print(f"  {Theme.CYAN}⟳{Theme.RESET} Axtarış yeri: {Theme.WHITE}{target}{Theme.RESET} (Min: {min_size_kb} KB)\n")
        size_map = defaultdict(list)
        min_bytes = min_size_kb * 1024

        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if not d.startswith('.')]
            for fname in files:
                fpath = Path(root) / fname
                try:
                    if not fpath.is_symlink():
                        fsize = fpath.stat().st_size
                        if fsize >= min_bytes:
                            size_map[fsize].append(fpath)
                except (PermissionError, OSError):
                    continue

        duplicates = []
        wasted_space = 0

        for fsize, paths in size_map.items():
            if len(paths) < 2:
                continue
            hash_map = defaultdict(list)
            for p in paths:
                file_hash = self._compute_sha256(p)
                if file_hash:
                    hash_map[file_hash].append(p)

            for file_hash, dup_paths in hash_map.items():
                if len(dup_paths) > 1:
                    duplicates.append((fsize, dup_paths))
                    wasted_space += fsize * (len(dup_paths) - 1)

        Theme.section_divider("ANALİZ NƏTİCƏSİ")
        print(f"  {Theme.GRAY}Tapılan Qruplar     :{Theme.RESET} {Theme.WHITE}{len(duplicates)}{Theme.RESET}")
        print(f"  {Theme.GRAY}Artıq Tutulan Yer   :{Theme.RESET} {Theme.GREEN}{self.format_bytes(wasted_space)}{Theme.RESET}\n")

        if not duplicates:
            print(f"  {Theme.GREEN}✓ Heç bir dublikat fayl tapılmadı.{Theme.RESET}")
        else:
            for idx, (size, paths) in enumerate(duplicates[:10], 1):
                print(f"  {Theme.CYAN}[#{idx}]{Theme.RESET} Ölçü: {Theme.YELLOW}{self.format_bytes(size)}{Theme.RESET}")
                for p in paths:
                    print(f"       {Theme.GRAY}└─{Theme.RESET} {p}")
        Theme.section_divider()
        print()

    @staticmethod
    def _compute_sha256(file_path: Path) -> str:
        """Faylın SHA-256 kriptoqrafik hash dəyərini hesablayır."""
        sha256 = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception:
            return ""

    def inspect_top_processes(self):
        """Sistem resurslarını ən çox istifadə edən aktiv prosesləri cədvəl şəklində göstərir."""
        Theme.box_header("AKTİV PROSES MONİTORİNQİ (TOP 10)")
        try:
            if self.os_type in ("Linux", "Darwin"):
                ps_path = SecurityAuditGuard.get_safe_executable("ps")
                if ps_path:
                    cmd = [ps_path, "-eo", "pid,pcpu,pmem,comm", "--sort=-pmem"] if self.os_type == "Linux" else [ps_path, "-axo", "pid,pcpu,pmem,comm", "-m"]
                    output = subprocess.check_output(cmd, shell=False).decode(errors="ignore")
                    lines = output.splitlines()[:11]
                    print(f"  {Theme.CYAN}{'PID':<8} {'CPU%':<8} {'RAM%':<8} {'PROSES ADI'}{Theme.RESET}")
                    Theme.section_divider()
                    for line in lines[1:]:
                        parts = line.split(None, 3)
                        if len(parts) == 4:
                            print(f"  {Theme.GRAY}{parts[0]:<8}{Theme.RESET} {Theme.YELLOW}{parts[1]:<8}{Theme.RESET} {Theme.GREEN}{parts[2]:<8}{Theme.RESET} {Theme.WHITE}{parts[3]}{Theme.RESET}")
            elif self.os_type == "Windows":
                tasklist_path = SecurityAuditGuard.get_safe_executable("tasklist")
                if tasklist_path:
                    output = subprocess.check_output([tasklist_path, "/FO", "TABLE"], shell=False).decode(errors="ignore")
                    for line in output.splitlines()[:12]:
                        print(f"  {line}")
        except Exception as e:
            print(f"  {Theme.RED}[!] Proses siyahısı alına bilmədi: {e}{Theme.RESET}")
        Theme.section_divider()
        print()

    def list_startup_programs(self):
        """Sistem açılışında (Startup) avtomatik işə düşən proqramları yoxlayır."""
        Theme.box_header("AVTOMATİK BAŞLANĞIC (STARTUP) ELEMENTLƏRİ")
        found = False
        try:
            if self.os_type == "Windows":
                import winreg
                reg_paths = [
                    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run")
                ]
                for hive, subkey in reg_paths:
                    try:
                        with winreg.OpenKey(hive, subkey) as key:
                            i = 0
                            while True:
                                name, val, _ = winreg.EnumValue(key, i)
                                print(f"  {Theme.CYAN}•{Theme.RESET} {Theme.WHITE}{name}{Theme.RESET}: {Theme.GRAY}{val}{Theme.RESET}")
                                found = True
                                i += 1
                    except OSError:
                        continue

            elif self.os_type == "Linux":
                autostart_dir = Path.home() / ".config" / "autostart"
                if autostart_dir.exists():
                    for item in autostart_dir.glob("*.desktop"):
                        print(f"  {Theme.CYAN}•{Theme.RESET} {Theme.WHITE}{item.name}{Theme.RESET}")
                        found = True

            elif self.os_type == "Darwin":
                launch_agents = Path.home() / "Library" / "LaunchAgents"
                if launch_agents.exists():
                    for item in launch_agents.glob("*.plist"):
                        print(f"  {Theme.CYAN}•{Theme.RESET} {Theme.WHITE}{item.name}{Theme.RESET}")
                        found = True

            if not found:
                print(f"  {Theme.GRAY}İstifadəçi səviyyəli başlanğıc proqramı tapılmadı.{Theme.RESET}")
        except Exception as e:
            print(f"  {Theme.RED}[!] Startup məlumatı oxuna bilmədi: {e}{Theme.RESET}")
        Theme.section_divider()
        print()

    def find_large_files(self, search_path: Path = None, min_size_mb: int = 100, limit: int = 15):
        """Böyük həcmli faylları tapır."""
        target = search_path or Path.home()
        Theme.box_header(f"BÖYÜK FAYLLARIN AXTARIŞI (>{min_size_mb} MB)")

        if not target.exists():
            print(f"  {Theme.RED}[!] Yol mövcud deyil: {target}{Theme.RESET}\n")
            return

        print(f"  {Theme.CYAN}⟳{Theme.RESET} Skan edilir: {Theme.WHITE}{target}{Theme.RESET}\n")
        min_bytes = min_size_mb * 1024 * 1024
        large_files = []

        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('AppData', 'Library', 'node_modules')]
            for file in files:
                fpath = Path(root) / file
                try:
                    if not fpath.is_symlink():
                        size = fpath.stat().st_size
                        if size >= min_bytes:
                            large_files.append((size, fpath))
                except (PermissionError, OSError):
                    continue

        large_files.sort(reverse=True, key=lambda x: x[0])

        Theme.section_divider("NƏTİCƏLƏR")
        if not large_files:
            print(f"  {Theme.GREEN}✓ {min_size_mb} MB-dan böyük fayl tapılmadı.{Theme.RESET}")
        else:
            for size, path in large_files[:limit]:
                print(f"  {Theme.YELLOW}{self.format_bytes(size):>10}{Theme.RESET} {Theme.GRAY}│{Theme.RESET} {Theme.WHITE}{path}{Theme.RESET}")
        Theme.section_divider()
        print()

    def flush_dns_cache(self):
        """Command Injection riski olmadan (shell=False) DNS keşini təmizləyir."""
        Theme.box_header("ŞƏBƏKƏ DNS KEŞİNİN TƏMİZLƏNMƏSİ")
        try:
            if self.os_type == "Windows":
                exe = SecurityAuditGuard.get_safe_executable("ipconfig")
                if exe:
                    subprocess.run([exe, "/flushdns"], shell=False, check=True)
                    print(f"  {Theme.GREEN}✓ Windows DNS keşi uğurla təmizləndi.{Theme.RESET}")
            elif self.os_type == "Darwin":
                exe = SecurityAuditGuard.get_safe_executable("dscacheutil")
                if exe:
                    subprocess.run([exe, "-flushcache"], shell=False, check=True)
                    print(f"  {Theme.GREEN}✓ macOS DNS keşi təmizləndi.{Theme.RESET}")
            elif self.os_type == "Linux":
                exe = SecurityAuditGuard.get_safe_executable("resolvectl")
                if exe:
                    subprocess.run([exe, "flush-caches"], shell=False, check=True)
                    print(f"  {Theme.GREEN}✓ Linux systemd-resolved DNS keşi təmizləndi.{Theme.RESET}")
                else:
                    print(f"  {Theme.YELLOW}[i] Bu Linux mühitində 'resolvectl' xidməti aktiv deyil.{Theme.RESET}")
            logging.info("DNS cache flush icra edildi.")
        except subprocess.CalledProcessError as e:
            print(f"  {Theme.RED}[!] DNS təmizlənməsi üçün Administrator/sudo icazəsi tələb oluna bilər: {e}{Theme.RESET}")
        Theme.section_divider()
        print()

    def export_diagnostic_report(self):
        """Sistem sağlamlığı hesabatını təhlükəsiz şəkildə JSON faylına yazır."""
        report_data = self.get_system_health()
        export_dir = Path.home() / ".system_optimizer_logs"
        export_dir.mkdir(mode=0o700, exist_ok=True)
        report_file = export_dir / f"system_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        try:
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=4, ensure_ascii=False)
            if self.os_type != "Windows":
                os.chmod(report_file, 0o600)
            print(f"  {Theme.GREEN}✓ Hesabat təhlükəsiz şəkildə saxlanıldı:{Theme.RESET} {Theme.WHITE}{report_file}{Theme.RESET}\n")
            logging.info(f"Sistem hesabatı ixrac edildi: {report_file}")
        except Exception as e:
            print(f"  {Theme.RED}[!] Hesabat yazılarkən problem yarandı: {e}{Theme.RESET}\n")


def render_main_menu(optimizer: SystemOptimizer):
    """Modern TUI əsas menyu ekranını çəkir."""
    if optimizer.dry_run:
        badge = f"{Theme.GREEN}● TƏHLÜKƏSİZ DRY-RUN (Simulyasiya){Theme.RESET}"
    else:
        badge = f"{Theme.RED}▲ CANLI REJİM (Aktiv Silmə){Theme.RESET}"

    print(f"\n{Theme.CYAN}╭──────────────────────────────────────────────────────────────╮{Theme.RESET}")
    print(f"{Theme.CYAN}│{Theme.BOLD}{Theme.WHITE}          SİSTEM OPTİMALLAŞDIRMA VƏ AUDİT ALƏTİ v3.0          {Theme.RESET}{Theme.CYAN}│{Theme.RESET}")
    print(f"{Theme.CYAN}├──────────────────────────────────────────────────────────────┤{Theme.RESET}")
    print(f"{Theme.CYAN}│{Theme.RESET}  Status: {badge:<60}{Theme.CYAN}│{Theme.RESET}")
    print(f"{Theme.CYAN}├──────────────────────────────────────────────────────────────┤{Theme.RESET}")

    menu_items = [
        ("1", "Sistem Sağlamlığı və Resurs Diaqnostikası", "CPU / RAM / Disk"),
        ("2", "Müvəqqəti Fayl və Keş Təmizliyi", "Temp & Cache"),
        ("3", "Böyük Faylların Axtarışı (>100 MB)", "Disk Analizi"),
        ("4", "Dublikat Faylların Aşkarlanması", "SHA-256 Hash"),
        ("5", "Aktiv Proseslərin Monitorinqi", "Top Proseslər"),
        ("6", "Avtomatik Başlanğıc Proqramları", "Startup"),
        ("7", "Şəbəkə DNS Keşinin Təmizlənməsi", "Şəbəkə"),
        ("8", "Sistem Hesabatını JSON Kimi İxrac Et", "Audit Export"),
        ("9", "Təhlükəsizlik Rejimini Dəyiş", "Dry-Run / Canlı"),
        ("0", "Proqramdan Çıxış", "Exit")
    ]

    for key, title, tag in menu_items:
        key_color = Theme.RED if key == "0" else (Theme.YELLOW if key == "9" else Theme.CYAN)
        print(f"{Theme.CYAN}│{Theme.RESET}  {key_color}[{key}]{Theme.RESET} {Theme.WHITE}{title:<39}{Theme.RESET} {Theme.GRAY}{tag:>13}{Theme.RESET} {Theme.CYAN}│{Theme.RESET}")

    print(f"{Theme.CYAN}╰──────────────────────────────────────────────────────────────╯{Theme.RESET}")


def main():
    optimizer = SystemOptimizer(dry_run=True)

    while True:
        render_main_menu(optimizer)
        choice = input(f"  {Theme.CYAN}❯{Theme.RESET} Seçiminizi daxil edin {Theme.GRAY}(0-9){Theme.RESET}: ").strip()

        if choice == '1':
            optimizer.get_system_health()
        elif choice == '2':
            if not optimizer.dry_run:
                confirm = input(f"  {Theme.RED}[!] DİQQƏT:{Theme.RESET} Canlı rejim aktivdir. Köhnə fayllar silinəcək. Təsdiq? {Theme.GRAY}(b/x){Theme.RESET}: ")
                if confirm.lower() not in ('b', 'y', 'beli', 'yes'):
                    print(f"  {Theme.YELLOW}Əməliyyat ləğv edildi.{Theme.RESET}")
                    continue
            optimizer.clean_temp_files(min_age_days=1)
        elif choice == '3':
            optimizer.find_large_files(min_size_mb=100, limit=15)
        elif choice == '4':
            optimizer.find_duplicate_files()
        elif choice == '5':
            optimizer.inspect_top_processes()
        elif choice == '6':
            optimizer.list_startup_programs()
        elif choice == '7':
            optimizer.flush_dns_cache()
        elif choice == '8':
            optimizer.export_diagnostic_report()
        elif choice == '9':
            optimizer.dry_run = not optimizer.dry_run
            status_txt = "Dry-Run (Simulyasiya)" if optimizer.dry_run else "Canlı Rejim"
            print(f"\n  {Theme.GREEN}✓ Rejim dəyişdirildi:{Theme.RESET} {Theme.WHITE}{status_txt}{Theme.RESET}")
        elif choice == '0':
            print(f"\n  {Theme.CYAN}Sistem Optimallaşdırıcı bağlanır. Sağ olun!{Theme.RESET}\n")
            break
        else:
            print(f"\n  {Theme.RED}[!] Yanlış seçim. Zəhmət olmasa 0-9 arası rəqəm daxil edin.{Theme.RESET}")


if __name__ == "__main__":
    main()
