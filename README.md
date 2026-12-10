```markdown
# 🛡️ SysCore CLI v4.0
### Cross-Platform Sistem Optimizasyon ve Güvenlik Denetim Aracı

<div align="center">

![Python Version](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-Proprietary-orange)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?logo=linux&logoColor=white)
![Status](https://img.shields.io/badge/Status-Stable-green)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen?logo=python)
![Tests](https://img.shields.io/badge/Tests-Built--In-blueviolet)

> **Safety-First Mimarisi:** Varsayılan olarak **Dry-Run (Simülasyon)** modunda çalışır. Kritik sistem dosyaları korunur, sembolik bağlantılar engellenir ve her işlem denetlenir.

[📥 İndir](https://github.com/imancrypt/SysCore/releases) • [📚 Dokümantasyon](#-dokümantasyon) • [🔒 Güvenlik](#-güvenlik-mimarisi) • [🧪 Test Et](#-test-süreci)

</div>

---

## 📑 İçindekiler

- [🌟 Genel Bakış](#-genel-bakış)
- [🚀 Hızlı Başlangıç](#-hızlı-başlangıç)
- [🛠️ Özellikler ve Modüller](#-özellikler-ve-modüller)
- [🔒 Güvenlik Mimarisi](#-güvenlik-mimarisi)
- [🖥️ Ekran Görüntüleri ve Çıktılar](#-ekran-görüntüleri-ve-çıktılar)
- [🧪 Otomatik Test Süreci](#-otomatik-test-süreci)
- [📊 JSON Raporlama](#-json-raporlama)
- [⚖️ Lisans](#-lisans)

---

## 🌟 Genel Bakış

**SysCore**, sunucu yöneticileri, geliştiriciler ve ileri düzey kullanıcılar için tasarlanmış, **hiçbir harici kütüphane gerektirmeyen** (Zero-Dependency) hafif bir Python aracıdır. Sadece Python standart kütüphanesini kullanarak işletim sistemi çekirdeği, dosya sistemi ve ağ ayarları üzerinde derinlemesine analiz ve optimizasyon sağlar.

Klasik temizlik araçlarının aksine SysCore, **"Önce Güvenlik"** prensibiyle hareket eder; varsayılan olarak hiçbir dosyayı silmez, kritik dizinleri koruma altına alır ve tüm eylemleri detaylı loglar.

---

## 🚀 Hızlı Başlangıç

Herhangi bir `pip install` işlemine gerek yoktur. Python 3.8+ yüklü olan herhangi bir sistemde doğrudan çalıştırılabilir.

### 1. Depoyu Klonlayın
```bash
git clone https://github.com/imancrypt/SysCore
cd SysCore
```

### 2. Uygulamayı Çalıştırın
Standart kullanıcı modunda (Tavsiye edilen):
```bash
python main.py
```

Sistem genelinde temizlik veya DNS flush gibi yetki gerektiren işlemler için:
```bash
# Linux / macOS
sudo python3 main.py

# Windows (Yönetici olarak çalıştırılan PowerShell/CMD)
python main.py
```

### 3. Otomatik Testleri Çalıştırın
Kurulum sonrası sistemin doğru çalıştığını doğrulamak için:
```bash
python main.py --self-test
```

---

## 🛠️ Özellikler ve Modüller

SysCore, 10 ana modül üzerinden kapsamlı bir sistem yönetimi sunar:

| Modül | Açıklama | Teknoloji |
| :--- | :--- | :--- |
| 🖥️ **Sistem Sağlığı** | CPU, RAM, Disk kullanımı ve Uptime analizi. Dinamik çubuklar. | `/proc`, `sysctl`, `ctypes` |
| 🧹 **Güvenli Temizlik** | Geçici dosyalar ve önbellekler. **Son 24 saatteki dosyalar korunur.** | `os.walk`, `stat` |
| 🔍 **Dublikat Analizi** | SHA-256 hash tabanlı birebir aynı dosya tespiti. Boyut ön filtreleme. | `hashlib` |
| 📦 **Büyük Dosyalar** | Belirlenen eşikten (>100MB) büyük unutulmuş dosyaların listelenmesi. | `pathlib` |
| 🐳 **Dev Cache Scan** | pip, npm, cargo, docker vb. geliştirici önbellek boyut analizi. | `subprocess` |
| 🏃 **Proses Monitor** | En çok kaynak tüketen süreçlerin PID ve yüzdeleriyle izlenmesi. | `ps`, `tasklist` |
| 🚀 **Startup Audit** | Otomatik başlatılan servisler ve cron görevlerinin denetimi. | `winreg`, `crontab` |
| 🛡️ **Security Audit** | SSH izinleri, ortam değişkeni sızıntıları ve yetki kontrolü. | `stat`, `os.environ` |
| 🌐 **DNS Flush** | İşletim sistemine uygun DNS önbelleğini temizleme. | `ipconfig`, `resolvectl` |
| 📝 **JSON Export** | SIEM uyumlu, yapılandırılmış sistem raporu oluşturma. | `json` |

---

## 🔒 Güvenlik Mimarisi

SysCore, veri kaybını ve sistem kararsızlığını önlemek için **5 Katmanlı Güvenlik Duvarı** uygular:

1.  🛑 **Dry-Run Varsayılanı:** Program başladığında simülasyon modundadır. Silme işlemi için manuel onay gerekir.
2.  🗺️ **Path Traversal Koruması:** `os.path.commonpath` ile hedeflenen dosyanın izin verilen kök dizin dışında olup olmadığı kontrol edilir.
3.  🔗 **Symlink Engelleme:** Sembolik bağlantılar (`is_symlink()`) asla takip edilmez veya silinmez.
4.  🚫 **Kritik Dizinin Kara Listesi:** `/bin`, `/etc`, `C:\Windows\System32` gibi dizinler hard-coded olarak korunur.
5.  🛡️ **Command Injection İzolasyonu:** Tüm dış komutlar `shell=False` parametresi ve `shutil.which()` doğrulaması ile çalıştırılır.

---

## 🖥️ Ekran Görüntüleri ve Çıktılar

### Ana Menü (TUI)
```text
╭──────────────────────────────────────────────────────────────╮
│      SYSCORE CLI v4.0 — SİSTEM OPTİMİZASYON VE GÜVENLİK      │
├──────────────────────────────────────────────────────────────┤
│ Durum : ● GÜVENLİ DRY-RUN (Simülasyon)                       │
├──────────────────────────────────────────────────────────────┤
│ [1] Sistem Sağlığı ve Kaynak Diagnostiği                     │
│ [2] Geçici Dosya ve Önbellek Temizliği                       │
│ [3] Büyük Dosyaların Tespiti (>100 MB)                       │
│ [4] Dublikat Dosya Taraması & Temizliği (SHA-256)            │
│ ...                                                          │
│ [12] Yerleşik Otomatik Test Paketini Çalıştır                │
│ [0] Çıkış                                                    │
╰──────────────────────────────────────────────────────────────╯
```

### Sistem Sağlığı Raporu
```text
╭─ SİSTEM SAĞLIĞI VE KAYNAK RAPORU ────────────────────────────╮
│ Sunucu / Host     : my-server (Linux 6.18.65+ - x86_64)      │
│ İşlemci (CPU)     : 4 Çekirdek | Yük Ortalaması: 0.45, ...   │
│ Kesintisiz Süre   : 12:45:30 | Python 3.10.12                │
│                                                              │
│ Disk (/)            : [███████████░░░░░░░░░] 56.8%           │
│ Bellek (RAM)        : [████████░░░░░░░░░░░░] 43.4%           │
╰──────────────────────────────────────────────────────────────╯
```

---

## 🧪 Otomatik Test Süreci

SysCore, kod kalitesini ve güvenlik mantığını doğrulamak için dahili bir `unittest` paketi içerir. Bu testler şunları kontrol eder:
*   Kritik yol engellemeleri.
*   Path traversal saldırı simülasyonları.
*   Symlink koruma mekanizmaları.
*   Dry-run vs Canlı mod davranış farkları.
*   SHA-256 dublikat tespit doğruluğu.

Çalıştırmak için:
```bash
python main.py --self-test
```

---

## 📊 JSON Raporlama

Sistem durumu, güvenlik bulguları ve önbellek analizleri tek bir JSON dosyasında toplanarak harici izleme sistemlerine (Prometheus, Grafana, SIEM) aktarılabilir.

**Örnek Çıktı Yapısı:**
```json
{
  "syscore_version": "4.0",
  "health": {
    "cpu_cores": 4,
    "memory_percent": 43.4,
    "disk_percent": 56.8
  },
  "security_audit": [
    {
      "severity": "GÜVENLİ",
      "check": "SSH Dizin İzinleri",
      "detail": "/home/user/.ssh izinleri sıkılaştırılmış (0o700)."
    }
  ]
}
```

---

## ⚖️ Lisans

Copyright © 2026 SysCore. Tüm hakları saklıdır.

*   🟢 **Bireysel Kullanım:** Eğitim, kişisel araştırma ve test amaçlı ücretsizdir.
*   🔴 **Ticari Kullanım:** Kurumsal ortamlarda kullanım, dağıtım veya entegrasyon için ticari lisans gereklidir.

---

<div align="center">
  <sub>Made with ❤️ by SysCore Team | Secure by Design</sub>
</div>
```
