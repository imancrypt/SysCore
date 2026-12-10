# README.md
## Genel Bakış
SysCore, sunucu yöneticileri, geliştiriciler ve ileri düzey sistem kullanıcıları için tasarlanmış hafif ve denetlenebilir bir sistem optimizasyon aracıdır. Üçüncü taraf kütüphanelere veya harici ikili dosyalara ihtiyaç duymadan doğrudan Python standart kütüphaneleri üzerinden işletim sistemi çekirdeği ve dosya sistemi ile iletişim kurar.
Klasik temizlik araçlarının aksine SysCore, "önce güvenlik" (Safety-First) prensibiyle çalışır: varsayılan olarak simülasyon ($$Dry-Run$$ ) modunda başlar, kritik sistem yollarını koruma altına alır ve gerçekleştirilen her işlemi kullanıcıya özel erişim izinleriyle denetim günlüğüne (Audit Log) kaydeder.
## İçindekiler

* [Temel Özellikler](#temel-özellikler)
* [Platform Uyumluluğu ve Destek Matrisi](#platform-uyumluluğu-ve-destek-matrisi)
* [Güvenlik Mimarisi](#güvenlik-mimarisi)
* [Gereksinimler ve Kurulum](#gereksinimler-ve-kurulum)
* [Kullanım ve Ekran Görüntüsü](#kullanım-ve-ekran-görüntüsü)
* [JSON Rapor Şeması](#json-rapor-şeması)
* [Log ve Rapor Dizinleri](#log-ve-rapor-dizinleri)
* [Sıkça Sorulan Sorular (SSS)](#sıkça-sorulan-sorular-sss)
* [Lisans ve Ticari Kullanım](#lisans-ve-ticari-kullanım)

## Temel Özellikler

* Sistem Sağlamlığı ve Kaynak İzleme: İşletim sistemi sürümü, CPU mimarisi ve çekirdek sayısı, kesintisiz çalışma süresi (Uptime), disk doluluk oranı ve fiziksel bellek (RAM) kullanımını terminal üzerinde dinamik renkli çubuklarla raporlar.
* Güvenli Önbellek ve Temp Temizliği: Sistem ve kullanıcı geçici dizinlerini ($$/tmp$$ , $$/var/tmp$$ , $$~/.cache$$ , $$%TEMP%$$ , $$C:\Windows\Temp$$ , $$~/Library/Caches$$ ) tarar. Aktif çalışan uygulamaların veri kaybını önlemek için son 24 saat içinde değiştirilen dosyalara kesinlikle dokunmaz.
* Kriptografik Dublikat Dosya Analizi (SHA-256): Önce dosya boyutlarını eşleştirir, ardından yalnızca eşleşen adaylar üzerinde $$SHA-256$$ özetleri hesaplayarak yüksek performansla birebir aynı içeriğe sahip gereksiz kopyaları tespit eder.
* Büyük Dosya Tespiti: Kullanıcı ana dizininde belirlenen eşiğin ($$>100 MB$$ ) üzerindeki unutulmuş arşiv, disk kalıbı ($$.iso$$ , $$.img$$ ) veya medya dosyalarını boyut sırasına göre listeler.
* Aktif Süreç (Process) İzleme: İşletim sistemine özgü yerel komutları ($$ps$$ , $$tasklist$$ ) güvenli biçimde kullanarak en yüksek RAM ve CPU tüketen süreçleri PID ve kullanım yüzdeleriyle görüntüler.
* Başlangıç (Startup) Denetimi: Sistem açılışında otomatik olarak tetiklenen arka plan servislerini ve kullanıcı uygulamalarını denetler.
* Ağ DNS Önbellek Sıfırlama: İşletim sistemine uygun yerel DNS çözümleyici önbelleğini temizleyerek ağ bağlantı sorunlarını gidermeye yardımcı olur.
* Yapılandırılmış JSON Raporlama: Sistem sağlık verilerini harici izleme sistemlerine (SIEM, Prometheus/Grafana toplayıcıları veya envanter yazılımları) aktarılabilecek standart $$.json$$ formatında dışa aktarır.

## Platform Uyumluluğu ve Destek Matrisi

| Modül / Özellik | Linux | macOS | Windows | Kullanılan Yöntem / Kaynak |
| CPU / Disk / Uptime Analizi | Evet | Evet | Evet | $$/proc/uptime$$ , $$sysctl$$ , $$GetTickCount64$$ , $$shutil.disk_usage$$ |
| Fiziksel RAM Ölçümü | Evet | Evet | Evet | $$/proc/meminfo$$ , $$vm_stat$$ , $$GlobalMemoryStatusEx$$ |
| Temp & Önbellek Temizliği | Evet | Evet | Evet | $$/tmp$$ , $$~/.cache$$ , $$~/Library/Caches$$ , $$%TEMP%$$ |
| SHA-256 Dublikat Taraması | Evet | Evet | Evet | $$hashlib.sha256$$ (64 KB blok okuma) |
| Büyük Dosya Analizi (>100 MB) | Evet | Evet | Evet | $$os.scandir$$ / $$Path.rglob$$ |
| Aktif Süreç Listeleme | Evet | Evet | Evet | $$ps aux$$ , $$tasklist$$ |
| Başlangıç (Startup) Denetimi | Evet | Evet | Evet | $$~/.config/autostart$$ , $$~/Library/LaunchAgents$$ , $$winreg$$ |
| DNS Önbellek Temizleme | Evet | Evet | Evet | $$resolvectl$$ , $$dscacheutil$$ , $$ipconfig /flushdns$$ |

## Güvenlik Mimarisi
Araç, dosya sistemi ve komut yürütme işlemlerinde veri kaybını, yetki yükseltme açıklarını ve kötü amaçlı yönlendirmeleri önlemek amacıyla 5 katmanlı bir güvenlik duvarı uygular:

   1. Dry-Run (Simülasyon) Varsayılanı: Program başlatıldığında varsayılan olarak simülasyon modunda açılır. Kullanıcı menüden açıkça Canlı İcra moduna geçip ikinci bir onay ($$b$$ ) vermedikçe diskten hiçbir bayt silinmez.
   2. Path Traversal Koruması: Hedeflenen her dosya yolu çözümlenerek ($$Path.resolve()$$ ) izin verilen kök dizinin dışına çıkıp çıkmadığı ($$os.path.commonpath$$ ) doğrulanır.
   3. Symlink (Sembolik Bağlantı) Koruması: Sembolik bağlantılar ($$is_symlink()$$ ) takip edilmez ve silme işlemlerinden tamamen hariç tutulur; böylece geçici dizinler üzerinden sistem dosyalarına yönlendirme yapılması engellenir.
   4. Kritik Sistem Dizinleri Kara Listesi: $$/bin$$ , $$/sbin$$ , $$/etc$$ , $$/usr$$ , $$/boot$$ , $$/dev$$ , $$/proc$$ , $$/sys$$ , $$/System$$ , $$C:\Windows\System32$$ gibi kritik işletim sistemi dizinleri sabit koruma listesinde yer alır ve hiçbir koşulda işleme alınmaz.
   5. Command Injection İzolasyonu: Harici sistem komutları ($$sysctl$$ , $$ps$$ , $$ipconfig$$ , $$resolvectl$$ ) hiçbir zaman $$shell=True$$ ile çalıştırılmaz; çalıştırılabilir dosya yolları $$shutil.which()$$ ile doğrulanarak argüman listesi halinde yürütülür.
   
## Gereksinimler ve Kurulum
Proje yalnızca Python standart kütüphanelerini ($$os$$ , $$sys$$ , $$shutil$$ , $$hashlib$$ , $$platform$$ , $$subprocess$$ , $$pathlib$$ , $$json$$ , $$logging$$ , $$ctypes$$ , $$datetime$$ ) kullanır. Herhangi bir $$pip$$ paketi veya sanal ortam kurulumu gerektirmez.

* Python Sürümü: $$3.8$$ veya üzeri
* Desteklenen İşletim Sistemleri: Linux (Ubuntu, Debian, RHEL, Alpine, Cloud Shell vb.), macOS, Windows 10/11 & Server

## Hızlı Başlangıç

# 1. Depoyu klonlayın
git clone https://github.com/KULLANICI_ADINIZ/syscore-optimizer.git
# 2. Proje dizinine geçin
cd syscore-optimizer
# 3. Uygulamayı başlatın
python main.py

(Linux ve macOS ortamlarında sistem genelindeki $$/var/tmp$$ veya DNS önbelleği gibi alanlara erişim gerekiyorsa $$sudo python3 main.py$$ ile çalıştırabilirsiniz.)
## Kullanım ve Ekran Görüntüsü
Uygulama başlatıldığında etkileşimli TUI (Terminal User Interface) menüsü açılır. İlgili işlem numarasını girerek modülleri çalıştırabilirsiniz:

╭──────────────────────────────────────────────────────────────╮
│          SİSTEM OPTİMALLAŞDIRMA VƏ AUDİT ALƏTİ v3.0          │
├──────────────────────────────────────────────────────────────┤
│  Status: ● TƏHLÜKƏSİZ DRY-RUN (Simulyasiya)                 │
├──────────────────────────────────────────────────────────────┤
│  [1] Sistem Sağlamlığı və Resurs Diaqnostikası               │
│  [2] Müvəqqəti Fayl və Keş Təmizliyi                         │
│  [3] Böyük Faylların Axtarışı (>100 MB)                      │
│  [4] Dublikat Faylların Aşkarlanması                         │
│  [5] Aktiv Proseslərin Monitorinqi                           │
│  [6] Avtomatik Başlanğıc Proqramları                         │
│  [7] Şəbəkə DNS Keşinin Təmizlənməsi                         │
│  [8] Sistem Hesabatını JSON Kimi İxrac Et                    │
│  [9] Təhlükəsizlik Rejimini Dəyiş (Dry-Run / Canlı)          │
│  [0] Proqramdan Çıxış                                        │
╰──────────────────────────────────────────────────────────────╯

## Örnek Çıktı (Sistem Sağlamlığı Modülü)

╭─ SİSTEM SAĞLAMLIĞI VƏ DİAQNOSTİKA (Linux) ───────────────────╮
│  Əməliyyat Sistemi : Linux 6.18.65+ (x86_64)                 │
│  Prosessor (CPU)   : x86_64 (2 nüvə)                         │
│  İşləmə Müddəti    : 0:08:58                                 │
│                                                              │
│  Disk Yaddaşı (/):                                           │
│  [███████████░░░░░░░░░] 56.8% (67.49 GB / 118.80 GB)         │
│                                                              │
│  Operativ Yaddaş (RAM):                                      │
│  [████████░░░░░░░░░░░░] 43.4% (3.37 GB / 7.76 GB)            │
╰──────────────────────────────────────────────────────────────╯

## JSON Rapor Şeması
Menüden $$[8]$$ seçeneği kullanıldığında oluşturulan rapor dosyası aşağıdaki yapıda dışa aktarılır:

{
  "timestamp": "2026-12-10T16:41:00.124890",
  "system": {
    "os": "Linux",
    "release": "6.18.65+",
    "architecture": "x86_64",
    "cpu_cores": 2,
    "uptime": "0:08:58"
  },
  "storage_root": {
    "total_gb": 118.8,
    "used_gb": 67.49,
    "free_gb": 51.29,
    "percent": 56.8
  },
  "memory": {
    "total_gb": 7.76,
    "used_gb": 3.37,
    "free_gb": 4.39,
    "percent": 43.4
  }
}

## Log ve Rapor Dizinleri
Tüm denetim kayıtları ($$audit.log$$ ) ve dışa aktarılan JSON raporları, yalnızca mevcut kullanıcının okuyup yazabileceği kısıtlı dosya izinleriyle ($$chmod 700$$ dizin / $$chmod 600$$ dosya) şu konumda saklanır:

* Linux / macOS: $$~/.system_optimizer_logs/$$ 
* Windows: $$C:\Users\<KullanıcıAdı>\.system_optimizer_logs\$$ 

## Sıkça Sorulan Sorular (SSS)
1. Temizlik işlemi açık olan uygulamalarımın önbelleğini bozar mı?
Hayır. Sistem, son 24 saat içinde oluşturulmuş veya değiştirilmiş hiçbir dosyaya dokunmaz; ayrıca işletim sistemi tarafından kilitlenen aktif dosyalara rastladığında işlemi kesmeden güvenli biçimde atlar.
2. Docker veya Cloud Shell gibi konteyner ortamlarında çalışır mı?
Evet. Harici paket bağımlılığı olmadığı için Python 3.8+ bulunan tüm konteyner, sanal makine ve bulut kabuğu (Google Cloud Shell, AWS CloudShell vb.) ortamlarında doğrudan çalışır.
3. Dublikat taraması sistemimi yavaşlatır mı?
Hayır. Tarama algoritması önce yalnızca dosya boyutlarını karşılaştırır; boyutu benzersiz olan dosyalar için hash hesaplaması yapmaz. Okuma işlemleri 64 KB bloklar halinde gerçekleştirildiği için RAM tüketimi minimumda kalır.
## Lisans ve Ticari Kullanım
Copyright © 2026 SysCore. Tüm hakları saklıdır (All Rights Reserved).

* Bireysel / Değerlendirme Kullanımı: Bu depodaki kaynak kodları yalnızca bireysel inceleme, eğitim ve test amacıyla görüntülenebilir.
* Ticari Kullanım ve Dağıtım: Yazılımın ticari ortamlarda kullanılması, kurumsal sistemlere veya SaaS ürünlerine entegre edilmesi, değiştirilerek dağıtılması ya da yeniden satılması ücretli ticari lisansa tabidir.
* Ticari Lisans & Kurumsal Destek: Kurumsal lisanslama, toplu dağıtım hakları veya özel modül geliştirme talepleri için proje sahibi ile iletişime geçiniz.


