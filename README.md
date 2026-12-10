## SysCore — Cross-Platform Sistem Optimizasyon ve Audit Aracı
SysCore, Windows, macOS ve Linux sistemlerde kaynak kullanımını analiz etmek, gereksiz geçici dosyaları güvenli bir şekilde temizlemek, SHA-256 tabanlı dublikat dosya taraması yapmak ve sistem başlangıç/ağ ayarlarını denetlemek için geliştirilmiş, harici bağımlılığı olmayan (zero-dependency) bir terminal (TUI) aracıdır.
## Temel Özellikler

* Sistem Sağlamlığı ve Kaynak İzleme: İşletim sistemi bilgisi, CPU çekirdek sayısı, çalışma süresi (Uptime), disk doluluk oranı ve RAM kullanımını terminal üzerinde görsel çubuklarla raporlar.
* Güvenli Önbellek ve Temp Temizliği: Sistem ve kullanıcı geçici dizinlerini ($$/tmp$$ , $$~/.cache$$ , $$%TEMP%$$ , $$~/Library/Caches$$ vb.) tarar; aktif işlemlere zarar vermemek için son 24 saat içinde değiştirilen dosyalara dokunmaz.
* Dublikat Dosya Analizi (SHA-256): Boyut eşleşmesi sonrası kriptografik SHA-256 özetleri (hash) çıkararak birebir aynı içeriğe sahip gereksiz kopyaları tespit eder.
* Büyük Dosya Tespiti: Kullanıcı dizininde belirlenen eşiğin (varsayılan $$100 MB$$ ) üzerindeki dosyaları boyut sırasına göre listeler.
* Aktif Süreç (Process) İzleme: En yüksek bellek ve işlemci tüketen süreçleri PID ve kullanım yüzdeleriyle görüntüler.
* Başlangıç (Startup) Denetimi: Windows Kayıt Defteri ($$Run$$ anahtarları), Linux ($$~/.config/autostart$$ ) ve macOS ($$LaunchAgents$$ ) üzerindeki otomatik başlatılan uygulamaları listeler.
* Ağ DNS Önbellek Sıfırlama: İşletim sistemine uygun yerel DNS önbelleğini temizler.
* JSON Raporlama ve Denetim Günlüğü: Sistem durumunu zaman damgalı $$.json$$ dosyası olarak dışa aktarır ve tüm işlemleri kullanıcıya özel izinlerle ($$0600$$ ) günlüğe kaydeder.

## Güvenlik Mimarisi
Araç, dosya sistemi ve komut yürütme işlemlerinde veri kaybını ve yetkisiz erişimi önlemek amacıyla aşağıdaki güvenlik kontrollerini uygular:

   1. Dry-Run (Simülasyon) Varsayılanı: Program başlatıldığında varsayılan olarak simülasyon modunda açılır. Kullanıcı açıkça Canlı İcra moduna geçip onay vermedikçe diskten hiçbir dosya silinmez.
   2. Path Traversal Koruması: Hedeflenen her dosya yolu çözümlenerek ($$resolve()$$ ) izin verilen kök dizinin dışına çıkıp çıkmadığı ($$os.path.commonpath$$ ) doğrulanır.
   3. Symlink Koruması: Sembolik bağlantılar ($$is_symlink()$$ ) takip edilmez ve silme işlemlerinden hariç tutulur.
   4. Kritik Sistem Dizinleri Koruması: $$/bin$$ , $$/etc$$ , $$/usr$$ , $$/System$$ , $$C:\Windows\System32$$ gibi kritik işletim sistemi dizinleri sabit koruma listesinde yer alır.
   5. Command Injection İzolasyonu: Sistem komutları ($$sysctl$$ , $$ps$$ , $$ipconfig$$ , $$resolvectl$$ ) hiçbir zaman $$shell=True$$ ile çalıştırılmaz; çalıştırılabilir dosya yolları $$shutil.which()$$ ile doğrulanarak parametreli şekilde yürütülür.
   
## Gereksinimler ve Kurulum
Proje yalnızca Python standart kütüphanelerini ($$os$$ , $$sys$$ , $$shutil$$ , $$hashlib$$ , $$platform$$ , $$subprocess$$ , $$pathlib$$ , $$json$$ , $$logging$$ ) kullanır. Herhangi bir $$pip$$ paketi kurulumu gerektirmez.

* Python: $$3.8$$ veya üzeri
* İşletim Sistemi: Linux, macOS veya Windows

git clone https://github.com/KULLANICI_ADINIZ/syscore-optimizer.git
cd syscore-optimizer
python main.py

## Kullanım
Uygulama başlatıldığında etkileşimli terminal menüsü üzerinden ilgili numara girilerek işlemler yürütülür:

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

## Log ve Rapor Dizinleri
Tüm denetim kayıtları ve dışa aktarılan JSON raporları, yalnızca mevcut kullanıcının erişebileceği şekilde ($$chmod 700$$ / $$600$$ ) şu dizinde saklanır:

* Linux / macOS: $$~/.system_optimizer_logs/$$ 
* Windows: $$C:\Users\<KullanıcıAdı>\.system_optimizer_logs\$$ 

## Lisans ve Ticari Kullanım
Copyright © 2026 SysCore. Tüm hakları saklıdır (All Rights Reserved).

* Bireysel / Değerlendirme Kullanımı: Bu depodaki kaynak kodları yalnızca bireysel inceleme ve test amacıyla görüntülenebilir.
* Ticari Kullanım ve Dağıtım: Yazılımın ticari ortamlarda kullanılması, kurumsal sistemlere entegre edilmesi, değiştirilerek dağıtılması veya yeniden satılması ücretli ticari lisansa tabidir.
* Ticari Lisans & Kurumsal Destek: Lisans satın almak veya özel geliştirme talepleri için proje sahibi ile iletişime geçiniz.


