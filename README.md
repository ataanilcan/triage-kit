# 🛡️ Adli Bilişim Triyaj Aracı (Forensic Triage Kit)

Tarayıcı tabanlı, sunucu bağlantısına veya kurulum adımlarına ihtiyaç duymadan doğrudan istemci tarafında (client-side) çalışan kapsamlı bir adli bilişim ön inceleme ve olay müdahale (DFIR) aracıdır.

🔗 **Canlı Demo:** [https://ataanilcan.github.io/triage-kit/](https://ataanilcan.github.io/triage-kit/)  
👤 **Geliştirici Portföyü:** [https://ataanilcan.github.io/portfolio/](https://ataanilcan.github.io/portfolio/)

---

## 🌐 English Summary

**Forensic Triage Kit** is a zero-build, offline-capable digital forensics and incident response (DFIR) triage utility built entirely with vanilla HTML5, CSS3, and JavaScript. Designed to preserve evidence integrity and chain of custody, it processes all files locally in browser memory (RAM) without uploading data to any external server. Key modules include cryptographic hashing & magic byte spoofing detection, IOC/ASCII string extraction with a paginated Hex viewer, pure binary `DataView` EXIF/GPS parsing, and web/auth log anomaly detection with Markdown/JSON reporting.

---

## 🔒 Neden Client-Side Mimari? (Delil Bütünlüğü & Chain of Custody)

Olay müdahale (Incident Response) ve adli bilişim süreçlerinde incelenen şüpheli dosyalar, zararlı yazılım örnekleri veya hassas sunucu kayıtları çoğu zaman gizli kurumsal veriler, kişisel bilgiler (PII) ya da operasyonel istihbarat izleri barındırır.

* **Sıfır Veri İletimi:** İncelenen hiçbir dosya uzak bir sunucuya yüklenmez; tüm okuma, ayrıştırma ve kriptografik özetleme işlemleri yalnızca tarayıcı belleğinde (RAM) gerçekleşir.
* **Delil Zinciri (Chain of Custody) Koruması:** Dosyalar salt-okunur (`ArrayBuffer`) olarak belleğe alınır; orijinal dosya üzerinde herhangi bir değişiklik yapılmaz ve üçüncü taraf ağ trafiği oluşturulmaz.
* **Çevrimdışı (Air-Gapped) Çalışma:** Harici CDN, framework veya build aracı bağımlılığı bulunmadığından izolasyon altındaki inceleme makinelerinde doğrudan `file://` protokolü üzerinden çalıştırılabilir.

---

## 🧩 Modüller ve Yetenekler

### 1. Bütünlük & Magic Bytes (`js/integrity.js`)
* **Kriptografik Hash Hesaplama:** Web Crypto API kısıtlamalarından etkilenmeyen saf JavaScript RFC 1321 **MD5** algoritması ile birlikte **SHA-1** ve **SHA-256** özetlerini yerel olarak hesaplar.
* **VirusTotal & Referans Doğrulama:** Hesaplanan SHA-256 özeti için tek tıkla VirusTotal arama bağlantısı sunar ve bilinen referans hash değerleriyle gerçek zamanlı bütünlük karşılaştırması yapar.
* **Uzantı Sahteciliği (Extension Spoofing) Tespiti:** Dosyanın ilk 16 baytını (Magic Bytes) analiz ederek PNG, JPEG, PDF, ZIP/Office, PE/EXE, ELF, Mach-O, SQLite, PCAP/PCAPNG gibi formatların gerçek imzasını dosya adındaki uzantıyla kıyaslar.

### 2. Hex Dökümü, Strings & IOC Avcısı (`js/strings.js`)
* **IOC (İhlal Göstergesi) Avcısı:** Dosyanın ilk 5 MB'lık bölümünde geçerli aralık kontrollü **IPv4 adresleri**, **HTTP/HTTPS URL'leri**, **e-posta adresleri** ve şüpheli komut kalıplarını (`powershell`, `cmd.exe`, `/bin/sh`, `wget`, `curl`, `eval(`, `base64`, `SELECT`, `UNION`, `<script`) ayıklar.
* **ASCII Strings Çıkarıcı:** Ham baytlardan yazdırılabilir ASCII karakter dizelerini (0x20–0x7E) ayıklar; minimum uzunluk seçimi (4, 6, 8, 12), anlık kelime filtreleme ve `.txt` olarak dışa aktarma desteği sunar.
* **Sayfalamalı Hex Viewer:** Offset, 16 sütunluk büyük harfli HEX görünümü ve yazdırılabilir ASCII karşılıklarını sayfa başına 256 baytlık bloklar halinde sunar; **Header (Başa Git)** ve **EOF / Trailer (Sona Git)** kontrolleriyle dosya sonuna gizlenmiş verilerin incelenmesini kolaylaştırır.

### 3. Saf JS Binary EXIF & GPS Okuyucu (`js/exif.js`)
* **Kütüphanesiz Binary Ayrıştırma:** Harici EXIF kütüphanesi kullanmadan `DataView` ile JPEG (`0xFFE1 APP1 / TIFF` Little-Endian `II` ve Big-Endian `MM`) ve PNG (`IHDR`, `tEXt`, `tIME`, `eXIf`) üst verilerini okur.
* **Kamera & Yazılım İzleri:** Cihaz marka/modeli, düzenleme yazılımı (`Software`), orijinal çekim zaman damgası (`DateTimeOriginal`), diyafram, ISO, odak uzaklığı ve pozlama bilgilerini listeler.
* **GPS Konum Çözümleme:** Derece/Dakika/Saniye (DMS) formatındaki GPS etiketlerini ondalık dereceye (Decimal Degrees) dönüştürerek **Google Maps** ve **OpenStreetMap** üzerinde doğrudan konum görüntüleme imkânı verir.

### 4. Log Analizi & Rapor Dışa Aktarma (`js/logAnalyzer.js`)
* **KPI & Trafik Özeti:** Toplam satır, benzersiz kaynak IP, şüpheli/saldırı satırı sayısı ve HTTP 4xx/5xx hata istatistiklerini özetler; en aktif ilk 5 IP adresini (Top Talkers) ve 2xx/3xx/4xx/5xx dağılımını görselleştirir.
* **Saldırı İmzası & Anomali Motoru:** Apache/Nginx erişim logları ve SSH/Syslog kayıtlarında **SQL Injection**, **Path Traversal / LFI**, **Komut Enjeksiyonu**, **XSS** ve **Yetkisiz Erişim / Tarama** girişimlerini kritik/yüksek/orta seviyelerine göre sınıflandırır.
* **Yerleşik Demo & Raporlama:** Dosya yüklemeden test edilebilen örnek saldırı logu demosu içerir; analiz sonuçlarını **Markdown (`.md`)** ve **JSON (`.json`)** formatında indirilebilir adli triyaj raporuna dönüştürür.

---

## 🛠️ Kullanılan Teknolojiler

* **Zero-Build Frontend:** Saf HTML5, CSS3 (CSS Custom Properties, Grid/Flexbox) ve ES5/ES6 uyumlu Vanilla JavaScript (Modül paketleyici veya transpiler gerektirmez).
* **Web Crypto API (`crypto.subtle`):** Donanım hızlandırmalı yerel SHA-1 ve SHA-256 özet hesaplaması.
* **Binary Data APIs (`ArrayBuffer`, `Uint8Array`, `DataView`):** Bayt düzeyinde dosya imzası kontrolü, endianness duyarlı TIFF/EXIF tablosu okuma ve Hex dökümü üretimi.
* **File & Blob API (`FileReader`, `Blob`, `URL.createObjectURL`):** Tarayıcı içi yerel dosya okuma, görsel önizleme ve istemci taraflı rapor/veri indirme.
* **Olay Güdümlü Modüler Mimari:** `triage:fileLoaded` ve `triage:fileCleared` özel DOM olayları üzerinden birbirinden bağımsız çalışan gevşek bağlı (loosely coupled) modül yapısı.

---

## 📁 Klasör Mimarisi

```text
triage-kit/
├── index.html          # Uygulama ana arayüzü, sekme yapısı ve betik yükleme sırası
├── css/
│   └── style.css       # Koyu siber güvenlik teması, durum rozetleri ve mobil uyumlu stiller
├── js/
│   ├── main.js         # Sürükle-bırak dosya yönetimi, global durum ve özel DOM olay yayını
│   ├── integrity.js    # Saf JS MD5, Web Crypto SHA-1/256, hash doğrulama ve Magic Bytes analizi
│   ├── strings.js      # Regex tabanlı IOC avcısı, ASCII strings çıkarıcı ve sayfalamalı Hex Viewer
│   ├── exif.js         # Saf DataView tabanlı binary JPEG/PNG EXIF ve GPS koordinat çözümleyici
│   └── logAnalyzer.js  # Log anomali/saldırı tespiti, demo modu ve .md / .json rapor dışa aktarıcı
└── README.md           # Proje dokümantasyonu
