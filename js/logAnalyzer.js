/**
 * Adli Bilişim & Triyaj Aracı (Forensic Triage Kit)
 * Faz 5: Log Analizi ve Rapor Dışa Aktarma Modülü
 *
 * Not: Çevrimdışı (file://) uyumluluğu için ES6 module veya harici kütüphane
 * kullanılmamıştır. window.TriageApp ve özel DOM olayları ile çalışır.
 */

(function () {
  'use strict';

  var PANEL_ID = 'tab-logs';
  var MAX_SCAN_LINES = 50000;
  var MAX_RENDER_FINDINGS = 500;

  // =========================================================================
  // Yerleşik Örnek Saldırı Logu (Apache Access + SSH Auth Karışık Demo Verisi)
  // =========================================================================
  var DEMO_LOG_FILENAME = 'ornek_saldiri_sunucu.log (Demo)';
  var DEMO_LOG_CONTENT = [
    '192.168.1.45 - - [16/Dec/2026:14:10:02 +0300] "GET /index.html HTTP/1.1" 200 4512 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"',
    '192.168.1.45 - - [16/Dec/2026:14:10:05 +0300] "GET /assets/css/app.css HTTP/1.1" 200 18920 "http://hedef-sunucu.local/" "Mozilla/5.0"',
    '10.0.0.88 - - [16/Dec/2026:14:11:14 +0300] "GET /old-login HTTP/1.1" 301 312 "-" "curl/8.4.0"',
    '185.220.101.34 - - [16/Dec/2026:14:12:01 +0300] "GET /.env HTTP/1.1" 404 518 "-" "python-requests/2.31.0"',
    '185.220.101.34 - - [16/Dec/2026:14:12:03 +0300] "GET /phpmyadmin/index.php HTTP/1.1" 404 524 "-" "python-requests/2.31.0"',
    '185.220.101.34 - - [16/Dec/2026:14:12:07 +0300] "POST /wp-login.php HTTP/1.1" 403 419 "-" "python-requests/2.31.0"',
    '45.133.1.92 - - [16/Dec/2026:14:13:20 +0300] "GET /urunler.php?id=12%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500 1204 "-" "sqlmap/1.8"',
    '45.133.1.92 - - [16/Dec/2026:14:13:25 +0300] "POST /api/login HTTP/1.1" 200 284 "-" "sqlmap/1.8" payload="admin\' OR \'1\'=\'1"',
    '45.133.1.92 - - [16/Dec/2026:14:13:31 +0300] "GET /search.php?q=%27%20and%20(select%20sleep(5))-- HTTP/1.1" 500 980 "-" "sqlmap/1.8"',
    '91.240.118.172 - - [16/Dec/2026:14:15:10 +0300] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403 612 "-" "Mozilla/5.0"',
    '91.240.118.172 - - [16/Dec/2026:14:15:18 +0300] "GET /view?tpl=%2e%2e%2f%2e%2e%2fwindows%2fwin.ini HTTP/1.1" 404 510 "-" "Mozilla/5.0"',
    '203.0.113.77 - - [16/Dec/2026:14:16:44 +0300] "POST /api/ping HTTP/1.1" 500 742 "-" "curl/8.1.2" body="host=127.0.0.1 | whoami; cat /etc/shadow"',
    '203.0.113.77 - - [16/Dec/2026:14:16:51 +0300] "GET /forum/comment?msg=<script>alert(document.cookie)</script> HTTP/1.1" 200 3180 "-" "Mozilla/5.0"',
    '198.51.100.14 - - [16/Dec/2026:14:17:09 +0300] "GET /profile?avatar=x%22%20onerror=alert(1)%20%3cscript%3e HTTP/1.1" 400 390 "-" "Mozilla/5.0"',
    'Dec 16 14:18:01 srv-prod sshd[24811]: Failed password for invalid user admin from 185.220.101.34 port 51922 ssh2',
    'Dec 16 14:18:04 srv-prod sshd[24815]: Failed password for root from 185.220.101.34 port 51928 ssh2',
    '192.168.1.10 - - [16/Dec/2026:14:19:00 +0300] "GET /healthz HTTP/1.1" 200 64 "-" "kube-probe/1.29"'
  ].join('\n');

  // =========================================================================
  // Saldırı İmzası Kural Setleri (Büyük / Küçük Harf Duyarsız)
  // =========================================================================
  var THREAT_RULES = [
    {
      id: 'sqli',
      category: 'SQL Injection',
      severity: 'Kritik',
      priority: 3,
      check: function (lowerLine) {
        var literals = [
          'union select',
          "' or '1'='1",
          'or 1=1',
          'information_schema',
          'sleep(',
          'benchmark('
        ];
        for (var i = 0; i < literals.length; i++) {
          if (lowerLine.indexOf(literals[i]) !== -1) {
            return literals[i];
          }
        }
        if (lowerLine.indexOf('%27') !== -1 && lowerLine.indexOf('select') !== -1) {
          return '%27 + select';
        }
        return null;
      }
    },
    {
      id: 'lfi',
      category: 'Path Traversal / LFI',
      severity: 'Kritik',
      priority: 3,
      check: function (lowerLine) {
        var literals = [
          '../',
          '..\\',
          '%2e%2e',
          '/etc/passwd',
          '/etc/shadow',
          'win.ini'
        ];
        for (var i = 0; i < literals.length; i++) {
          if (lowerLine.indexOf(literals[i]) !== -1) {
            return literals[i];
          }
        }
        return null;
      }
    },
    {
      id: 'cmdi',
      category: 'Komut Enjeksiyonu',
      severity: 'Kritik',
      priority: 3,
      check: function (lowerLine) {
        var literals = [
          '; cat ',
          '| whoami',
          '$(',
          '/bin/sh',
          '/bin/bash',
          'cmd.exe',
          'powershell'
        ];
        for (var i = 0; i < literals.length; i++) {
          if (lowerLine.indexOf(literals[i]) !== -1) {
            return literals[i];
          }
        }
        return null;
      }
    },
    {
      id: 'xss',
      category: 'XSS Girişimi',
      severity: 'Yüksek',
      priority: 2,
      check: function (lowerLine) {
        var literals = [
          '<script',
          '%3cscript',
          'onerror=',
          'onload=',
          'javascript:'
        ];
        for (var i = 0; i < literals.length; i++) {
          if (lowerLine.indexOf(literals[i]) !== -1) {
            return literals[i];
          }
        }
        return null;
      }
    },
    {
      id: 'scan',
      category: 'Yetkisiz Erişim / Tarama',
      severity: 'Orta',
      priority: 1,
      check: function (lowerLine) {
        var literals = [
          'failed password',
          'invalid user',
          'wp-login.php',
          '/.env',
          'phpmyadmin',
          '/admin'
        ];
        for (var i = 0; i < literals.length; i++) {
          if (lowerLine.indexOf(literals[i]) !== -1) {
            return literals[i];
          }
        }
        return null;
      }
    }
  ];

  // Modül içi aktif analiz raporu ve filtre durumu
  var moduleState = {
    report: null,
    activeSeverityFilter: 'Tümü',
    searchQuery: '',
    isDemoMode: false
  };

  // =========================================================================
  // Yardımcı Fonksiyonlar (XSS Güvenliği, İkili Dosya Kontrolü, IPv4)
  // =========================================================================

  /**
   * Log satırlarını ve dosya verilerini güvenli şekilde HTML encode eder (XSS önlemi).
   * @param {*} str
   * @returns {string}
   */
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Dosyanın ikili (binary) formatta olup olmadığını kontrol eder.
   * İlk 1024 baytta 0x00 null byte, bilinen binary sihirli baytlar veya binary MIME kontrolü yapar.
   * @param {File} file
   * @param {Uint8Array} bytes
   * @returns {boolean}
   */
  function isBinaryContent(file, bytes) {
    if (!bytes || bytes.length === 0) {
      return false;
    }

    // 1. Bilinen ikili dosya sihirli baytları (PNG, JPEG, GIF, PDF, ZIP, EXE, ELF, SQLite, PCAP vb.)
    if (bytes.length >= 4) {
      // JPEG (FF D8 FF)
      if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return true;
      // PNG (89 50 4E 47)
      if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return true;
      // GIF (47 49 46 38)
      if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) return true;
      // PDF (25 50 44 46)
      if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) return true;
      // ZIP / DOCX / APK / JAR (50 4B 03 04)
      if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) return true;
      // Windows PE / EXE / DLL (4D 5A)
      if (bytes[0] === 0x4d && bytes[1] === 0x5a) return true;
      // Linux ELF (7F 45 4C 46)
      if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return true;
      // GZIP (1F 8B)
      if (bytes[0] === 0x1f && bytes[1] === 0x8b) return true;
      // PCAP / PCAPNG
      if (
        (bytes[0] === 0xd4 && bytes[1] === 0xc3 && bytes[2] === 0xb2 && bytes[3] === 0xa1) ||
        (bytes[0] === 0xa1 && bytes[1] === 0xb2 && bytes[2] === 0xc3 && bytes[3] === 0xd4) ||
        (bytes[0] === 0x0a && bytes[1] === 0x0d && bytes[2] === 0x0d && bytes[3] === 0x0a)
      ) {
        return true;
      }
    }

    // 2. MIME türü kontrolü
    if (file && file.type) {
      var mime = file.type.toLowerCase();
      if (
        mime.indexOf('image/') === 0 ||
        mime.indexOf('video/') === 0 ||
        mime.indexOf('audio/') === 0 ||
        mime === 'application/pdf' ||
        mime === 'application/zip' ||
        mime === 'application/x-msdownload' ||
        mime === 'application/octet-stream'
      ) {
        return true;
      }
    }

    // 3. İlk 1024 baytta 0x00 (null byte) veya yoğun yazdırılamayan kontrol karakteri kontrolü
    var inspectLen = Math.min(1024, bytes.length);
    var controlCount = 0;

    for (var i = 0; i < inspectLen; i++) {
      var b = bytes[i];
      if (b === 0x00) {
        return true;
      }
      if (b < 0x09 || (b > 0x0d && b < 0x20 && b !== 0x1b)) {
        controlCount++;
      }
    }

    if (controlCount / inspectLen > 0.1) {
      return true;
    }

    return false;
  }

  /**
   * ArrayBuffer'ı UTF-8 metne dönüştürür.
   * @param {ArrayBuffer} buffer
   * @returns {string}
   */
  function decodeBufferToText(buffer) {
    if (typeof TextDecoder !== 'undefined') {
      try {
        var decoder = new TextDecoder('utf-8', { fatal: false });
        return decoder.decode(buffer);
      } catch (e) {
        // Yedek döngüye geç
      }
    }

    var bytes = new Uint8Array(buffer);
    var chunkSize = 8192;
    var parts = [];
    for (var i = 0; i < bytes.length; i += chunkSize) {
      var sub = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
      parts.push(String.fromCharCode.apply(null, sub));
    }
    return parts.join('');
  }

  /**
   * Satır içerisinden birincil kaynak IPv4 adresini ayıklar (0-255 aralığı doğrulanmış).
   * @param {string} line
   * @returns {string|null}
   */
  function extractSourceIpFromLine(line) {
    var ipv4Pattern = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}';

    // 1. Öncelik: Satır başındaki istemci IP adresi (Apache / Nginx access log)
    var leadingRegex = new RegExp('^\\s*(' + ipv4Pattern + ')(?=$|[^0-9.])');
    var leadingMatch = leadingRegex.exec(line);
    if (leadingMatch) {
      return leadingMatch[1];
    }

    // 2. Öncelik: SSH / Syslog "from <IP>" kalıbı
    var fromRegex = new RegExp('\\bfrom\\s+(' + ipv4Pattern + ')(?=$|[^0-9.])', 'i');
    var fromMatch = fromRegex.exec(line);
    if (fromMatch) {
      return fromMatch[1];
    }

    // 3. Yedek: Satırdaki ilk geçerli IPv4 adresi
    var anyRegex = new RegExp('(?:^|[^0-9.])(' + ipv4Pattern + ')(?=$|[^0-9.])');
    var anyMatch = anyRegex.exec(line);
    return anyMatch ? anyMatch[1] : null;
  }

  /**
   * Satır içerisinden HTTP durum kodunu (200, 301, 403, 404, 500 vb.) çıkarır.
   * @param {string} line
   * @returns {number|null}
   */
  function extractHttpStatusCode(line) {
    // Standart Apache/Nginx: "GET /path HTTP/1.1" 200 1234
    var clfMatch = /"\s+([1-5]\d{2})(?:\s|$)/.exec(line);
    if (clfMatch) {
      return parseInt(clfMatch[1], 10);
    }

    // Anahtar=değer veya boşlukla ayrılmış durum kodu kalıbı
    var tokenMatch = /(?:status[=:\s]+|\s)([2-5]\d{2})(?=\s|$)/i.exec(line);
    if (tokenMatch) {
      return parseInt(tokenMatch[1], 10);
    }

    return null;
  }

  // =========================================================================
  // Ana Log Analiz Motoru
  // =========================================================================

  /**
   * Metin tabanlı log içeriğini analiz ederek yapılandırılmış rapor nesnesi üretir.
   * @param {string} rawText
   * @param {string} fileName
   * @param {boolean} isDemo
   * @returns {Object}
   */
  function analyzeLogText(rawText, fileName, isDemo) {
    var normalized = String(rawText || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    var allLines = normalized.split('\n');

    // Sondaki tamamen boş tek satırı toplam satır şişirmemesi için çıkar
    if (allLines.length > 0 && allLines[allLines.length - 1] === '') {
      allLines.pop();
    }

    var totalLinesInFile = allLines.length;
    var truncated = totalLinesInFile > MAX_SCAN_LINES;
    var linesToScan = truncated ? allLines.slice(0, MAX_SCAN_LINES) : allLines;

    var ipCounts = Object.create(null);
    var statusBuckets = {
      '2xx': 0,
      '3xx': 0,
      '4xx': 0,
      '5xx': 0
    };
    var httpErrorCount = 0;
    var findings = [];
    var severityCounts = {
      Kritik: 0,
      Yüksek: 0,
      Orta: 0
    };

    for (var i = 0; i < linesToScan.length; i++) {
      var line = linesToScan[i];
      if (!line || line.trim() === '') continue;

      var lineNumber = i + 1;
      var sourceIp = extractSourceIpFromLine(line);

      if (sourceIp) {
        ipCounts[sourceIp] = (ipCounts[sourceIp] || 0) + 1;
      }

      // HTTP Durum Kodu Analizi
      var statusCode = extractHttpStatusCode(line);
      if (statusCode !== null) {
        if (statusCode >= 200 && statusCode < 300) {
          statusBuckets['2xx']++;
        } else if (statusCode >= 300 && statusCode < 400) {
          statusBuckets['3xx']++;
        } else if (statusCode >= 400 && statusCode < 500) {
          statusBuckets['4xx']++;
          httpErrorCount++;
        } else if (statusCode >= 500 && statusCode < 600) {
          statusBuckets['5xx']++;
          httpErrorCount++;
        }
      }

      // Saldırı İmzası & Anomali Taraması
      var lowerLine = line.toLowerCase();
      var matchedCategories = [];
      var matchedSignatures = [];
      var highestSeverity = null;
      var highestPriority = 0;

      for (var r = 0; r < THREAT_RULES.length; r++) {
        var rule = THREAT_RULES[r];
        var sigHit = rule.check(lowerLine);
        if (sigHit !== null) {
          matchedCategories.push(rule.category);
          matchedSignatures.push(sigHit);
          if (rule.priority > highestPriority) {
            highestPriority = rule.priority;
            highestSeverity = rule.severity;
          }
        }
      }

      if (highestSeverity !== null) {
        severityCounts[highestSeverity]++;
        findings.push({
          lineNumber: lineNumber,
          severity: highestSeverity,
          categories: matchedCategories,
          signatures: matchedSignatures,
          sourceIp: sourceIp || 'Bilinmiyor',
          rawLine: line
        });
      }
    }

    // Benzersiz IP sayısı ve Top 5 Aktif IP (Top Talkers) sıralaması
    var uniqueIps = Object.keys(ipCounts);
    var sortedIps = uniqueIps
      .map(function (ip) {
        return {
          ip: ip,
          count: ipCounts[ip]
        };
      })
      .sort(function (a, b) {
        return b.count - a.count;
      });

    var top5Ips = sortedIps.slice(0, 5).map(function (entry) {
      var pct = linesToScan.length > 0 ? (entry.count / linesToScan.length) * 100 : 0;
      return {
        ip: entry.ip,
        count: entry.count,
        percentage: Number(pct.toFixed(1))
      };
    });

    var nowStr = new Date().toLocaleString('tr-TR', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });

    return {
      fileName: fileName,
      isDemo: Boolean(isDemo),
      analysisDate: nowStr,
      analysisTimestampIso: new Date().toISOString(),
      totalLines: linesToScan.length,
      totalLinesInFile: totalLinesInFile,
      truncated: truncated,
      uniqueIpCount: uniqueIps.length,
      suspiciousLineCount: findings.length,
      httpErrorCount: httpErrorCount,
      statusBuckets: statusBuckets,
      top5Ips: top5Ips,
      severityCounts: severityCounts,
      findings: findings
    };
  }

  // =========================================================================
  // Rapor Dışa Aktarma (.md ve .json Blob İndirme)
  // =========================================================================

  /**
   * Analiz raporunu yapılandırılmış Markdown (.md) formatında indirir.
   */
  function exportReportAsMarkdown() {
    var report = moduleState.report;
    if (!report) return;

    var md = [];
    md.push('# Adli Bilişim Triyaj - Log Analiz Raporu');
    md.push('');
    md.push('- **İncelenen Dosya:** `' + report.fileName + '`');
    md.push('- **Analiz Tarihi:** ' + report.analysisDate);
    md.push('- **Tarama Kapsamı:** ' + report.totalLines.toLocaleString('tr-TR') + ' satır' + (report.truncated ? ' (İlk 50.000 satır sınırı uygulandı)' : ''));
    md.push('');

    md.push('## 1. Özet KPI İstatistikleri');
    md.push('');
    md.push('| Metrik | Değer |');
    md.push('| :--- | :--- |');
    md.push('| Toplam Taranan Satır | ' + report.totalLines + ' |');
    md.push('| Benzersiz Kaynak IP | ' + report.uniqueIpCount + ' |');
    md.push('| Tespit Edilen Şüpheli / Saldırı Satırı | ' + report.suspiciousLineCount + ' |');
    md.push('| HTTP Hata Kayıtları (4xx + 5xx) | ' + report.httpErrorCount + ' |');
    md.push('| HTTP Durum Dağılımı | 2xx: ' + report.statusBuckets['2xx'] + ' / 3xx: ' + report.statusBuckets['3xx'] + ' / 4xx: ' + report.statusBuckets['4xx'] + ' / 5xx: ' + report.statusBuckets['5xx'] + ' |');
    md.push('');

    md.push('## 2. En Aktif Kaynak IP Adresleri (Top 5 Talkers)');
    md.push('');
    if (report.top5Ips.length === 0) {
      md.push('_Log dosyasında geçerli IPv4 adresi tespit edilmedi._');
    } else {
      md.push('| Sıra | Kaynak IP | İstek Sayısı | Oran (%) |');
      md.push('| :--- | :--- | :--- | :--- |');
      for (var i = 0; i < report.top5Ips.length; i++) {
        var item = report.top5Ips[i];
        md.push('| ' + (i + 1) + ' | `' + item.ip + '` | ' + item.count + ' | %' + item.percentage + ' |');
      }
    }
    md.push('');

    md.push('## 3. Tespit Edilen Saldırı İmzaları ve Anomaliler (' + report.findings.length + ' Bulgu)');
    md.push('');
    if (report.findings.length === 0) {
      md.push('_Kural setleriyle eşleşen şüpheli bir kayıt bulunamadı._');
    } else {
      md.push('| Satır # | Seviye | Tehdit Kategorisi | Kaynak IP | Eşleşen İmza | Ham Log Satırı |');
      md.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
      for (var j = 0; j < report.findings.length; j++) {
        var f = report.findings[j];
        var safeRaw = f.rawLine.replace(/\|/g, '\\|').replace(/`/g, "'");
        var safeSigs = f.signatures.join(', ').replace(/\|/g, '\\|').replace(/`/g, "'");
        md.push(
          '| ' + f.lineNumber +
          ' | **' + f.severity + '**' +
          ' | ' + f.categories.join(', ') +
          ' | `' + f.sourceIp + '`' +
          ' | `' + safeSigs + '`' +
          ' | `' + safeRaw + '` |'
        );
      }
    }

    var safeBaseName = sanitizeDownloadFilename(report.fileName);
    triggerBlobDownload(md.join('\n'), safeBaseName + '_triyaj_raporu.md', 'text/markdown;charset=utf-8');
  }

  /**
   * Analiz raporunu yapılandırılmış JSON (.json) formatında indirir.
   */
  function exportReportAsJson() {
    var report = moduleState.report;
    if (!report) return;

    var payload = {
      arac: 'Adli Bilişim Triyaj Aracı (Forensic Triage Kit)',
      modul: 'Log Analizi & Anomali Tespiti',
      incelenenDosya: report.fileName,
      demoModu: report.isDemo,
      analizTarihi: report.analysisDate,
      analizTarihiISO: report.analysisTimestampIso,
      ozetKPI: {
        toplamSatir: report.totalLines,
        benzersizKaynakIP: report.uniqueIpCount,
        supheliSaldiriSatiri: report.suspiciousLineCount,
        httpHataKayitlari: report.httpErrorCount,
        seviyeDagilimi: report.severityCounts,
        httpDurumDagilimi: report.statusBuckets
      },
      enAktifIPLer: report.top5Ips,
      tespitEdilenBulgular: report.findings.map(function (f) {
        return {
          satirNo: f.lineNumber,
          seviye: f.severity,
          tehditKategorileri: f.categories,
          eslesenImzalar: f.signatures,
          kaynakIP: f.sourceIp,
          logSatiri: f.rawLine
        };
      })
    };

    var safeBaseName = sanitizeDownloadFilename(report.fileName);
    triggerBlobDownload(JSON.stringify(payload, null, 2), safeBaseName + '_triyaj_raporu.json', 'application/json;charset=utf-8');
  }

  function sanitizeDownloadFilename(name) {
    return String(name || 'log_analizi')
      .replace(/\s*\(Demo\)\s*/gi, '')
      .replace(/\.[^/.]+$/, '')
      .replace(/[^a-zA-Z0-9_-]/g, '_')
      .replace(/_+/g, '_');
  }

  function triggerBlobDownload(content, filename, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  // =========================================================================
  // Arayüz Render & Filtreleme Fonksiyonları
  // =========================================================================

  /**
   * Dosya yokken veya binary dosya yüklendiğinde gösterilen bilgilendirme + Demo kartı.
   * @param {boolean} isBinaryReason - Yüklenen dosyanın ikili formatta olması nedeniyle mi gösteriliyor
   */
  function renderLogPromptCard(isBinaryReason) {
    var panel = document.getElementById(PANEL_ID);
    if (!panel) return;

    moduleState.report = null;
    moduleState.activeSeverityFilter = 'Tümü';
    moduleState.searchQuery = '';
    moduleState.isDemoMode = false;

    var binaryWarningHtml = isBinaryReason
      ? '<span class="log-prompt-badge log-badge-warn mono">İKİLİ (BINARY) DOSYA TESPİT EDİLDİ</span>'
      : '<span class="log-prompt-badge mono">[MODÜL: LOG ANALİZİ]</span>';

    panel.innerHTML =
      '<div class="log-prompt-card">' +
        binaryWarningHtml +
        '<p class="log-prompt-text">Log analizi için .log veya .txt formatında bir sunucu/sistem kayıt dosyası yükleyin.</p>' +
        '<p class="log-prompt-subtext">Apache/Nginx erişim kayıtları, SSH/Syslog kimlik doğrulama logları ve düz metin olay günlükleri desteklenir.</p>' +
        '<div class="log-prompt-actions">' +
          '<button type="button" id="btn-start-log-demo" class="btn-log-demo">' +
            'Örnek Saldırı Logu ile Demo Başlat' +
          '</button>' +
        '</div>' +
      '</div>';

    var demoBtn = document.getElementById('btn-start-log-demo');
    if (demoBtn) {
      demoBtn.addEventListener('click', function () {
        var demoReport = analyzeLogText(DEMO_LOG_CONTENT, DEMO_LOG_FILENAME, true);
        moduleState.report = demoReport;
        moduleState.activeSeverityFilter = 'Tümü';
        moduleState.searchQuery = '';
        moduleState.isDemoMode = true;
        renderLogAnalysisDashboard(demoReport);
      });
    }
  }

  /**
   * Seviye sınıfını döndürür.
   * @param {string} severity
   * @returns {string}
   */
  function getSeverityCssClass(severity) {
    if (severity === 'Kritik') return 'sev-critical';
    if (severity === 'Yüksek') return 'sev-high';
    return 'sev-medium';
  }

  /**
   * Bulgular tablosunu seçili seviye ve metin aramasına göre günceller.
   */
  function updateFindingsTable() {
    var tbodyEl = document.getElementById('log-findings-tbody');
    var filterInfoEl = document.getElementById('log-filter-summary');
    if (!tbodyEl || !moduleState.report) return;

    var allFindings = moduleState.report.findings;
    var activeSev = moduleState.activeSeverityFilter;
    var query = moduleState.searchQuery.toLowerCase();

    var filtered = allFindings.filter(function (item) {
      if (activeSev !== 'Tümü' && item.severity !== activeSev) {
        return false;
      }
      if (query) {
        var haystack = (
          item.rawLine + ' ' +
          item.sourceIp + ' ' +
          item.categories.join(' ') + ' ' +
          item.severity
        ).toLowerCase();
        if (haystack.indexOf(query) === -1) {
          return false;
        }
      }
      return true;
    });

    if (filterInfoEl) {
      if (filtered.length > MAX_RENDER_FINDINGS) {
        filterInfoEl.textContent =
          'Eşleşen ' + filtered.length.toLocaleString('tr-TR') + ' bulgudan ilk ' + MAX_RENDER_FINDINGS + ' gösteriliyor (Tümü rapora dahil edilir)';
      } else {
        filterInfoEl.textContent = 'Gösterilen bulgu sayısı: ' + filtered.length.toLocaleString('tr-TR');
      }
    }

    if (filtered.length === 0) {
      tbodyEl.innerHTML =
        '<tr>' +
          '<td colspan="4" class="log-table-empty mono">' +
            (allFindings.length === 0
              ? 'Bu log dosyasında saldırı imzası veya anomali tespit edilmedi.'
              : 'Seçilen filtre veya arama kriterine uyan bulgu bulunamadı.') +
          '</td>' +
        '</tr>';
      return;
    }

    var renderSlice = filtered.slice(0, MAX_RENDER_FINDINGS);
    var rowsHtml = renderSlice.map(function (f) {
      var sevClass = getSeverityCssClass(f.severity);
      var catBadges = f.categories
        .map(function (cat) {
          return '<span class="threat-cat-tag">' + escapeHtml(cat) + '</span>';
        })
        .join(' ');

      return (
        '<tr class="log-finding-row">' +
          '<td class="log-td-line mono">#' + f.lineNumber + '</td>' +
          '<td class="log-td-threat">' +
            '<div class="threat-cell-wrap">' +
              '<span class="sev-badge ' + sevClass + '">' + escapeHtml(f.severity) + '</span>' +
              catBadges +
            '</div>' +
          '</td>' +
          '<td class="log-td-ip mono">' + escapeHtml(f.sourceIp) + '</td>' +
          '<td class="log-td-raw mono">' + escapeHtml(f.rawLine) + '</td>' +
        '</tr>'
      );
    });

    tbodyEl.innerHTML = rowsHtml.join('');
  }

  /**
   * Tam log analiz panosunu (KPI kartları, Top 5 IP, HTTP Durum Dağılımı, Bulgular Tablosu ve İndirme butonları) render eder.
   * @param {Object} report
   */
  function renderLogAnalysisDashboard(report) {
    var panel = document.getElementById(PANEL_ID);
    if (!panel || !report) return;

    // Top 5 IP HTML
    var topIpsHtml = '';
    if (report.top5Ips.length === 0) {
      topIpsHtml = '<p class="log-empty-note">Kayıtlarda IPv4 adresi tespit edilmedi.</p>';
    } else {
      var maxCount = report.top5Ips[0].count || 1;
      topIpsHtml =
        '<div class="top-ips-list">' +
        report.top5Ips
          .map(function (item) {
            var barWidth = Math.max(6, Math.round((item.count / maxCount) * 100));
            return (
              '<div class="top-ip-item">' +
                '<div class="top-ip-meta">' +
                  '<span class="top-ip-addr mono">' + escapeHtml(item.ip) + '</span>' +
                  '<span class="top-ip-stats mono">' + item.count + ' istek (%' + item.percentage + ')</span>' +
                '</div>' +
                '<div class="top-ip-bar-bg">' +
                  '<div class="top-ip-bar-fill" style="width: ' + barWidth + '%;"></div>' +
                '</div>' +
              '</div>'
            );
          })
          .join('') +
        '</div>';
    }

    // HTTP Durum Kodları Dağılımı HTML
    var s2 = report.statusBuckets['2xx'];
    var s3 = report.statusBuckets['3xx'];
    var s4 = report.statusBuckets['4xx'];
    var s5 = report.statusBuckets['5xx'];
    var totalHttp = s2 + s3 + s4 + s5;

    var httpStatusHtml =
      '<div class="http-status-grid">' +
        '<div class="http-badge-card http-2xx">' +
          '<span class="http-code-label mono">2xx Başarılı</span>' +
          '<span class="http-code-count mono">' + s2.toLocaleString('tr-TR') + '</span>' +
        '</div>' +
        '<div class="http-badge-card http-3xx">' +
          '<span class="http-code-label mono">3xx Yönlendirme</span>' +
          '<span class="http-code-count mono">' + s3.toLocaleString('tr-TR') + '</span>' +
        '</div>' +
        '<div class="http-badge-card http-4xx">' +
          '<span class="http-code-label mono">4xx İstemci Hatası</span>' +
          '<span class="http-code-count mono">' + s4.toLocaleString('tr-TR') + '</span>' +
        '</div>' +
        '<div class="http-badge-card http-5xx">' +
          '<span class="http-code-label mono">5xx Sunucu Hatası</span>' +
          '<span class="http-code-count mono">' + s5.toLocaleString('tr-TR') + '</span>' +
        '</div>' +
      '</div>' +
      (totalHttp === 0
        ? '<p class="log-empty-note" style="margin-top:0.65rem;">Bu log formatında standart HTTP durum kodu tespit edilmedi.</p>'
        : '');

    var demoBannerHtml = report.isDemo
      ? '<span class="log-demo-pill mono">DEMO MODU AKTİF</span>'
      : '';

    var truncationBannerHtml = report.truncated
      ? '<div class="log-truncation-banner">Performans Koruması: Dosya ' +
        report.totalLinesInFile.toLocaleString('tr-TR') +
        ' satır içeriyor. İlk 50.000 satır analiz edildi.</div>'
      : '';

    var cAll = report.findings.length;
    var cKritik = report.severityCounts.Kritik;
    var cYuksek = report.severityCounts.Yüksek;
    var cOrta = report.severityCounts.Orta;

    panel.innerHTML =
      '<div class="log-module-grid">' +
        // Üst Eylem & Rapor Dışa Aktarma Şeridi
        '<div class="log-header-bar">' +
          '<div class="log-source-info">' +
            '<span class="log-source-title mono">' + escapeHtml(report.fileName) + '</span>' +
            demoBannerHtml +
          '</div>' +
          '<div class="log-export-actions">' +
            '<button type="button" id="btn-export-log-md" class="btn-log-export btn-export-md">Raporu İndir (.md)</button>' +
            '<button type="button" id="btn-export-log-json" class="btn-log-export btn-export-json">JSON İndir (.json)</button>' +
          '</div>' +
        '</div>' +

        truncationBannerHtml +

        // 1. Özet İstatistik Kartları (4 KPI Kutusu)
        '<div class="log-kpi-grid">' +
          '<div class="log-kpi-card">' +
            '<span class="kpi-label">Toplam Satır Sayısı</span>' +
            '<span class="kpi-value mono">' + report.totalLines.toLocaleString('tr-TR') + '</span>' +
          '</div>' +
          '<div class="log-kpi-card">' +
            '<span class="kpi-label">Benzersiz Kaynak IP</span>' +
            '<span class="kpi-value kpi-cyan mono">' + report.uniqueIpCount.toLocaleString('tr-TR') + '</span>' +
          '</div>' +
          '<div class="log-kpi-card kpi-card-danger">' +
            '<span class="kpi-label">Şüpheli / Saldırı Satırı</span>' +
            '<span class="kpi-value kpi-danger mono">' + report.suspiciousLineCount.toLocaleString('tr-TR') + '</span>' +
          '</div>' +
          '<div class="log-kpi-card">' +
            '<span class="kpi-label">HTTP Hata Kayıtları (4xx/5xx)</span>' +
            '<span class="kpi-value kpi-warn mono">' + report.httpErrorCount.toLocaleString('tr-TR') + '</span>' +
          '</div>' +
        '</div>' +

        // 2. En Aktif IP'ler (Top Talkers) ve HTTP Durum Dağılımı
        '<div class="log-analytics-split">' +
          '<div class="log-subcard">' +
            '<div class="log-subcard-header">' +
              '<h2 class="log-subcard-title">En Aktif IP\'ler (Top 5 Talkers)</h2>' +
              '<span class="log-subcard-tag mono">KAYNAK TRAFİK</span>' +
            '</div>' +
            topIpsHtml +
          '</div>' +

          '<div class="log-subcard">' +
            '<div class="log-subcard-header">' +
              '<h2 class="log-subcard-title">HTTP Durum Kodları Dağılımı</h2>' +
              '<span class="log-subcard-tag mono">YANIT KODLARI</span>' +
            '</div>' +
            httpStatusHtml +
          '</div>' +
        '</div>' +

        // 3. Saldırı İmzası & Anomali Tespiti Tablosu
        '<div class="log-subcard">' +
          '<div class="log-subcard-header">' +
            '<h2 class="log-subcard-title">Saldırı İmzası &amp; Anomali Tespiti</h2>' +
            '<span id="log-filter-summary" class="log-filter-summary mono"></span>' +
          '</div>' +

          '<div class="log-filter-toolbar">' +
            '<div class="log-sev-filters" role="group" aria-label="Tehdit Seviyesi Filtreleri">' +
              '<button type="button" class="btn-sev-filter active" data-sev="Tümü">Tümü (' + cAll + ')</button>' +
              '<button type="button" class="btn-sev-filter sev-btn-crit" data-sev="Kritik">Kritik (' + cKritik + ')</button>' +
              '<button type="button" class="btn-sev-filter sev-btn-high" data-sev="Yüksek">Yüksek (' + cYuksek + ')</button>' +
              '<button type="button" class="btn-sev-filter sev-btn-med" data-sev="Orta">Orta (' + cOrta + ')</button>' +
            '</div>' +
            '<div class="log-search-wrap">' +
              '<input type="text" id="log-search-input" class="log-search-input mono" placeholder="IP, imza veya log satırı içinde ara..." autocomplete="off" spellcheck="false">' +
            '</div>' +
          '</div>' +

          '<div class="log-table-wrapper">' +
            '<table class="log-findings-table">' +
              '<thead>' +
                '<tr>' +
                  '<th>Satır #</th>' +
                  '<th>Tehdit &amp; Seviye Rozeti</th>' +
                  '<th>Kaynak IP</th>' +
                  '<th>Log Satırı</th>' +
                '</tr>' +
              '</thead>' +
              '<tbody id="log-findings-tbody"></tbody>' +
            '</table>' +
          '</div>' +
        '</div>' +
      '</div>';

    // Export butonları
    var btnMd = document.getElementById('btn-export-log-md');
    var btnJson = document.getElementById('btn-export-log-json');
    if (btnMd) {
      btnMd.addEventListener('click', exportReportAsMarkdown);
    }
    if (btnJson) {
      btnJson.addEventListener('click', exportReportAsJson);
    }

    // Seviye filtre butonları
    var sevButtons = panel.querySelectorAll('.btn-sev-filter');
    sevButtons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        sevButtons.forEach(function (b) {
          b.classList.remove('active');
        });
        btn.classList.add('active');
        moduleState.activeSeverityFilter = btn.getAttribute('data-sev') || 'Tümü';
        updateFindingsTable();
      });
    });

    // Arama kutusu
    var searchInput = document.getElementById('log-search-input');
    if (searchInput) {
      searchInput.addEventListener('input', function () {
        moduleState.searchQuery = searchInput.value.trim();
        updateFindingsTable();
      });
    }

    // Tabloyu ilk kez doldur
    updateFindingsTable();
  }

  /**
   * Yüklenen File ve ArrayBuffer üzerinde log analizini başlatır.
   * @param {File} file
   * @param {ArrayBuffer} buffer
   */
  function runLogAnalysisForFile(file, buffer) {
    if (!file || !buffer) {
      renderLogPromptCard(false);
      return;
    }

    var bytes = new Uint8Array(buffer);
    if (isBinaryContent(file, bytes)) {
      renderLogPromptCard(true);
      return;
    }

    var textContent = decodeBufferToText(buffer);
    var report = analyzeLogText(textContent, file.name, false);

    moduleState.report = report;
    moduleState.activeSeverityFilter = 'Tümü';
    moduleState.searchQuery = '';
    moduleState.isDemoMode = false;

    renderLogAnalysisDashboard(report);
  }

  // =========================================================================
  // Olay Dinleyicileri ve Başlatma
  // =========================================================================

  document.addEventListener('triage:fileLoaded', function (event) {
    var detail = event && event.detail ? event.detail : null;
    if (detail && detail.file && detail.buffer) {
      runLogAnalysisForFile(detail.file, detail.buffer);
    } else if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runLogAnalysisForFile(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  });

  document.addEventListener('triage:fileCleared', function () {
    renderLogPromptCard(false);
  });

  function initLogModule() {
    if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runLogAnalysisForFile(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    } else {
      renderLogPromptCard(false);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initLogModule);
  } else {
    initLogModule();
  }
})();
