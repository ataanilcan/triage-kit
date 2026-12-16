/**
 * Adli Bilişim & Triyaj Aracı (Forensic Triage Kit)
 * Faz 2: Bütünlük (Hash) & Magic Bytes Analiz Modülü
 *
 * Not: Çevrimdışı (file://) uyumluluğu için ES6 module kullanılmamıştır.
 * window.TriageApp durumu ve 'triage:fileLoaded' / 'triage:fileCleared' olayları ile çalışır.
 */

(function () {
  'use strict';

  var PANEL_ID = 'tab-integrity';

  // Modül içi hesaplanan hash değerleri (Hash doğrulama kutusu için)
  var computedHashes = {
    md5: null,
    sha1: null,
    sha256: null
  };

  // =========================================================================
  // Magic Bytes (Dosya İmzası) Sözlüğü
  // =========================================================================
  var MAGIC_SIGNATURES = [
    {
      name: 'PNG Görüntü Dosyası',
      hex: '89 50 4E 47 0D 0A 1A 0A',
      offset: 0,
      bytes: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
      extensions: ['png']
    },
    {
      name: 'SQLite 3 Veritabanı',
      hex: '53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33',
      offset: 0,
      bytes: [0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33],
      extensions: ['db', 'sqlite', 'sqlite3', 'db3', 's3db']
    },
    {
      name: 'RAR Arşivi',
      hex: '52 61 72 21 1A 07',
      offset: 0,
      bytes: [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07],
      extensions: ['rar']
    },
    {
      name: '7-Zip (7z) Arşivi',
      hex: '37 7A BC AF 27 1C',
      offset: 0,
      bytes: [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
      extensions: ['7z']
    },
    {
      name: 'GIF Görüntü Dosyası',
      hex: '47 49 46 38',
      offset: 0,
      bytes: [0x47, 0x49, 0x46, 0x38],
      extensions: ['gif']
    },
    {
      name: 'PDF Belgesi',
      hex: '25 50 44 46',
      offset: 0,
      bytes: [0x25, 0x50, 0x44, 0x46],
      extensions: ['pdf']
    },
    {
      name: 'ZIP Arşivi / Office (DOCX, XLSX) / JAR / APK',
      hex: '50 4B 03 04',
      offset: 0,
      bytes: [0x50, 0x4B, 0x03, 0x04],
      extensions: ['zip', 'docx', 'xlsx', 'pptx', 'jar', 'apk', 'odt', 'ods', 'odp', 'epub', 'ipa']
    },
    {
      name: 'Linux ELF Çalıştırılabilir / Nesne Dosyası',
      hex: '7F 45 4C 46',
      offset: 0,
      bytes: [0x7F, 0x45, 0x4C, 0x46],
      extensions: ['', 'elf', 'so', 'o', 'bin', 'out', 'ko', 'axf']
    },
    {
      name: 'macOS Mach-O İkili Dosyası (Little-Endian 64-bit)',
      hex: 'CF FA ED FE',
      offset: 0,
      bytes: [0xCF, 0xFA, 0xED, 0xFE],
      extensions: ['', 'macho', 'dylib', 'bundle', 'o']
    },
    {
      name: 'macOS Mach-O İkili Dosyası (Big-Endian 64-bit)',
      hex: 'FE ED FA CF',
      offset: 0,
      bytes: [0xFE, 0xED, 0xFA, 0xCF],
      extensions: ['', 'macho', 'dylib', 'bundle', 'o']
    },
    {
      name: 'macOS Mach-O Universal / Fat Binary',
      hex: 'CA FE BA BE',
      offset: 0,
      bytes: [0xCA, 0xFE, 0xBA, 0xBE],
      extensions: ['', 'macho', 'dylib', 'bundle', 'class']
    },
    {
      name: 'MP4 / MOV / QuickTime Medya Dosyası (ftyp)',
      hex: '66 74 79 70 (Offset 4)',
      offset: 4,
      bytes: [0x66, 0x74, 0x79, 0x70],
      extensions: ['mp4', 'mov', 'm4v', 'm4a', '3gp', '3g2', 'qt', 'heic', 'heif']
    },
    {
      name: 'PCAP Ağ Yakalama Dosyası (Little-Endian)',
      hex: 'D4 C3 B2 A1',
      offset: 0,
      bytes: [0xD4, 0xC3, 0xB2, 0xA1],
      extensions: ['pcap', 'cap', 'dmp']
    },
    {
      name: 'PCAP Ağ Yakalama Dosyası (Big-Endian)',
      hex: 'A1 B2 C3 D4',
      offset: 0,
      bytes: [0xA1, 0xB2, 0xC3, 0xD4],
      extensions: ['pcap', 'cap', 'dmp']
    },
    {
      name: 'PCAPNG Yeni Nesil Ağ Yakalama Dosyası',
      hex: '0A 0D 0D 0A',
      offset: 0,
      bytes: [0x0A, 0x0D, 0x0D, 0x0A],
      extensions: ['pcapng', 'pcap']
    },
    {
      name: 'JPEG Görüntü Dosyası',
      hex: 'FF D8 FF',
      offset: 0,
      bytes: [0xFF, 0xD8, 0xFF],
      extensions: ['jpg', 'jpeg', 'jpe', 'jfif']
    },
    {
      name: 'MP3 Ses Dosyası (ID3v2)',
      hex: '49 44 33',
      offset: 0,
      bytes: [0x49, 0x44, 0x33],
      extensions: ['mp3']
    },
    {
      name: 'MP3 Ses Dosyası (MPEG Frame)',
      hex: 'FF FB',
      offset: 0,
      bytes: [0xFF, 0xFB],
      extensions: ['mp3']
    },
    {
      name: 'GZIP Sıkıştırılmış Arşiv',
      hex: '1F 8B',
      offset: 0,
      bytes: [0x1F, 0x8B],
      extensions: ['gz', 'gzip', 'tgz']
    },
    {
      name: 'Windows PE / EXE / DLL Çalıştırılabilir Dosya',
      hex: '4D 5A',
      offset: 0,
      bytes: [0x4D, 0x5A],
      extensions: ['exe', 'dll', 'sys', 'scr', 'ocx', 'cpl', 'msi', 'efi', 'com']
    }
  ];

  // =========================================================================
  // Saf JavaScript MD5 Uygulaması (RFC 1321 Uyumlu, Sıfır Bağımlılık)
  // =========================================================================
  var MD5_SHIFTS = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  ];

  var MD5_K = new Uint32Array(64);
  for (var ki = 0; ki < 64; ki++) {
    MD5_K[ki] = Math.floor(Math.abs(Math.sin(ki + 1)) * 0x100000000) >>> 0;
  }

  /**
   * ArrayBuffer veya Uint8Array girdisinden küçük harfli 32 karakterlik MD5 hex üretir.
   * @param {ArrayBuffer|Uint8Array} input
   * @returns {string}
   */
  function computeMD5(input) {
    var src = input instanceof Uint8Array ? input : new Uint8Array(input);
    var origLen = src.length;

    // RFC 1321 dolgulama (padding) uzunluğu hesabı
    var rem = origLen % 64;
    var padZeroLen = rem < 56 ? 56 - rem - 1 : 120 - rem - 1;
    var totalLen = origLen + 1 + padZeroLen + 8;

    var padded = new Uint8Array(totalLen);
    padded.set(src, 0);
    padded[origLen] = 0x80;

    // Orijinal bit uzunluğunu 64-bit little-endian olarak sona yaz
    var bitLenLow = (origLen << 3) >>> 0;
    var bitLenHigh = (origLen >>> 29) >>> 0;
    var view = new DataView(padded.buffer);
    view.setUint32(totalLen - 8, bitLenLow, true);
    view.setUint32(totalLen - 4, bitLenHigh, true);

    var a0 = 0x67452301;
    var b0 = 0xefcdab89;
    var c0 = 0x98badcfe;
    var d0 = 0x10325476;

    var M = new Uint32Array(16);

    for (var offset = 0; offset < totalLen; offset += 64) {
      for (var j = 0; j < 16; j++) {
        M[j] = view.getUint32(offset + j * 4, true);
      }

      var A = a0;
      var B = b0;
      var C = c0;
      var D = d0;

      for (var i = 0; i < 64; i++) {
        var F, g;
        if (i < 16) {
          F = (B & C) | (~B & D);
          g = i;
        } else if (i < 32) {
          F = (D & B) | (~D & C);
          g = (5 * i + 1) % 16;
        } else if (i < 48) {
          F = B ^ C ^ D;
          g = (3 * i + 5) % 16;
        } else {
          F = C ^ (B | ~D);
          g = (7 * i) % 16;
        }

        F = (F + A + MD5_K[i] + M[g]) >>> 0;
        A = D;
        D = C;
        C = B;
        var s = MD5_SHIFTS[i];
        B = (B + ((F << s) | (F >>> (32 - s)))) >>> 0;
      }

      a0 = (a0 + A) >>> 0;
      b0 = (b0 + B) >>> 0;
      c0 = (c0 + C) >>> 0;
      d0 = (d0 + D) >>> 0;
    }

    return wordToLittleEndianHex(a0) +
           wordToLittleEndianHex(b0) +
           wordToLittleEndianHex(c0) +
           wordToLittleEndianHex(d0);
  }

  function wordToLittleEndianHex(word) {
    var hex = '';
    for (var i = 0; i < 4; i++) {
      var byteVal = (word >>> (i * 8)) & 0xff;
      hex += (byteVal < 16 ? '0' : '') + byteVal.toString(16);
    }
    return hex;
  }

  /**
   * ArrayBuffer'ı küçük harfli hex dizgesine dönüştürür.
   * @param {ArrayBuffer} buffer
   * @returns {string}
   */
  function bufferToHexLower(buffer) {
    var bytes = new Uint8Array(buffer);
    var parts = new Array(bytes.length);
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i];
      parts[i] = (b < 16 ? '0' : '') + b.toString(16);
    }
    return parts.join('');
  }

  /**
   * Web Crypto API kullanarak SHA-1 veya SHA-256 özeti hesaplar.
   * Ortam kısıtlıysa güvenli şekilde null döner.
   * @param {string} algorithm - 'SHA-1' veya 'SHA-256'
   * @param {ArrayBuffer} buffer
   * @returns {Promise<string|null>}
   */
  function computeWebCryptoHash(algorithm, buffer) {
    if (
      typeof window.crypto === 'undefined' ||
      !window.crypto.subtle ||
      typeof window.crypto.subtle.digest !== 'function'
    ) {
      return Promise.resolve(null);
    }

    try {
      return window.crypto.subtle
        .digest(algorithm, buffer)
        .then(function (digestBuffer) {
          return bufferToHexLower(digestBuffer);
        })
        .catch(function () {
          return null;
        });
    } catch (e) {
      return Promise.resolve(null);
    }
  }

  // =========================================================================
  // Magic Bytes & Uzantı Sahteciliği Analizi
  // =========================================================================

  /**
   * İlk 16 baytı büyük harfli HEX formatında döndürür.
   * @param {Uint8Array} bytes
   * @returns {string}
   */
  function formatFirst16BytesHex(bytes) {
    if (!bytes || bytes.length === 0) {
      return '00 Bayt (Boş Dosya)';
    }
    var count = Math.min(16, bytes.length);
    var hexArr = [];
    for (var i = 0; i < count; i++) {
      var h = bytes[i].toString(16).toUpperCase();
      hexArr.push(h.length === 1 ? '0' + h : h);
    }
    return hexArr.join(' ') + (bytes.length > 16 ? ' ...' : '');
  }

  /**
   * Dosya adından küçük harfli uzantıyı çıkarır (noktasız). Uzantı yoksa '' döner.
   * @param {string} fileName
   * @returns {string}
   */
  function getFileExtension(fileName) {
    if (!fileName || typeof fileName !== 'string') return '';
    var lastDot = fileName.lastIndexOf('.');
    if (lastDot <= 0 || lastDot === fileName.length - 1) {
      return '';
    }
    return fileName.slice(lastDot + 1).toLowerCase();
  }

  /**
   * Bayt dizisini imza sözlüğüyle eşleştirir.
   * @param {Uint8Array} bytes
   * @returns {Object|null}
   */
  function detectMagicSignature(bytes) {
    if (!bytes || bytes.length === 0) return null;

    for (var i = 0; i < MAGIC_SIGNATURES.length; i++) {
      var sig = MAGIC_SIGNATURES[i];
      var offset = sig.offset || 0;
      if (bytes.length < offset + sig.bytes.length) {
        continue;
      }

      var matched = true;
      for (var j = 0; j < sig.bytes.length; j++) {
        if (bytes[offset + j] !== sig.bytes[j]) {
          matched = false;
          break;
        }
      }

      if (matched) {
        return sig;
      }
    }
    return null;
  }

  // =========================================================================
  // Arayüz Oluşturma ve Etkileşim
  // =========================================================================

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Metni panoya kopyalar (file:// ortamları için execCommand yedeği içerir).
   * @param {string} text
   * @param {HTMLElement} buttonEl
   */
  function copyTextToClipboard(text, buttonEl) {
    if (!text) return;

    function showCopiedFeedback() {
      if (!buttonEl) return;
      var originalLabel = buttonEl.getAttribute('data-original-label') || 'Kopyala';
      buttonEl.textContent = 'Kopyalandı!';
      buttonEl.classList.add('copied');
      window.setTimeout(function () {
        buttonEl.textContent = originalLabel;
        buttonEl.classList.remove('copied');
      }, 1500);
    }

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard
        .writeText(text)
        .then(showCopiedFeedback)
        .catch(function () {
          fallbackCopy(text, showCopiedFeedback);
        });
    } else {
      fallbackCopy(text, showCopiedFeedback);
    }
  }

  function fallbackCopy(text, onSuccess) {
    var textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    try {
      document.execCommand('copy');
      if (typeof onSuccess === 'function') onSuccess();
    } catch (e) {
      console.warn('[IntegrityModule] Panoya kopyalama başarısız:', e);
    }
    document.body.removeChild(textarea);
  }

  /**
   * Kullanıcı girdisini MD5, SHA-1 ve SHA-256 ile gerçek zamanlı karşılaştırır.
   */
  function evaluateHashVerification() {
    var inputEl = document.getElementById('integrity-verify-input');
    var resultEl = document.getElementById('integrity-verify-result');
    if (!inputEl || !resultEl) return;

    var query = inputEl.value.replace(/\s+/g, '').toLowerCase();

    if (!query) {
      resultEl.className = 'verify-result verify-idle';
      resultEl.textContent = 'Doğrulamak için yukarıya MD5, SHA-1 veya SHA-256 hash değeri yapıştırın.';
      return;
    }

    var matchedAlgo = null;
    if (computedHashes.md5 && query === computedHashes.md5) {
      matchedAlgo = 'MD5';
    } else if (computedHashes.sha1 && query === computedHashes.sha1) {
      matchedAlgo = 'SHA-1';
    } else if (computedHashes.sha256 && query === computedHashes.sha256) {
      matchedAlgo = 'SHA-256';
    }

    if (matchedAlgo) {
      resultEl.className = 'verify-result verify-match';
      resultEl.innerHTML =
        '<span class="verify-badge verify-badge-ok">EŞLEŞTİ (' +
        matchedAlgo +
        ' ile doğrulandı)</span>';
    } else {
      resultEl.className = 'verify-result verify-mismatch';
      resultEl.innerHTML =
        '<span class="verify-badge verify-badge-err">EŞLEŞMEDİ - Dosya farklı veya değiştirilmiş olabilir!</span>';
    }
  }

  /**
   * Dosya temizlendiğinde paneli ilk boş durumuna döndürür.
   */
  function resetPanelToEmpty() {
    var panel = document.getElementById(PANEL_ID);
    if (!panel) return;

    computedHashes.md5 = null;
    computedHashes.sha1 = null;
    computedHashes.sha256 = null;

    panel.innerHTML =
      '<div class="module-placeholder">' +
        '<span class="placeholder-badge mono">[MODÜL: BÜTÜNLÜK &amp; İMZA]</span>' +
        '<p class="placeholder-text">Analiz için yukarıdan bir dosya yükleyin</p>' +
      '</div>';
  }

  /**
   * Verilen File ve ArrayBuffer üzerinde Bütünlük & Magic Bytes analizini çalıştırır.
   * @param {File} file
   * @param {ArrayBuffer} buffer
   */
  function runIntegrityAnalysis(file, buffer) {
    var panel = document.getElementById(PANEL_ID);
    if (!panel || !file || !buffer) return;

    var bytes = new Uint8Array(buffer);

    // 1. Magic Bytes & Uzantı Analizi (Senkron)
    var first16Hex = formatFirst16BytesHex(bytes);
    var detectedSig = detectMagicSignature(bytes);
    var ext = getFileExtension(file.name);
    var extLabel = ext ? '.' + ext : '(uzantı yok)';

    var spoofAlertHtml = '';
    if (detectedSig) {
      var isExtensionValid = detectedSig.extensions.indexOf(ext) !== -1;
      if (isExtensionValid) {
        spoofAlertHtml =
          '<div class="magic-verdict verdict-ok">' +
            '<div class="verdict-title">Doğrulandı: Dosya uzantısı ile gerçek imzası uyuşuyor.</div>' +
            '<div class="verdict-detail">Tespit Edilen Tür: <strong>' + escapeHtml(detectedSig.name) + '</strong> &bull; İmza: <span class="mono">' + escapeHtml(detectedSig.hex) + '</span> &bull; Uzantı: <span class="mono">' + escapeHtml(extLabel) + '</span></div>' +
          '</div>';
      } else {
        spoofAlertHtml =
          '<div class="magic-verdict verdict-danger">' +
            '<div class="verdict-title">DİKKAT: Uzantı Sahteciliği (Extension Spoofing) Şüphesi! Dosya uzantısı ' +
              escapeHtml(extLabel) + ' ancak gerçek dosya imzası ' + escapeHtml(detectedSig.name) + '.' +
            '</div>' +
            '<div class="verdict-detail">Eşleşen Ham İmza: <span class="mono">' + escapeHtml(detectedSig.hex) + '</span> &bull; Beklenen Uzantılar: <span class="mono">' +
              escapeHtml(detectedSig.extensions.filter(Boolean).map(function (e) { return '.' + e; }).join(', ')) +
            '</span></div>' +
          '</div>';
      }
    } else {
      spoofAlertHtml =
        '<div class="magic-verdict verdict-info">' +
          '<div class="verdict-title">Özel ikili (binary) imza bulunamadı (Düz metin veya desteklenmeyen format olabilir).</div>' +
          '<div class="verdict-detail">Dosya Uzantısı: <span class="mono">' + escapeHtml(extLabel) + '</span> &bull; İncelenen Başlık Boyutu: ' + Math.min(16, bytes.length) + ' bayt</div>' +
        '</div>';
    }

    // 2. MD5 Hesaplama (Senkron)
    computedHashes.md5 = computeMD5(bytes);
    computedHashes.sha1 = null;
    computedHashes.sha256 = null;

    // 3. Arayüz İskeletini Render Et
    panel.innerHTML =
      '<div class="integrity-grid">' +
        // KART 1: Magic Bytes ve Uzantı Sahteciliği
        '<div class="integrity-card">' +
          '<div class="integrity-card-header">' +
            '<h2 class="integrity-card-title">Magic Bytes (Dosya İmzası) &amp; Uzantı Analizi</h2>' +
            '<span class="integrity-tag mono">İLK 16 BAYT</span>' +
          '</div>' +
          '<div class="magic-hex-row">' +
            '<span class="magic-hex-label">Dosya Başlığı (HEX):</span>' +
            '<code class="magic-hex-box mono">' + escapeHtml(first16Hex) + '</code>' +
          '</div>' +
          spoofAlertHtml +
        '</div>' +

        // KART 2: Kriptografik Özetler (MD5, SHA-1, SHA-256)
        '<div class="integrity-card">' +
          '<div class="integrity-card-header">' +
            '<h2 class="integrity-card-title">Kriptografik Bütünlük Özetleri (Hash)</h2>' +
            '<span class="integrity-tag mono">YEREL HESAPLAMA</span>' +
          '</div>' +
          '<div class="hash-list">' +
            // MD5 Satırı
            '<div class="hash-row">' +
              '<span class="hash-algo mono">MD5</span>' +
              '<code id="hash-val-md5" class="hash-value-box mono">' + escapeHtml(computedHashes.md5) + '</code>' +
              '<div class="hash-actions">' +
                '<button type="button" class="btn-hash-action" data-copy-target="md5" data-original-label="Kopyala">Kopyala</button>' +
              '</div>' +
            '</div>' +

            // SHA-1 Satırı
            '<div class="hash-row">' +
              '<span class="hash-algo mono">SHA-1</span>' +
              '<code id="hash-val-sha1" class="hash-value-box mono hash-loading">Hesaplanıyor...</code>' +
              '<div class="hash-actions">' +
                '<button type="button" id="btn-copy-sha1" class="btn-hash-action" data-copy-target="sha1" data-original-label="Kopyala" disabled>Kopyala</button>' +
              '</div>' +
            '</div>' +

            // SHA-256 Satırı
            '<div class="hash-row">' +
              '<span class="hash-algo mono">SHA-256</span>' +
              '<code id="hash-val-sha256" class="hash-value-box mono hash-loading">Hesaplanıyor...</code>' +
              '<div class="hash-actions">' +
                '<button type="button" id="btn-copy-sha256" class="btn-hash-action" data-copy-target="sha256" data-original-label="Kopyala" disabled>Kopyala</button>' +
                '<a id="btn-vt-sha256" class="btn-vt-link hidden" href="#" target="_blank" rel="noopener noreferrer">VirusTotal\'da Ara</a>' +
              '</div>' +
            '</div>' +
          '</div>' +
        '</div>' +

        // KART 3: Hash Doğrulama Kutusu
        '<div class="integrity-card">' +
          '<div class="integrity-card-header">' +
            '<h2 class="integrity-card-title">Referans Hash Doğrulama</h2>' +
            '<span class="integrity-tag mono">MD5 / SHA-1 / SHA-256</span>' +
          '</div>' +
          '<div class="verify-box">' +
            '<input type="text" id="integrity-verify-input" class="verify-input mono" placeholder="Karşılaştırmak istediğiniz bilinen MD5, SHA-1 veya SHA-256 değerini yapıştırın..." autocomplete="off" spellcheck="false">' +
            '<div id="integrity-verify-result" class="verify-result verify-idle" aria-live="polite">' +
              'Doğrulamak için yukarıya MD5, SHA-1 veya SHA-256 hash değeri yapıştırın.' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</div>';

    // Kopyala butonlarını bağla
    var copyButtons = panel.querySelectorAll('[data-copy-target]');
    copyButtons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var algo = btn.getAttribute('data-copy-target');
        var val = computedHashes[algo];
        if (val) {
          copyTextToClipboard(val, btn);
        }
      });
    });

    // Real-time Hash Doğrulama input dinleyicisi
    var verifyInput = document.getElementById('integrity-verify-input');
    if (verifyInput) {
      verifyInput.addEventListener('input', evaluateHashVerification);
    }

    // 4. Web Crypto API ile Asenkron SHA-1 ve SHA-256 Hesaplama
    var activeFileRef = file;
    Promise.all([
      computeWebCryptoHash('SHA-1', buffer),
      computeWebCryptoHash('SHA-256', buffer)
    ]).then(function (results) {
      // Kullanıcı hesaplama sürerken dosyayı değiştirdiyse veya temizlediyse işlemi iptal et
      if (!window.TriageApp || window.TriageApp.currentFile !== activeFileRef) {
        return;
      }

      var sha1Hex = results[0];
      var sha256Hex = results[1];

      computedHashes.sha1 = sha1Hex;
      computedHashes.sha256 = sha256Hex;

      var sha1El = document.getElementById('hash-val-sha1');
      var sha1Btn = document.getElementById('btn-copy-sha1');
      if (sha1El) {
        sha1El.classList.remove('hash-loading');
        if (sha1Hex) {
          sha1El.textContent = sha1Hex;
          if (sha1Btn) sha1Btn.disabled = false;
        } else {
          sha1El.textContent = 'Web Crypto bu ortamda kısıtlı';
          sha1El.classList.add('hash-restricted');
        }
      }

      var sha256El = document.getElementById('hash-val-sha256');
      var sha256Btn = document.getElementById('btn-copy-sha256');
      var vtLink = document.getElementById('btn-vt-sha256');
      if (sha256El) {
        sha256El.classList.remove('hash-loading');
        if (sha256Hex) {
          sha256El.textContent = sha256Hex;
          if (sha256Btn) sha256Btn.disabled = false;
          if (vtLink) {
            vtLink.href = 'https://www.virustotal.com/gui/file/' + encodeURIComponent(sha256Hex);
            vtLink.classList.remove('hidden');
          }
        } else {
          sha256El.textContent = 'Web Crypto bu ortamda kısıtlı';
          sha256El.classList.add('hash-restricted');
        }
      }

      // Kullanıcı önceden hash yapıştırdıysa yeni hesaplanan SHA değerleriyle tekrar değerlendir
      evaluateHashVerification();
    });
  }

  // =========================================================================
  // Olay Dinleyicileri ve Başlatma
  // =========================================================================

  document.addEventListener('triage:fileLoaded', function (event) {
    var detail = event && event.detail ? event.detail : null;
    if (detail && detail.file && detail.buffer) {
      runIntegrityAnalysis(detail.file, detail.buffer);
    } else if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runIntegrityAnalysis(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  });

  document.addEventListener('triage:fileCleared', function () {
    resetPanelToEmpty();
  });

  function bootstrapIfFileExists() {
    if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runIntegrityAnalysis(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapIfFileExists);
  } else {
    bootstrapIfFileExists();
  }
})();
