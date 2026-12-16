/**
 * Adli Bilişim & Triyaj Aracı (Forensic Triage Kit)
 * Faz 3: Hex Dökümü, Strings ve IOC Avcısı Modülü
 *
 * Not: Çevrimdışı (file://) uyumluluğu için ES6 module kullanılmamıştır.
 * window.TriageApp durumu ve 'triage:fileLoaded' / 'triage:fileCleared' olayları ile çalışır.
 */

(function () {
  'use strict';

  var PANEL_ID = 'tab-strings';
  var IOC_SCAN_LIMIT_BYTES = 5 * 1024 * 1024; // Performans için ilk 5 MB
  var STRINGS_RENDER_LIMIT = 250; // Ekranda gösterilecek maksimum dize sayısı
  var HEX_PAGE_SIZE = 256; // Sayfa başına bayt (16 satır x 16 bayt)

  // Modül içi durum (state)
  var moduleState = {
    bytes: null,
    fileName: '',
    allAsciiStringsMin4: [],
    filteredStrings: [],
    minStringLength: 6,
    searchQuery: '',
    hexOffset: 0
  };

  // Şüpheli komut ve anahtar kelime tanımları (büyük/küçük harf duyarsız)
  var SUSPICIOUS_KEYWORDS = [
    { label: 'powershell', pattern: /powershell/gi },
    { label: 'cmd.exe', pattern: /cmd\.exe/gi },
    { label: '/bin/sh', pattern: /\/bin\/sh/gi },
    { label: '/bin/bash', pattern: /\/bin\/bash/gi },
    { label: 'wget', pattern: /wget\s/gi },
    { label: 'curl', pattern: /curl\s/gi },
    { label: 'eval(', pattern: /eval\(/gi },
    { label: 'base64', pattern: /base64/gi },
    { label: 'SELECT', pattern: /select\s/gi },
    { label: 'UNION', pattern: /union\s/gi },
    { label: '<script', pattern: /<script/gi }
  ];

  // =========================================================================
  // Yardımcı Fonksiyonlar (XSS Koruma, Kopyalama, Formatlama)
  // =========================================================================

  /**
   * Dosyadan çıkarılan her türlü veriyi güvenli şekilde HTML encode eder (XSS önlemi).
   * @param {string} str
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
   * Uint8Array dilimini ASCII dizesine dönüştürür.
   * @param {Uint8Array} bytes
   * @param {number} start
   * @param {number} end
   * @returns {string}
   */
  function sliceToAscii(bytes, start, end) {
    var chunkSize = 8192;
    var parts = [];
    for (var i = start; i < end; i += chunkSize) {
      var limit = Math.min(i + chunkSize, end);
      var sub = bytes.subarray(i, limit);
      parts.push(String.fromCharCode.apply(null, sub));
    }
    return parts.join('');
  }

  /**
   * Sayıyı 8 haneli büyük harfli HEX offset stringine çevirir.
   * @param {number} num
   * @returns {string}
   */
  function toHexOffset(num) {
    var hex = Math.max(0, num >>> 0).toString(16).toUpperCase();
    while (hex.length < 8) {
      hex = '0' + hex;
    }
    return hex;
  }

  /**
   * Bayt boyutunu okunabilir formata çevirir.
   * @param {number} bytesCount
   * @returns {string}
   */
  function formatSize(bytesCount) {
    if (window.TriageApp && typeof window.TriageApp.formatBytes === 'function') {
      return window.TriageApp.formatBytes(bytesCount);
    }
    return bytesCount + ' B';
  }

  /**
   * Tek tıkla panoya kopyalama ve görsel geri bildirim.
   * @param {string} text
   * @param {HTMLElement} targetEl
   */
  function copyToClipboard(text, targetEl) {
    if (!text) return;

    function markCopied() {
      if (!targetEl) return;
      targetEl.classList.add('copied');
      var prevTitle = targetEl.getAttribute('title') || '';
      targetEl.setAttribute('title', 'Kopyalandı!');
      window.setTimeout(function () {
        targetEl.classList.remove('copied');
        targetEl.setAttribute('title', prevTitle);
      }, 1300);
    }

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard
        .writeText(text)
        .then(markCopied)
        .catch(function () {
          fallbackCopy(text, markCopied);
        });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function fallbackCopy(text, callback) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      if (typeof callback === 'function') callback();
    } catch (e) {
      console.warn('[StringsModule] Pano kopyalama hatası:', e);
    }
    document.body.removeChild(ta);
  }

  // =========================================================================
  // 1. Strings (Yazdırılabilir ASCII) Çıkarımı
  // =========================================================================

  /**
   * Ham bayt dizisinden yazdırılabilir ASCII (0x20 - 0x7E) dizelerini çıkarır.
   * @param {Uint8Array} bytes
   * @param {number} minLen
   * @returns {string[]}
   */
  function extractPrintableAsciiStrings(bytes, minLen) {
    var results = [];
    if (!bytes || bytes.length === 0) return results;

    var runStart = -1;
    var len = bytes.length;

    for (var i = 0; i < len; i++) {
      var b = bytes[i];
      if (b >= 0x20 && b <= 0x7e) {
        if (runStart === -1) {
          runStart = i;
        }
      } else {
        if (runStart !== -1) {
          if (i - runStart >= minLen) {
            results.push(sliceToAscii(bytes, runStart, i));
          }
          runStart = -1;
        }
      }
    }

    if (runStart !== -1 && len - runStart >= minLen) {
      results.push(sliceToAscii(bytes, runStart, len));
    }

    return results;
  }

  // =========================================================================
  // 2. IOC (İhlal Göstergesi) Tarama Motoru
  // =========================================================================

  /**
   * Dosyanın ilk 5 MB'ına kadar olan bölümünden IOC çıkarımı yapar.
   * @param {Uint8Array} bytes
   * @returns {Object}
   */
  function scanIOCs(bytes) {
    var scanBytes = bytes.length > IOC_SCAN_LIMIT_BYTES
      ? bytes.subarray(0, IOC_SCAN_LIMIT_BYTES)
      : bytes;

    // Satır/token sınırlarını korumak için min 4 karakterlik ASCII bloklarını birleştir
    var extractedLines = extractPrintableAsciiStrings(scanBytes, 4);
    var corpus = extractedLines.join('\n');

    var ipv4List = extractUniqueIPv4(corpus);
    var urlList = extractUniqueURLs(corpus);
    var emailList = extractUniqueEmails(corpus);
    var keywordList = extractSuspiciousKeywords(corpus);

    return {
      truncated: bytes.length > IOC_SCAN_LIMIT_BYTES,
      scannedBytes: scanBytes.length,
      ipv4: ipv4List,
      urls: urlList,
      emails: emailList,
      keywords: keywordList
    };
  }

  /**
   * Geçerli 0-255 oktet aralığına sahip benzersiz IPv4 adreslerini çıkarır.
   * @param {string} text
   * @returns {string[]}
   */
  function extractUniqueIPv4(text) {
    var seen = Object.create(null);
    var results = [];
    // Sınır kontrollü IPv4 deseni (sürüm numaraları veya 255 üstü sayıları eler)
    var ipRegex = /(?:^|[^0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?=$|[^0-9.])/g;
    var match;

    while ((match = ipRegex.exec(text)) !== null) {
      var ip = match[1];
      if (!seen[ip]) {
        seen[ip] = true;
        results.push(ip);
      }
    }
    return results;
  }

  /**
   * Benzersiz http:// ve https:// URL'lerini çıkarır.
   * @param {string} text
   * @returns {string[]}
   */
  function extractUniqueURLs(text) {
    var seen = Object.create(null);
    var results = [];
    var urlRegex = /https?:\/\/[^\s"'<>\]\)\\`]+/gi;
    var match;

    while ((match = urlRegex.exec(text)) !== null) {
      // Sondaki noktalama işaretlerini temizle (.,;:!?)
      var url = match[0].replace(/[.,;:!?]+$/, '');
      if (url.length > 8 && !seen[url]) {
        seen[url] = true;
        results.push(url);
      }
    }
    return results;
  }

  /**
   * Benzersiz e-posta adreslerini çıkarır.
   * @param {string} text
   * @returns {string[]}
   */
  function extractUniqueEmails(text) {
    var seen = Object.create(null);
    var results = [];
    var emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    var match;

    while ((match = emailRegex.exec(text)) !== null) {
      var email = match[0];
      var key = email.toLowerCase();
      if (!seen[key]) {
        seen[key] = true;
        results.push(email);
      }
    }
    return results;
  }

  /**
   * Şüpheli komut ve anahtar kelimeleri tarar.
   * @param {string} text
   * @returns {Array<{value: string, count: number}>}
   */
  function extractSuspiciousKeywords(text) {
    var results = [];
    for (var i = 0; i < SUSPICIOUS_KEYWORDS.length; i++) {
      var item = SUSPICIOUS_KEYWORDS[i];
      item.pattern.lastIndex = 0;
      var matches = text.match(item.pattern);
      if (matches && matches.length > 0) {
        results.push({
          value: item.label,
          count: matches.length
        });
      }
    }
    return results;
  }

  // =========================================================================
  // 3. Arayüz Render & Etkileşim Fonksiyonları
  // =========================================================================

  /**
   * Dosya temizlendiğinde paneli başlangıç mesajına döndürür.
   */
  function resetPanelToEmpty() {
    var panel = document.getElementById(PANEL_ID);
    if (!panel) return;

    moduleState.bytes = null;
    moduleState.fileName = '';
    moduleState.allAsciiStringsMin4 = [];
    moduleState.filteredStrings = [];
    moduleState.minStringLength = 6;
    moduleState.searchQuery = '';
    moduleState.hexOffset = 0;

    panel.innerHTML =
      '<div class="module-placeholder">' +
        '<span class="placeholder-badge mono">[MODÜL: HEX &amp; IOC AVCISI]</span>' +
        '<p class="placeholder-text">Analiz için yukarıdan bir dosya yükleyin</p>' +
      '</div>';
  }

  /**
   * Tek bir IOC kategorisi için kutu HTML'i oluşturur.
   * @param {string} title
   * @param {string[]} items
   * @param {string} badgeVariant - 'cyan' | 'green' | 'amber' | 'danger'
   * @returns {string}
   */
  function renderIOCCategoryBox(title, items, badgeVariant) {
    var count = items.length;
    var bodyHtml = '';

    if (count === 0) {
      bodyHtml = '<span class="ioc-empty">Tespit edilmedi</span>';
    } else {
      var chips = items.map(function (val) {
        var escaped = escapeHtml(val);
        return (
          '<button type="button" class="ioc-chip ioc-chip-' + badgeVariant + ' mono" data-ioc-copy="' + escaped + '" title="Kopyalamak için tıklayın">' +
            escaped +
          '</button>'
        );
      });
      bodyHtml = '<div class="ioc-chip-list">' + chips.join('') + '</div>';
    }

    return (
      '<div class="ioc-category-box">' +
        '<div class="ioc-category-header">' +
          '<span class="ioc-category-title">' + escapeHtml(title) + '</span>' +
          '<span class="ioc-count-badge mono ' + (count > 0 ? 'has-hits' : '') + '">' + count + '</span>' +
        '</div>' +
        '<div class="ioc-category-body">' + bodyHtml + '</div>' +
      '</div>'
    );
  }

  /**
   * Şüpheli Komut / Anahtar Kelimeler kategorisi için kutu HTML'i oluşturur.
   * @param {Array<{value: string, count: number}>} keywordHits
   * @returns {string}
   */
  function renderKeywordCategoryBox(keywordHits) {
    var count = keywordHits.length;
    var bodyHtml = '';

    if (count === 0) {
      bodyHtml = '<span class="ioc-empty">Tespit edilmedi</span>';
    } else {
      var chips = keywordHits.map(function (hit) {
        var escapedVal = escapeHtml(hit.value);
        var countTag = hit.count > 1 ? ' <span class="ioc-hit-multi">(' + hit.count + 'x)</span>' : '';
        return (
          '<button type="button" class="ioc-chip ioc-chip-danger mono" data-ioc-copy="' + escapedVal + '" title="Kopyalamak için tıklayın">' +
            escapedVal + countTag +
          '</button>'
        );
      });
      bodyHtml = '<div class="ioc-chip-list">' + chips.join('') + '</div>';
    }

    return (
      '<div class="ioc-category-box">' +
        '<div class="ioc-category-header">' +
          '<span class="ioc-category-title">Şüpheli Komut / Anahtar Kelimeler</span>' +
          '<span class="ioc-count-badge mono ' + (count > 0 ? 'has-hits is-danger' : '') + '">' + count + '</span>' +
        '</div>' +
        '<div class="ioc-category-body">' + bodyHtml + '</div>' +
      '</div>'
    );
  }

  /**
   * Strings bölümünü minimum uzunluk ve arama filtresine göre günceller.
   */
  function updateStringsList() {
    var listEl = document.getElementById('strings-output-list');
    var statsEl = document.getElementById('strings-stats-text');
    var downloadBtn = document.getElementById('btn-download-strings');
    if (!listEl || !statsEl) return;

    var minLen = moduleState.minStringLength;
    var query = moduleState.searchQuery.toLowerCase();

    var filtered = [];
    var source = moduleState.allAsciiStringsMin4;
    for (var i = 0; i < source.length; i++) {
      var s = source[i];
      if (s.length < minLen) continue;
      if (query && s.toLowerCase().indexOf(query) === -1) continue;
      filtered.push(s);
    }

    moduleState.filteredStrings = filtered;

    if (downloadBtn) {
      downloadBtn.disabled = filtered.length === 0;
    }

    if (filtered.length === 0) {
      statsEl.textContent = 'Kriterlere uyan okunabilir dize bulunamadı.';
      listEl.innerHTML = '<div class="strings-empty-state mono">Eşleşen dize yok.</div>';
      return;
    }

    var totalFormatted = filtered.length.toLocaleString('tr-TR');
    if (filtered.length > STRINGS_RENDER_LIMIT) {
      statsEl.textContent = 'Toplam ' + totalFormatted + ' dize bulundu, ilk ' + STRINGS_RENDER_LIMIT + ' gösteriliyor';
    } else {
      statsEl.textContent = 'Toplam ' + totalFormatted + ' dize bulundu, tamamı gösteriliyor';
    }

    var sliceCount = Math.min(filtered.length, STRINGS_RENDER_LIMIT);
    var rowsHtml = new Array(sliceCount);
    for (var j = 0; j < sliceCount; j++) {
      rowsHtml[j] =
        '<div class="string-line">' +
          '<span class="string-index mono">' + (j + 1) + '</span>' +
          '<span class="string-text mono">' + escapeHtml(filtered[j]) + '</span>' +
        '</div>';
    }

    listEl.innerHTML = rowsHtml.join('');
    listEl.scrollTop = 0;
  }

  /**
   * Mevcut filtrelenmiş dizeleri .txt dosyası olarak indirir.
   */
  function downloadFilteredStringsAsTxt() {
    if (!moduleState.filteredStrings || moduleState.filteredStrings.length === 0) {
      return;
    }

    var content = moduleState.filteredStrings.join('\n');
    var blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);

    var baseName = (moduleState.fileName || 'dosya').replace(/\.[^/.]+$/, '');
    var a = document.createElement('a');
    a.href = url;
    a.download = baseName + '_strings.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);

    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  /**
   * Sayfalamalı Hex Dökümü tablosunu ve navigasyon durumunu günceller.
   */
  function renderHexPage() {
    var bodyEl = document.getElementById('hex-viewer-body');
    var rangeEl = document.getElementById('hex-range-info');
    var btnFirst = document.getElementById('btn-hex-first');
    var btnPrev = document.getElementById('btn-hex-prev');
    var btnNext = document.getElementById('btn-hex-next');
    var btnLast = document.getElementById('btn-hex-last');

    if (!bodyEl || !rangeEl) return;

    var bytes = moduleState.bytes;
    var totalLen = bytes ? bytes.length : 0;

    if (totalLen === 0) {
      rangeEl.textContent = 'Offset: 0x00000000 - 0x00000000 / Toplam: 0 B';
      bodyEl.innerHTML = '<div class="hex-empty mono">Dosya boş (0 bayt).</div>';
      if (btnFirst) btnFirst.disabled = true;
      if (btnPrev) btnPrev.disabled = true;
      if (btnNext) btnNext.disabled = true;
      if (btnLast) btnLast.disabled = true;
      return;
    }

    var lastPageOffset = Math.floor((totalLen - 1) / HEX_PAGE_SIZE) * HEX_PAGE_SIZE;
    if (moduleState.hexOffset < 0) moduleState.hexOffset = 0;
    if (moduleState.hexOffset > lastPageOffset) moduleState.hexOffset = lastPageOffset;

    var startOffset = moduleState.hexOffset;
    var endOffset = Math.min(startOffset + HEX_PAGE_SIZE, totalLen);
    var totalFormatted = formatSize(totalLen);

    rangeEl.textContent =
      'Offset: 0x' + toHexOffset(startOffset) +
      ' - 0x' + toHexOffset(endOffset - 1) +
      ' / Toplam: ' + totalFormatted;

    if (btnFirst) btnFirst.disabled = startOffset === 0;
    if (btnPrev) btnPrev.disabled = startOffset === 0;
    if (btnNext) btnNext.disabled = startOffset >= lastPageOffset;
    if (btnLast) btnLast.disabled = startOffset >= lastPageOffset;

    var rows = [];
    for (var rowOffset = startOffset; rowOffset < endOffset; rowOffset += 16) {
      var hexParts = [];
      var asciiChars = [];

      for (var col = 0; col < 16; col++) {
        if (col === 8) {
          hexParts.push(' ');
        }

        var idx = rowOffset + col;
        if (idx < endOffset) {
          var b = bytes[idx];
          var h = b.toString(16).toUpperCase();
          hexParts.push(h.length === 1 ? '0' + h : h);

          if (b >= 0x20 && b <= 0x7e) {
            asciiChars.push(escapeHtml(String.fromCharCode(b)));
          } else {
            asciiChars.push('<span class="hex-nonprint">.</span>');
          }
        } else {
          hexParts.push('  ');
          asciiChars.push(' ');
        }
      }

      rows.push(
        '<div class="hex-row mono">' +
          '<span class="hex-col-offset">' + toHexOffset(rowOffset) + '</span>' +
          '<span class="hex-col-bytes">' + hexParts.join(' ') + '</span>' +
          '<span class="hex-col-ascii">' + asciiChars.join('') + '</span>' +
        '</div>'
      );
    }

    bodyEl.innerHTML = rows.join('');
  }

  /**
   * Ana analiz akışını çalıştırır ve #tab-strings panelini oluşturur.
   * @param {File} file
   * @param {ArrayBuffer} buffer
   */
  function runStringsAndIOCAnalysis(file, buffer) {
    var panel = document.getElementById(PANEL_ID);
    if (!panel || !file || !buffer) return;

    var bytes = new Uint8Array(buffer);

    // Modül durumunu sıfırla ve doldur
    moduleState.bytes = bytes;
    moduleState.fileName = file.name;
    moduleState.minStringLength = 6;
    moduleState.searchQuery = '';
    moduleState.hexOffset = 0;

    // 1. IOC Taraması (İlk 5 MB)
    var iocResult = scanIOCs(bytes);

    // 2. Tüm ASCII dizelerini (min 4) bir kez çıkar; filtreleme buradan anlık yapılacak
    moduleState.allAsciiStringsMin4 = extractPrintableAsciiStrings(bytes, 4);

    var truncationNoticeHtml = '';
    if (iocResult.truncated) {
      truncationNoticeHtml =
        '<div class="ioc-truncation-note">' +
          'Bilgi: Dosya 5 MB\'tan büyük (' + escapeHtml(formatSize(bytes.length)) + '). Performans için IOC taraması yalnızca ilk 5 MB üzerinde gerçekleştirildi.' +
        '</div>';
    }

    panel.innerHTML =
      '<div class="strings-module-grid">' +
        // BÖLÜM 1: IOC (İhlal Göstergesi) Avcısı Kartı
        '<div class="triage-subcard">' +
          '<div class="triage-subcard-header">' +
            '<h2 class="triage-subcard-title">IOC (İhlal Göstergesi) Avcısı</h2>' +
            '<span class="triage-subcard-badge mono">REGEX TARAMA &bull; TIKLA KOPYALA</span>' +
          '</div>' +
          truncationNoticeHtml +
          '<div class="ioc-categories-grid">' +
            renderIOCCategoryBox('IPv4 Adresleri', iocResult.ipv4, 'cyan') +
            renderIOCCategoryBox('URL\'ler (HTTP / HTTPS)', iocResult.urls, 'green') +
            renderIOCCategoryBox('E-posta Adresleri', iocResult.emails, 'amber') +
            renderKeywordCategoryBox(iocResult.keywords) +
          '</div>' +
        '</div>' +

        // BÖLÜM 2: Strings (Okunabilir Metinler) Çıkarıcı Kartı
        '<div class="triage-subcard">' +
          '<div class="triage-subcard-header">' +
            '<h2 class="triage-subcard-title">Strings (Okunabilir ASCII Metinler)</h2>' +
            '<span id="strings-stats-text" class="strings-stats-label mono">Hesaplanıyor...</span>' +
          '</div>' +
          '<div class="strings-toolbar">' +
            '<div class="strings-control-group">' +
              '<label for="strings-min-len" class="strings-label">Min. Uzunluk:</label>' +
              '<select id="strings-min-len" class="strings-select mono">' +
                '<option value="4">4 karakter</option>' +
                '<option value="6" selected>6 karakter</option>' +
                '<option value="8">8 karakter</option>' +
                '<option value="12">12 karakter</option>' +
              '</select>' +
            '</div>' +
            '<div class="strings-control-group strings-search-group">' +
              '<input type="text" id="strings-search-input" class="strings-search-input mono" placeholder="Dizeler içinde ara (örn: http, flag, password)..." autocomplete="off" spellcheck="false">' +
            '</div>' +
            '<button type="button" id="btn-download-strings" class="btn-strings-download">' +
              'Tümünü .txt İndir' +
            '</button>' +
          '</div>' +
          '<div id="strings-output-list" class="strings-output-box" role="region" aria-label="Çıkarılan ASCII Dizeleri"></div>' +
        '</div>' +

        // BÖLÜM 3: Sayfalamalı Hex Dökümü (Hex Viewer) Kartı
        '<div class="triage-subcard">' +
          '<div class="triage-subcard-header">' +
            '<h2 class="triage-subcard-title">Sayfalamalı Hex Dökümü (Hex Viewer)</h2>' +
            '<span id="hex-range-info" class="hex-range-badge mono">Offset: 0x00000000 - 0x000000FF</span>' +
          '</div>' +
          '<div class="hex-nav-bar">' +
            '<div class="hex-nav-buttons">' +
              '<button type="button" id="btn-hex-first" class="btn-hex-nav">Başa Git (Header)</button>' +
              '<button type="button" id="btn-hex-prev" class="btn-hex-nav">&laquo; Önceki</button>' +
              '<button type="button" id="btn-hex-next" class="btn-hex-nav">Sonraki &raquo;</button>' +
              '<button type="button" id="btn-hex-last" class="btn-hex-nav btn-hex-eof">Sona Git (EOF / Trailer)</button>' +
            '</div>' +
            '<span class="hex-page-hint mono">256 Bayt / Sayfa</span>' +
          '</div>' +
          '<div class="hex-table-wrapper">' +
            '<div class="hex-table-head mono">' +
              '<span class="hex-col-offset">OFFSET</span>' +
              '<span class="hex-col-bytes">00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</span>' +
              '<span class="hex-col-ascii">ASCII</span>' +
            '</div>' +
            '<div id="hex-viewer-body" class="hex-table-body"></div>' +
          '</div>' +
        '</div>' +
      '</div>';

    // IOC rozetlerine tek tıkla kopyalama bağla
    var iocChips = panel.querySelectorAll('[data-ioc-copy]');
    iocChips.forEach(function (chip) {
      chip.addEventListener('click', function () {
        var rawVal = chip.getAttribute('data-ioc-copy');
        if (rawVal) {
          copyToClipboard(rawVal, chip);
        }
      });
    });

    // Strings kontrollerini bağla
    var minLenSelect = document.getElementById('strings-min-len');
    var searchInput = document.getElementById('strings-search-input');
    var downloadBtn = document.getElementById('btn-download-strings');

    if (minLenSelect) {
      minLenSelect.addEventListener('change', function () {
        moduleState.minStringLength = parseInt(minLenSelect.value, 10) || 6;
        updateStringsList();
      });
    }

    if (searchInput) {
      searchInput.addEventListener('input', function () {
        moduleState.searchQuery = searchInput.value.trim();
        updateStringsList();
      });
    }

    if (downloadBtn) {
      downloadBtn.addEventListener('click', downloadFilteredStringsAsTxt);
    }

    // Hex navigasyon butonlarını bağla
    var btnFirst = document.getElementById('btn-hex-first');
    var btnPrev = document.getElementById('btn-hex-prev');
    var btnNext = document.getElementById('btn-hex-next');
    var btnLast = document.getElementById('btn-hex-last');

    if (btnFirst) {
      btnFirst.addEventListener('click', function () {
        moduleState.hexOffset = 0;
        renderHexPage();
      });
    }

    if (btnPrev) {
      btnPrev.addEventListener('click', function () {
        moduleState.hexOffset = Math.max(0, moduleState.hexOffset - HEX_PAGE_SIZE);
        renderHexPage();
      });
    }

    if (btnNext) {
      btnNext.addEventListener('click', function () {
        moduleState.hexOffset += HEX_PAGE_SIZE;
        renderHexPage();
      });
    }

    if (btnLast) {
      btnLast.addEventListener('click', function () {
        if (moduleState.bytes && moduleState.bytes.length > 0) {
          moduleState.hexOffset = Math.floor((moduleState.bytes.length - 1) / HEX_PAGE_SIZE) * HEX_PAGE_SIZE;
          renderHexPage();
        }
      });
    }

    // İlk içerikleri render et
    updateStringsList();
    renderHexPage();
  }

  // =========================================================================
  // Olay Dinleyicileri ve Başlatma
  // =========================================================================

  document.addEventListener('triage:fileLoaded', function (event) {
    var detail = event && event.detail ? event.detail : null;
    if (detail && detail.file && detail.buffer) {
      runStringsAndIOCAnalysis(detail.file, detail.buffer);
    } else if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runStringsAndIOCAnalysis(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  });

  document.addEventListener('triage:fileCleared', function () {
    resetPanelToEmpty();
  });

  function bootstrapIfFileExists() {
    if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runStringsAndIOCAnalysis(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapIfFileExists);
  } else {
    bootstrapIfFileExists();
  }
})();
