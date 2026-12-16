/**
 * Adli Bilişim & Triyaj Aracı (Forensic Triage Kit)
 * Faz 4: EXIF & GPS Konum Analiz Modülü
 *
 * Not: Çevrimdışı (file://) uyumluluğu için ES6 module veya harici kütüphane
 * kullanılmamıştır. Tüm binary ayrıştırma işlemleri saf DataView ile yapılır.
 */

(function () {
  'use strict';

  var PANEL_ID = 'tab-exif';
  var activeObjectUrl = null;

  // PNG Renk Türü Açıklamaları (IHDR Color Type)
  var PNG_COLOR_TYPES = {
    0: 'Gri Tonlama (Grayscale)',
    2: 'RGB (Truecolor)',
    3: 'İndekslenmiş Palet (Indexed)',
    4: 'Gri Tonlama + Alfa Kanalı',
    6: 'RGBA (Truecolor + Alfa)'
  };

  // EXIF Yönlendirme (Orientation) Değerleri
  var EXIF_ORIENTATIONS = {
    1: 'Normal (0°)',
    2: 'Yatay Çevrilmiş',
    3: '180° Döndürülmüş',
    4: 'Dikey Çevrilmiş',
    5: '90° Saat Yönünün Tersine + Yatay Çevrilmiş',
    6: '90° Saat Yönünde Döndürülmüş',
    7: '90° Saat Yönünde + Yatay Çevrilmiş',
    8: '90° Saat Yönünün Tersine Döndürülmüş'
  };

  // =========================================================================
  // Yardımcı Fonksiyonlar (XSS Koruma, Kopyalama, URL Yönetimi)
  // =========================================================================

  /**
   * Dosya içerisinden okunan tüm metinleri güvenli şekilde HTML encode eder (XSS önlemi).
   * @param {*} value
   * @returns {string}
   */
  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Önceki görsel önizleme için oluşturulan Blob URL'yi bellekten serbest bırakır.
   */
  function revokeActiveObjectUrl() {
    if (activeObjectUrl) {
      try {
        URL.revokeObjectURL(activeObjectUrl);
      } catch (e) {
        // Yoksay
      }
      activeObjectUrl = null;
    }
  }

  /**
   * Metni panoya kopyalar (file:// ortamları için execCommand yedeği içerir).
   * @param {string} text
   * @param {HTMLElement} buttonEl
   */
  function copyTextToClipboard(text, buttonEl) {
    if (!text) return;

    function showFeedback() {
      if (!buttonEl) return;
      var origText = buttonEl.getAttribute('data-original-label') || 'Koordinatı Kopyala';
      buttonEl.textContent = 'Kopyalandı!';
      buttonEl.classList.add('copied');
      window.setTimeout(function () {
        buttonEl.textContent = origText;
        buttonEl.classList.remove('copied');
      }, 1500);
    }

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard
        .writeText(text)
        .then(showFeedback)
        .catch(function () {
          fallbackCopy(text, showFeedback);
        });
    } else {
      fallbackCopy(text, showFeedback);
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
      console.warn('[ExifModule] Pano kopyalama başarısız:', e);
    }
    document.body.removeChild(ta);
  }

  /**
   * DataView üzerinden belirtilen aralıktan ASCII string okur.
   * @param {DataView} view
   * @param {number} offset
   * @param {number} length
   * @returns {string}
   */
  function readAsciiString(view, offset, length) {
    var maxEnd = Math.min(view.byteLength, offset + length);
    var chars = [];
    for (var i = offset; i < maxEnd; i++) {
      var code = view.getUint8(i);
      if (code === 0) break;
      chars.push(String.fromCharCode(code));
    }
    return chars.join('').trim();
  }

  /**
   * İlk baytlara bakarak dosyanın JPEG veya PNG olup olmadığını tespit eder.
   * @param {Uint8Array} bytes
   * @returns {'JPEG'|'PNG'|null}
   */
  function detectImageFormat(bytes) {
    if (!bytes || bytes.length < 4) return null;

    // JPEG: FF D8
    if (bytes[0] === 0xff && bytes[1] === 0xd8) {
      return 'JPEG';
    }

    // PNG: 89 50 4E 47 (0D 0A 1A 0A)
    if (
      bytes.length >= 8 &&
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47 &&
      bytes[4] === 0x0d &&
      bytes[5] === 0x0a &&
      bytes[6] === 0x1a &&
      bytes[7] === 0x0a
    ) {
      return 'PNG';
    }

    return null;
  }

  // =========================================================================
  // Saf JavaScript Binary TIFF / EXIF / GPS Çözümleyici (DataView)
  // =========================================================================

  /**
   * TIFF veri tipinin bayt boyutunu döndürür.
   * @param {number} type
   * @returns {number}
   */
  function getTiffTypeSize(type) {
    switch (type) {
      case 1: // BYTE
      case 2: // ASCII
      case 6: // SBYTE
      case 7: // UNDEFINED
        return 1;
      case 3: // SHORT
      case 8: // SSHORT
        return 2;
      case 4: // LONG
      case 9: // SLONG
        return 4;
      case 5: // RATIONAL (2x LONG)
      case 10: // SRATIONAL (2x SLONG)
        return 8;
      default:
        return 0;
    }
  }

  /**
   * Tek bir IFD girdisinin değerini DataView ile okur.
   * @param {DataView} view
   * @param {number} tiffStart
   * @param {number} entryOffset
   * @param {boolean} littleEndian
   * @returns {*}
   */
  function readIfdEntryValue(view, tiffStart, entryOffset, littleEndian) {
    if (entryOffset + 12 > view.byteLength) return null;

    var type = view.getUint16(entryOffset + 2, littleEndian);
    var count = view.getUint32(entryOffset + 4, littleEndian);
    var typeSize = getTiffTypeSize(type);

    if (typeSize === 0 || count === 0) return null;

    var totalBytes = count * typeSize;
    var valueOffset;

    if (totalBytes <= 4) {
      valueOffset = entryOffset + 8;
    } else {
      var relativeOffset = view.getUint32(entryOffset + 8, littleEndian);
      valueOffset = tiffStart + relativeOffset;
    }

    if (valueOffset < tiffStart || valueOffset + totalBytes > view.byteLength) {
      return null;
    }

    // ASCII (type 2)
    if (type === 2) {
      return readAsciiString(view, valueOffset, count);
    }

    // BYTE (1) veya UNDEFINED (7)
    if (type === 1 || type === 7) {
      if (count === 1) {
        return view.getUint8(valueOffset);
      }
      var arr = [];
      var limit = Math.min(count, 64);
      for (var b = 0; b < limit; b++) {
        arr.push(view.getUint8(valueOffset + b));
      }
      return arr;
    }

    // SHORT (3)
    if (type === 3) {
      if (count === 1) {
        return view.getUint16(valueOffset, littleEndian);
      }
      var shorts = [];
      for (var s = 0; s < count; s++) {
        shorts.push(view.getUint16(valueOffset + s * 2, littleEndian));
      }
      return shorts;
    }

    // LONG (4)
    if (type === 4) {
      if (count === 1) {
        return view.getUint32(valueOffset, littleEndian);
      }
      var longs = [];
      for (var l = 0; l < count; l++) {
        longs.push(view.getUint32(valueOffset + l * 4, littleEndian));
      }
      return longs;
    }

    // SLONG (9)
    if (type === 9) {
      if (count === 1) {
        return view.getInt32(valueOffset, littleEndian);
      }
      var slongs = [];
      for (var sl = 0; sl < count; sl++) {
        slongs.push(view.getInt32(valueOffset + sl * 4, littleEndian));
      }
      return slongs;
    }

    // RATIONAL (5) - İşaretsiz Pay / Payda
    if (type === 5) {
      if (count === 1) {
        var num = view.getUint32(valueOffset, littleEndian);
        var den = view.getUint32(valueOffset + 4, littleEndian);
        return {
          num: num,
          den: den,
          value: den !== 0 ? num / den : 0
        };
      }
      var rationals = [];
      for (var r = 0; r < count; r++) {
        var rOff = valueOffset + r * 8;
        var rNum = view.getUint32(rOff, littleEndian);
        var rDen = view.getUint32(rOff + 4, littleEndian);
        rationals.push({
          num: rNum,
          den: rDen,
          value: rDen !== 0 ? rNum / rDen : 0
        });
      }
      return rationals;
    }

    // SRATIONAL (10) - İşaretli Pay / Payda
    if (type === 10) {
      if (count === 1) {
        var sNum = view.getInt32(valueOffset, littleEndian);
        var sDen = view.getInt32(valueOffset + 4, littleEndian);
        return {
          num: sNum,
          den: sDen,
          value: sDen !== 0 ? sNum / sDen : 0
        };
      }
      var srationals = [];
      for (var sr = 0; sr < count; sr++) {
        var srOff = valueOffset + sr * 8;
        var srNum = view.getInt32(srOff, littleEndian);
        var srDen = view.getInt32(srOff + 4, littleEndian);
        srationals.push({
          num: srNum,
          den: srDen,
          value: srDen !== 0 ? srNum / srDen : 0
        });
      }
      return srationals;
    }

    return null;
  }

  /**
   * Belirtilen offset'teki IFD tablosunu okur ve etiket -> değer haritası döndürür.
   * @param {DataView} view
   * @param {number} tiffStart
   * @param {number} ifdRelativeOffset
   * @param {boolean} littleEndian
   * @param {Object} visitedMap
   * @returns {Object}
   */
  function parseIfdTable(view, tiffStart, ifdRelativeOffset, littleEndian, visitedMap) {
    var tags = {};
    if (!ifdRelativeOffset || ifdRelativeOffset <= 0) return tags;

    var absOffset = tiffStart + ifdRelativeOffset;
    if (absOffset + 2 > view.byteLength) return tags;

    // Sonsuz döngü koruması
    if (visitedMap[absOffset]) return tags;
    visitedMap[absOffset] = true;

    var entryCount = view.getUint16(absOffset, littleEndian);
    // Makul üst sınır kontrolü
    if (entryCount > 500) entryCount = 500;

    for (var i = 0; i < entryCount; i++) {
      var entryOffset = absOffset + 2 + i * 12;
      if (entryOffset + 12 > view.byteLength) break;

      var tagId = view.getUint16(entryOffset, littleEndian);
      var val = readIfdEntryValue(view, tiffStart, entryOffset, littleEndian);
      if (val !== null && val !== '') {
        tags[tagId] = val;
      }
    }

    return tags;
  }

  /**
   * GPS Derece / Dakika / Saniye (DMS) rasyonel dizisini Ondalık Dereceye (Decimal Degrees) dönüştürür.
   * @param {Array} dmsArray
   * @param {string} ref - 'N', 'S', 'E' veya 'W'
   * @returns {{ decimal: number, dmsText: string }|null}
   */
  function convertGpsDmsToDecimal(dmsArray, ref) {
    if (!Array.isArray(dmsArray) || dmsArray.length < 3) return null;

    var d = typeof dmsArray[0] === 'object' ? dmsArray[0].value : Number(dmsArray[0]);
    var m = typeof dmsArray[1] === 'object' ? dmsArray[1].value : Number(dmsArray[1]);
    var s = typeof dmsArray[2] === 'object' ? dmsArray[2].value : Number(dmsArray[2]);

    if (isNaN(d) || isNaN(m) || isNaN(s)) return null;

    var decimal = d + m / 60 + s / 3600;
    var cleanRef = typeof ref === 'string' ? ref.trim().toUpperCase() : '';

    if (cleanRef === 'S' || cleanRef === 'W') {
      decimal = -Math.abs(decimal);
    }

    var dmsText =
      d.toFixed(0) + '° ' +
      m.toFixed(0) + '\' ' +
      s.toFixed(2) + '" ' +
      (cleanRef || '');

    return {
      decimal: decimal,
      dmsText: dmsText.trim()
    };
  }

  /**
   * TIFF başlığı (II veya MM) ile başlayan EXIF bloğunu ayrıştırır.
   * @param {DataView} view
   * @param {number} tiffStart
   * @returns {{ rows: Array<{label: string, value: string}>, gps: Object|null }}
   */
  function parseTiffExifBlock(view, tiffStart) {
    if (tiffStart + 8 > view.byteLength) {
      throw new Error('TIFF başlığı eksik veya bozuk.');
    }

    var byteOrder = view.getUint16(tiffStart, false);
    var littleEndian;
    if (byteOrder === 0x4949) {
      littleEndian = true; // "II" - Intel (Little Endian)
    } else if (byteOrder === 0x4d4d) {
      littleEndian = false; // "MM" - Motorola (Big Endian)
    } else {
      throw new Error('Geçersiz TIFF byte sırası imzası.');
    }

    var tiffMagic = view.getUint16(tiffStart + 2, littleEndian);
    if (tiffMagic !== 0x002a) {
      throw new Error('Geçersiz TIFF sihirli sayısı (0x002A bekleniyordu).');
    }

    var ifd0Offset = view.getUint32(tiffStart + 4, littleEndian);
    var visited = {};

    var ifd0 = parseIfdTable(view, tiffStart, ifd0Offset, littleEndian, visited);
    var exifIfdOffset = typeof ifd0[0x8769] === 'number' ? ifd0[0x8769] : 0;
    var gpsIfdOffset = typeof ifd0[0x8825] === 'number' ? ifd0[0x8825] : 0;

    var exifIfd = exifIfdOffset
      ? parseIfdTable(view, tiffStart, exifIfdOffset, littleEndian, visited)
      : {};
    var gpsIfd = gpsIfdOffset
      ? parseIfdTable(view, tiffStart, gpsIfdOffset, littleEndian, visited)
      : {};

    var rows = [];

    // Byte sırası bilgisi
    rows.push({
      label: 'EXIF Byte Sırası (Endianness)',
      value: littleEndian ? 'Little Endian (II - 0x4949)' : 'Big Endian (MM - 0x4D4D)'
    });

    // Kamera Markası (0x010F)
    if (ifd0[0x010f]) {
      rows.push({ label: 'Kamera Markası (Make)', value: String(ifd0[0x010f]) });
    }

    // Kamera Modeli (0x0110)
    if (ifd0[0x0110]) {
      rows.push({ label: 'Kamera Modeli (Model)', value: String(ifd0[0x0110]) });
    }

    // Lens Markası / Modeli (0xA433 / 0xA434)
    if (exifIfd[0xa433]) {
      rows.push({ label: 'Lens Markası', value: String(exifIfd[0xa433]) });
    }
    if (exifIfd[0xa434]) {
      rows.push({ label: 'Lens Modeli', value: String(exifIfd[0xa434]) });
    }

    // Yazılım / Düzenleme İzleri (0x0131)
    if (ifd0[0x0131]) {
      rows.push({ label: 'Yazılım / Düzenleme İzi (Software)', value: String(ifd0[0x0131]) });
    }

    // Orijinal Çekim Tarihi (0x9003)
    if (exifIfd[0x9003]) {
      rows.push({ label: 'Orijinal Çekim Tarihi (DateTimeOriginal)', value: String(exifIfd[0x9003]) });
    }

    // Dijitalleştirme Tarihi (0x9004)
    if (exifIfd[0x9004]) {
      rows.push({ label: 'Dijitalleştirme Tarihi (DateTimeDigitized)', value: String(exifIfd[0x9004]) });
    }

    // Değiştirilme Tarihi (0x0132)
    if (ifd0[0x0132]) {
      rows.push({ label: 'Dosya Değiştirilme Tarihi (DateTime)', value: String(ifd0[0x0132]) });
    }

    // Pozlama Süresi (0x829A)
    if (exifIfd[0x829a] && typeof exifIfd[0x829a] === 'object') {
      var exp = exifIfd[0x829a];
      var expText;
      if (exp.value > 0 && exp.value < 1) {
        var denom = Math.round(1 / exp.value);
        expText = '1/' + denom + ' sn (' + exp.num + '/' + exp.den + ')';
      } else {
        expText = exp.value.toFixed(2).replace(/\.00$/, '') + ' sn';
      }
      rows.push({ label: 'Pozlama Süresi (ExposureTime)', value: expText });
    }

    // Diyafram / F-Number (0x829D)
    if (exifIfd[0x829d] && typeof exifIfd[0x829d] === 'object') {
      var fNum = exifIfd[0x829d].value;
      if (fNum > 0) {
        rows.push({ label: 'Diyafram Açıklığı (F-Number)', value: 'f/' + fNum.toFixed(1).replace(/\.0$/, '') });
      }
    }

    // ISO Duyarlılığı (0x8827)
    if (exifIfd[0x8827] !== undefined) {
      var isoVal = Array.isArray(exifIfd[0x8827]) ? exifIfd[0x8827][0] : exifIfd[0x8827];
      rows.push({ label: 'ISO Duyarlılığı (ISOSpeedRatings)', value: 'ISO ' + isoVal });
    }

    // Odak Uzaklığı (0x920A)
    if (exifIfd[0x920a] && typeof exifIfd[0x920a] === 'object') {
      var focal = exifIfd[0x920a].value;
      if (focal > 0) {
        rows.push({ label: 'Odak Uzaklığı (FocalLength)', value: focal.toFixed(1).replace(/\.0$/, '') + ' mm' });
      }
    }

    // Yönlendirme (0x0112)
    if (ifd0[0x0112] !== undefined) {
      var orientCode = ifd0[0x0112];
      var orientLabel = EXIF_ORIENTATIONS[orientCode] || ('Kod: ' + orientCode);
      rows.push({ label: 'Görüntü Yönlendirmesi (Orientation)', value: orientLabel });
    }

    // Sanatçı / Telif Hakkı / Açıklama
    if (ifd0[0x013b]) {
      rows.push({ label: 'Oluşturan / Sanatçı (Artist)', value: String(ifd0[0x013b]) });
    }
    if (ifd0[0x8298]) {
      rows.push({ label: 'Telif Hakkı (Copyright)', value: String(ifd0[0x8298]) });
    }
    if (ifd0[0x010e]) {
      rows.push({ label: 'Görsel Açıklaması (ImageDescription)', value: String(ifd0[0x010e]) });
    }

    // GPS Verileri (GPSIFD - 0x8825)
    var gpsResult = null;
    if (gpsIfd[0x0002] && gpsIfd[0x0004]) {
      var latParsed = convertGpsDmsToDecimal(gpsIfd[0x0002], gpsIfd[0x0001] || 'N');
      var lonParsed = convertGpsDmsToDecimal(gpsIfd[0x0004], gpsIfd[0x0003] || 'E');

      if (
        latParsed &&
        lonParsed &&
        Math.abs(latParsed.decimal) <= 90 &&
        Math.abs(lonParsed.decimal) <= 180
      ) {
        var altitudeText = 'Belirtilmemiş';
        if (gpsIfd[0x0006] && typeof gpsIfd[0x0006] === 'object') {
          var altVal = gpsIfd[0x0006].value;
          var altRef = gpsIfd[0x0005] === 1 ? -1 : 1;
          var signedAlt = altVal * altRef;
          altitudeText = signedAlt.toFixed(1) + ' m' + (altRef < 0 ? ' (Deniz seviyesinin altı)' : '');
        }

        gpsResult = {
          lat: latParsed.decimal,
          lon: lonParsed.decimal,
          latFixed: latParsed.decimal.toFixed(6),
          lonFixed: lonParsed.decimal.toFixed(6),
          latDms: latParsed.dmsText,
          lonDms: lonParsed.dmsText,
          altitude: altitudeText
        };

        rows.push({
          label: 'GPS Enlem (Latitude)',
          value: gpsResult.latFixed + ' (' + gpsResult.latDms + ')'
        });
        rows.push({
          label: 'GPS Boylam (Longitude)',
          value: gpsResult.lonFixed + ' (' + gpsResult.lonDms + ')'
        });
        rows.push({
          label: 'GPS Rakım (Altitude)',
          value: gpsResult.altitude
        });

        if (gpsIfd[0x001d]) {
          rows.push({ label: 'GPS Tarih Damgası (UTC)', value: String(gpsIfd[0x001d]) });
        }
      }
    }

    return {
      rows: rows,
      gps: gpsResult
    };
  }

  /**
   * JPEG dosyasındaki işaretçileri (markers) tarayarak 0xFFE1 APP1 Exif bloğunu ve boyutları çıkarır.
   * @param {ArrayBuffer} buffer
   * @returns {{ hasExif: boolean, width: number|null, height: number|null, rows: Array, gps: Object|null, error: string|null }}
   */
  function analyzeJpegBinary(buffer) {
    var view = new DataView(buffer);
    var len = view.byteLength;
    var offset = 2; // FF D8 SOI sonrasından başla

    var width = null;
    var height = null;
    var exifTiffStart = -1;

    while (offset + 1 < len) {
      // Hizalama için 0xFF işaretçi başlangıcını bul
      if (view.getUint8(offset) !== 0xff) {
        offset++;
        continue;
      }

      // Ardışık dolgu 0xFF baytlarını atla
      while (offset < len && view.getUint8(offset) === 0xff) {
        offset++;
      }
      if (offset >= len) break;

      var marker = view.getUint8(offset);
      offset++;

      // Parametresiz tek baytlık işaretçiler (SOI, EOI, RST0-RST7, TEM)
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        continue;
      }

      // EOI (End of Image) veya SOS (Start of Scan - sıkıştırılmış görüntü akışı başlangıcı)
      if (marker === 0xd9 || marker === 0xda) {
        break;
      }

      if (offset + 2 > len) break;
      var segmentLength = view.getUint16(offset, false); // Big-endian uzunluk (kendisi dahil)
      if (segmentLength < 2) break;

      var segmentDataStart = offset + 2;
      var nextSegmentOffset = offset + segmentLength;

      // SOF0, SOF1, SOF2 işaretçilerinden piksel çözünürlüğünü oku
      if ((marker === 0xc0 || marker === 0xc1 || marker === 0xc2) && segmentDataStart + 5 <= len) {
        height = view.getUint16(segmentDataStart + 1, false);
        width = view.getUint16(segmentDataStart + 3, false);
      }

      // APP1 (0xFFE1) segmenti ve "Exif\0\0" başlığı kontrolü
      if (marker === 0xe1 && segmentDataStart + 6 <= len) {
        if (
          view.getUint8(segmentDataStart) === 0x45 &&     // E
          view.getUint8(segmentDataStart + 1) === 0x78 && // x
          view.getUint8(segmentDataStart + 2) === 0x69 && // i
          view.getUint8(segmentDataStart + 3) === 0x66 && // f
          view.getUint8(segmentDataStart + 4) === 0x00 && // \0
          view.getUint8(segmentDataStart + 5) === 0x00    // \0
        ) {
          exifTiffStart = segmentDataStart + 6;
        }
      }

      if (exifTiffStart !== -1 && width !== null && height !== null) {
        break;
      }

      offset = nextSegmentOffset;
    }

    if (exifTiffStart === -1) {
      return {
        hasExif: false,
        width: width,
        height: height,
        rows: [],
        gps: null,
        error: null
      };
    }

    try {
      var parsed = parseTiffExifBlock(view, exifTiffStart);
      return {
        hasExif: true,
        width: width,
        height: height,
        rows: parsed.rows,
        gps: parsed.gps,
        error: null
      };
    } catch (err) {
      return {
        hasExif: true,
        width: width,
        height: height,
        rows: [],
        gps: null,
        error: err && err.message ? err.message : 'EXIF yapısı okunamadı.'
      };
    }
  }

  /**
   * PNG dosyasındaki IHDR, tEXt, tIME ve varsa eXIf chunk'larını DataView ile ayrıştırır.
   * @param {ArrayBuffer} buffer
   * @returns {{ width: number|null, height: number|null, rows: Array, gps: Object|null, error: string|null }}
   */
  function analyzePngBinary(buffer) {
    var view = new DataView(buffer);
    var len = view.byteLength;
    var offset = 8; // 8 baytlık PNG imzasını atla

    var width = null;
    var height = null;
    var rows = [];
    var gpsResult = null;
    var parseError = null;

    try {
      while (offset + 12 <= len) {
        var chunkLength = view.getUint32(offset, false); // Big Endian
        var chunkType = readAsciiString(view, offset + 4, 4);
        var dataOffset = offset + 8;
        var nextChunkOffset = dataOffset + chunkLength + 4; // +4 CRC

        if (nextChunkOffset > len) {
          break;
        }

        // IHDR: Görüntü Başlığı (Genişlik, Yükseklik, Bit Derinliği, Renk Türü)
        if (chunkType === 'IHDR' && chunkLength >= 13) {
          width = view.getUint32(dataOffset, false);
          height = view.getUint32(dataOffset + 4, false);
          var bitDepth = view.getUint8(dataOffset + 8);
          var colorType = view.getUint8(dataOffset + 9);
          var interlace = view.getUint8(dataOffset + 12);

          rows.push({ label: 'PNG Genişlik (IHDR)', value: width + ' px' });
          rows.push({ label: 'PNG Yükseklik (IHDR)', value: height + ' px' });
          rows.push({ label: 'Bit Derinliği (Bit Depth)', value: bitDepth + ' bit' });
          rows.push({
            label: 'Renk Modeli (Color Type)',
            value: PNG_COLOR_TYPES[colorType] || ('Bilinmeyen (' + colorType + ')')
          });
          rows.push({
            label: 'Tarama Yöntemi (Interlace)',
            value: interlace === 1 ? 'Adam7 Interlaced' : 'Standart (Non-interlaced)'
          });
        }

        // tEXt: Anahtar\0Değer metin üst verisi
        if (chunkType === 'tEXt' && chunkLength > 0) {
          var nullPos = -1;
          for (var i = 0; i < chunkLength; i++) {
            if (view.getUint8(dataOffset + i) === 0x00) {
              nullPos = i;
              break;
            }
          }

          if (nullPos > 0) {
            var keyword = readAsciiString(view, dataOffset, nullPos);
            var textStart = dataOffset + nullPos + 1;
            var textLen = chunkLength - nullPos - 1;
            var textChars = [];
            var maxChars = Math.min(textLen, 500);
            for (var c = 0; c < maxChars; c++) {
              textChars.push(String.fromCharCode(view.getUint8(textStart + c)));
            }
            var textVal = textChars.join('').trim();
            if (textLen > 500) {
              textVal += ' ... [kısaltıldı]';
            }

            if (keyword) {
              rows.push({
                label: 'PNG Metin Etiketi [' + keyword + ']',
                value: textVal || '(Boş)'
              });
            }
          }
        }

        // tIME: PNG Son Değiştirilme Zaman Damgası
        if (chunkType === 'tIME' && chunkLength >= 7) {
          var year = view.getUint16(dataOffset, false);
          var month = String(view.getUint8(dataOffset + 2)).padStart(2, '0');
          var day = String(view.getUint8(dataOffset + 3)).padStart(2, '0');
          var hour = String(view.getUint8(dataOffset + 4)).padStart(2, '0');
          var min = String(view.getUint8(dataOffset + 5)).padStart(2, '0');
          var sec = String(view.getUint8(dataOffset + 6)).padStart(2, '0');

          rows.push({
            label: 'PNG Zaman Damgası (tIME)',
            value: year + '-' + month + '-' + day + ' ' + hour + ':' + min + ':' + sec + ' UTC'
          });
        }

        // eXIf: PNG 1.5+ Gömülü EXIF Bloğu
        if (chunkType === 'eXIf' && chunkLength >= 8) {
          try {
            var embeddedExif = parseTiffExifBlock(view, dataOffset);
            if (embeddedExif.rows && embeddedExif.rows.length > 0) {
              rows = rows.concat(embeddedExif.rows);
            }
            if (embeddedExif.gps) {
              gpsResult = embeddedExif.gps;
            }
          } catch (exifErr) {
            // Gömülü eXIf bozuksa diğer chunk'ları okumaya devam et
          }
        }

        if (chunkType === 'IEND') {
          break;
        }

        offset = nextChunkOffset;
      }
    } catch (err) {
      parseError = err && err.message ? err.message : 'PNG chunk yapısı okunamadı.';
    }

    return {
      width: width,
      height: height,
      rows: rows,
      gps: gpsResult,
      error: parseError
    };
  }

  // =========================================================================
  // Arayüz Oluşturma ve Durum Yönetimi
  // =========================================================================

  /**
   * Dosya temizlendiğinde paneli başlangıç mesajına döndürür.
   */
  function resetPanelToEmpty() {
    revokeActiveObjectUrl();
    var panel = document.getElementById(PANEL_ID);
    if (!panel) return;

    panel.innerHTML =
      '<div class="module-placeholder">' +
        '<span class="placeholder-badge mono">[MODÜL: EXIF &amp; KONUM]</span>' +
        '<p class="placeholder-text">Analiz için yukarıdan bir dosya yükleyin</p>' +
      '</div>';
  }

  /**
   * Görsel olmayan dosyalar için bilgi kartı render eder.
   * @param {HTMLElement} panel
   */
  function renderNonImageNotice(panel) {
    panel.innerHTML =
      '<div class="exif-non-image-card">' +
        '<span class="exif-non-image-badge mono">DESTEKLENMEYEN MEDYA TÜRÜ</span>' +
        '<p class="exif-non-image-text">Bu dosya bir görsel formatı (JPEG/PNG) değil. EXIF ve konum analizi için bir fotoğraf yükleyin.</p>' +
      '</div>';
  }

  /**
   * GPS & Konum Kartı HTML'ini üretir.
   * @param {Object|null} gps
   * @returns {string}
   */
  function renderGpsCardHtml(gps) {
    if (!gps) {
      return (
        '<div class="exif-gps-safe-card">' +
          '<span class="gps-safe-dot" aria-hidden="true"></span>' +
          '<span class="gps-safe-text">Bu görselde GPS konum verisi tespit edilmedi</span>' +
        '</div>'
      );
    }

    var coordsPlain = gps.latFixed + ', ' + gps.lonFixed;
    var googleMapsUrl = 'https://www.google.com/maps?q=' + encodeURIComponent(gps.latFixed + ',' + gps.lonFixed);
    var osmUrl =
      'https://www.openstreetmap.org/?mlat=' +
      encodeURIComponent(gps.latFixed) +
      '&mlon=' +
      encodeURIComponent(gps.lonFixed) +
      '#map=16/' +
      encodeURIComponent(gps.latFixed) +
      '/' +
      encodeURIComponent(gps.lonFixed);

    return (
      '<div class="exif-gps-alert-card">' +
        '<div class="exif-gps-alert-header">' +
          '<span class="exif-gps-alert-title">GPS KONUM VERİSİ TESPİT EDİLDİ</span>' +
          '<span class="exif-gps-alert-badge mono">COĞRAFİ İZ</span>' +
        '</div>' +
        '<div class="exif-gps-coords-grid">' +
          '<div class="gps-coord-item">' +
            '<span class="gps-coord-label">Enlem (Latitude)</span>' +
            '<span class="gps-coord-value mono">' + escapeHtml(gps.latFixed) + ' <small>(' + escapeHtml(gps.latDms) + ')</small></span>' +
          '</div>' +
          '<div class="gps-coord-item">' +
            '<span class="gps-coord-label">Boylam (Longitude)</span>' +
            '<span class="gps-coord-value mono">' + escapeHtml(gps.lonFixed) + ' <small>(' + escapeHtml(gps.lonDms) + ')</small></span>' +
          '</div>' +
          '<div class="gps-coord-item">' +
            '<span class="gps-coord-label">Rakım (Altitude)</span>' +
            '<span class="gps-coord-value mono">' + escapeHtml(gps.altitude) + '</span>' +
          '</div>' +
        '</div>' +
        '<div class="exif-gps-actions">' +
          '<a href="' + googleMapsUrl + '" target="_blank" rel="noopener noreferrer" class="btn-gps-map btn-gps-gmaps">Google Maps\'te Aç</a>' +
          '<a href="' + osmUrl + '" target="_blank" rel="noopener noreferrer" class="btn-gps-map btn-gps-osm">OpenStreetMap\'te Aç</a>' +
          '<button type="button" id="btn-copy-gps" class="btn-gps-copy" data-gps-coords="' + escapeHtml(coordsPlain) + '" data-original-label="Koordinatı Kopyala">Koordinatı Kopyala</button>' +
        '</div>' +
      '</div>'
    );
  }

  /**
   * Metadata tablosu veya boş/uyarı mesajı HTML'ini üretir.
   * @param {'JPEG'|'PNG'} format
   * @param {Object} result
   * @returns {string}
   */
  function renderMetadataTableCardHtml(format, result) {
    var bodyContent = '';

    if (result.error) {
      bodyContent =
        '<div class="exif-warning-note">' +
          'EXIF/Üst veri ayrıştırılırken yapısal hata tespit edildi: ' + escapeHtml(result.error) +
        '</div>';
    } else if (format === 'JPEG' && (!result.hasExif || result.rows.length === 0)) {
      bodyContent =
        '<div class="exif-info-note">' +
          'EXIF verisi bulunamadı (Sosyal medya/mesajlaşma uygulamaları tarafından temizlenmiş olabilir).' +
        '</div>';
    } else if (result.rows.length === 0) {
      bodyContent =
        '<div class="exif-info-note">' +
          'Bu görsel dosyasında okunabilir ek üst veri etiketi bulunamadı.' +
        '</div>';
    } else {
      var trList = result.rows.map(function (row) {
        return (
          '<tr>' +
            '<td class="exif-td-key">' + escapeHtml(row.label) + '</td>' +
            '<td class="exif-td-val mono">' + escapeHtml(row.value) + '</td>' +
          '</tr>'
        );
      });

      bodyContent =
        '<div class="exif-table-wrap">' +
          '<table class="exif-meta-table">' +
            '<thead>' +
              '<tr>' +
                '<th>Etiket Adı</th>' +
                '<th>Değer</th>' +
              '</tr>' +
            '</thead>' +
            '<tbody>' + trList.join('') + '</tbody>' +
          '</table>' +
        '</div>';
    }

    return (
      '<div class="exif-card">' +
        '<div class="exif-card-header">' +
          '<h2 class="exif-card-title">Üst Veri (Metadata) ve Kamera Parametreleri</h2>' +
          '<span class="exif-tag mono">' + escapeHtml(format) + ' BINARY PARSER</span>' +
        '</div>' +
        bodyContent +
      '</div>'
    );
  }

  /**
   * Ana EXIF & GPS analiz akışını başlatır.
   * @param {File} file
   * @param {ArrayBuffer} buffer
   */
  function runExifAnalysis(file, buffer) {
    var panel = document.getElementById(PANEL_ID);
    if (!panel || !file || !buffer) return;

    revokeActiveObjectUrl();

    var bytes = new Uint8Array(buffer);
    var imageFormat = detectImageFormat(bytes);

    // JPEG veya PNG değilse bilgilendirme kartını göster
    if (!imageFormat) {
      renderNonImageNotice(panel);
      return;
    }

    var analysisResult;
    if (imageFormat === 'JPEG') {
      analysisResult = analyzeJpegBinary(buffer);
    } else {
      analysisResult = analyzePngBinary(buffer);
    }

    // Görsel önizleme URL'si oluştur
    activeObjectUrl = URL.createObjectURL(file);

    var initialResText =
      analysisResult.width && analysisResult.height
        ? analysisResult.width + ' x ' + analysisResult.height + ' px'
        : 'Çözünürlük okunuyor...';

    panel.innerHTML =
      '<div class="exif-module-grid">' +
        // 1. Görsel Önizleme ve Çözünürlük Şeridi
        '<div class="exif-preview-card">' +
          '<div class="exif-thumb-box">' +
            '<img id="exif-preview-img" class="exif-preview-img" src="' + activeObjectUrl + '" alt="Yüklenen görsel önizlemesi">' +
          '</div>' +
          '<div class="exif-preview-meta">' +
            '<div class="exif-preview-badges">' +
              '<span class="exif-format-badge mono">' + escapeHtml(imageFormat) + ' GÖRSEL</span>' +
              '<span id="exif-resolution-badge" class="exif-res-badge mono">' + escapeHtml(initialResText) + '</span>' +
            '</div>' +
            '<p class="exif-preview-filename mono">' + escapeHtml(file.name) + '</p>' +
            '<p class="exif-preview-hint">Görsel önizlemesi tamamen tarayıcı belleğindeki yerel nesne URL\'si üzerinden oluşturulmuştur.</p>' +
          '</div>' +
        '</div>' +

        // 2. GPS & Konum Kartı
        renderGpsCardHtml(analysisResult.gps) +

        // 3. Metadata Tablosu Kartı
        renderMetadataTableCardHtml(imageFormat, analysisResult) +
      '</div>';

    // Tarayıcı görseli decode ettiğinde kesin piksel çözünürlüğünü doğrula/güncelle
    var imgEl = document.getElementById('exif-preview-img');
    var resBadgeEl = document.getElementById('exif-resolution-badge');
    if (imgEl && resBadgeEl) {
      imgEl.addEventListener('load', function () {
        if (imgEl.naturalWidth > 0 && imgEl.naturalHeight > 0) {
          resBadgeEl.textContent = imgEl.naturalWidth + ' x ' + imgEl.naturalHeight + ' px';
        }
      });
      imgEl.addEventListener('error', function () {
        if (!analysisResult.width || !analysisResult.height) {
          resBadgeEl.textContent = 'Görsel önizlenemedi (Bozuk veri)';
        }
      });
    }

    // GPS Koordinatı Kopyala butonu dinleyicisi
    var copyGpsBtn = document.getElementById('btn-copy-gps');
    if (copyGpsBtn) {
      copyGpsBtn.addEventListener('click', function () {
        var coords = copyGpsBtn.getAttribute('data-gps-coords');
        if (coords) {
          copyTextToClipboard(coords, copyGpsBtn);
        }
      });
    }
  }

  // =========================================================================
  // Olay Dinleyicileri ve Başlatma
  // =========================================================================

  document.addEventListener('triage:fileLoaded', function (event) {
    var detail = event && event.detail ? event.detail : null;
    if (detail && detail.file && detail.buffer) {
      runExifAnalysis(detail.file, detail.buffer);
    } else if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runExifAnalysis(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  });

  document.addEventListener('triage:fileCleared', function () {
    resetPanelToEmpty();
  });

  function bootstrapIfFileExists() {
    if (window.TriageApp && window.TriageApp.currentFile && window.TriageApp.currentBuffer) {
      runExifAnalysis(window.TriageApp.currentFile, window.TriageApp.currentBuffer);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapIfFileExists);
  } else {
    bootstrapIfFileExists();
  }
})();
