/**
 * Adli Bilişim & Triyaj Aracı (Forensic Triage Kit)
 * Faz 1: İskelet, Dosya Yönetimi ve Olay Mimarisi
 *
 * Not: file:// protokolü üzerinden doğrudan çalışabilmesi için ES6 module
 * (import/export) kullanılmamıştır. Tüm modüller window.TriageApp ve
 * özel DOM olayları (triage:fileLoaded, triage:fileCleared) üzerinden haberleşir.
 */

(function () {
  'use strict';

  // Mesaj sabitleri
  var MSG_NO_FILE = 'Analiz için yukarıdan bir dosya yükleyin';
  var MSG_NEXT_PHASE = 'Bu modül bir sonraki fazda eklenecek';

  // Global Uygulama Durumu ve API Nesnesi
  window.TriageApp = {
    currentFile: null,
    currentBuffer: null,
    formatBytes: formatBytes,
    formatDate: formatDate,
    clearFile: clearFile,
    activateTab: activateTab
  };

  // DOM Elemanları
  var dropZone = null;
  var fileInput = null;
  var fileInfoBar = null;
  var infoFileName = null;
  var infoFileSize = null;
  var infoFileType = null;
  var infoFileDate = null;
  var btnClearFile = null;
  var tabButtons = [];
  var tabPanels = [];

  // İç içe sürükleme olaylarında titreşimi önlemek için sayaç
  var dragCounter = 0;

  /**
   * Sayfa yüklendiğinde arayüz bileşenlerini ve dinleyicileri başlatır.
   */
  document.addEventListener('DOMContentLoaded', function () {
    cacheDOM();
    bindDropZoneEvents();
    bindTabEvents();
    bindClearButtonEvent();
  });

  /**
   * Gerekli DOM referanslarını önbelleğe alır.
   */
  function cacheDOM() {
    dropZone = document.getElementById('drop-zone');
    fileInput = document.getElementById('file-input');
    fileInfoBar = document.getElementById('file-info-bar');
    infoFileName = document.getElementById('info-file-name');
    infoFileSize = document.getElementById('info-file-size');
    infoFileType = document.getElementById('info-file-type');
    infoFileDate = document.getElementById('info-file-date');
    btnClearFile = document.getElementById('btn-clear-file');
    tabButtons = Array.prototype.slice.call(document.querySelectorAll('.tab-btn'));
    tabPanels = Array.prototype.slice.call(document.querySelectorAll('.tab-panel'));
  }

  /**
   * Sürükle-bırak ve tıklayarak dosya seçme olaylarını bağlar.
   */
  function bindDropZoneEvents() {
    if (!dropZone || !fileInput) return;

    // Pencere genelinde yanlışlıkla bırakılan dosyaların tarayıcıda açılmasını engelle
    window.addEventListener('dragover', function (e) {
      e.preventDefault();
    });

    window.addEventListener('drop', function (e) {
      e.preventDefault();
    });

    // Tıklama ve klavye (Enter / Space) ile dosya seçiciyi aç
    dropZone.addEventListener('click', function () {
      fileInput.click();
    });

    dropZone.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        fileInput.click();
      }
    });

    // Dosya seçici değiştiğinde dosyayı işle
    fileInput.addEventListener('change', function (e) {
      if (e.target.files && e.target.files.length > 0) {
        processSelectedFile(e.target.files[0]);
      }
    });

    // Sürükleme görsel geri bildirimleri
    dropZone.addEventListener('dragenter', function (e) {
      e.preventDefault();
      e.stopPropagation();
      dragCounter++;
      dropZone.classList.add('drag-over');
    });

    dropZone.addEventListener('dragover', function (e) {
      e.preventDefault();
      e.stopPropagation();
      if (e.dataTransfer) {
        e.dataTransfer.dropEffect = 'copy';
      }
      dropZone.classList.add('drag-over');
    });

    dropZone.addEventListener('dragleave', function (e) {
      e.preventDefault();
      e.stopPropagation();
      dragCounter--;
      if (dragCounter <= 0) {
        dragCounter = 0;
        dropZone.classList.remove('drag-over');
      }
    });

    dropZone.addEventListener('drop', function (e) {
      e.preventDefault();
      e.stopPropagation();
      dragCounter = 0;
      dropZone.classList.remove('drag-over');

      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        processSelectedFile(e.dataTransfer.files[0]);
      }
    });
  }

  /**
   * "Dosyayı Temizle" butonunun tıklama olayını bağlar.
   */
  function bindClearButtonEvent() {
    if (!btnClearFile) return;
    btnClearFile.addEventListener('click', function () {
      clearFile();
    });
  }

  /**
   * Sekme (Tab) butonları için geçiş olaylarını bağlar.
   */
  function bindTabEvents() {
    tabButtons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var targetTabId = btn.getAttribute('data-tab');
        if (targetTabId) {
          activateTab(targetTabId);
        }
      });
    });
  }

  /**
   * Belirtilen ID'ye sahip sekmeyi ve içerik panelini aktif eder.
   * @param {string} targetTabId - Örn: "tab-integrity"
   */
  function activateTab(targetTabId) {
    tabButtons.forEach(function (btn) {
      var isTarget = btn.getAttribute('data-tab') === targetTabId;
      btn.classList.toggle('active', isTarget);
      btn.setAttribute('aria-selected', isTarget ? 'true' : 'false');
    });

    tabPanels.forEach(function (panel) {
      var isTarget = panel.id === targetTabId;
      panel.classList.toggle('active', isTarget);
      if (isTarget) {
        panel.removeAttribute('hidden');
      } else {
        panel.setAttribute('hidden', '');
      }
    });
  }

  /**
   * Seçilen File nesnesini ArrayBuffer olarak okur, global duruma kaydeder,
   * arayüzü günceller ve 'triage:fileLoaded' olayını yayınlar.
   * @param {File} file
   */
  function processSelectedFile(file) {
    if (!file) return;

    readFileAsArrayBuffer(file)
      .then(function (buffer) {
        // Global nesneyi güncelle
        window.TriageApp.currentFile = file;
        window.TriageApp.currentBuffer = buffer;

        // Arayüz bilgi şeridini ve sekme yer tutucularını güncelle
        renderFileInfo(file);
        updatePlaceholders(true);

        // Sonraki faz modülleri için özel olayı tetikle
        document.dispatchEvent(
          new CustomEvent('triage:fileLoaded', {
            detail: {
              file: file,
              buffer: buffer
            }
          })
        );
      })
      .catch(function (err) {
        console.error('[TriageApp] Dosya okuma hatası:', err);
        alert('Dosya belleğe okunurken bir hata oluştu. Lütfen geçerli bir dosya seçin.');
      });
  }

  /**
   * Dosyayı tarayıcı uyumlu şekilde ArrayBuffer olarak okur.
   * @param {File} file
   * @returns {Promise<ArrayBuffer>}
   */
  function readFileAsArrayBuffer(file) {
    if (typeof file.arrayBuffer === 'function') {
      return file.arrayBuffer();
    }

    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function (event) {
        resolve(event.target.result);
      };
      reader.onerror = function () {
        reject(reader.error || new Error('FileReader okuma hatası'));
      };
      reader.readAsArrayBuffer(file);
    });
  }

  /**
   * Seçili dosya bilgilerini üst bilgi şeridine yazar ve şeridi görünür yapar.
   * @param {File} file
   */
  function renderFileInfo(file) {
    var mimeType = file.type && file.type.trim() !== '' ? file.type : 'Bilinmiyor';

    infoFileName.textContent = file.name;
    infoFileName.title = file.name;
    infoFileSize.textContent = formatBytes(file.size);
    infoFileType.textContent = mimeType;
    infoFileDate.textContent = formatDate(file.lastModified);

    fileInfoBar.classList.remove('hidden');
  }

  /**
   * Yüklü dosyayı bellekten ve arayüzden temizler, 'triage:fileCleared' olayını tetikler.
   */
  function clearFile() {
    window.TriageApp.currentFile = null;
    window.TriageApp.currentBuffer = null;

    if (fileInput) {
      fileInput.value = '';
    }

    if (fileInfoBar) {
      fileInfoBar.classList.add('hidden');
    }

    updatePlaceholders(false);

    document.dispatchEvent(new CustomEvent('triage:fileCleared'));
  }

  /**
   * 4 sekme panelindeki Faz 1 durum mesajlarını günceller.
   * @param {boolean} hasFile
   */
  function updatePlaceholders(hasFile) {
    var placeholders = document.querySelectorAll('.module-placeholder');
    placeholders.forEach(function (box) {
      box.classList.toggle('has-file', hasFile);
      var textEl = box.querySelector('.placeholder-text');
      if (textEl) {
        textEl.textContent = hasFile ? MSG_NEXT_PHASE : MSG_NO_FILE;
      }
    });
  }

  /**
   * Bayt cinsinden dosya boyutunu okunabilir formata (B, KB, MB, GB) dönüştürür.
   * @param {number} bytes
   * @returns {string}
   */
  function formatBytes(bytes) {
    if (typeof bytes !== 'number' || isNaN(bytes) || bytes < 0) {
      return '0 B';
    }
    if (bytes === 0) {
      return '0 B';
    }

    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var k = 1024;
    var index = Math.floor(Math.log(bytes) / Math.log(k));
    if (index >= units.length) {
      index = units.length - 1;
    }

    var value = bytes / Math.pow(k, index);
    var formatted = index === 0 ? value.toString() : value.toFixed(2);
    return formatted + ' ' + units[index];
  }

  /**
   * Zaman damgasını (timestamp) okunabilir Türkçe tarih/saat formatına dönüştürür.
   * @param {number} timestamp
   * @returns {string}
   */
  function formatDate(timestamp) {
    if (!timestamp) {
      return 'Bilinmiyor';
    }

    try {
      var date = new Date(timestamp);
      return date.toLocaleString('tr-TR', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
      });
    } catch (e) {
      return new Date(timestamp).toISOString();
    }
  }
})();
