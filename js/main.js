/* ============================================================
   МАКРОЭКОНОМИЧЕСКИЙ АНАЛИЗ ТАЙВАНЯ — основной скрипт
   1) экран входа по коду доступа + расшифровка контента
   2) масштабирование сцены 1440x810
   3) навигация по слайдам
   4) общая тема для графиков Plotly (использовать при создании графиков)
   5) загрузка и расшифровка защищённых данных/картинок/графиков
   ============================================================ */

(function () {
  "use strict";

  /* ----------------------------------------------------------
     0. КРИПТО-ПАРАМЕТРЫ И ХЕЛПЕРЫ
     ----------------------------------------------------------
     Данные, картинки и скрипты графиков хранятся в виде .enc
     файлов (AES-256-GCM), зашифрованных ключом, выведенным из
     кода доступа через PBKDF2-SHA256.

     SALT_HEX и ITERATIONS должны совпадать со значениями в
     tools/encrypt-assets.js -- иначе расшифровка не сработает.
     ---------------------------------------------------------- */

  var SALT_HEX = "b0a1cc483050fd6c839bef777db720fe";
  var ITERATIONS = 200000;
  var VERIFY_PLAINTEXT = "TAIWAN-MACRO-OK";
  var VERIFY_URL = "js/encrypted/verify.enc";
  var SESSION_KEY = "taiwan-macro-key";

  // Ключ, выведенный при разблокировке -- кэшируется здесь, чтобы графики
  // могли по требованию расшифровывать дополнительные картинки
  // (например, флаги в Treemap или карту регионов), которые не были
  // частью изначального набора img[data-enc] на странице.
  var cachedKey = null;

  var DATA_FILES = ["data-gdp", "data-composition", "data-fy", "data-demographics", "data-inflation", "data-house", "data-money", "data-currency", "data-fiscal", "data-trade", "data-geo", "data-cb", "data-bop"];
  var CHART_FILES = [
    "chart-g1", "chart-g2a", "chart-g2b",
    "chart-g3a", "chart-g3b", "chart-g3c",
    "chart-g4a", "chart-g4b", "chart-g4c", "chart-g4d",
    "chart-g5a", "chart-g5b",
    "chart-g7",
    "chart-g10a", "chart-g10b",
    "chart-g11a", "chart-g11b",
    "chart-g12a", "chart-g12b",
    "chart-g13",
    "chart-g14a", "chart-g14b",
    "chart-g15", "chart-g16",
    "chart-g17a",
    "chart-g18"
  ];

  function hexToBytes(hex) {
    var bytes = new Uint8Array(hex.length / 2);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
  }

  function base64ToBytes(b64) {
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function bytesToBase64(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function deriveKey(password, extractable) {
    var enc = new TextEncoder();
    return crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"])
      .then(function (baseKey) {
        return crypto.subtle.deriveKey(
          { name: "PBKDF2", salt: hexToBytes(SALT_HEX), iterations: ITERATIONS, hash: "SHA-256" },
          baseKey,
          { name: "AES-GCM", length: 256 },
          !!extractable,
          ["decrypt"]
        );
      });
  }

  function importRawKey(rawBytes) {
    return crypto.subtle.importKey("raw", rawBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  }

  function fetchText(url) {
    return fetch(url).then(function (res) {
      if (!res.ok) throw new Error("Failed to load " + url);
      return res.text();
    });
  }

  // base64(iv[12] + ciphertext + authTag[16]) -> ArrayBuffer (decrypted data)
  function decryptBase64(key, b64) {
    var bytes = base64ToBytes(b64);
    var iv = bytes.slice(0, 12);
    var data = bytes.slice(12);
    return crypto.subtle.decrypt({ name: "AES-GCM", iv: iv }, key, data);
  }

  function runScriptText(text) {
    (new Function(text))();
  }

  /* ----------------------------------------------------------
     1. ЭКРАН ВХОДА
     ---------------------------------------------------------- */

  var loginScreen = document.getElementById("login-screen");
  var loginForm = document.getElementById("login-form");
  var accessInput = document.getElementById("access-code");
  var loginError = document.getElementById("login-error");
  var loginStatus = document.getElementById("login-status");
  var stageWrapper = document.getElementById("stage-wrapper");

  function requestFullscreen() {
    var el = document.documentElement;
    var request = el.requestFullscreen || el.webkitRequestFullscreen || el.msRequestFullscreen;
    if (request) {
      try {
        request.call(el).catch(function () {});
      } catch (err) {
        /* полноэкранный режим недоступен -- продолжаем без него */
      }
    }
  }

  function setLoading(isLoading) {
    accessInput.disabled = isLoading;
    if (loginStatus) loginStatus.hidden = !isLoading;
  }

  // Раскрыть сцену после того, как защищённый контент загружен и расшифрован
  function revealStage(viaUserGesture) {
    loginScreen.classList.add("is-hidden");
    stageWrapper.hidden = false;
    fitStage();
    renderSlide();

    if (viaUserGesture) {
      requestFullscreen();
    }
  }

  function unlockWithKey(key, viaUserGesture) {
    cachedKey = key;
    return loadProtectedContent(key).then(function () {
      revealStage(viaUserGesture);
    });
  }

  // Если ключ уже выводился в этой сессии браузера -- не спрашивать код снова
  (function tryAutoUnlock() {
    var cached = sessionStorage.getItem(SESSION_KEY);
    if (!cached) return;

    importRawKey(base64ToBytes(cached))
      .then(function (key) {
        return unlockWithKey(key, false);
      })
      .catch(function () {
        sessionStorage.removeItem(SESSION_KEY);
      });
  })();

  loginForm.addEventListener("submit", function (e) {
    e.preventDefault();
    var value = accessInput.value.trim();
    if (!value) return;

    loginError.hidden = true;
    setLoading(true);

    deriveKey(value, true)
      .then(function (key) {
        // Проверяем код доступа: расшифровка verify.enc должна дать VERIFY_PLAINTEXT
        return fetchText(VERIFY_URL)
          .then(function (b64) { return decryptBase64(key, b64); })
          .then(function (buf) {
            var text = new TextDecoder("utf-8").decode(buf);
            if (text !== VERIFY_PLAINTEXT) throw new Error("Неверный код доступа");
            return key;
          });
      })
      .then(function (key) {
        return crypto.subtle.exportKey("raw", key).then(function (raw) {
          try {
            sessionStorage.setItem(SESSION_KEY, bytesToBase64(new Uint8Array(raw)));
          } catch (storageErr) {
            /* sessionStorage недоступен -- просто не кэшируем ключ */
          }
          return unlockWithKey(key, true);
        });
      })
      .then(function () {
        setLoading(false);
      })
      .catch(function () {
        setLoading(false);
        loginError.hidden = false;
        accessInput.value = "";
        accessInput.focus();
      });
  });

  /* ----------------------------------------------------------
     2. МАСШТАБИРОВАНИЕ СЦЕНЫ (1440 x 810)
     ---------------------------------------------------------- */

  var STAGE_WIDTH = 1440;
  var STAGE_HEIGHT = 810;
  var stage = document.getElementById("stage");

  function fitStage() {
    var scale = Math.min(
      window.innerWidth / STAGE_WIDTH,
      window.innerHeight / STAGE_HEIGHT
    );
    stage.style.transform = "scale(" + scale + ")";
  }

  window.addEventListener("resize", fitStage);
  fitStage();

  /* ----------------------------------------------------------
     3. НАВИГАЦИЯ ПО СЛАЙДАМ
     ---------------------------------------------------------- */

  var slides = Array.prototype.slice.call(document.querySelectorAll(".slide"));
  var currentIndex = 0;

  var btnPrev = document.getElementById("nav-prev");
  var btnNext = document.getElementById("nav-next");

  function renderSlide() {
    slides.forEach(function (slide, i) {
      slide.classList.toggle("active", i === currentIndex);
    });

    btnPrev.classList.toggle("is-disabled", currentIndex === 0);
    btnNext.classList.toggle("is-disabled", currentIndex === slides.length - 1);

    // Подсказка для будущих графиков: пересчитать размер активного Plotly-графика
    var active = slides[currentIndex];
    var chartDiv = active.querySelector(".js-plotly-plot");
    if (chartDiv && window.Plotly) {
      window.Plotly.Plots.resize(chartDiv);
    }
  }

  function goTo(index) {
    if (index < 0 || index >= slides.length) return;
    currentIndex = index;
    renderSlide();
  }

  function goNext() {
    goTo(currentIndex + 1);
  }

  function goPrev() {
    goTo(currentIndex - 1);
  }

  function goHome() {
    goTo(0);
  }

  btnNext.addEventListener("click", goNext);
  btnPrev.addEventListener("click", goPrev);

  document.addEventListener("keydown", function (e) {
    if (loginScreen && !loginScreen.classList.contains("is-hidden")) return;

    if (e.key === "ArrowRight" || e.key === "PageDown") {
      goNext();
    } else if (e.key === "ArrowLeft" || e.key === "PageUp") {
      goPrev();
    } else if (e.key === "Home") {
      goHome();
    }
  });

  renderSlide();

  /* ----------------------------------------------------------
     3.5. КАСТОМНЫЙ КУРСОР (точка)
     ---------------------------------------------------------- */

  var cursorDot = document.getElementById("cursor-dot");

  if (cursorDot && stageWrapper) {
    var cursorRaf = null;
    var cursorX = 0;
    var cursorY = 0;

    function moveCursorDot() {
      cursorDot.style.transform = "translate(" + cursorX + "px, " + cursorY + "px) translate(-50%, -50%)";
      cursorRaf = null;
    }

    stageWrapper.addEventListener("mousemove", function (e) {
      cursorX = e.clientX;
      cursorY = e.clientY;
      cursorDot.classList.add("is-visible");
      if (cursorRaf === null) cursorRaf = requestAnimationFrame(moveCursorDot);

      var interactive = e.target.closest("button, a, input, label, .g1-chip, .g1-seg-btn, .g2-toggle-btn, .nav-btn");
      cursorDot.classList.toggle("is-active", !!interactive);
    });

    stageWrapper.addEventListener("mouseleave", function () {
      cursorDot.classList.remove("is-visible");
    });
  }

  /* ----------------------------------------------------------
     4. ОБЩАЯ ТЕМА ДЛЯ ГРАФИКОВ PLOTLY
     ---------------------------------------------------------- */

  window.chartTheme = {
    colors: [
      "#234B9B",
      "#5B82C7",
      "#9FB6E3",
      "#E8A93B",
      "#E36464"
    ],

    layout: {
      font: {
        family: "Roboto Mono, monospace",
        size: 13,
        color: "#234B9B"
      },
      colorway: ["#234B9B", "#5B82C7", "#9FB6E3", "#E8A93B", "#E36464"],
      margin: { l: 60, r: 30, t: 60, b: 60 },
      paper_bgcolor: "rgba(0,0,0,0)",
      plot_bgcolor: "rgba(0,0,0,0)",
      title: {
        font: {
          family: "Montserrat, sans-serif",
          size: 18,
          color: "#234B9B"
        },
        x: 0.02,
        xanchor: "left"
      },
      xaxis: {
        gridcolor: "#E3E8F2",
        zerolinecolor: "#E3E8F2",
        tickfont: { family: "Roboto Mono, monospace", size: 12 },
        rangeslider: { visible: true, thickness: 0.08, bgcolor: "#F4F6FB" },
        showgrid: true
      },
      yaxis: {
        gridcolor: "#E3E8F2",
        zerolinecolor: "#E3E8F2",
        tickfont: { family: "Roboto Mono, monospace", size: 12 },
        showgrid: true
      },
      legend: {
        font: { family: "Roboto Mono, monospace", size: 12 },
        orientation: "h",
        y: -0.25
      },
      hoverlabel: {
        font: { family: "Roboto Mono, monospace", size: 12 },
        bgcolor: "#234B9B",
        bordercolor: "#234B9B",
        font_color: "#ffffff"
      }
    },

    config: {
      displaylogo: false,
      responsive: true,
      modeBarButtonsToRemove: ["lasso2d", "select2d"],
      locale: "ru"
    }
  };

  /* ----------------------------------------------------------
     5. ЗАГРУЗКА И РАСШИФРОВКА ЗАЩИЩЁННОГО КОНТЕНТА
     ----------------------------------------------------------
     Выполняется один раз после успешного входа (или автоматически,
     если ключ уже сохранён в sessionStorage этой сессии браузера):
       1) расшифровываем data-*.js и fy_data.json и выполняем их --
          они объявляют window.GDP_DATA / G2_DATA / G3_DATA / G4_DATA;
       2) расшифровываем картинки (img[data-enc]) и подставляем
          их как blob: URL;
       3) расшифровываем chart-*.js и выполняем -- они строят графики
          Plotly в уже видимых контейнерах.
     ---------------------------------------------------------- */

  function loadDataFiles(key) {
    var decoder = new TextDecoder("utf-8");
    return Promise.all(DATA_FILES.map(function (name) {
      return fetchText("js/encrypted/" + name + ".js.enc")
        .then(function (b64) { return decryptBase64(key, b64); })
        .then(function (buf) { runScriptText(decoder.decode(buf)); });
    }));
  }

  function loadEncryptedImages(key) {
    var images = Array.prototype.slice.call(document.querySelectorAll("img[data-enc]"));
    return Promise.all(images.map(function (img) {
      return fetchText(img.getAttribute("data-enc"))
        .then(function (b64) { return decryptBase64(key, b64); })
        .then(function (buf) {
          var blob = new Blob([buf], { type: "image/svg+xml" });
          img.src = URL.createObjectURL(blob);
        });
    }));
  }

  function loadChartFiles(key) {
    var decoder = new TextDecoder("utf-8");
    return Promise.all(CHART_FILES.map(function (name) {
      return fetchText("js/encrypted/" + name + ".js.enc")
        .then(function (b64) { return decryptBase64(key, b64); })
        .then(function (buf) { runScriptText(decoder.decode(buf)); });
    }));
  }

  var protectedContentPromise = null;

  function loadProtectedContent(key) {
    if (!protectedContentPromise) {
      protectedContentPromise = Promise.all([
        loadDataFiles(key).then(function () { return loadChartFiles(key); }),
        loadEncryptedImages(key)
      ]);
    }
    return protectedContentPromise;
  }

  /* ----------------------------------------------------------
     6. РАСШИФРОВКА КАРТИНОК ПО ТРЕБОВАНИЮ
     ----------------------------------------------------------
     В отличие от loadEncryptedImages() (выполняется один раз для
     img[data-enc], присутствующих на странице изначально), эти
     хелперы позволяют графикам расшифровывать дополнительные
     SVG-картинки (флаги, карту регионов) динамически, используя
     кэшированный ключ.
     ---------------------------------------------------------- */

  function decryptAssetBuffer(filename) {
    if (!cachedKey) return Promise.reject(new Error("Контент ещё не разблокирован"));
    return fetchText("assets/img/encrypted/" + filename + ".enc")
      .then(function (b64) { return decryptBase64(cachedKey, b64); });
  }

  // Возвращает Promise<string> с расшифрованным текстом файла
  // (например, исходник SVG для инлайн-вставки и раскраски).
  window.decryptAssetText = function (filename) {
    return decryptAssetBuffer(filename).then(function (buf) {
      return new TextDecoder("utf-8").decode(buf);
    });
  };

  // Возвращает Promise<string> с blob: URL для использования в
  // <img src> или background-image.
  window.decryptImageUrl = function (filename, mime) {
    return decryptAssetBuffer(filename).then(function (buf) {
      var blob = new Blob([buf], { type: mime || "image/svg+xml" });
      return URL.createObjectURL(blob);
    });
  };

})();
