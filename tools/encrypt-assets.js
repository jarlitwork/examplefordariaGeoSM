#!/usr/bin/env node
/* ============================================================
   Шифрование данных, картинок и скриптов графиков перед публикацией
   на GitHub Pages.

   Использование:
     node tools/encrypt-assets.js "код-доступа"

   Скрипт читает "сырые" файлы из js/ и assets/img/, шифрует их
   AES-256-GCM ключом, выведенным из кода доступа (PBKDF2-SHA256),
   и сохраняет результат в js/encrypted/ и assets/img/encrypted/.

   ВАЖНО: SALT_HEX и ITERATIONS должны совпадать со значениями
   в js/main.js — иначе расшифровка в браузере не сработает.

   Зашифрованные .enc файлы можно безопасно публиковать в
   публичном репозитории — без правильного кода доступа их
   содержимое не читается.
   ============================================================ */

"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SALT_HEX = "b0a1cc483050fd6c839bef777db720fe".slice(0, 32); // 16 байт
const ITERATIONS = 200000;
const VERIFY_PLAINTEXT = "TAIWAN-MACRO-OK";

const code = process.argv[2];
if (!code) {
  console.error("Использование: node tools/encrypt-assets.js \"код-доступа\"");
  process.exit(1);
}

const ROOT = path.join(__dirname, "..");

function deriveKey(password) {
  return crypto.pbkdf2Sync(password, Buffer.from(SALT_HEX, "hex"), ITERATIONS, 32, "sha256");
}

function encryptBuffer(key, buf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(buf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, ciphertext, tag]).toString("base64");
}

function encryptFile(key, srcPath, destPath) {
  const buf = fs.readFileSync(srcPath);
  fs.writeFileSync(destPath, encryptBuffer(key, buf));
  console.log("  " + path.relative(ROOT, srcPath) + " -> " + path.relative(ROOT, destPath));
}

const key = deriveKey(code);

/* ----------------------------------------------------------
   1. Скрипты данных и графиков (js/*.js)
   ---------------------------------------------------------- */

const JS_FILES = [
  /* данные */
  "data-gdp.js",
  "data-composition.js",
  "data-fy.js",
  "data-demographics.js",
  "data-inflation.js",
  "data-house.js",
  "data-money.js",
  "data-currency.js",
  "data-fiscal.js",
  "data-trade.js",
  "data-geo.js",
  "data-cb.js",
  "data-bop.js",
  /* графики */
  "chart-g1.js",
  "chart-g2a.js",
  "chart-g2b.js",
  "chart-g3a.js",
  "chart-g3b.js",
  "chart-g3c.js",
  "chart-g4a.js",
  "chart-g4b.js",
  "chart-g4c.js",
  "chart-g4d.js",
  "chart-g5a.js",
  "chart-g5b.js",
  "chart-g7.js",
  "chart-g10a.js",
  "chart-g10b.js",
  "chart-g11a.js",
  "chart-g11b.js",
  "chart-g12a.js",
  "chart-g12b.js",
  "chart-g13.js",
  "chart-g14a.js",
  "chart-g14b.js",
  "chart-g15.js",
  "chart-g16.js",
  "chart-g17a.js",
  "chart-g18.js"
];

const jsOutDir = path.join(ROOT, "js", "encrypted");
fs.mkdirSync(jsOutDir, { recursive: true });

console.log("Шифрование скриптов js/...");
for (const f of JS_FILES) {
  const srcPath = path.join(ROOT, "js", f);
  if (!fs.existsSync(srcPath)) {
    console.warn("  ПРОПУСК (не найден): js/" + f);
    continue;
  }
  encryptFile(key, srcPath, path.join(jsOutDir, f + ".enc"));
}

/* ----------------------------------------------------------
   2. fy_data.json
   ---------------------------------------------------------- */

const fyDataPath = path.join(ROOT, "fy_data.json");
if (fs.existsSync(fyDataPath)) {
  encryptFile(key, fyDataPath, path.join(jsOutDir, "fy_data.json.enc"));
}

/* ----------------------------------------------------------
   3. Токен проверки кода доступа
   ---------------------------------------------------------- */

fs.writeFileSync(
  path.join(jsOutDir, "verify.enc"),
  encryptBuffer(key, Buffer.from(VERIFY_PLAINTEXT, "utf8"))
);
console.log("  verify.enc создан");

/* ----------------------------------------------------------
   4. Картинки assets/img/*.svg
   (кроме gate.svg — нужен до входа, и кроме Group 127.svg /
   4234213.svg — используются как открытые декоративные элементы)
   ---------------------------------------------------------- */

const imgDir = path.join(ROOT, "assets", "img");
const imgOutDir = path.join(imgDir, "encrypted");
fs.mkdirSync(imgOutDir, { recursive: true });

console.log("Шифрование картинок assets/img/...");
const imgFiles = fs.readdirSync(imgDir).filter(function (f) {
  const lower = f.toLowerCase();
  return lower.endsWith(".svg")
    && lower !== "gate.svg"
    && lower !== "group 127.svg"
    && lower !== "4234213.svg";
});

for (const f of imgFiles) {
  encryptFile(key, path.join(imgDir, f), path.join(imgOutDir, f + ".enc"));
}

console.log("\nГотово. Запускайте скрипт снова при любом изменении данных, графиков или картинок.");
