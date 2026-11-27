#!/usr/bin/env node
/* ============================================================
   Проверка зашифрованных файлов: расшифровка verify.enc должна
   дать VERIFY_PLAINTEXT, и все .js.enc / .svg.enc должны
   успешно расшифровываться текущим кодом доступа.

   Использование:
     node tools/verify.js "код-доступа"
   ============================================================ */

"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SALT_HEX = "b0a1cc483050fd6c839bef777db720fe".slice(0, 32);
const ITERATIONS = 200000;
const VERIFY_PLAINTEXT = "TAIWAN-MACRO-OK";

const code = process.argv[2];
if (!code) {
  console.error("Использование: node tools/verify.js \"код-доступа\"");
  process.exit(1);
}

const ROOT = path.join(__dirname, "..");

function deriveKey(password) {
  return crypto.pbkdf2Sync(password, Buffer.from(SALT_HEX, "hex"), ITERATIONS, 32, "sha256");
}

function decryptBuffer(key, b64) {
  const bytes = Buffer.from(b64, "base64");
  const iv = bytes.slice(0, 12);
  const data = bytes.slice(12, bytes.length - 16);
  const tag = bytes.slice(bytes.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

const key = deriveKey(code);

let failures = 0;

/* 1. verify.enc */
const verifyPath = path.join(ROOT, "js", "encrypted", "verify.enc");
try {
  const b64 = fs.readFileSync(verifyPath, "utf8");
  const plain = decryptBuffer(key, b64).toString("utf8");
  if (plain === VERIFY_PLAINTEXT) {
    console.log("verify: " + plain);
  } else {
    console.error("verify: НЕВЕРНЫЙ РЕЗУЛЬТАТ -> " + plain);
    failures++;
  }
} catch (err) {
  console.error("verify: ОШИБКА -> " + err.message);
  failures++;
}

/* 2. все .enc файлы в js/encrypted и assets/img/encrypted */
function checkDir(dir, label) {
  if (!fs.existsSync(dir)) return;
  const files = fs.readdirSync(dir).filter(function (f) { return f.endsWith(".enc"); });
  for (const f of files) {
    if (f === "verify.enc") continue;
    try {
      const b64 = fs.readFileSync(path.join(dir, f), "utf8");
      decryptBuffer(key, b64);
    } catch (err) {
      console.error(label + "/" + f + ": ОШИБКА -> " + err.message);
      failures++;
    }
  }
  console.log(label + ": проверено " + files.length + " файлов");
}

checkDir(path.join(ROOT, "js", "encrypted"), "js/encrypted");
checkDir(path.join(ROOT, "assets", "img", "encrypted"), "assets/img/encrypted");

if (failures > 0) {
  console.error("\nИтог: " + failures + " ошибок");
  process.exit(1);
} else {
  console.log("\nИтог: всё ок");
}
