// Locale-switched structured logging: one callsite, two audiences.
// LOG_LANG=ru prints the Russian side of each pair (used for local/server
// runs); anything else (default, and every GitHub Actions run) prints
// English. Each script states what it's about to do, what it expects, what
// actually happened, and ends with a pass/fail summary — in whichever
// language LOG_LANG picked.
"use strict";

const LANG = String(process.env.LOG_LANG || "en").toLowerCase() === "ru" ? "ru" : "en";

const LABELS = {
  step: { en: "STEP", ru: "ШАГ" },
  doing: { en: "doing", ru: "делаем" },
  expect: { en: "expect", ru: "ожидаем" },
  got: { en: "got", ru: "получили" },
  warn: { en: "warning", ru: "предупреждение" },
  error: { en: "ERROR", ru: "ОШИБКА" },
  summary: { en: "SUMMARY", ru: "ИТОГ" },
  ok: { en: "OK", ru: "ОК" },
  fail: { en: "FAILED", ru: "ПРОВАЛ" },
};

function pick(bi) {
  if (typeof bi === "string") return bi;
  return bi[LANG] !== undefined ? bi[LANG] : bi.en;
}

function label(key) {
  return LABELS[key][LANG];
}

function ts() {
  return new Date().toISOString().replace("T", " ").slice(0, 19);
}

let stepNum = 0;
let stepTotal = 0;

function plan(total) {
  stepTotal = total;
  stepNum = 0;
}

function step(title) {
  stepNum += 1;
  const n = stepTotal ? `${stepNum}/${stepTotal}` : `${stepNum}`;
  console.log(`\n=== ${label("step")} ${n}: ${pick(title)} ===`);
}

function doing(text) {
  console.log(`[${ts()}] ${label("doing")}: ${pick(text)}`);
}

function expect(text) {
  console.log(`[${ts()}] ${label("expect")}: ${pick(text)}`);
}

function got(text) {
  console.log(`[${ts()}] ${label("got")}: ${pick(text)}`);
}

function warn(text) {
  console.warn(`[${ts()}] ${label("warn")}: ${pick(text)}`);
}

function error(text) {
  console.error(`[${ts()}] ${label("error")}: ${pick(text)}`);
}

const rows = [];

function record(expectedText, actualText, ok) {
  rows.push({ expected: pick(expectedText), actual: pick(actualText), ok: ok !== false });
}

// Prints the final report and returns whether everything in it passed, so
// callers can set process.exitCode from one line.
function summary() {
  console.log(`\n=== ${label("summary")} ===`);
  for (const r of rows) {
    console.log(`  [${r.ok ? label("ok") : label("fail")}] ${r.expected} -> ${r.actual}`);
  }
  return rows.every((r) => r.ok);
}

module.exports = { LANG, plan, step, doing, expect, got, warn, error, record, summary };
