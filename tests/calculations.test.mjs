import test from "node:test";
import assert from "node:assert/strict";
import { calculateMetrics } from "../worker.js";

const iso = (hour, minute = 0) => new Date(Date.UTC(2026, 11, 8, hour, minute)).toISOString();
const epoch = (hour, minute = 0) => Date.UTC(2026, 11, 8, hour, minute);

test("سه دقیقه پس از ورود و سه دقیقه کسر از خروج محاسبه می‌شود", () => {
  const result = calculateMetrics(iso(8), iso(17), epoch(8), epoch(16), 0);
  assert.equal(result.calculatedEntry, iso(8, 3));
  assert.equal(result.calculatedExit, iso(16, 57));
  assert.equal(result.workedMinutes, 534);
  assert.equal(result.lateMinutes, 3);
  assert.equal(result.overtimeMinutes, 57);
  assert.equal(result.earlyLeaveMinutes, 0);
});

test("در خروج سر ساعت شیفت، سه دقیقه از کارکرد کم می‌شود", () => {
  const result = calculateMetrics(iso(8), iso(16), epoch(8), epoch(16), 0);
  assert.equal(result.calculatedEntry, iso(8, 3));
  assert.equal(result.calculatedExit, iso(15, 57));
  assert.equal(result.workedMinutes, 474);
  assert.equal(result.overtimeMinutes, 0);
  assert.equal(result.earlyLeaveMinutes, 3);
});

test("استراحت تعریف‌شده از کارکرد خالص کسر می‌شود", () => {
  const result = calculateMetrics(iso(8), iso(17), epoch(8), epoch(16), 30);
  assert.equal(result.workedMinutes, 504);
});

test("اگر فاصله ورود محاسباتی و خروج کوتاه باشد، کارکرد منفی نمی‌شود", () => {
  const result = calculateMetrics(iso(8), iso(8, 2), epoch(8), epoch(16), 0);
  assert.equal(result.workedMinutes, 0);
  assert.equal(Date.parse(result.calculatedExit), Date.parse(result.calculatedEntry));
});
