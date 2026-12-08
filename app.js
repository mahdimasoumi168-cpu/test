/* نسخه نمایشی: این فایل جایگزین سرور، احراز هویت یا ثبت حضور عملیاتی نیست. */
const CONFIG = {
  officeLatitude: null,      // تا ثبت مختصات واقعی دفتر توسط مدیر، GPS اجازه ثبت ورود ندارد.
  officeLongitude: null,     // مقدار ساختگی یا مختصات نمونه نباید مبنای حضور قرار گیرد.
  radiusMeters: 100,
  entryGraceMs: 3 * 60 * 1000,
  shiftStart: "08:00",
  shiftEnd: "16:00"
};

const $ = (id) => document.getElementById(id);
const state = {
  watchId: null,
  insideSince: null,
  entryTimer: null,
  rawEntry: null,
  adjustedEntry: null,
  rawExit: null,
  adjustedExit: null,
  lastPosition: null
};

function distanceMeters(lat1, lon1, lat2, lon2) {
  const rad = (v) => v * Math.PI / 180;
  const dLat = rad(lat2 - lat1), dLon = rad(lon2 - lon1);
  const a = Math.sin(dLat/2)**2 + Math.cos(rad(lat1))*Math.cos(rad(lat2))*Math.sin(dLon/2)**2;
  return 6371000 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
}
function fmt(date) {
  return new Intl.DateTimeFormat("fa-IR", {hour:"2-digit",minute:"2-digit",second:"2-digit"}).format(date);
}
function duration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return "۰ دقیقه";
  const mins = Math.floor(ms/60000);
  return new Intl.NumberFormat("fa-IR").format(Math.floor(mins/60))+" ساعت و "+new Intl.NumberFormat("fa-IR").format(mins%60)+" دقیقه";
}
function minutesFromClock(clock) {
  const [h,m] = clock.split(":").map(Number);
  return h*60+m;
}
function dayMinute(date) { return date.getHours()*60+date.getMinutes(); }
function log(message) {
  const li = document.createElement("li");
  li.textContent = message;
  const list = $("eventLog");
  if (list.querySelector(".muted")) list.replaceChildren();
  list.prepend(li);
}
function render() {
  $("startTime").textContent = state.adjustedEntry ? fmt(state.adjustedEntry) : "ثبت نشده";
  $("endTime").textContent = state.adjustedExit ? fmt(state.adjustedExit) : "ثبت نشده";
  $("checkout").disabled = !state.adjustedEntry || !!state.adjustedExit;
  if (state.adjustedEntry && state.adjustedExit) {
    const work = Math.max(0, state.adjustedExit - state.adjustedEntry);
    const late = Math.max(0, dayMinute(state.adjustedEntry)-minutesFromClock(CONFIG.shiftStart));
    const overtime = Math.max(0, dayMinute(state.adjustedExit)-minutesFromClock(CONFIG.shiftEnd));
    $("workDuration").textContent = duration(work);
    $("lateness").textContent = duration(late*60000);
    $("overtime").textContent = duration(overtime*60000);
  } else {
    $("workDuration").textContent = "پس از ثبت خروج";
    $("lateness").textContent = state.adjustedEntry ? duration(Math.max(0,dayMinute(state.adjustedEntry)-minutesFromClock(CONFIG.shiftStart))*60000) : "—";
    $("overtime").textContent = "پس از ثبت خروج";
  }
}
function beginEntry(rawTime) {
  if (state.adjustedEntry) return;
  state.rawEntry = rawTime;
  state.adjustedEntry = new Date(rawTime.getTime()+CONFIG.entryGraceMs);
  log("ورود تأیید شد؛ زمان محاسباتی شروع: "+fmt(state.adjustedEntry));
  $("actionMessage").textContent = "ورود محاسباتی شما ثبت شد.";
  render();
}
function cancelPendingEntry() {
  if (state.entryTimer) clearTimeout(state.entryTimer);
  state.entryTimer = null;
  state.insideSince = null;
}
function onPosition(position) {
  const {latitude,longitude,accuracy} = position.coords;
  state.lastPosition = position;
  if (!Number.isFinite(CONFIG.officeLatitude) || !Number.isFinite(CONFIG.officeLongitude)) {
    $("gpsStatus").textContent = "مختصات واقعی دفتر هنوز توسط مدیر تنظیم نشده است";
    $("distance").textContent = "غیرفعال";
    $("gpsDot").classList.remove("active");
    return;
  }
  const d = distanceMeters(latitude,longitude,CONFIG.officeLatitude,CONFIG.officeLongitude);
  $("distance").textContent = Math.round(d)+" متر (دقت ±"+Math.round(accuracy)+"م)";
  $("lastCheck").textContent = fmt(new Date());
  $("gpsStatus").textContent = d <= CONFIG.radiusMeters ? "داخل محدوده نمونه" : "خارج از محدوده";
  $("gpsDot").classList.toggle("active", d <= CONFIG.radiusMeters);
  if (d <= CONFIG.radiusMeters && !state.adjustedEntry && !state.insideSince) {
    state.insideSince = new Date(position.timestamp);
    log("ورود به محدوده تشخیص داده شد؛ بررسی پیوستگی ۳ دقیقه‌ای آغاز شد.");
    state.entryTimer = setTimeout(() => {
      const last = state.lastPosition;
      if (!state.insideSince || !last || Date.now() - last.timestamp > 15000) {
        cancelPendingEntry();
        log("به‌دلیل تازه نبودن داده GPS، ورود ثبت نشد؛ بررسی باید دوباره انجام شود.");
        return;
      }
      const stillInside = distanceMeters(last.coords.latitude,last.coords.longitude,CONFIG.officeLatitude,CONFIG.officeLongitude) <= CONFIG.radiusMeters;
      if (stillInside) beginEntry(state.insideSince);
      else cancelPendingEntry();
    }, CONFIG.entryGraceMs);
  } else if (d > CONFIG.radiusMeters && !state.adjustedEntry) {
    if (state.insideSince) log("پیش از تکمیل ۳ دقیقه از محدوده خارج شدید؛ شمارش ورود لغو شد.");
    cancelPendingEntry();
  }
}
function enableGps() {
  if (!("geolocation" in navigator)) {
    $("gpsStatus").textContent = "GPS در این مرورگر پشتیبانی نمی‌شود";
    return;
  }
  if (state.watchId !== null) return;
  $("gpsStatus").textContent = "در حال درخواست اجازه موقعیت…";
  state.watchId = navigator.geolocation.watchPosition(onPosition, (err) => {
    $("gpsStatus").textContent = "خطای GPS: "+err.message;
    $("gpsDot").classList.remove("active");
  }, {enableHighAccuracy:true,maximumAge:5000,timeout:20000});
}
function checkout() {
  if (!state.adjustedEntry || state.adjustedExit) return;
  const raw = new Date();
  state.rawExit = raw;
  state.adjustedExit = new Date(raw.getTime()-CONFIG.entryGraceMs);
  log("خروج با دکمه ثبت شد؛ زمان خام: "+fmt(raw)+"؛ پایان محاسباتی: "+fmt(state.adjustedExit));
  $("actionMessage").textContent = "خروج ثبت شد. سه دقیقه از زمان فشردن دکمه کسر شد.";
  render();
}
$("enableGps").addEventListener("click", enableGps);
$("checkout").addEventListener("click", checkout);
if ("serviceWorker" in navigator && location.protocol !== "file:") {
  window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js").catch(() => {}));
}
render();
