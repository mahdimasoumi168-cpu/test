import { HTML, CSS, CLIENT } from "./ui.js";

const COOKIE = "ny_session";
const SESSION_MS = 12 * 60 * 60 * 1000;
const ENTRY_GRACE_MS = 180000;
const EXIT_DEDUCTION_MS = 180000;
const MAX_BODY = 32000;

export function calculateMetrics(rawEntry, rawExit, shiftStartEpoch, shiftEndEpoch, breakMinutes) {
  const rawIn = new Date(rawEntry).getTime();
  const rawOut = new Date(rawExit).getTime();
  const calculatedEntry = rawIn + ENTRY_GRACE_MS;
  const calculatedExit = Math.max(calculatedEntry, rawOut - EXIT_DEDUCTION_MS);
  const grossMinutes = Math.max(0, Math.floor((calculatedExit - calculatedEntry) / 60000));
  const workedMinutes = Math.max(0, grossMinutes - Math.max(0, Number(breakMinutes) || 0));
  const lateMinutes = Math.max(0, Math.floor((calculatedEntry - shiftStartEpoch) / 60000));
  const overtimeMinutes = Math.max(0, Math.floor((calculatedExit - shiftEndEpoch) / 60000));
  const earlyLeaveMinutes = Math.max(0, Math.floor((shiftEndEpoch - calculatedExit) / 60000));
  return { calculatedEntry: new Date(calculatedEntry).toISOString(), calculatedExit: new Date(calculatedExit).toISOString(), workedMinutes, lateMinutes, overtimeMinutes, earlyLeaveMinutes };
}

const nowIso = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();
const asNum = (v, fallback) => Number.isFinite(Number(v)) ? Number(v) : fallback;
const b64 = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const safeEqual = (a, b) => {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let n = 0; for (let i = 0; i < a.length; i++) n |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return n === 0;
};
async function sha256(value) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return b64(new Uint8Array(bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 210000 }, key, 256);
  return "pbkdf2_sha256$210000$" + b64(salt) + "$" + b64(new Uint8Array(bits));
}
async function verifyPassword(password, stored) {
  try {
    const parts = stored.split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 500000) return false;
    const salt = unb64(parts[2]);
    const expected = parts[3];
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
    return safeEqual(b64(new Uint8Array(bits)), expected);
  } catch { return false; }
}
function json(data, status = 200, extra = {}) {
  const headers = new Headers(extra);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(data), { status, headers });
}
function error(message, status = 400) { return json({ error: message }, status); }
async function readJson(request) {
  const raw = await request.text();
  if (raw.length > MAX_BODY) throw new Error("حجم درخواست بیش از حد مجاز است.");
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { throw new Error("ساختار اطلاعات ارسالی معتبر نیست."); }
}
function cookieValue(request, name) {
  const source = request.headers.get("Cookie") || "";
  const part = source.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : null;
}
function cookieHeader(token, maxAge) {
  return COOKIE + "=" + encodeURIComponent(token) + "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" + maxAge;
}
function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (origin && new URL(origin).origin !== new URL(request.url).origin) return false;
  return request.headers.get("Sec-Fetch-Site") !== "cross-site";
}
async function dbFirst(env, sql, ...params) {
  return env.DB.prepare(sql).bind(...params).first();
}
async function dbAll(env, sql, ...params) {
  const result = await env.DB.prepare(sql).bind(...params).all();
  return result.results || [];
}
async function audit(env, actorId, action, targetId = null, details = {}) {
  await env.DB.prepare("INSERT INTO audit_log(id,actor_id,action,target_id,details_json,created_at) VALUES(?,?,?,?,?,?)")
    .bind(uuid(), actorId || null, action, targetId, JSON.stringify(details), nowIso()).run();
}
async function getAuth(request, env) {
  const token = cookieValue(request, COOKIE);
  if (!token || token.length < 32 || token.length > 200) return null;
  const tokenHash = await sha256(token);
  const row = await dbFirst(env, "SELECT s.token_hash,s.expires_at,u.id,u.username,u.display_name,u.role,u.active,u.must_change_password,u.hourly_rate FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?", tokenHash, nowIso());
  if (!row || !row.active) return null;
  await env.DB.prepare("UPDATE sessions SET last_seen_at=? WHERE token_hash=?").bind(nowIso(), tokenHash).run();
  return { ...row, tokenHash };
}
async function requireAuth(request, env, role = null, allowPasswordChange = false) {
  const user = await getAuth(request, env);
  if (!user) return { response: error("نشست شما معتبر نیست؛ دوباره وارد شوید.", 401) };
  if (user.must_change_password && !allowPasswordChange) return { response: error("برای ادامه ابتدا رمز عبور خود را تغییر دهید.", 403) };
  if (role && user.role !== role) return { response: error("دسترسی لازم برای این عملیات را ندارید.", 403) };
  return { user };
}
function localParts(timestamp, timeZone) {
  const parts = new Intl.DateTimeFormat("en-US", { timeZone, year:"numeric", month:"2-digit", day:"2-digit", weekday:"short", hour:"2-digit", minute:"2-digit", second:"2-digit", hourCycle:"h23" }).formatToParts(new Date(timestamp));
  const p = {}; for (const x of parts) p[x.type] = x.value;
  const dayMap = { Sun:0, Mon:1, Tue:2, Wed:3, Thu:4, Fri:5, Sat:6 };
  return { year:p.year, month:p.month, day:p.day, date:p.year+"-"+p.month+"-"+p.day, weekday:dayMap[p.weekday], hour:Number(p.hour), minute:Number(p.minute), second:Number(p.second) };
}
function localDateTimeToEpoch(date, hhmm, timeZone) {
  const m = /^(\d{2}):(\d{2})$/.exec(hhmm);
  if (!m) throw new Error("ساعت شیفت معتبر نیست.");
  const target = Date.parse(date + "T" + hhmm + ":00Z");
  let guess = target;
  for (let i = 0; i < 4; i++) {
    const p = localParts(guess, timeZone);
    const represented = Date.UTC(Number(p.year), Number(p.month)-1, Number(p.day), p.hour, p.minute, p.second);
    guess += target - represented;
  }
  return guess;
}
async function getShift(env, userId, timestamp, timeZone) {
  const local = localParts(timestamp, timeZone);
  const shift = await dbFirst(env, "SELECT * FROM shifts WHERE user_id=? AND weekday=? AND enabled=1", userId, local.weekday);
  if (!shift) return { local, shift:null, startEpoch:null, endEpoch:null };
  const startEpoch = localDateTimeToEpoch(local.date, shift.start_time, timeZone);
  const endEpoch = localDateTimeToEpoch(local.date, shift.end_time, timeZone);
  return { local, shift, startEpoch, endEpoch };
}
async function getSettings(env) {
  const rows = await dbAll(env, "SELECT key,value FROM settings");
  return Object.fromEntries(rows.map(r => [r.key, r.value]));
}
function publicSettings(s) {
  const lat = s.office_lat === "" || s.office_lat == null ? null : Number(s.office_lat);
  const lon = s.office_lon === "" || s.office_lon == null ? null : Number(s.office_lon);
  return {
    officeName:s.office_name || "دفتر نت‌یار مهاجر",
    latitude:Number.isFinite(lat) ? lat : null,
    longitude:Number.isFinite(lon) ? lon : null,
    radius:asNum(s.geofence_radius,100),
    geofenceEnabled:s.geofence_enabled === "1",
    timezone:s.timezone || "Asia/Tehran",
    overtimeMultiplier:asNum(s.overtime_multiplier,1),
    accuracyLimit:asNum(s.gps_accuracy_limit,80)
  };
}
function distanceMeters(lat1, lon1, lat2, lon2) {
  const rad = x => x * Math.PI / 180;
  const dLat = rad(lat2-lat1), dLon = rad(lon2-lon1);
  const a = Math.sin(dLat/2)**2 + Math.cos(rad(lat1))*Math.cos(rad(lat2))*Math.sin(dLon/2)**2;
  return 6371000 * 2 * Math.atan2(Math.sqrt(a),Math.sqrt(1-a));
}
function validCoords(body) {
  return Number.isFinite(Number(body.latitude)) && Number(body.latitude)>=-90 && Number(body.latitude)<=90 &&
    Number.isFinite(Number(body.longitude)) && Number(body.longitude)>=-180 && Number(body.longitude)<=180 &&
    Number.isFinite(Number(body.accuracy)) && Number(body.accuracy)>=0;
}
async function getMonthReport(env, month, userId = null) {
  if (!/^\\d{4}-\\d{2}$/.test(month)) throw new Error("ماه گزارش معتبر نیست.");
  const start = month + "-01";
  const monthEnd = new Date(Date.UTC(Number(month.slice(0,4)),Number(month.slice(5,7)),0)).toISOString().slice(0,10);
  const employees = userId
    ? await dbAll(env,"SELECT id user_id,display_name,hourly_rate FROM users WHERE role='employee' AND id=?",userId)
    : await dbAll(env,"SELECT id user_id,display_name,hourly_rate FROM users WHERE role='employee'");
  const attendance = userId
    ? await dbAll(env,"SELECT * FROM attendance WHERE user_id=? AND work_date>=? AND work_date<=?",userId,start,monthEnd)
    : await dbAll(env,"SELECT * FROM attendance WHERE work_date>=? AND work_date<=?",start,monthEnd);
  const shifts = userId
    ? await dbAll(env,"SELECT user_id,weekday,start_time,end_time,break_minutes,enabled FROM shifts WHERE user_id=?",userId)
    : await dbAll(env,"SELECT user_id,weekday,start_time,end_time,break_minutes,enabled FROM shifts");
  const leaves = userId
    ? await dbAll(env,"SELECT user_id,start_date,end_date FROM leave_requests WHERE user_id=? AND status='approved' AND start_date<=? AND end_date>=?",userId,monthEnd,start)
    : await dbAll(env,"SELECT user_id,start_date,end_date FROM leave_requests WHERE status='approved' AND start_date<=? AND end_date>=?",monthEnd,start);
  const settings = await getSettings(env);
  const timezone = settings.timezone || "Asia/Tehran";
  const today = localParts(Date.now(),timezone).date;
  const reportThrough = today < monthEnd ? today : monthEnd;
  const attendanceByUser = new Map(), shiftsByUser = new Map(), leavesByUser = new Map();
  for (const r of attendance) {
    if (!attendanceByUser.has(r.user_id)) attendanceByUser.set(r.user_id,new Map());
    attendanceByUser.get(r.user_id).set(r.work_date,r);
  }
  for (const r of shifts) {
    if (!shiftsByUser.has(r.user_id)) shiftsByUser.set(r.user_id,new Map());
    if (Number(r.enabled)===1) shiftsByUser.get(r.user_id).set(Number(r.weekday),r);
  }
  for (const r of leaves) {
    if (!leavesByUser.has(r.user_id)) leavesByUser.set(r.user_id,[]);
    leavesByUser.get(r.user_id).push(r);
  }
  const multiplier = asNum(settings.overtime_multiplier,1);
  const now = Date.now();
  return employees.map(employee => {
    const row = {user_id:employee.user_id,display_name:employee.display_name,hourly_rate:asNum(employee.hourly_rate,0),days_present:0,scheduled_days:0,absent_days:0,leave_days:0,worked_minutes:0,late_minutes:0,overtime_minutes:0,estimated_pay:0};
    const present = attendanceByUser.get(employee.user_id) || new Map();
    const employeeShifts = shiftsByUser.get(employee.user_id) || new Map();
    const approvedLeaves = leavesByUser.get(employee.user_id) || [];
    for (const record of present.values()) {
      row.days_present += 1;
      const worked = asNum(record.worked_minutes,0), overtime = asNum(record.overtime_minutes,0);
      row.worked_minutes += worked;
      row.late_minutes += asNum(record.late_minutes,0);
      row.overtime_minutes += overtime;
      const regular = Math.max(0,worked-overtime);
      row.estimated_pay += (regular*row.hourly_rate/60) + (overtime*row.hourly_rate*multiplier/60);
    }
    if (reportThrough >= start) {
      const cursor = new Date(start+"T12:00:00Z");
      const limit = new Date(reportThrough+"T12:00:00Z");
      while (cursor <= limit) {
        const date = cursor.toISOString().slice(0,10);
        const scheduled = employeeShifts.get(cursor.getUTCDay());
        if (scheduled) {
          const shiftEnd = localDateTimeToEpoch(date,scheduled.end_time,timezone);
          const isShiftComplete = date < today || (date === today && now >= shiftEnd);
          if (isShiftComplete) {
            row.scheduled_days += 1;
            if (!present.has(date)) {
              const onLeave = approvedLeaves.some(l=>l.start_date<=date&&l.end_date>=date);
              if (onLeave) row.leave_days += 1; else row.absent_days += 1;
            }
          }
        }
        cursor.setUTCDate(cursor.getUTCDate()+1);
      }
    }
    return row;
  });
}
async function employeeStatus(env, user) {
  const settings = publicSettings(await getSettings(env));
  const now = Date.now();
  const shift = await getShift(env,user.id,now,settings.timezone);
  const today = shift.local.date;
  const attendance = await dbFirst(env,"SELECT * FROM attendance WHERE user_id=? AND work_date=?",user.id,today);
  const report = await getMonthReport(env,shift.local.year+"-"+shift.local.month,user.id);
  return { officeConfigured:settings.geofenceEnabled && settings.latitude!==null && settings.longitude!==null, officeName:settings.officeName, radius:settings.radius, timezone:settings.timezone, shift:shift.shift, shiftWindow:shift.shift?{startAt:new Date(shift.startEpoch).toISOString(),endAt:new Date(shift.endEpoch).toISOString()}:null, attendance:attendance||null, month:report[0]||{days_present:0,worked_minutes:0,late_minutes:0,overtime_minutes:0,estimated_pay:0} };
}
async function employeeList(env) {
  const users = await dbAll(env,"SELECT id,username,display_name,active,hourly_rate,created_at FROM users WHERE role='employee' ORDER BY active DESC,display_name");
  const shifts = await dbAll(env,"SELECT user_id,weekday,start_time,end_time,break_minutes,enabled FROM shifts");
  const byUser = new Map();
  for (const s of shifts) { if(!byUser.has(s.user_id)) byUser.set(s.user_id,[]); byUser.get(s.user_id).push(s); }
  return users.map(u=>({...u,active:!!u.active,hourly_rate:Number(u.hourly_rate),shifts:byUser.get(u.id)||[]}));
}
async function gpsPing(env,user,body) {
  const now=Date.now(), at=new Date(now).toISOString();
  if(!validCoords(body))return json({state:"invalid",message:"مختصات GPS معتبر نیست."},400);
  const settings=publicSettings(await getSettings(env));
  if(!settings.geofenceEnabled||settings.latitude===null||settings.longitude===null)return json({state:"not_configured",message:"مدیر هنوز محدوده واقعی دفتر را تنظیم نکرده است."});
  if(Number(body.accuracy)>settings.accuracyLimit)return json({state:"low_accuracy",message:"دقت GPS برای ثبت حضور کافی نیست؛ مکان‌یابی دقیق‌تر را فعال کنید."});
  const shift=await getShift(env,user.id,now,settings.timezone);
  if(!shift.shift)return json({state:"no_shift",message:"برای امروز شیفت فعالی ثبت نشده است."});
  const current=await dbFirst(env,"SELECT * FROM attendance WHERE user_id=? AND work_date=?",user.id,shift.local.date);
  if(current&&current.status!=="open")return json({state:"completed",message:"حضور و خروج امروز قبلاً تکمیل شده است."});
  if(now<shift.startEpoch||(!current&&now>shift.endEpoch)){
    await env.DB.prepare("INSERT INTO presence_state(user_id,inside_since,last_ping,state,updated_at) VALUES(?,NULL,NULL,'outside',?) ON CONFLICT(user_id) DO UPDATE SET inside_since=NULL,last_ping=NULL,state='outside',updated_at=excluded.updated_at").bind(user.id,at).run();
    return json({state:"not_in_shift",message:"پایش GPS خارج از ساعت شیفت انجام نمی‌شود."});
  }
  const d=distanceMeters(Number(body.latitude),Number(body.longitude),settings.latitude,settings.longitude);
  const state=await dbFirst(env,"SELECT inside_since,last_ping,state FROM presence_state WHERE user_id=?",user.id);
  if(current&&current.status==="open"){
    if(d>settings.radius){
      let outsideSince=state&&state.state==="outside_pending"&&state.inside_since?Date.parse(state.inside_since):null;
      const lastPing=state&&state.last_ping?Date.parse(state.last_ping):null;
      if(!outsideSince||!lastPing||now-lastPing>30000||now<lastPing){
        await env.DB.prepare("INSERT INTO presence_state(user_id,inside_since,last_ping,state,updated_at) VALUES(?,?,?,'outside_pending',?) ON CONFLICT(user_id) DO UPDATE SET inside_since=excluded.inside_since,last_ping=excluded.last_ping,state='outside_pending',updated_at=excluded.updated_at")
          .bind(user.id,at,at,at).run();
        return json({state:"exit_pending",message:"خروج از محدوده تشخیص داده شد؛ برای جلوگیری از خطای GPS سه دقیقه بررسی می‌شود.",secondsRemaining:180});
      }
      const elapsed=now-outsideSince;
      if(elapsed<EXIT_DEDUCTION_MS){
        await env.DB.prepare("UPDATE presence_state SET last_ping=?,updated_at=? WHERE user_id=?").bind(at,at,user.id).run();
        return json({state:"exit_pending",message:"حضور خارج از محدوده در حال تأیید است.",secondsRemaining:Math.max(0,Math.ceil((EXIT_DEDUCTION_MS-elapsed)/1000))});
      }
      const metrics=calculateMetrics(current.raw_entry,at,shift.startEpoch,shift.endEpoch,current.break_minutes);
      await env.DB.prepare("UPDATE attendance SET raw_exit=?,calculated_exit=?,worked_minutes=?,late_minutes=?,overtime_minutes=?,early_leave_minutes=?,status='closed',updated_at=? WHERE id=? AND status='open'")
        .bind(at,metrics.calculatedExit,metrics.workedMinutes,metrics.lateMinutes,metrics.overtimeMinutes,metrics.earlyLeaveMinutes,at,current.id).run();
      const saved=await dbFirst(env,"SELECT status FROM attendance WHERE id=?",current.id);
      await env.DB.prepare("UPDATE presence_state SET inside_since=NULL,last_ping=NULL,state='outside',updated_at=? WHERE user_id=?").bind(at,user.id).run();
      if(saved&&saved.status==="closed")await audit(env,user.id,"gps_auto_checkout",current.id,{raw_exit:at,calculated_exit:metrics.calculatedExit,worked_minutes:metrics.workedMinutes});
      return json({state:"checked_out",message:"خروج شما پس از تأیید سه دقیقه حضور خارج از محدوده، خودکار ثبت شد.",calculatedExit:metrics.calculatedExit});
    }
    await env.DB.prepare("INSERT INTO presence_state(user_id,inside_since,last_ping,state,updated_at) VALUES(?,NULL,?,'checked_in',?) ON CONFLICT(user_id) DO UPDATE SET inside_since=NULL,last_ping=excluded.last_ping,state='checked_in',updated_at=excluded.updated_at")
      .bind(user.id,at,at).run();
    return json({state:"checked_in",message:"حضور شما ثبت است؛ پایش خروج خودکار فعال است."});
  }
  if(d>settings.radius){
    await env.DB.prepare("INSERT INTO presence_state(user_id,inside_since,last_ping,state,updated_at) VALUES(?,NULL,NULL,'outside',?) ON CONFLICT(user_id) DO UPDATE SET inside_since=NULL,last_ping=NULL,state='outside',updated_at=excluded.updated_at").bind(user.id,at).run();
    return json({state:"outside",message:"بیرون از محدوده دفتر هستید."});
  }
  let insideSince=state&&state.state==="pending"&&state.inside_since?Date.parse(state.inside_since):null;
  const lastPing=state&&state.state==="pending"&&state.last_ping?Date.parse(state.last_ping):null;
  if(!insideSince||!lastPing||now-lastPing>30000||now<lastPing)insideSince=now;
  const elapsed=now-insideSince;
  if(elapsed>=ENTRY_GRACE_MS){
    const rawEntry=new Date(insideSince).toISOString();
    const calculatedEntry=new Date(insideSince+ENTRY_GRACE_MS).toISOString();
    await env.DB.prepare("INSERT OR IGNORE INTO attendance(id,user_id,work_date,raw_entry,calculated_entry,break_minutes,status,created_at,updated_at) VALUES(?,?,?,?,?,?,'open',?,?)")
      .bind(uuid(),user.id,shift.local.date,rawEntry,calculatedEntry,Number(shift.shift.break_minutes)||0,at,at).run();
    const saved=await dbFirst(env,"SELECT id,status FROM attendance WHERE user_id=? AND work_date=?",user.id,shift.local.date);
    await env.DB.prepare("INSERT INTO presence_state(user_id,inside_since,last_ping,state,updated_at) VALUES(?,?,?,'checked_in',?) ON CONFLICT(user_id) DO UPDATE SET inside_since=NULL,last_ping=excluded.last_ping,state='checked_in',updated_at=excluded.updated_at")
      .bind(user.id,null,at,at).run();
    await audit(env,user.id,"gps_auto_checkin",saved?saved.id:null,{work_date:shift.local.date,entry_at:calculatedEntry});
    return json({state:saved&&saved.status==="open"?"checked_in":"completed",message:"ورود کاری شما به‌صورت خودکار ثبت شد.",calculatedEntry});
  }
  await env.DB.prepare("INSERT INTO presence_state(user_id,inside_since,last_ping,state,updated_at) VALUES(?,?,?,'pending',?) ON CONFLICT(user_id) DO UPDATE SET inside_since=excluded.inside_since,last_ping=excluded.last_ping,state='pending',updated_at=excluded.updated_at")
    .bind(user.id,new Date(insideSince).toISOString(),at,at).run();
  return json({state:"pending",message:"حضور پیوسته در محدوده در حال بررسی است.",secondsRemaining:Math.max(0,Math.ceil((ENTRY_GRACE_MS-elapsed)/1000))});
}
async function checkout(env,user,body) {
  const now=Date.now(),at=new Date(now).toISOString();
  const settings=publicSettings(await getSettings(env));
  const local=localParts(now,settings.timezone);
  const record=await dbFirst(env,"SELECT * FROM attendance WHERE user_id=? AND work_date=?",user.id,local.date);
  if(!record||record.status!=="open")return error("ورود باز و ثبت‌شده‌ای برای امروز پیدا نشد.",409);
  const shift=await getShift(env,user.id,now,settings.timezone);
  const shiftStart=shift.shift?shift.startEpoch:Date.parse(record.calculated_entry);
  const shiftEnd=shift.shift?shift.endEpoch:now;
  const m=calculateMetrics(record.raw_entry,at,shiftStart,shiftEnd,record.break_minutes);
  await env.DB.prepare("UPDATE attendance SET raw_exit=?,calculated_exit=?,worked_minutes=?,late_minutes=?,overtime_minutes=?,early_leave_minutes=?,status='closed',updated_at=? WHERE id=? AND status='open'")
    .bind(at,m.calculatedExit,m.workedMinutes,m.lateMinutes,m.overtimeMinutes,m.earlyLeaveMinutes,at,record.id).run();
  await env.DB.prepare("UPDATE presence_state SET inside_since=NULL,last_ping=NULL,state='outside',updated_at=? WHERE user_id=?").bind(at,user.id).run();
  await audit(env,user.id,"manual_checkout",record.id,{raw_exit:at,calculated_exit:m.calculatedExit,overtime_minutes:m.overtimeMinutes});
  return json({ok:true,calculatedExit:m.calculatedExit,workedMinutes:m.workedMinutes,overtimeMinutes:m.overtimeMinutes});
}
async function handleApi(request,env) {
  const url=new URL(request.url), path=url.pathname, method=request.method;
  if (method==="GET" && path==="/api/health") {
    const check=await dbFirst(env,"SELECT 1 AS ok");
    return json({ok:!!check,service:"netyar-attendance",database:"connected"});
  }
  if (["POST","PUT","PATCH","DELETE"].includes(method) && !sameOrigin(request)) return error("درخواست از مبدأ غیرمجاز رد شد.",403);

  if (method==="POST" && path==="/api/auth/login") {
    let b; try{b=await readJson(request);}catch(e){return error(e.message);}
    const username=String(b.username||"").trim().toLowerCase(), password=String(b.password||"");
    if(!username||!password||username.length>50||password.length>256) return error("نام کاربری یا رمز عبور معتبر نیست.",400);
    const ip=request.headers.get("CF-Connecting-IP")||"unknown";
    const key=await sha256(ip+"|"+username);
    const attempt=await dbFirst(env,"SELECT attempts,window_started_at,blocked_until FROM login_attempts WHERE key=?",key);
    const now=Date.now();
    if(attempt&&attempt.blocked_until&&Date.parse(attempt.blocked_until)>now) return error("تلاش‌های ورود بیش از حد بوده است؛ ۱۵ دقیقه دیگر دوباره امتحان کنید.",429);
    const user=await dbFirst(env,"SELECT * FROM users WHERE username=? COLLATE NOCASE",username);
    const valid=user&&user.active&&await verifyPassword(password,user.password_hash);
    if(!valid){
      const inWindow=attempt&&now-Date.parse(attempt.window_started_at)<15*60*1000;
      const count=inWindow?(Number(attempt.attempts)||0)+1:1;
      const windowStart=inWindow?attempt.window_started_at:nowIso();
      const blocked=count>=5?new Date(now+15*60*1000).toISOString():null;
      await env.DB.prepare("INSERT INTO login_attempts(key,attempts,window_started_at,blocked_until) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET attempts=excluded.attempts,window_started_at=excluded.window_started_at,blocked_until=excluded.blocked_until")
        .bind(key,count,windowStart,blocked).run();
      return error("نام کاربری یا رمز عبور اشتباه است.",401);
    }
    await env.DB.prepare("DELETE FROM login_attempts WHERE key=?").bind(key).run();
    const tokenBytes=crypto.getRandomValues(new Uint8Array(32));
    const token=b64(tokenBytes).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
    const tokenHash=await sha256(token), created=nowIso(), expires=new Date(Date.now()+SESSION_MS).toISOString();
    await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?)").bind(tokenHash,user.id,expires,created,created).run();
    const headers=new Headers({ "Set-Cookie":cookieHeader(token,Math.floor(SESSION_MS/1000)) });
    return json({ok:true,mustChangePassword:!!user.must_change_password},200,headers);
  }

  if(method==="POST"&&path==="/api/auth/logout"){
    const token=cookieValue(request,COOKIE);
    if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ok:true},200,{"Set-Cookie":cookieHeader("",0)});
  }

  if(method==="GET"&&path==="/api/me"){
    const u=await getAuth(request,env);
    return json({user:u?{id:u.id,username:u.username,display_name:u.display_name,role:u.role,must_change_password:!!u.must_change_password,hourly_rate:Number(u.hourly_rate)}:null});
  }

  const auth=await requireAuth(request,env,null,path==="/api/auth/change-password");
  if(auth.response)return auth.response;
  const user=auth.user;

  if(method==="POST"&&path==="/api/auth/change-password"){
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    const oldPassword=String(b.oldPassword||""), newPassword=String(b.newPassword||"");
    if(newPassword.length<12||newPassword.length>128)return error("رمز جدید باید حداقل ۱۲ و حداکثر ۱۲۸ نویسه باشد.");
    const full=await dbFirst(env,"SELECT password_hash FROM users WHERE id=?",user.id);
    if(!full||!await verifyPassword(oldPassword,full.password_hash))return error("رمز فعلی صحیح نیست.",401);
    const newHash=await hashPassword(newPassword),at=nowIso();
    await env.DB.prepare("UPDATE users SET password_hash=?,must_change_password=0,updated_at=? WHERE id=?").bind(newHash,at,user.id).run();
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND token_hash<>?").bind(user.id,user.tokenHash).run();
    await audit(env,user.id,"password_changed",user.id,{});
    return json({ok:true});
  }

  if(method==="GET"&&path==="/api/employee/status"){
    if(user.role!=="employee")return error("این بخش مخصوص حساب کارمند است.",403);
    return json(await employeeStatus(env,user));
  }
  if(method==="GET"&&path==="/api/employee/leaves"){
    if(user.role!=="employee")return error("این بخش مخصوص حساب کارمند است.",403);
    const leaves=await dbAll(env,"SELECT id,start_date,end_date,reason,status,created_at FROM leave_requests WHERE user_id=? ORDER BY created_at DESC LIMIT 50",user.id);
    return json({leaves});
  }
  if(method==="POST"&&path==="/api/employee/leaves"){
    if(user.role!=="employee")return error("این بخش مخصوص حساب کارمند است.",403);
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    if(!/^\d{4}-\d{2}-\d{2}$/.test(String(b.startDate||""))||!/^\d{4}-\d{2}-\d{2}$/.test(String(b.endDate||""))||b.endDate<b.startDate)return error("بازه تاریخ مرخصی معتبر نیست.");
    if((Date.parse(b.endDate)-Date.parse(b.startDate))/86400000>366)return error("بازه مرخصی بیش از حد مجاز است.");
    const id=uuid(),at=nowIso();
    await env.DB.prepare("INSERT INTO leave_requests(id,user_id,start_date,end_date,reason,status,created_at) VALUES(?,?,?,?,?,'pending',?)")
      .bind(id,user.id,b.startDate,b.endDate,String(b.reason||"").slice(0,300),at).run();
    await audit(env,user.id,"leave_requested",id,{start_date:b.startDate,end_date:b.endDate});
    return json({ok:true,id},201);
  }
  if(method==="POST"&&path==="/api/gps/ping"){
    if(user.role!=="employee")return error("فقط کارمند می‌تواند رویداد GPS ثبت کند.",403);
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    return gpsPing(env,user,b);
  }
  if(method==="POST"&&path==="/api/attendance/checkout"){
    if(user.role!=="employee")return error("فقط کارمند می‌تواند خروج ثبت کند.",403);
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    return checkout(env,user,b);
  }

  if(user.role!=="admin")return error("دسترسی مدیر لازم است.",403);

  if(method==="GET"&&path==="/api/admin/overview"){
    const settings=publicSettings(await getSettings(env));
    const local=localParts(Date.now(),settings.timezone);
    const total=await dbFirst(env,"SELECT COUNT(*) AS n FROM users WHERE role='employee' AND active=1");
    const rows=await dbAll(env,"SELECT a.*,u.display_name FROM attendance a JOIN users u ON u.id=a.user_id WHERE a.work_date=? ORDER BY a.created_at DESC",local.date);
    return json({date:local.date,totalEmployees:Number(total.n)||0,presentToday:rows.length,openToday:rows.filter(r=>r.status==="open").length,overtimeToday:rows.reduce((n,r)=>n+(Number(r.overtime_minutes)||0),0),rows});
  }
  if(method==="GET"&&path==="/api/admin/employees"){
    return json({employees:await employeeList(env)});
  }
  if(method==="POST"&&path==="/api/admin/employees"){
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    const username=String(b.username||"").trim(),displayName=String(b.displayName||"").trim(),password=String(b.password||""),hourlyRate=Number(b.hourlyRate);
    if(!/^[A-Za-z0-9._-]{3,40}$/.test(username))return error("نام کاربری باید ۳ تا ۴۰ نویسه انگلیسی، عدد، نقطه، خط تیره یا زیرخط باشد.");
    if(!displayName||displayName.length>80)return error("نام کارمند معتبر نیست.");
    if(password.length<12||password.length>128)return error("رمز موقت باید حداقل ۱۲ نویسه باشد.");
    if(!Number.isFinite(hourlyRate)||hourlyRate<0||hourlyRate>1000000000)return error("مزد ساعتی معتبر نیست.");
    const id=uuid(),at=nowIso(),passwordHash=await hashPassword(password);
    try{
      await env.DB.prepare("INSERT INTO users(id,username,display_name,role,password_hash,active,must_change_password,hourly_rate,created_at,updated_at) VALUES(?,?,?,'employee',?,1,1,?,?,?)")
        .bind(id,username,displayName,passwordHash,hourlyRate,at,at).run();
    }catch{return error("این نام کاربری قبلاً ثبت شده یا ایجاد حساب ناموفق بود.",409);}
    await audit(env,user.id,"employee_created",id,{username,display_name:displayName});
    return json({ok:true,id},201);
  }
  const employeeMatch=/^\/api\/admin\/employees\/([0-9a-f-]+)$/.exec(path);
  if(employeeMatch&&method==="PATCH"){
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    const target=employeeMatch[1],existing=await dbFirst(env,"SELECT * FROM users WHERE id=? AND role='employee'",target);
    if(!existing)return error("کارمند پیدا نشد.",404);
    const displayName=b.displayName===undefined?existing.display_name:String(b.displayName).trim();
    const hourlyRate=b.hourlyRate===undefined?Number(existing.hourly_rate):Number(b.hourlyRate);
    const active=b.active===undefined?Number(existing.active):(b.active?1:0);
    if(!displayName||displayName.length>80||!Number.isFinite(hourlyRate)||hourlyRate<0||hourlyRate>1000000000)return error("اطلاعات ویرایش‌شده معتبر نیست.");
    if(b.password!==undefined&&String(b.password).length<12)return error("رمز جدید باید حداقل ۱۲ نویسه باشد.");
    if(b.password!==undefined){
      await env.DB.prepare("UPDATE users SET display_name=?,hourly_rate=?,active=?,password_hash=?,must_change_password=1,updated_at=? WHERE id=?")
        .bind(displayName,hourlyRate,active,await hashPassword(String(b.password)),nowIso(),target).run();
      await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(target).run();
    }else{
      await env.DB.prepare("UPDATE users SET display_name=?,hourly_rate=?,active=?,updated_at=? WHERE id=?")
        .bind(displayName,hourlyRate,active,nowIso(),target).run();
    }
    await audit(env,user.id,"employee_updated",target,{active,display_name:displayName});
    return json({ok:true});
  }
  const shiftMatch=/^\/api\/admin\/employees\/([0-9a-f-]+)\/shifts$/.exec(path);
  if(shiftMatch&&method==="PUT"){
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    const target=shiftMatch[1],existing=await dbFirst(env,"SELECT id FROM users WHERE id=? AND role='employee'",target);
    if(!existing)return error("کارمند پیدا نشد.",404);
    if(!Array.isArray(b.shifts)||b.shifts.length!==7)return error("برای هر هفت روز هفته یک وضعیت لازم است.");
    const seen=new Set(),stmts=[env.DB.prepare("DELETE FROM shifts WHERE user_id=?").bind(target)];
    for(const s of b.shifts){
      const weekday=Number(s.weekday);
      if(!Number.isInteger(weekday)||weekday<0||weekday>6||seen.has(weekday))return error("روزهای هفته تکراری یا نامعتبر هستند.");
      seen.add(weekday);
      const enabled=s.enabled?1:0,start=String(s.startTime||""),end=String(s.endTime||""),breakMinutes=Number(s.breakMinutes)||0;
      if(enabled&&(!/^([01]\d|2[0-3]):[0-5]\d$/.test(start)||!/^([01]\d|2[0-3]):[0-5]\d$/.test(end)||end<=start))return error("ساعت پایان هر شیفت باید بعد از ساعت شروع همان روز باشد.");
      if(!Number.isInteger(breakMinutes)||breakMinutes<0||breakMinutes>240)return error("زمان استراحت باید بین صفر تا ۲۴۰ دقیقه باشد.");
      if(enabled)stmts.push(env.DB.prepare("INSERT INTO shifts(id,user_id,weekday,start_time,end_time,break_minutes,enabled) VALUES(?,?,?,?,?,?,1)").bind(uuid(),target,weekday,start,end,breakMinutes));
    }
    await env.DB.batch(stmts);
    await audit(env,user.id,"employee_shifts_updated",target,{enabled_days:b.shifts.filter(s=>s.enabled).length});
    return json({ok:true});
  }
  if(method==="GET"&&path==="/api/admin/settings"){
    return json(publicSettings(await getSettings(env)));
  }
  if(method==="PUT"&&path==="/api/admin/settings"){
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    const name=String(b.officeName||"").trim(),lat=Number(b.latitude),lon=Number(b.longitude),radius=Number(b.radius),timezone=String(b.timezone||"");
    const multiplier=Number(b.overtimeMultiplier);
    if(!name||name.length>100||!Number.isFinite(lat)||lat< -90||lat>90||!Number.isFinite(lon)||lon< -180||lon>180)return error("نام دفتر یا مختصات جغرافیایی معتبر نیست.");
    if(!Number.isInteger(radius)||radius<20||radius>1000)return error("شعاع باید بین ۲۰ تا ۱۰۰۰ متر باشد.");
    if(!Number.isFinite(multiplier)||multiplier<1||multiplier>3)return error("ضریب اضافه‌کاری باید بین ۱ تا ۳ باشد.");
    try{new Intl.DateTimeFormat("en-US",{timeZone:timezone}).format(new Date());}catch{return error("منطقه زمانی معتبر نیست.");}
    const at=nowIso(),values={office_name:name,office_lat:String(lat),office_lon:String(lon),geofence_radius:String(radius),geofence_enabled:"1",timezone,overtime_multiplier:String(multiplier)};
    const statements=Object.entries(values).map(([k,v])=>env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at").bind(k,v,at));
    await env.DB.batch(statements);
    await audit(env,user.id,"office_settings_updated",null,{office_name:name,radius,timezone});
    return json({ok:true});
  }
  if(method==="GET"&&path==="/api/admin/attendance"){
    const settings=publicSettings(await getSettings(env));
    const date=url.searchParams.get("date")||localParts(Date.now(),settings.timezone).date;
    if(!/^\d{4}-\d{2}-\d{2}$/.test(date))return error("تاریخ معتبر نیست.");
    const rows=await dbAll(env,"SELECT a.*,u.display_name FROM attendance a JOIN users u ON u.id=a.user_id WHERE a.work_date=? ORDER BY u.display_name",date);
    return json({date,rows});
  }
  if(method==="GET"&&path==="/api/admin/reports"){
    const month=url.searchParams.get("month")||localMonthDefault(publicSettings(await getSettings(env)).timezone);
    try{return json({month,rows:await getMonthReport(env,month)});}catch(e){return error(e.message);}
  }
  if(method==="GET"&&path==="/api/admin/leaves"){
    const leaves=await dbAll(env,"SELECT l.*,u.display_name FROM leave_requests l JOIN users u ON u.id=l.user_id ORDER BY CASE l.status WHEN 'pending' THEN 0 ELSE 1 END,l.created_at DESC LIMIT 300");
    return json({leaves});
  }
  const leaveMatch=/^\/api\/admin\/leaves\/([0-9a-f-]+)$/.exec(path);
  if(leaveMatch&&method==="PATCH"){
    let b;try{b=await readJson(request);}catch(e){return error(e.message);}
    if(!["approved","rejected"].includes(b.status))return error("وضعیت درخواست معتبر نیست.");
    const id=leaveMatch[1],at=nowIso();
    const result=await env.DB.prepare("UPDATE leave_requests SET status=?,decided_by=?,decided_at=? WHERE id=? AND status='pending'").bind(b.status,user.id,at,id).run();
    if(!result.meta||result.meta.changes!==1)return error("درخواست پیدا نشد یا قبلاً تعیین تکلیف شده است.",409);
    await audit(env,user.id,"leave_decided",id,{status:b.status});
    return json({ok:true});
  }
  if(method==="GET"&&path==="/api/admin/audit"){
    const rows=await dbAll(env,"SELECT a.*,u.display_name actor_name FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 200");
    return json({rows});
  }
  return error("مسیر درخواستی پیدا نشد.",404);
}
function localMonthDefault(timeZone) {
  const p=localParts(Date.now(),timeZone);
  return p.year+"-"+p.month;
}
const SW = "const CACHE='ny-attendance-shell-v2';const FILES=['/','/styles.css','/app.js','/manifest.webmanifest','/icon.svg'];self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(FILES)).then(()=>self.skipWaiting())));self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(u.origin!==self.location.origin||u.pathname.startsWith('/api/'))return;if(e.request.method==='GET')e.respondWith(fetch(e.request).catch(()=>caches.match(e.request).then(r=>r||caches.match('/'))));});";

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.pathname.startsWith("/api/")) return await handleApi(request, env);
      const headers = {
        "X-Content-Type-Options":"nosniff",
        "X-Frame-Options":"DENY",
        "Referrer-Policy":"strict-origin-when-cross-origin",
        "Permissions-Policy":"geolocation=(self)",
        "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "Cache-Control":"no-store"
      };
      if (url.pathname === "/" || url.pathname === "/index.html") return new Response(HTML,{headers:{...headers,"Content-Type":"text/html; charset=utf-8"}});
      if (url.pathname === "/styles.css") return new Response(CSS,{headers:{...headers,"Content-Type":"text/css; charset=utf-8","Cache-Control":"public, max-age=300"}});
      if (url.pathname === "/app.js") return new Response(CLIENT,{headers:{...headers,"Content-Type":"application/javascript; charset=utf-8","Cache-Control":"no-store"}});
      if (url.pathname === "/manifest.webmanifest") return new Response(JSON.stringify({name:"حضور و غیاب نت‌یار مهاجر",short_name:"نت‌یار",lang:"fa",dir:"rtl",start_url:"/",display:"standalone",background_color:"#f3f6fb",theme_color:"#123b72",icons:[{src:"/icon.svg",sizes:"any",type:"image/svg+xml",purpose:"any"}]}),{headers:{...headers,"Content-Type":"application/manifest+json"}});
      if (url.pathname === "/icon.svg") return new Response('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="112" fill="#123b72"/><text x="256" y="350" font-size="300" text-anchor="middle" fill="#fff" font-family="Tahoma,sans-serif">ن</text></svg>',{headers:{...headers,"Content-Type":"image/svg+xml"}});
      if (url.pathname === "/sw.js") return new Response(SW,{headers:{...headers,"Content-Type":"application/javascript; charset=utf-8","Service-Worker-Allowed":"/"}});
      return new Response("Not Found",{status:404,headers});
    } catch (e) {
      return json({error:"خطای داخلی سامانه رخ داد.",detail:env&&env.ENVIRONMENT==="development"?String(e&&e.message||e):undefined},500);
    }
  }
};
