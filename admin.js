/* 후추네 꽃다발 관리자 대시보드
 *
 * 승인 코드로만 열리는 관리자 사이트.
 *  - 코드 정규화(대문자·영숫자만) → codeHash = SHA-256(code) 16진수 64자
 *  - data/<codeHash 앞 16자>.json 파일을 내려받아
 *      PBKDF2-SHA256(10만 회, salt = SHA-256("huchune-admin-salt-v1|" + codeHash))
 *      → AES-256-GCM 키로 복호화한다.
 *  - 복호화에 성공해야만 스냅샷(주문 데이터)을 화면에 그린다.
 *  - localStorage에는 코드 원문이 아니라 codeHash만 저장한다(자동 로그인).
 *
 * 외부 라이브러리 없음. 순수 함수는 Node(테스트)에서도 그대로 쓸 수 있게 module.exports로 내보낸다.
 */
'use strict';

/* ===== 프로토콜 상수 (tools/admin-publish-lib.mjs 와 같아야 함) ===== */
const PBKDF2_ITERATIONS = 100000;
const SALT_LABEL = 'huchune-admin-salt-v1|';
const DATA_DIR = 'data/';
const STORAGE_KEY = 'huchuneAdminCredential'; // SHA-256(코드) 16진수만 저장
const STALE_MINUTES = 30;                     // 이보다 오래된 스냅샷이면 "n분 전 기준" 경고
const TEST_PATTERN = /테스트|검증|\bTEST[-_]?\d|\btest\b/i;

/* 사진 관리(주문 페이지 photos.json 과 같은 사이즈 키) */
const PHOTO_SIZES = [
  { id: 'mini', label: 'MINI' },
  { id: 's', label: 'S SIZE' },
  { id: 'm', label: 'M SIZE' },
  { id: 'l', label: 'L SIZE' },
  { id: 'xl', label: 'XL SIZE' },
];
const PHOTO_MAX_DIM = 1280;   // 업로드용으로 줄일 때 긴 변 최대 길이(px)
const PHOTO_QUALITY = 0.82;   // JPEG 품질

/* ===== 순수 함수 ===== */

/** 입력한 코드를 정규화한다: 대문자, 영문/숫자만 남김(하이픈·공백 무시). */
function normalizeCode(input) {
  return String(input == null ? '' : input).toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex) {
  const s = String(hex || '');
  if (s.length % 2 !== 0 || /[^0-9a-fA-F]/.test(s)) throw new Error('bad hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

/** data/<hash16>.json 파일 이름에 쓰는 16자 */
function hash16Of(codeHashHex) {
  return String(codeHashHex || '').toLowerCase().slice(0, 16);
}

/** codeHash로부터 AES-GCM 복호화 키를 파생한다. (PBKDF2-SHA256, 10만 회) */
async function deriveDecryptKey(codeHashHex, iterations) {
  const enc = new TextEncoder();
  const material = await crypto.subtle.importKey('raw', enc.encode(codeHashHex), 'PBKDF2', false, ['deriveKey']);
  const saltBuf = await crypto.subtle.digest('SHA-256', enc.encode(SALT_LABEL + codeHashHex));
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new Uint8Array(saltBuf), iterations: iterations || PBKDF2_ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

/** 암호화 봉투를 복호화해 스냅샷 객체를 돌려준다. 실패하면 throw. */
async function decryptSnapshot(codeHashHex, envelope) {
  if (!envelope || envelope.v !== 1 || envelope.alg !== 'AES-GCM' || envelope.kdf !== 'PBKDF2-SHA256') {
    throw new Error('unsupported envelope');
  }
  const iterations = Number(envelope.iterations);
  if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 1000000) throw new Error('bad iterations');
  const iv = b64ToBytes(envelope.iv);
  if (iv.length !== 12) throw new Error('bad iv');
  const ct = b64ToBytes(envelope.ciphertext);
  if (ct.length < 17) throw new Error('bad ciphertext');
  const key = await deriveDecryptKey(String(codeHashHex).toLowerCase(), iterations);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  const text = new TextDecoder().decode(plain);
  const obj = JSON.parse(text);
  if (!obj || !Array.isArray(obj.rows)) throw new Error('bad snapshot');
  return obj;
}

/* ----- 시트 값 해석 ----- */

function pad2(n) { return String(n).padStart(2, '0'); }

/** "2026-12-21 0:57:20" 같은 값을 {y,m,d,hh,mm,ss}로 읽는다. 못 읽으면 null. */
function parseSheetDateTime(text) {
  const m = String(text == null ? '' : text).trim().match(
    /^(\d{4})[-./](\d{1,2})[-./](\d{1,2})(?:[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?/
  );
  if (!m) return null;
  return { y: +m[1], m: +m[2], d: +m[3], hh: +(m[4] || 0), mm: +(m[5] || 0), ss: +(m[6] || 0) };
}

/** 시트의 주문일시(한국시간 기준 문자열)를 UTC 밀리초로. 못 읽으면 null. */
function sheetDateTimeToMs(text) {
  const p = parseSheetDateTime(text);
  if (!p) return null;
  return Date.UTC(p.y, p.m - 1, p.d, p.hh, p.mm, p.ss) - 9 * 3600 * 1000;
}

/** "2026-12-21 0:57:20" → "2026-12-21 00:57:20" (읽을 수 없으면 원문 그대로) */
function normalizeSheetDateTime(text) {
  const raw = String(text == null ? '' : text).trim();
  const p = parseSheetDateTime(raw);
  if (!p) return raw;
  return p.y + '-' + pad2(p.m) + '-' + pad2(p.d) + ' ' + pad2(p.hh) + ':' + pad2(p.mm) + ':' + pad2(p.ss || 0);
}

/** 화면 표시용: "2026-12-21 00:57" */
function formatSheetDateTimeShort(text) {
  const p = parseSheetDateTime(text);
  if (!p) return String(text == null ? '' : text).trim();
  return p.y + '-' + pad2(p.m) + '-' + pad2(p.d) + ' ' + pad2(p.hh) + ':' + pad2(p.mm);
}

/** 날짜를 "YYYY-MM-DD"로 정리 (못 읽으면 원문) */
function normalizeDateString(text) {
  const raw = String(text == null ? '' : text).trim();
  const m = raw.match(/^(\d{4})[-./](\d{1,2})[-./](\d{1,2})/);
  if (!m) return raw;
  return m[1] + '-' + pad2(+m[2]) + '-' + pad2(+m[3]);
}

/** "32,000" / "32,000원" → 32000 (못 읽으면 0) */
function parseWon(value) {
  if (typeof value === 'number') return isFinite(value) ? value : 0;
  const s = String(value == null ? '' : value).replace(/[,₩\s원]/g, '').replace(/[^0-9.\-]/g, '');
  if (!s || s === '-' || s === '.') return 0;
  const n = Number(s);
  return isFinite(n) ? n : 0;
}

/** 테스트·검증 표시가 하나라도 들어 있으면 true */
function isTestText(text) {
  const s = String(text == null ? '' : text).replace(/[\u200B-\u200D\uFEFF]/g, '');
  return TEST_PATTERN.test(s);
}

/** 날짜(한국시간) 문자열 YYYY-MM-DD */
function kstDateString(date) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit'
  }).formatToParts(date);
  const get = function (t) { const p = parts.find(function (x) { return x.type === t; }); return p ? p.value : ''; };
  return get('year') + '-' + get('month') + '-' + get('day');
}

/** UTC 밀리초 → "2026-12-21 10:30" (한국시간) */
function formatKstDateTime(ms) {
  if (!isFinite(ms)) return '';
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: false
  }).formatToParts(new Date(ms));
  const get = function (t) { const p = parts.find(function (x) { return x.type === t; }); return p ? p.value : ''; };
  let hh = get('hour'); if (hh === '24') hh = '00';
  return get('year') + '-' + get('month') + '-' + get('day') + ' ' + hh + ':' + get('minute');
}

/** "2026-12-21" → "2026-12-21 (월)" */
function formatKoreanDay(dateStr) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
  if (!m) return String(dateStr || '');
  const wd = ['일', '월', '화', '수', '목', '금', '토'][new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay()];
  return dateStr + ' (' + wd + ')';
}

/** 화면 표시용 금액: 32000 → "32,000원" */
function formatWon(value) {
  const n = Number(value);
  if (!isFinite(n)) return '0원';
  return n.toLocaleString('ko-KR') + '원';
}

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function compactText(s) {
  return String(s == null ? '' : s).toLowerCase().replace(/[\s\-().]/g, '');
}

function searchHaystack(row) {
  return [row.orderNo, row.recipient, row.phoneLast4, row.items, row.size, row.status,
    row.pickupDate, row.pickupTime, row.cardMessage, row.requestNote, row.orderedAt]
    .join(' ').toLowerCase();
}

/** KPI: 시트 ‘대시보드’ 탭과 같은 정의 (주어진 행 집합 기준) */
function computeKpis(rows, todayKst) {
  const k = { total: 0, pending: 0, todayPickup: 0, revenue: 0, cost: 0, margin: 0 };
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    if (String(r.size == null ? '' : r.size).trim() !== '') k.total += 1;
    if (String(r.status == null ? '' : r.status).trim() === '접수') k.pending += 1;
    if (todayKst && String(r.pickupDate == null ? '' : r.pickupDate).trim() === todayKst) k.todayPickup += 1;
    k.revenue += Number(r.amount) || 0;
    k.cost += Number(r.cost) || 0;
  }
  k.margin = k.revenue - k.cost;
  return k;
}

/** 검색·상태 필터·테스트 숨김을 적용하고 최신순으로 정렬한 목록 */
function filterAndSortOrders(rows, opts) {
  const o = opts || {};
  const query = String(o.query == null ? '' : o.query).trim().toLowerCase();
  const tokens = query ? query.split(/\s+/).filter(Boolean) : [];
  const status = o.status && o.status !== '전체' ? String(o.status) : '';
  const showTests = !!o.showTests;
  const out = [];
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    if (!showTests && r.isTest) continue;
    if (status && String(r.status == null ? '' : r.status).trim() !== status) continue;
    if (tokens.length) {
      const hay = searchHaystack(r);
      const compactHay = compactText(hay);
      let ok = true;
      for (let t = 0; t < tokens.length; t++) {
        const tok = tokens[t];
        const tokCompact = compactText(tok);
        if (hay.indexOf(tok) === -1 && (!tokCompact || compactHay.indexOf(tokCompact) === -1)) { ok = false; break; }
      }
      if (!ok) continue;
    }
    out.push(r);
  }
  out.sort(function (a, b) {
    const ka = sheetDateTimeToMs(a.orderedAt) || 0;
    const kb = sheetDateTimeToMs(b.orderedAt) || 0;
    if (kb !== ka) return kb - ka;
    return String(b.orderNo || '').localeCompare(String(a.orderNo || ''));
  });
  return out;
}

/** 상태 필터에 넣을 목록: 전체 + 실제 데이터에 있는 상태 */
function buildStatusList(rows) {
  const present = new Set();
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const s = String(list[i].status == null ? '' : list[i].status).trim();
    if (s) present.add(s);
  }
  const ordered = [];
  const preset = ['접수', '제작중', '픽업완료'];
  for (let i = 0; i < preset.length; i++) {
    if (present.has(preset[i])) { ordered.push(preset[i]); present.delete(preset[i]); }
  }
  Array.from(present).sort().forEach(function (s) { ordered.push(s); });
  return ['전체'].concat(ordered);
}

/** 갱신 시각 안내 문구 */
function freshnessInfo(generatedAt, nowMs) {
  const genMs = Date.parse(generatedAt || '');
  if (!isFinite(genMs)) return { text: '갱신 시각 모름', stale: true, diffMin: Infinity, detail: '' };
  const diffMin = Math.max(0, Math.floor((nowMs - genMs) / 60000));
  let rel;
  if (diffMin < 1) rel = '방금 갱신';
  else if (diffMin < 60) rel = diffMin + '분 전 기준';
  else if (diffMin < 1440) rel = Math.floor(diffMin / 60) + '시간 전 기준';
  else rel = Math.floor(diffMin / 1440) + '일 전 기준';
  return { text: rel, stale: diffMin >= STALE_MINUTES, diffMin: diffMin, detail: formatKstDateTime(genMs) + ' 갱신' };
}

function statusClassOf(status) {
  const s = String(status == null ? '' : status).replace(/\s+/g, '');
  if (s === '접수') return 'pill-new';
  if (s === '제작중') return 'pill-making';
  if (s === '픽업완료') return 'pill-done';
  return 'pill-other';
}

/* ----- 사진 목록(photos.json) 해석 ----- */

function emptyPhotoLists() {
  const out = {};
  for (let i = 0; i < PHOTO_SIZES.length; i++) out[PHOTO_SIZES[i].id] = [];
  return out;
}

/** photos.json을 읽어 {mini:[url...], ...} 로 정리한다. 빠졌거나 이상한 값은 빈 배열로 본다. */
function normalizePhotoLists(doc) {
  const out = emptyPhotoLists();
  const sizes = doc && typeof doc === 'object' && doc.sizes && typeof doc.sizes === 'object' ? doc.sizes : {};
  for (let i = 0; i < PHOTO_SIZES.length; i++) {
    const id = PHOTO_SIZES[i].id;
    const arr = Array.isArray(sizes[id]) ? sizes[id] : [];
    for (let j = 0; j < arr.length; j++) {
      const item = arr[j];
      const url = typeof item === 'string' ? item.trim() : (item && typeof item.url === 'string' ? item.url.trim() : '');
      if (url) out[id].push(url);
    }
  }
  return out;
}

function photoFileName(url) {
  const clean = String(url == null ? '' : url).split('?')[0].split('#')[0];
  const parts = clean.split('/').filter(Boolean);
  const seg = parts.length ? parts[parts.length - 1] : String(url || '');
  try { return decodeURIComponent(seg); } catch (e) { return seg; }
}

function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return v + 'B';
  if (v < 1024 * 1024) return Math.round(v / 1024) + 'KB';
  return (v / (1024 * 1024)).toFixed(1) + 'MB';
}

function buildPhotoUploadMessage(sizeLabel, items) {
  const lines = ['[후추네 꽃다발] 꽃 사진 올리기 — ' + sizeLabel];
  (items || []).forEach(function (it, i) {
    lines.push((i + 1) + ') ' + it.downloadName + ' (' + it.width + '×' + it.height + ' · ' + formatBytes(it.bytes) + ')');
  });
  lines.push('※ 내려받은 사진 파일을 이 채팅에 함께 첨부해 주세요.');
  return lines.join('\n');
}

function buildPhotoRemoveMessage(marks) {
  const lines = ['[후추네 꽃다발] 꽃 사진 삭제 요청'];
  (marks || []).forEach(function (m) { lines.push('- ' + m.label + ': ' + m.url); });
  lines.push('※ 위 사진을 주문 페이지 사진 목록에서 빼 주세요.');
  return lines.join('\n');
}

const AdminCore = {
  PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
  SALT_LABEL: SALT_LABEL,
  DATA_DIR: DATA_DIR,
  STORAGE_KEY: STORAGE_KEY,
  STALE_MINUTES: STALE_MINUTES,
  TEST_PATTERN: TEST_PATTERN,
  normalizeCode: normalizeCode,
  hash16Of: hash16Of,
  sha256Hex: sha256Hex,
  deriveDecryptKey: deriveDecryptKey,
  decryptSnapshot: decryptSnapshot,
  parseSheetDateTime: parseSheetDateTime,
  sheetDateTimeToMs: sheetDateTimeToMs,
  normalizeSheetDateTime: normalizeSheetDateTime,
  formatSheetDateTimeShort: formatSheetDateTimeShort,
  normalizeDateString: normalizeDateString,
  parseWon: parseWon,
  isTestText: isTestText,
  kstDateString: kstDateString,
  formatKstDateTime: formatKstDateTime,
  formatKoreanDay: formatKoreanDay,
  formatWon: formatWon,
  escapeHtml: escapeHtml,
  compactText: compactText,
  computeKpis: computeKpis,
  filterAndSortOrders: filterAndSortOrders,
  buildStatusList: buildStatusList,
  freshnessInfo: freshnessInfo,
  statusClassOf: statusClassOf,
  bytesToHex: bytesToHex,
  hexToBytes: hexToBytes,
  PHOTO_SIZES: PHOTO_SIZES,
  PHOTO_MAX_DIM: PHOTO_MAX_DIM,
  PHOTO_QUALITY: PHOTO_QUALITY,
  emptyPhotoLists: emptyPhotoLists,
  normalizePhotoLists: normalizePhotoLists,
  photoFileName: photoFileName,
  formatBytes: formatBytes,
  buildPhotoUploadMessage: buildPhotoUploadMessage,
  buildPhotoRemoveMessage: buildPhotoRemoveMessage,
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = AdminCore;
}

/* ================= 브라우저 앱 ================= */
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  (function () {
    const $ = function (id) { return document.getElementById(id); };

    const app = {
      codeHash: null,
      snapshot: null,
      expandedKey: null,
      ui: { query: '', status: '전체', showTests: false },
    };

    function AppError(code, message) { this.code = code; this.message = message; }

    /* ---------- 화면 전환 ---------- */
    function showView(name) {
      $('view-login').hidden = name !== 'login';
      $('view-dashboard').hidden = name !== 'dashboard';
      if (name === 'login') {
        const input = $('code-input');
        if (input) { try { input.focus({ preventScroll: true }); } catch (e) { input.focus(); } }
      }
      window.scrollTo(0, 0);
    }

    function showLoginError(message) {
      const el = $('login-error');
      if (!message) { el.hidden = true; el.textContent = ''; return; }
      el.textContent = message;
      el.hidden = false;
    }

    function setBusy(btn, busy, busyText) {
      if (!btn) return;
      if (busy) { btn.dataset.label = btn.textContent; btn.textContent = busyText || '불러오는 중…'; btn.disabled = true; }
      else { if (btn.dataset.label) btn.textContent = btn.dataset.label; btn.disabled = false; }
    }

    /* ---------- 데이터 열기 ---------- */
    async function openWithHash(codeHashHex) {
      const url = DATA_DIR + hash16Of(codeHashHex) + '.json?ts=' + Date.now();
      let res;
      try {
        res = await fetch(url, { cache: 'no-store' });
      } catch (err) {
        throw new AppError('network', '데이터를 불러오지 못했어요. 인터넷 연결을 확인하고 다시 시도해 주세요.');
      }
      if (res.status === 404) throw new AppError('invalid_code', '코드가 맞지 않아요');
      if (!res.ok) throw new AppError('server', '데이터를 불러오지 못했어요. 잠시 후 다시 시도해 주세요. (' + res.status + ')');
      let envelope;
      try { envelope = await res.json(); }
      catch (err) { throw new AppError('server', '데이터를 읽지 못했어요. 잠시 후 다시 시도해 주세요.'); }
      let snapshot;
      try { snapshot = await decryptSnapshot(codeHashHex, envelope); }
      catch (err) { throw new AppError('invalid_code', '코드가 맞지 않아요'); }
      return snapshot;
    }

    async function handleCodeSubmit(ev) {
      ev.preventDefault();
      const input = $('code-input');
      const canonical = normalizeCode(input.value);
      showLoginError('');
      if (canonical.length < 8) { showLoginError('코드가 맞지 않아요'); return; }
      const btn = $('login-btn');
      setBusy(btn, true, '확인 중…');
      try {
        const codeHash = await sha256Hex(canonical);
        const snapshot = await openWithHash(codeHash);
        try { localStorage.setItem(STORAGE_KEY, codeHash); } catch (e) { /* 저장 못 해도 이번 세션은 열림 */ }
        app.codeHash = codeHash;
        app.snapshot = snapshot;
        app.expandedKey = null;
        input.value = '';
        showView('dashboard');
        showTab('orders');
        renderDashboard();
      } catch (err) {
        showLoginError(err && err.code === 'invalid_code' ? '코드가 맞지 않아요' : (err && err.message) || '확인하지 못했어요.');
      } finally {
        setBusy(btn, false);
      }
    }

    async function boot() {
      let stored = null;
      try { stored = localStorage.getItem(STORAGE_KEY); } catch (e) { stored = null; }
      if (stored && /^[0-9a-f]{64}$/.test(stored)) {
        try {
          const snapshot = await openWithHash(stored);
          app.codeHash = stored;
          app.snapshot = snapshot;
          showView('dashboard');
          showTab('orders');
          renderDashboard();
          return;
        } catch (err) {
          try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
        }
      }
      showView('login');
    }

    function handleLeave() {
      try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
      app.codeHash = null;
      app.snapshot = null;
      app.expandedKey = null;
      app.ui = { query: '', status: '전체', showTests: false };
      const s = $('search-input'); if (s) s.value = '';
      const t = $('show-tests'); if (t) t.checked = false;
      resetPhotos();
      showTab('orders');
      showLoginError('');
      showView('login');
    }

    async function handleRefresh() {
      if (!app.codeHash) return;
      const btn = $('refresh-btn');
      const errEl = $('error-banner');
      errEl.hidden = true;
      setBusy(btn, true, '불러오는 중…');
      try {
        const snapshot = await openWithHash(app.codeHash);
        app.snapshot = snapshot;
        renderDashboard();
        if (!$('panel-photos').hidden) await loadPhotos();
      } catch (err) {
        if (err && err.code === 'invalid_code') {
          try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
          app.codeHash = null;
          app.snapshot = null;
          showView('login');
          showLoginError('코드가 맞지 않아요');
        } else {
          errEl.textContent = (err && err.message) || '데이터를 불러오지 못했어요.';
          errEl.hidden = false;
        }
      } finally {
        setBusy(btn, false);
      }
    }

    /* ---------- 대시보드 그리기 ---------- */
    function rowKey(r, index) {
      return (r.orderNo || '') + '|' + (r.orderedAt || '') + '|' + index;
    }

    function setKpiValue(id, valueHtml) {
      const el = $(id);
      if (el) el.innerHTML = valueHtml;
    }

    function renderDashboard() {
      const snap = app.snapshot || {};
      const rows = Array.isArray(snap.rows) ? snap.rows : [];
      const nowMs = Date.now();
      const todayKst = kstDateString(new Date(nowMs));

      /* 갱신 시각 */
      const fresh = freshnessInfo(snap.generatedAt, nowMs);
      const chip = $('freshness');
      chip.textContent = fresh.text;
      chip.classList.toggle('stale', !!fresh.stale);
      chip.title = fresh.detail || '데이터 갱신 시각';
      const staleBanner = $('stale-banner');
      if (fresh.stale) {
        staleBanner.textContent = '데이터가 ' + (isFinite(fresh.diffMin) ? fresh.diffMin + '분 전' : '오래된') + ' 기준이에요. '
          + (fresh.detail ? '마지막 갱신: ' + fresh.detail + '. ' : '') + '자동 갱신이 늦어지고 있을 수 있어요.';
        staleBanner.hidden = false;
      } else {
        staleBanner.hidden = true;
      }

      $('today-line').textContent = '오늘 ' + formatKoreanDay(todayKst) + ' 기준 · 읽기 전용';

      /* 테스트 행 토글 적용 */
      const visible = rows.filter(function (r) { return app.ui.showTests || !r.isTest; });
      const hiddenCount = rows.length - visible.length;

      /* KPI */
      const k = computeKpis(visible, todayKst);
      setKpiValue('kpi-total', escapeHtml(k.total.toLocaleString('ko-KR')) + '<small>건</small>');
      setKpiValue('kpi-pending', escapeHtml(k.pending.toLocaleString('ko-KR')) + '<small>건</small>');
      setKpiValue('kpi-today', escapeHtml(k.todayPickup.toLocaleString('ko-KR')) + '<small>건</small>');
      setKpiValue('kpi-revenue', escapeHtml(Number(k.revenue).toLocaleString('ko-KR')) + '<small>원</small>');
      setKpiValue('kpi-cost', escapeHtml(Number(k.cost).toLocaleString('ko-KR')) + '<small>원</small>');
      setKpiValue('kpi-margin', escapeHtml(Number(k.margin).toLocaleString('ko-KR')) + '<small>원</small>');
      $('kpi-total-note').textContent = '사이즈 입력 기준';
      $('kpi-pending-note').textContent = k.pending > 0 ? '확인 필요' : '모두 확인됨';
      $('kpi-today-note').textContent = todayKst.slice(5) + ' 기준';
      $('kpi-margin-note').textContent = k.revenue > 0 ? '마진율 ' + ((k.margin / k.revenue) * 100).toFixed(1) + '%' : '매출 − 원가';
      $('kpi-footnote').textContent = app.ui.showTests
        ? '테스트·검증 행을 포함한 ' + visible.length + '건 기준이에요.'
        : (hiddenCount > 0
          ? '테스트·검증 행 ' + hiddenCount + '건은 빼고 계산했어요. (아래 토글을 켜면 함께 보입니다)'
          : '테스트·검증 표시가 있는 행은 없어요.');

      /* 상태 필터 */
      const statusList = buildStatusList(visible);
      if (statusList.indexOf(app.ui.status) === -1) app.ui.status = '전체';
      const sel = $('status-filter');
      const prev = app.ui.status;
      sel.innerHTML = statusList.map(function (s) {
        return '<option value="' + escapeHtml(s) + '"' + (s === prev ? ' selected' : '') + '>'
          + (s === '전체' ? '전체 상태' : escapeHtml(s)) + '</option>';
      }).join('');

      /* 목록 */
      const list = filterAndSortOrders(rows, app.ui);
      renderOrders(list, rows, visible, hiddenCount);
    }

    function renderOrders(list, allRows, visibleRows, hiddenCount) {
      const body = $('orders-body');
      const empty = $('empty-state');
      const countLine = $('count-line');
      const hiddenLine = $('hidden-test-line');

      const totalVisibleScope = filterAndSortOrders(allRows, {
        query: '', status: '전체', showTests: app.ui.showTests
      }).length;
      countLine.textContent = '표시 ' + list.length + '건 / 전체 ' + totalVisibleScope + '건';
      hiddenLine.textContent = hiddenCount > 0 && !app.ui.showTests
        ? '테스트·검증 행 ' + hiddenCount + '건 숨김'
        : '';

      if (list.length === 0) {
        body.innerHTML = '';
        empty.hidden = false;
        let title = '조건에 맞는 주문이 없어요';
        let sub = '검색어나 상태 필터를 바꿔 보세요.';
        if (allRows.length === 0) {
          title = '주문이 아직 없어요';
          sub = '새 주문이 들어오면 자동으로 갱신돼요.';
        } else if (hiddenCount > 0 && !app.ui.showTests && app.ui.query === '' && app.ui.status === '전체') {
          title = '표시할 주문이 없어요';
          sub = '테스트·검증 행 ' + hiddenCount + '건은 숨겨져 있어요. 오른쪽 위 토글을 켜면 볼 수 있어요.';
        }
        $('empty-title').textContent = title;
        $('empty-sub').textContent = sub;
        return;
      }
      empty.hidden = true;

      const html = list.map(function (r, i) {
        const key = rowKey(r, i);
        const open = app.expandedKey === key;
        const pickup = [r.pickupDate, r.pickupTime].filter(Boolean).join(' ') || '—';
        const maskedNote = '<span class="muted">하루 지난 주문이라 가려 두었어요</span>';
        return ''
          + '<div class="order" data-key="' + escapeHtml(key) + '">'
          + '  <div class="order-row' + (open ? ' is-open' : '') + '" role="button" tabindex="0" aria-expanded="' + (open ? 'true' : 'false') + '" data-key="' + escapeHtml(key) + '">'
          + '    <span class="cell c-time" data-label="주문일시">' + escapeHtml(formatSheetDateTimeShort(r.orderedAt) || '—') + '</span>'
          + '    <span class="cell c-no" data-label="주문번호"><b>' + escapeHtml(r.orderNo || '—') + '</b></span>'
          + '    <span class="cell c-status" data-label="상태"><span class="pill ' + statusClassOf(r.status) + '">' + escapeHtml(r.status || '—') + '</span></span>'
          + '    <span class="cell c-items" data-label="주문 항목">' + escapeHtml(r.items || '—') + '</span>'
          + '    <span class="cell c-name" data-label="받는분">' + escapeHtml(r.recipient || '—') + '</span>'
          + '    <span class="cell c-phone" data-label="연락처">' + (r.phoneLast4 ? '끝 4자리 ' + escapeHtml(r.phoneLast4) : '—') + '</span>'
          + '    <span class="cell c-pickup" data-label="픽업 일시">' + escapeHtml(pickup) + '</span>'
          + '    <span class="cell c-amount" data-label="합계"><b>' + escapeHtml(formatWon(r.amount)) + '</b></span>'
          + '    <span class="chev" aria-hidden="true">▾</span>'
          + '  </div>'
          + '  <div class="order-detail"' + (open ? '' : ' hidden') + '>'
          + '    <div class="detail-grid">'
          + '      <div><span class="dl">사이즈</span><span class="dv">' + escapeHtml(r.size || '—') + '</span></div>'
          + '      <div><span class="dl">꽃가방</span><span class="dv">' + escapeHtml(r.flowerBag || '—') + '</span></div>'
          + '      <div><span class="dl">예상 원가</span><span class="dv">' + escapeHtml(formatWon(r.cost)) + '</span></div>'
          + '      <div><span class="dl">예상 마진</span><span class="dv">' + escapeHtml(formatWon(r.margin)) + '</span></div>'
          + '      <div class="wide"><span class="dl">카드 문구</span><span class="dv">' + (r.masked ? maskedNote : escapeHtml(r.cardMessage || '—')) + '</span></div>'
          + '      <div class="wide"><span class="dl">요청 사항</span><span class="dv">' + (r.masked ? maskedNote : escapeHtml(r.requestNote || '—')) + '</span></div>'
          + (r.isTest ? '      <div class="wide"><span class="tag-test">테스트·검증 표시가 있는 행</span></div>' : '')
          + '    </div>'
          + '  </div>'
          + '</div>';
      }).join('');
      body.innerHTML = html;
    }

    function toggleRow(rowEl) {
      if (!rowEl) return;
      const holder = rowEl.closest ? rowEl.closest('.order') : null;
      const key = rowEl.getAttribute('data-key') || (holder && holder.getAttribute('data-key'));
      if (!key) return;
      app.expandedKey = app.expandedKey === key ? null : key;
      renderDashboard();
    }

    /* ---------- 사진 관리 ---------- */
    const photo = {
      lists: null,          // { mini: [url...], s: [], ... }
      loaded: false,
      loading: false,
      error: null,
      pending: { mini: [], s: [], m: [], l: [], xl: [] },
      removals: new Set(),
      nextId: 1,
    };

    let toastTimer = null;
    function showToast(message) {
      const t = $('toast');
      if (!t) return;
      t.textContent = message;
      t.classList.add('show');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () { t.classList.remove('show'); }, 3400);
    }

    async function copyText(text) {
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
          return true;
        }
      } catch (e) { /* 아래 대체 경로 */ }
      try {
        const ta = document.createElement('textarea');
        ta.value = text; ta.setAttribute('readonly', '');
        ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        let ok = false;
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        document.body.removeChild(ta);
        if (ok) return true;
      } catch (e) { /* 아래 prompt */ }
      try { window.prompt('복사가 막혀 있어요. 아래 문구를 복사해 피클에게 보내 주세요.', text); } catch (e) { /* ignore */ }
      return false;
    }

    function resetPhotos() {
      for (const id in photo.pending) {
        photo.pending[id].forEach(function (it) { try { URL.revokeObjectURL(it.blobUrl); } catch (e) { /* ignore */ } });
        photo.pending[id] = [];
      }
      photo.lists = null; photo.loaded = false; photo.loading = false; photo.error = null;
      photo.removals.clear();
    }

    async function loadPhotos() {
      photo.loading = true; photo.error = null;
      renderPhotos();
      try {
        const res = await fetch('photos.json?ts=' + Date.now(), { cache: 'no-store' });
        if (res.status === 404) photo.lists = emptyPhotoLists();
        else if (!res.ok) throw new Error('HTTP ' + res.status);
        else photo.lists = normalizePhotoLists(await res.json());
        photo.loaded = true;
      } catch (err) {
        photo.lists = photo.lists || emptyPhotoLists();
        photo.error = '사진 목록(photos.json)을 불러오지 못했어요. 잠시 후 ‘새로고침’을 눌러 주세요.';
      } finally {
        photo.loading = false;
        renderPhotos();
      }
    }

    async function compressImage(file) {
      let source;
      try {
        source = await createImageBitmap(file);
      } catch (e) {
        source = await new Promise(function (resolve, reject) {
          const img = new Image();
          const url = URL.createObjectURL(file);
          img.onload = function () { URL.revokeObjectURL(url); resolve(img); };
          img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('decode failed')); };
          img.src = url;
        });
      }
      const sw = source.width || source.naturalWidth || 0;
      const sh = source.height || source.naturalHeight || 0;
      if (!sw || !sh) throw new Error('bad image size');
      const scale = Math.min(1, PHOTO_MAX_DIM / Math.max(sw, sh));
      const w = Math.max(1, Math.round(sw * scale));
      const h = Math.max(1, Math.round(sh * scale));
      const canvas = document.createElement('canvas');
      canvas.width = w; canvas.height = h;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, w, h);
      ctx.drawImage(source, 0, 0, w, h);
      if (source.close) { try { source.close(); } catch (e) { /* ignore */ } }
      const blob = await new Promise(function (resolve) { canvas.toBlob(resolve, 'image/jpeg', PHOTO_QUALITY); });
      if (!blob) throw new Error('encode failed');
      return { blob: blob, width: w, height: h };
    }

    function pad2(n) { return String(n).padStart(2, '0'); }

    async function handlePhotoFiles(sizeId, fileList) {
      const files = Array.from(fileList || []);
      if (!files.length) return;
      let added = 0;
      const failed = [];
      for (let i = 0; i < files.length; i++) {
        const file = files[i];
        const isImage = /^image\//.test(file.type || '') || /\.(jpe?g|png|webp|gif|bmp|heic|heif)$/i.test(file.name || '');
        if (!isImage) { failed.push(file.name); continue; }
        try {
          const r = await compressImage(file);
          const now = new Date();
          const stamp = now.getFullYear() + pad2(now.getMonth() + 1) + pad2(now.getDate()) + '-' + pad2(now.getHours()) + pad2(now.getMinutes());
          const seq = photo.pending[sizeId].length + 1;
          photo.pending[sizeId].push({
            id: 'p' + (photo.nextId++),
            fileName: file.name,
            downloadName: 'huchune-' + sizeId + '-' + stamp + '-' + seq + '.jpg',
            blob: r.blob,
            blobUrl: URL.createObjectURL(r.blob),
            width: r.width, height: r.height,
            origBytes: file.size || 0,
            bytes: r.blob.size || 0,
          });
          added += 1;
        } catch (err) {
          failed.push(file.name);
        }
      }
      renderPhotos();
      if (failed.length) {
        showToast('‘' + failed[0] + '’' + (failed.length > 1 ? ' 외 ' + (failed.length - 1) + '장' : '') + '은 읽지 못했어요. JPG·PNG 사진으로 다시 시도해 주세요.');
      } else if (added > 0) {
        showToast(added + '장을 줄여서 준비했어요. ‘피클에게 전달’을 눌러 주세요.');
      }
    }

    function triggerDownload(item) {
      const a = document.createElement('a');
      a.href = item.blobUrl;
      a.download = item.downloadName;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    }

    function findPending(sizeId, itemId) {
      const list = photo.pending[sizeId] || [];
      for (let i = 0; i < list.length; i++) if (list[i].id === itemId) return list[i];
      return null;
    }

    function downloadPendingAll(sizeId) {
      (photo.pending[sizeId] || []).forEach(function (it, i) {
        setTimeout(function () { triggerDownload(it); }, i * 350);
      });
    }

    async function deliverPending(sizeId) {
      const pend = photo.pending[sizeId] || [];
      if (!pend.length) return;
      const size = PHOTO_SIZES.find(function (s) { return s.id === sizeId; }) || { label: sizeId };
      const copied = await copyText(buildPhotoUploadMessage(size.label, pend));
      downloadPendingAll(sizeId);
      showToast(copied
        ? '전달 문구를 복사했어요. 내려받은 사진을 피클과의 채팅에 함께 보내 주세요.'
        : '사진을 내려받았어요. 전달 문구를 복사해 피클과의 채팅에 보내 주세요.');
    }

    function renderPhotoBar() {
      const bar = $('photo-bar');
      if (!bar) return;
      const n = photo.removals.size;
      if (!n) { bar.hidden = true; return; }
      $('photo-bar-count').textContent = '삭제 요청 ' + n + '장 선택됨';
      bar.hidden = false;
    }

    function renderPhotos() {
      const groupsEl = $('photo-groups');
      if (!groupsEl) return;
      const errEl = $('photo-error');
      if (photo.error) { errEl.textContent = photo.error; errEl.hidden = false; } else { errEl.hidden = true; }
      if (photo.loading && !photo.loaded) {
        groupsEl.innerHTML = '<div class="photo-empty">사진 목록을 불러오는 중…</div>';
        renderPhotoBar();
        return;
      }
      const lists = photo.lists || emptyPhotoLists();
      groupsEl.innerHTML = PHOTO_SIZES.map(function (sz) {
        const urls = lists[sz.id] || [];
        const pend = photo.pending[sz.id] || [];
        const photosHtml = urls.length
          ? '<div class="photo-grid">' + urls.map(function (url, i) {
              const marked = photo.removals.has(url);
              return '<figure class="photo-item">'
                + '<img src="' + escapeHtml(url) + '" alt="' + escapeHtml(sz.label + ' 사진 ' + (i + 1)) + '" loading="lazy">'
                + '<figcaption><span class="photo-name" title="' + escapeHtml(url) + '">' + escapeHtml(photoFileName(url)) + '</span>'
                + '<button type="button" class="photo-remove' + (marked ? ' is-marked' : '') + '" data-action="toggle-remove" data-url="' + escapeHtml(url) + '" data-size="' + sz.id + '">' + (marked ? '삭제 요청됨' : '삭제 요청') + '</button></figcaption>'
                + '</figure>';
            }).join('') + '</div>'
          : '<div class="photo-empty">아직 등록된 사진이 없어요 · 사진을 올리면 주문 페이지에 바로 보입니다</div>';

        const pendingHtml = pend.length ? (
          '<div class="pending-wrap">'
          + '<p class="pending-title">올릴 사진 ' + pend.length + '장 (브라우저에서 줄인 미리보기)</p>'
          + '<div class="pending-grid">' + pend.map(function (it) {
              return '<div class="pending-item">'
                + '<img src="' + escapeHtml(it.blobUrl) + '" alt="올릴 사진 미리보기">'
                + '<div class="pending-meta"><b>' + escapeHtml(it.downloadName) + '</b><br>'
                + escapeHtml(it.width + '×' + it.height + ' · ' + formatBytes(it.bytes) + ' (원본 ' + formatBytes(it.origBytes) + ')') + '</div>'
                + '<div class="pending-actions">'
                + '<button type="button" data-action="download-pending" data-size="' + sz.id + '" data-id="' + it.id + '">내려받기</button>'
                + '<button type="button" class="danger" data-action="drop-pending" data-size="' + sz.id + '" data-id="' + it.id + '">빼기</button>'
                + '</div></div>';
            }).join('') + '</div>'
          + '<div class="pending-deliver">'
          + '<button type="button" class="btn btn-primary" data-action="deliver" data-size="' + sz.id + '">피클에게 전달</button>'
          + '<button type="button" class="btn btn-ghost" data-action="download-all" data-size="' + sz.id + '">전체 내려받기</button>'
          + '<span class="hint">전달 문구가 복사되고 사진이 내려받아져요</span>'
          + '</div></div>'
        ) : '';

        return '<section class="photo-group" data-size="' + sz.id + '">'
          + '<div class="photo-group-head">'
          + '<h2>' + escapeHtml(sz.label) + ' <span class="photo-count">사진 ' + urls.length + '장</span></h2>'
          + '<label class="btn btn-ghost btn-file">사진 올리기'
          + '<input type="file" accept="image/*" multiple data-photo-input="' + sz.id + '"></label>'
          + '</div>'
          + photosHtml + pendingHtml
          + '</section>';
      }).join('');
      renderPhotoBar();
    }

    function showTab(name) {
      const isOrders = name !== 'photos';
      $('panel-orders').hidden = !isOrders;
      $('panel-photos').hidden = isOrders;
      $('tab-orders').classList.toggle('is-active', isOrders);
      $('tab-photos').classList.toggle('is-active', !isOrders);
      $('tab-orders').setAttribute('aria-selected', isOrders ? 'true' : 'false');
      $('tab-photos').setAttribute('aria-selected', isOrders ? 'false' : 'true');
      if (!isOrders) loadPhotos();
    }

    /* ---------- 이벤트 연결 ---------- */
    function init() {
      $('code-form').addEventListener('submit', handleCodeSubmit);
      $('leave-btn').addEventListener('click', handleLeave);
      $('refresh-btn').addEventListener('click', handleRefresh);
      $('tab-orders').addEventListener('click', function () { showTab('orders'); });
      $('tab-photos').addEventListener('click', function () { showTab('photos'); });

      const groupsEl = $('photo-groups');
      groupsEl.addEventListener('change', function (ev) {
        const input = ev.target;
        if (!input || !input.getAttribute || !input.getAttribute('data-photo-input')) return;
        const sizeId = input.getAttribute('data-photo-input');
        handlePhotoFiles(sizeId, input.files);
        try { input.value = ''; } catch (e) { /* ignore */ }
      });
      groupsEl.addEventListener('click', function (ev) {
        const btn = ev.target.closest ? ev.target.closest('button[data-action]') : null;
        if (!btn) return;
        const action = btn.getAttribute('data-action');
        const sizeId = btn.getAttribute('data-size');
        if (action === 'toggle-remove') {
          const url = btn.getAttribute('data-url');
          if (photo.removals.has(url)) photo.removals.delete(url); else photo.removals.add(url);
          renderPhotos();
        } else if (action === 'download-pending') {
          const it = findPending(sizeId, btn.getAttribute('data-id'));
          if (it) triggerDownload(it);
        } else if (action === 'drop-pending') {
          const it = findPending(sizeId, btn.getAttribute('data-id'));
          if (it) {
            try { URL.revokeObjectURL(it.blobUrl); } catch (e) { /* ignore */ }
            photo.pending[sizeId] = photo.pending[sizeId].filter(function (x) { return x.id !== it.id; });
            renderPhotos();
          }
        } else if (action === 'download-all') {
          downloadPendingAll(sizeId);
        } else if (action === 'deliver') {
          deliverPending(sizeId);
        }
      });

      $('photo-remove-copy').addEventListener('click', async function () {
        const marks = [];
        PHOTO_SIZES.forEach(function (sz) {
          (photo.lists && photo.lists[sz.id] || []).forEach(function (url) {
            if (photo.removals.has(url)) marks.push({ label: sz.label, url: url });
          });
        });
        if (!marks.length) return;
        const ok = await copyText(buildPhotoRemoveMessage(marks));
        showToast(ok ? '삭제 요청 문구를 복사했어요. 피클과의 채팅에 붙여넣어 주세요.' : '삭제 요청 문구를 직접 복사해 피클에게 보내 주세요.');
      });
      $('photo-clear-removals').addEventListener('click', function () {
        photo.removals.clear();
        renderPhotos();
      });

      $('search-input').addEventListener('input', function (ev) {
        app.ui.query = ev.target.value || '';
        app.expandedKey = null;
        renderDashboard();
      });
      $('status-filter').addEventListener('change', function (ev) {
        app.ui.status = ev.target.value || '전체';
        app.expandedKey = null;
        renderDashboard();
      });
      $('show-tests').addEventListener('change', function (ev) {
        app.ui.showTests = !!ev.target.checked;
        app.expandedKey = null;
        renderDashboard();
      });

      const body = $('orders-body');
      body.addEventListener('click', function (ev) {
        const rowEl = ev.target.closest ? ev.target.closest('.order-row') : null;
        if (rowEl) toggleRow(rowEl);
      });
      body.addEventListener('keydown', function (ev) {
        if (ev.key !== 'Enter' && ev.key !== ' ' && ev.key !== 'Spacebar') return;
        const rowEl = ev.target.closest ? ev.target.closest('.order-row') : null;
        if (rowEl) { ev.preventDefault(); toggleRow(rowEl); }
      });

      boot();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();

    window.AdminApp = {
      app: app,
      AdminCore: AdminCore,
      photo: photo,
      renderDashboard: renderDashboard,
      renderPhotos: renderPhotos,
      loadPhotos: loadPhotos,
      showTab: showTab,
      showView: showView,
      showLoginError: showLoginError,
      showToast: showToast,
      handleLeave: handleLeave,
      handleRefresh: handleRefresh,
      handlePhotoFiles: handlePhotoFiles,
      openWithHash: openWithHash,
    };
  })();
}
