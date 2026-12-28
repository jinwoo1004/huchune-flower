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

/* 상품(사이즈) 목록 — 주문 페이지 · Apps Script ‘상품목록’ 탭과 같은 기본값.
 * 관리자가 가격·설명을 고치거나 새 사이즈를 추가하면 이 기본값 대신 상품목록을 쓴다. */
const DEFAULT_PRODUCTS = [
  { id: 'mini', name: 'MINI',    price: 7000,  desc: '메인 꽃 1대 + 꽃 소재 + 그린 소재', sortOrder: 1, active: true },
  { id: 's',    name: 'S SIZE',  price: 10000, desc: '메인 꽃 3대 + 꽃 소재 + 그린 소재', sortOrder: 2, active: true },
  { id: 'm',    name: 'M SIZE',  price: 15000, desc: '메인 꽃 5대 + 꽃 소재 + 그린 소재', sortOrder: 3, active: true },
  { id: 'l',    name: 'L SIZE',  price: 22000, desc: '메인 꽃 7대 + 꽃 소재 + 그린 소재', sortOrder: 4, active: true },
  { id: 'xl',   name: 'XL SIZE', price: 29000, desc: '메인 꽃 10대 + 꽃 소재 + 그린 소재', sortOrder: 5, active: true },
];
const BASE_PRODUCT_IDS = ['mini', 's', 'm', 'l', 'xl'];

/* 사진 바로 올리기·삭제용 Apps Script 웹 앱 주소.
 * 배포된 Web App URL(https://script.google.com/macros/s/.../exec)을 여기에 넣으면
 * 사진 관리 탭에서 올리기·삭제가 Google Drive와 주문 페이지에 바로 반영된다.
 * 비어 있으면 기존처럼 미리보기·피클 전달 방식으로 동작한다. */
const PHOTO_API_URL = 'https://script.google.com/macros/s/AKfycbyoHFgyTESVaOitzLUGAuQ51pDIqc8y3m8el5yuKRKdKf_n6bPXdTtJVlkhHaOrxFnUEQ/exec';

/* 주문 수정·삭제 — 시트 ‘주문내역’·‘원가표’와 같은 단가·원가 기준
 *  MINI 7,000/3,700 · S 10,000/6,400 · M 15,000/9,500 · L 22,000/12,900 · XL 29,000/17,500
 *  꽃가방 3,000/1,500 · 꽃바구니 3,000/0 (원가표에 꽃바구니 행이 없어 원가는 0, 새 주문 자동저장 규칙과 동일) */
const ORDER_ITEMS = [
  { id: 'mini',   label: 'MINI',    price: 7000,  cost: 3700 },
  { id: 's',      label: 'S SIZE',  price: 10000, cost: 6400 },
  { id: 'm',      label: 'M SIZE',  price: 15000, cost: 9500 },
  { id: 'l',      label: 'L SIZE',  price: 22000, cost: 12900 },
  { id: 'xl',     label: 'XL SIZE', price: 29000, cost: 17500 },
  { id: 'bag',    label: '꽃가방',  price: 3000,  cost: 1500 },
  { id: 'basket', label: '꽃바구니', price: 3000, cost: 0 },
];
const ORDER_SIZE_IDS = ['mini', 's', 'm', 'l', 'xl'];
const ORDER_STATUS_VALUES = ['접수', '입금완료', '제작중', '픽업완료', '취소'];
const ORDER_STATUS_ALIASES = { '대기': '접수', '완료': '픽업완료' };
const ORDER_STATUS_LABELS = {
  '접수': '접수 (대기)',
  '입금완료': '입금완료',
  '제작중': '제작중',
  '픽업완료': '픽업완료 (완료)',
  '취소': '취소',
};
const ORDER_QTY_MAX = 999;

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

/** "2026-12-21" → "2026년 12월 21일 (월)" (구매내역 입력 화면 표시용) */
function formatPurchaseDateKo(dateStr) {
  const d = normalizeDateForInput(dateStr);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d);
  if (!m) return '';
  const wd = ['일', '월', '화', '수', '목', '금', '토'][new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay()];
  return m[1] + '년 ' + (+m[2]) + '월 ' + (+m[3]) + '일 (' + wd + ')';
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

/* ----- 주문 요청 사항 안의 차량번호 태그 -----
   주문 페이지는 차량번호(선택)를 요청 사항 맨 앞에 "[차량번호: 12가 3456]" 형식으로 합쳐 보낸다.
   예) "[차량번호: 12가 3456]\n체리쥬빌레로" → 차량번호 12가 3456, 요청 문구 체리쥬빌레로 */
const CAR_PLATE_TAG_RE = /\[차량번호:\s*([^\]]+)\]/;
const CAR_PLATE_MARK = '[차량번호:';
const CAR_PLATE_COPY_TOAST = '차량번호를 복사했어요. 노크타운 앱에 붙여넣으세요!';
const CAR_CHIP_COPY_TOAST = '복사되었습니다';
const CAR_ICON_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 11l1.6-4.2c.3-.8 1-1.3 1.9-1.3h7c.9 0 1.6.5 1.9 1.3L19 11"/><path d="M4 11.5h16v5.5c0 .6-.4 1-1 1H5c-.6 0-1-.4-1-1v-5.5z"/><path d="M7 18v1.5M17 18v1.5"/></svg>';
const CAR_COPY_SVG = '<svg class="car-chip-copy" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5 15V6.5A2.5 2.5 0 0 1 7.5 4H16"/></svg>';

/** 주문 목록 카드의 차량번호 배지(버튼) — 탭하면 차량번호 값만 클립보드에 복사한다. */
function carChipHtml(carPlate, open) {
  const plate = carPlate == null ? '' : String(carPlate).trim();
  if (!plate) return '';
  return '<button type="button" class="car-chip' + (open ? ' is-open' : '') + '" data-action="copy-car-chip" data-plate="' + escapeHtml(plate) + '" aria-label="' + escapeHtml('차량번호 ' + plate + ' 복사') + '">'
    + CAR_ICON_SVG + '차량 ' + escapeHtml(plate) + CAR_COPY_SVG + '</button>';
}

function parseCarPlate(requestNote) {
  const raw = requestNote == null ? '' : String(requestNote);
  const m = raw.match(CAR_PLATE_TAG_RE);
  const carPlate = m ? String(m[1]).trim() : '';
  const cleanNote = raw.replace(/\[차량번호:\s*[^\]]+\]/g, '').replace(/^\s+|\s+$/g, '');
  return { carPlate: carPlate, cleanNote: cleanNote };
}

/** 복사용 차량번호: 화면 표기는 그대로 두고 복사할 때만 모든 공백을 없앤다. 예) '41다 6631' → '41다6631' */
function plateForCopy(carPlate) {
  return carPlate == null ? '' : String(carPlate).replace(/\s+/g, '');
}

/** 요청 문구와 차량번호를 주문 페이지와 같은 형식의 요청 사항 문자열로 합친다. */
function composeRequestNote(cleanNote, carPlate) {
  const note = cleanNote == null ? '' : String(cleanNote);
  const plate = carPlate == null ? '' : String(carPlate).trim();
  if (!plate) return note;
  const trimmed = note.replace(/^\s+|\s+$/g, '');
  return CAR_PLATE_MARK + ' ' + plate + ']' + (trimmed ? '\n' + trimmed : '');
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

/* ----- 요약 탭: KPI 증감·일별 시리즈·사이즈·픽업 계산 ----- */

const SIZE_KEYS = [
  { id: 'mini', label: 'MINI' },
  { id: 's', label: 'S' },
  { id: 'm', label: 'M' },
  { id: 'l', label: 'L' },
  { id: 'xl', label: 'XL' },
];
const SIZE_TOKEN_RE = /\b(MINI|XL|S|M|L)(?!IZE)(?:\s*SIZE)?(?:\s*[x×*]\s*(\d+))?/gi;

/** "YYYY-MM-DD"에 delta일을 더한 날짜 문자열 */
function addDaysKst(dateStr, delta) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
  if (!m) return '';
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3] + Number(delta || 0)));
  return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate());
}

/** fromStr → toStr 사이 일수 (toStr - fromStr) */
function diffDaysKst(fromStr, toStr) {
  const a = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(fromStr || ''));
  const b = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(toStr || ''));
  if (!a || !b) return 0;
  return Math.round((Date.UTC(+b[1], +b[2] - 1, +b[3]) - Date.UTC(+a[1], +a[2] - 1, +a[3])) / 86400000);
}

/** 주문일시(한국시간 문자열) → "YYYY-MM-DD" (못 읽으면 '') */
function rowOrderDate(row) {
  const p = parseSheetDateTime(row && row.orderedAt);
  return p ? p.y + '-' + pad2(p.m) + '-' + pad2(p.d) : '';
}

/** Y축 눈금 간격을 1·2·2.5·5·10 × 10^n 중에서 고른다 */
function niceStep(rawStep) {
  if (!(rawStep > 0)) return 1;
  const pow = Math.pow(10, Math.floor(Math.log10(rawStep)));
  const f = rawStep / pow;
  let n;
  if (f <= 1) n = 1;
  else if (f <= 2) n = 2;
  else if (f <= 2.5) n = 2.5;
  else if (f <= 5) n = 5;
  else n = 10;
  return n * pow;
}

/** Y축 눈금: 최댓값을 덮는 0..top 눈금 배열 */
function chartScale(maxValue, intervals) {
  const iv = Math.max(1, parseInt(intervals, 10) || 4);
  const max = Math.max(0, Number(maxValue) || 0);
  if (max <= 0) return { max: 1000, step: 250, ticks: [0, 250, 500, 750, 1000] };
  const step = niceStep(max / iv);
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(Math.round(v));
  return { max: top, step: step, ticks: ticks };
}

/** X축 라벨을 겹치지 않게 솎아 낸 인덱스 (마지막 = 오늘은 항상 포함) */
function pickXLabelIndexes(count, maxLabels) {
  const n = Math.max(0, count | 0);
  if (n === 0) return [];
  const maxL = Math.max(2, maxLabels | 0 || 2);
  if (n <= maxL) { const all = []; for (let i = 0; i < n; i++) all.push(i); return all; }
  const step = Math.ceil(n / maxL);
  const out = [];
  for (let i = n - 1; i >= 0; i -= step) out.unshift(i);
  return out;
}

/** "2026-12-21" → "12/21" */
function shortMonthDay(dateStr) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
  if (!m) return String(dateStr || '');
  return (+m[2]) + '/' + (+m[3]);
}

/** "2026-12-21" → "12월 21일 (월)" */
function formatMonthDayKorean(dateStr) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
  if (!m) return String(dateStr || '');
  const wd = ['일', '월', '화', '수', '목', '금', '토'][new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay()];
  return (+m[2]) + '월 ' + (+m[3]) + '일 (' + wd + ')';
}

/**
 * 일별 매출·수익 시리즈. opts.days = 7 | 14 | 30 | 'all', opts.todayKst.
 * opts.from / opts.to (YYYY-MM-DD)를 주면 그 기간(둘 다 포함)의 일별 축을 만든다(요약 기간 필터용).
 * 주문일시(orderedAt)의 한국시간 날짜로 묶고, 값이 0인 날도 빠짐없이 넣는다.
 */
function buildDailySeries(rows, opts) {
  const o = opts || {};
  const list = rows || [];
  const today = String(o.todayKst || kstDateString(new Date()));
  const isAll = o.days === 'all' || o.days === '전체';
  let startDate, endDate = today;
  const rangeFrom = isYmdDate(o.from) ? o.from : '';
  const rangeTo = isYmdDate(o.to) ? o.to : '';
  if (rangeFrom && rangeTo) {
    startDate = rangeFrom <= rangeTo ? rangeFrom : rangeTo;
    endDate = rangeFrom <= rangeTo ? rangeTo : rangeFrom;
  } else if (isAll) {
    let earliest = '';
    for (let i = 0; i < list.length; i++) {
      const d = rowOrderDate(list[i]);
      if (d && (!earliest || d < earliest)) earliest = d;
    }
    const minStart = addDaysKst(today, -6); // 최소 7일 폭
    if (!earliest || earliest > minStart) earliest = minStart;
    if (earliest > today) earliest = today;
    startDate = earliest;
  } else {
    const n = Math.max(1, parseInt(o.days, 10) || 14);
    startDate = addDaysKst(today, -(n - 1));
  }
  const nDays = Math.max(1, diffDaysKst(startDate, endDate) + 1);
  const map = new Map();
  for (let i = 0; i < nDays; i++) {
    const date = addDaysKst(startDate, i);
    map.set(date, { date: date, revenue: 0, margin: 0, count: 0 });
  }
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    const day = map.get(rowOrderDate(r));
    if (!day) continue;
    const amt = Number(r.amount) || 0;
    const mg = (r.margin != null && r.margin !== '' && isFinite(Number(r.margin)))
      ? Number(r.margin) : (amt - (Number(r.cost) || 0));
    day.revenue += amt;
    day.margin += mg;
    day.count += 1;
  }
  const days = [];
  let totalRevenue = 0, totalMargin = 0, totalCount = 0;
  map.forEach(function (v) { days.push(v); totalRevenue += v.revenue; totalMargin += v.margin; totalCount += v.count; });
  return { startDate: startDate, endDate: endDate, days: days, totalRevenue: totalRevenue, totalMargin: totalMargin, totalCount: totalCount };
}

/**
 * 요약 KPI: 오늘 매출 / 이번 달 매출 / 주문 건수 / 평균 마진율과 비교용 지난 기간 값.
 * 날짜는 모두 한국시간 "YYYY-MM-DD" 기준. 이번 달은 1일~오늘, 지난달은 1일~같은 날짜(말일 보정).
 */
function computeSummary(rows, todayKst) {
  const list = rows || [];
  let today = String(todayKst || kstDateString(new Date()));
  let m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(today);
  if (!m) { today = kstDateString(new Date()); m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(today); }
  const y = +m[1], mo = +m[2], day = +m[3];
  const yesterday = addDaysKst(today, -1);
  const monthStart = y + '-' + pad2(mo) + '-01';
  const prevStartDate = new Date(Date.UTC(y, mo - 2, 1));
  const py = prevStartDate.getUTCFullYear(), pmo = prevStartDate.getUTCMonth() + 1;
  const prevMonthStart = py + '-' + pad2(pmo) + '-01';
  const prevMonthLastDay = new Date(Date.UTC(y, mo - 1, 0)).getUTCDate();
  const prevMonthSameEnd = py + '-' + pad2(pmo) + '-' + pad2(Math.min(day, prevMonthLastDay));

  const s = {
    today: today, yesterday: yesterday, monthStart: monthStart,
    prevMonthStart: prevMonthStart, prevMonthSameEnd: prevMonthSameEnd,
    totalOrders: 0, revenue: 0, cost: 0, margin: 0, marginRate: 0,
    todayRevenue: 0, yesterdayRevenue: 0, todayOrders: 0, yesterdayOrders: 0,
    monthRevenue: 0, monthCost: 0, monthMargin: 0, monthMarginRate: 0, monthOrders: 0,
    prevMonthRevenue: 0, prevMonthCost: 0, prevMonthMarginRate: 0, prevMonthOrders: 0,
    pending: 0, todayPickup: 0,
  };
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    const amt = Number(r.amount) || 0;
    const cst = Number(r.cost) || 0;
    const mg = (r.margin != null && r.margin !== '' && isFinite(Number(r.margin))) ? Number(r.margin) : (amt - cst);
    const d = rowOrderDate(r);
    if (String(r.size == null ? '' : r.size).trim() !== '') s.totalOrders += 1;
    s.revenue += amt; s.cost += cst; s.margin += mg;
    if (String(r.status == null ? '' : r.status).trim() === '접수') s.pending += 1;
    if (String(r.pickupDate == null ? '' : r.pickupDate).trim() === today) s.todayPickup += 1;
    if (d === today) { s.todayRevenue += amt; s.todayOrders += 1; }
    if (d === yesterday) { s.yesterdayRevenue += amt; s.yesterdayOrders += 1; }
    if (d >= monthStart && d <= today) { s.monthRevenue += amt; s.monthCost += cst; s.monthOrders += 1; }
    if (d >= prevMonthStart && d <= prevMonthSameEnd) { s.prevMonthRevenue += amt; s.prevMonthCost += cst; s.prevMonthOrders += 1; }
  }
  s.marginRate = s.revenue > 0 ? (s.margin / s.revenue) * 100 : 0;
  s.monthMargin = s.monthRevenue - s.monthCost;
  s.monthMarginRate = s.monthRevenue > 0 ? (s.monthMargin / s.monthRevenue) * 100 : 0;
  s.prevMonthMarginRate = s.prevMonthRevenue > 0 ? ((s.prevMonthRevenue - s.prevMonthCost) / s.prevMonthRevenue) * 100 : 0;
  return s;
}

function formatDeltaMagnitude(v) {
  const r = Math.round(v * 10) / 10;
  if (Math.abs(r) >= 100) return String(Math.round(r));
  return String(r);
}

/**
 * 증감 배지 정보. unit: 'percent'(% 변화) | 'pp'(퍼센트포인트 차) | 'count'(건 차)
 * 반환: { dir: 'up'|'down'|'flat'|'none', text: '▲ 12.5%' 등 }
 */
function deltaInfo(current, previous, opts) {
  const o = opts || {};
  const unit = o.unit || 'percent';
  const cur = Number(current) || 0;
  const prev = Number(previous) || 0;
  if (prev === 0 && cur === 0) return { dir: 'none', text: '', diff: 0 };
  if (prev === 0) return { dir: 'up', text: '▲ ' + (o.newText || '신규'), diff: null };
  let diff, body;
  if (unit === 'percent') {
    diff = ((cur - prev) / prev) * 100;
    body = formatDeltaMagnitude(Math.abs(diff)) + '%';
  } else if (unit === 'pp') {
    diff = cur - prev;
    body = formatDeltaMagnitude(Math.abs(diff)) + '%p';
  } else {
    diff = cur - prev;
    body = formatDeltaMagnitude(Math.abs(diff)) + '건';
  }
  if (Math.round(diff * 10) === 0) return { dir: 'flat', text: '–', diff: 0 };
  return { dir: diff > 0 ? 'up' : 'down', text: (diff > 0 ? '▲ ' : '▼ ') + body, diff: diff };
}

/** 주문 항목 문자열에서 사이즈별 수량을 센다. 예: "MINI x1, S SIZE x1, 꽃가방 x1" */
function parseSizeQuantities(rows) {
  const out = { mini: 0, s: 0, m: 0, l: 0, xl: 0 };
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    const text = String((r && (r.items || r.size)) || '');
    if (!text) continue;
    SIZE_TOKEN_RE.lastIndex = 0;
    let mt;
    while ((mt = SIZE_TOKEN_RE.exec(text)) !== null) {
      const key = mt[1].toUpperCase();
      const qty = mt[2] ? Math.max(0, parseInt(mt[2], 10) || 0) : 1;
      const id = key === 'MINI' ? 'mini' : key.toLowerCase();
      out[id] += qty;
    }
  }
  return out;
}

/** 사이즈별 판매 비중(수량 기준) */
function buildSizeBreakdown(rows) {
  const q = parseSizeQuantities(rows);
  let total = 0;
  for (let i = 0; i < SIZE_KEYS.length; i++) total += q[SIZE_KEYS[i].id] || 0;
  const items = SIZE_KEYS.map(function (k) {
    const c = q[k.id] || 0;
    return { id: k.id, label: k.label, count: c, share: total > 0 ? (c / total) * 100 : 0 };
  });
  return { total: total, items: items };
}

/**
 * 다가오는 픽업 일정: 오늘 이후 픽업날짜별 건수 (가까운 날짜부터 limit개)
 * opts.from / opts.to (YYYY-MM-DD)를 주면 그 기간에 픽업날짜가 든 일정을 지난 날짜까지 포함해 모은다(요약 기간 필터용).
 */
function buildPickupSchedule(rows, todayKst, limit, opts) {
  const today = String(todayKst || kstDateString(new Date()));
  const maxDates = Math.max(1, parseInt(limit, 10) || 5);
  const o = opts || {};
  const from = isYmdDate(o.from) ? o.from : '';
  const to = isYmdDate(o.to) ? o.to : '';
  const rangeMode = !!(from && to);
  const map = new Map();
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const d = normalizeDateString(list[i] && list[i].pickupDate);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) continue;
    if (rangeMode ? (d < from || d > to) : (d < today)) continue;
    map.set(d, (map.get(d) || 0) + 1);
  }
  const dates = Array.from(map.keys()).sort().slice(0, maxDates);
  let max = 0, total = 0;
  const items = dates.map(function (d) {
    const c = map.get(d) || 0;
    if (c > max) max = c;
    total += c;
    return { date: d, label: formatKoreanDay(d).replace(/^\d{4}-/, ''), dday: diffDaysKst(today, d), count: c };
  });
  return { dateCount: map.size, items: items, max: max, total: total, rangeMode: rangeMode };
}

/* ----- 꽃 사입 내역 · 실제 순수익 (매출 − 사입비) ----- */

/** 구매일 문자열을 "YYYY-MM-DD"로 정리 (못 읽으면 '') */
function normalizePurchaseDate(text) {
  const raw = String(text == null ? '' : text).trim();
  const m = raw.match(/^(\d{4})[-./](\d{1,2})[-./](\d{1,2})/);
  if (!m) return '';
  return m[1] + '-' + pad2(+m[2]) + '-' + pad2(+m[3]);
}

/** 스냅샷 purchases 배열을 안전하게 정리: [{ id, date, amount, memo, createdAt }] */
function normalizePurchases(list) {
  const out = [];
  const arr = Array.isArray(list) ? list : [];
  for (let i = 0; i < arr.length; i++) {
    const p = arr[i] || {};
    const id = String(p.id == null ? '' : p.id).trim();
    const date = normalizePurchaseDate(p.date);
    const amount = Math.round(parseWon(p.amount));
    const memo = String(p.memo == null ? '' : p.memo).trim();
    const createdAt = normalizeSheetDateTime(p.createdAt);
    if (!id && !date && !amount && !memo) continue;
    out.push({ id: id, date: date, amount: amount, memo: memo, createdAt: createdAt });
  }
  return out;
}

/** 구매일 최신순, 같은 날은 등록일시 최신순 */
function sortPurchases(purchases) {
  const list = normalizePurchases(purchases);
  list.sort(function (a, b) {
    if (a.date !== b.date) return a.date < b.date ? 1 : -1;
    if (a.createdAt !== b.createdAt) return a.createdAt < b.createdAt ? 1 : -1;
    return String(b.id).localeCompare(String(a.id));
  });
  return list;
}

/**
 * 실제 순수익: 취소 주문을 뺀 매출 − 꽃 사입비.
 * - 누적(total): 전체 주문 매출 − 전체 사입비
 * - 이번 달(month): 주문일시가 이번 달 1일~오늘인 매출 − 구매일이 이번 달 1일~오늘인 사입비
 */
function computeProfit(rows, purchases, todayKst) {
  const today = String(todayKst || kstDateString(new Date()));
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(today);
  const monthStart = m ? (m[1] + '-' + m[2] + '-01') : '';
  const p = {
    today: today, monthStart: monthStart,
    totalRevenue: 0, totalPurchases: 0, totalProfit: 0,
    monthRevenue: 0, monthPurchases: 0, monthProfit: 0,
    purchaseCount: 0, monthPurchaseCount: 0,
    excludedCancelledCount: 0, excludedCancelledAmount: 0,
  };
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i] || {};
    const amt = Number(r.amount) || 0;
    if (String(r.status == null ? '' : r.status).trim() === '취소') {
      p.excludedCancelledCount += 1;
      p.excludedCancelledAmount += amt;
      continue;
    }
    p.totalRevenue += amt;
    const d = rowOrderDate(r);
    if (monthStart && d >= monthStart && d <= today) p.monthRevenue += amt;
  }
  const pur = normalizePurchases(purchases);
  for (let j = 0; j < pur.length; j++) {
    const x = pur[j];
    p.totalPurchases += x.amount;
    p.purchaseCount += 1;
    if (monthStart && x.date && x.date >= monthStart && x.date <= today) {
      p.monthPurchases += x.amount;
      p.monthPurchaseCount += 1;
    }
  }
  p.totalProfit = p.totalRevenue - p.totalPurchases;
  p.monthProfit = p.monthRevenue - p.monthPurchases;
  return p;
}

/* ----- 요약 탭 기간별 검색(기간 필터) -----
   빠른 선택 칩: 전체(기본, 기존 요약 그대로) / 오늘 / 최근 7일 / 이번 달 / 지난 달 / 직접 선택(시작일~종료일).
   기준일은 주문은 주문일시(orderedAt)의 한국시간 날짜, 사입은 구매일(date)이다. */

const SUMMARY_PERIOD_CHIPS = [
  { id: 'all', label: '전체' },
  { id: 'today', label: '오늘' },
  { id: '7d', label: '최근 7일' },
  { id: 'month', label: '이번 달' },
  { id: 'prevmonth', label: '지난 달' },
  { id: 'custom', label: '직접 선택' },
];
const IMPORTANT_STATUS_VALUES = ['접수', '입금완료', '제작중', '픽업완료', '취소'];

/** "YYYY-MM-DD" 형식인지 */
function isYmdDate(text) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(text == null ? '' : text));
}

/** 날짜 입력값을 "YYYY-MM-DD"로 정리 (못 읽으면 '') */
function normalizeYmd(text) {
  const d = normalizeDateString(text);
  return isYmdDate(d) ? d : '';
}

/** "2026-12-01", "2026-12-27" → "2026.12.01 ~ 2026.12.27" (같은 날은 한 번, 같은 해는 끝 연도 생략) */
function formatPeriodRange(from, to) {
  const a = isYmdDate(from) ? String(from).replace(/-/g, '.') : '';
  const b = isYmdDate(to) ? String(to).replace(/-/g, '.') : '';
  if (!a && !b) return '';
  if (!b || a === b) return a || b;
  if (!a) return b;
  if (a.slice(0, 4) === b.slice(0, 4)) return a + ' ~ ' + b.slice(5);
  return a + ' ~ ' + b;
}

/**
 * 요약 기간 필터를 실제 날짜 범위로 바꿈.
 * period: 'all' | 'today' | '7d' | 'month' | 'prevmonth' | 'custom'
 * custom: { from, to } (YYYY-MM-DD). 직접 선택은 시작일 > 종료일이면 자동으로 바꿔서(swapped=true) 계산한다.
 * 반환: { id, label, all, from, to, dayCount, swapped, valid }
 *   - 모두: all=true, from/to=''
 *   - 직접 선택에 날짜가 하나도 없음: valid=false
 */
function resolveSummaryPeriod(period, custom, todayKst) {
  const today = isYmdDate(todayKst) ? String(todayKst) : kstDateString(new Date());
  const id = SUMMARY_PERIOD_CHIPS.some(function (p) { return p.id === period; }) ? period : 'all';
  const out = { id: id, label: '전체', all: id === 'all', from: '', to: '', dayCount: 0, swapped: false, valid: true, today: today };
  if (id === 'all') return out;
  if (id === 'today') {
    out.label = '오늘'; out.from = today; out.to = today;
  } else if (id === '7d') {
    out.label = '최근 7일'; out.from = addDaysKst(today, -6); out.to = today;
  } else if (id === 'month') {
    out.label = '이번 달'; out.from = today.slice(0, 8) + '01'; out.to = today;
  } else if (id === 'prevmonth') {
    out.label = '지난 달';
    const m = /^(\d{4})-(\d{2})/.exec(today);
    const y = +m[1], mo = +m[2];
    const prev = new Date(Date.UTC(y, mo - 2, 1));
    const py = prev.getUTCFullYear(), pmo = prev.getUTCMonth() + 1;
    const last = new Date(Date.UTC(y, mo - 1, 0)).getUTCDate(); // 이번 달 1일 전날 = 지난 달 말일
    out.from = py + '-' + pad2(pmo) + '-01';
    out.to = py + '-' + pad2(pmo) + '-' + pad2(last);
  } else {
    out.label = '직접 선택';
    const c = custom || {};
    let from = normalizeYmd(c.from), to = normalizeYmd(c.to);
    if (!from && !to) { out.valid = false; return out; }
    if (!from) from = to;
    if (!to) to = from;
    if (from > to) { const t = from; from = to; to = t; out.swapped = true; }
    out.from = from; out.to = to;
  }
  if (isYmdDate(out.from) && isYmdDate(out.to)) out.dayCount = Math.max(1, diffDaysKst(out.from, out.to) + 1);
  return out;
}

/** 선택 기간의 바로 앞 같은 길이 기간 (증감 배지 비교용). 전체 기간이면 null. */
function previousPeriodRange(period) {
  if (!period || period.all || !period.valid || !isYmdDate(period.from) || !isYmdDate(period.to)) return null;
  const to = addDaysKst(period.from, -1);
  const from = addDaysKst(to, -(Math.max(1, period.dayCount || 1) - 1));
  if (!isYmdDate(from) || !isYmdDate(to)) return null;
  return { from: from, to: to, dayCount: Math.max(1, diffDaysKst(from, to) + 1) };
}

/** 날짜 문자열 "YYYY-MM-DD"가 [from, to] 안인지 (둘 다 포함) */
function rowInRange(dateStr, from, to) {
  return isYmdDate(dateStr) && !!from && !!to && dateStr >= from && dateStr <= to;
}

/** 주문을 기간(주문일시 한국시간 날짜)으로 거름. 전체/잘못된 기간이면 그대로 복사해서 돌려준다. */
function filterRowsForPeriod(rows, period) {
  const list = rows || [];
  if (!period || period.all || !period.valid) return list.slice();
  return list.filter(function (r) { return rowInRange(rowOrderDate(r), period.from, period.to); });
}

/** 사입 내역을 구매일(date)로 거름. 전체/잘못된 기간이면 정리된 전체 목록. */
function filterPurchasesForPeriod(purchases, period) {
  const list = normalizePurchases(purchases);
  if (!period || period.all || !period.valid) return list;
  return list.filter(function (x) { return rowInRange(x.date, period.from, period.to); });
}

/** [from, to] 기간의 주문·사입 합계 (테스트 행은 호출자가 이미 뺀 visible rows를 넘긴다). */
function summarizeRange(rows, purchases, from, to) {
  const out = {
    from: from, to: to, dayCount: Math.max(1, diffDaysKst(from, to) + 1),
    rowCount: 0, orderCount: 0, revenue: 0, cost: 0, margin: 0, marginRate: 0,
    netRevenue: 0, cancelledCount: 0, cancelledAmount: 0,
    purchaseTotal: 0, purchaseCount: 0, profit: 0,
    statusCounts: {},
  };
  IMPORTANT_STATUS_VALUES.forEach(function (s) { out.statusCounts[s] = 0; });
  const list = rows || [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i] || {};
    if (!rowInRange(rowOrderDate(r), from, to)) continue;
    const amt = Number(r.amount) || 0;
    const cst = Number(r.cost) || 0;
    const mg = (r.margin != null && r.margin !== '' && isFinite(Number(r.margin))) ? Number(r.margin) : (amt - cst);
    out.rowCount += 1;
    if (String(r.size == null ? '' : r.size).trim() !== '') out.orderCount += 1;
    out.revenue += amt; out.cost += cst; out.margin += mg;
    const st = normalizeOrderStatus(r.status);
    if (st) out.statusCounts[st] = (out.statusCounts[st] || 0) + 1;
    if (st === '취소') {
      out.cancelledCount += 1;
      out.cancelledAmount += amt;
    } else {
      out.netRevenue += amt;
    }
  }
  const pur = normalizePurchases(purchases);
  for (let j = 0; j < pur.length; j++) {
    const x = pur[j];
    if (!rowInRange(x.date, from, to)) continue;
    out.purchaseTotal += x.amount;
    out.purchaseCount += 1;
  }
  out.marginRate = out.revenue > 0 ? (out.margin / out.revenue) * 100 : 0;
  out.profit = out.netRevenue - out.purchaseTotal;
  return out;
}

/** 상태별 건수 → "접수 2건 · 입금완료 1건 · 제작중 0건 · 픽업완료 1건 · 취소 0건" */
function periodStatusText(statusCounts) {
  const sc = statusCounts || {};
  const keys = IMPORTANT_STATUS_VALUES.slice();
  Object.keys(sc).forEach(function (k) { if (keys.indexOf(k) === -1 && sc[k] > 0) keys.push(k); });
  return keys.map(function (k) { return k + ' ' + (sc[k] || 0) + '건'; }).join(' · ');
}

/**
 * 선택 기간 요약.
 * - 매출·원가·마진·건수·상태별 건수: 주문일시가 [from, to]인 주문
 * - 사입비·순수익: 구매일이 [from, to]인 사입만 더하고, 순수익은 취소 주문을 뺀 매출 − 사입비
 * - prev: 바로 앞 같은 길이 기간의 같은 합계 (증감 비교용)
 * period가 전체(all)이거나 직접 선택 날짜가 없으면 null (전체 요약은 기존 computeSummary/computeProfit 그대로).
 */
function computePeriodSummary(rows, purchases, period, todayKst) {
  const today = isYmdDate(todayKst) ? String(todayKst) : kstDateString(new Date());
  const per = (period && typeof period === 'object') ? period : resolveSummaryPeriod(period, null, today);
  if (!per || per.all || !per.valid || !isYmdDate(per.from) || !isYmdDate(per.to)) return null;
  const cur = summarizeRange(rows, purchases, per.from, per.to);
  const pr = previousPeriodRange(per);
  const prev = pr ? summarizeRange(rows, purchases, pr.from, pr.to) : null;
  return {
    id: per.id, label: formatPeriodRange(per.from, per.to), period: per,
    from: cur.from, to: cur.to, dayCount: cur.dayCount,
    rowCount: cur.rowCount, orderCount: cur.orderCount,
    revenue: cur.revenue, cost: cur.cost, margin: cur.margin, marginRate: cur.marginRate,
    netRevenue: cur.netRevenue, cancelledCount: cur.cancelledCount, cancelledAmount: cur.cancelledAmount,
    purchaseTotal: cur.purchaseTotal, purchaseCount: cur.purchaseCount, profit: cur.profit,
    statusCounts: cur.statusCounts,
    prev: prev,
  };
}

/** 사입 입력값 검증: 문제가 없으면 '' */
function validatePurchaseInput(input) {
  const x = input || {};
  if (normalizeDateForInput(x.date) === '') return '구매일을 선택해 주세요.';
  const raw = String(x.amount == null ? '' : x.amount).replace(/[,₩\s원]/g, '');
  if (!/^\d+$/.test(raw)) return '구매금액은 1원 이상의 정수로 입력해 주세요.';
  const amt = Number(raw);
  if (!isFinite(amt) || amt <= 0) return '구매금액은 1원 이상의 정수로 입력해 주세요.';
  if (amt > 100000000) return '구매금액이 너무 커요.';
  if (String(x.memo == null ? '' : x.memo).trim().length > 200) return '메모는 200자 이내로 입력해 주세요.';
  return '';
}

function purchaseAmountNumber(value) {
  const raw = String(value == null ? '' : value).replace(/[,₩\s원]/g, '');
  return /^\d+$/.test(raw) ? Number(raw) : 0;
}

/** Apps Script add_purchase 요청 본문 */
function buildPurchaseAddPayload(code, input) {
  const x = input || {};
  return {
    action: 'add_purchase',
    code: String(code == null ? '' : code),
    date: normalizeDateForInput(x.date),
    amount: purchaseAmountNumber(x.amount),
    memo: String(x.memo == null ? '' : x.memo).trim(),
  };
}

/** Apps Script update_purchase 요청 본문 */
function buildPurchaseUpdatePayload(code, id, input) {
  const p = buildPurchaseAddPayload(code, input);
  p.action = 'update_purchase';
  p.id = String(id == null ? '' : id).trim();
  return p;
}

/** Apps Script delete_purchase 요청 본문 */
function buildPurchaseDeletePayload(code, id) {
  return {
    action: 'delete_purchase',
    code: String(code == null ? '' : code),
    id: String(id == null ? '' : id).trim(),
  };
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
  const preset = ['접수', '입금완료', '제작중', '픽업완료', '취소'];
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
  if (diffMin < 1) rel = '지금';
  else if (diffMin < 60) rel = diffMin + '분 전 기준';
  else if (diffMin < 1440) rel = Math.floor(diffMin / 60) + '시간 전 기준';
  else rel = Math.floor(diffMin / 1440) + '일 전 기준';
  return { text: rel, stale: diffMin >= STALE_MINUTES, diffMin: diffMin, detail: formatKstDateTime(genMs) + ' 갱신' };
}

/** mode=orders 실시간 주문 응답을 스냅샷에 반영한다.
 *  성공(ok===true && rows 배열)일 때만 rows·rowCount를 바꾸고, 갱신 시각은 지금 시각으로 맞춘다
 *  (서버·클라이언트 시계 차이로 '1분 전 기준'이 뜨지 않게).
 *  실패(오프라인·오류·구버전 응답)면 아무것도 바꾸지 않고 false를 돌려줘 스냅샷의 실제 시각을 유지한다. */
function applyOrdersApiSnapshot(snapshot, data, nowIso) {
  if (!snapshot || !data || data.ok !== true || !Array.isArray(data.rows)) return false;
  snapshot.rows = data.rows;
  snapshot.rowCount = data.rows.length;
  snapshot.generatedAt = nowIso || new Date().toISOString();
  return true;
}

function statusClassOf(status) {
  const s = String(status == null ? '' : status).replace(/\s+/g, '');
  if (s === '접수') return 'pill-new';
  if (s === '입금완료') return 'pill-paid';
  if (s === '제작중') return 'pill-making';
  if (s === '픽업완료') return 'pill-done';
  if (s === '취소') return 'pill-cancel';
  return 'pill-other';
}

/* ----- 주문 수정·삭제 도우미 ----- */

function emptyOrderQty() {
  return { mini: 0, s: 0, m: 0, l: 0, xl: 0, bag: 0, basket: 0 };
}

/** 0 이상 정수로 제한(문자열 숫자도 허용, 음수·NaN은 0) */
function sanitizeOrderQty(value) {
  const n = Math.floor(Number(value));
  if (!isFinite(n) || n < 0) return 0;
  return Math.min(ORDER_QTY_MAX, n);
}

/** 상태 정리: 대기→접수, 완료→픽업완료 별칭도 받아 준다 */
function normalizeOrderStatus(status) {
  const s = String(status == null ? '' : status).trim();
  if (!s) return '';
  if (ORDER_STATUS_ALIASES[s]) return ORDER_STATUS_ALIASES[s];
  return s;
}

/** 수정 시트의 상태 선택지 (현재 행의 값이 목록에 없으면 맨 앞에 추가) */
function buildStatusEditOptions(currentStatus) {
  const cur = String(currentStatus == null ? '' : currentStatus).trim();
  const out = ORDER_STATUS_VALUES.map(function (v) { return { value: v, label: ORDER_STATUS_LABELS[v] || v }; });
  if (cur && ORDER_STATUS_VALUES.indexOf(cur) === -1) out.unshift({ value: cur, label: cur });
  return out;
}

/** "MINI x2, M SIZE x1, 꽃가방 x1, 꽃바구니 x2" 같은 문자열에서 수량을 읽는다. */
function parseOrderQuantities(text) {
  const out = emptyOrderQty();
  const t = String(text == null ? '' : text);
  if (!t) return out;
  SIZE_TOKEN_RE.lastIndex = 0;
  let mt;
  while ((mt = SIZE_TOKEN_RE.exec(t)) !== null) {
    const key = mt[1].toUpperCase();
    const qty = mt[2] ? Math.max(0, parseInt(mt[2], 10) || 0) : 1;
    const id = key === 'MINI' ? 'mini' : key.toLowerCase();
    out[id] += qty;
  }
  const bagRe = /꽃가방(?:\s*[x×*]\s*(\d+))?/g;
  while ((mt = bagRe.exec(t)) !== null) out.bag += mt[1] ? Math.max(0, parseInt(mt[1], 10) || 0) : 1;
  const basketRe = /꽃바구니(?:\s*[x×*]\s*(\d+))?/g;
  while ((mt = basketRe.exec(t)) !== null) out.basket += mt[1] ? Math.max(0, parseInt(mt[1], 10) || 0) : 1;
  return out;
}

/** 꽃가방 열("추가함(1개, 3,000원)" / "추가 안 함")에서 수량을 읽는다 */
function parseBagQuantity(flowerBagText) {
  const t = String(flowerBagText == null ? '' : flowerBagText);
  if (!t || /추가\s*안\s*함/.test(t)) return 0;
  if (!/추가/.test(t)) return 0;
  const m = /(\d+)\s*개/.exec(t);
  return m ? Math.max(0, parseInt(m[1], 10) || 0) : 1;
}

/** 스냅샷 행에서 편집용 수량 초기값을 만든다 */
function quantitiesFromRow(row) {
  const r = row || {};
  const q = parseOrderQuantities(r.items || r.size || '');
  if (!q.bag) q.bag = parseBagQuantity(r.flowerBag);
  return q;
}

function buildOrderItemsText(qty) {
  const q = qty || {};
  const parts = [];
  for (let i = 0; i < ORDER_ITEMS.length; i++) {
    const it = ORDER_ITEMS[i];
    const n = sanitizeOrderQty(q[it.id]);
    if (n > 0) parts.push(it.label + ' x' + n);
  }
  return parts.join(', ');
}

/** D열(사이즈): 사이즈만. 사이즈가 없으면 꽃가방·꽃바구니를 적는다 (D열은 비워 두지 않는다). */
function buildOrderSizeText(qty) {
  const q = qty || {};
  const parts = [];
  for (let i = 0; i < ORDER_ITEMS.length; i++) {
    const it = ORDER_ITEMS[i];
    if (ORDER_SIZE_IDS.indexOf(it.id) === -1) continue;
    const n = sanitizeOrderQty(q[it.id]);
    if (n > 0) parts.push(it.label + ' x' + n);
  }
  if (parts.length) return parts.join(', ');
  for (let j = 0; j < ORDER_ITEMS.length; j++) {
    const it2 = ORDER_ITEMS[j];
    if (ORDER_SIZE_IDS.indexOf(it2.id) !== -1) continue;
    const n2 = sanitizeOrderQty(q[it2.id]);
    if (n2 > 0) parts.push(it2.label + ' x' + n2);
  }
  return parts.join(', ');
}

/** E열(꽃가방): "추가함(N개, 3,000원)" / "추가 안 함" */
function buildFlowerBagText(bagQty) {
  const n = sanitizeOrderQty(bagQty);
  if (n <= 0) return '추가 안 함';
  return '추가함(' + n + '개, ' + formatWon(n * 3000) + ')';
}

/** 수량으로 주문 항목·총 수량·합계·예상 원가·마진을 계산한다 (시트와 같은 기준) */
function computeOrderTotals(qty) {
  const q = emptyOrderQty();
  for (let i = 0; i < ORDER_ITEMS.length; i++) {
    const it = ORDER_ITEMS[i];
    q[it.id] = sanitizeOrderQty(qty && qty[it.id]);
  }
  let amount = 0, cost = 0, totalQty = 0;
  for (let j = 0; j < ORDER_ITEMS.length; j++) {
    const d = ORDER_ITEMS[j];
    amount += d.price * q[d.id];
    cost += d.cost * q[d.id];
    totalQty += q[d.id];
  }
  return {
    qty: q,
    totalQty: totalQty,
    amount: amount,
    cost: cost,
    margin: amount - cost,
    itemsText: buildOrderItemsText(q),
    sizeText: buildOrderSizeText(q),
    flowerBagText: buildFlowerBagText(q.bag),
  };
}

/** "15:00" / "9:30" / "오후 3:00" → "HH:MM" (input type=time 값). 못 읽으면 '' */
function normalizeTimeForInput(text) {
  const raw = String(text == null ? '' : text).trim();
  if (!raw) return '';
  const m = /^(\d{1,2}):(\d{2})(?::\d{2})?$/.exec(raw);
  if (m) {
    const hh = +m[1], mm = +m[2];
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return '';
    return pad2(hh) + ':' + pad2(mm);
  }
  const ampm = /^(오전|오후)\s*(\d{1,2}):(\d{2})$/.exec(raw);
  if (ampm) {
    let hh = +ampm[2];
    if (ampm[1] === '오후' && hh < 12) hh += 12;
    if (ampm[1] === '오전' && hh === 12) hh = 0;
    return pad2(hh) + ':' + pad2(+ampm[3]);
  }
  return '';
}

/** "2026-12-24" / "2026.12.24" → "YYYY-MM-DD" (input type=date 값). 못 읽으면 '' */
function normalizeDateForInput(text) {
  const raw = String(text == null ? '' : text).trim();
  if (!raw) return '';
  const m = /^(\d{4})[-./](\d{1,2})[-./](\d{1,2})$/.exec(raw);
  if (!m) return '';
  const y = +m[1], mo = +m[2], d = +m[3];
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return '';
  return y + '-' + pad2(mo) + '-' + pad2(d);
}

/** 저장 전 검증: 문제가 없으면 '' */
function validateOrderEdit(edit) {
  const e = edit || {};
  const t = computeOrderTotals(e.items);
  if (t.totalQty < 1) return '수량을 하나 이상 남겨 주세요.';
  if (ORDER_STATUS_VALUES.indexOf(normalizeOrderStatus(e.status)) === -1) return '상태 값이 올바르지 않아요.';
  if (e.pickupDate != null && String(e.pickupDate).trim() !== '' && normalizeDateForInput(e.pickupDate) === '') {
    return '픽업 날짜 형식이 올바르지 않아요.';
  }
  if (e.pickupTime != null && String(e.pickupTime).trim() !== '' && normalizeTimeForInput(e.pickupTime) === '') {
    return '픽업 시간 형식이 올바르지 않아요.';
  }
  if (e.recipient !== undefined && e.recipient !== null && String(e.recipient).trim() === '') {
    return '받는분을 입력해 주세요.';
  }
  return '';
}

/** Apps Script updateOrder 요청 본문 */
function buildOrderEditPayload(code, orderId, edit) {
  const e = edit || {};
  const t = computeOrderTotals(e.items);
  const p = {
    action: 'updateOrder',
    code: String(code == null ? '' : code),
    orderId: String(orderId == null ? '' : orderId).trim(),
    status: normalizeOrderStatus(e.status),
    pickupDate: normalizeDateForInput(e.pickupDate),
    pickupTime: normalizeTimeForInput(e.pickupTime),
    items: t.qty,
  };
  if (e.recipient !== undefined && e.recipient !== null) p.recipient = String(e.recipient).trim();
  if (e.cardMessage !== undefined && e.cardMessage !== null) p.cardMsg = String(e.cardMessage);
  if (e.requestNote !== undefined && e.requestNote !== null) p.request = String(e.requestNote);
  return p;
}

/** Apps Script deleteOrder 요청 본문 */
function buildOrderDeletePayload(code, orderId) {
  return {
    action: 'deleteOrder',
    code: String(code == null ? '' : code),
    orderId: String(orderId == null ? '' : orderId).trim(),
  };
}

/** 연동 여부 분기: 'api'(바로 저장) | 'relogin'(코드 재로그인 필요) | 'request'(피클 전달 문구)
 *  자동 로그인 상태에서는 코드 원문 대신 codeHash가 있으므로 둘 중 하나만 있어도 인증할 수 있다. */
function orderApiMode(apiUrl, code, codeHash) {
  if (!String(apiUrl == null ? '' : apiUrl).trim()) return 'request';
  if (!code && !codeHash) return 'relogin';
  return 'api';
}

/** 연동 전(미연결) 상태에서 피클에게 붙여 넣을 수정 요청 문구 */
function buildOrderEditRequestMessage(row, edit) {
  const r = row || {};
  const e = edit || {};
  const before = computeOrderTotals(quantitiesFromRow(r));
  const t = computeOrderTotals(e.items);
  const orderNo = String(r.orderNo || '').trim() || '(주문번호 없음)';
  const lines = ['[후추네 꽃다발] 주문 수정 요청', orderNo + ' 수정:'];
  const arrow = function (a, b) {
    const x = String(a == null ? '' : a).trim();
    const y = String(b == null ? '' : b).trim();
    if (x === y) return y || '—';
    return (x || '—') + ' → ' + (y || '—');
  };
  if (e.status !== undefined) lines.push('- 상태: ' + arrow(r.status, normalizeOrderStatus(e.status)));
  if (e.pickupDate !== undefined || e.pickupTime !== undefined) {
    const oldPickup = [normalizeDateForInput(r.pickupDate) || r.pickupDate, normalizeTimeForInput(r.pickupTime) || r.pickupTime]
      .filter(Boolean).join(' ');
    const newPickup = [
      e.pickupDate !== undefined ? normalizeDateForInput(e.pickupDate) : normalizeDateForInput(r.pickupDate),
      e.pickupTime !== undefined ? normalizeTimeForInput(e.pickupTime) : normalizeTimeForInput(r.pickupTime),
    ].filter(Boolean).join(' ');
    lines.push('- 픽업: ' + arrow(oldPickup, newPickup));
  }
  if (e.recipient !== undefined && e.recipient !== null) lines.push('- 받는분: ' + arrow(r.recipient, e.recipient));
  if (e.cardMessage !== undefined && e.cardMessage !== null) {
    const oldCard = r.masked ? '' : String(r.cardMessage || '');
    if (String(e.cardMessage) !== oldCard) lines.push('- 카드 문구: ' + (String(e.cardMessage).trim() || '(비움)'));
  }
  if (e.requestNote !== undefined && e.requestNote !== null) {
    const oldReq = r.masked ? '' : String(r.requestNote || '');
    if (String(e.requestNote) !== oldReq) lines.push('- 요청 사항: ' + (String(e.requestNote).trim() || '(비움)'));
  }
  lines.push('- 주문 항목: ' + arrow(before.itemsText || r.items || '', t.itemsText));
  lines.push('- 총 수량: ' + arrow(before.totalQty + '개', t.totalQty + '개'));
  lines.push('- 합계 금액: ' + arrow(formatWon(Number(r.amount) || 0), formatWon(t.amount)));
  return lines.join('\n');
}

/** 연동 전(미연결) 상태에서 피클에게 붙여 넣을 삭제 요청 문구 */
function buildOrderDeleteRequestMessage(row) {
  const r = row || {};
  const orderNo = String(r.orderNo || '').trim() || '(주문번호 없음)';
  const lines = ['[후추네 꽃다발] 주문 삭제 요청', orderNo + ' 주문 삭제'];
  if (r.recipient) lines.push('- 받는분: ' + r.recipient);
  if (r.items) lines.push('- 주문 항목: ' + r.items);
  const pickup = [normalizeDateForInput(r.pickupDate) || r.pickupDate, normalizeTimeForInput(r.pickupTime) || r.pickupTime]
    .filter(Boolean).join(' ');
  if (pickup) lines.push('- 픽업: ' + pickup);
  lines.push('- 합계: ' + formatWon(Number(r.amount) || 0));
  return lines.join('\n');
}

/** 수정 결과를 스냅샷 행 객체에 반영한 새 객체 */
function applyOrderEditToRow(row, edit) {
  const r = row || {};
  const e = edit || {};
  const t = computeOrderTotals(e.items);
  const out = Object.assign({}, r);
  out.status = normalizeOrderStatus(e.status);
  out.pickupDate = normalizeDateForInput(e.pickupDate);
  out.pickupTime = normalizeTimeForInput(e.pickupTime);
  out.size = t.sizeText;
  out.flowerBag = t.flowerBagText;
  out.items = t.itemsText;
  out.amount = t.amount;
  out.cost = t.cost;
  out.margin = t.margin;
  if (e.recipient !== undefined && e.recipient !== null) out.recipient = String(e.recipient).trim();
  if (e.cardMessage !== undefined && e.cardMessage !== null) out.cardMessage = String(e.cardMessage);
  if (e.requestNote !== undefined && e.requestNote !== null) out.requestNote = String(e.requestNote);
  return out;
}

/** Apps Script 응답이 있으면 그 값을 우선해 행에 반영 */
function applyOrderEditResponseToRow(row, edit, data) {
  const base = applyOrderEditToRow(row, edit);
  if (!data || typeof data !== 'object') return base;
  if (data.status != null && data.status !== '') base.status = String(data.status);
  if (data.pickupDate != null) base.pickupDate = normalizeDateForInput(data.pickupDate) || String(data.pickupDate);
  if (data.pickupTime != null) base.pickupTime = normalizeTimeForInput(data.pickupTime) || String(data.pickupTime);
  if (data.recipient != null) base.recipient = String(data.recipient);
  if (data.items != null) base.items = String(data.items);
  if (data.size != null) base.size = String(data.size);
  if (data.flowerBag != null) base.flowerBag = String(data.flowerBag);
  if (data.amount != null && isFinite(Number(data.amount))) base.amount = Number(data.amount);
  if (data.cost != null && isFinite(Number(data.cost))) base.cost = Number(data.cost);
  if (data.margin != null && isFinite(Number(data.margin))) base.margin = Number(data.margin);
  if (data.cardMessage != null) base.cardMessage = String(data.cardMessage);
  if (data.requestNote != null) base.requestNote = String(data.requestNote);
  return base;
}

/* ----- 상품 목록(상품목록) 해석 ----- */

function defaultProducts() {
  return DEFAULT_PRODUCTS.map(function (p) {
    return { id: p.id, name: p.name, price: p.price, desc: p.desc, sortOrder: p.sortOrder, active: true };
  });
}

function isBaseProduct(id) {
  return BASE_PRODUCT_IDS.indexOf(String(id == null ? '' : id)) !== -1;
}

/** 상품 목록 문서({products:[...]}) → [{id,name,price,desc,sortOrder,active}] 정렬·정제. 없으면 null */
function normalizeProducts(doc) {
  const list = (doc && typeof doc === 'object' && Array.isArray(doc.products)) ? doc.products : null;
  if (!list) return null;
  const out = [];
  const seen = {};
  for (let i = 0; i < list.length; i++) {
    const p = list[i];
    if (!p || typeof p !== 'object') continue;
    const id = String(p.id == null ? '' : p.id).trim().toLowerCase();
    const name = String(p.name == null ? '' : p.name).trim();
    const price = Number(p.price);
    if (!/^[a-z0-9][a-z0-9_-]{0,23}$/.test(id) || seen[id] || !name || !isFinite(price) || price <= 0) continue;
    seen[id] = true;
    const rawSort = Number(p.sortOrder != null ? p.sortOrder : p.sort_order);
    const active = !(p.active === false || p.active === 'N' || p.active === 'n' || p.active === 0 || p.active === 'false');
    out.push({
      id: id,
      name: name,
      price: Math.round(price),
      desc: String(p.desc == null ? '' : p.desc).trim(),
      sortOrder: (isFinite(rawSort) && rawSort > 0) ? rawSort : 0,
      active: active,
    });
  }
  if (!out.length) return null;
  out.sort(function (a, b) {
    const sa = a.sortOrder || 9999, sb = b.sortOrder || 9999;
    if (sa !== sb) return sa - sb;
    return a.id < b.id ? -1 : (a.id > b.id ? 1 : 0);
  });
  return out;
}

/** 상품 입력 검증(이름·가격·설명). 통과하면 '' */
function validateProductInput(input) {
  const name = String(input && input.name != null ? input.name : '').trim().replace(/\s+/g, ' ');
  if (!name) return '상품 이름을 입력해 주세요.';
  if (name.length > 40) return '상품 이름은 40자 이하로 적어 주세요.';
  const priceStr = String(input && input.price != null ? input.price : '').trim().replace(/[,₩\s원]/g, '');
  if (!/^\d+$/.test(priceStr)) return '가격은 1원 이상의 정수로 적어 주세요.';
  const price = parseInt(priceStr, 10);
  if (price <= 0 || price > 100000000) return '가격은 1원 이상의 정수로 적어 주세요.';
  const desc = String(input && input.desc != null ? input.desc : '').trim();
  if (desc.length > 200) return '설명은 200자 이하로 적어 주세요.';
  return '';
}

/** saveProduct 요청 본문. auth = { code, codeHash } 중 있는 것을 쓴다. */
function buildProductSavePayload(auth, input) {
  const payload = {
    action: 'saveProduct',
    name: String(input && input.name != null ? input.name : '').trim(),
    price: String(input && input.price != null ? input.price : '').trim().replace(/[,₩\s원]/g, ''),
    desc: String(input && input.desc != null ? input.desc : '').trim(),
    active: (input && input.active === false) ? 'N' : 'Y',
  };
  if (input && input.id) payload.id = String(input.id);
  if (auth && auth.code) payload.code = auth.code;
  else if (auth && auth.codeHash) payload.codeHash = auth.codeHash;
  return payload;
}

function buildProductDeletePayload(auth, id) {
  const payload = { action: 'deleteProduct', id: String(id == null ? '' : id) };
  if (auth && auth.code) payload.code = auth.code;
  else if (auth && auth.codeHash) payload.codeHash = auth.codeHash;
  return payload;
}

function emptyPhotoLists(sizes) {
  const src = Array.isArray(sizes) && sizes.length ? sizes : PHOTO_SIZES;
  const out = {};
  for (let i = 0; i < src.length; i++) {
    const id = (src[i] && typeof src[i] === 'object') ? src[i].id : src[i];
    if (id) out[id] = [];
  }
  return out;
}

/** photos.json을 읽어 {mini:[url...], ...} 로 정리한다. 빠졌거나 이상한 값은 빈 배열로 본다.
 *  sizes 를 주면 그 사이즈 id들을(관리자: 상품목록) 기준으로 하고, doc.sizes에 있는 다른 키도 받는다. */
function normalizePhotoLists(doc, sizes) {
  const out = emptyPhotoLists(sizes);
  const src = doc && typeof doc === 'object' && doc.sizes && typeof doc.sizes === 'object' ? doc.sizes : {};
  const keys = Object.keys(src);
  for (let k = 0; k < keys.length; k++) {
    if (!Object.prototype.hasOwnProperty.call(out, keys[k]) && Array.isArray(src[keys[k]])) out[keys[k]] = [];
  }
  const ids = Object.keys(out);
  for (let i = 0; i < ids.length; i++) {
    const id = ids[i];
    const arr = Array.isArray(src[id]) ? src[id] : [];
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

/* ----- 사진 API(Apps Script) 요청 도우미 ----- */

/** PHOTO_API_URL 뒤에 캐시 방지용 ts를 붙인다. 주소가 비어 있으면 '' */
function photoApiUrlWithTs(url, ts) {
  const base = String(url == null ? '' : url).trim();
  if (!base) return '';
  return base + (base.indexOf('?') === -1 ? '?' : '&') + 'ts=' + (ts == null ? Date.now() : ts);
}

function buildPhotoPingPayload(code) {
  return { action: 'ping', code: String(code == null ? '' : code) };
}

function buildPhotoUploadPayload(code, size, filename, base64, mimeType) {
  return {
    action: 'upload',
    code: String(code == null ? '' : code),
    size: String(size == null ? '' : size),
    filename: String(filename == null ? '' : filename),
    mimeType: mimeType || 'image/jpeg',
    base64: String(base64 == null ? '' : base64),
  };
}

function buildPhotoDeletePayload(code, id, url) {
  const p = { action: 'delete', code: String(code == null ? '' : code) };
  if (id) p.id = String(id);
  if (url) p.url = String(url);
  return p;
}

/** 사진 항목 배열을 url → 항목 map으로 */
function indexPhotoItems(items) {
  const map = {};
  const list = Array.isArray(items) ? items : [];
  for (let i = 0; i < list.length; i++) {
    const it = list[i];
    if (it && typeof it.url === 'string' && it.url) map[it.url] = it;
  }
  return map;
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
  formatPurchaseDateKo: formatPurchaseDateKo,
  formatWon: formatWon,
  escapeHtml: escapeHtml,
  compactText: compactText,
  parseCarPlate: parseCarPlate,
  plateForCopy: plateForCopy,
  composeRequestNote: composeRequestNote,
  carChipHtml: carChipHtml,
  CAR_CHIP_COPY_TOAST: CAR_CHIP_COPY_TOAST,
  computeKpis: computeKpis,
  filterAndSortOrders: filterAndSortOrders,
  buildStatusList: buildStatusList,
  SIZE_KEYS: SIZE_KEYS,
  addDaysKst: addDaysKst,
  diffDaysKst: diffDaysKst,
  rowOrderDate: rowOrderDate,
  niceStep: niceStep,
  chartScale: chartScale,
  pickXLabelIndexes: pickXLabelIndexes,
  shortMonthDay: shortMonthDay,
  formatMonthDayKorean: formatMonthDayKorean,
  buildDailySeries: buildDailySeries,
  computeSummary: computeSummary,
  deltaInfo: deltaInfo,
  parseSizeQuantities: parseSizeQuantities,
  buildSizeBreakdown: buildSizeBreakdown,
  buildPickupSchedule: buildPickupSchedule,
  freshnessInfo: freshnessInfo,
  applyOrdersApiSnapshot: applyOrdersApiSnapshot,
  statusClassOf: statusClassOf,
  bytesToHex: bytesToHex,
  hexToBytes: hexToBytes,
  PHOTO_SIZES: PHOTO_SIZES,
  PHOTO_MAX_DIM: PHOTO_MAX_DIM,
  PHOTO_QUALITY: PHOTO_QUALITY,
  PHOTO_API_URL: PHOTO_API_URL,
  DEFAULT_PRODUCTS: DEFAULT_PRODUCTS,
  BASE_PRODUCT_IDS: BASE_PRODUCT_IDS,
  defaultProducts: defaultProducts,
  isBaseProduct: isBaseProduct,
  normalizeProducts: normalizeProducts,
  validateProductInput: validateProductInput,
  buildProductSavePayload: buildProductSavePayload,
  buildProductDeletePayload: buildProductDeletePayload,
  photoApiUrlWithTs: photoApiUrlWithTs,
  buildPhotoPingPayload: buildPhotoPingPayload,
  buildPhotoUploadPayload: buildPhotoUploadPayload,
  buildPhotoDeletePayload: buildPhotoDeletePayload,
  indexPhotoItems: indexPhotoItems,
  emptyPhotoLists: emptyPhotoLists,
  normalizePhotoLists: normalizePhotoLists,
  photoFileName: photoFileName,
  formatBytes: formatBytes,
  buildPhotoUploadMessage: buildPhotoUploadMessage,
  buildPhotoRemoveMessage: buildPhotoRemoveMessage,
  ORDER_ITEMS: ORDER_ITEMS,
  ORDER_SIZE_IDS: ORDER_SIZE_IDS,
  ORDER_STATUS_VALUES: ORDER_STATUS_VALUES,
  ORDER_QTY_MAX: ORDER_QTY_MAX,
  emptyOrderQty: emptyOrderQty,
  sanitizeOrderQty: sanitizeOrderQty,
  normalizeOrderStatus: normalizeOrderStatus,
  buildStatusEditOptions: buildStatusEditOptions,
  parseOrderQuantities: parseOrderQuantities,
  parseBagQuantity: parseBagQuantity,
  quantitiesFromRow: quantitiesFromRow,
  buildOrderItemsText: buildOrderItemsText,
  buildOrderSizeText: buildOrderSizeText,
  buildFlowerBagText: buildFlowerBagText,
  computeOrderTotals: computeOrderTotals,
  normalizeTimeForInput: normalizeTimeForInput,
  normalizeDateForInput: normalizeDateForInput,
  validateOrderEdit: validateOrderEdit,
  buildOrderEditPayload: buildOrderEditPayload,
  buildOrderDeletePayload: buildOrderDeletePayload,
  orderApiMode: orderApiMode,
  buildOrderEditRequestMessage: buildOrderEditRequestMessage,
  buildOrderDeleteRequestMessage: buildOrderDeleteRequestMessage,
  applyOrderEditToRow: applyOrderEditToRow,
  applyOrderEditResponseToRow: applyOrderEditResponseToRow,
  normalizePurchaseDate: normalizePurchaseDate,
  normalizePurchases: normalizePurchases,
  sortPurchases: sortPurchases,
  computeProfit: computeProfit,
  SUMMARY_PERIOD_CHIPS: SUMMARY_PERIOD_CHIPS,
  isYmdDate: isYmdDate,
  normalizeYmd: normalizeYmd,
  formatPeriodRange: formatPeriodRange,
  resolveSummaryPeriod: resolveSummaryPeriod,
  previousPeriodRange: previousPeriodRange,
  filterRowsForPeriod: filterRowsForPeriod,
  filterPurchasesForPeriod: filterPurchasesForPeriod,
  summarizeRange: summarizeRange,
  periodStatusText: periodStatusText,
  computePeriodSummary: computePeriodSummary,
  validatePurchaseInput: validatePurchaseInput,
  buildPurchaseAddPayload: buildPurchaseAddPayload,
  buildPurchaseUpdatePayload: buildPurchaseUpdatePayload,
  buildPurchaseDeletePayload: buildPurchaseDeletePayload,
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
      code: null,        // 로그인 때 입력한 관리자 코드(정규화). 메모리에만 두고 localStorage에 저장하지 않는다.
      snapshot: null,
      expandedKey: null,
      apiUrl: null,      // 주문 API 주소 덮어쓰기(테스트용). 비어 있으면 PHOTO_API_URL 사용
      tab: 'summary',
      visibleRows: [],
      hiddenCount: 0,
      todayKst: '',
      chartLayout: null,
      tipIndex: null,
      ui: { query: '', status: '전체', showTests: false, range: '14', period: 'all', periodFrom: '', periodTo: '', periodCustomOpen: false },
    };

    function AppError(code, message) { this.code = code; this.message = message; }

    /* ---------- 화면 전환 ---------- */
    /* iOS 26 fixed 바 문제로 스크롤은 window가 아니라 앱 셸 안의 .main이 담당한다 */
    function scrollMainTop() {
      const main = document.querySelector('.main');
      if (main) { try { main.scrollTop = 0; } catch (e) { /* ignore */ } }
    }

    function showView(name) {
      $('view-login').hidden = name !== 'login';
      $('view-dashboard').hidden = name !== 'dashboard';
      if (name === 'login') {
        const input = $('code-input');
        if (input) { try { input.focus({ preventScroll: true }); } catch (e) { input.focus(); } }
      }
      scrollMainTop();
      try { window.scrollTo(0, 0); } catch (e) { /* ignore */ }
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
        app.code = canonical;   // 사진 바로 올리기·삭제 인증에만 쓰고 메모리에만 둔다
        app.snapshot = snapshot;
        app.expandedKey = null;
        input.value = '';
        showView('dashboard');
        const initialTab = tabFromHash(location.hash);
        showTab(initialTab);
        normalizeHash(initialTab);
        renderDashboard();
        refreshOrdersFromApi();
        refreshPurchasesFromApi();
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
          const initialTab = tabFromHash(location.hash);
          showTab(initialTab);
          normalizeHash(initialTab);
          renderDashboard();
          refreshOrdersFromApi();
          refreshPurchasesFromApi();
          return;
        } catch (err) {
          try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
        }
      }
      showView('login');
    }

    function handleLeave() {
      closeOrderEdit();
      try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
      app.codeHash = null;
      app.code = null;
      app.snapshot = null;
      app.expandedKey = null;
      app.ui = { query: '', status: '전체', showTests: false, range: '14' };
      const s = $('search-input'); if (s) s.value = '';
      const t = $('show-tests'); if (t) t.checked = false;
      resetPhotos();
      closePurchasePage();
      hideChartTip();
      showTab('summary');
      try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { /* ignore */ }
      showLoginError('');
      showView('login');
    }

    /* ----- 상단 새로고침: 스냅샷 + 상품·사진 데이터를 즉시 다시 읽는다. auto면 조용히(토스트 없이) ----- */
    async function handleRefresh(opts) {
      if (!app.codeHash) return;
      const auto = !!(opts && opts.auto);
      if (!auto) closeOrderEdit();
      const btn = $('refresh-btn');
      const errEl = $('error-banner');
      if (errEl) errEl.hidden = true;
      if (btn) { btn.classList.add('is-spinning'); btn.disabled = true; }
      try {
        /* 스냅샷·실시간 주문·사진을 병렬로 받아 온다.
           스냅샷만 먼저 그리면 순간적으로 예전 시각('N분 전 기준')이 보이므로,
           실시간 주문 응답까지 합친 뒤 한 번에 그린다. */
        const photosP = Promise.resolve().then(function () { return loadPhotos(); })
          .catch(function () { /* 사진·상품을 못 불러와도 주문 스냅샷은 반영 */ });
        const ordersP = fetchOrdersFromApi();
        const snapshot = await openWithHash(app.codeHash);
        app.snapshot = snapshot;
        /* 성공하면 최신 실제 주문건 + '지금' 뱃지로 즉시 반영, 실패하면 스냅샷의 실제 시각 유지 */
        applyOrdersApiSnapshot(app.snapshot, await ordersP);
        renderDashboard();
        await photosP;
        await refreshPurchasesFromApi();
        if (!auto) showToast('새로고침했어요');
        return true;
      } catch (err) {
        if (err && err.code === 'invalid_code') {
          try { localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
          app.codeHash = null;
          app.snapshot = null;
          showView('login');
          showLoginError('코드가 맞지 않아요');
        } else if (!auto) {
          errEl.textContent = (err && err.message) || '데이터를 불러오지 못했어요.';
          errEl.hidden = false;
          showToast('새로고침하지 못했어요');
        }
        return false;
      } finally {
        if (btn) { btn.classList.remove('is-spinning'); btn.disabled = false; }
      }
    }

    /* 앱을 다시 열거나 화면이 돌아왔을 때(visibilitychange) 30초에 한 번만 조용히 새로고침 */
    let lastAutoRefreshAt = 0;
    function maybeAutoRefresh() {
      if (typeof document.visibilityState === 'string' && document.visibilityState !== 'visible') return;
      if (!app.codeHash || !app.snapshot) return;
      const dash = $('view-dashboard');
      if (!dash || dash.hidden) return;
      if (orderEdit.open || productSheet.open) return;
      const now = Date.now();
      if (now - lastAutoRefreshAt < 30000) return;
      lastAutoRefreshAt = now;
      handleRefresh({ auto: true });
    }
    document.addEventListener('visibilitychange', maybeAutoRefresh);
    window.addEventListener('focus', maybeAutoRefresh);
    window.addEventListener('pageshow', function (ev) { if (ev && ev.persisted) maybeAutoRefresh(); });

    /* ----- 커스텀 당겨서 새로고침 (요약·주문 탭) -----
       앱 셸(html·body 스크롤 잠금, .main만 스크롤) 구조는 그대로 두고,
       .main이 맨 위(scrollTop 0)일 때 아래로 당긴 세로 제스처에만 반응한다. */
    const PTR_THRESHOLD = 64;    /* 이만큼(px) 당기면 손을 뗄 때 새로고침 */
    const PTR_MAX = 96;          /* 인디케이터 최대 높이 */
    const PTR_RESIST = 0.55;     /* 손가락 이동 거리 대비 늘어나는 높이 비율 */
    const PTR_LOADING_H = 56;    /* 새로고침 중 유지하는 높이 */
    const PTR_IDLE_LABEL = '당겨서 새로고침';
    const PTR_READY_LABEL = '놓아서 새로고침';
    const PTR_LOADING_LABEL = '새로고침 중…';
    const ptrState = { tracking: false, pulling: false, startX: 0, startY: 0, h: 0, busy: false };
    let ptrAnimTimer = null;

    function ptrMain() { return document.querySelector('.main'); }

    function ptrAnimateCollapse(box) {
      box.classList.add('is-animating');
      box.style.height = '0px';
      box.style.setProperty('--ptr-deg', '0deg');
      box.classList.remove('is-ready', 'is-loading');
      clearTimeout(ptrAnimTimer);
      ptrAnimTimer = setTimeout(function () { box.classList.remove('is-animating'); }, 320);
    }

    function ptrReset(animate) {
      const box = $('ptr-indicator');
      const label = $('ptr-label');
      ptrState.tracking = false; ptrState.pulling = false; ptrState.h = 0;
      if (label) label.textContent = PTR_IDLE_LABEL;
      if (!box) return;
      if (animate) { ptrAnimateCollapse(box); return; }
      box.classList.remove('is-animating', 'is-ready', 'is-loading');
      box.style.height = '0px';
      box.style.setProperty('--ptr-deg', '0deg');
    }

    /* 모달·시트·구매내역 페이지가 열려 있거나 이미 새로고침 중이면 반응하지 않는다 */
    function ptrBlocked() {
      const dash = $('view-dashboard');
      if (!dash || dash.hidden) return true;
      if (!app.codeHash) return true;
      if (ptrState.busy) return true;
      if (orderEdit.open || productSheet.open) return true;
      if (document.body.classList.contains('pp-open')) return true;
      if (document.querySelector('.sheet-backdrop:not([hidden]), .bottom-sheet:not([hidden]), .pp-overlay:not([hidden])')) return true;
      const btn = $('refresh-btn');
      if (btn && btn.disabled) return true;
      return false;
    }

    function ptrStart(ev) {
      if (ptrBlocked()) return;
      if (!ev.touches || ev.touches.length !== 1) return;
      const main = ptrMain();
      if (!main || main.scrollTop > 0) return;
      ptrState.tracking = true;
      ptrState.pulling = false;
      ptrState.startX = ev.touches[0].clientX;
      ptrState.startY = ev.touches[0].clientY;
    }

    function ptrMove(ev) {
      if (!ptrState.tracking || !ev.touches || ev.touches.length !== 1) return;
      const main = ptrMain();
      if (!main || main.scrollTop > 0) { if (ptrState.pulling) ptrReset(true); else ptrState.tracking = false; return; }
      const dx = ev.touches[0].clientX - ptrState.startX;
      const dy = ev.touches[0].clientY - ptrState.startY;
      if (!ptrState.pulling) {
        if (dy <= 0) { ptrState.tracking = false; return; }                 /* 위로 스크롤 → 기본 스크롤에 맡김 */
        if (Math.abs(dx) > Math.abs(dy) && Math.abs(dx) > 6) { ptrState.tracking = false; return; } /* 가로 스와이프 */
        if (dy < 6) return;                                                 /* 탭 흔들림 무시 */
        ptrState.pulling = true;
        const box = $('ptr-indicator');
        if (box) { box.classList.remove('is-animating'); clearTimeout(ptrAnimTimer); }
      }
      if (ev.cancelable) ev.preventDefault();
      const h = Math.min(PTR_MAX, dy * PTR_RESIST);
      ptrState.h = h;
      const box = $('ptr-indicator');
      const ready = h >= PTR_THRESHOLD;
      if (box) {
        box.style.height = Math.round(h) + 'px';
        box.style.setProperty('--ptr-deg', Math.round(Math.min(1, h / PTR_THRESHOLD) * 180) + 'deg');
        box.classList.toggle('is-ready', ready);
      }
      const label = $('ptr-label');
      if (label) label.textContent = ready ? PTR_READY_LABEL : PTR_IDLE_LABEL;
    }

    function ptrCancel() {
      if (!ptrState.tracking) return;
      ptrState.tracking = false;
      if (ptrState.pulling) ptrReset(true);
    }

    async function ptrEnd() {
      if (!ptrState.tracking) return;
      ptrState.tracking = false;
      if (!ptrState.pulling) return;
      ptrState.pulling = false;
      if (ptrState.h < PTR_THRESHOLD) { ptrReset(true); return; }
      const box = $('ptr-indicator');
      const label = $('ptr-label');
      ptrState.busy = true;
      if (box) {
        box.classList.add('is-animating', 'is-loading');
        box.classList.remove('is-ready');
        box.style.height = PTR_LOADING_H + 'px';
        box.style.setProperty('--ptr-deg', '0deg');
      }
      if (label) label.textContent = PTR_LOADING_LABEL;
      try { await handleRefresh(); } catch (e) { /* 실패 토스트·배너는 handleRefresh가 띄운다 */ }
      ptrState.busy = false;
      ptrReset(true);
    }

    function bindPullToRefresh() {
      const main = ptrMain();
      if (!main) return;
      main.addEventListener('touchstart', ptrStart, { passive: true });
      main.addEventListener('touchmove', ptrMove, { passive: false });
      main.addEventListener('touchend', ptrEnd, { passive: true });
      main.addEventListener('touchcancel', ptrCancel, { passive: true });
    }

    /* ---------- 대시보드 그리기 ---------- */
    function rowKey(r, index) {
      return (r.orderNo || '') + '|' + (r.orderedAt || '') + '|' + index;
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

      const todayLine = $('today-line');
      if (todayLine) {
        todayLine.textContent = formatKoreanDay(todayKst) + ' · '
          + (fresh.detail ? fresh.detail.replace(/^\d{4}-/, '') : '갱신 시각 모름') + ' · 읽기 전용';
      }
      const ordersLine = $('orders-line');
      if (ordersLine) ordersLine.textContent = '오늘 ' + formatKoreanDay(todayKst) + ' 기준 · 주문 수정·삭제 가능';

      /* 테스트 행 토글 적용 */
      const visible = rows.filter(function (r) { return app.ui.showTests || !r.isTest; });
      const hiddenCount = rows.length - visible.length;
      app.visibleRows = visible;
      app.hiddenCount = hiddenCount;
      app.todayKst = todayKst;

      /* 요약 탭 (KPI · 차트 · 사이즈 · 픽업) */
      renderSummary(visible, todayKst, hiddenCount);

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

    /* ---------- 요약 탭 ---------- */
    function kpiNumber(n) {
      return escapeHtml((Number(n) || 0).toLocaleString('ko-KR'));
    }

    function setKpi(id, valueHtml, delta, note) {
      const v = $(id);
      if (v) v.innerHTML = valueHtml;
      const d = $(id + '-delta');
      if (d) {
        d.className = 'delta' + (delta && delta.dir && delta.dir !== 'none' ? ' delta-' + delta.dir : '');
        d.textContent = (delta && delta.text) || '';
        d.hidden = !(delta && delta.text);
      }
      const n = $(id + '-note');
      if (n) n.textContent = note || '';
    }

    /* ---------- 요약 기간 선택 바 (기간별 검색) ---------- */
    function currentTodayKst() {
      return app.todayKst || kstDateString(new Date());
    }

    function summaryPeriodOf(todayKst) {
      return resolveSummaryPeriod(app.ui.period, { from: app.ui.periodFrom, to: app.ui.periodTo }, todayKst || currentTodayKst());
    }

    function setLabelText(id, text) {
      const el = $(id);
      if (el) el.textContent = text;
    }

    function setPeriodHint(text, kind) {
      const el = $('period-hint');
      if (!el) return;
      if (!text) { el.hidden = true; el.textContent = ''; return; }
      el.textContent = text;
      el.hidden = false;
      el.classList.toggle('is-info', kind === 'info');
    }

    function defaultCustomPeriod() {
      const period = summaryPeriodOf(currentTodayKst());
      const today = currentTodayKst();
      if (isYmdDate(app.ui.periodFrom) && isYmdDate(app.ui.periodTo)) return { from: app.ui.periodFrom, to: app.ui.periodTo };
      if (!period.all && period.valid) return { from: period.from, to: period.to };
      return { from: addDaysKst(today, -6), to: today };
    }

    function syncPeriodDateDisplays() {
      const fromEl = $('period-from');
      const toEl = $('period-to');
      const fmt = function (v) { return isYmdDate(v) ? String(v).replace(/-/g, '.') : ''; };
      const fv = fromEl ? fmt(fromEl.value) : '';
      const tv = toEl ? fmt(toEl.value) : '';
      const fd = $('period-from-display');
      const td = $('period-to-display');
      if (fd) { fd.textContent = fv || '날짜 선택'; fd.classList.toggle('is-empty', !fv); }
      if (td) { td.textContent = tv || '날짜 선택'; td.classList.toggle('is-empty', !tv); }
      if (app.ui.periodCustomOpen && fv && tv && fromEl.value > toEl.value) {
        setPeriodHint('시작일이 종료일보다 늦어요. 적용하면 자동으로 바꿔 계산해요.', '');
      } else if (app.ui.periodCustomOpen) {
        setPeriodHint('', '');
      }
    }

    function fillPeriodDateInputs(force) {
      const fromEl = $('period-from');
      const toEl = $('period-to');
      if (!fromEl || !toEl) return;
      const def = defaultCustomPeriod();
      if (force || !isYmdDate(fromEl.value)) fromEl.value = def.from;
      if (force || !isYmdDate(toEl.value)) toEl.value = def.to;
      syncPeriodDateDisplays();
    }

    function renderPeriodBar(period) {
      const open = period.id === 'custom' || !!app.ui.periodCustomOpen;
      document.querySelectorAll('.period-chip').forEach(function (btn) {
        const id = btn.getAttribute('data-period');
        const on = id === period.id;
        btn.classList.toggle('is-active', on);
        btn.setAttribute('aria-pressed', on ? 'true' : 'false');
        if (id === 'custom') {
          btn.classList.toggle('is-open', open && !on);
          btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
      });
      const box = $('period-custom');
      if (box) box.hidden = !open;
      const rangeEl = $('period-range');
      if (rangeEl) {
        if (period.all) {
          rangeEl.innerHTML = '<span class="period-range-name">전체</span><span class="period-range-dates">모든 주문·사입</span>';
        } else if (period.valid) {
          rangeEl.innerHTML = '<span class="period-range-name">' + escapeHtml(period.label) + '</span>'
            + '<span class="period-range-dates">' + escapeHtml(formatPeriodRange(period.from, period.to)) + '</span>';
        } else {
          rangeEl.innerHTML = '<span class="period-range-name">직접 선택</span><span class="period-range-dates">날짜를 고르고 적용을 눌러 주세요</span>';
        }
      }
      if (open) fillPeriodDateInputs(false);
    }

    function applyPeriodSelection() {
      if (!app.snapshot) return;
      renderSummary(app.visibleRows || [], app.todayKst || kstDateString(new Date()), app.hiddenCount || 0);
    }

    function renderSummary(visible, todayKst, hiddenCount) {
      const rows = visible || [];
      const hc = hiddenCount == null ? (app.hiddenCount || 0) : hiddenCount;
      const period = summaryPeriodOf(todayKst);
      renderPeriodBar(period);
      const ps = period.all ? null : computePeriodSummary(rows, snapshotPurchases(), period, todayKst);

      if (!ps) {
        /* ===== 전체(기본) — 기존 전체 요약 그대로 ===== */
        const s = computeSummary(rows, todayKst);
        setLabelText('kpi-today-rev-label', '오늘 매출');
        setLabelText('kpi-month-rev-label', '이번 달 매출');
        setLabelText('profit-month-label', '이번 달 순수익');
        setLabelText('profit-total-label', '누적 순수익');
        setLabelText('profit-purchases-label', '총 사입비');
        setLabelText('pickup-cap', '다가오는 날짜');

        setKpi('kpi-today-rev', kpiNumber(s.todayRevenue) + '<small>원</small>',
          deltaInfo(s.todayRevenue, s.yesterdayRevenue, { unit: 'percent' }),
          '어제 ' + formatWon(s.yesterdayRevenue));
        setKpi('kpi-month-rev', kpiNumber(s.monthRevenue) + '<small>원</small>',
          deltaInfo(s.monthRevenue, s.prevMonthRevenue, { unit: 'percent' }),
          '지난달 ' + formatWon(s.prevMonthRevenue));
        setKpi('kpi-orders', kpiNumber(s.totalOrders) + '<small>건</small>',
          deltaInfo(s.monthOrders, s.prevMonthOrders, { unit: 'count' }),
          '이번 달 ' + s.monthOrders + '건 · 오늘 ' + s.todayOrders + '건');
        setKpi('kpi-margin-rate', escapeHtml(s.marginRate.toFixed(1)) + '<small>%</small>',
          s.prevMonthRevenue > 0 ? deltaInfo(s.monthMarginRate, s.prevMonthMarginRate, { unit: 'pp' }) : null,
          '수익 ' + formatWon(s.margin));

        const meta = $('summary-meta');
        if (meta) {
          const parts = [];
          parts.push('접수 대기 <b>' + s.pending + '건</b>');
          parts.push('오늘 픽업 <b>' + s.todayPickup + '건</b>');
          if (hc > 0 && !app.ui.showTests) parts.push('테스트·검증 ' + hc + '건 제외');
          meta.innerHTML = parts.join('<span class="dot">·</span>');
        }

        const footnote = $('summary-footnote');
        if (footnote) {
          footnote.textContent = app.ui.showTests
            ? '테스트·검증 행을 포함한 ' + rows.length + '건 기준이에요.'
            : (hc > 0
              ? '테스트·검증 행 ' + hc + '건은 빼고 계산했어요. (주문 탭의 ‘테스트·검증 행 보기’를 켜면 함께 보입니다)'
              : '테스트·검증 표시가 있는 행은 없어요.');
        }

        renderProfit(rows, todayKst);
        renderPurchaseList();

        renderChartSection(rows, todayKst);
        renderSizeBars(rows);
        renderPickupList(rows, todayKst);
        return;
      }

      /* ===== 기간 선택 모드 — 모든 지표를 선택 기간으로 다시 계산 ===== */
      const prev = ps.prev;
      setLabelText('kpi-today-rev-label', '기간 매출');
      setLabelText('kpi-month-rev-label', '사입비');
      setLabelText('profit-month-label', '기간 순수익');
      setLabelText('profit-total-label', '기간 매출');
      setLabelText('profit-purchases-label', '기간 사입비');
      setLabelText('pickup-cap', '기간 내 픽업');

      setKpi('kpi-today-rev', kpiNumber(ps.revenue) + '<small>원</small>',
        prev ? deltaInfo(ps.revenue, prev.revenue, { unit: 'percent' }) : null,
        prev ? '이전 기간 ' + formatWon(prev.revenue) : '');
      setKpi('kpi-month-rev', kpiNumber(ps.purchaseTotal) + '<small>원</small>', null,
        '이 기간 ' + ps.purchaseCount + '건' + (prev ? ' · 이전 기간 ' + formatWon(prev.purchaseTotal) : ''));
      setKpi('kpi-orders', kpiNumber(ps.orderCount) + '<small>건</small>',
        prev ? deltaInfo(ps.orderCount, prev.orderCount, { unit: 'count' }) : null,
        prev ? '이전 기간 ' + prev.orderCount + '건' : '');
      setKpi('kpi-margin-rate', escapeHtml(ps.marginRate.toFixed(1)) + '<small>%</small>',
        (prev && prev.revenue > 0) ? deltaInfo(ps.marginRate, prev.marginRate, { unit: 'pp' }) : null,
        '수익 ' + formatWon(ps.margin));

      const meta = $('summary-meta');
      if (meta) {
        const parts = [];
        if (ps.rowCount === 0) parts.push('이 기간에 주문이 없어요');
        else parts.push(periodStatusText(ps.statusCounts));
        if (hc > 0 && !app.ui.showTests) parts.push('테스트·검증 ' + hc + '건 제외');
        meta.innerHTML = parts.join('<span class="dot">·</span>');
      }

      const footnote = $('summary-footnote');
      if (footnote) {
        const notices = [];
        if (app.ui.showTests) notices.push('테스트·검증 행을 포함한 ' + rows.length + '건 중 기간에 든 주문 기준이에요.');
        else if (hc > 0) notices.push('테스트·검증 행 ' + hc + '건은 빼고 계산했어요.');
        notices.push('기간 합계는 주문일시(한국시간) 날짜 기준이고, 사입비는 구매일이 같은 기간인 내역만 더했어요.');
        footnote.textContent = notices.join(' ');
      }

      renderProfit(rows, todayKst);
      renderPurchaseList();

      renderChartSection(rows, todayKst);
      renderSizeBars(filterRowsForPeriod(rows, period), '이 기간에 판매한 꽃다발이 없어요');
      renderPickupList(rows, todayKst);
    }

    function rangeLabelOf(series, range) {
      const from = series.startDate.slice(5).replace('-', '.');
      const to = series.endDate.slice(5).replace('-', '.');
      return (range === 'all' ? '전체 · ' : '최근 ' + range + '일 · ') + from + ' ~ ' + to;
    }

    function renderChartSection(rows, todayKst) {
      const seg = $('chart-seg');
      const period = summaryPeriodOf(todayKst);
      if (!period.all && period.valid) {
        /* 기간 필터 중에는 선택 기간을 그대로 일별 추이로 그린다 (7/14/30일 버튼은 숨김) */
        if (seg) seg.hidden = true;
        const series = buildDailySeries(rows, { from: period.from, to: period.to, todayKst: todayKst });
        const lbl = $('chart-range-label');
        if (lbl) lbl.textContent = period.label + ' · ' + formatPeriodRange(period.from, period.to);
        const rv = $('ct-revenue'); if (rv) rv.textContent = formatWon(series.totalRevenue);
        const mg = $('ct-margin'); if (mg) mg.textContent = formatWon(series.totalMargin);
        const ct = $('ct-count'); if (ct) ct.textContent = series.totalCount + '건';
        renderRevenueChart(series, 'period', {
          markLastToday: series.endDate === String(todayKst),
          ariaPrefix: '선택 기간 ' + formatPeriodRange(period.from, period.to),
        });
        return;
      }
      if (seg) seg.hidden = false;
      const range = app.ui.range || '14';
      const series = buildDailySeries(rows, { days: range === 'all' ? 'all' : Number(range), todayKst: todayKst });
      const lbl = $('chart-range-label');
      if (lbl) lbl.textContent = rangeLabelOf(series, range);
      const rv = $('ct-revenue'); if (rv) rv.textContent = formatWon(series.totalRevenue);
      const mg = $('ct-margin'); if (mg) mg.textContent = formatWon(series.totalMargin);
      const ct = $('ct-count'); if (ct) ct.textContent = series.totalCount + '건';
      document.querySelectorAll('.seg-btn').forEach(function (b) {
        const on = b.getAttribute('data-range') === range;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      renderRevenueChart(series, range);
    }

    function chartAriaLabel(series, range, opts) {
      const o = opts || {};
      let peak = null;
      series.days.forEach(function (d) { if (!peak || d.revenue > peak.revenue) peak = d; });
      const prefix = o.ariaPrefix || (range === 'all' ? '전체 기간' : '최근 ' + range + '일');
      let text = prefix + ' 일별 매출·수익 차트. '
        + '매출 합계 ' + formatWon(series.totalRevenue) + ', 수익 합계 ' + formatWon(series.totalMargin)
        + ', 주문 ' + series.totalCount + '건.';
      if (peak && peak.revenue > 0) text += ' 최고 매출일은 ' + formatMonthDayKorean(peak.date) + ' ' + formatWon(peak.revenue) + '.';
      return text;
    }

    /* 순수 SVG 차트 — 외부 라이브러리 없이 직접 그린다 */
    function renderRevenueChart(series, range, opts) {
      const wrap = $('revenue-chart');
      if (!wrap) return;
      const o = opts || {};
      const markLastToday = o.markLastToday !== false;
      app.tipIndex = null;
      const width = Math.max(280, Math.floor(wrap.clientWidth || 320));
      const narrow = width < 460;
      const height = narrow ? 160 : 214;
      const days = series.days;
      const n = days.length;
      const padL = 56, padR = 8, padT = 12, padB = 24;
      const plotW = Math.max(60, width - padL - padR);
      const plotH = height - padT - padB;
      let maxVal = 0;
      for (let i = 0; i < n; i++) maxVal = Math.max(maxVal, days[i].revenue, days[i].margin);
      const scale = chartScale(maxVal, 4);
      const yOf = function (v) { return padT + plotH - (Math.max(0, Number(v) || 0) / scale.max) * plotH; };
      const colW = plotW / Math.max(1, n);
      const barW = Math.max(n > 60 ? 1 : 2, Math.min(26, colW * 0.56));

      const parts = [];
      parts.push('<svg viewBox="0 0 ' + width + ' ' + height + '" width="' + width + '" height="' + height + '" role="group" aria-label="' + escapeHtml(chartAriaLabel(series, range, opts)) + '">');

      /* Y 눈금 + 가로선 */
      for (let t = 0; t < scale.ticks.length; t++) {
        const v = scale.ticks[t];
        const yy = yOf(v).toFixed(1);
        parts.push('<line x1="' + padL + '" x2="' + (width - padR) + '" y1="' + yy + '" y2="' + yy + '" stroke="' + (v === 0 ? '#E5E8EB' : '#F2F4F6') + '" stroke-width="1"/>');
        parts.push('<text x="' + (padL - 7) + '" y="' + (Number(yy) + 3.5).toFixed(1) + '" text-anchor="end" font-size="10.5" fill="#98A2AB">' + escapeHtml(formatWon(v)) + '</text>');
      }

      /* 매출 막대 (연한 블루 채움) */
      for (let i = 0; i < n; i++) {
        const d = days[i];
        if (d.revenue <= 0) continue;
        const h = Math.max(1.5, (d.revenue / scale.max) * plotH);
        const x = padL + colW * i + (colW - barW) / 2;
        parts.push('<rect class="bar-rev" data-idx="' + i + '" x="' + x.toFixed(1) + '" y="' + (padT + plotH - h).toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + h.toFixed(1) + '" rx="' + Math.min(4, barW / 2).toFixed(1) + '" fill="#BFD8FF"/>');
      }

      /* 수익 라인 (진한 블루) */
      if (n > 0) {
        if (n > 1) {
          const pts = days.map(function (d, i) {
            return (padL + colW * i + colW / 2).toFixed(1) + ',' + yOf(d.margin).toFixed(1);
          });
          parts.push('<polyline class="line-margin" points="' + pts.join(' ') + '"/>');
        }
        const dotR = n > 40 ? 1.6 : (n > 20 ? 2.2 : 3);
        for (let i = 0; i < n; i++) {
          const d = days[i];
          if (d.margin === 0 && d.revenue === 0 && n > 14) continue;
          const cx = padL + colW * i + colW / 2;
          parts.push('<circle class="dot-margin" data-idx="' + i + '" cx="' + cx.toFixed(1) + '" cy="' + yOf(d.margin).toFixed(1) + '" r="' + dotR + '"/>');
        }
      }

      /* X 라벨 — 좁은 화면에서는 솎아 낸다 */
      const labelIdx = pickXLabelIndexes(n, Math.max(2, Math.floor(plotW / 46)));
      for (let k = 0; k < labelIdx.length; k++) {
        const i = labelIdx[k];
        const cx = padL + colW * i + colW / 2;
        const isLast = i === n - 1;
        parts.push('<text x="' + cx.toFixed(1) + '" y="' + (height - 7) + '" text-anchor="middle" font-size="10.5" font-weight="' + (isLast ? '700' : '500') + '" fill="' + (isLast ? '#3182F6' : '#98A2AB') + '">' + (isLast && markLastToday ? '오늘' : escapeHtml(shortMonthDay(days[i].date))) + '</text>');
      }

      /* 픽 영역 — 투명 사각형(탭·클릭·키보드) */
      for (let i = 0; i < n; i++) {
        const d = days[i];
        const x = padL + colW * i;
        const label = formatMonthDayKorean(d.date) + ' 매출 ' + formatWon(d.revenue) + ', 수익 ' + formatWon(d.margin) + ', 주문 ' + d.count + '건';
        parts.push('<rect class="bar-hit" data-idx="' + i + '" x="' + x.toFixed(1) + '" y="' + padT + '" width="' + colW.toFixed(1) + '" height="' + plotH + '" fill="transparent" tabindex="0" role="button" aria-label="' + escapeHtml(label) + '"/>');
      }

      if (series.totalRevenue === 0 && series.totalMargin === 0) {
        parts.push('<text x="' + (padL + plotW / 2).toFixed(1) + '" y="' + (padT + plotH / 2).toFixed(1) + '" text-anchor="middle" font-size="13" fill="#8B95A1">이 기간에는 주문이 없어요</text>');
      }
      parts.push('</svg>');
      parts.push('<div id="chart-tip" class="chart-tip" role="status" aria-live="polite" hidden></div>');
      wrap.innerHTML = parts.join('');
      app.chartLayout = {
        width: width, height: height, padL: padL, padT: padT, plotW: plotW, plotH: plotH,
        colW: colW, yOf: yOf, days: days, scale: scale,
      };
    }

    function hideChartTip() {
      const tip = $('chart-tip');
      if (tip) tip.hidden = true;
      app.tipIndex = null;
      const wrap = $('revenue-chart');
      if (wrap) wrap.querySelectorAll('.is-active').forEach(function (el) { el.classList.remove('is-active'); });
    }

    function showChartTip(idx) {
      const info = app.chartLayout;
      const wrap = $('revenue-chart');
      const tip = $('chart-tip');
      if (!info || !wrap || !tip || !info.days[idx]) { hideChartTip(); return; }
      const d = info.days[idx];
      tip.innerHTML = '<b>' + escapeHtml(formatMonthDayKorean(d.date)) + '</b>'
        + '<div class="tip-row"><span>매출</span><b>' + escapeHtml(formatWon(d.revenue)) + '</b></div>'
        + '<div class="tip-row"><span>수익</span><b>' + escapeHtml(formatWon(d.margin)) + '</b></div>'
        + '<div class="tip-row"><span>주문</span><b>' + d.count + '건</b></div>';
      tip.hidden = false;
      wrap.querySelectorAll('.is-active').forEach(function (el) { el.classList.remove('is-active'); });
      const hit = wrap.querySelector('.bar-hit[data-idx="' + idx + '"]');
      if (hit) hit.classList.add('is-active');
      const bar = wrap.querySelector('.bar-rev[data-idx="' + idx + '"]');
      if (bar) bar.classList.add('is-active');
      const dot = wrap.querySelector('.dot-margin[data-idx="' + idx + '"]');
      if (dot) dot.classList.add('is-active');
      const cx = info.padL + info.colW * idx + info.colW / 2;
      const yTop = Math.min(info.yOf(d.revenue), info.yOf(d.margin));
      const tw = tip.offsetWidth || 130;
      const th = tip.offsetHeight || 80;
      const half = tw / 2 + 4;
      const left = Math.max(half, Math.min(info.width - half, cx));
      const top = Math.max(th + 4, yTop - 8);
      tip.style.left = left + 'px';
      tip.style.top = top + 'px';
      app.tipIndex = idx;
    }

    function renderSizeBars(rows, emptyText) {
      const el = $('size-bars');
      if (!el) return;
      const period = summaryPeriodOf();
      const b = buildSizeBreakdown(rows);
      const cap = $('size-total');
      if (cap) {
        const prefix = period.all ? '' : '기간 ';
        cap.textContent = b.total > 0 ? (prefix + '총 ' + b.total + '개') : (period.all ? '수량 기준' : '기간 0개');
      }
      if (b.total === 0) {
        el.innerHTML = '<div class="empty-mini">' + escapeHtml(emptyText || '아직 판매한 꽃다발이 없어요') + '</div>';
        return;
      }
      el.innerHTML = b.items.map(function (it) {
        const pct = Math.max(0, Math.min(100, it.share));
        const w = it.count > 0 ? Math.max(4, pct) : 0;
        return '<div class="size-row">'
          + '<span class="size-name">' + escapeHtml(it.label) + '</span>'
          + '<span class="size-track"><span class="size-fill" style="width:' + w.toFixed(1) + '%"></span></span>'
          + '<span class="size-val"><b>' + it.count + '개</b> · ' + Math.round(pct) + '%</span>'
          + '</div>';
      }).join('');
    }

    function renderPickupList(rows, todayKst) {
      const el = $('pickup-schedule');
      if (!el) return;
      const period = summaryPeriodOf(todayKst);
      const sch = buildPickupSchedule(rows, todayKst, 5, period.all ? null : { from: period.from, to: period.to });
      if (!sch.items.length) {
        el.innerHTML = '<div class="empty-mini">' + (period.all ? '다가오는 픽업이 없어요' : '이 기간에 픽업 일정이 없어요') + '</div>';
        return;
      }
      el.innerHTML = sch.items.map(function (it) {
        const w = sch.max > 0 ? Math.max(8, Math.round((it.count / sch.max) * 100)) : 0;
        const rel = it.dday === 0 ? '오늘' : (it.dday > 0 ? (it.dday === 1 ? '내일' : 'D-' + it.dday) : 'D+' + (-it.dday));
        return '<div class="pickup-row">'
          + '<span class="pickup-date">' + escapeHtml(it.label) + '<em>' + escapeHtml(rel) + '</em></span>'
          + '<span class="pickup-track"><span class="pickup-fill" style="width:' + w + '%"></span></span>'
          + '<span class="pickup-count">' + it.count + '건</span>'
          + '</div>';
      }).join('');
    }

    /* ---------- 실제 순수익 · 꽃 사입 내역 ---------- */
    const purchaseUi = { editingId: null, busy: false, open: false, lastFocus: null };

    function snapshotPurchases() {
      if (!app.snapshot) return [];
      if (!Array.isArray(app.snapshot.purchases)) app.snapshot.purchases = [];
      return app.snapshot.purchases;
    }

    function setProfitValue(id, amount, noteId, note) {
      const el = $(id);
      if (!el) return;
      const n = Math.round(Number(amount) || 0);
      el.innerHTML = escapeHtml(n.toLocaleString('ko-KR')) + '<small>원</small>';
      el.classList.toggle('is-negative', n < 0);
      el.classList.toggle('is-positive', n >= 0);
      const noteEl = $(noteId);
      if (noteEl) noteEl.textContent = note || '';
    }

    function renderProfit(rows, todayKst) {
      const period = summaryPeriodOf(todayKst);
      if (!period.all) {
        const ps = computePeriodSummary(rows, snapshotPurchases(), period, todayKst);
        if (ps) {
          setLabelText('profit-month-label', '기간 순수익');
          setLabelText('profit-total-label', '기간 매출');
          setLabelText('profit-purchases-label', '기간 사입비');
          setProfitValue('profit-month', ps.profit, 'profit-month-note',
            '매출 ' + formatWon(ps.netRevenue) + ' − 사입비 ' + formatWon(ps.purchaseTotal));
          setProfitValue('profit-total', ps.netRevenue, 'profit-total-note',
            ps.cancelledCount > 0 ? '취소 ' + ps.cancelledCount + '건(' + formatWon(ps.cancelledAmount) + ') 제외' : '취소 주문 0건 · 그대로 반영');
          setProfitValue('profit-purchases', ps.purchaseTotal, 'profit-purchases-note',
            '이 기간 ' + ps.purchaseCount + '건 / 전체 ' + normalizePurchases(snapshotPurchases()).length + '건');
          const pcap = $('profit-cap');
          if (pcap && ps.period) pcap.textContent = formatPeriodRange(ps.from, ps.to) + ' 기준';
          return;
        }
      }
      setLabelText('profit-month-label', '이번 달 순수익');
      setLabelText('profit-total-label', '누적 순수익');
      setLabelText('profit-purchases-label', '총 사입비');
      const p = computeProfit(rows, snapshotPurchases(), todayKst);
      setProfitValue('profit-month', p.monthProfit, 'profit-month-note',
        '매출 ' + formatWon(p.monthRevenue) + ' − 사입비 ' + formatWon(p.monthPurchases));
      setProfitValue('profit-total', p.totalProfit, 'profit-total-note',
        '매출 ' + formatWon(p.totalRevenue) + ' − 사입비 ' + formatWon(p.totalPurchases));
      const pv = $('profit-purchases');
      if (pv) {
        pv.textContent = formatWon(p.totalPurchases);
        pv.classList.remove('is-negative', 'is-positive');
      }
      const pn = $('profit-purchases-note');
      if (pn) pn.textContent = '이번 달 ' + formatWon(p.monthPurchases) + ' · ' + p.monthPurchaseCount + '건 / 전체 ' + p.purchaseCount + '건';
      const cap = $('profit-cap');
      if (cap) cap.textContent = todayKst ? ('이번 달 ' + todayKst.slice(5).replace('-', '.') + ' 기준') : '';
    }

    function renderPurchaseList() {
      const listEl = $('purchase-list');
      if (!listEl) return;
      const period = summaryPeriodOf();
      const allItems = sortPurchases(snapshotPurchases());
      const items = filterPurchasesForPeriod(allItems, period);
      const cap = $('purchase-count');
      if (cap) {
        let total = 0;
        for (let i = 0; i < items.length; i++) total += items[i].amount;
        if (period.all) cap.textContent = items.length ? '총 ' + items.length + '건 · ' + formatWon(total) : '총 0건';
        else cap.textContent = items.length ? '기간 ' + items.length + '건 · ' + formatWon(total) : '기간 0건';
      }
      if (!items.length) {
        listEl.innerHTML = period.all
          ? '<div class="purchase-empty">아직 입력한 사입 내역이 없어요. 아래 <b>구매내역</b> 버튼을 눌러 적어 보세요.</div>'
          : '<div class="purchase-empty">이 기간에 입력한 사입 내역이 없어요.'
            + (allItems.length ? ' 다른 기간에 <b>' + allItems.length + '건</b>이 있어요.' : '') + '</div>';
        return;
      }
      listEl.innerHTML = items.map(function (x) {
        const dateLabel = x.date ? formatKoreanDay(x.date) : '날짜 없음';
        return '<div class="purchase-row" data-purchase-id="' + escapeHtml(x.id) + '">'
          + '<span class="purchase-date">' + escapeHtml(dateLabel) + '</span>'
          + '<span class="purchase-amount">' + escapeHtml(formatWon(x.amount)) + '</span>'
          + '<span class="purchase-memo">' + (x.memo ? escapeHtml(x.memo) : '<em>메모 없음</em>') + '</span>'
          + '<span class="purchase-btns">'
          + '<button type="button" class="purchase-btn purchase-btn-edit" data-purchase-action="edit" data-id="' + escapeHtml(x.id) + '"'
          + (purchaseUi.busy ? ' disabled' : '') + '>수정</button>'
          + '<button type="button" class="purchase-btn purchase-btn-delete" data-purchase-action="delete" data-id="' + escapeHtml(x.id) + '"'
          + (purchaseUi.busy ? ' disabled' : '') + '>삭제</button>'
          + '</span></div>';
      }).join('');
    }

    function setPurchaseError(message) {
      const el = $('purchase-error');
      if (!el) return;
      if (!message) { el.hidden = true; el.textContent = ''; return; }
      el.textContent = message;
      el.hidden = false;
    }

    function setPurchaseBusy(busy, label) {
      purchaseUi.busy = !!busy;
      const btn = $('purchase-submit');
      if (btn) {
        btn.disabled = !!busy;
        btn.textContent = busy ? (label || '처리 중…') : (purchaseUi.editingId ? '수정 저장' : '등록하기');
      }
      const del = $('purchase-delete');
      if (del) del.disabled = !!busy;
      renderPurchaseList();
    }

    /** 구매일 표시 레이어를 네이티브 date 인풋 값에 맞춘다 */
    function syncPurchaseDateDisplay() {
      const dateEl = $('purchase-date');
      const disp = $('purchase-date-display');
      if (!disp) return;
      const text = formatPurchaseDateKo(dateEl ? dateEl.value : '');
      disp.textContent = text || '날짜를 선택해 주세요';
      disp.classList.toggle('is-empty', !text);
    }

    /** 전체 페이지 구매내역 화면 열기 — id가 있으면 수정 모드, 없으면 새 등록 모드 */
    function openPurchasePage(id) {
      const overlay = $('purchase-page');
      if (!overlay) return;
      let item = null;
      if (id) {
        item = sortPurchases(snapshotPurchases()).find(function (x) { return x.id === id; });
        if (!item) return;
      }
      purchaseUi.editingId = item ? item.id : null;
      purchaseUi.busy = false;
      purchaseUi.open = true;
      purchaseUi.lastFocus = document.activeElement;
      setPurchaseError('');
      const title = $('purchase-page-title');
      const sub = $('purchase-page-sub');
      const submit = $('purchase-submit');
      const del = $('purchase-delete');
      if (item) {
        if (title) title.textContent = '사입 내역을 수정해요';
        if (sub) sub.textContent = '적어 둔 내용을 고치거나 삭제할 수 있어요.';
        if (submit) { submit.disabled = false; submit.textContent = '수정 저장'; }
        if (del) { del.hidden = false; del.disabled = false; }
      } else {
        if (title) title.textContent = '꽃 사입 내역을 적어 주세요';
        if (sub) sub.textContent = '구매일과 금액을 적으면 실제 순수익에 바로 반영돼요.';
        if (submit) { submit.disabled = false; submit.textContent = '등록하기'; }
        if (del) { del.hidden = true; del.disabled = false; }
      }
      const dateEl = $('purchase-date');
      if (dateEl) dateEl.value = item ? (item.date || kstDateString(new Date())) : kstDateString(new Date());
      const amtEl = $('purchase-amount');
      if (amtEl) amtEl.value = item ? String(item.amount || '') : '';
      const memoEl = $('purchase-memo');
      if (memoEl) memoEl.value = item ? (item.memo || '') : '';
      syncPurchaseDateDisplay();
      overlay.hidden = false;
      overlay.scrollTop = 0;
      document.body.classList.add('pp-open');
      renderPurchaseList();
    }

    /** 전체 페이지 구매내역 화면 닫기 (버튼 상태도 함께 복구) */
    function closePurchasePage() {
      const overlay = $('purchase-page');
      const wasOpen = purchaseUi.open;
      if (overlay) overlay.hidden = true;
      document.body.classList.remove('pp-open');
      purchaseUi.editingId = null;
      purchaseUi.busy = false;
      purchaseUi.open = false;
      setPurchaseError('');
      const submit = $('purchase-submit');
      if (submit) { submit.disabled = false; submit.textContent = '등록하기'; }
      const del = $('purchase-delete');
      if (del) { del.hidden = true; del.disabled = false; }
      renderPurchaseList();
      const lf = purchaseUi.lastFocus;
      purchaseUi.lastFocus = null;
      if (wasOpen && lf && lf.focus) { try { lf.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
    }

    /** 등록·수정·삭제 성공 후: 요약 탭으로 돌아가 순수익·사입 내역이 보이게 한다 */
    function revealPurchasesOnSummary() {
      if (app.tab !== 'summary') selectTab('summary');
      renderDashboard();
      const card = document.querySelector('.profit-card');
      const main = document.querySelector('.main');
      if (card && main && card.getBoundingClientRect && main.getBoundingClientRect) {
        const top = card.getBoundingClientRect().top - main.getBoundingClientRect().top + main.scrollTop - 12;
        try { main.scrollTop = Math.max(0, top); } catch (e) { /* ignore */ }
      }
    }

    function purchaseApiReady() {
      return !!String(PHOTO_API_URL == null ? '' : PHOTO_API_URL).trim() && !!(app.code || app.codeHash);
    }

    /* 브라우저는 CORS preflight를 피하려고 text/plain으로 JSON 문자열을 보낸다. */
    async function purchaseApiPost(payload) {
      const body = Object.assign({}, payload);
      if (!body.code && app.codeHash) body.codeHash = app.codeHash;
      let res;
      try {
        res = await fetch(PHOTO_API_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          body: JSON.stringify(body),
          redirect: 'follow',
        });
      } catch (e) {
        throw new Error('인터넷 연결을 확인하고 다시 시도해 주세요.');
      }
      let data = null;
      try { data = await res.json(); } catch (e) { data = null; }
      if (!data) {
        if (!res.ok) throw new Error('Apps Script에 연결하지 못했어요. (' + res.status + ')');
        throw new Error('Apps Script 응답을 읽지 못했어요. 배포 주소를 확인해 주세요.');
      }
      if (data.ok !== true) throw new Error(data.error || '요청을 처리하지 못했어요.');
      return data;
    }

    /** 저장된 스냅샷과 별개로 Apps Script의 최신 사입 내역을 바로 받아 온다(있으면). */
    async function refreshPurchasesFromApi() {
      if (!String(PHOTO_API_URL == null ? '' : PHOTO_API_URL).trim()) return;
      if (!app.codeHash) return;
      try {
        const sep = PHOTO_API_URL.indexOf('?') === -1 ? '?' : '&';
        const url = PHOTO_API_URL + sep + 'mode=purchases&codeHash=' + encodeURIComponent(app.codeHash) + '&ts=' + Date.now();
        const res = await fetch(url, { cache: 'no-store' });
        if (!res.ok) return;
        const data = await res.json();
        if (data && data.ok === true && Array.isArray(data.items) && app.snapshot) {
          app.snapshot.purchases = data.items;
          renderProfit(app.visibleRows || [], app.todayKst || kstDateString(new Date()));
          renderPurchaseList();
        }
      } catch (e) { /* 오프라인이면 스냅샷의 사입 내역을 그대로 둔다 */ }
    }

    /** Apps Script의 최신 주문내역(mode=orders) 원본 응답을 받아 온다. 실패하면 null. */
    async function fetchOrdersFromApi() {
      if (!String(PHOTO_API_URL == null ? '' : PHOTO_API_URL).trim()) return null;
      if (!app.codeHash) return null;
      try {
        const sep = PHOTO_API_URL.indexOf('?') === -1 ? '?' : '&';
        const url = PHOTO_API_URL + sep + 'mode=orders&codeHash=' + encodeURIComponent(app.codeHash) + '&ts=' + Date.now();
        const res = await fetch(url, { cache: 'no-store' });
        if (!res.ok) return null;
        const data = await res.json();
        return data || null;
      } catch (e) { return null; /* 오프라인이면 스냅샷의 주문 목록을 그대로 둔다 */ }
    }

    /** 저장된 스냅샷과 별개로 Apps Script의 최신 주문내역을 바로 받아 온다(있으면).
        실패(네트워크 오류·구버전 배포 응답 등)면 기존 스냅샷 rows·시각을 그대로 둔다. */
    async function refreshOrdersFromApi() {
      if (!app.codeHash || !app.snapshot) return false;
      const data = await fetchOrdersFromApi();
      if (applyOrdersApiSnapshot(app.snapshot, data)) {
        renderDashboard();
        return true;
      }
      return false;
    }

    async function handlePurchaseSubmit(ev) {
      if (ev && ev.preventDefault) ev.preventDefault();
      if (purchaseUi.busy) return;
      const date = ($('purchase-date') && $('purchase-date').value) || '';
      const amount = ($('purchase-amount') && $('purchase-amount').value) || '';
      const memo = ($('purchase-memo') && $('purchase-memo').value) || '';
      const input = { date: date, amount: amount, memo: memo };
      const err = validatePurchaseInput(input);
      if (err) { setPurchaseError(err); showToast(err); return; }
      if (!purchaseApiReady()) {
        setPurchaseError('사입 내역을 저장할 수 없어요. 코드로 다시 로그인해 주세요.');
        return;
      }
      setPurchaseError('');
      const editing = purchaseUi.editingId;
      setPurchaseBusy(true, editing ? '저장 중…' : '등록 중…');
      try {
        const payload = editing
          ? buildPurchaseUpdatePayload(app.code || '', editing, input)
          : buildPurchaseAddPayload(app.code || '', input);
        const data = await purchaseApiPost(payload);
        if (!data.item || !data.item.id) throw new Error('저장 결과를 받지 못했어요.');
        const item = normalizePurchases([data.item])[0] || data.item;
        const list = snapshotPurchases().filter(function (x) { return x && x.id !== item.id; });
        list.push(item);
        app.snapshot.purchases = list;
        purchaseUi.editingId = null;
        purchaseUi.busy = false;
        closePurchasePage();
        revealPurchasesOnSummary();
        showToast(editing ? '사입 내역을 수정했어요' : '사입을 등록했어요');
      } catch (e2) {
        purchaseUi.busy = false;
        const message = (e2 && e2.message) || '사입 내역을 저장하지 못했어요.';
        setPurchaseError(message);
        setPurchaseBusy(false);
        showToast(editing ? '사입 내역을 수정하지 못했어요.' : '사입을 등록하지 못했어요.');
      }
    }

    async function handlePurchaseDelete(id) {
      if (purchaseUi.busy) return;
      const item = sortPurchases(snapshotPurchases()).find(function (x) { return x.id === id; });
      if (!item) return;
      const label = (item.date ? formatKoreanDay(item.date) : '날짜 없음') + ' ' + formatWon(item.amount)
        + (item.memo ? ' (' + item.memo + ')' : '');
      if (!window.confirm(label + ' 사입 내역을 삭제할까요? 되돌릴 수 없어요.')) return;
      if (!purchaseApiReady()) {
        setPurchaseError('사입 내역을 삭제할 수 없어요. 코드로 다시 로그인해 주세요.');
        return;
      }
      setPurchaseError('');
      setPurchaseBusy(true, '삭제 중…');
      try {
        await purchaseApiPost(buildPurchaseDeletePayload(app.code || '', id));
        app.snapshot.purchases = snapshotPurchases().filter(function (x) { return x && x.id !== id; });
        purchaseUi.busy = false;
        closePurchasePage();
        revealPurchasesOnSummary();
        showToast('사입 내역을 삭제했어요');
      } catch (e) {
        purchaseUi.busy = false;
        const message = (e && e.message) || '사입 내역을 삭제하지 못했어요.';
        setPurchaseError(message);
        setPurchaseBusy(false);
        showToast(message);
      }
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
        const noteParts = parseCarPlate(r.masked ? '' : r.requestNote);
        const carPlate = noteParts.carPlate;
        const cleanNote = noteParts.cleanNote;
        return ''
          + '<div class="order" data-key="' + escapeHtml(key) + '">'
          + '  <div class="order-row' + (open ? ' is-open' : '') + '" role="button" tabindex="0" aria-expanded="' + (open ? 'true' : 'false') + '" data-key="' + escapeHtml(key) + '">'
          + '    <span class="cell c-time" data-label="주문일시">' + escapeHtml(formatSheetDateTimeShort(r.orderedAt) || '—') + '</span>'
          + '    <span class="cell c-no" data-label="주문번호"><b>' + escapeHtml(r.orderNo || '—') + '</b></span>'
          + '    <span class="cell c-status" data-label="상태"><span class="pill ' + statusClassOf(r.status) + '">' + escapeHtml(r.status || '—') + '</span></span>'
          + '    <span class="cell c-items" data-label="주문 항목">' + escapeHtml(r.items || '—') + '</span>'
          + '    <span class="cell c-name" data-label="받는분">' + escapeHtml(r.recipient || '—')
          + (carPlate ? carChipHtml(carPlate, open) : '') + '</span>'
          + '    <span class="cell c-phone" data-label="연락처">' + (r.phoneLast4 ? '끝 4자리 ' + escapeHtml(r.phoneLast4) : '—') + '</span>'
          + '    <span class="cell c-pickup" data-label="픽업 일시">' + escapeHtml(pickup) + '</span>'
          + '    <span class="cell c-amount" data-label="합계"><b>' + escapeHtml(formatWon(r.amount)) + '</b></span>'
          + '    <span class="cell c-edit"><button type="button" class="order-edit-btn" data-action="edit-order" data-key="' + escapeHtml(key) + '" aria-label="' + escapeHtml((r.orderNo || '주문') + ' 수정') + '">수정</button></span>'
          + '    <span class="chev" aria-hidden="true">▾</span>'
          + '  </div>'
          + '  <div class="order-detail"' + (open ? '' : ' hidden') + '>'
          + '    <div class="detail-grid">'
          + '      <div><span class="dl">사이즈</span><span class="dv">' + escapeHtml(r.size || '—') + '</span></div>'
          + '      <div><span class="dl">꽃가방</span><span class="dv">' + escapeHtml(r.flowerBag || '—') + '</span></div>'
          + '      <div><span class="dl">예상 원가</span><span class="dv">' + escapeHtml(formatWon(r.cost)) + '</span></div>'
          + '      <div><span class="dl">예상 마진</span><span class="dv">' + escapeHtml(formatWon(r.margin)) + '</span></div>'
          + (carPlate
            ? '      <div class="wide car-plate-box"><span class="dl">차량번호</span><span class="car-plate-line"><b class="car-plate">' + escapeHtml(carPlate) + '</b>'
              + '<button type="button" class="car-copy-btn" data-action="copy-car-plate" data-plate="' + escapeHtml(carPlate) + '" aria-label="' + escapeHtml('차량번호 ' + carPlate + ' 복사') + '">복사</button></span></div>'
            : '')
          + '      <div class="wide"><span class="dl">카드 문구</span><span class="dv">' + (r.masked ? maskedNote : escapeHtml(r.cardMessage || '—')) + '</span></div>'
          + '      <div class="wide"><span class="dl">요청 사항</span><span class="dv">' + (r.masked ? maskedNote : escapeHtml(cleanNote || '—')) + '</span></div>'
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

    /* ---------- 주문 수정·삭제 시트 ---------- */
    const orderEdit = {
      open: false,
      rowKey: null,
      row: null,
      draft: null,
      lastFocus: null,
    };

    function orderApiUrl() {
      return String(app.apiUrl != null ? app.apiUrl : PHOTO_API_URL);
    }

    function orderEditMode() {
      return orderApiMode(orderApiUrl(), app.code, app.codeHash);
    }

    function findOrderRowByKey(key) {
      const rows = (app.snapshot && Array.isArray(app.snapshot.rows)) ? app.snapshot.rows : [];
      const list = filterAndSortOrders(rows, app.ui);
      for (let i = 0; i < list.length; i++) {
        if (rowKey(list[i], i) === key) return list[i];
      }
      return null;
    }

    function makeOrderEditDraft(row) {
      /* 요청 사항 원문 안의 [차량번호: …] 태그는 분리해 두고, 저장할 때 맨 앞에 그대로 다시 붙인다.
         (수정 시트에서 요청 문구만 고쳐 저장해도 차량번호 태그가 사라지지 않게) */
      const noteParts = row.masked ? { carPlate: '', cleanNote: '' } : parseCarPlate(row.requestNote);
      return {
        orderNo: String(row.orderNo || ''),
        masked: !!row.masked,
        status: normalizeOrderStatus(row.status) || '접수',
        pickupDate: normalizeDateForInput(row.pickupDate),
        pickupTime: normalizeTimeForInput(row.pickupTime),
        recipient: row.masked ? '' : String(row.recipient || ''),
        cardMessage: row.masked ? '' : String(row.cardMessage || ''),
        requestNote: noteParts.cleanNote,
        carPlate: noteParts.carPlate,
        hasCarPlate: !!noteParts.carPlate,
        qty: quantitiesFromRow(row),
        step: 'form',           // 'form' | 'confirm-delete' | 'request'
        requestKind: '',        // 'edit' | 'delete'
        requestText: '',
        error: '',
        saving: false,
      };
    }

    function openOrderEdit(key) {
      const row = findOrderRowByKey(key);
      if (!row) return;
      orderEdit.open = true;
      orderEdit.rowKey = key;
      orderEdit.row = row;
      orderEdit.draft = makeOrderEditDraft(row);
      orderEdit.lastFocus = document.activeElement;
      clearOrderSheetSwipeState();
      resetOrderSheetStyles();
      renderOrderEditSheet();
      const backdrop = $('order-edit-backdrop');
      const sheet = $('order-edit-sheet');
      if (backdrop) backdrop.hidden = false;
      if (sheet) sheet.hidden = false;
      try { document.body.style.overflow = 'hidden'; } catch (e) { /* ignore */ }
      const closeBtn = $('order-edit-close');
      if (closeBtn) { try { closeBtn.focus({ preventScroll: true }); } catch (e2) { closeBtn.focus(); } }
    }

    function closeOrderEdit() {
      const wasOpen = orderEdit.open;
      orderEdit.open = false;
      orderEdit.rowKey = null;
      orderEdit.row = null;
      orderEdit.draft = null;
      const backdrop = $('order-edit-backdrop');
      const sheet = $('order-edit-sheet');
      const body = $('order-edit-body');
      const footer = $('order-edit-footer');
      if (backdrop) backdrop.hidden = true;
      if (sheet) sheet.hidden = true;
      if (body) { body.innerHTML = ''; body.removeAttribute('data-oe-step'); }
      if (footer) footer.innerHTML = '';
      clearOrderSheetSwipeState();
      resetOrderSheetStyles();
      if (!wasOpen) return;
      try { document.body.style.overflow = ''; } catch (e) { /* ignore */ }
      const lf = orderEdit.lastFocus;
      orderEdit.lastFocus = null;
      if (lf && lf.focus) { try { lf.focus({ preventScroll: true }); } catch (e3) { /* ignore */ } }
    }

    /* ---------- 주문 수정 바텀시트: 아래로 스와이프해서 닫기 ----------
       - 헤더·핸들: 언제든 아래로 끌면 따라 내려온다.
       - 본문(#order-edit-body): 스크롤이 맨 위(scrollTop <= 0)일 때만 아래로 당기면 따라 내려온다.
       - 90px 이상 내리거나, 45px 넘게 빠르게(260ms 이내) 플릭하면 닫힘. 그 외는 제자리 복귀.
       - 입력칸·버튼 위에서 시작하거나 가로 이동이 더 크면 제스처 취소. */
    const ORDER_SHEET_CLOSE_PX = 90;
    const ORDER_SHEET_FLICK_PX = 45;
    const ORDER_SHEET_FLICK_MS = 260;
    const ORDER_SHEET_BOUNCE_MS = 220;
    const ORDER_SHEET_INTERACTIVE = 'input,textarea,select,button,a,option,label,[contenteditable="true"]';
    const orderEditSwipe = {
      tracking: false, dragging: false, source: '', startX: 0, startY: 0, startTime: 0, dy: 0, closing: false,
    };

    function clearOrderSheetSwipeState() {
      const s = orderEditSwipe;
      s.tracking = false;
      s.dragging = false;
      s.source = '';
      s.startX = 0;
      s.startY = 0;
      s.startTime = 0;
      s.dy = 0;
      s.closing = false;
    }

    function resetOrderSheetStyles() {
      const sheet = $('order-edit-sheet');
      if (!sheet) return;
      sheet.classList.remove('is-dragging');
      sheet.style.transition = '';
      sheet.style.transform = '';
      sheet.style.animation = '';
    }

    function startOrderSheetSwipe(x, y, target) {
      const s = orderEditSwipe;
      if (!orderEdit.open || s.closing) return;
      const sheet = $('order-edit-sheet');
      const body = $('order-edit-body');
      if (!sheet || !body || sheet.hidden) return;
      if (!target || !target.closest) return;
      if (target.closest('#order-edit-footer')) return; /* 하단 고정 버튼 영역은 끌지 않는다 */
      if (target.closest(ORDER_SHEET_INTERACTIVE)) return; /* 입력칸·버튼 위에서 시작한 터치는 건드리지 않는다 */
      const inBody = !!target.closest('#order-edit-body');
      s.tracking = true;
      s.dragging = false;
      s.source = inBody ? 'body' : 'head';
      s.startX = x;
      s.startY = y;
      s.startTime = Date.now();
      s.dy = 0;
    }

    /* true를 돌려주면 호출측이 touchmove 기본 동작(스크롤·바운스)을 막는다. */
    function moveOrderSheetSwipe(x, y) {
      const s = orderEditSwipe;
      if (!s.tracking) return false;
      const dx = x - s.startX;
      const dy = y - s.startY;
      const adx = Math.abs(dx);
      const ady = Math.abs(dy);
      if (!s.dragging) {
        /* 가로 이동이 더 크면 취소(가로 스와이프·뒤로가기 제스처 방해 금지) */
        if (adx > 6 && adx > ady) { s.tracking = false; return false; }
        /* 위로 올리는 동작은 취소(본문 스크롤에 맡김) */
        if (dy < -4) { s.tracking = false; return false; }
        if (s.source === 'body') {
          const body = $('order-edit-body');
          if (!body || body.scrollTop > 0) {
            /* 본문이 맨 위가 아니면 스크롤을 방해하지 않는다 */
            if (dy > 0) { s.tracking = false; return false; }
            return false;
          }
        }
        if (dy < 4) {
          /* 본문 맨 위에서 아래로 당기기 시작한 순간부터 기본 스크롤을 막아 바운스를 막는다 */
          return s.source === 'body' && dy > 0 && adx <= ady;
        }
        s.dragging = true;
        const sheet = $('order-edit-sheet');
        if (sheet) sheet.classList.add('is-dragging');
      }
      s.dy = Math.max(0, dy);
      const sheet = $('order-edit-sheet');
      if (sheet) {
        sheet.style.animation = 'none';
        sheet.style.transition = 'none';
        sheet.style.transform = 'translateX(-50%) translateY(' + Math.round(s.dy) + 'px)';
      }
      return true;
    }

    function bounceBackOrderSheet() {
      const sheet = $('order-edit-sheet');
      if (!sheet) return;
      sheet.classList.remove('is-dragging');
      sheet.style.animation = 'none';
      sheet.style.transition = 'transform ' + ORDER_SHEET_BOUNCE_MS + 'ms cubic-bezier(.22,.8,.3,1)';
      sheet.style.transform = 'translateX(-50%) translateY(0px)';
      setTimeout(function () {
        const s = orderEditSwipe;
        if (s.tracking || s.dragging || s.closing) return;
        const sh = $('order-edit-sheet');
        if (sh && orderEdit.open) {
          sh.style.transition = '';
          sh.style.transform = '';
          sh.style.animation = 'none';
        }
      }, ORDER_SHEET_BOUNCE_MS + 30);
    }

    function endOrderSheetSwipe() {
      const s = orderEditSwipe;
      if (!s.tracking) return;
      const wasDragging = s.dragging;
      const dy = s.dy;
      const elapsed = Date.now() - s.startTime;
      clearOrderSheetSwipeState();
      if (!wasDragging) return;
      const sheet = $('order-edit-sheet');
      if (!sheet) return;
      const flick = dy > ORDER_SHEET_FLICK_PX && elapsed <= ORDER_SHEET_FLICK_MS;
      if (dy >= ORDER_SHEET_CLOSE_PX || flick) {
        s.closing = true;
        const dist = Math.max(dy + 60, Math.round((sheet.getBoundingClientRect().height || 300) + 60));
        sheet.classList.remove('is-dragging');
        sheet.style.animation = 'none';
        sheet.style.transition = 'transform ' + ORDER_SHEET_BOUNCE_MS + 'ms cubic-bezier(.22,.8,.3,1)';
        sheet.style.transform = 'translateX(-50%) translateY(' + dist + 'px)';
        setTimeout(function () {
          if (!orderEditSwipe.closing) return;
          closeOrderEdit();
        }, ORDER_SHEET_BOUNCE_MS);
        return;
      }
      bounceBackOrderSheet();
    }

    function cancelOrderSheetSwipe() {
      const s = orderEditSwipe;
      if (!s.tracking) return;
      const wasDragging = s.dragging;
      clearOrderSheetSwipeState();
      if (wasDragging) bounceBackOrderSheet();
    }

    function bindOrderSheetSwipe(el) {
      if (!el) return;
      /* 터치 */
      el.addEventListener('touchstart', function (ev) {
        if (!orderEdit.open) return;
        const touches = ev.touches;
        if (!touches || touches.length !== 1) { orderEditSwipe.tracking = false; return; }
        const t = touches[0];
        startOrderSheetSwipe(t.clientX, t.clientY, ev.target || ev.srcElement);
      }, { passive: true });
      el.addEventListener('touchmove', function (ev) {
        const touches = ev.touches;
        if (!touches || !touches.length) return;
        const t = touches[0];
        const active = moveOrderSheetSwipe(t.clientX, t.clientY);
        if (active && ev.cancelable) ev.preventDefault();
      }, { passive: false });
      el.addEventListener('touchend', function () { endOrderSheetSwipe(); }, { passive: true });
      el.addEventListener('touchcancel', function () { cancelOrderSheetSwipe(); }, { passive: true });
      /* 포인터(마우스·펜) — 터치는 위 touch 이벤트에서 처리하므로 건너뜄다 */
      el.addEventListener('pointerdown', function (ev) {
        if (ev.pointerType === 'touch' || !orderEdit.open) return;
        if (typeof ev.button === 'number' && ev.button !== 0) return;
        startOrderSheetSwipe(ev.clientX, ev.clientY, ev.target || ev.srcElement);
        if (orderEditSwipe.tracking) {
          try { el.setPointerCapture(ev.pointerId); } catch (e) { /* ignore */ }
        }
      });
      el.addEventListener('pointermove', function (ev) {
        if (ev.pointerType === 'touch') return;
        const active = moveOrderSheetSwipe(ev.clientX, ev.clientY);
        if (active && ev.cancelable) ev.preventDefault();
      });
      el.addEventListener('pointerup', function (ev) {
        if (ev.pointerType === 'touch') return;
        endOrderSheetSwipe();
      });
      el.addEventListener('pointercancel', function (ev) {
        if (ev.pointerType === 'touch') return;
        cancelOrderSheetSwipe();
      });
    }

    function orderEditStatusOptionsHtml(current) {
      return buildStatusEditOptions(current).map(function (o) {
        return '<option value="' + escapeHtml(o.value) + '"' + (o.value === current ? ' selected' : '') + '>'
          + escapeHtml(o.label) + '</option>';
      }).join('');
    }

    function renderOrderEditSheet() {
      const body = $('order-edit-body');
      const footer = $('order-edit-footer');
      const d = orderEdit.draft;
      const row = orderEdit.row;
      if (!body || !d || !row) return;
      const t = computeOrderTotals(d.qty);
      const parts = [];
      const foot = [];
      const prevStep = body.getAttribute('data-oe-step') || '';
      const prevScroll = body.scrollTop;
      parts.push('<div class="oe-order-no"><span class="oe-label" style="margin:0">주문번호</span>'
        + '<b id="oe-order-no">' + escapeHtml(d.orderNo || '—') + '</b></div>');

      if (d.step === 'request') {
        const note = d.requestKind === 'delete'
          ? '아직 구글 시트 연동 주소가 연결되지 않았어요. 아래 문구를 복사해서 피클에게 보내면 주문을 삭제해 드려요.'
          : '아직 구글 시트 연동 주소가 연결되지 않았어요. 아래 문구를 복사해서 피클에게 보내면 그대로 수정해 드려요.';
        parts.push('<div class="oe-request">'
          + '<p>' + escapeHtml(note) + '</p>'
          + '<textarea id="oe-request-text" readonly aria-label="피클에게 보낼 문구">' + escapeHtml(d.requestText) + '</textarea>'
          + '<div class="oe-request-actions">'
          + '<button type="button" class="btn btn-primary" data-oe-action="request-copy" id="oe-request-copy">문구 복사</button>'
          + '<button type="button" class="btn btn-ghost" data-oe-action="request-back" id="oe-request-back">다시 '
          + (d.requestKind === 'delete' ? '확인' : '수정') + '하기</button>'
          + '</div></div>');
        foot.push('<div class="oe-actions"><button type="button" class="btn btn-ghost" data-oe-action="close">닫기</button></div>');
        body.setAttribute('data-oe-step', d.step);
        body.innerHTML = parts.join('');
        if (footer) { footer.innerHTML = foot.join(''); footer.hidden = !foot.length; }
        body.scrollTop = 0;
        return;
      }

      parts.push('<label class="oe-field"><span class="oe-label">상태</span>'
        + '<select id="oe-status" aria-label="주문 상태">' + orderEditStatusOptionsHtml(d.status) + '</select></label>');
      parts.push('<div class="oe-row2">'
        + '<label class="oe-field"><span class="oe-label">픽업 날짜</span><input id="oe-pickup-date" type="date" value="' + escapeHtml(d.pickupDate) + '"></label>'
        + '<label class="oe-field"><span class="oe-label">픽업 시간</span><input id="oe-pickup-time" type="time" value="' + escapeHtml(d.pickupTime) + '"></label>'
        + '</div>');

      if (d.masked) {
        parts.push('<label class="oe-field"><span class="oe-label">받는분 (닉네임) — 하루 지난 주문이라 가려져 있어요. 바꿀 때만 입력</span>'
          + '<input id="oe-recipient" type="text" value="' + escapeHtml(d.recipient) + '" placeholder="바꿀 닉네임 입력" autocomplete="off"></label>');
      } else {
        parts.push('<label class="oe-field"><span class="oe-label">받는분 (닉네임)</span>'
          + '<input id="oe-recipient" type="text" value="' + escapeHtml(d.recipient) + '" placeholder="받는분 닉네임" autocomplete="off"></label>');
      }

      parts.push('<div class="oe-items"><span class="oe-label">주문 항목 · 수량</span>');
      ORDER_ITEMS.forEach(function (it) {
        const n = sanitizeOrderQty(d.qty[it.id]);
        parts.push('<div class="oe-qty-row" data-qty-id="' + it.id + '">'
          + '<div class="oe-qty-name"><b>' + escapeHtml(it.label) + '</b><span>'
          + escapeHtml(formatWon(it.price)) + ' · 원가 ' + escapeHtml(formatWon(it.cost)) + '</span></div>'
          + '<div class="oe-stepper">'
          + '<button type="button" data-oe-action="qty-dec" data-id="' + it.id + '" aria-label="' + escapeHtml(it.label) + ' 수량 줄이기"'
          + (n <= 0 ? ' disabled' : '') + '>−</button>'
          + '<span class="oe-qty-val" id="oe-qty-' + it.id + '">' + n + '</span>'
          + '<button type="button" data-oe-action="qty-inc" data-id="' + it.id + '" aria-label="' + escapeHtml(it.label) + ' 수량 늘리기"'
          + (n >= ORDER_QTY_MAX ? ' disabled' : '') + '>+</button>'
          + '</div></div>');
      });
      parts.push('</div>');

      if (d.masked) {
        parts.push('<label class="oe-field"><span class="oe-label">카드 문구 — 바꿀 때만 입력</span>'
          + '<input id="oe-card-message" type="text" value="' + escapeHtml(d.cardMessage) + '" placeholder="바꿀 카드 문구 입력" autocomplete="off"></label>');
        parts.push('<label class="oe-field"><span class="oe-label">요청 사항 — 바꿀 때만 입력</span>'
          + '<input id="oe-request-note" type="text" value="' + escapeHtml(d.requestNote) + '" placeholder="바꿀 요청 사항 입력" autocomplete="off"></label>');
      } else {
        parts.push('<label class="oe-field"><span class="oe-label">카드 문구</span>'
          + '<input id="oe-card-message" type="text" value="' + escapeHtml(d.cardMessage) + '" placeholder="카드 문구 없음" autocomplete="off"></label>');
        parts.push('<label class="oe-field"><span class="oe-label">요청 사항</span>'
          + '<input id="oe-request-note" type="text" value="' + escapeHtml(d.requestNote) + '" placeholder="요청 사항 없음" autocomplete="off"></label>');
        if (d.hasCarPlate) {
          parts.push('<label class="oe-field"><span class="oe-label">차량번호 (선택)</span>'
            + '<input id="oe-car-plate" type="text" maxlength="20" value="' + escapeHtml(d.carPlate) + '" placeholder="차량번호 없음" autocomplete="off"></label>');
          parts.push('<p class="oe-note">차량번호는 저장할 때 요청 사항 맨 앞 [차량번호: …] 로 함께 저장돼요.</p>');
        }
      }

      parts.push('<p class="oe-note">총 ' + t.totalQty + '개 · 예상 원가 ' + escapeHtml(formatWon(t.cost))
        + ' · 예상 마진 ' + escapeHtml(formatWon(t.margin)) + '</p>');

      /* 합계·오류 배너·저장/삭제 버튼은 시트 맨 아래 고정 푸터에 둔다 (본문을 스크롤해도 항상 보이게) */
      if (d.error) foot.push('<div class="oe-error" role="alert">' + escapeHtml(d.error) + '</div>');

      if (d.step === 'confirm-delete') {
        foot.push('<div class="oe-confirm" role="alertdialog" aria-label="주문 삭제 확인">'
          + '<p><b>' + escapeHtml(d.orderNo) + '</b> 주문을 정말 삭제할까요? 구글 시트에서도 지워지며 되돌릴 수 없어요.</p>'
          + '<div class="oe-confirm-btns">'
          + '<button type="button" class="btn btn-danger" data-oe-action="delete-confirm" id="oe-delete-confirm"'
          + (d.saving ? ' disabled' : '') + '>' + (d.saving ? '삭제 중…' : '삭제 확정') + '</button>'
          + '<button type="button" class="btn btn-ghost" data-oe-action="delete-cancel" id="oe-delete-cancel"'
          + (d.saving ? ' disabled' : '') + '>취소</button>'
          + '</div></div>');
      } else {
        foot.push('<div class="oe-total"><span>합계 금액</span><b id="oe-total-amount">' + escapeHtml(formatWon(t.amount)) + '</b></div>');
        foot.push('<div class="oe-actions">'
          + '<button type="button" class="btn btn-primary btn-block" data-oe-action="save" id="oe-save"'
          + (d.saving ? ' disabled' : '') + '>' + (d.saving ? '저장 중…' : '저장하기') + '</button>'
          + '<button type="button" class="btn btn-soft-danger btn-block" data-oe-action="delete" id="oe-delete"'
          + (d.saving ? ' disabled' : '') + '>주문 삭제</button>'
          + '</div>');
      }
      body.setAttribute('data-oe-step', d.step);
      body.innerHTML = parts.join('');
      if (footer) { footer.innerHTML = foot.join(''); footer.hidden = !foot.length; }
      if (prevStep === d.step && prevScroll) body.scrollTop = prevScroll; else body.scrollTop = 0;
      bindOrderEditInputs();
      if (d.step === 'confirm-delete') {
        const cb = $('oe-delete-cancel');
        if (cb) { try { cb.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
      }
    }

    function bindOrderEditInputs() {
      const d = orderEdit.draft;
      if (!d) return;
      const on = function (id, evName, fn) {
        const el = $(id);
        if (!el) return;
        el.addEventListener(evName, function () { fn(el.value); });
      };
      on('oe-status', 'change', function (v) { d.status = v; });
      on('oe-pickup-date', 'input', function (v) { d.pickupDate = v; });
      on('oe-pickup-time', 'input', function (v) { d.pickupTime = v; });
      on('oe-recipient', 'input', function (v) { d.recipient = v; });
      on('oe-card-message', 'input', function (v) { d.cardMessage = v; });
      on('oe-request-note', 'input', function (v) { d.requestNote = v; });
      on('oe-car-plate', 'input', function (v) { d.carPlate = v; });
    }

    function syncOrderEditDraftFromDom() {
      const d = orderEdit.draft;
      if (!d) return;
      const setIf = function (id, prop) { const el = $(id); if (el) d[prop] = el.value; };
      if (d.step !== 'request') {
        setIf('oe-status', 'status');
        setIf('oe-pickup-date', 'pickupDate');
        setIf('oe-pickup-time', 'pickupTime');
        setIf('oe-recipient', 'recipient');
        setIf('oe-card-message', 'cardMessage');
        setIf('oe-request-note', 'requestNote');
        setIf('oe-car-plate', 'carPlate');
      }
    }

    function editFromDraft(d) {
      const edit = {
        status: d.status,
        pickupDate: d.pickupDate,
        pickupTime: d.pickupTime,
        items: Object.assign({}, d.qty),
      };
      if (!d.masked) {
        edit.recipient = String(d.recipient || '').trim();
        edit.cardMessage = String(d.cardMessage || '');
        edit.requestNote = d.hasCarPlate ? composeRequestNote(d.requestNote, d.carPlate) : String(d.requestNote || '');
      } else {
        if (String(d.recipient || '').trim()) edit.recipient = String(d.recipient).trim();
        if (String(d.cardMessage || '').trim()) edit.cardMessage = String(d.cardMessage);
        if (String(d.requestNote || '').trim()) edit.requestNote = String(d.requestNote);
      }
      return edit;
    }

    async function orderApiPost(payload) {
      const url = orderApiUrl();
      // 자동 로그인 상태(코드 원문 없음)에서는 purchaseApiPost처럼 codeHash로 인증한다.
      const body = Object.assign({}, payload);
      if (!body.code && app.codeHash) body.codeHash = app.codeHash;
      let res;
      try {
        res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          body: JSON.stringify(body),
          redirect: 'follow',
        });
      } catch (e) {
        throw new Error('인터넷 연결을 확인하고 다시 시도해 주세요.');
      }
      let data = null;
      try { data = await res.json(); } catch (e) { data = null; }
      if (!data) {
        if (!res.ok) throw new Error('Apps Script에 연결하지 못했어요. (' + res.status + ')');
        throw new Error('Apps Script 응답을 읽지 못했어요. 배포 주소를 확인해 주세요.');
      }
      if (data.ok !== true) throw new Error(data.error || '요청을 처리하지 못했어요.');
      return data;
    }

    async function handleOrderEditAction(action, el) {
      const d = orderEdit.draft;
      const row = orderEdit.row;
      if (!d || !row || !action) return;

      if (action === 'qty-inc' || action === 'qty-dec') {
        syncOrderEditDraftFromDom();
        const id = el && el.getAttribute ? el.getAttribute('data-id') : '';
        if (!id || !Object.prototype.hasOwnProperty.call(d.qty, id)) return;
        const cur = sanitizeOrderQty(d.qty[id]);
        d.qty[id] = action === 'qty-inc' ? Math.min(ORDER_QTY_MAX, cur + 1) : Math.max(0, cur - 1);
        d.error = '';
        renderOrderEditSheet();
        const again = document.querySelector('#order-edit-sheet [data-oe-action="' + action + '"][data-id="' + id + '"]');
        if (again && !again.disabled) { try { again.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
        return;
      }
      if (action === 'delete') {
        syncOrderEditDraftFromDom();
        d.step = 'confirm-delete';
        d.error = '';
        renderOrderEditSheet();
        return;
      }
      if (action === 'delete-cancel') {
        syncOrderEditDraftFromDom();
        d.step = 'form';
        d.error = '';
        renderOrderEditSheet();
        return;
      }
      if (action === 'request-back') {
        d.step = 'form';
        d.requestKind = '';
        d.requestText = '';
        d.error = '';
        renderOrderEditSheet();
        return;
      }
      if (action === 'close') { closeOrderEdit(); return; }
      if (action === 'request-copy') {
        const ok = await copyText(d.requestText);
        showToast(ok ? '요청 문구를 복사했어요. 피클과의 채팅에 붙여넣어 주세요.' : '문구를 직접 복사해 피클에게 보내 주세요.');
        return;
      }
      if (d.saving) return;

      if (action === 'save') {
        syncOrderEditDraftFromDom();
        const edit = editFromDraft(d);
        const err = validateOrderEdit(edit);
        if (err) { d.error = err; renderOrderEditSheet(); showToast(err); return; }
        const mode = orderEditMode();
        if (mode === 'request') {
          d.step = 'request';
          d.requestKind = 'edit';
          d.requestText = buildOrderEditRequestMessage(row, edit);
          d.error = '';
          renderOrderEditSheet();
          return;
        }
        if (mode === 'relogin') {
          d.error = '코드로 다시 로그인하면 주문을 바로 수정할 수 있어요.';
          renderOrderEditSheet();
          return;
        }
        d.saving = true;
        d.error = '';
        renderOrderEditSheet();
        try {
          const data = await orderApiPost(buildOrderEditPayload(app.code || '', row.orderNo, edit));
          const updated = applyOrderEditResponseToRow(row, edit, data);
          Object.keys(updated).forEach(function (k) { row[k] = updated[k]; });
          d.saving = false;
          closeOrderEdit();
          renderDashboard();
          showToast('주문을 수정했어요');
        } catch (e) {
          d.saving = false;
          d.error = (e && e.message) || '주문을 수정하지 못했어요.';
          renderOrderEditSheet();
          showToast('주문을 수정하지 못했어요.');
        }
        return;
      }

      if (action === 'delete-confirm') {
        const mode = orderEditMode();
        if (mode === 'request') {
          d.step = 'request';
          d.requestKind = 'delete';
          d.requestText = buildOrderDeleteRequestMessage(row);
          d.error = '';
          renderOrderEditSheet();
          return;
        }
        if (mode === 'relogin') {
          d.step = 'form';
          d.error = '코드로 다시 로그인하면 주문을 바로 삭제할 수 있어요.';
          renderOrderEditSheet();
          return;
        }
        d.saving = true;
        d.error = '';
        renderOrderEditSheet();
        try {
          await orderApiPost(buildOrderDeletePayload(app.code || '', row.orderNo));
          const rows = (app.snapshot && Array.isArray(app.snapshot.rows)) ? app.snapshot.rows : [];
          const idx = rows.indexOf(row);
          if (idx >= 0) rows.splice(idx, 1);
          if (app.snapshot) app.snapshot.rowCount = rows.length;
          app.expandedKey = null;
          d.saving = false;
          closeOrderEdit();
          renderDashboard();
          showToast('주문을 삭제했어요');
        } catch (e) {
          d.saving = false;
          d.step = 'form';
          d.error = (e && e.message) || '주문을 삭제하지 못했어요.';
          renderOrderEditSheet();
          showToast('주문을 삭제하지 못했어요.');
        }
        return;
      }
    }

    /* ---------- 사진 관리 ---------- */
    const photo = {
      lists: null,          // { mini: [url...], s: [], ... }
      items: [],            // Apps Script가 돌려준 사진 항목 [{id,size,fileId,url,filename,uploadedAt}]
      products: null,       // [{id,name,price,desc,sortOrder,active}] — 상품목록(실패 시 기본 5개)
      productSource: '',    // 'api' | 'json' | 'default'
      source: '',           // 'api' | 'json'
      updatedAt: '',
      loaded: false,
      loading: false,
      error: null,
      busy: '',             // 업로드 진행 중 안내 문구
      deleting: '',         // 삭제 진행 중인 사진 url
      pending: { mini: [], s: [], m: [], l: [], xl: [] },
      removals: new Set(),
      nextId: 1,
    };

    /* 상품 수정·추가 바텀시트 상태 */
    const productSheet = {
      open: false,
      mode: 'add',      // 'edit' | 'add'
      id: '',
      name: '',
      price: '',
      desc: '',
      active: true,
      busy: false,
      error: '',
    };

    function photoApiEnabled() { return !!PHOTO_API_URL; }
    function photoApiReady() { return photoApiEnabled() && !!app.code; }
    function productApiReady() { return photoApiEnabled() && !!(app.code || app.codeHash); }
    function productAuth() { return { code: app.code || '', codeHash: app.codeHash || '' }; }
    function currentProducts() {
      return (photo.products && photo.products.length) ? photo.products : defaultProducts();
    }
    function findProduct(id) {
      const list = currentProducts();
      for (let i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
      return null;
    }
    function pendingFor(sizeId) {
      if (!photo.pending[sizeId]) photo.pending[sizeId] = [];
      return photo.pending[sizeId];
    }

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
      photo.items = []; photo.source = ''; photo.updatedAt = ''; photo.busy = ''; photo.deleting = '';
      photo.products = null; photo.productSource = '';
      photo.removals.clear();
      closeProductSheet();
    }

    async function fetchPhotoDoc(url) {
      const res = await fetch(url, { cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      return res.json();
    }

    /** 상품 목록: Apps Script ?action=products → 실패 시 products.json → 기본 5개 */
    async function loadProducts() {
      let list = null;
      let source = '';
      if (photoApiEnabled()) {
        try {
          const sep = PHOTO_API_URL.indexOf('?') === -1 ? '?' : '&';
          const res = await fetch(PHOTO_API_URL + sep + 'action=products&ts=' + Date.now(), { cache: 'no-store' });
          if (res.ok) {
            const doc = await res.json();
            if (doc && doc.ok !== false) {
              list = normalizeProducts(doc);
              if (list) source = 'api';
            }
          }
        } catch (e) { list = null; }
      }
      if (!list) {
        try {
          const res = await fetch('products.json?ts=' + Date.now(), { cache: 'no-store' });
          if (res.ok) { list = normalizeProducts(await res.json()); if (list) source = 'json'; }
        } catch (e2) { list = null; }
      }
      if (!list) { list = defaultProducts(); source = 'default'; }
      photo.products = list;
      photo.productSource = source;
      return list;
    }

    async function loadPhotos() {
      photo.loading = true; photo.error = null;
      renderPhotos();
      await loadProducts();
      let apiDoc = null;
      let apiFailed = false;
      if (photoApiEnabled()) {
        try {
          const doc = await fetchPhotoDoc(photoApiUrlWithTs(PHOTO_API_URL));
          if (doc && typeof doc === 'object' && (doc.sizes || Array.isArray(doc.items))) apiDoc = doc;
          else apiFailed = true;
        } catch (err) { apiFailed = true; }
      }
      try {
        if (apiDoc) {
          photo.lists = normalizePhotoLists(apiDoc, currentProducts());
          photo.items = Array.isArray(apiDoc.items) ? apiDoc.items : [];
          photo.source = 'api';
          photo.updatedAt = typeof apiDoc.updatedAt === 'string' ? apiDoc.updatedAt : '';
          photo.loaded = true;
          if (apiDoc.error) photo.error = 'Apps Script 오류: ' + apiDoc.error;
        } else {
          const res = await fetch('photos.json?ts=' + Date.now(), { cache: 'no-store' });
          if (res.status === 404) photo.lists = emptyPhotoLists(currentProducts());
          else if (!res.ok) throw new Error('HTTP ' + res.status);
          else photo.lists = normalizePhotoLists(await res.json(), currentProducts());
          photo.items = [];
          photo.source = 'json';
          photo.updatedAt = '';
          photo.loaded = true;
          if (apiFailed) photo.error = 'Apps Script에 연결하지 못해 지난 사진 목록(photos.json)을 보여 주고 있어요.';
        }
      } catch (err) {
        photo.lists = photo.lists || emptyPhotoLists(currentProducts());
        photo.error = photoApiEnabled()
          ? '사진 목록을 불러오지 못했어요. 잠시 후 ‘새로고침’을 눌러 주세요.'
          : '사진 목록(photos.json)을 불러오지 못했어요. 잠시 후 ‘새로고침’을 눌러 주세요.';
      } finally {
        photo.loading = false;
        renderPhotos();
      }
    }

    function blobToBase64(blob) {
      return new Promise(function (resolve, reject) {
        try {
          const reader = new FileReader();
          reader.onload = function () {
            const s = String(reader.result || '');
            const i = s.indexOf(',');
            resolve(i >= 0 ? s.slice(i + 1) : s);
          };
          reader.onerror = function () { reject(new Error('사진 파일을 읽지 못했어요.')); };
          reader.readAsDataURL(blob);
        } catch (e) { reject(e); }
      });
    }

    /* 브라우저는 CORS preflight를 피하려고 text/plain으로 JSON 문자열을 보낸다. */
    async function photoApiPost(payload) {
      const body = Object.assign({}, payload);
      if (!body.code && app.codeHash) body.codeHash = app.codeHash;
      let res;
      try {
        res = await fetch(PHOTO_API_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          body: JSON.stringify(body),
          redirect: 'follow',
        });
      } catch (e) {
        throw new Error('인터넷 연결을 확인하고 다시 시도해 주세요.');
      }
      let data = null;
      try { data = await res.json(); } catch (e) { data = null; }
      if (!data) {
        if (!res.ok) throw new Error('Apps Script에 연결하지 못했어요. (' + res.status + ')');
        throw new Error('Apps Script 응답을 읽지 못했어요. 배포 주소를 확인해 주세요.');
      }
      if (data.ok !== true) throw new Error(data.error || '요청을 처리하지 못했어요.');
      return data;
    }

    function dropPending(sizeId, itemId) {
      const it = findPending(sizeId, itemId);
      if (!it) return;
      try { URL.revokeObjectURL(it.blobUrl); } catch (e) { /* ignore */ }
      photo.pending[sizeId] = photo.pending[sizeId].filter(function (x) { return x.id !== itemId; });
    }

    async function uploadPending(sizeId) {
      if (!photoApiEnabled() || photo.busy) return;
      if (!app.code) { showToast('코드로 다시 로그인하면 바로 올리거나 지울 수 있어요.'); return; }
      const pend = (photo.pending[sizeId] || []).slice();
      if (!pend.length) return;
      photo.error = null;
      const failed = [];
      let done = 0;
      for (let i = 0; i < pend.length; i++) {
        const it = pend[i];
        photo.busy = '올리는 중… (' + (i + 1) + '/' + pend.length + ')';
        renderPhotos();
        try {
          const base64 = await blobToBase64(it.blob);
          const data = await photoApiPost(buildPhotoUploadPayload(app.code, sizeId, it.downloadName, base64, 'image/jpeg'));
          done += 1;
          dropPending(sizeId, it.id);
          if (data && data.item) {
            photo.items = photo.items || [];
            photo.items.push(data.item);
            if (photo.lists && photo.lists[sizeId]) photo.lists[sizeId].push(data.item.url);
          }
        } catch (err) {
          failed.push({ name: it.fileName, message: (err && err.message) || '올리지 못했어요.' });
        }
      }
      photo.busy = '';
      if (failed.length) {
        photo.error = '사진을 올리지 못했어요: ' + failed[0].name + ' — ' + failed[0].message;
      }
      if (done > 0) {
        await loadPhotos();
        showToast(failed.length
          ? done + '장은 올라갔어요. ' + failed.length + '장은 다시 시도해 주세요.'
          : '사진이 올라갔어요. 주문 페이지에 바로 반영돼요.');
      } else {
        renderPhotos();
        showToast('사진을 올리지 못했어요. 잠시 후 다시 시도해 주세요.');
      }
    }

    async function deletePhotoNow(sizeId, url) {
      if (!photoApiEnabled() || photo.busy || photo.deleting) return;
      if (!app.code) { showToast('코드로 다시 로그인하면 바로 올리거나 지울 수 있어요.'); return; }
      if (!window.confirm('이 사진을 주문 페이지에서 지울까요?')) return;
      const meta = indexPhotoItems(photo.items)[url] || null;
      photo.deleting = url;
      photo.error = null;
      renderPhotos();
      try {
        const data = await photoApiPost(buildPhotoDeletePayload(app.code, meta && meta.id, url));
        photo.items = (photo.items || []).filter(function (x) {
          if (!x) return false;
          if (x.url === url) return false;
          if (data && data.deleted && x.id === data.deleted) return false;
          return true;
        });
        if (photo.lists && photo.lists[sizeId]) {
          photo.lists[sizeId] = photo.lists[sizeId].filter(function (u) { return u !== url; });
        }
        photo.deleting = '';
        renderPhotos();
        showToast('사진을 지웠어요. 주문 페이지에 바로 반영돼요.');
        await loadPhotos();
      } catch (err) {
        photo.deleting = '';
        photo.error = (err && err.message) || '사진을 지우지 못했어요.';
        renderPhotos();
        showToast('사진을 지우지 못했어요.');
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
          const pendList = pendingFor(sizeId);
          const seq = pendList.length + 1;
          pendList.push({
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
        showToast(photoApiEnabled()
          ? added + '장을 줄여서 준비했어요. ‘바로 올리기’를 눌러 주세요.'
          : added + '장을 줄여서 준비했어요. ‘피클에게 전달’을 눌러 주세요.');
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
      const found = findProduct(sizeId);
      const size = found ? { label: found.name } : { label: sizeId };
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

    let photoIntroLegacy = null;
    const PHOTO_INTRO_API_HTML =
      '<b>상품 수정</b> — 사이즈 카드의 <b>수정</b>을 누르면 이름·가격·설명·노출을 바꾸고, <b>+ 새 사이즈 추가</b>로 새 사이즈를 만들 수 있어요.<br>'
      + '<b>사진 올리기</b> — 사이즈별 <b>사진 올리기</b>로 사진을 고르면 브라우저에서 자동으로 줄여 미리보기를 보여 줘요. '
      + '<b>바로 올리기</b>를 누르면 Google Drive에 올라가고 주문 페이지에 바로 반영돼요.<br>'
      + '<b>사진 삭제</b> — 지우고 싶은 사진의 <b>삭제</b>를 누르면 확인 한 번 후 주문 페이지에서 바로 빠져요.';

    function renderPhotoNotice() {
      const noteEl = $('photo-api-note');
      if (noteEl) {
        noteEl.hidden = false;
        noteEl.classList.toggle('is-on', photoApiEnabled());
        if (photoApiEnabled()) {
          noteEl.textContent = (app.code || app.codeHash)
            ? 'Google Drive 연동 중 — 상품 수정·사진 올리기·삭제가 주문 페이지에 바로 반영돼요.'
            : 'Google Drive 연동 중 — 상품을 수정하거나 사진을 올리려면 코드로 다시 로그인해 주세요.';
        } else {
          noteEl.textContent = 'Apps Script 연결 URL을 넣으면 바로 업로드·삭제돼요.';
        }
      }
      const introEl = $('photo-intro');
      if (introEl) {
        if (photoIntroLegacy === null) photoIntroLegacy = introEl.innerHTML;
        introEl.innerHTML = photoApiEnabled() ? PHOTO_INTRO_API_HTML : photoIntroLegacy;
      }
    }

    function renderPhotos() {
      const groupsEl = $('photo-groups');
      if (!groupsEl) return;
      const errEl = $('photo-error');
      if (photo.error) { errEl.textContent = photo.error; errEl.hidden = false; } else { errEl.hidden = true; }
      renderPhotoNotice();
      if (photo.loading && !photo.loaded) {
        groupsEl.innerHTML = '<div class="photo-empty">상품·사진 목록을 불러오는 중…</div>';
        renderPhotoBar();
        return;
      }
      const apiOn = photoApiEnabled();
      const itemIndex = indexPhotoItems(photo.items);
      const products = currentProducts();
      const lists = photo.lists || emptyPhotoLists(products);
      groupsEl.innerHTML = products.map(function (sz) {
        const label = sz.name || sz.id;
        const szId = escapeHtml(sz.id);
        const urls = lists[sz.id] || [];
        const pend = photo.pending[sz.id] || [];
        const photosHtml = urls.length
          ? '<div class="photo-grid">' + urls.map(function (url, i) {
              const marked = photo.removals.has(url);
              const meta = itemIndex[url] || null;
              const displayName = (meta && meta.filename) ? meta.filename : photoFileName(url);
              const delBtn = apiOn
                ? '<button type="button" class="photo-remove" data-action="api-delete" data-url="' + escapeHtml(url) + '" data-size="' + szId + '"'
                  + (photo.busy || photo.deleting ? ' disabled' : '') + '>'
                  + (photo.deleting === url ? '지우는 중…' : '삭제') + '</button>'
                : '<button type="button" class="photo-remove' + (marked ? ' is-marked' : '') + '" data-action="toggle-remove" data-url="' + escapeHtml(url) + '" data-size="' + szId + '">' + (marked ? '삭제 요청됨' : '삭제 요청') + '</button>';
              return '<figure class="photo-item">'
                + '<img src="' + escapeHtml(url) + '" alt="' + escapeHtml(label + ' 사진 ' + (i + 1)) + '" loading="lazy">'
                + '<figcaption><span class="photo-name" title="' + escapeHtml(url) + '">' + escapeHtml(displayName) + '</span>'
                + delBtn + '</figcaption>'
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
                + '<button type="button" data-action="download-pending" data-size="' + szId + '" data-id="' + it.id + '">내려받기</button>'
                + '<button type="button" class="danger" data-action="drop-pending" data-size="' + szId + '" data-id="' + it.id + '"'
                + (photo.busy ? ' disabled' : '') + '>빼기</button>'
                + '</div></div>';
            }).join('') + '</div>'
          + '<div class="pending-deliver">'
          + (apiOn
            ? '<button type="button" class="btn btn-primary" data-action="upload" data-size="' + szId + '"'
              + (photo.busy ? ' disabled' : '') + '>바로 올리기</button>'
              + '<span class="hint">' + escapeHtml(photo.busy || '올리면 주문 페이지에 바로 반영돼요') + '</span>'
            : '<button type="button" class="btn btn-primary" data-action="deliver" data-size="' + szId + '">피클에게 전달</button>'
              + '<button type="button" class="btn btn-ghost" data-action="download-all" data-size="' + szId + '">전체 내려받기</button>'
              + '<span class="hint">전달 문구가 복사되고 사진이 내려받아져요</span>')
          + '</div></div>'
        ) : '';

        const hiddenBadge = sz.active === false ? '<span class="product-hidden-badge">숨김</span>' : '';
        const headHtml = '<div class="product-head">'
          + '<div class="product-info">'
          +   '<div class="product-title-row"><h2 class="product-name">' + escapeHtml(label) + '</h2>' + hiddenBadge + '</div>'
          +   '<p class="product-price">' + escapeHtml(formatWon(sz.price)) + '</p>'
          +   (sz.desc ? '<p class="product-desc">' + escapeHtml(sz.desc) + '</p>' : '')
          + '</div>'
          + '<button type="button" class="btn btn-ghost product-edit-btn" data-action="edit-product" data-size="' + szId + '">수정</button>'
          + '</div>';

        return '<section class="photo-group' + (sz.active === false ? ' is-hidden' : '') + '" data-size="' + szId + '">'
          + headHtml
          + '<div class="photo-group-head">'
          + '<h3 class="photo-group-title">사진 <span class="photo-count">' + urls.length + '장</span></h3>'
          + '<label class="btn btn-ghost btn-file">사진 올리기'
          + '<input type="file" accept="image/*" multiple data-photo-input="' + szId + '"></label>'
          + '</div>'
          + photosHtml + pendingHtml
          + '</section>';
      }).join('');
      renderPhotoBar();
    }

    /* ---------- 상품 수정 · 새 사이즈 추가 바텀시트 ---------- */
    function renderProductSheet() {
      const s = productSheet;
      const isEdit = s.mode === 'edit';
      const isBase = isEdit && isBaseProduct(s.id);
      const titleEl = $('product-sheet-title');
      if (titleEl) titleEl.textContent = isEdit ? '상품 수정' : '새 사이즈 추가';
      const bodyEl = $('product-sheet-body');
      const footEl = $('product-sheet-footer');
      if (!bodyEl || !footEl) return;
      bodyEl.innerHTML =
        '<label class="oe-field"><span class="oe-label">사이즈 이름</span>'
        + '<input id="product-name" type="text" maxlength="40" value="' + escapeHtml(s.name) + '" placeholder="예: XXL SIZE" autocomplete="off"></label>'
        + '<label class="oe-field"><span class="oe-label">가격 (원)</span>'
        + '<input id="product-price" type="text" inputmode="numeric" value="' + escapeHtml(s.price) + '" placeholder="예: 39000" autocomplete="off"></label>'
        + '<label class="oe-field"><span class="oe-label">설명</span>'
        + '<input id="product-desc" type="text" maxlength="200" value="' + escapeHtml(s.desc) + '" placeholder="예: 메인 꽃 15대 + 꽃 소재 + 그린 소재" autocomplete="off"></label>'
        + '<label class="product-switch-row"><span class="switch"><input type="checkbox" id="product-active"' + (s.active ? ' checked' : '') + '><span class="switch-track"></span></span>'
        + '<span class="product-switch-label"><b>주문 페이지에 보이기</b><small>끄면 주문 화면에서 숨겨요. 지난 주문은 그대로 남아요.</small></span></label>'
        + (isEdit && isBase ? '' : '<p class="oe-note">' + (isEdit ? '추가한 사이즈는 삭제할 수 있어요. 사진·지난 주문은 남아요.' : '추가한 사이즈는 저장하면 주문 페이지 1단계에 바로 나타나요.') + '</p>')
        + (s.error ? '<div class="oe-error" role="alert">' + escapeHtml(s.error) + '</div>' : '');
      footEl.innerHTML =
        '<div class="oe-actions">'
        + '<button type="button" class="btn btn-primary btn-block" data-product-action="save" id="product-save"' + (s.busy ? ' disabled' : '') + '>'
        + (s.busy ? '저장 중…' : (isEdit ? '저장하기' : '추가하기')) + '</button>'
        + (isEdit && !isBase
            ? '<button type="button" class="btn btn-soft-danger btn-block" data-product-action="delete" id="product-delete"' + (s.busy ? ' disabled' : '') + '>사이즈 삭제</button>'
            : '')
        + '</div>';
      const nameEl = $('product-name');
      const priceEl = $('product-price');
      const descEl = $('product-desc');
      const activeEl = $('product-active');
      if (nameEl) nameEl.addEventListener('input', function () { s.name = nameEl.value; });
      if (priceEl) priceEl.addEventListener('input', function () { s.price = priceEl.value; });
      if (descEl) descEl.addEventListener('input', function () { s.desc = descEl.value; });
      if (activeEl) activeEl.addEventListener('change', function () { s.active = !!activeEl.checked; });
    }

    function openProductSheet(mode, id) {
      const isEdit = mode === 'edit';
      const p = isEdit ? findProduct(id) : null;
      if (isEdit && !p) { showToast('상품을 찾지 못했어요.'); return; }
      productSheet.open = true;
      productSheet.mode = isEdit ? 'edit' : 'add';
      productSheet.id = p ? p.id : '';
      productSheet.name = p ? p.name : '';
      productSheet.price = p ? String(p.price) : '';
      productSheet.desc = p ? p.desc : '';
      productSheet.active = p ? p.active !== false : true;
      productSheet.busy = false;
      productSheet.error = '';
      const toastEl = $('toast');
      if (toastEl) toastEl.classList.remove('show');
      renderProductSheet();
      const backdrop = $('product-backdrop');
      if (backdrop) backdrop.hidden = false;
      const sheet = $('product-sheet');
      if (sheet) sheet.hidden = false;
      const nameInput = $('product-name');
      if (nameInput) { try { nameInput.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
    }

    function closeProductSheet() {
      const wasOpen = !!productSheet.open;
      productSheet.open = false;
      productSheet.busy = false;
      productSheet.error = '';
      const backdrop = $('product-backdrop');
      if (backdrop) backdrop.hidden = true;
      const sheet = $('product-sheet');
      if (sheet) sheet.hidden = true;
      return wasOpen;
    }

    async function handleProductAction(action) {
      const s = productSheet;
      if (action === 'close') { if (!s.busy && s.open) closeProductSheet(); return; }
      if (!s.open || s.busy) return;
      if (action === 'save') {
        const input = { id: s.id, name: s.name, price: s.price, desc: s.desc, active: s.active };
        const err = validateProductInput(input);
        if (err) { s.error = err; renderProductSheet(); return; }
        if (!productApiReady()) { s.error = '코드로 다시 로그인하면 상품 정보를 저장할 수 있어요.'; renderProductSheet(); return; }
        s.error = ''; s.busy = true; renderProductSheet();
        try {
          const data = await photoApiPost(buildProductSavePayload(productAuth(), input));
          const next = Array.isArray(data.products) ? normalizeProducts(data) : null;
          if (next) photo.products = next;
          s.busy = false;
          const wasEdit = s.mode === 'edit';
          closeProductSheet();
          showToast(data.created
            ? '새 사이즈를 추가했어요. 주문 페이지에 바로 반영돼요.'
            : (wasEdit ? '상품 정보를 수정했어요. 주문 페이지에 바로 반영돼요.' : '상품 정보를 저장했어요.'));
          await loadPhotos();
        } catch (err2) {
          s.busy = false;
          s.error = (err2 && err2.message) || '상품 정보를 저장하지 못했어요.';
          renderProductSheet();
          showToast('상품 정보를 저장하지 못했어요.');
        }
        return;
      }
      if (action === 'delete') {
        if (isBaseProduct(s.id)) return;
        const p = findProduct(s.id);
        if (!window.confirm('‘' + ((p && p.name) || s.id) + '’ 사이즈를 삭제할까요? 주문 페이지에서 바로 빠지고, 사진과 지난 주문은 남아요.')) return;
        if (!productApiReady()) { s.error = '코드로 다시 로그인하면 사이즈를 삭제할 수 있어요.'; renderProductSheet(); return; }
        s.error = ''; s.busy = true; renderProductSheet();
        try {
          const data = await photoApiPost(buildProductDeletePayload(productAuth(), s.id));
          const next = Array.isArray(data.products) ? normalizeProducts(data) : null;
          if (next) photo.products = next;
          s.busy = false;
          closeProductSheet();
          showToast('사이즈를 삭제했어요. 주문 페이지에서 바로 빠져요.');
          await loadPhotos();
        } catch (err3) {
          s.busy = false;
          s.error = (err3 && err3.message) || '사이즈를 삭제하지 못했어요.';
          renderProductSheet();
          showToast('사이즈를 삭제하지 못했어요.');
        }
      }
    }

    /* ---------- 탭 (요약 / 주문 / 사진 = 한 페이지씩) ---------- */
    function tabFromHash(hash) {
      const h = String(hash || '').replace(/^#/, '').toLowerCase();
      return (h === 'orders' || h === 'photos' || h === 'summary') ? h : 'summary';
    }

    function selectTab(name, opts) {
      const tab = (name === 'orders' || name === 'photos') ? name : 'summary';
      const changed = app.tab !== tab;
      showTab(tab);
      if (!opts || opts.updateHash !== false) {
        if (location.hash !== '#' + tab) {
          try { location.hash = tab; } catch (e) { /* ignore */ }
        }
      }
      if (changed) scrollMainTop();
    }

    function normalizeHash(tab) {
      if (location.hash === '#' + tab) return;
      try { history.replaceState(null, '', '#' + tab); } catch (e) { /* ignore */ }
    }

    function showTab(name) {
      const tab = (name === 'orders' || name === 'photos') ? name : 'summary';
      const changed = app.tab !== tab;
      const panels = { summary: 'panel-summary', orders: 'panel-orders', photos: 'panel-photos' };
      const tabs = { summary: 'tab-summary', orders: 'tab-orders', photos: 'tab-photos' };
      Object.keys(panels).forEach(function (k) {
        const on = k === tab;
        const p = $(panels[k]);
        const t = $(tabs[k]);
        if (p) p.hidden = !on;
        if (t) {
          t.classList.toggle('is-active', on);
          t.setAttribute('aria-selected', on ? 'true' : 'false');
        }
      });
      app.tab = tab;
      hideChartTip();
      if (tab === 'photos') loadPhotos();
      if (tab === 'summary' && changed && app.snapshot) {
        renderSummary(app.visibleRows || [], app.todayKst || kstDateString(new Date()), app.hiddenCount || 0);
      }
    }

    /* ---------- 이벤트 연결 ---------- */
    function init() {
      $('code-form').addEventListener('submit', handleCodeSubmit);
      $('refresh-btn').addEventListener('click', handleRefresh);
      $('tab-summary').addEventListener('click', function () { selectTab('summary'); });
      $('tab-orders').addEventListener('click', function () { selectTab('orders'); });
      $('tab-photos').addEventListener('click', function () { selectTab('photos'); });

      /* URL 해시(#summary / #orders / #photos)로 새로고침·뒤로가기 유지 (로그인 상태에서만) */
      window.addEventListener('hashchange', function () {
        if (!app.snapshot || $('view-dashboard').hidden) return;
        const tab = tabFromHash(location.hash);
        if (tab !== app.tab) selectTab(tab, { updateHash: false });
      });

      /* 기간 선택 세그먼트 (7일 / 14일 / 30일 / 전체) */
      document.querySelectorAll('.seg-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          const range = btn.getAttribute('data-range') || '14';
          if (app.ui.range === range) return;
          app.ui.range = range;
          if (!app.snapshot) return;
          renderChartSection(app.visibleRows || [], app.todayKst || kstDateString(new Date()));
        });
      });

      /* 요약 기간별 검색 바: 전체 / 오늘 / 최근 7일 / 이번 달 / 지난 달 / 직접 선택 */
      document.querySelectorAll('.period-chip').forEach(function (btn) {
        btn.addEventListener('click', function () {
          const id = btn.getAttribute('data-period') || 'all';
          if (id === 'custom') {
            app.ui.periodCustomOpen = true;
            fillPeriodDateInputs(true);
            if (!app.snapshot) return;
            applyPeriodSelection();
            /* 직접 선택을 누르면 날짜 입력으로 바로 이어지게 한다 */
            const fromEl = $('period-from');
            if (fromEl) { try { fromEl.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
            return;
          }
          app.ui.period = id;
          app.ui.periodCustomOpen = false;
          setPeriodHint('', '');
          if (!app.snapshot) return;
          applyPeriodSelection();
        });
      });
      const periodApply = $('period-apply');
      if (periodApply) {
        periodApply.addEventListener('click', function () {
          const fromEl = $('period-from');
          const toEl = $('period-to');
          let from = normalizeYmd(fromEl ? fromEl.value : '');
          let to = normalizeYmd(toEl ? toEl.value : '');
          if (!from && !to) {
            setPeriodHint('시작일과 종료일을 먼저 선택해 주세요.', 'info');
            return;
          }
          if (!from) from = to;
          if (!to) to = from;
          let swapped = false;
          if (from > to) { const t = from; from = to; to = t; swapped = true; }
          if (fromEl) fromEl.value = from;
          if (toEl) toEl.value = to;
          app.ui.period = 'custom';
          app.ui.periodFrom = from;
          app.ui.periodTo = to;
          app.ui.periodCustomOpen = true;
          if (!app.snapshot) return;
          applyPeriodSelection();
          setPeriodHint(swapped ? '시작일이 종료일보다 늦어 자동으로 바꿔서 계산했어요.' : '', swapped ? '' : 'info');
        });
      }
      const periodReset = $('period-reset');
      if (periodReset) {
        periodReset.addEventListener('click', function () {
          app.ui.period = 'all';
          app.ui.periodFrom = '';
          app.ui.periodTo = '';
          app.ui.periodCustomOpen = false;
          const fromEl = $('period-from');
          const toEl = $('period-to');
          if (fromEl) fromEl.value = '';
          if (toEl) toEl.value = '';
          setPeriodHint('', '');
          if (!app.snapshot) return;
          applyPeriodSelection();
        });
      }
      ['period-from', 'period-to'].forEach(function (id) {
        const el = $(id);
        if (!el) return;
        el.addEventListener('input', syncPeriodDateDisplays);
        el.addEventListener('change', syncPeriodDateDisplays);
        el.addEventListener('click', function () {
          try {
            if (window.matchMedia && window.matchMedia('(pointer: fine)').matches && typeof el.showPicker === 'function') {
              el.showPicker();
            }
          } catch (e) { /* showPicker 미지원/차단은 무시 */ }
        });
      });

      /* 차트 툴팁: 탭·클릭 또는 키보드(Enter/Space)로 그 날 숫자 보기 */
      const chartWrap = $('revenue-chart');
      chartWrap.addEventListener('click', function (ev) {
        const hit = ev.target && ev.target.closest ? ev.target.closest('.bar-hit') : null;
        if (!hit) { hideChartTip(); return; }
        showChartTip(Number(hit.getAttribute('data-idx')));
      });
      chartWrap.addEventListener('keydown', function (ev) {
        if (ev.key !== 'Enter' && ev.key !== ' ' && ev.key !== 'Spacebar') return;
        const hit = ev.target && ev.target.closest ? ev.target.closest('.bar-hit') : null;
        if (!hit) return;
        ev.preventDefault();
        showChartTip(Number(hit.getAttribute('data-idx')));
      });
      chartWrap.addEventListener('focusin', function (ev) {
        const hit = ev.target && ev.target.closest ? ev.target.closest('.bar-hit') : null;
        if (hit) showChartTip(Number(hit.getAttribute('data-idx')));
      });
      document.addEventListener('click', function (ev) {
        if (app.tipIndex == null) return;
        const wrap = $('revenue-chart');
        if (wrap && ev.target && wrap.contains(ev.target)) return;
        hideChartTip();
      });

      /* 창 폭이 바뀌면 차트를 다시 그린다(픽셀 폭에 맞춰 라벨 솎아내기) */
      let resizeTimer = null;
      window.addEventListener('resize', function () {
        if (!app.snapshot) return;
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(function () {
          if (app.tab === 'summary') renderChartSection(app.visibleRows || [], app.todayKst || kstDateString(new Date()));
          else hideChartTip();
        }, 160);
      });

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
        } else if (action === 'upload') {
          uploadPending(sizeId);
        } else if (action === 'api-delete') {
          deletePhotoNow(sizeId, btn.getAttribute('data-url'));
        } else if (action === 'edit-product') {
          openProductSheet('edit', sizeId);
        }
      });

      $('photo-remove-copy').addEventListener('click', async function () {
        const marks = [];
        currentProducts().forEach(function (sz) {
          (photo.lists && photo.lists[sz.id] || []).forEach(function (url) {
            if (photo.removals.has(url)) marks.push({ label: sz.name || sz.id, url: url });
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

      /* 상품 수정·새 사이즈 추가 바텀시트 */
      const productAddBtn = $('product-add-btn');
      if (productAddBtn) productAddBtn.addEventListener('click', function () { openProductSheet('add', ''); });
      const productCloseBtn = $('product-sheet-close');
      if (productCloseBtn) productCloseBtn.addEventListener('click', function () { handleProductAction('close'); });
      const productBackdrop = $('product-backdrop');
      if (productBackdrop) productBackdrop.addEventListener('click', function () { handleProductAction('close'); });
      const productSheetEl = $('product-sheet');
      if (productSheetEl) {
        productSheetEl.addEventListener('click', function (ev) {
          const btn = ev.target.closest ? ev.target.closest('[data-product-action]') : null;
          if (!btn) return;
          handleProductAction(btn.getAttribute('data-product-action'));
        });
      }
      document.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape' && productSheet.open) { ev.preventDefault(); handleProductAction('close'); }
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
      body.addEventListener('click', async function (ev) {
        /* 차량번호 배지: 누르면 차량번호 값만 복사하고 끝낸다(주문 행 열기·수정 시트 열지 않음). */
        const copyChip = ev.target.closest ? ev.target.closest('[data-action="copy-car-chip"]') : null;
        if (copyChip) {
          ev.stopPropagation();
          const plate = plateForCopy(copyChip.getAttribute('data-plate') || '');
          if (!plate) return;
          const ok = await copyText(plate);
          showToast(ok ? CAR_CHIP_COPY_TOAST : '차량번호를 직접 복사해 주세요: ' + plate);
          return;
        }
        const copyCarBtn = ev.target.closest ? ev.target.closest('[data-action="copy-car-plate"]') : null;
        if (copyCarBtn) {
          const plate = plateForCopy(copyCarBtn.getAttribute('data-plate') || '');
          if (!plate) return;
          const ok = await copyText(plate);
          showToast(ok ? CAR_PLATE_COPY_TOAST : '차량번호를 직접 복사해 주세요: ' + plate);
          return;
        }
        const editBtn = ev.target.closest ? ev.target.closest('[data-action="edit-order"]') : null;
        if (editBtn) { openOrderEdit(editBtn.getAttribute('data-key')); return; }
        const rowEl = ev.target.closest ? ev.target.closest('.order-row') : null;
        if (rowEl) toggleRow(rowEl);
      });
      body.addEventListener('keydown', function (ev) {
        if (ev.key !== 'Enter' && ev.key !== ' ' && ev.key !== 'Spacebar') return;
        if (ev.target && ev.target.closest && ev.target.closest('[data-action="edit-order"],[data-action="copy-car-chip"],[data-action="copy-car-plate"]')) return;
        const rowEl = ev.target.closest ? ev.target.closest('.order-row') : null;
        if (rowEl) { ev.preventDefault(); toggleRow(rowEl); }
      });

      /* 꽃 사입 내역: 하단 고정 구매내역 버튼 · 전체 페이지 입력/수정 */
      const purchaseForm = $('purchase-form');
      if (purchaseForm) purchaseForm.addEventListener('submit', handlePurchaseSubmit);
      const purchaseOpen = $('purchase-open');
      if (purchaseOpen) purchaseOpen.addEventListener('click', function () { openPurchasePage(null); });
      const purchasePageClose = $('purchase-page-close');
      if (purchasePageClose) purchasePageClose.addEventListener('click', closePurchasePage);
      const purchaseDateEl = $('purchase-date');
      if (purchaseDateEl) {
        purchaseDateEl.addEventListener('input', syncPurchaseDateDisplay);
        purchaseDateEl.addEventListener('change', syncPurchaseDateDisplay);
        /* 데스크톱(마우스)에서는 투명 date 인풋을 눌렀을 때 달력 선택기를 바로 띄운다 */
        purchaseDateEl.addEventListener('click', function () {
          try {
            if (window.matchMedia && window.matchMedia('(pointer: fine)').matches && typeof purchaseDateEl.showPicker === 'function') {
              purchaseDateEl.showPicker();
            }
          } catch (e) { /* showPicker 미지원/차단은 무시 */ }
        });
      }
      const purchaseDeleteBtn = $('purchase-delete');
      if (purchaseDeleteBtn) {
        purchaseDeleteBtn.addEventListener('click', function () {
          if (purchaseUi.editingId) handlePurchaseDelete(purchaseUi.editingId);
        });
      }
      const purchaseListEl = $('purchase-list');
      if (purchaseListEl) {
        purchaseListEl.addEventListener('click', function (ev) {
          const btn = ev.target.closest ? ev.target.closest('button[data-purchase-action]') : null;
          if (!btn) return;
          const action = btn.getAttribute('data-purchase-action');
          const id = btn.getAttribute('data-id');
          if (action === 'edit') openPurchasePage(id);
          else if (action === 'delete') handlePurchaseDelete(id);
        });
      }
      document.addEventListener('keydown', function (ev) {
        if (ev.key !== 'Escape') return;
        const pp = $('purchase-page');
        if (pp && !pp.hidden) { ev.preventDefault(); closePurchasePage(); }
      });

      /* 주문 수정·삭제 바텀시트 */
      const oeSheet = $('order-edit-sheet');
      if (oeSheet) {
        oeSheet.addEventListener('click', function (ev) {
          const btn = ev.target.closest ? ev.target.closest('[data-oe-action]') : null;
          if (!btn) return;
          handleOrderEditAction(btn.getAttribute('data-oe-action'), btn);
        });
        bindOrderSheetSwipe(oeSheet);
      }
      const oeBackdrop = $('order-edit-backdrop');
      if (oeBackdrop) oeBackdrop.addEventListener('click', closeOrderEdit);
      document.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape' && orderEdit.open) { ev.preventDefault(); closeOrderEdit(); }
      });

      bindPullToRefresh();
      boot();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();

    window.AdminApp = {
      app: app,
      AdminCore: AdminCore,
      photo: photo,
      productSheet: productSheet,
      openProductSheet: openProductSheet,
      closeProductSheet: closeProductSheet,
      handleProductAction: handleProductAction,
      loadProducts: loadProducts,
      orderEdit: orderEdit,
      openOrderEdit: openOrderEdit,
      closeOrderEdit: closeOrderEdit,
      renderOrderEditSheet: renderOrderEditSheet,
      ORDER_SHEET_CLOSE_PX: ORDER_SHEET_CLOSE_PX,
      ORDER_SHEET_FLICK_PX: ORDER_SHEET_FLICK_PX,
      ORDER_SHEET_FLICK_MS: ORDER_SHEET_FLICK_MS,
      renderDashboard: renderDashboard,
      renderPhotos: renderPhotos,
      loadPhotos: loadPhotos,
      showTab: showTab,
      showView: showView,
      showLoginError: showLoginError,
      showToast: showToast,
      handleLeave: handleLeave,
      handleRefresh: handleRefresh,
      ptrState: ptrState,
      PTR_THRESHOLD: PTR_THRESHOLD,
      handlePhotoFiles: handlePhotoFiles,
      openWithHash: openWithHash,
      openPurchasePage: openPurchasePage,
      closePurchasePage: closePurchasePage,
    };
  })();
}
