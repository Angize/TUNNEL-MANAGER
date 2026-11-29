const labels = {
  'check-link': 'تست اتصال تونل', 'link-speed': 'تست سرعت تونل', 'node-test': 'تست نود', 'proxy-test': 'تست پروکسی',
  'link-toggle': 'تغییر وضعیت تونل', 'link-view': 'تغییر سمت نمایش', 'traffic-reset': 'صفر کردن ترافیک',
  'create-tunnel': 'ساخت تونل', 'edit-link': 'ویرایش تونل', 'delete-link': 'حذف تونل',
  'restart-link': 'راه‌اندازی مجدد تونل', 'rebuild-link': 'بازسازی تونل', 'link-tag': 'برچسب تونل',
  'stray-del': 'حذف رابط اضافی', 'act-cancel': 'لغو عملیات', reorder: 'مرتب‌سازی',
  'node-add': 'افزودن نود', 'node-edit': 'ویرایش نود', 'node-del': 'حذف نود', 'node-toggle': 'تغییر وضعیت نود',
  'node-adopt-ip': 'تغییر نشانی نود', 'node-kernel-tune': 'تنظیم هستهٔ نود', 'node-install': 'نصب نود',
  'transfer-prepare': 'بررسی مقصد انتقال', 'transfer-run': 'انتقال نود', 'node-install-batch': 'نصب گروهی',
  'install-batch-stop': 'توقف نصب گروهی', 'install-batch-retry': 'تکرار نصب گروهی', 'install-forget-key': 'حذف کلید نصب',
  'proxy-add': 'افزودن پروکسی', 'proxy-edit': 'ویرایش پروکسی', 'proxy-del': 'حذف پروکسی',
  portfw: 'ساخت پورت‌فوروارد', 'portfw-edit': 'ویرایش پورت‌فوروارد', 'portfw-next': 'تغییر مقصد پورت‌فوروارد',
  'portfw-toggle': 'تغییر وضعیت پورت‌فوروارد', 'portfw-del': 'حذف پورت‌فوروارد',
  'agent-upload': 'بارگذاری ایجنت', 'agent-fetch-git': 'دریافت ایجنت', 'update-agent': 'به‌روزرسانی ایجنت',
  'core-upload': 'بارگذاری هسته', 'core-check': 'بررسی نسخهٔ هسته', 'core-stage': 'آماده‌سازی هسته',
  'core-delete-blob': 'حذف فایل هسته', 'core-stage-cancel': 'لغو دریافت هسته', 'update-core': 'به‌روزرسانی هسته',
  'push-pause': 'تغییر وضعیت ارسال', 'push-cancel': 'لغو ارسال', 'api-token-new': 'ساخت توکن',
  'settings-set': 'ذخیرهٔ تنظیمات', 'sign-key-rotate': 'تعویض کلید امضا', backup: 'تهیهٔ بکاپ',
  'backup-restore': 'بررسی یا بازیابی بکاپ', 'events-clear': 'پاک کردن رویدادها',
  'cdn-set': 'تنظیم شبکهٔ توزیع محتوا', 'cdn-test': 'تست شبکهٔ توزیع محتوا', 'cdn-check': 'بررسی دامنه',
  'cdn-make': 'ساخت رکورد دامنه', 'cdn-drop': 'حذف رکورد دامنه', 'cdn-sync': 'همگام‌سازی دامنه',
  'cdn-edge': 'تغییر لبه', 'pool-select': 'انتخاب مسیر', 'pool-retest-now': 'تست مسیر',
  'peer-select': 'انتخاب همتا', 'peer-retest-now': 'تست همتا',
}

const storageKey = 'tnl_request_receipts'
const listeners = new Set()
const active = new Set()

function restore() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(storageKey) || '[]')
    return saved.filter(row => /^[a-f0-9]{32}$/.test(row.id) && Object.hasOwn(labels, row.path) && !expiredJob(row))
  } catch {
    return []
  }
}

let rows = restore()
let visible = rows

function expiredJob(row) {
  return row.background && Date.now() - row.started >= 86400000
}

function persist() {
  try {
    sessionStorage.setItem(storageKey, JSON.stringify(rows))
  } catch {
    return
  }
}

function publish() {
  rows = rows.filter(row => {
    if (!expiredJob(row)) return true
    active.delete(row.id)
    return false
  })
  persist()
  visible = rows.filter(row => !active.has(row.id))
  for (const fn of listeners) fn()
}

export function subscribeRequests(fn) {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

export const requestSnapshot = () => visible
export const requestLabel = path => labels[path]

export function beginRequest(path, body) {
  if (!labels[path] || (path === 'cdn-edge' && body?.act === 'state') ||
      (path === 'node-kernel-tune' && body?.action === 'status')) return null
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('')
  const target = String(body?.id ?? body?.name ?? body?.node ?? '').slice(0, 80)
  active.add(id)
  rows = [...rows, { id, path, target, started: Date.now() }]
  publish()
  return id
}

export function showRequest(id) {
  if (!id) return
  active.delete(id)
  publish()
}

export function retainJob(id) {
  rows = rows.map(row => row.id === id ? { ...row, background: true } : row)
  publish()
}

export function clearRequests() {
  active.clear()
  rows = []
  publish()
}

export function dismissRequest(id) {
  if (!id) return
  active.delete(id)
  rows = rows.filter(row => row.id !== id)
  publish()
}
