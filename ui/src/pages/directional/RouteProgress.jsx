import Icon from '../../components/Icon.jsx'
import { fmtClock } from '../../lib/num.js'
import { InstallReport } from '../nodes/InstallProgress.jsx'
import { at } from './path.js'

const nodeRoles = { entry: 'ورودی', exit: 'خروجی', relay: 'رابط برگشت' }
const stepStates = {
  pending: ['wait', 'در انتظار گزارش نود'],
  sending: ['run', 'در حال ارسال تنظیمات'],
  applied: ['ok', 'اعمال شد'],
  failed: ['err', 'اعمال تنظیمات ناموفق بود'],
  delivery_error: ['err', 'ارسال تنظیمات ناموفق بود'],
  report_error: ['err', 'دریافت وضعیت نود ناموفق بود'],
  offline: ['err', 'نود در دسترس نیست'],
}

export function nodeState(step, paused, stale) {
  if (stale) return { kind: 'na', title: 'گزارش در دسترس نیست' }
  if (!step) return { kind: 'na', title: 'در انتظار گزارش نود' }
  const [tone, label] = stepStates[step.state]
  const kind = tone === 'err' ? 'bad' : tone === 'ok' && !paused ? 'ok' : 'na'
  return { kind, title: step.detail || (tone === 'ok' && paused ? 'متوقف شد' : label) }
}

export function RouteProgress({ row, data }) {
  const steps = [
    { key: 'saved', state: 'ok', label: 'ثبت مسیر در پنل' },
    { key: 'plan', state: row.error ? 'err' : 'ok', label: 'بررسی تونل‌های عضو', detail: row.error },
    ...row.steps.map(step => {
      const [state, detail] = stepStates[step.state]
      return { key: step.node, state, label: (row.paused ? 'توقف روی نود ' : 'اعمال روی نود ') + nodeRoles[step.role] + ' · ' + at(data, step.node),
        detail: step.detail || (row.paused && state === 'ok' ? 'متوقف شد' : detail) }
    }),
  ]
  const done = steps.filter(s => s.state === 'ok').length
  const tone = steps.some(s => s.state === 'err') ? 'err' : done === steps.length ? 'ok' : 'run'
  const banner = tone === 'ok' ? (row.paused ? 'روی نودها متوقف شد' : 'روی نودها اعمال شد') : tone === 'err' ? 'مسیر نیاز به بررسی دارد' : 'در انتظار تکمیل مراحل'
  return <InstallReport tone={tone} banner={banner} steps={steps} counter={done + ' از ' + steps.length} />
}

export function PingResult({ result }) {
  if (!result) return null
  const { received, sent, rtt_ms: delay } = result
  const facts = [
    received ? received + ' پاسخ از ' + sent : 'بدون پاسخ از ' + sent + ' تلاش',
    'افت ' + Math.round(100 * (sent - received) / sent) + '٪',
    delay != null && 'کمترین تأخیر ' + delay + ' میلی‌ثانیه',
  ].filter(Boolean).join(' · ')
  return <div className={!received ? 'flderr' : 'fldhint'} role="status">
    <Icon name="probe" /><span>آخرین تست ({fmtClock(result.time, true)}) · {facts}</span>
  </div>
}
