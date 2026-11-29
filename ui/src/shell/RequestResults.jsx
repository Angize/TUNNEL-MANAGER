import { useEffect, useState, useSyncExternalStore } from 'react'
import { apiGet } from '../lib/api.js'
import { dismissRequest, requestLabel, requestSnapshot, subscribeRequests } from '../lib/requestRecovery.js'
import { translateError } from '../lib/errors.js'
import { sideText } from '../pages/tunnels/sideHealth.js'
import Icon from '../components/Icon.jsx'

const messages = {
  checking: 'در حال پیگیری از پنل…', running: 'در پنل در حال اجراست.',
  offline: 'وضعیت از پنل دریافت نشد. پیگیری خودکار ادامه دارد.',
  missing: 'پنل هنوز رسیدی برای این درخواست ندارد. نتیجهٔ اجرا مشخص نیست.',
  unknown: 'پنل نتیجهٔ نهایی این درخواست را در دسترس ندارد.',
  answered: 'پنل به درخواست پاسخ داد.', done: 'عملیات پایان یافت.',
  confirmed: 'پنل پاسخ موفق داد.',
  failed: 'عملیات با خطا روبه‌رو شد.', cancelled: 'عملیات لغو شد.',
  partial: 'بعضی مراحل انجام نشدند یا هشدار داشتند.',
}

function RequestRow({ row }) {
  const [result, setResult] = useState({ state: 'checking' })
  useEffect(() => {
    let alive = true
    let timer
    const poll = async () => {
      let next
      try {
        next = await apiGet('request-status?id=' + row.id)
      } catch {
        next = { state: 'offline' }
      }
      if (!alive) return
      if (next.state === 'missing' && Date.now() - row.started >= 86400000) next = { state: 'unknown' }
      setResult(next)
      if (['running', 'missing', 'offline'].includes(next.state)) {
        timer = setTimeout(poll, next.state === 'running' ? 2000 : 10000)
      }
    }
    poll()
    return () => { alive = false; clearTimeout(timer) }
  }, [row.id, row.started])
  return (
    <div className="rdbar request-result">
      <Icon name="info" />
      <div className="rdtx" role="status">
        <b>{requestLabel(row.path)} {row.target && <bdi>{row.target}</bdi>}</b>
        <span>{messages[result.state]}</span>
        {result.detail && <span>{translateError(result.detail)}</span>}
        {result.speed && <span>ارسال {result.speed.up_mbit ?? '—'} و دریافت {result.speed.down_mbit ?? '—'} مگابیت بر ثانیه</span>}
        {result.sides?.map((side, i) => <span key={i}>{i === 0 ? 'سمت اول' : 'سمت دوم'} · {sideText(side.online, side.health, translateError(side.error))}</span>)}
        {result.ms != null && <span>زمان پاسخ {result.ms} میلی‌ثانیه</span>}
      </div>
      <button className="ghost" type="button" onClick={() => dismissRequest(row.id)}>بستن</button>
    </div>
  )
}

export default function RequestResults() {
  const rows = useSyncExternalStore(subscribeRequests, requestSnapshot)
  return rows.map(row => <RequestRow key={row.id} row={row} />)
}
