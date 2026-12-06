import { useState } from 'react'
import AccordionCard from '../../components/AccordionCard.jsx'
import ActBtn from '../../components/ActBtn.jsx'
import Icon from '../../components/Icon.jsx'
import { apiPost } from '../../lib/api.js'
import { confirmBox } from '../../lib/dialog.js'
import { postError } from '../../lib/errors.js'
import { fmtBytes, fmtClock, fmtRate } from '../../lib/num.js'
import { hostAddress } from '../../lib/subnet.js'
import { useActionBusy } from '../../lib/useBusy.js'
import { at, carrier, other, pathIP } from './path.js'
import { RouteProgress, PingResult } from './RouteProgress.jsx'
import './directional.css'

function Lane({ title, path, start, data }) {
  if (!path) return <div className="dir-lane"><strong>{title}</strong><span>تونل عضو حذف شده است.</span></div>
  const end = other(path, start)
  return <section className="dir-lane">
    <div><strong>{title}</strong><bdi>{path.name}</bdi><small><bdi>{carrier(path, start)}</bdi></small></div>
    <div className="dir-peers">{[[start, 'از'], [end, 'به']].map(([node, label]) =>
      <div key={label}><span>{label} <bdi>{at(data, node)}</bdi></span><bdi dir="ltr">{pathIP(path, node)}</bdi></div>
    )}</div>
    {path.subnet && <small>شبکهٔ تونل عضو <bdi dir="ltr">{path.subnet}</bdi></small>}
    {path.edge && <small>آی‌پی لبه <bdi dir="ltr">{path.edge}</bdi></small>}
  </section>
}

function Traffic({ value, stale }) {
  return <div className="ltraf" aria-label="ترافیک مسیر">
    {!stale && value?.rx_bps != null ? <>
      <span className="din iso"><Icon name="rx" label="دانلود لحظه‌ای" />{fmtRate(value.rx_bps)}</span>
      <span className="dout iso"><Icon name="tx" label="آپلود لحظه‌ای" />{fmtRate(value.tx_bps)}</span>
    </> : <span className="muted">نرخ لحظه‌ای در دسترس نیست</span>}
    {value && <span className="tot">مجموع <span className="iso">
      <b className="din"><Icon name="rx" label="مصرف دانلود" /> {fmtBytes(value.rx_total)}</b>
      <b className="dout"><Icon name="tx" label="مصرف آپلود" /> {fmtBytes(value.tx_total)}</b>
    </span></span>}
  </div>
}

function RouteActions({ row, testable, onEdit, onRemove, onRefresh }) {
  const [busy, withBusy] = useActionBusy()
  const [ping, setPing] = useState(null)
  const [speed, setSpeed] = useState(null)
  const [error, setError] = useState('')
  const locked = Boolean(busy)
  async function run(action) {
    setError('')
    if (action === 'delete') { await onRemove(); return }
    const confirmation = { reset: 'شمارنده‌های مصرف این مسیر صفر شوند؟', rebuild: 'مسیر بازسازی شود؟ اتصال هنگام بازسازی موقتاً قطع می‌شود.',
      disable: 'مسیر جهت‌دار متوقف شود؟' }[action]
    if (confirmation && !await confirmBox(confirmation, { reset: 'صفر کردن مصرف', rebuild: 'بازسازی مسیر', disable: 'توقف مسیر' }[action])) return
    const test = action === 'check' || action === 'speed'
    const result = await apiPost(test ? 'directional-' + action : 'directional-action', { id: row.id, revision: row.revision, action })
    if (!result.ok || !result.d.ok) { setError(postError(result)); return }
    if (action === 'check') setPing({ ...result.d, time: Date.now() })
    else if (action === 'speed') setSpeed({ ...result.d, time: Date.now() })
    else await onRefresh()
  }
  const action = (key, title, icon, cls, disabled = false) => <ActBtn title={title} icon={icon} cls={cls}
    busy={busy === key} locked={locked || disabled} onClick={() => withBusy(key, () => run(key))} />
  return <>
    <div className="nact iconly">
      {action('check', 'تست اتصال (پینگ)', 'probe', 'ok', !testable)}
      {action('speed', 'تست سرعت مسیر', 'gauge', 'info', !testable)}
      {action('reset', 'صفر کردن مصرف', 'reset', 'reset', !row.traffic)}
      <ActBtn title="ویرایش" icon="pen" cls="warn" locked={locked} onClick={onEdit} />
      {action('rebuild', 'بازسازی مسیر', 'rebuild', 'info', row.paused || !!row.error)}
      {action(row.paused ? 'enable' : 'disable', row.paused ? 'روشن کردن مسیر' : 'توقف مسیر', 'restart', 'info')}
      {action('delete', 'حذف', 'trash', 'danger')}
    </div>
    {busy === 'speed' && <p className="fldhint" role="status">در حال اندازه‌گیری سرعت آپلود و دانلود…</p>}
    {error && <p className="flderr" role="alert">{error}</p>}
    {speed && <p className="fldhint" role="status"><span>تست سرعت ({fmtClock(speed.time, true)}) · آپلود <bdi>{speed.up_mbit}</bdi> و دانلود <bdi>{speed.down_mbit}</bdi> مگابیت بر ثانیه</span></p>}
    <PingResult result={ping} />
  </>
}

export default function RouteCard({ row, data, byId, stale, onEdit, onRemove, onRefresh }) {
  const up = byId.get(row.up), down = byId.get(row.down)
  const exit = other(up, row.ingress), relay = other(down, row.ingress)
  const ready = !stale && row.steps.length > 0 && row.steps.every(s => s.state === 'applied')
  const failed = !!row.error || row.steps.some(s => ['offline', 'report_error', 'failed', 'delivery_error'].includes(s.state))
  const status = stale ? 'گزارش در دسترس نیست' : failed ? 'نیاز به بررسی' : !ready ? 'در انتظار اعمال' : row.paused ? 'خاموش' : 'اعمال شده'
  const testable = !row.error && !row.paused && ready
  const head = <div className="hmain"><div className="hrow1">
    <span className="hname"><bdi>{row.subnet}</bdi></span>
    <span className="dir-state"><i className={'dir-dot ' + (failed ? 'bad' : ready && !row.paused ? 'ok' : '')} />{status}</span>
  </div><span className="dir-endnames"><bdi>{at(data, row.ingress)}</bdi> به <bdi>{at(data, exit) || 'نامشخص'}</bdi></span></div>
  return <AccordionCard id={'dir-' + row.id} className="direction-record" head={head}>
    <dl className="dir-meta">
      {[['شبکهٔ داخلی مسیر', row.subnet], ['اندازهٔ بسته', row.mtu + ' بایت'],
        ['آی‌پی داخلی ورودی', hostAddress(row.subnet, 1).split('/')[0]],
        ['مقصد پورت‌فوروارد ایران', hostAddress(row.subnet, 2).split('/')[0]]].map(([label, value]) =>
        <div key={label}><dt>{label}</dt><dd><bdi>{value}</bdi></dd></div>)}
    </dl>
    <Lane title="آپلود" path={up} start={row.ingress} data={data} />
    {row.via && <Lane title="تونل رابط" path={byId.get(row.via)} start={exit} data={data} />}
    <Lane title="دانلود" path={down} start={relay} data={data} />
    <Traffic value={row.traffic} stale={stale} />
    <RouteActions key={row.revision} row={row} testable={testable} onEdit={onEdit} onRemove={onRemove} onRefresh={onRefresh} />
    {!stale && <RouteProgress row={row} data={data} />}
  </AccordionCard>
}
