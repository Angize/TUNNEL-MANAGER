import { useState } from 'react'
import { ActionProgress } from '../../components/ActionRow.jsx'
import Icon from '../../components/Icon.jsx'
import Reveal from '../../components/Reveal.jsx'
import { T } from '../../i18n/fa.js'
import { at } from './path.js'

const nodeRoles = { entry: 'ورودی', exit: 'خروجی', relay: 'رابط' }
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

export function routeProgress(row, data) {
  const total = row.steps.length
  const unfinished = row.steps.filter(step => step.state !== 'applied')
  const done = total - unfinished.length
  const failed = unfinished.filter(step => stepStates[step.state][0] === 'err')
  const tone = row.error || failed.length ? 'fail' : total && done === total ? 'done' : 'run'
  const describe = step => {
    const node = nodeRoles[step.role] + ' ' + at(data, step.node)
    const detail = nodeState(step, row.paused, false).title
    return node + ' · ' + detail
  }
  let text = row.error
  if (!text && tone === 'done') text = row.paused ? 'روی نودها متوقف شد' : 'روی نودها اعمال شد'
  if (!text && failed.length) text = failed.map(describe).join('؛ ')
  if (!text && unfinished.length) {
    const next = unfinished.find(step => step.state === 'sending') || unfinished[0]
    text = (row.paused ? 'توقف روی نود ' : 'اعمال روی نود ') + describe(next)
  }
  return { tone, text: text || 'در انتظار گزارش نود', done, total }
}

export function RouteProgress({ progress, revision, stale, details, submitting }) {
  const { tone, text, total, done } = progress
  const [observed, setObserved] = useState(null)
  if (!stale && tone === 'run' && observed !== revision) setObserved(revision)
  const show = !!submitting || (!stale && (tone !== 'done' || observed === revision || details))
  const percent = total && (done || tone !== 'run') ? Math.round(100 * done / total) : undefined
  return <Reveal show={show}>
    <ActionProgress tone={submitting ? 'run' : tone} text={submitting || text}
      percent={submitting ? undefined : percent}>
      {!submitting && total > 0 && <span>{done} از {total} نود</span>}
      {!submitting && tone === 'done' && !details && <button type="button" className="abtn x"
        title={T('a_dismiss')} aria-label={T('a_dismiss')} onClick={() => setObserved(null)}><Icon name="x" /></button>}
    </ActionProgress>
  </Reveal>
}
