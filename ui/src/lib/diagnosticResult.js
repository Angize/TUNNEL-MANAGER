import { T } from '../i18n/fa.js'
import { sideText } from '../pages/tunnels/sideHealth.js'
import { translateError } from './errors.js'
import { num } from './num.js'
import speedResult from './speedResult.js'

function speedViewedFromPeer({ secs, up_mbit, down_mbit, up_streams, down_streams }) {
  return speedResult({
    secs,
    down_mbit: up_mbit,
    up_mbit: down_mbit,
    down_streams: up_streams,
    up_streams: down_streams,
  }, 'سرعت مسیر', 'سرعت هر جهت بر اساس حجم دریافتی در مقصد همان جهت است.')
}

function pingResult({ received, sent, rtt_ms }) {
  const ok = received > 0
  const head = ok && received < sent ? 'اتصال برقرار با پاسخ ناقص' : T(ok ? 'conn_ok' : 'conn_bad')
  const loss = 'بی‌پاسخ ' + Math.round(100 * (sent - received) / sent) + '٪'
  return {
    cls: ok ? 'ok' : 'err',
    lines: {
      ok, head,
      a: received + ' پاسخ از ' + sent + ' تلاش',
      b: ok && rtt_ms != null ? loss + ' · کمترین تأخیر ' + rtt_ms + ' میلی‌ثانیه' : loss,
    },
  }
}

export default function diagnosticResult(scope, row, action = row?.action) {
  if (!row) return null
  const d = row.result
  const route = scope === 'directional'
  if (row.state === 'run' || row.state === 'wait') {
    if (scope === 'proxies') return { text: T('px_testing') }
    if (scope === 'nodes') return { text: row.detail }
    if (route) return { text: action === 'speed' ? 'در حال اندازه‌گیری سرعت مسیر…' : 'در حال بررسی اتصال از نود ورودی…' }
    return { text: T(action === 'speed' ? 'speed_run' : 'checking_conn') }
  }
  if (action === 'speed' && d?.secs) {
    return route ? speedViewedFromPeer(d) : speedResult(d)
  }
  if (action === 'ping' && d) {
    if (route && 'received' in d) return pingResult(d)
    if ('a_online' in d) {
      const ok = row.state === 'ok'
      const side = (s, label) => (d[s + '_name'] || label) + ' · ' + sideText(d[s + '_online'], d[s + '_health'], translateError(d[s + '_error']))
      return { cls: ok ? 'ok' : 'err', lines: { ok, head: T(ok ? 'conn_ok' : 'conn_bad'), a: side('a', 'سر اول'), b: side('b', 'سر دوم') } }
    }
    if (scope === 'proxies' && row.state === 'ok') return { cls: 'ok', text: T('px_up') + ' · ' + num(d.ms) + 'ms · ' + T('px_google') + ' ' + num(d.reach) + 'ms' }
    if (scope === 'nodes' && d.hostname) return { cls: 'ok', text: d.hostname + ' · ' + row.detail }
  }
  return { cls: row.state === 'fail' ? 'err' : '', text: translateError(row.detail || '') }
}
