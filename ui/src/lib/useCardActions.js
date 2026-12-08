import { useEffect, useRef } from 'react'
import { apiPost } from './api.js'
import { postError, translateError } from './errors.js'
import { askBox } from './dialog.js'
import { toast } from './toast.js'
import speedResult from './speedResult.js'
import { loadRebuild } from '../components/RebuildPicker.jsx'
import { needsPick, sideText } from '../pages/tunnels/sideHealth.js'
import { useDiagnostic } from '../state/Operations.jsx'
import { T } from '../i18n/fa.js'

const VIEW_MSG_MS = 4000

export default function useCardActions({ link, onReload, setMessage, withBusy, withToggle, setPickingRebuild }) {
  const messageTimer = useRef(0)

  useEffect(() => () => clearTimeout(messageTimer.current), [])

  const pickRebuild = async () => {
    const got = await loadRebuild(link.id)
    if (got) setPickingRebuild(got)
    else if (got === false) onReload()
  }

  const setEnabled = (next) =>
    withToggle('toggle', async () => {
      const r = await apiPost('link-toggle', { id: link.id, enabled: next })
      const err = r.ok && r.d.ok ? '' : postError(r)
      const bad = err || (r.d && r.d.msg ? translateError(r.d.msg) : '')
      toast(bad || T(next ? 'turned_on' : 'turned_off'), bad ? 'err' : 'ok')
      await onReload()
      return bad
    })

  const diagnostic = useDiagnostic(link.type === 'core' ? 'core' : 'tunnels', link.id)
  const test = action => withBusy(action, () => {
    setMessage(null)
    return diagnostic.start(action)
  })
  const row = diagnostic.row
  const d = row?.result
  let diagnosticMessage = null
  if (row && (row.state === 'wait' || row.state === 'run')) {
    diagnosticMessage = { text: T(row.action === 'speed' ? 'speed_run' : 'checking_conn') }
  } else if (row?.action === 'speed' && d?.secs) {
    diagnosticMessage = speedResult(d)
  } else if (d && 'a_online' in d) {
    const ok = row.state === 'ok'
    diagnosticMessage = { cls: ok ? 'ok' : 'err', lines: { ok, head: T(ok ? 'conn_ok' : 'conn_bad'),
      a: link.a_name + ' · ' + sideText(d.a_online, d.a_health, translateError(d.a_error)),
      b: link.b_name + ' · ' + sideText(d.b_online, d.b_health, translateError(d.b_error)) } }
  } else if (row) diagnosticMessage = { cls: row.state === 'fail' ? 'err' : '', text: row.detail }
  const flip = async () => {
    const r = await withBusy('flip', () => apiPost('link-view', { id: link.id }))
    if (!r) return
    if (!(r.ok && r.d.ok)) {
      toast(postError(r), 'err')
      return
    }
    const name = r.d.view_side === 'b' ? link.b_name : link.a_name
    setMessage({ cls: 'ok', swap: true, text: T('view_switched') + name + T('view_switched2') })
    clearTimeout(messageTimer.current)
    messageTimer.current = setTimeout(
      () => setMessage((cur) => (cur && cur.swap ? null : cur)),
      VIEW_MSG_MS
    )
    onReload()
  }

  const reset = async () => {
    const r = await withBusy('reset', () => apiPost('traffic-reset', { id: link.id }))
    if (!r) return undefined
    const err = r.ok && r.d.ok ? '' : postError(r)
    toast(err || T('t_reset_done'), err ? 'err' : 'ok')
    if (!err) onReload()
    return err
  }

  const startAct = async (key, failKey) => {
    const r = await withBusy(key, () => apiPost(key + '-link', { id: link.id }))
    if (!r) return undefined
    if (!(r.ok && r.d.act)) {
      const err = postError(r, failKey)
      toast(err, 'err')
      return { err }
    }
    setMessage(null)
    onReload()
    return { act: r.d.act }
  }

  return {
    diagnosticMessage,
    checking: row && (row.state === 'wait' || row.state === 'run') ? row.action : '',
    check: () => test('ping'),
    speed: () => test('speed'),
    flip,
    toggle: (e) => {
      e.stopPropagation()
      setEnabled(link.enabled === false)
    },
    resetTraffic: async () => {
      if (await askBox(T('reset_confirm'), T('reset_yes'))) await reset()
    },
    restart: async () => {
      if (await askBox(T('restart_confirm'), T('restart_yes'))) await startAct('restart', 'restart_failed')
    },
    rebuild: async () => {
      if (needsPick(link)) {
        await withBusy('rebuild', pickRebuild)
        return
      }
      if (await askBox(T('rebuild_confirm'), T('tip_rebuild'))) await startAct('rebuild', 'rebuild_failed')
    },
  }
}
