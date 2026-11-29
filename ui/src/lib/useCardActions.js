import { useEffect, useRef } from 'react'
import { apiPost } from './api.js'
import { postError, translateError } from './errors.js'
import { askBox } from './dialog.js'
import { toast } from './toast.js'
import { fmtRate, num } from './num.js'
import { loadRebuild } from '../components/RebuildPicker.jsx'
import { needsPick, sideText } from '../pages/tunnels/sideHealth.js'
import { T, TF } from '../i18n/fa.js'

const VIEW_MSG_MS = 4000

export default function useCardActions({ link, onReload, setMessage, withBusy, withToggle, setPickingRebuild, register }) {
  const messageTimer = useRef(0)

  useEffect(() => () => clearTimeout(messageTimer.current), [])

  const pickRebuild = async () => {
    const got = await loadRebuild(link.id)
    if (got) setPickingRebuild(got)
    else if (got === false) onReload()
  }

  const setEnabled = (next, quiet) =>
    withToggle('toggle', async () => {
      const r = await apiPost('link-toggle', { id: link.id, enabled: next })
      const err = r.ok && r.d.ok ? '' : postError(r)
      const bad = err || (r.d && r.d.msg ? translateError(r.d.msg) : '')
      if (!quiet) toast(bad || T(next ? 'turned_on' : 'turned_off'), bad ? 'err' : 'ok')
      await onReload()
      return quiet && r.net ? { pending: true } : bad
    })

  const check = async () => {
    const r = await withBusy('ping', () => {
      setMessage({ cls: '', text: T('checking_conn') })
      return apiPost('check-link', { id: link.id })
    })
    if (!r) return undefined
    if (!(r.ok && r.d.ok)) {
      setMessage({ cls: 'err', text: postError(r) })
      return r.net ? 'unknown' : 'bad'
    }
    if (link.enabled === false) {
      setMessage({ cls: '', text: T('conn_off') })
      return 'off'
    }
    const d = r.d
    const aUp = d.a_online && d.a_health && d.a_health.up
    const bUp = d.b_online && d.b_health && d.b_health.up
    const allOk = aUp && bUp && d.a_health.alive === true && d.b_health.alive === true
    setMessage({
      cls: allOk ? 'ok' : 'err',
      lines: {
        ok: allOk,
        head: allOk ? T('conn_ok') : T('conn_bad'),
        a: (link.a_name || 'A') + ': ' + sideText(d.a_online, d.a_health, translateError(d.a_error)),
        b: (link.b_name || 'B') + ': ' + sideText(d.b_online, d.b_health, translateError(d.b_error)),
      },
    })
    return allOk ? 'ok' : 'bad'
  }

  const speed = async () => {
    const r = await withBusy('speed', () => {
      setMessage({ cls: '', text: T('speed_run') })
      return apiPost('link-speed', { id: link.id })
    })
    if (!r) return
    if (!(r.ok && r.d.ok)) {
      setMessage({ cls: 'err', text: postError(r) })
      return
    }
    const d = r.d
    const up = num(d.up_mbit)
    const down = num(d.down_mbit)
    setMessage({
      cls: up > 0 && down > 0 ? 'ok' : 'err',
      speed: {
        how: TF('speed_how', { s: num(d.secs), u: num(d.up_streams), d: num(d.down_streams) }),
        down: fmtRate(down * 1e6),
        up: fmtRate(up * 1e6),
      },
    })
  }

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

  const reset = async (quiet) => {
    const r = await withBusy('reset', () => apiPost('traffic-reset', { id: link.id }))
    if (!r) return undefined
    const err = r.ok && r.d.ok ? '' : postError(r)
    if (!quiet) toast(err || T('t_reset_done'), err ? 'err' : 'ok')
    if (!err) onReload()
    return quiet && r.net ? { pending: true } : err
  }

  const startAct = async (key, failKey, quiet) => {
    const r = await withBusy(key, () => apiPost(key + '-link', { id: link.id }))
    if (!r) return undefined
    if (!(r.ok && r.d.act)) {
      const err = postError(r, failKey)
      if (!quiet) toast(err, 'err')
      return r.net ? { pending: true } : { err }
    }
    setMessage(null)
    onReload()
    return { receipt: r.receipt }
  }

  const bulk = useRef(null)
  bulk.current = {
    ping: check,
    reset: () => reset(true),
    toggle: (next) => setEnabled(next, true),
    restart: () => startAct('restart', 'restart_failed', true),
    rebuild: () => (needsPick(link) ? Promise.resolve({ err: T('bulk_drift') }) : startAct('rebuild', 'rebuild_failed', true)),
  }

  useEffect(() => {
    if (register) register(link.id, (name, arg) => bulk.current[name](arg))
  }, [register, link.id])

  return {
    check,
    speed,
    flip,
    toggle: (e) => {
      e.stopPropagation()
      setEnabled(link.enabled === false, false)
    },
    resetTraffic: async () => {
      if (await askBox(T('reset_confirm'), T('reset_yes'))) await reset(false)
    },
    restart: async () => {
      if (await askBox(T('restart_confirm'), T('restart_yes'))) await startAct('restart', 'restart_failed', false)
    },
    rebuild: async () => {
      if (needsPick(link)) {
        await withBusy('rebuild', pickRebuild)
        return
      }
      if (await askBox(T('rebuild_confirm'), T('tip_rebuild'))) await startAct('rebuild', 'rebuild_failed', false)
    },
  }
}
