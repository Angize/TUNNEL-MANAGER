import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { apiGet, apiPost } from '../lib/api.js'
import { postError } from '../lib/errors.js'
import { toast } from '../lib/toast.js'
import { actSeen } from '../lib/acts.js'
import { openCardOnce } from '../lib/openCards.js'
import { num } from '../lib/num.js'
import { sameDeep } from '../lib/sameDeep.js'
import { T } from '../i18n/fa.js'

import { dismissRequest, showRequest } from '../lib/requestRecovery.js'

const ActsContext = createContext(null)

const ACCEPT_TIMEOUT_MS = 1500
const ACCEPT_POLL_MS = 280
const DONE_TIMEOUT_MS = 600000
const DONE_POLL_MS = 900
const RUN_POLL_MS = 600

async function waitForReceipt(id, timeout, interval, stillMounted) {
  const end = Date.now() + timeout
  while (Date.now() < end) {
    if (stillMounted && !stillMounted()) return { gone: true }
    let result
    try {
      result = await apiGet('request-status?id=' + id)
    } catch {
      break
    }
    if (stillMounted && !stillMounted()) return { gone: true }
    if (result.state === 'done') {
      dismissRequest(id)
      return { ok: true }
    }
    if (result.state === 'failed') {
      return { err: result.detail || T('failed'), offer: result.offer }
    }
    if (result.state === 'cancelled') return { cancelled: true, err: T('a_st_cancel') }
    if (result.state !== 'running') break
    await new Promise(resolve => setTimeout(resolve, interval))
  }
  showRequest(id)
  return { pending: true }
}

function waitAccepted(id, stillMounted) {
  return waitForReceipt(id, ACCEPT_TIMEOUT_MS, ACCEPT_POLL_MS, stillMounted)
}

function waitDone(id) {
  return waitForReceipt(id, DONE_TIMEOUT_MS, DONE_POLL_MS)
}

function actsState(r) {
  for (const act of Object.values(r.acts)) {
    if (act.link) openCardOnce(act.link, act.key)
  }
  return { acts: r.acts, now: num(r.now), buildCount: runningBuilds(r.acts) }
}

function runningBuilds(acts) {
  let n = 0
  for (const key of Object.keys(acts)) {
    if (key.startsWith('new:') && acts[key].state === 'run') n++
  }
  return n
}

export function ActsProvider({ children }) {
  const [state, setState] = useState({ acts: {}, now: 0, buildCount: 0 })
  const dismissed = useRef({})
  const [dismissTick, setDismissTick] = useState(0)

  const apply = useCallback((r) => {
    const next = actsState(r)
    setState((prev) => {
      const acts = sameDeep(prev.acts, next.acts)
      if (acts === prev.acts && next.now === prev.now && next.buildCount === prev.buildCount) return prev
      return { ...next, acts }
    })
  }, [])

  const refresh = useCallback(async () => {
    let r
    try {
      r = await apiGet('acts')
    } catch {
      return
    }
    apply(r)
  }, [apply])

  const running = useMemo(() => Object.values(state.acts).some((act) => act.state === 'run'), [state.acts])

  useEffect(() => {
    if (!running) return undefined
    let alive = true
    const loop = async () => {
      while (alive) {
        await new Promise((done) => setTimeout(done, RUN_POLL_MS))
        if (alive && !document.hidden) await refresh()
      }
    }
    loop()
    return () => {
      alive = false
    }
  }, [running, refresh])

  const isLive = useCallback(
    (act) => !!act && !dismissed.current[actSeen(act)],
    []
  )

  const actFor = useCallback(
    (linkId) => {
      const own = state.acts['link:' + linkId]
      if (isLive(own)) return own
      const built = Object.values(state.acts).find((act) => act.link === linkId)
      return isLive(built) ? built : null
    },
    [state.acts, isLive]
  )

  const pendingFor = useCallback(
    (page) => {
      const out = []
      for (const key of Object.keys(state.acts)) {
        const act = state.acts[key]
        if (!key.startsWith('new:')) continue
        if (act.page !== page || act.state === 'done') continue
        if (isLive(act)) out.push(act)
      }
      return out.sort((a, b) => num(a.started) - num(b.started))
    },
    [state.acts, isLive]
  )

  const dismiss = useCallback((seen) => {
    dismissed.current[seen] = true
    setDismissTick((n) => n + 1)
  }, [])

  const cancel = useCallback(
    async (key) => {
      const r = await apiPost('act-cancel', { act: key })
      if (!(r.ok && r.d.ok)) toast(postError(r), 'err')
      await refresh()
    },
    [refresh]
  )

  const value = useMemo(
    () => ({
      acts: state.acts,
      now: state.now,
      buildCount: state.buildCount,
      actFor,
      pendingFor,
      dismiss,
      cancel,
      refresh,
      waitAccepted,
      waitDone,
      dismissTick,
    }),
    [state, actFor, pendingFor, dismiss, cancel, refresh, dismissTick]
  )

  return <ActsContext.Provider value={value}>{children}</ActsContext.Provider>
}

export function useActs() {
  return useContext(ActsContext)
}
