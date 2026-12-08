import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { apiGet, apiPost } from '../lib/api.js'
import { postError, readError } from '../lib/errors.js'
import { confirmBox } from '../lib/dialog.js'
import { toast } from '../lib/toast.js'
import { TF, T } from '../i18n/fa.js'
import { runPageRefresh } from '../lib/poll.js'

const Context = createContext(null)
const PREVIEW_MS = 4000
const running = state => state === 'run' || state === 'wait'
const empty = { jobs: [], latest: {}, tuning: {}, version: '' }

function collectPreviews(rows, prior, watched, completed) {
  for (const [id, row] of Object.entries(rows)) {
    if (running(row.state) || !watched.has(row.job)) continue
    const before = prior?.[id]
    if (before?.job !== row.job || before.state !== row.state) completed.push(row.job + '/' + id)
  }
}

export function previewRow(row, id, previews) {
  return row && (running(row.state) || previews.has(row.job + '/' + id)) ? row : null
}

export function useOperations() {
  return useContext(Context)
}

export function OperationsProvider({ children, navigate }) {
  const [data, setData] = useState(empty)
  const [previews, setPreviews] = useState(() => new Set())
  const previewTimers = useRef(new Set())
  const [error, setError] = useState('')
  const snapshot = useRef(empty)
  const pending = useRef(null)
  const alive = useRef(false)
  const submitted = useRef(new Set())
  const wake = useRef(() => {})
  const refresh = useCallback(async () => {
    if (pending.current) return pending.current
    const load = async () => {
      try {
        const response = await apiGet('operations?since=' + encodeURIComponent(snapshot.current.version))
        if (!alive.current) return
        if (response.jobs) {
          const previous = snapshot.current
          snapshot.current = response
          setData(response)
          const active = new Set(previous.jobs.filter(j => !j.ended).map(j => j.id))
          const completed = []
          const watched = new Set([...active, ...submitted.current])
          if (watched.size) {
            for (const [scope, rows] of Object.entries(response.latest)) {
              collectPreviews(rows, previous.latest[scope], watched, completed)
            }
            collectPreviews(response.tuning, previous.tuning, watched, completed)
          }
          if (completed.length) {
            setPreviews(keys => new Set([...keys, ...completed]))
            const timer = setTimeout(() => {
              previewTimers.current.delete(timer)
              setPreviews(keys => {
                const remaining = new Set(keys)
                for (const key of completed) remaining.delete(key)
                return remaining
              })
            }, PREVIEW_MS)
            previewTimers.current.add(timer)
          }
          const finished = response.jobs.filter(j => j.ended && (active.has(j.id) || submitted.current.has(j.id)))
          if (finished.length) runPageRefresh()
          for (const j of finished) {
            submitted.current.delete(j.id)
            if (!j.bulk) continue
            const c = j.counts
            let msg = TF(j.action === 'ping' ? 'bulk_ping_done' : 'bulk_done', { a: T('bulk_t_' + j.action), ok: c.ok, k: j.total })
            if (c.fail) msg += TF('bulk_bad', { n: c.fail })
            if (c.skip) msg += TF('bulk_skip', { n: c.skip })
            toast(msg, c.fail || c.unknown ? 'err' : 'ok')
          }
        }
        setError('')
      } catch (e) {
        if (alive.current) setError(readError(e))
      }
    }
    pending.current = load().finally(() => { pending.current = null })
    return pending.current
  }, [])

  useEffect(() => {
    const timers = previewTimers.current
    alive.current = true
    let timer
    let generation = 0
    function schedule(delay) {
      const current = ++generation
      clearTimeout(timer)
      timer = setTimeout(async () => {
        if (!document.hidden) await refresh()
        if (current === generation) schedule(snapshot.current.jobs.some(j => !j.ended) ? 1000 : 5000)
      }, delay)
    }
    const visible = () => { if (!document.hidden) schedule(0) }
    wake.current = () => schedule(400)
    schedule(0)
    document.addEventListener('visibilitychange', visible)
    return () => {
      alive.current = false
      for (const id of timers) clearTimeout(id)
      timers.clear()
      generation++
      wake.current = () => {}
      clearTimeout(timer)
      document.removeEventListener('visibilitychange', visible)
    }
  }, [refresh])

  const refreshAfterMutation = useCallback(async () => {
    if (pending.current) await pending.current
    await refresh()
  }, [refresh])

  const start = useCallback(async (scope, action, ids, extra = {}) => {
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2, '0')).join('')
    submitted.current.add(id)
    const body = { id, scope, action, ids, ...extra }
    let response = await apiPost('operation-start', body)
    if (response.net) response = await apiPost('operation-start', body)
    if (!response.ok || !response.d.ok) {
      submitted.current.delete(id)
      toast(postError(response), 'err')
      return false
    }
    await refreshAfterMutation()
    wake.current()
    return response.d.job
  }, [refreshAfterMutation])

  const control = useCallback(async (job, command) => {
    if (command === 'stop') {
      const queued = job.bulk || job.action === 'installBatch'
      const message = 'توقف عملیات «' + operationInfo(job).title + '»؟' + (queued ? '\nموارد در صف اجرا نمی‌شوند. مواردی که شروع شده‌اند تا پایان ادامه دارند.' : '')
      if (!await confirmBox(message, 'توقف عملیات')) return
    }
    const r = await apiPost('operation-control', { id: job.id, command })
    if (!r.ok || !r.d.ok) toast(postError(r), 'err')
    await refreshAfterMutation()
  }, [refreshAfterMutation])

  const clearHistory = useCallback(async () => {
    const r = await apiPost('operations-clear', {})
    if (!r.ok || !r.d.ok) throw Error(postError(r))
    await refreshAfterMutation()
  }, [refreshAfterMutation])

  const open = useCallback(id => navigate('operations', () => {
    const hash = id ? '#operation=' + encodeURIComponent(id) : ''
    if (location.hash !== hash) {
      history.pushState(null, '', location.pathname + location.search + hash)
      window.dispatchEvent(new Event('hashchange'))
    }
  }), [navigate])

  return <Context.Provider value={{ ...data, previews, error, refresh, start, control, clearHistory, open }}>{children}</Context.Provider>
}

const actions = {
  ping: { title: 'تست پینگ', icon: 'probe' },
  speed: { title: 'تست سرعت', icon: 'gauge' },
  apply: { title: 'اعمال تیونینگ کرنل', icon: 'tune' },
  revert: { title: 'بازگرداندن تنظیمات کرنل', icon: 'undo' },
  reset: { title: 'ریست ترافیک', icon: 'reset' },
  nodeReset: { title: 'ریست ترافیک', icon: 'reset' },
  deleteNode: { title: 'حذف نود', icon: 'trash' },
  on: { title: 'روشن کردن تونل', icon: 'bolt' },
  off: { title: 'خاموش کردن تونل', icon: 'plugoff' },
  restart: { title: 'راه‌اندازی دوبارهٔ تونل', icon: 'restart' },
  rebuild: { title: 'بازسازی', icon: 'rebuild' },
  createLink: { title: 'ساخت تونل', icon: 'addTunnel' },
  editLink: { title: 'ویرایش تونل', icon: 'pen' },
  deleteLink: { title: 'حذف تونل', icon: 'trash' },
  installBatch: { title: 'افزودن گروهی نودها', icon: 'bulkInstall' },
  install: { title: 'نصب نود', icon: 'addNode' },
  updateAgent: { title: 'به‌روزرسانی ایجنت', icon: 'deploy' },
  updateCore: { title: 'به‌روزرسانی هسته', icon: 'cpu' },
  stage: { title: 'آماده‌سازی هسته', icon: 'download' },
  transfer: { title: 'انتقال نود', icon: 'nodeTransfer' },
  routeApply: { title: 'اعمال مسیر جهت‌دار', icon: 'route' },
  enable: { title: 'روشن کردن مسیر', icon: 'bolt' },
  disable: { title: 'توقف مسیر', icon: 'plugoff' },
}
const genericAction = { title: 'عملیات تونل', icon: 'queue' }

export function operationInfo(job) {
  return actions[job.action] || genericAction
}

export function useDiagnostic(scope, id, revision) {
  const operations = useOperations()
  const row = previewRow(operations.latest[scope]?.[id], id, operations.previews)
  return {
    row: row && (!revision || revision === row.revision) ? row : null,
    start: action => operations.start(scope, action, [id], revision ? { revision } : {}),
  }
}
