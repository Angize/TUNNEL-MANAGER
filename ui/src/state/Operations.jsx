import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { apiGet, apiPost } from '../lib/api.js'
import { postError, readError } from '../lib/errors.js'
import { confirmBox } from '../lib/dialog.js'
import { toast } from '../lib/toast.js'
import { TF, T } from '../i18n/fa.js'
import { runPageRefresh } from '../lib/poll.js'

const Context = createContext(null)
const empty = { jobs: [], latest: {}, version: '' }

export function useOperations() {
  return useContext(Context)
}

export function OperationsProvider({ children, navigate }) {
  const [data, setData] = useState(empty)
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
      generation++
      wake.current = () => {}
      clearTimeout(timer)
      document.removeEventListener('visibilitychange', visible)
    }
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
    if (pending.current) await pending.current
    await refresh()
    wake.current()
    return response.d.job
  }, [refresh])

  const control = useCallback(async (job, command) => {
    if (command === 'stop') {
      const queued = job.bulk || job.action === 'installBatch'
      const message = 'توقف عملیات «' + operationTitle(job) + '»؟' + (queued ? '\nموارد در صف اجرا نمی‌شوند. مواردی که شروع شده‌اند تا پایان ادامه دارند.' : '')
      if (!await confirmBox(message, 'توقف عملیات')) return
    }
    const r = await apiPost('operation-control', { id: job.id, command })
    if (!r.ok || !r.d.ok) toast(postError(r), 'err')
    if (pending.current) await pending.current
    await refresh()
  }, [refresh])

  const open = useCallback(id => navigate('operations', () => {
    const hash = id ? '#operation=' + encodeURIComponent(id) : ''
    if (location.hash !== hash) {
      history.pushState(null, '', location.pathname + location.search + hash)
      window.dispatchEvent(new Event('hashchange'))
    }
  }), [navigate])

  return <Context.Provider value={{ ...data, error, refresh, start, control, open }}>{children}</Context.Provider>
}

const titles = {
  ping: 'تست پینگ', speed: 'تست سرعت', apply: 'اعمال تیونینگ کرنل', revert: 'بازگرداندن تنظیمات کرنل',
  reset: 'ریست ترافیک', nodeReset: 'ریست ترافیک', deleteNode: 'حذف نود', on: 'روشن کردن تونل',
  off: 'خاموش کردن تونل', restart: 'راه‌اندازی دوبارهٔ تونل', rebuild: 'بازسازی', createLink: 'ساخت تونل',
  editLink: 'ویرایش تونل', deleteLink: 'حذف تونل', installBatch: 'افزودن گروهی نودها', install: 'نصب نود',
  updateAgent: 'به‌روزرسانی ایجنت', updateCore: 'به‌روزرسانی هسته', stage: 'آماده‌سازی هسته',
  transfer: 'انتقال نود', routeApply: 'اعمال مسیر جهت‌دار', enable: 'روشن کردن مسیر', disable: 'توقف مسیر',
}
export function operationTitle(job) {
  return titles[job.action] || 'عملیات تونل'
}

export function useDiagnostic(scope, id, revision) {
  const operations = useOperations()
  const row = operations.latest[scope]?.[id]
  return {
    row: row && (!revision || revision === row.revision) ? row : null,
    start: action => operations.start(scope, action, [id], revision ? { revision } : {}),
  }
}
