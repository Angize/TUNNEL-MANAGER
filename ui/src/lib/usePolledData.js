import { useCallback, useEffect, useRef, useState } from 'react'
import { setPageRefresh } from './poll.js'
import { sameDeep } from './sameDeep.js'
import { readError } from './errors.js'

export default function usePolledData(load, key, active = true, onLoaded) {
  const [result, setResult] = useState(null)
  const [progress, setProgress] = useState(0)
  const current = useRef({})
  const pending = useRef(null)
  current.current = { key, load, onLoaded }

  const reload = useCallback(() => {
    const { key, load } = current.current
    if (pending.current && pending.current.key === key) return pending.current.run
    const request = { key }
    pending.current = request
    const valid = () => pending.current === request && current.current.key === key
    request.run = (async () => {
      try {
        const value = await load(p => { if (valid()) setProgress(p) })
        if (!valid() || value === undefined) return
        setResult(prev => {
          const data = sameDeep(prev?.key === key ? prev?.data : null, value)
          return prev && prev.key === key && !prev.error && prev.data === data ? prev : { key, data, error: '' }
        })
        current.current.onLoaded?.(value)
      } catch (e) {
        if (valid()) setResult({ key, data: null, error: readError(e) })
      } finally {
        if (pending.current === request) pending.current = null
      }
    })()
    return request.run
  }, [])

  useEffect(() => {
    setProgress(0)
    const timer = key ? setTimeout(reload, 240) : undefined
    if (!timer) reload()
    return () => { clearTimeout(timer); pending.current = null }
  }, [key, reload])

  const wasActive = useRef(active)
  useEffect(() => {
    if (active && !wasActive.current) reload()
    wasActive.current = active
    if (active) return setPageRefresh(reload)
  }, [active, reload])

  const match = result && result.key === key ? result : null
  return [match?.data ?? null, reload, progress, match?.error || '']
}
