import { useCallback, useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import Sidebar from './shell/Sidebar.jsx'
import TopBar from './shell/TopBar.jsx'
import TabBar from './shell/TabBar.jsx'
import ReadinessBar from './shell/ReadinessBar.jsx'
import ConnBar from './shell/ConnBar.jsx'
import CommandPalette from './shell/CommandPalette.jsx'
import { apiGet } from './lib/api.js'
import { LOGS_SEEN_KEY, getLS, setLS } from './lib/storage.js'
import { isDark, toggleTheme } from './lib/theme.js'
import { num } from './lib/num.js'
import { reducedMotion } from './lib/motion.js'
import { getUiInterval, runPageRefresh, setUiInterval } from './lib/poll.js'
import { stopReorder } from './lib/reorder.js'
import { mayLeave } from './lib/leaveGuard.js'
import ToastHost from './components/ToastHost.jsx'
import DialogHost from './components/DialogHost.jsx'
import ErrorBoundary from './components/ErrorBoundary.jsx'
import Reveal from './components/Reveal.jsx'
import { PageSkeleton } from './components/Skeleton.jsx'
import LoadFail from './components/LoadFail.jsx'
import { readError } from './lib/errors.js'
import { T } from './i18n/fa.js'
import { UiConfigProvider } from './state/UiConfigContext.jsx'
import { SummaryProvider } from './state/SummaryContext.jsx'
import { ActsProvider, useActs } from './state/ActsContext.jsx'
import { BulkInstallProvider } from './state/BulkInstallContext.jsx'
import { OperationsProvider } from './state/Operations.jsx'
import NodeJobs from './state/NodeJobs.jsx'
import { HUB_IDS, hasPage, hubFirst, hubOf, hubSize, kindCount, pageComponent } from './pages/index.jsx'

const DEFAULT_INTERVAL = 2000
const HIDDEN_INTERVAL = 4000
const BOOT_INTERVAL = 6000
const READY_RECHECK = 60000
const LOST_AFTER = 2
const PAGE_KEY = 'tnl_page'
const KIND_KEY = 'tnl_kind_'

function urlPage() {
  const hash = new URLSearchParams(location.hash.slice(1))
  if (hash.get('operation')) return 'operations'
  const id = hash.get('page')
  return hasPage(id) || hubOf(id) ? id : ''
}

function firstPage() {
  const saved = urlPage() || getLS(PAGE_KEY)
  return hubOf(saved) || (hasPage(saved) ? saved : 'overview')
}

function firstKinds() {
  const saved = urlPage() || getLS(PAGE_KEY)
  const out = {}
  for (const hub of HUB_IDS) {
    const kind = hubOf(saved) === hub ? saved : getLS(KIND_KEY + hub)
    out[hub] = hubOf(kind) === hub ? kind : hubFirst(hub)
  }
  return out
}

function withKind(prev, kind) {
  const hub = hubOf(kind)
  return hub && prev[hub] !== kind ? { ...prev, [hub]: kind } : prev
}

function Shell() {
  const [page, setPage] = useState(firstPage)
  const [kinds, setKinds] = useState(firstKinds)
  const [summary, setSummary] = useState({ counts: {}, evSeq: '0-0', loaded: false })
  const [unread, setUnread] = useState(0)
  const [dark, setDark] = useState(false)
  const [palette, setPalette] = useState(false)
  const [readiness, setReadiness] = useState(null)
  const [lost, setLost] = useState(null)
  const retry = useRef(() => {})
  const [uiConfig, setUiConfig] = useState(null)
  const [configErr, setConfigErr] = useState('')
  const configRetry = useRef(() => {})
  const { refresh: actsRefresh } = useActs()
  const markLogsRead = useCallback(seq => {
    const [stamp, count] = seq.split('-').map(Number)
    const [oldStamp, oldCount] = (getLS(LOGS_SEEN_KEY) || '0-0').split('-').map(Number)
    if (stamp < oldStamp || (stamp === oldStamp && count < oldCount)) return
    setLS(LOGS_SEEN_KEY, seq)
    setUnread(0)
  }, [])
  const pageRef = useRef(page)
  const readinessRef = useRef(null)
  const readinessSeq = useRef(0)
  const readinessAt = useRef(0)
  const navigated = useRef(!!urlPage())
  const routeHash = useRef(location.hash)
  const kindRef = useRef(kinds)
  kindRef.current = kinds

  pageRef.current = page

  const loadReadiness = useCallback(async (boot) => {
    const mine = ++readinessSeq.current
    let r
    readinessAt.current = Date.now()
    try {
      r = await apiGet('readiness')
    } catch {
      return
    }
    if (mine !== readinessSeq.current) return
    readinessRef.current = r
    setReadiness(r)
    if (boot && !r.ok && !navigated.current) {
      setKinds((prev) => withKind(prev, 'set-upkeep'))
      setPage('settings')
    }
  }, [])

  useEffect(() => stopReorder, [page, kinds])

  useEffect(() => {
    setDark(isDark())
  }, [])

  useEffect(() => {
    let alive = true
    let done = false
    let retry = 0
    const loadConfig = () =>
      apiGet('ui-config')
        .then((cfg) => {
          if (!alive || done) return
          done = true
          clearTimeout(retry)
          setConfigErr('')
          setUiConfig(cfg)
        })
        .catch((e) => {
          if (!alive || done) return
          setConfigErr(readError(e))
          clearTimeout(retry)
          retry = setTimeout(loadConfig, DEFAULT_INTERVAL)
        })
    configRetry.current = () => {
      clearTimeout(retry)
      return loadConfig()
    }
    loadConfig()
    loadReadiness(true)
    return () => {
      alive = false
      clearTimeout(retry)
    }
  }, [loadReadiness])

  useEffect(() => {
    if (readinessRef.current) loadReadiness(false)
  }, [page, loadReadiness])

  useEffect(() => {
    setLS(PAGE_KEY, page)
  }, [page])

  useEffect(() => {
    for (const hub of HUB_IDS) setLS(KIND_KEY + hub, kinds[hub])
  }, [kinds])

  useEffect(() => {
    let alive = true
    let timer = 0
    let ticking = false
    let fails = 0
    let lastOk = 0

    const fetchSummary = async () => {
      const raw = getLS(LOGS_SEEN_KEY)
      let s
      try {
        s = await apiGet('summary?seen=' + encodeURIComponent(raw || '0-0'))
      } catch {
        fails++
        if (alive && fails >= LOST_AFTER) setLost({ last: lastOk })
        return
      }
      if (!alive) return
      fails = 0
      lastOk = Date.now()
      setLost(null)

      const seq = s.ev_seq
      setSummary({
        counts: {
          nodes_total: num(s.nodes_total),
          proxies: num(s.proxies),
          links: num(s.links),
          portfw: num(s.portfw),
          directional: num(s.directional),
          core: num(s.core),
          log_count: num(s.log_count),
        },
        evSeq: seq,
        subnetFree: s.subnet_free || null,
        loaded: true,
      })
      setUiInterval(Math.round(num(s.ui_interval) * 1000))

      if (raw === getLS(LOGS_SEEN_KEY)) setUnread(num(s.log_unread))
    }

    const tick = async () => {
      if (ticking) return
      if (document.hidden) {
        timer = setTimeout(tick, Math.max(getUiInterval(), HIDDEN_INTERVAL))
        return
      }
      ticking = true
      try {
        await fetchSummary()
        if (!alive) return
        if (
          !readinessRef.current ||
          !readinessRef.current.ok ||
          Date.now() - readinessAt.current >= READY_RECHECK
        )
          await loadReadiness(!readinessRef.current)
        if (!alive) return
        await actsRefresh()
        if (!alive) return
        await runPageRefresh()
      } finally {
        ticking = false
      }
      if (!alive) return
      timer = setTimeout(tick, getUiInterval())
    }

    const onVisible = () => {
      if (document.hidden) return
      clearTimeout(timer)
      tick()
    }

    retry.current = () => {
      clearTimeout(timer)
      tick()
    }

    fetchSummary()
    actsRefresh()
    timer = setTimeout(tick, BOOT_INTERVAL)
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      alive = false
      clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [actsRefresh, loadReadiness])

  const navigate = useCallback(async (id, before, operation = '', fromHistory = false) => {
    const allowed = mayLeave(id)
    if (!(typeof allowed === 'boolean' ? allowed : await allowed)) {
      if (fromHistory) history.pushState(null, '', routeHash.current)
      return
    }
    const selected = kindRef.current[id] || id
    const hash = operation ? '#operation=' + encodeURIComponent(operation) : '#page=' + encodeURIComponent(selected)
    if (!fromHistory && location.hash !== hash) history.pushState(null, '', hash)
    routeHash.current = location.hash
    window.dispatchEvent(new Event('tnl-route'))
    if (id === 'operations' && pageRef.current !== id) setLS('tnl_operations_from', pageRef.current)
    if (before) before()
    navigated.current = true
    const hub = hubOf(id)
    if (hub) {
      setKinds((prev) => withKind(prev, id))
      setPage(hub)
      return
    }
    setPage(id)
  }, [])

  useEffect(() => {
    if (!urlPage()) {
      routeHash.current = '#page=' + (kindRef.current[pageRef.current] || pageRef.current)
      history.replaceState(null, '', routeHash.current)
    }
    const follow = () => navigate(urlPage() || 'overview', null, '', true)
    window.addEventListener('popstate', follow)
    return () => window.removeEventListener('popstate', follow)
  }, [navigate])

  const onKind = useCallback(kind => navigate(kind), [navigate])

  const onToggleTheme = useCallback((e) => {
    const swap = () => setDark(toggleTheme())
    if (!e || e.type !== 'click' || !e.detail || !document.startViewTransition || reducedMotion()) {
      swap()
      return
    }
    document.startViewTransition(() => flushSync(swap))
  }, [])

  useEffect(() => {
    const onKey = (e) => {
      if (!((e.ctrlKey || e.metaKey) && (e.code === 'KeyK' || e.key.toLowerCase() === 'k'))) return
      if (palette) {
        e.preventDefault()
        setPalette(false)
        return
      }
      const tag = e.target && e.target.tagName
      if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return
      if (document.querySelector('.modalov:not(.leaving)')) return
      e.preventDefault()
      setPalette(true)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [palette])

  const Page = pageComponent(page) || pageComponent('overview')

  return (
    <OperationsProvider navigate={navigate}>
    <NodeJobs onNavigate={navigate}>
      <div className="shell">
        <Sidebar
          page={page}
          counts={summary.counts}
          unread={unread}
          dark={dark}
          onNavigate={navigate}
          onToggleTheme={onToggleTheme}
        />
        <main className="main">
          <TopBar dark={dark} onToggleTheme={onToggleTheme} />
          <Reveal show={!!lost}>
            <ConnBar
              lost={lost}
              onRetry={() => {
                retry.current()
                if (!uiConfig) configRetry.current()
              }}
            />
          </Reveal>
          <Reveal show={!!readiness && !readiness.ok}>
            <ReadinessBar readiness={readiness} onNavigate={navigate} />
          </Reveal>
          <div id="view" className="pg" key={page}>
            {uiConfig ? (
              <UiConfigProvider value={uiConfig}>
                <SummaryProvider value={{ ...summary, markLogsRead }}>
                  <ErrorBoundary>
                    <Page onNavigate={navigate} kind={kinds[page]} onKind={onKind} />
                  </ErrorBoundary>
                </SummaryProvider>
              </UiConfigProvider>
            ) : configErr ? (
              <LoadFail text={T('boot_load_fail') + ' ' + configErr} onRetry={() => configRetry.current()} />
            ) : (
              <PageSkeleton
                page={page}
                kind={kinds[page]}
                tabs={hubSize(page)}
                count={kindCount(kinds[page])}
                summary={summary}
              />
            )}
          </div>
        </main>
      </div>
      <TabBar page={page} unread={unread} onNavigate={navigate} />
      {palette ? (
        <CommandPalette
          dark={dark}
          onNavigate={navigate}
          onToggleTheme={onToggleTheme}
          onClose={() => setPalette(false)}
        />
      ) : null}
      <ToastHost />
      <DialogHost />
    </NodeJobs>
    </OperationsProvider>
  )
}

export default function App() {
  return (
    <ActsProvider>
      <BulkInstallProvider>
        <Shell />
      </BulkInstallProvider>
    </ActsProvider>
  )
}
