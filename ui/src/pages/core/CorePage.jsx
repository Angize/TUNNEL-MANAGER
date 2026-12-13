import { useCallback, useEffect, useRef, useState } from 'react'
import Icon from '../../components/Icon.jsx'
import Toolbar from '../../components/Toolbar.jsx'
import PendingCard from '../../components/PendingCard.jsx'
import LoadBar from '../../components/LoadBar.jsx'
import TabLoading from '../../components/TabLoading.jsx'
import LoadFail from '../../components/LoadFail.jsx'
import CoreCard from './CoreCard.jsx'
import CoreFormModal from './form/CoreFormModal.jsx'
import { edgePool, tagClassForFamily } from './carrier.js'
import { T } from '../../i18n/fa.js'
import { apiGet, apiPost, NET_TIMEOUT } from '../../lib/api.js'
import { postError } from '../../lib/errors.js'
import { registerCommand } from '../../lib/pageCommand.js'
import useBulk from '../../lib/useBulk.js'
import { BulkBar, BulkButton, BulkProgress, BulkSheet } from '../../components/Bulk.jsx'
import { toast } from '../../lib/toast.js'
import { num } from '../../lib/num.js'
import usePolledData from '../../lib/usePolledData.js'
import usePageQuery from '../../lib/pageQuery.js'
import useCardReorder from '../../lib/useCardReorder.js'
import { listBusy, reorderMode } from '../../lib/reorder.js'
import { TunnelRow, useTunnelCardList } from '../tunnels/TunnelRows.jsx'
import { splitBuilds } from '../../lib/builds.js'
import { sortRecords, useListSort } from '../../lib/listSort.js'
import { useActs } from '../../state/ActsContext.jsx'
import './core.css'

export default function CorePage({ active }) {
  const { actFor, pendingFor, buildCount, refresh: actsRefresh } = useActs()
  const [query, setQuery] = usePageQuery('core')
  const [sortMode, setSortMode] = useListSort('core')
  const [tagOverrides, setTagOverrides] = useState({})
  const [edges, setEdges] = useState({})
  const [editing, setEditing] = useState(null)
  const mounted = useRef(true)
  const polledIds = useRef(new Set())
  const edgeFlight = useRef(new Set())

  const pollEdges = useCallback((links) => {
    const pooled = (links || []).filter((l) => edgePool(l) && l.enabled !== false)
    const polled = new Set(pooled.map((l) => l.id))
    polledIds.current = polled
    setEdges((prev) =>
      Object.keys(prev).every((id) => polled.has(id))
        ? prev
        : Object.fromEntries(Object.entries(prev).filter(([id]) => polled.has(id)))
    )
    for (const link of pooled) {
      if (edgeFlight.current.has(link.id)) continue
      edgeFlight.current.add(link.id)
      apiPost('edge-status', { id: link.id }).then((r) => {
        edgeFlight.current.delete(link.id)
        if (!mounted.current || !polledIds.current.has(link.id) || !(r.ok && r.d.ok)) return
        const active = r.d.pool ? String(r.d.active || '') : ''
        setEdges((prev) => (prev[link.id] === active ? prev : { ...prev, [link.id]: active }))
      })
    }
  }, [])

  const load = useCallback(async (onProgress) => {
    if (listBusy()) return undefined
    const r = await apiGet('fleet?kind=core&q=' + encodeURIComponent(query), onProgress)
    return r.links
  }, [query])

  const [list, reload, progress, loadErr] = usePolledData(load, query, active, pollEdges)

  const buildsSeen = useRef(buildCount)

  useEffect(() => {
    if (buildsSeen.current === buildCount) return
    buildsSeen.current = buildCount
    reload()
  }, [buildCount, reload])

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const setTag = useCallback(async (link, tag) => {
    const previous = num(link.tag)
    setTagOverrides((prev) => ({ ...prev, [link.id]: tag }))
    const r = await apiPost('link-tag', { id: link.id, tag }, NET_TIMEOUT)
    if (r.ok && r.d.ok) return
    toast(postError(r, 'tag_err'), 'err')
    setTagOverrides((prev) => ({ ...prev, [link.id]: previous }))
  }, [])

  useEffect(() => registerCommand('core:create', () => setEditing({})), [])

  const closeForm = useCallback(() => setEditing(null), [])

  const afterAction = useCallback(async () => {
    await actsRefresh()
    await reload()
  }, [actsRefresh, reload])

  const pending = pendingFor('core')
  const links = (list || []).map((link) =>
    tagOverrides[link.id] === undefined ? link : { ...link, tag: tagOverrides[link.id] }
  )

  const order = useCardReorder('core', links.map((l) => l.id), afterAction)
  const byId = new Map(links.map((l) => [l.id, l]))
  const manualOrder = order.map((id) => byId.get(id)).filter(Boolean)
  const ordered = sortRecords(manualOrder, sortMode, (link) => link.name)
  const builds = splitBuilds(pending, ordered)
  const listBox = useRef(null)
  const waiting = useTunnelCardList(
    listBox,
    list === null ? null : [...builds.shown.map((l) => l.id), ...builds.cards.map((a) => 'pend_' + a.key)],
    builds.shown.length,
    query,
    active,
    { hold: reorderMode() || listBusy(), slides: (key) => !key.startsWith('pend_') }
  )
  const bulk = useBulk({ scope: 'core', list: list === null ? null : ordered, command: 'core:checkall' })
  const bulkExit = bulk.exit

  useEffect(() => {
    if (!active) bulkExit()
  }, [active, bulkExit])

  return (
    <>

      <div className="tbtnrow tunnel-actions">
        <button className="primary glass" onClick={() => setEditing({})}>
          <Icon name="addCore" />
          {T('core_add')}
        </button>
        <BulkButton bulk={bulk} />
      </div>
      <BulkProgress bulk={bulk} />

      <Toolbar value={query} placeholder={T('core_search')} reorder sort={sortMode} onSort={setSortMode} onSearch={setQuery} />

      {loadErr ? null : <LoadBar on={list === null && progress > 0} value={progress} />}
      {list !== null ? null : loadErr ? (
        <LoadFail text={T('core_load_fail') + ' ' + loadErr} onRetry={reload} />
      ) : (
        <TabLoading />
      )}
      <div ref={listBox} className="flist tunnel-list" aria-busy={!!waiting}>
        {list === null ? null : builds.shown.length || builds.cards.length ? (
          <>
            {builds.shown.map((link) => (
              <TunnelRow key={link.id} waiting={waiting} link={link}>
                <CoreCard
                  link={link}
                  act={actFor(link.id)}
                  activeEdge={edges[link.id] || ''}
                  onEdit={setEditing}
                  onReload={afterAction}
                  onTag={setTag}
                  sel={bulk.selecting ? { picked: bulk.picked.has(link.id), pick: bulk.pick } : null}
                />
              </TunnelRow>
            ))}
            {builds.cards.map((act) => (
              <PendingCard key={'pend_' + act.key} act={act} tagClass={tagClassForFamily} />
            ))}
            {bulk.selecting ? <div className="bulkpad" /> : null}
          </>
        ) : (
          <div className={'card muted' + (query ? '' : ' empty')}>{query ? T('no_results') : T('core_empty')}</div>
        )}
      </div>

      {editing ? (
        <CoreFormModal
          link={editing.id ? editing : null}
          onClose={closeForm}
          onDone={afterAction}
        />
      ) : null}
      <BulkBar bulk={bulk} active={active} />
      <BulkSheet bulk={bulk} links={ordered} core />
    </>
  )
}
