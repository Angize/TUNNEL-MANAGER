import { useCallback, useEffect, useRef, useState } from 'react'
import Icon from '../../components/Icon.jsx'
import Toolbar from '../../components/Toolbar.jsx'
import PendingCard from '../../components/PendingCard.jsx'
import LoadBar from '../../components/LoadBar.jsx'
import TabLoading from '../../components/TabLoading.jsx'
import LoadFail from '../../components/LoadFail.jsx'
import TunnelCard from './TunnelCard.jsx'
import TunnelCreateModal from './TunnelCreateModal.jsx'
import TunnelEditModal from './TunnelEditModal.jsx'
import { T } from '../../i18n/fa.js'
import { apiGet, apiPost, NET_TIMEOUT } from '../../lib/api.js'
import { postError } from '../../lib/errors.js'
import { toast } from '../../lib/toast.js'
import { num } from '../../lib/num.js'
import usePolledData from '../../lib/usePolledData.js'
import usePageQuery from '../../lib/pageQuery.js'
import { registerCommand } from '../../lib/pageCommand.js'
import useBulk from '../../lib/useBulk.js'
import { BulkBar, BulkButton, BulkProgress, BulkSheet } from '../../components/Bulk.jsx'
import useCardReorder from '../../lib/useCardReorder.js'
import { listBusy, reorderMode } from '../../lib/reorder.js'
import { sortRecords, useListSort } from '../../lib/listSort.js'
import { TunnelRow, useTunnelCardList } from './TunnelRows.jsx'
import { splitBuilds } from '../../lib/builds.js'
import { useActs } from '../../state/ActsContext.jsx'
import './tunnels.css'

export default function TunnelsPage({ active }) {
  const { actFor, pendingFor, buildCount, refresh: actsRefresh } = useActs()
  const [query, setQuery] = usePageQuery('tunnels')
  const [sortMode, setSortMode] = useListSort('tunnels')
  const [creating, setCreating] = useState(false)
  const [editing, setEditing] = useState(null)
  const [tagOverrides, setTagOverrides] = useState({})

  const load = useCallback(async (onProgress) => {
    if (listBusy()) return undefined
    const r = await apiGet('fleet?kind=tunnels&q=' + encodeURIComponent(query), onProgress)
    return r.links
  }, [query])

  const [list, reload, progress, loadErr] = usePolledData(load, query, active)

  const buildsSeen = useRef(buildCount)

  useEffect(() => {
    if (buildsSeen.current === buildCount) return
    buildsSeen.current = buildCount
    reload()
  }, [buildCount, reload])

  const setTag = useCallback(
    async (link, tag) => {
      const previous = num(link.tag)
      setTagOverrides((prev) => ({ ...prev, [link.id]: tag }))
      const r = await apiPost('link-tag', { id: link.id, tag }, NET_TIMEOUT)
      if (r.ok && r.d.ok) return
      toast(postError(r, 'tag_err'), 'err')
      setTagOverrides((prev) => ({ ...prev, [link.id]: previous }))
    },
    []
  )

  useEffect(() => {
    setTagOverrides((prev) => {
      const next = {}
      for (const [id, tag] of Object.entries(prev)) {
        const got = (list || []).find((x) => x.id === id)
        if (!got || num(got.tag) !== tag) next[id] = tag
      }
      return Object.keys(next).length === Object.keys(prev).length ? prev : next
    })
  }, [list])

  useEffect(() => registerCommand('tunnels:create', () => setCreating(true)), [])

  const afterAction = useCallback(async () => {
    await actsRefresh()
    await reload()
  }, [actsRefresh, reload])

  const pending = pendingFor('tunnels')
  const links = (list || []).map((link) =>
    tagOverrides[link.id] === undefined ? link : { ...link, tag: tagOverrides[link.id] }
  )

  const order = useCardReorder('tunnels', links.map((l) => l.id), afterAction)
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
  const bulk = useBulk({ scope: 'tunnels', list: list === null ? null : ordered, command: 'tunnels:checkall' })
  const bulkExit = bulk.exit

  useEffect(() => {
    if (!active) bulkExit()
  }, [active, bulkExit])

  return (
    <>

      <div className="tbtnrow tunnel-actions">
        <button className="primary glass" onClick={() => setCreating(true)}>
          <Icon name="addTunnel" />
          {T('add_tunnel')}
        </button>
        <BulkButton bulk={bulk} />
      </div>
      <BulkProgress bulk={bulk} />

      <Toolbar value={query} placeholder={T('tun_search')} reorder sort={sortMode} onSort={setSortMode} onSearch={setQuery} />

      {loadErr ? null : <LoadBar on={list === null && progress > 0} value={progress} />}
      {list !== null ? null : loadErr ? (
        <LoadFail text={T('tun_load_fail') + ' ' + loadErr} onRetry={reload} />
      ) : (
        <TabLoading />
      )}
      <div ref={listBox} className="flist tunnel-list" aria-busy={!!waiting}>
        {list === null ? null : builds.shown.length || builds.cards.length ? (
          <>
            {builds.shown.map((link) => (
              <TunnelRow key={link.id} waiting={waiting} link={link}>
                <TunnelCard
                  link={link}
                  act={actFor(link.id)}
                  onEdit={setEditing}
                  onReload={afterAction}
                  onTag={setTag}
                  sel={bulk.selecting ? { picked: bulk.picked.has(link.id), pick: bulk.pick } : null}
                />
              </TunnelRow>
            ))}
            {builds.cards.map((act) => (
              <PendingCard key={'pend_' + act.key} act={act} />
            ))}
            {bulk.selecting ? <div className="bulkpad" /> : null}
          </>
        ) : (
          <div className={'card muted' + (query ? '' : ' empty')}>{query ? T('no_results') : T('tun_empty')}</div>
        )}
      </div>

      {creating ? (
        <TunnelCreateModal onClose={() => setCreating(false)} onCreated={afterAction} />
      ) : null}
      {editing ? (
        <TunnelEditModal link={editing} onClose={() => setEditing(null)} onSaved={afterAction} />
      ) : null}
      <BulkBar bulk={bulk} active={active} />
      <BulkSheet bulk={bulk} links={ordered} />
    </>
  )
}
