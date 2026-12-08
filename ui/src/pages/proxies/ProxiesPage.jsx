import { useCallback, useRef, useState } from 'react'
import Icon from '../../components/Icon.jsx'
import LoadBar from '../../components/LoadBar.jsx'
import { SkelHeads, SkelZone, skelCount } from '../../components/Skeleton.jsx'
import LoadFail from '../../components/LoadFail.jsx'
import Toolbar from '../../components/Toolbar.jsx'
import { useSummary } from '../../state/SummaryContext.jsx'
import ProxyCard from './ProxyCard.jsx'
import ProxyModal from './ProxyModal.jsx'
import { T } from '../../i18n/fa.js'
import { apiGet } from '../../lib/api.js'
import usePolledData from '../../lib/usePolledData.js'
import { listBusy } from '../../lib/reorder.js'
import useCardList from '../../lib/useCardList.js'
import usePageQuery, { matchesPageQuery } from '../../lib/pageQuery.js'
import './proxies.css'

export default function ProxiesPage({ active }) {
  const [editing, setEditing] = useState(undefined)
  const [edits, setEdits] = useState({})
  const [query, setQuery] = usePageQuery('proxies')

  const load = useCallback(async (onProgress) => {
    if (listBusy()) return undefined
    const r = await apiGet('proxies', onProgress)
    return r.proxies
  }, [])

  const [list, reload, progress, loadErr] = usePolledData(load, null, active)
  const skel = skelCount(useSummary(), 'proxies')

  const listBox = useRef(null)
  const cardKey = (proxy) => proxy.id + ':' + (edits[proxy.id] || 0)
  const term = query.trim().toLowerCase()
  const matches = term ? list?.filter(proxy => matchesPageQuery(term, [proxy.name, proxy.addr])) : list
  useCardList(listBox, matches?.map(cardKey), query, { hold: listBusy() })

  const saved = (id) => {
    if (id) setEdits((prev) => ({ ...prev, [id]: (prev[id] || 0) + 1 }))
    reload()
  }

  return (
    <>
      <div className="tbtnrow">
        <button className="primary glass" onClick={() => setEditing(null)}>
          <Icon name="addProxy" />
          {T('px_add')}
        </button>
      </div>
      {(query || list?.length > 0) && <Toolbar value={query} placeholder={T('nodes_search')} onSearch={setQuery} />}
      {loadErr ? null : <LoadBar on={list === null} value={progress} />}
      {list === null && !loadErr ? (
        <SkelZone>
          <SkelHeads n={skel} />
        </SkelZone>
      ) : null}
      {list === null && loadErr ? (
        <LoadFail text={T('px_load_fail') + ' ' + loadErr} onRetry={reload} />
      ) : null}
      <div ref={listBox} className="flist">
        {!matches ? null : matches.length ? (
          matches.map((proxy) => (
            <ProxyCard
              key={cardKey(proxy)}
              proxy={proxy}
              onEdit={setEditing}
              onChanged={reload}
            />
          ))
        ) : (
          <div className="card muted empty">{T(term ? 'no_results' : 'px_empty')}</div>
        )}
      </div>

      {editing !== undefined ? (
        <ProxyModal
          proxy={editing}
          onClose={() => setEditing(undefined)}
          onSaved={() => saved(editing && editing.id)}
        />
      ) : null}
    </>
  )
}
