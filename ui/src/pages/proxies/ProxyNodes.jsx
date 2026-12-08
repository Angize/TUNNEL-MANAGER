import { useState } from 'react'
import SearchField from '../../components/SearchField.jsx'
import Reveal from '../../components/Reveal.jsx'
import SwapCascade from '../../components/SwapCascade.jsx'
import { T, TF } from '../../i18n/fa.js'
import { checkable } from '../../lib/keys.js'

function NodeRow({ node, on, proxyId, onToggle }) {
  const other = node.proxy_on && node.proxy_id !== proxyId ? node.proxy_name : ''
  return (
    <div className={'msrow' + (on ? ' sel' : '')} {...checkable('checkbox', on, onToggle)}>
      <span className="mscheck" />
      <span className="mono pxnname">{node.name}</span>
      {other ? <span className="pxother">{TF('px_on_other', { p: other })}</span> : null}
      <span className="mssub">{node.host}</span>
    </div>
  )
}

function NodeList({ proxyId, nodes, picked, onPick }) {
  const [query, setQuery] = useState('')
  if (nodes === false) return <div className="pxnmsg pxnerr">{T('px_nodes_err')}</div>
  if (!nodes.length) return <div className="muted pxnmsg">{T('px_nodes_none')}</div>

  const term = query.trim().toLowerCase()
  const shown = nodes.filter(n => [n.name, n.host].some(v => v?.toLowerCase().includes(term)))
  const selected = shown.filter(n => picked.has(n.id)).length
  const all = shown.length > 0 && selected === shown.length
  const some = selected > 0 && !all
  const toggle = (id) =>
    onPick((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  const toggleAll = () =>
    onPick(prev => {
      const next = new Set(prev)
      for (const n of shown) { if (all) next.delete(n.id); else next.add(n.id) }
      return next
    })

  return (
    <><SearchField type="search" placeholder="جستجوی نام یا آی‌پی نود…" value={query} onValueChange={setQuery} />
    <div className="mslist">
      <div
        className={'msrow pxall' + (all ? ' sel' : some ? ' part' : '')}
        {...checkable('checkbox', all, toggleAll)}
        aria-checked={all ? 'true' : some ? 'mixed' : 'false'}
      >
        <span className="mscheck" />
        <b>{term ? 'انتخاب نتایج جستجو' : T('px_nodes_all')}</b>
        <span className="mssub">
          {selected}/{shown.length}
        </span>
      </div>
      <div className="pxnlist">
        {!shown.length && <p className="muted pxnmsg">نودی پیدا نشد.</p>}
        {shown.map((node) => (
          <NodeRow
            key={node.id}
            node={node}
            on={picked.has(node.id)}
            proxyId={proxyId}
            onToggle={() => toggle(node.id)}
          />
        ))}
      </div>
    </div></>
  )
}

export default function ProxyNodes({ proxyId, nodes, picked, onPick }) {
  return (
    <SwapCascade value={nodes === null}>
      <Reveal show={nodes === null}>
        <div className="muted pxnmsg">{T('px_nodes_loading')}</div>
      </Reveal>
      <Reveal show={nodes !== null}>
        {nodes === null ? null : <NodeList proxyId={proxyId} nodes={nodes} picked={picked} onPick={onPick} />}
      </Reveal>
    </SwapCascade>
  )
}
