import { useCallback, useEffect, useRef, useState } from 'react'
import { askBox, confirmBox } from './dialog.js'
import { toast } from './toast.js'
import { stopReorder } from './reorder.js'
import { closeAllCards } from './openCards.js'
import { registerCommand } from './pageCommand.js'
import { useOperations } from '../state/Operations.jsx'
import { T, TF } from '../i18n/fa.js'

const NAMES_SHOWN = 3

export const BULK_PING = { key: 'ping', icon: 'probe', tone: 'ok' }

export const BULK_ACTIONS = [
  BULK_PING,
  { key: 'restart', icon: 'restart', tone: 'acc', coreOnly: true },
  { key: 'rebuild', icon: 'rebuild', tone: 'tx' },
  { key: 'reset', icon: 'reset', tone: 'gold' },
  { key: 'off', icon: 'plugoff', tone: 'bad', enabled: false },
  { key: 'on', icon: 'bolt', tone: 'ok', enabled: true },
]

export function bulkNames(links) {
  const shown = links.slice(0, NAMES_SHOWN).map((l) => '\u2068' + l.name + '\u2069').join('، ')
  const rest = links.length - NAMES_SHOWN
  return rest > 0 ? shown + TF('bulk_more', { n: rest }) : shown
}

export default function useBulk({ list, command, scope }) {
  const operations = useOperations()
  const sending = useRef(false)
  const [selecting, setSelecting] = useState(false)
  const [picked, setPicked] = useState(() => new Set())
  const [sheet, setSheet] = useState(false)
  const listRef = useRef(list)
  const wanted = useRef(false)
  const pingAll = useRef(null)

  listRef.current = list
  const ids = (list || []).map((l) => l.id)
  const idsKey = ids.join(' ')
  const ready = list !== null

  useEffect(() => {
    if (!ready) return
    const live = new Set(idsKey ? idsKey.split(' ') : [])
    setPicked((prev) => {
      const next = new Set([...prev].filter((id) => live.has(id)))
      return next.size === prev.size ? prev : next
    })
  }, [idsKey, ready])

  const start = useCallback(() => {
    if (sending.current) return
    stopReorder()
    closeAllCards()
    setPicked(new Set())
    setSelecting(true)
  }, [])

  const exit = useCallback(() => {
    setSelecting(false)
    setSheet(false)
    setPicked(new Set())
  }, [])

  const pick = useCallback((id) => {
    setPicked((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const allPicked = ids.length > 0 && ids.every((id) => picked.has(id))

  const pickAll = useCallback(() => {
    const every = (listRef.current || []).map((l) => l.id)
    setPicked((prev) => (every.length && every.every((id) => prev.has(id)) ? new Set() : new Set(every)))
  }, [])

  const execute = async (action, links) => {
    if (sending.current) return
    sending.current = true
    try {
      if (await operations.start(scope, action.key, links.map(link => link.id), { bulk: true })) exit()
    } finally { sending.current = false }
  }

  const perform = async (action) => {
    setSheet(false)
    const links = (listRef.current || []).filter((l) => picked.has(l.id))
    const k = links.length
    if (!k || sending.current) return
    if (action.key !== 'ping') {
      const ask = TF('bulk_q_' + action.key, { k }) + '\n' + bulkNames(links)
      const box = action.tone === 'bad' ? confirmBox : askBox
      if (!(await box(ask, T('bulk_yes_' + action.key)))) return
    }
    await execute(action, links)
  }

  pingAll.current = () => {
    const links = listRef.current || []
    if (!links.length) {
      toast(T('no_tunnel_check'), 'err')
      return
    }
    if (!sending.current) execute(BULK_PING, links)
  }

  useEffect(
    () => command ? registerCommand(command, () => {
      if (listRef.current === null) wanted.current = true
      else pingAll.current()
    }) : undefined,
    [command]
  )

  useEffect(() => {
    if (!wanted.current || !ready) return
    wanted.current = false
    pingAll.current()
  }, [ready])

  return {
    selecting,
    picked: ready ? picked : new Set(),
    jobs: operations.jobs.filter(j => j.scope === scope && j.bulk && !j.ended),
    details: operations.open,
    sheet,
    allPicked,
    count: ids.length,
    start,
    exit,
    pick,
    pickAll,
    perform,
    openSheet: () => setSheet(true),
    closeSheet: () => setSheet(false),
  }
}
