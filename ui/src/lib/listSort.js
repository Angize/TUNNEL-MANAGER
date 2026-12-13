import { useCallback, useState } from 'react'
import { T } from '../i18n/fa.js'
import { stopReorder } from './reorder.js'

const MODES = new Set(['manual', 'numberAsc', 'numberDesc', 'alphaAsc', 'alphaDesc', 'createdAsc', 'createdDesc'])
const NATURAL = new Intl.Collator('fa', { numeric: true, sensitivity: 'base' })
const ALPHABETICAL = new Intl.Collator('fa', { sensitivity: 'base' })

export const SORT_OPTIONS = [
  { v: 'manual', label: T('sort_manual'), selectedLabel: T('sort_manual_short') },
  { v: 'numberAsc', label: T('sort_number_asc'), selectedLabel: T('sort_number_asc_short'), sub: T('sort_number_hint') },
  { v: 'numberDesc', label: T('sort_number_desc'), selectedLabel: T('sort_number_desc_short'), sub: T('sort_number_hint') },
  { v: 'alphaAsc', label: T('sort_alpha_asc'), selectedLabel: T('sort_alpha_asc_short') },
  { v: 'alphaDesc', label: T('sort_alpha_desc'), selectedLabel: T('sort_alpha_desc_short') },
  { v: 'createdAsc', label: T('sort_created_asc'), selectedLabel: T('sort_created_asc_short') },
  { v: 'createdDesc', label: T('sort_created_desc'), selectedLabel: T('sort_created_desc_short') },
]

function readMode(key) {
  try {
    const saved = localStorage.getItem(key)
    return MODES.has(saved) ? saved : 'manual'
  } catch {
    return 'manual'
  }
}

export function useListSort(scope) {
  const key = 'tnl:list-sort:' + scope
  const [mode, setMode] = useState(() => readMode(key))
  const update = useCallback((next) => {
    if (!MODES.has(next)) return
    if (next !== 'manual') stopReorder()
    setMode(next)
    try {
      localStorage.setItem(key, next)
    } catch {
      return
    }
  }, [key])
  return [mode, update]
}

export function sortRecords(records, mode, nameOf) {
  if (mode === 'manual') return records
  const descending = mode.endsWith('Desc')
  const compare = mode.startsWith('number') ? NATURAL
    : mode.startsWith('alpha') ? ALPHABETICAL : null
  return records.map((item, index) => ({ item, index })).sort((a, b) => {
    const result = compare
      ? compare.compare(String(nameOf(a.item) || ''), String(nameOf(b.item) || ''))
      : Number(a.item.created || 0) - Number(b.item.created || 0)
    return (descending ? -result : result) || a.index - b.index
  }).map(({ item }) => item)
}
