import { useEffect, useState } from 'react'

const state = {}
const listeners = new Set()

export function matchesPageQuery(term, values) {
  const exact = term.length > 1 && term.startsWith('"') && term.endsWith('"')
  const text = exact ? term.slice(1, -1) : term
  return values.some(value => value != null && (exact ? value.toLowerCase() === text : value.toLowerCase().includes(text)))
}

function getPageQuery(page) {
  return state[page] || ''
}

export function setPageQuery(page, value) {
  state[page] = value
  for (const fn of listeners) fn(state)
}

export default function usePageQuery(page) {
  const [query, setLocal] = useState(() => getPageQuery(page))

  useEffect(() => {
    const fn = () => setLocal(getPageQuery(page))
    listeners.add(fn)
    fn()
    return () => listeners.delete(fn)
  }, [page])

  return [query, (value) => setPageQuery(page, value)]
}
