import { useCallback, useLayoutEffect, useState } from 'react'
import useCardList from '../../lib/useCardList.js'
import { isCardOpen } from '../../lib/openCards.js'

const ROWS_PER_FRAME = 5

export function TunnelRow({ waiting, link, children }) {
  const [mounted, setMounted] = useState(() => isCardOpen(link.id))
  const register = useCallback(el => {
    if (!el || !waiting) return
    waiting.set(el, () => setMounted(true))
    return () => { waiting.delete(el) }
  }, [waiting])

  if (!waiting || mounted) return children
  return (
    <div ref={register} className="card skhead" aria-hidden="true">
      <span className="hname">{link.name}</span>
    </div>
  )
}

export function useTunnelCardList(box, keys, count, query, active, options) {
  const [pending, setPending] = useState(() => new Map())
  const waiting = count > ROWS_PER_FRAME * 2 && !options.hold ? pending : null
  const order = waiting ? keys?.join('\n') : null

  useLayoutEffect(() => {
    if (!pending || !count) return
    if (!waiting) {
      setPending(null)
      return
    }
    if (!active) return
    let frame
    let rows
    let next
    const prioritize = () => {
      const remaining = Array.from(box.current.children).filter(el => waiting.has(el))
      const visible = remaining.findIndex(el => el.getBoundingClientRect().bottom > 0)
      const first = visible < 0 ? remaining.length : visible
      rows = remaining.slice(first).concat(remaining.slice(0, first).reverse())
      next = 0
    }
    const mount = () => {
      if (!rows) prioritize()
      const end = Math.min(rows.length, next + ROWS_PER_FRAME)
      for (; next < end; next++) waiting.get(rows[next])?.()
      if (next === rows.length) setPending(null)
      else frame = requestAnimationFrame(mount)
    }
    const onScroll = () => { rows = null }
    window.addEventListener('scroll', onScroll, { passive: true })
    frame = requestAnimationFrame(mount)
    return () => {
      cancelAnimationFrame(frame)
      window.removeEventListener('scroll', onScroll)
    }
  }, [box, active, count, order, pending, waiting])

  useCardList(box, waiting ? null : keys, query, { ...options, enter: count <= ROWS_PER_FRAME * 2 })
  return waiting
}
