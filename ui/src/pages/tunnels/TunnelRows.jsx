import { useCallback, useLayoutEffect, useState } from 'react'
import { flushSync } from 'react-dom'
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
  return <div ref={register} className="card tunnel-slot" aria-hidden="true" />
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
    const root = box.current
    const reveal = el => {
      const mount = waiting.get(el)
      if (!mount) return
      waiting.delete(el)
      mount()
    }
    const visibleSlots = () => {
      const slots = []
      const rows = root.children
      const slot = waiting.keys().next().value
      if (!slot) return slots
      const minTop = -slot.offsetHeight
      let low = 0
      let high = rows.length
      while (low < high) {
        const mid = (low + high) >>> 1
        if (rows[mid].getBoundingClientRect().top < minTop) low = mid + 1
        else high = mid
      }
      for (let i = low; i < rows.length; i++) {
        const row = rows[i]
        if (row.getBoundingClientRect().top >= window.innerHeight) break
        if (waiting.has(row)) slots.push(row)
      }
      return slots
    }
    const mount = () => {
      let count = 0
      for (const el of waiting.keys()) {
        reveal(el)
        if (++count === ROWS_PER_FRAME) break
      }
      if (!waiting.size) setPending(null)
      else frame = requestAnimationFrame(mount)
    }
    const onScroll = () => {
      const slots = visibleSlots()
      if (slots.length) flushSync(() => slots.forEach(reveal))
    }
    visibleSlots().forEach(reveal)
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
