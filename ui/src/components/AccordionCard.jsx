import { useEffect, useState } from 'react'
import Grip from './Grip.jsx'
import CardBody from './CardBody.jsx'
import Chevron from './Chevron.jsx'
import { isCardOpen, subscribeOpenCards, toggleCard } from '../lib/openCards.js'
import useDragging from '../lib/useDragging.js'
import { checkable, pressable } from '../lib/keys.js'

export default function AccordionCard({ id, kind, className, head, sel, headerControl, beforeBody, children }) {
  const [open, setOpen] = useState(() => isCardOpen(id))
  const dragging = useDragging(id)

  useEffect(() => subscribeOpenCards(() => setOpen(isCardOpen(id))), [id])

  const controls = sel
    ? checkable('checkbox', sel.picked, () => sel.pick(id))
    : { ...pressable(() => toggleCard(id)), 'aria-expanded': open }
  const heading = <div className="chead" {...controls}>
    {kind && !sel ? <Grip /> : null}
    {head}
    {sel ? null : <Chevron />}
  </div>

  return (
    <div
      className={
        'card ' + (className || '') + (open ? ' open' : '') + (dragging ? ' rdrag' : '')
      }
      data-rid={id}
      data-rk={kind}
    >
      {headerControl ? <div className="controlled-head">{headerControl}{heading}</div> : heading}
      {beforeBody}
      <CardBody open={open}>{children}</CardBody>
    </div>
  )
}
