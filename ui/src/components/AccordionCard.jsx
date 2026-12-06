import { useEffect, useState } from 'react'
import Grip from './Grip.jsx'
import CardBody from './CardBody.jsx'
import Chevron from './Chevron.jsx'
import { isCardOpen, subscribeOpenCards, toggleCard } from '../lib/openCards.js'
import useDragging from '../lib/useDragging.js'
import { pressable } from '../lib/keys.js'

export default function AccordionCard({ id, kind, className, head, headerControl, beforeBody, children }) {
  const [open, setOpen] = useState(() => isCardOpen(id))
  const dragging = useDragging(id)

  useEffect(() => subscribeOpenCards(() => setOpen(isCardOpen(id))), [id])

  const heading = <div className="chead" aria-expanded={open} {...pressable(() => toggleCard(id))}>
    {kind ? <Grip /> : null}
    {head}
    <Chevron />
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
