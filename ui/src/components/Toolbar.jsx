import { useRef, useState, useSyncExternalStore } from 'react'
import { GripIcon } from './Grip.jsx'
import Icon from './Icon.jsx'
import SearchField from './SearchField.jsx'
import Select from './Select.jsx'
import { reorderMode, subscribeReorder, toggleReorder } from '../lib/reorder.js'
import { SORT_OPTIONS } from '../lib/listSort.js'
import { latinNumber } from '../lib/num.js'
import { T } from '../i18n/fa.js'

function SortModeIcon({ mode }) {
  const icon = mode === 'manual' ? 'list'
    : mode.startsWith('number') ? 'sortNumber'
      : mode.startsWith('alpha') ? 'sortAlpha' : 'clock'
  const direction = mode.endsWith('Desc') ? 'sortDesc' : 'sortAsc'

  return (
    <span className="sort-mode-icon">
      <Icon name={icon} />
      {mode === 'manual' ? null : <span className="sort-mode-direction"><Icon name={direction} /></span>}
    </span>
  )
}

export default function Toolbar({ value, placeholder, reorder, sort, onSort, onSearch }) {
  const [text, setText] = useState(value || '')
  const lastValue = useRef(value)
  const sorting = useSyncExternalStore(subscribeReorder, reorderMode)

  if (lastValue.current !== value) {
    lastValue.current = value
    if ((value || '') !== text.trim()) setText(value || '')
  }

  const change = (raw) => {
    const v = latinNumber(raw)
    setText(v)
    onSearch(v.trim())
  }

  const enableManualOrder = () => {
    if (sort !== undefined) onSort('manual')
    toggleReorder()
  }
  const sortLabel = SORT_OPTIONS.find((option) => option.v === sort)?.label || T('sort_order')

  return (
    <div className="toolbar">
      <SearchField placeholder={placeholder} value={text} onValueChange={change} />
      {sort !== undefined && onSort ? (
        <div className="toolbar-sort">
          <Select
            items={SORT_OPTIONS}
            value={sort}
            onChange={onSort}
            placeholder={T('sort_order')}
            triggerContent={<SortModeIcon mode={sort} />}
            title={sortLabel}
            aria-label={T('sort_order') + ': ' + sortLabel}
          />
        </div>
      ) : null}
      {reorder ? (
        <button
          className="reordbtn"
          title={T('reord_t')}
          aria-label={T('reord_t')}
          aria-pressed={sorting}
          onClick={enableManualOrder}
        >
          <GripIcon />
        </button>
      ) : null}
    </div>
  )
}
