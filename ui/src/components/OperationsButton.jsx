import Icon from './Icon.jsx'
import { useOperations } from '../state/Operations.jsx'

export default function OperationsButton({ desktop, active }) {
  const { jobs, open } = useOperations()
  const n = jobs.filter(j => j.state === 'run').length
  return <button type="button" className={desktop ? 'navi op-shortcut' + (active ? ' on' : '') : 'hb op-shortcut'}
    aria-current={active ? 'page' : undefined} aria-label={'عملیات، ' + n + ' در حال اجرا'} title="عملیات" onClick={() => open()}>
    <Icon name="queue" />{desktop && <span>عملیات</span>}{n > 0 && <b>{n}</b>}
  </button>
}
