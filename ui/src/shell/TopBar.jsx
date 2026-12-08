import OperationsButton from '../components/OperationsButton.jsx'
import Icon from '../components/Icon.jsx'
import { T } from '../i18n/fa.js'
import { logout } from '../lib/api.js'

export default function TopBar({ dark, onToggleTheme }) {
  return (
    <div className="mtop">
      <button type="button" className="hb" title={T('nav_logout')} aria-label={T('nav_logout')} onClick={logout}>
        <Icon name="logout" />
      </button>
      <OperationsButton />
      <div className="sbrand">
        <img className="logo" style={{ width: 28, height: 28 }} src="/assets/fleet-mark.svg" alt="" />
        <span>TUNNEL-MANAGER</span>
      </div>
      <button
        type="button"
        className="hb"
        title={T(dark ? 'theme_to_light' : 'theme_to_dark')}
        aria-label={T(dark ? 'theme_to_light' : 'theme_to_dark')}
        onClick={onToggleTheme}
      >
        <Icon name={dark ? 'sun' : 'moon'} />
      </button>
    </div>
  )
}
