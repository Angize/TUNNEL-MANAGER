import { useEffect, useId, useState } from 'react'
import Modal from '../../components/Modal.jsx'
import Field from '../../components/Field.jsx'
import NumberInput from '../../components/NumberInput.jsx'
import SecretInput from '../../components/SecretInput.jsx'
import ProxyNodes from './ProxyNodes.jsx'
import { T } from '../../i18n/fa.js'
import { apiGet, apiPost } from '../../lib/api.js'
import { postError } from '../../lib/errors.js'
import { alertBox } from '../../lib/dialog.js'
import { LTR_TEXT, rangeLabel } from '../../lib/form.js'
import useBusy from '../../lib/useBusy.js'
import useSaved from '../../lib/useSaved.js'
import SaveLabel from '../../components/SaveLabel.jsx'
import { useUiConfig } from '../../state/UiConfigContext.jsx'

export default function ProxyModal({ proxy, onClose, onSaved }) {
  const { limits } = useUiConfig()
  const nodesId = useId()
  const [name, setName] = useState(proxy ? proxy.name : '')
  const [busy, guard] = useBusy()
  const [saved, markSaved] = useSaved()
  const [scheme, setScheme] = useState((proxy && proxy.scheme) || 'socks5')
  const [host, setHost] = useState(proxy ? proxy.host : '')
  const [port, setPort] = useState(proxy ? String(proxy.port) : '')
  const [user, setUser] = useState(proxy ? proxy.user : '')
  const [pass, setPass] = useState('')
  const [nodes, setNodes] = useState(null)
  const [initial, setInitial] = useState(() => new Set())
  const [picked, setPicked] = useState(() => new Set())

  useEffect(() => {
    if (!proxy) return undefined
    let alive = true
    apiGet('nodes')
      .then((r) => {
        if (!alive) return
        const on = new Set(r.nodes.filter((n) => n.proxy_on && n.proxy_id === proxy.id).map((n) => n.id))
        setNodes(r.nodes)
        setInitial(on)
        setPicked(on)
      })
      .catch(() => {
        if (alive) setNodes(false)
      })
    return () => {
      alive = false
    }
  }, [proxy])

  const save = async () => {
    const body = {
      name: name.trim(),
      scheme,
      host: host.trim(),
      port: port.trim(),
      user: user.trim(),
      pass,
    }
    if (proxy) body.id = proxy.id
    if (proxy && Array.isArray(nodes)) {
      body.nodes_on = [...picked].filter((id) => !initial.has(id))
      body.nodes_off = [...initial].filter((id) => !picked.has(id))
    }
    const r = await apiPost(proxy ? 'proxy-edit' : 'proxy-add', body)
    if (r.ok && r.d.ok) {
      if (await markSaved(T(proxy ? 'saved_ok' : 'added_ok'))) onClose()
      onSaved()
    } else {
      alertBox(postError(r))
    }
  }

  const footer = (
    <>
      <button className="primary" disabled={busy} onClick={guard(save)}>
        <SaveLabel busy={busy} saved={saved}>
          {T(proxy ? 'save' : 'add')}
        </SaveLabel>
      </button>
      <button className="ghost" onClick={onClose}>
        {T('cancel')}
      </button>
    </>
  )

  return (
    <Modal protectDraft
      icon={proxy ? 'pen' : 'addProxy'}
      title={T(proxy ? 'px_edit_t' : 'px_add_t')}
      subtitle={proxy ? proxy.name : null}
      footer={footer}
      onClose={onClose}
    >
      <Field label={T('px_name')} first>
        <input maxLength={40} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>

      <div className="authhd" style={{ marginTop: 16 }}>
        <span className="t">{T('px_type')}</span>
        <span className="authseg" role="radiogroup" aria-label={T('px_type')}>
          <button
            type="button"
            role="radio"
            aria-checked={scheme === 'socks5' ? 'true' : 'false'}
            className={scheme === 'socks5' ? 'on' : undefined}
            onClick={() => setScheme('socks5')}
          >
            SOCKS5
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={scheme === 'http' ? 'true' : 'false'}
            className={scheme === 'http' ? 'on' : undefined}
            onClick={() => setScheme('http')}
          >
            HTTP
          </button>
        </span>
      </div>

      <div className="grid2">
        <Field label={T('px_ip')} first>
          <input
            className="mono"
            {...LTR_TEXT}
            value={host}
            onChange={(e) => setHost(e.target.value)}
          />
        </Field>
        <Field label={rangeLabel(T('px_port'), ...limits.port)} first>
          <NumberInput className="mono" value={port} onChange={setPort} />
        </Field>
      </div>

      <div className="grid2">
        <Field label={T('px_user')}>
          <input
            className="phrtl"
            {...LTR_TEXT}
            placeholder={T('px_opt')}
            value={user}
            onChange={(e) => setUser(e.target.value)}
          />
        </Field>
        <Field label={T('px_pass')} hint={proxy && proxy.has_pass ? T('px_pass_keep') : undefined}>
          <SecretInput
            placeholder={proxy && proxy.has_pass ? undefined : T('px_opt')}
            value={pass}
            onChange={setPass}
          />
        </Field>
      </div>

      <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.9, marginTop: 6 }}>
        {T('px_hint')}
      </div>

      {proxy ? (
        <>
          <label id={nodesId}>{T('px_nodes')}</label>
          <div role="group" aria-labelledby={nodesId}>
            <ProxyNodes proxyId={proxy.id} nodes={nodes} picked={picked} onPick={setPicked} />
          </div>
          <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.9, marginTop: 6 }}>
            {T('px_nodes_hint')}
          </div>
        </>
      ) : null}
    </Modal>
  )
}
