import { useEffect, useRef, useState } from 'react'
import Modal from '../../components/Modal.jsx'
import FormTabs from '../../components/FormTabs.jsx'
import Reveal from '../../components/Reveal.jsx'
import modalLoading from '../../components/ModalLoading.jsx'
import Field from '../../components/Field.jsx'
import Select from '../../components/Select.jsx'
import Icon from '../../components/Icon.jsx'
import IpField from '../../components/IpField.jsx'
import { T } from '../../i18n/fa.js'
import { apiGet, apiPost } from '../../lib/api.js'
import { postError, readError, translateError } from '../../lib/errors.js'
import { alertBox } from '../../lib/dialog.js'
import { toast } from '../../lib/toast.js'
import { initialTunnelNodes, nodeIps, nodeItemsKeeping } from '../../lib/nodes.js'
import { LTR_TEXT } from '../../lib/form.js'
import { PORT_TYPES, TUNNEL_TYPES, subnetDefaultBase, subnetRangeItems } from '../../lib/subnet.js'
import useBusy from '../../lib/useBusy.js'
import { useActs } from '../../state/ActsContext.jsx'
import { useSummary } from '../../state/SummaryContext.jsx'
import { useUiConfig } from '../../state/UiConfigContext.jsx'
import FormMsg from '../../components/FormMsg.jsx'
import SaveLabel from '../../components/SaveLabel.jsx'
import useSaved from '../../lib/useSaved.js'
import PortField from './PortField.jsx'

function TypeExtra({ type, port, onPort }) {
  if (PORT_TYPES.includes(type)) return <PortField type={type} value={port} onChange={onPort} />
  if (type === 'ipsec') {
    return (
      <div className="autonote" style={{ marginBottom: 11 }}>
        <Icon name="shield" />
        <span>{T('ttype_ipsec_note')}</span>
      </div>
    )
  }
  return null
}

function extraKind(type) {
  if (type === 'vxlan' || type === 'ipsec') return type
  return PORT_TYPES.includes(type) ? 'l2' : ''
}

function TypeExtraBox({ type, port, onPort }) {
  const kind = extraKind(type)
  const [shownKind, setShownKind] = useState(kind)
  const [swapped, setSwapped] = useState(false)
  if (kind !== shownKind) {
    setShownKind(kind)
    setSwapped(!!kind && !!shownKind)
  }
  return (
    <Reveal show={!!kind}>
      <div key={kind} className={swapped ? 'tswap' : undefined}>
        <TypeExtra type={type} port={port} onPort={onPort} />
      </div>
    </Reveal>
  )
}

export default function TunnelCreateModal({ initialEnds, onClose, onCreated }) {
  const { subnet_bases: bases } = useUiConfig()
  const [nodes, setNodes] = useState(null)
  const [busy, guard] = useBusy()
  const [saved, markSaved] = useSaved()
  const [aNode, setANode] = useState('')
  const [bNode, setBNode] = useState('')
  const [aIp, setAIp] = useState('')
  const [bIp, setBIp] = useState('')
  const [type, setType] = useState('vxlan')
  const [port, setPort] = useState('')
  const [range, setRange] = useState(() => subnetDefaultBase(bases))
  const [customSubnet, setCustomSubnet] = useState('')
  const [message, setMessage] = useState('')
  const [tab, setTab] = useState('ip')
  const { waitAccepted } = useActs()
  const { subnetFree } = useSummary()
  const mounted = useRef(true)
  const closeRef = useRef(onClose)

  closeRef.current = onClose

  useEffect(() => () => {
    mounted.current = false
  }, [])

  useEffect(() => {
    let alive = true
    apiGet('node-names')
      .then((r) => {
        if (!alive) return
        const pair = initialTunnelNodes(nodeItemsKeeping(r.nodes, []), initialEnds)
        if (!pair) {
          toast(T(initialEnds ? 'bridge_nodes_unavailable' : 'node_min2'), 'err')
          closeRef.current()
          return
        }
        setNodes(r.nodes)
        setANode(pair[0])
        setBNode(pair[1])
      })
      .catch((e) => {
        if (!alive) return
        toast(readError(e), 'err')
        closeRef.current()
      })
    return () => {
      alive = false
    }
  }, [initialEnds])

  if (!nodes) {
    return modalLoading({ icon: 'addTunnel', title: T('add_tunnel_t'), subtitle: T('create_sub'), onClose })
  }

  const items = nodeItemsKeeping(nodes, [])
  const aIps = nodeIps(nodes, aNode)
  const bIps = nodeIps(nodes, bNode)

  const changeType = (next) => {
    setType(next)
    if (customSubnet.trim()) {
      const wantsV6 = next === 'sit'
      if (customSubnet.includes(':') !== wantsV6) setCustomSubnet('')
    }
  }

  const create = async () => {
    if (aNode === bNode) {
      setMessage('')
      setTab('ip')
      alertBox(T('two_diff_nodes'))
      return
    }
    if (range === 'custom' && !customSubnet.trim()) {
      setMessage('')
      setTab('ip')
      alertBox(T('snr_custom_need'))
      return
    }
    const body = {
      a_node: aNode,
      b_node: bNode,
      type,
      a_ip: aIps.length > 1 ? aIp || aIps[0] : '',
      b_ip: bIps.length > 1 ? bIp || bIps[0] : '',
    }
    if (range === 'custom') body.subnet = customSubnet.trim()
    else if (type !== 'sit') body.subnet_base = range
    if (PORT_TYPES.includes(type) && port.trim()) body.port = port.trim()

    setMessage(T('creating_tun'))
    const r = await apiPost('create-tunnel', body)
    if (!(r.ok && r.d.act)) {
      setMessage('')
      alertBox(postError(r))
      return
    }
    const verdict = await waitAccepted(r.d.act, () => mounted.current)
    if (verdict.gone) return
    if (verdict.err || verdict.cancelled) {
      setMessage('')
      alertBox(verdict.cancelled ? T('a_stopped') : translateError(verdict.err) || T('failed'))
      return
    }
    setMessage('')
    if (await markSaved(T('created_ok'))) onClose()
    onCreated(r.d.act)
  }

  const footer = (
    <>
      <button className="primary" disabled={busy} onClick={guard(create)}>
        <SaveLabel busy={busy} saved={saved}>
          {T('create_tun_btn')}
        </SaveLabel>
      </button>
      <button className="ghost" onClick={onClose}>
        {T('cancel')}
      </button>
    </>
  )

  return (
    <Modal protectDraft
      icon="addTunnel"
      title={T('add_tunnel_t')}
      subtitle={T('create_sub')}
      footer={footer}
      onClose={onClose}
    >
      <FormTabs
        tab={tab}
        onTab={setTab}
        panes={{
          ip: (
            <>
              <div className="grid2">
                <Field label={T('src_node')} first>
                  <Select
                    items={items}
                    value={aNode}
                    placeholder={T('src_node')}
                    onChange={(v) => {
                      setANode(v)
                      setAIp('')
                    }}
                  />
                </Field>
                <Field label={T('dst_node')} first>
                  <Select
                    items={items}
                    value={bNode}
                    placeholder={T('dst_node')}
                    onChange={(v) => {
                      setBNode(v)
                      setBIp('')
                    }}
                  />
                </Field>
              </div>

              <div className="grid2" style={{ marginTop: 11 }}>
                <IpField label={T('src_ip')} ips={aIps} value={aIp || aIps[0]} onChange={setAIp} />
                <IpField label={T('dst_ip')} ips={bIps} value={bIp || bIps[0]} onChange={setBIp} />
              </div>

              <Field label={T('local_range')}>
                <Select
                  items={subnetRangeItems(bases, subnetFree, type, range)}
                  value={range}
                  placeholder={T('range')}
                  onChange={setRange}
                />
              </Field>
              <Reveal show={range === 'custom'}>
                <Field label={T('custom_subnet')}>
                  <input
                    className="mono"
                    {...LTR_TEXT}
                    placeholder={T(type === 'sit' ? 'custom_subnet_ph6' : 'custom_subnet_ph')}
                    value={customSubnet}
                    onChange={(e) => setCustomSubnet(e.target.value)}
                  />
                </Field>
              </Reveal>
            </>
          ),
          set: (
            <>
              <Field label={T('tun_type')} first>
                <Select items={TUNNEL_TYPES} value={type} placeholder={T('ttype')} onChange={changeType} />
              </Field>
              <TypeExtraBox type={type} port={port} onPort={setPort} />
            </>
          ),
        }}
      />

      <FormMsg text={message} />
    </Modal>
  )
}
