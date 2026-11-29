import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import LoadBar from '../../components/LoadBar.jsx'
import { SkelGrid, SkelZone, skelCount } from '../../components/Skeleton.jsx'
import LoadFail from '../../components/LoadFail.jsx'
import { useSummary } from '../../state/SummaryContext.jsx'
import useRiseIn from '../../lib/useRiseIn.js'
import Icon from '../../components/Icon.jsx'
import Reveal from '../../components/Reveal.jsx'
import Toolbar from '../../components/Toolbar.jsx'
import Select from '../../components/Select.jsx'
import { Check } from '../../components/Marks.jsx'
import AgentNodeRow from './AgentNodeRow.jsx'
import DownloadProxyCard from './DownloadProxyCard.jsx'
import DeliverySegment from './DeliverySegment.jsx'
import PushFab from './PushFab.jsx'
import UpdateRow from './UpdateRow.jsx'
import usePushJob from './usePushJob.js'
import { coreVersionName } from './versions.js'
import { T, TF } from '../../i18n/fa.js'
import { apiGet, apiPost } from '../../lib/api.js'
import { postError, readError, translateError } from '../../lib/errors.js'
import { alertBox, askBox, confirmBox } from '../../lib/dialog.js'
import { toast } from '../../lib/toast.js'
import { num } from '../../lib/num.js'
import { MAX_POLL_FAILURES, setPageRefresh } from '../../lib/poll.js'
import usePolledData from '../../lib/usePolledData.js'
import './agent.css'

const STAGE_POLL_MS = 400

function mbText(bytes) {
  return (bytes / 1048576).toFixed(1) + ' ' + T('set_u_mb')
}

function Facts({ items }) {
  return (
    <div className="upmeta">
      {items.map((it, i) => (
        <Fragment key={i}>
          {i ? <span className="sep" /> : null}
          <bdi className={it.mono ? 'mono' : undefined}>{it.text}</bdi>
        </Fragment>
      ))}
    </div>
  )
}

function msgKey(value) {
  return value.progress != null ? 'p' : value.cls + '|' + value.text
}

function Message({ value, onCancel }) {
  const key = msgKey(value)
  const firstKey = useRef(key)
  return (
    <div className={'msg ' + value.cls}>
      <div key={key} className={'msgin' + (key !== firstKey.current ? ' sw' : '')}>
        {value.progress != null ? (
          <>
            <div className="pushbar">
              <i style={{ width: value.progress + '%' }} />
            </div>
            <div className="plbl">
              <span>{T('cor_downloading')}</span>
              <b>{value.progress}%</b>
            </div>
            <button type="button" className="ghost" style={{ marginTop: 8 }} onClick={onCancel}>
              <Icon name="xc" />
              {T('cor_dl_cancel')}
            </button>
          </>
        ) : (
          <>
            {value.text}
            {value.check ? <Check /> : null}
          </>
        )}
      </div>
    </div>
  )
}

function MessageSlot({ value, onCancel }) {
  return <Reveal show={!!value}>{value ? <Message value={value} onCancel={onCancel} /> : null}</Reveal>
}

export default function AgentPage() {
  const [agentMeta, setAgentMeta] = useState(null)
  const [versions, setVersions] = useState(null)
  const [staged, setStaged] = useState(null)
  const [coreReady, setCoreReady] = useState({ ready: false, missing: [] })
  const [wanted, setWanted] = useState('')
  const [delivery, setDelivery] = useState({ agent: 'push', core: 'push' })
  const agList = useRef(null)
  const [query, setQuery] = useState('')
  const [agentMsg, setAgentMsg] = useState(null)
  const [gitMsg, setGitMsg] = useState(null)
  const [coreMsg, setCoreMsg] = useState(null)
  const [gitBusy, setGitBusy] = useState(false)
  const [readFail, setReadFail] = useState({ agent: false, core: false })
  const [open, setOpen] = useState({ agent: false, core: false })
  const agentFile = useRef(null)
  const coreFile = useRef(null)
  const mounted = useRef(true)
  const staging = useRef(false)
  const adoptStage = useRef(null)

  const markRead = useCallback((kind, failed) => {
    setReadFail((prev) => (prev[kind] === failed ? prev : { ...prev, [kind]: failed }))
  }, [])

  const loadAgentInfo = useCallback(async () => {
    let info
    try {
      info = await apiGet('agent-info')
    } catch {
      markRead('agent', true)
      return
    }
    markRead('agent', false)
    setAgentMeta(info)
    setDelivery((prev) => ({ ...prev, agent: info.delivery }))
  }, [markRead])

  const loadCoreVersions = useCallback(async () => {
    let r
    try {
      r = await apiGet('core-versions')
    } catch {
      markRead('core', true)
      return
    }
    markRead('core', false)
    setVersions(r.versions)
    setStaged(r.staged)
    setCoreReady({ ready: !!r.ready, missing: r.missing })
    setDelivery((prev) => ({ ...prev, core: r.delivery }))
    setWanted((prev) => {
      if (prev) return prev
      if (r.staged && r.staged.version) return r.staged.version
      const release = r.versions.find((v) => !v.custom)
      return release ? release.id : ''
    })
  }, [markRead])

  const loadNodes = useCallback(
    async (onProgress) => {
      const r = await apiGet('nodes?q=' + encodeURIComponent(query), onProgress)
      return r.nodes
    },
    [query]
  )

  const [nodes, reloadNodes, nodesProgress, nodesErr] = usePolledData(loadNodes, query, false)
  const skel = skelCount(useSummary(), 'nodes_total')

  const refreshAll = useCallback(async () => {
    await Promise.all([loadAgentInfo(), loadCoreVersions(), reloadNodes()])
  }, [loadAgentInfo, loadCoreVersions, reloadNodes])

  const push = usePushJob({ onSettled: refreshAll })

  const adoptPush = push.adopt

  const agentUnknown = agentMeta === null
  const coreUnknown = versions === null

  useEffect(() => {
    refreshAll()
    adoptPush()
  }, [refreshAll, adoptPush])

  useEffect(() => {
    mounted.current = true
    adoptStage.current()
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(
    () =>
      setPageRefresh(() =>
        Promise.all([reloadNodes(), agentUnknown && loadAgentInfo(), coreUnknown && loadCoreVersions()])
      ),
    [reloadNodes, loadAgentInfo, loadCoreVersions, agentUnknown, coreUnknown]
  )

  useRiseIn(agList, nodes !== null)

  const changeDelivery = async (kind, value) => {
    if (delivery[kind] === value) return
    const was = delivery[kind]
    setDelivery((prev) => ({ ...prev, [kind]: value }))
    const r = await apiPost('settings-set', { [kind + '_delivery']: value })
    if (r.ok && r.d.ok) {
      toast(T('set_saved'), 'ok')
      if (kind === 'core') loadCoreVersions()
      return
    }
    setDelivery((prev) => ({ ...prev, [kind]: was }))
    toast(postError(r), 'err')
  }

  const fetchAgentFromGit = async () => {
    setGitBusy(true)
    setGitMsg({ cls: '', text: T('ag_fetching_git') })
    const r = await apiPost('agent-fetch-git', {})
    setGitBusy(false)
    if (!(r.ok && r.d.ok)) {
      setGitMsg(null)
      alertBox(postError(r))
      return
    }
    setGitMsg({
      cls: 'ok',
      check: true,
      text: T('ag_fetched_pre') + r.d.version + ' · ' + r.d.sha256 + T('ag_fetched_post'),
    })
    await refreshAll()
  }

  const uploadAgentFile = (input) => {
    const file = input.files && input.files[0]
    if (!file) return
    input.value = ''
    const reader = new FileReader()
    reader.onload = async () => {
      const code = String(reader.result || '')
      if (!code.trim()) {
        alertBox(T('ag_pick_file_first'))
        return
      }
      setAgentMsg({ cls: '', text: T('ag_checking_saving') })
      const r = await apiPost('agent-upload', { code })
      if (r.ok && r.d.ok) {
        setAgentMsg({ cls: 'ok', text: T('ag_saved_pre') + r.d.version + ' · ' + r.d.sha256 })
        await refreshAll()
        return
      }
      setAgentMsg(null)
      alertBox(postError(r))
    }
    reader.readAsText(file)
  }

  const onlineIds = async () => {
    try {
      const r = await apiGet('node-names')
      return r.nodes.filter((n) => n.online).map((n) => n.id)
    } catch (e) {
      toast(readError(e), 'err')
      return null
    }
  }

  const pushAgent = async (target) => {
    if (agentMeta.none && delivery.agent !== 'github') {
      toast(T('ag_pick_first'), 'err')
      return
    }
    let ids
    if (target === 'all') {
      ids = await onlineIds()
      if (!ids) return
      if (!ids.length) {
        toast(T('ag_no_online'), 'err')
        return
      }
      const ok = await askBox(
        T('ag_confirm_all') + ids.length + T('ag_confirm_all2'),
        T('yes_all')
      )
      if (!ok) return
    } else {
      ids = [target]
    }
    await push.start('update-agent', { ids }, ids)
  }

  const stageLabel = T(delivery.core === 'github' ? 'cor_pick_git' : 'ag_fetch_git')

  const checkCore = async () => {
    setCoreMsg({ cls: '', text: T('cor_checking') })
    const res = await apiPost('core-check', {})
    const d = res.d
    if (!(res.ok && d.ok)) {
      setCoreMsg(null)
      alertBox(postError(res, 'err_github'))
      return
    }
    await loadCoreVersions()
    setCoreMsg({
      cls: 'ok',
      text: !d.count
        ? T('cor_check_none')
        : d.latest === d.staged
          ? T('cor_check_same')
          : d.first_check
            ? TF('cor_check_first', { n: d.count })
            : d.newer
              ? TF('cor_check_new', { b: stageLabel })
              : TF('cor_check_avail', { v: d.latest, b: stageLabel }),
    })
  }

  const stageDone = async (d) => {
    const missing = d.missing
    setCoreMsg({
      cls: missing.length ? '' : 'ok',
      check: !missing.length,
      text:
        T('cor_staged_pre') +
        d.version +
        T(d.meta_only ? 'cor_picked_post' : 'cor_staged_post') +
        (d.arches.length ? ' (' + d.arches.join(', ') + ')' : '') +
        (missing.length ? TF('cor_arch_missing', { a: missing.join('، ') }) : ''),
    })
    await loadCoreVersions()
  }

  const watchStage = async (job) => {
    setCoreMsg({ cls: '', progress: 0 })
    let failures = 0
    for (;;) {
      let r
      try {
        r = await apiGet('core-stage-status')
        failures = 0
      } catch {
        failures += 1
      }
      if (!mounted.current) return
      if (failures === MAX_POLL_FAILURES) {
        setCoreMsg({ cls: '', text: T('cor_dl_lost') })
      }
      if (r && r.job !== job) {
        setCoreMsg(null)
        alertBox(T('cor_dl_gone'))
        return
      }
      if (r && r.done) {
        if (r.error) {
          setCoreMsg(null)
          alertBox(translateError(r.error))
        } else {
          await stageDone(r)
        }
        return
      }
      if (r) setCoreMsg({ cls: '', progress: num(r.pct) })
      await new Promise((done) => setTimeout(done, failures >= MAX_POLL_FAILURES ? 5000 : STAGE_POLL_MS))
    }
  }

  const attachRunning = async () => {
    let status = null
    try {
      status = await apiGet('core-stage-status')
    } catch {
      return false
    }
    if (!mounted.current || !status || status.done || !status.job) return false
    await watchStage(status.job)
    return true
  }

  adoptStage.current = async () => {
    if (staging.current) return
    staging.current = true
    try {
      await attachRunning()
    } finally {
      staging.current = false
    }
  }

  const stageCore = async () => {
    if (staging.current) return
    staging.current = true
    try {
      if (await attachRunning()) return
      if (!mounted.current) return
      const version = wanted || 'latest'
      setCoreMsg({ cls: '', text: T(delivery.core === 'github' ? 'cor_picking' : 'cor_downloading') })
      const res = await apiPost('core-stage', { version })
      if (!mounted.current) return
      if (!(res.ok && res.d.ok)) {
        setCoreMsg(null)
        alertBox(postError(res, 'err_github'))
        return
      }
      if (res.d.done) {
        await stageDone(res.d)
        return
      }
      await watchStage(res.d.job)
    } finally {
      staging.current = false
    }
  }

  const cancelStage = async () => {
    const r = await apiPost('core-stage-cancel', {})
    if (!(r.ok && r.d.ok)) toast(postError(r), 'err')
  }

  const uploadCoreBinary = (input) => {
    const file = input.files && input.files[0]
    if (!file) return
    input.value = ''
    setCoreMsg({ cls: '', text: T('cor_reading_upload') })
    const reader = new FileReader()
    reader.onerror = () => {
      setCoreMsg(null)
      alertBox(T('cor_read_fail'))
    }
    reader.onload = async () => {
      const raw = String(reader.result || '')
      const comma = raw.indexOf(',')
      const res = await apiPost('core-upload', {
        data: comma >= 0 ? raw.slice(comma + 1) : raw,
        name: file.name,
      })
      if (res.ok && res.d.ok) {
        setCoreMsg({
          cls: 'ok',
          check: true,
          text:
            T('cor_bin_saved_pre') +
            file.name +
            ' · ' +
            Math.round(res.d.size / 1024) +
            'KB · ' +
            res.d.sha256 +
            T('cor_bin_saved_post'),
        })
        setWanted('custom')
        await loadCoreVersions()
        return
      }
      setCoreMsg(null)
      alertBox(postError(res))
    }
    reader.readAsDataURL(file)
  }

  const deleteCoreBlob = async () => {
    if (!(await confirmBox(T('cor_del_blob_q'), T('confirm_del')))) return
    setCoreMsg({ cls: '', text: T('cor_deleting') })
    const r = await apiPost('core-delete-blob', {})
    if (!(r.ok && r.d.ok)) {
      setCoreMsg(null)
      alertBox(postError(r))
      return
    }
    setCoreMsg({ cls: 'ok', text: T('cor_del_blob_ok') })
    setWanted((prev) => (prev === 'custom' ? '' : prev))
    await loadCoreVersions()
  }

  const pushCore = (id) => push.start('update-core', wanted ? { ids: [id], version: wanted } : { ids: [id] }, [id])

  const pushCoreAll = async () => {
    if (!wanted) {
      toast(T('ag_pick_ver'), 'err')
      return
    }
    const ids = await onlineIds()
    if (!ids) return
    if (!ids.length) {
      toast(T('ag_no_online'), 'err')
      return
    }
    const ok = await askBox(
      T('ag_confirm_core') + coreVersionName(wanted) + T('ag_confirm_core2') + ids.length + T('ag_confirm_core3'),
      T('yes_all')
    )
    if (!ok) return
    await push.start('update-core', { ids, version: wanted }, ids)
  }

  const agentReady = agentMeta && !agentMeta.none
  const custom = coreUnknown ? null : versions.find((v) => v.custom) || null
  const stagedArch = (staged && staged.arches && staged.arches[0]) || 'amd64'
  const stagedSha = (staged && staged.sha && staged.sha[stagedArch]) || ''
  const stagedSize = (staged && staged.size && staged.size[stagedArch]) || 0
  const pushNodes = (push.state && push.state.nodes) || {}
  const toggle = (kind) => setOpen((prev) => ({ ...prev, [kind]: !prev[kind] }))
  const unknownSub = (kind) => T(readFail[kind] ? 'ag_read_fail' : 'loading')
  const unknownFact = (kind) => T(readFail[kind] ? 'ag_read_retry' : 'loading')
  const agentFacts = agentUnknown
    ? [{ text: unknownFact('agent') }]
    : agentReady
      ? [
          { text: String(agentMeta.sha256 || '').slice(0, 12), mono: true },
          { text: Math.round(num(agentMeta.size) / 1024) + ' ' + T('unit_kb') },
        ]
      : [{ text: T('ag_no_agent_loaded') }]
  const coreName = staged ? staged.version : custom ? T('cor_custom') : ''
  const coreFacts = coreUnknown
    ? [{ text: unknownFact('core') }]
    : staged
      ? [
          stagedSize ? { text: mbText(stagedSize) } : null,
          staged.arches.length ? { text: staged.arches.join(' · ') } : null,
          stagedSha ? { text: String(stagedSha).slice(0, 12), mono: true } : null,
        ].filter(Boolean)
      : custom
        ? [
            custom.size ? { text: mbText(custom.size) } : null,
            custom.sha256 ? { text: custom.sha256, mono: true } : null,
          ].filter(Boolean)
        : [{ text: TF('ag_no_core_staged', { b: stageLabel }) }]

  return (
    <>
      <div className="card opc sc-panel upc upduo">
        <UpdateRow
          icon="agent"
          title={T('ag_lbl_agent')}
          sub={agentUnknown ? unknownSub('agent') : agentReady ? <bdi className="mono">{agentMeta.version}</bdi> : T('ag_empty')}
          state={agentUnknown ? null : agentReady ? { cls: 'ok', text: T('ag_ready') } : { cls: 'na', text: T('ag_empty') }}
          goIcon="deploy"
          goLabel={T('ag_push_all')}
          goDisabled={agentUnknown}
          onGo={() => pushAgent('all')}
          open={open.agent}
          onToggle={() => toggle('agent')}
        >
          <Facts items={agentFacts} />
          <DeliverySegment value={delivery.agent} onChange={(v) => changeDelivery('agent', v)} />
          <div className="oprow">
            <button
              type="button"
              className="ghost tone"
              disabled={gitBusy}
              aria-busy={gitBusy}
              onClick={fetchAgentFromGit}
            >
              {gitBusy ? <span className="bspin ink sm" /> : <Icon name="download" />}
              {T('ag_fetch_git')}
            </button>
            <button className="ghost tone tone-put opfit" onClick={() => agentFile.current.click()}>
              <Icon name="upload" />
              {T('ag_file_btn')}
            </button>
          </div>
        </UpdateRow>
        <MessageSlot value={gitMsg} />
        <MessageSlot value={agentMsg} />

        <div className="updiv" />

        <UpdateRow
          icon="cpu"
          title={T('ag_lbl_core')}
          sub={
            coreUnknown ? (
              unknownSub('core')
            ) : coreName ? (
              <>
                <bdi className={staged ? 'mono' : undefined}>{coreName}</bdi>
                {coreReady.ready ? null : <span className="stw">{' · ' + T('ag_not_ready')}</span>}
              </>
            ) : (
              T('ag_empty')
            )
          }
          state={
            coreUnknown
              ? null
              : coreReady.ready
                ? { cls: 'ok', text: T('ag_ready') }
                : coreName
                  ? { cls: 'warn', text: T('ag_not_ready') }
                  : { cls: 'na', text: T('ag_empty') }
          }
          goIcon="deploy"
          goLabel={T('ag_install_all')}
          goDisabled={coreUnknown}
          onGo={pushCoreAll}
          open={open.core}
          onToggle={() => toggle('core')}
        >
          {coreFacts.length ? <Facts items={coreFacts} /> : null}
          {staged && !coreReady.ready && coreReady.missing.length ? (
            <div className="muted" style={{ fontSize: 12 }}>
              {TF('cor_not_ready', { a: coreReady.missing.join('، ') })}
            </div>
          ) : null}
          <div className="oprow">
            <div className="opsel">
              {!coreUnknown && versions.length ? (
                <Select
                  items={versions.map((v) => ({ v: v.id, label: v.label || v.id }))}
                  value={wanted}
                  placeholder={T('ag_pick_version')}
                  onChange={setWanted}
                />
              ) : (
                <div className="opnote">{coreUnknown ? '—' : T('cor_ver_empty')}</div>
              )}
            </div>
            <button type="button" className="ghost tone tone-check corcheck" onClick={checkCore}>
              <Icon name="redo" />
              {T('cor_check')}
            </button>
          </div>
          <DeliverySegment value={delivery.core} onChange={(v) => changeDelivery('core', v)} />
          <div className="oprow">
            <button type="button" className="ghost tone" onClick={stageCore}>
              <Icon name="download" />
              {stageLabel}
            </button>
            <button className="ghost tone tone-put opfit" onClick={() => coreFile.current.click()}>
              <Icon name="upload" />
              {T('ag_binary')}
            </button>
            {custom ? (
              <button
                type="button"
                className="ghost tone tone-del opdel"
                title={T('cor_del_blob')}
                aria-label={T('cor_del_blob')}
                onClick={deleteCoreBlob}
              >
                <Icon name="trash" />
              </button>
            ) : null}
          </div>
        </UpdateRow>
        <MessageSlot value={coreMsg} onCancel={cancelStage} />

        <input
          type="file"
          accept=".py"
          ref={agentFile}
          style={{ display: 'none' }}
          onChange={(e) => uploadAgentFile(e.target)}
        />
        <input type="file" ref={coreFile} style={{ display: 'none' }} onChange={(e) => uploadCoreBinary(e.target)} />
      </div>

      <DownloadProxyCard />

      <div className="sec" style={{ marginTop: 16 }}>
        <Icon name="server" color="var(--acc-tx)" />
        {T('nodes_fleet')}
      </div>

      <Toolbar value={query} placeholder={T('ag_search')} onSearch={setQuery} />

      {nodesErr ? null : <LoadBar on={nodes === null} value={nodesProgress} />}
      {nodes !== null ? null : nodesErr ? (
        <LoadFail text={T('nodes_load_fail') + ' ' + nodesErr} onRetry={reloadNodes} />
      ) : (
        <SkelZone>
          <SkelGrid n={skel} />
        </SkelZone>
      )}
      <div id="agList" ref={agList}>
        {nodes === null ? null : nodes.length ? (
          nodes.map((node) => (
            <AgentNodeRow
              key={node.id}
              node={node}
              agentMeta={agentMeta}
              agentFromGit={delivery.agent === 'github'}
              staged={staged}
              wanted={wanted}
              customSha={custom ? custom.sha256 : ''}
              status={pushNodes[node.id] || (push.seeded[node.id] ? { state: 'run', pct: 0, step: 'start', si: 0, sn: 1, remote: true } : null)}
              onPushAgent={pushAgent}
              onPushCore={pushCore}
            />
          ))
        ) : (
          <div className="card muted">{T('ag_no_item')}</div>
        )}
      </div>

      <div id="pushFab">
        <PushFab
          state={push.state}
          onPause={() => push.pause(true)}
          onResume={() => push.pause(false)}
          onCancel={push.cancel}
        />
      </div>
    </>
  )
}
