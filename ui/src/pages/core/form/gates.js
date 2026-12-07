export function rawPortProfile(form, enums) {
  const ported = enums.raw_ported
  if (ported.includes(form.RawProfile)) return form.RawProfile
  return ported.includes(form.RawProfileDown) ? form.RawProfileDown : ''
}

export function rawPorted(form, enums) {
  return form.Tr === 'raw' && rawPortProfile(form, enums) !== ''
}

export function rawUpPorted(form, enums) {
  return form.Tr === 'raw' && enums.raw_ported.includes(form.RawProfile)
}

export function rawFacadeable(form, enums) {
  return form.Tr === 'raw' && form.RawProfile === form.RawProfileDown && !!enums.raw_facade[form.RawProfile]
}

export function facadeOn(form, enums) {
  return rawFacadeable(form, enums) && !!form.Facade
}

export function dportsOn(form, enums) {
  return rawUpPorted(form, enums) && !facadeOn(form, enums)
}

export function portTriesOn(form, enums) {
  if (form.Tr === 'raw') return rawPorted(form, enums) && !!form.SportRandom
  if (form.Tr === 'ws' && !form.PortRoll) return false
  return enums.tr_rung.includes(form.Tr)
}

export function bandOn(form, enums) {
  if (form.Tr === 'raw') return rawPorted(form, enums) && (!!form.SportRandom || !!form.Sprot)
  return enums.tr_rung.includes(form.Tr)
}

export function sprotLive(form, enums) {
  return rawPorted(form, enums) && !!form.Sprot
}

export function protoVisOn(form) {
  return form.Tr === 'raw' && (form.RawProfile === 'bare' || form.RawProfileDown === 'bare')
}

export function fecDatagram(form) {
  return form.Tr === 'udp' || form.Tr === 'raw'
}

export function wkCarrier(form) {
  return !(fecDatagram(form) && form.Fec)
}

export function wkShared(form) {
  return form.Tr === 'tcp' || form.Tr === 'ws'
}

export function wkClamp(n, max) {
  const value = parseInt(n, 10)
  return value >= 1 && value <= max ? value : 1
}

export function desyncOk(form) {
  return form.Tr === 'raw' || form.Tr === 'tcp' || (form.Tr === 'ws' && form.Cdn === 'ws')
}

export function dsSumOk(form, enums) {
  return form.Tr !== 'raw' || enums.raw_sum.includes(form.RawProfile)
}

export function dsTtlUsed(form) {
  return !(form.Tr === 'raw' && form.DesyncMode === 'badsum')
}

export function cdnDownloadMode(form) {
  return form.DownloadMode || (form.Cdn === 'http' ? 'chunked' : 'stream')
}

export function cdnShapeOn(form) {
  if (directReturnAvailable(form) && form.DirectReturn && form.DirectUpload && cdnDownloadMode(form) === 'chunked') return false
  return form.Tr === 'ws' && (form.Cdn === 'http' || form.Cdn === 'grpc')
}

export function directReturnAvailable(form) {
  return form.Tr === 'ws' && !form.EdgeOn && !form.SelfEch
}

export function cdnShapeApplies(field, cdn, enums) {
  return cdn === 'http' || enums.http_shape_grpc.includes(field.k)
}

export function coverOk(form) {
  return form.Tr === 'tcp' && form.cipher !== 'none'
}

export function wssMandatory(form) {
  return form.Tr === 'ws' && (form.pool.pool || form.Cdn === 'grpc' || form.SelfEch || form.EdgeOn || (directReturnAvailable(form) && form.DirectReturn))
}

export function cdnPathOff(form) {
  return {
    WsTls: true,
    Ech: false,
    EchProxy: false,
    SniSplit: false,
    cdnOwner: '',
    cdnZone: '',
    poolCdn: false,
    cdnEdgeAuto: true,
    wsEdge: '',
    pool: { ...form.pool, pool: false },
  }
}

export function edgeIpCount(form, fronts) {
  return form.edges.reduce((n, e) => {
    const front = (fronts || []).find((f) => f.id === e.node)
    return n + (e.ips.length || (front ? 1 : 0))
  }, 0)
}

export function rotIsDirect(form, enums) {
  return enums.tr_direct.includes(form.Tr)
}

export function rotMulti(form, enums, aIps, bIps) {
  return (aIps.length > 1 || bIps.length > 1) && rotIsDirect(form, enums)
}

export function ctbDefault(profile, enums) {
  return enums.ctb_default.includes(profile)
}
