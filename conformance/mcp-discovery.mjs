// Ordinary stdio metadata probes for M1. Run these before any legacy initialize.
export async function checkDiscovery(rpc, check) {
  const modern = '2026-07-28'
  const version = 'io.modelcontextprotocol/protocolVersion'
  const capabilities = 'io.modelcontextprotocol/clientCapabilities'
  const serverInfo = 'io.modelcontextprotocol/serverInfo'
  const params = { _meta: { [version]: modern, [capabilities]: {} } }
  const first = (await rpc('tools/list', params)).result
  check(first?.resultType === 'complete' && Array.isArray(first.tools), 'a modern tools/list must work before discovery or initialize')
  const discovery = (await rpc('server/discover', params)).result
  check(discovery?.resultType === 'complete' && Array.isArray(discovery.supportedVersions) && discovery.supportedVersions.includes(modern) && discovery.capabilities?.tools, 'discovery must advertise the modern revision and tools')
  const identity = discovery._meta?.[serverInfo]
  if (identity !== undefined) check(typeof identity?.name === 'string' && typeof identity.version === 'string', 'provided server identity must name the implementation and version')
  const requested = '2099-01-01'
  const wrong = (await rpc('tools/list', { _meta: { [version]: requested, [capabilities]: {} } })).error
  check(wrong?.code === -32022 && wrong.data?.requested === requested, 'unsupported revision must identify the requested version')
  const offered = wrong.data.supported
  check(Array.isArray(offered) && offered.length === discovery.supportedVersions.length && discovery.supportedVersions.every(v => offered.includes(v)), 'revision error and discovery must list the same supported versions')
  for (const meta of [{ [version]: modern }, { [capabilities]: {} }, { [version]: modern, [capabilities]: [] }]) {
    check((await rpc('server/discover', { _meta: meta })).error?.code === -32602, 'missing or malformed required discovery metadata must return Invalid params')
  }
  const retry = await rpc('tools/call', { ...params, name: 'list_keys', arguments: {} })
  check(retry.result?.resultType === 'complete' && Array.isArray(retry.result.structuredContent?.keys), 'a modern tool call must work independently after a rejected revision')
  return discovery.supportedVersions
}
