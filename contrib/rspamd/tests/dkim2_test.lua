-- Copyright 2026 Christian Roessner
-- SPDX-License-Identifier: Apache-2.0

local plugin_path = assert(arg[1], 'plugin path is required')
package.path = plugin_path:gsub('/dkim2/[^/]+%.lua$', '/?.lua;') .. package.path
local expected_endpoint = arg[2] or 'http://127.0.0.1:8080/v1/process'
local expected_transport = arg[3] or 'loopback'
local expected_server_name = arg[4]
local pending_response
local pending_code = 200
local last_request
local last_encoded_message
local callback

local function contains(values, expected)
  for _, value in ipairs(values) do
    if value == expected then
      return true
    end
  end
  return false
end

local function response(state, verdict, replay, actions)
  local policy_reason = ({
    accept = 'protocol_pass', continue = 'protocol_pass', reject = 'protocol_fail',
    tempfail = 'protocol_temperror',
  })[verdict]
  return {
    api_version = 'v1',
    draft = 'draft-ietf-dkim-dkim2-spec-11',
    verification = {
      state = state, primary_reason = 'none', scope = 'current',
      historical_content = 'not_evaluated', historical_signatures = 'not_evaluated',
      custody_structure = 'not_evaluated',
      checks = { { class = 'protocol', reason = 'none' } }, signature_sets = {},
    },
    authentication = { state = state, primary_reason = 'none' },
    policy = {
      mode = 'strict', verdict = verdict, primary_reason = policy_reason,
      feedback = { requested = false, relay_required = false, history_coverage = 'not_evaluated' },
      findings = { { reason = policy_reason, severity = 'info' } },
    },
    replay = { class = replay },
    disposition = verdict,
    actions = actions or {},
  }
end

local function new_task(headers, full_headers, bare_envelope, content)
  local task = {
    headers = headers or {},
    full_headers = full_headers or {},
    symbols = {},
    alterations = nil,
    pre_result = nil,
  }

  function task:has_header(name)
    return self.headers[name] == true
  end

  function task:get_content()
    return content or 'From: sender@example.test\r\n\r\nbody\r\n'
  end

  function task:get_header_full(name)
    return self.full_headers[name]
  end

  function task:get_from()
    return { { raw = bare_envelope and 'sender@example.test' or '<sender@example.test>' } }
  end

  function task:get_recipients()
    if bare_envelope then
      return { { raw = 'first@example.test' }, { raw = 'second@example.test' } }
    end
    return { { raw = '<first@example.test>' }, { raw = '<second@example.test>' } }
  end

  function task:insert_result(symbol)
    self.symbols[#self.symbols + 1] = symbol
  end

  function task:set_pre_result(action, message, module)
    self.pre_result = { action = action, message = message, module = module }
  end

  return task
end

package.preload.rspamd_logger = function()
  return { errx = function() end, infox = function() end }
end

package.preload.lua_util = function()
  return { disable_module = function(_, reason) error('module disabled: ' .. reason) end }
end

package.preload.rspamd_util = function()
  return {
    encode_base64 = function(value)
      if #value == 32 then
        return 'eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg='
      end
      last_encoded_message = value
      return 'ZW5jb2RlZC1tZXNzYWdl'
    end,
    is_valid_utf8 = function() return true end,
  }
end

package.preload.lua_mime = function()
  return {
    modify_headers = function(task, alterations)
      task.alterations = alterations
    end,
  }
end

package.preload.lua_auth_results = function()
  return {
    get_ar_hostname = function(value)
      return value and value:match('^([a-z0-9.-]+)%s*;') or nil
    end,
  }
end

package.preload.ucl = function()
  return {
    parser = function()
      return {
        parse_string = function() return true end,
        get_object = function() return pending_response end,
      }
    end,
    to_format = function(value)
      last_request = value
      return '{}'
    end,
  }
end

package.preload.rspamd_http = function()
  return {
    request = function(request)
      assert(request.url == expected_endpoint)
      assert(request.no_ssl_verify == false)
      assert(request.headers['X-DKIM2-Capability'] ==
        'eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg')
      if pending_code == 204 then
        request.callback(nil, 204, '')
      else
        request.callback(nil, pending_code, '{}')
      end
      return true
    end,
  }
end

local original_open = io.open
io.open = function(path, mode)
  assert(path == '/protected/process-capability')
  assert(mode == 'rb')
  local reads = 0
  return {
    read = function()
      reads = reads + 1
      if reads == 1 then
        return string.rep('x', 32)
      end
      return nil
    end,
    close = function() end,
  }
end

rspamd_config = {
  get_all_opt = function()
    return {
      enabled = true,
      endpoint = expected_endpoint,
      transport = expected_transport,
      server_name = expected_server_name,
      capability_file = '/protected/process-capability',
      timeout = 2,
      max_response_bytes = 262144,
      failure_mode = 'tempfail',
      authserv_id = 'mx.example.test',
      tenant = 'tenant-a',
    }
  end,
  register_symbol = function(_, definition)
    if definition.name == 'DKIM2_CHECK' then
      callback = definition.callback
      return 1
    end
    return 2
  end,
}

local verifier = assert(loadfile(plugin_path))()
assert(verifier.configure(rspamd_config:get_all_opt('dkim2')))
io.open = original_open
verifier.register(rspamd_config)
assert(type(callback) == 'function')

local unsigned = new_task()
callback(unsigned)
assert(contains(unsigned.symbols, 'DKIM2_NOT_APPLICABLE'))
assert(last_request == nil)

pending_response = response('PASS', 'accept', 'first_seen', {
  {
    type = 'add_header',
    name = 'Authentication-Results',
    value = 'mx.example.test; dkim2=pass',
  },
})
local accepted = new_task({ ['Message-Instance'] = true }, {
  ['Authentication-Results'] = {
    { decoded = 'mx.example.test; dkim2=fail' },
    { decoded = 'foreign.example; dkim=pass' },
  },
})
callback(accepted)
assert(last_request.message.fidelity == 'raw_rfc5322')
assert(last_encoded_message == 'From: sender@example.test\r\n\r\nbody\r\n')
assert(last_request.smtp.mail_from == '<sender@example.test>')
assert(last_request.smtp.rcpt_to[1] == '<first@example.test>')
assert(last_request.smtp.rcpt_to[2] == '<second@example.test>')

local lf_only = new_task(
  { ['Message-Instance'] = true }, nil, false,
  'From: sender@example.test\nSubject: restored\n\nbody\n')
callback(lf_only)
assert(lf_only.pre_result == nil)
assert(last_encoded_message ==
  'From: sender@example.test\r\nSubject: restored\r\n\r\nbody\r\n')

local mixed_endings = new_task(
  { ['Message-Instance'] = true }, nil, false,
  'From: sender@example.test\r\nSubject: normalized\n\r\nbody\r\n')
callback(mixed_endings)
assert(mixed_endings.pre_result == nil)
assert(last_encoded_message ==
  'From: sender@example.test\r\nSubject: normalized\r\n\r\nbody\r\n')

local bare_cr = new_task(
  { ['Message-Instance'] = true }, nil, false,
  'From: sender@example.test\rSubject: ambiguous\r\rbody')
callback(bare_cr)
assert(bare_cr.pre_result.action == 'soft reject')
assert(contains(bare_cr.symbols, 'DKIM2_SERVICE_ERROR'))
assert(last_request.reporting.authserv_id == 'mx.example.test')
assert(last_request.context.tenant == 'tenant-a')
assert(accepted.pre_result == nil)
assert(contains(accepted.symbols, 'DKIM2_PASS'))
assert(contains(accepted.symbols, 'DKIM2_REPLAY_FIRST_SEEN'))
-- Draft-07 removed donotmodify and donotexplode, so no symbols derive from them.
for _, symbol in ipairs(accepted.symbols) do
  assert(not symbol:find('DONOT', 1, true))
end
assert(#accepted.alterations.remove['Authentication-Results'] == 1)
assert(accepted.alterations.remove['Authentication-Results'][1] == 1)
assert(accepted.alterations.add['Authentication-Results'].value ==
  'mx.example.test; dkim2=pass')

local bare_envelope = new_task({ ['Message-Instance'] = true }, nil, true)
callback(bare_envelope)
assert(bare_envelope.pre_result == nil)
assert(last_request.smtp.mail_from == '<sender@example.test>')
assert(last_request.smtp.rcpt_to[1] == '<first@example.test>')
assert(last_request.smtp.rcpt_to[2] == '<second@example.test>')

pending_response = response('FAIL', 'reject', 'replayed')
pending_response.verification.state = 'PASS'
pending_response.authentication.primary_reason = 'duplicate_message_without_exploded'
local rejected = new_task({ ['DKIM2-Signature'] = true })
callback(rejected)
assert(rejected.pre_result.action == 'reject')
assert(contains(rejected.symbols, 'DKIM2_REPLAYED'))

-- A passing direct i=1-only delivery is outside Draft-09 replay counting.
pending_response = response('PASS', 'accept', 'not_eligible', {
  { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=pass' },
})
local direct_delivery = new_task({ ['DKIM2-Signature'] = true })
callback(direct_delivery)
assert(contains(direct_delivery.symbols, 'DKIM2_PASS'))
assert(contains(direct_delivery.symbols, 'DKIM2_REPLAY_NOT_ELIGIBLE'))
assert(not contains(direct_delivery.symbols, 'DKIM2_SERVICE_ERROR'))

-- Only explicit partial chain coverage may carry a LOCALPASS report.
pending_response = response('LOCALPASS', 'accept', 'not_checked', {
  { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=localpass' },
})
pending_response.verification.scope = 'chain'
pending_response.verification.historical_content = 'partial'
pending_response.verification.historical_signatures = 'complete'
pending_response.policy.primary_reason = 'protocol_localpass'
pending_response.policy.findings[1].reason = 'protocol_localpass'
local partial = new_task({ ['Message-Instance'] = true })
callback(partial)
assert(contains(partial.symbols, 'DKIM2_LOCALPASS'))
assert(not contains(partial.symbols, 'DKIM2_PASS'))
pending_response.replay.class = 'first_seen'
local forged = new_task({ ['Message-Instance'] = true })
callback(forged)
assert(contains(forged.symbols, 'DKIM2_SERVICE_ERROR'))

-- A skipped replay beside PASS/accept is an incoherent daemon response.
pending_response = response('PASS', 'accept', 'not_checked', {
  { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=pass' },
})
local skipped_after_pass = new_task({ ['DKIM2-Signature'] = true })
callback(skipped_after_pass)
assert(contains(skipped_after_pass.symbols, 'DKIM2_SERVICE_ERROR'))

pending_response = response('PASS', 'reject', 'first_seen')
local policy_rejected = new_task({ ['DKIM2-Signature'] = true })
callback(policy_rejected)
assert(policy_rejected.pre_result.action == 'reject')
assert(contains(policy_rejected.symbols, 'DKIM2_PASS'))
assert(contains(policy_rejected.symbols, 'DKIM2_POLICY_REJECT'))

pending_response = response('PASS', 'accept', 'first_seen')
-- The removed Draft-06 policy member is an unknown key and fails closed.
pending_response.policy.do_not_modify = 'not_requested'
local unknown_policy_state = new_task({ ['DKIM2-Signature'] = true })
callback(unknown_policy_state)
assert(unknown_policy_state.pre_result.action == 'soft reject')
assert(contains(unknown_policy_state.symbols, 'DKIM2_SERVICE_ERROR'))

local projected = response('PASS', 'continue', 'first_seen', {
  { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=pass' },
})
projected.verification.primary_reason = 'none'
projected.verification.scope = 'chain'
projected.verification.historical_content = 'complete'
projected.verification.historical_signatures = 'complete'
projected.verification.custody_structure = 'nd_links_evaluated'
projected.policy.mode = 'strict'
projected.policy.primary_reason = 'protocol_pass'
projected.verifier_projection = {
  schema = 'dkim2.verifier-projection.v1',
  draft = 'draft-ietf-dkim-dkim2-spec-11',
  binding_algorithm = 'sha-256',
  binding = string.rep('A', 43) .. '=',
  hops = {
    {
      sequence = '1', message_instance = '1', hop_binding = string.rep('B', 43) .. '=',
      signer_domain = 'origin.example', signature_algorithms = { 'ed25519-sha256' },
      signature_state = 'pass', custody_transition = 'origin',
      feedback = false, feed_here = false, exploded = false,
      recipe_mode = 'unchanged', recipe_has_header_changes = false,
      recipe_body_mode = 'absent', recipe_digest = string.rep('C', 43) .. '=',
      change_classes = {}, affected_headers = {}, history_header_state = 'matched',
      history_body_state = 'matched', body_availability = 'known', change_count = 0,
      affected_header_count = 0,
    },
  },
}
local attributes = assert(verifier.policy_attributes(projected))
assert(attributes['dkim2.projection_schema'].string == 'dkim2.verifier-projection.v1')
assert(attributes['dkim2.target_sequence'].integer == '1')
assert(attributes['dkim2.target_message_instance'].integer == '1')
assert(attributes['dkim2.claimed_hop_count'].integer == '1')
assert(attributes['dkim2.chain'].records[1].fields[1].value.integer == '1')
assert(attributes['dkim2.chain'].records[1].fields[2].value.integer == '1')
for _, field in ipairs(attributes['dkim2.chain'].records[1].fields) do
  if field.value.integer ~= nil then
    assert(type(field.value.integer) == 'string', field.name .. ' integer must be a decimal string')
  end
end
assert(attributes['dkim2.chain'].records[1].fields[4].value.string == 'origin.example')

local valid_projection = projected.verifier_projection
projected.verifier_projection = nil
assert(verifier.policy_attributes(projected) == nil,
  'PASS chain without verifier projection must fail closed')
projected.verifier_projection = valid_projection

projected.verifier_projection.hops[1].affected_headers = { 'z-trace', 'subject' }
assert(verifier.policy_attributes(projected) == nil,
  'unsorted affected headers must fail projection validation')

-- Delivered failure reports admit only legacy text or the exact authoritative reason.
for _, report in ipairs({
  { value = 'mx.example.test; dkim2=fail', valid = true },
  { value = 'mx.example.test; dkim2=fail (reason=hash_mismatch)', valid = true },
  { value = 'mx.example.test; dkim2=fail (reason=missing_key)', valid = false },
  { value = 'mx.example.test; dkim2=fail (reason=unknown)', valid = false },
  { value = 'attacker.example; dkim2=fail (reason=hash_mismatch)', valid = false },
  { value = 'mx.example.test; dkim2=pass (reason=hash_mismatch)', valid = false },
  { value = 'mx.example.test; dkim2=fail (reason=hash_mismatch)\r\nX-Forged: yes', valid = false },
  { value = 'mx.example.test; dkim2=fail (reason=hash_mismatch); spf=pass', valid = false },
}) do
  pending_response = response('FAIL', 'accept', 'not_checked', {
    { type = 'add_header', name = 'Authentication-Results', value = report.value },
  })
  pending_response.authentication.primary_reason = 'hash_mismatch'
  pending_response.verification.primary_reason = 'hash_mismatch'
  pending_response.policy.mode = 'permissive'
  pending_response.policy.primary_reason = 'permissive_override'
  local task = new_task({ ['DKIM2-Signature'] = true })
  callback(task)
  assert((task.pre_result == nil) == report.valid, 'unexpected report admission: ' .. report.value)
  if report.valid then
    assert(task.alterations.add['Authentication-Results'].value == report.value)
    assert(contains(task.symbols, 'DKIM2_FAIL'))
  else
    assert(contains(task.symbols, 'DKIM2_SERVICE_ERROR'))
  end
end

-- Draft-09 Section 14.1 FAIL reasons, the Section 14.2 invalid_recipe and
-- null Recipe PERMERRORs, and the Section 3.8 Domain Policy Record outcomes
-- are admitted with their exact report and emit the state symbol.
for _, case in ipairs({
  { state = 'FAIL', reason = 'custody_mismatch', symbol = 'DKIM2_FAIL' },
  { state = 'PERMERROR', reason = 'body_history_unavailable', symbol = 'DKIM2_PERMERROR' },
  { state = 'FAIL', reason = 'timestamp_invalid', symbol = 'DKIM2_FAIL' },
  { state = 'PERMERROR', reason = 'invalid_recipe', symbol = 'DKIM2_PERMERROR' },
  { state = 'FAIL', reason = 'from_subdomain_forbidden', symbol = 'DKIM2_FAIL' },
  { state = 'PERMERROR', reason = 'domain_policy_ambiguous', symbol = 'DKIM2_PERMERROR' },
  { state = 'PERMERROR', reason = 'domain_policy_invalid', symbol = 'DKIM2_PERMERROR' },
  { state = 'TEMPERROR', reason = 'domain_policy_temporary', symbol = 'DKIM2_TEMPERROR' },
}) do
  local result = string.lower(case.state)
  pending_response = response(case.state, 'accept', 'not_checked', {
    { type = 'add_header', name = 'Authentication-Results',
      value = 'mx.example.test; dkim2=' .. result .. ' (reason=' .. case.reason .. ')' },
  })
  pending_response.authentication.primary_reason = case.reason
  pending_response.verification.primary_reason = case.reason
  pending_response.policy.mode = 'permissive'
  pending_response.policy.primary_reason = 'permissive_override'
  local task = new_task({ ['DKIM2-Signature'] = true })
  callback(task)
  assert(task.pre_result == nil, 'Draft-09 reason was not admitted: ' .. case.reason)
  assert(contains(task.symbols, case.symbol), 'Draft-09 reason emitted the wrong state symbol: ' .. case.reason)
end

local incomplete_pass = response('PASS', 'accept', 'first_seen')
incomplete_pass.verification.scope = nil
assert(verifier.policy_attributes(incomplete_pass) == nil,
  'PASS without complete verification scope must fail closed')

pending_response = response('PASS', 'accept', 'first_seen', {
  {
    type = 'add_header',
    name = 'Authentication-Results',
    value = 'attacker.example; dkim2=pass',
  },
})
local malformed = new_task({ ['Message-Instance'] = true })
callback(malformed)
assert(malformed.pre_result.action == 'soft reject')
assert(contains(malformed.symbols, 'DKIM2_SERVICE_ERROR'))


local function delivery_status(overrides)
  local projection = {
    structure = 'valid', embedded = 'verified', outer_alignment = 'aligned',
    recipient_linkage = 'linked', local_hop = 'local', propagation = 'eligible',
  }
  for key, value in pairs(overrides or {}) do
    projection[key] = value
  end
  return projection
end

pending_response = response('PASS', 'accept', 'first_seen', {
  {
    type = 'add_header',
    name = 'Authentication-Results',
    value = 'mx.example.test; dkim2=pass',
  },
})
pending_response.delivery_status = delivery_status()
local received_dsn = new_task({ ['DKIM2-Signature'] = true })
callback(received_dsn)
assert(received_dsn.pre_result == nil, 'the projection must not change the gate result')
assert(contains(received_dsn.symbols, 'DKIM2_PASS'))
assert(contains(received_dsn.symbols, 'DKIM2_DSN_STRUCTURE_VALID'))
assert(contains(received_dsn.symbols, 'DKIM2_DSN_EMBEDDED_VERIFIED'))
assert(contains(received_dsn.symbols, 'DKIM2_DSN_OUTER_ALIGNMENT_ALIGNED'))
assert(contains(received_dsn.symbols, 'DKIM2_DSN_RECIPIENT_LINKAGE_LINKED'))
assert(contains(received_dsn.symbols, 'DKIM2_DSN_LOCAL_HOP_LOCAL'))
assert(contains(received_dsn.symbols, 'DKIM2_DSN_PROPAGATION_ELIGIBLE'))

pending_response = response('PASS', 'accept', 'first_seen', {
  {
    type = 'add_header',
    name = 'Authentication-Results',
    value = 'mx.example.test; dkim2=pass',
  },
})
pending_response.delivery_status = delivery_status({
  local_hop = 'not_evaluated', propagation = 'not_evaluated',
})
local untenanted_dsn = new_task({ ['DKIM2-Signature'] = true })
callback(untenanted_dsn)
assert(untenanted_dsn.pre_result == nil)
assert(contains(untenanted_dsn.symbols, 'DKIM2_DSN_LOCAL_HOP_NOT_EVALUATED'))
assert(contains(untenanted_dsn.symbols, 'DKIM2_DSN_PROPAGATION_NOT_EVALUATED'))

pending_response = response('PASS', 'accept', 'first_seen', {
  {
    type = 'add_header',
    name = 'Authentication-Results',
    value = 'mx.example.test; dkim2=pass',
  },
})
pending_response.delivery_status = delivery_status({ propagation = 'invented' })
local unknown_projection = new_task({ ['DKIM2-Signature'] = true })
callback(unknown_projection)
assert(unknown_projection.pre_result.action == 'soft reject',
  'an unknown projection value must fail closed')
assert(contains(unknown_projection.symbols, 'DKIM2_SERVICE_ERROR'))

pending_response = response('PASS', 'accept', 'first_seen', {
  {
    type = 'add_header',
    name = 'Authentication-Results',
    value = 'mx.example.test; dkim2=pass',
  },
})
pending_response.delivery_status = delivery_status()
pending_response.delivery_status.local_hop = nil
local partial_projection = new_task({ ['DKIM2-Signature'] = true })
callback(partial_projection)
assert(partial_projection.pre_result.action == 'soft reject',
  'a partial projection must fail closed')

for _, symbol in pairs(verifier.symbols) do
  assert(symbol:match('^DKIM2_[A-Z0-9_]+$'), 'every symbol stays a closed identifier')
end

projected.verifier_projection.hops[1].affected_headers = {}
projected.delivery_status = delivery_status({ propagation = 'not_failure' })
local projected_attributes = assert(verifier.policy_attributes(projected, true))
assert(projected_attributes['dkim2.received_dsn_propagation'].string == 'not_failure')
local default_attributes = assert(verifier.policy_attributes(projected))
assert(default_attributes['dkim2.received_dsn_propagation'] == nil,
  'the propagation class is opt-in and absent by default')
local disabled_attributes = assert(verifier.policy_attributes(projected, false))
assert(disabled_attributes['dkim2.received_dsn_propagation'] == nil,
  'an explicitly disabled propagation class is never sent')
assert(verifier.policy_attributes(projected, 'true')['dkim2.received_dsn_propagation'] == nil,
  'only the exact boolean true enables the propagation class')
for key in pairs(default_attributes) do
  assert(projected_attributes[key] ~= nil, key .. ' must be carried in both settings')
end
projected.delivery_status = nil
local plain_attributes = assert(verifier.policy_attributes(projected, true))
assert(plain_attributes['dkim2.received_dsn_propagation'] == nil,
  'a message that is not a received notification carries no propagation class')

-- Draft-09 pure ML-DSA-44 ("mldsa44") belongs to both closed daemon
-- vocabularies. The Draft-07 composite that Draft-08 removed stays outside
-- them; dkim2d reports such sets as unknown, so a composite token in a daemon
-- response is a contract violation that fails closed.
projected.verifier_projection.hops[1].signature_algorithms = { 'ed25519-sha256', 'mldsa44', 'rsa-sha256' }
assert(verifier.policy_attributes(projected) ~= nil, 'mldsa44 hop algorithm must be admitted')
projected.verifier_projection.hops[1].signature_algorithms = { 'ed25519-sha256', 'mldsa44-ed25519-sha512' }
assert(verifier.policy_attributes(projected) == nil, 'composite hop algorithm must fail closed')
projected.verifier_projection.hops[1].signature_algorithms = { 'mldsa44-ed25519-sha256' }
assert(verifier.policy_attributes(projected) == nil, 'unknown hop algorithm must fail closed')
-- Names without a Draft-09 signing definition never verify,
-- so the daemon never lists them on a hop.
for _, unproduced in ipairs({ 'rsa-sha512', 'ed25519-sha512' }) do
  projected.verifier_projection.hops[1].signature_algorithms = { unproduced }
  assert(verifier.policy_attributes(projected) == nil, unproduced .. ' hop algorithm must fail closed')
end
projected.verifier_projection.hops[1].signature_algorithms = { 'ed25519-sha256' }

for _, case in ipairs({
  { algorithm = 'ed25519-sha256', valid = true },
  { algorithm = 'mldsa44', valid = true },
  { algorithm = 'mldsa44-ed25519-sha512', valid = false },
  { algorithm = 'mldsa44-ed25519-sha256', valid = false },
}) do
  pending_response = response('PASS', 'accept', 'first_seen', {
    { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=pass' },
  })
  pending_response.verification.signature_sets = {
    {
      algorithm = case.algorithm, status = 'pass', reason = 'none',
    },
  }
  local composite_task = new_task({ ['DKIM2-Signature'] = true })
  callback(composite_task)
  assert((composite_task.pre_result == nil) == case.valid, 'unexpected signature-set admission: ' .. case.algorithm)
  if case.valid then
    assert(contains(composite_task.symbols, 'DKIM2_PASS'))
  end
end

-- Draft-09 Section 14.6 step 4: an unknown algorithm is a permerror set with
-- unsupported_algorithm; the removed ignored status is no longer admitted.
for _, case in ipairs({
  { status = 'permerror', valid = true },
  { status = 'ignored', valid = false },
}) do
  pending_response = response('PASS', 'accept', 'first_seen', {
    { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=pass' },
  })
  pending_response.verification.signature_sets = {
    { algorithm = 'rsa-sha256', status = 'pass', reason = 'none' },
    {
      algorithm = 'unknown', status = case.status, reason = 'unsupported_algorithm',
      selector = 'future.example',
    },
  }
  local unknown_task = new_task({ ['DKIM2-Signature'] = true })
  callback(unknown_task)
  assert((unknown_task.pre_result == nil) == case.valid, 'unexpected unknown-set admission: ' .. case.status)
end

-- Draft-09 Section 14.1 NONE: the daemon reports a message without any DKIM2
-- field as a 200 NONE continue. Rspamd keeps its zero-score not-applicable
-- symbols, publishes no verification, replay, or policy symbol, and applies
-- only the bound reasonless dkim2=none report.
local function none_response(actions)
  local value = response('NONE', 'continue', 'not_checked', actions)
  value.policy.primary_reason = 'none'
  value.policy.findings = { { reason = 'none', severity = 'info' } }
  return value
end

pending_response = none_response({
  { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=none' },
})
local none_task = new_task({ ['Message-Instance'] = true }, {
  ['Authentication-Results'] = { { decoded = 'mx.example.test; dkim2=pass' } },
})
callback(none_task)
assert(none_task.pre_result == nil)
assert(contains(none_task.symbols, 'DKIM2_CHECK'))
assert(contains(none_task.symbols, 'DKIM2_NOT_APPLICABLE'))
for _, symbol in ipairs({
  'DKIM2_PASS', 'DKIM2_FAIL', 'DKIM2_PERMERROR', 'DKIM2_TEMPERROR', 'DKIM2_SERVICE_ERROR',
  'DKIM2_REPLAY_NOT_CHECKED', 'DKIM2_POLICY_CONTINUE',
}) do
  assert(not contains(none_task.symbols, symbol), 'NONE published ' .. symbol)
end
assert(none_task.alterations.add['Authentication-Results'].value == 'mx.example.test; dkim2=none')
assert(#none_task.alterations.remove['Authentication-Results'] == 1)

for name, mutate in pairs({
  accept = function(value) value.policy.verdict, value.disposition = 'accept', 'accept' end,
  reject = function(value)
    value.policy.verdict, value.disposition, value.actions = 'reject', 'reject', {}
  end,
  policy_reason = function(value) value.policy.primary_reason = 'protocol_pass' end,
  finding_severity = function(value) value.policy.findings[1].severity = 'permanent' end,
  verification_reason = function(value) value.verification.primary_reason = 'missing_protocol' end,
  verification_state = function(value) value.verification.state = 'PERMERROR' end,
  replay = function(value) value.replay.class = 'disabled' end,
  signature_set = function(value)
    value.verification.signature_sets = { { algorithm = 'rsa-sha256', status = 'pass', reason = 'none' } }
  end,
  diagnostic = function(value)
    value.actions[1].value = 'mx.example.test; dkim2=none (reason=missing_protocol)'
  end,
  pass_report = function(value) value.actions[1].value = 'mx.example.test; dkim2=pass' end,
  missing_report = function(value) value.actions = {} end,
  signing_action = function(value)
    value.actions[1] = { type = 'add_header', name = 'DKIM2-Signature', value = 'i=1' }
  end,
}) do
  pending_response = none_response({
    { type = 'add_header', name = 'Authentication-Results', value = 'mx.example.test; dkim2=none' },
  })
  mutate(pending_response)
  local incoherent = new_task({ ['Message-Instance'] = true })
  callback(incoherent)
  assert(incoherent.pre_result and incoherent.pre_result.action == 'soft reject',
    'incoherent NONE admitted: ' .. name)
  assert(contains(incoherent.symbols, 'DKIM2_SERVICE_ERROR'))
  assert(not contains(incoherent.symbols, 'DKIM2_NOT_APPLICABLE'))
end

-- The retired bodyless process 204 is a service error, not a not-applicable result.
pending_code = 204
local retired = new_task({ ['Message-Instance'] = true })
callback(retired)
pending_code = 200
assert(retired.pre_result and retired.pre_result.action == 'soft reject')
assert(contains(retired.symbols, 'DKIM2_SERVICE_ERROR'))
assert(not contains(retired.symbols, 'DKIM2_NOT_APPLICABLE'))

print('dkim2 Rspamd Lua contract tests: PASS')
