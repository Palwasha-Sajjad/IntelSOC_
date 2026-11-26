import assert from 'node:assert/strict';
import test from 'node:test';
import {
  adminTab, buildRequest, decisions, getResponseTab, responseAccess, responseHref, submission,
} from '../src/response/model.ts';
import type {ResponseAction} from '../src/response/model.ts';
import {createResponseSession} from '../src/response/session.ts';

const device = '12345678-1234-4321-8123-123456789abc';
const author = '32345678-1234-4321-8123-123456789abc';
const reviewer = '42345678-1234-4321-8123-123456789abc';
const draft = {
  device_id: device, reason: ' Review this response. ', deadline: '2099-01-01T10:15',
  duration: '900', ip: '203.0.113.6', incident_id: device, alert_id: reviewer,
};
const action: ResponseAction = {
  action_id: reviewer, device_id: device, incident_id: device, alert_id: reviewer, action_type: 'block_ip',
  target_key: 'ip:203.0.113.6', parameters: {ip: draft.ip}, requested_by: author, is_recommendation: false,
  authorization_mode: 'manual', execution_state: 'PENDING_APPROVAL', execution_deadline: '2099-01-01T10:15:00Z',
  created_at: '2026-11-27T10:00:00Z', updated_at: '2026-11-27T10:00:00Z', mitigation_duration_seconds: 900,
};

test('response navigation and admin sections use the gateway-supported root path', () => {
  assert.equal(responseHref('policies'), '/?view=response&tab=policies');
  assert.equal(responseAccess('viewer'), false);
  assert.equal(responseAccess('analyst'), true);
  assert.equal(responseAccess('administrator'), true);
  assert.equal(adminTab('audit'), true);
  assert.equal(adminTab('pending'), false);
  assert.equal(getResponseTab('toString'), 'actions');
});

test('all six actions construct only documented fields', () => {
  const block = buildRequest(draft, 'block_ip', false);
  assert.equal(block.reason, draft.reason);
  assert.equal(block.directly_authorized, false);
  assert.equal(block.mitigation_duration_seconds, 900);
  assert.equal(block.incident_id, device);
  assert.match(block.execution_deadline, /Z$/);
  const kill = buildRequest({...draft, pid: '42', started_at: '2026-11-27T09:57', executable: '/usr/bin/synthetic'}, 'kill_process', true);
  assert.equal(kill.directly_authorized, true);
  assert.equal(kill.parameters.pid, 42);
  assert.equal(typeof kill.parameters.started_at, 'string');
  assert.equal(kill.mitigation_duration_seconds, undefined);
  assert.deepEqual(buildRequest({...draft, account_id: 'uid:101', profile: 'temporary'}, 'lock_user', false).parameters,
    {account_id: 'uid:101', restriction: 'temporary'});
  assert.deepEqual(buildRequest({...draft, domain: 'example.invalid', profile: 'temporary'}, 'sinkhole_domain', false).parameters,
    {domain: 'example.invalid', profile: 'temporary'});
  assert.deepEqual(buildRequest({...draft, profile: 'temporary'}, 'isolate_host', false).parameters, {profile: 'temporary'});
  assert.equal(buildRequest({...draft, profile: 'read_only'}, 'scan_endpoint', false).mitigation_duration_seconds, undefined);
});

test('invalid target, deadline, duration, reason and action-specific parameters fail validation', () => {
  assert.throws(() => buildRequest({...draft, reason: '  '}, 'block_ip', false), /meaningful reason/);
  assert.throws(() => buildRequest({...draft, device_id: 'not-a-uuid'}, 'block_ip', false), /device UUID/);
  assert.throws(() => buildRequest({...draft, ip: '300.0.0.1'}, 'block_ip', false), /IPv4 or IPv6/);
  assert.throws(() => buildRequest({...draft, duration: '2.5'}, 'block_ip', false), /duration/);
  assert.throws(() => buildRequest({...draft, deadline: 'none'}, 'block_ip', false), /deadline/);
  assert.throws(() => buildRequest({...draft, profile: 'InvalidProfile'}, 'scan_endpoint', false), /profile/);
  assert.throws(() => buildRequest({...draft, pid: '0'}, 'kill_process', false), /process ID/);
});

test('retry uses the identical serialized body and key until the intended request changes', () => {
  const body = buildRequest(draft, 'block_ip', false);
  let generated = 0;
  const next = () => 'generated-' + ++generated;
  const first = submission(null, body, next);
  assert.equal(submission(first, {...body}, next), first);
  assert.equal(first.serialized, JSON.stringify(body));
  const changed = submission(first, {...body, reason: 'Different investigation'}, next);
  assert.notEqual(changed.key, first.key);
  assert.equal(generated, 2);
});

test('response controls respect ownership, impact, deadline and known device criticality', () => {
  assert.deepEqual(decisions('viewer', author, action), []);
  assert.deepEqual(decisions('analyst', author, action), ['cancel']);
  assert.deepEqual(decisions('analyst', reviewer, action), ['approve', 'reject']);
  assert.deepEqual(decisions('analyst', reviewer, {...action, alert_id: null}), []);
  assert.deepEqual(decisions('analyst', reviewer, {...action, action_type: 'isolate_host'}), []);
  assert.deepEqual(decisions('analyst', reviewer, action,
    {device_id: device, hostname: 'synthetic', platform: 'linux', status: 'active', criticality: 'high'}), []);
  assert.deepEqual(decisions('administrator', reviewer, {...action, execution_state: 'APPROVED'}), ['cancel']);
  assert.deepEqual(decisions('administrator', reviewer, {...action, execution_state: 'DISPATCHED'}), []);
  assert.deepEqual(decisions('administrator', reviewer, action, undefined, Date.parse('2100-01-01')), []);
});


const submittedDraft = {action: 'block_ip' as const, values: draft, direct: false};
const submissionBody = buildRequest(draft, 'block_ip', false);

test('503 uncertainty survives rejected retries with the original key, body and deadline', () => {
  const session = createResponseSession(author, 'analyst');
  const attempt = submission(null, submissionBody, () => 'original-key');
  let pending = session.begin(attempt, submittedDraft);
  assert.ok(pending);
  assert.equal(session.fail(pending, 503), true);
  for (const status of [429, 422, 403, 409]) {
    pending = session.begin(attempt, submittedDraft);
    assert.ok(pending);
    assert.equal(pending.attempt, attempt);
    assert.equal(pending.attempt.serialized, JSON.stringify(submissionBody));
    assert.equal(session.fail(pending, status), true);
    assert.deepEqual(session.getSnapshot(), {...pending, phase: 'failed', uncertain: true});
  }
  const retry = session.begin(attempt, submittedDraft);
  assert.ok(retry);
  assert.equal(session.resolve(retry, action), true);
  assert.deepEqual(session.getSnapshot(), {phase: 'resolved', action});
  assert.equal(session.fail(retry, 503), false);
});

test('concurrent starts and reset are blocked while the submission is pending', () => {
  const session = createResponseSession(author, 'analyst');
  const attempt = submission(null, submissionBody, () => 'same-key');
  const pending = session.begin(attempt, submittedDraft);
  assert.ok(pending);
  assert.equal(session.begin(attempt, submittedDraft), null);
  assert.equal(session.begin(submission(null, {...submissionBody, reason: 'changed'}, () => 'another-key'), submittedDraft, true), null);
  assert.equal(session.discard(true), false);
  assert.equal(session.getSnapshot(), pending);
});

test('ambiguous failures require explicit discard or changed-payload acknowledgement', () => {
  for (const status of [undefined, 0, 502, 200]) {
    const session = createResponseSession(author, 'analyst');
    const attempt = submission(null, submissionBody, () => 'uncertain-key');
    const pending = session.begin(attempt, submittedDraft);
    assert.ok(pending);
    session.fail(pending, status);
    assert.equal(session.discard(false), false);
    assert.equal(session.begin({...attempt, key: 'wrong-identical-key'}, submittedDraft, true), null);
    const edited = submission(attempt, {...submissionBody, reason: 'New intent'}, () => 'edited-key');
    assert.equal(session.begin(edited, submittedDraft), null);
    const next = session.begin(edited, submittedDraft, true);
    assert.ok(next);
    assert.equal(next.attempt.key, 'edited-key');
    assert.equal(next.uncertain, false);
    session.fail(next, 503);
    assert.equal(session.discard(true), true);
    assert.equal(session.getSnapshot(), null);
  }
});

test('closing and switching routes leaves the session snapshot available to the next subscriber', () => {
  const session = createResponseSession(author, 'analyst');
  const unsubscribe = session.subscribe(() => {});
  const attempt = submission(null, submissionBody, () => 'retained-key');
  const pending = session.begin(attempt, submittedDraft);
  assert.ok(pending);
  unsubscribe();
  // The previous route can finish after its UI has unmounted.
  session.fail(pending, 503);
  const reopen = session.subscribe(() => {});
  assert.deepEqual(session.getSnapshot(), {...pending, phase: 'failed', uncertain: true});
  const retry = session.begin(attempt, submittedDraft);
  assert.ok(retry);
  assert.equal(retry.draft, submittedDraft);
  assert.equal(retry.attempt, attempt);
  reopen();
});

test('successive sessions for the same operator and role have distinct expiry scopes', () => {
  const previous = createResponseSession(author, 'analyst');
  const current = createResponseSession(author, 'analyst');
  assert.notDeepEqual(previous.key, current.key);
  assert.equal(current.shouldSignInAgain([...previous.key, 'actions'], 401), false);
  assert.equal(current.shouldSignInAgain([...current.key, 'actions'], 401), true);
  assert.equal(current.shouldSignInAgain([...current.key, 'actions'], 403), false);
  assert.equal(previous.end(), true);
  assert.equal(previous.shouldSignInAgain([...previous.key, 'create'], 401), false);
  assert.equal(previous.end(), false);
});

test('ended-session requests cannot expose a draft or publish a stale success or failure', () => {
  const previous = createResponseSession(author, 'analyst');
  const attempt = submission(null, submissionBody, () => 'old-key');
  const pending = previous.begin(attempt, submittedDraft);
  assert.ok(pending);
  previous.end();
  const current = createResponseSession(author, 'analyst');
  assert.equal(previous.resolve(pending, action), false);
  assert.equal(previous.fail(pending, 401), false);
  assert.equal(previous.begin(attempt, submittedDraft), null);
  assert.equal(previous.getSnapshot(), null);
  assert.equal(current.getSnapshot(), null);
  const newPending = current.begin(submission(null, submissionBody, () => 'new-key'), submittedDraft);
  assert.ok(newPending);
  assert.equal(current.resolve(pending, action), false);
  assert.equal(current.fail(pending, 503), false);
  assert.equal(current.getSnapshot(), newPending);
});
