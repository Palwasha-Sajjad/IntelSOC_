import {useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore} from 'react';
import type {FormEvent} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import type {User} from '../types';
import {ApiError} from '../api/client';
import {responseApi, responseError} from './api';
import {
  buildRequest, maxDuration, primaryActions, profilePattern, states, submission, timedActions, uuidPattern,
} from './model';
import type {Attempt, Device, PrimaryAction, ResponseAction} from './model';
import type {RequestDraft, ResponseSession} from './session';
import {Feedback, Modal, Pager} from './ResponseUI';

const devicePageSize = 50;
const choiceFields = {
  block_ip: ['ip'], kill_process: ['pid', 'started_at', 'executable'],
  lock_user: ['account_id', 'profile'], isolate_host: ['profile'],
  sinkhole_domain: ['domain', 'profile'], scan_endpoint: ['profile'],
} as const;
const fields = {
  ip: {label: 'Source IP address', type: 'text', maxLength: 45, placeholder: 'IPv4 or IPv6'},
  pid: {label: 'Process ID', type: 'number', min: 1, max: 2 ** 32 - 1},
  started_at: {label: 'Process start (local time)', type: 'datetime-local', step: 1},
  executable: {label: 'Absolute executable path', type: 'text', maxLength: 1024},
  account_id: {label: 'Account identifier (Linux UID or Windows SID)', type: 'text', maxLength: 200},
  profile: {label: 'Policy profile', type: 'text', maxLength: 64, pattern: profilePattern},
  domain: {label: 'Fully qualified domain', type: 'text', maxLength: 254},
} as const;

const discardWarning = 'The original request may already exist. Check the response action history before creating a replacement.';

export function ResponseRequest({user, session, open, close, created}: {
  user: User; session: ResponseSession; open: boolean; close: () => void; created: (action: ResponseAction) => void;
}) {
  const qc = useQueryClient();
  const scope = session.key;
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const existing = snapshot && 'attempt' in snapshot ? snapshot : null;
  const busy = existing?.phase === 'pending';
  const uncertain = existing?.uncertain ?? false;
  const admin = user.role === 'administrator';
  const [action, setAction] = useState<PrimaryAction>(existing?.draft.action ?? 'block_ip');
  const [values, setValues] = useState<Record<string, string>>(existing?.draft.values ?? {});
  const [device, setDevice] = useState<Device | undefined>(existing?.draft.device);
  const [offset, setOffset] = useState(0);
  const [direct, setDirect] = useState(existing?.draft.direct ?? false);
  const [error, setError] = useState('');
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const update = (name: string, value: string) => setValues(old => ({...old, [name]: value}));
  const inventory = useQuery({
    queryKey: [...scope, 'inventory', offset],
    queryFn: ({signal}) => responseApi.devices({limit: devicePageSize, offset, status: 'active'}, signal),
    enabled: open && admin,
  });
  const mutation = useMutation({
    mutationKey: [...scope, 'create'], mutationFn: responseApi.create, retry: false,
  });

  function resetFields() {
    setValues({});
    setDevice(undefined);
    setAction('block_ip');
    setDirect(false);
    setError('');
  }

  useEffect(() => {
    // A request can succeed after leaving and reopening this route.
    if (snapshot?.phase === 'resolved') resetFields();
  }, [snapshot]);

  function reset() {
    const current = session.getSnapshot();
    const needsAcknowledgement = current?.phase === 'failed' && current.uncertain;
    if (needsAcknowledgement && !window.confirm('Discard the unresolved request? ' + discardWarning)) return;
    if (session.discard(needsAcknowledgement)) resetFields();
  }

  async function send(attempt: Attempt, draft: RequestDraft, acknowledged = false) {
    const pending = session.begin(attempt, draft, acknowledged);
    if (!pending) return;
    setError('');
    try {
      const response = await mutation.mutateAsync(pending.attempt);
      if (!session.resolve(pending, response)) return;
      void qc.invalidateQueries({queryKey: scope});
      if (mounted.current) created(response);
    } catch (failure) {
      const status = failure instanceof ApiError ? failure.status : undefined;
      if (session.fail(pending, status) && mounted.current) setError(responseError(failure));
    }
  }

  function confirmDirect(attempt: Attempt) {
    return !attempt.body.directly_authorized ||
      window.confirm('Authorize this request directly? This records approval without executing the action.');
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const current = session.getSnapshot();
    if (!session.active || current?.phase === 'pending') return;
    setError('');
    const prior = current?.phase === 'failed' ? current : null;
    try {
      const body = buildRequest(values, action, admin && direct);
      if (admin && (!device || device.status !== 'active')) throw new Error('Select an active registered device.');
      const changed = prior?.attempt.serialized !== JSON.stringify(body);
      if (changed && Date.parse(body.execution_deadline) <= Date.now()) {
        throw new Error('Choose an execution deadline in the future.');
      }
      const needsAcknowledgement = !!prior?.uncertain && changed;
      if (needsAcknowledgement && !window.confirm('Discard the unresolved attempt and submit these changes as a new request? ' +
        discardWarning)) return;
      const attempt = submission(prior?.attempt ?? null, body, () => crypto.randomUUID());
      if (!confirmDirect(attempt)) return;
      void send(attempt, {action, values, device, direct: admin && direct}, needsAcknowledgement);
    } catch (failure) {
      setError(responseError(failure));
    }
  }

  function retryOriginal() {
    const current = session.getSnapshot();
    if (current?.phase === 'failed' && current.uncertain && confirmDirect(current.attempt)) {
      void send(current.attempt, current.draft);
    }
  }

  if (!open) return null;
  const activeDevices = (inventory.data ?? []).filter(
    item => item.status === 'active' && ['linux', 'windows'].includes(item.platform),
  );
  return <Modal title="New response request" labelId="response-request-title" dismiss={close} busy={busy}>
    {error && <p role="alert" className="error">{error}</p>}
    {uncertain && <p role="status" className="muted">The request outcome is uncertain. {discardWarning} Retry the original request to reuse its key and exact payload. This attempt stays in memory until resolved, discarded, or the session ends. Reloading the browser also clears it.</p>}
    {snapshot?.phase === 'resolved' && <p role="status" className="notice">Request recorded: {states[snapshot.action.execution_state]}.</p>}
    <form onSubmit={event => submit(event)}>
      <fieldset disabled={busy}>
        <legend>Target and action</legend>
        {admin ? <>
          <label>Registered device
            <select required value={device?.device_id ?? ''} onChange={event => {
              const next = activeDevices.find(item => item.device_id === event.target.value);
              setDevice(next);
              update('device_id', next?.device_id ?? '');
            }}>
              <option value="">Choose an active endpoint</option>
              {device && !activeDevices.some(item => item.device_id === device.device_id) &&
                <option value={device.device_id}>{device.hostname}</option>}
              {activeDevices.map(item => <option key={item.device_id} value={item.device_id}>
                {item.hostname} ({item.platform}, {item.criticality ?? 'unknown'} criticality)
              </option>)}
            </select>
          </label>
          {device && <p className="muted small">{device.device_id} | {device.criticality ?? 'unknown'} criticality</p>}
          <Feedback pending={inventory.isPending} error={inventory.error}>
            {!activeDevices.length && <p className="muted">No eligible devices on this page.</p>}
          </Feedback>
          <Pager offset={offset} size={devicePageSize} count={inventory.data?.length ?? 0}
            busy={inventory.isFetching} change={setOffset}/>
        </> : <>
          <label>Registered device UUID<input required pattern={uuidPattern} maxLength={36}
            value={values.device_id ?? ''} onChange={event => update('device_id', event.target.value)}/></label>
          <p className="muted small">Device inventory and criticality are administrator-only. Use a UUID from monitoring records. The server verifies endpoint eligibility.</p>
        </>}
        <label>Action<select value={action} onChange={event => setAction(event.target.value as PrimaryAction)}>
          {Object.entries(primaryActions).map(([id, title]) => <option value={id} key={id}>{title}</option>)}
        </select></label>
        <div className="response-form-grid">
          {choiceFields[action].map(name => {
            const {label, ...attrs} = fields[name];
            return <label key={name}>{action === 'lock_user' && name === 'profile' ? 'Restriction profile' : label}
              <input {...attrs} required value={values[name] ?? ''} onChange={event => update(name, event.target.value)}/>
            </label>;
          })}
          {timedActions.has(action) && <label>Mitigation duration (seconds)
            <input type="number" required min={1} max={maxDuration} value={values.duration ?? ''}
              onChange={event => update('duration', event.target.value)}/>
          </label>}
        </div>
      </fieldset>
      <fieldset disabled={busy}>
        <legend>Request details</legend>
        <div className="response-form-grid">
          <label>Execution deadline (local time)<input type="datetime-local" required
            value={values.deadline ?? ''} onChange={event => update('deadline', event.target.value)}/></label>
          <label>Incident UUID (optional)<input pattern={uuidPattern} maxLength={36} value={values.incident_id ?? ''}
            onChange={event => update('incident_id', event.target.value)}/></label>
          <label>Alert UUID (optional)<input pattern={uuidPattern} maxLength={36} value={values.alert_id ?? ''}
            onChange={event => update('alert_id', event.target.value)}/></label>
        </div>
        <label>Reason<textarea required maxLength={4000} rows={3} value={values.reason ?? ''}
          onChange={event => update('reason', event.target.value)}/></label>
        {admin && <label className="response-check">
          <input type="checkbox" checked={direct} onChange={event => setDirect(event.target.checked)}/> Authorize directly
        </label>}
      </fieldset>
      <div className="response-toolbar">
        <button className="primary" disabled={busy}>{busy ? 'Submitting...' : 'Submit request'}</button>
        {uncertain && <button type="button" disabled={busy} onClick={retryOriginal}>Retry original request</button>}
        <button type="button" disabled={busy} onClick={reset}>Reset draft</button>
      </div>
    </form>
  </Modal>;
}
