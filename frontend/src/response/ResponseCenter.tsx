import {useRef, useState, useSyncExternalStore} from 'react';
import type {FormEvent} from 'react';
import {Link, useSearchParams} from 'react-router-dom';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import {Plus} from 'lucide-react';
import {ApiError} from '../api/client';
import {Fields, Records, label} from '../MonitorPage';
import type {User} from '../types';
import {responseApi, responseError} from './api';
import type {ActionFilters, AuditScope} from './api';
import {
  actionNames, adminTab, dateText, decisions, getResponseTab, pageSize, reasonError, responseHref,
  responseTabs, states, uuidPattern,
} from './model';
import type {Decision, ResponseTab} from './model';
import type {ResponseSession} from './session';
import {Feedback, Modal, Pager, Refresh} from './ResponseUI';
import {ResponseRequest} from './ResponseRequest';
import {ResponsePolicy} from './ResponsePolicy';
import {ExecutionHistory} from './ExecutionHistory';
import './response.css';

const decisionNames = {approve: 'Approve', reject: 'Reject', cancel: 'Cancel request'};

function ActionDetail({user, session, id, close, inspect}: {
  user: User; session: ResponseSession; id: string; close: () => void; inspect: (id: string) => void;
}) {
  const [choice, setChoice] = useState<Decision>();
  const [reason, setReason] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const locked = useRef(false);
  const scope = session.key;
  const qc = useQueryClient();
  const record = useQuery({
    queryKey: [...scope, 'action', id], queryFn: ({signal}) => responseApi.action(id, signal),
    staleTime: 0,
  });
  const action = record.data;
  const device = useQuery({
    queryKey: [...scope, 'device', action?.device_id],
    queryFn: ({signal}) => responseApi.device(action!.device_id, signal),
    enabled: !!action && user.role === 'administrator',
  });
  const findings = action?.scan_findings;
  const mutation = useMutation({
    mutationKey: [...scope, 'decision'],
    mutationFn: ({decision, reason}: {decision: Decision; reason: string}) => responseApi.decide(id, decision, reason),
    retry: false,
  });
  const available = action && !record.isError && !record.isFetching
    ? decisions(user.role, user.user_id, action, device.data) : [];
  const advisory = user.role === 'analyst' && available.some(item => item === 'approve' || item === 'reject');

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!session.active || !choice || locked.current || !available.includes(choice)) return;
    setError('');
    setNotice('');
    const validation = reasonError(reason);
    if (validation) { setError(validation); return; }
    if (!window.confirm(decisionNames[choice] + ' for this response action?')) return;
    locked.current = true;
    try {
      const result = await mutation.mutateAsync({decision: choice, reason});
      if (!session.active) return;
      setNotice('Server recorded: ' + states[result.execution_state] + '.');
      setChoice(undefined);
      setReason('');
      await qc.invalidateQueries({queryKey: scope});
    } catch (failure) {
      if (!session.active) return;
      setError(responseError(failure));
      if (failure instanceof ApiError && failure.status === 409) {
        await qc.invalidateQueries({queryKey: scope});
      }
    } finally {
      locked.current = false;
    }
  }

  return <Modal title="Response action details" labelId="response-detail-title" busy={mutation.isPending} dismiss={close}>
    <Feedback pending={record.isPending} error={record.error}>
      {action && <>
        <div className="response-detail-heading"><h3>{actionNames[action.action_type]}</h3>
          <span className="response-status">{states[action.execution_state]}</span>
        </div>
        <Fields row={{
          action_id: action.action_id,
          target: action.target_key,
          device: device.data ? device.data.hostname + ' (' + action.device_id + ')' : action.device_id,
          ...(device.data ? {device_criticality: device.data.criticality} : {}),
          requested_by: action.requested_by,
          authorization_mode: label(action.authorization_mode),
          request_type: action.is_recommendation ? 'Recommendation' : 'Operator request',
          created_at: action.created_at,
          updated_at: action.updated_at,
          execution_deadline: dateText(action.execution_deadline),
          mitigation_duration_seconds: action.mitigation_duration_seconds,
          alert_id: action.alert_id,
          incident_id: action.incident_id,
          parameters: action.parameters,
        }}/>
        {action.execution_state === 'APPROVED' && <p className="muted">Authorization recorded. Waiting for queueing.</p>}
        {advisory && <p className="muted">Delegated review is subject to server verification of policy, endpoint criticality and evidence.</p>}
        {action.action_type === 'scan_endpoint' && <section aria-label="Scan findings">
          <h4>Scan findings</h4>
            {findings ? <>
              <Fields row={{
                endpoint: findings.endpoint,
                antivirus: findings.antivirus,
                scan_type: label(findings.scan_type),
                scan_target: findings.target,
                scan_started_at: dateText(findings.started_at),
                scan_finished_at: dateText(findings.finished_at),
                duration: findings.duration_ms + ' ms',
                scan_completion: label(findings.completion_status),
                threat_count: findings.threat_count ?? 'Unavailable',
                remediation: 'Disabled for this scan',
                evidence_source: findings.evidence_source === 'defender_operational'
                  ? 'Defender Operational log' : 'Windows Security process audit',
                scan_id: findings.scan_id,
                event_records: findings.start_record_id + ' / ' + findings.terminal_record_id,
              }}/>
              {findings.threats && findings.threats.length > 0 && <Records
                rows={findings.threats.map((threat, index) => ({
                  ...threat, affected_paths: threat.affected_paths.join(', '), row_id: String(index),
                }))}
                columns={['name', 'severity', 'affected_paths']} id="row_id"/>}
            </> : <p className="muted">Verified scan findings are unavailable.</p>}
        </section>}
        {user.role === 'administrator' && <ExecutionHistory session={session} actionId={id} inspectOriginal={inspect}/>}
      </>}
    </Feedback>
    {notice && <p className="notice" role="status">{notice}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {!choice && available.length > 0 && <div className="response-toolbar">
      {available.map(item => <button key={item} type="button" disabled={mutation.isPending} onClick={() => {
        setChoice(item); setReason(''); setError(''); setNotice('');
      }}>{decisionNames[item]}</button>)}
    </div>}
    {choice && <form onSubmit={event => void submit(event)}>
      <label>Reason for {decisionNames[choice].toLowerCase()}<textarea required rows={3} maxLength={4000}
        value={reason} disabled={mutation.isPending} onChange={event => setReason(event.target.value)}/></label>
      <div className="response-toolbar">
        <button className="primary" disabled={mutation.isPending || !available.includes(choice)}>Confirm {decisionNames[choice].toLowerCase()}</button>
        <button type="button" disabled={mutation.isPending} onClick={() => setChoice(undefined)}>Back</button>
      </div>
    </form>}
  </Modal>;
}

function ActionList({session, pending, inspect}: {session: ResponseSession; pending: boolean; inspect: (id: string) => void}) {
  const [draft, setDraft] = useState<ActionFilters>({});
  const [filters, setFilters] = useState<ActionFilters>({});
  const [offset, setOffset] = useState(0);
  const params = {...filters, ...(pending ? {state: 'PENDING_APPROVAL' as const} : {}), limit: pageSize, offset};
  const list = useQuery({
    queryKey: [...session.key, 'actions', params], queryFn: ({signal}) => responseApi.actions(params, signal),
  });
  const actions = list.data ?? [];
  return <>
    <section className="panel">
      <form className="filter-form response-filters" onSubmit={event => {
        event.preventDefault(); setFilters({...draft, device_id: draft.device_id?.trim() || undefined}); setOffset(0);
      }}>
        {!pending && <label>State<select value={draft.state ?? ''} onChange={event =>
          setDraft({...draft, state: (event.target.value || undefined) as ActionFilters['state']})}>
          <option value="">All states</option>
          {Object.entries(states).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
        </select></label>}
        <label>Device UUID<input pattern={uuidPattern} maxLength={36} value={draft.device_id ?? ''}
          onChange={event => setDraft({...draft, device_id: event.target.value})}/></label>
        <label>Action type<select value={draft.action_type ?? ''} onChange={event =>
          setDraft({...draft, action_type: (event.target.value || undefined) as ActionFilters['action_type']})}>
          <option value="">All action types</option>
          {Object.entries(actionNames).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
        </select></label>
        <button className="primary">Apply filters</button>
        <button type="button" onClick={() => {setDraft({}); setFilters({}); setOffset(0);}}>Clear</button>
      </form>
    </section>
    <section className="panel">
      <div className="page-heading"><h2>{pending ? 'Pending approvals' : 'Response actions'}</h2>
        <Refresh busy={list.isFetching} refresh={() => {void list.refetch();}}/>
      </div>
      <Feedback error={list.error} pending={list.isPending}>
        {!actions.length ? <p className="muted">No matching response actions.</p> :
          <div className="table-wrap"><table className="response-table">
            <thead><tr>{['Action', 'Device and target', 'State', 'Requester', 'Created', 'Deadline', ''].map(column =>
              <th key={column} scope="col">{column || 'Details'}</th>)}</tr></thead>
            <tbody>{actions.map(action => <tr key={action.action_id}>
              <td><strong>{actionNames[action.action_type]}</strong><small className="response-secondary">{action.action_id}</small>
                <small className="response-secondary">{label(action.authorization_mode)}</small></td>
              <td>{action.device_id}<small className="response-secondary">{action.target_key}</small></td>
              <td><span className="response-status">{states[action.execution_state]}</span></td>
              <td>{action.requested_by ?? 'Unavailable'}</td>
              <td>{dateText(action.created_at)}</td><td>{dateText(action.execution_deadline)}</td>
              <td><button type="button" aria-label={'Inspect ' + actionNames[action.action_type] + ' ' + action.action_id}
                onClick={() => inspect(action.action_id)}>Inspect</button></td>
            </tr>)}</tbody>
          </table></div>}
      </Feedback>
      <Pager offset={offset} size={pageSize} count={actions.length} busy={list.isFetching} change={setOffset}/>
    </section>
  </>;
}

function ActionAudit({session}: {session: ResponseSession}) {
  const [scope, setScope] = useState<AuditScope>('actions');
  const [draft, setDraft] = useState('');
  const [id, setId] = useState<string>();
  const [offset, setOffset] = useState(0);
  const params = {scope, limit: pageSize, offset, action_id: scope === 'actions' ? id : undefined};
  const audit = useQuery({
    queryKey: [...session.key, 'audit', params],
    queryFn: ({signal}) => responseApi.audit(params, signal),
  });
  const rows = (audit.data?.items ?? []).map(item => ({
    audit_id: item.audit_id, created_at: item.created_at, event: label(item.event_type),
    actor_type: label(item.actor_type), actor_user_id: item.actor_user_id, action_id: item.action_id,
    from_state: item.from_state && states[item.from_state], to_state: item.to_state && states[item.to_state],
    policy_revision: item.policy_revision, previous_revision: item.previous_revision,
  }));
  const columns = scope === 'policies'
    ? ['created_at', 'event', 'actor_type', 'actor_user_id', 'previous_revision', 'policy_revision']
    : ['created_at', 'event', 'actor_type', 'actor_user_id', 'action_id', 'from_state', 'to_state', 'policy_revision'];
  return <section className="panel">
    <div className="page-heading"><h2>Response audit history</h2>
      <Refresh busy={audit.isFetching} refresh={() => {void audit.refetch();}}/>
    </div>
    <form className="filter-form response-filters" onSubmit={event => {
      event.preventDefault(); setId(draft.trim() || undefined); setOffset(0);
    }}>
      <label>Event scope<select value={scope} onChange={event => {
        setScope(event.target.value as AuditScope); setDraft(''); setId(undefined); setOffset(0);
      }}><option value="actions">Action events</option><option value="policies">Policy events</option></select></label>
      {scope === 'actions' && <>
        <label>Action UUID<input maxLength={36} pattern={uuidPattern} value={draft} onChange={event => setDraft(event.target.value)}/></label>
        <button className="primary">Apply filter</button>
        <button type="button" onClick={() => {setDraft(''); setId(undefined); setOffset(0);}}>Clear</button>
      </>}
    </form>
    <Feedback pending={audit.isPending} error={audit.error}><Records rows={rows} columns={columns} id="audit_id"/></Feedback>
    <Pager offset={offset} size={pageSize} count={rows.length} busy={audit.isFetching} change={setOffset}/>
  </section>;
}

export function ResponseCenter({user, session}: {user: User; session: ResponseSession}) {
  const [params] = useSearchParams();
  const tab = getResponseTab(params.get('tab'));
  const [requestOpen, setRequestOpen] = useState(false);
  const [selected, setSelected] = useState<string>();
  const submission = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const admin = user.role === 'administrator';
  const permitted = admin || !adminTab(tab);

  return <div className="response-center">
    <div className="page-heading">
      <div><h1>Response Center</h1><p className="muted">Request, authorize and track endpoint response actions.</p></div>
      <button className="primary" onClick={() => setRequestOpen(true)}><Plus size={16}/>
        {submission?.phase === 'pending' || (submission?.phase === 'failed' && submission.uncertain)
          ? 'Resume request' : 'New request'}
      </button>
    </div>
    <nav className="response-tabs" aria-label="Response Center sections">
      {(Object.entries(responseTabs) as [ResponseTab, string][]).filter(([id]) => admin || !adminTab(id))
        .map(([id, title]) => <Link key={id} to={responseHref(id)}
          className={tab === id ? 'active' : undefined} aria-current={tab === id ? 'page' : undefined}>{title}</Link>)}
    </nav>
    {submission?.phase === 'resolved' &&
      <p className="notice" role="status">Request recorded: {states[submission.action.execution_state]}.</p>}
    {submission?.phase === 'pending' && <p className="muted" role="status">A request is awaiting a server response.</p>}
    {submission?.phase === 'failed' && submission.uncertain &&
      <p className="muted" role="status">A previous request may already exist. Resume it to reuse its original request key.</p>}
    {!permitted ? <section className="panel"><h2>Access denied</h2><p>Only administrators can view this section.</p></section>
      : tab === 'policies' ? <ResponsePolicy session={session}/>
      : tab === 'audit' ? <ActionAudit session={session}/>
      : <ActionList key={tab} session={session} pending={tab === 'pending'} inspect={setSelected}/>}
    <ResponseRequest user={user} session={session} open={requestOpen} close={() => setRequestOpen(false)}
      created={action => {setRequestOpen(false); setSelected(action.action_id);}}/>
    {selected && !requestOpen && <ActionDetail key={selected} user={user} session={session} id={selected}
      close={() => setSelected(undefined)} inspect={setSelected}/>}
  </div>;
}
