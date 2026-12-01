import {useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import {Fields, Records, label} from '../MonitorPage';
import {responseApi} from './api';
import type {ExecutionAttempt, HistoricalOutcome} from './api';
import {attemptStates, dateText, historicalConclusions, pageSize, uncertaintyReasons} from './model';
import type {ResponseSession} from './session';
import {Feedback, Pager, Refresh} from './ResponseUI';

function HistoricalDecision({outcome}: {outcome: HistoricalOutcome}) {
  return <Fields row={{
    conclusion: historicalConclusions[outcome.conclusion], reviewer: outcome.reviewer_user_id,
    evidence_source: outcome.source_id, verifier_version: outcome.verifier_version, policy_version: outcome.policy_version,
    observed_from: dateText(outcome.observed_from), observed_to: dateText(outcome.observed_to),
    verified_at: outcome.verified_at, decided_at: outcome.decided_at,
  }}/>;
}

function AttemptEvidence({session, actionId, attempt}: {
  session: ResponseSession; actionId: string; attempt: ExecutionAttempt;
}) {
  const [reviewOffset, setReviewOffset] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const scope = [...session.key, 'attempt', actionId, attempt.attempt_id];
  const reviewPage = {limit: pageSize, offset: reviewOffset};
  const auditPage = {limit: pageSize, offset: auditOffset, scope: 'actions' as const,
    action_id: actionId, attempt_id: attempt.attempt_id};
  const reviews = useQuery({queryKey: [...scope, 'reviews', reviewPage], retry: false,
    queryFn: ({signal}) => responseApi.evidenceReviews(actionId, attempt.attempt_id, reviewPage, signal)});
  const audit = useQuery({queryKey: [...scope, 'audit', auditPage], retry: false,
    queryFn: ({signal}) => responseApi.audit(auditPage, signal)});
  const adjudication = attempt.historical_adjudication;

  return <>
    <Fields row={{lease_expires_at: attempt.lease_expires_at, dispatched_at: attempt.dispatched_at,
      authorization_expires_at: attempt.authorization_expires_at, acknowledged_at: attempt.acknowledged_at,
      completed_at: attempt.completed_at}}/>
    {attempt.acknowledged_at && <p className="muted">Acknowledgement records receipt. Completion requires separate verification.</p>}
    <h4>Independent historical finding</h4>
    {adjudication ? <>
      <HistoricalDecision outcome={adjudication}/>
      {adjudication.verified_dispute && <><h4>Independently verified dispute</h4>
        <HistoricalDecision outcome={adjudication.verified_dispute}/></>}
    </> : <p className="muted">No independent historical finding is recorded.</p>}
    <div className="response-toolbar"><h4>Operator-reported reviews</h4>
      <Refresh busy={reviews.isFetching} refresh={() => {void reviews.refetch();}}/></div>
    <Feedback error={reviews.error} pending={reviews.isPending}>
      <Records rows={(reviews.data ?? []).map(item => ({...item, disposition: label(item.disposition)}))}
        id="review_id" columns={['reviewed_at', 'disposition', 'reviewer_user_id', 'evidence_reference']}/>
      <Pager offset={reviewOffset} size={pageSize} count={reviews.data?.length ?? 0} busy={reviews.isFetching} change={setReviewOffset}/>
    </Feedback>
    <div className="response-toolbar"><h4>Attempt audit</h4>
      <Refresh busy={audit.isFetching} refresh={() => {void audit.refetch();}}/></div>
    <Feedback error={audit.error} pending={audit.isPending}>
      <Records rows={(audit.data?.items ?? []).map(item => ({...item, event_type: label(item.event_type), actor_type: label(item.actor_type)}))}
        id="audit_id" columns={['created_at', 'event_type', 'actor_type']}/>
      <Pager offset={auditOffset} size={pageSize} count={audit.data?.items.length ?? 0} busy={audit.isFetching} change={setAuditOffset}/>
    </Feedback>
  </>;
}

export function ExecutionHistory({session, actionId, inspectOriginal}: {
  session: ResponseSession; actionId: string; inspectOriginal: (id: string) => void;
}) {
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string>();
  const page = {limit: pageSize, offset};
  const attempts = useQuery({queryKey: [...session.key, 'attempts', actionId, page], retry: false,
    queryFn: ({signal}) => responseApi.attempts(actionId, page, signal)});
  const rows = attempts.data ?? [];

  return <section>
    <div className="response-toolbar"><h3>Execution history</h3>
      <Refresh busy={attempts.isFetching} refresh={() => {void attempts.refetch();}}/></div>
    <Feedback error={attempts.error} pending={attempts.isPending}>
      {!rows.length && <p className="muted">No execution attempts are recorded on this page.</p>}
      {rows.map(attempt => <section className="record" key={attempt.attempt_id}>
        <Fields row={{attempt_id: attempt.attempt_id, state: attemptStates[attempt.state], created_at: attempt.created_at,
          ...(attempt.uncertainty_reason ? {uncertainty: uncertaintyReasons[attempt.uncertainty_reason]} : {})}}/>
        {attempt.original_action_id && <button type="button"
          onClick={() => inspectOriginal(attempt.original_action_id!)}>Inspect original mitigation</button>}
        <button type="button" aria-expanded={selected === attempt.attempt_id}
          aria-controls={'evidence-' + attempt.attempt_id} onClick={() => setSelected(
            selected === attempt.attempt_id ? undefined : attempt.attempt_id,
          )}>{selected === attempt.attempt_id ? 'Hide evidence' : 'Inspect evidence'}</button>
        <div id={'evidence-' + attempt.attempt_id}>
          {selected === attempt.attempt_id && <AttemptEvidence session={session} actionId={actionId} attempt={attempt}/>}
        </div>
      </section>)}
      <Pager offset={offset} size={pageSize} count={rows.length} busy={attempts.isFetching} change={value => {
        setOffset(value); setSelected(undefined);
      }}/>
    </Feedback>
  </section>;
}
