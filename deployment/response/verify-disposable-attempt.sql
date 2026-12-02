-- Invoke through psql with exact disposable action, attempt, device and credential UUIDs.
\set ON_ERROR_STOP on
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '5s';
SELECT current_database() = 'intelsoc_response_acceptance' AS acceptance_database \gset
\if :acceptance_database
WITH matched AS (
    SELECT a.action_id, a.action_type, a.authorization_mode, a.execution_state, a.original_action_id,
           a.requested_by, e.attempt_id, e.state, e.outcome_code,
           e.dispatched_at, e.acknowledged_at, e.completed_at,
           p.actor_user_id, p.actor_type, p.decision,
           r.original_attempt_id, r.claim_authorization IS NOT NULL AND r.completion IS NOT NULL
             AND r.original_action_id = a.original_action_id
             AND r.device_id = e.device_id AND r.credential_id = e.credential_id
             AND r.approver_id = p.actor_user_id AND source.target_key = a.target_key
             AND a.action_type = CASE source.action_type WHEN 'block_ip' THEN 'unblock_ip'
                                   WHEN 'lock_user' THEN 'unlock_user' WHEN 'sinkhole_domain' THEN 'unsinkhole_domain'
                                   WHEN 'isolate_host' THEN 'unisolate_host' END
             AND old.device_id = e.device_id AND old.state = 'SUCCEEDED'
             AND old.outcome_code = 'postcondition_verified' AS reversal_recorded,
           (SELECT settings ->> 'automatic_response_enabled'
            FROM public.response_policies WHERE singleton) AS automatic_response
    FROM public.response_actions a
    JOIN public.response_execution_attempts e USING (action_id, device_id)
    LEFT JOIN public.response_approvals p USING (action_id)
    LEFT JOIN public.response_reversal_exchanges r ON (r.action_id, r.attempt_id) = (a.action_id, e.attempt_id)
    LEFT JOIN public.response_actions source ON source.action_id = r.original_action_id
    LEFT JOIN public.response_execution_attempts old
      ON (old.action_id, old.attempt_id) = (r.original_action_id, r.original_attempt_id)
    WHERE (a.action_id, e.attempt_id, e.device_id, e.credential_id) =
          (:'action_id'::uuid, :'attempt_id'::uuid, :'device_id'::uuid, :'credential_id'::uuid)
)
SELECT m.action_type, m.execution_state, m.state AS attempt_state, m.outcome_code,
       m.dispatched_at, m.acknowledged_at, m.completed_at, m.original_action_id, m.original_attempt_id,
       CASE
           WHEN m.action_id IS NULL THEN 'attempt_not_found_for_exact_identity'
           WHEN m.action_type IN ('isolate_host', 'unisolate_host') THEN 'activation_gated'
           WHEN m.state = 'UNKNOWN' THEN 'unresolved'
           WHEN m.state NOT IN ('SUCCEEDED', 'NO_OP') THEN 'completion_not_recorded'
           WHEN (m.automatic_response = 'false' AND m.authorization_mode = 'manual'
                 AND m.execution_state = m.state AND m.actor_type = 'administrator' AND m.decision = 'approved'
                 AND m.dispatched_at <= m.acknowledged_at AND m.acknowledged_at <= m.completed_at
                 AND CASE WHEN m.original_action_id IS NULL THEN
                     m.state = 'SUCCEEDED' AND m.outcome_code = 'postcondition_verified'
                     AND m.requested_by <> m.actor_user_id
                   ELSE m.reversal_recorded AND (
                     (m.state = 'SUCCEEDED' AND m.outcome_code = 'postcondition_verified')
                     OR (m.state = 'NO_OP' AND m.outcome_code = 'already_satisfied')
                   ) END
                 AND CASE
                     WHEN m.original_action_id IS NOT NULL THEN EXISTS (
                         SELECT 1 FROM public.response_audit_logs l
                         WHERE l.action_id = m.action_id AND l.metadata->>'attempt_id' = m.attempt_id::text
                           AND l.event_type = 'execution_reversal_claim_authorized'
                           AND l.actor_type = 'administrator' AND l.actor_user_id = m.actor_user_id
                           AND l.to_state = 'EXECUTING' AND l.created_at = m.acknowledged_at
                     )
                     WHEN m.action_type = 'scan_endpoint' THEN true
                     ELSE EXISTS (
                         SELECT 1 FROM public.response_audit_logs l
                         WHERE l.action_id = m.action_id AND l.metadata->>'attempt_id' = m.attempt_id::text
                           AND l.event_type = CASE m.action_type
                               WHEN 'block_ip' THEN 'execution_ip_block_verified'
                               WHEN 'kill_process' THEN 'execution_process_exit_verified'
                               WHEN 'lock_user' THEN 'execution_account_restriction_verified'
                               WHEN 'sinkhole_domain' THEN 'execution_domain_sinkhole_verified' END
                           AND l.actor_type = 'agent_gateway' AND l.to_state = 'SUCCEEDED'
                           AND l.metadata->>'primary_completion' IS NOT NULL AND l.created_at = m.completed_at
                     )
                 END
                 AND EXISTS (
                     SELECT 1 FROM public.response_audit_logs l
                     WHERE l.action_id = m.action_id AND l.metadata->>'attempt_id' = m.attempt_id::text
                       AND l.event_type = 'execution_outcome' AND l.actor_type = 'agent_gateway'
                       AND l.to_state = m.state AND l.created_at = m.completed_at
                 )
                 AND EXISTS (
                     SELECT 1 FROM public.response_audit_logs l
                     WHERE l.action_id = m.action_id AND l.metadata->>'attempt_id' = m.attempt_id::text
                       AND l.event_type = 'execution_acknowledged' AND l.actor_type = 'agent_gateway'
                       AND l.to_state = 'EXECUTING' AND l.created_at = m.acknowledged_at
                 )
                 AND EXISTS (
                     SELECT 1 FROM public.response_audit_logs l
                     WHERE l.action_id = m.action_id AND l.metadata->>'attempt_id' = m.attempt_id::text
                       AND l.event_type = CASE WHEN m.original_action_id IS NULL THEN 'execution_issued'
                                              ELSE 'execution_reversal_offered' END
                       AND l.actor_type = 'agent_gateway' AND l.to_state = 'DISPATCHED'
                       AND l.created_at = m.dispatched_at
                 )) IS TRUE THEN 'verified_completion_recorded'
           ELSE 'completion_evidence_inconsistent'
       END AS persisted_evidence
FROM (VALUES (1)) AS report(singleton)
LEFT JOIN matched m ON true;
\else
\echo Refused outside the disposable acceptance database
\endif
ROLLBACK;
