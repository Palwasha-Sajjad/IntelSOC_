\set ON_ERROR_STOP on
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL TIME ZONE 'UTC';

SELECT current_database() AS database, now() AS sampled_at_utc;

WITH expected(platform, device_id) AS (
    VALUES ('windows', 'bd4e32bb-274a-48c4-9379-ae430391cfc7'::uuid),
           ('linux',   'd4b0f148-9e0a-4e19-8397-07bd7dc298f4'::uuid)
)
SELECT e.platform AS expected_platform, e.device_id,
    CASE
        WHEN d.device_id IS NULL THEN 'not_registered'
        WHEN d.status <> 'active' THEN 'inactive_device'
        WHEN c.active_count = 0 THEN 'no_active_credential'
        WHEN s.last_heartbeat_at IS NULL OR NOT c.heartbeat_credential_active THEN 'no_current_heartbeat'
        WHEN s.platform <> e.platform OR s.last_heartbeat_at > now() THEN 'inconsistent'
        WHEN now() - s.last_heartbeat_at <= interval '90 seconds' THEN 'online'
        WHEN now() - s.last_heartbeat_at <= interval '180 seconds' THEN 'stale'
        ELSE 'offline'
    END AS heartbeat_status,
    s.last_heartbeat_at, round(extract(epoch FROM now() - s.last_heartbeat_at)) AS heartbeat_age_seconds,
    c.active_count, s.reported_capabilities
FROM expected e
LEFT JOIN public.registered_devices d ON d.device_id = e.device_id
LEFT JOIN public.response_agent_state s ON s.device_id = e.device_id
CROSS JOIN LATERAL (
    SELECT count(*) AS active_count, coalesce(bool_or(credential_id = s.credential_id), false) AS heartbeat_credential_active
    FROM public.response_agent_credentials
    WHERE device_id = e.device_id AND status = 'active'
) c
ORDER BY e.platform;

SELECT a.action_id, a.device_id, a.action_type, a.authorization_mode, a.execution_state,
    a.created_at, a.execution_deadline, p.decision AS approval, p.actor_type AS approval_actor, p.decided_at
FROM public.response_actions a
LEFT JOIN public.response_approvals p USING (action_id)
ORDER BY a.created_at DESC, a.action_id DESC
LIMIT 30;

SELECT attempt_id, action_id, device_id, state, lease_expires_at, dispatched_at,
    acknowledged_at, completed_at, outcome_code,
    (state = 'SUCCEEDED' AND outcome_code = 'postcondition_verified') IS TRUE AS postcondition_verified
FROM public.response_execution_attempts
ORDER BY created_at DESC, attempt_id DESC
LIMIT 30;

SELECT state, outcome_code, count(*), min(created_at) AS oldest, max(updated_at) AS latest_update
FROM public.response_execution_attempts
WHERE state IN ('UNKNOWN', 'FAILED', 'RESERVED', 'DISPATCHED', 'EXECUTING')
GROUP BY state, outcome_code
ORDER BY state, outcome_code;

SELECT created_at, audit_id, action_id, actor_type, event_type, from_state, to_state, reason_code
FROM public.response_audit_logs
ORDER BY created_at DESC, audit_id DESC
LIMIT 40;

SELECT revision, settings -> 'automatic_response_enabled' AS automatic_response_enabled, updated_at
FROM public.response_policies
WHERE singleton;

ROLLBACK;
