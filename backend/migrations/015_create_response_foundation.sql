-- Domain validation enforces parameter values and canonical targets.
-- Submission, transitions, and audit writes must share a transaction.
-- Dispatch leases, active mitigation ownership, and mutation idempotency
-- beyond creation belong to later migrations.
CREATE TABLE IF NOT EXISTS response_actions (
    action_id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES registered_devices(device_id),
    incident_id UUID REFERENCES incidents(incident_id),
    alert_id UUID REFERENCES security_alerts(alert_id),
    action_type VARCHAR(24) NOT NULL CHECK (action_type IN (
        'block_ip', 'kill_process', 'lock_user', 'isolate_host',
        'sinkhole_domain', 'scan_endpoint', 'unblock_ip', 'unlock_user',
        'unisolate_host', 'unsinkhole_domain'
    )),
    authorization_mode VARCHAR(20) NOT NULL CHECK (
        authorization_mode IN ('manual', 'approval_based', 'automatic')
    ),
    execution_state VARCHAR(20) NOT NULL DEFAULT 'PENDING_APPROVAL' CHECK (
        execution_state IN (
            'PENDING_APPROVAL', 'APPROVED', 'QUEUED', 'DISPATCHED', 'EXECUTING',
            'SUCCEEDED', 'FAILED', 'NO_OP', 'REJECTED', 'CANCELLED', 'EXPIRED', 'UNKNOWN'
        )
    ),
    target_key VARCHAR(512) NOT NULL CHECK (btrim(target_key) <> ''),
    parameters JSONB NOT NULL CHECK (jsonb_typeof(parameters) = 'object'),
    requested_by UUID REFERENCES users(user_id),
    reason VARCHAR(4000) NOT NULL CHECK (reason ~ '[^[:space:]]'),
    is_recommendation BOOLEAN NOT NULL DEFAULT FALSE,
    idempotency_scope VARCHAR(128),
    idempotency_key VARCHAR(128),
    request_digest VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW() CHECK (isfinite(created_at)),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() CHECK (isfinite(updated_at)),
    execution_deadline TIMESTAMPTZ NOT NULL CHECK (
        isfinite(execution_deadline) AND execution_deadline > created_at
    ),
    mitigation_duration_seconds INTEGER,
    evidence_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (
        jsonb_typeof(evidence_snapshot) = 'object'
    ),
    policy_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (
        jsonb_typeof(policy_snapshot) = 'object'
    ),
    original_action_id UUID,
    UNIQUE (idempotency_scope, idempotency_key),
    UNIQUE (action_id, device_id),
    FOREIGN KEY (incident_id, alert_id) REFERENCES incident_alerts(incident_id, alert_id),
    FOREIGN KEY (original_action_id, device_id) REFERENCES response_actions(action_id, device_id),
    CHECK (original_action_id IS NULL OR original_action_id <> action_id),
    CHECK (
        (original_action_id IS NOT NULL) = (action_type IN (
            'unblock_ip', 'unlock_user', 'unisolate_host', 'unsinkhole_domain'
        ))
    ),
    CHECK (authorization_mode <> 'automatic' OR action_type = 'block_ip'),
    CHECK (authorization_mode <> 'manual' OR requested_by IS NOT NULL),
    CHECK (
        NOT is_recommendation OR (
            authorization_mode = 'approval_based' AND incident_id IS NOT NULL
            AND alert_id IS NOT NULL AND original_action_id IS NULL
        )
    ),
    CHECK (
        (idempotency_scope IS NULL AND idempotency_key IS NULL AND request_digest IS NULL)
        OR (
            idempotency_scope IS NOT NULL AND btrim(idempotency_scope) <> ''
            AND idempotency_key IS NOT NULL AND btrim(idempotency_key) <> ''
            AND request_digest IS NOT NULL AND request_digest ~ '^[0-9a-f]{64}$'
        )
    ),
    CHECK (
        CASE WHEN action_type IN ('block_ip', 'lock_user', 'isolate_host', 'sinkhole_domain')
            THEN mitigation_duration_seconds IS NOT NULL AND mitigation_duration_seconds > 0
            ELSE mitigation_duration_seconds IS NULL
        END
    ),
    CHECK (CASE
        WHEN action_type IN ('block_ip', 'unblock_ip') THEN
            parameters ?& ARRAY['ip']
            AND parameters - ARRAY['ip'] = '{}'::jsonb
            AND jsonb_typeof(parameters -> 'ip') = 'string'
        WHEN action_type = 'kill_process' THEN
            parameters ?& ARRAY['pid', 'started_at', 'executable']
            AND parameters - ARRAY['pid', 'started_at', 'executable'] = '{}'::jsonb
            AND jsonb_typeof(parameters -> 'pid') = 'number'
            AND jsonb_typeof(parameters -> 'started_at') = 'string'
            AND jsonb_typeof(parameters -> 'executable') = 'string'
        WHEN action_type IN ('lock_user', 'unlock_user') THEN
            parameters ?& ARRAY['account_id', 'restriction']
            AND parameters - ARRAY['account_id', 'restriction'] = '{}'::jsonb
            AND jsonb_typeof(parameters -> 'account_id') = 'string'
            AND jsonb_typeof(parameters -> 'restriction') = 'string'
        WHEN action_type IN ('isolate_host', 'unisolate_host', 'scan_endpoint') THEN
            parameters ?& ARRAY['profile']
            AND parameters - ARRAY['profile'] = '{}'::jsonb
            AND jsonb_typeof(parameters -> 'profile') = 'string'
        WHEN action_type IN ('sinkhole_domain', 'unsinkhole_domain') THEN
            parameters ?& ARRAY['domain', 'profile']
            AND parameters - ARRAY['domain', 'profile'] = '{}'::jsonb
            AND jsonb_typeof(parameters -> 'domain') = 'string'
            AND jsonb_typeof(parameters -> 'profile') = 'string'
        ELSE FALSE
    END)
);

CREATE INDEX IF NOT EXISTS idx_response_actions_claim
ON response_actions (device_id, created_at, action_id)
WHERE execution_state = 'QUEUED';

CREATE INDEX IF NOT EXISTS idx_response_actions_deadline
ON response_actions (execution_deadline)
WHERE execution_state IN ('PENDING_APPROVAL', 'APPROVED', 'QUEUED');

CREATE INDEX IF NOT EXISTS idx_response_actions_incident
ON response_actions (incident_id, created_at);

CREATE INDEX IF NOT EXISTS idx_response_actions_original
ON response_actions (original_action_id)
WHERE original_action_id IS NOT NULL;

-- Verified active mitigation reservations are added with the mitigation ledger.
CREATE UNIQUE INDEX IF NOT EXISTS idx_response_actions_recommendation
ON response_actions (incident_id, device_id, action_type, target_key)
WHERE is_recommendation AND execution_state IN (
    'PENDING_APPROVAL', 'APPROVED', 'QUEUED', 'DISPATCHED', 'EXECUTING', 'UNKNOWN'
);

CREATE TABLE IF NOT EXISTS response_approvals (
    approval_id UUID PRIMARY KEY,
    action_id UUID NOT NULL UNIQUE REFERENCES response_actions(action_id),
    decision VARCHAR(10) NOT NULL CHECK (decision IN ('approved', 'rejected')),
    actor_type VARCHAR(16) NOT NULL CHECK (actor_type IN ('administrator', 'policy')),
    actor_user_id UUID REFERENCES users(user_id),
    policy_revision VARCHAR(128),
    reason VARCHAR(4000) NOT NULL CHECK (reason ~ '[^[:space:]]'),
    decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW() CHECK (isfinite(decided_at)),
    CHECK (
        (actor_type = 'administrator' AND actor_user_id IS NOT NULL AND policy_revision IS NULL)
        OR (actor_type = 'policy' AND actor_user_id IS NULL AND policy_revision IS NOT NULL
            AND btrim(policy_revision) <> '' AND decision = 'approved')
    )
);

-- Application code only appends audit entries. Database privileges and
-- transactional enforcement are configured with the persistence service.
CREATE TABLE IF NOT EXISTS response_audit_logs (
    audit_id UUID PRIMARY KEY,
    action_id UUID NOT NULL REFERENCES response_actions(action_id),
    actor_type VARCHAR(20) NOT NULL CHECK (
        actor_type IN ('analyst', 'administrator', 'service', 'agent_gateway', 'reconciler')
    ),
    actor_user_id UUID REFERENCES users(user_id),
    event_type VARCHAR(50) NOT NULL CHECK (btrim(event_type) <> ''),
    from_state VARCHAR(24),
    to_state VARCHAR(24),
    reason_code VARCHAR(64) NOT NULL CHECK (btrim(reason_code) <> ''),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW() CHECK (isfinite(created_at)),
    CHECK ((actor_type IN ('analyst', 'administrator')) = (actor_user_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_response_audit_logs_action
ON response_audit_logs (action_id, created_at, audit_id);
