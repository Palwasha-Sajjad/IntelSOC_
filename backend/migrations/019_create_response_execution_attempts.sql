-- Action row locks coordinate service transitions and acquisition; uniqueness is also enforced here.
CREATE TABLE public.response_execution_attempts (
    attempt_id UUID PRIMARY KEY CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000'),
    action_id UUID NOT NULL,
    device_id UUID NOT NULL,
    credential_id UUID NOT NULL,
    owner_id UUID NOT NULL CHECK (owner_id <> '00000000-0000-0000-0000-000000000000'),
    state VARCHAR(12) NOT NULL DEFAULT 'RESERVED',
    created_at TIMESTAMPTZ NOT NULL CHECK (isfinite(created_at)),
    updated_at TIMESTAMPTZ NOT NULL CHECK (isfinite(updated_at) AND updated_at >= created_at),
    lease_started_at TIMESTAMPTZ NOT NULL CHECK (
        isfinite(lease_started_at) AND lease_started_at BETWEEN created_at AND updated_at
    ),
    lease_expires_at TIMESTAMPTZ NOT NULL CHECK (
        isfinite(lease_expires_at) AND lease_expires_at > lease_started_at
        AND lease_expires_at <= lease_started_at + INTERVAL '300 seconds'
    ),
    dispatched_at TIMESTAMPTZ CHECK (isfinite(dispatched_at) AND dispatched_at BETWEEN created_at AND updated_at),
    authorization_expires_at TIMESTAMPTZ,
    authorization_digest VARCHAR(64),
    acknowledged_at TIMESTAMPTZ CHECK (
        acknowledged_at IS NULL OR (dispatched_at IS NOT NULL AND isfinite(acknowledged_at)
            AND acknowledged_at BETWEEN dispatched_at AND updated_at AND acknowledged_at < lease_expires_at)
    ),
    completed_at TIMESTAMPTZ CHECK (isfinite(completed_at) AND completed_at BETWEEN created_at AND updated_at),
    outcome_code VARCHAR(24),
    FOREIGN KEY (action_id, device_id) REFERENCES public.response_actions (action_id, device_id),
    FOREIGN KEY (credential_id, device_id) REFERENCES public.response_agent_credentials (credential_id, device_id),
    CHECK (CASE WHEN dispatched_at IS NULL THEN
        authorization_digest IS NULL AND authorization_expires_at IS NULL
        ELSE authorization_digest IS NOT NULL AND authorization_digest ~ '^[0-9a-f]{64}$'
             AND authorization_expires_at IS NOT NULL AND isfinite(authorization_expires_at)
             AND authorization_expires_at > dispatched_at
             AND authorization_expires_at <= dispatched_at + INTERVAL '60 seconds'
             AND authorization_expires_at <= lease_expires_at
        END),
    CHECK ((CASE state
        WHEN 'RESERVED' THEN dispatched_at IS NULL AND completed_at IS NULL AND outcome_code IS NULL
        WHEN 'ABANDONED' THEN dispatched_at IS NULL AND completed_at IS NOT NULL
            AND outcome_code IN ('lease_expired', 'action_cancelled', 'action_expired')
        WHEN 'DISPATCHED' THEN dispatched_at IS NOT NULL AND acknowledged_at IS NULL
            AND completed_at IS NULL AND outcome_code IS NULL
        WHEN 'EXECUTING' THEN acknowledged_at IS NOT NULL AND completed_at IS NULL AND outcome_code IS NULL
        WHEN 'UNKNOWN' THEN dispatched_at IS NOT NULL AND completed_at IS NULL
            AND outcome_code IN ('inconclusive', 'lease_expired')
        WHEN 'SUCCEEDED' THEN acknowledged_at IS NOT NULL AND completed_at >= acknowledged_at AND completed_at < lease_expires_at
            AND outcome_code = 'postcondition_verified'
        WHEN 'NO_OP' THEN acknowledged_at IS NOT NULL AND completed_at >= acknowledged_at AND completed_at < lease_expires_at
            AND outcome_code = 'already_satisfied'
        WHEN 'FAILED' THEN acknowledged_at IS NOT NULL AND completed_at >= acknowledged_at AND completed_at < lease_expires_at
            AND outcome_code = 'execution_failed'
        ELSE FALSE
    END) IS TRUE)
);

CREATE UNIQUE INDEX uq_response_execution_unresolved
    ON public.response_execution_attempts (action_id)
    WHERE state IN ('RESERVED', 'DISPATCHED', 'EXECUTING', 'UNKNOWN');

CREATE INDEX idx_response_execution_lease
    ON public.response_execution_attempts (lease_expires_at, attempt_id)
    WHERE state IN ('RESERVED', 'DISPATCHED', 'EXECUTING');

CREATE INDEX idx_response_execution_action_history
    ON public.response_execution_attempts (action_id, created_at, attempt_id);
