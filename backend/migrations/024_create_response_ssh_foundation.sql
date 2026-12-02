CREATE TABLE public.response_ssh_devices (
    device_id UUID PRIMARY KEY REFERENCES public.registered_devices (device_id),
    host VARCHAR(253) NOT NULL CHECK (length(host) > 0),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username VARCHAR(64) NOT NULL CHECK (username ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$'),
    expected_hostname VARCHAR(63) NOT NULL CHECK (expected_hostname ~ '^[A-Za-z0-9][A-Za-z0-9-]{0,62}$'),
    expected_sid VARCHAR(96) NOT NULL CHECK (expected_sid ~ '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$'),
    host_public_key VARCHAR(128) NOT NULL CHECK (host_public_key ~ '^ssh-ed25519 [A-Za-z0-9+/]{68}$'),
    host_fingerprint VARCHAR(50) NOT NULL CHECK (host_fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
    identity_ref VARCHAR(48) NOT NULL CHECK (identity_ref ~ '^[a-z0-9][a-z0-9_-]{0,47}$'),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_by UUID NOT NULL REFERENCES public.users (user_id),
    updated_at TIMESTAMPTZ NOT NULL CHECK (isfinite(updated_at))
);

CREATE TABLE public.response_ssh_jobs (
    job_id UUID PRIMARY KEY,
    action_id UUID NOT NULL UNIQUE,
    device_id UUID NOT NULL REFERENCES public.response_ssh_devices (device_id),
    config_revision INTEGER NOT NULL CHECK (config_revision > 0),
    queued_by UUID NOT NULL REFERENCES public.users (user_id),
    queued_at TIMESTAMPTZ NOT NULL CHECK (isfinite(queued_at)),
    state VARCHAR(9) NOT NULL DEFAULT 'QUEUED',
    owner_id UUID,
    claimed_at TIMESTAMPTZ,
    claim_expires_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    outcome_code VARCHAR(32),
    evidence_id UUID,
    FOREIGN KEY (action_id, device_id) REFERENCES public.response_actions (action_id, device_id),
    CHECK (
        (owner_id IS NULL AND claimed_at IS NULL AND claim_expires_at IS NULL)
        OR (owner_id IS NOT NULL AND claimed_at IS NOT NULL AND claim_expires_at IS NOT NULL
            AND isfinite(claimed_at) AND isfinite(claim_expires_at)
            AND claimed_at >= queued_at AND claim_expires_at > claimed_at
            AND claim_expires_at <= claimed_at + INTERVAL '120 seconds')
    ),
    CHECK (finished_at IS NULL OR (isfinite(finished_at) AND finished_at >= COALESCE(claimed_at, queued_at))),
    CHECK ((CASE state
        WHEN 'QUEUED' THEN owner_id IS NULL AND finished_at IS NULL AND outcome_code IS NULL AND evidence_id IS NULL
        WHEN 'CLAIMED' THEN owner_id IS NOT NULL AND finished_at IS NULL AND outcome_code IS NULL AND evidence_id IS NULL
        WHEN 'DENIED' THEN finished_at IS NOT NULL AND outcome_code IN
            ('ineligible', 'preflight_denied', 'identity_mismatch') AND evidence_id IS NULL
        WHEN 'UNKNOWN' THEN owner_id IS NOT NULL AND finished_at IS NOT NULL AND outcome_code IN
            ('claim_expired', 'executor_unavailable', 'verification_unavailable', 'verification_rejected')
            AND evidence_id IS NULL
        WHEN 'SUCCEEDED' THEN owner_id IS NOT NULL AND finished_at < claim_expires_at
            AND outcome_code = 'postcondition_verified' AND evidence_id IS NOT NULL
        WHEN 'NO_OP' THEN owner_id IS NOT NULL AND finished_at < claim_expires_at
            AND outcome_code = 'already_satisfied' AND evidence_id IS NOT NULL
        WHEN 'FAILED' THEN owner_id IS NOT NULL AND finished_at < claim_expires_at
            AND outcome_code = 'execution_failed' AND evidence_id IS NOT NULL
        ELSE FALSE END) IS TRUE)
);

CREATE INDEX idx_response_ssh_jobs_queue
    ON public.response_ssh_jobs (queued_at, job_id) WHERE state = 'QUEUED';
CREATE INDEX idx_response_ssh_jobs_expiry
    ON public.response_ssh_jobs (claim_expires_at, job_id) WHERE state = 'CLAIMED';
CREATE UNIQUE INDEX uq_response_ssh_device_unresolved
    ON public.response_ssh_jobs (device_id) WHERE state IN ('CLAIMED', 'UNKNOWN');
CREATE UNIQUE INDEX uq_response_ssh_evidence
    ON public.response_ssh_jobs (evidence_id) WHERE evidence_id IS NOT NULL;
