-- Privileged Response Agent credentials are independent of telemetry enrollment.
CREATE TABLE public.response_agent_enrollment_tokens (
    enrollment_id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES public.registered_devices (device_id),
    verifier VARCHAR(64) NOT NULL CHECK (verifier ~ '^[0-9a-f]{64}$'),
    authorized_by UUID NOT NULL REFERENCES public.users (user_id),
    replaces_credential_id UUID,
    status VARCHAR(12) NOT NULL DEFAULT 'pending',
    issued_at TIMESTAMPTZ NOT NULL CHECK (isfinite(issued_at)),
    expires_at TIMESTAMPTZ NOT NULL CHECK (
        isfinite(expires_at) AND expires_at > issued_at AND expires_at <= issued_at + INTERVAL '10 minutes'
    ),
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES public.users (user_id),
    UNIQUE (enrollment_id, device_id),
    CHECK (CASE status
        WHEN 'pending' THEN consumed_at IS NULL AND revoked_at IS NULL AND revoked_by IS NULL
        WHEN 'consumed' THEN consumed_at IS NOT NULL AND consumed_at >= issued_at AND consumed_at < expires_at
            AND revoked_at IS NULL AND revoked_by IS NULL
        WHEN 'revoked' THEN consumed_at IS NULL AND revoked_at IS NOT NULL AND isfinite(revoked_at)
            AND revoked_at >= issued_at AND revoked_by IS NOT NULL
        ELSE FALSE
    END)
);

CREATE TABLE public.response_agent_credentials (
    credential_id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES public.registered_devices (device_id),
    enrollment_id UUID NOT NULL UNIQUE,
    verifier VARCHAR(64) NOT NULL CHECK (verifier ~ '^[0-9a-f]{64}$'),
    status VARCHAR(12) NOT NULL DEFAULT 'active',
    issued_at TIMESTAMPTZ NOT NULL CHECK (isfinite(issued_at)),
    ended_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES public.users (user_id),
    UNIQUE (credential_id, device_id),
    FOREIGN KEY (enrollment_id, device_id) REFERENCES public.response_agent_enrollment_tokens (enrollment_id, device_id),
    CHECK (CASE status
        WHEN 'active' THEN ended_at IS NULL AND revoked_by IS NULL
        WHEN 'superseded' THEN ended_at IS NOT NULL AND isfinite(ended_at)
            AND ended_at >= issued_at AND revoked_by IS NULL
        WHEN 'revoked' THEN ended_at IS NOT NULL AND isfinite(ended_at)
            AND ended_at >= issued_at AND revoked_by IS NOT NULL
        ELSE FALSE
    END)
);

ALTER TABLE public.response_agent_enrollment_tokens
    ADD FOREIGN KEY (replaces_credential_id, device_id)
    REFERENCES public.response_agent_credentials (credential_id, device_id);

CREATE UNIQUE INDEX uq_response_agent_pending_enrollment
    ON public.response_agent_enrollment_tokens (device_id) WHERE status = 'pending';

CREATE UNIQUE INDEX uq_response_agent_active_credential
    ON public.response_agent_credentials (device_id) WHERE status = 'active';

CREATE INDEX idx_response_agent_enrollment_history
    ON public.response_agent_enrollment_tokens (device_id, issued_at DESC, enrollment_id DESC);

CREATE INDEX idx_response_agent_credential_history
    ON public.response_agent_credentials (device_id, issued_at DESC, credential_id DESC);
