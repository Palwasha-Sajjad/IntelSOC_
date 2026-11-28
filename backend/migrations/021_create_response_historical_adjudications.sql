-- Only attempts referenced by an adjudication have their original evidence window pinned.
CREATE UNIQUE INDEX uq_response_execution_attempt_adjudication_snapshot
    ON public.response_execution_attempts
        (attempt_id, action_id, authorization_digest, dispatched_at, lease_expires_at);

-- Historical conclusions are independent of execution state and dispatch eligibility.
CREATE TABLE public.response_historical_adjudications (
    adjudication_id UUID PRIMARY KEY CHECK (adjudication_id <> '00000000-0000-0000-0000-000000000000'),
    action_id UUID NOT NULL,
    attempt_id UUID NOT NULL UNIQUE,
    device_id UUID NOT NULL,
    reviewer_user_id UUID NOT NULL REFERENCES public.users (user_id),
    request_id UUID NOT NULL CHECK (request_id <> '00000000-0000-0000-0000-000000000000'),
    conclusion VARCHAR(24) NOT NULL CHECK (
        conclusion IN ('postcondition_verified', 'already_satisfied', 'execution_failed')
    ),
    authorization_digest VARCHAR(64) NOT NULL CHECK (authorization_digest ~ '^[0-9a-f]{64}$'),
    attempt_dispatched_at TIMESTAMPTZ NOT NULL,
    attempt_lease_expires_at TIMESTAMPTZ NOT NULL,
    evidence_digest VARCHAR(64) NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
    source_id UUID NOT NULL CHECK (source_id <> '00000000-0000-0000-0000-000000000000'),
    verifier_version INTEGER NOT NULL CHECK (verifier_version > 0),
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    observed_from TIMESTAMPTZ NOT NULL CHECK (isfinite(observed_from)),
    observed_to TIMESTAMPTZ NOT NULL CHECK (isfinite(observed_to)),
    verified_at TIMESTAMPTZ NOT NULL CHECK (isfinite(verified_at)),
    decided_at TIMESTAMPTZ NOT NULL CHECK (isfinite(decided_at)),
    evidence_review_count BIGINT NOT NULL CHECK (evidence_review_count >= 0),
    CHECK (observed_from <= observed_to AND observed_to <= verified_at
           AND verified_at <= decided_at AND decided_at - verified_at < INTERVAL '60 seconds'),
    CONSTRAINT response_historical_adjudication_observation_window
        CHECK (attempt_dispatched_at <= observed_from AND observed_to < attempt_lease_expires_at),
    CONSTRAINT fk_response_historical_adjudication_attempt_snapshot
        FOREIGN KEY (attempt_id, action_id, authorization_digest, attempt_dispatched_at, attempt_lease_expires_at)
        REFERENCES public.response_execution_attempts
            (attempt_id, action_id, authorization_digest, dispatched_at, lease_expires_at),
    FOREIGN KEY (action_id, device_id) REFERENCES public.response_actions (action_id, device_id),
    CONSTRAINT fk_response_historical_adjudication_audit FOREIGN KEY (adjudication_id)
        REFERENCES public.response_audit_logs (audit_id) DEFERRABLE INITIALLY DEFERRED
);

-- Derive the authoritative bounds at insert. The foreign key serializes concurrent key changes.
CREATE FUNCTION public.derive_response_historical_adjudication_window()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    SELECT dispatched_at, lease_expires_at INTO NEW.attempt_dispatched_at, NEW.attempt_lease_expires_at
    FROM public.response_execution_attempts
    WHERE attempt_id = NEW.attempt_id AND action_id = NEW.action_id;
    IF NEW.attempt_dispatched_at IS NULL OR NEW.attempt_lease_expires_at IS NULL THEN
        RAISE foreign_key_violation USING
            MESSAGE = 'historical adjudication requires an issued execution attempt',
            CONSTRAINT = 'fk_response_historical_adjudication_attempt_snapshot';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER response_historical_adjudication_window
BEFORE INSERT ON public.response_historical_adjudications
FOR EACH ROW EXECUTE FUNCTION public.derive_response_historical_adjudication_window();

CREATE FUNCTION public.check_response_historical_adjudication()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    audit public.response_audit_logs%ROWTYPE;
    attempt public.response_execution_attempts%ROWTYPE;
    action_state VARCHAR(20);
BEGIN
    SELECT execution_state INTO action_state FROM public.response_actions
        WHERE action_id = NEW.action_id FOR SHARE;
    SELECT * INTO attempt FROM public.response_execution_attempts
        WHERE attempt_id = NEW.attempt_id AND action_id = NEW.action_id FOR SHARE;
    IF action_state IS DISTINCT FROM 'UNKNOWN'
        OR attempt.state IS DISTINCT FROM 'UNKNOWN'
        OR attempt.device_id IS DISTINCT FROM NEW.device_id
        OR NEW.evidence_review_count <> (
            SELECT count(*) FROM public.response_evidence_reviews WHERE attempt_id = NEW.attempt_id
        )
    THEN
        RAISE check_violation USING
            MESSAGE = 'historical adjudication does not match the unresolved attempt',
            CONSTRAINT = 'response_historical_adjudication_attempt_binding';
    END IF;

    SELECT * INTO audit FROM public.response_audit_logs WHERE audit_id = NEW.adjudication_id;
    IF NOT FOUND THEN
        RAISE foreign_key_violation USING
            MESSAGE = 'historical adjudication requires a linked audit record',
            CONSTRAINT = 'fk_response_historical_adjudication_audit';
    END IF;
    IF audit.action_id IS DISTINCT FROM NEW.action_id
        OR audit.actor_user_id IS DISTINCT FROM NEW.reviewer_user_id
        OR audit.actor_type <> 'administrator'
        OR audit.event_type <> 'historical_adjudication_recorded'
        OR audit.metadata -> 'attempt_id' IS DISTINCT FROM to_jsonb(NEW.attempt_id::text)
        OR audit.created_at IS DISTINCT FROM NEW.decided_at
        OR audit.from_state IS DISTINCT FROM 'UNKNOWN'
        OR audit.to_state IS DISTINCT FROM 'UNKNOWN'
    THEN
        RAISE check_violation USING
            MESSAGE = 'historical adjudication audit binding does not match',
            CONSTRAINT = 'response_historical_adjudication_audit_binding';
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER response_historical_adjudication_binding
AFTER INSERT ON public.response_historical_adjudications
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.check_response_historical_adjudication();

CREATE FUNCTION public.reject_response_historical_adjudication_change()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE check_violation USING MESSAGE = 'historical adjudication history is append-only';
END;
$$;

CREATE TRIGGER response_historical_adjudication_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON public.response_historical_adjudications
FOR EACH STATEMENT EXECUTE FUNCTION public.reject_response_historical_adjudication_change();

-- Guard the audit event type even before an adjudication references it.
CREATE TRIGGER response_historical_adjudication_audit_immutable
BEFORE UPDATE OR DELETE ON public.response_audit_logs
FOR EACH ROW WHEN (OLD.event_type = 'historical_adjudication_recorded')
EXECUTE FUNCTION public.reject_response_historical_adjudication_change();
