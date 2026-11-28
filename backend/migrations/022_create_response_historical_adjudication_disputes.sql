-- Each adjudication can have one independently verified contradiction. Its original binding stays immutable.
CREATE TABLE public.response_historical_adjudication_disputes (
    dispute_id UUID PRIMARY KEY CHECK (dispute_id <> '00000000-0000-0000-0000-000000000000'),
    adjudication_id UUID NOT NULL UNIQUE REFERENCES public.response_historical_adjudications (adjudication_id),
    reviewer_user_id UUID NOT NULL REFERENCES public.users (user_id),
    request_id UUID NOT NULL CHECK (request_id <> '00000000-0000-0000-0000-000000000000'),
    conclusion VARCHAR(24) NOT NULL CHECK (
        conclusion IN ('postcondition_verified', 'already_satisfied', 'execution_failed')
    ),
    evidence_digest VARCHAR(64) NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
    source_id UUID NOT NULL CHECK (source_id <> '00000000-0000-0000-0000-000000000000'),
    verifier_version INTEGER NOT NULL CHECK (verifier_version > 0),
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    observed_from TIMESTAMPTZ NOT NULL CHECK (isfinite(observed_from)),
    observed_to TIMESTAMPTZ NOT NULL CHECK (isfinite(observed_to)),
    verified_at TIMESTAMPTZ NOT NULL CHECK (isfinite(verified_at)),
    decided_at TIMESTAMPTZ NOT NULL CHECK (isfinite(decided_at)),
    CHECK (observed_from <= observed_to AND observed_to <= verified_at
           AND verified_at <= decided_at AND decided_at - verified_at < INTERVAL '60 seconds'),
    CONSTRAINT fk_response_adjudication_dispute_audit FOREIGN KEY (dispute_id)
        REFERENCES public.response_audit_logs (audit_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE FUNCTION public.check_response_adjudication_dispute()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    original public.response_historical_adjudications%ROWTYPE;
    audit public.response_audit_logs%ROWTYPE;
    action_state VARCHAR(20);
    attempt_state VARCHAR(12);
BEGIN
    -- The FK and migration 021's append-only and snapshot constraints make the original facts stable.
    SELECT * INTO original FROM public.response_historical_adjudications WHERE adjudication_id = NEW.adjudication_id;
    IF NEW.conclusion IS NOT DISTINCT FROM original.conclusion
        OR NEW.evidence_digest IS NOT DISTINCT FROM original.evidence_digest
        OR NEW.observed_from < original.attempt_dispatched_at
        OR NEW.observed_to >= original.attempt_lease_expires_at
        OR NEW.decided_at < original.decided_at
    THEN
        RAISE check_violation USING
            MESSAGE = 'verified dispute does not match the original adjudication',
            CONSTRAINT = 'response_adjudication_dispute_original_binding';
    END IF;

    SELECT execution_state INTO action_state FROM public.response_actions
        WHERE action_id = original.action_id FOR SHARE;
    SELECT state INTO attempt_state FROM public.response_execution_attempts
        WHERE action_id = original.action_id AND attempt_id = original.attempt_id FOR SHARE;
    IF action_state IS DISTINCT FROM 'UNKNOWN' OR attempt_state IS DISTINCT FROM 'UNKNOWN' THEN
        RAISE check_violation USING
            MESSAGE = 'verified dispute requires an unresolved execution attempt',
            CONSTRAINT = 'response_adjudication_dispute_original_binding';
    END IF;

    SELECT * INTO audit FROM public.response_audit_logs WHERE audit_id = NEW.dispute_id;
    IF NOT FOUND THEN
        RAISE foreign_key_violation USING
            MESSAGE = 'verified dispute requires a linked audit record',
            CONSTRAINT = 'fk_response_adjudication_dispute_audit';
    END IF;
    IF audit.action_id IS DISTINCT FROM original.action_id
        OR audit.actor_user_id IS DISTINCT FROM NEW.reviewer_user_id
        OR audit.actor_type <> 'administrator'
        OR audit.event_type <> 'historical_adjudication_disputed'
        OR audit.metadata -> 'attempt_id' IS DISTINCT FROM to_jsonb(original.attempt_id::text)
        OR audit.created_at IS DISTINCT FROM NEW.decided_at
        OR audit.from_state IS DISTINCT FROM 'UNKNOWN'
        OR audit.to_state IS DISTINCT FROM 'UNKNOWN'
    THEN
        RAISE check_violation USING
            MESSAGE = 'verified dispute audit binding does not match',
            CONSTRAINT = 'response_adjudication_dispute_audit_binding';
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER response_adjudication_dispute_binding
AFTER INSERT ON public.response_historical_adjudication_disputes
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.check_response_adjudication_dispute();

CREATE FUNCTION public.reject_response_adjudication_dispute_change()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE check_violation USING MESSAGE = 'verified adjudication dispute history is append-only';
END;
$$;

CREATE TRIGGER response_adjudication_dispute_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON public.response_historical_adjudication_disputes
FOR EACH STATEMENT EXECUTE FUNCTION public.reject_response_adjudication_dispute_change();

-- Protect the dedicated audit event even before a dispute links to it, including same-ID replacement.
CREATE TRIGGER response_adjudication_dispute_audit_immutable
BEFORE UPDATE OR DELETE ON public.response_audit_logs
FOR EACH ROW WHEN (OLD.event_type = 'historical_adjudication_disputed')
EXECUTE FUNCTION public.reject_response_adjudication_dispute_change();
