-- Bind reviewed attempts to their owning actions without changing any attempt data.
CREATE UNIQUE INDEX uq_response_execution_attempt_action
    ON public.response_execution_attempts (attempt_id, action_id);

-- Reviews record operator observations. They confer no execution or verification authority.
CREATE TABLE public.response_evidence_reviews (
    review_id UUID PRIMARY KEY CHECK (review_id <> '00000000-0000-0000-0000-000000000000'),
    attempt_id UUID NOT NULL,
    action_id UUID NOT NULL,
    reviewer_user_id UUID NOT NULL REFERENCES public.users (user_id),
    request_id UUID NOT NULL CHECK (request_id <> '00000000-0000-0000-0000-000000000000'),
    reviewed_at TIMESTAMPTZ NOT NULL CHECK (isfinite(reviewed_at)),
    disposition VARCHAR(24) NOT NULL CHECK (disposition IN ('recorded', 'insufficient', 'conflicting')),
    evidence_reference UUID NOT NULL CHECK (evidence_reference <> '00000000-0000-0000-0000-000000000000'),
    UNIQUE (attempt_id, reviewer_user_id, request_id),
    CONSTRAINT fk_response_evidence_review_attempt_action FOREIGN KEY (attempt_id, action_id)
        REFERENCES public.response_execution_attempts (attempt_id, action_id),
    CONSTRAINT fk_response_evidence_review_audit FOREIGN KEY (review_id)
        REFERENCES public.response_audit_logs (audit_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX idx_response_evidence_review_history
    ON public.response_evidence_reviews (attempt_id, reviewed_at, review_id);

-- Derive the scope for callers that only supply the attempt ID.
CREATE FUNCTION public.derive_response_evidence_review_action()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    SELECT action_id INTO NEW.action_id FROM public.response_execution_attempts
        WHERE attempt_id = NEW.attempt_id;
    IF NOT FOUND THEN
        RAISE foreign_key_violation USING
            MESSAGE = 'response evidence review requires an execution attempt',
            CONSTRAINT = 'fk_response_evidence_review_attempt_action';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER response_evidence_review_action
BEFORE INSERT ON public.response_evidence_reviews
FOR EACH ROW WHEN (NEW.action_id IS NULL) EXECUTE FUNCTION public.derive_response_evidence_review_action();

-- The review and its audit row can be inserted in either order in one transaction.
CREATE FUNCTION public.check_response_evidence_review_audit_binding()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    audit public.response_audit_logs%ROWTYPE;
BEGIN
    SELECT * INTO audit FROM public.response_audit_logs
        WHERE audit_id = NEW.review_id;
    IF NOT FOUND THEN
        RAISE foreign_key_violation USING
            MESSAGE = 'response evidence review requires a linked audit record',
            CONSTRAINT = 'fk_response_evidence_review_audit';
    END IF;

    IF audit.action_id IS DISTINCT FROM NEW.action_id
        OR audit.actor_user_id IS DISTINCT FROM NEW.reviewer_user_id
        OR audit.actor_type <> 'administrator'
        OR audit.event_type <> 'execution_review_recorded'
        OR audit.metadata -> 'attempt_id' IS DISTINCT FROM to_jsonb(NEW.attempt_id::text)
    THEN
        RAISE check_violation USING
            MESSAGE = 'response evidence review audit binding does not match',
            CONSTRAINT = 'response_evidence_review_audit_binding';
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER response_evidence_review_audit_binding
AFTER INSERT ON public.response_evidence_reviews
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.check_response_evidence_review_audit_binding();

CREATE FUNCTION public.protect_response_evidence_audit_binding()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR
        (OLD.audit_id, OLD.action_id, OLD.actor_user_id, OLD.actor_type, OLD.event_type, OLD.metadata -> 'attempt_id')
            IS DISTINCT FROM
        (NEW.audit_id, NEW.action_id, NEW.actor_user_id, NEW.actor_type, NEW.event_type, NEW.metadata -> 'attempt_id')
    THEN
        RAISE check_violation USING MESSAGE = 'response evidence review audit binding is immutable';
    END IF;
    RETURN NEW;
END;
$$;

-- A deferred foreign key alone would allow deletion followed by same-ID replacement.
CREATE TRIGGER response_evidence_review_audit_immutable
BEFORE UPDATE OR DELETE ON public.response_audit_logs
FOR EACH ROW WHEN (OLD.event_type = 'execution_review_recorded')
EXECUTE FUNCTION public.protect_response_evidence_audit_binding();

CREATE FUNCTION public.reject_response_evidence_review_change()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'response evidence review history is append-only' USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER response_evidence_reviews_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON public.response_evidence_reviews
FOR EACH STATEMENT EXECUTE FUNCTION public.reject_response_evidence_review_change();
