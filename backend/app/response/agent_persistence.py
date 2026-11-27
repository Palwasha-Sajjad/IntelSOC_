"""Transactional storage for device-bound response agent credentials."""

from datetime import datetime
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from app.response.persistence import ResponseRepository


class AgentRepository(ResponseRepository):
    def device_status(self, device: UUID, *, write: bool) -> str | None:
        lock = "FOR UPDATE" if write else "FOR SHARE"
        row = self._one(
            "SELECT status FROM public.registered_devices WHERE device_id = %s " + lock, (device,),
        )
        return row["status"] if row else None

    def pending_enrollment(self, device: UUID):
        return self._one(
            """
            SELECT enrollment_id, authorized_by, expires_at, replaces_credential_id
            FROM public.response_agent_enrollment_tokens WHERE device_id=%s AND status='pending'
            """,
            (device,),
        )

    def enrollment(self, device: UUID, identifier: UUID, *, lock: bool):
        query = """
            SELECT verifier, status, expires_at, replaces_credential_id, authorized_by
            FROM public.response_agent_enrollment_tokens WHERE enrollment_id=%s AND device_id=%s
        """
        return self._one(query + (" FOR UPDATE" if lock else ""), (identifier, device))

    def issue_enrollment(self, device, identifier, verifier, operator, replaces, issued, expires):
        self.cursor.execute(
            """
            INSERT INTO public.response_agent_enrollment_tokens
                (enrollment_id,device_id,verifier,authorized_by,replaces_credential_id,issued_at,expires_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
            """,
            (identifier, device, verifier, operator, replaces, issued, expires),
        )

    def revoke_enrollment(self, device, identifier, operator, now):
        return self._one(
            """
            UPDATE public.response_agent_enrollment_tokens SET status='revoked', revoked_at=%s, revoked_by=%s
            WHERE enrollment_id=%s AND device_id=%s AND status='pending' RETURNING authorized_by
            """,
            (now, operator, identifier, device),
        )

    def consume_enrollment(self, device, identifier, now):
        self.cursor.execute(
            """
            UPDATE public.response_agent_enrollment_tokens SET status='consumed', consumed_at=%s
            WHERE enrollment_id=%s AND device_id=%s
            """,
            (now, identifier, device),
        )

    def active_credential(self, device: UUID) -> UUID | None:
        row = self._one(
            "SELECT credential_id FROM public.response_agent_credentials WHERE device_id=%s AND status='active'",
            (device,),
        )
        return row["credential_id"] if row else None

    def credential_device(self, identifier: UUID) -> UUID | None:
        row = self._one(
            "SELECT device_id FROM public.response_agent_credentials WHERE credential_id=%s", (identifier,),
        )
        return row["device_id"] if row else None

    def credential(self, device: UUID, identifier: UUID):
        return self._one(
            """
            SELECT verifier, status FROM public.response_agent_credentials
            WHERE credential_id=%s AND device_id=%s FOR SHARE
            """,
            (identifier, device),
        )

    def issue_credential(self, device, identifier, enrollment, verifier, now):
        self.cursor.execute(
            """
            INSERT INTO public.response_agent_credentials (credential_id,device_id,enrollment_id,verifier,issued_at)
            VALUES (%s,%s,%s,%s,%s)
            """,
            (identifier, device, enrollment, verifier, now),
        )

    def end_credential(self, device, identifier, operator, now):
        return self._one(
            """
            UPDATE public.response_agent_credentials SET status=%s, ended_at=%s, revoked_by=%s
            WHERE credential_id=%s AND device_id=%s AND status='active' RETURNING enrollment_id
            """,
            ("revoked" if operator is not None else "superseded", now, operator, identifier, device),
        )

    def history(self, device, limit, offset):
        credentials = self.cursor.execute(
            """
            SELECT credential_id, enrollment_id, status, issued_at, ended_at, revoked_by
            FROM public.response_agent_credentials WHERE device_id=%s
            ORDER BY issued_at DESC, credential_id DESC LIMIT %s OFFSET %s
            """,
            (device, limit, offset),
        ).fetchall()
        enrollments = self.cursor.execute(
            """
            SELECT enrollment_id, authorized_by, replaces_credential_id, issued_at, expires_at, consumed_at,
                   revoked_at, revoked_by,
                   CASE WHEN status='pending' AND expires_at <= clock_timestamp() THEN 'expired'
                        ELSE status END AS status
            FROM public.response_agent_enrollment_tokens WHERE device_id=%s
            ORDER BY issued_at DESC, enrollment_id DESC LIMIT %s OFFSET %s
            """,
            (device, limit, offset),
        ).fetchall()
        return {"device_id": device, "credentials": credentials, "enrollments": enrollments}

    def agent_audit(self, event, device: UUID, now: datetime, *, operator: UUID | None = None,
                    enrollment: UUID | None = None, credential: UUID | None = None,
                    authorized_by: UUID | None = None):
        details = {
            "actor_type": "administrator" if operator is not None else "agent_enrollment",
            "device_id": str(device),
        }
        for name, value in (("enrollment_id", enrollment), ("credential_id", credential),
                            ("authorized_by", authorized_by)):
            if value is not None:
                details[name] = str(value)
        self.cursor.execute(
            """
            INSERT INTO public.auth_audit_logs (audit_id,actor_user_id,event_type,outcome,details,created_at)
            VALUES (%s,%s,%s,'success',%s,%s)
            """,
            (uuid4(), operator, event, Jsonb(details), now),
        )
