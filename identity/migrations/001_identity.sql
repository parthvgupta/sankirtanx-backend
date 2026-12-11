\set ON_ERROR_STOP on
BEGIN;
-- Apply once in the dedicated, empty identity database using its migration owner.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE staff_role (id integer PRIMARY KEY CHECK (id > 0), name text);
CREATE TABLE staff_location (id integer PRIMARY KEY CHECK (id > 0), name text);
CREATE TABLE staff (
    id text PRIMARY KEY,
    name text NOT NULL,
    email text NOT NULL UNIQUE,
    "emailVerified" boolean NOT NULL DEFAULT false,
    image text,
    "createdAt" timestamptz NOT NULL DEFAULT now(),
    "updatedAt" timestamptz NOT NULL DEFAULT now(),
    active boolean NOT NULL DEFAULT true,
    "roleId" integer NOT NULL REFERENCES staff_role,
    "locationId" integer NOT NULL REFERENCES staff_location
);
CREATE TABLE session (
    id text PRIMARY KEY,
    "expiresAt" timestamptz NOT NULL,
    token text NOT NULL UNIQUE,
    "createdAt" timestamptz NOT NULL DEFAULT now(),
    "updatedAt" timestamptz NOT NULL DEFAULT now(),
    "ipAddress" text,
    "userAgent" text,
    "userId" text NOT NULL REFERENCES staff ON DELETE CASCADE
);
CREATE INDEX session_staff ON session ("userId");
CREATE INDEX session_expiration ON session ("expiresAt");
-- Reserved Better Auth schema. No account-provider endpoint is mounted.
CREATE TABLE account (
    id text PRIMARY KEY, "accountId" text NOT NULL, "providerId" text NOT NULL,
    "userId" text NOT NULL REFERENCES staff ON DELETE CASCADE, "accessToken" text,
    "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz,
    "refreshTokenExpiresAt" timestamptz, scope text, password text,
    "createdAt" timestamptz NOT NULL DEFAULT now(), "updatedAt" timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX account_staff ON account ("userId");
CREATE TABLE verification (
    id text PRIMARY KEY, identifier text NOT NULL, value text NOT NULL,
    "expiresAt" timestamptz NOT NULL, "createdAt" timestamptz NOT NULL DEFAULT now(),
    "updatedAt" timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX verification_identifier ON verification (identifier);
CREATE TABLE access_code (
    id text PRIMARY KEY CHECK (length(id) = 64),
    "staffId" text NOT NULL UNIQUE REFERENCES staff ON DELETE CASCADE,
    "expiresAt" timestamptz NOT NULL
);
CREATE TABLE sign_in_window (
    bucket text PRIMARY KEY,
    until_at timestamptz NOT NULL,
    hits integer NOT NULL CHECK (hits > 0)
);
CREATE INDEX sign_in_window_expiration ON sign_in_window (until_at);

CREATE TABLE staff_event (
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor name NOT NULL DEFAULT session_user,
    staff_id text NOT NULL,
    action text NOT NULL
);
CREATE INDEX staff_event_subject ON staff_event (staff_id, occurred_at);
CREATE FUNCTION public.identity_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE subject text; action_name text;
BEGIN
    IF TG_TABLE_NAME = 'staff' THEN
        subject := NEW.id;
        IF TG_OP = 'INSERT' THEN action_name := 'staff.created';
        ELSE action_name := 'staff.disabled'; END IF;
    ELSIF TG_TABLE_NAME = 'access_code' THEN
        subject := NEW."staffId"; action_name := 'code.issued';
    ELSIF TG_OP = 'INSERT' THEN
        subject := NEW."userId"; action_name := 'session.created';
    ELSE
        subject := OLD."userId"; action_name := 'session.removed';
    END IF;
    INSERT INTO public.staff_event (staff_id, action) VALUES (subject, action_name);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION public.identity_event() FROM PUBLIC;
CREATE TRIGGER record_creation AFTER INSERT ON staff FOR EACH ROW EXECUTE FUNCTION identity_event();
CREATE TRIGGER record_disable AFTER UPDATE OF active ON staff FOR EACH ROW
WHEN (OLD.active AND NOT NEW.active) EXECUTE FUNCTION identity_event();
CREATE TRIGGER record_issue AFTER INSERT ON access_code FOR EACH ROW EXECUTE FUNCTION identity_event();
CREATE TRIGGER record_session AFTER INSERT OR DELETE ON session FOR EACH ROW EXECUTE FUNCTION identity_event();
COMMIT;
