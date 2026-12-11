\set ON_ERROR_STOP on
BEGIN;
-- Existing independent login roles, supplied via psql -v runtime_role=... -v operator_role=...
GRANT USAGE ON SCHEMA public TO :"runtime_role", :"operator_role";
GRANT SELECT ON staff TO :"runtime_role", :"operator_role";
GRANT SELECT, INSERT, DELETE ON session TO :"runtime_role";
GRANT SELECT, DELETE ON access_code TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_in_window TO :"runtime_role";
GRANT SELECT, INSERT ON staff_role, staff_location TO :"operator_role";
GRANT INSERT, UPDATE (active, "updatedAt") ON staff TO :"operator_role";
GRANT SELECT, INSERT, DELETE ON access_code TO :"operator_role";
GRANT DELETE, SELECT ("userId", "expiresAt") ON session TO :"operator_role";
COMMIT;
