from collections import defaultdict, Counter
from classes.BaseClasses.DatabaseUserAuditChecker import DatabaseUserAuditChecker

import json
from pathlib import Path
from typing import List, Tuple

# constants
FULL_CONTROL_SET = {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
DESTRUCTIVE_PRIVILEGES = {"DELETE", "UPDATE", "DROP", "TRUNCATE"}

class PostgresUserAuditChecker(DatabaseUserAuditChecker):
    """
    Performs a full security audit of PostgreSQL users, roles, privileges, and policies
    based on the dictionary returned from get_user_permissions().
    """

    def analyze_role_table_grants(self, collector_results: dict, admin_users: list[str]) -> dict:
        """
        Analyze the raw results returned by get_user_permissions().

        - collector_results: dict returned by get_user_permissions()
        expected keys: table_grants, column_grants, routine_grants, usage_grants,
                        udt_grants, roles, role_memberships, table_security, columns
        If a query failed, get_user_permissions stores [] for that key and
        "<key>_error" for the error string.

        Returns a dict:
        {
            "errors": { "<key>": "<error string>", ... },
            "findings": [ { "type": ..., "severity": ..., "object": ..., "detail": ... }, ... ],
            "summary": { "total": int, "by_severity": {"critical": n, "high": n, "medium": n, "low": n} }
        }
        """
        findings = []
        errors = {}

        # helper
        def record(ftype, severity, obj=None, detail=None):
            findings.append({
                "type": ftype,
                "severity": severity,
                "object": obj,
                "detail": detail
            })

        # admin set for quick checks
        adminUsers = set(admin_users)

        # collect any errors recorded by collector (keys like 'table_grants_error')
        for k in list(collector_results.keys()):
            if k.endswith("_error"):
                orig = k[:-6]
                errors[orig] = collector_results[k]

        # Check each query result from collector (get_user_permissions function)
        # -----------------------
        # 1) TABLE GRANTS
        # -----------------------
        table_grants = collector_results.get("table_grants", [])

        # build map: (grantee, schema.table) -> set(privs)
        priv_map = defaultdict(set)
        # also map table -> set(grantees)
        table_grantees = defaultdict(set)

        normal_grants_dict = load_normal_grants_json("./resources/postgresql_normal_grants.json")
        
        normal_table_grants = get_normal_grants(normal_grants_dict, "normal_table_grants")
        normal_column_grants = get_normal_grants(normal_grants_dict, "normal_column_grants")
        normal_routine_grants = get_normal_grants(normal_grants_dict, "normal_routine_grants")
        normal_usage_grants = get_normal_grants(normal_grants_dict, "normal_usage_grants")
        normal_udt_grants = get_normal_grants(normal_grants_dict, "normal_udt_grants")
        normal_roles = get_normal_grants(normal_grants_dict, "normal_roles")
        normal_role_memberships = get_normal_grants(normal_grants_dict, "normal_role_memberships")
        # normal_table_security = get_normal_grants(normal_grants_dict, "normal_table_security")
        # normal_columns = get_normal_grants(normal_grants_dict, "normal_columns")

        for r in table_grants:
            grantee = r.get("grantee")
            schema = r.get("table_schema")
            tname = r.get("table_name")
            priv = r.get("privilege_type")
            is_grantable = r.get("is_grantable")

            full_table_name = f"{schema}.{tname}" if schema else tname

            if not grantee or not tname or not priv:
                continue

            priv_map[(grantee, full_table_name)].add(priv)
            table_grantees[full_table_name].add(grantee)

            # --- Skip normal expected grants ---
            if (grantee, schema, tname, priv, is_grantable) in normal_table_grants:
                continue

            # PUBLIC grants which not in normal 
            print("recording abnormal table grant: ", (grantee, schema, tname, priv, is_grantable))
            if grantee == "PUBLIC":
                record("public_table_grant", "high", full_table_name,
                    f"PUBLIC has abnormal {priv} on {full_table_name}")

            # destructive privilege for non-admin
            if grantee not in adminUsers and priv in DESTRUCTIVE_PRIVILEGES:
                record("destructive_privilege", "critical",
                    {"grantee": grantee, "table": full_table_name},
                    f"Non-admin has destructive privilege: {priv}")

            # grantable flag
            if is_grantable and str(is_grantable).upper() == "YES":
                if grantee not in adminUsers:
                    record("grantable_privilege", "high",
                        {"grantee": grantee, "table": full_table_name, "privilege": priv},
                        "Privilege is grantable (escalation risk)")

        # detect full-control (non-admins)
        table_user_privs = defaultdict(lambda: defaultdict(set))  # table -> user -> set(privs)
        for (grantee, table), privs in priv_map.items():
            table_user_privs[table][grantee].update(privs)

        for table, users_map in table_user_privs.items():
            for user, privs in users_map.items():
                if user in adminUsers:
                    continue
                if FULL_CONTROL_SET.issubset(privs):
                    record("full_control", "critical",
                        {"user": user, "table": table},
                        {"privileges": sorted(list(privs))})
                    
        # -----------------------
        # 2) COLUMN GRANTS
        # -----------------------
        column_grants = collector_results.get("column_grants", [])
        for r in column_grants:
            grantee = r.get("grantee")
            schema = r.get("table_schema")
            tname = r.get("table_name")
            col = r.get("column_name")
            priv = r.get("privilege_type")
            is_grantable = r.get("is_grantable")
            full_table_name = f"{schema}.{tname}" if schema else tname

            # --- Skip normal expected grants ---
            if (grantee, schema, tname, col, priv, is_grantable) in normal_column_grants:
                continue

            print("recording abnormal column grant: ", (grantee, schema, tname, col, priv, is_grantable))
            # PUBLIC grants which not in normal 
            if grantee == "PUBLIC":
                record("public_column_grant", "high", {"table": full_table_name, "column": col},
                    "PUBLIC has column-level privilege")

            if grantee not in adminUsers and priv in DESTRUCTIVE_PRIVILEGES:
                record("destructive_column_priv", "high",
                    {"grantee": grantee, "table": full_table_name, "column": col, "priv": priv},
                    "Non-admin has destructive column privilege")
        
        # -----------------------
        # 3) ROUTINE GRANTS
        # -----------------------
        routine_grants = collector_results.get("routine_grants", [])
        for r in routine_grants:
            grantee = r.get("grantee")
            schema = r.get("routine_schema")
            name = r.get("routine_name")
            priv = r.get("privilege_type")
            is_grantable = r.get("is_grantable")

            full_name = f"{schema}.{name}" if schema else name

            # Skip admins and expected safe combos
            if grantee in adminUsers:
                continue
            if (grantee, schema, name, priv, is_grantable) in normal_routine_grants:
                continue

            # Otherwise, this is abnormal
            print("recording abnormal routine grant: ", (grantee, schema, name, priv, is_grantable))
            record(
                "routine_execute",
                "high",
                {"grantee": grantee, "routine": full_name},
                f"Abnormal {priv} privilege to {full_name} routine"
            )    
        # -----------------------
        # 4) USAGE GRANTS
        # -----------------------
        usage_grants = collector_results.get("usage_grants", [])
        for r in usage_grants:
            grantee = r.get("grantee")
            schema = r.get("object_schema")
            name = r.get("object_name")
            otype = r.get("object_type")
            priv = r.get("privilege_type")
            is_grantable = r.get("is_grantable")
            full_name = f"{schema}.{name}"

            if (grantee, schema, name, otype, priv, is_grantable) in normal_usage_grants:
                continue

            # Otherwise, this is abnormal
            print("recording abnnormal_usage_grants: ", (grantee, schema, name, otype, priv, is_grantable))
            # PUBLIC usage is often noisy but should be surfaced
            if grantee == "PUBLIC":
                record("public_usage", "medium", {"object": full_name, "type": otype},
                    f"{grantee} has {grantee} on {otype} {full_name}")

            if grantee not in adminUsers and str(r.get("is_grantable")).upper() == "YES":
                record("grantable_usage", "medium", {"grantee": grantee, "object": full_name, "type": otype},
                    "Usage privilege is grantable")

        # -----------------------
        # 5) USER DEFINED TYPE (UDT) GRANTS
        # -----------------------
        udt_grants = collector_results.get("udt_grants", [])
        for r in udt_grants:
            grantee = r.get("grantee")
            schema = r.get("udt_schema")
            name = r.get("udt_name")
            priv = r.get("privilege_type")
            is_grantable = r.get("is_grantable")
            udt = f"{schema}.{name}"

            if (grantee, schema, name, priv, is_grantable) in normal_udt_grants:
                continue

            # Otherwise, this is abnormal
            print("recording abnormal_udt_grants: ", (grantee, schema, name, priv, is_grantable))
            if grantee == "PUBLIC":
                record("public_udt", "medium", udt, f"{grantee} has abnormal UDT {priv} on {schema}.{name}")

            if grantee not in adminUsers and str(r.get("is_grantable")).upper() == "YES":
                record("grantable_udt", "medium", {"grantee": grantee, "udt": udt},
                    "UDT privilege is grantable")
                
        # -----------------------
        # 6) ROLES
        # -----------------------
        superUsers = []
        roles = collector_results.get("roles", [])
        for r in roles:
            role = r.get("rolname")
            rolsuper = r.get("rolsuper")
            rolcreaterole = r.get("rolcreaterole")
            rolcreatedb = r.get("rolcreatedb")
            rolcanlogin = r.get("rolcanlogin")
            rolreplication = r.get("rolreplication")
            rolbypassrls = r.get("rolbypassrls")
            rolvaliduntil = r.get("rolvaliduntil")
            try:
                # if role row seems normal skip it
                if (role, rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolvaliduntil) in normal_roles or role in adminUsers:
                    continue

                if r.get("rolsuper"):
                    superUsers.append(role)
                    record("role_superuser", "critical", role, "Role is SUPERUSER but not in configured admin list")
                
                if r.get("rolbypassrls"):
                    record("role_bypass_rls", "high", role, "Role can bypass RLS (rolbypassrls)")
                
                if r.get("rolcreaterole") or r.get("rolcreatedb"):
                    record("role_create_priv", "high", role, f"Can create roles/databases")
                    
            except Exception as e:
                print(e)
                # guard against unexpected shape
                record("role_parsing_error", "low", role, f"Malformed role row: {r}")

        # -----------------------
        # 7) ROLE MEMBERSHIPS
        # -----------------------
        memberships = collector_results.get("role_memberships", [])
        for m in memberships:
            # shape: { role_name, member_name, grantor_name, admin_option }
            role_name = m.get("role_name")
            member_name = m.get("member_name")
            grantor_name = m.get("grantor_name")
            admin_option = m.get("admin_option")

            # if role row seems normal skip it
            if (role_name, member_name, grantor_name, admin_option) in normal_role_memberships or role in adminUsers:
                continue    

            if admin_option and (role_name in superUsers) and (role_name not in adminUsers):
                record("membership_admin_option", "high", {"role": m.get("role_name"), "member": m.get("member_name")}, "Member has ADMIN OPTION on role with super user privilege")

            if admin_option:
                record("membership_admin_option", "high", {"role": m.get("role_name"), "member": m.get("member_name")}, "Member has ADMIN OPTION on role")

        # -----------------------
        # 8) TABLE SECURITY / OWNERSHIP / RLS
        # -----------------------
        table_security = collector_results.get("table_security", [])
        # build a map of table -> rls flags and owner
        table_info = {}
        for t in table_security:
            full_name = f"{t.get('schema_name')}.{t.get('table_name')}" if t.get('schema_name') else t.get('table_name')
            table_info[full_name] = {
                "owner": t.get("owner"),
                "rls_enabled": bool(t.get("rls_enabled")),
                "rls_enforced": bool(t.get("rls_enforced")),
                "relkind": t.get("relkind")
            }
            # ownership check: non-admin owning objects
            if t.get("owner") and t.get("owner") not in adminUsers:
                record("nonadmin_owner", "medium", {"table": full_name, "owner": t.get("owner")},
                    "Non-admin owns table/view")

        # -----------------------
        # 9) COLUMNS (sensitive exposure)
        # -----------------------
        cols = collector_results.get("columns", [])
        # treat all columns as sensitive for now
        sensitive_tables = defaultdict(list)  # table -> [columns]
        for c in cols:
            full_name = f"{c.get('table_schema')}.{c.get('table_name')}"
            sensitive_tables[full_name].append(c.get("column_name"))

        # Now, RLS checks in combination with sensitive columns
        for tbl, cols_list in sensitive_tables.items():
            # if table known in table_info and RLS disabled -> flag
            info = table_info.get(tbl)
            if info is None:
                # if table not in table_security, still warn if it has sensitive columns
                record("sensitive_table_no_metadata", "high", tbl,
                    {"columns": cols_list, "reason": "table not present in table_security listing"})
                continue

            if not info.get("rls_enabled"):
                # high severity: sensitive data without RLS
                record("sensitive_no_rls", "critical", {"table": tbl, "columns": cols_list},
                    "Sensitive columns exist but RLS disabled")
            elif not info.get("rls_enforced"):
                record("sensitive_rls_not_enforced", "high", {"table": tbl, "columns": cols_list},
                    "RLS present but not enforced")

        # -----------------------
        # Final summary counts
        # -----------------------
        by_sev = Counter(f["severity"] for f in findings)
        summary = {
            "total_findings": len(findings),
            "by_severity": dict(by_sev)
        }

        return {
            "errors": errors,
            "findings": findings,
            "summary": summary
        }
    

# --- Helpers for Load known safe table grants
def load_normal_grants_json(file_path: str) -> dict:
    """
    Load the entire normal grants JSON from file.

    Args:
        file_path: Path to the JSON file storing normal grants.

    Returns:
        Dictionary of normal grants keyed by type (e.g., 'normal_table_grants').
        Returns empty dict if file does not exist.
    """
    path = Path(file_path)
    if not path.exists():
        return []

    with open(path, "r") as f:
        data = json.load(f)

    return data

def get_normal_grants(data: dict, key: str) -> List[Tuple]:
    """
    Extract tuples of normal grants for a given key from loaded JSON data.

    Args:
        data: Dictionary loaded from normal grants JSON.
        key: Top-level key in the JSON (e.g., "normal_table_grants").

    Returns:
        List of tuples representing normal rows.
    """
    rows = data.get(key, [])
    return [tuple(row) for row in rows]