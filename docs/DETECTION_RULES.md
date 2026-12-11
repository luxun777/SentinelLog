# SentinelLog Detection Rules

All alerts are generated exclusively from normalized events stored in SQLite and preserve direct references (`evidence_event_ids`) to the supporting raw events. Duplicate alerts for the same rule, entity, and time window are suppressed or updated rather than duplicated.

| Rule ID | Rule Name | Default Severity | Logic & Default Thresholds |
| --- | --- | --- | --- |
| `ssh_bruteforce` | SSH Brute-Force Detection | High | `>= 5` failed SSH authentication events from the same `source_ip` within `5` minutes. |
| `password_spraying` | Password Spraying Detection | Critical | `>= 10` failed authentication events from one `source_ip` targeting `>= 5` distinct usernames within `10` minutes. |
| `repeated_failed_login` | Repeated Failed Login Detection | Medium | `>= 5` failed login attempts targeting the same `username` within `15` minutes across one or more source IPs. |
| `success_after_failures` | Successful Login After Multiple Failures | High | A successful login following `>= 3` failed login attempts from the same `source_ip` and `username` within `15` minutes. |
| `suspicious_web_requests` | Suspicious Web Requests | Medium / High | Detects SQL injection indicators, path traversal (`../`), sensitive file probing (`.env`, `wp-login.php`, `/.git`, `/etc/passwd`), or excessive HTTP `401`/`403`/`404` responses (`>= 10` in `5` minutes from one IP). |
| `windows_account_lockout` | Account Lockout Monitoring | High | Detects Windows Security Event ID `4740` (User account locked out). |
| `privileged_account_changes` | Privileged Account Changes | High / Critical | Detects Windows Event IDs `4720` (Account created), `4728` (Added to global security group), `4732` (Added to local security group), `4672` (Special privileges assigned, when tracked), and `7045` (Service installed). |

Note: Rule thresholds and enabled flags can be inspected and modified via the **Detection Rules** UI or `PATCH /api/rules/{rule_id}`.
