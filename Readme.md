# 🚀 **goBastion**

**goBastion** manages SSH access, user roles, and keys on a bastion host.

🔗 **GitHub Repository**: [https://github.com/phd59fr/goBastion](https://github.com/phd59fr/goBastion)

🐳 **Docker Hub Image**: [https://hub.docker.com/r/phd59fr/gobastion](https://hub.docker.com/r/phd59fr/gobastion)

---

See the [deployment and administration guides](docs/README.md) for configuration, maintenance and security limits.

---

## ✨ **Key Concept - Database as the Source of Truth**

The database stores accounts, SSH keys, grants and policy. Reconciliation
publishes that state to local accounts and SSH/compatibility files, by default
every five minutes (`SYNC_INTERVAL_SECONDS`), or on demand with `--sync`. Local
drift can exist between reconciliations; failures must be monitored.

In the container image, `sshd` uses trusted DB-backed ingress-key lookup
(`AuthorizedKeysCommand /app/goBastion --authorizedKeys %u`, `AuthorizedKeysFile
none`). New SSH public-key admissions are authorized only from eligible DB keys
(enabled, non-system, non-expired); lookup/bootstrap/DB failures fail closed.
This improves revocation of **new** SSH admissions, but it does not terminate
already established sessions and does not provide atomic cross-node revocation.

Central persistence supports common access management and encrypted logical
export/import. Recreating a node also requires its encryption/SSH identity keys,
configuration and recordings. Shared state and periodic synchronization alone
do not establish high availability or immediate cross-node revocation.

---

## 🔍 **Features Overview**

### 👤 **Self-Commands (Manage Your Own Account)**

| Command                          | Description                                                                  |
|----------------------------------|------------------------------------------------------------------------------|
| 🔑 `selfListIngressKeys`         | List your ingress SSH keys (keys for connecting to the bastion).             |
| ➕ `selfAddIngressKey`            | Add a new ingress SSH key (optional expiry).                                 |
| ❌ `selfDelIngressKey`            | Delete an ingress SSH key.                                                   |
| 🔑 `selfListEgressKeys`          | List your egress SSH keys (keys for connecting from the bastion to servers). |
| 🔑 `selfGenerateEgressKey`       | Generate a new egress SSH key.                                               |
| 📋 `selfListAccesses`            | List your personal server accesses.                                          |
| 🔎 `selfListAllAccesses`         | List all your accesses.                                                      |
| ➕ `selfAddAccess`                | Add access to a personal server (supports IP restriction, TTL, protocol).    |
| ❌ `selfDelAccess`                | Remove access to a personal server.                                          |
| 📋 `selfListAliases`             | List your personal SSH aliases.                                              |
| ➕ `selfAddAlias`                 | Add a personal SSH alias.                                                    |
| ❌ `selfDelAlias`                 | Delete a personal SSH alias.                                                 |
| 📋 `selfListDBAccesses`          | List your personal database accesses.                                        |
| ➕ `selfAddDBAccess`              | Add a personal database access (host, protocol, credentials, TTL, CIDR).     |
| ❌ `selfDelDBAccess`              | Remove a personal database access.                                           |
| 📋 `selfListDBAliases`           | List your personal database aliases.                                         |
| ➕ `selfAddDBAlias`               | Add a personal database alias.                                               |
| ❌ `selfDelDBAlias`               | Delete a personal database alias.                                            |
| ❌ `selfRemoveHostFromKnownHosts` | Remove a host from your known\_hosts file.                                   |
| 🔄 `selfReplaceKnownHost`        | Trust a new host key after it changed (TOFU reset).                          |
| 🔐 `selfSetupTOTP`               | Enable TOTP two-factor authentication (generates QR/OTP URI).                |
| 🔐 `selfDisableTOTP`             | Disable TOTP two-factor authentication.                                      |
| 🔑 `selfSetPassword`             | Set a password second factor (MFA). Required at every login if set.          |
| 🔑 `selfChangePassword`          | Change your password second factor.                                          |
| 🔑 `selfDisablePassword`         | Disable password second factor (MFA).                                        |
| 🛡️ `selfAddIngressKeyPIV`       | Add a PIV/YubiKey hardware-attested ingress key.                             |
| 🔐 `selfGenerateBackupCodes`     | Generate TOTP backup codes (single-use recovery codes).                     |
| 🔐 `selfShowBackupCodeCount`     | Show remaining backup codes count.                                          |

---

### 🔎 **Personal Access Catalog**

`selfListAllAccesses` brings your personal accesses, inherited group accesses,
and individual guest grants into one searchable view. It includes SSH and
transfer protocols (SFTP, SCP, rsync), plus MySQL, PostgreSQL and Redis when
database access is enabled.

```text
selfListAllAccesses
selfListAllAccesses --search prod
selfListAllAccesses --group infra
selfListAllAccesses --type ssh
selfListAllAccesses --type db
selfListAllAccesses --details
selfListAllAccesses --all
selfListAllAccesses --search prod --type db --details
```

| Option | Behavior |
|--------|----------|
| `--search <text>` | Case-insensitive search across aliases, hosts, groups, remote usernames, database names, protocols and comments. |
| `--group <name>` | Show assignments from this group only, including your guest grants. |
| `--type ssh` | Show SSH and transfer access assignments. |
| `--type db` | Show database access assignments. |
| `--details` | Include connection templates, expiry, source CIDRs, MFA requirements, comments and SSH egress-key presence. |
| `--all` | Include expired assignments; these are hidden by default. |

Example compact output:

```text
TYPE      TARGET                            ALIAS  SOURCE       ISSUES
POSTGRES  reader@db01:5432/app               X      group:data   -
SSH       deploy@[2001:db8::10]:22           X      group:prod   -
SFTP      vendor@files01:22                  -      guest:files  Source IP blocked
SSH       ops@10.0.0.5:22                    X      personal     Missing key
```

The `ALIAS` column contains `X` when at least one alias resolves to the target;
alias names remain searchable but are not displayed. The `ISSUES` column is
only displayed when at least one listed assignment has a detected issue. The
catalogue retains separate rows when the same target has several assignments
with different sources or rules.

The detailed view provides SSH commands to run **from your workstation**.
Replace `BASTION` with your workstation's SSH host alias, configured with the
correct bastion username and port:

```sh
ssh -t BASTION -- 'deploy@[2001:db8::10]:22'
ssh -t BASTION -- --db 'reader@db01:5432:postgres' --dbname 'app'
```

Transfer-only grants show the target and permitted protocol for use with your
transfer client. The command does not launch a connection or probe targets.
Normal connection checks and access-selection priorities still apply. Expired
assignments, source-IP restrictions and missing SSH keys are labelled explicitly.

Only your own assignments are included, even for administrators or superowners.
Group entries and aliases respect `security.group_visibility.mode`; for example,
`managers` hides a group's assignments from ordinary members and guests.
An SSH guest grant must match an underlying group access, and both source-IP
and expiry restrictions apply. Database guests see only their individual grants.
Passwords and private keys are never displayed or decrypted by this command.
It is available in read-only mode, help and autocomplete, and through `-osh`:

```sh
ssh -p 2222 user@bastion -- -osh selfListAllAccesses --search prod --details
ssh -p 2222 user@bastion -- -osh selfListAllAccesses --type ssh --json-pretty
```

### 🦸 **Admin Commands (Manage Other Accounts)**

| Command                     | Description                                           |
|-----------------------------|-------------------------------------------------------|
| 📋 `accountList`            | List all user accounts.                               |
| ℹ️ `accountInfo`            | Show detailed information about a user account.       |
| ➕ `accountCreate`           | Create a new user account (supports `--osh-only` and `--superowner`). |
| ❌ `accountDelete`           | Retire a user account and reserve its Unix identity.                                |
| ✏️ `accountModify`          | Modify a user account (role, `--oshOnly`, `--superOwner`). Cannot demote the last remaining admin. |
| 🔑 `accountListIngressKeys` | List the ingress SSH keys of a user.                  |
| 🔑 `accountListEgressKeys`  | List the egress SSH keys of a user.                   |
| 📋 `accountListAccess`      | List all server accesses of a user.                                          |
| ➕ `accountAddAccess`        | Grant a user access to a server (supports IP restriction, TTL, protocol).    |
| ❌ `accountDelAccess`        | Remove a user's access to a server.                                          |
| 📋 `whoHasAccessTo`         | Show all users with access to a specific server (supports CIDR).             |
| 🔐 `accountDisableTOTP`    | Disable TOTP two-factor authentication for a user.                           |
| 🔄 `accountUnexpire`       | Re-enable a disabled account (reactivate after max inactive days lockout).    |
| 🔒 `accountExpire`         | Disable account policy and reconcile local access.                 |
| 🔑 `accountSetPassword`    | *(admin)* Set or clear a user's password second factor.                       |
| 🛡️ `pivAddTrustAnchor`     | Register a Yubico PIV CA certificate as a trust anchor.                      |
| 📋 `pivListTrustAnchors`    | List all registered PIV trust anchor CAs.                                    |
| ❌ `pivRemoveTrustAnchor`   | Remove a PIV trust anchor CA.                                                |
| ⚙️ `bastionConfig`         | Interactive configuration manager (view/edit bastion config stored in DB).    |
| 🔐 `bastionShowSFTPHostKey` | Show the stable public host key used by `sftp-session` for client distribution. |

Administrative roles and account state are reloaded before each bastion command. Disabling an account blocks new commands and logins; the next periodic sync removes its ingress keys and administrator delegation and terminates its remaining processes. Account deletion, demotion and manual locking protect the last usable administrator, and an administrator cannot delete their own account.

---

### 🚧 **Restricted Operations**

| Command                     | Description                                           |
|----------------------------|-------------------------------------------------------|
| ➕ `realmCreate`            | Create a trusted realm (`--realm`, `--bastion`, `--port`, `--from`, `--public-key`). |
| 📋 `realmList`              | List configured trusted realms.                       |
| ℹ️ `realmInfo`              | Show details for a trusted realm.                     |
| ❌ `realmDelete`            | Delete a trusted realm.                               |
| ➕ `restrictedGrantAdd`     | Grant a restricted command to a specific user.        |
| ❌ `restrictedGrantDel`     | Remove a restricted command grant from a user.        |
| 📋 `restrictedGrantList`    | List restricted command grants (all or per user).     |

---

### 👥 **Group Management**

| Command                     | Description                                       |
|-----------------------------|---------------------------------------------------|
| ℹ️ `groupInfo`              | Show detailed information about a group (subject to `security.group_visibility.mode`). |
| 📋 `groupList`              | List groups. `--all` availability depends on `security.group_visibility.mode`. |
| ➕ `groupCreate`             | Create a new group.                               |
| ❌ `groupDelete`             | Delete a group.                                   |
| ➕ `groupAddMember`          | Add a user to a group.                            |
| ❌ `groupDelMember`          | Remove a user from a group.                       |
| 🔑 `groupGenerateEgressKey` | Generate a new egress SSH key for the group.      |
| 🔑 `groupListEgressKeys`    | List group egress SSH public keys (subject to `security.egress_key_visibility.mode`). |
| 📋 `groupListAccesses`      | List all accesses assigned to a group (subject to `security.group_visibility.mode`). |
| ➕ `groupAddAccess`          | Grant access to a group (supports protocol restrictions, TTL and source CIDRs). The optional TCP connectivity check is restricted to private/reserved IP ranges to prevent network scanning. Use `--force` to skip. |
| ❌ `groupDelAccess`          | Remove access from a group.                       |
| 🔐 `groupSetMFA`            | Enable or disable JIT MFA requirement for a group (owner/admin only).       |
| ➕ `groupAddGuestAccess`    | Grant guest access to a specific server in a group (gatekeeper+).            |
| ❌ `groupDelGuestAccess`    | Remove a guest access grant from a group.                                    |
| 📋 `groupListGuestAccesses`| List guest access grants for a user in a group.                              |
| ➕ `groupAddAlias`           | Add a group SSH alias.                            |
| ❌ `groupDelAlias`           | Delete a group SSH alias.                         |
| 📋 `groupListAliases`       | List all group SSH aliases (subject to `security.group_visibility.mode`). |
| 📋 `groupListDBAccesses`    | List all database accesses assigned to a group (subject to `security.group_visibility.mode`). |
| ➕ `groupAddDBAccess`        | Grant database access to a group.                 |
| ❌ `groupDelDBAccess`        | Remove database access from a group.              |
| 📋 `groupListDBAliases`     | List all group database aliases (subject to `security.group_visibility.mode`). |
| ➕ `groupAddDBAlias`         | Add a group database alias.                       |
| ❌ `groupDelDBAlias`         | Delete a group database alias.                    |
| ➕ `groupAddGuestDBAccess`   | Grant guest database access inside a group.       |
| ❌ `groupDelGuestDBAccess`   | Remove a guest database access grant.             |
| 📋 `groupListGuestDBAccesses`| List guest database access grants in a group.     |

MongoDB client support is unavailable. Built-in database clients are `mysql`, `postgres`, and `redis`.

`groupCreate` serializes concurrent administrator requests so an active group
name cannot be created twice, including on MariaDB. Migration refuses existing
duplicate active names with an explicit error; no rows are deleted automatically.

`groupDelMember` serializes removals and checks the owner count inside the same
transaction, preventing concurrent requests from removing the last group owner.
Removing a guest also revokes that user's guest SSH and database grants in the
group within the same transaction.

`groupDelete` soft-deletes the group's memberships, SSH/DB access grants, guest
grants, egress keys and aliases in one transaction. Deleted groups cannot authorize
new connections, including when orphaned rows remain from older deletions.

---

### 👥 **Guest Access Management**

Guests are users who need **limited, per-server access** to a group's resources. Unlike members (who can connect to all servers in a group), guests can only connect to **specific servers** explicitly granted to them.

**Concept:**
- A user must first be added to a group as a `guest` role via `groupAddMember --role guest`
- Then, gatekeepers/owners grant them access to specific servers via `groupAddGuestAccess`
- The guest uses the **group's egress key** but only on the servers listed in their grants
- Grants can have TTL, protocol restrictions, and IP restrictions — just like regular accesses

**Commands:**

| Command | Description |
|---------|-------------|
| `groupAddGuestAccess` | Grant a guest access to a specific server (host/user/port) |
| `groupDelGuestAccess` | Remove a guest access grant (all or specific grant ID) |
| `groupListGuestAccesses` | List all guest access grants for a user in a group |

**Example workflow:**
```sh
# 1. Add bob as a guest to the "infra" group
groupAddMember --group infra --user bob --role guest

# 2. Grant bob access to db01 (as deploy user, port 22)
groupAddGuestAccess --group infra --account bob --host db01 --user deploy --port 22

# 3. Grant bob temporary access to web01 (expires in 7 days)
groupAddGuestAccess --group infra --account bob --host web01 --user root --port 22 --ttl 7

# 4. List what bob can access in the infra group
groupListGuestAccesses --group infra --account bob

# 5. Remove bob's access to db01
groupDelGuestAccess --group infra --account bob --id <grant ID or 8+ char prefix>
```

> **Key difference from members:** Members can connect to ALL servers in the group. Guests can only connect to servers explicitly listed in their grants.
>
> **Visibility note:** listing guest grants is also affected by `security.group_visibility.mode`. Even when the group itself is visible, a guest user may inspect only their own grants.

---

### 🔐 **MFA / TOTP (Two-Factor Authentication)**

goBastion supports multiple second-factor authentication methods that stack: password, TOTP, and JIT MFA per group.

#### TOTP

| Command               | Description                                                            |
|-----------------------|------------------------------------------------------------------------|
| `selfSetupTOTP`       | Generate a TOTP secret and display the QR/OTP URI to add to your authenticator app. |
| `selfDisableTOTP`     | Disable TOTP for your own account.                                     |
| `accountDisableTOTP`  | *(admin)* Disable TOTP for any user account.                           |

Once TOTP is enabled, the bastion prompts for a 6-digit code at interactive and one-shot command logins. Opaque SFTP and TCP proxy streams cannot carry an MFA prompt: these modes refuse connections when account password MFA, account TOTP, or global `require_mfa` is enabled. They also refuse accesses requiring group JIT MFA.

Each accepted TOTP time step is consumed in the shared database, so that step cannot authenticate again for the account. Password and TOTP prompts share a per-account attempt budget over 60 seconds; successful verification refunds its reservation. A database error denies the challenge.

Global mandatory MFA permits only the explicit command `-osh selfSetupTOTP` for an unenrolled account, after checking the independent password factor if configured. After enrollment, reconnect normally. Account status, role and OSH restrictions are reloaded after authentication; changes to authentication factors require a fresh connection: a session that changes its own factor is closed.

MySQL and PostgreSQL database names given with `--database` cannot start with `-` or contain `=`, `://` or control characters.

#### Backup Codes

Backup codes are single-use recovery codes that can be used instead of a TOTP code when you lose access to your authenticator app.

| Command                     | Description                                              |
|-----------------------------|----------------------------------------------------------|
| `selfGenerateBackupCodes`   | Generate 10 new backup codes. Previous codes are invalidated. |
| `selfShowBackupCodeCount`   | Show how many backup codes remain unused.                |

- Each code can only be used once and is removed after use.
- Backup codes are accepted in the same prompt as TOTP codes (`Enter TOTP code (or backup code):`).
- Generating new codes invalidates all previous codes.

#### Password Second Factor

| Command                  | Description                                                               |
|--------------------------|---------------------------------------------------------------------------|
| `selfSetPassword`        | Configure the initial password second factor; refuses an existing password. |
| `selfChangePassword`     | Change your password second factor (requires current password).           |
| `accountSetPassword`     | *(admin)* Set or clear a user's password second factor.                   |

Password MFA is independent of TOTP — both can be active simultaneously. Use `selfChangePassword` to replace an existing password; `selfSetPassword` cannot overwrite a factor configured concurrently.

#### JIT MFA (per-group)

When a group has JIT MFA enabled via `groupSetMFA`, any user connecting via that group must pass a TOTP challenge at connection time, even if global TOTP is not enabled for their account. The user must have a TOTP secret configured (`selfSetupTOTP`) for this to work.

This also applies to database connections, including guest database grants. A TOTP challenge already completed at login satisfies the group requirement. SFTP/TCP proxy modes refuse JIT-protected accesses because their protocol streams cannot carry this challenge.

| Command         | Description                                              |
|-----------------|----------------------------------------------------------|
| `groupSetMFA`   | *(owner/admin)* Enable or disable JIT MFA for a group.                   |

---

### 🎥 **SSH Session Recording**

SSH recordings are compressed and published only after finalization succeeds.
If compression or publication fails, a nonempty recording and its temporary gzip
are retained in a private `0700` directory under the configured ttyrec directory.
The `ssh_recording_retained` error event reports the recovery path. Successful
publication removes the temporary directory. Disconnect signals stop the remote
session first; goBastion then finishes compression and publication before exiting.

Published recordings are kept forever by default. To purge them, set
`ttyrec.retention_days` with `bastionConfig`, then `ttyrec.retention_enabled` to
`true`; the periodic sync deletes older recordings at most once a day (and after a
restart) and logs `recording_pruned`.

Recording storage uses an isolated layout: root:gobastion `0751` for the archive
root, `account:gobastion-auditors 02750` for account/server directories, and
`account:gobastion-auditors 0640` for published files. Root provisions account
namespaces; the separate auditor group contains enabled administrators. Ordinary
accounts cannot read another account's captures or reserve another account path.
Unsupported ACLs or unsafe ownership/permissions are refused.

Startup and sync check recording storage integrity. If an inconsistency is
detected, startup attempts a safe automatic metadata repair when possible
(backup outside the archive, apply, rollback on failure); if repair is
incomplete or unsafe, startup fails and details are logged server-side. Session
errors are generic to clients. Manual offline repair is available via
[`recording-admin permissions`](cmd/recording-admin/README.md).

Account deletion retains its Unix UID and a database name tombstone, removes
local access and seals its recording namespace as root. Drain registered
sessions and recover pending captures first. Retired names and UIDs must not be
reused. Failed DB compensation may require local permission reconciliation.

Recordings are not encrypted at rest by default: published captures are gzip
files, and compression is not encryption. Restrict access to the recording
volume and protect its backups at the storage layer. Captures made by the
privileged DB recorder can optionally be encrypted; raw live spools remain
plaintext. See [Optional encrypted DB capture](docs/operations/OPERATIONS.md#optional-encrypted-db-capture)
for its configuration and limitations.

The root startup process and each `--sync` pass retry abandoned SSH and DB
recordings for all users. The existing sync interval controls the retry frequency
(`SYNC_INTERVAL_SECONDS`, default 300 seconds). Active recordings and concurrent
recovery attempts are excluded by a per-recording lock inherited by `ttyrec`.
A successful retry emits `recording_recovered`; persistent errors emit
`recording_recovery_failed` and keep the source for the next attempt. Publication
is atomic and never overwrites another archive. Failed retries clean up their own compressed candidates, keeping storage bounded while preserving the raw source and the original retained copy. Old spools without recovery
metadata are left for manual recovery because their active state is unknown.

---

### 📡 **SCP / SFTP / rsync Passthrough**

goBastion supports two passthrough modes depending on whether you need to use the bastion's egress key (recommended) or your own key on the target.

#### Mode 1 — sftp-session (recommended, uses bastion's egress key)

goBastion acts as a minimal SSH server and connects to the target with its own egress key. **Your local key does not need to be on the target server.**

This mode uses a **stable per-instance SSH host key** for the fake in-band SFTP server. Administrators should distribute that public key to client teams exactly like any other SSH host key.

##### Admin workflow

1. Display the stable SFTP proxy host key from the bastion:

```sh
ssh -tp 2222 admin@bastion -- -osh bastionShowSFTPHostKey
```

2. Copy the displayed public key (or fingerprint) into your internal client documentation / configuration management.

3. Ask client teams to pin that key in `known_hosts` for the **SSH host alias they invoke in their local client config**.
This is usually the final `Host my-server` alias used with `sftp my-server`, not the bastion hostname inside `ProxyCommand`.

4. If you need to rotate the key, regenerate it explicitly:

```sh
docker exec -it goBastion /app/goBastion --regenerateSFTPProxyHostKey
```

After rotation, redistribute the new public key before asking clients to reconnect.

##### Client-side `known_hosts`

If clients run `sftp my-server`, they should usually pin the key under `my-server`:

```known_hosts
my-server ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

If they instead connect through another client-side alias, they should pin the key under that alias:

```known_hosts
my-server-prod ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

##### Client-side `ssh_config`

```ssh-config
Host my-server
    HostName 192.168.1.10
    User myuser
    ProxyCommand ssh -p 2222 -- bastion_user@bastion.example.com "sftp-session myuser@[%h]:%p"
```

Then use SFTP normally:

```sh
sftp my-server
```

##### Operational notes

- The bastion user in `ProxyCommand` is the **ingress account on goBastion**.
- The `myuser@[%h]:%p` part is the **target account on the destination server**.
- The host key presented by `sftp-session` is verified against the **client-side SSH host alias** being opened by the SFTP client.
- Because the SFTP proxy host key is stable, do not use `StrictHostKeyChecking no` or `UserKnownHostsFile /dev/null`.
- Rotating the SFTP proxy host key invalidates the previously pinned client entry. Treat it like any other SSH host key rotation.
- `sftp-session` refuses account/global MFA and group JIT MFA requirements. Use an interactive SSH flow when MFA is required; the proxy never silently skips a required second factor.

#### Mode 2 — TCP proxy (requires your key on the target)

Pass `-W [%h]:%p` **as a quoted remote command** after the bastion hostname:

```ssh-config
Host my-server
    HostName 192.168.1.10
    User myuser
    ProxyCommand ssh -p 2222 -- bastion_user@bastion "-W [%h]:%p"
```

> Native `ssh -W host:port` requests an SSH forwarding channel, which the bastion's sshd refuses. The quoted `"-W [%h]:%p"` after the destination is instead a **remote command** processed by goBastion, where normal access checks apply. Bracketing `%h` works for hostnames, IPv4 and IPv6.

This enables:
- `scp file.txt user@my-server:/path/`
- `sftp user@my-server`
- `rsync -avz ./dir/ user@my-server:/path/`

Operational notes:
- This mode requires the client's own SSH key to be trusted directly on the target host.
- This mode refuses password MFA, account TOTP, global `require_mfa`, and group JIT MFA requirements. Use an interactive SSH flow when MFA is required.

All passthrough connections are subject to the same access control rules as interactive SSH sessions.

SFTP and TCP proxies enforce the configured session duration and traffic inactivity limits.
The SFTP proxy forwards target diagnostics and exit status, drains the final
response after client EOF, and terminates when the target closes its streams even
if the client keeps its input open.

#### Protocol Restriction

Access entries can be restricted to a specific transfer protocol using the `--protocol` flag on `selfAddAccess`, `accountAddAccess`, and `groupAddAccess`:

| Value         | Meaning                                     |
|---------------|---------------------------------------------|
| `ssh`         | All protocols (default, backwards-compatible) |
| `scpupload`   | SCP upload only (`scp -t`)                  |
| `scpdownload` | SCP download only (`scp -f`)                |
| `sftp`        | SFTP only                                   |
| `rsync`       | rsync only                                  |

Example: grant a user rsync-only access to a backup server:
```
groupAddAccess --group backups --server 10.0.0.5 --username backup --protocol rsync
```

Transfer-only accesses accept validated SCP server (`-t`/`-f`), SFTP server, and rsync `--server` invocations. Shell pipelines, command chaining, substitutions, client-side execution options, and rsync daemon mode are rejected. Arguments are passed literally, preserving quoted spaces and apostrophes; shell expansion of paths is not supported. An unsupported transfer option produces an explicit error instead of falling back to a shell.

---

### 🌐 **Connecting to Servers and Databases**

Targets can be hostnames, IPv4 addresses or IPv6 addresses. Access-management
commands store the host and port separately:

```text
selfAddAccess --server server.example.com --username deploy --port 22
groupAddAccess --group prod --server 2001:db8::10 --username deploy --port 2222
```

Both bare and bracketed IPv6 literals are accepted in access entries and aliases.
When a connection target includes its port, use the following syntax:

| Address type | Target |
|--------------|--------|
| Hostname | `deploy@server.example.com:22` |
| IPv4 | `deploy@192.0.2.10:22` |
| IPv6 | `deploy@[2001:db8::10]:2222` |

Run connection commands **from your workstation**. In these examples, `BASTION`
is your SSH host alias, configured with the bastion's ingress username and port:

```sh
ssh -t BASTION -- deploy@server.example.com:22
ssh -t BASTION -- deploy@192.0.2.10:22
ssh -t BASTION -- 'deploy@[2001:db8::10]:2222'

# Alternatively, keep the entire IPv6 address bare and specify the port separately
ssh -t BASTION -- deploy@2001:db8::10 -p 2222

# Database targets also include the database protocol
ssh -t BASTION -- --db 'reader@db.example.com:5432:postgres' --dbname app
ssh -t BASTION -- --db 'reader@[2001:db8::20]:5432:postgres' --dbname app
```

A bare IPv6 literal always denotes the entire host address, including its last
segment. Brackets delimit the address when appending a port. `ssh -6` forces
IPv6 for a hostname; it is unnecessary for an explicit IPv6 address. On the
workstation's SSH command, it affects the workstation-to-bastion connection.
The bastion must itself have a route to the target's address, including from
inside its container in Docker deployments.

DB connections display the selected access source in the same list style as SSH
connections. For example, an access inherited from the `PLEX` group displays:

```text
⚡ 192.0.2.10 → alice@goBastion → reader@db.example.com:3306/app (mysql) ...

Authenticating ...
- group-PLEX
Target TLS: verification required
Connecting ...
```

The source identifies the access grant used for this connection, such as
`group-PLEX`, `account-alice`, `guest-group-PLEX`, or `admin-override`.
`Target TLS: verification required` states the connection policy; the session
opens only after upstream certificate verification and authentication succeed.

#### Database client isolation

`--db` sessions use a root-owned supervisor which independently verifies sudo's caller, access rights, CIDR, expiry, maintenance restrictions and MFA. Authentication happens once in this supervisor. Target credentials stay in the privileged broker: native clients receive no password in their environment, command arguments, files, memory or worker configuration. Commands such as MariaDB's `system env` cannot retrieve the stored DB password.

Each client runs in a separate NsJail filesystem, PID, IPC, user and network namespace. The root filesystem is read-only; the temporary home and `/tmp` are private writable mounts. Procfs is absent, and the client has no Linux capabilities. Clients cannot see the bastion database, SSH keys, bootstrap secrets, sudo helpers, control sockets or other sessions. A shell opened by a DB client remains confined. A private broker can open at most 128 connections per session, all to the IP/port pinned when the session starts; reconnecting to another host is not allowed. Original hostnames and numeric IPv4/IPv6 addresses are retained for TLS validation.

Recordings stay outside the sandbox. The supervisor checks account authorization and the selected target grant every second, with a one-second query deadline. A revocation read from the database (account, grant or kill request) stops the session at once; query errors and timeouts stop it once no check has succeeded for five seconds. Either way the connector is cancelled and returns failure even if it suppresses cancellation. Duration expiry also stops the sandbox. Database drivers must honor context cancellation. `session.idle_timeout` also applies to DB sessions, with or without recording: terminal input/output and DB traffic reset the inactivity timer. An idle timeout stops the sandbox and preserves the recording collected so far. The root supervisor handles the DB session registry. Existing installations require the additive schema migration before upgraded sessions start.

If compression or publication fails, a nonempty DB recording is retained in its
private `0700` spool directory. The `db_recording_retained` error event reports
its path for administrator recovery; the raw `.ttyrec` and any compressed copy
remain there. New DB spools normally live under `.db-pending` in the configured
ttyrec volume, so they survive container replacement when that volume is
persisted. If the archive is unavailable, recording falls back to a private
container temporary directory; those fallback files need to be copied before
replacing the container. Startup and `--sync` retry spools carrying recovery
metadata, using the same active-recording locks as SSH.

The broker authenticates upstream using TLS 1.2 or newer and verifies the server certificate against the container's CA store and the original target hostname/IP. Targets must support TLS with a trusted certificate; there is no plaintext or unverifiable fallback. The native client's connection is a private relay inside the sandbox, so its local SSL status describes that relay, not the verified upstream connection. `Target TLS: verification required` shows the upstream policy.

PostgreSQL reconnects and query cancellation retain the selected account; MySQL account switching is refused. Redis requires `COMMAND` and `COMMAND INFO` permission for command metadata; administrative commands (including renamed aliases and subcommands), `AUTH`, `RESET` and `HELLO ... AUTH` are refused to prevent credential disclosure or account switching. Command names are resolved before use so a renamed command cannot inherit the permissions of the command it replaces. The DB account's server-side privileges still apply: use dedicated accounts with appropriate rights, rather than granting database administration to people who must not manage server credentials.

See [installation requirements](#database-client-isolation-runtime) for the Docker capabilities and security profiles.

### ⏱️ **Access TTL and IP Restriction**

Every access entry (`selfAddAccess`, `accountAddAccess`, `groupAddAccess`) supports two optional constraints:

| Flag | Description |
|------|-------------|
| `--ttl <days>` | Access expires automatically after N days. Omit for permanent access. |
| `--from <CIDRs>` | Restrict access to specific source IP ranges (comma-separated, e.g. `10.0.0.0/8,192.168.1.0/24`). Omit to allow all IPs. |

Guest users need an individual `groupAddGuestAccess` grant in addition to a matching
group access. Both the group's access restrictions and the guest grant's restrictions apply.

Both constraints are enforced at connection time - expired or out-of-range connections are denied.
The `Expires` and `From` columns appear in all `listAccesses` outputs.

> **Security note (IP restrictions):** If a `--from` CIDR restriction is set on an access entry
> and the bastion cannot determine the client IP (e.g. missing `SSH_CLIENT`), the connection
> is **denied** (fail-closed policy). This prevents accidental bypass of IP-based access controls.

### ⏳ **Account Inactivity Lockout (MaxInactiveDays)**

Admins can configure a maximum number of inactive days via `bastionConfig`. If a user hasn't logged in for more than `MaxInactiveDays`, the account is automatically disabled during the sync cycle. Login history and successful `login` events are updated only after MFA and session admission succeed; rejected attempts do not reset the inactivity timer.

| Config Key | Default | Description |
|------------|---------|-------------|
| `account.max_inactive_days` | `0` (disabled) | Number of days after last login before the account is disabled. Set to `0` to disable this feature. |

- Only accounts with a non-zero `last_login_at` are affected (accounts that have never logged in are left alone).
- Disabled accounts can be re-enabled by an admin using `accountUnexpire`.
- Admins can disable account policy with `accountExpire` (e.g. when a collaborator leaves). The command requests local privileged reconciliation and reports failures; immediate cross-instance session revocation is not implemented.
- The inactivity check runs during every sync cycle (every 5 minutes by default).
- Automatic inactivity expiry preserves the most recently connected usable administrator.

```sh
# Set max inactive days to 90 via the interactive config
ssh -tp 2222 admin@bastion -- -osh bastionConfig
# → Navigate to account.max_inactive_days, Enter, type 90

# Immediately lock a departing collaborator's account
ssh -tp 2222 admin@bastion -- -osh accountExpire --user alice

# Re-enable a locked-out account
ssh -tp 2222 admin@bastion -- -osh accountUnexpire --user alice
```

---

### 🛡️ **Yubico PIV / Hardware Key Attestation**

PIV attestation lets users prove that their SSH private key was generated inside a hardware token
(e.g. YubiKey) and cannot be exported. The full x509 attestation chain is verified against
admin-registered CA certificates before the key is accepted.

**Admin setup:**
```
pivAddTrustAnchor --name yubico-root --cert /path/to/yubico-piv-ca.pem
pivListTrustAnchors
pivRemoveTrustAnchor --name yubico-root
```

**User workflow (YubiKey):**
```bash
# Export attestation data from YubiKey
yubico-piv-tool --action=attest --slot=9a > attest.pem
yubico-piv-tool --action=read-cert --slot=f9 > intermediate.pem
ssh-keygen -D /usr/lib/x86_64-linux-gnu/libykcs11.so -e > my_piv_key.pub

# Add the key to the bastion (chain is verified server-side)
selfAddIngressKeyPIV --attest attest.pem --intermediate intermediate.pem $(cat my_piv_key.pub)
```

Keys added via PIV attestation are marked `PIV` in `selfListIngressKeys`.
Each ingress-key submission must contain exactly one public key on a single line
(a trailing newline from a `.pub` file is accepted). PIV-attested keys cannot be
registered as SSH certificate authorities. During synchronization, legacy entries
containing multiple keys publish only the first valid key; ignored extra data or
rejected entries are logged, and previously published unsafe lines are removed.

---

### 🐚 **Mosh**

Local `mosh-server` execution on the bastion is disabled. The `final-full` Docker build target remains as a compatibility alias and no longer installs Mosh. There is no Mosh configuration option; a `mosh` section left in a stored configuration is ignored.

### 📜 **TTY Session Recording**

| Command      | Description                                                                |
|--------------|-----------------------------------------------------------------------------|
| 📋 `ttyList` | List recorded interactive SSH/DB sessions. |
| ▶️ `ttyPlay` | Replay a recorded interactive SSH/DB session; decompression errors are reported.                                              |

---

### 🔗 **Bastion-to-Bastion Chaining (Multi-Hop SSH)**

goBastion supports transparent multi-hop SSH through one or more intermediate bastions using the `--via` flag.

#### Syntax

```
user@final-target --via user@hop1[:port] [--via user@hop2[:port] ...]
```

- The **first argument** (without a flag) is always the **final target machine**.
- Each `--via` specifies an **intermediate bastion**, in order from outermost to innermost.
- Ports default to `22` if not specified.
- The `--via` flag is intentionally distinct from all SSH flags (no conflict).

#### How it works

goBastion translates the chain to SSH native ProxyJump, with a private temporary configuration that supplies the selected egress identity and the bastion known_hosts policy to every hop:

```
phd@192.1.1.2 --via phd@10.0.0.1 --via phd@1.3.2.1
  → ssh -J phd@10.0.0.1:22,phd@1.3.2.1:22 phd@192.1.1.2
```

**Connection topology (two hops):**

```mermaid
flowchart LR
    U(["👤 User\nworkstation"])
    B(["🏰 goBastion\n:2222"])
    H1(["🔀 Hop 1\n10.0.0.1:22"])
    H2(["🔀 Hop 2\n1.3.2.1:22"])
    T(["🖥️ Target\n192.1.1.2:22"])

    U -- "ssh -tp 2222 user@bastion --\nphd@192.1.1.2\n--via phd@10.0.0.1\n--via phd@1.3.2.1" --> B
    B -- "SSH ProxyJump -J" --> H1
    H1 -. "tunnelled" .-> H2
    H2 -. "tunnelled" .-> T

    style U fill:#4a90d9,color:#fff,stroke:#2c5f8a
    style B fill:#e8a838,color:#fff,stroke:#b07820
    style H1 fill:#6abf6a,color:#fff,stroke:#3d8f3d
    style H2 fill:#6abf6a,color:#fff,stroke:#3d8f3d
    style T fill:#9b59b6,color:#fff,stroke:#6c3483
```

**Sequence — what happens step by step:**

```mermaid
sequenceDiagram
    actor U as 👤 User
    participant B as 🏰 goBastion :2222
    participant H1 as 🔀 Hop 1 (10.0.0.1)
    participant H2 as 🔀 Hop 2 (1.3.2.1)
    participant T as 🖥️ Target (192.1.1.2)

    U->>B: ssh -tp 2222 user@bastion -- phd@192.1.1.2 --via phd@10.0.0.1 --via phd@1.3.2.1
    Note over B: Parses --via flags<br/>Checks access entry for 192.1.1.2<br/>Builds: ssh -J 10.0.0.1:22,1.3.2.1:22 phd@192.1.1.2
    B->>H1: TCP connect (ProxyJump — bastion egress key)
    H1->>H2: TCP tunnel (ProxyJump hop 2)
    H2->>T: SSH connect with bastion egress key
    T-->>U: ✅ Interactive session (fully audited)
    Note over B: Audit log records: user, hops chain,<br/>target, session ID, timestamp
```

#### Prerequisites

1. The bastion must have a valid **access entry** for the final target (`selfAddAccess` or `groupAddAccess`).
2. The bastion's **egress key** must be authorized on each intermediate hop.
3. Each intermediate hop must have the bastion's egress public key in its `authorized_keys`.
4. Hop host keys follow the same TOFU and change-detection policy as direct connections. For a hop not directly reachable from the bastion, its trusted host key must already be present in the bastion known_hosts file.

#### Examples

**Single intermediate bastion:**
```sh
ssh -tp 2222 user@bastion -- phd@192.168.1.50 --via phd@10.0.0.1
```

**Two intermediate bastions with custom ports:**
```sh
ssh -tp 2222 user@bastion -- phd@192.1.1.2 --via phd@10.0.0.1:2222 --via phd@1.3.2.1
```

**With alias shorthand:**
```sh
alias gobastion='ssh -tp 2222 user@bastion --'
gobastion phd@192.1.1.2 --via phd@10.0.0.1 --via phd@1.3.2.1
```

**Combined with non-interactive command:**
```sh
# Run a command on the final target via two hops
ssh -tp 2222 user@bastion -- phd@192.1.1.2 --via phd@10.0.0.1 ls -la /etc
```

An IPv6 target and intermediate hop use the same bracketed address syntax:

```sh
ssh -t -p 2222 user@bastion -- 'deploy@[2001:db8::10]:22' --via 'jump@[2001:db8::1]:2222'
```

> **Audit**: the full hop chain (`jump_chain`) is recorded in the structured audit log for every multi-hop connection.

---

### 🌐 **Registered Realm Relays**

Realms are **named, registered intermediate bastions** — a convenient alternative to typing raw IPs in `--via` chains. They also store public-key and source-CIDR metadata. Authenticated remote-identity assertions, qualified realm RBAC, verifiable MFA context and replay-resistant federation remain unimplemented; endpoint registration does not establish those guarantees.

> Realms require the `realmCreate` permission (admin, superowner, or restricted grant).

#### Commands

| Command                | Description |
|------------------------|-------------|
| `realmCreate`          | Register a bastion relay endpoint. |
| `realmList`            | List all configured realms. |
| `realmInfo`            | Show full details for one realm. |
| `realmDelete`          | Remove a realm entry. |

A deleted realm name can be registered again with `realmCreate`. The stored row
is reactivated with the newly supplied endpoint, public key and source CIDRs.

#### Full Usage

**Register a realm:**
```sh
# Interactive
ssh -tp 2222 user@bastion -- -osh realmCreate \
  --realm eu-bastion \
  --bastion 10.0.0.1 \
  --port 2222 \
  --from 10.0.0.0/8,192.168.0.0/16 \
  --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB3..."

# JSON output
ssh -tp 2222 user@bastion -- -osh realmList --json-pretty
```

**List realms:**
```sh
ssh -tp 2222 user@bastion -- -osh realmList
```

**Inspect one realm:**
```sh
ssh -tp 2222 user@bastion -- -osh realmInfo --realm eu-bastion
```

**Delete a realm:**
```sh
ssh -tp 2222 user@bastion -- -osh realmDelete --realm eu-bastion
```

#### Using a Realm in a hop chain

Once registered, you can use the realm's `BastionHost` directly with `--via`:
```sh
# The realm "eu-bastion" has BastionHost=10.0.0.1, BastionPort=2222
gobastion deploy@target-server --via deploy@10.0.0.1:2222
```

---

### 👤 **Special Account Roles**

Beyond the standard `user` / `admin` roles, goBastion supports two optional account modifiers settable at creation or modification time.

#### OSH-Only accounts (`--osh-only`)

An OSH-only account can **only run `-osh` commands** — it cannot open interactive SSH sessions or connect to target servers. Ideal for automation accounts, CI pipelines, and API callers.

```sh
# Create an automation account
ssh -tp 2222 admin@bastion -- -osh accountCreate --user ci-bot --osh-only

# Modify an existing account
ssh -tp 2222 admin@bastion -- -osh accountModify --user ci-bot --oshOnly true
```

Behavior:
- Interactive login → denied immediately.
- SSH commands to target servers → denied.
- `-osh selfListAccesses`, `-osh groupList`, etc. → allowed.

#### SuperOwner accounts (`--superowner`)

A SuperOwner account has **implicit owner privileges on every group** without being explicitly added to them. Useful for on-call engineers or senior SREs who need broad visibility.

```sh
# Create a superowner account
ssh -tp 2222 admin@bastion -- -osh accountCreate --user sre-lead --superowner

# Grant superowner to an existing account
ssh -tp 2222 admin@bastion -- -osh accountModify --user sre-lead --superOwner true
```

Behavior:
- Can manage any group (add/remove members, accesses, aliases).
- Can execute all restricted commands (`realmCreate`, `pivAddTrustAnchor`, etc.).
- Does **not** grant admin-level account management (create/delete users) unless the account is also admin.

---

### 🆔 **Identifiers in listings**

Listings show the first 8 characters of entry IDs (accesses, aliases, guest
grants, keys, groups, trust anchors, sessions). Commands that take `--id`
accept the full ID or any prefix of at least 8 characters. The prefix is
matched only among the entries the command may act on (your own entries, or
those of the named group and account); a prefix shared by several of them is
refused, and a longer one must be given.

### 🧯 **Running Sessions (admin)**

| Command | Description |
|---------|-------------|
| `adminListSessions [--user <name>]` | List running sessions on every instance sharing the database. |
| `adminKillSession --id <id> \| --user <name>` | Stop one session (ID or 8+ character prefix) or all of a user's sessions, within a few seconds. |

Stopping a session does not block the account: use `accountExpire` for that.
Listing forgets dead sessions of the local instance. A session of another instance
without a recent heartbeat is flagged: that instance may be down.

`adminListSessions` shows, for each session, the first 8 characters of its ID,
the account, the kind (`shell` for the interactive shell, `tcp` for `-W`), `TARGET`,
`FROM` (SSH client address), `IDLE` and `AGE`. The instance is added only when
several instances share the database. `TARGET` is the admitted destination (`host:port`
after alias resolution) of SSH, SFTP, `-W` and database sessions; it is filled
once access has been granted and is display-only. `IDLE` is the time since the
last input read from the session terminal, refreshed with the 30-second
heartbeat; it shows `-` for sessions without a terminal on stdin (`-W`, SFTP,
SCP/rsync, commands run without `-t`) and for rows written by older binaries.
Output alone (for example `tail -f`) does not count as activity. `IDLE` never
exceeds `AGE`.

---

### 🔒 **Restricted Command Grants**

Restricted commands (such as `realmCreate`, `pivAddTrustAnchor`) normally require admin or superowner privileges. Admins can delegate individual restricted commands to specific non-admin users using grants.

> Only admins and superowners can manage grants.

A revoked command grant can be assigned again with `restrictedGrantAdd`. The
existing row is reactivated and its granting administrator is updated; duplicate
active grants remain rejected. No schema migration is required for restoration.

#### Commands

| Command                  | Description |
|--------------------------|-------------|
| `restrictedGrantAdd`     | Grant a restricted command to a user. |
| `restrictedGrantDel`     | Remove a restricted command grant. |
| `restrictedGrantList`    | List all grants (optionally filtered by user). |

#### Examples

```sh
# Allow user "alice" to manage realms without making her an admin
ssh -tp 2222 admin@bastion -- -osh restrictedGrantAdd --user alice --command realmCreate
ssh -tp 2222 admin@bastion -- -osh restrictedGrantAdd --user alice --command realmDelete
ssh -tp 2222 admin@bastion -- -osh restrictedGrantAdd --user alice --command realmList
ssh -tp 2222 admin@bastion -- -osh restrictedGrantAdd --user alice --command realmInfo

# Allow user "bob" to manage PIV trust anchors
ssh -tp 2222 admin@bastion -- -osh restrictedGrantAdd --user bob --command pivAddTrustAnchor
ssh -tp 2222 admin@bastion -- -osh restrictedGrantAdd --user bob --command pivListTrustAnchors

# List all grants
ssh -tp 2222 admin@bastion -- -osh restrictedGrantList

# List grants for a specific user
ssh -tp 2222 admin@bastion -- -osh restrictedGrantList --user alice

# Revoke a grant
ssh -tp 2222 admin@bastion -- -osh restrictedGrantDel --user alice --command realmCreate
```

---

### 📜 **Misc Commands**

| Command   | Description                                    |
|-----------|------------------------------------------------|
| ❓ `help`  | Display the help menu with available commands. |
| ℹ️ `info` | Show application version and details.          |
| 🚪 `exit` | Exit the application.                          |

---

### 🧩 **JSON API over SSH (`-osh`)**

Non-interactive `-osh` commands support machine-readable output formats:

| Flag | Output format |
|------|---------------|
| `--json` | Compact JSON payload between `JSON_START` / `JSON_END` |
| `--json-pretty` | Pretty-printed JSON payload between `JSON_START` / `JSON_END` |
| `--json-greppable` | One-line payload prefixed by `JSON_OUTPUT=` |

Example:
```sh
ssh -p 2222 user@bastion -- -osh groupList --json-pretty
```

Non-interactive command and admission failures return a nonzero SSH process
status. JSON clients should inspect both that status and `error_code`; JSON
capture failures emit `ERR_CAPTURE` and return failure without rerunning the
command. Successful commands and an intentional `-osh exit` return status 0.


---

## 📊 **Permissions Matrix**

### 🔐 **Admin Permissions**

- `accountAddAccess`
- `accountCreate`
- `accountDelAccess`
- `accountDelete`
- `accountInfo`
- `accountList`
- `accountListAccess`
- `accountListIngressKeys`
- `accountListEgressKeys`
- `accountModify`
- `accountSetPassword`
- `whoHasAccessTo`
- `accountDisableTOTP`
- `accountUnexpire`
- `accountExpire`
- `adminListSessions`
- `adminKillSession`
- `bastionConfig`
- `pivAddTrustAnchor`
- `pivListTrustAnchors`
- `pivRemoveTrustAnchor`
- `groupCreate`
- `groupDelete`
- `realmCreate`
- `realmList`
- `realmInfo`
- `realmDelete`
- `restrictedGrantAdd`
- `restrictedGrantDel`
- `restrictedGrantList`

> **Notes**:
> - `ttyList` and `ttyPlay` are available to all users (for their own sessions) and to admins (for all sessions).
> - Realm and PIV commands can be delegated to non-admin users via `restrictedGrantAdd`.
> - **SuperOwner** accounts have admin-equivalent access to all of the above realm/restricted commands.

### 🛡️ **Restricted Commands (delegatable)**

The following commands require admin or superowner by default, but can be granted to individual users via `restrictedGrantAdd`:

| Command                | Default             | Grantable to regular users |
|------------------------|---------------------|:--------------------------:|
| `realmCreate`          | Admin / SuperOwner  | ✅                         |
| `realmList`            | Admin / SuperOwner  | ✅                         |
| `realmInfo`            | Admin / SuperOwner  | ✅                         |
| `realmDelete`          | Admin / SuperOwner  | ✅                         |
| `pivAddTrustAnchor`    | Admin / SuperOwner  | ✅                         |
| `pivListTrustAnchors`  | Admin / SuperOwner  | ✅                         |
| `pivRemoveTrustAnchor` | Admin / SuperOwner  | ✅                         |

### 👥 **Group Permissions**

| Permission               | Owner | ACLKeeper | GateKeeper | Member | Guest |
| ------------------------ | :---: | :-------: | :--------: | :----: | :---: |
| `groupAddAccess`         | ✅    | ✅        | ✅         |        |       |
| `groupDelAccess`         | ✅    | ✅        | ✅         |        |       |
| `groupAddDBAccess`       | ✅    | ✅        | ✅         |        |       |
| `groupDelDBAccess`       | ✅    | ✅        | ✅         |        |       |
| `groupSetMFA`            | ✅    |           |            |        |       |
| `groupAddGuestAccess`    | ✅    | ✅        | ✅         |        |       |
| `groupDelGuestAccess`    | ✅    | ✅        | ✅         |        |       |
| `groupAddGuestDBAccess`  | ✅    | ✅        | ✅         |        |       |
| `groupDelGuestDBAccess`  | ✅    | ✅        | ✅         |        |       |
| `groupListGuestAccesses` | ✅    | ✅        | ✅         | ✅     | ✅¹ |
| `groupListGuestDBAccesses` | ✅  | ✅        | ✅         | ✅     | ✅¹ |
| `groupAddMember`         | ✅    | ✅⁴       |            |        |       |
| `groupDelMember`         | ✅    | ✅⁴       |            |        |       |
| `groupGenerateEgressKey` | ✅    |           |            |        |       |
| `groupAddAlias`          | ✅    | ✅        | ✅         |        |       |
| `groupDelAlias`          | ✅    | ✅        | ✅         |        |       |
| `groupAddDBAlias`        | ✅    | ✅        | ✅         |        |       |
| `groupDelDBAlias`        | ✅    | ✅        | ✅         |        |       |
| `groupInfo`              | ✅    | ✅        | ✅         | ✅     | ✅² |
| `groupList`              | ✅    | ✅        | ✅         | ✅     | ✅² |
| `groupListAccesses`      | ✅    | ✅        | ✅         | ✅     | ✅² |
| `groupListAliases`       | ✅    | ✅        | ✅         | ✅     | ✅² |
| `groupListDBAccesses`    | ✅    | ✅        | ✅         | ✅     | ✅² |
| `groupListDBAliases`     | ✅    | ✅        | ✅         | ✅     | ✅² |
| `groupListEgressKeys`    | ✅    | ✅        | ✅         | ✅     | ✅³ |

¹ Own grants only. ² Subject to `security.group_visibility.mode`. ³ Subject to `security.egress_key_visibility.mode`. ⁴ Not for the `owner` role: only owners, superowners and administrators add or remove an owner.

### 👤 **Self Permissions**

- `selfAddAccess`
- `selfAddAlias`
- `selfAddDBAccess`
- `selfAddDBAlias`
- `selfAddIngressKey`
- `selfAddIngressKeyPIV`
- `selfChangePassword`
- `selfDelAccess`
- `selfDelAlias`
- `selfDelDBAccess`
- `selfDelDBAlias`
- `selfDelIngressKey`
- `selfDisablePassword`
- `selfDisableTOTP`
- `selfGenerateBackupCodes`
- `selfGenerateEgressKey`
- `selfListAccesses`
- `selfListAllAccesses`
- `selfListAliases`
- `selfListDBAccesses`
- `selfListDBAliases`
- `selfListEgressKeys`
- `selfListIngressKeys`
- `selfRemoveHostFromKnownHosts`
- `selfReplaceKnownHost`
- `selfSetPassword`
- `selfSetupTOTP`
- `selfShowBackupCodeCount`
- `ttyList` *(own sessions only)*
- `ttyPlay` *(own sessions only)*

⚠ **Alias Priority Warning**:
If an alias is defined by the user (`selfAddAlias`) and the group defines an alias with the same name (`groupAddAlias`), **the user-defined alias always takes precedence**

The same precedence rule applies to database aliases: `selfAddDBAlias` overrides `groupAddDBAlias` when the alias name is identical.

If the same group alias name exists in multiple groups you belong to, the short alias becomes ambiguous. In that case, use the explicit form `<group>-<alias>` to disambiguate.

The same explicit disambiguation rule applies to database aliases when multiple groups define the same DB alias.

### 📜 **Misc Permissions**

- `help`
- `info`
- `exit`

---

## 📥 **Installation**

1. Clone the repository:

   ```sh
   git clone https://github.com/phd59fr/goBastion.git
   cd goBastion
   ```

2. Build the Docker container:

   ```sh
   docker build -t gobastion .
   ```

   The CI builds the published Docker Hub images (`latest` and `full`) with
   `UPX_MODE=cold`. Local builds default to `UPX_MODE=all`. To reproduce the
   published compression settings locally or disable Go binary compression:

   ```sh
   docker build --build-arg UPX_MODE=cold -t gobastion .
   docker build --build-arg UPX_MODE=off -t gobastion .
   ```

   `cold` compresses only `secret-migrate`, `observability`,
   `recording-admin`, `audit-writer` and `notifier`. `all` (`upx -9`) also compresses
   `goBastion` and `db-worker`. `light` compresses the same binaries with LZMA,
   which is smaller but starts much more slowly. UPX reduces the uncompressed
   image size, but registry layers are already compressed, so the
   download-size reduction is smaller. It also adds startup decompression
   latency and removes the Go build metadata used by `go version -m` and
   Go-binary SBOM catalogers. With `all` or `light`, `goBastion` and
   `db-worker` pay the decompression cost on every SSH authentication and
   database session startup. `make docker` uses `all` by default; override it
   with `UPX_MODE=off` or `UPX_MODE=cold`, or run `make docker-light`.

   Build the legacy full image target (compatibility alias):

   ```sh
   docker build --target final-full -t gobastion:full .
   ```

   Production builds compile only the application and its sandbox worker. Test
   executables are built separately for the `isolation-test` target. The sandbox
   keeps the interactive database clients and their libraries, but omits MariaDB
   maintenance tools and the Redis server; the integration image provides its
   own database servers outside the sandbox.

3. Run the Docker container:

   On hosts using AppArmor, first load `profiles/gobastion-db.apparmor` with `sudo apparmor_parser -r profiles/gobastion-db.apparmor`, and add `--security-opt apparmor=gobastion-db` to the run commands below. See [database client isolation runtime](#database-client-isolation-runtime) for the runtime requirements.

   ```sh
   docker run --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt seccomp=profiles/db-isolation-seccomp.json --name gobastion --hostname goBastion -it -p 2222:22 gobastion:latest
   ```

   You can also use the official **Docker Hub** image:

   ```sh
   docker run --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt seccomp=profiles/db-isolation-seccomp.json --name gobastion --hostname goBastion -it -p 2222:22 phd59fr/gobastion:latest
   ```

   (optional) 3a. Launch the container with a volume to persist the database and ttyrec:

   ```sh
   docker run --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt seccomp=profiles/db-isolation-seccomp.json --name gobastion --hostname goBastion -it -p 2222:22 \
     -v /path/to/your/dbvolume:/var/lib/goBastion \
     -v /path/to/your/ttyvolume:/app/ttyrec gobastion:latest
   ```

   (optional) 3b. Use an external database (see [Environment Variables](#-environment-variables)):

   ```sh
   docker run --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt seccomp=profiles/db-isolation-seccomp.json --name gobastion --hostname goBastion -it -p 2222:22 \
     -e DB_DRIVER=postgres \
     -e DB_DSN="host=db user=gobastion password=secret dbname=gobastion port=5432 sslmode=disable" \
     gobastion:latest
   ```

4. Simplified usage with an Alias (Optional):

   ```sh
   alias gobastion='ssh -tp 2222 user@localhost --'
   ```

5. Connect to the bastion host (interactive mode):

   ```sh
   ssh -tp 2222 user@localhost
   # Or: gobastion
   ```

   (optional) 5a. Connect to the bastion host with a command (non-interactive mode):

   ```sh
   ssh -tp 2222 user@localhost -- -osh selfListIngressKeys
   # Or: gobastion -osh selfListIngressKeys
   ```

   (optional) 5b. Connect to the target host through the bastion:

   ```sh
   ssh -tp 2222 user@localhost -- user@targethost
   # Or: gobastion user@targethost
   ```

   (optional) 5b-bis. Connect through multiple bastions (bastion-to-bastion chaining):

   ```sh
   # Two intermediate hops: 10.0.0.1 → 1.3.2.1 → 192.1.1.2
   ssh -tp 2222 user@bastion -- phd@192.1.1.2 --via phd@10.0.0.1 --via phd@1.3.2.1
   ```

   → See the **[Bastion-to-Bastion Chaining](#-bastion-to-bastion-chaining-multi-hop-ssh)** section for full documentation, realm integration, and advanced examples.

   (optional) 5c. Use SFTP / SCP / rsync through the bastion — see [SCP / SFTP / rsync Passthrough](#-scp--sftp--rsync-passthrough) for full configuration details.

### Database client isolation runtime

A Linux host supporting user/mount/PID/network namespaces and seccomp is required. Start the container with `--cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt seccomp=profiles/db-isolation-seccomp.json`. Do not use `--privileged` or mount the Docker socket. The vendored seccomp profile derives from https://github.com/moby/profiles/blob/main/seccomp/default.json and adds namespace operations conditional on `CAP_SYS_ADMIN`. On AppArmor hosts, first load the dedicated profile on the host:

```sh
sudo apparmor_parser -r profiles/gobastion-db.apparmor
```

Then add `--security-opt apparmor=gobastion-db` to the container command. The profile retains Docker's filesystem restrictions while allowing the mounts needed for NsJail. Other host LSM policies may require equivalent rules. If namespace setup is forbidden, DB connections fail closed; do not disable confinement as a workaround.

---

## ⚙️ **Environment Variables**

| Variable        | Default | Description |
|-----------------|---------|-------------|
| `DB_DRIVER`     | `sqlite` | Database backend: `sqlite`, `mysql`, or `postgres` |
| `DB_DSN`        | *(auto)* | Database connection string. For SQLite, defaults to `/var/lib/goBastion/bastion.db`. Required for `mysql` and `postgres`. |
| `EGRESS_ENC_KEY` | required | Canonical base64 AES-256 key for persisted application secrets. Prefer `EGRESS_ENC_KEY_FILE`; see [Egress Key Encryption](#-egress-key-encryption). |
| `EGRESS_ENC_KEY_ID` | `default` | Active key identifier authenticated in v2 ciphertext. |
| `EGRESS_ENC_KEYS` | `{}` | JSON map of historical key IDs to canonical base64 AES-128/192/256 keys for decrypt-only use. Prefer `EGRESS_ENC_KEYS_FILE`. |
| `INSTANCE_ID`   | *(hostname)* | Unique identifier for this bastion instance. Used to distinguish master/slave instances and to store per-instance config in the database. Falls back to hostname, then to `"master"` if unset. |
| `LOG_FORMAT`    | `json`   | Container output (`docker logs`): `json` (structured GELF-style lines for log platforms) or `human` (one readable line per event; `plain` is an alias). `/goBastion.log` is always JSON. Timestamps are UTC. |

### 🔔 Alerts (Discord or webhook)

Create a webhook in Discord (channel settings, Integrations, Webhooks) and pass
its URL to the container:

```sh
docker run -e DISCORD_WEBHOOK_URL='https://discord.com/api/webhooks/...' ...
docker exec goBastion /app/notifier --test
```

| Variable | Description |
|----------|-------------|
| `DISCORD_WEBHOOK_URL` | Discord webhook. `DISCORD_WEBHOOK_URL_FILE` reads it from a secret file. |
| `ALERT_WEBHOOK_URL` | Any other HTTPS endpoint, receiving JSON with `event`, `instance`, `message`, `text` and `time`. `_FILE` variant too. |
| `ALERT_EVENTS` | Comma-separated rules; all by default. |

| Rule | Raised when |
|------|-------------|
| `root_login` | An SSH connection or SFTP proxy session selects an access to `root` (once per minute per user and host). Raw TCP tunnels (including ProxyJump) and database sessions are not covered. |
| `auth_failures` | 10 failed connections or MFA attempts from one source within 10 minutes. Keys rejected before an accepted one do not count. |
| `host_key_changed` | The bastion rescans a target and its key differs. A change inside `host_key_ttl` is refused by `ssh` itself and raises nothing. |
| `sync_failed` | Database synchronization fails (once per 30 minutes). |
| `session_kill` | An administrator stops a session. |

Alerts are best effort: they are not queued across restarts, and a failed
delivery is only reported in the container output. Messages contain user names,
source addresses and target hosts, which therefore leave the bastion. Event
fields written by sessions are claims by those processes.

### DSN examples

These DSNs configure goBastion's own metadata database. Connections opened with
`--db` use the broker's verified TLS policy described in
[Database client isolation](#database-client-isolation).

**MySQL:**
```
DB_DRIVER=mysql
DB_DSN=gobastion:secret@tcp(db:3306)/gobastion?charset=utf8mb4&parseTime=True&loc=Local
```

**PostgreSQL:**
```
DB_DRIVER=postgres
DB_DSN=host=db user=gobastion password=secret dbname=gobastion port=5432 sslmode=disable
```

**SQLite (custom path):**
```
DB_DRIVER=sqlite
DB_DSN=file:/data/mybastion.db?cache=shared&mode=rwc
```

### Manual Schema Setup

If the goBastion app user does not have `CREATE TABLE` / `ALTER` permissions on your database, the DBA can pre-create the schema manually.

The `sql/` directory contains ready-to-run schema files:

| File | Database |
|------|----------|
| `sql/postgres.sql` | PostgreSQL |
| `sql/mysql.sql` | MySQL |

**PostgreSQL:**
```sh
psql -h <host> -U <admin> -d <dbname> -f sql/postgres.sql
```

**MySQL:**
```sh
mysql -h <host> -u <admin> -p <dbname> < sql/mysql.sql
```

After creating the schema, grant the goBastion app user minimal privileges:

**PostgreSQL:**
```sql
GRANT USAGE ON SCHEMA public TO gobastion;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO gobastion;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO gobastion;
```

**MySQL:**
```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON gobastion.* TO 'gobastion'@'%';
FLUSH PRIVILEGES;
```

> The app user only needs `SELECT`, `INSERT`, `UPDATE`, `DELETE` — no `CREATE`, `ALTER`, or `DROP`.

### 🗄️ **DB-Based Configuration**

In **goBastion**, the configuration is stored in the database (table `bastion_instances`), not in a TOML file. The only values read from environment variables are the bootstrap connection parameters:

| Variable | Purpose |
|----------|---------|
| `DB_DRIVER` | Database backend (sqlite, mysql, postgres) |
| `DB_DSN` | Database connection string |
| `INSTANCE_ID` | Instance identifier (defaults to hostname, then `"master"`) |
| `SYNC_INTERVAL_SECONDS` | Delay in seconds between two automatic `--sync` runs (default: `300`) |
| `SYNC_RETRY_SECONDS` | Delay before retrying a failed automatic `--sync` (default: `10`; valid range: `1`–`60`) |
| `DRAIN_TIMEOUT_SECONDS` | Seconds to wait for active managed user sessions to exit during shutdown after stopping new SSH admissions (default: `30`) |

Everything else (account policies, feature toggles, session limits...) is managed via the `bastionConfig` interactive command or stored directly in the `bastion_instances` table as a JSON blob.

> **Note:** the periodic sync loop is owned by `entrypoint.sh`, not by the Go binary, so the `sync.interval_seconds` key stored in the config JSON is informational only and is **not** editable via `bastionConfig`. Use `SYNC_INTERVAL_SECONDS` to change it.

`bastionConfig` provides an admin-facing configuration menu organized by functional areas such as:
- `Access & Login`
- `Connectivity`
- `Features`
- `Modes`
- `Recording`
- `Sessions`
- `Connection Policy`

In practice:
- bootstrap-only parameters such as `DB_DRIVER` and `DB_DSN` are not part of the interactive config menu
- session settings are scoped to the current bastion instance
- `max_concurrent_sessions` limits concurrent authenticated sessions on that instance
- `idle_timeout` and `max_session_duration` accept `0` to disable the limit, or a duration of at least `30s`
- running sessions (shell, SSH and database) recheck authorization every second. An account change or `adminKillSession` closes them at once; if the bastion database does not answer, they close after five seconds without a successful check. The user is told why, and the same reason is logged (`session_revoked`, or `db_session_end`)
- outgoing SSH, SCP/rsync, SFTP (`sftp-session`) and TCP proxy (`-W`) sessions also recheck their access entry every 3 seconds. The session closes at the next check once no entry still authorizes it: entry deleted or expired, source address outside the entry's `--from` CIDRs, group membership or guest grant removed, group deleted. Any entry that matches the target, account, protocol, source address and guest rules keeps the session open, including one other than the entry used at admission. Three consecutive failed checks (about 9 seconds) also close it. The SSH client or proxy is stopped so the temporary key file is removed and the recording finalized; the process is terminated if it has not ended 5 seconds later. `--via` jump hops are not rechecked. Database sessions use their own per-second target check in the root supervisor
- when the client of an interactive shell disconnects, the shell logs `session_end` with `reason=hangup` and releases its session; a command still running gets up to one minute to finish
- on MySQL and PostgreSQL, a session registration rolled back by a concurrent login is retried before the login is refused
- `splash.enabled` is the master switch for the ASCII login logo. `splash.ssh_enabled`, `splash.db_enabled` and `splash.interactive_enabled` independently control SSH connections, DB connections and the interactive OSH shell/one-shot OSH commands. All default to `true`, including when loading older saved configurations; the master switch takes precedence. These settings live in `Access & Login` and do not change the welcome message, last-login information, connection details or SSH server banner.
- `interactive.enabled=false` disables the interactive shell (only one-shot `-osh` commands remain), as `force_osh_only` does instance-wide. It was named `interactive.allow` before, and existing instances are migrated automatically on read.
- group discovery and group egress-key discovery are controlled by `security.group_visibility.mode` and `security.egress_key_visibility.mode`

**Visibility policies:**

```yaml
security:
  group_visibility:
    mode: open
  egress_key_visibility:
    mode: discoverable
```

- `security.group_visibility.mode`
  - `open`: every authenticated user can use `groupList --all` and `groupInfo` on any group
  - `members`: only members of a group can view its details and list its shared resources (`groupInfo`, `groupListAccesses`, `groupListAliases`, `groupListDBAccesses`, `groupListDBAliases`); `groupList --all` becomes admin/superowner only
  - `managers`: only owners, aclkeepers and gatekeepers can view group details and list its shared resources; `groupList --all` becomes admin/superowner only
  - `private`: only direct group members can view their own groups and list their shared resources; admins and superowners can still view any group; `groupList --all` becomes admin/superowner only

Commands affected by `security.group_visibility.mode`:
- `selfListAllAccesses` (group entries and group aliases)
- `groupInfo`
- `groupList --all`
- `groupListAccesses`
- `groupListAliases`
- `groupListDBAccesses`
- `groupListDBAliases`
- `groupListGuestAccesses`
- `groupListGuestDBAccesses`

- `security.egress_key_visibility.mode`
  - `discoverable`: any authenticated user can list the public egress keys of a group
  - `members`: only group members, admins and superowners can list them
  - `managers`: only owners, aclkeepers, gatekeepers, admins and superowners can list them
  - `private`: only group owners, admins and superowners can list them

**Examples of operator-facing denial messages:**

- `groupList --all` when global group listing is blocked:

```text
Access Denied
- You do not have permission to list all groups under the current visibility policy.
- Current policy: security.group_visibility.mode=members
```

- `groupInfo --group infra` when only managers may inspect a group:

```text
Access Denied
- You do not have permission to view group 'infra' under the current visibility policy.
- Current policy: security.group_visibility.mode=managers
- Required: owner, aclkeeper, gatekeeper, admin, or superowner in the target group.
```

- `groupListEgressKeys --group infra` when egress keys are private:

```text
Access Denied
- You do not have permission to list egress keys for group 'infra'.
- Current policy: security.egress_key_visibility.mode=private
- Required: group owner, admin, or superowner.
```

- `groupListGuestAccesses --group infra --account bob` as a guest user inspecting another account:

```text
Access Denied
- Guest users can only view their own grants in this group.
- Requested account: bob
```

**How it works:**
1. At startup, goBastion reads `DB_DRIVER`, `DB_DSN`, and `INSTANCE_ID` from environment variables.
2. It connects to the database and reads the full configuration from `bastion_instances` for this `INSTANCE_ID`.
3. First installation creates the instance row while bootstrapping the first administrator; ordinary sessions do not create it merely because it is missing.
4. Configuration is reloaded automatically at every sync cycle.
5. Admins can view and modify config interactively via `bastionConfig`.

> **Note:** Bootstrap environment, encryption keys and daemon settings require process restarts after changes. Database-managed configuration is read by new invocations and synchronization; verify propagation to existing sessions for each setting rather than assuming an immediate reload.

### 🔐 Egress Key Encryption

Persisted application secrets require encryption. A valid active key is mandatory for nonempty secret reads/writes; missing or invalid configuration fails closed. New values use AES-256-GCM envelopes in the `gob:v2:<key-id>:...` format. The format version and key ID are authenticated as additional data. `EGRESS_ENC_KEY_ID` defaults to `default`.

The active key must be canonical base64 encoding of exactly 32 random bytes. Raw passphrases, AES-128/192 active keys, whitespace-padded values, and noncanonical base64 are rejected. Historical AES-128/192/256 keys may be configured for authenticated decryption only; new ciphertext is always written with the active AES-256 key. Generate and protect a secret file rather than placing key bytes in shell history or process arguments:

```sh
umask 077
openssl rand -base64 32 > /secure/path/gobastion-active-key
chmod 600 /secure/path/gobastion-active-key
```

Configure `EGRESS_ENC_KEY_FILE=/run/secrets/gobastion-active-key` (or inject `EGRESS_ENC_KEY` through a protected environment manager). During rotation, configure `EGRESS_ENC_KEYS_FILE` with a JSON object mapping historical IDs to their canonical base64 keys. Protect these files and restrict reads to the service. Each process loads key configuration once, so restart all instances after changing it.

For a bind-mounted secret file, the runtime configuration is:

```sh
docker run \
  --mount type=bind,src=/secure/path/gobastion-active-key,dst=/run/secrets/gobastion-active-key,readonly \
  -e EGRESS_ENC_KEY_FILE=/run/secrets/gobastion-active-key \
  --name gobastion gobastion:latest
```

`secret-migrate` handles legacy data and offline rotation. It is a root-only administrative binary (`0700`) and refuses to run from an SSH session. Stop and drain **every** instance before migration: the tool checks registered sessions at one point in time, but does not hold an admission lock that prevents new sessions from registering. Run it in a one-off maintenance container after stopping normal containers; `docker exec` cannot be used because instances must be stopped. Override the image entrypoint so the normal startup path does not run. Pass DB configuration, key-file paths, the same persistent SQLite volume (if applicable), and the deployment network (for external databases) explicitly. The protected `--env-file` should contain required `DB_DRIVER`/`DB_DSN` and key-file path variables; protect the file and do not put key bytes in arguments. The default command does not apply secret-row changes, but opening SQLite can adjust file permissions or WAL state. `--allow-plaintext` explicitly authorizes conversion of legacy plaintext. Apply requires a new protected backup path and `DB_EXPORT_KEY`:

```sh
IMAGE=gobastion:latest
DATA_VOLUME=gobastion-data # Must be the exact persistent SQLite volume used by the stopped service.
SECRET_DIR=/secure/path/gobastion-secrets
BACKUP_DIR=/secure/path/gobastion-migration-backups
MAINTENANCE_ENV=/secure/path/gobastion-maintenance.env # mode 0600; DB_DRIVER/DB_DSN and *_FILE paths.
EXPORT_ENV=/secure/path/gobastion-export.env # mode 0600; contains DB_EXPORT_KEY for this one-off process.

# Reuse these same mount, env, image, and network options for each invocation.
docker run --rm --user 0:0 --env-file "$MAINTENANCE_ENV" \
  --mount "type=volume,src=$DATA_VOLUME,dst=/var/lib/goBastion" \
  --mount "type=bind,src=$SECRET_DIR/active-key,dst=/run/secrets/active-key,readonly" \
  --mount "type=bind,src=$SECRET_DIR/historical-keyring.json,dst=/run/secrets/historical-keyring.json,readonly" \
  --mount "type=bind,src=$BACKUP_DIR,dst=/migration" \
  --entrypoint /app/secret-migrate "$IMAGE"

# Dry-run: validates encrypted data without secret-row updates. SQLite open may adjust permissions/WAL.
# Reuse the docker run options above, with optional --network <database-network>.
docker run --rm --user 0:0 --env-file "$MAINTENANCE_ENV" \
  --mount "type=volume,src=$DATA_VOLUME,dst=/var/lib/goBastion" \
  --mount "type=bind,src=$SECRET_DIR/active-key,dst=/run/secrets/active-key,readonly" \
  --mount "type=bind,src=$SECRET_DIR/historical-keyring.json,dst=/run/secrets/historical-keyring.json,readonly" \
  --entrypoint /app/secret-migrate "$IMAGE" --allow-plaintext

# Apply; Docker reads the export key from a protected env file, not command args.
docker run --rm --user 0:0 --env-file "$MAINTENANCE_ENV" --env-file "$EXPORT_ENV" \
  --mount "type=volume,src=$DATA_VOLUME,dst=/var/lib/goBastion" \
  --mount "type=bind,src=$SECRET_DIR/active-key,dst=/run/secrets/active-key,readonly" \
  --mount "type=bind,src=$SECRET_DIR/historical-keyring.json,dst=/run/secrets/historical-keyring.json,readonly" \
  --mount "type=bind,src=$BACKUP_DIR,dst=/migration" \
  --entrypoint /app/secret-migrate "$IMAGE" --apply --allow-plaintext --backup /migration/migration-backup.gob
```

The backup must be a new path; it is created exclusively with mode `0600`. A SIGKILL during backup creation can leave a partial `0600` file at that path; the apply step does not proceed until backup sync completes, and a retry needs a new path or careful verification/removal of the incomplete file. Store the export key separately. Restore against a fresh empty target database using maintenance settings that point at the target DB and the same key files; use its own target SQLite volume or external DB DSN/network:

```sh
EMPTY_DATA_VOLUME=gobastion-restore-data # New, empty SQLite volume for the restore target.
docker run --rm --user 0:0 --env-file "$MAINTENANCE_ENV" --env-file "$EXPORT_ENV" \
  --mount "type=volume,src=$EMPTY_DATA_VOLUME,dst=/var/lib/goBastion" \
  --mount "type=bind,src=$SECRET_DIR/active-key,dst=/run/secrets/active-key,readonly" \
  --mount "type=bind,src=$SECRET_DIR/historical-keyring.json,dst=/run/secrets/historical-keyring.json,readonly" \
  --mount "type=bind,src=$BACKUP_DIR,dst=/migration,readonly" \
  --entrypoint /app/secret-migrate "$IMAGE" --restore-backup /migration/migration-backup.gob
```

This path upgrades legacy secrets. Ordinary `--dbImport` rejects plaintext application secrets. For external DB restore, omit the SQLite volume and add the database network option.

The explicit migration inventory has seven secret fields and includes soft-deleted rows: group DB passwords, group egress private keys, guest DB passwords, personal DB passwords, personal egress private keys, SSH host private keys, and TOTP secrets. Migration uses a transaction, but does not promise chunk checkpoints, secure erasure, or removal of old bytes from DB pages/WAL. Protect physical DB snapshots, WAL, backups, and storage separately. Historical AES-128/192 keys are accepted for authenticated decryption only; new data is encrypted with AES-256.

#### Coordinated key rotation

1. Upgrade every node to a v2-capable version and stop all older binaries before any v2 write. Old binaries cannot decrypt v2 values.
2. Keep the existing key active while preloading the new key under its future ID in `EGRESS_ENC_KEYS` on every node. Restart and verify every node can read both keys.
3. Coordinate all nodes to switch `EGRESS_ENC_KEY` and `EGRESS_ENC_KEY_ID` to the new key/ID, retaining the old key in the historical keyring. Restart all nodes; do not run mixed writer configurations.
4. Drain/stop all nodes (there is no admission lock around the session-count check), confirm no sessions are registered, and run offline `secret-migrate` in a one-off maintenance container with the encrypted backup mount. The normal app containers must remain stopped; `docker exec` is not suitable.
5. Re-run dry-run and verify `changed` is zero before removing the old key from the keyring. Retain recovery keys and backup as required by policy.

Rollback to an old binary after v2 writes is unsupported. Restore the encrypted backup using a v2-capable release and the required key material.

---

## 🛠️ **Admin CLI Flags**

These flags are only available when running as `root` outside an SSH session:

| Flag | Command | Description                                                                                              |
|------|---------|----------------------------------------------------------------------------------------------------------|
| `--firstInstall` | `docker exec -it goBastion /app/goBastion --firstInstall` | Manually bootstrap the first admin user (interactive)                                                    |
| `--regenerateSSHHostKeys` | `docker exec -it goBastion /app/goBastion --regenerateSSHHostKeys` | Force-regenerate the bastion's SSH host keys                                                             |
| `--regenerateSFTPProxyHostKey` | `docker exec -it goBastion /app/goBastion --regenerateSFTPProxyHostKey` | Force-regenerate the stable host key presented to `sftp-session` clients                                 |
| `--sync` | `docker exec goBastion /app/goBastion --sync` | Enforce DB state onto the OS immediately (DB is source of truth); also runs automatically every 5 minutes |
| `--dbExport` | `docker exec -i -e DB_EXPORT_KEY="$DB_EXPORT_KEY" goBastion /app/goBastion --dbExport > dump` | Dump the database as encrypted file to stdout                                                            |
| `--dbImport` | `docker exec -i -e DB_EXPORT_KEY="$DB_EXPORT_KEY" goBastion /app/goBastion --dbImport < dump` | Restore the database from encrypted file on stdin                                                        |
| `--disableTOTP` | `docker exec -it goBastion /app/goBastion --disableTOTP <user>` | Disable TOTP and backup codes for a user (recovery)                                                      |

### 🔐 Database Export / Import

The export is a **single encrypted file**, independent of SQL dialects.

It is designed for portability across:

- SQLite
- MySQL
- PostgreSQL

Encryption is mandatory.

---

### 🔑 Generating and using the encryption key

```bash
openssl rand -base64 32 > export_key.txt
export DB_EXPORT_KEY=$(cat export_key.txt)
```

`DB_EXPORT_KEY` can be:

* a base64 256-bit key, as generated above, used directly
* any other string, treated as a passphrase and derived using Argon2id

Exports encrypted directly with a 16/24/32-byte key remain importable with that
same key.

---

### 📤 Encrypted export

```bash
docker exec -i -e DB_EXPORT_KEY="$DB_EXPORT_KEY" goBastion /app/goBastion --dbExport > dump
```

---

### 📥 Encrypted import

```bash
docker exec -i -e DB_EXPORT_KEY="$DB_EXPORT_KEY" goBastion /app/goBastion --dbImport < dump
```

---

### ⚠️ Notes

* Target DB must already have schema (AutoMigrate)
* Target DB must be empty
* Same key must be used for export/import
* Output goes to stdout, logs to stderr

---

## 🤝 **Contributing**

Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.
Here’s how you can help:

* Report bugs
* Suggest features
* Submit pull requests

To contribute:

1. Fork the project
2. Create a new branch (`git checkout -b feature/YourFeature`)
3. Commit your changes (`git commit -m 'Add YourFeature'`)
4. Push to the branch (`git push origin feature/YourFeature`)
5. Open a pull request

### Integration tests

Integration check (disposable container with real PostgreSQL, MariaDB and Redis servers; also checks the complete `--db` supervisor path and compressed recordings):

```sh
docker build --target isolation-test -t gobastion-isolation-test .
docker run --rm --tmpfs /tmp:rw,nosuid,nodev,size=768m \
  --cap-add SYS_ADMIN --cap-add NET_ADMIN \
  --security-opt seccomp=profiles/db-isolation-seccomp.json \
  --security-opt apparmor=gobastion-db gobastion-isolation-test
```

The AppArmor option requires the profile to be loaded on the Docker host; omit that option on hosts without AppArmor. The integration target checks credential isolation from native clients, TLS server-name verification, query cancellation, process cleanup, the DB welcome and selected access source. It also checks simultaneous administrator removal on real PostgreSQL and MariaDB databases.

---

## 📄 **License**

This project is licensed under the [MIT License](https://opensource.org/licenses/MIT).

---

## ❤️ Support

A simple star on this project repo is enough to keep me motivated for days. If you’re excited about this project, let me know with a tweet.
If you have any questions, feel free to reach out to me on [X](https://x.com/xxPHDxx).
