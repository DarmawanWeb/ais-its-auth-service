/**
 * Ids of the methodology catalog methods this service implements
 * (docs/references/methods.json, docs/PLATFORM_SPEC.md §17, METHODOLOGY.md
 * §21): the `security.*` rules of auth, each tagged `@method` in the TSDoc
 * of its implementing function (`pnpm references:verify` in the contracts
 * repository checks the tags against the catalog), plus the API key hash of
 * the contracts package that auth applies when it issues and rotates keys.
 * Keep it in sync with the README section "Methodology & references".
 */
export const IMPLEMENTED_METHOD_IDS: readonly string[] = [
  'security.password_hashing', // src/domain/password-hashing.ts ARGON2_PARAMETERS
  'security.password_policy', // src/domain/password-policy.ts checkPasswordPolicy
  'security.login_throttle', // src/modules/throttling/auth-throttle.service.ts THROTTLE_LIMITS
  'security.refresh_rotation', // src/domain/refresh-rotation.ts decideRefresh
  'security.secret_encryption', // src/domain/secret-box.ts sealSecret
  'security.signing_key_lifecycle', // src/domain/signing-key-rules.ts retirementGraceSeconds
  'security.totp', // src/domain/totp.ts verifyTotp
  'security.api_key_scope_grant', // src/domain/access-rules.ts grantableScopes
  'security.invitation_consent', // src/modules/organizations/members.service.ts MembersService.invite
  'security.client_ip', // src/common/principals.ts clientInfo
  'security.api_key_rotation', // src/domain/api-key-lifecycle.ts rotationGraceEnd
  'security.csv_injection', // src/modules/audit-logs/audit-log-csv.ts csvCell
  'security.api_key_hashing', // contracts hashApiKey (src/domain/api-key-material.ts)
];
