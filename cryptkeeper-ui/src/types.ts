export interface AlgorithmInfo {
  name: string;
  key_type: 'symmetric' | 'asymmetric' | 'kem' | 'mac';
  is_pqc: boolean;
  standard: string;
  default_usages: string[];
}

export interface ManagedKey {
  id: string;
  tenant_id?: string;
  backend_id?: string;
  backend_type?: string;
  external_ref?: string;
  external_key_id?: string;
  external_alias?: string;
  cloud_region?: string;
  key_mode?: string;
  name: string;
  description?: string;
  algorithm: string;
  key_type: string;
  is_pqc: boolean;
  state: 'Pre-Active' | 'Active' | 'Deactivated' | 'Compromised' | 'Destroyed';
  current_version: number;
  usages: string[];
  origin: string;
  tags?: Record<string, string>;
  created_by: string;
  created_at: string;
  updated_at: string;
  rotated_at?: string;
  rotation_interval_days?: number;
  next_rotation_at?: string;
  destroyed_at?: string;
}

export interface WALEntrySummary {
  lsn: number;
  timestamp: string;
  op: string;
  resource: string;
  actor: string;
  hash: string;
}

export interface WALStatus {
  enabled: boolean;
  dir: string;
  current_lsn: number;
  segment_count: number;
  total_bytes: number;
  last_hash: string;
  last_entry_at?: string;
  recent: WALEntrySummary[];
}

export interface WALVerifyResult {
  valid: boolean;
  records_checked: number;
  segments: number;
  last_lsn: number;
  last_hash: string;
  error?: string;
  verified_at: string;
}

export interface KMIPOperationLog {
  timestamp: string;
  client: string;
  operation: string;
  object_id?: string;
  status: string;
}

export interface KMIPStatus {
  enabled: boolean;
  listening: boolean;
  address: string;
  protocol: string;
  active_sessions: number;
  total_operations: number;
  supported_operations: string[];
  recent_operations: KMIPOperationLog[];
}

export interface SecretPath {
  id: string;
  path: string;
  engine_type: string;
  tags?: Record<string, string>;
  created_at?: string;
}

export interface SecretItem {
  id: string;
  path_id: string;
  key: string;
  value?: string;
  version: number;
  is_multi_value?: boolean;
  multi_value?: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

export interface UserItem {
  id: string;
  username: string;
  name?: string;
  created_at?: string;
}

export interface GroupItem {
  id: string;
  name: string;
  created_at?: string;
}

export interface AppRoleItem {
  id: string;
  name: string;
  role_id: string;
  secret_id?: string;
}

export interface PolicyItem {
  id: string;
  name: string;
  path_id: string;
  hcl?: string;
}

export interface AuditLogItem {
  id: number | string;
  username: string;
  action: string;
  secret_id?: string;
  details?: Record<string, unknown>;
  timestamp: string;
}

export interface BackendCapabilities {
  hardware_backed: boolean;
  post_quantum: boolean;
  ephemeral: boolean;
  supports_wrap: boolean;
  supports_provisioning?: boolean;
  cloud_external: boolean;
  notes: string;
  algorithms: string[];
}

export interface BackendInfo {
  id: string;
  name: string;
  type: string;
  description?: string;
  tenant_id: string;
  is_default: boolean;
  built_in: boolean;
  healthy: boolean;
  health_msg: string;
  public_config?: Record<string, string>;
  capabilities: BackendCapabilities;
  created_at: string;
}

export interface BackendConfigField {
  key: string;
  label: string;
  placeholder: string;
  secret: boolean;
  required: boolean;
}

export interface BackendTypeSpec {
  type: string;
  display_name: string;
  category: string;
  description: string;
  capabilities: BackendCapabilities;
  fields?: BackendConfigField[];
}

export interface TenantItem {
  id: string;
  name: string;
  description?: string;
  default_backend_id: string;
  created_at: string;
}

export interface PKIProfile {
  id: string;
  name: string;
  description: string;
  default_ttl_days: number;
  ext_usages: string[];
}

export interface IntermediateCA {
  id: string;
  tenant_id: string;
  name: string;
  common_name: string;
  organization?: string;
  algorithm: string;
  status: 'pending_csr' | 'active' | 'disabled' | 'revoked';
  csr_pem?: string;
  certificate_pem?: string;
  chain_pem?: string;
  serial_number?: string;
  not_before?: string;
  not_after?: string;
  created_at: string;
}

export interface IssuedCertificate {
  id: string;
  intermediate_id: string;
  intermediate_name: string;
  profile: string;
  common_name: string;
  dns_names?: string[];
  ip_addresses?: string[];
  serial_number: string;
  certificate_pem: string;
  algorithm: string;
  revoked: boolean;
  revoked_at?: string;
  revocation_reason?: string;
  not_before: string;
  not_after: string;
  tags?: Record<string, string>;
  created_at: string;
}

export interface IssuedBundle {
  certificate: IssuedCertificate;
  private_key_pem?: string;
  ca_chain_pem: string;
}

export interface RoleSpec {
  id: string;
  name: string;
  description: string;
  permissions: string[];
}

export interface RoleBinding {
  id: string;
  tenant_id: string;
  principal_type: 'user' | 'service_token' | 'mtls_cert';
  principal_id: string;
  role: string;
  resource_type?: string;
  resource_patterns?: string[];
  actions?: string[];
  created_by: string;
  created_at: string;
}

export interface ServiceToken {
  id: string;
  name: string;
  tenant_id: string;
  role: string;
  resource_type?: string;
  resource_patterns?: string[];
  actions?: string[];
  prefix: string;
  revoked: boolean;
  expires_at?: string;
  last_used_at?: string;
  created_by: string;
  created_at: string;
}
