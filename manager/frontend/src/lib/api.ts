import type {
  ActionConfirmationResponse,
  ActionCreateRequest,
  ActionCreateResponse,
  ActionItem,
  ActionListResponse,
  AgentDetail,
  AgentListResponse,
  AIStatus,
  AlertAckResponse,
  AlertListResponse,
  AnomalyListResponse,
  AnomalyScanResponse,
  AuditListResponse,
  ChatMessage,
  ChatResponse,
  ComplianceFrameworkId,
  ComplianceFrameworkItem,
  ComplianceReportRequest,
  ComplianceSummary,
  DailyReport,
  EventListResponse,
  IncidentSummary,
  LoginResponse,
  MitreMapping,
  MitreSummary,
  PlaybookExportResponse,
  PlaybookImportResponse,
  PlaybookItem,
  PlaybookListResponse,
  PlaybookPatch,
  PlaybookResetResponse,
  PlaybookRunListResponse,
  PlaybookRunResponse,
  RbacMatrix,
  RuleDefinition,
  RuleExportResponse,
  RuleImportResponse,
  RuleItem,
  RuleListResponse,
  RulePatch,
  RuleResetResponse,
  StatsOverview,
  TenantCreateRequest,
  TenantItem,
  TenantListResponse,
  TenantPatchRequest,
  ThreatIntelCacheListResponse,
  ThreatIntelLookupRequest,
  ThreatIntelLookupResponse,
  ThreatIntelStatus,
  User,
  UserCreateRequest,
  UserListResponse,
  UserPatchRequest,
  YaraRuleCreate,
  YaraRuleItem,
  YaraRuleListResponse,
  YaraRulePatch,
  YaraScanRequest,
  YaraScanResponse,
} from '../types';

export const API_BASE = '/api/v1';
export const TOKEN_STORAGE_KEY = 'sentinel_token';
export const USER_STORAGE_KEY = 'sentinel_user';
export const UNAUTHORIZED_EVENT = 'sentinel:unauthorized';

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return 'خطای ناشناخته رخ داد';
}

export type QueryValue = string | number | boolean | undefined | null;

export interface AgentQuery {
  status?: 'online' | 'offline';
  search?: string;
  limit?: number;
  offset?: number;
}

export interface EventQuery {
  host_id?: string;
  type?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
  order?: 'asc' | 'desc';
}

export interface AlertQuery {
  severity?: string;
  category?: string;
  host_id?: string;
  acknowledged?: boolean;
  limit?: number;
  offset?: number;
}

export interface RuleQuery {
  enabled?: boolean;
  event_type?: string;
  severity?: string;
}

export interface AnomalyQuery {
  host_id?: string;
  alert_id?: string;
  limit?: number;
  offset?: number;
}

export interface ActionQuery {
  host_id?: string;
  kind?: string;
  status?: string;
  limit?: number;
  offset?: number;
}

export interface PlaybookRunQuery {
  playbook_id?: string;
  host_id?: string;
  alert_id?: string;
  status?: string;
  limit?: number;
  offset?: number;
}

export interface AuditQuery {
  actor?: string;
  action?: string;
  resource_type?: string;
  host_id?: string;
  outcome?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

export interface YaraRuleQuery {
  enabled?: boolean;
  severity?: string;
}

export interface ThreatIntelCacheQuery {
  limit?: number;
  offset?: number;
}

export interface ComplianceQuery {
  framework?: ComplianceFrameworkId;
  since?: string;
  until?: string;
}

export interface UserQuery {
  tenant_id?: string;
  role?: string;
}

export interface TenantQuery {
  limit?: number;
  offset?: number;
}

export type RuleDocumentFormat = 'auto' | 'yaml' | 'json';
export type TransferDocumentFormat = 'auto' | 'yaml' | 'json';

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function getStoredUser(): User | null {
  try {
    const raw = window.localStorage.getItem(USER_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as unknown;
    if (
      parsed &&
      typeof parsed === 'object' &&
      typeof (parsed as User).username === 'string' &&
      typeof (parsed as User).id === 'number'
    ) {
      return parsed as User;
    }
    return null;
  } catch {
    return null;
  }
}

export function storeSession(token: string, user: User): void {
  try {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    window.localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
  } catch {
    // Storage may be unavailable (private mode / quota); the in-memory session still works.
  }
}

export function clearSession(): void {
  try {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    window.localStorage.removeItem(USER_STORAGE_KEY);
  } catch {
    // Ignore storage errors while clearing an unusable session.
  }
}

export function buildQuery(params: Record<string, QueryValue> = {}): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : '';
}

async function extractErrorDetail(response: Response): Promise<string | null> {
  try {
    const data = (await response.json()) as unknown;
    if (typeof data === 'string') return data;
    if (data && typeof data === 'object' && 'detail' in data) {
      const detail = (data as { detail?: unknown }).detail;
      if (typeof detail === 'string' && detail.trim()) return detail;
      if (Array.isArray(detail)) {
        const messages = detail
          .map((item) => {
            if (item && typeof item === 'object' && 'msg' in item) {
              return String((item as { msg: unknown }).msg);
            }
            return null;
          })
          .filter((message): message is string => Boolean(message));
        if (messages.length > 0) return messages.join('؛ ');
      }
    }
    return null;
  } catch {
    return null;
  }
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  auth?: boolean;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, auth = true } = options;
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (auth) {
    const token = getStoredToken();
    if (token) headers.Authorization = `Bearer ${token}`;
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError('اتصال به سرور برقرار نشد', 0);
  }

  if (!response.ok) {
    if (response.status === 401 && auth) {
      clearSession();
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    }
    const detail = await extractErrorDetail(response);
    throw new ApiError(detail ?? `درخواست ناموفق بود (کد ${response.status})`, response.status);
  }

  if (response.status === 204) return undefined as T;
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError('پاسخ نامعتبر از سرور دریافت شد', response.status);
  }
}

async function requestBlob(path: string, body: unknown): Promise<Blob> {
  const headers: Record<string, string> = {
    Accept: 'application/pdf',
    'Content-Type': 'application/json',
  };
  const token = getStoredToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError('اتصال به سرور برقرار نشد', 0);
  }

  if (!response.ok) {
    if (response.status === 401) {
      clearSession();
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    }
    const detail = await extractErrorDetail(response);
    throw new ApiError(detail ?? `درخواست ناموفق بود (کد ${response.status})`, response.status);
  }

  try {
    return await response.blob();
  } catch {
    throw new ApiError('پاسخ نامعتبر از سرور دریافت شد', response.status);
  }
}

export const api = {
  login(username: string, password: string): Promise<LoginResponse> {
    return request<LoginResponse>('/auth/login', {
      method: 'POST',
      body: { username, password },
      auth: false,
    });
  },
  me(): Promise<User> {
    return request<User>('/auth/me');
  },
  statsOverview(): Promise<StatsOverview> {
    return request<StatsOverview>('/stats/overview');
  },
  listAgents(params: AgentQuery = {}): Promise<AgentListResponse> {
    return request<AgentListResponse>(`/agents${buildQuery({ ...params })}`);
  },
  getAgent(hostId: string): Promise<AgentDetail> {
    return request<AgentDetail>(`/agents/${encodeURIComponent(hostId)}`);
  },
  listEvents(params: EventQuery = {}): Promise<EventListResponse> {
    return request<EventListResponse>(`/events${buildQuery({ ...params })}`);
  },
  listAlerts(params: AlertQuery = {}): Promise<AlertListResponse> {
    return request<AlertListResponse>(`/alerts${buildQuery({ ...params })}`);
  },
  ackAlert(alertId: string): Promise<AlertAckResponse> {
    return request<AlertAckResponse>(`/alerts/${encodeURIComponent(alertId)}/ack`, {
      method: 'POST',
    });
  },
  listRules(params: RuleQuery = {}): Promise<RuleListResponse> {
    return request<RuleListResponse>(`/rules${buildQuery({ ...params })}`);
  },
  getRule(ruleId: string): Promise<RuleItem> {
    return request<RuleItem>(`/rules/${encodeURIComponent(ruleId)}`);
  },
  createRule(definition: RuleDefinition): Promise<RuleItem> {
    return request<RuleItem>('/rules', { method: 'POST', body: definition });
  },
  updateRule(ruleId: string, definition: RuleDefinition): Promise<RuleItem> {
    return request<RuleItem>(`/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PUT',
      body: definition,
    });
  },
  patchRule(ruleId: string, patch: RulePatch): Promise<RuleItem> {
    return request<RuleItem>(`/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: patch,
    });
  },
  deleteRule(ruleId: string): Promise<void> {
    return request<void>(`/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
  },
  exportRules(format: 'yaml' | 'json'): Promise<RuleExportResponse> {
    return request<RuleExportResponse>(`/rules/export${buildQuery({ format })}`);
  },
  importRules(
    content: string,
    format: RuleDocumentFormat = 'auto',
    replace = false,
  ): Promise<RuleImportResponse> {
    return request<RuleImportResponse>('/rules/import', {
      method: 'POST',
      body: { content, format, replace },
    });
  },
  resetRules(): Promise<RuleResetResponse> {
    return request<RuleResetResponse>('/rules/reset', { method: 'POST' });
  },
  aiStatus(): Promise<AIStatus> {
    return request<AIStatus>('/ai/status');
  },
  summarizeIncident(alertId: string, force = false): Promise<IncidentSummary> {
    return request<IncidentSummary>(`/ai/incidents/${encodeURIComponent(alertId)}/summary`, {
      method: 'POST',
      body: { force },
    });
  },
  dailyReport(date?: string): Promise<DailyReport> {
    return request<DailyReport>(`/ai/reports/daily${buildQuery({ date })}`);
  },
  chat(message: string, history: ChatMessage[] = [], useContext = true): Promise<ChatResponse> {
    return request<ChatResponse>('/ai/chat', {
      method: 'POST',
      body: { message, history, use_context: useContext },
    });
  },
  scanAnomalies(): Promise<AnomalyScanResponse> {
    return request<AnomalyScanResponse>('/ai/anomalies/scan', { method: 'POST' });
  },
  listAnomalies(params: AnomalyQuery = {}): Promise<AnomalyListResponse> {
    return request<AnomalyListResponse>(`/ai/anomalies${buildQuery({ ...params })}`);
  },
  listActions(params: ActionQuery = {}): Promise<ActionListResponse> {
    return request<ActionListResponse>(`/actions${buildQuery({ ...params })}`);
  },
  getAction(actionId: string): Promise<ActionItem> {
    return request<ActionItem>(`/actions/${encodeURIComponent(actionId)}`);
  },
  createAction(body: ActionCreateRequest): Promise<ActionCreateResponse> {
    return request<ActionCreateResponse>('/actions', { method: 'POST', body });
  },
  confirmAction(actionId: string, token: string): Promise<ActionItem> {
    return request<ActionItem>(`/actions/${encodeURIComponent(actionId)}/confirm`, {
      method: 'POST',
      body: { token },
    });
  },
  reissueActionToken(actionId: string): Promise<ActionConfirmationResponse> {
    return request<ActionConfirmationResponse>(
      `/actions/${encodeURIComponent(actionId)}/confirmation-token`,
      { method: 'POST' },
    );
  },
  cancelAction(actionId: string): Promise<ActionItem> {
    return request<ActionItem>(`/actions/${encodeURIComponent(actionId)}/cancel`, {
      method: 'POST',
    });
  },
  listPlaybooks(): Promise<PlaybookListResponse> {
    return request<PlaybookListResponse>('/playbooks');
  },
  getPlaybook(playbookId: string): Promise<PlaybookItem> {
    return request<PlaybookItem>(`/playbooks/${encodeURIComponent(playbookId)}`);
  },
  patchPlaybook(playbookId: string, patch: PlaybookPatch): Promise<PlaybookItem> {
    return request<PlaybookItem>(`/playbooks/${encodeURIComponent(playbookId)}`, {
      method: 'PATCH',
      body: patch,
    });
  },
  deletePlaybook(playbookId: string): Promise<void> {
    return request<void>(`/playbooks/${encodeURIComponent(playbookId)}`, { method: 'DELETE' });
  },
  runPlaybook(
    playbookId: string,
    body: { host_id: string; alert_id?: string | null },
  ): Promise<PlaybookRunResponse> {
    return request<PlaybookRunResponse>(`/playbooks/${encodeURIComponent(playbookId)}/run`, {
      method: 'POST',
      body,
    });
  },
  exportPlaybooks(format: 'yaml' | 'json'): Promise<PlaybookExportResponse> {
    return request<PlaybookExportResponse>(`/playbooks/export${buildQuery({ format })}`);
  },
  importPlaybooks(
    content: string,
    format: TransferDocumentFormat = 'auto',
    overwrite = false,
  ): Promise<PlaybookImportResponse> {
    return request<PlaybookImportResponse>('/playbooks/import', {
      method: 'POST',
      body: { content, format, overwrite },
    });
  },
  resetPlaybooks(): Promise<PlaybookResetResponse> {
    return request<PlaybookResetResponse>('/playbooks/reset', { method: 'POST' });
  },
  listPlaybookRuns(params: PlaybookRunQuery = {}): Promise<PlaybookRunListResponse> {
    return request<PlaybookRunListResponse>(`/playbooks/runs${buildQuery({ ...params })}`);
  },
  listAudit(params: AuditQuery = {}): Promise<AuditListResponse> {
    return request<AuditListResponse>(`/audit${buildQuery({ ...params })}`);
  },
  threatIntelStatus(): Promise<ThreatIntelStatus> {
    return request<ThreatIntelStatus>('/threat-intel/status');
  },
  lookupThreatIntel(body: ThreatIntelLookupRequest): Promise<ThreatIntelLookupResponse> {
    return request<ThreatIntelLookupResponse>('/threat-intel/lookup', { method: 'POST', body });
  },
  listThreatIntelCache(params: ThreatIntelCacheQuery = {}): Promise<ThreatIntelCacheListResponse> {
    return request<ThreatIntelCacheListResponse>(`/threat-intel/cache${buildQuery({ ...params })}`);
  },
  clearThreatIntelCache(): Promise<{ deleted: number }> {
    return request<{ deleted: number }>('/threat-intel/cache', { method: 'DELETE' });
  },
  listYaraRules(params: YaraRuleQuery = {}): Promise<YaraRuleListResponse> {
    return request<YaraRuleListResponse>(`/yara/rules${buildQuery({ ...params })}`);
  },
  getYaraRule(ruleId: string): Promise<YaraRuleItem> {
    return request<YaraRuleItem>(`/yara/rules/${encodeURIComponent(ruleId)}`);
  },
  createYaraRule(body: YaraRuleCreate): Promise<YaraRuleItem> {
    return request<YaraRuleItem>('/yara/rules', { method: 'POST', body });
  },
  updateYaraRule(ruleId: string, body: YaraRuleCreate): Promise<YaraRuleItem> {
    return request<YaraRuleItem>(`/yara/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PUT',
      body,
    });
  },
  patchYaraRule(ruleId: string, patch: YaraRulePatch): Promise<YaraRuleItem> {
    return request<YaraRuleItem>(`/yara/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: patch,
    });
  },
  deleteYaraRule(ruleId: string): Promise<void> {
    return request<void>(`/yara/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
  },
  scanYara(body: YaraScanRequest): Promise<YaraScanResponse> {
    return request<YaraScanResponse>('/yara/scan', { method: 'POST', body });
  },
  listComplianceFrameworks(): Promise<ComplianceFrameworkItem[]> {
    return request<ComplianceFrameworkItem[]>('/compliance/frameworks');
  },
  complianceSummary(params: ComplianceQuery = {}): Promise<ComplianceSummary> {
    return request<ComplianceSummary>(`/compliance/summary${buildQuery({ ...params })}`);
  },
  downloadComplianceReport(body: ComplianceReportRequest): Promise<Blob> {
    return requestBlob('/compliance/report', body);
  },
  mitreSummary(): Promise<MitreSummary> {
    return request<MitreSummary>('/mitre/summary');
  },
  mitreCatalog(): Promise<MitreMapping[]> {
    return request<MitreMapping[]>('/mitre/catalog');
  },
  listRoles(): Promise<RbacMatrix['roles']> {
    return request<RbacMatrix['roles']>('/rbac/roles');
  },
  rbacMatrix(): Promise<RbacMatrix> {
    return request<RbacMatrix>('/rbac/permissions');
  },
  listUsers(params: UserQuery = {}): Promise<UserListResponse> {
    return request<UserListResponse>(`/rbac/users${buildQuery({ ...params })}`);
  },
  createUser(body: UserCreateRequest): Promise<User> {
    return request<User>('/rbac/users', { method: 'POST', body });
  },
  patchUser(userId: number, patch: UserPatchRequest): Promise<User> {
    return request<User>(`/rbac/users/${userId}`, { method: 'PATCH', body: patch });
  },
  deleteUser(userId: number): Promise<void> {
    return request<void>(`/rbac/users/${userId}`, { method: 'DELETE' });
  },
  listTenants(params: TenantQuery = {}): Promise<TenantListResponse> {
    return request<TenantListResponse>(`/tenants${buildQuery({ ...params })}`);
  },
  getTenant(tenantId: string): Promise<TenantItem> {
    return request<TenantItem>(`/tenants/${encodeURIComponent(tenantId)}`);
  },
  createTenant(body: TenantCreateRequest): Promise<TenantItem> {
    return request<TenantItem>('/tenants', { method: 'POST', body });
  },
  patchTenant(tenantId: string, patch: TenantPatchRequest): Promise<TenantItem> {
    return request<TenantItem>(`/tenants/${encodeURIComponent(tenantId)}`, {
      method: 'PATCH',
      body: patch,
    });
  },
  deleteTenant(tenantId: string): Promise<void> {
    return request<void>(`/tenants/${encodeURIComponent(tenantId)}`, { method: 'DELETE' });
  },
};
