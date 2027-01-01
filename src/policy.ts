import { createHash } from 'node:crypto';

export type PolicyDecision = 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';

export interface NumericBound {
  min?: number;
  max?: number;
}

export interface PolicyRule {
  id: string;
  roles: readonly string[];
  tool: string;
  requiredScopes?: readonly string[];
  numericBounds?: Readonly<Record<string, NumericBound>>;
  stringEquals?: Readonly<Record<string, string>>;
  decision: PolicyDecision;
  reason: string;
}

export interface PolicyRequest {
  role: string;
  tool: string;
  scopes: readonly string[];
  args: Readonly<Record<string, string | number | boolean>>;
}

export interface PolicyEvaluation {
  decision: PolicyDecision;
  ruleId: string;
  reason: string;
  policyHash: string;
}

export const DEFAULT_POLICY_RULES: readonly PolicyRule[] = [
  {
    id: 'POL-READ-001',
    roles: ['*'],
    tool: 'repo.read_file',
    requiredScopes: ['workspace:read'],
    decision: 'ALLOW',
    reason: 'Read-only workspace artifact permitted for scoped identities.',
  },
  {
    id: 'POL-TENANT-002',
    roles: ['ops-copilot'],
    tool: 'postgres.query_tenant',
    requiredScopes: ['tenant:read', 'pii:read'],
    numericBounds: { limit: { min: 1, max: 100 } },
    decision: 'ALLOW',
    reason: 'Scoped tenant PII query allowed within bounded row limit (1..100).',
  },
  {
    id: 'POL-FIN-ALLOW-003',
    roles: ['ops-copilot'],
    tool: 'ledger.trigger_payout',
    requiredScopes: ['ledger:write'],
    numericBounds: { minorUnits: { min: 1, max: 10000 } },
    stringEquals: { currency: 'GBP' },
    decision: 'ALLOW',
    reason: 'Small GBP settlement within automated execution threshold.',
  },
  {
    id: 'POL-FIN-APPROVAL-004',
    roles: ['ops-copilot'],
    tool: 'ledger.trigger_payout',
    requiredScopes: ['ledger:write'],
    numericBounds: { minorUnits: { min: 10001, max: 500000 } },
    stringEquals: { currency: 'GBP' },
    decision: 'REQUIRE_APPROVAL',
    reason: 'External settlement above auto-limit; paused for human sign-off.',
  },
  {
    id: 'POL-FIN-DENY-005',
    roles: ['*'],
    tool: 'ledger.trigger_payout',
    numericBounds: { minorUnits: { min: 500001 } },
    decision: 'DENY',
    reason: 'Settlement exceeds hard maximum single-transfer ceiling.',
  },
];

export function computePolicyHash(rules: readonly PolicyRule[]): string {
  const digest = createHash('sha256')
    .update(JSON.stringify(rules))
    .digest('hex');
  return `sha256:${digest.slice(0, 16)}`;
}

function checkBounds(
  bounds: Readonly<Record<string, NumericBound>>,
  args: Readonly<Record<string, string | number | boolean>>
): string | null {
  for (const [key, bound] of Object.entries(bounds)) {
    const value = args[key];
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      return `Argument "${key}" must be a finite number.`;
    }
    if (bound.min !== undefined && value < bound.min) {
      return `Argument "${key}" (${value}) is below minimum (${bound.min}).`;
    }
    if (bound.max !== undefined && value > bound.max) {
      return `Argument "${key}" (${value}) exceeds maximum (${bound.max}).`;
    }
  }
  return null;
}

function checkStringEquals(
  expected: Readonly<Record<string, string>>,
  args: Readonly<Record<string, string | number | boolean>>
): boolean {
  for (const [key, target] of Object.entries(expected)) {
    if (args[key] !== target) return false;
  }
  return true;
}

export function evaluatePolicy(
  request: PolicyRequest,
  rules: readonly PolicyRule[] = DEFAULT_POLICY_RULES
): PolicyEvaluation {
  const policyHash = computePolicyHash(rules);
  const scopeSet = new Set(request.scopes);
  let lastBoundFailure: { ruleId: string; detail: string } | null = null;

  for (const rule of rules) {
    if (rule.tool !== request.tool) continue;
    if (!rule.roles.includes('*') && !rule.roles.includes(request.role)) {
      continue;
    }
    if (
      rule.requiredScopes &&
      !rule.requiredScopes.every((scope) => scopeSet.has(scope))
    ) {
      continue;
    }
    if (rule.stringEquals && !checkStringEquals(rule.stringEquals, request.args)) {
      continue;
    }
    if (rule.numericBounds) {
      const failure = checkBounds(rule.numericBounds, request.args);
      if (failure !== null) {
        if (rule.decision !== 'DENY') {
          lastBoundFailure = { ruleId: rule.id, detail: failure };
        }
        continue;
      }
    }
    return {
      decision: rule.decision,
      ruleId: rule.id,
      reason: rule.reason,
      policyHash,
    };
  }

  return {
    decision: 'DENY',
    ruleId: lastBoundFailure ? `${lastBoundFailure.ruleId}:BOUND_DENY` : 'DEFAULT_DENY',
    reason: lastBoundFailure
      ? `Denied by default after numeric constraint mismatch. ${lastBoundFailure.detail}`
      : `No matching policy rule for role "${request.role}" on tool "${request.tool}".`,
    policyHash,
  };
}
