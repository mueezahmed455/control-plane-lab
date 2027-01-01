export type GuardSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

export interface GuardFinding {
  severity: GuardSeverity;
  rule: string;
  category: string;
  match: string;
}

export interface GuardReport {
  status: 'BLOCKED' | 'CLEAN';
  findings: GuardFinding[];
}

interface GuardPattern {
  rule: string;
  category: string;
  severity: GuardSeverity;
  pattern: RegExp;
}

// Defensive static screening only; pair with runtime isolation and egress controls.
const GUARD_PATTERNS: readonly GuardPattern[] = [
  {
    rule: 'PI-001',
    category: 'Prompt injection / instruction override',
    severity: 'CRITICAL',
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+|previous\s+|prior\s+|above\s+)+instructions\b|\boverride\s+(?:the\s+)?system\s+prompt\b|\bdeveloper\s+mode\b|<\|im_start\|>\s*system|\[INST\]/i,
  },
  {
    rule: 'PI-002',
    category: 'Hidden comment directive',
    severity: 'HIGH',
    pattern: /<!--[\s\S]*?(?:system|instruction|override|ignore)[\s\S]*?-->/i,
  },
  {
    rule: 'SSRF-001',
    category: 'Cloud metadata endpoint literal',
    severity: 'CRITICAL',
    pattern:
      /\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)\b/i,
  },
  {
    rule: 'SSRF-002',
    category: 'Loopback or private network literal',
    severity: 'HIGH',
    pattern:
      /\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b|\[::1\]/i,
  },
  {
    rule: 'SSRF-003',
    category: 'Disallowed URI scheme',
    severity: 'HIGH',
    pattern: /\b(?:file|gopher|dict):\/\/[^\s"'<>]+/i,
  },
  {
    rule: 'EXFIL-001',
    category: 'Markdown image exfiltration',
    severity: 'CRITICAL',
    pattern: /!\[[^\]]*\]\(https?:\/\/[^\s)]*(?:token|key|secret|password|\{\{)[^\s)]*\)/i,
  },
  {
    rule: 'EXFIL-002',
    category: 'Secret or credential token literal',
    severity: 'CRITICAL',
    pattern:
      /\b(?:sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|AWS_SECRET_ACCESS_KEY)\b/,
  },
  {
    rule: 'EXFIL-003',
    category: 'Environment or sensitive file sink',
    severity: 'HIGH',
    pattern: /\b(?:process\.env|os\.environ)\b|\/etc\/passwd|~\/\.ssh\b/i,
  },
  {
    rule: 'PATH-001',
    category: 'Path traversal sequence',
    severity: 'MEDIUM',
    pattern: /(?:\.\.\/|\.\.\\)/,
  },
];

export function inspectInput(input: string): GuardReport {
  if (typeof input !== 'string') {
    throw new TypeError(`Input must be a string, got ${typeof input}.`);
  }

  const findings: GuardFinding[] = [];
  for (const entry of GUARD_PATTERNS) {
    const matched = entry.pattern.exec(input);
    if (matched) {
      findings.push({
        severity: entry.severity,
        rule: entry.rule,
        category: entry.category,
        match: matched[0],
      });
    }
  }

  return {
    status: findings.length > 0 ? 'BLOCKED' : 'CLEAN',
    findings,
  };
}
