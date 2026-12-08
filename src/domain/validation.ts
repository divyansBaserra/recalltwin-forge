import { LotStatus } from './types';

export const MAX_ID_LEN = 64;
export const MAX_TEXT_LEN = 2000;
const SAFE_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;
const JIRA_KEY_PATTERN = /^[A-Z][A-Z0-9_]{1,15}-\d{1,8}$/;
const VALID_LOT_STATUSES = new Set<LotStatus>(['CLEARED', 'AT_RISK', 'QUARANTINED']);

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ValidationError';
  }
}

export function assertSafeId(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_ID_LEN) {
    throw new ValidationError(`${fieldName} must be a non-empty string up to ${MAX_ID_LEN} chars`);
  }
  if (!SAFE_ID_PATTERN.test(value)) {
    throw new ValidationError(`${fieldName} contains unsupported characters`);
  }
  return value;
}

export function assertJiraIssueKey(value: unknown): string {
  if (typeof value !== 'string' || !JIRA_KEY_PATTERN.test(value)) {
    throw new ValidationError('issueKey must match Jira key format (e.g. PROJ-123)');
  }
  return value;
}

export function normalizeProjectKey(value: unknown): string {
  if (typeof value !== 'string') {
    return 'GLOBAL';
  }
  const cleaned = value.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '').slice(0, 20);
  return cleaned.length > 0 ? cleaned : 'GLOBAL';
}

export function assertNonEmptyText(
  value: unknown,
  fieldName: string,
  maxLen: number = MAX_TEXT_LEN,
): string {
  if (typeof value !== 'string') {
    throw new ValidationError(`${fieldName} must be a string`);
  }
  const cleaned = stripControlChars(value).trim();
  if (cleaned.length === 0 || cleaned.length > maxLen) {
    throw new ValidationError(`${fieldName} length must be between 1 and ${maxLen}`);
  }
  return cleaned;
}

export function assertLotStatus(value: unknown): LotStatus {
  if (typeof value !== 'string' || !VALID_LOT_STATUSES.has(value as LotStatus)) {
    throw new ValidationError('status must be CLEARED, AT_RISK, or QUARANTINED');
  }
  return value as LotStatus;
}

export function stripControlChars(input: string): string {
  let out = '';
  const limit = Math.min(input.length, MAX_TEXT_LEN);
  for (let i = 0; i < limit; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 32 || code === 10 || code === 9) {
      out += input[i];
    }
  }
  return out;
}

export function clampPositiveInt(value: unknown, fallback: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  const intVal = Math.floor(value);
  if (intVal < 1) {
    return 1;
  }
  return Math.min(intVal, max);
}

export function assertPositiveNumber(value: unknown, fieldName: string, max: number): number {
  const num = typeof value === 'string' ? Number(value) : value;
  if (typeof num !== 'number' || !Number.isFinite(num) || num <= 0 || num > max) {
    throw new ValidationError(`${fieldName} must be a positive number up to ${max}`);
  }
  return Math.round(num * 100) / 100;
}
