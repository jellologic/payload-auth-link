import { assertNever } from '@payload-auth-link/core'
import type { Where } from 'payload'
import type { CleanedWhere } from 'better-auth/adapters'
import { UnsupportedOperatorError } from './errors.js'

/**
 * Better Auth addresses rows by `id`; Payload owns the document `id`, so the
 * adapter persists the provider id in `baId`. Every other field maps 1:1 —
 * the adapter rejects renamed models/fields at startup, so physical names
 * always equal the canonical Better Auth names here. Adopted models
 * (issue #49) pass a per-model resolver instead: `id` resolves to the
 * document `id` under `idStrategy: 'payload'`, and renamed fields
 * resolve through the schema map.
 */
export function baFieldToPayload(field: string): string {
  return field === 'id' ? 'baId' : field
}

/** Per-model field resolution for adopted models (see baFieldToPayload). */
export type FieldResolver = (field: string) => string

/**
 * Payload `Where` values must be JSON: `Date` instances become ISO strings.
 * Arrays map element-wise (`in`/`not_in`); anything else passes through.
 * `coerceValue` lets adopted models retype id values (a numeric Payload
 * relationship wants a number where Better Auth hands over a string).
 */
function toPayloadValue(
  value: unknown,
  coerceValue?: (field: string, value: unknown) => unknown,
  field?: string
): unknown {
  const coerced =
    coerceValue !== undefined && field !== undefined ? coerceValue(field, value) : value
  if (coerced instanceof Date) {
    return coerced.toISOString()
  }
  if (Array.isArray(coerced)) {
    const entries: unknown[] = coerced
    return entries.map((entry) => (entry instanceof Date ? entry.toISOString() : entry))
  }
  return coerced
}

/**
 * The case-insensitive `eq` narrowing value: the value's ASCII
 * alphanumeric runs, space-joined (Payload's `like` requires EACH
 * space-separated word to be contained, case-insensitively).
 *
 * SQLite's `LIKE` folds ASCII case only, so `"ÄRGER" LIKE '%ärger%'`
 * misses (#110); a non-ASCII character therefore never reaches the
 * pattern, it only splits it. So does every ASCII symbol (`%`/`_` are
 * LIKE wildcards, `.`/`(` regex syntax on MongoDB), and so do `i`/`k`:
 * they are the only ASCII letters a non-ASCII character lowercases to
 * (`İ` → `i̇`, Kelvin `K` → `k`), so a stored row could match the
 * post-filter without containing them. Every remaining fragment is a
 * necessary condition for `actual.toLowerCase() === wanted` on every
 * Payload database, so the narrowing never drops a match; the
 * post-filter stays the exact test. An empty result means nothing safe
 * to narrow on (`exists`).
 */
function asciiLikeFragments(value: string): string {
  return value
    .split(/[^A-Za-z0-9]|[iIkK]/u)
    .filter((fragment) => fragment !== '')
    .join(' ')
}

function clauseToWhere(
  clause: CleanedWhere,
  mapField?: FieldResolver,
  coerceValue?: (field: string, value: unknown) => unknown
): {
  where: Where
  postFilter?: (row: Record<string, unknown>) => boolean
} {
  // `CleanedWhere` still types the documented defaults as possibly
  // undefined; the factory guarantees them, so defaulting here implements
  // the contract rather than guessing.
  const operator = clause.operator ?? 'eq'
  const mode = clause.mode ?? 'sensitive'
  const field = mapField === undefined ? baFieldToPayload(clause.field) : mapField(clause.field)
  if (clause.value === null) {
    if (operator === 'eq') {
      return { where: { [field]: { exists: false } } }
    }
    if (operator === 'ne') {
      return { where: { [field]: { exists: true } } }
    }
    throw new UnsupportedOperatorError(`${operator} with null`)
  }
  const value = toPayloadValue(clause.value, coerceValue, clause.field)
  switch (operator) {
    case 'eq': {
      if (mode === 'insensitive' && typeof clause.value === 'string') {
        const wanted = clause.value.toLowerCase()
        const narrowing = asciiLikeFragments(clause.value)
        return {
          // `like` narrows case-insensitively; the post-filter exacts the
          // match so a contains-query never returns the wrong row. The
          // narrowing uses ASCII fragments only (see
          // `asciiLikeFragments`): SQLite's LIKE folds ASCII case only.
          where: { [field]: narrowing === '' ? { exists: true } : { like: narrowing } },
          postFilter: (row) => {
            const actual = row[clause.field]
            return typeof actual === 'string' && actual.toLowerCase() === wanted
          },
        }
      }
      if (mode === 'insensitive') {
        throw new UnsupportedOperatorError('eq insensitive on non-string')
      }
      return { where: { [field]: { equals: value } } }
    }
    case 'ne':
      if (mode === 'insensitive') {
        throw new UnsupportedOperatorError('ne insensitive')
      }
      return { where: { [field]: { not_equals: value } } }
    case 'lt':
      return { where: { [field]: { less_than: value } } }
    case 'lte':
      return { where: { [field]: { less_than_equal: value } } }
    case 'gt':
      return { where: { [field]: { greater_than: value } } }
    case 'gte':
      return { where: { [field]: { greater_than_equal: value } } }
    case 'in':
      if (mode === 'insensitive') {
        throw new UnsupportedOperatorError(`${operator} insensitive`)
      }
      return { where: { [field]: { in: value } } }
    case 'not_in':
      if (mode === 'insensitive') {
        throw new UnsupportedOperatorError(`${operator} insensitive`)
      }
      // SQL `NOT IN` is never true for a NULL column, but Better Auth's
      // semantics (the memoryAdapter oracle) keep NULL rows: a NULL is
      // not in the list (#110). `ne` needs no such clause: Payload's
      // SQL adapters already translate `not_equals` as
      // `IS NULL OR <>` (the differential suite pins both).
      return { where: { or: [{ [field]: { not_in: value } }, { [field]: { exists: false } }] } }
    case 'contains':
    case 'starts_with':
    case 'ends_with':
      // No exact Payload equivalent; failing loud beats a silently
      // wrong translation.
      throw new UnsupportedOperatorError(operator)
    default:
      // A newly added Better Auth operator must fail typecheck here
      // (B17), never reach a request as a generic runtime throw.
      return assertNever(operator)
  }
}

/**
 * Translate a Better Auth `where` list to Payload `Where` with Better
 * Auth's connector semantics: every `AND` clause must hold, plus at
 * least one `OR` clause when the list has any (`[a, OR b, OR c]` is
 * `a AND (b OR c)`), as in Better Auth's SQL and MongoDB adapters.
 * Pattern operators, case-insensitive non-equality, and a
 * case-insensitive `eq` inside an `OR` group of two or more clauses have
 * no faithful translation and throw {@link UnsupportedOperatorError}.
 *
 * The returned `postFilter` runs over Better Auth-shaped rows (with `id`,
 * not `baId`) and exacts case-insensitive equality; it is `undefined`
 * when the Payload query alone is exact.
 */
export function translateWhereClause(
  clauses: readonly CleanedWhere[],
  mapField?: FieldResolver,
  coerceValue?: (field: string, value: unknown) => unknown
): {
  where: Where
  postFilter: ((row: Record<string, unknown>) => boolean) | undefined
} {
  const postFilters: ((row: Record<string, unknown>) => boolean)[] = []
  const conditions = clauses.map((clause) => {
    const translated = clauseToWhere(clause, mapField, coerceValue)
    if (translated.postFilter) {
      postFilters.push(translated.postFilter)
    }
    return {
      condition: translated.where,
      connector: clause.connector ?? 'AND',
      postFiltered: translated.postFilter !== undefined,
    }
  })
  // Better Auth's own database adapters (Drizzle, Kysely, Prisma,
  // MongoDB; memoryAdapter from 1.7.31) group the list rather than fold
  // it: every `AND` clause must hold, plus at least one `OR` clause when
  // there are any. So `[a, OR b]` means `a AND b`.
  const andGroup = conditions.filter((entry) => entry.connector !== 'OR')
  const orGroup = conditions.filter((entry) => entry.connector === 'OR')
  // The post-filter runs over the WHOLE result (AND-ed). That is exact
  // for a clause in the AND group, and for a lone OR clause (a single
  // alternative is a requirement). Inside an OR group of two or more it
  // would drop rows another alternative admits, and no faithful
  // translation exists: fail loud instead of returning too few rows.
  if (orGroup.length > 1 && orGroup.some((entry) => entry.postFiltered)) {
    throw new UnsupportedOperatorError('eq insensitive inside an OR group')
  }
  const parts = andGroup.map((entry) => entry.condition)
  const [onlyOr] = orGroup
  if (orGroup.length === 1 && onlyOr) {
    parts.push(onlyOr.condition)
  } else if (orGroup.length > 1) {
    parts.push({ or: orGroup.map((entry) => entry.condition) })
  }
  const [onlyPart] = parts
  const where: Where = parts.length > 1 ? { and: parts } : (onlyPart ?? {})
  return {
    where,
    postFilter:
      postFilters.length === 0
        ? undefined
        : (row) => postFilters.every((postFilter) => postFilter(row)),
  }
}
