import type { AgentTool, ToolParameter } from '@kailoongos/contracts/agentTypes'
import { relaxNullableRequiredFields } from '@kailoongos/platform/schemaValidation'

const STRING_SCHEMA_CONSTRAINTS = ['minLength', 'maxLength', 'pattern', 'format'] as const
const NUMBER_SCHEMA_CONSTRAINTS = ['minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf'] as const
const ARRAY_SCHEMA_CONSTRAINTS = ['items', 'minItems', 'maxItems', 'uniqueItems', 'prefixItems', 'contains'] as const
const OBJECT_SCHEMA_CONSTRAINTS = ['properties', 'required', 'additionalProperties', 'minProperties', 'maxProperties', 'patternProperties'] as const

const ALL_TYPE_SPECIFIC_CONSTRAINTS = new Set<string>([
  ...STRING_SCHEMA_CONSTRAINTS,
  ...NUMBER_SCHEMA_CONSTRAINTS,
  ...ARRAY_SCHEMA_CONSTRAINTS,
  ...OBJECT_SCHEMA_CONSTRAINTS,
  'enum',
  'const',
])

function constraintsForScalarType(type: string): readonly string[] {
  if (type === 'string') return STRING_SCHEMA_CONSTRAINTS
  if (type === 'number' || type === 'integer') return NUMBER_SCHEMA_CONSTRAINTS
  if (type === 'array') return ARRAY_SCHEMA_CONSTRAINTS
  if (type === 'object') return OBJECT_SCHEMA_CONSTRAINTS
  return []
}

function isClosedStrictCompatibleSchema(schema: Record<string, unknown>): boolean {
  if (
    schema.additionalProperties === true
    || (schema.additionalProperties !== null && typeof schema.additionalProperties === 'object')
  ) {
    return false
  }
  if (schema.patternProperties && typeof schema.patternProperties === 'object') {
    return false
  }

  const declaresObject = schema.type === 'object'
    || (Array.isArray(schema.type) && schema.type.includes('object'))
  if (declaresObject) {
    const props = schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)
      ? schema.properties as Record<string, unknown>
      : undefined
    if (!props || Object.keys(props).length === 0) {
      return false
    }
  }

  if (schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
    for (const child of Object.values(schema.properties as Record<string, unknown>)) {
      if (child && typeof child === 'object' && !Array.isArray(child)) {
        if (!isClosedStrictCompatibleSchema(child as Record<string, unknown>)) return false
      }
    }
  }

  if (schema.items !== undefined) {
    if (!schema.items || typeof schema.items !== 'object' || Array.isArray(schema.items)) return false
    const itemRecord = schema.items as Record<string, unknown>
    if (Object.keys(itemRecord).length === 0) return false
    if (!isClosedStrictCompatibleSchema(itemRecord)) return false
  }

  for (const keyword of ['anyOf', 'oneOf', 'allOf'] as const) {
    const candidates = schema[keyword]
    if (Array.isArray(candidates)) {
      for (const candidate of candidates) {
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
          if (!isClosedStrictCompatibleSchema(candidate as Record<string, unknown>)) return false
        }
      }
    }
  }

  return true
}

function isClosedStrictCompatibleParameter(parameter: ToolParameter): boolean {
  if (!parameter.schema) {
    // Untyped `type: 'object'` without `schema.properties` (e.g. `call_tool.parameters.arguments`)
    // is an open JSON dictionary and cannot satisfy OpenAI's closed `additionalProperties: false` rule.
    return parameter.type !== 'object'
  }
  return isClosedStrictCompatibleSchema(parameter.schema)
}

export function canUseOpenAIStrictTool(tool: AgentTool): boolean {
  return tool.parameters.every(isClosedStrictCompatibleParameter)
}

export function toolsToOpenAIFormat(tools: readonly AgentTool[], options?: { strict?: boolean }): object[] {
  const modeTools = tools
  return modeTools.map(tool => {
    const requestedStrict = options?.strict === true
    const useStrict = requestedStrict && canUseOpenAIStrictTool(tool)
    return {
      type: 'function',
      function: {
        name: tool.name,
        description: tool.description,
        ...(options?.strict !== undefined ? { strict: useStrict } : {}),
        parameters: {
          type: 'object',
          properties: Object.fromEntries(
            tool.parameters.map(p => [
              p.name,
              parameterSchema(p, useStrict),
            ])
          ),
          required: (useStrict ? tool.parameters : tool.parameters.filter(p => p.required)).map(p => p.name),
          additionalProperties: false,
        },
      },
    }
  })
}

export function toolsToAnthropicFormat(tools: readonly AgentTool[]): object[] {
  const modeTools = tools
  return modeTools.map(tool => ({
    name: tool.name,
    description: tool.description,
    input_schema: {
      type: 'object',
      properties: Object.fromEntries(
        tool.parameters.map(p => [
          p.name,
          parameterSchema(p, false),
        ])
      ),
      required: tool.parameters.filter(p => p.required).map(p => p.name),
      additionalProperties: false,
    },
  }))
}

function parameterSchema(parameter: ToolParameter, strict: boolean): Record<string, unknown> {
  const base: Record<string, unknown> = parameter.schema
    ? strict
      ? strictifySchema(parameter.schema)
      : normalizeRelaxedSchema(relaxNullableRequiredFields(parameter.schema))
    : parameter.type === 'array'
      ? { type: 'array', items: strict ? { type: 'string' } : {} }
      : { type: parameter.type }
  if (parameter.enum) {
    if (Array.isArray(base.anyOf)) {
      base.anyOf = (base.anyOf as unknown[]).map(branch => {
        if (!branch || typeof branch !== 'object' || Array.isArray(branch)) return branch
        const record = branch as Record<string, unknown>
        if (record.type === 'null') return record
        return { ...record, enum: parameter.enum }
      })
    } else {
      base.enum = parameter.enum
    }
  }
  if (!strict && parameter.default !== undefined) base.default = parameter.default
  if (strict) delete base.default
  if (strict && !parameter.required) {
    const { description: _omittedDescription, ...withoutDescription } = base
    return { anyOf: [makeNonRedundantNullable(withoutDescription), { type: 'null' }].flat(), description: parameter.description }
  }
  return { ...base, description: parameter.description }
}

function makeNonRedundantNullable(schema: Record<string, unknown>): unknown[] {
  if (Array.isArray(schema.anyOf)) {
    const variants = schema.anyOf.filter(item => !(
      item && typeof item === 'object' && !Array.isArray(item) && (item as Record<string, unknown>).type === 'null'
    ))
    return variants
  }
  return [schema]
}

function expandTypeUnionBranches(
  schema: Record<string, unknown>,
  transformBranch: (branch: Record<string, unknown>) => Record<string, unknown>,
  stripDefault: boolean,
): Record<string, unknown> {
  const types = (schema.type as unknown[]).filter((value): value is string => typeof value === 'string')
  const nonNullTypes = types.filter(type => type !== 'null')
  const outer: Record<string, unknown> = {}
  for (const [key, val] of Object.entries(schema)) {
    if (key === 'type' || ALL_TYPE_SPECIFIC_CONSTRAINTS.has(key)) continue
    if (stripDefault && key === 'default') continue
    outer[key] = val
  }

  const anyOf = types.map(type => {
    if (type === 'null') return { type: 'null' }
    const branch: Record<string, unknown> = { type }
    for (const constraint of constraintsForScalarType(type)) {
      if (Object.prototype.hasOwnProperty.call(schema, constraint)) {
        branch[constraint] = schema[constraint]
      }
    }
    if (Array.isArray(schema.enum) && (nonNullTypes.length === 1 || type === 'string')) {
      const nonNullEnum = schema.enum.filter(entry => entry !== null)
      if (nonNullEnum.length > 0) branch.enum = nonNullEnum
    }
    if (Object.prototype.hasOwnProperty.call(schema, 'const') && schema.const !== null && nonNullTypes.length === 1) {
      branch.const = schema.const
    }
    return transformBranch(branch)
  })

  return {
    ...outer,
    anyOf,
  }
}

function normalizeRelaxedSchema(schema: Record<string, unknown>): Record<string, unknown> {
  if (Array.isArray(schema.type)) {
    const expanded = expandTypeUnionBranches(schema, normalizeRelaxedSchema, false)
    return normalizeRelaxedSchema(expanded)
  }

  const normalized: Record<string, unknown> = { ...schema }

  for (const keyword of ['anyOf', 'oneOf', 'allOf'] as const) {
    const candidates = schema[keyword]
    if (Array.isArray(candidates)) {
      normalized[keyword] = candidates.map(candidate => (
        candidate && typeof candidate === 'object' && !Array.isArray(candidate)
          ? normalizeRelaxedSchema(candidate as Record<string, unknown>)
          : candidate
      ))
    }
  }

  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    normalized.items = normalizeRelaxedSchema(schema.items as Record<string, unknown>)
  }

  if (schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
    normalized.properties = Object.fromEntries(
      Object.entries(schema.properties as Record<string, unknown>).map(([name, prop]) => [
        name,
        prop && typeof prop === 'object' && !Array.isArray(prop)
          ? normalizeRelaxedSchema(prop as Record<string, unknown>)
          : prop,
      ]),
    )
  }

  if (schema.additionalProperties && typeof schema.additionalProperties === 'object' && !Array.isArray(schema.additionalProperties)) {
    normalized.additionalProperties = normalizeRelaxedSchema(schema.additionalProperties as Record<string, unknown>)
  }

  return normalized
}

function strictifySchema(schema: Record<string, unknown>): Record<string, unknown> {
  if (Array.isArray(schema.type)) {
    const expanded = expandTypeUnionBranches(schema, strictifySchema, true)
    return strictifySchema(expanded)
  }

  const normalized: Record<string, unknown> = { ...schema }
  delete normalized.default

  for (const keyword of ['anyOf', 'oneOf', 'allOf']) {
    const candidates = schema[keyword]
    if (Array.isArray(candidates)) {
      normalized[keyword] = candidates.map(candidate => (
        candidate && typeof candidate === 'object' && !Array.isArray(candidate)
          ? strictifySchema(candidate as Record<string, unknown>)
          : candidate
      ))
    }
  }

  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    normalized.items = strictifySchema(schema.items as Record<string, unknown>)
  }

  if (schema.type === 'object' || schema.properties) {
    const properties = schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)
      ? schema.properties as Record<string, unknown>
      : {}
    const required = new Set(Array.isArray(schema.required) ? schema.required.filter(item => typeof item === 'string') : [])
    normalized.properties = Object.fromEntries(Object.entries(properties).map(([name, property]) => {
      const child = property && typeof property === 'object' && !Array.isArray(property)
        ? strictifySchema(property as Record<string, unknown>)
        : property
      return [name, required.has(name) ? child : makeNullableSchema(child)]
    }))
    normalized.required = Object.keys(properties)
    normalized.additionalProperties = false
  }

  return normalized
}

function makeNullableSchema(schema: unknown): unknown {
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) return schema
  const record = schema as Record<string, unknown>
  const variants = record.anyOf
  if (Array.isArray(variants) && variants.some(item => (
    item && typeof item === 'object' && !Array.isArray(item) && (item as Record<string, unknown>).type === 'null'
  ))) return record
  return { anyOf: [record, { type: 'null' }] }
}

/** External schemas are provider-owned; preserve their declared shape and strictness. */
export function externalToolSchema(tool: AgentTool, options?: { strict?: boolean }): Record<string, unknown> {
  if (tool.inputSchema) return tool.inputSchema
  const strict = options?.strict === true && canUseOpenAIStrictTool(tool)
  return {
    type: 'object',
    properties: Object.fromEntries(
      tool.parameters.map(p => [
        p.name,
        parameterSchema(p, strict),
      ]),
    ),
    required: (strict ? tool.parameters : tool.parameters.filter(p => p.required)).map(p => p.name),
    additionalProperties: false,
  }
}
