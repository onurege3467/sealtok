/**
 * Standard Schema support (https://standardschema.dev): Zod, Valibot, ArkType and others
 * validate the payload in verify(). No dependency: only the shared interface is used.
 */
import { SealtokError } from './errors.js'

export interface StandardSchemaV1<Input = unknown, Output = Input> {
  readonly '~standard': {
    readonly version: 1
    readonly vendor: string
    readonly validate: (value: unknown) => StandardResult<Output> | Promise<StandardResult<Output>>
    readonly types?: { readonly input: Input; readonly output: Output } | undefined
  }
}

type StandardResult<O> =
  | { readonly value: O; readonly issues?: undefined }
  | { readonly issues: ReadonlyArray<{ readonly message: string; readonly path?: ReadonlyArray<PropertyKey | { readonly key: PropertyKey }> | undefined }> }

export type InferOutput<S> = S extends StandardSchemaV1<unknown, infer O> ? O : never

/** The token is genuine, but its payload does not match the schema */
export class SchemaError extends SealtokError {
  constructor(public issues: ReadonlyArray<{ message: string; path?: string }>) {
    super(`Payload does not match schema: ${issues.map((i) => (i.path ? `${i.path}: ` : '') + i.message).join('; ')}`, 'INVALID_PAYLOAD')
    this.name = 'SchemaError'
  }
}

/** Validate data; returns the schema's output (which may be transformed or have defaults) */
export async function applySchema<O>(schema: StandardSchemaV1<unknown, O>, data: unknown): Promise<O> {
  const std = schema?.['~standard']
  if (!std || std.version !== 1 || typeof std.validate !== 'function') throw new TypeError('schema must implement Standard Schema v1')
  const r = await std.validate(data)
  if (r.issues) {
    throw new SchemaError(r.issues.map((i) => ({
      message: i.message,
      path: i.path?.map((p) => String(typeof p === 'object' ? p.key : p)).join('.') || undefined,
    })))
  }
  return r.value
}
