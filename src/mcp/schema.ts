// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small JSON Schema subset, enough to describe and check MCP tool inputs:
// object with properties, required, additionalProperties false; string with
// enum, pattern, minLength and maxLength; boolean; integer with minimum and
// maximum; array of such items with maxItems.

export interface JsonSchema {
  type: "object" | "string" | "boolean" | "integer" | "array";
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean;
  enum?: string[];
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  items?: JsonSchema;
  maxItems?: number;
  minItems?: number;
}

/** Returns the first problem found, or null when `value` satisfies `schema`. */
export function checkSchema(schema: JsonSchema, value: unknown, where = "arguments"): string | null {
  switch (schema.type) {
    case "object": {
      if (!value || typeof value !== "object" || Array.isArray(value)) return `${where} must be an object`;
      const o = value as Record<string, unknown>;
      for (const k of schema.required ?? []) if (o[k] === undefined) return `${where}.${k} is required`;
      for (const [k, v] of Object.entries(o)) {
        const sub = schema.properties?.[k];
        if (!sub) {
          if (schema.additionalProperties === false) return `${where}.${k} is not a known argument`;
          continue;
        }
        if (v === undefined) continue;
        const err = checkSchema(sub, v, `${where}.${k}`);
        if (err) return err;
      }
      return null;
    }
    case "string": {
      if (typeof value !== "string") return `${where} must be a string`;
      if (schema.enum && !schema.enum.includes(value)) return `${where} must be one of ${schema.enum.join(", ")}`;
      if (schema.minLength !== undefined && value.length < schema.minLength) return `${where} must have at least ${schema.minLength} characters`;
      if (schema.maxLength !== undefined && value.length > schema.maxLength) return `${where} must have at most ${schema.maxLength} characters`;
      if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) return `${where} has an invalid format`;
      return null;
    }
    case "boolean":
      return typeof value === "boolean" ? null : `${where} must be a boolean`;
    case "integer": {
      if (typeof value !== "number" || !Number.isInteger(value)) return `${where} must be an integer`;
      if (schema.minimum !== undefined && value < schema.minimum) return `${where} must be at least ${schema.minimum}`;
      if (schema.maximum !== undefined && value > schema.maximum) return `${where} must be at most ${schema.maximum}`;
      return null;
    }
    case "array": {
      if (!Array.isArray(value)) return `${where} must be an array`;
      if (schema.maxItems !== undefined && value.length > schema.maxItems) return `${where} must have at most ${schema.maxItems} items`;
      if (schema.minItems !== undefined && value.length < schema.minItems) return `${where} must have at least ${schema.minItems} items`;
      if (schema.items) {
        for (let i = 0; i < value.length; i++) {
          const err = checkSchema(schema.items, value[i], `${where}[${i}]`);
          if (err) return err;
        }
      }
      return null;
    }
  }
}
