/** Bounded JSON Schema subset for untrusted MCP tool definitions. */
import { createHash } from "node:crypto";

type Dict = Record<string, unknown>;
type Check = (value: unknown) => boolean;
export type Discovered = {
  name: string; alias: string; definition: string; fingerprint: string;
  parameters: Dict; description: string; accepts: Check;
};

function record(v: unknown): v is Dict {
  return !!v && typeof v === "object" && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
}
function requireValid(ok: unknown): asserts ok {
  if (!ok) throw new Error("MCP 工具定义不在支持范围内");
}
function safeKey(key: string) {
  return /^[a-zA-Z0-9_.-]{1,96}$/u.test(key) && !Object.hasOwn(Object.prototype, key) && key !== "prototype";
}
function scalar(v: unknown) {
  return v === null || typeof v === "boolean" || (typeof v === "number" && Number.isFinite(v) &&
    (!Number.isInteger(v) || Number.isSafeInteger(v))) ||
    (typeof v === "string" && !/\p{Surrogate}/u.test(v) && Buffer.byteLength(v) <= 8192);
}

// Only pass reviewed schema keywords to Pi. Never resolve references, execute
// service-supplied regexes, or silently drop an unsupported constraint.
function compile(s: unknown, depth = 0): Check {
  requireValid(record(s) && depth <= 6);
  const type = s.type;
  const keywords = new Set(["type","description","title","default","enum","const","$schema"]);
  if (Object.hasOwn(s,"description")) requireValid(typeof s.description === "string");
  if (Object.hasOwn(s,"title")) requireValid(typeof s.title === "string");
  if ("$schema" in s) {
    requireValid(depth === 0 && typeof s.$schema === "string" &&
      /^https?:\/\/json-schema\.org\/(?:draft-07|draft\/2020-12)\/schema#?$/u.test(s.$schema));
    delete s.$schema;
  }
  // Defaults must not add arguments on behalf of the model.
  delete s.default;
  let check: Check;
  if (type === "object") {
    for (const k of ["properties","required","additionalProperties"]) keywords.add(k);
    if (!("properties" in s)) s.properties = {};
    requireValid(record(s.properties) && (s.additionalProperties === undefined || s.additionalProperties === false));
    s.additionalProperties = false;
    const fields = new Map<string,Check>();
    for (const [k, field] of Object.entries(s.properties)) {
      requireValid(safeKey(k) && fields.size < 64);
      fields.set(k, compile(field, depth+1));
    }
    const required = s.required === undefined ? [] : s.required;
    requireValid(Array.isArray(required) && required.every(k => fields.has(k)) && new Set(required).size === required.length);
    check = v => record(v) && required.every(k => Object.hasOwn(v,k)) &&
      Object.entries(v).every(([k,x]) => fields.get(k)?.(x) === true);
  } else if (type === "array") {
    for (const k of ["items","minItems","maxItems","uniqueItems"]) keywords.add(k);
    const item = compile(s.items, depth+1);
    const min = s.minItems === undefined ? 0 : s.minItems, max = s.maxItems === undefined ? 128 : s.maxItems;
    requireValid(typeof min === "number" && Number.isSafeInteger(min) && min >= 0 &&
      typeof max === "number" && Number.isSafeInteger(max) && max >= min && min <= 128 &&
      (s.uniqueItems === undefined || s.uniqueItems === false));
    check = v => Array.isArray(v) && v.length >= min && v.length <= Math.min(128,max) && v.every(item);
  } else if (type === "string") {
    keywords.add("minLength"); keywords.add("maxLength");
    const min = s.minLength === undefined ? 0 : s.minLength, max = s.maxLength === undefined ? 8192 : s.maxLength;
    requireValid(typeof min === "number" && Number.isSafeInteger(min) && min >= 0 &&
      typeof max === "number" && Number.isSafeInteger(max) && max >= min);
    check = v => typeof v === "string" && scalar(v) && [...v].length >= min && [...v].length <= max;
  } else if (type === "integer" || type === "number") {
    keywords.add("minimum"); keywords.add("maximum");
    const min = s.minimum === undefined ? -Infinity : s.minimum, max = s.maximum === undefined ? Infinity : s.maximum;
    requireValid(typeof min === "number" && typeof max === "number" && min <= max);
    check = v => typeof v === "number" && scalar(v) && (type !== "integer" || Number.isSafeInteger(v)) && v >= min && v <= max;
  } else {
    requireValid(type === "boolean" || type === "null");
    check = v => type === "null" ? v === null : typeof v === "boolean";
  }
  requireValid(Object.keys(s).every(k => keywords.has(k)));
  const choices = s.enum;
  if (choices !== undefined) requireValid(Array.isArray(choices) && choices.length && choices.every(scalar));
  if ("const" in s) requireValid(scalar(s.const));
  return v => check(v) && (!Array.isArray(choices) || choices.includes(v)) && (!("const" in s) || s.const === v);
}

export function describeTool(raw: unknown): Discovered {
  requireValid(record(raw) && typeof raw.name === "string" && /^[A-Za-z0-9_.-]{1,96}$/u.test(raw.name));
  const name = raw.name;
  const description = raw.description === undefined ? "" : raw.description;
  requireValid(typeof description === "string" && !/[\p{Surrogate}\p{Cf}]/u.test(description));
  const parameters = structuredClone(raw.inputSchema);
  requireValid(record(parameters) && parameters.type === "object");
  // Ignore object insertion order, including nested properties. Array order is significant.
  const definition = JSON.stringify({ name, description, inputSchema: parameters }, (_, value) =>
    record(value) ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value);
  requireValid(Buffer.byteLength(definition) <= 6144);
  const accepts = compile(parameters);
  const fingerprint = createHash("sha256").update(definition).digest("hex");
  const suffix = createHash("sha256").update(name).digest("hex").slice(0,10);
  const alias = "ag_mcp_" + name.replace(/[^A-Za-z0-9_]/g,"_").slice(0,43) + "_" + suffix;
  return { name, alias, definition, fingerprint, parameters, description, accepts };
}
